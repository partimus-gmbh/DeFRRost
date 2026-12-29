// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The route distinguishers (router-id:number) under which a model bgpd
 * (test_bgp_model_process.h) has its own EVPN routes in the table of its
 * EVPN instance, without zebra: its messages are calls. The domain dc runs
 * over the vrf entry fabric in the Linux VRF ul, with the bridge domains
 * bd100 and bd200, or over the entry other in ul2. The segment ESI is in
 * both bridge domains, its routes are the ES route and the EAD per ES
 * routes, bd200's is its multicast route:
 * - bd200 is given the number of the segment, in either order of the two:
 *   bd200 has it and the segment another one;
 * - a segment's number begins at one that follows from its ESI. bd200 has
 *   that of one segment and a second one's is right behind: whichever comes
 *   first, the second one has its own and the first the next;
 * - no router ID is known: no route is there under an automatic RD. Then
 *   the first one comes;
 * - the router ID and the number of EVIs per EAD per ES route change in
 *   one commit: nothing is left under the old router ID;
 * - a bridge domain without a tunnel address has the router ID as its
 *   endpoint, also after a change, under an automatic and a configured RD;
 * - the domain moved to other: a segment is announced by the instance
 *   that zebra named for it last, and by no other. Its end takes the
 *   routes away, whatever instance the message names;
 * - zebra tells many segments one behind the other: their numbers do not
 *   come one by one, and at the end of zebra's replay all are there.
 */

#include <zebra.h>

#include "darr.h"
#include "frrevent.h"
#include "jhash.h"
#include "monotime.h"
#include "printfrr.h"
#include "stream.h"
#include "vrf.h"
#include "vxlan.h"
#include "zapi_evpn.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_rd_index.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#define RED_ID 10
#define UL_ID  20
#define UL2_ID 21

#define VTEP	"192.0.2.1"
#define NO_VTEP "0.0.0.0"

static int failed;
static esi_t esi;

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

/* how often all numbers were given */
static unsigned int passes;

void __wrap_bgp_rd_assign(const struct bgp_rd_want *wants, struct bgp_rd_answer *answers,
			  unsigned int count, bool router_id_known, uint16_t max)
{
	passes++;
	__real_bgp_rd_assign(wants, answers, count, router_id_known, max);
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What a case stands on, not under test: without it the case says nothing. */
static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

/* the leaves of a tree that the cases change */
struct tree {
	/* the vrf entry the domain runs over: fabric or other */
	const char *underlay;
	/* fabric's router-id, NULL: none written */
	const char *router_id;
	/* the rd of bd200 (""): automatic, its number is the VNI */
	const char *rd;
	/* ead-es-route-evi-limit, 0: unset */
	unsigned int limit;
	/* no fabric entry: its instance ends */
	bool without_fabric;
};

/* darr, the segments that have an entry: without one a segment has no route */
static esi_t *entries;

static void entry_of(const esi_t *of)
{
	const esi_t *there;

	darr_foreach_p (entries, there)
		if (!memcmp(there, of, sizeof(*of)))
			return;
	*darr_append(entries) = *of;
}

static void commit(const struct tree *tree)
{
	char router_id[64] = "", limit[128] = "", fabric[512] = "", buf[ESI_STR_LEN];
	char *segments = NULL, *text = NULL;
	bool taken;

	if (tree->router_id)
		snprintfrr(router_id, sizeof(router_id), ",\"router-id\":\"%s\"", tree->router_id);
	if (tree->limit)
		snprintfrr(limit, sizeof(limit),
			   ",\"evpn\":{\"multihoming\":{\"ead-es-route-evi-limit\":%u}}",
			   tree->limit);
	if (!tree->without_fabric)
		snprintfrr(fabric, sizeof(fabric),
			   ",{\"name\":\"fabric\",\"linux-vrf\":\"ul\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
			   "\"autonomous-system\":65001%s}}",
			   router_id);
	darr_in_sprintf(segments, "%s", "");
	for (unsigned int i = 0; i < darr_len(entries); i++)
		darr_in_strcatf(segments, "%s{\"name\":\"s%u\",\"esi\":\"%s\"}", i ? "," : "", i,
				esi_to_str(&entries[i], buf, sizeof(buf)));
	/* every line but the last ends with an opening brace */
	darr_in_sprintf(text,
			"{\"frr-services:services\":{"
			"\"ethernet-segment\":[%s],\"domain\":[{"
			"\"name\":\"dc\",\"underlay-vrf\":\"%s\",\"transport\":{"
			"\"vxlan\":{}}%s}],\"vpls\":[{"
			"\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{"
			"\"name\":\"dc\",\"evpn\":{"
			"\"vni\":100}}]},{"
			"\"name\":\"bd200\",\"vrf\":\"RED\",\"domain\":[{"
			"\"name\":\"dc\",\"evpn\":{"
			"\"vni\":200%s}}]}]},\"frr-vrf:vrf\":[{"
			"\"name\":\"RED\",\"type\":\"tenant\"}%s,{"
			"\"name\":\"other\",\"linux-vrf\":\"ul2\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
			"\"autonomous-system\":65002,\"router-id\":\"10.0.0.9\"}}]}",
			segments, tree->underlay, limit, tree->rd, fabric);
	taken = model_committed(text);
	darr_free(segments);
	darr_free(text);
	if (taken)
		return;
	printf("setup failed: refused: %s\n", model_refusal());
	exit(2);
}

static struct bgp *instance(const char *vrf)
{
	return bgp_lookup_by_name(vrf);
}

/*
 * zebra's messages: a bridge domain's VNI (by bgpd's reader), the segment and
 * its EVIs. What a message leaves to bgpd's loop is done behind each.
 */
static void bd_add(struct bgp *bgp, vni_t vni, const char *vtep)
{
	struct zapi_evpn_name name;
	struct zapi_evpn_l2_said said = { .linux_vrf = "RED", .svi = ZAPI_EVPN_SVI_ROUTED };
	struct stream *s = bgp_zclient->ibuf;

	str2ipaddr(vtep, &said.source);
	zapi_evpn_name_l2(&name, "dc", vni == 100 ? "bd100" : "bd200", "RED", vni);
	stream_reset(s);
	zapi_evpn_name_encode(s, &name);
	zapi_evpn_l2_said_encode(s, &said);
	bgp_zclient->handlers[ZEBRA_VNI_ADD](ZEBRA_VNI_ADD, bgp_zclient, stream_get_endp(s),
					     bgp->vrf_id);
}

/* What zebra says of a segment in an instance that no domain runs over is not taken. */
static void segment_add(struct bgp *bgp)
{
	struct ipaddr addr = {};

	if (!bgp_evpn_runs_over(bgp))
		return;
	str2ipaddr(VTEP, &addr);
	bgp_evpn_local_es_add(bgp, &esi, addr, true, 32767, false, false, 0);
	bgp_model_evpn_rd_pass_due();
}

static void segment_evis_add(struct bgp *bgp)
{
	bgp_evpn_local_es_evi_add(bgp, &esi, 100, &(struct zapi_evpn_es_evi){ .number = 1 });
	bgp_evpn_local_es_evi_add(bgp, &esi, 200, &(struct zapi_evpn_es_evi){ .number = 1 });
	bgp_model_evpn_rd_pass_due();
}

static void segment_del(struct bgp *bgp)
{
	if (!bgp_evpn_runs_over(bgp))
		return;
	bgp_evpn_local_es_del(bgp, &esi);
	bgp_model_evpn_rd_pass_due();
}

/* What the walk of a table looks for, and what it found. */
struct found {
	/* the route type, for type 1 the EAD per ES routes alone */
	uint8_t type;
	/* the RD, or a router ID and the colon behind it, "": any */
	const char *rd;
	/* for type 3: the originator, NULL any */
	const char *originator;
	/* for type 4: the segment, NULL any */
	const esi_t *of;
	unsigned int n;
	/* the RD of the last one */
	char last[RD_ADDRSTRLEN];
};

static bool wanted(const struct found *what, const struct prefix_evpn *p, const char *rd)
{
	struct ipaddr originator = {};
	size_t len = strlen(what->rd);
	bool of_address = len && what->rd[len - 1] == ':';

	if (p->prefix.route_type != what->type)
		return false;
	if (len && (of_address ? strncmp(rd, what->rd, len) : strcmp(rd, what->rd)))
		return false;
	if (what->type == BGP_EVPN_AD_ROUTE)
		return p->prefix.ead_addr.eth_tag == BGP_EVPN_AD_ES_ETH_TAG;
	if (what->type == BGP_EVPN_ES_ROUTE && what->of)
		return !memcmp(&p->prefix.es_addr.esi, what->of, sizeof(esi_t));
	if (what->type != BGP_EVPN_IMET_ROUTE || !what->originator)
		return true;
	str2ipaddr(what->originator, &originator);
	return !ipaddr_cmp(&p->prefix.imet_addr.ip, &originator);
}

/* The routes that what asks for in the EVPN table of bgp. */
static struct found find(struct bgp *bgp, struct found what)
{
	struct bgp_rd_iter it;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct bgp_table *table;
	char text[RD_ADDRSTRLEN];

	for (table = bgp_rd_first(&it, bgp->rib[AFI_L2VPN][SAFI_EVPN]); table;
	     table = bgp_rd_next(&it)) {
		snprintfrr(text, sizeof(text), "%pRDP", &table->rd);
		for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
				if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
					break;
			if (!pi ||
			    !wanted(&what, (const struct prefix_evpn *)bgp_dest_get_prefix(dest),
				    text))
				continue;
			what.n++;
			strlcpy(what.last, text, sizeof(what.last));
		}
	}
	return what;
}

/* Those of a kind, under rd (struct found). */
static struct found routes(struct bgp *bgp, uint8_t type, const char *rd, const char *originator)
{
	return find(bgp, (struct found){ .type = type, .rd = rd, .originator = originator });
}

/* How many of all kinds. */
static unsigned int any(struct bgp *bgp, const char *rd)
{
	return routes(bgp, BGP_EVPN_AD_ROUTE, rd, NULL).n +
	       routes(bgp, BGP_EVPN_IMET_ROUTE, rd, NULL).n +
	       routes(bgp, BGP_EVPN_ES_ROUTE, rd, NULL).n;
}

/* The segment has its ES route and one EAD per ES route, both under one RD but not under rd. */
static bool segment_beside(struct bgp *bgp, const char *rd)
{
	struct found es = routes(bgp, BGP_EVPN_ES_ROUTE, "", NULL);
	struct found ead = routes(bgp, BGP_EVPN_AD_ROUTE, "", NULL);

	return es.n == 1 && ead.n == 1 && !strcmp(es.last, ead.last) && strcmp(es.last, rd);
}

static bool bd200_under(struct bgp *bgp, const char *rd)
{
	return routes(bgp, BGP_EVPN_IMET_ROUTE, rd, NULL).n == 1;
}

/* The empty configuration and no segment, then tree, zebra's adds of the bridge domains in. */
static struct bgp *fresh(const struct tree *tree, const char *vtep)
{
	struct bgp *bgp;

	given("the empty configuration", model_committed(NULL) && !instance("ul"));
	given("no segment is left", !test_evpn_segment(&esi));
	commit(tree);
	bgp = instance("ul");
	given("fabric's instance runs EVPN", bgp && model_evpn_instance() == bgp);
	bd_add(bgp, 100, vtep);
	bd_add(bgp, 200, vtep);
	return bgp;
}

static void number_cases(void)
{
	struct tree tree = { .underlay = "fabric", .router_id = "10.0.0.1", .rd = "" };
	char rd[RD_ADDRSTRLEN], leaf[64], configured[128];
	unsigned int number;
	struct bgp *bgp;

	bgp = fresh(&tree, VTEP);
	segment_add(bgp);
	segment_evis_add(bgp);
	given("the segment and bd200 have their routes",
	      segment_beside(bgp, "") && bd200_under(bgp, "10.0.0.1:200"));
	strlcpy(rd, routes(bgp, BGP_EVPN_ES_ROUTE, "", NULL).last, sizeof(rd));
	given("the segment's RD is of the router ID",
	      sscanf(rd, "10.0.0.1:%u", &number) == 1 && number != 100 && number != 200);
	snprintfrr(leaf, sizeof(leaf), ",\"rd\":{\"auto-index\":%u}", number);
	snprintfrr(configured, sizeof(configured),
		   ",\"rd\":{\"ipv4\":{\"administrator\":\"10.0.0.1\",\"assigned-number\":%u}}",
		   number);

	tree.rd = leaf;
	commit(&tree);
	check("bd200 is given the segment's number: bd200 has its route under it",
	      bd200_under(bgp, rd));
	check("the segment then has its routes under another RD", segment_beside(bgp, rd));
	segment_del(bgp);

	tree.rd = "";
	bgp = fresh(&tree, VTEP);
	segment_add(bgp);
	segment_evis_add(bgp);
	tree.rd = configured;
	commit(&tree);
	check("bd200 is given the segment's RD: bd200 has its route under it",
	      bd200_under(bgp, rd));
	check("the segment then has its routes under another RD than bd200's",
	      segment_beside(bgp, rd));
	segment_del(bgp);

	tree.rd = leaf;
	bgp = fresh(&tree, VTEP);
	segment_add(bgp);
	segment_evis_add(bgp);
	check("the segment comes after bd200: bd200 has the number, the segment another",
	      bd200_under(bgp, rd) && segment_beside(bgp, rd));
	segment_del(bgp);
}

/* The number where the fragment at place of a segment begins, the first is at 0. */
static unsigned int place_start_of(const esi_t *of, unsigned int place)
{
	return 1 + jhash(of->val, sizeof(of->val), place) % 65535;
}

static unsigned int start_of(const esi_t *of)
{
	return place_start_of(of, 0);
}

/* The segment has one ES route, under the RD of number. */
static bool es_under(struct bgp *bgp, const esi_t *of, unsigned int number)
{
	struct found es = find(bgp,
			       (struct found){ .type = BGP_EVPN_ES_ROUTE, .rd = "", .of = of });
	char rd[RD_ADDRSTRLEN];

	snprintfrr(rd, sizeof(rd), "10.0.0.1:%u", number);
	return es.n == 1 && !strcmp(es.last, rd);
}

static void two_segments_add(struct bgp *bgp, esi_t *first, esi_t *second)
{
	struct ipaddr addr = {};

	str2ipaddr(VTEP, &addr);
	bgp_evpn_local_es_add(bgp, first, addr, true, 32767, false, false, 0);
	bgp_model_evpn_rd_pass_due();
	bgp_evpn_local_es_add(bgp, second, addr, true, 32767, false, false, 0);
	bgp_model_evpn_rd_pass_due();
}

static void start_cases(void)
{
	struct tree tree = { .underlay = "fabric", .router_id = "10.0.0.1", .rd = "" };
	unsigned int start = start_of(&esi), i;
	esi_t next = esi;
	char leaf[64], rd[RD_ADDRSTRLEN];
	struct bgp *bgp;

	/* a segment that begins right behind the first one */
	for (i = 1; i < 1U << 24 && start_of(&next) != start + 1; i++) {
		next.val[7] = i >> 16;
		next.val[8] = i >> 8;
		next.val[9] = i;
	}
	given("two segments begin side by side",
	      start_of(&next) == start + 1 && start > 200 && start < 65534);
	entry_of(&next);

	bgp = fresh(&tree, VTEP);
	segment_add(bgp);
	check("a segment alone has the number its ESI gives", es_under(bgp, &esi, start));
	segment_del(bgp);

	tree.limit = 1;
	bgp = fresh(&tree, VTEP);
	segment_add(bgp);
	segment_evis_add(bgp);
	snprintfrr(rd, sizeof(rd), "10.0.0.1:%u", place_start_of(&esi, 1));
	check("EVI limit 1: the second part of a segment has the number its place gives",
	      es_under(bgp, &esi, start) && routes(bgp, BGP_EVPN_AD_ROUTE, rd, NULL).n == 1);
	segment_del(bgp);
	tree.limit = 0;

	snprintfrr(leaf, sizeof(leaf), ",\"rd\":{\"auto-index\":%u}", start);
	tree.rd = leaf;
	bgp = fresh(&tree, VTEP);
	two_segments_add(bgp, &next, &esi);
	check("the owner of the next number comes first: it has it, the other the one behind",
	      es_under(bgp, &next, start + 1) && es_under(bgp, &esi, start + 2));
	bgp_evpn_local_es_del(bgp, &next);
	segment_del(bgp);

	bgp = fresh(&tree, VTEP);
	two_segments_add(bgp, &esi, &next);
	check("the owner of the next number comes last: the other gives way to it",
	      es_under(bgp, &next, start + 1) && es_under(bgp, &esi, start + 2));
	bgp_evpn_local_es_del(bgp, &next);
	segment_del(bgp);
}

static void router_id_cases(void)
{
	const struct prefix_rd none = {};
	struct prefix_rd prd;
	struct tree tree = { .underlay = "fabric", .rd = "" };
	struct bgp *bgp;

	bgp = fresh(&tree, VTEP);
	segment_add(bgp);
	segment_evis_add(bgp);
	given("no router ID is known", bgp->router_id.s_addr == INADDR_ANY);
	check("no router ID is known: no bridge domain has a route under 0.0.0.0",
	      routes(bgp, BGP_EVPN_IMET_ROUTE, "0.0.0.0:", NULL).n == 0);
	check("no router ID is known: no RD is derived from a number",
	      !form_auto_rd(bgp->router_id, 200, &prd) &&
		      !memcmp(prd.val, none.val, sizeof(none.val)));
	check("no router ID is known: the segment has no route",
	      routes(bgp, BGP_EVPN_ES_ROUTE, "", NULL).n == 0 &&
		      routes(bgp, BGP_EVPN_AD_ROUTE, "", NULL).n == 0);
	tree.router_id = "10.0.0.1";
	commit(&tree);
	check("the first router ID: every route is there under it and none under 0.0.0.0",
	      bd200_under(bgp, "10.0.0.1:200") && segment_beside(bgp, "") &&
		      any(bgp, "0.0.0.0:") == 0);
	tree.router_id = "10.0.0.7";
	commit(&tree);
	check("another router ID: every route is there under it and none under the old one",
	      bd200_under(bgp, "10.0.0.7:200") && segment_beside(bgp, "") &&
		      any(bgp, "10.0.0.1:") == 0);
	tree.router_id = "10.0.0.1";
	tree.limit = 1;
	commit(&tree);
	check("another router ID and EVI limit 1: the segment has two EAD per ES routes under it",
	      routes(bgp, BGP_EVPN_AD_ROUTE, "10.0.0.1:", NULL).n == 2);
	check("another router ID and EVI limit 1: nothing is left under the old one",
	      any(bgp, "10.0.0.7:") == 0);
	segment_del(bgp);
}

static void endpoint_cases(void)
{
	struct tree tree = { .underlay = "fabric",
			     .router_id = "10.0.0.1",
			     .rd = ",\"rd\":{\"as2\":{"
				   "\"administrator\":65000,\"assigned-number\":200}}" };
	struct bgp *bgp;

	bgp = fresh(&tree, NO_VTEP);
	check("no tunnel address: the endpoint of both bridge domains is the router ID",
	      routes(bgp, BGP_EVPN_IMET_ROUTE, "", "10.0.0.1").n == 2);
	tree.router_id = "10.0.0.7";
	commit(&tree);
	check("another router ID: it is the endpoint under the automatic RD",
	      routes(bgp, BGP_EVPN_IMET_ROUTE, "10.0.0.7:100", "10.0.0.7").n == 1);
	check("another router ID: it is the endpoint under the configured RD",
	      routes(bgp, BGP_EVPN_IMET_ROUTE, "65000:200", "10.0.0.7").n == 1);
	check("no route names the old router ID",
	      routes(bgp, BGP_EVPN_IMET_ROUTE, "", "10.0.0.1").n == 0);

	tree.router_id = NULL;
	bgp = fresh(&tree, NO_VTEP);
	check("no tunnel address and no router ID: no route of the automatic RD",
	      routes(bgp, BGP_EVPN_IMET_ROUTE, "0.0.0.0:", NULL).n == 0);
	check("no tunnel address and no router ID: the configured RD has its route, endpoint 0.0.0.0",
	      routes(bgp, BGP_EVPN_IMET_ROUTE, "65000:200", "0.0.0.0").n == 1);
	tree.router_id = "10.0.0.1";
	commit(&tree);
	check("the first router ID is the endpoint of both bridge domains",
	      routes(bgp, BGP_EVPN_IMET_ROUTE, "", "10.0.0.1").n == 2);
}

static void instance_cases(void)
{
	struct tree tree = { .underlay = "fabric", .router_id = "10.0.0.1", .rd = "" };
	struct bgp *bgp, *other;

	bgp = fresh(&tree, VTEP);
	other = instance("ul2");
	segment_add(bgp);
	segment_evis_add(bgp);
	given("the segment has its routes in fabric's instance", segment_beside(bgp, ""));
	tree.underlay = "other";
	commit(&tree);
	given("EVPN moved to other's instance", other && model_evpn_instance() == other);
	check("the domain moved: nothing of the segment is left in the old instance",
	      any(bgp, "") == 0);
	/* zebra sent this one before it heard of the move */
	segment_add(bgp);
	check("the old instance is named for the segment: the new one has no route of it",
	      any(other, "") == 0);
	segment_add(other);
	check("the new instance is named for the segment: it has the ES route",
	      routes(other, BGP_EVPN_ES_ROUTE, "10.0.0.9:", NULL).n == 1);
	segment_del(other);
	given("the segment ended", !test_evpn_segment(&esi));

	tree.underlay = "fabric";
	bgp = fresh(&tree, VTEP);
	other = instance("ul2");
	tree.underlay = "other";
	commit(&tree);
	bd_add(other, 100, VTEP);
	bd_add(other, 200, VTEP);
	segment_add(other);
	segment_evis_add(other);
	check("a segment made after the move has its routes in the new instance",
	      segment_beside(other, ""));
	segment_del(bgp);
	check("a message of its end names the old instance: the segment stays in the new one",
	      segment_beside(other, ""));
	segment_del(other);
	check("the segment ends: no route is left",
	      routes(other, BGP_EVPN_ES_ROUTE, "", NULL).n == 0 &&
		      routes(other, BGP_EVPN_AD_ROUTE, "", NULL).n == 0);
}

/*
 * The domain moves without zebra's delete of the segment, as over a restart
 * of zebra, then the instance it left ends. The segment is the new one's.
 */
static void ended_instance_case(void)
{
	struct tree tree = { .underlay = "fabric", .router_id = "10.0.0.1", .rd = "" };
	struct bgp *bgp, *other;

	bgp = fresh(&tree, VTEP);
	other = instance("ul2");
	segment_add(bgp);
	tree.underlay = "other";
	commit(&tree);
	segment_add(other);
	tree.without_fabric = true;
	commit(&tree);
	given("the old instance ended", !instance("ul") && instance("ul2") == other);
	check("the old instance ended: the segment has its ES route in the new one",
	      routes(other, BGP_EVPN_ES_ROUTE, "10.0.0.9:", NULL).n == 1);
	segment_del(other);
	check("the segment ends after the old instance: no route of it is left",
	      routes(other, BGP_EVPN_ES_ROUTE, "", NULL).n == 0);
}

#define MANY 300

/* zebra's messages in the loop of bgpd: one is read a turn, as zclient_read() does */
struct telling {
	struct bgp *bgp;
	unsigned int told;
	int fd;
	struct event *t_read;
};

static esi_t esi_of(unsigned int nth)
{
	esi_t one = esi;

	one.val[8] = nth >> 8;
	one.val[9] = nth;
	return one;
}

static void tell(struct bgp *bgp, unsigned int nth)
{
	struct ipaddr addr = {};
	esi_t one = esi_of(nth);

	str2ipaddr(VTEP, &addr);
	bgp_evpn_local_es_add(bgp, &one, addr, true, 32767, false, false, 0);
}

static void tell_next(struct event *event)
{
	struct telling *telling = EVENT_ARG(event);

	tell(telling->bgp, telling->told++);
	if (telling->told < MANY)
		event_add_read(bm->master, tell_next, telling, telling->fd, &telling->t_read);
}

static void time_over(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* How many of the segments told have their ES route. */
static unsigned int announced(struct bgp *bgp)
{
	unsigned int n = 0;
	esi_t one;

	for (unsigned int i = 0; i < MANY; i++) {
		one = esi_of(i);
		n += find(bgp, (struct found){ .type = BGP_EVPN_ES_ROUTE, .rd = "", .of = &one }).n;
	}
	return n;
}

static void many_end(struct bgp *bgp)
{
	esi_t one;

	for (unsigned int i = 0; i < MANY; i++) {
		one = esi_of(i);
		bgp_evpn_local_es_del(bgp, &one);
	}
	bgp_model_evpn_rd_pass_due();
}

static void many_segments_case(void)
{
	struct tree tree = { .underlay = "fabric", .router_id = "10.0.0.1", .rd = "" };
	struct telling telling = {};
	struct event event, *t_end = NULL;
	struct timeval start;
	bool over = false;
	int64_t passed_ms;
	int fds[2];

	for (unsigned int i = 0; i < MANY; i++) {
		const esi_t one = esi_of(i);

		entry_of(&one);
	}
	telling.bgp = fresh(&tree, VTEP);
	given("a pipe with a byte to read", pipe(fds) == 0 && write(fds[1], "", 1) == 1);
	telling.fd = fds[0];
	event_add_read(bm->master, tell_next, &telling, telling.fd, &telling.t_read);
	passes = 0;
	monotime(&start);
	while (telling.told < MANY && event_fetch(bm->master, &event))
		event_call(&event);
	passed_ms = monotime_since(&start, NULL) / 1000;
	/* and the numbers of the last ones */
	event_add_timer_msec(bm->master, time_over, &over, 1000, &t_end);
	while (!over && event_fetch(bm->master, &event))
		event_call(&event);
	check("many segments in the loop of bgpd: each has its ES route",
	      announced(telling.bgp) == MANY);
	check("many segments in the loop of bgpd: their numbers do not come one by one",
	      passes && passes <= 2 + passed_ms / 50 && passes < MANY / 2);
	many_end(telling.bgp);
	close(fds[0]);
	close(fds[1]);

	telling.bgp = fresh(&tree, VTEP);
	for (unsigned int i = 0; i < MANY; i++)
		tell(telling.bgp, i);
	bgp_evpn_zebra_replay_done(telling.bgp, true);
	bgp_evpn_zebra_replay_synced(telling.bgp, telling.bgp->evpn_attachment->zebra_sync_id);
	check("zebra's replay is at its end: each segment has its ES route",
	      announced(telling.bgp) == MANY);
	many_end(telling.bgp);
}

int main(int argc, char **argv)
{
	model_process_startup();
	vrf_get(RED_ID, "RED");
	vrf_get(UL_ID, "ul");
	vrf_get(UL2_ID, "ul2");
	str_to_esi("03:44:38:39:ff:ff:01:00:00:01", &esi);
	entry_of(&esi);

	number_cases();
	start_cases();
	router_id_cases();
	endpoint_cases();
	instance_cases();
	ended_instance_case();
	many_segments_case();

	given("the empty configuration", model_committed(NULL));
	darr_free(entries);
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
