// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The binding of a model IP-VRF to zebra through zebra's L3VNI messages:
 * vrf default 65001 and the tenant RED with its own instance and an
 * IP-VRF of L3VNI 4000, made by commits of a model bgpd
 * (test_bgp_model_process.h). The connection to zebra is a flag and the
 * requests of replays are recorded (test_bgp_model_evpn_zebra.h); the log
 * is kept line by line. Each case starts from an empty configuration.
 *
 * No VRF hook of bgpd runs here: RED has VRF id 10 before the first
 * commit, which links its instance, and the cases rename, delete and link
 * VRFs themselves. No message of zebra leads to a VRF id that moved: the
 * add that shows one ends bgpd (zclient_options_vrf_state). The cases build
 * those states by hand to pin which instance an L3VNI goes to and from:
 * lib renames RED's object to GREEN, which keeps pointing at RED's
 * instance, and makes another object for RED. The reference that object
 * holds of the instance is given back by hand when it goes.
 *
 * The cases:
 * - add, delete and add with other MACs, a VRF away and back, an L3VNI not
 *   declared, the DONE of the IP-VRF's replay;
 * - zebra connected again: with its add, without it, with a delete first;
 * - VRF ids that moved: adds, deletes, the echo, a new L3VNI and a VRF away
 *   act on the instance the IP-VRF is published in, whatever VRF its id
 *   names, and no add goes where the id leads to no instance;
 * - an L3VNI added where the instance may still hold the one declared before:
 *   RED imports by the new one's route target alone, and no route target
 *   leads to RED's instance after its end;
 * - the instance made again, the IP-VRF ended in every published state;
 * - a subnet whose bridge domain a commit ends before zebra says so, with the
 *   L3VNI replaced by the same commit and without;
 * - the subnet of a bridge domain that zebra has not added, and one whose VRF
 *   is deleted and made again;
 * - the domain gets another name, the L3VNI and the tenant stay;
 * - the instance lookups of a connect, a DONE and an echo do not grow with
 *   the number of IP-VRFs;
 * - RED's entry without an L3VNI: with a written import route target it
 *   imports what carries it, from the commit on, while its VRF is there and
 *   EVPN runs, and asks zebra for nothing. With no route target it imports
 *   nothing.
 */

#include <zebra.h>

#include "command.h"
#include "json.h"
#include "linklist.h"
#include "printfrr.h"
#include "vrf.h"
#include "vty.h"
#include "workqueue.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_gateway_owner.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_model_evpn_l3vni.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define RED_ID	    10
#define BLUE_ID	    11
#define RED_ID_NEXT 12
#define GREEN_ID    13

/* the SVI of RED's L3VNI */
#define L3VNI_SVI 1000

static struct bgp *base;
static int failed;

/* the tree of the next commit: RED's L3VNI (0: no IP-VRF), BLUE and GREEN beside RED */
static vni_t red_l3vni;
static bool three;
/* and the bridge domains of RED, bd200 (VNI 200) and bd300 (VNI 300) */
static bool bd200, bd300;
/* the name of the EVPN domain */
static const char *domain = "dc";
/* RED announces a default route of its own */
static bool red_default;
/* RED's entry in the domain without an L3VNI too, its written import route target 65001:4000 */
static bool red_entry;
static bool red_rt;
static bool evpn_off;
/* gateway-ip-resolution mode of the domain and of RED, NULL: unset */
static const char *domain_mode, *red_mode;

/* the connection to zebra, and the requests of replays sent over it */
static bool connected = true;
struct request {
	/* 0 for the full one, else the kind of the instance */
	uint8_t kind;
	uint32_t id;
};
#define ASKED_ALL 0
static struct request requests[64];
static unsigned int nrequests;

/* the lookups of an instance by the default role or by a VRF's name */
static unsigned int lookups;

/* the lines logged since log_reset() */
static struct zlog_target capture;
static char lines[512][200];
static unsigned int nlines;

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return connected;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
	assert(nrequests < array_size(requests));
	requests[nrequests++] = (struct request){
		.kind = scope == ZAPI_EVPN_REPLAY_ALL ? ASKED_ALL : name->kind,
		.id = id,
	};
}

/* every next hop is reachable, none is tracked */
bool __wrap_bgp_nht_peer_ask(struct peer *asking)
{
	return true;
}

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	return (struct bgp_path_nht_result){ .says = true, .valid = true };
}

struct bgp *__wrap_bgp_lookup_vrf_instance(const char *name, bool filter_auto)
{
	lookups++;
	return __real_bgp_lookup_vrf_instance(name, filter_auto);
}

struct bgp *__wrap_bgp_get_default(void)
{
	lookups++;
	return __real_bgp_get_default();
}

static void capture_log(struct zlog_target *zt, struct zlog_msg *msgs[], size_t nmsgs)
{
	const char *text;
	size_t len;

	for (size_t i = 0; i < nmsgs; i++) {
		text = zlog_msg_text(msgs[i], &len);
		assert(nlines < array_size(lines));
		snprintfrr(lines[nlines++], sizeof(lines[0]), "%.*s", (int)len, text);
	}
}

static void log_reset(void)
{
	nlines = 0;
}

/* The lines logged since log_reset() that hold text. */
static unsigned int logged(const char *text)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < nlines; i++)
		if (strstr(lines[i], text))
			n++;
	return n;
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

static void debug_command(const char *line)
{
	struct vty *vty = vty_new();
	int ret;

	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	ret = cmd_execute(vty, line, NULL, 0);
	vty_close(vty);
	given(line, ret == CMD_SUCCESS);
}

/*
 * The vrf entry of a tenant with its instance and, with an l3vni or entry,
 * its entry in the domain. rt: the entry imports 65001:4000.
 */
static void tenant_text(char *text, size_t size, const char *name, vni_t l3vni, bool entry, bool rt)
{
	char vni[32], mode[96], ipvrf[512] = "", list[384] = "";
	const char *settings[3];
	unsigned int n = 0;

	snprintfrr(mode, sizeof(mode),
		   "\"ip-prefix-routes\":{\"gateway-ip-resolution\":{\"mode\":\"%s\"}}",
		   red_mode ? red_mode : "");
	snprintfrr(vni, sizeof(vni), "\"l3vni\":%u", l3vni);
	if (l3vni)
		settings[n++] = vni;
	if (red_default && !strcmp(name, "RED"))
		settings[n++] =
			"\"ip-prefix-routes\":{\"ipv4\":{\"originate-default-route\":\"enable\"}}";
	else if (red_mode && !strcmp(name, "RED"))
		settings[n++] = mode;
	if (rt)
		settings[n++] =
			"\"route-target\":{\"import\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":4000}]}}";

	for (unsigned int i = 0; i < n; i++) {
		if (i)
			strlcat(list, ",", sizeof(list));
		strlcat(list, settings[i], sizeof(list));
	}
	if (l3vni || entry)
		snprintfrr(ipvrf, sizeof(ipvrf),
			   ",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"%s\",\"evpn\":{"
			   "%s}}]}",
			   domain, list);
	/* every line but the last ends with an opening brace */
	snprintfrr(text, size,
		   ",{"
		   "\"name\":\"%s\",\"linux-vrf\":\"%s\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001}%s}",
		   name, name, ipvrf);
}

/* The bridge domains of RED, bd200 and bd300 as far as the tree has them. */
static void vpls_text(char *text, size_t size)
{
	static const char entry[] = "%s{"
				    "\"name\":\"bd%u\",\"vrf\":\"RED\",\"domain\":[{"
				    "\"name\":\"%s\",\"evpn\":{"
				    "\"vni\":%u}}]}";
	int len = 0;

	text[0] = '\0';
	if (bd200)
		len = snprintfrr(text, size, entry, "", 200, domain, 200);
	if (bd300)
		snprintfrr(text + len, size - len, entry, bd200 ? "," : "", 300, domain, 300);
}

/* Commit the tree; false where the rules refuse it, nothing is applied then. */
static bool committed(void)
{
	char red_text[768], blue_text[768] = "", green_text[768] = "", bds_text[512];
	char text[3328], mode[96] = "";

	tenant_text(red_text, sizeof(red_text), "RED", red_l3vni, red_entry, red_rt);
	if (three) {
		tenant_text(blue_text, sizeof(blue_text), "BLUE", 5000, false, false);
		tenant_text(green_text, sizeof(green_text), "GREEN", 6000, false, false);
	}
	vpls_text(bds_text, sizeof(bds_text));
	if (domain_mode)
		snprintfrr(mode, sizeof(mode),
			   ",\"evpn\":{\"gateway-ip-resolution\":{\"mode\":\"%s\"}}", domain_mode);
	snprintfrr(text, sizeof(text),
		   "{\"frr-services:services\":{"
		   "\"domain\":[{"
		   "\"name\":\"%s\",\"underlay-vrf\":\"default\",\"transport\":{"
		   "\"vxlan\":{%s}}%s}],\"vpls\":[%s]},\"frr-vrf:vrf\":[{"
		   "\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001,\"router-id\":\"10.0.0.1\"}}%s%s%s]}",
		   domain, evpn_off ? "\"admin-state\":\"disable\"" : "", mode, bds_text, red_text,
		   blue_text, green_text);
	if (model_committed(text))
		return true;
	printf("refused: %s\n", model_refusal());
	return false;
}

static void commit(void)
{
	if (!committed())
		exit(2);
}

/* The instance of the VRF name, one flagged automatic too. */
static struct bgp *instance(const char *vrf)
{
	return bgp_lookup_by_name_filter(vrf, false);
}

static struct bgp *red(void)
{
	return instance("RED");
}

static bool holds(const char *vrf, vni_t l3vni)
{
	struct bgp *bgp = instance(vrf);

	return bgp && bgp->l3vni == l3vni;
}

static bool marked(const struct bgp *bgp)
{
	return CHECK_FLAG(bgp->vrf_flags, BGP_VRF_ZEBRA_RESYNC);
}

/* RED's IP-VRF: whether the tree declares it, whether its replay is pending. */
static bool shown(const char *key, bool *value)
{
	json_object *json = json_object_new_object();
	json_object *member;
	bool found;

	bgp_model_evpn_vrf_json(red(), json);
	found = json_object_object_get_ex(json, key, &member);
	if (found && value)
		*value = json_object_get_boolean(member);
	json_object_free(json);
	return found;
}

static bool pending(void)
{
	bool out = false;

	return shown("replayPending", &out) && out;
}

/* The requests recorded of kind. */
static unsigned int asked(uint8_t kind)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < nrequests; i++)
		if (requests[i].kind == kind)
			n++;
	return n;
}

static uint32_t last_id(uint8_t kind)
{
	for (unsigned int i = nrequests; i > 0; i--)
		if (requests[i - 1].kind == kind)
			return requests[i - 1].id;
	return 0;
}

/* The name of zebra's instance of l3vni, which the vrf entry of the id's VRF has. */
static struct zapi_evpn_name name_of(vni_t l3vni, vrf_id_t vrf_id)
{
	struct zapi_evpn_name name;

	zapi_evpn_name_l3(&name, domain,
			  vrf_id == BLUE_ID    ? "BLUE"
			  : vrf_id == GREEN_ID ? "GREEN"
					       : "RED",
			  l3vni);
	return name;
}

/* The name of zebra's instance of the bridge domain vni of RED. */
static struct zapi_evpn_name name_of_bd(vni_t vni)
{
	struct zapi_evpn_name name;
	char vpls[16];

	snprintfrr(vpls, sizeof(vpls), "bd%u", vni);
	zapi_evpn_name_l2(&name, domain, vpls, "RED", vni);
	return name;
}

/* zebra's DONE of the request id for RED's IP-VRF with l3vni. */
static void request_done(vni_t l3vni, uint32_t id)
{
	struct zapi_evpn_name name = name_of(l3vni, RED_ID);

	bgp_model_evpn_replay_done(&name, true, id);
}

/* zebra's add of l3vni with its MACs ending in mac, and its delete. */
static int add_on(vni_t l3vni, vrf_id_t vrf_id, uint8_t mac, ifindex_t svi)
{
	struct zapi_evpn_name name = name_of(l3vni, vrf_id);
	struct ethaddr svi_rmac = { .octet = { 0x02, 0, 0, 0, 1, mac } };
	struct ethaddr vrr_rmac = { .octet = { 0x02, 0, 0, 0, 2, mac } };
	struct ipaddr originator;

	str2ipaddr("10.0.0.1", &originator);
	return bgp_model_evpn_l3vni_add(&name, vrf_id,
					&(const struct zapi_evpn_l3_said){ .source = originator,
									   .own = svi_rmac,
									   .has_shared = true,
									   .shared = vrr_rmac });
}

static int add_macs(vni_t l3vni, vrf_id_t vrf_id, uint8_t mac)
{
	return add_on(l3vni, vrf_id, mac, L3VNI_SVI);
}

static int add(vni_t l3vni, vrf_id_t vrf_id)
{
	return add_macs(l3vni, vrf_id, 1);
}

static int del(vni_t l3vni, vrf_id_t vrf_id)
{
	struct zapi_evpn_name name = name_of(l3vni, vrf_id);

	return bgp_model_evpn_l3vni_del(&name, vrf_id);
}

static bool red_macs(uint8_t mac)
{
	const struct bgp *bgp = red();

	const struct zapi_evpn_l3_said *said = &bgp->evpn_info->said;

	return bgp_evpn_vrf_rmac(bgp).octet[4] == 2 && bgp_evpn_vrf_rmac(bgp).octet[5] == mac &&
	       said->own.octet[4] == 1 && said->own.octet[5] == mac;
}

/* bgpd connected to zebra again, in bgp_zebra_connected()'s order. */
static void reconnect(void)
{
	struct listnode *node;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		if (IS_BGP_INST_KNOWN_TO_ZEBRA(bgp))
			bgp_evpn_zebra_connected(bgp);
	bgp_model_evpn_zebra_connected();
}

/* The DONE of the last full request, complete: bgpd takes it and sends a SYNC. */
static void done(void)
{
	bool taken = bgp_model_evpn_replay_all_done(base->vrf_id, 1, true, last_id(ASKED_ALL));

	given("the DONE of the full replay taken", taken);
	bgp_evpn_zebra_replay_done(base, true);
}

/* The echo of the SYNC that done() sent. */
static void echo(void)
{
	bgp_evpn_zebra_replay_synced(base, base->evpn_attachment->zebra_sync_id);
}

/* lib deletes the VRF name; a hold it has on an instance is given back. */
static void vrf_gone(const char *name)
{
	struct vrf *vrf = vrf_lookup_by_name(name);
	struct bgp *bgp;

	if (!vrf)
		return;
	bgp = vrf->info;
	vrf_delete(vrf);
	if (bgp)
		bgp_unlock(bgp);
}

/* RED's VRF object becomes GREEN and leads to RED's instance on. */
static void red_renamed(void)
{
	vrf_enable(vrf_get(RED_ID, "GREEN"));
	given("RED's VRF id leads to its instance under another name",
	      !vrf_lookup_by_name("RED") && bgp_lookup_by_vrf_id(RED_ID) == red() &&
		      red()->vrf_id == RED_ID);
}

/* RED's VRF object becomes GREEN, another one is RED under the next id. */
static void red_moved(void)
{
	red_renamed();
	vrf_enable(vrf_get(RED_ID_NEXT, "RED"));
	given("RED's new VRF id leads to no instance",
	      vrf_lookup_by_id(RED_ID_NEXT) && !bgp_lookup_by_vrf_id(RED_ID_NEXT));
}

/* RED's VRF object becomes GREEN and goes: no VRF has the instance's id. */
static void red_lost(void)
{
	red_renamed();
	vrf_gone("GREEN");
	given("no VRF has the VRF id of RED's instance",
	      !vrf_lookup_by_id(RED_ID) && red()->vrf_id == RED_ID);
}

/* The same, then RED made again under the instance's id, not linked to it. */
static void red_unlinked(void)
{
	red_lost();
	vrf_enable(vrf_get(RED_ID, "RED"));
	given("RED's VRF has the instance's id and leads to no instance",
	      vrf_lookup_by_id(RED_ID) && !bgp_lookup_by_vrf_id(RED_ID) && red()->vrf_id == RED_ID);
}

/* RED's VRF goes away, in bgp_vrf_disable()'s order. */
static void away(void)
{
	struct vrf *vrf = vrf_lookup_by_name("RED");
	struct bgp *bgp = red();

	bgp_model_evpn_vrf_away(bgp);
	bgp_evpn_instance_down(bgp);
	bgp_vrf_unlink(bgp, vrf);
}

/* RED's VRF is back under id, as bgp_vrf_enable() links it. */
static void red_link(vrf_id_t id)
{
	bgp_vrf_link(red(), vrf_lookup_by_id(id));
	given("RED's VRF linked", bgp_lookup_by_vrf_id(id) == red() && red()->vrf_id == id);
}

/* Everything of the case before gone, then the first commit: its full request is out. */
static void fresh(void)
{
	three = false;
	bd200 = bd300 = false;
	red_entry = false;
	red_rt = false;
	evpn_off = false;
	domain_mode = red_mode = NULL;
	red_l3vni = 4000;
	given("the empty configuration", model_committed(NULL) && !red());
	vrf_gone("RED");
	vrf_gone("BLUE");
	vrf_gone("GREEN");
	vrf_enable(vrf_get(RED_ID, "RED"));
	nrequests = 0;
	commit();
	base = bgp_get_default();
	given("RED's VRF id leads to its instance",
	      red() && bgp_lookup_by_vrf_id(RED_ID) == red() && red()->vrf_id == RED_ID);
}

/* RED published, no request out, nothing logged. */
static void live(void)
{
	fresh();
	add(4000, RED_ID);
	done();
	echo();
	given("RED holds its L3VNI", holds("RED", 4000) && !marked(red()));
	nrequests = 0;
	log_reset();
}

static void commit_l3vni(vni_t l3vni)
{
	red_l3vni = l3vni;
	commit();
}

/* Messages of one connection, VRF ids unmoved. */
static void message_cases(void)
{
	int ret;
	bool ok;

	fresh();
	check("the first commit asks one full replay, RED holds no L3VNI",
	      asked(ASKED_ALL) == 1 && nrequests == 1 && holds("RED", 0));
	add(4000, RED_ID);
	check("zebra's add of the L3VNI publishes it", holds("RED", 4000) && red_macs(1));
	add_macs(4000, RED_ID, 2);
	check("an add with another VRR MAC and SVI MAC moves both",
	      holds("RED", 4000) && red_macs(2));

	live();
	ret = del(4000, RED_ID);
	check("zebra's delete takes the L3VNI from RED", ret == 0 && holds("RED", 0));
	commit();
	check("a commit after the delete asks the IP-VRF's replay",
	      asked(ZAPI_EVPN_L3) == 1 && nrequests == 1 && holds("RED", 0));
	request_done(4000, last_id(ZAPI_EVPN_L3) + 1);
	ok = pending();
	request_done(4000, last_id(ZAPI_EVPN_L3));
	check("only the DONE of its own request ends the IP-VRF's pending replay",
	      ok && !pending());

	live();
	away();
	check("RED's VRF away takes the L3VNI", holds("RED", 0));
	red_link(RED_ID);
	bgp_model_evpn_vrf_back(red());
	check("RED's VRF back asks the IP-VRF's replay",
	      asked(ZAPI_EVPN_L3) == 1 && nrequests == 1);

	live();
	ret = add(4001, RED_ID);
	check("an add of an L3VNI not declared is dropped and logged",
	      ret == 0 && holds("RED", 4000) && nrequests == 0 &&
		      logged("Rx L3VNI ADD of vrf RED L3VNI 4001 (domain dc) dropped") == 1);
	log_reset();
	ret = del(4001, RED_ID);
	check("a delete of an L3VNI not declared changes nothing and is logged",
	      ret == 0 && holds("RED", 4000) && nrequests == 0 &&
		      logged("Rx L3VNI DEL of vrf RED L3VNI 4001 (domain dc) dropped") == 1);
}

/* zebra connected again, VRF ids unmoved. */
static void connect_cases(void)
{
	live();
	reconnect();
	check("zebra connected again marks both instances and asks one full replay, RED keeps the L3VNI",
	      marked(base) && marked(red()) && asked(ASKED_ALL) == 1 && nrequests == 1 &&
		      holds("RED", 4000));
	add(4000, RED_ID);
	given("the add before the echo", !marked(red()));
	done();
	echo();
	check("zebra's add takes RED's mark, the echo leaves the L3VNI",
	      holds("RED", 4000) && !marked(red()));

	live();
	reconnect();
	done();
	echo();
	check("the echo of a replay without the add takes the L3VNI and the mark",
	      holds("RED", 0) && !marked(red()));
	commit();
	check("a commit after that asks no replay, zebra has no device", asked(ZAPI_EVPN_L3) == 0);

	live();
	reconnect();
	del(4000, RED_ID);
	given("the delete before the add", holds("RED", 0));
	add(4000, RED_ID);
	given("the add before the echo", holds("RED", 4000) && !marked(red()));
	done();
	echo();
	check("after a connect a delete and an add before the echo leave the L3VNI",
	      holds("RED", 4000));
}

#define GONE_LINE      "L3VNI 4000 of VRF RED gone with the old zebra"
#define NO_DEVICE_LINE "IP-VRF VNI 4000 done, zebra has no device of it"
#define NO_INSTANCE    "Could not find BGP instance"

static void log_cases(void)
{
	bool ok;

	live();
	reconnect();
	done();
	ok = logged(NO_DEVICE_LINE) == 1;
	echo();
	check("the echo logs the L3VNI gone with the old zebra once", logged(GONE_LINE) == 1);
	reconnect();
	done();
	check("every full replay without the add logs that zebra has no device",
	      ok && logged(NO_DEVICE_LINE) == 2);
	echo();

	debug_command("debug bgp zebra prefix 192.0.2.0/24");
	live();
	add(4001, RED_ID);
	reconnect();
	done();
	echo();
	check("debugging of a prefix logs the dropped add and the missing device, not the L3VNI gone",
	      logged("L3VNI 4001 (domain dc) dropped, it is not declared") == 1 &&
		      logged(NO_DEVICE_LINE) == 1 && logged(GONE_LINE) == 0 && holds("RED", 0));
	debug_command("no debug bgp zebra");
	debug_command("debug bgp zebra");
}

/* RED's VRF object renamed to GREEN, RED under the next id. */
static void moved_cases(void)
{
	fresh();
	add(4000, RED_ID);
	given("the full replay out, no other", nrequests == 1 && !pending());
	red_moved();
	del(4000, RED_ID_NEXT);
	check("a delete naming RED's new VRF id leaves the L3VNI with the instance",
	      holds("RED", 4000));
	done();
	del(4000, RED_ID);
	commit();
	check("the delete naming the instance's VRF id then takes it, a commit asks no replay",
	      holds("RED", 0) && asked(ZAPI_EVPN_L3) == 0);

	live();
	reconnect();
	red_moved();
	add(4000, RED_ID_NEXT);
	check("after a connect an add naming RED's new VRF id leaves the L3VNI and the mark",
	      holds("RED", 4000) && marked(red()));
	done();
	echo();
	given("the echo clears the mark", !marked(red()));
	commit();
	check("the echo then takes the L3VNI, a commit asks the IP-VRF's replay",
	      holds("RED", 0) && asked(ZAPI_EVPN_L3) == 1);
}

/* The instance made again, the IP-VRF ended. */
static void life_cases(void)
{
	struct bgp *made = NULL;
	as_t asn = 65001;
	int ret;

	live();
	bgp_delete(red());
	ret = bgp_get(&made, &asn, "RED", BGP_INSTANCE_TYPE_VRF, NULL, ASNOTATION_PLAIN);
	given("RED's instance made again",
	      ret >= 0 && red() == made && bgp_lookup_by_vrf_id(RED_ID) == made && holds("RED", 0));
	commit();
	check("RED's instance made again is published by a commit from zebra's add",
	      red() == made && holds("RED", 4000));

	live();
	commit_l3vni(0);
	check("the end of a published IP-VRF takes the L3VNI",
	      red() && holds("RED", 0) && !shown("modelL3vpn", NULL));

	live();
	reconnect();
	commit_l3vni(0);
	check("the end of an IP-VRF published before a connect takes the L3VNI",
	      red() && holds("RED", 0) && !shown("modelL3vpn", NULL));

	live();
	red_moved();
	del(4000, RED_ID_NEXT);
	given("the L3VNI without zebra's add", holds("RED", 4000));
	commit_l3vni(0);
	check("the end of an IP-VRF published without zebra's add takes the L3VNI",
	      red() && holds("RED", 0) && !shown("modelL3vpn", NULL));
}

/* The lookups of a connect, of the DONE and of the echo. */
struct walks {
	unsigned int connect;
	unsigned int done;
	unsigned int echo;
};

static struct walks walks_of(bool all)
{
	struct walks walks;

	live();
	if (all) {
		three = true;
		vrf_enable(vrf_get(BLUE_ID, "BLUE"));
		vrf_enable(vrf_get(GREEN_ID, "GREEN"));
		commit();
		add(5000, BLUE_ID);
		add(6000, GREEN_ID);
		given("BLUE and GREEN hold their L3VNIs",
		      holds("BLUE", 5000) && holds("GREEN", 6000));
	}
	lookups = 0;
	reconnect();
	walks.connect = lookups;
	given("every IP-VRF marked",
	      marked(red()) && (!all || (marked(instance("BLUE")) && marked(instance("GREEN")))));
	add(4000, RED_ID);
	if (all) {
		add(5000, BLUE_ID);
		add(6000, GREEN_ID);
	}
	reconnect();
	lookups = 0;
	done();
	walks.done = lookups;
	lookups = 0;
	echo();
	walks.echo = lookups;
	given("every IP-VRF gone",
	      holds("RED", 0) && (!all || (holds("BLUE", 0) && holds("GREEN", 0))));
	return walks;
}

static void lookup_cases(void)
{
	struct walks one = walks_of(false);
	struct walks all = walks_of(true);

	printf("instance lookups of one IP-VRF and of three: connect %u %u, DONE %u %u, echo %u %u\n",
	       one.connect, all.connect, one.done, all.done, one.echo, all.echo);
	check("zebra's connect looks up as many instances for three IP-VRFs as for one",
	      one.connect == all.connect);
	check("the end of a full replay looks up as many instances for three IP-VRFs as for one",
	      one.done == all.done);
	check("the echo looks up as many instances for three IP-VRFs as for one",
	      one.echo == all.echo);
}

/* The VRF id of RED's instance leads to no VRF, or to one that does not point back. */
static void lost_cases(void)
{
	live();
	reconnect();
	red_lost();
	done();
	log_reset();
	echo();
	check("RED's VRF id gone, the echo logs the L3VNI gone", logged(GONE_LINE) == 1);
	check("RED's VRF id gone, the echo takes the L3VNI", holds("RED", 0));
	commit();
	check("RED's VRF id gone, a commit after the echo asks no replay",
	      asked(ZAPI_EVPN_L3) == 0);

	live();
	reconnect();
	red_moved();
	add(4000, RED_ID_NEXT);
	given("an add of another VRF id leaves the mark", marked(red()));
	vrf_gone("GREEN");
	given("no VRF has the VRF id of RED's instance", !vrf_lookup_by_id(RED_ID));
	done();
	check("RED's VRF id gone after an add naming the new one, the end of the replay finds the add",
	      logged(NO_DEVICE_LINE) == 0);
	echo();
	check("RED's VRF id gone after an add naming the new one, the echo logs the L3VNI gone",
	      logged(GONE_LINE) == 1);
	check("RED's VRF id gone after an add naming the new one, the echo takes the L3VNI",
	      holds("RED", 0));
	red_link(RED_ID_NEXT);
	commit();
	check("RED linked to the new VRF id, a commit publishes the add the echo kept and asks no replay",
	      holds("RED", 4000) && asked(ZAPI_EVPN_L3) == 0);

	live();
	red_lost();
	commit_l3vni(4001);
	check("RED's VRF id gone, a commit of another L3VNI takes the old one", holds("RED", 0));
	check("RED's VRF id gone, a commit of another L3VNI logs no missing instance",
	      logged(NO_INSTANCE) == 0);
	nrequests = 0;
	commit_l3vni(4000);
	check("the first L3VNI declared again is not published and its replay asked",
	      holds("RED", 0) && asked(ZAPI_EVPN_L3) == 1);

	live();
	red_unlinked();
	away();
	check("a VRF away whose id leads to no instance takes the L3VNI", holds("RED", 0));
	check("a VRF away whose id leads to no instance logs no missing instance",
	      logged(NO_INSTANCE) == 0);

	fresh();
	red_unlinked();
	add(4000, RED_ID);
	check("an add naming a VRF id that leads to no instance leaves RED the model's",
	      !CHECK_FLAG(red()->vrf_flags, BGP_VRF_AUTO));
	check("an add naming a VRF id that leads to no instance publishes nothing",
	      holds("RED", 0));
}

/* The work queue of bgp run to its end: best paths, and removed paths reaped. */
static void drain(struct bgp *bgp)
{
	struct event ev = { .arg = bgp->process_queue, .master = bm->master };

	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
	}
}

/* The route evp of a remote VTEP, with the route target of L3VNI 4000. */
static void remote_update(struct peer *peer, const struct prefix_evpn *evp, mpls_label_t *labels,
			  uint8_t n_labels)
{
	struct ecommunity_val vxlan = { .val = { ECOMMUNITY_ENCODE_OPAQUE,
						 ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP, 0, 0, 0, 0, 0,
						 BGP_ENCAP_TYPE_VXLAN } };
	struct ecommunity_val router_mac = { .val = { ECOMMUNITY_ENCODE_EVPN,
						      ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC, 0x02, 0,
						      0, 0, 3, 1 } };
	struct attr attr = {};
	struct ecommunity *ecom;
	struct prefix_rd prd;

	str2prefix_rd("192.0.2.1:1", &prd);
	bgp_attr_default_set(&attr, base, BGP_ORIGIN_IGP);
	inet_pton(AF_INET, "192.0.2.1", &attr.mp_nexthop_global_in);
	attr.nexthop = attr.mp_nexthop_global_in;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	ecom = ecommunity_str2com("65001:4000", ECOMMUNITY_ROUTE_TARGET, 0);
	ecommunity_add_val(ecom, &vxlan, false, false);
	ecommunity_add_val(ecom, &router_mac, false, false);
	/* interned, as an UPDATE's are */
	bgp_attr_set_ecommunity(&attr, ecommunity_intern(ecom));
	bgp_update(peer, (const struct prefix *)evp, 0, &attr, AFI_L2VPN, SAFI_EVPN,
		   ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, labels, n_labels, 0, NULL, NULL);
	bgp_attr_unintern_sub(&attr);
}

/* An IP prefix route to prefix. */
static void remote_route(struct peer *peer, const char *prefix)
{
	struct prefix_evpn evp = {};
	mpls_label_t label = {};
	struct prefix p;

	str2prefix(prefix, &p);
	build_type5_prefix_from_ip_prefix(&evp, &p);
	vni2label(4000, &label);
	remote_update(peer, &evp, &label, 1);
}

/* The MAC/IP route of the host address behind a remote VTEP: it comes, or it goes. */
static void remote_host(struct peer *peer, const char *address, bool comes)
{
	struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 3, 2 } };
	struct prefix_evpn evp = {};
	mpls_label_t labels[2] = {};
	struct prefix_rd prd;
	struct ipaddr ip;

	str2ipaddr(address, &ip);
	build_evpn_type2_prefix(&evp, 0, &mac, &ip);
	vni2label(100, &labels[0]);
	vni2label(4000, &labels[1]);
	if (comes) {
		remote_update(peer, &evp, labels, 2);
		return;
	}
	str2prefix_rd("192.0.2.1:1", &prd);
	bgp_withdraw(peer, (struct prefix *)&evp, 0, AFI_L2VPN, SAFI_EVPN, ZEBRA_ROUTE_BGP,
		     BGP_ROUTE_NORMAL, &prd, labels, 2);
}

/* The tenant instances that have a path to prefix. */
static unsigned int importers(const char *prefix)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct listnode *node;
	unsigned int n = 0;
	struct prefix p;
	struct bgp *bgp;

	/* the routes that were there before a tenant come by a walk behind its event */
	if (base->evpn_attachment)
		bgp_evpn_import_finish(base);
	str2prefix(prefix, &p);
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (bgp == base)
			continue;
		dest = bgp_node_lookup(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
		if (!dest)
			continue;
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				break;
		bgp_dest_unlock_node(dest);
		if (pi)
			n++;
	}
	return n;
}

/* A remote VTEP whose routes the EVPN underlay's instance takes. */
static struct peer *remote_vtep(void)
{
	union sockunion su;
	struct peer *peer;

	str2sockunion("192.0.2.1", &su);
	peer = peer_create(&su, NULL, base, 65001, AS_SPECIFIED, NULL, true, NULL,
			   CONNECTION_OUTGOING);
	given("a remote VTEP's peer", peer != NULL);
	peer->connection->status = Established;
	return peer;
}

/*
 * Another L3VNI is declared while the VRF id of RED's instance leads to no
 * VRF, then RED is linked to its next VRF id and zebra adds that L3VNI.
 */
static void replaced_cases(void)
{
	struct peer *peer;

	live();
	peer = remote_vtep();
	remote_route(peer, "198.51.100.0/24");
	given("a route of the first L3VNI's route target imported",
	      importers("198.51.100.0/24") == 1);
	drain(red());

	red_lost();
	commit_l3vni(4001);
	vrf_enable(vrf_get(RED_ID_NEXT, "RED"));
	red_link(RED_ID_NEXT);
	add(4001, RED_ID_NEXT);
	given("RED holds the other L3VNI", holds("RED", 4001));
	check("another L3VNI in the place of RED's: no route of the first one's route target stays",
	      importers("198.51.100.0/24") == 0);
	remote_route(peer, "203.0.113.0/24");
	check("another L3VNI in the place of RED's: no route of the first one's route target comes in",
	      importers("203.0.113.0/24") == 0);

	drain(red());
	bgp_delete(red());
	remote_route(peer, "203.0.113.128/25");
	check("RED's instance ended after that, a route of the first L3VNI's route target reads no instance",
	      !red() && importers("203.0.113.128/25") == 0);
	drain(base);
}

/* The domain of RED's IP-VRF gets another name: it is another IP-VRF. */
static void domain_cases(void)
{
	live();
	domain = "dc2";
	commit();
	check("a domain of another name takes the L3VNI of the IP-VRF that was published",
	      !holds("RED", 4000));
	check("a domain of another name asks the full replay", asked(0) == 1);
	del(4000, RED_ID);
	add(4000, RED_ID);
	check("zebra's delete and add after its own commit publish it", holds("RED", 4000));
	domain = "dc";
	commit();
}

/* zebra's add of the bridge domain vni with the SVI svi in RED. */
static void add_bd_on(vni_t vni, ifindex_t svi)
{
	struct zapi_evpn_name name = name_of_bd(vni);
	struct in_addr mcast = {};
	struct ipaddr originator;

	str2ipaddr("10.0.0.1", &originator);
	bgp_model_evpn_vni_add(base, &name, l2_said(&name, &originator, RED_ID, mcast, svi));
}

static void add_bd(vni_t vni)
{
	add_bd_on(vni, (ifindex_t)vni + 1000);
}

static void del_bd(vni_t vni)
{
	struct zapi_evpn_name name = name_of_bd(vni);

	bgp_model_evpn_vni_del(base, &name);
}

/* The subnet of a case. */
static const char *subnet_prefix = "192.0.2.0/24";

/* zebra's word on the subnet of the bridge domain vni. */
static void subnet(vni_t vni, bool up)
{
	struct zapi_evpn_name name = name_of_bd(vni);
	struct prefix p;

	str2prefix(subnet_prefix, &p);
	bgp_model_evpn_subnet(&name, &p, up);
}

/* The IP prefix routes of the subnet that bgpd announces, whatever their RD. */
static unsigned int subnet_routes(void)
{
	struct bgp_path_info *pi;
	struct prefix_evpn evp;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_rd_iter it;
	unsigned int n = 0;
	struct prefix p;

	str2prefix(subnet_prefix, &p);
	build_type5_prefix_from_ip_prefix(&evp, &p);
	for (table = bgp_rd_first(&it, base->rib[AFI_L2VPN][SAFI_EVPN]); table;
	     table = bgp_rd_next(&it)) {
		dest = bgp_node_lookup(table, (struct prefix *)&evp);
		if (!dest)
			continue;
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				n++;
		bgp_dest_unlock_node(dest);
	}
	return n;
}

/*
 * What a subnet's route has beside it: a bgpd that outlives zebra, and the
 * default route the tenant originates itself.
 */
static void subnet_life_cases(void)
{
	/* a bridge domain that is not published has its subnet all the same */
	live();
	bd200 = true;
	commit();
	subnet(200, true);
	given("the subnet of bd200 announced", subnet_routes() == 1);
	reconnect();
	add(4000, RED_ID);
	done();
	check("zebra back without the subnet of an unpublished bridge domain, it waits for the echo",
	      subnet_routes() == 1);
	echo();
	check("the echo ends the subnet zebra did not tell again", subnet_routes() == 0);

	live();
	bd200 = true;
	commit();
	subnet(200, true);
	reconnect();
	add(4000, RED_ID);
	subnet(200, true);
	done();
	echo();
	check("the echo leaves the subnet zebra told again", subnet_routes() == 1);

	subnet_prefix = "0.0.0.0/0";
	red_default = true;
	live();
	bd200 = true;
	commit();
	subnet(200, true);
	given("one default route", subnet_routes() == 1);
	bd200 = false;
	commit();
	check("a commit that removes a bridge domain with the default prefix leaves the tenant's own",
	      subnet_routes() == 1);
	red_default = false;
	commit();
	check("the tenant's own default route goes with its setting", subnet_routes() == 0);

	live();
	bd200 = true;
	commit();
	subnet(200, true);
	given("the default prefix of bd200 announced", subnet_routes() == 1);
	bd200 = false;
	commit();
	check("a commit that removes the only bridge domain with the default prefix withdraws it",
	      subnet_routes() == 0);
	subnet_prefix = "192.0.2.0/24";
}

/* RED published with bd200, whose subnet is announced. */
static void live_subnet(void)
{
	live();
	bd200 = true;
	commit();
	add_bd(200);
	subnet(200, true);
	given("the subnet of bd200 announced", subnet_routes() == 1);
}

/*
 * A subnet's IP prefix route lives as long as a bridge domain of the tenant
 * has the subnet. One commit ends the bridge domain in bgpd, zebra says so
 * later: with its own commit, whatever else that commit changes.
 */
static void subnet_cases(void)
{
	live_subnet();
	bd200 = false;
	commit();
	check("a commit that removes the subnet's last bridge domain withdraws its route",
	      subnet_routes() == 0);
	subnet(200, false);
	check("zebra's late delete of that subnet leaves no route", subnet_routes() == 0);

	live_subnet();
	bd200 = false;
	commit_l3vni(4001);
	check("a commit that replaces the L3VNI too withdraws the route", subnet_routes() == 0);
	del(4000, RED_ID);
	add(4001, RED_ID);
	given("RED holds the other L3VNI", holds("RED", 4001));
	check("zebra's add of the other L3VNI does not announce the subnet again",
	      subnet_routes() == 0);
	subnet(200, false);
	check("zebra's late delete of the subnet after it leaves no route", subnet_routes() == 0);

	live_subnet();
	commit_l3vni(4001);
	del(4000, RED_ID);
	add(4001, RED_ID);
	given("RED holds the other L3VNI", holds("RED", 4001));
	check("a commit that replaces the L3VNI alone announces the subnet under the other one",
	      subnet_routes() == 1);

	live_subnet();
	bd300 = true;
	commit();
	add_bd(300);
	subnet(300, true);
	bd200 = false;
	commit();
	check("a subnet two bridge domains have stays when a commit removes one",
	      subnet_routes() == 1);
}

/*
 * A bridge domain has its subnet from its SVI, whether zebra has added its VNI or
 * not: it does not while the VXLAN device is down or missing.
 */
static void subnet_unpublished_cases(void)
{
	live();
	bd200 = true;
	commit();
	subnet(200, true);
	check("the subnet of a bridge domain zebra has not added is announced",
	      subnet_routes() == 1);
	commit_l3vni(4001);
	del(4000, RED_ID);
	add(4001, RED_ID);
	given("RED holds the other L3VNI", holds("RED", 4001));
	check("another L3VNI's add announces it again, the bridge domain still not added",
	      subnet_routes() == 1);
	add_bd(200);
	del_bd(200);
	check("it stays announced when zebra takes the bridge domain's VNI away",
	      subnet_routes() == 1);
	bd200 = false;
	commit();
	check("a commit that removes the bridge domain zebra has not added withdraws it",
	      subnet_routes() == 0);
}

/*
 * RED's Linux VRF is deleted and made again. zebra's delete of the subnet names the
 * id that is gone, and no add comes before the SVI is in the new VRF.
 */
static void subnet_vrf_cases(void)
{
	live_subnet();
	del(4000, RED_ID);
	away();
	vrf_gone("RED");
	subnet(200, false);
	check("the subnet is not announced while its VRF is away", subnet_routes() == 0);
	vrf_get(RED_ID_NEXT, "RED");
	red_link(RED_ID_NEXT);
	add(4000, RED_ID_NEXT);
	given("RED holds its L3VNI in the new VRF", holds("RED", 4000));
	check("the VRF back without the SVI, the subnet is not announced", subnet_routes() == 0);
	subnet(200, true);
	check("the SVI in the new VRF, the subnet is announced", subnet_routes() == 1);
}

/* RED's VRF is back under id, as bgp_vrf_enable() tells the model. */
static void back(vrf_id_t id)
{
	red_link(id);
	bgp_model_evpn_vrf_back(red());
}

/*
 * RED's entry has no L3VNI and imports 65001:4000. The routes of the remote
 * VTEP: EARLY is there before the commit, LATE comes after it.
 */
#define EARLY "198.51.100.0/24"
#define LATE  "203.0.113.0/24"

static void consumer_cases(void)
{
	char text[160] = "";
	struct peer *peer;
	bool taken, had;

	fresh();
	commit_l3vni(0);
	done();
	echo();
	peer = remote_vtep();
	remote_route(peer, EARLY);
	given("RED without an entry in the domain imports nothing", importers(EARLY) == 0);
	nrequests = 0;

	red_entry = true;
	taken = committed();
	check("an entry without an L3VNI and without a route target is taken", taken);
	check("it imports nothing and asks zebra for nothing",
	      importers(EARLY) == 0 && nrequests == 0 && holds("RED", 0));

	red_rt = true;
	taken = committed();
	check("an entry without an L3VNI and with an import route target is taken", taken);
	check("no L3VNI: the route that was there before the commit is imported",
	      importers(EARLY) == 1);
	remote_route(peer, LATE);
	check("no L3VNI: a route that comes after the commit is imported", importers(LATE) == 1);
	check("no L3VNI: zebra is asked for nothing", taken && nrequests == 0 && holds("RED", 0));
	check("no L3VNI: RED's tables wait for the EVPN routes after a restart",
	      bgp_model_evpn_ipvrf_declared(red()));
	add(4000, RED_ID);
	check("no L3VNI: zebra's add of one gives RED none", taken && holds("RED", 0));
	bgp_model_evpn_vrf_rd_none(red(), text, sizeof(text));
	printf("RED has no RD: %s\n", text);
	check("no L3VNI: a show says that RED needs no RD",
	      strmatch(text, "not needed: originates nothing"));

	/* what takes the routes says something only where they were */
	drain(red());
	had = importers(EARLY) == 1 && importers(LATE) == 1;
	away();
	check("no L3VNI: RED's VRF away takes the routes",
	      had && importers(EARLY) == 0 && importers(LATE) == 0);
	remote_route(peer, LATE);
	check("no L3VNI: a route that comes while RED's VRF is away waits",
	      had && importers(LATE) == 0);
	drain(red());
	back(RED_ID);
	check("no L3VNI: RED's VRF back brings the routes, zebra is asked for nothing",
	      importers(EARLY) == 1 && importers(LATE) == 1 && nrequests == 0);

	drain(red());
	away();
	drain(red());
	vrf_gone("RED");
	vrf_get(RED_ID_NEXT, "RED");
	back(RED_ID_NEXT);
	check("no L3VNI: RED's VRF back under another id brings the routes",
	      importers(EARLY) == 1 && importers(LATE) == 1);

	drain(red());
	had = importers(EARLY) == 1 && importers(LATE) == 1;
	evpn_off = true;
	taken = committed();
	check("no L3VNI: EVPN off takes the routes",
	      taken && had && importers(EARLY) == 0 && importers(LATE) == 0);
	drain(red());
	evpn_off = false;
	committed();
	remote_route(peer, LATE);
	check("no L3VNI: EVPN on again, a route is imported", importers(LATE) == 1);

	drain(red());
	had = importers(LATE) == 1;
	red_rt = false;
	red_entry = false;
	commit();
	check("no L3VNI: the end of the entry takes the routes",
	      had && importers(EARLY) == 0 && importers(LATE) == 0);
	drain(red());
	drain(base);
}

/* RED's L3VNI is taken from its entry and written again. */
static void detach_cases(void)
{
	struct peer *peer;
	bool taken;

	live();
	peer = remote_vtep();
	remote_route(peer, EARLY);
	given("the L3VNI's automatic route target imports", importers(EARLY) == 1);
	drain(red());
	red_entry = true;
	red_l3vni = 0;
	taken = committed();
	check("the L3VNI taken from an entry without another setting: RED holds none",
	      taken && holds("RED", 0));
	check("the routes of its automatic route target are gone", importers(EARLY) == 0);
	del(4000, RED_ID);
	add(4000, RED_ID);
	remote_route(peer, LATE);
	check("zebra's late delete and add of it change nothing, no route comes in",
	      holds("RED", 0) && importers(EARLY) == 0 && importers(LATE) == 0);
	drain(red());

	live();
	red_entry = true;
	red_rt = true;
	commit();
	peer = remote_vtep();
	remote_route(peer, EARLY);
	given("the written route target imports", importers(EARLY) == 1);
	drain(red());
	nrequests = 0;
	red_l3vni = 0;
	taken = committed();
	check("the L3VNI taken from an entry with an import route target: the commit is taken",
	      taken);
	check("RED holds no L3VNI and keeps its route",
	      holds("RED", 0) && importers(EARLY) == 1 && nrequests == 0);
	remote_route(peer, LATE);
	check("without the L3VNI a new route comes in", taken && importers(LATE) == 1);
	drain(red());
	del(4000, RED_ID);
	add(4000, RED_ID);
	check("zebra's late delete and add of the L3VNI leave the routes and give RED none",
	      holds("RED", 0) && importers(EARLY) == 1 && importers(LATE) == 1);
	drain(red());
	red_l3vni = 4000;
	commit();
	add(4000, RED_ID);
	check("the L3VNI written again: RED holds it and has the routes once",
	      taken && holds("RED", 4000) && importers(EARLY) == 1 && importers(LATE) == 1);
	drain(red());
	drain(base);
}

/* The gateway IP of a prefix route of RED, and the host of that address */
#define GATEWAY	     "10.9.0.9"
#define GATEWAY_HOST GATEWAY "/32"
#define GATEWAY_NET  "10.9.0.0/24"
/* an interface of no bridge domain: the VXLAN device that a host route leaves by */
#define VXLAN_IFINDEX 77

/* The judgment that is due comes now. */
static void judged(struct bgp *tenant)
{
	struct evpn_gw_work *work = tenant->evpn_gateways;
	struct event ev = { .arg = work, .master = bm->master };
	void (*run)(struct event *event);

	if (!work || !work->t_judge)
		return;
	run = work->t_judge->func;
	event_cancel(&work->t_judge);
	run(&ev);
}

/*
 * zebra reaches GATEWAY by its route to prefix: a BGP one, marked or not as one that may
 * lead to a gateway, or the subnet of the interface. NULL: by none.
 */
static void answered(struct bgp_nexthop_cache *bnc, const char *prefix, ifindex_t ifindex,
		     bool marked)
{
	nexthops_free(bnc->nexthop);
	bnc->nexthop = NULL;
	bnc->nexthop_num = 0;
	if (prefix) {
		bnc->nexthop = nexthop_new();
		bnc->nexthop->type = NEXTHOP_TYPE_IPV4_IFINDEX;
		bnc->nexthop->ifindex = ifindex;
		bnc->nexthop_num = 1;
		str2prefix(prefix, &bnc->resolved_prefix);
	}
	bnc->answer_type = ifindex == VXLAN_IFINDEX ? ZEBRA_ROUTE_BGP : ZEBRA_ROUTE_CONNECT;
	bnc->answer_source = marked ? ZAPI_NHT_SOURCE_YES : ZAPI_NHT_SOURCE_NO;
	bnc->answer_place = (struct zapi_nht_place){ .kind = ZAPI_NHT_PLACE_NONE };
	if (ifindex == 200 + 1000) {
		bnc->answer_place.kind = ZAPI_NHT_PLACE_BD;
		given("bd200 has a name", bgp_model_evpn_vni_name(200, &bnc->answer_place.bd));
	}
	evpn_gw_answered(bnc->gateway, true);
	judged(bnc->bgp);
}

static struct bgp_nexthop_cache *gateway_answer(const char *prefix, ifindex_t ifindex, bool marked)
{
	struct bgp_nexthop_cache *bnc;
	struct prefix p;

	str2prefix(GATEWAY_HOST, &p);
	bnc = bnc_new(&red()->nexthop_cache_table[AFI_IP], &p, 0, 0, true, false);
	bnc->bgp = red();
	bnc->gateway = evpn_gw_new(bnc);
	answered(bnc, prefix, ifindex, marked);
	return bnc;
}

static bool resolved(struct bgp_nexthop_cache *bnc)
{
	judged(bnc->bgp);
	return bnc->gateway->told.resolved && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID) &&
	       !CHECK_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
}

/* GATEWAY as a host that zebra reports in bd200. */
static void local_host(void)
{
	struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 3, 3 } };
	struct ipaddr ip;
	esi_t esi = {};

	str2ipaddr(GATEWAY, &ip);
	given("the host in bd200",
	      bgp_evpn_local_macip_add(base, 200, &mac, &ip, 0, 0, 0, &esi) == 0);
}

/* RED has no L3VNI and imports 65001:4000, gateways are resolved. */
static void consumer_that_resolves(void)
{
	fresh();
	red_l3vni = 0;
	red_entry = true;
	red_rt = true;
	domain_mode = "strict";
	commit();
	done();
	echo();
}

/* The gateway is a host behind another VTEP, whose route RED imports. */
static void gateway_host_cases(void)
{
	struct bgp_nexthop_cache *bnc;
	struct peer *peer;
	bool was;

	consumer_that_resolves();
	peer = remote_vtep();
	remote_host(peer, GATEWAY, true);
	given("RED has the host route", importers(GATEWAY_HOST) == 1);
	bnc = gateway_answer(GATEWAY_HOST, VXLAN_IFINDEX, true);
	check("no L3VNI: a gateway behind an imported host route is resolved", resolved(bnc));
	bnc_free(bnc);
	bnc = gateway_answer(GATEWAY_NET, VXLAN_IFINDEX, true);
	check("no L3VNI: a gateway that zebra reaches by a covering route is not", !resolved(bnc));
	bnc_free(bnc);

	bnc = gateway_answer(GATEWAY_HOST, VXLAN_IFINDEX, true);
	was = resolved(bnc);
	remote_host(peer, GATEWAY, false);
	answered(bnc, NULL, VXLAN_IFINDEX, false);
	check("no L3VNI: the host route goes, its gateway is unresolved at once",
	      was && importers(GATEWAY_HOST) == 0 && !resolved(bnc));
	remote_host(peer, GATEWAY, true);
	answered(bnc, GATEWAY_HOST, VXLAN_IFINDEX, true);
	check("no L3VNI: the host route is back, its gateway is resolved at once", resolved(bnc));
	drain(red());

	was = resolved(bnc);
	domain_mode = "disabled";
	commit();
	check("no L3VNI: the mode disabled, a gateway is unresolved at once",
	      was && importers(GATEWAY_HOST) == 1 && !resolved(bnc));
	domain_mode = "strict";
	commit();
	check("no L3VNI: the mode strict, a gateway is resolved at once", resolved(bnc));
	bnc_free(bnc);

	remote_host(peer, GATEWAY, false);
	drain(red());
	remote_route(peer, GATEWAY_HOST);
	given("RED has a prefix route of that length", importers(GATEWAY_HOST) == 1);
	bnc = gateway_answer(GATEWAY_HOST, VXLAN_IFINDEX, false);
	check("no L3VNI: a prefix route of a host's length makes no gateway", !resolved(bnc));
	given("strict of the domain", red()->gateway_mode == EVPN_GW_MODE_STRICT);
	red_mode = "extended";
	commit();
	check("the mode of the tenant wins over that of its domain",
	      red()->gateway_mode == EVPN_GW_MODE_EXTENDED);
	red_mode = "disabled";
	domain_mode = NULL;
	commit();
	check("the mode of the tenant wins over an unset one of its domain",
	      red()->gateway_mode == EVPN_GW_MODE_DISABLED);
	red_mode = NULL;
	commit();
	check("the mode is extended where nobody sets it",
	      red()->gateway_mode == EVPN_GW_MODE_EXTENDED);
	remote_host(peer, GATEWAY, true);
	answered(bnc, GATEWAY_HOST, VXLAN_IFINDEX, true);
	was = resolved(bnc);
	red_entry = false;
	red_rt = false;
	commit();
	answered(bnc, NULL, VXLAN_IFINDEX, false);
	check("no L3VNI: the end of the entry leaves no gateway resolved", was && !resolved(bnc));
	check("the mode is disabled in a tenant without a domain",
	      red()->gateway_mode == EVPN_GW_MODE_DISABLED);
	bnc_free(bnc);
	drain(red());
	drain(base);
}

/* The gateway is a host of RED's bridge domain bd200. */
static void gateway_bd_cases(void)
{
	struct bgp_nexthop_cache *bnc;
	bool was;

	consumer_that_resolves();
	bd200 = true;
	commit();
	echo();
	add_bd(200);
	bnc = gateway_answer(GATEWAY_NET, 200 + 1000, false);
	given("unknown behind bd200's SVI", !resolved(bnc));
	local_host();
	check("no L3VNI: a host of a bridge domain appears, it is a gateway at once",
	      resolved(bnc));
	was = resolved(bnc);
	red_entry = false;
	red_rt = false;
	commit();
	check("no L3VNI: the entry ends, a host of its bridge domain is no gateway at once",
	      was && !resolved(bnc));
	red_entry = true;
	red_rt = true;
	commit();
	check("no L3VNI: the entry is back, a host of its bridge domain is a gateway at once",
	      resolved(bnc));
	was = resolved(bnc);
	domain_mode = "disabled";
	commit();
	check("no L3VNI: the mode disabled, a host of a bridge domain is no gateway",
	      was && !resolved(bnc));
	domain_mode = "strict";
	commit();
	check("no L3VNI: the mode strict, a host of a bridge domain is a gateway", resolved(bnc));
	was = resolved(bnc);
	add_bd_on(200, 200 + 2000);
	/* the old one is a device beside every bridge domain */
	answered(bnc, GATEWAY_NET, 200 + 3000, false);
	check("no L3VNI: a bridge domain gets another SVI, its host is no gateway behind the old one",
	      was && !resolved(bnc));
	add_bd(200);
	answered(bnc, GATEWAY_NET, 200 + 1000, false);
	check("no L3VNI: the bridge domain has its SVI again, its host is a gateway at once",
	      resolved(bnc));
	was = resolved(bnc);
	del_bd(200);
	check("no L3VNI: zebra deletes the bridge domain, its host is no gateway at once",
	      was && !resolved(bnc));
	add_bd(200);
	local_host();
	was = resolved(bnc);
	bd200 = false;
	commit();
	check("no L3VNI: the bridge domain is declared no more, its host is no gateway at once",
	      was && !resolved(bnc));
	bnc_free(bnc);
	drain(base);
}

int main(int argc, char **argv)
{
	model_process_startup();
	capture.prio_min = LOG_DEBUG;
	capture.logfn = capture_log;
	zlog_target_replace(NULL, &capture);
	debug_command("debug bgp zebra");

	message_cases();
	connect_cases();
	log_cases();
	moved_cases();
	life_cases();
	lookup_cases();
	lost_cases();
	replaced_cases();
	subnet_cases();
	subnet_unpublished_cases();
	subnet_vrf_cases();
	subnet_life_cases();
	domain_cases();
	consumer_cases();
	detach_cases();
	gateway_host_cases();
	gateway_bd_cases();

	zlog_target_replace(&capture, NULL);
	model_committed(NULL);
	vrf_gone("RED");
	vrf_gone("GREEN");
	vrf_gone("BLUE");
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
