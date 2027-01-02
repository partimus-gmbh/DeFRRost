// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * How a bridge domain and a tenant get the routes that came before them: a model
 * bgpd (test_bgp_model_process.h) with vrf default 65001 and its neighbor
 * 192.0.2.2, DOMAINS bridge domains of the services and TENANTS IP-VRFs with an
 * L3VNI, which zebra adds and deletes. For each bridge domain the neighbor sends an
 * A-D per EVI route, a MAC, a MAC with its IP address, an IMET route and an IP
 * prefix route, for each tenant a host and an IP prefix route, with its route
 * target and under an RD of its own.
 *
 * What counts is the number of walks over the EVPN table, and that each has the
 * same routes in the end as one that was there before them.
 */

#include <zebra.h>

#include "printfrr.h"
#include "sockunion.h"
#include "vrf.h"
#include "workqueue.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_hold.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_import_changes.h"
#include "tests/bgpd/test_bgp_evpn_rt2_receive.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define DOMAINS 25
#define VNI(i)	(101 + (i))

#define TENANTS	  5
#define L3VNI(i)  (4001 + (i))
#define VRF_ID(i) (10 + (i))
/* the tenant without an L3VNI */
#define READER	 TENANTS
#define SPINE_ID 9

enum kind { AD, MAC, MACIP, IMET, PREFIX, KINDS };

static struct bgp *base;
static struct peer *from;
static int failed;
/* what zebra was told to take back */
static unsigned int taken_back;
/* and to have */
static unsigned int told;
/* the walks over the whole EVPN table that no walk in steps is */
static unsigned int whole_walks;

/* The stand-ins: every next hop is reachable, and zebra listens. */
bool __wrap_bgp_nht_peer_ask(struct peer *asking)
{
	return true;
}

/* what each new copy costs, in microseconds: to make a walk long */
static unsigned int copy_takes;

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	if (copy_takes)
		usleep(copy_takes);
	return (struct bgp_path_nht_result){ .says = true, .valid = true };
}

void __wrap_bgp_zebra_route_install(struct bgp_dest *dest, struct bgp_path_info *info,
				    struct bgp *bgp, bool install, struct evpn_bd *vpn,
				    bool is_sync)
{
	taken_back += !install;
	told += install;
}

struct bgp_table *__wrap_bgp_rd_first(struct bgp_rd_iter *it, struct bgp_table *root)
{
	if (base && root == base->rib[AFI_L2VPN][SAFI_EVPN])
		whole_walks++;
	return __real_bgp_rd_first(it, root);
}

static uint64_t walks_now(void)
{
	return whole_walks + bgp_evpn_import_walks(base);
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

static struct bgp *tenant(int i)
{
	return bgp_lookup_by_vrf_id(VRF_ID(i));
}

static void drain_instance(struct bgp *bgp)
{
	struct event ev = { .arg = bgp->process_queue, .master = bm->master };

	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
	}
}

/* The best paths, and the removed paths reaped. */
static void drain(void)
{
	drain_instance(base);
	for (int i = 0; i <= READER; i++)
		if (tenant(i))
			drain_instance(tenant(i));
}

/*
 * The import route targets of the tenants: 0: their own, above 0: their own and that
 * one, below 0: that one alone.
 */
static int tenant_targets;
/* the tenant without a configuration, below 0: each has one */
static int tenant_left_out = -1;
/* One more tenant, which has no L3VNI and the route target of the first one. */
static bool reader_there;

static void configure_tenant(struct fbuf *fb, int i)
{
	bprintfrr(fb,
		  ",{\"name\":\"T%d\",\"linux-vrf\":\"T%d\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		  "\"autonomous-system\":65001},\"frr-services:l3vpn\":{\"domain\":[{"
		  "\"name\":\"dc\",\"evpn\":{\"l3vni\":%d",
		  i, i, L3VNI(i));
	if (tenant_targets) {
		bprintfrr(fb, ",\"route-target\":{\"import\":{\"as2\":[");
		if (tenant_targets > 0 && tenant_targets != L3VNI(i))
			bprintfrr(fb, "{\"global-admin\":65001,\"local-admin\":%d},", L3VNI(i));
		bprintfrr(fb, "{\"global-admin\":65001,\"local-admin\":%d}]}}",
			  abs(tenant_targets));
	}
	bprintfrr(fb, "}}]}}");
}

static void configure_reader(struct fbuf *fb)
{
	bprintfrr(fb,
		  ",{\"name\":\"T%d\",\"linux-vrf\":\"T%d\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		  "\"autonomous-system\":65001},\"frr-services:l3vpn\":{\"domain\":[{"
		  "\"name\":\"dc\",\"evpn\":{\"route-target\":{\"import\":{\"as2\":["
		  "{\"global-admin\":65001,\"local-admin\":%d}]}}}}]}}",
		  READER, READER, L3VNI(0));
}

/* The transport of dc is disabled: no domain runs. */
static bool transport_off;
/* What dc runs over, and whether the underlay spine is there beside vrf default. */
static const char *underlay = VRF_DEFAULT_NAME;
static bool spine_there;

/* The neighbor has EVPN where the domain runs, the model takes it nowhere else. */
static void configure_underlay(struct fbuf *fb, const char *name)
{
	bprintfrr(fb,
		  "\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\","
		  "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65001%s}]}}",
		  strcmp(name, underlay) ? ""
					 : ",\"address-family\":{\"l2vpn-evpn\":{"
					   "\"admin-state\":\"enable\"}}");
}

/*
 * The configuration: count bridge domains, each with its own route target and
 * the one of the VNI more, 0: no other, below 0: that one alone.
 */
static void configure(int count, int more)
{
	static char tree[DOMAINS * 320 + TENANTS * 384 + 1024];
	char target[192] = "";
	struct fbuf fb = { .buf = tree, .pos = tree, .len = sizeof(tree) };

	bprintfrr(&fb, "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",");
	configure_underlay(&fb, VRF_DEFAULT_NAME);
	if (spine_there) {
		bprintfrr(&fb,
			  ",{\"name\":\"spine\",\"linux-vrf\":\"spine\",\"type\":\"underlay\",");
		configure_underlay(&fb, "spine");
	}
	for (int i = 0; i < TENANTS; i++)
		if (i != tenant_left_out)
			configure_tenant(&fb, i);
	if (reader_there)
		configure_reader(&fb);
	bprintfrr(&fb,
		  "],\"frr-services:services\":{\"domain\":[{"
		  "\"name\":\"dc\",\"underlay-vrf\":\"%s\",\"transport\":{\"vxlan\":{%s}}}]",
		  underlay, transport_off ? "\"admin-state\":\"disable\"" : "");
	for (int i = 0; i < count; i++) {
		if (more > 0)
			snprintfrr(target, sizeof(target),
				   ",\"route-target\":{\"import\":{\"as2\":["
				   "{\"global-admin\":65001,\"local-admin\":%d},"
				   "{\"global-admin\":65001,\"local-admin\":%d}]}}",
				   VNI(i), more);
		else if (more < 0)
			snprintfrr(target, sizeof(target),
				   ",\"route-target\":{\"import\":{\"as2\":["
				   "{\"global-admin\":65001,\"local-admin\":%d}]}}",
				   -more);
		bprintfrr(&fb,
			  "%s{\"name\":\"bd%d\",\"domain\":[{\"name\":\"dc\",\"evpn\":{"
			  "\"vni\":%d%s}}]}",
			  i ? "," : ",\"vpls\":[", VNI(i), VNI(i), target);
	}
	bprintfrr(&fb, "%s}}%c", count ? "]" : "", '\0');
	given("the tree has room", fb.pos < fb.buf + fb.len);
	if (!model_committed(tree)) {
		printf("refused: %s\n", model_refusal());
		given("the commit", false);
	}
	base = strcmp(underlay, VRF_DEFAULT_NAME) ? bgp_lookup_by_name(underlay)
						  : bgp_get_default();
	given("the instance", base && model_evpn_instance() == (transport_off ? NULL : base));
	drain();
}

/* zebra adds or deletes the bridge domain. */
static void domain_set(int i, bool there)
{
	struct zapi_evpn_name name;
	struct in_addr mcast = {};
	struct ipaddr vtep;
	char bd[16];

	snprintfrr(bd, sizeof(bd), "bd%d", VNI(i));
	zapi_evpn_name_l2(&name, "dc", bd, "", VNI(i));
	str2ipaddr("192.0.2.1", &vtep);
	if (there)
		bgp_model_evpn_vni_add(base, &name, l2_said(&name, &vtep, VRF_DEFAULT, mcast, 0));
	else
		bgp_model_evpn_vni_del(base, &name);
}

static void domains_set(bool there)
{
	for (int i = 0; i < DOMAINS; i++)
		domain_set(i, there);
}

/* zebra adds or deletes the L3VNI of the tenant. */
static void tenant_set(int i, bool there)
{
	struct zapi_evpn_l3_said said = { .own = { .octet = { 2, 0, 0, 0, 9, i } } };
	struct zapi_evpn_name name;
	char vrf[16];

	snprintfrr(vrf, sizeof(vrf), "T%d", i);
	zapi_evpn_name_l3(&name, "dc", vrf, L3VNI(i));
	str2ipaddr("192.0.2.1", &said.source);
	if (there)
		bgp_model_evpn_l3vni_add(&name, VRF_ID(i), &said);
	else
		bgp_model_evpn_l3vni_del(&name, VRF_ID(i));
}

static void tenants_set(bool there)
{
	for (int i = 0; i < TENANTS; i++)
		tenant_set(i, there);
}

static struct evpn_bd *domain(int i)
{
	return evpn_bd_lookup(base, VNI(i));
}

static void route_key(enum kind kind, int i, struct prefix_evpn *evp, struct prefix_rd *rd)
{
	struct ethaddr mac = { .octet = { 2, 0, 0, 0, i, kind } };
	struct ipaddr ip = { .ipa_type = IPADDR_NONE };
	struct prefix prefix;
	esi_t esi = { .val = { 3, 1, 1, 1, 1, 1, 1, 0, 0, i + 1 } };
	const uint8_t octets[] = { 0, 1, 192, 0, 2, 2, 0, i + 1 };

	switch (kind) {
	case AD:
		build_evpn_type1_prefix(evp, 0, &esi, ip);
		break;
	case MAC:
		build_evpn_type2_prefix(evp, 0, &mac, &ip);
		break;
	case MACIP:
		str2ipaddr("198.51.100.7", &ip);
		build_evpn_type2_prefix(evp, 0, &mac, &ip);
		break;
	case IMET:
		str2ipaddr("192.0.2.2", &ip);
		build_evpn_type3_prefix(evp, 0, &ip);
		break;
	case PREFIX:
	case KINDS:
		str2prefix("203.0.113.0/24", &prefix);
		build_type5_prefix_from_ip_prefix(evp, &prefix);
		break;
	}
	memset(rd, 0, sizeof(*rd));
	rd->prefixlen = 64;
	memcpy(rd->val, octets, sizeof(octets));
}

/* the next hop of the routes that the neighbor sends */
static const char *via = "192.0.2.2";

static void receive(enum kind kind, int i)
{
	mpls_label_t label = MPLS_INVALID_LABEL;
	struct prefix_evpn evp;
	struct prefix_rd rd;
	struct attr attr;
	char target[32];

	route_key(kind, i, &evp, &rd);
	bgp_attr_default_set(&attr, base, BGP_ORIGIN_IGP);
	inet_pton(AF_INET, via, &attr.nexthop);
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	snprintfrr(target, sizeof(target), "65001:%d", VNI(i));
	bgp_attr_set_ecommunity(&attr,
				ecommunity_intern(
					ecommunity_str2com(target, ECOMMUNITY_ROUTE_TARGET, 0)));
	vni2label(VNI(i), &label);
	bgp_update(from, (struct prefix *)&evp, 0, &attr, AFI_L2VPN, SAFI_EVPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, &rd, &label, 1, 0, NULL, NULL);
	bgp_attr_unintern_sub(&attr);
	drain();
}

static void withdraw(enum kind kind, int i)
{
	struct prefix_evpn evp;
	struct prefix_rd rd;

	route_key(kind, i, &evp, &rd);
	bgp_withdraw(from, (struct prefix *)&evp, 0, AFI_L2VPN, SAFI_EVPN, ZEBRA_ROUTE_BGP,
		     BGP_ROUTE_NORMAL, &rd, NULL, 0);
	drain();
}

static void neighbor_sends(int i)
{
	for (enum kind kind = AD; kind < KINDS; kind++)
		receive(kind, i);
}

static void neighbor_takes_back(int i)
{
	for (enum kind kind = AD; kind < KINDS; kind++)
		withdraw(kind, i);
}

static void neighbor_sends_all(void)
{
	for (int i = 0; i < DOMAINS; i++)
		neighbor_sends(i);
}

static void neighbor_takes_all_back(void)
{
	for (int i = 0; i < DOMAINS; i++)
		neighbor_takes_back(i);
}

/* The host and the IP prefix route for the tenant i. */
enum tenant_kind { HOST, NET, TENANT_KINDS };

static void tenant_route_key(enum tenant_kind kind, int i, struct prefix_evpn *evp,
			     struct prefix_rd *rd)
{
	struct ethaddr mac = { .octet = { 2, 0, 0, 1, i, kind } };
	const uint8_t octets[] = { 0, 1, 192, 0, 2, 2, 1, i + 1 };
	struct prefix prefix;
	struct ipaddr ip;

	if (kind == HOST) {
		str2ipaddr("198.51.100.9", &ip);
		build_evpn_type2_prefix(evp, 0, &mac, &ip);
	} else {
		str2prefix("203.0.113.0/24", &prefix);
		build_type5_prefix_from_ip_prefix(evp, &prefix);
	}
	memset(rd, 0, sizeof(*rd));
	rd->prefixlen = 64;
	memcpy(rd->val, octets, sizeof(octets));
}

static void tenant_receives(int i)
{
	struct ethaddr rmac = { .octet = { 2, 0, 0, 0, 8, 1 } };
	struct ecommunity_val val;
	struct ecommunity *ecom;
	struct prefix_evpn evp;
	struct prefix_rd rd;
	mpls_label_t labels[2];
	struct attr attr;
	char target[32];

	for (enum tenant_kind kind = HOST; kind < TENANT_KINDS; kind++) {
		tenant_route_key(kind, i, &evp, &rd);
		bgp_attr_default_set(&attr, base, BGP_ORIGIN_IGP);
		inet_pton(AF_INET, "192.0.2.2", &attr.nexthop);
		attr.mp_nexthop_global_in = attr.nexthop;
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
		snprintfrr(target, sizeof(target), "65001:%d", L3VNI(i));
		ecom = ecommunity_str2com(target, ECOMMUNITY_ROUTE_TARGET, 0);
		encode_encap_extcomm(BGP_ENCAP_TYPE_VXLAN, &val);
		ecommunity_add_val(ecom, &val, true, true);
		encode_rmac_extcomm(&val, &rmac);
		ecommunity_add_val(ecom, &val, true, true);
		bgp_attr_set_ecommunity(&attr, ecommunity_intern(ecom));
		bgp_attr_set_rmac(&attr, &rmac);
		vni2label(kind == HOST ? VNI(DOMAINS + 1) : L3VNI(i), &labels[0]);
		vni2label(L3VNI(i), &labels[1]);
		bgp_update(from, (struct prefix *)&evp, 0, &attr, AFI_L2VPN, SAFI_EVPN,
			   ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &rd, labels, kind == HOST ? 2 : 1, 0,
			   NULL, NULL);
		bgp_attr_unintern_sub(&attr);
	}
	drain();
}

static void tenant_routes_go(int i)
{
	struct prefix_evpn evp;
	struct prefix_rd rd;

	for (enum tenant_kind kind = HOST; kind < TENANT_KINDS; kind++) {
		tenant_route_key(kind, i, &evp, &rd);
		bgp_withdraw(from, (struct prefix *)&evp, 0, AFI_L2VPN, SAFI_EVPN, ZEBRA_ROUTE_BGP,
			     BGP_ROUTE_NORMAL, &rd, NULL, 0);
	}
	drain();
}

/* What the neighbor's routes are in the tables of a bridge domain. */
struct content {
	char text[2048];
	unsigned int count;
};

static void table_read(struct bgp_table *table, struct content *content)
{
	struct fbuf fb = { .buf = content->text, .len = sizeof(content->text) };
	const struct bgp_path_info *pi, *parent;
	struct bgp_dest *dest;
	struct prefix_rd rd;
	mpls_label_t label;

	fb.pos = content->text + strlen(content->text);
	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (pi->peer != from || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				continue;
			label = BGP_PATH_INFO_NUM_LABELS(pi) ? pi->extra->labels->label[0] : 0;
			parent = pi->extra->vrfleak->parent;
			memcpy(&rd, bgp_dest_rd(parent->net), sizeof(rd));
			bprintfrr(&fb, "%pFX of %pFX in %d via %pI4 vni %u%s\n",
				  bgp_dest_get_prefix(dest), parent->net, rd.val[7],
				  &pi->attr->nexthop, label2vni(&label),
				  bgp_path_is_selected(pi) ? " best" : "");
			content->count++;
		}
	}
	given("the content has room", fb.pos < fb.buf + fb.len);
	*fb.pos = '\0';
}

static void domain_read(int i, struct content *content)
{
	const struct evpn_bd *bd = domain(i);

	memset(content, 0, sizeof(*content));
	given("the bridge domain", !!bd);
	table_read(bd->mac_table, content);
	table_read(bd->ip_table, content);
}

/* a MAC, a MAC and its IP address in both tables, an IMET and an A-D per EVI route */
#define WHOLE 5

/* What each one has that was there before the routes. */
static struct content as_received[DOMAINS];

static bool domain_whole(int i)
{
	struct content content;

	domain_read(i, &content);
	if (content.count == WHOLE && !strcmp(content.text, as_received[i].text))
		return true;
	printf("bd%d has\n%sand not\n%s", VNI(i), content.text, as_received[i].text);
	return false;
}

static bool domains_whole(void)
{
	bool whole = true;

	for (int i = 0; i < DOMAINS; i++)
		whole = domain_whole(i) && whole;
	return whole;
}

static bool domain_empty(int i)
{
	struct content content;

	domain_read(i, &content);
	return !content.count;
}

/* a host and an IP prefix */
#define TENANT_WHOLE 2

static struct content tenant_as_received[TENANTS];

static void tenant_read(int i, struct content *content)
{
	memset(content, 0, sizeof(*content));
	given("the instance of the tenant", !!tenant(i));
	table_read(tenant(i)->rib[AFI_IP][SAFI_UNICAST], content);
}

static bool tenant_whole(int i)
{
	struct content content;

	tenant_read(i, &content);
	if (content.count == TENANT_WHOLE && !strcmp(content.text, tenant_as_received[i].text))
		return true;
	printf("T%d has\n%sand not\n%s", i, content.text, tenant_as_received[i].text);
	return false;
}

static bool tenants_whole(void)
{
	bool whole = true;

	for (int i = 0; i < TENANTS; i++)
		whole = tenant_whole(i) && whole;
	return whole;
}

static bool tenants_have(unsigned int count)
{
	struct content content;

	for (int i = 0; i < TENANTS; i++) {
		tenant_read(i, &content);
		if (content.count != count)
			return false;
	}
	return true;
}

static void as_received_read(void)
{
	domains_set(true);
	tenants_set(true);
	bgp_evpn_import_finish(base);
	neighbor_sends_all();
	for (int i = 0; i < DOMAINS; i++) {
		domain_read(i, &as_received[i]);
		given("a bridge domain takes the routes that come", as_received[i].count == WHOLE);
	}
	for (int i = 0; i < TENANTS; i++) {
		tenant_receives(i);
		drain();
		tenant_read(i, &tenant_as_received[i]);
		given("a tenant takes the routes that come",
		      tenant_as_received[i].count == TENANT_WHOLE);
	}
	domains_set(false);
	tenants_set(false);
	drain();
}

static void one_walk(void)
{
	const uint64_t walks = bgp_evpn_import_walks(base);

	domains_set(true);
	check("a bridge domain that is new says that it waits",
	      bgp_evpn_import_open(base) == DOMAINS && bgp_evpn_import_waits(domain(0)));
	check("it has none of the routes yet", domain_empty(0));
	bgp_evpn_import_finish(base);
	check("one walk serves all the bridge domains that wait",
	      bgp_evpn_import_walks(base) == walks + 1);
	check("each has the routes it has when they come after it", domains_whole());
	check("none waits any more",
	      !bgp_evpn_import_open(base) && !bgp_evpn_import_waits(domain(0)));
	domains_set(false);
	drain();
}

static void while_waiting(void)
{
	domains_set(true);
	domain_set(0, false);
	check("a bridge domain that is deleted waits no more",
	      bgp_evpn_import_open(base) == DOMAINS - 1);
	neighbor_takes_back(1);
	bgp_evpn_import_finish(base);
	check("a route that goes in the meantime is not imported", domain_empty(1));
	neighbor_sends(1);
	domain_set(0, true);
	bgp_evpn_import_finish(base);
	check("a bridge domain that comes again gets its routes", domains_whole());
	domains_set(false);
	drain();
}

static bool domains_have(unsigned int count)
{
	struct content content;

	for (int i = 0; i < DOMAINS; i++) {
		domain_read(i, &content);
		if (content.count != count)
			return false;
	}
	return true;
}

/* a VNI of no bridge domain here, whose routes come by its route target alone */
#define OTHER DOMAINS

/* One commit changes the route targets that all the bridge domains import. */
static void other_route_targets(void)
{
	uint64_t walks;

	domains_set(true);
	bgp_evpn_import_finish(base);
	given("the routes", domains_whole());

	walks = bgp_evpn_import_walks(base);
	taken_back = 0;
	configure(DOMAINS, 9999);
	check("a route that is imported before and after stays in zebra", !taken_back);
	bgp_evpn_import_finish(base);
	check("one walk serves all the bridge domains with other route targets",
	      bgp_evpn_import_walks(base) == walks + 1);
	check("each keeps its routes", domains_whole());

	neighbor_sends(OTHER);
	configure(DOMAINS, VNI(OTHER));
	bgp_evpn_import_finish(base);
	check("a new route target brings the routes that came before", domains_have(2 * WHOLE));
	configure(DOMAINS, 0);
	check("the routes of one that goes leave at once", domains_have(WHOLE));
	bgp_evpn_import_finish(base);
	check("and no others", domains_whole());
	neighbor_takes_back(OTHER);
	domains_set(false);
	drain();
}

/* A step of the walk that has time for one route. */
static bool step(void)
{
	struct event ev;

	if (!base->evpn_attachment->t_import)
		return false;
	ev = *base->evpn_attachment->t_import;
	event_cancel(&base->evpn_attachment->t_import);
	memset(&ev.real, 0, sizeof(ev.real));
	ev.yield = 0;
	ev.func(&ev);
	return true;
}

/*
 * act() in the middle of a walk, behind each of its steps, then the walks to
 * their end: ok() holds, and undo() leaves the routes and the settings of before.
 */
static void at_each_place(const char *name, void (*act)(void), bool (*ok)(void),
			  void (*undo)(void), unsigned int stride)
{
	unsigned int bad = 0, ran = 0;

	for (unsigned int place = 0;; place += stride) {
		unsigned int steps = 0;

		domains_set(true);
		tenants_set(true);
		while (steps < place && step())
			steps++;
		if (!bgp_evpn_import_open(base)) {
			domains_set(false);
			tenants_set(false);
			drain();
			break;
		}
		act();
		while (step())
			;
		if (!ok() || bgp_evpn_import_open(base)) {
			printf("%s: not behind step %u\n", name, place);
			bad++;
		}
		ran++;
		undo();
		domains_set(false);
		tenants_set(false);
		drain();
	}
	given("a walk of many steps", ran * stride > DOMAINS * KINDS - stride);
	check(name, !bad);
}

static void nothing(void)
{
}

/* the bridge domain in the middle */
#define ONE 12

static bool others_whole(void)
{
	bool whole = true;

	for (int i = 0; i < DOMAINS; i++)
		if (i != ONE)
			whole = domain_whole(i) && whole;
	return whole;
}

static void one_comes_again(void)
{
	domain_set(ONE, false);
	domain_set(ONE, true);
}

static void one_ends(void)
{
	domain_set(ONE, false);
}

static bool one_ended(void)
{
	return domain_empty(ONE) && !bgp_evpn_import_waits(domain(ONE)) && others_whole();
}

static void routes_go(void)
{
	neighbor_takes_back(ONE);
}

static bool routes_gone(void)
{
	return domain_empty(ONE) && others_whole();
}

static void routes_come(void)
{
	neighbor_sends(ONE);
}

static void routes_come_again(void)
{
	neighbor_takes_back(ONE);
	neighbor_sends(ONE);
}

static void all_routes_go(void)
{
	neighbor_takes_all_back();
}

static bool all_empty(void)
{
	return domains_have(0);
}

static void more_targets(void)
{
	configure(DOMAINS, VNI(OTHER));
}

static bool all_have_more(void)
{
	return domains_have(2 * WHOLE);
}

static void own_targets(void)
{
	configure(DOMAINS, 0);
}

static void between_steps(void)
{
	at_each_place("a walk in steps of one route brings every route", nothing, domains_whole,
		      nothing, 1);
	at_each_place("a bridge domain that comes again during a walk gets its routes",
		      one_comes_again, domains_whole, nothing, 1);
	at_each_place("one that ends during a walk takes nothing from the others", one_ends,
		      one_ended, nothing, 1);
	at_each_place("the routes of an RD go during a walk", routes_go, routes_gone, routes_come,
		      1);
	at_each_place("they come again during a walk", routes_come_again, domains_whole, nothing,
		      1);
	at_each_place("all routes go during a walk", all_routes_go, all_empty, neighbor_sends_all,
		      1);
	neighbor_sends(OTHER);
	at_each_place("the route targets change during a walk", more_targets, all_have_more,
		      own_targets, 9);
	neighbor_takes_back(OTHER);
}

/* In one commit the route targets change to others and back, and a route goes in between. */
static void there_and_back(void)
{
	struct content content;

	domains_set(true);
	bgp_evpn_import_finish(base);
	bgp_evpn_hold_take();
	configure(DOMAINS, -VNI(OTHER));
	withdraw(MACIP, ONE);
	configure(DOMAINS, 0);
	bgp_evpn_hold_release();
	bgp_evpn_import_finish(base);
	domain_read(ONE, &content);
	check("a route that goes while the route targets are others is gone",
	      content.count == WHOLE - 2 && others_whole());
	receive(MACIP, ONE);
	check("and comes back", domains_whole());
	domains_set(false);
	drain();
}

/* In one commit the route targets change to others and back, and a route moves in between. */
static void there_and_moved(void)
{
	struct content content;

	domains_set(true);
	bgp_evpn_import_finish(base);
	bgp_evpn_hold_take();
	configure(DOMAINS, -VNI(OTHER));
	check("the routes that no route target names leave in the middle of a commit",
	      domains_have(0));
	via = "192.0.2.3";
	receive(AD, ONE);
	configure(DOMAINS, 0);
	bgp_evpn_hold_release();
	bgp_evpn_import_finish(base);
	domain_read(ONE, &content);
	check("one that moves while the route targets are others is there once",
	      content.count == WHOLE && strstr(content.text, via) && others_whole());
	via = "192.0.2.2";
	receive(AD, ONE);
	check("and moves back", domains_whole());
	domains_set(false);
	drain();
}

/* One commit gives a bridge domain other route targets and takes it out of service. */
static void other_targets_and_out(void)
{
	domains_set(true);
	bgp_evpn_import_finish(base);
	bgp_evpn_hold_take();
	configure(DOMAINS, 9999);
	domain_set(ONE, false);
	bgp_evpn_hold_release();
	check("one that is out of service does not wait for routes",
	      !bgp_evpn_import_waits(domain(ONE)) && bgp_evpn_import_open(base) == DOMAINS - 1);
	bgp_evpn_import_finish(base);
	check("and gets none", domain_empty(ONE));
	configure(DOMAINS, 0);
	domain_set(ONE, true);
	bgp_evpn_import_finish(base);
	check("it gets them when it is in service again", domains_whole());
	domains_set(false);
	drain();
}

/* The selections of a bridge domain run once more, as another path of a route brings them. */
static void selections_again(struct evpn_bd *bd)
{
	struct bgp_table *tables[] = { bd->mac_table, bd->ip_table };
	struct bgp_dest *dest;

	for (size_t i = 0; i < array_size(tables); i++)
		for (dest = bgp_table_top(tables[i]); dest; dest = bgp_route_next(dest))
			if (bgp_dest_selected(dest))
				evpn_route_select_install(base, bd, dest, bgp_dest_selected(dest));
}

/* A neighbor takes each path of an EVPN route. None is sent from the tables of a domain. */
static void selected_with_addpath(void)
{
	domains_set(true);
	bgp_evpn_import_finish(base);
	/* what bgp_addpath_type_changed() counts, without the reset of the session */
	base->tx_addpath.total_peercount[AFI_L2VPN][SAFI_EVPN]++;
	told = 0;
	selections_again(domain(ONE));
	check("with Add-Path zebra hears nothing of routes that stay as they are", told == 0);
	via = "192.0.2.3";
	receive(MAC, ONE);
	check("and it hears of one that moves", told == 1);
	via = "192.0.2.2";
	receive(MAC, ONE);
	check("which moves back", told == 2 && domains_whole());
	base->tx_addpath.total_peercount[AFI_L2VPN][SAFI_EVPN]--;
	domains_set(false);
	drain();
}

/* The tenants. */

static void tenants_one_walk(void)
{
	uint64_t walks;

	/* the first one brings this node its tunnel address, which walks once */
	domains_set(true);
	walks = walks_now();
	tenants_set(true);
	check("a tenant that is new waits as a bridge domain does",
	      bgp_evpn_import_open(base) == DOMAINS + TENANTS);
	check("and has none of the routes yet", tenants_have(0));
	bgp_evpn_import_finish(base);
	check("one walk serves all the bridge domains and tenants that wait",
	      walks_now() == walks + 1);
	drain();
	check("each bridge domain has the routes it has when they come after it", domains_whole());
	check("each tenant too", tenants_whole());
	check("no tenant waits any more", !bgp_evpn_import_open(base));

	walks = walks_now();
	tenants_set(true);
	check("tenants that zebra tells again keep their routes", tenants_whole());
	bgp_evpn_import_finish(base);
	check("one walk serves all of them", walks_now() == walks + 1);

	walks = walks_now();
	tenants_set(false);
	check("a tenant that ends has no routes at once", tenants_have(0));
	check("and walks over no route of the others", walks_now() == walks);
	drain();
	domains_set(false);
	drain();
}

static bool tenant_empty(int i)
{
	struct content content;

	tenant_read(i, &content);
	return !content.count;
}

static void tenants_while_waiting(void)
{
	tenants_set(true);
	tenant_set(0, false);
	check("a tenant that is deleted waits no more", bgp_evpn_import_open(base) == TENANTS - 1);
	tenant_routes_go(1);
	bgp_evpn_import_finish(base);
	check("a tenant's route that goes in the meantime is not imported", tenant_empty(1));
	tenant_receives(1);
	tenant_set(0, true);
	check("a tenant that comes again waits again", bgp_evpn_import_open(base) == 1);
	bgp_evpn_import_finish(base);
	drain();
	check("and gets its routes", tenants_whole());
	tenants_set(false);
	drain();

	/* the configuration takes it away */
	tenants_set(true);
	tenant_left_out = 2;
	configure(DOMAINS, 0);
	check("a tenant that is taken out of the configuration waits no more",
	      bgp_evpn_import_open(base) == TENANTS - 1);
	bgp_evpn_import_finish(base);
	tenant_left_out = -1;
	configure(DOMAINS, 0);
	tenants_set(true);
	bgp_evpn_import_finish(base);
	drain();
	check("its successor gets its routes", tenants_whole());
	tenants_set(false);
	drain();
}

/* Of the tenant's own route targets and of the first tenant's. */
static void tenants_other_targets(void)
{
	uint64_t walks;

	tenants_set(true);
	tenant_targets = L3VNI(0);
	configure(DOMAINS, 0);
	bgp_evpn_import_finish(base);
	drain();
	check("route targets that change while the tenants wait bring their routes",
	      tenant_whole(0) && !bgp_evpn_import_open(base));
	tenant_targets = 0;
	walks = walks_now();
	configure(DOMAINS, 0);
	check("the routes of a route target that goes leave with the commit", tenants_whole());
	bgp_evpn_import_finish(base);
	check("one walk serves all the tenants with other route targets", walks_now() == walks + 1);
	drain();
	check("and they have their own", tenants_whole());
	tenants_set(false);
	drain();
}

/* the tenant in the middle */
#define TENANT 2

static bool all_whole(void)
{
	drain();
	return domains_whole() && tenants_whole();
}

static bool tenant_empty_others_whole(void)
{
	bool whole = true;

	drain();
	for (int i = 0; i < TENANTS; i++)
		if (i != TENANT)
			whole = tenant_whole(i) && whole;
	return whole && tenant_empty(TENANT) && domains_whole();
}

static void tenant_comes_again(void)
{
	tenant_set(TENANT, false);
	tenant_set(TENANT, true);
}

static void tenant_ends(void)
{
	tenant_set(TENANT, false);
}

static void tenant_loses_routes(void)
{
	tenant_routes_go(TENANT);
}

static void tenant_routes_come(void)
{
	tenant_receives(TENANT);
}

static void tenant_routes_come_again(void)
{
	tenant_routes_go(TENANT);
	tenant_receives(TENANT);
}

/* The host and the prefix of the first tenant are of another RD than its own. */
static void tenants_more_targets(void)
{
	tenant_targets = L3VNI(0);
	configure(DOMAINS, 0);
}

static bool tenants_have_more(void)
{
	struct content content;

	drain();
	for (int i = 1; i < TENANTS; i++) {
		tenant_read(i, &content);
		if (content.count != 2 * TENANT_WHOLE)
			return false;
	}
	return tenant_whole(0) && domains_whole();
}

static void tenants_own_targets(void)
{
	tenant_targets = 0;
	configure(DOMAINS, 0);
}

static void there_and_back_again(void)
{
	tenants_more_targets();
	tenants_own_targets();
}

static void tenants_between_steps(void)
{
	at_each_place("a walk in steps brings the tenants every route", nothing, all_whole,
		      nothing, 1);
	at_each_place("a tenant that comes again during a walk gets its routes",
		      tenant_comes_again, all_whole, nothing, 1);
	at_each_place("a tenant that ends during a walk takes nothing from the others",
		      tenant_ends, tenant_empty_others_whole, nothing, 1);
	at_each_place("the routes of a tenant go during a walk", tenant_loses_routes,
		      tenant_empty_others_whole, tenant_routes_come, 1);
	at_each_place("the routes of a tenant come again during a walk", tenant_routes_come_again,
		      all_whole, nothing, 1);
	at_each_place("the tenants' route targets change during a walk", tenants_more_targets,
		      tenants_have_more, tenants_own_targets, 9);
	at_each_place("they change there and back during a walk", there_and_back_again, all_whole,
		      nothing, 9);
}

static int64_t waits_ms(void)
{
	return event_timer_remain_msec(base->evpn_attachment->t_import);
}

/*
 * Tenants that come one behind the other for as long as many walks take: the walks
 * do not take all the time of bgpd, and one that comes alone does not wait for that.
 */
static void walks_rest(void)
{
	struct timeval begin;
	int64_t took;

	/* the longest time that the walk of the cases before leaves behind it */
	usleep(1000 * 1000);
	tenants_set(true);
	check("the first tenants wait for the others of their commit alone", waits_ms() <= 10);
	copy_takes = 5000;
	monotime(&begin);
	while (step())
		;
	took = monotime_since(&begin, NULL) / 1000;
	copy_takes = 0;
	given("a walk that takes its time", took >= 30);
	tenant_comes_again();
	check("a walk right behind another one leaves more time than that took", waits_ms() > took);
	check("and not more than a second", waits_ms() <= 1000);
	usleep(5000 * took);
	tenant_set(TENANT, false);
	event_cancel(&base->evpn_attachment->t_import);
	tenant_set(TENANT, true);
	check("one that comes a while behind a walk waits no longer than the first",
	      waits_ms() <= 10);
	bgp_evpn_import_finish(base);
	drain();
	check("and has its routes", tenants_whole());
	tenants_set(false);
	drain();
}

/*
 * The step that the last walk left in the queue runs and begins no walk: a timer does. The
 * walks to their end then.
 */
static bool next_walk_is_timed(void)
{
	const uint64_t walks = bgp_evpn_import_walks(base);
	bool timed;

	given("a step is queued", step());
	timed = base->evpn_attachment->t_import &&
		base->evpn_attachment->t_import->type == EVENT_TIMER && waits_ms() > 0 &&
		bgp_evpn_import_walks(base) == walks;
	bgp_evpn_import_finish(base);
	return timed;
}

/* Nobody is left whom a walk serves, between two of its steps, and others wait. */
static void walk_ends_early(void)
{
	domains_set(true);
	bgp_evpn_import_finish(base);
	tenants_set(true);
	given("the first step", step() && bgp_evpn_import_open(base) == TENANTS);
	/* zebra tells them once more */
	tenants_set(true);
	check("a walk whose tenants all ask again leaves time in front of the next",
	      next_walk_is_timed());
	check("and the next brings their routes", all_whole());
	tenants_set(false);

	for (int i = 0; i < TENANTS; i++)
		if (i != TENANT)
			tenant_set(i, true);
	given("the first step", step() && bgp_evpn_import_open(base) == TENANTS - 1);
	tenant_set(TENANT, true);
	for (int i = 0; i < TENANTS; i++)
		if (i != TENANT)
			tenant_set(i, false);
	check("so does one whose tenants all end", next_walk_is_timed());
	drain();
	check("and the one that waits has its routes", tenant_whole(TENANT));
	tenant_set(TENANT, false);
	domains_set(false);

	domain_set(ONE, true);
	given("the first step", step() && bgp_evpn_import_open(base) == 1);
	configure(DOMAINS, 9999);
	check("so does one whose bridge domain asks again", next_walk_is_timed());
	configure(DOMAINS, 0);
	bgp_evpn_import_finish(base);
	check("which has its routes too", domain_whole(ONE));
	domain_set(ONE, false);
	drain();
}

/*
 * The domain leaves the instance and is back, at each place of a walk. All that it has
 * there ends with it and comes anew.
 */
static void domain_leaves(void)
{
	unsigned int bad = 0, places = 0;
	bool done = false;

	for (unsigned int place = 0; !done; place += 7, places++) {
		domains_set(true);
		tenants_set(true);
		for (unsigned int steps = 0; steps < place && step(); steps++)
			;
		done = !bgp_evpn_import_open(base);
		if (!done) {
			transport_off = true;
			configure(DOMAINS, 0);
			bad += bgp_evpn_import_open(base) != 0;
			transport_off = false;
			configure(DOMAINS, 0);
			domains_set(true);
			tenants_set(true);
			bad += bgp_evpn_import_open(base) != DOMAINS + TENANTS;
			while (step())
				;
			bad += !all_whole();
		}
		domains_set(false);
		tenants_set(false);
		drain();
	}
	given("a walk of many places", places > 10);
	check("a domain that leaves in a walk and is back has all its routes", !bad);
}

/* The neighbor of base sends from now on. */
static void neighbor_is_there(void)
{
	union sockunion su;

	str2sockunion("192.0.2.2", &su);
	from = peer_lookup(base, &su);
	given("the neighbor", !!from);
	/* what its session would have brought */
	from->connection->status = Established;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
}

/* The copies of routes that another neighbor sent than that of the transport. */
static unsigned int copies_of_others(void)
{
	const struct bgp_path_info *pi;
	struct bgp_dest *dest;
	unsigned int count = 0;

	for (int i = 0; i <= READER; i++) {
		if (!tenant(i))
			continue;
		dest = bgp_table_top(tenant(i)->rib[AFI_IP][SAFI_UNICAST]);
		for (; dest; dest = bgp_route_next(dest))
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
				count += !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
					 pi->peer != from;
	}
	return count;
}

/* The reader has the routes of the first tenant, whose route target it names. */
static struct content reader_as_received;

static bool reader_whole(void)
{
	struct content content;

	tenant_read(READER, &content);
	if (content.count == TENANT_WHOLE && !strcmp(content.text, reader_as_received.text))
		return true;
	printf("T%d has\n%sand not\n%s", READER, content.text, reader_as_received.text);
	return false;
}

/* What the domain runs over is another instance, whose neighbor sends the same routes. */
static void instance_taken(const char *name)
{
	underlay = name;
	configure(DOMAINS, 0);
	neighbor_is_there();
	neighbor_sends_all();
	for (int i = 0; i < TENANTS; i++)
		tenant_receives(i);
}

static void default_taken(void)
{
	instance_taken(VRF_DEFAULT_NAME);
}

static void spine_taken(void)
{
	spine_there = true;
	instance_taken("spine");
}

/* One commit: the domain takes vrf default, and the instance it ran over ends. */
static void spine_ends_in_the_commit(void)
{
	spine_there = false;
	default_taken();
	given("the instance has ended", !bgp_lookup_by_name("spine"));
}

/* The instance is deleted, and the next commit gives the domain another one. */
static void spine_is_deleted(void)
{
	bgp_delete(base);
	given("the domain runs over nothing", !model_evpn_instance());
	for (int i = 0; i <= READER; i++)
		given("no tenant waits",
		      !tenant(i) || tenant(i)->evpn_info->tenant_import.state == EVPN_IMPORT_DONE);
	spine_ends_in_the_commit();
}

static void tenant_instance_ends(void)
{
	tenant_left_out = TENANT;
	configure(DOMAINS, 0);
	given("the instance has ended", !tenant(TENANT));
	tenant_left_out = -1;
	configure(DOMAINS, 0);
	tenant_set(TENANT, true);
}

/*
 * before() says where the domain runs, act() moves it at each place of a walk, where
 * tenants wait or are walked. zebra tells what it has anew where the domain runs then,
 * and it has nothing to tell of the reader.
 */
static void domain_moves(const char *name, void (*before)(void), void (*act)(void))
{
	unsigned int bad = 0, places = 0;
	bool done = false;

	for (unsigned int place = 0; !done; place += 7, places++) {
		before();
		reader_there = true;
		configure(DOMAINS, 0);
		domains_set(true);
		tenants_set(true);
		for (unsigned int steps = 0; steps < place && step(); steps++)
			;
		/* some have passed the first walk and wait again */
		if (place % 2)
			tenant_comes_again();
		done = !bgp_evpn_import_open(base);
		act();
		domains_set(true);
		tenants_set(true);
		while (step())
			;
		if (!all_whole() || !reader_whole() || copies_of_others() ||
		    bgp_evpn_import_open(base)) {
			printf("%s: not behind step %u\n", name, place);
			bad++;
		}
		domains_set(false);
		tenants_set(false);
		reader_there = false;
		configure(DOMAINS, 0);
	}
	given("a walk of many places", places > 10);
	check(name, !bad);
}

static void domain_goes_back(void)
{
	transport_off = true;
	configure(DOMAINS, 0);
	transport_off = false;
	configure(DOMAINS, 0);
}

static void domain_moves_cases(void)
{
	reader_there = true;
	configure(DOMAINS, 0);
	bgp_evpn_import_finish(base);
	for (int i = 0; i < TENANTS; i++)
		tenant_routes_go(i);
	for (int i = 0; i < TENANTS; i++)
		tenant_receives(i);
	tenant_read(READER, &reader_as_received);
	given("the reader has routes", reader_as_received.count == TENANT_WHOLE);

	domain_moves("each has its routes behind a domain that was away", nothing,
		     domain_goes_back);
	domain_moves("each has those of the instance that the domain takes in its place",
		     default_taken, spine_taken);
	domain_moves("and those of the one before when it takes that again", spine_taken,
		     default_taken);
	domain_moves("each has its routes when the instance ends with the commit", spine_taken,
		     spine_ends_in_the_commit);
	domain_moves("and when it is deleted in front of the commit", spine_taken,
		     spine_is_deleted);
	domain_moves("a tenant whose own instance ended has its routes again", nothing,
		     tenant_instance_ends);
}

static void start(void)
{
	vrf_enable(vrf_get(SPINE_ID, "spine"));
	for (int i = 0; i <= READER; i++) {
		char name[16];

		snprintfrr(name, sizeof(name), "T%d", i);
		vrf_enable(vrf_get(VRF_ID(i), name));
	}
	configure(DOMAINS, 0);
	neighbor_is_there();
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	model_process_startup();
	start();

	as_received_read();
	one_walk();
	while_waiting();
	other_route_targets();
	between_steps();
	there_and_back();
	there_and_moved();
	other_targets_and_out();
	selected_with_addpath();
	tenants_one_walk();
	tenants_while_waiting();
	tenants_other_targets();
	tenants_between_steps();
	walks_rest();
	walk_ends_early();
	domain_leaves();
	domain_moves_cases();

	/* the instance ends in the middle of a walk, two wait for the next */
	domains_set(true);
	tenants_set(true);
	for (int i = 0; i < 2 * KINDS; i++)
		given("a step", step());
	one_comes_again();
	tenant_comes_again();
	check("a walk is on its way and two wait for the next",
	      bgp_evpn_import_open(base) == DOMAINS + TENANTS);
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	model_committed(NULL);
	vrf_delete(vrf_lookup_by_id(SPINE_ID));
	for (int i = 0; i <= READER; i++) {
		struct vrf *vrf = vrf_lookup_by_id(VRF_ID(i));
		struct bgp *held = vrf->info;

		vrf_delete(vrf);
		if (held)
			bgp_unlock(held);
	}
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
