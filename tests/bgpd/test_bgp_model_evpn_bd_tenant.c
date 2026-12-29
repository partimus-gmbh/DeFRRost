// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which IP-VRF a model bridge domain is linked to, through commits of a
 * model bgpd (test_bgp_model_process.h) and zebra's messages: the one of
 * the vrf entry the bridge domain names, while bgpd has published both and
 * the bridge domain has a routed interface, and none else. A bridge domain
 * without a vrf has no tenant: it is linked to none, wherever its SVI is.
 *
 * vrf default 65001 may have the L3VNI 4000, the tenants RED (VRF id 10)
 * and BLUE (id 11) the L3VNIs 4001 and 4002, each with its own instance.
 * bd100, bd200 and bd300 have the VNIs of their names. The connection to
 * zebra is a flag and the requests of replays are recorded. Each case
 * starts from an empty configuration, and with every look at a link the
 * lists of all instances are compared with the links of the bridge domains.
 *
 * The cases:
 * - a bridge domain without a vrf and with vrf default, its SVI in the
 *   default VRF: the L3VNI before and after it, the vrf taken and given by a
 *   commit, the L3VNI gone and back; its SVI in RED, no SVI; whether its host
 *   resolves the gateway IP of a prefix route of the default VRF;
 * - a tenant's bridge domain: its SVI and VRF changed by one message, the
 *   L3VNI withdrawn, its tenant changed, its tenant's instance ended;
 * - zebra connected again: with the same state in both orders, with an L3VNI
 *   that a commit declared or changed while zebra was away: the bridge domain
 *   is linked to it at its own add, not before;
 * - a gateway IP of a prefix route that a local MAC/IP route alone makes
 *   known: resolved exactly while the bridge domain is linked and routed;
 * - two tenants, each with a Linux VRF of the other's name;
 * - the EVPN instance made again: a VNI zebra has not added to it yet;
 * - states made by hand that no message of zebra leads to: the instance of
 *   the tenant is ending, the VRF id of the tenant leads to no instance;
 * - an L3VNI's add visits the bridge domains of its own tenant only and
 *   searches its instance once;
 * - the router MAC written on the endpoint of a bridge domain is one that this
 *   node announces exactly while its MAC/IP routes have a router MAC, and each
 *   change of that asks for a new gathering: every two events from two starts;
 * - while no router MAC is written, all bridge domains and L3VNIs that go and
 *   come ask for no gathering, and the first MAC that is written later does.
 * The program ends with bridge domains linked.
 */

#include <zebra.h>

#include "darr.h"
#include "linklist.h"
#include "monotime.h"
#include "nexthop.h"
#include "printfrr.h"
#include "vrf.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_gateway_owner.h"
#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_model_evpn_bd_tenant.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define RED_ID	    10
#define BLUE_ID	    11
#define RED_ID_NEXT 12

/* the VRF ids and the L3VNIs of the tenants T0, T1, ... of the walk */
#define MANY_ID	   100
#define MANY_L3VNI 10000

/* the SVI of a bridge domain as zebra names it */
#define SVI(vni) ((ifindex_t)(vni) + 1000)

static struct bgp *base;
static int failed;

/* a tenant of the tree of the next commit: its L3VNI, 0 for no IP-VRF */
struct tenant {
	const char *name;
	vrf_id_t vrf_id;
	vni_t l3vni;
	/* without its BGP instance */
	bool no_bgp;
	/* the name of its Linux VRF, NULL: its own */
	const char *linux_vrf;
	/* its MAC/IP routes go out without the L3 attributes */
	bool asymmetric;
};
static struct tenant dflt = { .name = "default", .vrf_id = VRF_DEFAULT };
static struct tenant red = { .name = "RED", .vrf_id = RED_ID };
static struct tenant blue = { .name = "BLUE", .vrf_id = BLUE_ID };

static const char *linux_vrf(const struct tenant *tenant)
{
	return tenant->linux_vrf ? tenant->linux_vrf : tenant->name;
}

/* a bridge domain of the tree: whether it is there, its vrf (NULL: none) */
struct domain {
	vni_t vni;
	bool there;
	const char *vrf;
};
static struct domain bds[] = { { .vni = 100 }, { .vni = 200 }, { .vni = 300 } };

/* the tree of many tenants in place of the ones above: tenants, bridge domains of each */
static unsigned int many_tenants;
static unsigned int many_bds;

/* the connection to zebra, and the last id of a request of a full replay */
static bool connected = true;
static uint32_t full_id;

/* the links made and ended, and the bridge domains visited by walks of all */
static unsigned int nlinked;
static unsigned int nunlinked;
static unsigned int visited;
/* the searches of an instance by its name, each a walk of all instances */
static unsigned int searches;
/* the VNIs looked up since lookups_on was set, in their order */
static bool lookups_on;
static vni_t looked_up[256];
static unsigned int nlooked_up;

/* the router MAC on the endpoint of the bridge domains that zebra adds */
static struct ethaddr endpoint_mac;
/* a new gathering of the announced router MACs was asked for */
static unsigned int gatherings_asked;
/* whether the last gathering found one */
static bool any_announced;
/* the router MAC on the endpoint of the tenants whose L3VNI zebra adds */
static struct ethaddr tenant_mac;

/* the tree of the next commit as JSON */
static char tree[1024 * 1024];
static size_t tree_len;

void __wrap_bgp_mac_announced_ask(void)
{
	gatherings_asked++;
}

bool __wrap_bgp_mac_announced_any(void)
{
	return any_announced;
}

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return connected;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
	if (scope == ZAPI_EVPN_REPLAY_ALL)
		full_id = id;
}

void __wrap_bgp_evpn_es_evi_vrf_ref(struct evpn_bd *vpn)
{
	nlinked++;
	__real_bgp_evpn_es_evi_vrf_ref(vpn);
}

void __wrap_bgp_evpn_es_evi_vrf_deref(struct evpn_bd *vpn)
{
	nunlinked++;
	__real_bgp_evpn_es_evi_vrf_deref(vpn);
}

void __wrap_hash_iterate(struct hash *hash, void (*func)(struct hash_bucket *, void *), void *arg)
{
	if (base && base->evpn_attachment && hash == base->evpn_attachment->bds)
		visited += hashcount(hash);
	__real_hash_iterate(hash, func, arg);
}

struct bgp *__wrap_bgp_lookup_vrf_instance(const char *name, bool filter_auto)
{
	searches++;
	return __real_bgp_lookup_vrf_instance(name, filter_auto);
}

struct evpn_bd *__wrap_evpn_bd_lookup(struct bgp *bgp, vni_t vni)
{
	if (lookups_on && nlooked_up < array_size(looked_up))
		looked_up[nlooked_up++] = vni;
	return __real_evpn_bd_lookup(bgp, vni);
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

static void tree_add(const char *format, ...) PRINTFRR(1, 2);
static void tree_add(const char *format, ...)
{
	va_list args;
	ssize_t len;

	va_start(args, format);
	len = vsnprintfrr(tree + tree_len, sizeof(tree) - tree_len, format, args);
	va_end(args);
	assert(len >= 0 && (size_t)len < sizeof(tree) - tree_len);
	tree_len += len;
}

/* The bridge domain of vni, of the vrf entry vrf (NULL: without a vrf). */
static void tree_add_bd(vni_t vni, const char *vrf, bool first)
{
	tree_add("%s{\"name\":\"bd%u\",", first ? "" : ",", vni);
	if (vrf)
		tree_add("\"vrf\":\"%s\",", vrf);
	tree_add("\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":%u}}]}", vni);
}

/* The vrf entry of tenant: its instance and, with an L3VNI, its IP-VRF. */
static void tree_add_tenant(const struct tenant *tenant)
{
	bool is_default = tenant->vrf_id == VRF_DEFAULT;

	tree_add("%s{\"name\":\"%s\",", is_default ? "" : ",", tenant->name);
	if (is_default)
		tree_add("\"type\":\"shared\"");
	else
		tree_add("\"linux-vrf\":\"%s\",\"type\":\"tenant\"", linux_vrf(tenant));
	if (!tenant->no_bgp)
		tree_add(",\"frr-bgp:bgp\":{\"autonomous-system\":65001%s}",
			 is_default ? ",\"router-id\":\"10.0.0.1\"" : "");
	if (tenant->l3vni)
		tree_add(",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"dc\",\"evpn\":{"
			 "\"l3vni\":%u%s}}]}",
			 tenant->l3vni,
			 tenant->asymmetric ? ",\"rt2-irb-model\":{\"send\":\"asymmetric-only\"}"
					    : "");
	tree_add("}");
}

static vni_t many_vni(unsigned int t, unsigned int b)
{
	return 20000 + t * many_bds + b;
}

static struct tenant many_tenant(unsigned int t, char name[static 16])
{
	snprintfrr(name, 16, "T%u", t);
	return (struct tenant){ .name = name, .vrf_id = MANY_ID + t, .l3vni = MANY_L3VNI + t };
}

static void commit(void)
{
	struct tenant tenant;
	bool first = true;
	char name[16];

	tree_len = 0;
	tree_add("{\"frr-services:services\":{\"domain\":[");
	tree_add("{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}");
	tree_add("],\"vpls\":[");
	for (size_t i = 0; i < array_size(bds); i++) {
		if (!bds[i].there)
			continue;
		tree_add_bd(bds[i].vni, bds[i].vrf, first);
		first = false;
	}
	for (unsigned int t = 0; t < many_tenants; t++) {
		tenant = many_tenant(t, name);
		for (unsigned int b = 0; b < many_bds; b++) {
			tree_add_bd(many_vni(t, b), tenant.name, first);
			first = false;
		}
	}
	tree_add("]},\"frr-vrf:vrf\":[");
	tree_add_tenant(&dflt);
	tree_add_tenant(&red);
	tree_add_tenant(&blue);
	for (unsigned int t = 0; t < many_tenants; t++) {
		tenant = many_tenant(t, name);
		tree_add_tenant(&tenant);
	}
	tree_add("]}");
	if (!model_committed(tree)) {
		printf("refused: %s\n", model_refusal());
		exit(2);
	}
	base = bgp_get_default();
}

/* The bridge domain of vni in the next commit, of the vrf entry vrf. */
static void declare(vni_t vni, const char *vrf)
{
	for (size_t i = 0; i < array_size(bds); i++) {
		if (bds[i].vni != vni)
			continue;
		bds[i].there = true;
		bds[i].vrf = vrf;
	}
}

static struct bgp *instance(const struct tenant *tenant)
{
	return tenant->vrf_id == VRF_DEFAULT ? bgp_get_default()
					     : bgp_lookup_by_name_filter(linux_vrf(tenant), false);
}

/* The name of zebra's instance of the bridge domain vni, declared as the tree has it. */
static struct zapi_evpn_name name_of_bd(vni_t vni)
{
	struct zapi_evpn_name name;
	char vpls[16], vrf[16] = "";

	if (vni >= many_vni(0, 0))
		snprintfrr(vrf, sizeof(vrf), "T%u", (vni - many_vni(0, 0)) / many_bds);
	for (size_t i = 0; i < array_size(bds); i++)
		if (bds[i].vni == vni && bds[i].vrf)
			strlcpy(vrf, bds[i].vrf, sizeof(vrf));
	snprintfrr(vpls, sizeof(vpls), "bd%u", vni);
	zapi_evpn_name_l2(&name, "dc", vpls, vrf, vni);
	return name;
}

/* zebra's add of vni with the SVI svi (0: none) in the VRF vrf_id, and its delete. */
static void add_svi(vni_t vni, ifindex_t svi, vrf_id_t vrf_id)
{
	struct zapi_evpn_name name = name_of_bd(vni);
	struct zapi_evpn_l2_said said;
	struct in_addr mcast = {};
	struct ipaddr vtep;

	str2ipaddr("10.0.0.1", &vtep);
	/* zebra has the commit that bgpd has */
	said = *l2_said_in(&name, bgp_model_evpn_vni_vrf(vni), &vtep, vrf_id, mcast, svi);
	said.router_mac = endpoint_mac;
	bgp_model_evpn_vni_add(base, &name, &said);
}

static void add(vni_t vni, vrf_id_t vrf_id)
{
	add_svi(vni, SVI(vni), vrf_id);
}

static void del(vni_t vni)
{
	struct zapi_evpn_name name = name_of_bd(vni);

	bgp_model_evpn_vni_del(base, &name);
}

/* zebra's add of tenant's L3VNI, and its delete. */
static void l3vni_add(const struct tenant *tenant)
{
	struct zapi_evpn_name name;
	struct ethaddr vrr_rmac = { .octet = { 0x02, 0, 0, 0, 2, 1 } };
	struct ipaddr originator;

	str2ipaddr("10.0.0.1", &originator);
	zapi_evpn_name_l3(&name, "dc", tenant->name, tenant->l3vni);
	bgp_model_evpn_l3vni_add(&name, tenant->vrf_id,
				 &(const struct zapi_evpn_l3_said){ .source = originator,
								    .own = vrr_rmac,
								    .router_mac = tenant_mac });
}

static void l3vni_del(const struct tenant *tenant)
{
	struct zapi_evpn_name name;

	zapi_evpn_name_l3(&name, "dc", tenant->name, tenant->l3vni);
	bgp_model_evpn_l3vni_del(&name, tenant->vrf_id);
}

/* bgpd connected to zebra again, in bgp_zebra_connected()'s order. */
static void reconnect(void)
{
	struct listnode *node;
	struct bgp *bgp;

	connected = true;
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		if (IS_BGP_INST_KNOWN_TO_ZEBRA(bgp))
			bgp_evpn_zebra_connected(bgp);
	bgp_model_evpn_zebra_connected();
}

/* The DONE of the last full request, complete, and the echo of its SYNC. */
static void echo(void)
{
	given("the DONE of the full replay taken",
	      bgp_model_evpn_replay_all_done(base->vrf_id, 1, true, full_id));
	bgp_evpn_zebra_replay_done(base, true);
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

static bool live(vni_t vni)
{
	struct evpn_bd *vpn = evpn_bd_lookup(base, vni);

	return vpn && evpn_bd_is_live(vpn);
}

/*
 * vni is linked to the IP-VRF of tenant (NULL: to none), and the lists of
 * all instances hold exactly the bridge domains linked to them, each once.
 */
static bool linked(vni_t vni, const struct tenant *tenant)
{
	struct evpn_bd *vpn = evpn_bd_lookup(base, vni), *member;
	struct listnode *node, *inner;
	unsigned int listed = 0;
	struct bgp *bgp;

	given("bgpd has the VNI", vpn != NULL);
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (!bgp->l2vnis)
			continue;
		for (ALL_LIST_ELEMENTS_RO(bgp->l2vnis, inner, member)) {
			if (member->bgp_vrf != bgp)
				return false;
			if (member == vpn)
				listed++;
		}
	}
	if (listed != (vpn->bgp_vrf ? 1 : 0))
		return false;
	return vpn->bgp_vrf == (tenant ? instance(tenant) : NULL);
}

static void counts_reset(void)
{
	nlinked = 0;
	nunlinked = 0;
	visited = 0;
	searches = 0;
}

/*
 * A host of bd100 that zebra reported resolves a gateway IP of a received
 * prefix route of tenant: nht resolves the address over bd100's SVI.
 */
static bool resolves_gateway(const struct tenant *tenant)
{
	struct bgp_nexthop_cache bnc = { .bgp = instance(tenant),
					 .answer_place.kind = ZAPI_NHT_PLACE_BD };
	struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 3, 1 } };
	struct ipaddr ip;
	esi_t esi = {};
	bool bound;

	str2ipaddr("10.10.100.11", &ip);
	str2prefix("10.10.100.11/32", &bnc.prefix);
	given("bd100 has a name", bgp_model_evpn_vni_name(100, &bnc.answer_place.bd));
	given("the host added", bgp_evpn_local_macip_add(base, 100, &mac, &ip, 0, 0, 0, &esi) == 0);
	return bgp_evpn_gateway_place(&bnc, &bound) == EVPN_GW_PLACE_LINKED && bound;
}

/* Everything of the case before gone; the first commit is the case's. */
static void fresh(void)
{
	given("the empty configuration", model_committed(NULL));
	base = NULL;
	vrf_gone("RED");
	vrf_gone("BLUE");
	vrf_enable(vrf_get(RED_ID, "RED"));
	vrf_enable(vrf_get(BLUE_ID, "BLUE"));
	for (size_t i = 0; i < array_size(bds); i++) {
		bds[i].there = false;
		bds[i].vrf = NULL;
	}
	dflt.l3vni = 4000;
	red.l3vni = 4001;
	blue.l3vni = 4002;
	red.no_bgp = false;
	red.vrf_id = RED_ID;
	red.linux_vrf = NULL;
	red.asymmetric = false;
	blue.vrf_id = BLUE_ID;
	blue.linux_vrf = NULL;
	many_tenants = 0;
	connected = true;
}

/* bd100 of the vrf entry vrf alone, zebra's replay of nothing over. */
static void fresh_bd100(const char *vrf)
{
	fresh();
	declare(100, vrf);
	commit();
	echo();
}

/* A bridge domain without a vrf, and with vrf default, beside the default VRF's L3VNI. */
static void default_cases(void)
{
	fresh_bd100(NULL);
	l3vni_add(&dflt);
	add(100, VRF_DEFAULT);
	given("bd100 live, the L3VNI of default published",
	      live(100) && instance(&dflt)->l3vni == 4000);
	check("without a vrf, added after the L3VNI of default: linked to none", linked(100, NULL));
	check("without a vrf: its host resolves no gateway IP of vrf default",
	      !resolves_gateway(&dflt));

	fresh_bd100(NULL);
	add(100, VRF_DEFAULT);
	l3vni_add(&dflt);
	given("bd100 live, the L3VNI of default published",
	      live(100) && instance(&dflt)->l3vni == 4000);
	check("without a vrf, added before the L3VNI of default: linked to none",
	      linked(100, NULL));
	l3vni_del(&dflt);
	given("the L3VNI of default withdrawn", instance(&dflt)->l3vni == 0);
	check("without a vrf, the L3VNI of default withdrawn: linked to none", linked(100, NULL));
	l3vni_add(&dflt);
	check("without a vrf, the L3VNI of default back: linked to none", linked(100, NULL));

	fresh_bd100("default");
	l3vni_add(&dflt);
	add(100, VRF_DEFAULT);
	check("vrf default, added after its L3VNI: linked to it", linked(100, &dflt));
	check("vrf default: its host resolves a gateway IP of vrf default",
	      resolves_gateway(&dflt));

	fresh_bd100("default");
	add(100, VRF_DEFAULT);
	l3vni_add(&dflt);
	check("vrf default, added before its L3VNI: linked to it", linked(100, &dflt));
	l3vni_del(&dflt);
	check("vrf default, its L3VNI withdrawn: linked to none", linked(100, NULL));
	l3vni_add(&dflt);
	check("vrf default, its L3VNI back: linked to it", linked(100, &dflt));

	declare(100, NULL);
	commit();
	check("vrf default taken by a commit, before zebra's add: linked to none",
	      linked(100, NULL));
	add(100, VRF_DEFAULT);
	given("bd100 live", live(100));
	check("vrf default taken by a commit, after zebra's add: linked to none",
	      linked(100, NULL));
	declare(100, "default");
	commit();
	add(100, VRF_DEFAULT);
	check("vrf default given by a commit: linked to its L3VNI", linked(100, &dflt));

	fresh_bd100(NULL);
	l3vni_add(&dflt);
	l3vni_add(&red);
	add(100, RED_ID);
	check("without a vrf, its SVI in RED: linked to none", live(100) && linked(100, NULL));
	add_svi(100, 0, VRF_DEFAULT);
	check("without a vrf and an SVI: live, linked to none", live(100) && linked(100, NULL));
}

/* bd100 of RED, live in it and linked to its L3VNI. */
static void fresh_red(void)
{
	fresh_bd100("RED");
	l3vni_add(&dflt);
	l3vni_add(&red);
	add(100, RED_ID);
	given("bd100 linked to RED", live(100) && linked(100, &red));
}

static void tenant_cases(void)
{
	fresh_red();
	counts_reset();
	add_svi(100, 0, VRF_DEFAULT);
	check("RED's loses its SVI, one message names no SVI and the default VRF: one link ends",
	      live(100) && linked(100, NULL) && nlinked == 0 && nunlinked == 1);
	counts_reset();
	add(100, RED_ID);
	check("RED's gets its SVI, one message names it and RED: one link is made",
	      live(100) && linked(100, &red) && nlinked == 1 && nunlinked == 0);
	add(100, BLUE_ID);
	check("RED's with its SVI in BLUE: linked to none", live(100) && linked(100, NULL));
	add(100, RED_ID);
	del(100);
	check("RED's deleted by zebra: linked to none", !live(100) && linked(100, NULL));

	fresh_red();
	declare(200, "RED");
	declare(300, "BLUE");
	commit();
	add(200, RED_ID);
	add(300, BLUE_ID);
	l3vni_add(&blue);
	given("bd200 linked to RED, bd300 to BLUE", linked(200, &red) && linked(300, &blue));
	l3vni_del(&red);
	check("RED's L3VNI withdrawn: both its bridge domains linked to none, BLUE's stays",
	      linked(100, NULL) && linked(200, NULL) && linked(300, &blue));
	l3vni_add(&red);
	check("RED's L3VNI back: both linked again", linked(100, &red) && linked(200, &red));

	declare(100, "BLUE");
	commit();
	check("moved to BLUE by a commit, before zebra's add: linked to none", linked(100, NULL));
	add(100, RED_ID);
	check("moved to BLUE, its SVI still in RED: linked to none",
	      live(100) && linked(100, NULL));
	add(100, BLUE_ID);
	check("moved to BLUE, its SVI in BLUE: linked to BLUE", linked(100, &blue));

	red.no_bgp = true;
	red.l3vni = 0;
	commit();
	check("RED's instance ended by a commit: its bridge domain linked to none",
	      !instance(&red) && linked(200, NULL));
	red.no_bgp = false;
	red.l3vni = 4001;
	commit();
	l3vni_add(&red);
	check("RED's instance made again: linked to it", linked(200, &red));
}

/* bgpd connected to zebra again, the new zebra adds the same as the one before. */
static void connect_cases(void)
{
	fresh_red();
	counts_reset();
	reconnect();
	l3vni_add(&dflt);
	l3vni_add(&red);
	add(100, RED_ID);
	echo();
	check("zebra again with the same state, the L3VNI first: no link changes",
	      linked(100, &red) && nlinked == 0 && nunlinked == 0);
	counts_reset();
	reconnect();
	add(100, RED_ID);
	l3vni_add(&dflt);
	l3vni_add(&red);
	echo();
	check("zebra again with the same state, the bridge domain first: no link changes",
	      linked(100, &red) && nlinked == 0 && nunlinked == 0);
}

/* RED's L3VNI declared or changed by a commit while zebra is away. */
static void connect_l3vni_cases(void)
{
	fresh();
	declare(100, "RED");
	red.l3vni = 0;
	commit();
	echo();
	add(100, RED_ID);
	given("bd100 live, RED without an L3VNI", live(100) && linked(100, NULL));
	connected = false;
	red.l3vni = 4001;
	commit();
	reconnect();
	l3vni_add(&red);
	given("RED's L3VNI published", instance(&red)->l3vni == 4001 && live(100));
	check("an L3VNI declared while zebra was away, its add before the bridge domain's: linked to none",
	      linked(100, NULL));
	add(100, RED_ID);
	echo();
	given("bd100 live after the replay", live(100));
	check("an L3VNI declared while zebra was away, the replay over: linked to it",
	      linked(100, &red));

	fresh_red();
	connected = false;
	red.l3vni = 4011;
	commit();
	given("RED's old L3VNI withdrawn", instance(&red)->l3vni == 0);
	reconnect();
	l3vni_add(&red);
	add(100, RED_ID);
	echo();
	given("RED's new L3VNI published", instance(&red)->l3vni == 4011 && live(100));
	check("an L3VNI changed while zebra was away, the replay over: linked to it",
	      linked(100, &red));

	fresh();
	declare(100, "RED");
	red.l3vni = 0;
	commit();
	echo();
	add(100, RED_ID);
	connected = false;
	red.l3vni = 4001;
	commit();
	reconnect();
	add(100, RED_ID);
	l3vni_add(&red);
	echo();
	check("an L3VNI declared while zebra was away, added after the bridge domain: linked to it",
	      linked(100, &red));
}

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

/* zebra's answer has the subnet in the bridge domain vni, 0: in none */
static void placed(struct bgp_nexthop_cache *bnc, vni_t vni)
{
	bnc->answer_place = (struct zapi_nht_place){ .kind = ZAPI_NHT_PLACE_NONE };
	if (vni) {
		bnc->answer_place.kind = ZAPI_NHT_PLACE_BD;
		given("the bridge domain has a name",
		      bgp_model_evpn_vni_name(vni, &bnc->answer_place.bd));
	}
	evpn_gw_answered(bnc->gateway, true);
}

/* zebra's answer for the gateway IP 10.10.100.11 of a prefix route of RED: a subnet in vni. */
static struct bgp_nexthop_cache *gateway_answer(vni_t vni)
{
	struct bgp *bgp = instance(&red);
	struct bgp_nexthop_cache *bnc;
	struct prefix p;

	str2prefix("10.10.100.11/32", &p);
	bnc = bnc_new(&bgp->nexthop_cache_table[AFI_IP], &p, 0, 0, true, false);
	bnc->bgp = bgp;
	bnc->gateway = evpn_gw_new(bnc);
	bnc->nexthop = nexthop_new();
	bnc->nexthop->type = NEXTHOP_TYPE_IPV4_IFINDEX;
	bnc->nexthop->ifindex = SVI(vni);
	bnc->nexthop_num = 1;
	bnc->answer_type = ZEBRA_ROUTE_CONNECT;
	str2prefix("10.10.100.0/24", &bnc->resolved_prefix);
	placed(bnc, vni);
	return bnc;
}

static bool resolved(struct bgp_nexthop_cache *bnc)
{
	judged(bnc->bgp);
	return bnc->gateway->told.resolved && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID) &&
	       !CHECK_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
}

/* What the subnet's bridge domain says now, whatever was judged before */
static bool known_in_the_subnet(const struct bgp_nexthop_cache *bnc)
{
	bool bound;

	return bgp_evpn_gateway_place(bnc, &bound) == EVPN_GW_PLACE_LINKED && bound;
}

/* A host of bd100 that zebra reported is the gateway of a prefix route of RED. */
static void gateway_cases(void)
{
	struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 3, 1 } };
	struct bgp_nexthop_cache *bnc;
	struct ipaddr ip;
	esi_t esi = {};

	str2ipaddr("10.10.100.11", &ip);
	fresh_red();
	given("the host added", bgp_evpn_local_macip_add(base, 100, &mac, &ip, 0, 0, 0, &esi) == 0);

	bnc = gateway_answer(100);
	given("resolved in the subnet of bd100", resolved(bnc));
	add_svi(100, 0, VRF_DEFAULT);
	given("bd100 live without an SVI", live(100) && linked(100, NULL));
	check("a gateway known locally, its bridge domain loses its SVI: unresolved at once",
	      !resolved(bnc));
	add(100, RED_ID);
	given("bd100 linked to RED", linked(100, &red));
	check("a gateway known locally, its bridge domain gets its SVI: resolved at once",
	      resolved(bnc));
	bnc_free(bnc);

	bnc = gateway_answer(100);
	given("resolved over bd100's SVI", resolved(bnc));
	l3vni_del(&red);
	given("bd100 linked to none", live(100) && linked(100, NULL));
	check("a gateway known locally, RED's L3VNI withdrawn: unresolved at once", !resolved(bnc));
	l3vni_add(&red);
	given("bd100 linked to RED", linked(100, &red));
	check("a gateway known locally, RED's L3VNI back: resolved at once", resolved(bnc));
	placed(bnc, 0);
	check("a gateway known locally, its subnet is in no bridge domain any more: unresolved at once",
	      !resolved(bnc));
	bnc_free(bnc);
}

/* The host 10.10.100.11 of vni as zebra reports it. */
static void host_add(vni_t vni)
{
	struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 3, 1 } };
	struct ipaddr ip;
	esi_t esi = {};

	str2ipaddr("10.10.100.11", &ip);
	given("the host added", bgp_evpn_local_macip_add(base, vni, &mac, &ip, 0, 0, 0, &esi) == 0);
}

/* bd100 and bd200 of RED, each with its SVI, the host in bd200 only. */
static void fresh_red_two(void)
{
	fresh();
	declare(100, "RED");
	declare(200, "RED");
	commit();
	echo();
	l3vni_add(&red);
	add(100, RED_ID);
	add(200, RED_ID);
	host_add(200);
	given("both linked to RED", linked(100, &red) && linked(200, &red));
}

static struct interface *device(ifindex_t ifindex)
{
	char name[IFNAMSIZ];
	struct interface *ifp;

	snprintfrr(name, sizeof(name), "svi%u", ifindex);
	ifp = if_get_by_name(name, RED_ID, "RED");
	if_set_index(ifp, ifindex);
	return ifp;
}

static void device_up(struct interface *ifp, bool up)
{
	ifp->status = ZEBRA_INTERFACE_ACTIVE;
	COND_FLAG(ifp->flags, IFF_UP | IFF_RUNNING, up);
	if (up)
		bgp_nht_ifp_up(ifp);
	else
		bgp_nht_ifp_down(ifp);
}

/* The route to the gateway is over two devices: it is used while one of them is up. */
static void device_cases(void)
{
	struct bgp_nexthop_cache *bnc;
	struct interface *one, *two;

	fresh_red_two();
	one = device(SVI(100));
	two = device(SVI(200));
	device_up(one, true);
	device_up(two, true);
	bnc = gateway_answer(200);
	bnc->nexthop->next = nexthop_new();
	bnc->nexthop->next->type = NEXTHOP_TYPE_IPV4_IFINDEX;
	bnc->nexthop->next->ifindex = SVI(100);
	bnc->nexthop_num = 2;
	given("resolved over two devices", resolved(bnc));
	device_up(two, false);
	check("one device of the route to a gateway goes down: a gateway still", resolved(bnc));
	device_up(one, false);
	check("the last device of the route to a gateway goes down: no gateway", !resolved(bnc));
	device_up(two, true);
	check("a device is up again and zebra says nothing: a gateway at once", resolved(bnc));
	bnc_free(bnc);
	if_delete(&one);
	if_delete(&two);
}

static bool shown(struct bgp_nexthop_cache *bnc, const char *state, const char *why)
{
	char got[128];

	judged(bnc->bgp);
	return strmatch(evpn_gw_show(bnc->gateway, got, sizeof(got)), state) && strmatch(got, why);
}

/* What the show says while zebra does not know its route well, and of a route that discards. */
static void reason_cases(void)
{
	struct bgp_nexthop_cache *bnc;

	fresh_red_two();
	bnc = gateway_answer(200);
	given("used in bd200", shown(bnc, "resolved", "in the bridge domain of VNI 200"));
	bnc_free(bnc);
	bnc = gateway_answer(0);
	bnc->answer_place.kind = ZAPI_NHT_PLACE_UNKNOWN;
	evpn_gw_answered(bnc->gateway, true);
	check("the show of a gateway: the bridge domain of its subnet is not known yet",
	      shown(bnc, "waiting", "the bridge domain of its subnet is not known yet"));
	bnc->answer_type = ZEBRA_ROUTE_BGP;
	bnc->answer_source = ZAPI_NHT_SOURCE_UNKNOWN;
	bnc->resolved_prefix = bnc->prefix;
	evpn_gw_answered(bnc->gateway, true);
	check("the show of a gateway: what its host route is of is not known yet",
	      shown(bnc, "waiting", "it is not known yet what its host route is of"));
	bnc->nexthop->type = NEXTHOP_TYPE_BLACKHOLE;
	evpn_gw_answered(bnc->gateway, true);
	check("the show of a gateway: its route is a blackhole",
	      shown(bnc, "no-route", "its route is a blackhole"));
	bnc_free(bnc);
}

/* The subnet of the gateway passes from one bridge domain to another. */
static void subnet_cases(void)
{
	struct bgp_nexthop_cache *bnc;

	fresh_red_two();
	bnc = gateway_answer(100);
	check("the host is in another bridge domain than the subnet: no gateway", !resolved(bnc));
	placed(bnc, 200);
	check("the subnet is in the bridge domain of the host now: a gateway at once",
	      resolved(bnc));
	placed(bnc, 100);
	given("the subnet is back in bd100", !resolved(bnc));
	host_add(100);
	check("the host appears in the subnet's bridge domain: a gateway at once", resolved(bnc));
	del(100);
	check("the subnet's bridge domain is deleted by zebra: no gateway at once", !resolved(bnc));
	bnc_free(bnc);
}

/*
 * Every sequence of STEPS messages about three bridge domains: an add without an
 * SVI or with one of two, or a delete. After each the gateway in bd200's subnet is
 * what the question asked now says.
 */
#define STEPS 4

static void subnet_walk_case(void)
{
	const ifindex_t svis[] = { 0, SVI(100), SVI(200) };
	const unsigned int ops = array_size(bds) * (array_size(svis) + 1);
	unsigned int sequences = 1, wrong = 0, gateways = 0;
	struct bgp_nexthop_cache *bnc;

	fresh_red_two();
	declare(300, "RED");
	commit();
	bnc = gateway_answer(200);
	for (unsigned int i = 0; i < STEPS; i++)
		sequences *= ops;
	for (unsigned int s = 0; s < sequences; s++) {
		unsigned int sequence = s;

		for (size_t i = 0; i < array_size(bds); i++)
			del(bds[i].vni);
		for (unsigned int step = 0; step < STEPS; step++, sequence /= ops) {
			const unsigned int op = sequence % ops;
			const vni_t vni = bds[op % array_size(bds)].vni;
			const unsigned int what = op / array_size(bds);
			const bool was_live = live(vni);

			if (what == array_size(svis)) {
				del(vni);
			} else {
				add_svi(vni, svis[what], RED_ID);
				if (vni == 200 && !was_live)
					host_add(vni);
			}
			wrong += resolved(bnc) != known_in_the_subnet(bnc);
			gateways += resolved(bnc);
		}
	}
	printf("%u sequences of %u messages, %u wrong gateways, %u times resolved\n", sequences,
	       STEPS, wrong, gateways);
	given("the gateway resolved in some sequences", gateways);
	check("every sequence of messages: a gateway is looked at when its bridge domain changes",
	      !wrong);
	bnc_free(bnc);
}

/*
 * RED's VRF goes and is back under another number, in the order of
 * bgp_vrf_disable() and bgp_vrf_enable(). zebra takes its word for bd100's SVI
 * back before it says that the VRF ends.
 */
static void vrf_number_case(void)
{
	struct vrf *vrf;
	struct bgp *bgp;

	fresh_red();
	bgp = instance(&red);
	vrf = vrf_lookup_by_name("RED");
	add(100, VRF_DEFAULT);
	bgp_model_evpn_vrf_away(bgp);
	bgp_evpn_instance_down(bgp);
	bgp_vrf_unlink(bgp, vrf);
	vrf_gone("RED");
	vrf = vrf_get(RED_ID_NEXT, "RED");
	vrf_enable(vrf);
	bgp_vrf_link(bgp, vrf);
	red.vrf_id = RED_ID_NEXT;
	given("bd100 live, linked to none", live(100) && linked(100, NULL));
	l3vni_add(&red);
	given("RED's L3VNI published", bgp->l3vni == red.l3vni);
	check("RED's VRF back under another number, its SVI not seen in it yet: linked to none",
	      linked(100, NULL));
	add(100, RED_ID_NEXT);
	check("RED's VRF back under another number, its SVI seen under it: linked to RED",
	      linked(100, &red));
}

/* The vrf entry RED has the Linux VRF BLUE, the entry BLUE the Linux VRF RED. */
static void crossed_names_case(void)
{
	fresh();
	red.linux_vrf = "BLUE";
	red.vrf_id = BLUE_ID;
	blue.linux_vrf = "RED";
	blue.vrf_id = RED_ID;
	declare(100, "RED");
	declare(200, "BLUE");
	commit();
	echo();
	l3vni_add(&red);
	add(100, red.vrf_id);
	add(200, blue.vrf_id);
	l3vni_add(&blue);
	given("both live", live(100) && live(200));
	check("each of two tenants has the Linux VRF of the other's name: linked by the vrf entry",
	      linked(100, &red) && linked(200, &blue));
}

/* The EVPN instance ends and is made again: its VNIs are new, zebra has added none. */
static void remade_cases(void)
{
	fresh_red();
	bgp_delete(base);
	base = NULL;
	commit();
	l3vni_add(&red);
	check("a VNI of an EVPN instance made again, before zebra's add: not live, linked to none",
	      !live(100) && linked(100, NULL));
	add(100, RED_ID);
	check("a VNI of an EVPN instance made again, after zebra's add: linked to RED",
	      live(100) && linked(100, &red));
}

/*
 * States made by hand: no message of zebra leads to them. The instance of a
 * tenant is found by the name its vrf entry gives, and one that is ending is
 * none.
 */
static void by_hand_cases(void)
{
	struct bgp *bgp;

	fresh_bd100("RED");
	l3vni_add(&red);
	bgp = instance(&red);
	given("RED's L3VNI published", bgp->l3vni == 4001);
	SET_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);
	add(100, RED_ID);
	given("bd100 live", live(100));
	check("RED's instance ending (by hand): linked to none", linked(100, NULL));
	UNSET_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);

	fresh_bd100("RED");
	l3vni_add(&red);
	/* RED's VRF object becomes GREEN and leads to RED's instance on, a new one is RED */
	vrf_enable(vrf_get(RED_ID, "GREEN"));
	vrf_enable(vrf_get(RED_ID_NEXT, "RED"));
	given("RED's new VRF id leads to no instance",
	      bgp_lookup_by_vrf_id(RED_ID) == instance(&red) &&
		      !bgp_lookup_by_vrf_id(RED_ID_NEXT) && instance(&red)->l3vni == 4001);
	add(100, RED_ID_NEXT);
	given("bd100 live", live(100));
	check("RED's VRF id leads to no instance (by hand): linked to RED by its name",
	      linked(100, &red));
	given("the empty configuration", model_committed(NULL));
	base = NULL;
	vrf_gone("GREEN");
}

/*
 * The VNIs looked up are the ones of the tenant t, each as often as the
 * others: its RD asks for it too.
 */
static bool visited_own(unsigned int t)
{
	unsigned int seen;

	if (!nlooked_up || nlooked_up % many_bds || nlooked_up == array_size(looked_up))
		return false;
	for (unsigned int b = 0; b < many_bds; b++) {
		seen = 0;
		for (unsigned int i = 0; i < nlooked_up; i++)
			seen += looked_up[i] == many_vni(t, b);
		if (seen != nlooked_up / many_bds)
			return false;
	}
	return true;
}

/* The L3VNIs of tenants added after their bridge domains, bds of each. */
static void walk_case(unsigned int tenants, unsigned int per_tenant)
{
	struct timeval start;
	struct tenant tenant;
	bool ok = true, own = true;
	char name[16];

	fresh();
	many_tenants = tenants;
	many_bds = per_tenant;
	for (unsigned int t = 0; t < tenants; t++) {
		tenant = many_tenant(t, name);
		vrf_enable(vrf_get(tenant.vrf_id, tenant.name));
	}
	commit();
	echo();
	for (unsigned int t = 0; t < tenants; t++)
		for (unsigned int b = 0; b < per_tenant; b++)
			add(many_vni(t, b), MANY_ID + t);
	counts_reset();
	monotime(&start);
	for (unsigned int t = 0; t < tenants; t++) {
		tenant = many_tenant(t, name);
		nlooked_up = 0;
		lookups_on = true;
		l3vni_add(&tenant);
		lookups_on = false;
		own = own && visited_own(t);
	}
	printf("%u L3VNIs added, %u bridge domains of each: %u visited by walks of all, %u linked, %u searches of an instance, %" PRId64
	       " us\n",
	       tenants, per_tenant, visited, nlinked, searches, monotime_since(&start, NULL));
	for (unsigned int t = 0; t < tenants; t++) {
		tenant = many_tenant(t, name);
		for (unsigned int b = 0; b < per_tenant; b++)
			ok = ok &&
			     evpn_bd_lookup(base, many_vni(t, b))->bgp_vrf == instance(&tenant);
	}
	check("many tenants: each bridge domain linked to its own", ok);
	check("many tenants: an L3VNI's add visits no bridge domain of another",
	      visited <= tenants * per_tenant);
	check("many tenants: an L3VNI's add looks up the bridge domains of its tenant alike and no other",
	      own);
	check("many tenants: an L3VNI's add searches its instance once", searches <= tenants);
	counts_reset();
	for (unsigned int t = 0; t < tenants; t++)
		for (unsigned int b = 0; b < per_tenant; b++)
			add(many_vni(t, b), MANY_ID + t);
	check("many tenants: an add that changes nothing searches no instance and changes no link",
	      searches == 0 && nlinked == 0 && nunlinked == 0);
	given("the empty configuration", model_committed(NULL));
	base = NULL;
	for (unsigned int t = 0; t < tenants; t++) {
		many_tenant(t, name);
		vrf_gone(name);
	}
}

/* the comparisons of an L3VNI's add that puts its bridge domains in order */
static unsigned int compared;

static int counted_cmp(void *a, void *b)
{
	compared++;
	return evpn_bd_list_cmp(a, b);
}

/* The L3VNI of one tenant added after its many bridge domains. */
static void order_case(unsigned int per_tenant)
{
	const struct evpn_bd *vpn, *last = NULL;
	struct listnode *node;
	struct tenant tenant;
	bool ordered = true;
	struct bgp *bgp;
	char name[16];

	fresh();
	many_tenants = 1;
	many_bds = per_tenant;
	tenant = many_tenant(0, name);
	vrf_enable(vrf_get(tenant.vrf_id, tenant.name));
	commit();
	echo();
	for (unsigned int b = 0; b < per_tenant; b++)
		add(many_vni(0, b), tenant.vrf_id);
	bgp = instance(&tenant);
	bgp->l2vnis->cmp = counted_cmp;
	l3vni_add(&tenant);
	bgp->l2vnis->cmp = evpn_bd_list_cmp;
	for (ALL_LIST_ELEMENTS_RO(bgp->l2vnis, node, vpn)) {
		ordered = ordered && (!last || last->vni < vpn->vni);
		last = vpn;
	}
	printf("an L3VNI added, %u bridge domains: %u comparisons\n", per_tenant, compared);
	check("many bridge domains: an L3VNI's add links them in their order",
	      ordered && listcount(bgp->l2vnis) == per_tenant);
	check("many bridge domains: an L3VNI's add compares each once at most",
	      compared <= per_tenant);
	given("the empty configuration", model_committed(NULL));
	base = NULL;
	vrf_gone(name);
}

/* What can happen to bd100 and to the L3VNIs of the two tenants */
enum rmac_event {
	ADD_ROUTED = 0,
	ADD_WITHOUT_MAC,
	ADD_WITHOUT_SVI,
	DEL,
	RED_ADD,
	RED_DEL,
	BLUE_ADD,
	BLUE_DEL,
	INTO_RED,
	INTO_BLUE,
	INTO_NONE,
	RED_ASYMMETRIC,
	ZEBRA_AGAIN,
	RMAC_EVENTS,
};

static const struct ethaddr written = { .octet = { 0x02, 0, 0, 0, 3, 1 } };

static void rmac_event(enum rmac_event event)
{
	const char *vrf = bds[0].vrf;

	switch (event) {
	case ADD_ROUTED:
	case ADD_WITHOUT_MAC:
	case ADD_WITHOUT_SVI:
		endpoint_mac = event == ADD_WITHOUT_MAC ? (struct ethaddr){} : written;
		add_svi(100, event == ADD_WITHOUT_SVI ? 0 : SVI(100),
			!vrf		       ? VRF_DEFAULT
			: strmatch(vrf, "RED") ? RED_ID
					       : BLUE_ID);
		endpoint_mac = (struct ethaddr){};
		break;
	case DEL:
		del(100);
		break;
	case RED_ADD:
	case BLUE_ADD:
		l3vni_add(event == RED_ADD ? &red : &blue);
		break;
	case RED_DEL:
	case BLUE_DEL:
		l3vni_del(event == RED_DEL ? &red : &blue);
		break;
	case INTO_RED:
	case INTO_BLUE:
	case INTO_NONE:
		declare(100, event == INTO_RED ? "RED" : event == INTO_BLUE ? "BLUE" : NULL);
		commit();
		break;
	case RED_ASYMMETRIC:
		red.asymmetric = !red.asymmetric;
		commit();
		break;
	case ZEBRA_AGAIN:
		reconnect();
		echo();
		break;
	case RMAC_EVENTS:
		break;
	}
}

/* Whether the MAC/IP routes of bd100 go out with the written router MAC */
static bool rmac_carried(void)
{
	const struct evpn_bd *vpn = evpn_bd_lookup(base, 100);

	return vpn && CHECK_FLAG(vpn->flags, EVPN_BD_FLAG_LIVE) && vpn->bgp_vrf &&
	       vpn->bgp_vrf->l3vni &&
	       !CHECK_FLAG(vpn->bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY) &&
	       !memcmp(&vpn->router_mac, &written, ETH_ALEN);
}

static bool rmac_gathered(void)
{
	struct ethaddr *macs = bgp_evpn_announced_macs(), *mac;
	bool found = false;

	darr_foreach_p (macs, mac)
		found = found || !memcmp(mac, &written, ETH_ALEN);
	darr_free(macs);
	return found;
}

static void rmac_cases(void)
{
	bool exact = true, asked = true;
	unsigned int carried = 0, changes = 0;

	for (unsigned int n = 0; n < 2 * RMAC_EVENTS * RMAC_EVENTS; n++) {
		const enum rmac_event events[] = { n / 2 % RMAC_EVENTS, n / 2 / RMAC_EVENTS };
		bool was, now;

		/* bd100 routed in RED with both L3VNIs, or nothing of zebra's yet */
		fresh_bd100("RED");
		if (n % 2) {
			rmac_event(RED_ADD);
			rmac_event(BLUE_ADD);
			rmac_event(ADD_ROUTED);
		}
		was = rmac_carried();
		any_announced = was;
		for (unsigned int k = 0; k < array_size(events); k++, was = now) {
			gatherings_asked = 0;
			rmac_event(events[k]);
			now = rmac_carried();
			if (rmac_gathered() != now) {
				printf("start %u, events %u %u: the MAC is %sgathered\n", n % 2,
				       events[0], events[k], now ? "not " : "");
				exact = false;
			}
			if (now != was && !gatherings_asked) {
				printf("start %u, events %u %u: no gathering is asked for\n",
				       n % 2, events[0], events[k]);
				asked = false;
			}
			carried += now;
			changes += now != was;
			any_announced = now;
		}
	}
	printf("%u times carried, %u changes\n", carried, changes);
	check("router MAC of an endpoint: announced exactly while a route can have it",
	      exact && carried && changes);
	check("router MAC of an endpoint: each change of that asks for a gathering", asked);
	any_announced = false;
}

/* zebra's word for all bridge domains and L3VNIs of the tenants: they come, or they go */
static void many_come(unsigned int tenants, bool come)
{
	struct tenant tenant;
	char name[16];

	for (unsigned int t = 0; t < tenants; t++) {
		tenant = many_tenant(t, name);
		if (come)
			l3vni_add(&tenant);
		else
			l3vni_del(&tenant);
		for (unsigned int b = 0; b < many_bds; b++) {
			if (come)
				add(many_vni(t, b), tenant.vrf_id);
			else
				del(many_vni(t, b));
		}
	}
}

static void rmac_count_case(unsigned int tenants, unsigned int per_tenant)
{
	struct tenant tenant;
	char name[16];

	fresh();
	many_tenants = tenants;
	many_bds = per_tenant;
	for (unsigned int t = 0; t < tenants; t++) {
		tenant = many_tenant(t, name);
		vrf_enable(vrf_get(tenant.vrf_id, tenant.name));
	}
	commit();
	echo();
	gatherings_asked = 0;
	many_come(tenants, true);
	printf("the start: %u gatherings asked for\n", gatherings_asked);
	check("no router MAC written: the start asks for no gathering", !gatherings_asked);
	gatherings_asked = 0;
	many_come(tenants, false);
	many_come(tenants, true);
	printf("all bridges down and up: %u gatherings asked for\n", gatherings_asked);
	check("no router MAC written: all bridges down and up ask for no gathering",
	      !gatherings_asked && live(many_vni(0, 0)));

	tenant = many_tenant(0, name);
	tenant_mac = written;
	l3vni_add(&tenant);
	check("a router MAC written later on a tenant's endpoint asks for one",
	      gatherings_asked && rmac_gathered());
	any_announced = true;
	gatherings_asked = 0;
	tenant_mac = (struct ethaddr){};
	l3vni_add(&tenant);
	check("and its end asks for one", gatherings_asked && !rmac_gathered());
	any_announced = false;
	gatherings_asked = 0;
	endpoint_mac = written;
	add(many_vni(1, 0), MANY_ID + 1);
	endpoint_mac = (struct ethaddr){};
	check("a router MAC written later on a bridge domain's endpoint asks for one",
	      gatherings_asked && rmac_gathered());
	fresh();
	for (unsigned int t = 0; t < tenants; t++) {
		tenant = many_tenant(t, name);
		vrf_gone(tenant.name);
	}
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	model_process_startup();

	default_cases();
	tenant_cases();
	connect_cases();
	connect_l3vni_cases();
	gateway_cases();
	subnet_cases();
	device_cases();
	reason_cases();
	subnet_walk_case();
	vrf_number_case();
	crossed_names_case();
	remade_cases();
	by_hand_cases();
	walk_case(100, 40);
	order_case(4000);
	rmac_cases();
	rmac_count_case(40, 5);

	/* bgpd ends with links in place */
	fresh_red();
	printf("end.\n");
	base = NULL;
	model_process_shutdown();
	vrf_gone("RED");
	vrf_gone("BLUE");
	return failed;
}
