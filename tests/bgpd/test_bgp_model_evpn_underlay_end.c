// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Commits that end the BGP instance which runs EVPN, or the default
 * instance beside it, in a model bgpd (test_bgp_model_process.h) without
 * zebra. The domain dc runs over the vrf entry fabric, whose Linux VRF is
 * ul. The tenant RED has the L3VNI 4001 and the bridge domain bd100
 * (VNI 100), both with the tunnel address 10.0.0.1. zebra's adds are
 * calls, its connection is a flag and the requests of replays are
 * recorded:
 * - fabric replaced in one commit by the entry spine with the same Linux
 *   VRF: RED has no L3VNI until zebra adds it to the new instance, and the
 *   new instance then counts the tunnel address once for each of its
 *   users, with bd100 live and without. The same with another L3VNI for RED in
 *   the commit, and with a spine that has its router ID from zebra;
 * - the BGP of vrf default removed while RED has an L3VNI in fabric: the
 *   default instance ends, alone and in one commit with fabric's end. The
 *   L3VNI holds it up only where EVPN runs over it;
 * - two entries exchange their Linux VRFs: the settings of the domain are
 *   given to no instance that the commit ends. An instance that stays
 *   without the domain gets them back at their defaults.
 */

#include <zebra.h>

#include "printfrr.h"
#include "vrf.h"
#include "vxlan.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_global_cfg.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_model_evpn_underlay_end.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define RED_ID 10
#define UL_ID  20
#define UL2_ID 21

#define L3VNI	    4001
#define OTHER_L3VNI 4002
#define L2VNI	    100

#define FABRIC_AS  65002
#define SPINE_AS   65003
#define OTHER_AS   65004
#define FRAG_LIMIT 7

static int failed;

/* the L3VNI a commit declares for RED */
static vni_t declared_l3vni = L3VNI;

/* the connection to zebra, and the full replays asked over it */
static bool connected = true;
static unsigned int full_requests;

/* the instances given the settings of the domain, and the limit they got */
static struct given_to {
	char vrf[VRF_NAMSIZ];
	as_t as;
	uint32_t limit;
} given_to[8];
static unsigned int ngiven_to;

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return connected;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
	if (scope == ZAPI_EVPN_REPLAY_ALL)
		full_requests++;
}

/* zebra's name of the bridge domain bd100, one name at a time. */
static const struct zapi_evpn_name *bd_name(void)
{
	static struct zapi_evpn_name name;

	zapi_evpn_name_l2(&name, "dc", "bd100", "RED", L2VNI);
	return &name;
}

/* zebra's name of the L3VNI of the vrf entry, one name at a time. */
static const struct zapi_evpn_name *l3_name(const char *entry, vni_t vni)
{
	static struct zapi_evpn_name name;

	zapi_evpn_name_l3(&name, "dc", entry, vni);
	return &name;
}

void __wrap_bgp_evpn_domain_apply(struct bgp *bgp, const struct bgp_evpn_domain_want *want)
{
	struct given_to *to = &given_to[ngiven_to++];

	assert(ngiven_to <= array_size(given_to));
	strlcpy(to->vrf, bgp->name ? bgp->name : VRF_DEFAULT_NAME, sizeof(to->vrf));
	to->as = bgp->as;
	to->limit = want->evi_per_es_frag;
	__real_bgp_evpn_domain_apply(bgp, want);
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

/* the BGP of vrf default, an underlay entry, and what the domain runs over */
#define DEFAULT_BGP ",\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\"}"
#define ENTRY(name, linux_vrf, as)                                                                \
	",{\"name\":\"" name "\",\"linux-vrf\":\"" linux_vrf "\",\"type\":\"underlay\","          \
	"\"frr-bgp:bgp\":{\"autonomous-system\":" #as ",\"router-id\":\"10.0.0.1\"}}"
#define FABRIC(linux_vrf) ENTRY("fabric", linux_vrf, 65002)
#define SPINE(linux_vrf)  ENTRY("spine", linux_vrf, 65003)
#define OTHER(linux_vrf)  ENTRY("other", linux_vrf, 65004)
/* spine without a router ID: its instance runs with the one zebra gives */
#define SPINE_WITHOUT_ID(linux_vrf)                                                               \
	",{\"name\":\"spine\",\"linux-vrf\":\"" linux_vrf "\",\"type\":\"underlay\","             \
	"\"frr-bgp:bgp\":{\"autonomous-system\":65003}}"

/*
 * One commit: the domain dc over the entry underlay, vrf default with the
 * BGP default_bgp ("": none), the entries, and RED with its L3VNI and
 * bd100.
 */
static void commit(const char *underlay, const char *default_bgp, const char *entries)
{
	/* the settings of the domain need an instance of the underlay */
	bool runs_evpn = strcmp(underlay, VRF_DEFAULT_NAME) || default_bgp[0];
	char text[4096], settings[128] = "";

	ngiven_to = 0;
	full_requests = 0;
	if (runs_evpn)
		snprintfrr(settings, sizeof(settings),
			   ",\"evpn\":{\"multihoming\":{\"ead-es-route-evi-limit\":%u}}",
			   FRAG_LIMIT);
	/* every line but the last ends with an opening brace */
	snprintfrr(text, sizeof(text),
		   "{\"frr-services:services\":{"
		   "\"domain\":[{"
		   "\"name\":\"dc\",\"underlay-vrf\":\"%s\",\"transport\":{"
		   "\"vxlan\":{}}%s}],\"vpls\":[{"
		   "\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{"
		   "\"name\":\"dc\",\"evpn\":{"
		   "\"vni\":%u}}]}]},\"frr-vrf:vrf\":[{"
		   "\"name\":\"default\",\"type\":\"underlay\"%s}%s,{"
		   "\"name\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65010},\"frr-services:l3vpn\":{"
		   "\"domain\":[{"
		   "\"name\":\"dc\",\"evpn\":{"
		   "\"l3vni\":%u}}]}}]}",
		   underlay, settings, L2VNI, default_bgp, entries, declared_l3vni);
	if (model_committed(text))
		return;
	printf("setup failed: refused: %s\n", model_refusal());
	exit(2);
}

/* The instance of the Linux VRF vrf. */
static struct bgp *instance(const char *vrf)
{
	return bgp_lookup_by_name(vrf);
}

static bool runs(const char *vrf, as_t as)
{
	struct bgp *bgp = instance(vrf);

	return bgp && bgp->as == as;
}

static vni_t red_l3vni(void)
{
	struct bgp *red = instance("RED");

	return red ? red->l3vni : 0;
}

static bool bd100_live(const struct bgp *base)
{
	struct evpn_bd *vpn = base ? evpn_bd_lookup((struct bgp *)base, L2VNI) : NULL;

	return vpn && evpn_bd_is_live(vpn);
}

static void tunnel_address(struct ipaddr *addr)
{
	memset(addr, 0, sizeof(*addr));
	str2ipaddr("10.0.0.1", addr);
}

/* How many users base counts for the tunnel address, 0 where it is not its own. */
static int users(const struct bgp *base)
{
	struct tip_addr key = {}, *addr;

	tunnel_address(&key.addr);
	addr = hash_lookup(base->tip_hash, &key);
	return addr ? addr->refcnt : 0;
}

/* bd100's RD begins with the router ID address. */
static bool bd100_rd_of(struct bgp *base, const char *address)
{
	struct evpn_bd *vpn = evpn_bd_lookup(base, L2VNI);
	struct in_addr id;

	inet_pton(AF_INET, address, &id);
	/* two octets of type, then the address */
	return vpn && !memcmp(vpn->evi->prd.val + 2, &id, sizeof(id));
}

/* zebra's messages: the L3VNI of RED and bd100's VNI, in the instance base. */
static void l3vni_add_as(vni_t vni)
{
	struct ethaddr vrr_rmac = { .octet = { 0x02, 0, 0, 0, 2, 1 } };
	struct ipaddr addr;

	tunnel_address(&addr);
	bgp_model_evpn_l3vni_add(l3_name("RED", vni), RED_ID,
				 &(const struct zapi_evpn_l3_said){ .source = addr,
								    .own = vrr_rmac });
}

static void l3vni_add(void)
{
	l3vni_add_as(L3VNI);
}

static void l3vni_del(void)
{
	bgp_model_evpn_l3vni_del(l3_name("RED", L3VNI), RED_ID);
}

static void bd100_add(struct bgp *base)
{
	struct in_addr mcast = {};
	struct ipaddr addr;

	tunnel_address(&addr);
	bgp_model_evpn_vni_add(base, bd_name(), l2_said(bd_name(), &addr, RED_ID, mcast, 1001));
}

/* What the domain was given to: how often an instance of vrf with the AS as. */
static unsigned int settings_to(const char *vrf, as_t as, uint32_t *limit)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < ngiven_to; i++) {
		if (strcmp(given_to[i].vrf, vrf) || given_to[i].as != as)
			continue;
		n++;
		if (limit)
			*limit = given_to[i].limit;
	}
	return n;
}

/* The empty configuration, then EVPN over fabric in ul, zebra's adds in. */
static void evpn_over_fabric(bool with_bd100)
{
	given("the empty configuration", model_committed(NULL) && !instance("ul"));
	connected = true;
	commit("fabric", DEFAULT_BGP, FABRIC("ul"));
	given("fabric's instance runs EVPN beside the default instance",
	      runs("ul", FABRIC_AS) && bgp_get_default() &&
		      model_evpn_instance() == instance("ul"));
	if (with_bd100)
		bd100_add(instance("ul"));
	l3vni_add();
	given("RED holds its L3VNI", red_l3vni() == L3VNI);
	given("bd100 is live where zebra added it", bd100_live(instance("ul")) == with_bd100);
	given("the tunnel address has a user for each of them",
	      users(instance("ul")) == (with_bd100 ? 2 : 1));
}

/* fabric replaced by spine with the same Linux VRF. */
static void replaced_cases(void)
{
	struct bgp *base;

	evpn_over_fabric(false);
	commit("spine", DEFAULT_BGP, SPINE("ul"));
	base = instance("ul");
	given("the instance of spine runs EVPN",
	      runs("ul", SPINE_AS) && model_evpn_instance() == base);
	check("the underlay's entry replaced: one full replay is asked", full_requests == 1);
	check("the underlay's entry replaced: RED has no L3VNI until zebra adds it",
	      red_l3vni() == 0);
	l3vni_add();
	check("zebra's add gives RED its L3VNI", red_l3vni() == L3VNI);
	check("the tunnel address of RED's L3VNI is one of the new instance", users(base) == 1);
	l3vni_del();
	check("it is none after zebra's delete", users(base) == 0);

	evpn_over_fabric(true);
	commit("spine", DEFAULT_BGP, SPINE("ul"));
	base = instance("ul");
	check("the underlay's entry replaced: bd100 is not live until zebra adds it",
	      !bd100_live(base));
	bd100_add(base);
	l3vni_add();
	check("bd100 and RED's L3VNI both use the tunnel address of the new instance",
	      bd100_live(base) && users(base) == 2);
	l3vni_del();
	check("RED's L3VNI gone, the tunnel address stays for bd100",
	      bd100_live(base) && users(base) == 1);

	evpn_over_fabric(true);
	connected = false;
	commit("spine", DEFAULT_BGP, SPINE("ul"));
	check("the underlay's entry replaced while zebra is away: nothing is asked",
	      full_requests == 0);
	check("the underlay's entry replaced while zebra is away: RED has no L3VNI",
	      red_l3vni() == 0);
	connected = true;
}

/* The same with another change in the commit, or behind it. */
static void replaced_beside_cases(void)
{
	struct prefix id = { .family = AF_INET, .prefixlen = 32 };
	struct bgp *base;

	evpn_over_fabric(true);
	declared_l3vni = OTHER_L3VNI;
	commit("spine", DEFAULT_BGP, SPINE("ul"));
	base = instance("ul");
	given("the instance of spine runs EVPN",
	      runs("ul", SPINE_AS) && model_evpn_instance() == base);
	check("the entry replaced and another L3VNI for RED: one full replay is asked",
	      full_requests == 1);
	check("RED has neither L3VNI until zebra adds the new one",
	      red_l3vni() == 0 && users(base) == 0);
	l3vni_del();
	bd100_add(base);
	l3vni_add_as(OTHER_L3VNI);
	check("zebra's delete of the old L3VNI and its add of the new one: RED has the new one",
	      red_l3vni() == OTHER_L3VNI);
	check("it and bd100 use the tunnel address of the new instance",
	      bd100_live(base) && users(base) == 2);
	bgp_model_evpn_l3vni_del(l3_name("RED", OTHER_L3VNI), RED_ID);
	check("the new L3VNI gone, the tunnel address stays for bd100", users(base) == 1);
	declared_l3vni = L3VNI;

	evpn_over_fabric(true);
	commit("spine", DEFAULT_BGP, SPINE_WITHOUT_ID("ul"));
	base = instance("ul");
	given("the instance of spine runs EVPN without a router ID",
	      runs("ul", SPINE_AS) && model_evpn_instance() == base &&
		      base->router_id.s_addr == INADDR_ANY);
	check("the entry replaced by one without a router ID: RED has no L3VNI", red_l3vni() == 0);
	/* zebra answers for the router ID before it adds anything */
	inet_pton(AF_INET, "10.0.0.7", &id.u.prefix4);
	bgp_router_id_zebra_bump(UL_ID, &id);
	check("zebra's router ID makes nothing live",
	      base->router_id.s_addr == id.u.prefix4.s_addr && red_l3vni() == 0 &&
		      !bd100_live(base) && users(base) == 0);
	bd100_add(base);
	l3vni_add();
	check("RED's L3VNI and bd100 are live in the new instance then",
	      red_l3vni() == L3VNI && bd100_live(base) && users(base) == 2);
	check("bd100's RD is of zebra's router ID", bd100_rd_of(base, "10.0.0.7"));
	l3vni_del();
	check("the tunnel address stays for bd100 alone", users(base) == 1);
}

/* The BGP of vrf default removed while RED has an L3VNI. */
static void default_cases(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp *base;

	evpn_over_fabric(true);
	base = instance("ul");
	commit("fabric", "", FABRIC("ul"));
	check("the BGP of vrf default removed, EVPN in fabric: the default instance ends",
	      !bgp_get_default());
	check("RED keeps its L3VNI and bd100 stays live",
	      red_l3vni() == L3VNI && instance("ul") == base && bd100_live(base) &&
		      users(base) == 2);
	commit("fabric", DEFAULT_BGP, FABRIC("ul"));
	check("the BGP of vrf default back, EVPN stays in fabric with RED's L3VNI",
	      bgp_get_default() && model_evpn_instance() == instance("ul") && red_l3vni() == L3VNI);

	evpn_over_fabric(true);
	commit("spine", "", SPINE("ul"));
	check("the BGP of vrf default removed and fabric replaced: the default instance ends",
	      !bgp_get_default());
	check("the instance of spine runs EVPN then",
	      runs("ul", SPINE_AS) && model_evpn_instance() == instance("ul"));

	given("the empty configuration", model_committed(NULL));
	commit("default", DEFAULT_BGP, "");
	l3vni_add();
	given("RED has its L3VNI in the default instance",
	      red_l3vni() == L3VNI && model_evpn_instance() == bgp_get_default());
	check("RED's L3VNI holds up a default instance that runs EVPN",
	      bgp_global_instance_unset(bgp_get_default(), &out) == BGP_CFG_REFUSED &&
		      bgp_get_default());
	bgp_cfg_out_fini(&out);
	commit("default", "", "");
	check("a commit without its BGP ends the L3VNI and then the default instance",
	      !bgp_get_default() && red_l3vni() == 0);
}

/* The settings of the domain when EVPN leaves an instance. */
static void settings_cases(void)
{
	uint32_t limit = 0;

	given("the empty configuration", model_committed(NULL));
	commit("fabric", DEFAULT_BGP, FABRIC("ul") OTHER("ul2"));
	given("fabric's instance has the domain's limit",
	      settings_to("ul", FABRIC_AS, &limit) == 1 && limit == FRAG_LIMIT);
	commit("other", DEFAULT_BGP, FABRIC("ul") OTHER("ul2"));
	check("EVPN moved to another instance: the one that stays has none of the domain's settings",
	      settings_to("ul", FABRIC_AS, NULL) == 0 && runs("ul", FABRIC_AS) &&
		      !bgp_lookup_by_name("ul")->evpn_attachment);
	check("the other one gets the domain's settings",
	      settings_to("ul2", OTHER_AS, &limit) == 1 && limit == FRAG_LIMIT);

	given("the empty configuration", model_committed(NULL));
	commit("fabric", DEFAULT_BGP, FABRIC("ul") OTHER("ul2"));
	commit("fabric", DEFAULT_BGP, FABRIC("ul2") OTHER("ul"));
	given("fabric and other exchanged their Linux VRFs",
	      runs("ul2", FABRIC_AS) && runs("ul", OTHER_AS));
	check("two entries exchange their Linux VRFs: an instance that ends gets no settings",
	      settings_to("ul", FABRIC_AS, NULL) == 0);
	check("fabric's new instance gets the domain's settings",
	      settings_to("ul2", FABRIC_AS, &limit) == 1 && limit == FRAG_LIMIT);
	check("the instance of other gets none", settings_to("ul", OTHER_AS, NULL) == 0);
}

int main(int argc, char **argv)
{
	model_process_startup();
	vrf_enable(vrf_get(RED_ID, "RED"));
	vrf_enable(vrf_get(UL_ID, "ul"));
	vrf_enable(vrf_get(UL2_ID, "ul2"));

	replaced_cases();
	replaced_beside_cases();
	default_cases();
	settings_cases();

	given("the empty configuration", model_committed(NULL));
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
