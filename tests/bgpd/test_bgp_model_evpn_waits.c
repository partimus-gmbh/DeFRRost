// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The EVPN settings that bgpd alone applies, in commits of a model bgpd
 * (test_bgp_model_process.h) whose BGP comes and goes. Each setting of
 * test_bgp_model_evpn_settings.h goes from every tree that writes it to every
 * other one and back: vrf default with and without BGP, the domain absent, on
 * and with its transport disabled, the setting written and not. So every order
 * of the BGP, the domain and the setting is there, in one commit and in
 * several, in one bgpd that lives through all of them. Then the BGP comes with
 * another AS:
 * - every commit is taken, but one that gives a BGP that is there another AS;
 * - what bgpd holds after a commit is what a bgpd holds that starts with that
 *   tree: nothing of a tree before it is left, and nothing is missing;
 * - the setting is applied exactly where the BGP and the domain are there.
 * zebra's adds of bd100 and of RED's L3VNI are calls.
 */

#include <zebra.h>

#include "printfrr.h"
#include "vrf.h"
#include "vxlan.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"

#include "tests/bgpd/test_bgp_model_evpn_settings.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define RED_ID 10
#define L2VNI  100
#define L3VNI  4001

/* the three of the BGP, the domain and the setting */
#define TREES (3 * 3 * 2)

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* A connection without a zebra behind it: the adds are calls of the program. */
bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

static struct tree tree_of(unsigned int n, const struct setting *set)
{
	static const uint32_t as[] = { 0, 65001, 65002 };
	struct tree t = {
		.as = as[n % 3],
		.domain = n / 3 % 3,
		.set = n / 9 ? set : NULL,
		.red_as = 65010,
	};

	/* RED's IRB model needs its IP-VRF, which goes with the domain */
	if (t.domain == DOMAIN_NONE && set->at == AT_TENANT)
		t.set = NULL;
	return t;
}

/* EVPN runs in t. */
static bool tree_on(const struct tree *t)
{
	return t->as && t->domain == DOMAIN_ON;
}

/* zebra's adds of bd100 and of RED's L3VNI, as its replay brings them. */
static void zebra_adds(void)
{
	struct ethaddr vrr_rmac = { .octet = { 0x02, 0, 0, 0, 2, 1 } };
	struct zapi_evpn_name name;
	struct in_addr mcast = {};
	struct ipaddr addr = {};

	str2ipaddr("10.0.0.1", &addr);
	zapi_evpn_name_l2(&name, "dc", "bd100", "RED", L2VNI);
	bgp_model_evpn_vni_add(bgp_get_default(), &name,
			       l2_said(&name, &addr, RED_ID, mcast, 1001));
	zapi_evpn_name_l3(&name, "dc", "RED", L3VNI);
	bgp_model_evpn_l3vni_add(&name, RED_ID,
				 &(const struct zapi_evpn_l3_said){ .source = addr,
								    .own = vrr_rmac });
}

/* What a bgpd holds, as text */
struct held {
	char text[4096];
	size_t len;
};

static void put(struct held *h, const char *fmt, ...) PRINTFRR(2, 3);

static void put(struct held *h, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	h->len += vsnprintfrr(h->text + h->len, sizeof(h->text) - h->len, fmt, ap);
	va_end(ap);
	assert(h->len < sizeof(h->text));
}

static void put_rts(struct held *h, struct bgp_evpn_rt_config *rts, bool format_import,
		    bool format_export)
{
	struct bgp_evpn_cfgd_rt *rt;

	put(h, " auto %d %d format %d %d import", rts->autort_cfgd_import, rts->autort_cfgd_export,
	    format_import, format_export);
	frr_each (bgp_evpn_cfgd_rt_slu, &rts->cfgd_import, rt)
		put(h, " %d:%*pHX", rt->type, (int)sizeof(rt->payload), &rt->payload);
	put(h, " export");
	frr_each (bgp_evpn_cfgd_rt_slu, &rts->cfgd_export, rt)
		put(h, " %d:%*pHX", rt->type, (int)sizeof(rt->payload), &rt->payload);
}

static void put_domain(struct held *h, const struct bgp *bgp)
{
	struct bgp_evpn_domain_want want;
	struct listnode *node;
	struct ecommunity *ecom;

	bgp_evpn_domain_want_get(bgp, &want);
	put(h, "default: as %u on %d limit %u nhg %d ead %d %d", bgp->as, !!bgp->evpn_attachment,
	    want.evi_per_es_frag, want.use_l3nhg, want.ead_evi_rx, want.ead_evi_tx);
	put(h, " site %s",
	    bgp_evpn_settings_of(bgp)->soo ? ecommunity_str(bgp_evpn_settings_of(bgp)->soo)
					   : "none");
	put(h, " segments");
	for (ALL_LIST_ELEMENTS_RO(bgp_evpn_settings_of(bgp)->ead_es_export_rtl, node, ecom))
		put(h, " %s", ecommunity_str(ecom));
	put(h, "\n");
}

static void put_bd(struct held *h, struct bgp *bgp)
{
	struct evpn_bd *vpn = evpn_bd_lookup(bgp, L2VNI);

	if (!vpn)
		return;
	put(h, "bd100: live %d evi %u rd %pRDP", evpn_bd_is_live(vpn),
	    bgp_model_evpn_vni_evi(L2VNI), &vpn->evi->prd);
	put_rts(h, vpn->evi->rt_config, vpn->evi->autort_rfc8365_import,
		vpn->evi->autort_rfc8365_export);
	put(h, "\n");
}

static void put_tenant(struct held *h, struct bgp *red)
{
	struct bgp_evpn_vrf_want want;
	afi_t afi;

	bgp_evpn_vrf_want_get(red, &want);
	put(h, "RED: l3vni %u primary %d %pIA %pEA", red->l3vni, want.advertise_pip, &want.pip_ip,
	    &want.pip_mac);
	/* an automatic RD is of the L3VNI: without one it names no route */
	if (want.rd_cfgd || red->l3vni)
		put(h, " rd %d %pRDP", want.rd_cfgd, &red->vrf_prd);
	put_rts(h, red->vrf_route_target_config, red->autort_rfc8365_import,
		red->autort_rfc8365_export);
	put(h, " gateways %u strip %d prefix only %d flags %x", red->gateway_mode,
	    red->evpn_info->rt2_strip_symmetric,
	    !!CHECK_FLAG(red->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY),
	    red->af_flags[AFI_L2VPN][SAFI_EVPN]);
	for (afi = AFI_IP; afi <= AFI_IP6; afi++)
		put(h, " map %s", red->adv_cmd_rmap[afi][SAFI_UNICAST].name ?: "none");
	put(h, " domain path id %d %u:%u", red->dpath.has_id, red->dpath.id.global_admin,
	    red->dpath.id.local_admin);
	put(h, "\n");
}

/* The commit of t and zebra's adds behind it, then what bgpd holds. */
static bool committed(const struct tree *t, struct held *h)
{
	struct bgp *bgp, *red;
	char text[8192];

	h->len = 0;
	h->text[0] = '\0';
	tree_json(t, text, sizeof(text));
	if (!model_committed(text)) {
		put(h, "refused: %s\n", model_refusal());
		return false;
	}
	if (t->domain == DOMAIN_ON)
		zebra_adds();
	bgp = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	if (bgp) {
		put_domain(h, bgp);
		put_bd(h, bgp);
	}
	if (red)
		put_tenant(h, red);
	return true;
}

/* What went wrong with a setting: the first case of each check is printed. */
struct wrong {
	unsigned int refused, as_moved, history, not_applied, applied;
};

static void say(unsigned int *count, const struct setting *set, const struct tree *t,
		const struct held *got, const struct held *want)
{
	if ((*count)++)
		return;
	printf("%s %s, as %u domain %d written %d:\n%s", set->row, set->json, t->as, t->domain,
	       tree_writes(t), got->text);
	if (want)
		printf("where this was due:\n%s", want->text);
}

/* One commit of a bgpd that lives on: it is taken, and bgpd holds what fresh holds. */
static void step(unsigned int n, const struct setting *set, const struct held *fresh,
		 struct wrong *wrong)
{
	struct tree t = tree_of(n, set);
	static struct held h;

	if (!committed(&t, &h))
		say(&wrong->refused, set, &t, &h, NULL);
	else if (strcmp(h.text, fresh[n].text))
		say(&wrong->history, set, &t, &h, &fresh[n]);
}

/* The trees of tree_of() by number: 0 to 8 without the setting, then the same with it */
#define WRITTEN (TREES / 2)
/* the domain on and vrf default without BGP, the next two have it */
#define DOMAIN_WAITS (WRITTEN + 3)

/* Whether tree n writes set: without the domain only the node's does. */
static bool number_writes(unsigned int n, const struct setting *set)
{
	struct tree t = tree_of(n, set);

	return tree_writes(&t);
}

/* What a bgpd that has nothing holds with the tree n: the restart with a stored tree. */
static void start(unsigned int n, const struct setting *set, struct held *fresh,
		  struct wrong *wrong)
{
	struct tree t = tree_of(n, set);

	if (!model_committed(NULL) || !committed(&t, &fresh[n]))
		say(&wrong->refused, set, &t, &fresh[n], NULL);
}

static void setting_cases(const struct setting *set, struct held *fresh, struct wrong *wrong)
{
	static struct held h;
	unsigned int n, to;
	struct tree t;

	/* applied where EVPN runs, and nowhere else */
	for (n = WRITTEN; n < TREES; n++) {
		if (!number_writes(n, set))
			continue;
		start(n, set, fresh, wrong);
		t = tree_of(n, set);
		if (tree_on(&t) == !!strcmp(fresh[n].text, fresh[n - WRITTEN].text))
			continue;
		say(tree_on(&t) ? &wrong->not_applied : &wrong->applied, set, &t, &fresh[n], NULL);
	}
	/* from each tree that writes it to every other one and back, in one bgpd */
	step(0, set, fresh, wrong);
	for (n = WRITTEN; n < TREES; n++) {
		if (n % 3 == 2 || !number_writes(n, set))
			continue;
		step(n, set, fresh, wrong);
		for (to = 0; to < TREES; to++) {
			if (to % 3 == 2 || (to >= WRITTEN && (to <= n || !number_writes(to, set))))
				continue;
			step(to, set, fresh, wrong);
			step(n, set, fresh, wrong);
		}
	}
	/*
	 * The BGP comes with another AS. The AS of one that is there does not
	 * change: the commit is refused.
	 */
	step(DOMAIN_WAITS, set, fresh, wrong);
	step(DOMAIN_WAITS + 2, set, fresh, wrong);
	step(DOMAIN_WAITS, set, fresh, wrong);
	step(DOMAIN_WAITS + 1, set, fresh, wrong);
	t = tree_of(DOMAIN_WAITS + 2, set);
	if (committed(&t, &h))
		say(&wrong->as_moved, set, &t, &h, NULL);
}

int main(int argc, char **argv)
{
	static struct held fresh[TREES];
	struct wrong wrong = {};
	unsigned int i;

	model_process_startup();
	vrf_enable(vrf_get(RED_ID, "RED"));

	for (i = 0; i < WRITTEN; i++)
		start(i, &settings[0], fresh, &wrong);
	for (i = 0; i < array_size(settings); i++)
		setting_cases(&settings[i], fresh, &wrong);
	printf("%zu settings, %d trees\n", array_size(settings), TREES);
	check("every commit is taken", !wrong.refused);
	check("but for one that gives a BGP another AS", !wrong.as_moved);
	check("bgpd holds what a bgpd that starts with the tree holds", !wrong.history);
	check("a setting is applied where the BGP and the domain are there", !wrong.not_applied);
	check("a setting that waits changes nothing in bgpd", !wrong.applied);

	check("the empty configuration", model_committed(NULL));
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
