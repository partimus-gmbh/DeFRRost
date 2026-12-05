// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal
 * (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h describes) for
 * the manual route-targets of an IP-VRF (bgp_evpn_vrf_rt_set()
 * and bgp_evpn_vrf_rt_unset(), bgp_evpn_cfg.h).
 *
 * Each setter walks its route-targets, refuses the ones that are (for the
 * removal: are not) configured with a text each, and hands the others to
 * the four functions of bgp_evpn.c that take a list of route-targets. The
 * classic CLI maps a walk with a refusal to CMD_WARNING whether or not
 * another route-target was handed on; the cases here take the raw result:
 * BGP_CFG_STORED_WARNED when one was handed on, BGP_CFG_WARNED when none
 * was. The four functions are stand-ins in this program (the list
 * test_bgp_cfg_stored_wraps_evpn_ipvrf): each records the number of route-targets
 * it was handed and frees them, the function itself does not run (it
 * reads the EVPN instance of the process, which this program has not
 * made).
 *
 * The instance is a zeroed structure with an empty configuration of
 * route-targets (bgp_evpn_rt_config_new()) into which a case puts the
 * import route-target 65001:1. Compared: the result, the calls of the
 * stand-ins with the number each was handed, the text, every entry of the
 * caller's array taken (NULL), and the configured lists read raw.
 */

#include <zebra.h>

#include "memory.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_evpn_private.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

#define RT_HAVE_1 "% RT specified already configured for this VRF: 65001:1\n"
#define RT_NONE_9 "% RT specified does not match configuration for this VRF: 65001:9\n"

/* The calls of the four stand-ins: the number of route-targets each was handed, in order. */
#define CALLS 8
static struct {
	int calls;
	const char *callee[CALLS];
	struct bgp *bgp[CALLS];
	size_t handed[CALLS];
} batch;

static void batch_note(const char *callee, struct bgp *bgp_vrf,
		       struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	struct bgp_evpn_cfgd_rt *cfgd_rt;

	if (batch.calls < CALLS) {
		batch.callee[batch.calls] = callee;
		batch.bgp[batch.calls] = bgp_vrf;
		batch.handed[batch.calls] = bgp_evpn_cfgd_rt_slu_count(cfgd_rts);
	}
	batch.calls++;
	/* the list is handed over: its entries are the callee's */
	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(cfgd_rts)))
		bgp_evpn_cfgd_rt_free(cfgd_rt);
}

void __wrap_bgp_evpn_configure_import_rts_for_vrf_batch(struct bgp *bgp_vrf,
							struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	batch_note("configure import", bgp_vrf, cfgd_rts);
}

void __wrap_bgp_evpn_configure_export_rts_for_vrf_batch(struct bgp *bgp_vrf,
							struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	batch_note("configure export", bgp_vrf, cfgd_rts);
}

void __wrap_bgp_evpn_unconfigure_import_rts_for_vrf_batch(struct bgp *bgp_vrf,
							  struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	batch_note("unconfigure import", bgp_vrf, cfgd_rts);
}

void __wrap_bgp_evpn_unconfigure_export_rts_for_vrf_batch(struct bgp *bgp_vrf,
							  struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	batch_note("unconfigure export", bgp_vrf, cfgd_rts);
}

/* A route-target as the handler parses it. */
static struct bgp_evpn_cfgd_rt *rt_of(const char *text)
{
	struct ecommunity *ecom = ecommunity_str2com(text, ECOMMUNITY_ROUTE_TARGET, 0);
	struct bgp_evpn_cfgd_rt *cfgd_rt;

	assert(ecom);
	cfgd_rt = bgp_evpn_cfgd_rt_from_ecom(ecom, false);
	ecommunity_free(&ecom);
	assert(cfgd_rt);
	return cfgd_rt;
}

/*
 * One case: the import route-target 65001:1 configured, the setter (add or
 * removal) of import with the n route-targets of names. Due: the result,
 * the text (NULL: none), the number handed to the import and to the
 * export function, in that order.
 */
static void rt_case(const char *name, bool add, const char *const *names, int n,
		    enum bgp_cfg_result want, const char *text, size_t import, size_t export)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_evpn_cfgd_rt *cfgd_rts[4] = {};
	struct bgp_evpn_rt_config *rt_config;
	enum bgp_cfg_result got;
	struct bgp *bgp;
	int i;

	assert(n <= (int)array_size(cfgd_rts));
	bgp = stored_begin(name);
	rt_config = bgp_evpn_rt_config_new();
	bgp->vrf_route_target_config = rt_config;
	bgp_evpn_cfgd_rt_slu_add(&rt_config->cfgd_import, rt_of("65001:1"));
	for (i = 0; i < n; i++)
		cfgd_rts[i] = rt_of(names[i]);
	memset(&batch, 0, sizeof(batch));

	if (add)
		got = bgp_evpn_vrf_rt_set(bgp, RT_TYPE_IMPORT, cfgd_rts, names, n, &out);
	else
		got = bgp_evpn_vrf_rt_unset(bgp, RT_TYPE_IMPORT, cfgd_rts, names, n, &out);

	stored_due("the result", got, want);
	stored_text_due(&out, text);
	stored_due("the calls of the list functions", batch.calls, 2);
	if (batch.calls == 2) {
		stored_due("the first call being another",
			   strcmp(batch.callee[0],
				  add ? "configure import" : "unconfigure import") != 0,
			   false);
		stored_due("the second call being another",
			   strcmp(batch.callee[1],
				  add ? "configure export" : "unconfigure export") != 0,
			   false);
		stored_due("the instance of the first call", (uintptr_t)batch.bgp[0],
			   (uintptr_t)bgp);
		stored_due("the instance of the second call", (uintptr_t)batch.bgp[1],
			   (uintptr_t)bgp);
		stored_due("the import route-targets handed on", batch.handed[0], import);
		stored_due("the export route-targets handed on", batch.handed[1], export);
	}
	for (i = 0; i < n; i++)
		stored_due("an entry of the array left", cfgd_rts[i] != NULL, false);
	/* the stand-ins store nothing: the configured lists are as they were */
	stored_due("the configured import route-targets",
		   bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_import), 1);
	stored_due("the configured export route-targets",
		   bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_export), 0);
	stored_end();

	bgp_cfg_out_fini(&out);
	for (i = 0; i < n; i++)
		if (cfgd_rts[i])
			bgp_evpn_cfgd_rt_free(cfgd_rts[i]);
	bgp_evpn_rt_config_free(rt_config);
	bgp->vrf_route_target_config = NULL;
}

void cfg_stored_cases_evpn_ipvrf(void)
{
	static const char *const have_and_new[] = { "65001:1", "65001:2" };
	static const char *const have[] = { "65001:1" };
	static const char *const fresh[] = { "65001:2" };
	static const char *const none_and_have[] = { "65001:9", "65001:1" };
	static const char *const none[] = { "65001:9" };

	rt_case("evpn ipvrf, vrf route-target, one configured and one new", true, have_and_new, 2,
		BGP_CFG_STORED_WARNED, RT_HAVE_1, 1, 0);
	rt_case("evpn ipvrf, vrf route-target, the one configured", true, have, 1, BGP_CFG_WARNED,
		RT_HAVE_1, 0, 0);
	rt_case("evpn ipvrf, vrf route-target, a new one", true, fresh, 1, BGP_CFG_OK, NULL, 1, 0);
	rt_case("evpn ipvrf, vrf route-target removal, one not configured and the configured one",
		false, none_and_have, 2, BGP_CFG_STORED_WARNED, RT_NONE_9, 1, 0);
	rt_case("evpn ipvrf, vrf route-target removal, one not configured", false, none, 1,
		BGP_CFG_WARNED, RT_NONE_9, 0, 0);
	rt_case("evpn ipvrf, vrf route-target removal, the configured one", false, have, 1,
		BGP_CFG_OK, NULL, 1, 0);
}
