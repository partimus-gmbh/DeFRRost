// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the VNI node of bgpd's configuration API (bgp_evpn_cfg.h),
 * called with facts only: no BGP instance exists in this
 * program. Every refusal of every rule with its result and its exact text,
 * the order of two refusals where a rule has more than one, and the
 * accepted cases.
 */

#include <zebra.h>

#include "memory.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_evpn_cfg.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

#define NOT_EVPN    "This command is only supported under EVPN VRF\n"
#define NO_VNI	    "% Specified VNI does not exist\n"
#define NOT_CFGD    "% Specified VNI is not configured\n"
#define RD_NONE	    "% RD is not configured for this VNI\n"
#define RD_OTHER    "% RD specified does not match configuration for this VNI\n"
#define RT_DUP	    "% RT specified already configured for this VNI: 65001:1\n"
#define RT_NONE	    "% RT specified does not match configuration for this VNI: 65001:1\n"
#define IMPORT_NONE "% Import RT is not configured for this VNI\n"
#define EXPORT_NONE "% Export RT is not configured for this VNI\n"
#define AUTO_MODE   "% Automatic route-target \"add-never\" is not configured for this VNI\n"
#define AUTO_NONE   "% Automatic route-target is not configured for this VNI\n"

static int failed;
static struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

/* The rule gave the result want and exactly text. Ends the output. */
static void said(const char *name, enum bgp_cfg_result got, enum bgp_cfg_result want,
		 const char *text)
{
	const struct bgp_cfg_out_chunk *chunk;
	char got_text[1024] = "";
	bool ok;

	for (chunk = out.first; chunk; chunk = chunk->next)
		strlcat(got_text, chunk->text, sizeof(got_text));
	bgp_cfg_out_fini(&out);

	ok = got == want && !strcmp(got_text, text);
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("result %d and '%s' where result %d and '%s' were due\n", got, got_text,
		       want, text);
		failed = 1;
	}
}

int main(int argc, char **argv)
{
	const char *rt = "65001:1";

	said("enabled: EVPN off", bgp_evpn_instance_rule(false, &out), BGP_CFG_WARNED, NOT_EVPN);
	said("enabled: accepted", bgp_evpn_instance_rule(true, &out), BGP_CFG_OK, "");

	/* the first refusal shadows the second */
	said("vni unset: does not exist", bgp_evpn_vni_unset_rule(false, false, &out),
	     BGP_CFG_WARNED, NO_VNI);
	said("vni unset: not configured", bgp_evpn_vni_unset_rule(true, false, &out),
	     BGP_CFG_WARNED, NOT_CFGD);
	said("vni unset: accepted", bgp_evpn_vni_unset_rule(true, true, &out), BGP_CFG_OK, "");

	said("rd unset: not configured, another named",
	     bgp_evpn_vni_rd_unset_rule(false, false, &out), BGP_CFG_WARNED, RD_NONE);
	said("rd unset: another named", bgp_evpn_vni_rd_unset_rule(true, false, &out),
	     BGP_CFG_WARNED, RD_OTHER);
	said("rd unset: accepted", bgp_evpn_vni_rd_unset_rule(true, true, &out), BGP_CFG_OK, "");

	said("rt set: import has it",
	     bgp_evpn_vni_rt_set_rule(RT_TYPE_IMPORT, true, false, rt, &out), BGP_CFG_WARNED,
	     RT_DUP);
	said("rt set: import, export has it",
	     bgp_evpn_vni_rt_set_rule(RT_TYPE_IMPORT, false, true, rt, &out), BGP_CFG_OK, "");
	said("rt set: export has it",
	     bgp_evpn_vni_rt_set_rule(RT_TYPE_EXPORT, false, true, rt, &out), BGP_CFG_WARNED,
	     RT_DUP);
	said("rt set: export, import has it",
	     bgp_evpn_vni_rt_set_rule(RT_TYPE_EXPORT, true, false, rt, &out), BGP_CFG_OK, "");
	said("rt set: both have it", bgp_evpn_vni_rt_set_rule(RT_TYPE_BOTH, true, true, rt, &out),
	     BGP_CFG_WARNED, RT_DUP);
	said("rt set: both, import has it",
	     bgp_evpn_vni_rt_set_rule(RT_TYPE_BOTH, true, false, rt, &out), BGP_CFG_OK, "");
	said("rt set: both, export has it",
	     bgp_evpn_vni_rt_set_rule(RT_TYPE_BOTH, false, true, rt, &out), BGP_CFG_OK, "");
	said("rt set: both, neither has it",
	     bgp_evpn_vni_rt_set_rule(RT_TYPE_BOTH, false, false, rt, &out), BGP_CFG_OK, "");

	said("rt unset: import does not have it",
	     bgp_evpn_vni_rt_unset_rule(RT_TYPE_IMPORT, false, true, rt, &out), BGP_CFG_WARNED,
	     RT_NONE);
	said("rt unset: import has it",
	     bgp_evpn_vni_rt_unset_rule(RT_TYPE_IMPORT, true, false, rt, &out), BGP_CFG_OK, "");
	said("rt unset: export does not have it",
	     bgp_evpn_vni_rt_unset_rule(RT_TYPE_EXPORT, true, false, rt, &out), BGP_CFG_WARNED,
	     RT_NONE);
	said("rt unset: export has it",
	     bgp_evpn_vni_rt_unset_rule(RT_TYPE_EXPORT, false, true, rt, &out), BGP_CFG_OK, "");
	said("rt unset: both, neither has it",
	     bgp_evpn_vni_rt_unset_rule(RT_TYPE_BOTH, false, false, rt, &out), BGP_CFG_WARNED,
	     RT_NONE);
	said("rt unset: both, import has it",
	     bgp_evpn_vni_rt_unset_rule(RT_TYPE_BOTH, true, false, rt, &out), BGP_CFG_OK, "");
	said("rt unset: both, export has it",
	     bgp_evpn_vni_rt_unset_rule(RT_TYPE_BOTH, false, true, rt, &out), BGP_CFG_OK, "");

	said("rt all unset: no import", bgp_evpn_vni_rt_all_unset_rule(RT_TYPE_IMPORT, false, &out),
	     BGP_CFG_WARNED, IMPORT_NONE);
	said("rt all unset: no export", bgp_evpn_vni_rt_all_unset_rule(RT_TYPE_EXPORT, false, &out),
	     BGP_CFG_WARNED, EXPORT_NONE);
	said("rt all unset: import accepted",
	     bgp_evpn_vni_rt_all_unset_rule(RT_TYPE_IMPORT, true, &out), BGP_CFG_OK, "");
	said("rt all unset: export accepted",
	     bgp_evpn_vni_rt_all_unset_rule(RT_TYPE_EXPORT, true, &out), BGP_CFG_OK, "");

	said("autort unset: nothing to clear, a mode named",
	     bgp_evpn_vni_autort_unset_rule(false, false, "add-never", &out), BGP_CFG_WARNED,
	     AUTO_MODE);
	said("autort unset: nothing to clear, no mode named",
	     bgp_evpn_vni_autort_unset_rule(false, false, NULL, &out), BGP_CFG_WARNED, AUTO_NONE);
	said("autort unset: import accepted",
	     bgp_evpn_vni_autort_unset_rule(true, false, "add-never", &out), BGP_CFG_OK, "");
	said("autort unset: export accepted",
	     bgp_evpn_vni_autort_unset_rule(false, true, NULL, &out), BGP_CFG_OK, "");

	said("advertise subnet: no tenant instance",
	     bgp_evpn_vni_advertise_subnet_set_rule(false, &out), BGP_CFG_WARNED, "");
	said("advertise subnet: accepted", bgp_evpn_vni_advertise_subnet_set_rule(true, &out),
	     BGP_CFG_OK, "");

	return failed;
}
