// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the EVPN area of bgpd's configuration API
 * (bgp_evpn_cfg.h), called with facts only: no BGP instance exists in this
 * program. Every refusal of every rule with its result and its exact
 * text, the order of two refusals where a rule has more than one, and the
 * accepted cases.
 */

#include <zebra.h>

#include "memory.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_rd.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

#define OTHER	    "% Please unconfigure EVPN in VRF RED\n"
#define RD_NONE	    "% RD is not configured for this VRF\n"
#define RD_OTHER    "% RD specified does not match configuration for this VRF\n"
#define RFC_NONE    "% RFC 8365 compatible automatic route-target is not configured for this VRF\n"
#define AUTO_NONE   "% Automatic route-target is not configured for this VRF\n"
#define AUTO_NEVER  "% Automatic route-target \"add-never\" is not configured for this VRF\n"
#define AUTO_ALWAYS "% Automatic route-target \"add-always\" is not configured for this VRF\n"

#define NOT_CFGD BGP_EVPN_AUTORT_NOT_CFGD
#define ALWAYS	 BGP_EVPN_AUTORT_ADD_ALWAYS
#define NEVER	 BGP_EVPN_AUTORT_ADD_NEVER
#define NO_MAN	 BGP_EVPN_AUTORT_ADD_IF_NO_MANUAL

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

/* An RD of type 0, ASN:NN, as str2prefix_rd() makes it. */
static struct prefix_rd rd_of(const char *text)
{
	struct prefix_rd prd = {};

	assert(str2prefix_rd(text, &prd));
	return prd;
}

static void advertise_all_vni_cases(void)
{
	said("advertise-all-vni: another instance has EVPN on",
	     bgp_evpn_advertise_all_vni_rule(true, "VRF RED", &out), BGP_CFG_REFUSED, OTHER);
	said("advertise-all-vni: accepted",
	     bgp_evpn_advertise_all_vni_rule(false, "VRF RED", &out), BGP_CFG_OK, "");
}

static void rd_unset_cases(void)
{
	struct prefix_rd old = rd_of("65001:10");
	struct prefix_rd same = rd_of("65001:10");
	struct prefix_rd other = rd_of("65001:11");

	said("vrf rd unset: none configured, none named",
	     bgp_evpn_vrf_rd_unset_rule(false, &old, NULL, &out), BGP_CFG_WARNED, RD_NONE);
	/* the first refusal comes before the comparison */
	said("vrf rd unset: none configured, another named",
	     bgp_evpn_vrf_rd_unset_rule(false, &old, &other, &out), BGP_CFG_WARNED, RD_NONE);
	said("vrf rd unset: none configured, the held one named",
	     bgp_evpn_vrf_rd_unset_rule(false, &old, &same, &out), BGP_CFG_WARNED, RD_NONE);
	said("vrf rd unset: another named", bgp_evpn_vrf_rd_unset_rule(true, &old, &other, &out),
	     BGP_CFG_WARNED, RD_OTHER);
	said("vrf rd unset: the configured one named",
	     bgp_evpn_vrf_rd_unset_rule(true, &old, &same, &out), BGP_CFG_OK, "");
	said("vrf rd unset: none named", bgp_evpn_vrf_rd_unset_rule(true, &old, NULL, &out),
	     BGP_CFG_OK, "");
}

static void rfc8365_unset_cases(void)
{
	said("vrf rfc8365 unset: none set",
	     bgp_evpn_vrf_autort_rfc8365_unset_rule(false, false, true, true, &out),
	     BGP_CFG_REFUSED, RFC_NONE);
	said("vrf rfc8365 unset: import set, export named",
	     bgp_evpn_vrf_autort_rfc8365_unset_rule(true, false, false, true, &out),
	     BGP_CFG_REFUSED, RFC_NONE);
	said("vrf rfc8365 unset: export set, import named",
	     bgp_evpn_vrf_autort_rfc8365_unset_rule(false, true, true, false, &out),
	     BGP_CFG_REFUSED, RFC_NONE);
	said("vrf rfc8365 unset: import set, both named",
	     bgp_evpn_vrf_autort_rfc8365_unset_rule(true, false, true, true, &out), BGP_CFG_OK, "");
	said("vrf rfc8365 unset: export set, export named",
	     bgp_evpn_vrf_autort_rfc8365_unset_rule(false, true, false, true, &out), BGP_CFG_OK,
	     "");
}

static void auto_rt_unset_cases(void)
{
	said("vrf auto-rt unset: none configured",
	     bgp_evpn_vrf_auto_rt_unset_rule(NOT_CFGD, NOT_CFGD, true, true, NEVER, "add-never",
					     &out),
	     BGP_CFG_REFUSED, AUTO_NEVER);
	said("vrf auto-rt unset: another mode",
	     bgp_evpn_vrf_auto_rt_unset_rule(ALWAYS, NO_MAN, true, true, NEVER, "add-never", &out),
	     BGP_CFG_REFUSED, AUTO_NEVER);
	said("vrf auto-rt unset: the mode in the other direction",
	     bgp_evpn_vrf_auto_rt_unset_rule(NEVER, NOT_CFGD, false, true, NEVER, "add-never",
					     &out),
	     BGP_CFG_REFUSED, AUTO_NEVER);
	said("vrf auto-rt unset: the deprecated form, no mode in the text",
	     bgp_evpn_vrf_auto_rt_unset_rule(NEVER, NEVER, true, true, ALWAYS, NULL, &out),
	     BGP_CFG_REFUSED, AUTO_NONE);
	said("vrf auto-rt unset: add-always named, the text",
	     bgp_evpn_vrf_auto_rt_unset_rule(NOT_CFGD, NOT_CFGD, true, false, ALWAYS, "add-always",
					     &out),
	     BGP_CFG_REFUSED, AUTO_ALWAYS);
	said("vrf auto-rt unset: import has the mode",
	     bgp_evpn_vrf_auto_rt_unset_rule(NEVER, NOT_CFGD, true, true, NEVER, "add-never", &out),
	     BGP_CFG_OK, "");
	said("vrf auto-rt unset: export has the mode",
	     bgp_evpn_vrf_auto_rt_unset_rule(NOT_CFGD, ALWAYS, false, true, ALWAYS, NULL, &out),
	     BGP_CFG_OK, "");
}

static void auto_rt_all_unset_cases(void)
{
	said("vrf auto-rt unset all: nothing configured",
	     bgp_evpn_vrf_auto_rt_all_unset_rule(NOT_CFGD, NOT_CFGD, false, false, true, true,
						 &out),
	     BGP_CFG_REFUSED, AUTO_NONE);
	said("vrf auto-rt unset all: only the other direction",
	     bgp_evpn_vrf_auto_rt_all_unset_rule(NEVER, NOT_CFGD, true, false, false, true, &out),
	     BGP_CFG_REFUSED, AUTO_NONE);
	said("vrf auto-rt unset all: an add-mode",
	     bgp_evpn_vrf_auto_rt_all_unset_rule(NOT_CFGD, NO_MAN, false, false, true, true, &out),
	     BGP_CFG_OK, "");
	said("vrf auto-rt unset all: the rfc8365 encoding",
	     bgp_evpn_vrf_auto_rt_all_unset_rule(NOT_CFGD, NOT_CFGD, true, false, true, false,
						 &out),
	     BGP_CFG_OK, "");
}

int main(int argc, char **argv)
{
	advertise_all_vni_cases();
	rd_unset_cases();
	rfc8365_unset_cases();
	auto_rt_unset_cases();
	auto_rt_all_unset_cases();
	return failed;
}
