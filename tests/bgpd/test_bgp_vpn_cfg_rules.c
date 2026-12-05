// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the VPN area of bgpd's configuration API (bgp_vpn_cfg.h),
 * called with facts only: no BGP instance exists in this program. Every
 * refusal of every rule with its result and its exact text, the order of
 * two refusals where a rule has more than one, and an accepted case.
 */

#include <zebra.h>

#include "memory.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_vpn_cfg.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

#define NO_VPN "% error: Please unconfigure import vrf commands before using vpn commands\n"
#define NO_VRF "% error: Please unconfigure vpn to vrf commands before using import vrf commands\n"
#define IDX    "it's already configured as idx-mode.\n"
#define EXPLICIT "it's already configured as explicit-mode.\n"
#define AUTO	 "it's already configured as auto-mode.\n"
#define PER_VRF                                                                                   \
	"sid vpn per-vrf sid and per-af sid are mutually exclusive\n"                             \
	"Failed: per-vrf sid is configured. Remove per-vrf sid before configuring per-af sid\n"
#define PER_AF                                                                                    \
	"per-vrf sid and per-af sid are mutually exclusive\n"                                     \
	"Failed: per-af sid is configured. Remove per-af sid before configuring per-vrf sid\n"
#define UNICAST                                                                                   \
	"sid export is configured on unicast\n"                                                   \
	"Remove it before configuring sid vpn"
#define NOT_DEFAULT "SRv6 unicast is only supported on the default BGP instance\n"
#define U_PER_AF                                                                                  \
	"sid vpn per afi is configured.\n"                                                        \
	"Remove it first before configuring encapsulation SRv6 over default vrf"
#define U_PER_VRF                                                                                 \
	"sid vpn per-vrf is configured.\n"                                                        \
	"Remove it first before configuring encapsulation SRv6 over default vrf.\n"
#define BEHAVIOR                                                                                  \
	"% SID export is already configured. Unconfigure it first to reconfigure with a different behavior.\n"
#define DT46_MODE                                                                                 \
	"% DT46 sid export mode mismatch with IPv6 unicast. Both address families must use the same mode (auto/index/explicit).\n"
#define DT46_INDEX                                                                                \
	"% DT46 sid index mismatch with IPv4 unicast (configured as 7). Both address families must use the same index.\n"
#define DT46_VALUE                                                                                \
	"% DT46 explicit SID value mismatch with IPv6 unicast. Both address families must use the same SID value.\n"
#define VIEW	      "% import|export vpn valid only for bgp vrf or default instance\n"
#define SELF_IMPORT   "% Cannot import vrf RED into itself\n"
#define SELF_UNIMPORT "% Cannot unimport vrf default into itself\n"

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
	const struct bgp_sid_alloc a_auto = { .mode = BGP_SID_ALLOC_AUTO };
	const struct bgp_sid_alloc a_idx5 = { .mode = BGP_SID_ALLOC_INDEX, .index = 5 };
	struct bgp_sid_alloc a_expl = { .mode = BGP_SID_ALLOC_EXPLICIT };
	const struct bgp_sid_state none = {};
	const struct bgp_sid_state s_auto = { .sid_auto = true };
	const struct bgp_sid_state s_idx7 = { .index = 7 };
	struct bgp_sid_state s_expl = { .has_explicit = true };
	const struct bgp_srv6_unicast_sid_state u_none = {};
	const struct bgp_srv6_unicast_sid_state u_auto = { .sid = s_auto };
	const struct bgp_srv6_unicast_sid_state u_auto46 = { .sid = s_auto, .dt46 = true };
	const struct bgp_srv6_unicast_sid_state u_idx7_46 = { .sid = s_idx7, .dt46 = true };
	struct bgp_srv6_unicast_sid_state u_expl46 = { .dt46 = true };

	inet_pton(AF_INET6, "2001:db8::1", &a_expl.addr);
	inet_pton(AF_INET6, "2001:db8::2", &s_expl.addr);
	u_expl46.sid = s_expl;

	/* The two families of leak commands */
	said("leak: import vrf configured", bgp_vpn_leak_rule(true, false, &out), BGP_CFG_REFUSED,
	     NO_VPN);
	said("leak: exported to a vrf", bgp_vpn_leak_rule(false, true, &out), BGP_CFG_REFUSED,
	     NO_VPN);
	said("leak: accepted", bgp_vpn_leak_rule(false, false, &out), BGP_CFG_OK, "");
	said("vrf import: export to vpn configured", bgp_vrf_import_rule(true, false, &out),
	     BGP_CFG_REFUSED, NO_VRF);
	said("vrf import: import from vpn configured", bgp_vrf_import_rule(false, true, &out),
	     BGP_CFG_REFUSED, NO_VRF);
	said("vrf import: accepted", bgp_vrf_import_rule(false, false, &out), BGP_CFG_OK, "");

	/* Removals that name a value */
	said("label mode unset: per-nexthop named, per-vrf set",
	     bgp_vpn_label_export_mode_unset_rule(false, true, &out), BGP_CFG_NO_MATCH, "");
	said("label mode unset: per-vrf named, per-nexthop set",
	     bgp_vpn_label_export_mode_unset_rule(true, false, &out), BGP_CFG_NO_MATCH, "");
	said("label mode unset: accepted", bgp_vpn_label_export_mode_unset_rule(true, true, &out),
	     BGP_CFG_OK, "");
	said("label unset: auto named, label set",
	     bgp_vpn_label_export_unset_rule(false, 100, true, 0, &out), BGP_CFG_REFUSED, "");
	said("label unset: another label named",
	     bgp_vpn_label_export_unset_rule(false, 100, false, 200, &out), BGP_CFG_REFUSED, "");
	said("label unset: label named, auto set",
	     bgp_vpn_label_export_unset_rule(true, MPLS_LABEL_NONE, false, 200, &out),
	     BGP_CFG_REFUSED, "");
	said("label unset: same label accepted",
	     bgp_vpn_label_export_unset_rule(false, 100, false, 100, &out), BGP_CFG_OK, "");
	said("label unset: label 0 accepted",
	     bgp_vpn_label_export_unset_rule(false, 100, false, 0, &out), BGP_CFG_OK, "");
	said("label unset: auto accepted",
	     bgp_vpn_label_export_unset_rule(true, MPLS_LABEL_NONE, true, 0, &out), BGP_CFG_OK, "");

	/* A SID does not change its mode */
	said("sid mode: auto over index", bgp_sid_alloc_mode_rule(&a_auto, &s_idx7, &out),
	     BGP_CFG_REFUSED, IDX);
	said("sid mode: auto over explicit", bgp_sid_alloc_mode_rule(&a_auto, &s_expl, &out),
	     BGP_CFG_REFUSED, EXPLICIT);
	said("sid mode: index over auto", bgp_sid_alloc_mode_rule(&a_idx5, &s_auto, &out),
	     BGP_CFG_REFUSED, AUTO);
	said("sid mode: explicit over index", bgp_sid_alloc_mode_rule(&a_expl, &s_idx7, &out),
	     BGP_CFG_REFUSED, IDX);
	said("sid mode: accepted", bgp_sid_alloc_mode_rule(&a_idx5, &none, &out), BGP_CFG_OK, "");

	/* sid vpn export */
	said("sid vpn: per-vrf sid set",
	     bgp_vpn_sid_export_set_rule(true, true, &a_auto, &s_idx7, &out), BGP_CFG_REFUSED,
	     PER_VRF);
	said("sid vpn: unicast sid set",
	     bgp_vpn_sid_export_set_rule(false, true, &a_auto, &s_idx7, &out), BGP_CFG_REFUSED,
	     UNICAST);
	said("sid vpn: mode change",
	     bgp_vpn_sid_export_set_rule(false, false, &a_auto, &s_idx7, &out), BGP_CFG_REFUSED,
	     IDX);
	said("sid vpn: other index in index mode accepted",
	     bgp_vpn_sid_export_set_rule(false, false, &a_idx5, &s_idx7, &out), BGP_CFG_OK, "");
	said("sid vpn: accepted", bgp_vpn_sid_export_set_rule(false, false, &a_expl, &none, &out),
	     BGP_CFG_OK, "");

	/* sid vpn per-vrf export */
	said("per-vrf exclusion: per-af sid set",
	     bgp_vpn_sid_per_vrf_exclusion_rule(true, true, &out), BGP_CFG_REFUSED, PER_AF);
	said("per-vrf exclusion: unicast sid set",
	     bgp_vpn_sid_per_vrf_exclusion_rule(false, true, &out), BGP_CFG_REFUSED, UNICAST);
	said("per-vrf exclusion: accepted", bgp_vpn_sid_per_vrf_exclusion_rule(false, false, &out),
	     BGP_CFG_OK, "");
	said("sid per-vrf: per-af sid set",
	     bgp_vpn_sid_per_vrf_export_set_rule(true, false, &a_auto, &s_expl, &out),
	     BGP_CFG_REFUSED, PER_AF);
	said("sid per-vrf: unicast sid set",
	     bgp_vpn_sid_per_vrf_export_set_rule(false, true, &a_auto, &s_expl, &out),
	     BGP_CFG_REFUSED, UNICAST);
	said("sid per-vrf: mode change",
	     bgp_vpn_sid_per_vrf_export_set_rule(false, false, &a_auto, &s_expl, &out),
	     BGP_CFG_REFUSED, EXPLICIT);
	said("sid per-vrf: other value in explicit mode accepted",
	     bgp_vpn_sid_per_vrf_export_set_rule(false, false, &a_expl, &s_expl, &out), BGP_CFG_OK,
	     "");
	said("sid per-vrf: accepted",
	     bgp_vpn_sid_per_vrf_export_set_rule(false, false, &a_auto, &none, &out), BGP_CFG_OK,
	     "");

	/* sid export of SRv6 unicast */
	said("unicast exclusion: not the default instance",
	     bgp_srv6_unicast_sid_exclusion_rule(false, true, true, &out), BGP_CFG_REFUSED,
	     NOT_DEFAULT);
	said("unicast exclusion: per-af sid set",
	     bgp_srv6_unicast_sid_exclusion_rule(true, true, true, &out), BGP_CFG_REFUSED,
	     U_PER_AF);
	said("unicast exclusion: per-vrf sid set",
	     bgp_srv6_unicast_sid_exclusion_rule(true, false, true, &out), BGP_CFG_REFUSED,
	     U_PER_VRF);
	said("unicast exclusion: accepted",
	     bgp_srv6_unicast_sid_exclusion_rule(true, false, false, &out), BGP_CFG_OK, "");
	said("sid unicast: exclusion first",
	     bgp_srv6_unicast_sid_export_set_rule(false, false, false, &a_auto, true, &u_auto,
						  AFI_IP6, &u_none, &out),
	     BGP_CFG_REFUSED, NOT_DEFAULT);
	said("sid unicast: behavior change",
	     bgp_srv6_unicast_sid_export_set_rule(true, false, false, &a_auto, true, &u_auto,
						  AFI_IP6, &u_idx7_46, &out),
	     BGP_CFG_REFUSED, BEHAVIOR);
	said("sid unicast: behavior dropped",
	     bgp_srv6_unicast_sid_export_set_rule(true, false, false, &a_auto, false, &u_auto46,
						  AFI_IP6, &u_none, &out),
	     BGP_CFG_REFUSED, BEHAVIOR);
	said("sid unicast: set again accepted",
	     bgp_srv6_unicast_sid_export_set_rule(true, false, false, &a_auto, true, &u_auto46,
						  AFI_IP6, &u_idx7_46, &out),
	     BGP_CFG_OK, "");
	said("sid unicast: mode change",
	     bgp_srv6_unicast_sid_export_set_rule(true, false, false, &a_idx5, true, &u_auto,
						  AFI_IP6, &u_idx7_46, &out),
	     BGP_CFG_REFUSED, AUTO);
	said("sid unicast: dt46 mode mismatch",
	     bgp_srv6_unicast_sid_export_set_rule(true, false, false, &a_auto, true, &u_none,
						  AFI_IP6, &u_idx7_46, &out),
	     BGP_CFG_REFUSED, DT46_MODE);
	said("sid unicast: dt46 index mismatch",
	     bgp_srv6_unicast_sid_export_set_rule(true, false, false, &a_idx5, true, &u_none,
						  AFI_IP, &u_idx7_46, &out),
	     BGP_CFG_REFUSED, DT46_INDEX);
	said("sid unicast: dt46 value mismatch",
	     bgp_srv6_unicast_sid_export_set_rule(true, false, false, &a_expl, true, &u_none,
						  AFI_IP6, &u_expl46, &out),
	     BGP_CFG_REFUSED, DT46_VALUE);
	said("sid unicast: other family without dt46 accepted",
	     bgp_srv6_unicast_sid_export_set_rule(true, false, false, &a_idx5, true, &u_none,
						  AFI_IP6, &u_auto, &out),
	     BGP_CFG_OK, "");
	said("sid unicast: no dt46 beside a dt46 family accepted",
	     bgp_srv6_unicast_sid_export_set_rule(true, false, false, &a_idx5, false, &u_none,
						  AFI_IP6, &u_auto46, &out),
	     BGP_CFG_OK, "");
	a_expl.addr = s_expl.addr;
	said("sid unicast: dt46 same value accepted",
	     bgp_srv6_unicast_sid_export_set_rule(true, false, false, &a_expl, true, &u_none,
						  AFI_IP6, &u_expl46, &out),
	     BGP_CFG_OK, "");

	/* import|export vpn: the kind of the instance */
	said("imexport instance: a view", bgp_vpn_imexport_instance_rule(false, &out),
	     BGP_CFG_REFUSED, VIEW);
	said("imexport instance: accepted", bgp_vpn_imexport_instance_rule(true, &out), BGP_CFG_OK,
	     "");

	/* import vrf: not into itself */
	said("vrf import self: import", bgp_vrf_import_self_rule(true, false, "RED", &out),
	     BGP_CFG_WARNED, SELF_IMPORT);
	said("vrf import self: unimport", bgp_vrf_import_self_rule(true, true, "default", &out),
	     BGP_CFG_WARNED, SELF_UNIMPORT);
	said("vrf import self: accepted", bgp_vrf_import_self_rule(false, false, "RED", &out),
	     BGP_CFG_OK, "");

	return failed;
}
