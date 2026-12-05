// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the EVPN area, see bgp_evpn_cfg.h. The texts, the
 * order of the refusals and the bodies of the setters are the ones of the
 * classic CLI handlers: same order of side effects, the same result when
 * the value is already set.
 */

#include <zebra.h>

#include "hash.h"
#include "ipaddr.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"
#include "routemap.h"
#include "vxlan.h"

#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_zebra.h"


/*
 * Rules. A rule takes the facts it needs as typed values and no instance:
 * the classic adapters below read the facts from the running state, a
 * caller with a candidate configuration reads them from there. A rule
 * changes nothing but the output it appends to.
 */

enum bgp_cfg_result bgp_evpn_dad_rule(bool evpn_enabled, struct bgp_cfg_out *out)
{
	if (!evpn_enabled) {
		bgp_cfg_out_add(out, "This command is only supported under the EVPN VRF\n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_instance_rule(bool evpn_instance, struct bgp_cfg_out *out)
{
	if (!evpn_instance) {
		bgp_cfg_out_add(out, "This command is only supported under EVPN VRF\n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_macvrf_soo_set_rule(bool has_evpn, bool is_evpn,
						 const char *evpn_name, struct bgp_cfg_out *out)
{
	if (!has_evpn)
		return BGP_CFG_WARNED;

	if (!is_evpn) {
		bgp_cfg_out_add(out, "%% Please configure MAC-VRF SoO in the EVPN underlay: %s\n",
				evpn_name);
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_macvrf_soo_unset_rule(bool has_evpn, struct bgp_cfg_out *out)
{
	if (!has_evpn)
		return BGP_CFG_WARNED;
	return BGP_CFG_OK;
}

/* The refusals of the address family, shared by both forms of advertise. */
static enum bgp_cfg_result advertise_type5_family_rule(afi_t afi, safi_t safi,
						       struct bgp_cfg_out *out)
{
	if (!(afi == AFI_IP || afi == AFI_IP6)) {
		bgp_cfg_out_add(out, "%% Only ipv4 or ipv6 address families are supported\n");
		return BGP_CFG_WARNED;
	}

	if (safi != SAFI_UNICAST && safi != SAFI_MPLS_VPN) {
		bgp_cfg_out_add(out, "%% Only unicast and vpn SAFIs are supported\n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

static enum bgp_cfg_result advertise_type5_gateway_ip_rule(safi_t safi, bool gateway_ip,
							   struct bgp_cfg_out *out)
{
	if (safi == SAFI_MPLS_VPN && gateway_ip) {
		bgp_cfg_out_add(out,
				"%% gateway-ip overlay index is only supported for unicast SAFI\n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

static enum bgp_cfg_result advertise_type5_skip_rule(safi_t safi, bool skip_evpn_imported,
						     struct bgp_cfg_out *out)
{
	if (safi == SAFI_MPLS_VPN && skip_evpn_imported) {
		bgp_cfg_out_add(out, "%% skip-evpn-imported is only supported for unicast SAFI\n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_advertise_type5_set_rule(afi_t afi, safi_t safi, bool gateway_ip,
						      bool skip_evpn_imported,
						      struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;

	ret = advertise_type5_family_rule(afi, safi, out);
	if (ret != BGP_CFG_OK)
		return ret;
	ret = advertise_type5_gateway_ip_rule(safi, gateway_ip, out);
	if (ret != BGP_CFG_OK)
		return ret;
	return advertise_type5_skip_rule(safi, skip_evpn_imported, out);
}

enum bgp_cfg_result bgp_evpn_advertise_type5_unset_rule(afi_t afi, safi_t safi, bool gateway_ip,
							bool skip_evpn_imported,
							struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;

	ret = advertise_type5_family_rule(afi, safi, out);
	if (ret != BGP_CFG_OK)
		return ret;
	ret = advertise_type5_skip_rule(safi, skip_evpn_imported, out);
	if (ret != BGP_CFG_OK)
		return ret;
	return advertise_type5_gateway_ip_rule(safi, gateway_ip, out);
}

enum bgp_cfg_result bgp_evpn_advertise_pip_rule(bool l3vni_vrf, struct bgp_cfg_out *out)
{
	if (!l3vni_vrf) {
		bgp_cfg_out_add(out, "This command is supported under L3VNI BGP EVPN VRF\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_advertise_pip_ip_unset_rule(bool ip_differs, bool mac_differs,
							 struct bgp_cfg_out *out)
{
	if (ip_differs) {
		bgp_cfg_out_add(out, "%% BGP EVPN PIP IP does not match\n");
		return BGP_CFG_REFUSED;
	}

	if (mac_differs) {
		bgp_cfg_out_add(out, "%% BGP EVPN PIP MAC does not match\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

/* Classic adapters and setters. */

/* flooding */

enum bgp_cfg_result bgp_evpn_flooding_set(struct bgp *bgp, enum vxlan_flood_control flood_ctrl)
{
	if (bgp->vxlan_flood_ctrl == flood_ctrl)
		return BGP_CFG_OK;

	bgp->vxlan_flood_ctrl = flood_ctrl;
	bgp_evpn_flood_control_change(bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_flooding_unset(struct bgp *bgp)
{
	return bgp_evpn_flooding_set(bgp, VXLAN_FLOOD_HEAD_END_REPL);
}

/* autort rfc8365-compatible */

enum bgp_cfg_result bgp_evpn_autort_rfc8365_set(struct bgp *bgp, bool import, bool export)
{
	bool changed = false;

	if (import && !bgp->autort_rfc8365_import) {
		bgp->autort_rfc8365_import = true;
		changed = true;
	}
	if (export && !bgp->autort_rfc8365_export) {
		bgp->autort_rfc8365_export = true;
		changed = true;
	}

	if (changed)
		bgp_evpn_handle_autort_change(bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_autort_rfc8365_unset(struct bgp *bgp, bool import, bool export)
{
	bool changed = false;

	if (import && bgp->autort_rfc8365_import) {
		bgp->autort_rfc8365_import = false;
		changed = true;
	}
	if (export && bgp->autort_rfc8365_export) {
		bgp->autort_rfc8365_export = false;
		changed = true;
	}

	if (changed)
		bgp_evpn_handle_autort_change(bgp);

	return BGP_CFG_OK;
}

/* default-originate */

static void default_originate_apply(struct bgp *bgp_vrf, afi_t afi, bool add)
{
	safi_t safi = SAFI_UNICAST; /* ipv4/ipv6 unicast */

	if (add) {
		/* bail if we are already advertising default route */
		if (evpn_default_originate_set(bgp_vrf, afi, safi))
			return;

		if (afi == AFI_IP)
			SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				 BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV4);
		else if (afi == AFI_IP6)
			SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				 BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV6);
	} else {
		/* bail out if we haven't advertised the default route */
		if (!evpn_default_originate_set(bgp_vrf, afi, safi))
			return;
		if (afi == AFI_IP)
			UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				   BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV4);
		else if (afi == AFI_IP6)
			UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				   BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV6);
	}

	/* Without a live L3VNI only the setting changes: the withdrawal has no
	 * origination rule and finds a local IP Prefix route by RD and prefix,
	 * so it would take the default route of another VRF with the same RD.
	 * The L3VNI add replays the setting, the L3VNI delete withdrew the
	 * route.
	 */
	if (is_l3vni_live(bgp_vrf))
		bgp_evpn_install_uninstall_default_route(bgp_vrf, afi, safi, NULL, add);
}

enum bgp_cfg_result bgp_evpn_default_originate_set(struct bgp *bgp_vrf, afi_t afi)
{
	default_originate_apply(bgp_vrf, afi, true);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_default_originate_unset(struct bgp *bgp_vrf, afi_t afi)
{
	default_originate_apply(bgp_vrf, afi, false);
	return BGP_CFG_OK;
}

/* dup-addr-detection */

enum bgp_cfg_result bgp_evpn_dad_set_check(const struct bgp *bgp, struct bgp_cfg_out *out)
{
	return bgp_evpn_dad_rule(EVPN_ENABLED(bgp), out);
}

enum bgp_cfg_result bgp_evpn_dad_set(struct bgp *bgp, uint32_t max_moves, uint32_t dad_time)
{
	bgp->evpn_info->dup_addr_detect = true;

	if (dad_time)
		bgp->evpn_info->dad_time = dad_time;
	if (max_moves)
		bgp->evpn_info->dad_max_moves = max_moves;

	bgp_zebra_dup_addr_detection(bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_dad_freeze_set(struct bgp *bgp, uint32_t freeze_time)
{
	bgp->evpn_info->dup_addr_detect = true;
	bgp->evpn_info->dad_freeze = true;
	bgp->evpn_info->dad_freeze_time = freeze_time;

	bgp_zebra_dup_addr_detection(bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_dad_unset_check(const struct bgp *bgp, struct bgp_cfg_out *out)
{
	return bgp_evpn_dad_rule(EVPN_ENABLED(bgp), out);
}

enum bgp_cfg_result bgp_evpn_dad_unset(struct bgp *bgp)
{
	if (!bgp->evpn_info->dup_addr_detect)
		return BGP_CFG_OK;
	/* Reset all parameters to default. */
	bgp->evpn_info->dup_addr_detect = false;
	bgp->evpn_info->dad_time = EVPN_DAD_DEFAULT_TIME;
	bgp->evpn_info->dad_max_moves = EVPN_DAD_DEFAULT_MAX_MOVES;
	bgp->evpn_info->dad_freeze = false;
	bgp->evpn_info->dad_freeze_time = 0;

	bgp_zebra_dup_addr_detection(bgp);

	return BGP_CFG_OK;
}

/*
 * A value that does not match ends the setter with a text and
 * CMD_SUCCESS in the classic CLI: BGP_CFG_OK. A value reset before it
 * stays reset and zebra is not told (kept).
 */
enum bgp_cfg_result bgp_evpn_dad_limits_unset(struct bgp *bgp, uint32_t max_moves,
					      uint32_t dad_time, struct bgp_cfg_out *out)
{
	if (max_moves) {
		if (bgp->evpn_info->dad_max_moves != max_moves) {
			bgp_cfg_out_add(out, "%% Value does not match with config\n");
			return BGP_CFG_OK;
		}
		bgp->evpn_info->dad_max_moves = EVPN_DAD_DEFAULT_MAX_MOVES;
	}

	if (dad_time) {
		if (bgp->evpn_info->dad_time != dad_time) {
			bgp_cfg_out_add(out, "%% Value does not match with config\n");
			return BGP_CFG_OK;
		}
		bgp->evpn_info->dad_time = EVPN_DAD_DEFAULT_TIME;
	}

	bgp_zebra_dup_addr_detection(bgp);

	return BGP_CFG_OK;
}

/* As bgp_evpn_dad_limits_unset(), freeze_time 0 for `freeze permanent`. */
enum bgp_cfg_result bgp_evpn_dad_freeze_unset(struct bgp *bgp, uint32_t freeze_time,
					      struct bgp_cfg_out *out)
{
	if (freeze_time) {
		if (bgp->evpn_info->dad_freeze_time != freeze_time) {
			bgp_cfg_out_add(out, "%% Value does not match with config\n");
			return BGP_CFG_OK;
		}
		bgp->evpn_info->dad_freeze_time = 0;
		bgp->evpn_info->dad_freeze = false;
	} else {
		if (bgp->evpn_info->dad_freeze_time) {
			bgp_cfg_out_add(out, "%% Value does not match with config\n");
			return BGP_CFG_OK;
		}
		bgp->evpn_info->dad_freeze = false;
	}

	bgp_zebra_dup_addr_detection(bgp);

	return BGP_CFG_OK;
}

/* mac-vrf soo */

enum bgp_cfg_result bgp_evpn_macvrf_soo_set_check(const struct bgp *bgp, struct bgp_cfg_out *out)
{
	const struct bgp *bgp_evpn = bgp_get_evpn();

	return bgp_evpn_macvrf_soo_set_rule(bgp_evpn && bgp_evpn->evpn_info, bgp == bgp_evpn,
					    bgp_evpn ? bgp_evpn->name_pretty : NULL, out);
}

enum bgp_cfg_result bgp_evpn_macvrf_soo_set(struct bgp *bgp_evpn, struct ecommunity *soo)
{
	bgp_evpn_handle_global_macvrf_soo_change(bgp_evpn, soo);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_macvrf_soo_unset_check(struct bgp_cfg_out *out)
{
	const struct bgp *bgp_evpn = bgp_get_evpn();

	return bgp_evpn_macvrf_soo_unset_rule(bgp_evpn && bgp_evpn->evpn_info, out);
}

enum bgp_cfg_result bgp_evpn_macvrf_soo_unset(struct bgp *bgp_evpn)
{
	bgp_evpn_handle_global_macvrf_soo_change(bgp_evpn, NULL /* new_soo */);

	return BGP_CFG_OK;
}

/* advertise <afi> <safi> */

static uint16_t bgp_evpn_suppress_import_from_evpn_flag(afi_t afi)
{
	if (afi == AFI_IP)
		return BGP_L2VPN_EVPN_SUPPRESS_IPV4_IMPORT_FROM_EVPN;
	if (afi == AFI_IP6)
		return BGP_L2VPN_EVPN_SUPPRESS_IPV6_IMPORT_FROM_EVPN;

	return 0;
}

/*
 * Clear EVPN-import Type-5 export suppression. The classic helper returned
 * a command code that its one caller did not read.
 */
static void bgp_evpn_clear_suppress_import_from_evpn(struct bgp *bgp_vrf, afi_t afi, safi_t safi)
{
	uint16_t flag = bgp_evpn_suppress_import_from_evpn_flag(afi);

	if (!flag)
		return;

	if (!CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag))
		return;

	if (BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF))
		zlog_debug("vrf %s: disable skip-evpn-imported for afi %s; advertising %u",
			   bgp_vrf->name_pretty, afi2str(afi),
			   advertise_type5_routes_bestpath(bgp_vrf, afi, safi) ||
				   advertise_type5_routes_multipath(bgp_vrf, afi, safi));

	UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag);

	/* Re-originate paths that were suppressed. */
	if (advertise_type5_routes_bestpath(bgp_vrf, afi, safi) ||
	    advertise_type5_routes_multipath(bgp_vrf, afi, safi))
		bgp_evpn_advertise_type5_routes(bgp_vrf, afi, safi);
}

enum bgp_cfg_result bgp_evpn_advertise_type5_set(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
						 bool gateway_ip, const char *rmap_name,
						 bool skip_evpn_imported)
{
	int rmap_changed = 0;
	enum overlay_index_type oly = gateway_ip ? OVERLAY_INDEX_GATEWAY_IP
						 : OVERLAY_INDEX_TYPE_NONE;
	bool adv_flag_changed = false;
	uint16_t flag_oi_none, flag_oi_gw_ip;
	uint16_t suppress_flag;
	bool has_flag_oi_none, has_flag_oi_gw_ip;
	bool was_advertising;
	bool skip_evpn_imported_newly_enabled = false;
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF);

	if (rmap_name) {
		if (!bgp_vrf->adv_cmd_rmap[afi][safi].name)
			rmap_changed = 1;
		else if (strcmp(rmap_name, bgp_vrf->adv_cmd_rmap[afi][safi].name) != 0)
			rmap_changed = 1;
	}

	if (safi == SAFI_UNICAST) {
		if (afi == AFI_IP) {
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV4_UNICAST;
			flag_oi_gw_ip = BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP;
		} else {
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV6_UNICAST;
			flag_oi_gw_ip = BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP;
		}
		suppress_flag = bgp_evpn_suppress_import_from_evpn_flag(afi);
	} else { /* SAFI_MPLS_VPN */
		if (afi == AFI_IP)
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV4_VPN;
		else
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV6_VPN;
		flag_oi_gw_ip = 0;
		suppress_flag = 0;
	}

	has_flag_oi_none = CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
	has_flag_oi_gw_ip = CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);
	was_advertising = has_flag_oi_none || has_flag_oi_gw_ip;
	skip_evpn_imported_newly_enabled = skip_evpn_imported &&
					   !CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
						       suppress_flag);

	/* Omitting gateway-ip leaves the overlay index as configured, so the
	 * mode only ever moves to gateway-ip here. Use
	 * "no advertise <afi> unicast gateway-ip" to drop back to no overlay
	 * index.
	 */
	adv_flag_changed = oly == OVERLAY_INDEX_GATEWAY_IP && !has_flag_oi_gw_ip;

	if (was_advertising && !adv_flag_changed && !rmap_changed &&
	    !skip_evpn_imported_newly_enabled) {
		/* The supplied options are already configured. */
		return BGP_CFG_OK;
	}

	if (debug)
		zlog_debug("%s: vrf %s afi %s safi %s overlay-index %d route-map %u rmap-changed %u advertise-flag-changed %u skip-newly-enabled %u skip-requested %u was-advertising %u oi-none %u oi-gateway-ip %u",
			   __func__, bgp_vrf->name_pretty, afi2str(afi), safi2str(safi), oly,
			   !!rmap_name, rmap_changed, adv_flag_changed,
			   skip_evpn_imported_newly_enabled, !!skip_evpn_imported, was_advertising,
			   has_flag_oi_none, has_flag_oi_gw_ip);

	if (was_advertising && (rmap_changed || adv_flag_changed)) {
		/* If either of these are changed, then FRR needs to withdraw
		 * already advertised type5 routes. This needs to be done
		 * before actually changing the flags, for proper addpath
		 * handling in the withdraw logic.
		 */
		bgp_evpn_withdraw_type5_routes(bgp_vrf, afi, safi);
	}

	/* Enabling skip-evpn-imported drains exactly the EVPN-derived Type-5
	 * routes, instead of withdrawing everything this VRF advertises and
	 * re-originating the remainder. Omitting the option leaves it as
	 * configured, so it is only ever set here.
	 */
	if (skip_evpn_imported_newly_enabled) {
		if (was_advertising)
			bgp_evpn_withdraw_imported_type5_leaked_routes(bgp_vrf, afi);
		SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], suppress_flag);
	}

	if (rmap_changed && bgp_vrf->adv_cmd_rmap[afi][safi].name) {
		XFREE(MTYPE_ROUTE_MAP_NAME, bgp_vrf->adv_cmd_rmap[afi][safi].name);
		route_map_counter_decrement(bgp_vrf->adv_cmd_rmap[afi][safi].map);
		bgp_vrf->adv_cmd_rmap[afi][safi].name = NULL;
		bgp_vrf->adv_cmd_rmap[afi][safi].map = NULL;
	}

	if (adv_flag_changed) {
		/* This is modify case from no overlay index to gateway-ip */
		UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
		SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);
	} else if (!was_advertising) {
		/* Type-5 export is enabled for the first time, without an
		 * overlay index. So no need to reset any flag.
		 */
		SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
	}

	if (adv_flag_changed)
		/* Generate/cleanup addpath ids */
		bgp_addpath_type_changed(bgp_vrf);

	/* set the route-map for advertise command */
	if (rmap_name) {
		/* Only allocate/update if the route-map name is different */
		if (!bgp_vrf->adv_cmd_rmap[afi][safi].name ||
		    strcmp(bgp_vrf->adv_cmd_rmap[afi][safi].name, rmap_name) != 0) {
			if (bgp_vrf->adv_cmd_rmap[afi][safi].name) {
				XFREE(MTYPE_ROUTE_MAP_NAME, bgp_vrf->adv_cmd_rmap[afi][safi].name);
				route_map_counter_decrement(bgp_vrf->adv_cmd_rmap[afi][safi].map);
			}
			bgp_vrf->adv_cmd_rmap[afi][safi].name = XSTRDUP(MTYPE_ROUTE_MAP_NAME,
									rmap_name);
			bgp_vrf->adv_cmd_rmap[afi][safi].map = route_map_lookup_by_name(rmap_name);
			route_map_counter_increment(bgp_vrf->adv_cmd_rmap[afi][safi].map);
		}
	}

	/* Run the advertise walk after first enabling Type-5 export, changing
	 * the route-map, or changing the overlay-index mode. Enabling
	 * skip-evpn-imported only withdraws EVPN-derived Type-5 routes.
	 */
	if ((advertise_type5_routes_bestpath(bgp_vrf, afi, safi) ||
	     advertise_type5_routes_multipath(bgp_vrf, afi, safi)) &&
	    (!was_advertising || rmap_changed || adv_flag_changed))
		bgp_evpn_advertise_type5_routes(bgp_vrf, afi, safi);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_advertise_type5_unset(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
						   bool gateway_ip, const char *rmap_name,
						   bool skip_evpn_imported)
{
	uint16_t flag_oi_none, flag_oi_gw_ip;
	uint16_t suppress_flag;
	bool has_flag_oi_none, has_flag_oi_gw_ip;

	if (safi == SAFI_UNICAST) {
		if (afi == AFI_IP) {
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV4_UNICAST;
			flag_oi_gw_ip = BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP;
		} else {
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV6_UNICAST;
			flag_oi_gw_ip = BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP;
		}
	} else { /* SAFI_MPLS_VPN */
		if (afi == AFI_IP)
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV4_VPN;
		else
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV6_VPN;
		flag_oi_gw_ip = 0;
	}
	suppress_flag = bgp_evpn_suppress_import_from_evpn_flag(afi);
	has_flag_oi_none = CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
	has_flag_oi_gw_ip = CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);

	/* Remove the named advertise options and keep Type-5 export enabled. */
	if (skip_evpn_imported || rmap_name || gateway_ip) {
		if (skip_evpn_imported)
			bgp_evpn_clear_suppress_import_from_evpn(bgp_vrf, afi, safi);

		if (rmap_name && bgp_vrf->adv_cmd_rmap[afi][safi].name &&
		    strcmp(bgp_vrf->adv_cmd_rmap[afi][safi].name, rmap_name) == 0) {
			bgp_evpn_withdraw_type5_routes(bgp_vrf, afi, safi);
			XFREE(MTYPE_ROUTE_MAP_NAME, bgp_vrf->adv_cmd_rmap[afi][safi].name);
			route_map_counter_decrement(bgp_vrf->adv_cmd_rmap[afi][safi].map);
			bgp_vrf->adv_cmd_rmap[afi][safi].name = NULL;
			bgp_vrf->adv_cmd_rmap[afi][safi].map = NULL;

			/* Re-advertise without the removed route-map when Type-5
			 * export remains enabled in normal or gateway-IP
			 * overlay-index mode.
			 */
			if (has_flag_oi_none || has_flag_oi_gw_ip)
				bgp_evpn_advertise_type5_routes(bgp_vrf, afi, safi);
		}

		if (gateway_ip && has_flag_oi_gw_ip) {
			/* Drop back to no overlay index. Type-5 export stays
			 * enabled, so the routes are re-originated without a
			 * gateway IP.
			 */
			bgp_evpn_withdraw_type5_routes(bgp_vrf, afi, safi);
			UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);
			SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
			/* Cleanup addpath IDs allocated for the overlay index */
			bgp_addpath_type_changed(bgp_vrf);
			bgp_evpn_advertise_type5_routes(bgp_vrf, afi, safi);
		}

		return BGP_CFG_OK;
	}

	/* if we are not advertising ipv4/ipv6 prefix as type-5, nothing to do */
	if (has_flag_oi_none || has_flag_oi_gw_ip) {
		bgp_evpn_withdraw_type5_routes(bgp_vrf, afi, safi);

		UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
		UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);

		/* cleanup addpath IDs if evpn export was the only consumer */
		if (has_flag_oi_gw_ip)
			bgp_addpath_type_changed(bgp_vrf);
	}

	/* Type-5 export is disabled entirely, so clear skip-evpn-imported
	 * along with all other advertise options.
	 */
	if (safi == SAFI_UNICAST)
		UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], suppress_flag);

	/* clear the route-map information for advertise ipv4/ipv6 unicast */
	if (bgp_vrf->adv_cmd_rmap[afi][safi].name) {
		XFREE(MTYPE_ROUTE_MAP_NAME, bgp_vrf->adv_cmd_rmap[afi][safi].name);
		route_map_counter_decrement(bgp_vrf->adv_cmd_rmap[afi][safi].map);
		bgp_vrf->adv_cmd_rmap[afi][safi].name = NULL;
		bgp_vrf->adv_cmd_rmap[afi][safi].map = NULL;
	}

	return BGP_CFG_OK;
}

/* use-es-l3nhg, disable-ead-evi-rx, disable-ead-evi-tx, ead-es-frag evi-limit */

enum bgp_cfg_result bgp_evpn_use_es_l3nhg_set(void)
{
	bgp_mh_info->host_routes_use_l3nhg = true;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_use_es_l3nhg_unset(void)
{
	bgp_mh_info->host_routes_use_l3nhg = false;
	return BGP_CFG_OK;
}

/* enable_ead_evi_rx becomes enable */
static void ead_evi_rx_apply(bool enable)
{
	if (enable != bgp_mh_info->enable_ead_evi_rx) {
		bgp_mh_info->enable_ead_evi_rx = enable;
		bgp_evpn_switch_ead_evi_rx();
	}
}

enum bgp_cfg_result bgp_evpn_disable_ead_evi_rx_set(void)
{
	ead_evi_rx_apply(false);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_disable_ead_evi_rx_unset(void)
{
	ead_evi_rx_apply(true);
	return BGP_CFG_OK;
}

/* enable_ead_evi_tx becomes enable */
static void ead_evi_tx_apply(bool enable)
{
	if (enable != bgp_mh_info->enable_ead_evi_tx) {
		bgp_mh_info->enable_ead_evi_tx = enable;
		bgp_evpn_switch_ead_evi_tx();
	}
}

enum bgp_cfg_result bgp_evpn_disable_ead_evi_tx_set(void)
{
	ead_evi_tx_apply(false);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_disable_ead_evi_tx_unset(void)
{
	ead_evi_tx_apply(true);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_ead_es_frag_evi_limit_set(uint32_t limit)
{
	bgp_mh_info->evi_per_es_frag = limit;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_ead_es_frag_evi_limit_unset(void)
{
	bgp_mh_info->evi_per_es_frag = BGP_EVPN_MAX_EVI_PER_ES_FRAG;
	return BGP_CFG_OK;
}

/* enable-resolve-overlay-index */

enum bgp_cfg_result bgp_evpn_resolve_overlay_index_set_check(const struct bgp *bgp,
							     struct bgp_cfg_out *out)
{
	return bgp_evpn_instance_rule(bgp == bgp_get_evpn(), out);
}

enum bgp_cfg_result bgp_evpn_resolve_overlay_index_set(struct bgp *bgp)
{
	if (bgp->resolve_overlay_index)
		return BGP_CFG_OK;

	bgp->resolve_overlay_index = true;
	hash_iterate(bgp->vnihash,
		     (void (*)(struct hash_bucket *,
			       void *))bgp_evpn_handle_resolve_overlay_index_set,
		     NULL);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_resolve_overlay_index_unset_check(const struct bgp *bgp,
							       struct bgp_cfg_out *out)
{
	return bgp_evpn_instance_rule(bgp == bgp_get_evpn(), out);
}

enum bgp_cfg_result bgp_evpn_resolve_overlay_index_unset(struct bgp *bgp)
{
	if (!bgp->resolve_overlay_index)
		return BGP_CFG_OK;

	hash_iterate(bgp->vnihash,
		     (void (*)(struct hash_bucket *,
			       void *))bgp_evpn_handle_resolve_overlay_index_unset,
		     NULL);
	bgp->resolve_overlay_index = false;

	return BGP_CFG_OK;
}

/* advertise-pip */

/* An instance that exists and does not have EVPN on. bgp_vrf may be NULL. */
static bool pip_l3vni_vrf(const struct bgp *bgp_vrf)
{
	return bgp_vrf && !EVPN_ENABLED(bgp_vrf);
}

/*
 * The routes that carry the primary IP and MAC, after each change that did
 * not end early. bgp_evpn: the EVPN instance as the setter read it first.
 */
static void pip_publish(struct bgp *bgp_vrf, struct bgp *bgp_evpn)
{
	if (is_evpn_enabled()) {
		struct listnode *node = NULL;
		struct bgpevpn *vpn = NULL;

		/*
		 * At this point if bgp_evpn is NULL and evpn is enabled
		 * something stupid has gone wrong
		 */
		assert(bgp_evpn);

		update_advertise_vrf_routes(bgp_vrf);

		/* Update the IRB identity type-2 routes, they carry the PIP */
		for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
			update_routes_for_vni(bgp_evpn, vpn);
	}
}

enum bgp_cfg_result bgp_evpn_advertise_pip_set_check(const struct bgp *bgp_vrf,
						     struct bgp_cfg_out *out)
{
	return bgp_evpn_advertise_pip_rule(pip_l3vni_vrf(bgp_vrf), out);
}

enum bgp_cfg_result bgp_evpn_advertise_pip_set(struct bgp *bgp_vrf)
{
	struct in_addr no_ip = { .s_addr = INADDR_ANY };
	struct ethaddr no_mac = {};

	/* pip is already enabled */
	if (bgp_vrf->evpn_info->advertise_pip)
		return BGP_CFG_OK;

	return bgp_evpn_advertise_pip_ip_set(bgp_vrf, no_ip, no_mac);
}

enum bgp_cfg_result bgp_evpn_advertise_pip_ip_set(struct bgp *bgp_vrf, struct in_addr ip,
						  struct ethaddr mac)
{
	struct bgp *bgp_evpn = bgp_get_evpn();

	bgp_vrf->evpn_info->advertise_pip = true;
	if (ip.s_addr != INADDR_ANY) {
		/* Already configured with same IP */
		if (IPV4_ADDR_SAME(&ip, &bgp_vrf->evpn_info->pip_ip_static.ipaddr_v4))
			return BGP_CFG_OK;

		ipaddr_set_v4(&bgp_vrf->evpn_info->pip_ip_static, ip);
	} else
		bgp_vrf->evpn_info->pip_ip_static.ipaddr_v4.s_addr = INADDR_ANY;

	bgp_evpn_derive_pip_ip(bgp_vrf);
	/* parse sys mac */
	if (!is_zero_mac(&mac)) {
		/* Already configured with same MAC */
		if (memcmp(&bgp_vrf->evpn_info->pip_rmac_static, &mac, ETH_ALEN) == 0)
			return BGP_CFG_OK;

		memcpy(&bgp_vrf->evpn_info->pip_rmac_static, &mac, ETH_ALEN);
		memcpy(&bgp_vrf->evpn_info->pip_rmac, &bgp_vrf->evpn_info->pip_rmac_static,
		       ETH_ALEN);
	} else {
		/* Copy zebra sys mac */
		if (!is_zero_mac(&bgp_vrf->evpn_info->pip_rmac_zebra))
			memcpy(&bgp_vrf->evpn_info->pip_rmac, &bgp_vrf->evpn_info->pip_rmac_zebra,
			       ETH_ALEN);
	}

	pip_publish(bgp_vrf, bgp_evpn);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_advertise_pip_unset_check(const struct bgp *bgp_vrf,
						       struct bgp_cfg_out *out)
{
	return bgp_evpn_advertise_pip_rule(pip_l3vni_vrf(bgp_vrf), out);
}

/* The static IP and MAC reset, the default system IP derived again. */
static void pip_static_reset(struct bgp *bgp_vrf)
{
	/* reset user configured sys MAC */
	memset(&bgp_vrf->evpn_info->pip_rmac_static, 0, ETH_ALEN);
	/* reset user configured sys IP */
	bgp_vrf->evpn_info->pip_ip_static.ipaddr_v4.s_addr = INADDR_ANY;
	/* assign the default system IP again */
	bgp_evpn_derive_pip_ip(bgp_vrf);
}

enum bgp_cfg_result bgp_evpn_advertise_pip_unset(struct bgp *bgp_vrf)
{
	struct bgp *bgp_evpn = bgp_get_evpn();

	if (!bgp_vrf->evpn_info->advertise_pip)
		return BGP_CFG_OK;
	/* Disable PIP feature */
	bgp_vrf->evpn_info->advertise_pip = false;
	/* copy anycast mac */
	memcpy(&bgp_vrf->evpn_info->pip_rmac, &bgp_vrf->rmac, ETH_ALEN);

	pip_static_reset(bgp_vrf);
	pip_publish(bgp_vrf, bgp_evpn);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_advertise_pip_ip_unset_check(const struct bgp *bgp_vrf,
							  struct in_addr ip, struct ethaddr mac,
							  struct bgp_cfg_out *out)
{
	const struct bgp_evpn_info *info;
	enum bgp_cfg_result ret;
	bool ip_differs, mac_differs;

	ret = bgp_evpn_advertise_pip_rule(pip_l3vni_vrf(bgp_vrf), out);
	if (ret != BGP_CFG_OK)
		return ret;

	info = bgp_vrf->evpn_info;
	ip_differs = (ip.s_addr != INADDR_ANY) &&
		     !IPV4_ADDR_SAME(&ip, &info->pip_ip_static.ipaddr_v4);
	mac_differs = !is_zero_mac(&mac) && memcmp(&info->pip_rmac_static, &mac, ETH_ALEN) != 0;
	return bgp_evpn_advertise_pip_ip_unset_rule(ip_differs, mac_differs, out);
}

enum bgp_cfg_result bgp_evpn_advertise_pip_ip_unset(struct bgp *bgp_vrf)
{
	struct bgp *bgp_evpn = bgp_get_evpn();

	/* pip_rmac can carry vrr_rmac reset only if it matches
	 * with static value.
	 */
	if (memcmp(&bgp_vrf->evpn_info->pip_rmac, &bgp_vrf->evpn_info->pip_rmac_static,
		   ETH_ALEN) == 0) {
		/* Copy zebra sys mac */
		if (!is_zero_mac(&bgp_vrf->evpn_info->pip_rmac_zebra))
			memcpy(&bgp_vrf->evpn_info->pip_rmac, &bgp_vrf->evpn_info->pip_rmac_zebra,
			       ETH_ALEN);
		else {
			/* copy anycast mac */
			memcpy(&bgp_vrf->evpn_info->pip_rmac, &bgp_vrf->rmac, ETH_ALEN);
		}
	}

	pip_static_reset(bgp_vrf);
	pip_publish(bgp_vrf, bgp_evpn);
	return BGP_CFG_OK;
}

/* ead-es-route-target export */

/*
 * Loop over all extended-communities in the route-target list rtl and
 * return 1 if we find ecomtarget
 */
static bool bgp_evpn_rt_matches_existing(struct list *rtl, struct ecommunity *ecomtarget)
{
	struct listnode *node;
	struct ecommunity *ecom;

	for (ALL_LIST_ELEMENTS_RO(rtl, node, ecom)) {
		if (ecommunity_match(ecom, ecomtarget))
			return true;
	}

	return false;
}

enum bgp_cfg_result bgp_evpn_ead_es_rt_set_check(const struct bgp *bgp, struct bgp_cfg_out *out)
{
	return bgp_evpn_instance_rule(EVPN_ENABLED(bgp), out);
}

enum bgp_cfg_result bgp_evpn_ead_es_rt_set(struct bgp *bgp, struct ecommunity *rt)
{
	/* Do nothing if we already have this export route-target */
	if (!bgp_evpn_rt_matches_existing(bgp_mh_info->ead_es_export_rtl, rt))
		bgp_evpn_mh_config_ead_export_rt(bgp, rt, false);
	else
		ecommunity_free(&rt);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_ead_es_rt_unset_check(const struct bgp *bgp, struct bgp_cfg_out *out)
{
	return bgp_evpn_instance_rule(EVPN_ENABLED(bgp), out);
}

enum bgp_cfg_result bgp_evpn_ead_es_rt_unset(struct bgp *bgp, struct ecommunity *rt,
					     struct bgp_cfg_out *out)
{
	if (!bgp_evpn_rt_matches_existing(bgp_mh_info->ead_es_export_rtl, rt)) {
		bgp_cfg_out_add(out, "%% RT specified does not match EAD-ES RT configuration\n");
		return BGP_CFG_WARNED;
	}
	bgp_evpn_mh_config_ead_export_rt(bgp, rt, true);

	return BGP_CFG_OK;
}

/*
 * The VNI node. The static functions below are the ones of
 * bgp_evpn_vty.c that only the commands of the VNI node called, moved as
 * they were.
 */

/* Remove a route target from a configured route target list and free it */
static void evpn_l2vni_cfgd_rt_list_del(struct bgp_evpn_cfgd_rt_slu_head *head,
					struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	bgp_evpn_cfgd_rt_slu_del(head, cfgd_rt);
	bgp_evpn_cfgd_rt_free(cfgd_rt);
}

/* Insert a route target into a configured route target list, taking
 * ownership. Duplicates (normally caught by the CLI) are freed.
 */
static void evpn_l2vni_cfgd_rt_list_add(struct bgp_evpn_cfgd_rt_slu_head *head,
					struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	if (bgp_evpn_cfgd_rt_slu_add(head, cfgd_rt))
		bgp_evpn_cfgd_rt_free(cfgd_rt);
}

/*
 * Configure an import route target for an L2VNI. Caller expected to
 * check that this is a change. Takes ownership of cfgd_rt.
 */
static void evpn_configure_import_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn,
					       struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	/* If the VNI is "live", we need to uninstall routes using the current
	 * import RT(s) first before we update the import RT, and subsequently
	 * install routes.
	 */
	if (is_vni_live(vpn))
		bgp_evpn_uninstall_routes(bgp, vpn);

	/* Cleanup the RT to VNI mapping */
	bgp_evpn_unmap_vni_from_its_rts(bgp, vpn);

	evpn_l2vni_cfgd_rt_list_add(&vpn->rt_config->cfgd_import, cfgd_rt);

	/* Rebuild the effective RTs (this also removes the implicit auto
	 * RT) and the RT to VNI mapping
	 */
	bgp_evpn_l2vni_regenerate_effective_import_rts(bgp, vpn);
	bgp_evpn_map_vni_to_its_rts(bgp, vpn);

	/* Install routes that match new import RT */
	if (is_vni_live(vpn))
		bgp_evpn_install_routes(bgp, vpn);
}

/*
 * Unconfigure import route target(s) of an L2VNI. cfgd_rt is NULL
 * when all import route targets should be removed.
 */
static void evpn_unconfigure_import_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn,
						 const struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;
	struct bgp_evpn_cfgd_rt *existing;

	/* Along the lines of "configure" except we have to reset to the
	 * automatic value.
	 */
	if (is_vni_live(vpn))
		bgp_evpn_uninstall_routes(bgp, vpn);

	/* Cleanup the RT to VNI mapping */
	bgp_evpn_unmap_vni_from_its_rts(bgp, vpn);

	/* Delete all import RTs */
	if (cfgd_rt == NULL) {
		while ((existing = bgp_evpn_cfgd_rt_slu_pop(&rt_config->cfgd_import)))
			bgp_evpn_cfgd_rt_free(existing);
	}

	/* Delete a specific import RT */
	else {
		existing = bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, cfgd_rt);
		if (existing)
			evpn_l2vni_cfgd_rt_list_del(&rt_config->cfgd_import, existing);
	}

	/* Rebuild the effective RTs (this also restores the implicit auto
	 * RT if the last manual import RT was removed) and the RT to VNI
	 * mapping
	 */
	bgp_evpn_l2vni_regenerate_effective_import_rts(bgp, vpn);
	bgp_evpn_map_vni_to_its_rts(bgp, vpn);

	/* Install routes that match new import RT */
	if (is_vni_live(vpn))
		bgp_evpn_install_routes(bgp, vpn);
}

/*
 * Configure an export route target for an L2VNI. Caller expected to
 * check that this is a change. Takes ownership of cfgd_rt.
 */
static void evpn_configure_export_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn,
					       struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	evpn_l2vni_cfgd_rt_list_add(&vpn->rt_config->cfgd_export, cfgd_rt);

	/* Rebuild the effective RTs (this also removes the implicit auto
	 * RT)
	 */
	bgp_evpn_l2vni_regenerate_effective_export_rts(bgp, vpn);

	if (is_vni_live(vpn))
		bgp_evpn_handle_export_rt_change(bgp, vpn);
}

/*
 * Unconfigure export route target(s) of an L2VNI. cfgd_rt is NULL
 * when all export route targets should be removed.
 */
static void evpn_unconfigure_export_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn,
						 const struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;
	struct bgp_evpn_cfgd_rt *existing;

	/* Delete all export RTs */
	if (cfgd_rt == NULL) {
		while ((existing = bgp_evpn_cfgd_rt_slu_pop(&rt_config->cfgd_export)))
			bgp_evpn_cfgd_rt_free(existing);
	}

	/* Delete a specific export RT */
	else {
		existing = bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, cfgd_rt);
		if (existing)
			evpn_l2vni_cfgd_rt_list_del(&rt_config->cfgd_export, existing);
	}

	/* Rebuild the effective RTs (this also restores the implicit auto
	 * RT if the last manual export RT was removed)
	 */
	bgp_evpn_l2vni_regenerate_effective_export_rts(bgp, vpn);

	if (is_vni_live(vpn))
		bgp_evpn_handle_export_rt_change(bgp, vpn);
}

/*
 * Configure the auto import RT state for an L2VNI.
 */
static void evpn_configure_import_auto_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn,
						    enum bgp_evpn_autort_cfgd autort)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;

	if (rt_config->autort_cfgd_import == autort)
		return; /* Already configured */

	if (is_vni_live(vpn))
		bgp_evpn_uninstall_routes(bgp, vpn);

	/* Cleanup the RT to VNI mapping */
	bgp_evpn_unmap_vni_from_its_rts(bgp, vpn);

	rt_config->autort_cfgd_import = autort;

	/* Rebuild the effective RTs and the RT to VNI mapping */
	bgp_evpn_l2vni_regenerate_effective_import_rts(bgp, vpn);
	bgp_evpn_map_vni_to_its_rts(bgp, vpn);

	/* Install routes that match new import RT */
	if (is_vni_live(vpn))
		bgp_evpn_install_routes(bgp, vpn);
}

/*
 * Unconfigure the auto import RT state for an L2VNI.
 */
static void evpn_unconfigure_import_auto_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;

	if (rt_config->autort_cfgd_import == BGP_EVPN_AUTORT_NOT_CFGD)
		return; /* Already un-configured */

	if (is_vni_live(vpn))
		bgp_evpn_uninstall_routes(bgp, vpn);

	/* Cleanup the RT to VNI mapping */
	bgp_evpn_unmap_vni_from_its_rts(bgp, vpn);

	rt_config->autort_cfgd_import = BGP_EVPN_AUTORT_NOT_CFGD;

	/* Rebuild the effective RTs and the RT to VNI mapping */
	bgp_evpn_l2vni_regenerate_effective_import_rts(bgp, vpn);
	bgp_evpn_map_vni_to_its_rts(bgp, vpn);

	/* Install routes that match new import RT */
	if (is_vni_live(vpn))
		bgp_evpn_install_routes(bgp, vpn);
}

/*
 * Configure the auto export RT state for an L2VNI.
 */
static void evpn_configure_export_auto_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn,
						    enum bgp_evpn_autort_cfgd autort)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;

	if (rt_config->autort_cfgd_export == autort)
		return; /* Already configured */

	rt_config->autort_cfgd_export = autort;

	/* Rebuild the effective RTs */
	bgp_evpn_l2vni_regenerate_effective_export_rts(bgp, vpn);

	if (is_vni_live(vpn))
		bgp_evpn_handle_export_rt_change(bgp, vpn);
}

/*
 * Unconfigure the auto export RT state for an L2VNI.
 */
static void evpn_unconfigure_export_auto_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;

	if (rt_config->autort_cfgd_export == BGP_EVPN_AUTORT_NOT_CFGD)
		return; /* Already un-configured */

	rt_config->autort_cfgd_export = BGP_EVPN_AUTORT_NOT_CFGD;

	/* Rebuild the effective RTs */
	bgp_evpn_l2vni_regenerate_effective_export_rts(bgp, vpn);

	if (is_vni_live(vpn))
		bgp_evpn_handle_export_rt_change(bgp, vpn);
}

/*
 * Configure RD for a VNI
 */
static void evpn_configure_rd(struct bgp *bgp, struct bgpevpn *vpn, struct prefix_rd *rd,
			      const char *rd_pretty)
{
	/* If the VNI is "live", we need to delete and withdraw this VNI's
	 * local routes with the prior RD first. Then, after updating RD,
	 * need to re-advertise.
	 */
	if (is_vni_live(vpn))
		bgp_evpn_handle_rd_change(bgp, vpn, 1);

	if (vpn->prd_pretty)
		XFREE(MTYPE_BGP_NAME, vpn->prd_pretty);
	/* update RD */
	memcpy(&vpn->prd, rd, sizeof(struct prefix_rd));
	vpn->prd_pretty = XSTRDUP(MTYPE_BGP_NAME, rd_pretty);
	SET_FLAG(vpn->flags, VNI_FLAG_RD_CFGD);

	if (is_vni_live(vpn))
		bgp_evpn_handle_rd_change(bgp, vpn, 0);
}

/*
 * Unconfigure RD for a VNI
 */
static void evpn_unconfigure_rd(struct bgp *bgp, struct bgpevpn *vpn)
{
	/* If the VNI is "live", we need to delete and withdraw this VNI's
	 * local routes with the prior RD first. Then, after resetting RD
	 * to automatic value, need to re-advertise.
	 */
	if (is_vni_live(vpn))
		bgp_evpn_handle_rd_change(bgp, vpn, 1);

	/* reset RD to default */
	bgp_evpn_derive_auto_rd(bgp, vpn);

	if (is_vni_live(vpn))
		bgp_evpn_handle_rd_change(bgp, vpn, 0);
}

/*
 * Create VNI, if not already present. Mark as configured.
 */
static struct bgpevpn *evpn_create_update_vni(struct bgp *bgp, vni_t vni)
{
	struct bgpevpn *vpn;
	struct in_addr mcast_grp = { INADDR_ANY };
	struct ipaddr orignator_ip = {};

	vpn = bgp_evpn_lookup_vni(bgp, vni);
	if (!vpn) {
		/* Check if this L2VNI is already configured as L3VNI */
		if (bgp_evpn_lookup_l3vni_l2vni_table(vni)) {
			flog_err(EC_BGP_VNI,
				 "%u: Failed to create L2VNI %u, it is configured as L3VNI",
				 bgp->vrf_id, vni);
			return NULL;
		}

		/* tenant vrf will be updated when we get local_vni_add from
		 * zebra
		 */
		ipaddr_set_v4(&orignator_ip, bgp->router_id);
		vpn = bgp_evpn_new(bgp, vni, &orignator_ip, 0, mcast_grp, 0);
	}

	/* Mark as configured. */
	SET_FLAG(vpn->flags, VNI_FLAG_CFGD);
	return vpn;
}

/*
 * Delete VNI. If VNI does not exist in the system (i.e., just
 * configuration), all that is needed is to free it. Otherwise,
 * any parameters configured for the VNI need to be reset (with
 * appropriate action) and the VNI marked as unconfigured; the
 * VNI will continue to exist, purely as a "learnt" entity.
 */
static void evpn_delete_vni(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (!is_vni_live(vpn)) {
		bgp_evpn_free(bgp, vpn);
		return;
	}

	/* We need to take the unconfigure action for each parameter of this VNI
	 * that is configured. Some optimization is possible, but not worth the
	 * additional code for an operation that should be pretty rare.
	 */
	UNSET_FLAG(vpn->flags, VNI_FLAG_CFGD);

	/* Clear any explicit auto route-target configuration. */
	if (vpn->rt_config->autort_cfgd_export != BGP_EVPN_AUTORT_NOT_CFGD)
		evpn_unconfigure_export_auto_rt_for_l2vni(bgp, vpn);
	if (vpn->rt_config->autort_cfgd_import != BGP_EVPN_AUTORT_NOT_CFGD)
		evpn_unconfigure_import_auto_rt_for_l2vni(bgp, vpn);

	/* Deal with the export side - RD and export RT changes. */
	if (is_rd_configured(vpn))
		evpn_unconfigure_rd(bgp, vpn);
	if (bgp_evpn_l2vni_has_manual_export_rt_cfgd(vpn))
		evpn_unconfigure_export_rt_for_l2vni(bgp, vpn, NULL);

	/* Next, deal with the import side. */
	if (bgp_evpn_l2vni_has_manual_import_rt_cfgd(vpn))
		evpn_unconfigure_import_rt_for_l2vni(bgp, vpn, NULL);

	/* Back to the global flooding mode. */
	if (vpn->vxlan_flood_ctrl != VXLAN_FLOOD_INHERIT_GLOBAL) {
		vpn->vxlan_flood_ctrl = VXLAN_FLOOD_INHERIT_GLOBAL;
		bgp_evpn_flood_control_change(bgp);
	}
}

/*
 * evpn - enable advertisement of default g/w
 */
static void evpn_set_advertise_subnet(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (vpn->advertise_subnet)
		return;

	vpn->advertise_subnet = 1;
	bgp_zebra_advertise_subnet(bgp, vpn->advertise_subnet, vpn->vni);
}

/*
 * evpn - disable advertisement of default g/w
 */
static void evpn_unset_advertise_subnet(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (!vpn->advertise_subnet)
		return;

	vpn->advertise_subnet = 0;
	bgp_zebra_advertise_subnet(bgp, vpn->advertise_subnet, vpn->vni);
}

/*
 * Rules of the VNI node. A rule takes the facts it needs as typed values
 * and no instance, and changes nothing but the output it appends to.
 */

enum bgp_cfg_result bgp_evpn_vni_unset_rule(bool exists, bool configured, struct bgp_cfg_out *out)
{
	if (!exists) {
		bgp_cfg_out_add(out, "%% Specified VNI does not exist\n");
		return BGP_CFG_WARNED;
	}
	if (!configured) {
		bgp_cfg_out_add(out, "%% Specified VNI is not configured\n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_rd_unset_rule(bool configured, bool matches,
					       struct bgp_cfg_out *out)
{
	if (!configured) {
		bgp_cfg_out_add(out, "%% RD is not configured for this VNI\n");
		return BGP_CFG_WARNED;
	}
	if (!matches) {
		bgp_cfg_out_add(out, "%% RD specified does not match configuration for this VNI\n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_rt_set_rule(enum bgp_evpn_rt_direction direction,
					     bool have_import, bool have_export,
					     const char *rt_str, struct bgp_cfg_out *out)
{
	bool configured;

	switch (direction) {
	case RT_TYPE_IMPORT:
		configured = have_import;
		break;
	case RT_TYPE_EXPORT:
		configured = have_export;
		break;
	case RT_TYPE_BOTH:
		configured = have_import && have_export;
		break;
	default:
		configured = true;
		break;
	}

	if (configured) {
		bgp_cfg_out_add(out, "%% RT specified already configured for this VNI: %s\n",
				rt_str);
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_rt_unset_rule(enum bgp_evpn_rt_direction direction,
					       bool have_import, bool have_export,
					       const char *rt_str, struct bgp_cfg_out *out)
{
	bool configured;

	switch (direction) {
	case RT_TYPE_IMPORT:
		configured = have_import;
		break;
	case RT_TYPE_EXPORT:
		configured = have_export;
		break;
	case RT_TYPE_BOTH:
		configured = have_import || have_export;
		break;
	default:
		configured = false;
		break;
	}

	if (!configured) {
		bgp_cfg_out_add(out,
				"%% RT specified does not match configuration for this VNI: %s\n",
				rt_str);
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_rt_all_unset_rule(enum bgp_evpn_rt_direction direction,
						   bool configured, struct bgp_cfg_out *out)
{
	if (configured)
		return BGP_CFG_OK;

	if (direction == RT_TYPE_IMPORT)
		bgp_cfg_out_add(out, "%% Import RT is not configured for this VNI\n");
	else
		bgp_cfg_out_add(out, "%% Export RT is not configured for this VNI\n");
	return BGP_CFG_WARNED;
}

enum bgp_cfg_result bgp_evpn_vni_autort_unset_rule(bool clear_import, bool clear_export,
						   const char *mode, struct bgp_cfg_out *out)
{
	if (clear_import || clear_export)
		return BGP_CFG_OK;

	if (mode)
		bgp_cfg_out_add(out,
				"%% Automatic route-target \"%s\" is not configured for this VNI\n",
				mode);
	else
		bgp_cfg_out_add(out, "%% Automatic route-target is not configured for this VNI\n");
	return BGP_CFG_WARNED;
}

enum bgp_cfg_result bgp_evpn_vni_advertise_subnet_set_rule(bool tenant_instance,
							   struct bgp_cfg_out *out)
{
	/* No text. */
	if (!tenant_instance)
		return BGP_CFG_WARNED;
	return BGP_CFG_OK;
}

/* Classic adapters and setters of the VNI node. */

enum bgp_cfg_result bgp_evpn_vni_enabled_check(const struct bgp *bgp, struct bgp_cfg_out *out)
{
	return bgp_evpn_instance_rule(EVPN_ENABLED(bgp), out);
}

/* The flooding mode of vpn becomes flood_ctrl. */
static void bgp_evpn_vni_flooding_apply(struct bgp *bgp, struct bgpevpn *vpn,
					enum vxlan_flood_control flood_ctrl)
{
	if (vpn->vxlan_flood_ctrl == flood_ctrl)
		return;

	vpn->vxlan_flood_ctrl = flood_ctrl;
	bgp_evpn_flood_control_change(bgp);
}

enum bgp_cfg_result bgp_evpn_vni_flooding_set(struct bgp *bgp, struct bgpevpn *vpn,
					      enum vxlan_flood_control flood_ctrl)
{
	bgp_evpn_vni_flooding_apply(bgp, vpn, flood_ctrl);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_flooding_unset(struct bgp *bgp, struct bgpevpn *vpn)
{
	bgp_evpn_vni_flooding_apply(bgp, vpn, VXLAN_FLOOD_INHERIT_GLOBAL);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_set(struct bgp *bgp, vni_t vni, struct bgpevpn **vpnp,
				     struct bgp_cfg_out *out)
{
	/* Create VNI, or mark as configured. */
	*vpnp = evpn_create_update_vni(bgp, vni);
	if (!*vpnp) {
		/* behind the log of evpn_create_update_vni(), nothing made */
		bgp_cfg_out_add(out, "%% Failed to create VNI \n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_unset_check(struct bgp *bgp, vni_t vni, struct bgp_cfg_out *out)
{
	struct bgpevpn *vpn;

	vpn = bgp_evpn_lookup_vni(bgp, vni);
	return bgp_evpn_vni_unset_rule(vpn != NULL, vpn && is_vni_configured(vpn), out);
}

enum bgp_cfg_result bgp_evpn_vni_unset(struct bgp *bgp, vni_t vni)
{
	struct bgpevpn *vpn;

	vpn = bgp_evpn_lookup_vni(bgp, vni);
	evpn_delete_vni(bgp, vpn);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_rd_set(struct bgp *bgp, struct bgpevpn *vpn, const char *rd_str,
					struct prefix_rd *prd)
{
	/* If same as existing value, there is nothing more to do. */
	if (bgp_evpn_rd_matches_existing(vpn, prd))
		return BGP_CFG_OK;

	/* Configure or update the RD. */
	evpn_configure_rd(bgp, vpn, prd, rd_str);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_rd_unset_check(struct bgpevpn *vpn, struct prefix_rd *prd,
						struct bgp_cfg_out *out)
{
	bool configured = is_rd_configured(vpn);
	/* the RD named is compared only with a configured one */
	bool matches = !configured || !prd || bgp_evpn_rd_matches_existing(vpn, prd);

	return bgp_evpn_vni_rd_unset_rule(configured, matches, out);
}

enum bgp_cfg_result bgp_evpn_vni_rd_unset(struct bgp *bgp, struct bgpevpn *vpn)
{
	evpn_unconfigure_rd(bgp, vpn);
	return BGP_CFG_OK;
}

/*
 * Whether cfgd_rt is in the import (1) and the export (2) list of vpn.
 * Only the lists direction looks at are read, in the order of the
 * classic walk: import, then export.
 */
static void bgp_evpn_vni_rt_have(struct bgpevpn *vpn, const struct bgp_evpn_cfgd_rt *cfgd_rt,
				 enum bgp_evpn_rt_direction direction, bool *have_import,
				 bool *have_export)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;

	*have_import = false;
	*have_export = false;
	if (direction == RT_TYPE_IMPORT || direction == RT_TYPE_BOTH)
		*have_import = !!bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, cfgd_rt);
	if (direction == RT_TYPE_EXPORT || direction == RT_TYPE_BOTH)
		*have_export = !!bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, cfgd_rt);
}

enum bgp_cfg_result bgp_evpn_vni_rt_set_check(struct bgpevpn *vpn,
					      const struct bgp_evpn_cfgd_rt *cfgd_rt,
					      enum bgp_evpn_rt_direction direction,
					      const char *rt_str, struct bgp_cfg_out *out)
{
	bool have_import, have_export;

	bgp_evpn_vni_rt_have(vpn, cfgd_rt, direction, &have_import, &have_export);
	return bgp_evpn_vni_rt_set_rule(direction, have_import, have_export, rt_str, out);
}

/*
 * Add a manual route target to an L2VNI (an EVI, strictly speaking;
 * FRR uses the terms interchangeably). Takes ownership of cfgd_rt.
 * "both" is an alias for import plus export. The refusals (already
 * configured) are bgp_evpn_vni_rt_set_check()'s.
 */
enum bgp_cfg_result bgp_evpn_vni_rt_set(struct bgp *bgp, struct bgpevpn *vpn,
					struct bgp_evpn_cfgd_rt *cfgd_rt,
					enum bgp_evpn_rt_direction direction)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;
	bool have_import, have_export;

	switch (direction) {
	case RT_TYPE_IMPORT:
		evpn_configure_import_rt_for_l2vni(bgp, vpn, cfgd_rt);
		break;
	case RT_TYPE_EXPORT:
		evpn_configure_export_rt_for_l2vni(bgp, vpn, cfgd_rt);
		break;
	case RT_TYPE_BOTH:
		have_import = !!bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, cfgd_rt);
		have_export = !!bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, cfgd_rt);

		if (!have_import && !have_export) {
			evpn_configure_import_rt_for_l2vni(bgp, vpn, cfgd_rt);
			evpn_configure_export_rt_for_l2vni(bgp, vpn, bgp_evpn_cfgd_rt_dup(cfgd_rt));
		} else if (!have_import) {
			evpn_configure_import_rt_for_l2vni(bgp, vpn, cfgd_rt);
		} else {
			evpn_configure_export_rt_for_l2vni(bgp, vpn, cfgd_rt);
		}
		break;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_rt_unset_check(struct bgpevpn *vpn,
						const struct bgp_evpn_cfgd_rt *cfgd_rt,
						enum bgp_evpn_rt_direction direction,
						const char *rt_str, struct bgp_cfg_out *out)
{
	bool have_import, have_export;

	bgp_evpn_vni_rt_have(vpn, cfgd_rt, direction, &have_import, &have_export);
	return bgp_evpn_vni_rt_unset_rule(direction, have_import, have_export, rt_str, out);
}

/*
 * Remove a manual route target from an L2VNI. The caller keeps
 * ownership of cfgd_rt. "both" removes whichever of the two directions
 * is configured. The refusal (not configured) is
 * bgp_evpn_vni_rt_unset_check()'s.
 */
enum bgp_cfg_result bgp_evpn_vni_rt_unset(struct bgp *bgp, struct bgpevpn *vpn,
					  const struct bgp_evpn_cfgd_rt *cfgd_rt,
					  enum bgp_evpn_rt_direction direction)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;
	bool have_import, have_export;

	switch (direction) {
	case RT_TYPE_IMPORT:
		evpn_unconfigure_import_rt_for_l2vni(bgp, vpn, cfgd_rt);
		break;
	case RT_TYPE_EXPORT:
		evpn_unconfigure_export_rt_for_l2vni(bgp, vpn, cfgd_rt);
		break;
	case RT_TYPE_BOTH:
		have_import = !!bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, cfgd_rt);
		have_export = !!bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, cfgd_rt);

		if (have_import)
			evpn_unconfigure_import_rt_for_l2vni(bgp, vpn, cfgd_rt);
		if (have_export)
			evpn_unconfigure_export_rt_for_l2vni(bgp, vpn, cfgd_rt);
		break;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_rt_all_unset_check(struct bgpevpn *vpn,
						    enum bgp_evpn_rt_direction direction,
						    struct bgp_cfg_out *out)
{
	bool configured;

	if (direction == RT_TYPE_IMPORT)
		configured = bgp_evpn_l2vni_has_manual_import_rt_cfgd(vpn);
	else
		configured = bgp_evpn_l2vni_has_manual_export_rt_cfgd(vpn);
	return bgp_evpn_vni_rt_all_unset_rule(direction, configured, out);
}

enum bgp_cfg_result bgp_evpn_vni_rt_all_unset(struct bgp *bgp, struct bgpevpn *vpn,
					      enum bgp_evpn_rt_direction direction)
{
	if (direction == RT_TYPE_IMPORT)
		evpn_unconfigure_import_rt_for_l2vni(bgp, vpn, NULL);
	else
		evpn_unconfigure_export_rt_for_l2vni(bgp, vpn, NULL);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_autort_import_set(struct bgp *bgp, struct bgpevpn *vpn,
						   enum bgp_evpn_autort_cfgd autort)
{
	evpn_configure_import_auto_rt_for_l2vni(bgp, vpn, autort);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_autort_export_set(struct bgp *bgp, struct bgpevpn *vpn,
						   enum bgp_evpn_autort_cfgd autort)
{
	evpn_configure_export_auto_rt_for_l2vni(bgp, vpn, autort);
	return BGP_CFG_OK;
}

/*
 * The mode of one direction is cleared by a removal: with a mode named
 * (not BGP_EVPN_AUTORT_NOT_CFGD) the configured state must match it
 * exactly, without one whatever is configured is cleared.
 */
static bool bgp_evpn_vni_autort_clears(enum bgp_evpn_autort_cfgd configured,
				       enum bgp_evpn_autort_cfgd mode)
{
	if (mode != BGP_EVPN_AUTORT_NOT_CFGD)
		return configured == mode;
	return configured != BGP_EVPN_AUTORT_NOT_CFGD;
}

enum bgp_cfg_result bgp_evpn_vni_autort_unset_check(struct bgpevpn *vpn, bool do_import,
						    bool do_export, enum bgp_evpn_autort_cfgd mode,
						    const char *mode_str, struct bgp_cfg_out *out)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;
	bool clear_import, clear_export;

	clear_import = do_import && bgp_evpn_vni_autort_clears(rt_config->autort_cfgd_import, mode);
	clear_export = do_export && bgp_evpn_vni_autort_clears(rt_config->autort_cfgd_export, mode);
	return bgp_evpn_vni_autort_unset_rule(clear_import, clear_export, mode_str, out);
}

enum bgp_cfg_result bgp_evpn_vni_autort_import_unset(struct bgp *bgp, struct bgpevpn *vpn,
						     enum bgp_evpn_autort_cfgd mode)
{
	if (bgp_evpn_vni_autort_clears(vpn->rt_config->autort_cfgd_import, mode))
		evpn_unconfigure_import_auto_rt_for_l2vni(bgp, vpn);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_autort_export_unset(struct bgp *bgp, struct bgpevpn *vpn,
						     enum bgp_evpn_autort_cfgd mode)
{
	if (bgp_evpn_vni_autort_clears(vpn->rt_config->autort_cfgd_export, mode))
		evpn_unconfigure_export_auto_rt_for_l2vni(bgp, vpn);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_advertise_subnet_set_check(const struct bgpevpn *vpn,
							    struct bgp_cfg_out *out)
{
	bool tenant_instance = bgp_lookup_by_vrf_id(vpn->tenant_vrf_id) != NULL;

	return bgp_evpn_vni_advertise_subnet_set_rule(tenant_instance, out);
}

enum bgp_cfg_result bgp_evpn_vni_advertise_subnet_set(struct bgp *bgp, struct bgpevpn *vpn)
{
	evpn_set_advertise_subnet(bgp, vpn);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vni_advertise_subnet_unset(struct bgp *bgp, struct bgpevpn *vpn)
{
	evpn_unset_advertise_subnet(bgp, vpn);
	return BGP_CFG_OK;
}

/* Rules. */

enum bgp_cfg_result bgp_evpn_advertise_all_vni_rule(bool other_evpn_enabled,
						    const char *other_name, struct bgp_cfg_out *out)
{
	if (other_evpn_enabled) {
		bgp_cfg_out_add(out, "%% Please unconfigure EVPN in %s\n", other_name);
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vrf_rd_unset_rule(bool configured, const struct prefix_rd *old,
					       const struct prefix_rd *prd, struct bgp_cfg_out *out)
{
	if (!configured) {
		bgp_cfg_out_add(out, "%% RD is not configured for this VRF\n");
		return BGP_CFG_WARNED;
	}
	if (prd && memcmp(old->val, prd->val, ECOMMUNITY_SIZE) != 0) {
		bgp_cfg_out_add(out, "%% RD specified does not match configuration for this VRF\n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vrf_autort_rfc8365_unset_rule(bool old_import, bool old_export,
							   bool import, bool export,
							   struct bgp_cfg_out *out)
{
	if (!(import && old_import) && !(export && old_export)) {
		bgp_cfg_out_add(out,
				"%% RFC 8365 compatible automatic route-target is not configured for this VRF\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vrf_auto_rt_unset_rule(enum bgp_evpn_autort_cfgd old_import,
						    enum bgp_evpn_autort_cfgd old_export,
						    bool import, bool export,
						    enum bgp_evpn_autort_cfgd autort,
						    const char *mode_name, struct bgp_cfg_out *out)
{
	if ((import && old_import == autort) || (export && old_export == autort))
		return BGP_CFG_OK;

	if (mode_name)
		bgp_cfg_out_add(out,
				"%% Automatic route-target \"%s\" is not configured for this VRF\n",
				mode_name);
	else
		bgp_cfg_out_add(out, "%% Automatic route-target is not configured for this VRF\n");
	return BGP_CFG_REFUSED;
}

enum bgp_cfg_result bgp_evpn_vrf_auto_rt_all_unset_rule(enum bgp_evpn_autort_cfgd old_import,
							enum bgp_evpn_autort_cfgd old_export,
							bool old_rfc_import, bool old_rfc_export,
							bool import, bool export,
							struct bgp_cfg_out *out)
{
	if ((import && old_import != BGP_EVPN_AUTORT_NOT_CFGD) ||
	    (export && old_export != BGP_EVPN_AUTORT_NOT_CFGD) || (import && old_rfc_import) ||
	    (export && old_rfc_export))
		return BGP_CFG_OK;

	bgp_cfg_out_add(out, "%% Automatic route-target is not configured for this VRF\n");
	return BGP_CFG_REFUSED;
}

/* advertise-all-vni */

enum bgp_cfg_result bgp_evpn_advertise_all_vni_set_check(const struct bgp *bgp,
							 struct bgp_cfg_out *out)
{
	const struct bgp *bgp_evpn = bgp_get_evpn();

	if (!bgp_evpn || bgp_evpn == bgp)
		return BGP_CFG_OK;
	return bgp_evpn_advertise_all_vni_rule(EVPN_ENABLED(bgp_evpn), bgp_evpn->name_pretty, out);
}

/* EVPN (VNI advertisement) enabled. Register with zebra. */
enum bgp_cfg_result bgp_evpn_advertise_all_vni_set(struct bgp *bgp)
{
	bgp->advertise_all_vni = 1;
	bgp_set_evpn(bgp);
	bgp_zebra_advertise_all_vni(bgp, bgp->advertise_all_vni);
	return BGP_CFG_OK;
}

/*
 * EVPN (VNI advertisement) disabled. De-register with zebra. Cleanup VNI
 * cache, EVPN routes (delete and withdraw from peers).
 */
enum bgp_cfg_result bgp_evpn_advertise_all_vni_unset(struct bgp *bgp)
{
	bgp->advertise_all_vni = 0;
	bgp_set_evpn(bgp_get_default());
	bgp_zebra_advertise_all_vni(bgp, bgp->advertise_all_vni);
	bgp_evpn_cleanup_on_disable(bgp);
	return BGP_CFG_OK;
}

/* rd of the IP-VRF */

enum bgp_cfg_result bgp_evpn_vrf_rd_set(struct bgp *bgp_vrf, const struct prefix_rd *prd,
					const char *rd_str)
{
	/* If same as existing value, there is nothing more to do. */
	if (memcmp(&bgp_vrf->vrf_prd.val, prd->val, ECOMMUNITY_SIZE) == 0)
		return BGP_CFG_OK;

	/* If we have already advertise type-5 routes with a different RD, we
	 * have to delete and withdraw them first
	 */
	bgp_evpn_handle_vrf_rd_change(bgp_vrf, 1);

	if (bgp_vrf->vrf_prd_pretty)
		XFREE(MTYPE_BGP_NAME, bgp_vrf->vrf_prd_pretty);

	/* update RD */
	memcpy(&bgp_vrf->vrf_prd, prd, sizeof(struct prefix_rd));
	bgp_vrf->vrf_prd_pretty = XSTRDUP(MTYPE_BGP_NAME, rd_str);
	SET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_RD_CFGD);

	/* We have a new RD for VRF.
	 * Advertise all type-5 routes again with the new RD
	 */
	bgp_evpn_handle_vrf_rd_change(bgp_vrf, 0);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vrf_rd_unset_check(const struct bgp *bgp_vrf,
						const struct prefix_rd *prd,
						struct bgp_cfg_out *out)
{
	return bgp_evpn_vrf_rd_unset_rule(CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_RD_CFGD),
					  &bgp_vrf->vrf_prd, prd, out);
}

enum bgp_cfg_result bgp_evpn_vrf_rd_unset(struct bgp *bgp_vrf)
{
	/* If we have already advertise type-5 routes with a different RD, we
	 * have to delete and withdraw them first
	 */
	bgp_evpn_handle_vrf_rd_change(bgp_vrf, 1);

	/* fall back to default RD */
	UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_RD_CFGD);
	bgp_evpn_derive_auto_rd_for_vrf(bgp_vrf);
	if (bgp_vrf->vrf_prd_pretty)
		XFREE(MTYPE_BGP_NAME, bgp_vrf->vrf_prd_pretty);
	/* We have a new RD for VRF.
	 * Advertise all type-5 routes again with the new RD
	 */
	bgp_evpn_handle_vrf_rd_change(bgp_vrf, 0);
	return BGP_CFG_OK;
}

/* route-target of the IP-VRF */

/*
 * Queue a manual route target for addition to the VRF (L3VNI)
 * configuration. Takes ownership of cfgd_rt on success. "both" is an
 * alias for import plus export. An RT queued by an earlier entry of the
 * same list counts as configured.
 */
static int evpn_x3_vrf_rt_add(struct bgp *bgp, struct bgp_evpn_cfgd_rt *cfgd_rt,
			      enum bgp_evpn_rt_direction rt_direction,
			      struct bgp_evpn_cfgd_rt_slu_head *import_rts,
			      struct bgp_evpn_cfgd_rt_slu_head *export_rts)
{
	struct bgp_evpn_rt_config *rt_config = bgp->vrf_route_target_config;
	bool have_import, have_export;

	have_import = bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, cfgd_rt) ||
		      bgp_evpn_cfgd_rt_slu_find(import_rts, cfgd_rt);
	have_export = bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, cfgd_rt) ||
		      bgp_evpn_cfgd_rt_slu_find(export_rts, cfgd_rt);

	/* Do nothing if we already have this route-target */
	switch (rt_direction) {
	case RT_TYPE_IMPORT:
		if (have_import)
			return -1;

		bgp_evpn_cfgd_rt_slu_add(import_rts, cfgd_rt);
		break;
	case RT_TYPE_EXPORT:
		if (have_export)
			return -1;

		bgp_evpn_cfgd_rt_slu_add(export_rts, cfgd_rt);
		break;
	case RT_TYPE_BOTH:
		if (have_import && have_export)
			return -1;

		if (!have_import && !have_export) {
			bgp_evpn_cfgd_rt_slu_add(import_rts, cfgd_rt);
			bgp_evpn_cfgd_rt_slu_add(export_rts, bgp_evpn_cfgd_rt_dup(cfgd_rt));
		} else if (!have_import) {
			bgp_evpn_cfgd_rt_slu_add(import_rts, cfgd_rt);
		} else {
			bgp_evpn_cfgd_rt_slu_add(export_rts, cfgd_rt);
		}
		break;
	default:
		return -1;
	}

	return 0;
}

/*
 * Queue a manual route target for removal from the VRF (L3VNI)
 * configuration. Takes ownership of cfgd_rt on success. "both" removes
 * whichever of the two directions is configured. An RT queued by an
 * earlier entry of the same list counts as no longer configured.
 */
static int evpn_x3_vrf_rt_del(struct bgp *bgp, struct bgp_evpn_cfgd_rt *cfgd_rt,
			      enum bgp_evpn_rt_direction rt_direction,
			      struct bgp_evpn_cfgd_rt_slu_head *import_rts,
			      struct bgp_evpn_cfgd_rt_slu_head *export_rts)
{
	struct bgp_evpn_rt_config *rt_config = bgp->vrf_route_target_config;
	bool have_import, have_export;

	have_import = bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, cfgd_rt) &&
		      !bgp_evpn_cfgd_rt_slu_find(import_rts, cfgd_rt);
	have_export = bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, cfgd_rt) &&
		      !bgp_evpn_cfgd_rt_slu_find(export_rts, cfgd_rt);

	/* Verify we already have this route-target */
	switch (rt_direction) {
	case RT_TYPE_IMPORT:
		if (!have_import)
			return -1;

		bgp_evpn_cfgd_rt_slu_add(import_rts, cfgd_rt);
		break;
	case RT_TYPE_EXPORT:
		if (!have_export)
			return -1;

		bgp_evpn_cfgd_rt_slu_add(export_rts, cfgd_rt);
		break;
	case RT_TYPE_BOTH:
		if (!have_import && !have_export)
			return -1;

		if (have_import && have_export) {
			bgp_evpn_cfgd_rt_slu_add(import_rts, cfgd_rt);
			bgp_evpn_cfgd_rt_slu_add(export_rts, bgp_evpn_cfgd_rt_dup(cfgd_rt));
		} else if (have_import) {
			bgp_evpn_cfgd_rt_slu_add(import_rts, cfgd_rt);
		} else {
			bgp_evpn_cfgd_rt_slu_add(export_rts, cfgd_rt);
		}
		break;
	default:
		return -1;
	}

	return 0;
}

/*
 * Apply a parsed route target list to the VRF (L3VNI) configuration, adding
 * (is_add) or removing each entry. Consumes the cfgd_rts entries.
 */
static enum bgp_cfg_result evpn_x3_vrf_rtlist(struct bgp *bgp, enum bgp_evpn_rt_direction dir,
					      struct bgp_evpn_cfgd_rt **cfgd_rts,
					      const char *const *names, int n, bool is_add,
					      struct bgp_cfg_out *out)
{
	struct bgp_evpn_cfgd_rt_slu_head import_rts, export_rts;
	int refused = 0;

	bgp_evpn_cfgd_rt_slu_init(&import_rts);
	bgp_evpn_cfgd_rt_slu_init(&export_rts);

	for (int i = 0; i < n; i++) {
		struct bgp_evpn_cfgd_rt *cfgd_rt = cfgd_rts[i];

		cfgd_rts[i] = NULL;

		if (is_add) {
			if (evpn_x3_vrf_rt_add(bgp, cfgd_rt, dir, &import_rts, &export_rts) != 0) {
				bgp_cfg_out_add(out,
						"%% RT specified already configured for this VRF: %s\n",
						names[i]);
				bgp_evpn_cfgd_rt_free(cfgd_rt);
				refused++;
			}

		} else {
			if (evpn_x3_vrf_rt_del(bgp, cfgd_rt, dir, &import_rts, &export_rts) != 0) {
				bgp_cfg_out_add(out,
						"%% RT specified does not match configuration for this VRF: %s\n",
						names[i]);
				bgp_evpn_cfgd_rt_free(cfgd_rt);
				refused++;
			}
		}
	}

	/* Hand each direction's RTs to EVPN as one set, so the VRF's routes
	 * are rebuilt once per direction instead of once per RT.
	 */
	if (is_add) {
		bgp_evpn_configure_import_rts_for_vrf_batch(bgp, &import_rts);
		bgp_evpn_configure_export_rts_for_vrf_batch(bgp, &export_rts);
	} else {
		bgp_evpn_unconfigure_import_rts_for_vrf_batch(bgp, &import_rts);
		bgp_evpn_unconfigure_export_rts_for_vrf_batch(bgp, &export_rts);
	}

	bgp_evpn_cfgd_rt_slu_fini(&import_rts);
	bgp_evpn_cfgd_rt_slu_fini(&export_rts);

	if (!refused)
		return BGP_CFG_OK;
	/* every route-target refused: the lists handed on were empty */
	if (refused == n)
		return BGP_CFG_WARNED;
	return BGP_CFG_STORED_WARNED;
}

enum bgp_cfg_result bgp_evpn_vrf_rt_set(struct bgp *bgp, enum bgp_evpn_rt_direction dir,
					struct bgp_evpn_cfgd_rt **cfgd_rts,
					const char *const *names, int n, struct bgp_cfg_out *out)
{
	return evpn_x3_vrf_rtlist(bgp, dir, cfgd_rts, names, n, true, out);
}

enum bgp_cfg_result bgp_evpn_vrf_rt_unset(struct bgp *bgp, enum bgp_evpn_rt_direction dir,
					  struct bgp_evpn_cfgd_rt **cfgd_rts,
					  const char *const *names, int n, struct bgp_cfg_out *out)
{
	return evpn_x3_vrf_rtlist(bgp, dir, cfgd_rts, names, n, false, out);
}

/* auto-route-target of the IP-VRF */

enum bgp_cfg_result bgp_evpn_vrf_auto_rt_set(struct bgp *bgp, bool import, bool export,
					     enum bgp_evpn_autort_cfgd autort)
{
	if (import)
		bgp_evpn_configure_import_auto_rt_for_vrf(bgp, autort);
	if (export)
		bgp_evpn_configure_export_auto_rt_for_vrf(bgp, autort);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vrf_autort_rfc8365_unset_check(const struct bgp *bgp, bool import,
							    bool export, struct bgp_cfg_out *out)
{
	return bgp_evpn_vrf_autort_rfc8365_unset_rule(bgp->autort_rfc8365_import,
						      bgp->autort_rfc8365_export, import, export,
						      out);
}

enum bgp_cfg_result bgp_evpn_vrf_auto_rt_unset_check(const struct bgp *bgp, bool import,
						     bool export, enum bgp_evpn_autort_cfgd autort,
						     const char *mode_name, struct bgp_cfg_out *out)
{
	const struct bgp_evpn_rt_config *rt_config = bgp->vrf_route_target_config;

	return bgp_evpn_vrf_auto_rt_unset_rule(rt_config->autort_cfgd_import,
					       rt_config->autort_cfgd_export, import, export,
					       autort, mode_name, out);
}

enum bgp_cfg_result bgp_evpn_vrf_auto_rt_unset(struct bgp *bgp, bool import, bool export,
					       enum bgp_evpn_autort_cfgd autort)
{
	struct bgp_evpn_rt_config *rt_config = bgp->vrf_route_target_config;
	/* The configured state must match the add-mode exactly. */
	bool clear_import = import && rt_config->autort_cfgd_import == autort;
	bool clear_export = export && rt_config->autort_cfgd_export == autort;

	if (clear_import)
		bgp_evpn_unconfigure_import_auto_rt_for_vrf(bgp);
	if (clear_export)
		bgp_evpn_unconfigure_export_auto_rt_for_vrf(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_vrf_auto_rt_all_unset_check(const struct bgp *bgp, bool import,
							 bool export, struct bgp_cfg_out *out)
{
	const struct bgp_evpn_rt_config *rt_config = bgp->vrf_route_target_config;

	return bgp_evpn_vrf_auto_rt_all_unset_rule(rt_config->autort_cfgd_import,
						   rt_config->autort_cfgd_export,
						   bgp->autort_rfc8365_import,
						   bgp->autort_rfc8365_export, import, export, out);
}

enum bgp_cfg_result bgp_evpn_vrf_auto_rt_all_unset(struct bgp *bgp, bool import, bool export)
{
	struct bgp_evpn_rt_config *rt_config = bgp->vrf_route_target_config;
	bool clear_add_import, clear_add_export;
	bool clear_rfc_import, clear_rfc_export;

	/* Clear both the add-mode and the rfc8365 setting for the direction(s). */
	clear_add_import = import && rt_config->autort_cfgd_import != BGP_EVPN_AUTORT_NOT_CFGD;
	clear_add_export = export && rt_config->autort_cfgd_export != BGP_EVPN_AUTORT_NOT_CFGD;
	clear_rfc_import = import && bgp->autort_rfc8365_import;
	clear_rfc_export = export && bgp->autort_rfc8365_export;

	if (clear_add_import)
		bgp_evpn_unconfigure_import_auto_rt_for_vrf(bgp);
	if (clear_add_export)
		bgp_evpn_unconfigure_export_auto_rt_for_vrf(bgp);
	bgp_evpn_autort_rfc8365_unset(bgp, clear_rfc_import, clear_rfc_export);
	return BGP_CFG_OK;
}

/* test es */

enum bgp_cfg_result bgp_evpn_es_test_set(struct bgp *bgp, esi_t esi, bool oper_up,
					 struct bgp_cfg_out *out)
{
	struct ipaddr vtep_ip = {};

	ipaddr_set_v4(&vtep_ip, bgp->router_id);

	if (bgp_evpn_local_es_add(bgp, &esi, vtep_ip, oper_up, EVPN_MH_DF_PREF_MIN, false) == -1) {
		bgp_cfg_out_add(out, "%% Failed to add ES\n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_es_test_unset(struct bgp *bgp, esi_t esi, struct bgp_cfg_out *out)
{
	if (bgp_evpn_local_es_del(bgp, &esi) == -1) {
		bgp_cfg_out_add(out, "%% Failed to delete ES\n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_es_vni_test_set(struct bgp *bgp, esi_t esi, vni_t vni,
					     struct bgp_cfg_out *out)
{
	if (bgp_evpn_local_es_evi_add(bgp, &esi, vni) == -1) {
		bgp_cfg_out_add(out, "%% Failed to ref ES VNI\n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_evpn_es_vni_test_unset(struct bgp *bgp, esi_t esi, vni_t vni,
					       struct bgp_cfg_out *out)
{
	if (bgp_evpn_local_es_evi_del(bgp, &esi, vni) == -1) {
		bgp_cfg_out_add(out, "%% Failed to deref ES VNI\n");
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}
