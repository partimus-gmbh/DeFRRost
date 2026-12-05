// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the VPN area, see bgp_vpn_cfg.h. The texts, the
 * order of the refusals and the bodies of the setters are the ones of the
 * classic CLI handlers: same order of side effects, the same result when
 * the value is already set.
 */

#include <zebra.h>

#include "linklist.h"
#include "memory.h"
#include "routemap.h"
#include "vrf.h"

#include "bgpd/bgp_vpn_cfg.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_srv6.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_zebra.h"

/*
 * Rules. A rule takes the facts it needs as typed values and no instance:
 * the classic adapters below read the facts from the running state, a
 * caller with a candidate configuration reads them from there. A rule
 * changes nothing but the output it appends to.
 */

enum bgp_cfg_result bgp_vpn_leak_rule(bool vrf_to_vrf_import, bool vrf_to_vrf_export,
				      struct bgp_cfg_out *out)
{
	if (vrf_to_vrf_import || vrf_to_vrf_export) {
		bgp_cfg_out_add(out,
				"%% error: Please unconfigure import vrf commands before using vpn commands\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vrf_import_rule(bool vrf_to_vpn_export, bool vpn_to_vrf_import,
					struct bgp_cfg_out *out)
{
	if (vrf_to_vpn_export || vpn_to_vrf_import) {
		bgp_cfg_out_add(out,
				"%% error: Please unconfigure vpn to vrf commands before using import vrf commands\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_imexport_instance_rule(bool vrf_or_default, struct bgp_cfg_out *out)
{
	if (!vrf_or_default) {
		bgp_cfg_out_add(out,
				"%% import|export vpn valid only for bgp vrf or default instance\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vrf_import_self_rule(bool self, bool remove, const char *name,
					     struct bgp_cfg_out *out)
{
	if (self) {
		bgp_cfg_out_add(out, "%% Cannot %s vrf %s into itself\n",
				remove ? "unimport" : "import", name);
		return BGP_CFG_WARNED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_label_export_mode_unset_rule(bool old_per_nexthop, bool per_nexthop,
							 struct bgp_cfg_out *out)
{
	if (old_per_nexthop != per_nexthop)
		return BGP_CFG_NO_MATCH;

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_label_export_unset_rule(bool old_label_auto, mpls_label_t old_label,
						    bool label_auto, mpls_label_t label,
						    struct bgp_cfg_out *out)
{
	/* The command names another label than the configured one: no text. */
	if (label_auto && !old_label_auto)
		return BGP_CFG_REFUSED;
	if (!label_auto && label && label != old_label)
		return BGP_CFG_REFUSED;

	return BGP_CFG_OK;
}

/* A SID is configured, in whatever mode. */
static bool bgp_sid_state_is_set(const struct bgp_sid_state *state)
{
	return state->sid_auto || state->has_explicit || state->index != 0;
}

/* A SID is configured in the mode asked for, whatever its value. */
static bool bgp_sid_alloc_is_set(const struct bgp_sid_alloc *sid, const struct bgp_sid_state *old)
{
	return (sid->mode == BGP_SID_ALLOC_INDEX && old->index != 0) ||
	       (sid->mode == BGP_SID_ALLOC_AUTO && old->sid_auto) ||
	       (sid->mode == BGP_SID_ALLOC_EXPLICIT && old->has_explicit);
}

enum bgp_cfg_result bgp_sid_alloc_mode_rule(const struct bgp_sid_alloc *sid,
					    const struct bgp_sid_state *old,
					    struct bgp_cfg_out *out)
{
	/*
	 * mode change between sid_idx and sid_auto isn't supported.
	 * user must negate sid vpn export when they want to change the mode
	 */
	if (sid->mode != BGP_SID_ALLOC_INDEX && old->index != 0) {
		bgp_cfg_out_add(out, "it's already configured as idx-mode.\n");
		return BGP_CFG_REFUSED;
	}
	if (sid->mode != BGP_SID_ALLOC_EXPLICIT && old->has_explicit) {
		bgp_cfg_out_add(out, "it's already configured as explicit-mode.\n");
		return BGP_CFG_REFUSED;
	}
	if (sid->mode != BGP_SID_ALLOC_AUTO && old->sid_auto) {
		bgp_cfg_out_add(out, "it's already configured as auto-mode.\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_sid_export_set_rule(bool per_vrf_sid, bool unicast_sid,
						const struct bgp_sid_alloc *sid,
						const struct bgp_sid_state *old,
						struct bgp_cfg_out *out)
{
	if (per_vrf_sid) {
		bgp_cfg_out_add(out,
				"sid vpn per-vrf sid and per-af sid are mutually exclusive\n"
				"Failed: per-vrf sid is configured. Remove per-vrf sid before configuring per-af sid\n");
		return BGP_CFG_REFUSED;
	}

	if (unicast_sid) {
		bgp_cfg_out_add(out, "sid export is configured on unicast\n"
				     "Remove it before configuring sid vpn");
		return BGP_CFG_REFUSED;
	}

	/* skip when it's already configured */
	if (bgp_sid_alloc_is_set(sid, old))
		return BGP_CFG_OK;

	return bgp_sid_alloc_mode_rule(sid, old, out);
}

enum bgp_cfg_result bgp_vpn_sid_per_vrf_exclusion_rule(bool per_af_sid, bool unicast_sid,
						       struct bgp_cfg_out *out)
{
	if (per_af_sid) {
		bgp_cfg_out_add(out,
				"per-vrf sid and per-af sid are mutually exclusive\n"
				"Failed: per-af sid is configured. Remove per-af sid before configuring per-vrf sid\n");
		return BGP_CFG_REFUSED;
	}

	if (unicast_sid) {
		bgp_cfg_out_add(out, "sid export is configured on unicast\n"
				     "Remove it before configuring sid vpn");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_sid_per_vrf_export_set_rule(bool per_af_sid, bool unicast_sid,
							const struct bgp_sid_alloc *sid,
							const struct bgp_sid_state *old,
							struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_vpn_sid_per_vrf_exclusion_rule(per_af_sid, unicast_sid, out);

	if (ret != BGP_CFG_OK)
		return ret;

	/* skip when it's already configured */
	if (bgp_sid_alloc_is_set(sid, old))
		return BGP_CFG_OK;

	return bgp_sid_alloc_mode_rule(sid, old, out);
}

enum bgp_cfg_result bgp_srv6_unicast_sid_exclusion_rule(bool default_instance, bool per_af_sid,
							bool per_vrf_sid, struct bgp_cfg_out *out)
{
	if (!default_instance) {
		bgp_cfg_out_add(out,
				"SRv6 unicast is only supported on the default BGP instance\n");
		return BGP_CFG_REFUSED;
	}

	if (per_af_sid) {
		bgp_cfg_out_add(out,
				"sid vpn per afi is configured.\n"
				"Remove it first before configuring encapsulation SRv6 over default vrf");
		return BGP_CFG_REFUSED;
	}

	if (per_vrf_sid) {
		bgp_cfg_out_add(out,
				"sid vpn per-vrf is configured.\n"
				"Remove it first before configuring encapsulation SRv6 over default vrf.\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_srv6_unicast_sid_export_set_rule(
	bool default_instance, bool per_af_sid, bool per_vrf_sid, const struct bgp_sid_alloc *sid,
	bool dt46, const struct bgp_srv6_unicast_sid_state *old, afi_t other_afi,
	const struct bgp_srv6_unicast_sid_state *other, struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_srv6_unicast_sid_exclusion_rule(default_instance, per_af_sid,
								      per_vrf_sid, out);

	if (ret != BGP_CFG_OK)
		return ret;

	/* configured */
	if (bgp_sid_alloc_is_set(sid, &old->sid)) {
		if (dt46 != old->dt46) {
			bgp_cfg_out_add(out,
					"%% SID export is already configured. Unconfigure it first to reconfigure with a different behavior.\n");
			return BGP_CFG_REFUSED;
		}
		return BGP_CFG_OK;
	}

	ret = bgp_sid_alloc_mode_rule(sid, &old->sid, out);
	if (ret != BGP_CFG_OK)
		return ret;

	if (dt46 && bgp_sid_state_is_set(&other->sid) && other->dt46) {
		bool other_auto = other->sid.sid_auto;
		uint32_t other_index = other->sid.index;
		bool other_explicit = other->sid.has_explicit;

		if ((sid->mode == BGP_SID_ALLOC_AUTO) != other_auto ||
		    (sid->mode == BGP_SID_ALLOC_INDEX) != (other_index != 0) ||
		    (sid->mode == BGP_SID_ALLOC_EXPLICIT) != other_explicit) {
			bgp_cfg_out_add(out,
					"%% DT46 sid export mode mismatch with %s unicast. Both address families must use the same mode (auto/index/explicit).\n",
					afi2str(other_afi));
			return BGP_CFG_REFUSED;
		}

		if (sid->mode == BGP_SID_ALLOC_INDEX && sid->index != other_index) {
			bgp_cfg_out_add(out,
					"%% DT46 sid index mismatch with %s unicast (configured as %u). Both address families must use the same index.\n",
					afi2str(other_afi), other_index);
			return BGP_CFG_REFUSED;
		}

		if (sid->mode == BGP_SID_ALLOC_EXPLICIT && other_explicit &&
		    !IPV6_ADDR_SAME(&sid->addr, &other->sid.addr)) {
			bgp_cfg_out_add(out,
					"%% DT46 explicit SID value mismatch with %s unicast. Both address families must use the same SID value.\n",
					afi2str(other_afi));
			return BGP_CFG_REFUSED;
		}
	}

	return BGP_CFG_OK;
}

/*
 * The facts of the running state. Each reader only reads the instance.
 */

/* The per address family SID of the export to the VPN table. */
static struct bgp_sid_state bgp_vpn_sid_state(const struct bgp *bgp, afi_t afi)
{
	struct bgp_sid_state state = {
		.sid_auto = !!CHECK_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_AUTO),
		.index = bgp->vpn_policy[afi].tovpn_sid_index,
		.has_explicit = !!CHECK_FLAG(bgp->vpn_policy[afi].flags,
					     BGP_VPN_POLICY_TOVPN_SID_EXPLICIT),
	};

	if (bgp->vpn_policy[afi].tovpn_sid_explicit)
		IPV6_ADDR_COPY(&state.addr, bgp->vpn_policy[afi].tovpn_sid_explicit);
	return state;
}

/* The per-VRF SID of the export to the VPN table. */
static struct bgp_sid_state bgp_vpn_sid_per_vrf_state(const struct bgp *bgp)
{
	struct bgp_sid_state state = {
		.sid_auto = !!CHECK_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_AUTO),
		.index = bgp->tovpn_sid_index,
		.has_explicit = !!CHECK_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT),
	};

	if (bgp->tovpn_sid_explicit)
		IPV6_ADDR_COPY(&state.addr, bgp->tovpn_sid_explicit);
	return state;
}

/* The SID of SRv6 unicast in one address family. */
static struct bgp_srv6_unicast_sid_state bgp_srv6_unicast_sid_state(const struct bgp *bgp,
								    afi_t afi)
{
	struct bgp_srv6_unicast_sid_state state = {
		.sid = {
			.sid_auto = !!CHECK_FLAG(bgp->srv6_unicast[afi].flags,
						 SRV6_POLICY_FLAG_SID_AUTO),
			.index = bgp->srv6_unicast[afi].sid_index,
			.has_explicit = bgp->srv6_unicast[afi].sid_explicit != NULL,
		},
		.dt46 = !!CHECK_FLAG(bgp->srv6_unicast[afi].flags, SRV6_POLICY_FLAG_BEHAVIOR_DT46),
	};

	if (bgp->srv6_unicast[afi].sid_explicit)
		IPV6_ADDR_COPY(&state.sid.addr, bgp->srv6_unicast[afi].sid_explicit);
	return state;
}

/*
 * Classic adapters and setters. An adapter is the check of a classic
 * command: it reads the facts from the running state and asks the rules
 * in the order the handler refused in.
 */

enum bgp_cfg_result bgp_vpn_leak_cfg_check(const struct bgp *bgp, afi_t afi,
					   struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_rule(!!CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
					      BGP_CONFIG_VRF_TO_VRF_IMPORT),
				 !!CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
					      BGP_CONFIG_VRF_TO_VRF_EXPORT),
				 out);
}

enum bgp_cfg_result bgp_vrf_import_cfg_check(const struct bgp *bgp, afi_t afi,
					     struct bgp_cfg_out *out)
{
	return bgp_vrf_import_rule(!!CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
						BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT),
				   !!CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
						BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT),
				   out);
}

enum bgp_cfg_result bgp_vpn_rd_export_set_check(const struct bgp *bgp, afi_t afi,
						struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_rd_export_set(struct bgp *bgp, afi_t afi, const char *rd_str,
					  const struct prefix_rd *prd)
{
	/*
	 * pre-change: un-export vpn routes (vpn->vrf routes unaffected)
	 */
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	/* The same RD again: the routes stay un-exported, as before. */
	if (bgp->vpn_policy[afi].tovpn_rd_pretty &&
	    strmatch(rd_str, bgp->vpn_policy[afi].tovpn_rd_pretty))
		return BGP_CFG_OK;

	bgp_route_distinguisher_update_call(bgp, afi, true);
	if (bgp->vpn_policy[afi].tovpn_rd_pretty)
		XFREE(MTYPE_BGP_NAME, bgp->vpn_policy[afi].tovpn_rd_pretty);
	bgp->vpn_policy[afi].tovpn_rd_pretty = XSTRDUP(MTYPE_BGP_NAME, rd_str);
	bgp->vpn_policy[afi].tovpn_rd = *prd;
	SET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RD_SET);
	SET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RD_CLI_SET);
	bgp_route_distinguisher_update_call(bgp, afi, false);

	/* post-change: re-export vpn routes */
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_rd_export_unset_check(const struct bgp *bgp, afi_t afi,
						  struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_rd_export_unset(struct bgp *bgp, afi_t afi, bool rd_given)
{
	/*
	 * pre-change: un-export vpn routes (vpn->vrf routes unaffected)
	 */
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	if (!bgp->vpn_policy[afi].tovpn_rd_pretty && !rd_given)
		return BGP_CFG_OK;

	bgp_route_distinguisher_update_call(bgp, afi, true);
	XFREE(MTYPE_BGP_NAME, bgp->vpn_policy[afi].tovpn_rd_pretty);
	bgp->vpn_policy[afi].tovpn_rd_pretty = NULL;
	UNSET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RD_SET);
	UNSET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RD_CLI_SET);
	bgp_route_distinguisher_update_call(bgp, afi, false);

	/* post-change: re-export vpn routes */
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_label_export_mode_set_check(const struct bgp *bgp, afi_t afi,
							struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

static void bgp_vpn_label_export_mode_apply(struct bgp *bgp, afi_t afi, bool per_nexthop)
{
	bool old_per_nexthop = !!CHECK_FLAG(bgp->vpn_policy[afi].flags,
					    BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP);

	/* no change */
	if (old_per_nexthop == per_nexthop)
		return;

	/*
	 * pre-change: un-export vpn routes (vpn->vrf routes unaffected)
	 */
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	if (per_nexthop)
		SET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP);
	else
		UNSET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP);

	/* post-change: re-export vpn routes */
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	bgp_snmp_update_last_changed_call(bgp);
}

enum bgp_cfg_result bgp_vpn_label_export_mode_set(struct bgp *bgp, afi_t afi, bool per_nexthop)
{
	bgp_vpn_label_export_mode_apply(bgp, afi, per_nexthop);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_label_export_mode_unset_check(const struct bgp *bgp, afi_t afi,
							  bool per_nexthop, struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_vpn_leak_cfg_check(bgp, afi, out);

	if (ret != BGP_CFG_OK)
		return ret;

	return bgp_vpn_label_export_mode_unset_rule(!!CHECK_FLAG(bgp->vpn_policy[afi].flags,
								 BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP),
						    per_nexthop, out);
}

enum bgp_cfg_result bgp_vpn_label_export_mode_unset(struct bgp *bgp, afi_t afi)
{
	bgp_vpn_label_export_mode_apply(bgp, afi, false);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_label_export_set_check(const struct bgp *bgp, afi_t afi,
						   struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

/* Give back the label of the address family, the manual or the automatic one. */
static void bgp_vpn_label_export_release(struct bgp *bgp, afi_t afi)
{
	/*
	 * pre-change: un-export vpn routes (vpn->vrf routes unaffected)
	 */
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	if (CHECK_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG)) {
		bgp_zebra_release_label_range(bgp->vpn_policy[afi].tovpn_label,
					      bgp->vpn_policy[afi].tovpn_label);
		UNSET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);

	} else if (CHECK_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO))
		/* release any previous auto label */
		bgp_vpn_release_label(bgp, afi, false);
}

enum bgp_cfg_result bgp_vpn_label_export_set(struct bgp *bgp, afi_t afi, bool label_auto,
					     mpls_label_t label)
{
	if (label_auto && CHECK_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO))
		/* no change */
		return BGP_CFG_OK;
	if (!label_auto && label == bgp->vpn_policy[afi].tovpn_label)
		/* no change */
		return BGP_CFG_OK;

	bgp_vpn_label_export_release(bgp, afi);

	if (label_auto) {
		SET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO);
		/* fetch a label */
		bgp->vpn_policy[afi].tovpn_label = MPLS_LABEL_NONE;
	} else {
		bgp->vpn_policy[afi].tovpn_label = label;
		UNSET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO);
		if (bgp->vpn_policy[afi].tovpn_label >= MPLS_LABEL_UNRESERVED_MIN &&
		    bgp_zebra_request_label_range(bgp->vpn_policy[afi].tovpn_label, 1, false))
			SET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
	}

	/* post-change: re-export vpn routes */
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	bgp_snmp_update_last_changed_call(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_label_export_unset_check(const struct bgp *bgp, afi_t afi,
						     bool label_auto, mpls_label_t label,
						     struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_vpn_leak_cfg_check(bgp, afi, out);

	if (ret != BGP_CFG_OK)
		return ret;

	return bgp_vpn_label_export_unset_rule(!!CHECK_FLAG(bgp->vpn_policy[afi].flags,
							    BGP_VPN_POLICY_TOVPN_LABEL_AUTO),
					       bgp->vpn_policy[afi].tovpn_label, label_auto, label,
					       out);
}

enum bgp_cfg_result bgp_vpn_label_export_unset(struct bgp *bgp, afi_t afi)
{
	bgp_vpn_label_export_release(bgp, afi);

	UNSET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO);
	bgp->vpn_policy[afi].tovpn_label = MPLS_LABEL_NONE;

	/* post-change: re-export vpn routes */
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	bgp_snmp_update_last_changed_call(bgp);
	return BGP_CFG_OK;
}

/* A SID is configured in the mode asked for, whatever its value. */
static bool bgp_vpn_sid_export_is_set(const struct bgp *bgp, afi_t afi,
				      const struct bgp_sid_alloc *sid)
{
	struct bgp_sid_state old = bgp_vpn_sid_state(bgp, afi);

	return bgp_sid_alloc_is_set(sid, &old);
}

enum bgp_cfg_result bgp_vpn_sid_export_set_check(const struct bgp *bgp, afi_t afi,
						 const struct bgp_sid_alloc *sid,
						 struct bgp_cfg_out *out)
{
	struct bgp_sid_state old = bgp_vpn_sid_state(bgp, afi);
	enum bgp_cfg_result ret = bgp_vpn_leak_cfg_check(bgp, afi, out);

	if (ret != BGP_CFG_OK)
		return ret;

	return bgp_vpn_sid_export_set_rule(is_srv6_vpn_vrf_enabled(bgp),
					   is_srv6_unicast_enabled(bgp, afi), sid, &old, out);
}

enum bgp_cfg_result bgp_vpn_sid_export_set(struct bgp *bgp, afi_t afi,
					   const struct bgp_sid_alloc *sid)
{
	int debug = (BGP_DEBUG(vpn, VPN_LEAK_TO_VRF) | BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF));
	struct in6_addr *tovpn_sid_explicit;

	/* skip when it's already configured */
	if (bgp_vpn_sid_export_is_set(bgp, afi, sid))
		return BGP_CFG_OK;

	/* pre-change */
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	switch (sid->mode) {
	case BGP_SID_ALLOC_AUTO:
		/* SID allocation auto-mode */
		if (debug)
			zlog_debug("%s: auto sid alloc.", __func__);
		SET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_AUTO);
		break;
	case BGP_SID_ALLOC_INDEX:
		/* SID allocation index-mode */
		if (debug)
			zlog_debug("%s: idx %u sid alloc.", __func__, sid->index);
		bgp->vpn_policy[afi].tovpn_sid_index = sid->index;
		break;
	case BGP_SID_ALLOC_EXPLICIT:
		/* SID allocation explicit-mode */
		tovpn_sid_explicit = XCALLOC(MTYPE_BGP_SRV6_SID, sizeof(struct in6_addr));
		IPV6_ADDR_COPY(tovpn_sid_explicit, &sid->addr);
		bgp->vpn_policy[afi].tovpn_sid_explicit = tovpn_sid_explicit;

		if (debug)
			zlog_debug("%s: explicit per-address-family afi %s sid alloc.", __func__,
				   afi2str(afi));
		SET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_EXPLICIT);
		break;
	}

	/* post-change */
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_sid_export_unset_check(const struct bgp *bgp, afi_t afi,
						   struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_sid_export_unset(struct bgp *bgp, afi_t afi)
{
	/* when SID is not set, do nothing */
	if (!is_srv6_vpn_afi_enabled(bgp, afi))
		return BGP_CFG_OK;

	/* pre-change */
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);
	bgp->vpn_policy[afi].tovpn_sid_index = 0;
	UNSET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_AUTO);
	UNSET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_EXPLICIT);

	/* post-change */
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	return BGP_CFG_OK;
}

/* A per address family SID of the export to the VPN table is configured. */
static bool bgp_vpn_sid_any_afi_is_set(const struct bgp *bgp)
{
	return is_srv6_vpn_afi_enabled(bgp, AFI_IP) || is_srv6_vpn_afi_enabled(bgp, AFI_IP6);
}

/* A SID of SRv6 unicast is configured. */
static bool bgp_srv6_unicast_sid_any_afi_is_set(const struct bgp *bgp)
{
	return is_srv6_unicast_enabled(bgp, AFI_IP) || is_srv6_unicast_enabled(bgp, AFI_IP6);
}

static bool bgp_vpn_sid_per_vrf_export_is_set(const struct bgp *bgp,
					      const struct bgp_sid_alloc *sid)
{
	struct bgp_sid_state old = bgp_vpn_sid_per_vrf_state(bgp);

	return bgp_sid_alloc_is_set(sid, &old);
}

enum bgp_cfg_result bgp_vpn_sid_per_vrf_export_set_check(const struct bgp *bgp,
							 const struct bgp_sid_alloc *sid,
							 struct bgp_cfg_out *out)
{
	struct bgp_sid_state old = bgp_vpn_sid_per_vrf_state(bgp);

	return bgp_vpn_sid_per_vrf_export_set_rule(bgp_vpn_sid_any_afi_is_set(bgp),
						   bgp_srv6_unicast_sid_any_afi_is_set(bgp), sid,
						   &old, out);
}

/* sid: NULL to only take the routes back and export them again. */
static void bgp_vpn_sid_per_vrf_export_apply(struct bgp *bgp, const struct bgp_sid_alloc *sid)
{
	int debug = (BGP_DEBUG(vpn, VPN_LEAK_TO_VRF) | BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF));
	struct in6_addr *tovpn_sid_explicit;

	/* pre-change */
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, bgp_get_default(), bgp);
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP6, bgp_get_default(), bgp);

	if (sid && sid->mode == BGP_SID_ALLOC_AUTO) {
		/* SID allocation auto-mode */
		if (debug)
			zlog_debug("%s: auto per-vrf sid alloc.", __func__);
		SET_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_AUTO);
	} else if (sid && sid->mode == BGP_SID_ALLOC_INDEX) {
		/* SID allocation index-mode */
		if (debug)
			zlog_debug("%s: idx %u per-vrf sid alloc.", __func__, sid->index);
		bgp->tovpn_sid_index = sid->index;
	} else if (sid && sid->mode == BGP_SID_ALLOC_EXPLICIT) {
		/* SID allocation explicit-mode */
		tovpn_sid_explicit = XCALLOC(MTYPE_BGP_SRV6_SID, sizeof(struct in6_addr));
		memcpy(tovpn_sid_explicit, &sid->addr, sizeof(struct in6_addr));
		bgp->tovpn_sid_explicit = tovpn_sid_explicit;

		if (debug)
			zlog_debug("%s: explicit per-vrf sid alloc.", __func__);
		SET_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT);
	}

	/* post-change */
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, bgp_get_default(), bgp);
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP6, bgp_get_default(), bgp);
}

enum bgp_cfg_result bgp_vpn_sid_per_vrf_export_set(struct bgp *bgp, const struct bgp_sid_alloc *sid)
{
	/* skip when it's already configured */
	if (bgp_vpn_sid_per_vrf_export_is_set(bgp, sid))
		return BGP_CFG_OK;

	bgp_vpn_sid_per_vrf_export_apply(bgp, sid);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_sid_per_vrf_export_unset(struct bgp *bgp, struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;

	/* when per-VRF SID is not set, do nothing */
	if (!is_srv6_vpn_vrf_enabled(bgp))
		return BGP_CFG_OK;

	bgp->tovpn_sid_index = 0;
	UNSET_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_AUTO);
	UNSET_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT);

	/*
	 * The classic handler looks at the exclusions only here, when the
	 * SID is gone already. What the rule refuses is therefore no
	 * refusal of the setter: the state has changed, the result says so.
	 */
	ret = bgp_vpn_sid_per_vrf_exclusion_rule(bgp_vpn_sid_any_afi_is_set(bgp),
						 bgp_srv6_unicast_sid_any_afi_is_set(bgp), out);
	if (ret != BGP_CFG_OK)
		return BGP_CFG_STORED_REFUSED;

	bgp_vpn_sid_per_vrf_export_apply(bgp, NULL);
	return BGP_CFG_OK;
}

static bool bgp_srv6_unicast_sid_export_is_set(const struct bgp *bgp, afi_t afi,
					       const struct bgp_sid_alloc *sid)
{
	struct bgp_srv6_unicast_sid_state old = bgp_srv6_unicast_sid_state(bgp, afi);

	return bgp_sid_alloc_is_set(sid, &old.sid);
}

enum bgp_cfg_result bgp_srv6_unicast_sid_export_set_check(const struct bgp *bgp, afi_t afi,
							  const struct bgp_sid_alloc *sid,
							  bool dt46, struct bgp_cfg_out *out)
{
	afi_t other_afi = (afi == AFI_IP) ? AFI_IP6 : AFI_IP;
	struct bgp_srv6_unicast_sid_state old = bgp_srv6_unicast_sid_state(bgp, afi);
	struct bgp_srv6_unicast_sid_state other = bgp_srv6_unicast_sid_state(bgp, other_afi);

	return bgp_srv6_unicast_sid_export_set_rule(bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT,
						    is_srv6_vpn_afi_enabled(bgp, afi),
						    is_srv6_vpn_vrf_enabled(bgp), sid, dt46, &old,
						    other_afi, &other, out);
}

enum bgp_cfg_result bgp_srv6_unicast_sid_export_set(struct bgp *bgp, afi_t afi,
						    const struct bgp_sid_alloc *sid, bool dt46,
						    const char *rmap)
{
	struct in6_addr *unicast_sid_explicit;

	/* configured */
	if (bgp_srv6_unicast_sid_export_is_set(bgp, afi, sid)) {
		/* no rmap change */
		if (!rmap || (bgp->srv6_unicast[afi].rmap_name &&
			      !strcmp(rmap, bgp->srv6_unicast[afi].rmap_name)))
			return BGP_CFG_OK;

		if (bgp->srv6_unicast[afi].rmap_name) {
			route_map_counter_decrement(
				route_map_lookup_by_name(bgp->srv6_unicast[afi].rmap_name));
			XFREE(MTYPE_ROUTE_MAP_NAME, bgp->srv6_unicast[afi].rmap_name);
		}

		bgp->srv6_unicast[afi].rmap_name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, rmap);
		route_map_counter_increment(
			route_map_lookup_by_name(bgp->srv6_unicast[afi].rmap_name));

		/* apply route-map change */
		bgp_srv6_unicast_announce(bgp, afi);

		return BGP_CFG_OK;
	}

	if (rmap) {
		bgp->srv6_unicast[afi].rmap_name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, rmap);
		route_map_counter_increment(
			route_map_lookup_by_name(bgp->srv6_unicast[afi].rmap_name));
	}

	switch (sid->mode) {
	case BGP_SID_ALLOC_AUTO:
		SET_FLAG(bgp->srv6_unicast[afi].flags, SRV6_POLICY_FLAG_SID_AUTO);
		break;
	case BGP_SID_ALLOC_INDEX:
		bgp->srv6_unicast[afi].sid_index = sid->index;
		break;
	case BGP_SID_ALLOC_EXPLICIT:
		unicast_sid_explicit = XCALLOC(MTYPE_BGP_SRV6_SID, sizeof(struct in6_addr));
		IPV6_ADDR_COPY(unicast_sid_explicit, &sid->addr);
		bgp->srv6_unicast[afi].sid_explicit = unicast_sid_explicit;
		break;
	}

	if (dt46)
		SET_FLAG(bgp->srv6_unicast[afi].flags, SRV6_POLICY_FLAG_BEHAVIOR_DT46);
	else
		UNSET_FLAG(bgp->srv6_unicast[afi].flags, SRV6_POLICY_FLAG_BEHAVIOR_DT46);

	/* request srv6 sid */
	bgp_srv6_unicast_ensure_afi_sid(bgp, afi);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_srv6_unicast_sid_export_unset_check(const struct bgp *bgp, afi_t afi,
							    struct bgp_cfg_out *out)
{
	return bgp_srv6_unicast_sid_exclusion_rule(bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT,
						   is_srv6_vpn_afi_enabled(bgp, afi),
						   is_srv6_vpn_vrf_enabled(bgp), out);
}

enum bgp_cfg_result bgp_srv6_unicast_sid_export_unset(struct bgp *bgp, afi_t afi)
{
	if (!is_srv6_unicast_enabled(bgp, afi))
		return BGP_CFG_OK;

	if (bgp->srv6_unicast[afi].rmap_name) {
		route_map_counter_decrement(
			route_map_lookup_by_name(bgp->srv6_unicast[afi].rmap_name));
		XFREE(MTYPE_ROUTE_MAP_NAME, bgp->srv6_unicast[afi].rmap_name);
		bgp->srv6_unicast[afi].rmap_name = NULL;
	}
	if (bgp->srv6_unicast[afi].sid_explicit) {
		XFREE(MTYPE_BGP_SRV6_SID, bgp->srv6_unicast[afi].sid_explicit);
		bgp->srv6_unicast[afi].sid_explicit = NULL;
	}
	bgp->srv6_unicast[afi].sid_index = 0;
	UNSET_FLAG(bgp->srv6_unicast[afi].flags, SRV6_POLICY_FLAG_SID_AUTO);

	bgp_srv6_unicast_sid_withdraw(bgp, afi);
	UNSET_FLAG(bgp->srv6_unicast[afi].flags, SRV6_POLICY_FLAG_BEHAVIOR_DT46);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_nexthop_export_set_check(const struct bgp *bgp, afi_t afi,
						     struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_nexthop_export_set(struct bgp *bgp, afi_t afi,
					       const struct prefix *nexthop)
{
	/*
	 * pre-change: un-export vpn routes (vpn->vrf routes unaffected)
	 */
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	bgp->vpn_policy[afi].tovpn_nexthop = *nexthop;
	SET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_NEXTHOP_SET);

	/* post-change: re-export vpn routes */
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_nexthop_export_unset_check(const struct bgp *bgp, afi_t afi,
						       struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_nexthop_export_unset(struct bgp *bgp, afi_t afi)
{
	/*
	 * pre-change: un-export vpn routes (vpn->vrf routes unaffected)
	 */
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	UNSET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_NEXTHOP_SET);

	/* post-change: re-export vpn routes */
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	return BGP_CFG_OK;
}

/*
 * The eight handlers of the VPN area that were left: route-targets,
 * route-maps, the import from VRFs, import and export vpn, the redirect
 * route-targets and the retain flag of the VPN families.
 */

enum bgp_cfg_result bgp_vpn_rt_set_check(const struct bgp *bgp, afi_t afi, struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_rt_set(struct bgp *bgp, afi_t afi, enum vpn_policy_direction dir,
				   struct ecommunity *ecom)
{
	vpn_leak_prechange(dir, afi, bgp_get_default(), bgp);

	if (bgp->vpn_policy[afi].rtlist[dir])
		ecommunity_free(&bgp->vpn_policy[afi].rtlist[dir]);
	bgp->vpn_policy[afi].rtlist[dir] = ecommunity_dup(ecom);
	if (dir == BGP_VPN_POLICY_DIR_TOVPN)
		SET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RT_CLI_SET);

	vpn_leak_postchange(dir, afi, bgp_get_default(), bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_rt_unset_check(const struct bgp *bgp, afi_t afi,
					   struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_rt_unset(struct bgp *bgp, afi_t afi, enum vpn_policy_direction dir)
{
	vpn_leak_prechange(dir, afi, bgp_get_default(), bgp);

	if (bgp->vpn_policy[afi].rtlist[dir])
		ecommunity_free(&bgp->vpn_policy[afi].rtlist[dir]);
	bgp->vpn_policy[afi].rtlist[dir] = NULL;
	if (dir == BGP_VPN_POLICY_DIR_TOVPN)
		UNSET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RT_CLI_SET);

	vpn_leak_postchange(dir, afi, bgp_get_default(), bgp);

	return BGP_CFG_OK;
}

/*
 * The route-map of name, and the note of the classic CLI when there is
 * none: route_map_lookup_warn_noexist() without a vty.
 */
static struct route_map *bgp_vpn_route_map_lookup(const char *name, bool note_missing,
						  struct bgp_cfg_out *out)
{
	struct route_map *route_map = route_map_lookup_by_name(name);

	if (!route_map && note_missing)
		bgp_cfg_out_add(out, "The route-map '%s' does not exist.\n", name);
	return route_map;
}

enum bgp_cfg_result bgp_vpn_route_map_set_check(const struct bgp *bgp, afi_t afi,
						struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_route_map_set(struct bgp *bgp, afi_t afi,
					  enum vpn_policy_direction dir, const char *name,
					  bool note_missing, struct bgp_cfg_out *out)
{
	vpn_leak_prechange(dir, afi, bgp_get_default(), bgp);

	if (bgp->vpn_policy[afi].rmap_name[dir])
		XFREE(MTYPE_ROUTE_MAP_NAME, bgp->vpn_policy[afi].rmap_name[dir]);
	bgp->vpn_policy[afi].rmap_name[dir] = XSTRDUP(MTYPE_ROUTE_MAP_NAME, name);
	bgp->vpn_policy[afi].rmap[dir] = bgp_vpn_route_map_lookup(name, note_missing, out);
	/* Kept: no post-change, the routes of dir stay withdrawn. */
	if (!bgp->vpn_policy[afi].rmap[dir])
		return BGP_CFG_OK;

	vpn_leak_postchange(dir, afi, bgp_get_default(), bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_route_map_unset_check(const struct bgp *bgp, afi_t afi,
						  struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_route_map_unset(struct bgp *bgp, afi_t afi,
					    enum vpn_policy_direction dir)
{
	vpn_leak_prechange(dir, afi, bgp_get_default(), bgp);

	if (bgp->vpn_policy[afi].rmap_name[dir])
		XFREE(MTYPE_ROUTE_MAP_NAME, bgp->vpn_policy[afi].rmap_name[dir]);
	bgp->vpn_policy[afi].rmap_name[dir] = NULL;
	bgp->vpn_policy[afi].rmap[dir] = NULL;

	vpn_leak_postchange(dir, afi, bgp_get_default(), bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vrf_import_route_map_set_check(const struct bgp *bgp, afi_t afi,
						       struct bgp_cfg_out *out)
{
	return bgp_vrf_import_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vrf_import_route_map_set(struct bgp *bgp, afi_t afi, const char *name,
						 bool note_missing, struct bgp_cfg_out *out)
{
	enum vpn_policy_direction dir = BGP_VPN_POLICY_DIR_FROMVPN;

	vpn_leak_prechange(dir, afi, bgp_get_default(), bgp);

	if (bgp->vpn_policy[afi].rmap_name[dir])
		XFREE(MTYPE_ROUTE_MAP_NAME, bgp->vpn_policy[afi].rmap_name[dir]);
	bgp->vpn_policy[afi].rmap_name[dir] = XSTRDUP(MTYPE_ROUTE_MAP_NAME, name);
	bgp->vpn_policy[afi].rmap[dir] = bgp_vpn_route_map_lookup(name, note_missing, out);

	SET_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_IMPORT);
	/* Kept: no post-change, the imported routes stay withdrawn. */
	if (!bgp->vpn_policy[afi].rmap[dir])
		return BGP_CFG_OK;

	vpn_leak_postchange(dir, afi, bgp_get_default(), bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vrf_import_route_map_unset_check(const struct bgp *bgp, afi_t afi,
							 struct bgp_cfg_out *out)
{
	return bgp_vrf_import_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vrf_import_route_map_unset(struct bgp *bgp, afi_t afi)
{
	enum vpn_policy_direction dir = BGP_VPN_POLICY_DIR_FROMVPN;

	vpn_leak_prechange(dir, afi, bgp_get_default(), bgp);

	if (bgp->vpn_policy[afi].rmap_name[dir])
		XFREE(MTYPE_ROUTE_MAP_NAME, bgp->vpn_policy[afi].rmap_name[dir]);
	bgp->vpn_policy[afi].rmap_name[dir] = NULL;
	bgp->vpn_policy[afi].rmap[dir] = NULL;

	if (bgp->vpn_policy[afi].import_vrf->count == 0)
		UNSET_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_IMPORT);

	vpn_leak_postchange(dir, afi, bgp_get_default(), bgp);

	return BGP_CFG_OK;
}

/* The name of an import names the instance itself. */
static bool bgp_vrf_import_names_self(const struct bgp *bgp, const char *name)
{
	return (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT &&
		strcmp(name, VRF_DEFAULT_NAME) == 0) ||
	       (bgp->name && strcmp(name, bgp->name) == 0);
}

static enum bgp_cfg_result bgp_vrf_import_check(const struct bgp *bgp, afi_t afi, const char *name,
						bool remove, struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_vrf_import_cfg_check(bgp, afi, out);

	if (ret != BGP_CFG_OK)
		return ret;

	return bgp_vrf_import_self_rule(bgp_vrf_import_names_self(bgp, name), remove, name, out);
}

enum bgp_cfg_result bgp_vrf_import_set_check(const struct bgp *bgp, afi_t afi, const char *name,
					     struct bgp_cfg_out *out)
{
	return bgp_vrf_import_check(bgp, afi, name, false, out);
}

enum bgp_cfg_result bgp_vrf_import_unset_check(const struct bgp *bgp, afi_t afi, const char *name,
					       struct bgp_cfg_out *out)
{
	return bgp_vrf_import_check(bgp, afi, name, true, out);
}

/* The instance of the VRF name, NULL for none. */
static struct bgp *bgp_vrf_import_source(const char *name)
{
	if (strcmp(name, VRF_DEFAULT_NAME) == 0)
		return bgp_get_default();
	return bgp_lookup_by_name_filter(name, false);
}

enum bgp_cfg_result bgp_vrf_import_set(struct bgp *bgp, afi_t afi, const char *name)
{
	struct bgp *vrf_bgp = bgp_vrf_import_source(name);
	struct listnode *node;
	char *vname;

	/* Already importing from "import_vrf"? */
	for (ALL_LIST_ELEMENTS_RO(bgp->vpn_policy[afi].import_vrf, node, vname)) {
		if (strcmp(vname, name) == 0)
			return BGP_CFG_WARNED;
	}

	vrf_import_from_vrf(bgp, vrf_bgp, name, afi, SAFI_UNICAST);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vrf_import_unset(struct bgp *bgp, afi_t afi, const char *name)
{
	struct bgp *vrf_bgp = bgp_vrf_import_source(name);

	vrf_unimport_from_vrf(bgp, vrf_bgp, name, afi, SAFI_UNICAST);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_imexport_set_check(const struct bgp *bgp, afi_t afi,
					       struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_vpn_leak_cfg_check(bgp, afi, out);

	if (ret != BGP_CFG_OK)
		return ret;

	return bgp_vpn_imexport_instance_rule(bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
						      bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT,
					      out);
}

enum bgp_cfg_result bgp_vpn_imexport_unset_check(const struct bgp *bgp, struct bgp_cfg_out *out)
{
	return bgp_vpn_imexport_instance_rule(bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
						      bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT,
					      out);
}

/* One flag of import or export vpn and its direction, set or cleared. */
static void bgp_vpn_imexport_apply(struct bgp *bgp, afi_t afi, int flag,
				   enum vpn_policy_direction dir, bool yes)
{
	struct bgp *bgp_default = bgp_get_default();
	int previous_state = CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST], flag);

	if (yes) {
		SET_FLAG(bgp->af_flags[afi][SAFI_UNICAST], flag);
		if (!previous_state) {
			/* trigger export current vrf */
			vpn_leak_postchange(dir, afi, bgp_default, bgp);
		}
	} else {
		if (previous_state) {
			/* trigger un-export current vrf */
			vpn_leak_prechange(dir, afi, bgp_default, bgp);
		}
		UNSET_FLAG(bgp->af_flags[afi][SAFI_UNICAST], flag);
		if (previous_state && bgp_default &&
		    !CHECK_FLAG(bgp_default->af_flags[afi][SAFI_MPLS_VPN],
				BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL))
			vpn_leak_no_retain(bgp, bgp_default, afi);
	}

	bgp_snmp_init_stats_call(bgp);
}

enum bgp_cfg_result bgp_vpn_import_set(struct bgp *bgp, afi_t afi)
{
	bgp_vpn_imexport_apply(bgp, afi, BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT,
			       BGP_VPN_POLICY_DIR_FROMVPN, true);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_import_unset(struct bgp *bgp, afi_t afi)
{
	bgp_vpn_imexport_apply(bgp, afi, BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT,
			       BGP_VPN_POLICY_DIR_FROMVPN, false);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_export_set(struct bgp *bgp, afi_t afi)
{
	bgp_vpn_imexport_apply(bgp, afi, BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT,
			       BGP_VPN_POLICY_DIR_TOVPN, true);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_export_unset(struct bgp *bgp, afi_t afi)
{
	bgp_vpn_imexport_apply(bgp, afi, BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT,
			       BGP_VPN_POLICY_DIR_TOVPN, false);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_redirect_rt_set_check(const struct bgp *bgp, afi_t afi,
						  struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_redirect_rt_set(struct bgp *bgp, afi_t afi, struct ecommunity *ecom)
{
	if (bgp->vpn_policy[afi].import_redirect_rtlist)
		ecommunity_free(&bgp->vpn_policy[afi].import_redirect_rtlist);
	bgp->vpn_policy[afi].import_redirect_rtlist = ecommunity_dup(ecom);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_redirect_rt_unset_check(const struct bgp *bgp, afi_t afi,
						    struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_redirect_rt_unset(struct bgp *bgp, afi_t afi)
{
	if (bgp->vpn_policy[afi].import_redirect_rtlist)
		ecommunity_free(&bgp->vpn_policy[afi].import_redirect_rtlist);
	bgp->vpn_policy[afi].import_redirect_rtlist = NULL;

	return BGP_CFG_OK;
}

/* The retain flag of the VPN family of afi, and the clear when it changes. */
static void bgp_vpn_retain_rt_all_apply(struct bgp *bgp, afi_t afi, bool yes,
					struct bgp_cfg_out *out)
{
	bool check = CHECK_FLAG(bgp->af_flags[afi][SAFI_MPLS_VPN],
				BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);

	if (check == yes)
		return;

	if (yes)
		SET_FLAG(bgp->af_flags[afi][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
	else
		UNSET_FLAG(bgp->af_flags[afi][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
	/* trigger a flush to re-sync with ADJ-RIB-in */
	bgp_clear_afi_soft_in(bgp, afi, SAFI_MPLS_VPN, out);
}

enum bgp_cfg_result bgp_vpn_retain_rt_all_set(struct bgp *bgp, afi_t afi, struct bgp_cfg_out *out)
{
	bgp_vpn_retain_rt_all_apply(bgp, afi, true, out);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_retain_rt_all_unset(struct bgp *bgp, afi_t afi, struct bgp_cfg_out *out)
{
	bgp_vpn_retain_rt_all_apply(bgp, afi, false, out);
	return BGP_CFG_OK;
}
