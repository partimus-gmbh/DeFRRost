// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the VPN area, see bgp_vpn_cfg.h. The bodies are the
 * ones of the classic CLI handlers: same texts, same order of side
 * effects, the same result when the value is already set.
 */

#include <zebra.h>

#include "memory.h"
#include "routemap.h"

#include "bgpd/bgp_vpn_cfg.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_srv6.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_zebra.h"

enum bgp_cfg_result bgp_vpn_leak_cfg_check(const struct bgp *bgp, afi_t afi, char *msg,
					   size_t msg_len)
{
	if (CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_IMPORT) ||
	    CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_EXPORT)) {
		bgp_cfg_msg(msg, msg_len,
			    "%% error: Please unconfigure import vrf commands before using vpn commands\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vrf_import_cfg_check(const struct bgp *bgp, afi_t afi, char *msg,
					     size_t msg_len)
{
	if (CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT) ||
	    CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT)) {
		bgp_cfg_msg(msg, msg_len,
			    "%% error: Please unconfigure vpn to vrf commands before using import vrf commands\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_rd_export_set_check(const struct bgp *bgp, afi_t afi, char *msg,
						size_t msg_len)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, msg, msg_len);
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

enum bgp_cfg_result bgp_vpn_rd_export_unset_check(const struct bgp *bgp, afi_t afi, char *msg,
						  size_t msg_len)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, msg, msg_len);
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
							char *msg, size_t msg_len)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, msg, msg_len);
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
							  bool per_nexthop, char *msg,
							  size_t msg_len)
{
	enum bgp_cfg_result ret = bgp_vpn_leak_cfg_check(bgp, afi, msg, msg_len);
	bool old_per_nexthop = !!CHECK_FLAG(bgp->vpn_policy[afi].flags,
					    BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP);

	if (ret != BGP_CFG_OK)
		return ret;

	if (old_per_nexthop != per_nexthop)
		return BGP_CFG_NO_MATCH;

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_label_export_mode_unset(struct bgp *bgp, afi_t afi)
{
	bgp_vpn_label_export_mode_apply(bgp, afi, false);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_label_export_set_check(const struct bgp *bgp, afi_t afi, char *msg,
						   size_t msg_len)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, msg, msg_len);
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
						     char *msg, size_t msg_len)
{
	enum bgp_cfg_result ret = bgp_vpn_leak_cfg_check(bgp, afi, msg, msg_len);

	if (ret != BGP_CFG_OK)
		return ret;

	/* The command names another label than the configured one: no text. */
	if (label_auto && !CHECK_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO))
		return BGP_CFG_REFUSED;
	if (!label_auto && label && label != bgp->vpn_policy[afi].tovpn_label)
		return BGP_CFG_REFUSED;

	return BGP_CFG_OK;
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

/* The mode a SID is configured in differs from the one asked for. */
static enum bgp_cfg_result bgp_sid_alloc_mode_check(const struct bgp_sid_alloc *sid,
						    bool has_index, bool has_explicit,
						    bool has_auto, char *msg, size_t msg_len)
{
	/*
	 * mode change between sid_idx and sid_auto isn't supported.
	 * user must negate sid vpn export when they want to change the mode
	 */
	if (sid->mode != BGP_SID_ALLOC_INDEX && has_index) {
		bgp_cfg_msg(msg, msg_len, "it's already configured as idx-mode.\n");
		return BGP_CFG_REFUSED;
	}
	if (sid->mode != BGP_SID_ALLOC_EXPLICIT && has_explicit) {
		bgp_cfg_msg(msg, msg_len, "it's already configured as explicit-mode.\n");
		return BGP_CFG_REFUSED;
	}
	if (sid->mode != BGP_SID_ALLOC_AUTO && has_auto) {
		bgp_cfg_msg(msg, msg_len, "it's already configured as auto-mode.\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

/* A SID is configured in the mode asked for, whatever its value. */
static bool bgp_vpn_sid_export_is_set(const struct bgp *bgp, afi_t afi,
				      const struct bgp_sid_alloc *sid)
{
	return (sid->mode == BGP_SID_ALLOC_INDEX && bgp->vpn_policy[afi].tovpn_sid_index != 0) ||
	       (sid->mode == BGP_SID_ALLOC_AUTO &&
		CHECK_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_AUTO)) ||
	       (sid->mode == BGP_SID_ALLOC_EXPLICIT &&
		CHECK_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_EXPLICIT));
}

enum bgp_cfg_result bgp_vpn_sid_export_set_check(const struct bgp *bgp, afi_t afi,
						 const struct bgp_sid_alloc *sid, char *msg,
						 size_t msg_len)
{
	enum bgp_cfg_result ret = bgp_vpn_leak_cfg_check(bgp, afi, msg, msg_len);

	if (ret != BGP_CFG_OK)
		return ret;

	if (is_srv6_vpn_vrf_enabled(bgp)) {
		bgp_cfg_msg(msg, msg_len,
			    "sid vpn per-vrf sid and per-af sid are mutually exclusive\n"
			    "Failed: per-vrf sid is configured. Remove per-vrf sid before configuring per-af sid\n");
		return BGP_CFG_REFUSED;
	}

	if (is_srv6_unicast_enabled(bgp, afi)) {
		bgp_cfg_msg(msg, msg_len,
			    "sid export is configured on unicast\n"
			    "Remove it before configuring sid vpn");
		return BGP_CFG_REFUSED;
	}

	/* skip when it's already configured */
	if (bgp_vpn_sid_export_is_set(bgp, afi, sid))
		return BGP_CFG_OK;

	return bgp_sid_alloc_mode_check(sid, bgp->vpn_policy[afi].tovpn_sid_index != 0,
					CHECK_FLAG(bgp->vpn_policy[afi].flags,
						   BGP_VPN_POLICY_TOVPN_SID_EXPLICIT),
					CHECK_FLAG(bgp->vpn_policy[afi].flags,
						   BGP_VPN_POLICY_TOVPN_SID_AUTO),
					msg, msg_len);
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

enum bgp_cfg_result bgp_vpn_sid_export_unset_check(const struct bgp *bgp, afi_t afi, char *msg,
						   size_t msg_len)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, msg, msg_len);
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

/* The SID of the other kinds that excludes a per-VRF SID. */
static enum bgp_cfg_result bgp_vpn_sid_per_vrf_exclusion_check(const struct bgp *bgp, char *msg,
							       size_t msg_len)
{
	if (is_srv6_vpn_afi_enabled(bgp, AFI_IP) || is_srv6_vpn_afi_enabled(bgp, AFI_IP6)) {
		bgp_cfg_msg(msg, msg_len,
			    "per-vrf sid and per-af sid are mutually exclusive\n"
			    "Failed: per-af sid is configured. Remove per-af sid before configuring per-vrf sid\n");
		return BGP_CFG_REFUSED;
	}

	if (is_srv6_unicast_enabled(bgp, AFI_IP) || is_srv6_unicast_enabled(bgp, AFI_IP6)) {
		bgp_cfg_msg(msg, msg_len,
			    "sid export is configured on unicast\n"
			    "Remove it before configuring sid vpn");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

static bool bgp_vpn_sid_per_vrf_export_is_set(const struct bgp *bgp,
					      const struct bgp_sid_alloc *sid)
{
	return (sid->mode == BGP_SID_ALLOC_INDEX && bgp->tovpn_sid_index != 0) ||
	       (sid->mode == BGP_SID_ALLOC_AUTO &&
		CHECK_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_AUTO)) ||
	       (sid->mode == BGP_SID_ALLOC_EXPLICIT &&
		CHECK_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT));
}

enum bgp_cfg_result bgp_vpn_sid_per_vrf_export_set_check(const struct bgp *bgp,
							 const struct bgp_sid_alloc *sid,
							 char *msg, size_t msg_len)
{
	enum bgp_cfg_result ret = bgp_vpn_sid_per_vrf_exclusion_check(bgp, msg, msg_len);

	if (ret != BGP_CFG_OK)
		return ret;

	/* skip when it's already configured */
	if (bgp_vpn_sid_per_vrf_export_is_set(bgp, sid))
		return BGP_CFG_OK;

	return bgp_sid_alloc_mode_check(sid, bgp->tovpn_sid_index != 0,
					CHECK_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT),
					CHECK_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_AUTO), msg,
					msg_len);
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

enum bgp_cfg_result bgp_vpn_sid_per_vrf_export_unset(struct bgp *bgp, char *msg, size_t msg_len)
{
	enum bgp_cfg_result ret;

	/* when per-VRF SID is not set, do nothing */
	if (!is_srv6_vpn_vrf_enabled(bgp))
		return BGP_CFG_OK;

	bgp->tovpn_sid_index = 0;
	UNSET_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_AUTO);
	UNSET_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT);

	/* As the classic handler: the exclusions are looked at after the change. */
	ret = bgp_vpn_sid_per_vrf_exclusion_check(bgp, msg, msg_len);
	if (ret != BGP_CFG_OK)
		return ret;

	bgp_vpn_sid_per_vrf_export_apply(bgp, NULL);
	return BGP_CFG_OK;
}

/* What excludes a unicast SID, for the set and the unset alike. */
static enum bgp_cfg_result bgp_srv6_unicast_sid_exclusion_check(const struct bgp *bgp, afi_t afi,
								char *msg, size_t msg_len)
{
	if (bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT) {
		bgp_cfg_msg(msg, msg_len,
			    "SRv6 unicast is only supported on the default BGP instance\n");
		return BGP_CFG_REFUSED;
	}

	if (is_srv6_vpn_afi_enabled(bgp, afi)) {
		bgp_cfg_msg(msg, msg_len,
			    "sid vpn per afi is configured.\n"
			    "Remove it first before configuring encapsulation SRv6 over default vrf");
		return BGP_CFG_REFUSED;
	}

	if (is_srv6_vpn_vrf_enabled(bgp)) {
		bgp_cfg_msg(msg, msg_len,
			    "sid vpn per-vrf is configured.\n"
			    "Remove it first before configuring encapsulation SRv6 over default vrf.\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

static bool bgp_srv6_unicast_sid_export_is_set(const struct bgp *bgp, afi_t afi,
					       const struct bgp_sid_alloc *sid)
{
	return (sid->mode == BGP_SID_ALLOC_AUTO &&
		CHECK_FLAG(bgp->srv6_unicast[afi].flags, SRV6_POLICY_FLAG_SID_AUTO)) ||
	       (sid->mode == BGP_SID_ALLOC_INDEX && bgp->srv6_unicast[afi].sid_index != 0) ||
	       (sid->mode == BGP_SID_ALLOC_EXPLICIT && bgp->srv6_unicast[afi].sid_explicit);
}

enum bgp_cfg_result bgp_srv6_unicast_sid_export_set_check(const struct bgp *bgp, afi_t afi,
							  const struct bgp_sid_alloc *sid,
							  bool dt46, char *msg, size_t msg_len)
{
	enum bgp_cfg_result ret = bgp_srv6_unicast_sid_exclusion_check(bgp, afi, msg, msg_len);
	afi_t other_afi = (afi == AFI_IP) ? AFI_IP6 : AFI_IP;

	if (ret != BGP_CFG_OK)
		return ret;

	/* configured */
	if (bgp_srv6_unicast_sid_export_is_set(bgp, afi, sid)) {
		if (dt46 !=
		    !!CHECK_FLAG(bgp->srv6_unicast[afi].flags, SRV6_POLICY_FLAG_BEHAVIOR_DT46)) {
			bgp_cfg_msg(msg, msg_len,
				    "%% SID export is already configured. Unconfigure it first to reconfigure with a different behavior.\n");
			return BGP_CFG_REFUSED;
		}
		return BGP_CFG_OK;
	}

	ret = bgp_sid_alloc_mode_check(sid, bgp->srv6_unicast[afi].sid_index != 0,
				       bgp->srv6_unicast[afi].sid_explicit != NULL,
				       CHECK_FLAG(bgp->srv6_unicast[afi].flags,
						  SRV6_POLICY_FLAG_SID_AUTO),
				       msg, msg_len);
	if (ret != BGP_CFG_OK)
		return ret;

	if (dt46 && is_srv6_unicast_dt46_enabled(bgp, other_afi)) {
		bool other_auto = CHECK_FLAG(bgp->srv6_unicast[other_afi].flags,
					     SRV6_POLICY_FLAG_SID_AUTO);
		uint32_t other_index = bgp->srv6_unicast[other_afi].sid_index;
		bool other_explicit = !!bgp->srv6_unicast[other_afi].sid_explicit;

		if ((sid->mode == BGP_SID_ALLOC_AUTO) != other_auto ||
		    (sid->mode == BGP_SID_ALLOC_INDEX) != (other_index != 0) ||
		    (sid->mode == BGP_SID_ALLOC_EXPLICIT) != other_explicit) {
			bgp_cfg_msg(msg, msg_len,
				    "%% DT46 sid export mode mismatch with %s unicast. Both address families must use the same mode (auto/index/explicit).\n",
				    afi2str(other_afi));
			return BGP_CFG_REFUSED;
		}

		if (sid->mode == BGP_SID_ALLOC_INDEX && sid->index != other_index) {
			bgp_cfg_msg(msg, msg_len,
				    "%% DT46 sid index mismatch with %s unicast (configured as %u). Both address families must use the same index.\n",
				    afi2str(other_afi), other_index);
			return BGP_CFG_REFUSED;
		}

		if (sid->mode == BGP_SID_ALLOC_EXPLICIT &&
		    bgp->srv6_unicast[other_afi].sid_explicit &&
		    !IPV6_ADDR_SAME(&sid->addr, bgp->srv6_unicast[other_afi].sid_explicit)) {
			bgp_cfg_msg(msg, msg_len,
				    "%% DT46 explicit SID value mismatch with %s unicast. Both address families must use the same SID value.\n",
				    afi2str(other_afi));
			return BGP_CFG_REFUSED;
		}
	}

	return BGP_CFG_OK;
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
							    char *msg, size_t msg_len)
{
	return bgp_srv6_unicast_sid_exclusion_check(bgp, afi, msg, msg_len);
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

enum bgp_cfg_result bgp_vpn_nexthop_export_set_check(const struct bgp *bgp, afi_t afi, char *msg,
						     size_t msg_len)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, msg, msg_len);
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

enum bgp_cfg_result bgp_vpn_nexthop_export_unset_check(const struct bgp *bgp, afi_t afi, char *msg,
						       size_t msg_len)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, msg, msg_len);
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
