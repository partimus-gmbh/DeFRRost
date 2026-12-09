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
#include "bgpd/bgp_vpn_label.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_leak_hold.h"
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

enum bgp_cfg_result bgp_vrf_import_source_rule(bool source_vpn, const char *name,
					       struct bgp_cfg_out *out)
{
	if (source_vpn) {
		bgp_cfg_out_add(out,
				"%% error: Please unconfigure vpn commands of vrf %s before importing it\n",
				name);
		return BGP_CFG_REFUSED;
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
 * The leak transition, see bgp_vpn_cfg.h.
 */

void bgp_vpn_policy_get(const struct bgp *bgp, afi_t afi, struct bgp_vpn_policy_want *want)
{
	const struct vpn_policy *policy = &bgp->vpn_policy[afi];
	int dir;

	memset(want, 0, sizeof(*want));
	want->export_vpn = !!CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
					BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT);
	want->import_vpn = !!CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
					BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
	want->vrf_import = !!CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
					BGP_CONFIG_VRF_TO_VRF_IMPORT);
	want->rd_pretty = policy->tovpn_rd_pretty;
	if (want->rd_pretty)
		want->rd = policy->tovpn_rd;
	want->label_auto = !!CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO);
	want->label = want->label_auto ? MPLS_LABEL_NONE : policy->tovpn_label;
	want->label_per_nexthop = !!CHECK_FLAG(policy->flags,
					       BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP);
	want->nexthop_set = !!CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_NEXTHOP_SET);
	if (want->nexthop_set)
		want->nexthop = policy->tovpn_nexthop;
	for (dir = 0; dir < BGP_VPN_POLICY_DIR_MAX; dir++) {
		want->rt[dir] = policy->rtlist[dir];
		want->rmap_name[dir] = policy->rmap_name[dir];
	}
}

static bool bgp_vpn_str_same(const char *a, const char *b)
{
	if (!a || !b)
		return a == b;
	return strcmp(a, b) == 0;
}

static bool bgp_vpn_rt_same(const struct ecommunity *a, const struct ecommunity *b)
{
	if (!a || !b)
		return a == b;
	return ecommunity_cmp(a, b);
}

/*
 * The configured RD of two sets is the same:
 * both have none, or both have one with the same eight bytes. The spelling
 * is not the RD: 65001:7 and 65001:07 are one RD.
 */
static bool bgp_vpn_rd_same(const struct bgp_vpn_policy_want *a,
			    const struct bgp_vpn_policy_want *b)
{
	if (!a->rd_pretty || !b->rd_pretty)
		return !a->rd_pretty == !b->rd_pretty;
	return memcmp(a->rd.val, b->rd.val, sizeof(a->rd.val)) == 0;
}

/* The spelling of the configured RD, which the configuration prints. */
static void bgp_vpn_rd_spelling_write(struct vpn_policy *policy, const char *rd_pretty)
{
	/* a copy first: rd_pretty may point into the policy */
	char *name = rd_pretty ? XSTRDUP(MTYPE_BGP_NAME, rd_pretty) : NULL;

	XFREE(MTYPE_BGP_NAME, policy->tovpn_rd_pretty);
	policy->tovpn_rd_pretty = name;
}

static bool bgp_vpn_label_same(const struct bgp_vpn_policy_want *a,
			       const struct bgp_vpn_policy_want *b)
{
	if (a->label_auto || b->label_auto)
		return a->label_auto == b->label_auto;
	return a->label == b->label;
}

static bool bgp_vpn_nexthop_same(const struct bgp_vpn_policy_want *a,
				 const struct bgp_vpn_policy_want *b)
{
	if (!a->nexthop_set || !b->nexthop_set)
		return a->nexthop_set == b->nexthop_set;
	return prefix_same(&a->nexthop, &b->nexthop);
}

/* The leak of a direction is switched on: the flag of the direction. */
static bool bgp_vpn_policy_on(const struct bgp_vpn_policy_want *want, enum vpn_policy_direction dir)
{
	if (dir == BGP_VPN_POLICY_DIR_TOVPN)
		return want->export_vpn;
	return want->import_vpn || want->vrf_import;
}

/* The fields of want that differ from cur, written. */
static void bgp_vpn_policy_write(struct bgp *bgp, afi_t afi, const struct bgp_vpn_policy_want *cur,
				 const struct bgp_vpn_policy_want *want, bool note_missing,
				 struct bgp_cfg_out *out)
{
	struct vpn_policy *policy = &bgp->vpn_policy[afi];
	struct ecommunity *ecom;
	char *name;
	int dir;

	if (cur->export_vpn != want->export_vpn) {
		if (want->export_vpn)
			SET_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
				 BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT);
		else
			UNSET_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
				   BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT);
	}
	if (cur->import_vpn != want->import_vpn) {
		if (want->import_vpn)
			SET_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
				 BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
		else
			UNSET_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
				   BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
	}
	if (cur->vrf_import != want->vrf_import) {
		if (want->vrf_import)
			SET_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_IMPORT);
		else
			UNSET_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_IMPORT);
	}

	/* the RD by its bytes, the spelling alone changes no RD */
	if (!bgp_vpn_rd_same(cur, want)) {
		bgp_route_distinguisher_update_call(bgp, afi, true);
		bgp_vpn_rd_spelling_write(policy, want->rd_pretty);
		if (want->rd_pretty) {
			policy->tovpn_rd = want->rd;
			SET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_SET);
			SET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_CLI_SET);
		} else {
			/* no RD keeps no bytes of the old one */
			memset(&policy->tovpn_rd, 0, sizeof(policy->tovpn_rd));
			UNSET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_SET);
			UNSET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_CLI_SET);
		}
		bgp_route_distinguisher_update_call(bgp, afi, false);
	} else if (!bgp_vpn_str_same(cur->rd_pretty, want->rd_pretty)) {
		bgp_vpn_rd_spelling_write(policy, want->rd_pretty);
	}

	for (dir = 0; dir < BGP_VPN_POLICY_DIR_MAX; dir++) {
		if (bgp_vpn_rt_same(cur->rt[dir], want->rt[dir]))
			continue;
		ecom = want->rt[dir] ? ecommunity_dup((struct ecommunity *)want->rt[dir]) : NULL;
		if (policy->rtlist[dir])
			ecommunity_free(&policy->rtlist[dir]);
		policy->rtlist[dir] = ecom;
		if (dir != BGP_VPN_POLICY_DIR_TOVPN)
			continue;
		if (ecom)
			SET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RT_CLI_SET);
		else
			UNSET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RT_CLI_SET);
	}

	if (!bgp_vpn_label_same(cur, want)) {
		/*
		 * the old label goes whole: out of zebra,
		 * back to the pool (the per-next-hop fallback too), its
		 * reservation one user less
		 */
		bgp_vpn_label_release(bgp, afi);
		if (want->label_auto) {
			SET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO);
			/* fetch a label */
			policy->tovpn_label = MPLS_LABEL_NONE;
		} else {
			UNSET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO);
			policy->tovpn_label = want->label;
		}
	}

	if (cur->label_per_nexthop != want->label_per_nexthop) {
		/*
		 * an automatic label is the per-VRF label
		 * of one mode and the fallback of the other: it goes with the
		 * mode, and the export asks for it again where a route it
		 * publishes needs it (bgp_mplsvpn_get_vpn_label()), as a cold
		 * start in the new mode does: a switch to per-next-hop keeps no
		 * per-VRF label installed in zebra with no route on it.
		 */
		if (cur->label_auto && want->label_auto && bgp_vpn_label_same(cur, want))
			bgp_vpn_label_release(bgp, afi);
		if (want->label_per_nexthop)
			SET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP);
		else
			UNSET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP);
	}

	if (!bgp_vpn_nexthop_same(cur, want)) {
		if (want->nexthop_set) {
			policy->tovpn_nexthop = want->nexthop;
			SET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_NEXTHOP_SET);
		} else {
			/* no next hop keeps no address of the old one */
			memset(&policy->tovpn_nexthop, 0, sizeof(policy->tovpn_nexthop));
			UNSET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_NEXTHOP_SET);
		}
	}

	for (dir = 0; dir < BGP_VPN_POLICY_DIR_MAX; dir++) {
		if (bgp_vpn_str_same(cur->rmap_name[dir], want->rmap_name[dir]))
			continue;
		name = want->rmap_name[dir] ? XSTRDUP(MTYPE_ROUTE_MAP_NAME, want->rmap_name[dir])
					    : NULL;
		XFREE(MTYPE_ROUTE_MAP_NAME, policy->rmap_name[dir]);
		policy->rmap_name[dir] = name;
		policy->rmap[dir] = NULL;
		if (!name)
			continue;
		policy->rmap[dir] = route_map_lookup_by_name(name);
		if (!policy->rmap[dir] && note_missing)
			bgp_cfg_out_add(out, "The route-map '%s' does not exist.\n", name);
	}
}

void bgp_vpn_snmp_follow(struct bgp *bgp, bool flags_changed, bool label_changed)
{
	if (flags_changed)
		bgp_snmp_init_stats_call(bgp);
	else if (label_changed)
		bgp_snmp_update_last_changed_call(bgp);
}

/* What changed of afi: the statistics follow now, or at the release of the caller's hold. */
static void bgp_vpn_snmp_note(struct bgp *bgp, afi_t afi, bool flags_changed, bool label_changed)
{
	if (!flags_changed && !label_changed)
		return;
	if (!vpn_leak_hold_note_snmp(bgp, afi, flags_changed, label_changed))
		bgp_vpn_snmp_follow(bgp, flags_changed, label_changed);
}

unsigned int bgp_vpn_policy_apply(struct bgp *bgp, afi_t afi,
				  const struct bgp_vpn_policy_want *want, bool note_missing,
				  struct bgp_cfg_out *out)
{
	struct bgp_vpn_policy_want cur;
	unsigned int dirs = 0, acts;
	bool rt_import_changed, rd_changed;
	bool flags_changed, label_changed;
	/* read before the write frees the old list */
	bool rt_export_changed;
	/* the RD bgp exports with before the write */
	const struct prefix_rd *rd_had = vpn_policy_rd(bgp, afi);
	bool rd_was_set = rd_had != NULL;
	struct prefix_rd rd_was = {};
	int dir;

	if (rd_had)
		rd_was = *rd_had;
	bgp_vpn_policy_get(bgp, afi, &cur);

	/* equality before anything is withdrawn (the RD by its bytes) */
	rd_changed = !bgp_vpn_rd_same(&cur, want);
	flags_changed = cur.export_vpn != want->export_vpn || cur.import_vpn != want->import_vpn;
	label_changed = !bgp_vpn_label_same(&cur, want) ||
			cur.label_per_nexthop != want->label_per_nexthop;
	rt_export_changed = !bgp_vpn_rt_same(cur.rt[BGP_VPN_POLICY_DIR_TOVPN],
					     want->rt[BGP_VPN_POLICY_DIR_TOVPN]);
	if (cur.export_vpn != want->export_vpn || rd_changed ||
	    !bgp_vpn_rt_same(cur.rt[BGP_VPN_POLICY_DIR_TOVPN], want->rt[BGP_VPN_POLICY_DIR_TOVPN]) ||
	    !bgp_vpn_label_same(&cur, want) || cur.label_per_nexthop != want->label_per_nexthop ||
	    !bgp_vpn_nexthop_same(&cur, want) ||
	    !bgp_vpn_str_same(cur.rmap_name[BGP_VPN_POLICY_DIR_TOVPN],
			      want->rmap_name[BGP_VPN_POLICY_DIR_TOVPN]))
		dirs |= 1 << BGP_VPN_POLICY_DIR_TOVPN;
	rt_import_changed = !bgp_vpn_rt_same(cur.rt[BGP_VPN_POLICY_DIR_FROMVPN],
					     want->rt[BGP_VPN_POLICY_DIR_FROMVPN]);
	if (cur.import_vpn != want->import_vpn || cur.vrf_import != want->vrf_import ||
	    rt_import_changed ||
	    !bgp_vpn_str_same(cur.rmap_name[BGP_VPN_POLICY_DIR_FROMVPN],
			      want->rmap_name[BGP_VPN_POLICY_DIR_FROMVPN]))
		dirs |= 1 << BGP_VPN_POLICY_DIR_FROMVPN;
	/*
	 * The import decision reads the RD of the importer too: an accept-own
	 * route is never imported into the VRF whose RD it carries
	 * (vpn_leak_to_vrf_update_onevrf()). That decides the accept-own paths
	 * of the old and the new RD only, which vpn_leak_rd_changed() below
	 * decides again in every importer, this one included: an RD change
	 * alone is no transition of the import.
	 *
	 * The transitions to act on: an import off before and after (a
	 * route-target or a route-map staged where nothing imports) is written
	 * and nothing else, it has nothing to withdraw, install or ask a peer
	 * for (a peer that can neither replay nor refresh would be reset for
	 * it). The export keeps its transitions: a named-only export (`import
	 * vrf` elsewhere) is on without `export vpn`.
	 */
	acts = dirs;
	if (!bgp_vpn_policy_on(&cur, BGP_VPN_POLICY_DIR_FROMVPN) &&
	    !bgp_vpn_policy_on(want, BGP_VPN_POLICY_DIR_FROMVPN))
		UNSET_FLAG(acts, 1 << BGP_VPN_POLICY_DIR_FROMVPN);
	if (!acts) {
		/* another spelling of the same RD is no transition */
		if (dirs)
			bgp_vpn_policy_write(bgp, afi, &cur, want, note_missing, out);
		else if (!bgp_vpn_str_same(cur.rd_pretty, want->rd_pretty))
			bgp_vpn_rd_spelling_write(&bgp->vpn_policy[afi], want->rd_pretty);
		bgp_vpn_snmp_note(bgp, afi, flags_changed, label_changed);
		return dirs;
	}

	vpn_leak_hold_take();

	/* what is published under the policy before goes with it */
	for (dir = 0; dir < BGP_VPN_POLICY_DIR_MAX; dir++)
		if (CHECK_FLAG(acts, 1 << dir))
			vpn_leak_prechange(dir, afi, bgp_get_default(), bgp);

	bgp_vpn_policy_write(bgp, afi, &cur, want, note_missing, out);
	/* TOVPN changed: a manual label not reserved yet is asked for again */
	if (CHECK_FLAG(acts, 1 << BGP_VPN_POLICY_DIR_TOVPN))
		bgp_vpn_label_reserve(bgp, afi);
	/*
	 * What other instances took from this one follows it, not a copy: the import route targets of the
	 * instances that import it by name (the union of their sources'
	 * export route targets), and the source an import from the VPN table
	 * found for an accept-own route by the RD it carries.
	 */
	if (rt_export_changed)
		vrf_import_source_changed(bgp, afi);
	/* the RD bgp exports with, before and after (vpn_policy_rd()) */
	if (rd_changed)
		vpn_leak_rd_changed(afi, rd_was_set ? &rd_was : NULL, vpn_policy_rd(bgp, afi));

	/* a direction switched off has nothing to install */
	for (dir = 0; dir < BGP_VPN_POLICY_DIR_MAX; dir++)
		if (CHECK_FLAG(acts, 1 << dir) &&
		    !(bgp_vpn_policy_on(&cur, dir) && !bgp_vpn_policy_on(want, dir)))
			vpn_leak_postchange(dir, afi, bgp_get_default(), bgp);

	/*
	 * the interest in VPN routes may have shrunk: the
	 * withdrawal of an active import says so (vpn_leak_prechange()), the
	 * prune is the release's
	 */
	vpn_leak_hold_release();
	bgp_vpn_snmp_note(bgp, afi, flags_changed, label_changed);
	return dirs;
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
	struct bgp_vpn_policy_want want;

	/* the same RD again changes nothing, nothing is withdrawn */
	bgp_vpn_policy_get(bgp, afi, &want);
	want.rd_pretty = rd_str;
	want.rd = *prd;
	bgp_vpn_policy_apply(bgp, afi, &want, false, NULL);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_rd_export_unset_check(const struct bgp *bgp, afi_t afi,
						  struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_rd_export_unset(struct bgp *bgp, afi_t afi)
{
	struct bgp_vpn_policy_want want;

	bgp_vpn_policy_get(bgp, afi, &want);
	want.rd_pretty = NULL;
	bgp_vpn_policy_apply(bgp, afi, &want, false, NULL);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_label_export_mode_set_check(const struct bgp *bgp, afi_t afi,
							struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

static void bgp_vpn_label_export_mode_apply(struct bgp *bgp, afi_t afi, bool per_nexthop)
{
	struct bgp_vpn_policy_want want;

	bgp_vpn_policy_get(bgp, afi, &want);
	want.label_per_nexthop = per_nexthop;
	bgp_vpn_policy_apply(bgp, afi, &want, false, NULL);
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

enum bgp_cfg_result bgp_vpn_label_export_set(struct bgp *bgp, afi_t afi, bool label_auto,
					     mpls_label_t label)
{
	struct bgp_vpn_policy_want want;

	/* the mode is compared as well as the number */
	bgp_vpn_policy_get(bgp, afi, &want);
	want.label_auto = label_auto;
	want.label = label_auto ? MPLS_LABEL_NONE : label;
	bgp_vpn_policy_apply(bgp, afi, &want, false, NULL);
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
	struct bgp_vpn_policy_want want;

	bgp_vpn_policy_get(bgp, afi, &want);
	want.label_auto = false;
	want.label = MPLS_LABEL_NONE;
	bgp_vpn_policy_apply(bgp, afi, &want, false, NULL);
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
			route_map_counter_decrement(bgp->srv6_unicast[afi].rmap);
			bgp->srv6_unicast[afi].rmap = NULL;
			XFREE(MTYPE_ROUTE_MAP_NAME, bgp->srv6_unicast[afi].rmap_name);
		}

		bgp->srv6_unicast[afi].rmap_name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, rmap);
		route_map_binding_resolve(&bgp->srv6_unicast[afi].rmap,
					  route_map_lookup_by_name(rmap));

		/* apply route-map change */
		bgp_srv6_unicast_announce(bgp, afi);

		return BGP_CFG_OK;
	}

	if (rmap) {
		bgp->srv6_unicast[afi].rmap_name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, rmap);
		route_map_binding_resolve(&bgp->srv6_unicast[afi].rmap,
					  route_map_lookup_by_name(rmap));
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
		route_map_counter_decrement(bgp->srv6_unicast[afi].rmap);
		bgp->srv6_unicast[afi].rmap = NULL;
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
	struct bgp_vpn_policy_want want;

	bgp_vpn_policy_get(bgp, afi, &want);
	want.nexthop_set = true;
	want.nexthop = *nexthop;
	bgp_vpn_policy_apply(bgp, afi, &want, false, NULL);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_nexthop_export_unset_check(const struct bgp *bgp, afi_t afi,
						       struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_nexthop_export_unset(struct bgp *bgp, afi_t afi)
{
	struct bgp_vpn_policy_want want;

	bgp_vpn_policy_get(bgp, afi, &want);
	want.nexthop_set = false;
	bgp_vpn_policy_apply(bgp, afi, &want, false, NULL);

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
	struct bgp_vpn_policy_want want;

	bgp_vpn_policy_get(bgp, afi, &want);
	want.rt[dir] = ecom;
	bgp_vpn_policy_apply(bgp, afi, &want, false, NULL);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_rt_unset_check(const struct bgp *bgp, afi_t afi,
					   struct bgp_cfg_out *out)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vpn_rt_unset(struct bgp *bgp, afi_t afi, enum vpn_policy_direction dir)
{
	struct bgp_vpn_policy_want want;

	bgp_vpn_policy_get(bgp, afi, &want);
	want.rt[dir] = NULL;
	bgp_vpn_policy_apply(bgp, afi, &want, false, NULL);

	return BGP_CFG_OK;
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
	struct bgp_vpn_policy_want want;

	/* without the route-map the transition completes all the same */
	bgp_vpn_policy_get(bgp, afi, &want);
	want.rmap_name[dir] = name;
	bgp_vpn_policy_apply(bgp, afi, &want, note_missing, out);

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
	struct bgp_vpn_policy_want want;

	bgp_vpn_policy_get(bgp, afi, &want);
	want.rmap_name[dir] = NULL;
	bgp_vpn_policy_apply(bgp, afi, &want, false, NULL);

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
	struct bgp_vpn_policy_want want;

	bgp_vpn_policy_get(bgp, afi, &want);
	want.rmap_name[BGP_VPN_POLICY_DIR_FROMVPN] = name;
	want.vrf_import = true;
	bgp_vpn_policy_apply(bgp, afi, &want, note_missing, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vrf_import_route_map_unset_check(const struct bgp *bgp, afi_t afi,
							 struct bgp_cfg_out *out)
{
	return bgp_vrf_import_cfg_check(bgp, afi, out);
}

enum bgp_cfg_result bgp_vrf_import_route_map_unset(struct bgp *bgp, afi_t afi)
{
	struct bgp_vpn_policy_want want;

	bgp_vpn_policy_get(bgp, afi, &want);
	want.rmap_name[BGP_VPN_POLICY_DIR_FROMVPN] = NULL;
	want.vrf_import = bgp->vpn_policy[afi].import_vrf->count != 0;
	bgp_vpn_policy_apply(bgp, afi, &want, false, NULL);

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

/*
 * The source leaks to or from the VPN table, or
 * has an export label or a label mode staged: the import would write its
 * label to the mark of a VRF-to-VRF source and its VRF-to-VRF export flag,
 * which stops its export to the VPN table (bgp_route.c, the check of the
 * prevent label) and loses its label. An RD and an export route-target the
 * source has configured are kept by the import (RD_CLI_SET, RT_CLI_SET).
 */
static bool bgp_vrf_import_source_vpn(const struct bgp *src, afi_t afi)
{
	const struct vpn_policy *policy = &src->vpn_policy[afi];

	return CHECK_FLAG(src->af_flags[afi][SAFI_UNICAST],
			  BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT | BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT) ||
	       CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO |
						 BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP) ||
	       (policy->tovpn_label != MPLS_LABEL_NONE &&
		policy->tovpn_label != BGP_PREVENT_VRF_2_VRF_LEAK);
}

/* The instance of the VRF name, NULL for none (the one lookup). */
static struct bgp *bgp_vrf_import_source(const char *name)
{
	return vrf_import_instance(name);
}

enum bgp_cfg_result bgp_vrf_import_set_check(const struct bgp *bgp, afi_t afi, const char *name,
					     struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_vrf_import_check(bgp, afi, name, false, out);
	const struct bgp *src;

	if (ret != BGP_CFG_OK)
		return ret;

	/* a source without an instance yet has nothing staged */
	src = bgp_vrf_import_source(name);
	return bgp_vrf_import_source_rule(src && bgp_vrf_import_source_vpn(src, afi), name, out);
}

enum bgp_cfg_result bgp_vrf_import_unset_check(const struct bgp *bgp, afi_t afi, const char *name,
					       struct bgp_cfg_out *out)
{
	return bgp_vrf_import_check(bgp, afi, name, true, out);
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
static void bgp_vpn_imexport_apply(struct bgp *bgp, afi_t afi, enum vpn_policy_direction dir,
				   bool yes)
{
	struct bgp_vpn_policy_want want;

	/* the prune of an import that ends is the release's */
	bgp_vpn_policy_get(bgp, afi, &want);
	if (dir == BGP_VPN_POLICY_DIR_TOVPN)
		want.export_vpn = yes;
	else
		want.import_vpn = yes;
	bgp_vpn_policy_apply(bgp, afi, &want, false, NULL);
}

enum bgp_cfg_result bgp_vpn_import_set(struct bgp *bgp, afi_t afi)
{
	bgp_vpn_imexport_apply(bgp, afi, BGP_VPN_POLICY_DIR_FROMVPN, true);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_import_unset(struct bgp *bgp, afi_t afi)
{
	bgp_vpn_imexport_apply(bgp, afi, BGP_VPN_POLICY_DIR_FROMVPN, false);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_export_set(struct bgp *bgp, afi_t afi)
{
	bgp_vpn_imexport_apply(bgp, afi, BGP_VPN_POLICY_DIR_TOVPN, true);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_export_unset(struct bgp *bgp, afi_t afi)
{
	bgp_vpn_imexport_apply(bgp, afi, BGP_VPN_POLICY_DIR_TOVPN, false);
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
	/*
	 * retain off: the routes no instance imports go
	 * from the VPN table with the final interest of every instance (the
	 * prune, at the release of a leak hold or right after
	 * the caller), also those a peer without route refresh does not send
	 * again
	 */
	if (!yes) {
		vpn_leak_interest_shrinks(afi);
		/*
		 * and no peer is asked: the prune removes
		 * locally what receipt would refuse now, a replay brings back
		 * nothing that is wanted (a peer that can neither replay nor
		 * refresh would be reset for it)
		 */
		return;
	}
	/* trigger a flush to re-sync with ADJ-RIB-in: what was refused comes again */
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
