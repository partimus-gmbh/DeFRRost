// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the VPN area, see bgp_vpn_cfg.h. The texts and the
 * bodies of the setters are the ones of the classic CLI handlers: same
 * order of side effects, the same result when the value is already set.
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

/* The setters of the import from VRFs and of the retain flag of the VPN families. */

/* The instance of the VRF name, NULL for none (the one lookup). */
static struct bgp *bgp_vrf_import_source(const char *name)
{
	return vrf_import_instance(name);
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

static void bgp_vrf_import_evpn_name_free(void *data)
{
	char *name = data;

	XFREE(MTYPE_TMP, name);
}

bool bgp_vrf_import_evpn_direct_set(struct bgp *bgp, afi_t afi, const char *name, bool direct)
{
	struct vpn_policy *policy = &bgp->vpn_policy[afi];
	struct listnode *node = NULL;
	char *vname;

	if (policy->import_vrf_evpn_direct)
		for (ALL_LIST_ELEMENTS_RO(policy->import_vrf_evpn_direct, node, vname))
			if (!strcmp(vname, name))
				break;
	if (!!node == direct)
		return false;
	if (direct) {
		if (!policy->import_vrf_evpn_direct) {
			policy->import_vrf_evpn_direct = list_new();
			policy->import_vrf_evpn_direct->del = bgp_vrf_import_evpn_name_free;
		}
		listnode_add(policy->import_vrf_evpn_direct, XSTRDUP(MTYPE_TMP, name));
	} else {
		bgp_vrf_import_evpn_name_free(listgetdata(node));
		list_delete_node(policy->import_vrf_evpn_direct, node);
	}
	vrf_import_forwarding_changed(bgp, afi);
	return true;
}

bool bgp_vpn_import_evpn_direct_set(struct bgp *bgp, afi_t afi, bool direct)
{
	struct vpn_policy *policy = &bgp->vpn_policy[afi];

	if (policy->import_vpn_evpn_direct == direct)
		return false;
	policy->import_vpn_evpn_direct = direct;
	vrf_import_forwarding_changed(bgp, afi);
	return true;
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
