// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The scalar settings of the address families of an instance of the BGP
 * model (frr-bgp): maximum-paths, dampening, distance, the global
 * unreachable prefix announcement (UPA) and prefer-global-next-hop, of the
 * base instance and of the views.
 *
 * A leaf is applied in the families and kinds of instance where the table
 * bgp_model_af_built (bgpd/bgp_model_af_rules.c) has its row; elsewhere
 * the shared rules refuse it before anything is applied. Each owner below
 * compares the tree with what bgpd holds and calls the setters of the
 * configuration API (bgpd/bgp_af_cfg.h) only where the two differ.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frrdistance.h"
#include "log.h"
#include "northbound.h"
#include "printfrr.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_route.h"

/* The shared rules resolve an unset threshold as bgpd does (bgp_model.h). */
_Static_assert(BGP_MODEL_DAMP_REUSE == DEFAULT_REUSE, "unset reuse-threshold");
_Static_assert(BGP_MODEL_DAMP_SUPPRESS == DEFAULT_SUPPRESS, "unset suppress-threshold");

/* The families of an instance whose scalars bgpd applies. */
static const struct {
	enum bgp_model_af af;
	afi_t afi;
	safi_t safi;
} families[] = {
	{ BGP_MODEL_AF_IPV4_UNICAST, AFI_IP, SAFI_UNICAST },
	{ BGP_MODEL_AF_IPV4_MULTICAST, AFI_IP, SAFI_MULTICAST },
	{ BGP_MODEL_AF_IPV4_LABELED_UNICAST, AFI_IP, SAFI_LABELED_UNICAST },
	{ BGP_MODEL_AF_IPV6_UNICAST, AFI_IP6, SAFI_UNICAST },
	{ BGP_MODEL_AF_IPV6_MULTICAST, AFI_IP6, SAFI_MULTICAST },
	{ BGP_MODEL_AF_IPV6_LABELED_UNICAST, AFI_IP6, SAFI_LABELED_UNICAST },
};

/* One family of one instance as the owners see it. */
struct af_at {
	struct bgp *bgp;
	/* the family container of the tree, NULL where the tree has none */
	const struct lyd_node *node;
	/*
	 * the same container in the tree bgpd ran with before this apply
	 * (running_config, replaced after the apply), NULL where it had none:
	 * at the start of bgpd and in an instance made by this commit
	 */
	const struct lyd_node *was;
	enum bgp_model_af af;
	unsigned int kind;
	afi_t afi;
	safi_t safi;
};

/* Whether bgpd builds the leaf path in the family of at (bgp_model_af_built). */
static bool built(const struct af_at *at, const char *path)
{
	const struct bgp_model_af_row *row;

	for (row = bgp_model_af_built; row->path; row++)
		if (bgp_model_af_row_has(row, path, at->af, at->kind))
			return true;
	return false;
}

static bool onoff(const struct af_at *at, const char *path, bool dflt)
{
	if (!bgp_model_written(at->node, path))
		return dflt;
	return yang_dnode_get_bool(at->node, "%s", path);
}

static uint32_t number(const struct af_at *at, const char *path, uint32_t dflt)
{
	return bgp_model_leaf_number(at->node, path, dflt);
}

/*
 * maximum-paths: unset is the -e of bgpd (multipath_num), a larger value
 * is used as -e (the tree is valid under another -e). The
 * log line comes where the tree's value or the -e it is clamped to is new:
 * where the tree bgpd ran with before held another value or none (-e
 * changes only with a start of bgpd, which runs with no tree before), not
 * at every commit that leaves the value alone.
 */
static uint16_t maximum_paths_want(const struct af_at *at, const char *path)
{
	uint32_t want = number(at, path, multipath_num);
	char xpath[XPATH_MAXLEN];

	if (want <= multipath_num)
		return want;
	if (bgp_model_written(at->was, path) && bgp_model_leaf_number(at->was, path, 0) == want)
		return multipath_num;
	yang_dnode_get_path(at->node, xpath, sizeof(xpath));
	zlog_warn("BGP model: %s/%s %u is above the paths bgpd was started with (-e %u): %u is used",
		  xpath, path, want, multipath_num, multipath_num);
	return multipath_num;
}

/*
 * The effective pair, ebgp and (ibgp, equal-cluster-length), written by
 * bgp_maximum_paths_set() (never the iBGP unset, which clears
 * equal-cluster-length). Answers whether it changed: the caller
 * recalculates the best paths once for all families.
 */
static bool maximum_paths_apply(const struct af_at *at)
{
	struct bgp_maxpaths_cfg *has = &at->bgp->maxpaths[at->afi][at->safi];
	uint16_t ebgp, ibgp;
	bool same_clusterlen, changed = false;

	if (!built(at, "maximum-paths/ebgp"))
		return false;
	ebgp = maximum_paths_want(at, "maximum-paths/ebgp");
	ibgp = maximum_paths_want(at, "maximum-paths/ibgp");
	same_clusterlen = onoff(at, "maximum-paths/ibgp-equal-cluster-length", false);
	if (has->maxpaths_ebgp != ebgp) {
		bgp_maximum_paths_set(at->bgp, at->afi, at->safi, BGP_PEER_EBGP, ebgp, false);
		changed = true;
	}
	if (has->maxpaths_ibgp != ibgp || has->same_clusterlen != same_clusterlen) {
		bgp_maximum_paths_set(at->bgp, at->afi, at->safi, BGP_PEER_IBGP, ibgp,
				      same_clusterlen);
		changed = true;
	}
	return changed;
}

/*
 * Dampening: the effective 4-tuple, in seconds where bgpd holds seconds
 * (unset: 15 minutes, 750, 2000, four times the half-life). enabled false
 * disables it; a changed tuple replaces the one in place
 * (bgp_damp_enable() disables and enables again, as the classic command).
 */
static void dampening_apply(const struct af_at *at)
{
	struct bgp_damp_config *has = &at->bgp->damp[at->afi][at->safi];
	bool on = onoff(at, "dampening/enabled", false);
	bool has_on = CHECK_FLAG(at->bgp->af_flags[at->afi][at->safi], BGP_CONFIG_DAMPENING);
	time_t half, max;
	unsigned int reuse, suppress;

	if (!built(at, "dampening/enabled"))
		return;
	if (!on) {
		if (has_on)
			bgp_af_dampening_unset(at->bgp, at->afi, at->safi);
		return;
	}
	half = (time_t)number(at, "dampening/half-life", DEFAULT_HALF_LIFE) * 60;
	reuse = number(at, "dampening/reuse-threshold", DEFAULT_REUSE);
	suppress = number(at, "dampening/suppress-threshold", DEFAULT_SUPPRESS);
	max = bgp_model_written(at->node, "dampening/max-suppress-time")
		      ? (time_t)number(at, "dampening/max-suppress-time", 0) * 60
		      : 4 * half;
	if (has_on && has->half_life == half && has->reuse_limit == reuse &&
	    has->suppress_value == suppress && has->max_suppress_time == max)
		return;
	/* the shared rules refused suppress below reuse (bgp_af_dampening_set_rule()) */
	bgp_af_dampening_set(at->bgp, at->afi, at->safi, half, reuse, suppress, max);
}

/*
 * Distance: the defaults of all three (20, 200, 200) are held as unset
 * (0, 0, 0), as after the classic `no distance bgp`; bgpd reads 0 as the
 * default (bgp_distance_apply()).
 */
static void distance_apply(const struct af_at *at)
{
	uint8_t ebgp, ibgp, local;
	bool dflt;

	if (!built(at, "distance/external"))
		return;
	ebgp = number(at, "distance/external", ZEBRA_EBGP_DISTANCE_DEFAULT);
	ibgp = number(at, "distance/internal", ZEBRA_IBGP_DISTANCE_DEFAULT);
	local = number(at, "distance/local", ZEBRA_IBGP_DISTANCE_DEFAULT);
	dflt = ebgp == ZEBRA_EBGP_DISTANCE_DEFAULT && ibgp == ZEBRA_IBGP_DISTANCE_DEFAULT &&
	       local == ZEBRA_IBGP_DISTANCE_DEFAULT;
	if (dflt)
		ebgp = ibgp = local = 0;
	if (at->bgp->distance_ebgp[at->afi][at->safi] == ebgp &&
	    at->bgp->distance_ibgp[at->afi][at->safi] == ibgp &&
	    at->bgp->distance_local[at->afi][at->safi] == local)
		return;
	if (dflt)
		bgp_af_distance_unset(at->bgp, at->afi, at->safi);
	else
		bgp_af_distance_set(at->bgp, at->afi, at->safi, ebgp, ibgp, local);
}

/* prefer-global-next-hop: false where unset (the YANG default, and bgpd's in every profile). */
static void prefer_global_apply(const struct af_at *at)
{
	bool want;

	if (!built(at, "prefer-global-next-hop"))
		return;
	want = onoff(at, "prefer-global-next-hop", false);
	if (at->bgp->nexthop_prefer_global[at->afi][at->safi] == want)
		return;
	if (want)
		bgp_af_nexthop_prefer_global_set(at->bgp, at->afi, at->safi);
	else
		bgp_af_nexthop_prefer_global_unset(at->bgp, at->afi, at->safi);
}

/*
 * The global UPA: one owner of originate-for-all-prefixes, drop and
 * maximum-routes (unset: 0, no limit). Off: the routes are taken back
 * first, with the values they were made with. Then drop and
 * maximum-routes are written, and one re-origination makes a UPA that
 * stays on follow them at once: the drop setter re-originates itself, a
 * changed maximum alone re-originates here (the classic max-routes setter
 * waits for the next origination). On: the origination last, with the
 * values in place.
 */
static void upa_apply(const struct af_at *at)
{
	const char *on_path = "unreachable-prefix-announcement/originate-for-all-prefixes";
	struct bgp *bgp = at->bgp;
	afi_t afi = at->afi;
	safi_t safi = at->safi;
	bool on, drop, has_on, max_changed;
	uint32_t max;

	if (!built(at, on_path))
		return;
	on = onoff(at, on_path, false);
	drop = onoff(at, "unreachable-prefix-announcement/drop", false);
	max = number(at, "unreachable-prefix-announcement/maximum-routes", 0);
	has_on = bgp->upa_enabled[afi][safi];
	max_changed = bgp->upa_max_routes[afi][safi] != max;

	if (has_on && !on)
		bgp_af_upa_originate_all_unset(bgp, afi, safi);
	if (max_changed) {
		if (max)
			bgp_af_upa_max_routes_set(bgp, afi, safi, max);
		else
			bgp_af_upa_max_routes_unset(bgp, afi, safi);
	}
	if (bgp->upa_drop[afi][safi] != drop) {
		if (drop)
			bgp_af_upa_drop_set(bgp, afi, safi);
		else
			bgp_af_upa_drop_unset(bgp, afi, safi);
	} else if (has_on && on && max_changed) {
		bgp_upa_withdraw_global(bgp, afi, safi);
		bgp_upa_originate_global(bgp, afi, safi);
	}
	if (!has_on && on)
		bgp_af_upa_originate_all_set(bgp, afi, safi);
}

void bgp_model_af_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	const struct lyd_node *afs = yang_dnode_get(inst, "address-family");
	struct af_at at = { .bgp = bgp, .kind = bgp_model_af_kind(inst) };
	char xpath[XPATH_MAXLEN];
	bool recalculate = false;
	size_t i;

	for (i = 0; i < array_size(families); i++) {
		at.af = families[i].af;
		at.afi = families[i].afi;
		at.safi = families[i].safi;
		at.node = afs ? yang_dnode_get(afs, bgp_model_af_name(at.af)) : NULL;
		at.was = NULL;
		if (at.node && running_config->dnode) {
			yang_dnode_get_path(at.node, xpath, sizeof(xpath));
			at.was = yang_dnode_get(running_config->dnode, xpath);
		}
		if (maximum_paths_apply(&at))
			recalculate = true;
		dampening_apply(&at);
		distance_apply(&at);
		prefer_global_apply(&at);
		upa_apply(&at);
	}
	if (recalculate)
		bgp_recalculate_all_bestpaths(bgp);
}
