// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "prefix.h"
#include "routemap.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_revalidate.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

DEFINE_MTYPE(BGPD, BGP_REVALIDATE, "BGP prefix revalidation");

/*
 * The prefixes of an instance and family that wait for their event: every
 * prefix given is in the list until the event runs its callback, so a
 * prefix given while the event is scheduled waits with the others.
 */
struct bgp_revalidate {
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;
	bgp_revalidate_fn fn;
	struct list *prefixes;
	struct event *t;
};

static void bgp_revalidate_prefix_free(void *p)
{
	XFREE(MTYPE_BGP_REVALIDATE, p);
}

static void bgp_revalidate_free(struct bgp_revalidate **rv)
{
	event_cancel(&(*rv)->t);
	list_delete(&(*rv)->prefixes);
	XFREE(MTYPE_BGP_REVALIDATE, *rv);
}

static void bgp_revalidate_run(struct event *event)
{
	struct bgp_revalidate *rv = EVENT_ARG(event);
	struct listnode *node;
	struct prefix *p;

	/* a prefix given by a callback waits for an event of its own */
	rv->bgp->revalidate[rv->afi][rv->safi] = NULL;
	for (ALL_LIST_ELEMENTS_RO(rv->prefixes, node, p))
		rv->fn(rv->bgp, rv->afi, rv->safi, p);
	bgp_revalidate_free(&rv);
}

void bgp_revalidate_prefix(struct bgp *bgp, afi_t afi, safi_t safi, const struct prefix *p,
			   bgp_revalidate_fn fn)
{
	struct bgp_revalidate **rv = &bgp->revalidate[afi][safi];
	struct prefix *copy;

	if (!*rv) {
		*rv = XCALLOC(MTYPE_BGP_REVALIDATE, sizeof(**rv));
		(*rv)->bgp = bgp;
		(*rv)->afi = afi;
		(*rv)->safi = safi;
		(*rv)->fn = fn;
		(*rv)->prefixes = list_new();
		(*rv)->prefixes->del = bgp_revalidate_prefix_free;
		event_add_event(bm->master, bgp_revalidate_run, *rv, 0, &(*rv)->t);
	}
	assert((*rv)->fn == fn);
	copy = XCALLOC(MTYPE_BGP_REVALIDATE, sizeof(*copy));
	prefix_copy(copy, p);
	listnode_add((*rv)->prefixes, copy);
}

void bgp_revalidate_end(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi)
		if (bgp->revalidate[afi][safi])
			bgp_revalidate_free(&bgp->revalidate[afi][safi]);
}

struct bgp *bgp_path_rpki_bgp(const struct bgp_path_info *path)
{
	return path->peer->bgp;
}

/*
 * Whether the VPN export of afi of bgp reads an RPKI answer: the matches of
 * the rpki module, or a call of another map, which may.
 */
static bool bgp_vpn_export_reads_rpki(const struct bgp *bgp, afi_t afi)
{
	const struct route_map *map = bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_TOVPN];
	const struct route_map_index *index;
	const struct route_map_rule *rule;

	for (index = map ? map->head : NULL; index; index = index->next) {
		if (index->nextrm)
			return true;
		for (rule = index->match_list.head; rule; rule = rule->next)
			if (strmatch(rule->cmd->str, "rpki") || strmatch(rule->cmd->str, "aspa"))
				return true;
	}
	return false;
}

void bgp_revalidate_vpn_exports(struct bgp *bgp, afi_t afi, const struct prefix *p)
{
	struct prefix all = { .family = afi2family(afi) };
	struct bgp_path_info *pi;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct listnode *node;
	struct bgp *from;

	if (!p)
		p = &all;
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, from)) {
		if (CHECK_FLAG(from->flags, BGP_FLAG_DELETE_IN_PROGRESS) ||
		    !bgp_vpn_export_reads_rpki(from, afi) ||
		    !vpn_leak_to_vpn_active(from, afi, NULL, false))
			continue;
		table = from->rib[afi][SAFI_UNICAST];
		for (dest = bgp_table_subtree_first(table, p); dest;
		     dest = bgp_table_subtree_next(dest, p))
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
				if (bgp_path_rpki_bgp(pi) == bgp)
					vpn_leak_from_vrf_update(bgp_get_default(), from, pi);
	}
}
