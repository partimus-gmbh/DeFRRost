// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "prefix.h"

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

/* The instance whose RPKI validator answers for path: the one its peer belongs to. */
static struct bgp *bgp_path_rpki_bgp(const struct bgp_path_info *path)
{
	return path->peer->bgp;
}

/* The unicast sources of the exports whose map reads the answer. */
static void bgp_revalidate_vpn_exports(struct bgp *bgp, afi_t afi, const struct prefix *p)
{
	struct bgp_path_info *pi;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct listnode *node;
	struct bgp *from;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, from)) {
		if (CHECK_FLAG(from->flags, BGP_FLAG_DELETE_IN_PROGRESS) ||
		    !bgp_vpn_policy_reads(&from->vpn_policy[afi], BGP_VPN_POLICY_DIR_TOVPN,
					  BGP_VPN_MAP_RPKI) ||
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

static bool bgp_revalidate_vpn_imports_read(afi_t afi)
{
	struct listnode *node;
	struct bgp *to;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, to))
		if (vpn_leak_import_reads(to, afi, BGP_VPN_MAP_RPKI))
			return true;
	return false;
}

/*
 * The paths of the VPN table for the imports whose map reads the answer. An
 * import can lead through an aggregate back into the VPN table: the next
 * path is read after the import of one.
 */
static void bgp_revalidate_vpn_imports(struct bgp *bgp, afi_t afi, const struct prefix *p)
{
	struct bgp *bgp_vpn = bgp_get_default();
	struct bgp_path_info *pi;
	struct bgp_table *table;
	struct bgp_rd_iter it;
	struct bgp_dest *dest;

	if (!bgp_vpn || !bgp_revalidate_vpn_imports_read(afi))
		return;
	for (table = bgp_rd_first(&it, bgp_vpn->rib[afi][SAFI_MPLS_VPN]); table;
	     table = bgp_rd_next(&it))
		for (dest = bgp_table_subtree_first(table, p); dest;
		     dest = bgp_table_subtree_next(dest, p))
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
				if (vpn_leak_policy_peer(pi)->bgp == bgp)
					vpn_leak_path_ask_readers(pi, BGP_VPN_MAP_RPKI);
}

void bgp_revalidate_vpn_policies(struct bgp *bgp, afi_t afi, const struct prefix *p)
{
	bgp_revalidate_vpn_exports(bgp, afi, p);
	bgp_revalidate_vpn_imports(bgp, afi, p);
}
