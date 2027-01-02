// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one pass that gives a received EVPN route its copies, see
 * bgp_evpn_import_pass.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "linklist.h"
#include "memory.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_handover.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_import_plan.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_vpn_table.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_path_walk.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

DEFINE_MTYPE_STATIC(BGPD, EVPN_IMPORT_PLACES, "BGP EVPN import places");

/* Most routes have no more places than this: their passes allocate nothing. */
#define PLACES_FEW 8

struct import_pass {
	/* its instance and prefix, the prefix as it was at the start */
	struct bgp *bgp;
	struct prefix_evpn evp;
	struct bgp_path_info *route;
	struct evpn_import_scope scope;

	size_t n_want, room_want;
	struct evpn_import_want *want;
	struct evpn_import_want few_want[PLACES_FEW];
	size_t n_have;
	struct evpn_import_have *have;
	struct evpn_import_have few_have[PLACES_FEW];
};

const struct evpn_import_scope evpn_import_everywhere = { .kind = EVPN_IMPORT_ALL };
const struct evpn_import_scope evpn_import_members = { .kind = EVPN_IMPORT_MEMBERS };

static bool scope_has_bd(const struct evpn_import_scope *scope, const struct evpn_bd *bd)
{
	switch (scope->kind) {
	case EVPN_IMPORT_ALL:
		return true;
	case EVPN_IMPORT_TENANTS:
	case EVPN_IMPORT_TENANTS_MARKED:
	case EVPN_IMPORT_VPN_TABLE:
	case EVPN_IMPORT_MEMBERS:
		return false;
	case EVPN_IMPORT_OF_WALK:
		return bd->import.state == EVPN_IMPORT_WALKED;
	case EVPN_IMPORT_ONE:
		return scope->target == bd;
	}
	assert(!"unknown scope");
}

/* Of a tenant, a segment or a record. */
static bool scope_has(const struct evpn_import_scope *scope, enum evpn_import_part part,
		      const void *target)
{
	switch (scope->kind) {
	case EVPN_IMPORT_ALL:
		return true;
	case EVPN_IMPORT_TENANTS:
		return part == EVPN_IMPORT_TENANT;
	case EVPN_IMPORT_TENANTS_MARKED:
		return part == EVPN_IMPORT_TENANT &&
		       ((const struct bgp *)target)->evpn_info->import_marked;
	case EVPN_IMPORT_OF_WALK:
		return part == EVPN_IMPORT_TENANT &&
		       ((const struct bgp *)target)->evpn_info->tenant_import.state ==
			       EVPN_IMPORT_WALKED;
	case EVPN_IMPORT_VPN_TABLE:
		return false;
	case EVPN_IMPORT_ONE:
		return scope->target == target;
	case EVPN_IMPORT_MEMBERS:
		return part == EVPN_IMPORT_MEMBER;
	}
	assert(!"unknown scope");
}

static struct evpn_import_want *want_add(struct import_pass *pass, const void *target,
					 enum evpn_import_part part)
{
	struct evpn_import_want *want;

	if (pass->n_want == pass->room_want) {
		pass->room_want *= 2;
		if (pass->want == pass->few_want) {
			pass->want = XCALLOC(MTYPE_EVPN_IMPORT_PLACES,
					     pass->room_want * sizeof(*pass->want));
			memcpy(pass->want, pass->few_want, sizeof(pass->few_want));
		} else {
			pass->want = XREALLOC(MTYPE_EVPN_IMPORT_PLACES, pass->want,
					      pass->room_want * sizeof(*pass->want));
		}
	}
	want = &pass->want[pass->n_want++];
	memset(want, 0, sizeof(*want));
	want->place.target = target;
	want->place.part = part;
	return want;
}

static void want_in_bd(struct import_pass *pass, struct evpn_bd *bd)
{
	const uint8_t type = pass->evp.prefix.route_type;
	struct prefix_evpn key;

	if (!evpn_bd_is_live(bd) || !scope_has_bd(&pass->scope, bd))
		return;
	if (type == BGP_EVPN_MAC_IP_ROUTE)
		want_add(pass, bd, EVPN_IMPORT_MAC_TABLE);
	if (type == BGP_EVPN_MAC_IP_ROUTE && is_evpn_prefix_ipaddr_none(&pass->evp))
		return;
	if (type == BGP_EVPN_AD_ROUTE)
		want_add(pass, bd, EVPN_IMPORT_IP_TABLE)->place.vtep =
			evpn_type1_prefix_vni_ip_copy(&key, &pass->evp, pass->route->attr)
				->prefix.ead_addr.ip;
	else
		want_add(pass, bd, EVPN_IMPORT_IP_TABLE);
}

static void want_in_tenant(struct import_pass *pass, struct bgp *tenant)
{
	struct ethaddr rmac;

	if (scope_has(&pass->scope, EVPN_IMPORT_TENANT, tenant) &&
	    evpn_vrf_takes(tenant, &pass->evp, pass->route, &rmac))
		want_add(pass, tenant, EVPN_IMPORT_TENANT)->rmac = rmac;
}

/* The bridge domains and tenants that one of the route targets of the route names. */
static void want_by_route_targets(struct import_pass *pass, bool in_bds, bool in_tenants)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(pass->route->attr);
	struct list *evis[EVPN_RT_WAYS], *vrfs[EVPN_RT_WAYS];
	struct listnode *node;
	struct evpn_evi *evi;
	struct bgp *tenant;

	/* the tenants hold their route targets in the instance they are of */
	in_tenants = in_tenants && pass->bgp->evpn_attachment;
	for (uint32_t i = 0; i < ecom->size; i++) {
		if (in_bds) {
			evpn_evis_of_rt(pass->bgp, ecom, i, evis);
			for (size_t way = 0; way < array_size(evis); way++)
				for (ALL_LIST_ELEMENTS_RO(evis[way], node, evi))
					want_in_bd(pass, evi->bd);
		}
		if (in_tenants) {
			evpn_vrfs_of_rt(pass->bgp, ecom, i, vrfs);
			for (size_t way = 0; way < array_size(vrfs); way++)
				for (ALL_LIST_ELEMENTS_RO(vrfs[way], node, tenant))
					want_in_tenant(pass, tenant);
		}
	}
}

static void want_in_record(void *arg, struct bgp_evpn_handover *record,
			   const struct ipaddr *next_hop)
{
	struct import_pass *pass = arg;

	want_add(pass, record, EVPN_IMPORT_MEMBER)->place.vtep = *next_hop;
}

/* The places that want the route now. */
static void want_collect(struct import_pass *pass)
{
	const uint8_t type = pass->evp.prefix.route_type;
	struct bgp_path_info *route = pass->route;
	bool in_tenants = type == BGP_EVPN_MAC_IP_ROUTE || type == BGP_EVPN_IP_PREFIX_ROUTE;
	const bool in_bds = type != BGP_EVPN_IP_PREFIX_ROUTE &&
			    pass->scope.kind != EVPN_IMPORT_TENANTS &&
			    pass->scope.kind != EVPN_IMPORT_TENANTS_MARKED;
	struct bgp_evpn_es *es;

	if (CHECK_FLAG(route->flags, BGP_PATH_REMOVED) ||
	    !evpn_attr_has_route_target(route->attr) ||
	    bgp_evpn_route_matches_macvrf_soo(route, &pass->evp))
		return;

	/* whether a node says that it is open does not stand on the way to it */
	if (scope_has(&pass->scope, EVPN_IMPORT_MEMBER, NULL))
		bgp_evpn_handover_wants(pass->bgp, &pass->evp, route, want_in_record, pass);

	if (!CHECK_FLAG(route->flags, BGP_PATH_VALID) || pass->scope.kind == EVPN_IMPORT_MEMBERS)
		return;

	if (type == BGP_EVPN_ES_ROUTE) {
		es = bgp_evpn_es_find(pass->bgp, &pass->evp.prefix.es_addr.esi);
		if (es && bgp_evpn_is_es_local(es) &&
		    scope_has(&pass->scope, EVPN_IMPORT_SEGMENT, es))
			want_add(pass, es, EVPN_IMPORT_SEGMENT);
		return;
	}

	/* a tenant takes hosts and prefixes, not a MAC alone, nor what the VPN table has */
	in_tenants = in_tenants &&
		     (is_evpn_prefix_ipaddr_v4(&pass->evp) ||
		      is_evpn_prefix_ipaddr_v6(&pass->evp)) &&
		     !bgp_evpn_type5_route_is_vpn(&pass->evp, route);
	if (in_bds || in_tenants)
		want_by_route_targets(pass, in_bds, in_tenants);
}

/* The copy at link into have. false: it is in no place of a target. */
static bool have_take(const struct import_pass *pass, const struct bgp_copy_link *link,
		      struct evpn_import_have *have)
{
	const struct bgp_table *table = bgp_dest_table(link->copy->net);
	const struct prefix_evpn *key =
		(const struct prefix_evpn *)bgp_dest_get_prefix(link->copy->net);
	struct evpn_import_place *place = &have->place;

	memset(have, 0, sizeof(*have));
	have->copy = link->copy;
	have->live = !CHECK_FLAG(link->copy->flags, BGP_PATH_REMOVED);
	if (link->kind == BGP_COPY_ES_IMPORT) {
		place->part = EVPN_IMPORT_SEGMENT;
		place->target = bgp_evpn_es_find(bgp_dest_bgp(link->copy->net),
						 &key->prefix.es_addr.esi);
	} else if (link->kind != BGP_COPY_EVPN_IMPORT) {
		return false;
	} else if (table->afi != AFI_L2VPN) {
		place->part = EVPN_IMPORT_TENANT;
		place->target = table->bgp;
	} else {
		if (!table->evpn_bd)
			return false;
		place->target = table->evpn_bd;
		place->part = table == table->evpn_bd->mac_table ? EVPN_IMPORT_MAC_TABLE
								 : EVPN_IMPORT_IP_TABLE;
		if (key->prefix.route_type == BGP_EVPN_AD_ROUTE)
			place->vtep = key->prefix.ead_addr.ip;
		have->in_scope = scope_has_bd(&pass->scope, table->evpn_bd);
		return true;
	}
	have->in_scope = place->target && scope_has(&pass->scope, place->part, place->target);
	return place->target != NULL;
}

/* The copies the record of the route names, and what it says to the records of a segment. */
static void have_collect(struct import_pass *pass)
{
	struct bgp_copy_source *record = pass->route->copies;
	const struct bgp_evpn_handover_word *word = NULL;
	struct bgp_copy_link *link;
	size_t count;

	pass->have = pass->few_have;
	count = record ? bgp_copy_links_count(&record->links) : 0;
	while ((word = bgp_evpn_handover_of_path(pass->route, word)))
		count++;
	if (count > PLACES_FEW)
		pass->have = XCALLOC(MTYPE_EVPN_IMPORT_PLACES, count * sizeof(*pass->have));
	if (record)
		frr_each (bgp_copy_links, &record->links, link)
			if (have_take(pass, link, &pass->have[pass->n_have]))
				pass->n_have++;
	while ((word = bgp_evpn_handover_of_path(pass->route, word)))
		pass->have[pass->n_have++] = (struct evpn_import_have){
			.place = { .target = bgp_evpn_handover_word_record(word),
				   .part = EVPN_IMPORT_MEMBER,
				   .vtep = *bgp_evpn_handover_word_next_hop(word) },
			.live = true,
			.in_scope = scope_has(&pass->scope, EVPN_IMPORT_MEMBER, NULL),
		};
}

static void copy_end(const struct evpn_import_have *have)
{
	struct bgp_path_info *copy = have->copy;
	void *target = (void *)have->place.target;

	switch (have->place.part) {
	case EVPN_IMPORT_IP_TABLE:
	case EVPN_IMPORT_MAC_TABLE:
		evpn_bd_copy_end(target, have->place.part, copy);
		return;
	case EVPN_IMPORT_TENANT:
		evpn_vrf_copy_end(target, copy);
		return;
	case EVPN_IMPORT_SEGMENT:
		bgp_evpn_es_copy_end(target, copy);
		return;
	case EVPN_IMPORT_MEMBER:
		/* no copy, see copies_end() */
		return;
	}
}

/*
 * The first n copies end. An end runs a selection, which can reap the copy, and
 * the reap gives back the lock that the copy had on its destination. So each
 * copy and its destination are held from before the first end until its own is
 * over, and one that another end took along is left out. What the route says to
 * a record is no copy, and is found by its place.
 */
static void copies_end(const struct import_pass *pass, size_t n)
{
	const struct evpn_import_have *have = pass->have;
	struct bgp_path_info *copy;
	struct bgp_dest *dest;

	for (size_t i = 0; i < n; i++) {
		if (have[i].place.part == EVPN_IMPORT_MEMBER)
			continue;
		copy = have[i].copy;
		bgp_path_info_lock(copy);
		bgp_dest_lock_node(copy->net);
	}
	for (size_t i = 0; i < n; i++) {
		if (have[i].place.part == EVPN_IMPORT_MEMBER) {
			bgp_evpn_handover_end((void *)have[i].place.target, pass->route,
					      &have[i].place.vtep);
			continue;
		}
		copy = have[i].copy;
		dest = copy->net;
		if (!CHECK_FLAG(copy->flags, BGP_PATH_REMOVED))
			copy_end(&have[i]);
		bgp_path_info_unlock(copy);
		bgp_dest_unlock_node(dest);
	}
}

static void place_step(struct import_pass *pass, const struct evpn_import_want *want)
{
	void *target = (void *)want->place.target;

	switch (want->place.part) {
	case EVPN_IMPORT_IP_TABLE:
	case EVPN_IMPORT_MAC_TABLE:
		evpn_bd_copy_write(target, want->place.part, &pass->evp, pass->route);
		return;
	case EVPN_IMPORT_TENANT:
		evpn_vrf_copy_write(target, &pass->evp, pass->route, &want->rmac);
		return;
	case EVPN_IMPORT_SEGMENT:
		bgp_evpn_es_copy_write(target, &pass->evp, pass->route);
		return;
	case EVPN_IMPORT_MEMBER:
		bgp_evpn_handover_write(target, pass->route, &want->place.vtep);
		return;
	}
}

/* No step of a pass imports: what follows from a copy asks no EVPN route again. */
#ifdef DEV_BUILD
static bool pass_runs;
static unsigned int pass_found_pending;

static void pass_begins(void)
{
	assert(!pass_runs);
	pass_runs = true;
	pass_found_pending = bgp_path_dest_selections_pending();
}

static void pass_ends(enum evpn_import_op op)
{
	/*
	 * A route can end while another destination waits for its selection. A pass
	 * leaves none of its own, and can select one that waited.
	 */
	assert(bgp_path_dest_selections_pending() <= pass_found_pending);
	if (op == EVPN_IMPORT_UPDATE)
		bgp_path_dest_selections_check();
	pass_runs = false;
}
#else
static void pass_begins(void)
{
}

static void pass_ends(enum evpn_import_op op)
{
}
#endif

void bgp_evpn_import_pass(struct bgp_path_info *route, enum evpn_import_op op,
			  struct evpn_import_scope scope)
{
	struct evpn_import_plan plan;
	struct import_pass pass;

	if (route->type != ZEBRA_ROUTE_BGP || route->sub_type != BGP_ROUTE_NORMAL)
		return;
	if (scope.kind == EVPN_IMPORT_VPN_TABLE) {
		evpn_vpn_copy_settle(route, op);
		return;
	}
	/* the record alone says that there is nothing to do */
	if (op == EVPN_IMPORT_END && scope.kind != EVPN_IMPORT_ALL && !route->copies &&
	    !bgp_evpn_handover_of_path(route, NULL))
		return;

	pass_begins();
	pass.bgp = bgp_dest_table(route->net)->bgp;
	pass.evp = *(const struct prefix_evpn *)bgp_dest_get_prefix(route->net);
	pass.route = route;
	pass.scope = scope;
	pass.n_want = pass.n_have = 0;
	pass.room_want = PLACES_FEW;
	pass.want = pass.few_want;

	/* the pass runs behind each change of a route, whose segment is not a question of imports */
	if (op == EVPN_IMPORT_UPDATE && pass.evp.prefix.route_type == BGP_EVPN_MAC_IP_ROUTE &&
	    (scope.kind == EVPN_IMPORT_ALL || scope.kind == EVPN_IMPORT_MEMBERS))
		bgp_evpn_path_es_look(route);
	if (op == EVPN_IMPORT_UPDATE)
		want_collect(&pass);
	have_collect(&pass);
	plan = evpn_import_plan(pass.want, pass.n_want, pass.have, pass.n_have);
	copies_end(&pass, plan.ends);
	for (size_t i = 0; i < plan.steps; i++)
		place_step(&pass, &pass.want[i]);
	/* the copy of an IP prefix route in the VPN table is no target's */
	if (scope.kind == EVPN_IMPORT_ALL && pass.evp.prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE)
		evpn_vpn_copy_settle(route, op);
	pass_ends(op);

	if (pass.want != pass.few_want)
		XFREE(MTYPE_EVPN_IMPORT_PLACES, pass.want);
	if (pass.have != pass.few_have)
		XFREE(MTYPE_EVPN_IMPORT_PLACES, pass.have);
}

void bgp_evpn_import_walk(struct bgp *bgp, enum evpn_import_op op, struct evpn_import_scope scope,
			  const struct evpn_import_routes *routes)
{
	struct bgp_table *rib = bgp->rib[AFI_L2VPN][SAFI_EVPN];
	struct bgp_path_info *route;
	struct bgp_path_walk walk;
	struct bgp_table *table;
	struct bgp_rd_iter rds;
	struct bgp_dest *dest;

	for (table = rib ? bgp_rd_first(&rds, rib) : NULL; table; table = bgp_rd_next(&rds))
		for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
			const struct prefix_evpn *evp =
				(const struct prefix_evpn *)bgp_dest_get_prefix(dest);

			if (!CHECK_FLAG(routes->types, EVPN_IMPORT_TYPE(evp->prefix.route_type)))
				continue;
			/* the pass can mark the destination, whose selection moves its paths */
			bgp_path_walk_start(&walk, dest);
			while ((route = bgp_path_walk_next(&walk)))
				if (!routes->concerns || routes->concerns(route, routes->event))
					bgp_evpn_import_pass(route, op, scope);
		}
}
