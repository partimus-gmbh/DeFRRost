// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A binding: the chain of route-maps or the list that a place of the
 * configuration names. It holds the one chain of these maps
 * (lib/policy_chain.h), or the one object of the list (lib/policy_object.h),
 * which are the same ones while a map or the list comes, changes, goes and
 * comes again. So nobody binds again when that happens.
 *
 * Each has a function that binds it to a name, NULL for none, and that alone
 * writes it: name is the one in the object, or the text of the chain, both are
 * NULL while nothing is configured. Whoever ends a binding binds it to NULL. A
 * binding is not copied by assignment, the copy is bound to the name.
 *
 * Whoever applies it asks for the map or the list that is there, which is NULL
 * also while nothing defines the name.
 */

#ifndef _FRR_BGP_POLICY_BIND_H
#define _FRR_BGP_POLICY_BIND_H

#include "filter.h"
#include "plist.h"
#include "policy_chain.h"
#include "routemap.h"

#include "bgpd/bgp_filter.h"

/* A chain of one route-map: every place names at most one. */
struct bgp_rmap {
	const char *name;
	struct policy_chain *chain;
};

static inline void bgp_rmap_bind(struct bgp_rmap *bind, const char *name)
{
	route_map_chain_bind(&bind->chain, &name, name && *name ? 1 : 0);
	bind->name = bind->chain ? bind->chain->text : NULL;
}

static inline struct route_map *bgp_rmap_map(const struct bgp_rmap *bind)
{
	return route_map_live(route_map_chain_only(bind->chain));
}

/*
 * The binding of an update group: it holds the chain that the neighbor it was
 * made of is bound to, and is no user of its maps (route_map_chain_bind()
 * counts those, show route-map gives their number). to holds nothing before.
 */
static inline void bgp_rmap_copy(struct bgp_rmap *to, const struct bgp_rmap *from)
{
	*to = *from;
	policy_chain_hold(to->chain);
}

static inline void bgp_rmap_copy_end(struct bgp_rmap *bind)
{
	policy_chain_release(bind->chain);
	*bind = (struct bgp_rmap){};
}

/* An access-list: of a distribute-list, of a distance, of a BMP target. */
struct bgp_dlist {
	const char *name;
	struct access_list *held;
};

static inline void bgp_dlist_bind(struct bgp_dlist *bind, afi_t afi, const char *name)
{
	access_list_bind(&bind->held, afi, name);
	bind->name = bind->held ? bind->held->name : NULL;
}

static inline struct access_list *bgp_dlist_list(const struct bgp_dlist *bind)
{
	return access_list_live(bind->held);
}

/* What the binding holds, for the release step (bgp_policy_release.c). NULL without a name. */
static inline const struct policy_object *bgp_dlist_object(const struct bgp_dlist *bind)
{
	return bind->held ? &bind->held->obj : NULL;
}

struct bgp_plist {
	const char *name;
	struct prefix_list *held;
};

static inline void bgp_plist_bind(struct bgp_plist *bind, afi_t afi, const char *name)
{
	prefix_list_bind(&bind->held, afi, name);
	bind->name = bind->held ? prefix_list_name(bind->held) : NULL;
}

static inline struct prefix_list *bgp_plist_list(const struct bgp_plist *bind)
{
	return prefix_list_live(bind->held);
}

static inline const struct policy_object *bgp_plist_object(const struct bgp_plist *bind)
{
	return bind->held ? prefix_list_object(bind->held) : NULL;
}

/* The AS path list of a filter-list. */
struct bgp_aslist {
	const char *name;
	struct as_list *held;
};

static inline void bgp_aslist_bind(struct bgp_aslist *bind, const char *name)
{
	as_list_bind(&bind->held, name);
	bind->name = bind->held ? bind->held->name : NULL;
}

static inline struct as_list *bgp_aslist_list(const struct bgp_aslist *bind)
{
	return as_list_live(bind->held);
}

static inline const struct policy_object *bgp_aslist_object(const struct bgp_aslist *bind)
{
	return bind->held ? &bind->held->obj : NULL;
}

#endif /* _FRR_BGP_POLICY_BIND_H */
