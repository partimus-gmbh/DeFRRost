// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A binding: the policies or the list that a place of the configuration names.
 * It holds the one chain of these policies (lib/policy_chain.h), or the one
 * object of the list (lib/policy_object.h), which are the same ones while a
 * policy or the list comes, changes, goes and comes again. So nobody binds
 * again when that happens.
 *
 * Each has a function that binds it to a name, NULL for none, and that alone
 * writes it: name is the one in the object, or the text of the chain, both are
 * NULL while nothing is configured. Whoever ends a binding binds it to NULL. A
 * binding is not copied by assignment, the copy is bound to the name.
 *
 * Whoever applies a list asks for the one that is there, which is NULL also
 * while nothing defines the name. Whoever asks policies takes the chain: NULL is
 * a place without a policy, and what it does then is its own. A policy of the
 * chain that nothing defines rejects.
 */

#ifndef _FRR_BGP_POLICY_BIND_H
#define _FRR_BGP_POLICY_BIND_H

#include "filter.h"
#include "policy_chain.h"
#include "policy_config.h"
#include "policy_prefix_set.h"

#include "bgpd/bgp_filter.h"

struct bgp_rmap {
	/* the names in order, with a space between them */
	const char *name;
	struct policy_chain *chain;
};

/* names as in bgp_rmap.name, NULL or an empty text for none. */
extern void bgp_rmap_bind(struct bgp_rmap *bind, const char *names);

static inline const struct policy_chain *bgp_rmap_chain(const struct bgp_rmap *bind)
{
	return bind->chain;
}

/*
 * The policy that a show names, for as long as the variable of the type below is
 * there. NULL for no name. A name that nothing defines rejects.
 */
extern struct policy_chain *bgp_policy_shown(const char *name);

static inline void bgp_policy_shown_end(struct policy_chain **shown)
{
	policy_chain_release(*shown);
}
#define BGP_POLICY_SHOWN __attribute__((__cleanup__(bgp_policy_shown_end))) struct policy_chain *

/* For a show: something defines every policy that is named. False without a name. */
extern bool bgp_rmap_defined(const struct bgp_rmap *bind);

/*
 * The binding of an update group: it holds the chain that the neighbor it was
 * made of is bound to, and is no use of its policies. to holds nothing before.
 */
static inline void bgp_rmap_copy(struct bgp_rmap *to, const struct bgp_rmap *from)
{
	*to = *from;
	policy_chain_hold_copy(to->chain);
}

static inline void bgp_rmap_copy_end(struct bgp_rmap *bind)
{
	policy_chain_release_copy(bind->chain);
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

/* A prefix list, which has the prefixes of both families. */
struct bgp_plist {
	const char *name;
	struct policy_object *held;
};

static inline void bgp_plist_bind(struct bgp_plist *bind, const char *name)
{
	struct policy_object *old = bind->held;

	/* name can be the one in old */
	bind->held = name && *name ? policy_object_hold_name(POLICY_PREFIXES, 0,
							     POLICY_SPACE_CONFIG, name)
				   : NULL;
	bind->name = bind->held ? bind->held->name : NULL;
	policy_object_release(old);
}

static inline const struct policy_object *bgp_plist_object(const struct bgp_plist *bind)
{
	return bind->held;
}

/* The prefixes, NULL for none, also while nothing defines the list. */
static inline struct policy_prefix_set *bgp_plist_set(const struct bgp_plist *bind)
{
	return bind->held ? policy_config_of(bind->held)->prefixes.set : NULL;
}

/* Something defines the list, which can be one without prefixes. */
static inline bool bgp_plist_defined(const struct bgp_plist *bind)
{
	return bind->held && bind->held->present;
}

/* The prefix is in the list. */
static inline bool bgp_plist_permits(const struct bgp_plist *bind, const struct prefix *p)
{
	struct policy_prefix_set *set = bgp_plist_set(bind);

	return set && policy_prefix_set_match(set, p, false);
}

/* An AS path list. */
struct bgp_aslist {
	const char *name;
	struct as_list *held;
};

static inline void bgp_aslist_bind(struct bgp_aslist *bind, const char *name)
{
	struct as_list *old = bind->held;

	/* name can be the one in old */
	bind->held = name && *name ? bgp_policy_as_path_list_hold(name) : NULL;
	bind->name = bind->held ? bind->held->name : NULL;
	as_list_release(old);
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
