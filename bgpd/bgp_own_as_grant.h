// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What an entry of allow-own-as-policy allows the routes that it accepts, as an
 * object with holders: the entry, and each received path whose last receipt it
 * allowed. An object never changes. An entry whose list has other ASes now makes
 * another one, and the paths keep theirs until the neighbor sends them again or
 * its routes are replayed.
 *
 * A path keeps the number of it, which takes no room where a pointer would.
 */

#ifndef _FRR_BGP_OWN_AS_GRANT_H
#define _FRR_BGP_OWN_AS_GRANT_H

#include "typesafe.h"

#include "bgpd/bgp_own_as_answer.h"

#ifdef __cplusplus
extern "C" {
#endif

PREDECL_HASH(own_as_grants);

/* Who allowed it, for a reader */
struct bgp_own_as_giver {
	const char *policy;
	/* NULL: the default action of the policy */
	const char *entry;
	/* the list of the ASes, NULL: for every AS */
	const char *list;
};

struct bgp_own_as_grant {
	struct own_as_grants_item item;
	/* never 0 */
	uint32_t number;
	uint32_t holders;
	struct own_as_grant grant;
	/* the set of grant, held */
	struct policy_number_set *ases;
	/* texts of its own: a name that is gone from the configuration is still here */
	struct bgp_own_as_giver by;
};

/*
 * A new one, held for the caller. ases: what the list of by has now, NULL for a
 * list without any, and not read where by names no list.
 */
extern struct bgp_own_as_grant *bgp_own_as_grant_new(const struct own_as_allowance *allowance,
						     const struct bgp_own_as_giver *by,
						     struct policy_number_set *ases);
/* One holder more and one less, NULL is none. */
extern struct bgp_own_as_grant *bgp_own_as_grant_hold(struct bgp_own_as_grant *grant);
extern void bgp_own_as_grant_release(struct bgp_own_as_grant *grant);

/* The one that has the number, NULL for 0. It is there as long as somebody holds it. */
extern struct bgp_own_as_grant *bgp_own_as_grant_find(uint32_t number);
/* The object of an answer that a policy gave (own_as_answer.grant). */
extern struct bgp_own_as_grant *bgp_own_as_grant_of(const struct own_as_grant *grant);

/* How many somebody holds. */
extern size_t bgp_own_as_grants_count(void);
/* bgpd ends, behind the paths and the policies. */
extern void bgp_own_as_grants_end(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_OWN_AS_GRANT_H */
