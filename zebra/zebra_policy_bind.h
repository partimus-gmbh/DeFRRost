// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies that zebra's configuration names: the install filter and the
 * next hop filter of a protocol of a VRF, and the policies of a kernel table
 * import. Who binds them, what each says about a route, and what goes through
 * them again when a commit changes one of them.
 *
 * A binding names a list of policies, which are asked in order. Everywhere here
 * the list is one text, the names with a space between them, as in a
 * struct policy_chain. NULL is no binding. A name has no space.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_POLICY_BIND_H
#define _ZEBRA_POLICY_BIND_H

#include "nexthop.h"
#include "prefix.h"

#include "zebra/rib.h"
#include "zebra/zebra_vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * zebra starts, before it loads its modules: it applies the policies of
 * /policy, with its vote and its release step.
 */
extern void zebra_policy_bind_init(void);

/*
 * The binding becomes the one of the text, with what follows from it: the
 * routes of the protocol, or the tracked next hops of the family, are looked at
 * again. The same names in the same order change nothing.
 *
 * type is the protocol. The binding of all protocols, which is asked for one
 * without a binding of its own, is ZEBRA_ROUTE_ALL of the install filter and
 * ZEBRA_ROUTE_MAX of the next hop filter.
 */
extern void zebra_policy_install_bind(struct zebra_vrf *zvrf, afi_t afi, int type,
				      const char *policies);
extern void zebra_policy_next_hop_bind(struct zebra_vrf *zvrf, afi_t afi, int type,
				       const char *policies);
/* The caller takes the routes of the table through it, zebra_import_table(). */
extern void zebra_policy_import_bind(afi_t afi, safi_t safi, uint32_t table, const char *policies);
/* The text of the policies of a table import. */
extern const char *zebra_policy_import_names(afi_t afi, safi_t safi, uint32_t table);

/*
 * What the policies say about one next hop of a route, true for an accept.
 * Without a binding every route is accepted. None writes into the next hop or
 * the route.
 */

/*
 * May the next hop be used by a route of this VRF? src is the source address
 * that a policy gives it, all zero for none, and as it was after a reject.
 */
extern bool zebra_policy_install_ask(const struct zebra_vrf *zvrf, afi_t afi,
				     const struct route_entry *re, const struct prefix *p,
				     const struct nexthop *nexthop, union g_addr *src);
/*
 * May the next hop resolve what the protocol client_type tracks? A binding with
 * a policy that is not there counts as none: a commit that takes away a filter
 * and its policy evaluates the next hops while other bindings still name it.
 */
extern bool zebra_policy_next_hop_ask(const struct zebra_vrf *zvrf, afi_t afi, int client_type,
				      const struct route_entry *re, const struct prefix *p,
				      const struct nexthop *nexthop);
/* Does the import of the table take the route? */
extern bool zebra_policy_import_ask(afi_t afi, safi_t safi, uint32_t table,
				    const struct route_entry *re, const struct prefix *p,
				    const struct nexthop *nexthop);

/*
 * The release step of zebra (policy_hold_step_set()). The policies are the new
 * ones from now on. What hangs on them is evaluated when the delay is over:
 * once for all changes that come until then, each of which starts the delay
 * again.
 */
extern void zebra_policy_bind_step(void);
/* The delay in seconds. With 0 an evaluation that waits runs behind the commit. */
extern void zebra_policy_bind_delay_set(uint32_t seconds);
extern uint32_t zebra_policy_bind_delay(void);
/* In that evaluation: a policy of the table import changed. */
extern bool zebra_policy_import_waits(afi_t afi, safi_t safi, uint32_t table);

/* The VRF goes, its bindings end and nothing follows from it. */
extern void zebra_policy_bind_vrf_delete(struct zebra_vrf *zvrf);
/* zebra ends: no table import is left, and nothing waits. */
extern void zebra_policy_bind_finish(void);

/* The show commands of the filters (zebra_policy_vty.c). */
extern void zebra_policy_vty_init(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_POLICY_BIND_H */
