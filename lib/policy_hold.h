// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policy hold of a configuration transaction.
 *
 * While a transaction applies (nb_candidate_commit_apply()), the engines
 * of route-maps, access-lists and prefix-lists take every change at once,
 * but the daemon's hooks of these objects do not run: a hook would see a
 * list half-edited (a prefix-list entry is taken out and put back in its
 * own finish) or a map without the entries the next callback adds. The
 * library records instead what changed, by object kind, type and name,
 * from the hooks it holds back and from the transaction's changes (an edit
 * of a goto value calls no hook). When the transaction is applied, after
 * the hook nb_transaction_applied (or inside it: policy_hold_dispatch()),
 * every hook runs once per changed name,
 * lists before maps: a map is changed when a list it names changed, or a
 * map it calls.
 *
 * A list or a map deleted under the hold is kept, out of the lookup by
 * name, until its delete hook got it (a hook may read the object's name);
 * a map also waits for the delayed update a daemon marked it for
 * (route_map_mark_updated()), whichever ends last.
 *
 * The hold is taken by nested begins and released by the last end. A
 * transaction that is aborted never takes it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_HOLD_H
#define _FRR_POLICY_HOLD_H

#include <stdbool.h>

#include "policy_object.h"

#ifdef __cplusplus
extern "C" {
#endif

struct nb_config_cbs;
struct lyd_node;

/* Take the hold (nested). */
extern void policy_hold_begin(void);

/*
 * End one begin. The last end records the policy objects changes names
 * (NULL: none), then calls the hooks of everything recorded and frees
 * the kept objects. old_tree is the configuration before the transaction
 * (NULL: empty): a map that was not in it and is now gets the add hook,
 * one that is in neither tree the event hook.
 */
extern void policy_hold_end(const struct nb_config_cbs *changes, const struct lyd_node *old_tree);

/*
 * Release the hold inside the transaction, from the daemon's own point
 * where the transaction is applied (the hook nb_transaction_applied): the
 * hooks run there, as the last end would run them, so that what they do
 * is part of the daemon's own commit. The last end then calls only what
 * was recorded after the dispatch. Once per transaction, under the hold.
 */
extern void policy_hold_dispatch(const struct nb_config_cbs *changes,
				 const struct lyd_node *old_tree);

/*
 * The daemon has one step for all policies that a commit changed, with the
 * maps that name or call them, in place of the hooks of the engines: it walks
 * its bindings and asks policy_release_touched() (policy_release.h). The set
 * stays open until the hold ends, so also for what follows a dispatch. NULL:
 * no step, for the end of the daemon.
 *
 * A daemon has the step or hooks for its route-maps and prefix lists: the
 * second of the two is an assertion, where the daemon sets it. Its IPv4 and
 * IPv6 access lists have a registration of their own: with a hook of
 * access_list_add_hook() or access_list_delete_hook() they are told to it,
 * before the step, and are in no set of the step, without one they are the
 * step's. The maps that name them, and lists of MAC addresses, are always the
 * step's.
 */
extern void policy_hold_step_set(void (*step)(void));
extern bool policy_hold_has_step(void);

/* The hooks of policy objects are held back now. */
extern bool policy_hold_active(void);

/*
 * Record a change of the object kind/afi/name (afi: the afi_t of a list,
 * 0 for a map). For the engines, in place of a hook they do not call.
 */
extern void policy_hold_record(enum policy_kind kind, int afi, const char *name);

/*
 * An engine tells that the object changed. True: it is recorded under the
 * hold, or the daemon's step ran for it. False: the daemon has hooks and no
 * commit is open, the engine calls them and tells the maps itself.
 */
extern bool policy_hold_tell(enum policy_kind kind, int afi, const char *name);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_HOLD_H */
