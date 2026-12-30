// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policy hold of a configuration transaction.
 *
 * While a transaction applies (nb_candidate_commit_apply()), the access lists
 * take every change at once, but the daemon's hooks of them do not run: a hook
 * would see a list half-edited. The library records instead which list
 * changed, from the hooks it holds back and from the transaction's changes.
 * When the transaction is applied, after the hook nb_transaction_applied (or
 * inside it: policy_hold_dispatch()), every hook runs once per changed name,
 * and then the daemon's one step for the names of /policy that changed
 * (policy_release.h).
 *
 * A list deleted under the hold is kept, out of the lookup by name, until its
 * delete hook got it (a hook may read the object's name).
 *
 * The hold is taken by nested begins and released by the last end. A
 * transaction that is aborted never takes it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_HOLD_H
#define _FRR_POLICY_HOLD_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

struct nb_config_cbs;

/* Take the hold (nested). */
extern void policy_hold_begin(void);

/*
 * End one begin. The last end records the access lists changes names (NULL:
 * none), then calls the hooks of everything recorded and the step, and frees the
 * kept objects.
 */
extern void policy_hold_end(const struct nb_config_cbs *changes);

/*
 * Release the hold inside the transaction, from the daemon's own point
 * where the transaction is applied (the hook nb_transaction_applied): the
 * hooks run there, as the last end would run them, so that what they do
 * is part of the daemon's own commit. The last end then calls only what
 * was recorded after the dispatch. Once per transaction, under the hold.
 */
extern void policy_hold_dispatch(const struct nb_config_cbs *changes);

/*
 * The daemon has one step for all policies that a commit changed: it walks its
 * bindings and asks policy_release_touched() (policy_release.h). The set stays
 * open until the hold ends, so also for what follows a dispatch. NULL: no step,
 * for the end of the daemon.
 *
 * Its access lists have a registration of their own: with a hook of
 * access_list_add_hook() or access_list_delete_hook() they are told to it,
 * before the step, and are in no set of the step, without one they are the
 * step's.
 */
extern void policy_hold_step_set(void (*step)(void));
extern bool policy_hold_has_step(void);

/* The hooks of access lists are held back now. */
extern bool policy_hold_active(void);

/*
 * The access list afi/name changed. True: it is recorded under the hold, or the
 * daemon's step ran for it. False: the daemon has hooks and no commit is open,
 * the caller calls them itself.
 */
extern bool policy_hold_tell(int afi, const char *name);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_HOLD_H */
