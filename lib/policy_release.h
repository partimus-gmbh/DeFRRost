// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The release step of a commit: the one way from a changed policy to what a
 * daemon does about it.
 *
 * The objects that a commit changed, and those that reach one of them, are
 * the set of the commit. The daemon is called once for the whole set, when
 * the commit is applied. It walks its bindings, each of which holds the
 * object it names, and asks whether that object is in the set. So no name is
 * compared, and a binding is acted on once, however many of its policies
 * changed.
 *
 * The set answers for the bindings that stay. A binding that is made, moved
 * or taken away is a change of its own, on which its writer acts: the policy
 * it named can be gone in the same commit, and no binding is left to ask.
 *
 * This file knows no engine, no daemon and no tree.
 */

#ifndef _FRR_POLICY_RELEASE_H
#define _FRR_POLICY_RELEASE_H

#include <stdbool.h>

#include "policy_object.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * obj is in the set of the next step, once, and stays until that set is
 * over. No question is answered for it before the step.
 */
extern void policy_release_add(struct policy_object *obj);

/*
 * Call step once for all that was added, not at all for nothing. What step
 * itself adds gets a step of its own behind this one, also when it was added
 * by a commit inside step. The last set stays open behind the call, until
 * policy_release_over() or the next step.
 */
extern void policy_release_run(void (*step)(void));

/* The set is over: nothing is in it any more. Inside a step nothing happens. */
extern void policy_release_over(void);

/* obj is in the set that is open. NULL, which is no binding, is in none. */
extern bool policy_release_touched(const struct policy_object *obj);

/*
 * For a daemon that acts on a part of its bindings later than the step, when
 * a hold of its own ends. Other steps can run until then, and commits end, each
 * with a set of its own, so that reader does not ask for the open one.
 *
 * Called in a step: its set is kept, beside what earlier steps kept.
 */
extern void policy_release_keep(void);

/* obj is in a set that was kept. NULL is in none. */
extern bool policy_release_kept(const struct policy_object *obj);

/* The reader has acted: nothing is kept any more. */
extern void policy_release_kept_over(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_RELEASE_H */
