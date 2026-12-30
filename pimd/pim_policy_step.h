// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What pimd and pim6d do about the prefix lists that a commit changed: one step
 * for all of them (policy_hold.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _PIM_POLICY_STEP_H
#define _PIM_POLICY_STEP_H

/* From now on the daemon acts on changed lists. No hook for a list or a route-map is set beside. */
extern void pim_policy_step_init(void);
/* The daemon ends: a list that goes is nobody's business any more. */
extern void pim_policy_step_finish(void);

#endif /* _PIM_POLICY_STEP_H */
