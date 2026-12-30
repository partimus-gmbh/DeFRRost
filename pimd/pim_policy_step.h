// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What pimd and pim6d do about the prefix lists that a commit changed.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _PIM_POLICY_STEP_H
#define _PIM_POLICY_STEP_H

/* From now on the daemon acts on changed lists. The engines of lib are there. */
extern void pim_policy_step_init(void);
/* The daemon ends: a list that goes is nobody's business any more. */
extern void pim_policy_step_finish(void);

#endif /* _PIM_POLICY_STEP_H */
