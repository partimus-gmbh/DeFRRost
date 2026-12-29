// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The release step of bgpd: what it does about the policies that a commit
 * changed. The table of bgp_policy_acts.h says what is due at each place that
 * names one. The step walks the bindings once, for all changed policies.
 */

#ifndef _FRR_BGP_POLICY_RELEASE_H
#define _FRR_BGP_POLICY_RELEASE_H

/*
 * The step (policy_hold_step_set()), under the hold of the commit
 * (bgp_commit_hold.h): what the neighbors need goes into their plans, the
 * instances act here.
 */
extern void bgp_policy_step(void);

/*
 * The update groups, one walk for the sets of all steps since the last one.
 * The hold of the commit calls it behind the plans of the neighbors: a
 * neighbor whose configuration changed is in the group of its new policies by
 * then. Other steps can have run and commits ended before that hold does.
 */
extern void bgp_policy_groups_walk(void);

#endif /* _FRR_BGP_POLICY_RELEASE_H */
