// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_TOLD_BACK_H
#define _FRR_BGP_TOLD_BACK_H

/*
 * Whether a neighbor is told the routes that came from it, for each family of its
 * session. bgp_peer_told_back() (bgp_updgrp.h) decides it by the configuration of
 * now. Two answers are kept beside it:
 *
 * - group: the one that the neighbor's update group is made with, a part of its key
 *   (struct peer),
 * - told: the one that the neighbor was sent the table with, or will be by a table
 *   that it is owed (struct peer_af).
 *
 * While a commit is open the decision can be one that is of neither configuration:
 * a policy has its new body and the neighbor its old binding. A group that the
 * neighbor is put into meanwhile is made with the answer that it has. Behind the
 * last write both answers are compared with the decision, whatever changed it, and
 * the neighbor is sent the table again where one of them is another.
 */

/*
 * The neighbor is put into the update group of its settings. first: it had none, so
 * its table begins with this one. held: a commit is open.
 */
static inline void bgp_told_back_grouped(bool *group, bool *told, bool decision, bool first,
					 bool held)
{
	if (first || !held)
		*group = decision;
	if (first)
		*told = *group;
}

/* The neighbor is owed the table, by the group that it is in. */
static inline void bgp_told_back_owed(bool *told, bool group)
{
	*told = group;
}

/* Whether the table has to be sent again. */
static inline bool bgp_told_back_due(bool group, bool told, bool decision)
{
	return group != decision || told != decision;
}

#endif /* _FRR_BGP_TOLD_BACK_H */
