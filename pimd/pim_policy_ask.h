// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What pimd and pim6d ask the policies and the prefix lists of /policy: one
 * function for each question, whichever binding has it.
 *
 * A chain or a list is that of a binding and never NULL: a place without one
 * has nothing to ask. The name of a list may be defined by nothing, or have a
 * list without an entry. Such a list takes no address, and what follows from
 * that stands at each function.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _PIM_POLICY_ASK_H
#define _PIM_POLICY_ASK_H

#include "pimd/pim_addr.h"

struct autorp_pkt_grp;
struct interface;
struct policy_chain;
struct policy_config;
struct policy_prefix_set;
struct prefix;
struct prefix_sg;

/*
 * The list of the binding is that of the name, NULL for none. It is held, also
 * while nothing defines it.
 */
extern void pim_policy_list_bind(struct policy_config **list, const char *name);

/*
 * Whether a filter lets the join or the report through. The source is the
 * address 0 for a (*,G). interface: where it came in. source_interface: the one
 * towards the source. NULL for none.
 */
extern bool pim_policy_ask_filter(const struct policy_chain *chain, const struct prefix_sg *sg,
				  const struct interface *interface,
				  const struct interface *source_interface);

/*
 * Whether a prefix of the list covers the address, whatever lengths its entry
 * has: the SSM range, the groups that stay on the shared tree, the sources of
 * Register messages, the neighbors and the groups of a boundary.
 */
extern bool pim_policy_list_covers(const struct policy_config *list, pim_addr addr);

/*
 * Whether the list takes the address as a prefix of the length of a host, so
 * an entry that takes shorter ones alone does not count: the foreign RPs that
 * an interface allows, the groups and the sources of an RPF lookup mode.
 */
extern bool pim_policy_list_takes(const struct policy_config *list, pim_addr addr);

/* Whether the group may be dense. Every group may while nothing defines the list. */
extern bool pim_policy_ask_dense(const struct policy_config *list, pim_addr group);

/*
 * Whether the RP of the list is one for the groups of the prefix. length is
 * that of the longest prefix of the list that covers them: among several RPs the
 * longest one wins. It is written for true alone.
 */
extern bool pim_policy_ask_rp(const struct policy_config *list, const struct prefix *group,
			      uint8_t *length);
/* The same for ranges that are no list of a name: the first one that covers the groups decides. */
extern bool pim_policy_ask_ranges(struct policy_prefix_set *ranges, const struct prefix *group,
				  uint8_t *length);

#if PIM_IPV == 4
/* How many groups the message has room for at one RP. */
#define PIM_POLICY_CANDIDATE_GROUPS UINT8_MAX

/*
 * The groups that a candidate RP announces: the multicast prefixes of the list,
 * each once, the longest first, so that a receiver that takes the first match
 * takes the longest. The number that was written, and none behind the room.
 */
extern uint8_t pim_policy_candidate_groups(const struct policy_config *list,
					   struct autorp_pkt_grp *groups);
#else
/* Whether no RP is taken out of the group address. None is refused while nothing defines the list. */
extern bool pim_policy_refuses_embedded_rp(const struct policy_config *list, pim_addr group);
#endif

#endif /* _PIM_POLICY_ASK_H */
