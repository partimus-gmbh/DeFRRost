// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * How a node that has no port on an Ethernet segment reaches the hosts behind
 * it (RFC 7432 section 14.1).
 *
 * bgpd decides it for the host routes of a tenant and zebra for the remote
 * MACs of a bridge domain. Both ask the functions here, so that one set of
 * members gives one answer. The functions read no table and send nothing.
 *
 * A host's reporter is the node whose MAC/IP route was selected for it. A
 * forwarder is one (segment, reporter): what all hosts of the segment that
 * this node reports have in common. It has a next-hop group of one member.
 */

#ifndef _FRR_EVPN_ES_FORWARD_H
#define _FRR_EVPN_ES_FORWARD_H

#include "lib/ipaddr.h"

#ifdef __cplusplus
extern "C" {
#endif

enum evpn_es_mode {
	EVPN_ES_ALL_ACTIVE,
	EVPN_ES_SINGLE_ACTIVE,
};

/*
 * Who says that the segment is single-active: *said counts them, *says is the
 * word of one of them, which now becomes single_active. One that goes says
 * false first. In bgpd each imported Ethernet A-D per ES route is one, in
 * zebra each member. True if the mode of the segment changed.
 */
extern bool evpn_es_say(unsigned int *said, bool *says, bool single_active);

/* One that says so is enough, also where it does not forward (RFC 7432 section 14.1.1). */
extern enum evpn_es_mode evpn_es_mode(unsigned int said);

/*
 * The active members of a segment, as the hosts of one reporter need them.
 * Zeroed, then evpn_es_see() for each member that is active, in any order.
 */
struct evpn_es_seen {
	/* the reporter is one of them */
	bool reporter;
	/* the ones beside it, and the last of these that was seen */
	unsigned int others;
	const struct ipaddr *other;
};

extern void evpn_es_see(struct evpn_es_seen *seen, const struct ipaddr *reporter,
			const struct ipaddr *member);

enum evpn_es_answer {
	/* no member: the bridge floods, the tenant has no host route */
	EVPN_ES_TO_NONE,
	/* every active member, by the segment's own group */
	EVPN_ES_TO_ALL,
	/* the reporter alone */
	EVPN_ES_TO_REPORTER,
	/* the one other member, the reporter is not active */
	EVPN_ES_TO_BACKUP,
};

/* It has no memory: a reporter that left and one whose routes are still to come are one case. */
extern enum evpn_es_answer evpn_es_forward(enum evpn_es_mode mode, const struct evpn_es_seen *seen);

/*
 * The member that the group of a forwarder has with this answer, NULL: none.
 * It points to one of the addresses evpn_es_see() was given.
 */
extern const struct ipaddr *evpn_es_forward_to(enum evpn_es_answer answer,
					       const struct ipaddr *reporter,
					       const struct evpn_es_seen *seen);

/* What a change of the members makes of one forwarder, in the order to do it. */
enum evpn_es_step {
	/* the group is sent, with its new member */
	EVPN_ES_STEP_SEND = 1 << 0,
	/* its hosts ask for their answer again */
	EVPN_ES_STEP_HOSTS = 1 << 1,
	/* the group has no member any more and is deleted, the forwarder stays with its hosts */
	EVPN_ES_STEP_DELETE = 1 << 2,
};

/*
 * The steps from the member the group has to the one it is to have, NULL:
 * none. Zero: nothing changed. A group that only gets another member leaves
 * its hosts as they are. In an all-active segment no host uses a forwarder:
 * its hosts ask again, and it ends with the last of them.
 */
extern uint8_t evpn_es_forward_step(enum evpn_es_mode mode, const struct ipaddr *has,
				    const struct ipaddr *to);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_EVPN_ES_FORWARD_H */
