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
 * A host's reporter is the node whose MAC/IP route was selected for it. The
 * word of an EVI names the nodes of the segment that say of this EVI "I forward
 * here" (the primary) or "I am the backup" (RFC 7432bis section 7.11). The way
 * of a host is made of both: the node its frames go to, and the one they go to
 * when that one has left the segment. A forwarder is one (segment, way), with
 * all the hosts that have this way. It has a next-hop group of one member, so
 * that a node that leaves is one message for a group and none for a host.
 */

#ifndef _FRR_EVPN_ES_FORWARD_H
#define _FRR_EVPN_ES_FORWARD_H

#include "lib/evpn_handover.h"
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

/* What a node is for one EVI of the segment. */
enum evpn_es_part {
	/* it is not active in the segment */
	EVPN_ES_GONE,
	/* it is active in the segment, but not in this EVI (RFC 7432 section 8.4) */
	EVPN_ES_OUT,
	/* it is active in the EVI and says nothing about it */
	EVPN_ES_SILENT,
	/* it says that it is neither the primary nor the backup */
	EVPN_ES_SHUT,
	EVPN_ES_BACKUP,
	/* also with "backup" beside it */
	EVPN_ES_PRIMARY,
};

/* A node that is not active in the segment is not active in an EVI either. */
extern enum evpn_es_part evpn_es_part(bool in_segment, bool in_evi,
				      const struct evpn_ho_said *said);

struct evpn_es_voice {
	const struct ipaddr *node;
	enum evpn_es_part part;
};

/*
 * With more nodes that are no way to an EVI than these it has no word. It is
 * what one octet counts in the message to zebra.
 */
#define EVPN_ES_CLOSED_MAX 255

/*
 * The word of an EVI. The first and the second name can both be missing
 * (IPADDR_NONE), then it is no word: the hosts go to their reporters.
 */
struct evpn_es_word {
	/* the primary, of several the one with the lowest address */
	struct ipaddr first;
	/*
	 * The backup, if there is one alone. Left out where every active node is
	 * the first or the second: a group finds the only other one by itself.
	 */
	struct ipaddr second;
	/* the reporter of a host is worth trying behind the first name */
	bool rest;
	/*
	 * With a second name and no first: the nodes that are no way to the EVI,
	 * by address. They are shut or out.
	 */
	uint8_t closed_count;
	struct ipaddr *closed;
};

/*
 * word: zeroed or one that was made, which it takes the place of. The voices
 * can have any order. No word in an all-active segment, and none if the active
 * nodes have addresses of two families: a tenant's group for IPv4 hosts cannot
 * have a node with an IPv6 address.
 */
extern void evpn_es_word_make(struct evpn_es_word *word, enum evpn_es_mode mode,
			      const struct evpn_es_voice *voices, size_t count);
/* It says nothing, and holds no memory. */
extern void evpn_es_word_clear(struct evpn_es_word *word);
/* to: as word of evpn_es_word_make(). It has closed nodes of its own. */
extern void evpn_es_word_copy(struct evpn_es_word *to, const struct evpn_es_word *from);
extern bool evpn_es_word_is_none(const struct evpn_es_word *word);
extern bool evpn_es_word_is_same(const struct evpn_es_word *a, const struct evpn_es_word *b);

/* "then" can be missing (IPADDR_NONE), "to" is always one. */
struct evpn_es_way {
	struct ipaddr to;
	struct ipaddr then;
};

/* word NULL: none, the way is the reporter alone. */
extern struct evpn_es_way evpn_es_way(const struct ipaddr *reporter,
				      const struct evpn_es_word *word);
extern bool evpn_es_way_is_same(const struct evpn_es_way *a, const struct evpn_es_way *b);

/*
 * The active members of a segment, as the hosts of one way need them.
 * Zeroed, then evpn_es_see() for each member that is active, in any order.
 */
struct evpn_es_seen {
	/* the two names of the way are among them */
	bool to;
	bool then;
	/* the ones that are neither, and the last of these that was seen */
	unsigned int others;
	const struct ipaddr *other;
	/*
	 * Written by the caller: this node is a member of the segment itself. It is
	 * one of those nobody says anything of, so an only other one is not known to
	 * forward.
	 */
	bool member;
};

extern void evpn_es_see(struct evpn_es_seen *seen, const struct evpn_es_way *way,
			const struct ipaddr *member);

enum evpn_es_answer {
	/* no member: the bridge floods, the tenant has no host route */
	EVPN_ES_TO_NONE,
	/* every active member, by the segment's own group */
	EVPN_ES_TO_ALL,
	/* the first name of the way alone */
	EVPN_ES_TO_FIRST,
	/* the second one, the first is not active */
	EVPN_ES_TO_SECOND,
	/* the one other member, neither of them is active */
	EVPN_ES_TO_ONLY_OTHER,
};

/* It has no memory: a node that left and one whose routes are still to come are one case. */
extern enum evpn_es_answer evpn_es_forward(enum evpn_es_mode mode, const struct evpn_es_seen *seen);

/*
 * The member that the group of a forwarder has with this answer, NULL: none.
 * It points to one of the addresses evpn_es_see() was given.
 */
extern const struct ipaddr *evpn_es_forward_to(enum evpn_es_answer answer,
					       const struct evpn_es_way *way,
					       const struct evpn_es_seen *seen);

/* Why the frames for a host go to a node, for an operator. */
enum evpn_es_reason {
	EVPN_ES_SAYS_PRIMARY,
	EVPN_ES_SAYS_BACKUP,
	EVPN_ES_REPORTS_HOST,
	EVPN_ES_ONLY_OTHER_NODE,
};

extern enum evpn_es_reason evpn_es_reason(const struct ipaddr *node, const struct ipaddr *reporter,
					  const struct evpn_es_word *word);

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
