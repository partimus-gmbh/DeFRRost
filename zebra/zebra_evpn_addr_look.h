// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The look at the IP address of a host: what the entry is now, and what bgpd is told.
 *
 * The words on an address are the kernel's row (zebra_neigh.host), the route that is kept
 * for it while it is applied (zebra_evpn_rcv.h), and the word of an active peer that has
 * ended and is held (zebra_neigh.held). Who hears one writes it and calls the look. That
 * asks zebra_evpn_addr_owner.h who has the address now, and makes the entry of it: its
 * verdict (zebra_neigh.now), the hold timer and what bgpd has are written here alone. An
 * entry ends with the last word on it.
 *
 * A host of a segment that says nothing is asked before its word ends, as
 * zebra_evpn_neigh_ask.h decides. The questions of all addresses share one queue here.
 *
 * So a look can free the entry, and the MAC that was there for it alone. Inside a walk
 * over the entries of a MAC or an instance an address is only noted, by name: its turn
 * comes behind the walk. An event of one address that is noted takes its turn first.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_ADDR_LOOK_H
#define _ZEBRA_EVPN_ADDR_LOOK_H

#include <stdbool.h>
#include <stdint.h>

#include "prefix.h"
#include "typesafe.h"
#include "vlan.h"

#include "zebra/zebra_evpn_addr_owner.h"
#include "zebra/zebra_evpn_neigh_ask.h"

#ifdef __cplusplus
extern "C" {
#endif

struct event;
struct zebra_evpn;
struct zebra_evpn_es;
struct zebra_evpn_rcv_route;
struct zebra_mac;
struct zebra_neigh;

/* Where a MAC is */
enum zaddr_at {
	/* nobody has it, or it is on its way */
	ZADDR_AT_NOWHERE = 0,
	ZADDR_AT_ANOTHER_NODE,
	ZADDR_AT_A_SET,
	ZADDR_AT_SEGMENT,
	/* an ordinary one, without a segment */
	ZADDR_AT_PORT,
};

/*
 * Of a MAC: its stay at one place. What was said before it began was said elsewhere, so
 * the stays and the words on addresses have their numbers of one counter.
 */
struct zaddr_stay {
	enum zaddr_at at;
	esi_t esi;
	ifindex_t ifindex;
	vlanid_t vid;
	/* a host can be heard there */
	bool port_up;
	/* and a frame of it was. At a segment: until the kernel says that it is silent */
	bool heard;
	uint64_t since;
	/* a word behind this number counts there, see zaddr_facts.host_since */
	uint64_t words_since;
};

PREDECL_RBTREE_UNIQ(zaddr_noted);

/* Of an instance: the addresses that wait for their turn */
struct zaddr_notes {
	struct zaddr_noted_head addresses;
	struct event *turn;
	/* the instance ends, no address of it gets a turn any more */
	bool over;
};

/* What bgpd has of an address of this node */
struct zaddr_told {
	bool there;
	/* it had it in this session, and with this announcement of the instance */
	uint32_t session;
	uint32_t publication;

	struct ethaddr mac;
	esi_t esi;
	uint8_t flags;	/* ZEBRA_MACIP_TYPE_* */
	uint8_t arp_nd; /* ZEBRA_MACIP_ARP_ND_* */
	uint32_t seq;
};

extern void zaddr_notes_init(struct zaddr_notes *notes);
extern void zaddr_notes_fini(struct zaddr_notes *notes);

/* A word on the address is another one now. The entry can be freed by this, or made */
extern void zaddr_look(struct zebra_evpn *zevpn, const struct ipaddr *ip);

/* The same inside of a walk: later */
extern void zaddr_note(struct zebra_evpn *zevpn, const struct ipaddr *ip);

/*
 * An address of the instance waits for its turn: bgpd can still have one that it is not to
 * have any more. zevpn_hosts_addresses_looked() is called when none does
 */
extern bool zaddr_waits(const struct zebra_evpn *zevpn);

/* In front of an event of the address: what is noted for it is done */
extern void zaddr_take_turn(struct zebra_evpn *zevpn, const struct ipaddr *ip);
/* The same for each address of the instance, in front of a word that they have no part in */
extern void zaddr_take_all_turns(struct zebra_evpn *zevpn);

/*
 * The MAC can be at another place now, or its port can have come or gone. A place that is
 * the one of before changes nothing. Inside of walks as well: its addresses are noted
 */
extern void zaddr_mac_placed(struct zebra_mac *mac);

/* The port has learned the MAC: behind zaddr_mac_placed(), at its final place */
extern void zaddr_mac_heard(struct zebra_mac *mac);

/* The host of n has said something in its row now, it did not only grow old there */
extern void zaddr_host_spoke(struct zebra_neigh *n);

/*
 * The kernel is to ask the host of n: it has spoken, but not where its MAC is now, and
 * nobody else speaks for it there
 */
extern bool zaddr_host_unheard(const struct zebra_neigh *n);

/* The host of n has answered, and its MAC has come to no other place since */
extern bool zaddr_host_answers(const struct zebra_neigh *n);

/* Other nodes can speak for the host of n: it is asked before this one gives it up */
extern bool zaddr_host_is_shared(const struct zebra_neigh *n);

/* It has answered now. In front of the look */
extern void zaddr_host_answered(struct zebra_neigh *n);

/* The same, of a host whose row was there when zebra started. In front of its new word */
extern void zaddr_found_answers(struct zebra_neigh *n);

/* The kernel has asked it and heard nothing. there: it has a row still */
extern void zaddr_host_answers_not(struct zebra_evpn *zevpn, const struct ipaddr *ip, bool there);

/* The row of n is gone, and that is no answer. In front of the look */
extern void zaddr_row_ended(struct zebra_neigh *n);

/*
 * An operation with this question is on its way, and has ended: both of each operation,
 * whether its entry is there or not, and whatever came of it
 */
extern void zaddr_question_sent(uint32_t question);
extern void zaddr_question_ended(uint32_t question);

/* What came of the operation with this question, for its entry: SENT, LEFT or FAILED */
extern void zaddr_question_over(struct zebra_evpn *zevpn, const struct ipaddr *ip,
				uint32_t question, enum zask_event event);

/* Nobody asks for n any more, it goes or has another MAC */
extern void zaddr_ask_ends(struct zebra_neigh *n);

/* The MAC of n is at a port here that is up: an answer that comes otherwise is no host's here */
extern bool zaddr_host_in_reach(const struct zebra_neigh *n);

/* The MAC is said with another number, or its segment is another one for bgpd */
extern void zaddr_mac_changed(const struct zebra_mac *mac);

/* bgpd has the segment now, or has lost it: the routes that are kept for it are applied anew */
extern void zaddr_segment_changed(const struct zebra_evpn_es *es);

/* Nothing is looked at any more, zebra ends */
extern void zaddr_terminate(void);

/*
 * The route that was applied for the address says it no more, or by proxy alone. If it was
 * an active peer's and counted, its word is held. In front of the look
 */
extern void zaddr_peer_ends(struct zebra_evpn *zevpn, const struct zebra_evpn_rcv_route *was);

/*
 * The words that are held for the segment end at another time now: another node has come, or has
 * gone. Those of all segments, when the operator sets another time
 */
extern void zaddr_hold_times_of_segment(const struct zebra_evpn_es *es);
extern void zaddr_hold_times_changed(void);

/* The clock of the hold times */
extern int64_t zaddr_msec_now(void);

/* No peer is believed any more for the address of n */
extern void zaddr_hold_ends(struct zebra_neigh *n);

/* ZEBRA_MACIP_ARP_ND_* of the peer's route that n is of, or of the word that is held of one */
extern uint8_t zaddr_peers_arp_nd(const struct zebra_neigh *n);

/* A local neighbor that is no set's: the words on it say what it is */
extern bool zaddr_is_judged(const struct zebra_neigh *n);

/* Whether the route from another node that is kept for n, a local neighbor, takes the address */
extern bool zaddr_remote_takes(const struct zebra_neigh *n);

/* The row of an address is the same by both: whether the host was heard lately is no part of it */
extern bool zaddr_same_row(const struct zaddr_verdict *a, const struct zaddr_verdict *b);

/* For the debug messages: who has it, and who hears the host */
struct zaddr_text_buf {
	char text[48];
};
extern const char *zaddr_text(const struct zaddr_verdict *verdict, struct zaddr_text_buf *buf);
#define ZADDR_TEXT(n) zaddr_text(&(n)->now, &(struct zaddr_text_buf){})

/* What was told to bgpd of n is brought in line with n->now.said and with what goes with it */
extern void zaddr_tell(struct zebra_neigh *n);

/* The entry goes: bgpd loses the address, if it has it. In front of all else */
extern void zaddr_ends(struct zebra_neigh *n);

/* Each address of the instance is sent again, a set's by the set's own replay */
extern void zaddr_replay(struct zebra_evpn *zevpn);

/* The operator does not want the addresses of the instance advertised */
extern void zaddr_withdraw_all(struct zebra_evpn *zevpn);

/*
 * The kernel has no row any more for a duplicate that is frozen here. bgpd does not
 * have it from this node, and says the best route for it again
 */
extern void zaddr_ask_for_route(const struct zebra_neigh *n);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_ADDR_LOOK_H */
