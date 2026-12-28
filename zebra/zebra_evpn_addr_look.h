// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The look at the IP address of a host: what the entry is now, and what bgpd is told.
 *
 * The words on an address are the kernel's row (zebra_neigh.host), the route that is kept
 * for it while it is applied (zebra_evpn_rcv.h), and the word of an active peer that has
 * ended and is held (zebra_neigh.held). Who hears one writes it and calls the look. That
 * asks zebra_evpn_addr_owner.h who has the address now, and makes the entry of it: the
 * flags LOCAL_INACTIVE, ES_PEER_ACTIVE and ES_PEER_PROXY, the hold timer and what bgpd
 * has are written here alone. An entry ends with the last word on it.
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

#include "zebra/zebra_evpn_addr_owner.h"

#ifdef __cplusplus
extern "C" {
#endif

struct event;
struct zebra_evpn;
struct zebra_evpn_es;
struct zebra_evpn_rcv_route;
struct zebra_mac;
struct zebra_neigh;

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

/* In front of an event of the address: what is noted for it is done */
extern void zaddr_take_turn(struct zebra_evpn *zevpn, const struct ipaddr *ip);

/* The MAC is at another place, or is said with another number: all its addresses are noted */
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

/* No peer is believed any more for the address of n */
extern void zaddr_hold_ends(struct zebra_neigh *n);

/* A local neighbor that is no set's: the words on it say what it is */
extern bool zaddr_is_judged(const struct zebra_neigh *n);

/* Whether the route from another node that is kept for n, a local neighbor, takes the address */
extern bool zaddr_remote_takes(const struct zebra_neigh *n);

/* What was told to bgpd of n is brought in line with n->said and with what goes with it */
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
