// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The look at the IP address of a host: what the entry is now, and what bgpd is told.
 *
 * Who changes something that an entry follows from writes that and calls the look. It
 * compares what bgpd is to have with what bgpd has, and sends the difference. Nothing
 * else sends an address to bgpd, so no writer has to know what was told before.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_ADDR_LOOK_H
#define _ZEBRA_EVPN_ADDR_LOOK_H

#include <stdbool.h>
#include <stdint.h>

#include "prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_evpn;
struct zebra_neigh;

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

/* Something that n follows from has changed */
extern void zaddr_look(struct zebra_neigh *n);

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
