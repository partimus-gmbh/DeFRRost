// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has the IP address of a host in a bridge domain, decided without I/O.
 *
 * Four can want it: a gateway set of this node, a host here (the kernel's row of the
 * address), the one route that is kept for it, and the last word of an active peer of
 * the segment, which is held for a time behind its end. Each of them says a MAC, and a
 * word counts only where that MAC is: a host's at a port that can hear it, behind the
 * last change of its place, a peer's while the MAC is on the segment that the peer
 * says it for. So there is nothing to clear when a MAC moves, and an entry ends with
 * the last word on it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_ADDR_OWNER_H
#define _ZEBRA_EVPN_ADDR_OWNER_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The kernel's row of the address on the SVI, what it says of a host here */
enum zaddr_host {
	ZADDR_HOST_NONE,
	/* zebra wrote the row for a peer, no host has spoken in it */
	ZADDR_HOST_WRITTEN,
	/* a host has spoken here, but not lately */
	ZADDR_HOST_OLD,
	/*
	 * the host had answered at a segment and has said nothing for a while. No question to
	 * it has ended without an answer since, see zebra_evpn_neigh_ask.h
	 */
	ZADDR_HOST_SILENT,
	/*
	 * the row was there when zebra started, and its host has not answered this zebra. That
	 * is no word of now: at a segment the host is asked once, see zebra_evpn_neigh_ask.h.
	 * Until the outcome it keeps its row, and nobody is told anything for it
	 */
	ZADDR_HOST_FOUND,
	/* a host has only said that it has the address, no answer of it was heard yet */
	ZADDR_HOST_CLAIMED,
	/* the same, and a route from another node had the address with another MAC */
	ZADDR_HOST_CONTESTS,
	ZADDR_HOST_ANSWERED,
};

/* What the news of a host's row are for its last word */
enum zaddr_spoke {
	/* it is the one of before, and may have grown old */
	ZADDR_SPOKE_NOT = 0,
	/* the host has answered now */
	ZADDR_SPOKE,
	/* an operator has written the row, the kernel asks nobody there */
	ZADDR_SPOKE_PERMANENT,
};

/* The route that is kept for the address, while it is applied */
enum zaddr_route {
	ZADDR_ROUTE_NONE,
	/* of a peer of a segment that is here too */
	ZADDR_ROUTE_PEER,
	ZADDR_ROUTE_REMOTE,
};

/* Where the MAC of a word is now */
struct zaddr_place {
	/* no port, no segment and no route has it: a flush, or it is on its way */
	bool nowhere;
	/* a port or a segment of this node has it */
	bool at_node;
	/* and a host can be heard there */
	bool port_up;
	/* a frame of the host was, behind the last change of its place and port */
	bool heard;
	/*
	 * a number of the segment that has it, 0 for none, and where no other node can speak
	 * for its hosts
	 */
	uint32_t segment;
	/* a peer's word on it is taken: bgpd has the segment, and the port shares its hosts */
	bool segment_ready;
};

struct zaddr_facts {
	/* a set of this node has it */
	bool gateway;

	enum zaddr_host host;
	/*
	 * the host's last word is behind the last change of its MAC's place and port. At an
	 * ordinary port so is one that it said while nobody knew where the MAC is: that is no
	 * word of another place, and nobody else can speak for the host there
	 */
	bool host_since;
	/* it did not come by the network while the port was away */
	bool host_near;
	/* the kernel was told to ask it, for this word and at this place */
	bool host_asked;
	struct zaddr_place host_at;

	enum zaddr_route route;
	/* the peer says it for another one */
	bool proxy;
	/* the peer's segment, numbered as in zaddr_place */
	uint32_t route_segment;
	/* it has the higher number, or is static or immutable */
	bool route_wins;
	bool route_hosts_mac; /* it says the MAC of the host's word */
	bool route_helds_mac; /* it says the MAC of the held word */
	struct zaddr_place route_at;

	/* the word of an active peer that has ended, believed until its timer does */
	bool held;
	bool held_hosts_mac;
	uint32_t held_segment;
	struct zaddr_place held_at;
};

enum zaddr_who {
	ZADDR_NOBODY,
	ZADDR_GATEWAY,
	ZADDR_HOST,
	ZADDR_PEER,
	ZADDR_HELD,
	ZADDR_REMOTE,
};

struct zaddr_verdict {
	/* whose MAC the entry has. There is no entry for nobody */
	enum zaddr_who who;
	/* the host is heard here */
	bool active;
	/* a peer of the segment hears it, or did until less than the hold time ago */
	bool peer_active;
	bool peer_proxy;
	/* the held word stands. Without it the timer goes */
	bool held;
	/* the kernel is to ask the host */
	bool ask;
	/* the host's word is newer than a route with another MAC, and gets the higher number */
	bool newer;
	/* bgpd has it as an address of this node, and for whom */
	bool said;
	bool said_proxy;
};

extern struct zaddr_verdict zaddr_judge(const struct zaddr_facts *facts);

/*
 * Whether the held word is about another place than the one the MAC has now. It ends
 * at once then: the MAC can be back before anybody judges, and that is a new stay.
 */
extern bool zaddr_held_ends(const struct zaddr_place *at, uint32_t segment);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_ADDR_OWNER_H */
