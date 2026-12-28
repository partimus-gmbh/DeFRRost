// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has a MAC, decided without I/O.
 *
 * Three speak for a MAC, each for itself: the kernel for a host on a port of
 * this node, a peer of a segment that is here too, and a route that says the
 * host is behind the network. An IRB set of this node stands above them. Each
 * event changes the part of the one that speaks. What the MAC is follows from
 * all of them, and so does what bgpd is told.
 *
 * bgpd says one route for a MAC, zebra keeps it (zebra_evpn_rcv.h). It is here
 * only while it is in force. One that lost against a host stays kept, and is
 * asked for (ZEVPN_MAC_ASK) by each event that ends what it lost against. A port
 * that is away does not end it: the MAC is on the segment still.
 *
 * bgpd's own path of a MAC ends by zebra's word alone. So whether bgpd was
 * told is kept, and a MAC that was told is taken back once, whoever has gone
 * meanwhile.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MAC_OWNER_H
#define _ZEBRA_EVPN_MAC_OWNER_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The kernel's word */
enum zevpn_mac_host {
	ZEVPN_MAC_HOST_NONE,
	/*
	 * A row at the port, but the host was not heard there: the port is away,
	 * or a peer of the segment says the host. It is left when the peer goes,
	 * and ages in the kernel.
	 */
	ZEVPN_MAC_HOST_SILENT,
	ZEVPN_MAC_HOST_HEARD,
};

/* The route that says the host is behind the network */
enum zevpn_mac_remote {
	ZEVPN_MAC_REMOTE_NONE,
	/* its route is gone, neighbors behind the network still need the row */
	ZEVPN_MAC_REMOTE_NEEDED,
	ZEVPN_MAC_REMOTE_SAID,
};

struct zevpn_mac_owners {
	enum zevpn_mac_host host;
	bool host_static;

	/* the peers of the segment the MAC is on. Active also while it is held */
	bool peer_active;
	bool peer_proxy;

	enum zevpn_mac_remote remote;
	/* what the route says of the MAC. What follows from that is a fact, see below */
	bool route_sticky;
	bool route_gateway; /* the Default Gateway community */
	uint32_t remote_seq;

	bool gateway;
	bool gateway_anycast; /* the set is on every node */
	bool gateway_route;   /* the set announces the MAC with a route of its own */

	uint32_t seq; /* this node's number, it falls only when nothing is left of the MAC */
};

/*
 * What depends on more than those who speak: settings, the neighbors on the MAC
 * and the detection of duplicates. It is asked for each event and kept nowhere,
 * for it changes without a word about the MAC.
 */
struct zevpn_mac_facts {
	bool remote_static; /* the route is in force, and is one of a MAC that does not move */
	bool addresses;	    /* a peer of the segment says an address of the MAC */
	bool frozen;	    /* a duplicate that is kept out of bgpd and the kernel */
};

enum zevpn_mac_event_type {
	ZEVPN_MAC_HOST_SPEAKS,
	ZEVPN_MAC_HOST_ENDS,
	ZEVPN_MAC_HOST_FLUSHED, /* the port forgets all it has, a peer's word too */
	ZEVPN_MAC_PORT_AWAY,
	ZEVPN_MAC_PEER_SAYS,
	ZEVPN_MAC_PEER_ADDRESS_SAID, /* an address of the MAC, nothing about a MAC that somebody has */
	ZEVPN_MAC_REMOTE_SAYS,
	ZEVPN_MAC_ROUTE_ENDS, /* bgpd took the route back, or it is none for this MAC any more */
	ZEVPN_MAC_HOLD_ENDS,
	/* the peers of the segment say no hosts of this node any more, and nothing is held */
	ZEVPN_MAC_PEERS_END,
	/* an IRB set of this node. Whoever had the MAC has no part in it any more */
	ZEVPN_MAC_GATEWAY_TAKES,
	ZEVPN_MAC_GATEWAY_ROUTE,
	ZEVPN_MAC_GATEWAY_GIVES,
};

struct zevpn_mac_event {
	enum zevpn_mac_event_type type;
	bool elsewhere; /* host, peer: not at the segment the MAC is on */
	bool silent;	/* host: the kernel has the row but has not heard the host */
	bool is_static; /* host, remote route: the MAC does not move */
	bool sticky;	/* remote route: its marks, as they came */
	bool from_gateway;
	bool proxy;	/* peer: another one has it active */
	bool needed;	/* an end: neighbors need the row, for a route those behind the network */
	/*
	 * host: seq is its number by all the routes that are kept, and the one in force does
	 * not count by itself (zevpn_hosts_seq())
	 */
	bool counted;
	/* remote route: a host that was heard here keeps the MAC, whatever the number is */
	bool gives_way;
	uint32_t seq;	/* peer, remote route, and a host that is counted */
	bool anycast;	/* a set that takes the MAC */
	bool announced; /* a set's route: it comes, or it goes */
};

/* What an event asks of the caller */
#define ZEVPN_MAC_REFUSED    0x01 /* somebody has the MAC and keeps it: nothing has changed */
#define ZEVPN_MAC_LOST	     0x02 /* the route lost against the host, the one before it is over */
#define ZEVPN_MAC_ASK	     0x04 /* the route that is kept may be in force now */
#define ZEVPN_MAC_ASK_REMOTE 0x80 /* the same, but a peer's is not asked: bgpd says it again */
#define ZEVPN_MAC_HOLD	     0x08 /* a peer's active word ends when the timer does */
#define ZEVPN_MAC_UNHOLD     0x10 /* no timer any more */
#define ZEVPN_MAC_MOVED_HERE 0x20 /* a host took the MAC from a route */
#define ZEVPN_MAC_MOVED_AWAY 0x40 /* a route took the MAC from this node */

extern uint32_t zevpn_mac_step(struct zevpn_mac_owners *own, const struct zevpn_mac_facts *facts,
			       const struct zevpn_mac_event *ev);

/* It has a place at this node: a port, a segment, or the device of a set */
static inline bool zevpn_mac_at_node(const struct zevpn_mac_owners *own)
{
	return own->gateway || own->host != ZEVPN_MAC_HOST_NONE;
}

/* It does not move: its host has that mark, or its route */
static inline bool zevpn_mac_is_sticky(const struct zevpn_mac_owners *own)
{
	return own->host_static || own->route_sticky;
}

/* No host and no route speaks for it: a set has it, or its neighbors alone need it */
static inline bool zevpn_mac_unsaid(const struct zevpn_mac_owners *own)
{
	return own->host == ZEVPN_MAC_HOST_NONE && own->remote != ZEVPN_MAC_REMOTE_SAID;
}

/* The MAC is on a port or a segment of this node */
static inline bool zevpn_mac_is_here(const struct zevpn_mac_owners *own)
{
	return !own->gateway && own->host != ZEVPN_MAC_HOST_NONE;
}

/* Its host was heard here, or is by an active peer of the segment */
static inline bool zevpn_mac_is_ready(const struct zevpn_mac_owners *own)
{
	return zevpn_mac_is_here(own) && (own->host == ZEVPN_MAC_HOST_HEARD || own->peer_active);
}

/*
 * A route has the MAC, a remote node's or a peer's. held: the timer runs that
 * ZEVPN_MAC_HOLD asked for. A peer that was active is believed for a while when its
 * route is over or has lost, and no route has the MAC then.
 */
static inline bool zevpn_mac_route_has(const struct zevpn_mac_owners *own, bool held)
{
	return own->remote == ZEVPN_MAC_REMOTE_SAID || own->peer_proxy ||
	       (own->peer_active && !held);
}

/* What bgpd is to have of this node */
struct zevpn_mac_word {
	bool said;
	bool proxy;
	bool is_static;
	uint32_t seq;
};

/* Whoever has it is another now, or has it another way. The numbers do not count */
extern bool zevpn_mac_owners_differ(const struct zevpn_mac_owners *a,
				    const struct zevpn_mac_owners *b);

extern struct zevpn_mac_word zevpn_mac_word(const struct zevpn_mac_owners *own,
					    const struct zevpn_mac_facts *facts);

enum zevpn_mac_tell {
	ZEVPN_MAC_TELL_NOTHING,
	ZEVPN_MAC_TELL_ADD,
	ZEVPN_MAC_TELL_DEL,
};

/*
 * What bgpd is told now: told is that it has a path of this node, was the word in
 * front of the event, elsewhere that the segment has changed.
 */
extern enum zevpn_mac_tell zevpn_mac_tell(const struct zevpn_mac_word *now, bool told,
					  const struct zevpn_mac_word *was, bool elsewhere);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MAC_OWNER_H */
