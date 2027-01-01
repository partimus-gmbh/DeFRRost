// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * bgpd's side of lib/evpn_lease.h: which sessions count, what their neighbors
 * have, and the heartbeat that says so to zebra.
 *
 * One mutex, private to bgp_evpn_lease.c, guards the lease, the part of each
 * struct peer_connection that is named evpn_lease*, and the connection to zebra
 * that carries the heartbeats alone. It is the last one taken: the I/O thread
 * holds the io_mtx of a connection when it notes a write, and nothing below the
 * mutex takes another one or waits for anybody.
 *
 * The main thread says which sessions count. The I/O thread notes the writes,
 * asks the sockets twice a second what the neighbors have, and says when a
 * socket has ended. Whoever changes a fact makes the step under the mutex and says
 * the sign to zebra, so a break is out before the next fact can hide it. The I/O
 * thread says it twice a second beside that, however busy the main thread is.
 *
 * Nothing of this runs while no local segment is single-active. The connection is
 * made for the first one. Behind the last one it stays, and the last that it said
 * is that nobody holds this node. zebra ends all sessions of bgpd with one of them.
 */

#ifndef _FRR_BGP_EVPN_LEASE_H
#define _FRR_BGP_EVPN_LEASE_H

struct peer;
struct peer_af;
struct peer_connection;

/* Main thread. */

/* The first local segment is single-active, or the last one is not any more. */
extern void bgp_evpn_lease_want(bool want);

/*
 * Something changed of what decides whether the session of peer counts. Asked
 * at the place of the change and not later: one that is taken back a moment
 * later is a break all the same.
 */
extern void bgp_evpn_lease_session(struct peer *peer);

/* The EVPN routes of a neighbor are ignored from now on. */
extern void bgp_evpn_lease_deaf(void);

/*
 * bgpd may say "open" of a VLAN of a single-active segment, is_open: it did and it
 * stands (evpn_lease_may_open()). With another answer all local segments are looked
 * at again.
 */
extern bool bgp_evpn_lease_may_open(bool is_open);

/*
 * The count of breaks that a word "open" is made under. Asked before the first
 * bgp_evpn_lease_may_open() of the look that makes it: a break meanwhile makes it an
 * old one.
 */
extern uint32_t bgp_evpn_lease_breaks(void);

/* No packet is left for the family: the first routes are out on this session. */
extern void bgp_evpn_lease_routes_out(struct peer_af *paf);

/*
 * EVPN leaves its instance: a break, and no session counts any more. Asked before
 * the first of its routes is withdrawn. The sessions of the instance that takes it
 * count when that one's routes are out on them.
 */
extern void bgp_evpn_lease_instance_leaves(void);
/* EVPN runs in another instance, or in none, or began. */
extern void bgp_evpn_lease_instance_changed(void);

/* bgpd ends, before the first neighbor is told. Nothing undoes it. */
extern void bgp_evpn_lease_end(void);

/* The socket of connection is about to be closed. */
extern void bgp_evpn_lease_socket_closes(struct peer_connection *connection);

/* The commands. */
extern void bgp_evpn_lease_init(void);

/* Any thread. */

/* The session ends by this node's NOTIFICATION, by the neighbor, or by an error. */
extern void bgp_evpn_lease_socket_ended(struct peer_connection *connection);

/* What one call of the I/O thread wrote to a socket. */
struct bgp_evpn_lease_write {
	/* taken before it */
	uint64_t before;
	/* all octets that went into the socket */
	uint64_t octets;
	/* a KEEPALIVE or an UPDATE went in whole, and so many octets behind the last one */
	bool whole;
	uint64_t behind;
};

extern void bgp_evpn_lease_written(struct peer_connection *connection,
				   const struct bgp_evpn_lease_write *write);

#endif /* _FRR_BGP_EVPN_LEASE_H */
