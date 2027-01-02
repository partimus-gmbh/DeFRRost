// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The hosts of one VLAN at the port of an Ethernet segment, decided without I/O.
 *
 * Where the form of the port is closed (zebra_evpn_es_dp_closed()), a VLAN that does
 * not forward has no hosts: once the kernel was seen to stop its frames they end, in
 * turns, and the bridge forgets their rows at the port. Only then may somebody be told
 * that the VLAN is closed here and that its hosts are withdrawn. From the word "close"
 * on no new host is taken, and what the bridge learns meanwhile is unlearned: a row that
 * stays is only refreshed later, and nobody would hear of that host again.
 *
 * Each call gets the facts as they are, and none is remembered. So one that changes makes
 * an old look say "not closed" by itself.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_HOSTS_H
#define _ZEBRA_EVPN_MH_HOSTS_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* All zero when the VLAN comes to the port: open, until the first step */
enum zevpn_hosts_state {
	/* the form is not closed, or the VLAN is open */
	ZEVPN_HOSTS_OPEN = 0,
	/* wished closed, and not seen so since: the hosts stay, new ones are not taken */
	ZEVPN_HOSTS_SHUT,
	/* seen closed, no turn has come yet */
	ZEVPN_HOSTS_SEEN,
	/* its hosts end, in turns */
	ZEVPN_HOSTS_WALK,
	/* none is here, and that was reported */
	ZEVPN_HOSTS_DONE,
};

struct zevpn_hosts_now {
	/* the form of the port */
	bool closed;
	/* this node forwards for the VLAN */
	bool open;
	/* the word has another number than the one the state was made for */
	bool new_number;
	/* the rows of the last look stop the VLAN, with the port and its VLANs as they are */
	bool shut_seen;
	/* the rows of the bridge were read since zebra has the port */
	bool read;
	/* no host of the VLAN is at the port, and bgpd has no address of one that was */
	bool empty;
	/* a row of the VLAN has still to go from the port */
	bool rows;
};

enum zevpn_hosts_event {
	/* any of the facts may be another one */
	ZEVPN_HOSTS_FACTS,
	/* a look is complete that began behind the way into SHUT */
	ZEVPN_HOSTS_LOOK,
	/* a turn is over */
	ZEVPN_HOSTS_TURN,
};

struct zevpn_hosts_do {
	enum zevpn_hosts_state state;
	/* only a look that begins from now on counts, and one is needed */
	bool look;
	/* one more turn is needed */
	bool turn;
	/* the VLAN is closed and its hosts are gone: say so now, for the number of the word */
	bool report;
};

extern struct zevpn_hosts_do zevpn_hosts_step(enum zevpn_hosts_state state,
					      const struct zevpn_hosts_now *now,
					      enum zevpn_hosts_event event);

/*
 * A VLAN that has left the port of a single-active segment. The kernel lets none of its
 * frames through there, but its row can still open it: a VLAN that is back before the row
 * went is open though nobody said so. So bgpd hears of the end when that is over, and of
 * nothing where the VLAN is back before.
 */
struct zevpn_left_now {
	/* the port has the VLAN for another instance, is in no bridge, or has no filters */
	bool elsewhere;
	/* a look that began behind the end shows it closed */
	bool shut_seen;
	/* a row of the VLAN has still to go from the port */
	bool rows;
};

extern bool zevpn_left_is_over(const struct zevpn_left_now *now);
/*
 * It is over because no frame of the VLAN passes the port any more and nothing there can let
 * one pass. An end for any other reason says nothing of that.
 */
extern bool zevpn_left_is_closed(const struct zevpn_left_now *now);

/* Where zebra has the MAC that the bridge has learned at the port */
enum zevpn_hosts_place {
	/* as remote, for its neighbors alone, or not at all */
	ZEVPN_HOSTS_NOT_HERE,
	ZEVPN_HOSTS_THIS_PORT,
	ZEVPN_HOSTS_OTHER_PORT,
};

struct zevpn_hosts_gate {
	bool take;
	/* the host ends where zebra has it */
	bool ends;
	/* the row goes from the port that has it now */
	bool unlearn;
};

/*
 * A row of the bridge at the port, read or heard. now: NULL if the port does not have the
 * VLAN, and then its form alone says what becomes of the row.
 */
extern struct zevpn_hosts_gate zevpn_hosts_gate(enum zevpn_hosts_state state,
						const struct zevpn_hosts_now *now, bool closed,
						enum zevpn_hosts_place place);

/* A route that is kept for a MAC */
struct zevpn_hosts_route {
	uint32_t seq;
	bool same_segment;
};

/*
 * The number of a host that is heard at the port of a segment whose form is closed. That
 * a node of the same segment has said it is no move (RFC 7432 section 15), and the order
 * in which its routes came does not count. own: what this node has said of it.
 */
extern uint32_t zevpn_hosts_seq(uint32_t own, const struct zevpn_hosts_route *routes,
				unsigned int count);

/*
 * A route of a node of the same segment does not take a host from the port of a closed
 * form, whatever its number: bgpd's own path stands above it too. closed: the form of
 * the port that has the host.
 */
extern bool zevpn_hosts_stays(bool closed, bool same_segment, bool route_static);

extern const char *zevpn_hosts_state_name(enum zevpn_hosts_state state);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_HOSTS_H */
