// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What this node does with the broadcast and multicast of an Ethernet
 * segment, decided without I/O: its role, the nodes whose frames the
 * segment's port must not send back, and what the port's dataplane is told.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_DP_FSM_H
#define _ZEBRA_EVPN_MH_DP_FSM_H

#include <zebra.h>

#include "lib/if.h"
#include "lib/ipaddr.h"
#include "lib/prefix.h"
#include "lib/vxlan.h"

#ifdef __cplusplus
extern "C" {
#endif

enum zevpn_role {
	/* the segment is not on this node */
	ZEVPN_ROLE_NONE,
	/* designated forwarder: sends the overlay's broadcast to the port */
	ZEVPN_ROLE_DF,
	ZEVPN_ROLE_NOT_DF,
};

enum zevpn_role_reason {
	ZEVPN_ROLE_REMOTE,
	/* the bond forwards without LACP, the segment is not advertised */
	ZEVPN_ROLE_BYPASS,
	/* no address the segment's routes could be sent from */
	ZEVPN_ROLE_NOT_READY,
	ZEVPN_ROLE_DOWN,
	/* the first election waits for the routes of the other nodes */
	ZEVPN_ROLE_DELAY,
	/* a node elects by another algorithm: both sides stay closed */
	ZEVPN_ROLE_ALGORITHM,
	ZEVPN_ROLE_ELECTED,
};

/* another node of the segment */
struct zevpn_role_peer {
	struct ipaddr vtep_ip;
	/* it is on its way out: neither elected nor filtered */
	bool leaving;
	/* its ES route is here. Only then it takes part in the election */
	bool es_route;
	uint8_t df_alg;
	uint16_t df_pref;
};

struct zevpn_role_facts {
	bool local;
	bool bypass;
	bool up;
	bool delay;
	/* all zeros: none */
	struct ipaddr originator;
	uint16_t df_pref;
	unsigned int peer_count;
	const struct zevpn_role_peer *peers;
};

struct zevpn_role_answer {
	enum zevpn_role role;
	enum zevpn_role_reason reason;
	/*
	 * The split horizon peers: broadcast that comes from them does not go
	 * to the port, whatever the role is. Above ES_VTEP_MAX_CNT there are too
	 * many to filter, then peers holds none.
	 */
	unsigned int peer_count;
	struct ipaddr peers[ES_VTEP_MAX_CNT];
};

/*
 * The first that applies decides, in the order of enum zevpn_role_reason. It
 * needs no bridge. The election is by the highest preference, then the lowest
 * address.
 */
extern void zevpn_role_decide(const struct zevpn_role_facts *facts,
			      struct zevpn_role_answer *answer);

extern const char *zevpn_role_reason_text(enum zevpn_role_reason reason);

static inline bool zevpn_role_too_many_peers(const struct zevpn_role_answer *answer)
{
	return answer->peer_count > ES_VTEP_MAX_CNT;
}

/* What the dataplane was told of a segment's bridge port, all zeros at first */
struct zevpn_es_port {
	/* the device it was told of, IFINDEX_INTERNAL: the kernel has none */
	ifindex_t port;
	/* IFINDEX_INTERNAL: in none, there is nothing to tell */
	ifindex_t bridge;
	bool non_df;
	uint32_t backup_nhg;
	unsigned int peer_count;
	struct ipaddr peers[ES_VTEP_MAX_CNT];
};

/*
 * The device port is in bridge, or in none, and is to have the role of answer
 * and the nexthop group backup_nhg behind it. True: the dataplane has to be
 * told *told, which is what it knows from now on. Another device has nothing
 * set, and so has one that comes into a bridge.
 */
extern bool zevpn_es_port_step(struct zevpn_es_port *told, const struct zevpn_role_answer *answer,
			       ifindex_t port, ifindex_t bridge, uint32_t backup_nhg);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_DP_FSM_H */
