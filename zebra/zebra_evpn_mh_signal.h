// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How a node tells the host of an Ethernet segment to use another node
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_SIGNAL_H
#define _ZEBRA_EVPN_MH_SIGNAL_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Where one node serves the whole port of a segment (RFC 9786), the host has to
 * send all to that one. It has a bond with links to both, and its bond decides.
 * So each other node gives it a sign:
 *
 * - With LACP it says in its frames that the links are out of sync. They stay
 *   up, so a broken cable is seen, and the change to and from it is quick.
 * - Else the links go down, one more reason of zebra_admin.h. So they do if the
 *   bond speaks LACP and nobody answers: then the host has no LACP.
 *
 * The sign is given while each VLAN of the port is closed here, whatever closed
 * it: another node serves, bgpd is not there, or it hears nobody. And never else:
 * where the nodes share the VLANs of a port, it serves some while others are
 * closed, and a sign would take these too.
 *
 * All functions here ask nothing but their arguments. Times are monotonic, in ms
 * and never 0.
 */

/* so long nobody answers on a link that is up before it goes down */
#define ZEVPN_SIGNAL_SILENT 10000

/* What the other nodes of the segment say of the port */
enum zevpn_signal_there {
	/* their words are not there yet */
	ZEVPN_SIGNAL_THERE_UNKNOWN,
	/* one node serves the whole port, or there is no other node */
	ZEVPN_SIGNAL_THERE_WHOLE,
	/* one of them does not know that, so the nodes share the VLANs */
	ZEVPN_SIGNAL_THERE_SHARED,
};

struct zevpn_signal_facts {
	/* one node is to serve the whole port, by the configuration here */
	bool whole_here;
	enum zevpn_signal_there there;
	/* a VLAN of the port is to be open here */
	bool any_open;
	/* each VLAN of the port was seen closed */
	bool all_closed;
	/* the port is a bond that speaks LACP */
	bool lacp;
	/* one of its links is up */
	bool link;
	/* the bond hears a partner on one of them */
	bool partner;
};

/* All zeros at first: the segment came to the port */
struct zevpn_signal {
	/*
	 * The host is told to use another node. What is not known changes nothing: a word
	 * that is not there yet, a VLAN that was not seen
	 */
	bool given;
	/* LACP is given up: the links are down until the node serves the port */
	bool down;
	/* since when nobody answers, 0: somebody does, or nobody was asked */
	int64_t silent_since;
};

struct zevpn_signal_wish {
	/*
	 * The driver sends at the rate that the host asks for. It is to read "each
	 * second" in all that the host sends, also while this node serves the port:
	 * the frame with the next sign is due by what the host sent before.
	 */
	bool short_timeout;
	/* clear synchronized, collecting and distributing in all it sends */
	bool out_of_sync;
	/* ZEBRA_ADMIN_SIGNAL for each member */
	bool down;
	/* call again at this time, 0: with the next fact alone */
	int64_t look_at;
};

/*
 * zebra starts, and before any other step. held: a member is down by a hold of the
 * zebra before. Whose hold that was it does not say, and nobody can answer on such a
 * link. So it counts as the sign, and the links stay down until the port is known to
 * need none: the node serves, the others share the VLANs, or the configuration says so.
 */
extern void zevpn_signal_found(struct zevpn_signal *signal, bool held);

/* Behind each change of a fact, and at the time that the last wish has named */
extern struct zevpn_signal_wish zevpn_signal_step(struct zevpn_signal *signal,
						  const struct zevpn_signal_facts *facts,
						  int64_t now);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_SIGNAL_H */
