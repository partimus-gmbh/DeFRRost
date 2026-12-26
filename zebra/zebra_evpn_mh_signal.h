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

struct zevpn_signal_facts {
	/* one node is to serve the whole port, by the configuration here */
	bool whole_here;
	/* and by the word of each other node that is known */
	bool whole_there;
	/* a VLAN of the port is to be open here, or was not seen closed yet */
	bool any_open;
	/* the port is a bond that speaks LACP */
	bool lacp;
	/* one of its links is up */
	bool link;
	/* the bond hears a partner on one of them */
	bool partner;
};

/* All zeros at first: the segment came to the port */
struct zevpn_signal {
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
 * link. So the links stay down until the node serves.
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
