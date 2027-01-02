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
 * - Else the links go down, one more reason of zebra_admin.h.
 *
 * A bond that speaks LACP and hears nobody keeps its links: a host that boots has a link long
 * before it has LACP, and on a link that is down nobody would hear it when it has. If it
 * never speaks LACP it is not told. The operator can have the links set down for that
 * (link-hold admin-down): then they go down when nobody has answered for a while.
 *
 * The sign is given while each VLAN of the port is closed here, whatever closed
 * it: another node serves, bgpd is not there, or it hears nobody. And never else:
 * where the nodes share the VLANs of a port, it serves some while others are
 * closed, and a sign would take these too.
 *
 * A port that the sign holds down still can serve: the segment stays announced, so
 * the node is elected when the others go. Only when it is does its link come up again,
 * and only then a broken cable is seen.
 *
 * All functions here ask nothing but their arguments. Times are monotonic, in ms
 * and never 0.
 */

/* so long nobody answers on a link that is up before it goes down, where that is asked for */
#define ZEVPN_SIGNAL_SILENT 10000
/* so long has a link behind the end of the sign to come up, of a card and of LACP */
#define ZEVPN_SIGNAL_RISES 10000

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
	/* the port is a bond that speaks LACP. Not known: it does */
	bool lacp;
	/* the kernel has said that once. Before, a link stays up or down as it is */
	bool lacp_known;
	/* the operator wants the links down where nobody answers with LACP */
	bool silent_down;
	/* one of its links is up */
	bool link;
	/* a hold took one down that was up: it comes up again when that hold ends */
	bool had_link;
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
	/*
	 * The links are down until the node serves the port. That begins at a port with a
	 * link alone, or one that had it when something else took it down: one that has none
	 * and is not held is free, or nobody would ever see it come back.
	 */
	bool down;
	/*
	 * For want of an answer with LACP, or by an earlier zebra: LACP is not tried again for as
	 * long as silent_down asks for that
	 */
	bool given_up;
	/* since when nobody answers, 0: somebody does, or it does not matter */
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
	/*
	 * Enough is known to say whether the host needs a sign. If not, a row for LACP of
	 * an earlier zebra stays
	 */
	bool known;
	/* call again at this time, 0: with the next fact alone */
	int64_t look_at;
};

/* What holds the links when the segment comes to the port. */
enum zevpn_signal_hold {
	ZEVPN_SIGNAL_HOLD_NONE,
	/*
	 * This zebra, for the start of the node: it serves nothing yet, so the host is told
	 * to use another node, and a link that comes up behind the hold has the sign.
	 */
	ZEVPN_SIGNAL_HOLD_START,
	/*
	 * The zebra before. Whose hold that was it does not say, and nobody can answer on
	 * such a link. So it counts as the sign, and the links stay down but for a bond that
	 * speaks LACP, without silent_down.
	 */
	ZEVPN_SIGNAL_HOLD_FOUND,
};

/*
 * Before any other step. With a hold the sign is given until the port is known to need
 * none: the node serves, the others share the VLANs, or the configuration says so.
 */
extern void zevpn_signal_found(struct zevpn_signal *signal, enum zevpn_signal_hold hold);

/* Behind each change of a fact, and at the time that the last wish has named */
extern struct zevpn_signal_wish zevpn_signal_step(struct zevpn_signal *signal,
						  const struct zevpn_signal_facts *facts,
						  int64_t now);

/* What the kernel has, asked now. What it did not answer is false. */
struct zevpn_signal_seen {
	/* each link is set down */
	bool down;
	/* no link is up, each is set down or has no carrier */
	bool no_link;
	/* each link has the rows that take it out of sync */
	bool rows;
};

/*
 * The host is told, whatever becomes of zebra. A wish does not say that: a write for it can
 * be refused, and a link can have come up that no step has heard of yet.
 *
 * Only how long the end of zebra waits hangs on this, not what is left behind: the port is
 * closed before, and stays so. So with LACP the rows are enough. Where nobody answers there is
 * nobody to wait for, and who speaks later gets the sign from the kernel.
 */
extern bool zevpn_signal_out(const struct zevpn_signal *signal,
			     const struct zevpn_signal_wish *wish,
			     const struct zevpn_signal_seen *seen);

/* What is known of a host behind a bond that speaks LACP */
enum zevpn_signal_hears {
	ZEVPN_SIGNAL_HEARS_NOT_KNOWN,
	ZEVPN_SIGNAL_HEARS_NOBODY,
	ZEVPN_SIGNAL_HEARS_HOST,
};

/*
 * For the operator. said: a link of the bond hears a partner. unread: the kernel did not say
 * that of a link, or the opposite. The sign itself takes such a link for one that hears.
 */
extern enum zevpn_signal_hears zevpn_signal_hears(bool said, bool unread);

/* What a port can serve by. */
struct zevpn_serves_facts {
	/* one node is to serve the whole port, by the configuration here */
	bool whole_here;
	/* it has a link */
	bool link;
	/* the wish of the last step: the sign holds the links down */
	bool down;
	/*
	 * Something else keeps the links down as well: the operator, the uplinks, filters
	 * that are not there. Or zebra has not judged the port yet
	 */
	bool other;
};

/* All zeros at first: the segment came to the port */
struct zevpn_serves {
	/* the sign alone held the links at the last step */
	bool held;
	/* the sign is over, and so long may the link take. 0: it is not waited for */
	int64_t rises_until;
};

/*
 * Whether the node can serve the port: bgpd announces the segment by that and by nothing
 * else. Whoever puts a frame or a row on the port asks for the link. *look_at: call again
 * at this time, 0: with the next fact alone.
 *
 * Behind ZEVPN_SIGNAL_RISES without a link it can not until a link was seen, whoever is
 * elected: the sign does not begin without one. Where the nodes share the VLANs by the
 * configuration here nothing is waited for: the link alone counts.
 */
extern bool zevpn_serves_step(struct zevpn_serves *serves, const struct zevpn_serves_facts *facts,
			      int64_t now, int64_t *look_at);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_SIGNAL_H */
