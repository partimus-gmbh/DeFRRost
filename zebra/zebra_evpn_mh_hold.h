// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a node keeps the hosts of an Ethernet segment off its port, and by what
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_HOLD_H
#define _ZEBRA_EVPN_MH_HOLD_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/zapi_evpn.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * What a host sends to a node that has no way to the others is lost. So its port is held for
 * as long as that lasts:
 *
 * - All daemons are about to stop, and another node serves the segment. One that nobody else
 *   serves stays as it is: a host that has no other way loses nothing by a node that goes on
 *   forwarding, and all by one that does not. So does one that all nodes serve where nothing
 *   tells the host: it goes on sending here in any case. Where one node serves the others take
 *   over whatever the host hears.
 * - No uplink of the node has a link.
 * - The node is new, or its uplinks are back, and the first routes are not in.
 *
 * The operator says how, for each segment. The default asks the bond of the host, by LACP, to
 * use its other links: this one keeps its light, and the host is back within a second. A
 * link is set down only where that is configured, or where the mode of the segment has no other
 * way to tell the host.
 *
 * There is one of these for each segment, and one for the node with what is the same for
 * all: how long the first routes are waited for. What the port of one segment is found in
 * says nothing of the port of another one. A stop holds the one and leaves the other as it is, and
 * the next zebra finds both.
 *
 * What a new zebra finds at a port:
 *
 * - Held, by the mark of a link that was set down or by the rows for LACP. An earlier zebra
 *   did that, whatever became of it. The routes are awaited, but not for long: the machine did
 *   not boot, and what served in front of a stop is not kept dark for a neighbor that is gone.
 * - Not held, with the mark of a port that was served: the kernel has gone on forwarding, and so
 *   does the node.
 * - Neither: the device is new, and so is the node if no other device has something.
 *
 * A segment that comes to a port later finds what the running zebra has written too, for the one
 * that was there before. That counts as nothing: its port is held as a new one is.
 *
 * So a hold needs no write but its own, and no order of two writes. The mark of a port that was
 * served is put in front of the first release and stays for the life of the device. A port that
 * is held by the sign of a node that does not serve it (zebra_evpn_mh_signal.h) counts as held.
 *
 * Nothing here asks who ends zebra. A hold outlives it, and so does a port that is not held.
 *
 * The functions ask nothing but their arguments and do no I/O: a wish is a level, and the facts
 * say what the kernel has. They are called behind each change of a fact, and at the time that
 * the last answer has named. Times are monotonic, in ms and never 0.
 */

/* What the operator has set for a segment, of the same values as the leaf */
enum zevpn_hold_method {
	/* where the port does not speak LACP: nothing, but for the modes of links_tell */
	ZEVPN_HOLD_LACP_OUT_OF_SYNC,
	ZEVPN_HOLD_ADMIN_DOWN,
	ZEVPN_HOLD_NONE,
};

enum zevpn_hold_uplinks {
	ZEVPN_HOLD_UPLINKS_NONE, /* none is configured */
	ZEVPN_HOLD_UPLINKS_GOOD,
	ZEVPN_HOLD_UPLINKS_DOWN,
};

struct zevpn_hold_node_facts {
	/* zebra has read all links, and the configuration or that there is none */
	bool ready;
	/*
	 * A port has old set in struct zevpn_hold, so the machine did not boot.
	 * The segments can come one by one, and one is enough
	 */
	bool old;
	enum zevpn_hold_uplinks uplinks;
	/* bgpd that is connected says so, and zebra has done what came in front of it */
	bool routes_in;
	/* the first routes are awaited for so long at most, 0: they are not */
	int64_t limit;
	/* the same on a machine that did not boot, if that is shorter */
	int64_t restart_limit;
};

/* All zeros at first */
struct zevpn_hold_node {
	/* since when the first routes are awaited, 0: nothing is known yet */
	int64_t since;
	bool old;
	/* no uplink has a link */
	bool cut_off;
	/* which wait it is, 0: none has begun. The return of the uplinks begins another one */
	uint32_t wait;
	bool returned;
	/* it is over. bgpd that ends or loses its neighbors later begins no other one */
	bool over;
};

/* Returns when to look again, 0: with the next fact alone */
extern int64_t zevpn_hold_node_step(struct zevpn_hold_node *node,
				    const struct zevpn_hold_node_facts *facts, int64_t now);

struct zevpn_hold_facts {
	enum zevpn_hold_method method;
	/* the port is a bond that speaks LACP. Not known: it does */
	bool lacp;
	/* one node serves the whole port, and tells the host by its links where LACP can not */
	bool links_tell;
	/* all nodes serve the segment at once */
	bool all_active;

	/* a stop of all daemons is asked for */
	bool asked;
	/* and the one that asks does not wait any more */
	bool asked_late;
	/* another node serves the segment */
	bool other;

	/* What the kernel has, asked now. What it did not answer is false. */
	/* the port has the mark of one that was served */
	bool mark;
	/*
	 * And an earlier zebra can have put it there. This one lets a port serve in the wait where
	 * nothing holds it, and that says nothing of the segment that comes to the port next
	 */
	bool served_before;
	/* a link of the port has the mark of one that zebra has set down */
	bool held_down;
	/*
	 * The rows of each link were read since the segment came to the port. Else rows is false,
	 * and says nothing
	 */
	bool looked;
	/* each link has the row that takes it out of sync */
	bool rows;
	/*
	 * One of these is at the port or at a link of it, and this zebra has not written it, not for
	 * another segment that the port had either
	 */
	bool earlier;
	/* each link is set down */
	bool down;
	/* the host sends by one of its links here, by what it says in LACP */
	bool host_sends;
	/* a link of the port has a carrier. It goes into open_before of the wish, and nowhere else */
	bool carrier;
	/* Where one node alone serves the segment: */
	/* this one is announced for it, by all but the hold */
	bool announced;
	/* the port was seen closed since it was given up */
	bool shut;
};

/* All zeros at first: the segment came to its port. */
struct zevpn_hold {
	/* it is known what the port was found in */
	bool found;
	/* it had something of an earlier zebra */
	bool old;
	/* the last wait in which it served, by struct zevpn_hold_node. It is not held for that one */
	uint32_t served;
	/* it is given up for the stop. The other node can go meanwhile, the stop is on its way */
	bool given_up;
	/*
	 * The others have this node for one that serves the port, and it was not seen closed since.
	 * Where one node alone serves it another one opens its own as soon as it hears that this
	 * one is gone. It is kept here, since the mode can change behind the request: what all
	 * nodes served is as open as what this one served alone
	 */
	bool open;
	/* the segment was at its port before the configuration was read */
	bool early;
	/* and the port had a link then, or until it was known what it was found in */
	bool link_before;
};

enum zevpn_hold_why {
	ZEVPN_HOLD_NOT,
	ZEVPN_HOLD_STOP,
	ZEVPN_HOLD_NO_UPLINK,
	ZEVPN_HOLD_START,
};

struct zevpn_hold_wish {
	/* else nothing is written: what an earlier zebra left stays */
	bool known;
	/* there is a reason to hold the port, whatever the operator has set for that */
	enum zevpn_hold_why why;
	/* what the setting comes to at this port */
	enum zevpn_hold_method way;
	/* the mark of a port that was served. In front of what else is written */
	bool mark;
	/* for each link: the row for what LACP sends, and to have the link down */
	bool out_of_sync;
	bool down;
	/*
	 * The bond sends as often as the host asks for. It is to read "each second", also while
	 * the node serves: the frame with the next sign is due by what the host sent before
	 */
	bool short_timeout;
	/*
	 * How the port may be announced at most. DOWN: the others take over whole. WAITS: they send
	 * nothing here any more, and still know what the host sends here for its own. A port that
	 * one node serves is UP until it is closed, also when it is given up. Not known yet: UP
	 * for a port that the kernel goes on with as far as that was read, else DOWN.
	 */
	enum zapi_evpn_es_link says;
	/*
	 * Nothing is left to be waited for in front of a stop: the host is off the port, or will not
	 * hear of it. Not so for a port that is not known yet, and is given up as soon as it is
	 */
	bool left;
	/* a stop would give it up, if another node serves the segment */
	bool gives;
	/*
	 * For the operator alone: the port of a node that is new is held, and it had a link before
	 * that. A host that agreed with it meanwhile lost what it sent
	 */
	bool open_before;
};

extern struct zevpn_hold_wish zevpn_hold_step(struct zevpn_hold *hold,
					      const struct zevpn_hold_node *node,
					      const struct zevpn_hold_facts *facts);

/* What bgpd hears of the port. link: what it would hear without a hold */
extern enum zapi_evpn_es_link zevpn_hold_caps(const struct zevpn_hold_wish *wish,
					      enum zapi_evpn_es_link link);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_HOLD_H */
