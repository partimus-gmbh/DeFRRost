// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a node that is new, or was cut off, gives its hosts the ports of its segments
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_START_H
#define _ZEBRA_EVPN_MH_START_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * What a host sends to a node that has no routes of the others yet is lost, while
 * the other nodes of its segment would carry it. So the ports of the segments are
 * held down until bgpd says that the first routes are in, and for as long as the
 * operator allows at most ("evpn mh startup-delay"). Two things begin such a hold:
 *
 * - The node is new. A mark in the kernel, at the ports of the segments, says that
 *   a zebra has let them serve. It lives as long as the device: it is gone behind a
 *   boot, or with the network namespace of a container, and it is there for a zebra
 *   that starts anew while the kernel goes on forwarding.
 * - No uplink had a link, and one has again. While none has, the ports are held for
 *   that (zebra_admin.h), and the time begins behind it.
 *
 * Nothing else does. bgpd that ends or loses its neighbors later leaves the ports
 * as they are.
 *
 * The mark says that the ports serve, so it is there only while they do: it goes in
 * front of a hold, and comes when all links that were held are released. A zebra that
 * dies in between leaves none at a port that is down.
 *
 * With each event zevpn_start_step() says the one thing to do next. The caller does
 * it, tells what came of it, and asks again until there is nothing to do. The kernel
 * can refuse to put or to take the mark: that is tried again, and does not keep a
 * port up that has to go down. The step does no I/O. Times are monotonic, in ms and
 * never 0.
 */

/* a mark that the kernel refused is tried again after so long */
#define ZEVPN_START_MARK_AGAIN 1000

enum zevpn_start_place {
	ZEVPN_START_NOT_JUDGED,
	ZEVPN_START_HOLDS,
	ZEVPN_START_CUT_OFF, /* no uplink has a link */
	ZEVPN_START_SERVES,
};

/* What the ports of the segments were told last. */
enum zevpn_start_ports {
	ZEVPN_START_PORTS_LEFT, /* nothing: what an earlier zebra held stays down */
	ZEVPN_START_PORTS_LEFT_CUT_OFF,
	ZEVPN_START_PORTS_HELD, /* for the start */
	ZEVPN_START_PORTS_CUT_OFF,
	ZEVPN_START_PORTS_FREE,
};

enum zevpn_start_marks {
	ZEVPN_START_MARKS_NOT_KNOWN,
	ZEVPN_START_MARKS_OFF,
	ZEVPN_START_MARKS_ON,
};

enum zevpn_start_op {
	ZEVPN_START_NOTHING,
	/* the ports of all segments: DONE once each of them has it, or has it not */
	ZEVPN_START_MARK_ON,
	ZEVPN_START_MARK_OFF,
	/* the ports hear of the hold and of the uplinks. A link can need longer to go up */
	ZEVPN_START_TELL_PORTS,
	/* DONE: no link of a segment is held for the start or the uplinks, or was not set up since */
	ZEVPN_START_ASK_RELEASED,
};

struct zevpn_start {
	enum zevpn_start_place place;
	/* when the hold began. Cut off: the one that was not over then, 0: it was */
	int64_t since;
	/* it is for a node that is new, as far as the segments that are known tell */
	bool is_new;

	/* what was carried out, and what the last step asked for */
	enum zevpn_start_ports ports;
	enum zevpn_start_marks marks;
	enum zevpn_start_op op;
	/* the write of the mark that was refused last, tried again no earlier than then. 0: none */
	enum zevpn_start_op refused;
	int64_t mark_at;
};

/* What led to the step. */
enum zevpn_start_event {
	ZEVPN_START_EV_LOOK,	/* a fact can have changed, the timer fired, a link was released */
	ZEVPN_START_EV_SEGMENT, /* a segment got its port: nobody told it, its mark is not known */
	/* what the last step asked for */
	ZEVPN_START_EV_DONE,
	ZEVPN_START_EV_FAILED,
};

enum zevpn_start_uplinks {
	ZEVPN_START_UPLINKS_NONE, /* none is configured */
	ZEVPN_START_UPLINKS_GOOD,
	ZEVPN_START_UPLINKS_DOWN,
};

struct zevpn_start_facts {
	/* zebra has read all links, and a segment has its port */
	bool ready;
	/* what the operator set for limit is read, or there is nothing to read */
	bool limit_known;
	/*
	 * A device has the mark that has just become the port of a segment. The segments
	 * can come one by one, and one that is old is enough.
	 */
	bool marked;
	enum zevpn_start_uplinks uplinks;
	/* bgpd that is connected says so, and zebra has done what came in front of it */
	bool routes_in;
	/* a hold lasts so long at most, 0: there is none */
	int64_t limit;
};

struct zevpn_start_answer {
	enum zevpn_start_op op;
	/* the ports are held for the start, beside what the uplinks hold */
	bool hold;
	/* there is a verdict. Before it a link that is down stays down, and a mark as it is */
	bool judged;
	/* when to look again, 0: with the next event */
	int64_t look_at;
};

extern struct zevpn_start_answer zevpn_start_step(struct zevpn_start *start,
						  enum zevpn_start_event event,
						  const struct zevpn_start_facts *facts,
						  int64_t now);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_START_H */
