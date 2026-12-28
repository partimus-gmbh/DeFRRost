// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has the pair of devices that the frames for the switches below segments go through
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_TEACH_PAIR_H
#define _ZEBRA_EVPN_TEACH_PAIR_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/if.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * zebra makes one pair of virtual devices for the node, while a segment wants it. What is
 * sent into the one end comes in at the other, where a filter for each port sends it out
 * of that port. zebra is the pair's one owner:
 *
 * - Both ends have a mark from the moment the kernel makes them. It alone proves that a
 *   device is zebra's, not its name. Nothing is done to a device without it.
 * - A zebra that starts takes over the pair of the one before, with new filters. It removes
 *   one that nobody wants only when it knows its configuration.
 * - Somebody may remove or change it. Each pass looks at it, and it is made again.
 *
 * All functions here ask nothing but their arguments. Times are monotonic, in ms and
 * never 0.
 */

/* a try that failed is not made again before so long */
#define ZEVPN_PAIR_PAUSE 1000
/* each name can be that of an end of another pair */
#define ZEVPN_PAIR_REMOVALS 2

/* The device that has one of the two names now */
struct zevpn_pair_link {
	bool there;
	/* it has the mark */
	bool proven;
	bool up;
	/* it is in a bridge, a bond or a VRF */
	bool enslaved;
	ifindex_t ifindex;
	/* its other end, 0: nobody can say, that is in another network namespace */
	ifindex_t peer;
};

enum zevpn_pair_state {
	/* nobody has looked, or it may have changed */
	ZEVPN_PAIR_UNKNOWN = 0,
	/* the kernel has none of zebra's */
	ZEVPN_PAIR_NONE,
	/* it is there, with the filters of this zebra */
	ZEVPN_PAIR_READY,
	/* a name is that of a device that is not zebra's */
	ZEVPN_PAIR_TAKEN,
	/* the kernel refused something, for the reason in error */
	ZEVPN_PAIR_FAILED,
};

/* What a look at the kernel says of the two names */
enum zevpn_pair_seen {
	ZEVPN_PAIR_SEEN_NONE,
	ZEVPN_PAIR_SEEN_OTHER,
	/* zebra's, at one of the names at least, but not whole */
	ZEVPN_PAIR_SEEN_DAMAGED,
	ZEVPN_PAIR_SEEN_WHOLE,
};

/*
 * What the two devices are. An end that is removed takes the other one with it, so the one
 * with the mark is enough, wherever its other end is and whatever that is called now:
 *
 *   near name  far name   seen     what follows if a segment wants the pair
 *   nobody     nobody     NONE     one is made, a pair that has both names changed is left
 *                                  to who did that
 *   marked     marked     WHOLE    if they are each other's ends, up and in nothing
 *   marked     any other  DAMAGED  the near one is removed: the other end was renamed, moved
 *                                  away, or lost its mark, or somebody else has its name
 *   any other  marked     DAMAGED  the far one is removed
 *   any other  any other  OTHER    nothing, and the show says so
 *
 * remove: the device to remove for DAMAGED and WHOLE, always one with the mark.
 */
extern enum zevpn_pair_seen zevpn_pair_judge(const struct zevpn_pair_link *near,
					     const struct zevpn_pair_link *far, ifindex_t *remove);

/* What the caller does next, and tells with the event DONE, a look with SEEN */
enum zevpn_pair_op {
	ZEVPN_PAIR_OP_NONE,
	ZEVPN_PAIR_OP_LOOK,
	ZEVPN_PAIR_OP_MAKE,
	/* what the last look has seen as zebra's goes */
	ZEVPN_PAIR_OP_REMOVE,
	/* the filters at the far end go, but for the drop behind them all */
	ZEVPN_PAIR_OP_EMPTY,
};

struct zevpn_pair {
	enum zevpn_pair_state state;
	/* READY: the end that is sent into, and the one with the filters */
	ifindex_t into, out;
	/* the last errno, FAILED alone */
	int error;
	/* FAILED: no try before this */
	int64_t again;

	/* a segment wants it, and it can go if none does */
	bool wanted;
	bool settled;
	/* of the turn that runs: the last op, and what was done in it */
	enum zevpn_pair_op op;
	bool made;
	uint8_t removed;
	/* what was seen last */
	ifindex_t seen_into, seen_out;
	int64_t lost;
};

enum zevpn_pair_event_type {
	/* the loop of the segments' filters has ended a pass, or a pause is over */
	ZEVPN_PAIR_EV_PASS,
	/* a filter could not be put at it, or a frame not be sent into it */
	ZEVPN_PAIR_EV_LOST,
	/* zebra ends in order */
	ZEVPN_PAIR_EV_END,
	ZEVPN_PAIR_EV_SEEN,
	ZEVPN_PAIR_EV_DONE,
};

struct zevpn_pair_event {
	enum zevpn_pair_event_type type;
	/* PASS: a segment wants it. settled: the configuration is known */
	bool wanted;
	bool settled;
	/* SEEN, with the numbers of a whole one */
	enum zevpn_pair_seen seen;
	ifindex_t into, out;
	/* LOST, SEEN, DONE: 0 or the errno */
	int error;
};

extern enum zevpn_pair_op zevpn_pair_step(struct zevpn_pair *pair,
					  const struct zevpn_pair_event *event, int64_t now);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_TEACH_PAIR_H */
