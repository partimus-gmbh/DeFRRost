// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra gives its Ethernet segments up in front of a stop
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _ZEBRA_EVPN_MH_LEAVE_H
#define _ZEBRA_EVPN_MH_LEAVE_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The step has no I/O. While all daemons still run, the segments are given up as on any day:
 * the hosts and the other nodes hear of it from those that can tell them. Which segments, and
 * what becomes of their ports, is not the matter of this but of zebra_evpn_mh_hold.h.
 *
 * The script asks for it by a signal when it stops all daemons, and never for zebra alone. A
 * file tells the script two things. Before it asks, that this zebra knows the signal and has
 * something to give up: another node serves a segment too. Behind that, that a segment is not
 * given up yet, or bgpd not told of it. So it waits until the file is gone.
 *
 * Nobody says that the stop does not come. So each request ends by itself, and the node serves
 * again as one that has just got its ports.
 */

/* ms: longer than the script needs from its request to the signal that ends zebra */
#define ZEVPN_LEAVE_LIMIT 10000
/* ms: a write or a removal of the file that was refused is tried again */
#define ZEVPN_LEAVE_FILE_AGAIN 1000

enum zevpn_leave_file {
	ZEVPN_LEAVE_FILE_NOT_KNOWN, /* an earlier zebra can have left one */
	ZEVPN_LEAVE_FILE_NONE,
	ZEVPN_LEAVE_FILE_THERE,
};

enum zevpn_leave_op {
	ZEVPN_LEAVE_NOTHING,
	/* the ports hear whether the segments are given up. The facts are asked for anew behind it */
	ZEVPN_LEAVE_TELL_PORTS,
	ZEVPN_LEAVE_WRITE,
	ZEVPN_LEAVE_REMOVE,
};

struct zevpn_leave {
	/* the segments are given up until then, in ms, 0: they are not */
	int64_t until;
	/* what the ports were told last, false: they hear of another request too */
	bool told;
	/* all was given up once since the last request: its script went on, and waits no more */
	bool over;
	/* zebra ends */
	bool ended;

	enum zevpn_leave_file file;
	enum zevpn_leave_op op;
	/* the file is not tried again before, 0: it can be */
	int64_t file_at;
};

enum zevpn_leave_event {
	ZEVPN_LEAVE_EV_LOOK, /* a fact can have changed, or the timer fired */
	ZEVPN_LEAVE_EV_ASKED,
	ZEVPN_LEAVE_EV_ENDS, /* what zebra does with the ports from here on is not the matter of this */
	/* what the last step asked for */
	ZEVPN_LEAVE_EV_DONE,
	ZEVPN_LEAVE_EV_FAILED,
};

struct zevpn_leave_facts {
	/* bgpd is there, and another node serves a segment that this one would give up */
	bool wanted;
	/*
	 * A segment is not given up yet, or bgpd has not been told of all that it has to hear.
	 * A port that is not known yet counts as one that is not given up
	 */
	bool owed;
};

struct zevpn_leave_answer {
	enum zevpn_leave_op op;
	/* a stop is asked for */
	bool leaves;
	/* and the script waits no more: what is not given up by now stays as it is */
	bool late;
	/* when to look again, 0: with the next event */
	int64_t look_at;
};

extern struct zevpn_leave_answer zevpn_leave_step(struct zevpn_leave *leave,
						  enum zevpn_leave_event event,
						  const struct zevpn_leave_facts *facts,
						  int64_t now);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_LEAVE_H */
