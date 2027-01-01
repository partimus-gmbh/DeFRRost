// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

/*
 * The label ranges a daemon holds from zebra's label manager, over the ends of
 * its sessions.
 *
 * A hold is a set of ranges that are of use only together: the global and the
 * local block of segment routing, or the one label of a policy. They are in
 * use, announced to neighbors and installed, or none of them is.
 *
 * - zebra gives a range to a session and takes it back when that ends. A daemon
 *   goes on announcing its labels over the end, and asks the next session for
 *   the same numbers. It gets them: every label is installed again, and no
 *   neighbor hears of it.
 * - Somebody else holds one of them by then: the daemon stops using all of
 *   them. A label it went on announcing would lead into the other one's path.
 * - No label of a range is in use from the moment on that the range is given back:
 *   other numbers are out of use, given back, asked for, in use.
 * - Only zebra's answer that it does not give a range is a refusal. An answer that is
 *   late is waited for, and a session that ends before it answers leaves all as it
 *   was. What an earlier session of the daemon still has is no refusal either: zebra
 *   takes it back when the next one connects to the label manager, before it answers
 *   that (zclient_share_fate() sessions do so first).
 * - There is no timer. A refused hold asks again when the daemon wants other
 *   numbers, or wants it anew, and at the next session.
 */

#ifndef _FRR_LABEL_HOLD_H
#define _FRR_LABEL_HOLD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "typesafe.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zclient;

enum label_hold_state {
	/* not wanted */
	LABEL_HOLD_OFF,
	/* wanted, there is no session to ask; not in use */
	LABEL_HOLD_WAITS,
	/* wanted, somebody else holds a part; not in use */
	LABEL_HOLD_REFUSED,
	/* zebra gave them to the session that is there; in use */
	LABEL_HOLD_HELD,
	/* given by a session that ended; in use */
	LABEL_HOLD_KEPT,

	/* Under way, while zebra is asked: */
	/* not in use */
	LABEL_HOLD_ASKS,
	/* in use, asked for the numbers in use */
	LABEL_HOLD_ASKS_AGAIN,
};
#define LABEL_HOLD_STATES (LABEL_HOLD_ASKS_AGAIN + 1)

enum label_hold_event {
	/* the daemon wants the ranges */
	LABEL_HOLD_EV_WANT,
	/* the daemon wants other numbers than before */
	LABEL_HOLD_EV_OTHER,
	/* the daemon wants none */
	LABEL_HOLD_EV_UNWANT,
	/* a new session is there */
	LABEL_HOLD_EV_CONNECTED,
	/* the session ended; the answer too of a question it ended in */
	LABEL_HOLD_EV_LOST,
	/* the answers: all ranges given, or one of them not */
	LABEL_HOLD_EV_GIVEN,
	LABEL_HOLD_EV_REFUSED,
};
#define LABEL_HOLD_EVENTS (LABEL_HOLD_EV_REFUSED + 1)

/* What the daemon does with its labels. */
enum label_use {
	LABEL_USE_NONE,
	/* use them: announce and install */
	LABEL_USE_START,
	/* the same numbers, a zebra that has none of them: install every one */
	LABEL_USE_AGAIN,
	/*
	 * stop: withdraw and remove, all of it before use() returns. Other numbers
	 * are a stop and a start.
	 */
	LABEL_USE_STOP,
};

enum label_give_back {
	LABEL_GIVE_BACK_NONE,
	/* what is held and not wanted */
	LABEL_GIVE_BACK_OTHER,
	LABEL_GIVE_BACK_ALL,
};

/* Done in this order: use where it is STOP, give_back, use otherwise, ask. */
struct label_hold_result {
	enum label_hold_state state;
	enum label_use use;
	enum label_give_back give_back;
	/* ask for every range that is wanted and not held */
	bool ask;
};

/*
 * What an event means for a hold. ready: there is a session that can be asked.
 * Without input or output: a question is asked by the caller, and its answer is
 * the next event.
 */
extern struct label_hold_result label_hold_step(enum label_hold_state state,
						enum label_hold_event event, bool ready);

enum label_answer {
	LABEL_ANSWER_GIVEN,
	LABEL_ANSWER_REFUSED,
	/* the session ended in the question */
	LABEL_ANSWER_LOST,
};

struct label_range {
	uint32_t start;
	uint32_t end;
};

/* How zebra is asked: zebra's label manager but for a test. */
struct label_manager_calls {
	/* the daemon wants labels: a session to ask is to be there, now or later */
	void (*want)(struct zclient *sync);
	bool (*ready)(struct zclient *sync);
	enum label_answer (*ask)(struct zclient *sync, const struct label_range *range);
	void (*give_back)(struct zclient *sync, const struct label_range *range);
};

#define LABEL_HOLD_RANGES 2

PREDECL_DLIST(label_holds);

struct label_hold {
	/* All of it is label_hold.c's, a daemon reads state by label_hold_in_use(). */
	struct label_holds_item item;
	enum label_hold_state state;
	/* an event is being handled: use() asks nothing of its hold */
	bool busy;

	/* whose labels they are, for the log */
	const char *name;
	/* the daemon's session to the label manager */
	struct zclient *sync;
	const struct label_manager_calls *calls;
	void (*use)(void *arg, enum label_use use);
	void *arg;

	size_t num;
	struct label_hold_range {
		struct label_range wanted;
		/* what the session gave and has not got back */
		struct label_range given;
		bool held;
	} ranges[LABEL_HOLD_RANGES];
};

/*
 * name and sync outlive the hold. sync need not connect before a hold of it wants
 * something (zclient_share_fate_wanted()). use() gets what the daemon has to do with its
 * labels, within the calls below.
 */
extern void label_hold_init(struct label_hold *hold, const char *name, struct zclient *sync,
			    void (*use)(void *arg, enum label_use use), void *arg);
/* The end of a hold, which wants nothing any more. */
extern void label_hold_fini(struct label_hold *hold);

/*
 * The daemon wants num ranges, always the same num for one hold. Those wanted
 * already are no change, but ask again where somebody else had one of them.
 */
extern void label_hold_want(struct label_hold *hold, const struct label_range *ranges, size_t num);
/*
 * The same for a hold of one range that the daemon has asked for itself, on the
 * session that is there, with label_range_ask(): the hold has it from here on.
 */
extern void label_hold_want_given(struct label_hold *hold, const struct label_range *range);
extern void label_hold_unwant(struct label_hold *hold);

/*
 * For all holds of the daemon, from the zebra_connected and zebra_disconnected of
 * its ordinary session, which shares fate with sync (zclient_share_fate()). Two
 * holds can want the same range: the one in use asks first, whatever their order.
 */
extern void label_holds_connected(void);
extern void label_holds_lost(void);

/* Whether the labels are in use: announced, and installed where zebra is there. */
static inline bool label_hold_in_use(const struct label_hold *hold)
{
	return hold->state == LABEL_HOLD_HELD || hold->state == LABEL_HOLD_KEPT;
}

/* zebra's label manager asked for one range, and given it back. */
extern enum label_answer label_range_ask(struct zclient *sync, const struct label_range *range);
extern void label_range_give_back(struct zclient *sync, const struct label_range *range);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_LABEL_HOLD_H */
