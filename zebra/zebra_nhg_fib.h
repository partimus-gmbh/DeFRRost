// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the dataplane holds of a nexthop group.
 *
 * The one rule: "installed" is what the dataplane said of the last request
 * sent for the group, and it counts for as long as the group is what that
 * request named. So
 * - every request has a number, and an answer counts once and only for the
 *   request it answers;
 * - the group remembers the members that request named: their ids, their
 *   weights and the number of each member's own request. A member the
 *   kernel dropped and zebra sent again has another number, because the
 *   kernel took it out of its groups when it dropped it;
 * - when the members are no longer the ones named, the group is sent again.
 *
 * A second one is for the routes that go by the group. The kernel drops them
 * with the group, and that goes with its last member. So it has them still as
 * long as one member stays that was in it all the time: named by the last
 * request it took and by each one since, and not lost since. When none is
 * left, what was asked of the kernel for a route before says nothing any more.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_NHG_FIB_H
#define _ZEBRA_NHG_FIB_H

#include <zebra.h>

#ifdef __cplusplus
extern "C" {
#endif

struct nhg_fib_member {
	uint32_t id;
	uint16_t weight;
	/* the member's own request when the group was sent */
	uint64_t request;
	/* the kernel had it in the group before this request, or took it since */
	bool held;
};

/* The last request of an entry. */
struct nhg_fib {
	/* its number, 0 when zebra sent none that still counts */
	uint64_t request;
	/* what it named, nothing for a single nexthop */
	struct nhg_fib_member *members;
	uint16_t count;
	/* the kernel has what the next request names already, only others are told */
	bool skip_kernel;
	/* the kernel refused a route by the object since it last took it */
	bool route_refused;
	/*
	 * When the kernel last dropped the object, or may have, in the numbers
	 * of the requests for routes. 0: never.
	 */
	uint64_t lost_at;
};

/* What zebra knows of the dataplane's object under a group's id. */
struct nhg_fib_state {
	/* the dataplane has an object under the id, as far as is known */
	bool installed;
	/* a request is on its way, its answer is not here yet */
	bool queued;
	/* what the dataplane has, or was sent, is not what the group is */
	bool stale;
};

enum nhg_fib_event {
	/* somebody needs the group in the dataplane */
	NHG_FIB_WANTED,
	/* the group's members, or by another hand the object, changed since */
	NHG_FIB_OUTDATED,
	/*
	 * the group was given other members than the last request named: it is
	 * sent now if it can be, also behind a request on its way, whose answer
	 * does not count then
	 */
	NHG_FIB_EXCHANGED,
	/* the dataplane dropped the object */
	NHG_FIB_LOST,
	/* what was sent and answered so far was a pretence */
	NHG_FIB_FORGOTTEN,
	/* a request is on its way, or could not be handed over */
	NHG_FIB_SENT,
	NHG_FIB_NOT_SENT,
	/* the dataplane took a request before the last one, whose answer is to come */
	NHG_FIB_TAKEN_BEFORE,
	/* the answer to the last request */
	NHG_FIB_ACCEPTED,
	NHG_FIB_REFUSED,
};
#define NHG_FIB_EVENTS (NHG_FIB_REFUSED + 1)

/* What is left to do after an event. */
enum nhg_fib_action {
	NHG_FIB_NOTHING,
	/* send the group as it is now */
	NHG_FIB_SEND,
	/* tell who waits for it that the group is in the dataplane */
	NHG_FIB_TELL_INSTALLED,
	/* tell that it is not */
	NHG_FIB_TELL_FAILED,
};

/*
 * Take the state over an event. usable: the group can be sent as it is now,
 * asked for when it is wanted, with other members and at an answer. named: the last request named
 * the members the group has now, asked for at an answer.
 */
extern enum nhg_fib_action nhg_fib_step(struct nhg_fib_state *state, enum nhg_fib_event event,
					bool usable, bool named);

/*
 * The group gets other members. Whether the ones it had are kept beside them:
 * they are what the kernel forwards by until it takes the others, and for good
 * when it refuses them. state: before the exchange. keeps: some are kept already,
 * which are older and stay.
 */
extern bool nhg_fib_keeps(const struct nhg_fib_state *state, bool keeps);

/* Whether the kept members are not what the kernel has any more, after an event */
extern bool nhg_fib_kept_end(enum nhg_fib_event event);

/* The last request named exactly these members. */
extern bool nhg_fib_named(const struct nhg_fib *fib, const struct nhg_fib_member *members,
			  uint16_t count);

/* The last request named this member as it is now. */
extern bool nhg_fib_names(const struct nhg_fib *fib, uint32_t id, uint64_t request);

/*
 * These members are what is left of the ones the last request named, after
 * the kernel dropped the others by itself. dropped: the kernel does that with
 * the nexthop of this id.
 */
extern bool nhg_fib_left(const struct nhg_fib *fib, const struct nhg_fib_member *members,
			 uint16_t count, bool (*dropped)(uint32_t id));

/* The members of the next request: those that were in the group all the time stay so. */
extern void nhg_fib_hold(const struct nhg_fib *fib, struct nhg_fib_member *members, uint16_t count);

/* The kernel took the last request. members: those as they are now. */
extern void nhg_fib_taken(struct nhg_fib *fib, const struct nhg_fib_member *members,
			  uint16_t count);

/*
 * The kernel dropped nexthops. Whether it has the group still, without a gap
 * since it took it.
 */
extern bool nhg_fib_holds(struct nhg_fib *fib, bool (*dropped)(uint32_t id));

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_NHG_FIB_H */
