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
	/* the dataplane dropped the object */
	NHG_FIB_LOST,
	/* what was sent and answered so far was a pretence */
	NHG_FIB_FORGOTTEN,
	/* a request is on its way, or could not be handed over */
	NHG_FIB_SENT,
	NHG_FIB_NOT_SENT,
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
 * asked for when it is wanted and at an answer. named: the last request named
 * the members the group has now, asked for at an answer.
 */
extern enum nhg_fib_action nhg_fib_step(struct nhg_fib_state *state, enum nhg_fib_event event,
					bool usable, bool named);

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
 * Another entry has the id from now on: what the dataplane has under it, and
 * what became of the routes by it, is the same. An answer to a request before
 * is not the new entry's.
 */
extern void nhg_fib_take_over(struct nhg_fib *fib, struct nhg_fib *before);

/*
 * The kernel dropped nexthops. Whether it has the group still, without a gap
 * since it took it.
 */
extern bool nhg_fib_holds(struct nhg_fib *fib, bool (*dropped)(uint32_t id));

/* A member of a daemon's group: does the daemon need this next hop for something? */
struct nhg_kept_member {
	uint32_t id;
	bool held;
};

/*
 * A daemon does not need the next hop of the member gone any more. What is
 * left of a group that has it: gone is taken out of members, which stay in
 * their order, and the number of those left is returned, count when the group
 * stays as it is.
 *
 * said: a session of the daemon holds the group. Then its members are what the
 * daemon says and nothing else. used: a route is on it. A group that is only
 * kept for its routes goes on without a member that the daemon has let go, as
 * long as there is another one that the daemon holds.
 */
extern uint16_t nhg_kept_left(bool said, bool used, struct nhg_kept_member *members,
			      uint16_t count, uint32_t gone);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_NHG_FIB_H */
