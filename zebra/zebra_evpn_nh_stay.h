// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How long the neighbor of a tunnel endpoint stays on a single VXLAN device,
 * decided without I/O.
 *
 * The next hops of the tenants use it. When the last one of them has gone, the
 * kernel can still have a route by it: it refused the next route, or the delete
 * did not reach it. Such a route ends with its next hop object, which zebra
 * takes away one keep-time (nexthop-group keep-time) after its last use. So the
 * neighbor stays for the keep-time and some seconds behind its last user. A
 * neighbor of an earlier zebra is inherited: the routes of that one can go by it
 * until this one sweeps them, at its start or behind the time that a graceful
 * restart gives (-K). So it stays as long behind the sweep, until a next hop uses
 * it.
 *
 * What is not promised: a route that has no next hop object of zebra (the kernel
 * has none, or zebra makes them for daemons alone) and that the kernel did not
 * let go stays without its neighbor behind that time. A first configuration that
 * comes behind the time of an inherited one, which is that of the default keep-time
 * then, finds it no more.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_NH_STAY_H
#define _ZEBRA_EVPN_NH_STAY_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Behind the keep-time, in seconds: the object and its routes go first */
#define SVD_NH_STAYS_BEHIND 10

/* A neighbor. Neither used nor waiting nor inherited: there is none */
struct svd_nh_stay {
	/* the next hops of tenants that use it */
	uint32_t users;
	/* of the monotonic clock, in microseconds: when it goes. 0: no time runs */
	int64_t until;
	/*
	 * No earlier than this, for those that left and for the sweep: each can have left a
	 * route behind, and the keep-time can have been another one then. 0: none has since
	 * the device came up
	 */
	int64_t least;
	/* an earlier zebra wrote it, and no next hop has used it since. No time runs before the sweep */
	bool inherited;
};

enum svd_nh_event_kind {
	/* a next hop begins to use it, or one of its users ends */
	SVD_NH_EV_USED,
	SVD_NH_EV_LEFT,
	/* the kernel has it from an earlier zebra, and this one knows of no neighbor there */
	SVD_NH_EV_FOUND,
	/* the routes of an earlier zebra are swept */
	SVD_NH_EV_SWEPT,
	/* the first configuration is read: the keep-time is the configured one from then on */
	SVD_NH_EV_CONFIG_READ,
	/* the time it waits for can be over */
	SVD_NH_EV_CLOCK,
	/* the device goes down or ends, and the kernel's neighbors and routes there with it */
	SVD_NH_EV_DEVICE_ENDS,
};

struct svd_nh_event {
	enum svd_nh_event_kind kind;
	/* of the monotonic clock, in microseconds */
	int64_t now;
	/* when the routes of an earlier zebra were swept, on the same clock. 0: not yet */
	int64_t swept;
	/* the keep-time of next hop groups as it is set now, in seconds */
	uint32_t keep;
	/* SVD_NH_EV_LEFT: the device is there and up */
	bool device_up;
};

enum svd_nh_do {
	SVD_NH_DO_NOTHING,
	/* it waits for until, which is new */
	SVD_NH_DO_WAIT,
	/* it waits no more, it is used */
	SVD_NH_DO_WAIT_NO_MORE,
	/* it goes, and its row in the kernel with it */
	SVD_NH_DO_END,
};

extern enum svd_nh_do svd_nh_step(struct svd_nh_stay *stay, const struct svd_nh_event *ev);

/* The seconds it still stays, rounded up. 0: no time runs, or it is over */
extern uint32_t svd_nh_left(const struct svd_nh_stay *stay, int64_t now);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_NH_STAY_H */
