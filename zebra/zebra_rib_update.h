// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The book of scheduled RIB updates, without I/O.
 *
 * rib_update() schedules one deferred walk of every RIB table per kind of
 * event. Requests of the same kind that arrive before the walk runs join
 * the walk that waits. Each request names the route types it needs walked
 * (one type, or ZEBRA_ROUTE_ALL); the book says what the waiting walk
 * covers.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_RIB_UPDATE_H
#define _ZEBRA_RIB_UPDATE_H

#include "lib/route_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A set of route types, one bit per type */
typedef uint64_t rib_update_types_t;

static_assert(ZEBRA_ROUTE_MAX < 64, "a set of route types must fit rib_update_types_t");

/* The types of one request: the type alone, every type for ZEBRA_ROUTE_ALL */
extern rib_update_types_t rib_update_types_of(int type);

/* Whether a walk of types visits a route of type re_type */
extern bool rib_update_types_has(rib_update_types_t types, int re_type);

/* The walk of one kind of event, while it waits to run */
struct rib_update_pending {
	bool scheduled;
	rib_update_types_t types;
};

/*
 * A request for a walk of type: true when no walk of its kind waits, so
 * the caller schedules one. The walk that waits visits every type asked
 * for since it was scheduled: a later request never narrows or drops what
 * an earlier one asked, nor is it dropped itself.
 */
extern bool rib_update_request(struct rib_update_pending *pending, int type);

/* The walk runs: the types it visits. Nothing waits after it. */
extern rib_update_types_t rib_update_run(struct rib_update_pending *pending);

/* The waiting walk is cancelled */
extern void rib_update_cancel(struct rib_update_pending *pending);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_RIB_UPDATE_H */
