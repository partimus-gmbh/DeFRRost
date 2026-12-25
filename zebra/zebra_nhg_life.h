// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The owner of a daemon's nexthop group, without I/O.
 *
 * A daemon says the list of members, and a route names the group by its
 * number. The group's entry alone says the rest, here:
 * - how long it lives: nhg_life_step(). A route that waits in the queue has
 *   no reference on it yet. So the daemon's hold does not end with its word,
 *   but once no route waits any more ("ending").
 * - which members are used: nhg_member_used(). One that cannot be used stays
 *   in the list, so it needs nobody to say it again when it can.
 * - whether its routes are told of a change: nhg_life_tells().
 * Everybody else reads the group: the decision of a route takes the members as
 * they are and changes none.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_NHG_LIFE_H
#define _ZEBRA_NHG_LIFE_H

#include <zebra.h>

#ifdef __cplusplus
extern "C" {
#endif

enum nhg_life {
	/* there is no group under the number */
	NHG_LIFE_NONE = 0,
	/* a session of the daemon holds it */
	NHG_LIFE_HELD,
	/* the daemon let go or is gone, routes that wait may still name it */
	NHG_LIFE_ENDING,
	/* routes alone hold it */
	NHG_LIFE_RELEASED,
	/* nobody does: the dataplane has it for some time still */
	NHG_LIFE_PARKED,
};
#define NHG_LIVES (NHG_LIFE_PARKED + 1)

enum nhg_life_event {
	/* the daemon says the group */
	NHG_LIFE_SAID = 0,
	/* the daemon deletes it */
	NHG_LIFE_DELETED,
	/* the session that holds it ended, perhaps while its word waited */
	NHG_LIFE_SESSION_ENDED,
	/* no route waits any more that could name a group which is ending */
	NHG_LIFE_SETTLED,
	/* a route takes it */
	NHG_LIFE_TAKEN,
	/* the last route left it */
	NHG_LIFE_LEFT,
	/* the time is over that the dataplane had it for */
	NHG_LIFE_EXPIRED,
};
#define NHG_LIFE_EVENTS (NHG_LIFE_EXPIRED + 1)

/*
 * The group's life after an event. routes: one is on it, behind the event.
 * dataplane: it has an object under the number, or a request is on its way.
 */
extern enum nhg_life nhg_life_step(enum nhg_life life, enum nhg_life_event event, bool routes,
				   bool dataplane);

/* The daemon's reference is on it */
extern bool nhg_life_is_held(enum nhg_life life);

/*
 * Whether a member that names its L3 instance is used. way: the instance is up,
 * has the VNI that the member names, and has an SVI. held: bgpd itself has the
 * VTEP in that instance, for the segment. rmac: with a router MAC. Who holds the
 * group, and whether that session is open, does not matter.
 */
extern bool nhg_member_used(bool way, bool held, bool rmac);

/*
 * Whether the routes on the group are decided and written again. could, can:
 * a member of it was used, is used. same: these are the same members, by the
 * same interfaces. by_object: the routes go by the number of an object that
 * the dataplane has, else each carries the members itself.
 */
extern bool nhg_life_tells(bool could, bool can, bool same, bool by_object);

/*
 * The references that a group with refs of its own has on a nexthop: one for
 * each of them, and one for as long as it has the nexthop as a member. A group
 * whose members are exchanged gives and takes the difference.
 */
extern uint32_t nhg_member_refs(bool member, uint32_t refs);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_NHG_LIFE_H */
