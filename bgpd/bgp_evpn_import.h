// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which walk over the EVPN table gives a bridge domain or a tenant the routes that
 * bgpd holds already.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_EVPN_IMPORT_H
#define _FRR_BGP_EVPN_IMPORT_H

#include "typesafe.h"

/*
 * A bridge domain that goes live, a tenant that gets its L3VNI, or one of them that
 * gets other import route targets, needs the routes that came before: it is a
 * member. A route that comes, changes or goes finds them by itself, also those that
 * still need the others. So a walk owes a member the routes it finds from its first
 * step to its last, and nothing else:
 *
 * - a walk serves all the members that wait when it begins, however many there are;
 * - one that asks later, or asks again with other route targets, waits for the
 *   next walk: this one has passed routes that it needs;
 * - one that ends or leaves EVPN is out of both. A walk that has nobody left to
 *   serve is over;
 * - the member knows whose walk it waits for, and one that asks another instance
 *   leaves the one before.
 *
 * No function here reads a table or sets a timer: bgp_evpn.c does what
 * evpn_import_next() says.
 */

enum evpn_import_state {
	/* it has all routes, or is not live */
	EVPN_IMPORT_DONE = 0,
	/* for the begin of the next walk */
	EVPN_IMPORT_WAITS,
	/* by the walk that is on its way */
	EVPN_IMPORT_WALKED,
};

PREDECL_DLIST(evpn_import_list);

/* The part of a bridge domain or a tenant in it. Zeroed is EVPN_IMPORT_DONE. */
struct evpn_import_member {
	enum evpn_import_state state;
	/* whose walk it is, NULL while it is EVPN_IMPORT_DONE */
	struct evpn_import *import;
	struct evpn_import_list_item item;
};

DECLARE_DLIST(evpn_import_list, struct evpn_import_member, item);

/* Those that need routes of an EVPN instance. */
struct evpn_import {
	struct evpn_import_list_head waits;
	struct evpn_import_list_head walked;
	/* a walk has begun and is not over */
	bool walking;
	/* how many have begun */
	uint64_t walks;
};

/* What is to be done. */
enum evpn_import_next {
	/* nothing */
	EVPN_IMPORT_REST = 0,
	/* begin a walk at the first route: evpn_import_begin() */
	EVPN_IMPORT_BEGIN,
	/* go on where the walk stopped, evpn_import_end() behind the last route */
	EVPN_IMPORT_GO_ON,
};

extern void evpn_import_init(struct evpn_import *import);
/* All members have left. */
extern void evpn_import_fini(struct evpn_import *import);

/* The member needs all routes of import for the route targets it has now. */
extern void evpn_import_ask(struct evpn_import *import, struct evpn_import_member *member);
/* It needs none any more, of whatever instance. */
extern void evpn_import_leave(struct evpn_import_member *member);
extern void evpn_import_leave_all(struct evpn_import *import);

extern enum evpn_import_next evpn_import_next(const struct evpn_import *import);
extern void evpn_import_begin(struct evpn_import *import);
extern void evpn_import_end(struct evpn_import *import);

/*
 * In how many milliseconds a walk that is due begins: the last one took took_us of
 * the time of bgpd and was over since_us ago. A commit and a start of zebra bring
 * members one behind the other, so the first walk waits a moment for them. Where they
 * come for longer than a walk takes, the walks have a fifth of the time, and the
 * members that come between two of them share one. The pause is a second at most, also with
 * a table that takes long to read. One that asks during a walk waits for the rest of it
 * first: a walk passes each route once and takes nobody in, so it ends whoever asks.
 */
extern uint32_t evpn_import_pause_ms(uint64_t took_us, uint64_t since_us);

/* How many members do not have all routes yet. */
extern size_t evpn_import_open(const struct evpn_import *import);

#endif /* _FRR_BGP_EVPN_IMPORT_H */
