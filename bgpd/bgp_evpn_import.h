// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which walk over the EVPN table gives a bridge domain the routes that bgpd
 * holds already.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_EVPN_IMPORT_H
#define _FRR_BGP_EVPN_IMPORT_H

#include "typesafe.h"

/*
 * A bridge domain that goes live or gets other import route targets needs the
 * routes that came before. A route that comes, changes or goes finds the bridge
 * domains by itself, also those that still need the others. So a walk owes a
 * bridge domain the routes it finds from its first step to its last, and
 * nothing else:
 *
 * - a walk serves all the bridge domains that wait when it begins, however many
 *   there are;
 * - one that asks later, or asks again with other route targets, waits for the
 *   next walk: this one has passed routes that it needs;
 * - one that ends or leaves EVPN is out of both. A walk that has nobody left to
 *   serve is over.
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

/* The part of a bridge domain in it. Zeroed is EVPN_IMPORT_DONE. */
struct evpn_import_member {
	enum evpn_import_state state;
	struct evpn_import_list_item item;
};

DECLARE_DLIST(evpn_import_list, struct evpn_import_member, item);

/* The bridge domains of an EVPN instance that need routes. */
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
/* The bridge domains have left. */
extern void evpn_import_fini(struct evpn_import *import);

/* The member needs all routes for the route targets it has now. */
extern void evpn_import_ask(struct evpn_import *import, struct evpn_import_member *member);
/* It needs none any more. */
extern void evpn_import_leave(struct evpn_import *import, struct evpn_import_member *member);
extern void evpn_import_leave_all(struct evpn_import *import);

extern enum evpn_import_next evpn_import_next(const struct evpn_import *import);
extern void evpn_import_begin(struct evpn_import *import);
extern void evpn_import_end(struct evpn_import *import);

/* How many bridge domains do not have all routes yet. */
extern size_t evpn_import_open(const struct evpn_import *import);

#endif /* _FRR_BGP_EVPN_IMPORT_H */
