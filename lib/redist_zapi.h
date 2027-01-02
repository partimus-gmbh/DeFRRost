// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a client of redistribution takes back when a zebra comes back, without I/O.
 *
 * A client keeps the routes that zebra gave it when the session ends, and what it
 * asked for. The next session asks again, and zebra gives what it has. What it does
 * not give again is gone, but zebra does not say so: it says when a request has been
 * given everything (ZEBRA_REDISTRIBUTE_SNAPSHOT_DONE).
 *
 * Each route carries the number of the session that gave it last. When all requests
 * of a VRF and a family have their end, a route with another number is taken back
 * (zapi_told_ends()). Not at the end of one request: a prefix can come from another
 * source than before, and be given by a request that is still to be answered.
 *
 * A request that the client takes back meanwhile is answered all the same. When the
 * session ends before the answers are there nothing is taken back, the routes keep
 * their number and the next session asks again.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_REDIST_ZAPI_H
#define _FRR_REDIST_ZAPI_H

#include "lib/route_types.h"
#include "lib/vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The type of the request for the default route, whatever its source is. */
#define ZAPI_REDIST_DEFAULT ZEBRA_ROUTE_MAX

struct zapi_redist_request {
	vrf_id_t vrf_id;
	afi_t afi;
	int type;
	unsigned short instance;
};

/* The requests of a session that zebra has not given everything yet, a darr. */
struct zapi_redist_waits {
	struct zapi_redist_request *requests;
};

/* The session that began asks for this again. */
extern void zapi_redist_asked(struct zapi_redist_waits *waits,
			      const struct zapi_redist_request *request);
/*
 * zebra has given everything for the request. Whether all is there now that the
 * client asked for again in the VRF and the family.
 */
extern bool zapi_redist_given(struct zapi_redist_waits *waits,
			      const struct zapi_redist_request *request);
/* The session ended. */
extern void zapi_redist_lost(struct zapi_redist_waits *waits);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_REDIST_ZAPI_H */
