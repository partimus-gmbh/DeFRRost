// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_DUAL_AS_H
#define _FRR_BGP_DUAL_AS_H

#include "lib/asn.h"

/* The two AS numbers that a neighbor with dual-as may expect, and the one in use. */
struct bgp_dual_as {
	/* the local-as as configured */
	as_t configured;
	/* the AS of the instance */
	as_t instance;
	/* the one that the next OPEN carries */
	as_t in_use;
};

/*
 * The AS in use after the neighbor has refused an OPEN ("Bad Peer AS") that
 * carried opened, on either of its connections. established: the neighbor has
 * a session.
 */
extern as_t bgp_dual_as_refused(const struct bgp_dual_as *dual, as_t opened, bool established);

/* The AS in use once a connection whose OPEN carried opened is the session. */
extern as_t bgp_dual_as_session(const struct bgp_dual_as *dual, as_t opened);

#endif /* _FRR_BGP_DUAL_AS_H */
