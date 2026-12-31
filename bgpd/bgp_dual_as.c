// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * dual-as: a neighbor expects the configured local AS or the one of the
 * instance, and "Bad Peer AS" tells that it is the other one (RFC 7705 section
 * 3.3 allows either, section 4.2 has the fallback).
 *
 * A neighbor can have two connections at a time, one that each router opened,
 * and each has an OPEN of its own. Which of them ends first, and whether its
 * refusal is still read, is decided by the collision (RFC 4271 section 6.8)
 * and by the time the messages need. So a refusal counts on either connection,
 * and it is one about the AS of the OPEN that was refused: the first one with
 * the AS in use changes it, a second one with the same AS says nothing new,
 * and neither does one that comes when the next attempt has begun.
 */

#include <zebra.h>

#include "bgpd/bgp_dual_as.h"

static bool bgp_dual_as_has(const struct bgp_dual_as *dual, as_t as)
{
	return as == dual->configured || as == dual->instance;
}

as_t bgp_dual_as_refused(const struct bgp_dual_as *dual, as_t opened, bool established)
{
	/* the session has the AS that its OPEN carried until it ends */
	if (established || opened != dual->in_use)
		return dual->in_use;

	return opened == dual->instance ? dual->configured : dual->instance;
}

as_t bgp_dual_as_session(const struct bgp_dual_as *dual, as_t opened)
{
	/* neither of the two: configured anew since that OPEN */
	return bgp_dual_as_has(dual, opened) ? opened : dual->in_use;
}
