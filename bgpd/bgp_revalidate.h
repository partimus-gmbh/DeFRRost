// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The revalidation of single prefixes of an instance and family: a module
 * that learns that its answer for a prefix may have changed (RPKI) gives
 * the prefix here, and its callback runs for it from an event of the
 * instance and family.
 */

#ifndef _FRR_BGP_REVALIDATE_H
#define _FRR_BGP_REVALIDATE_H

#include "memory.h"
#include "prefix.h"

#include "bgpd/bgpd.h"

DECLARE_MTYPE(BGP_REVALIDATE);

typedef void (*bgp_revalidate_fn)(struct bgp *bgp, afi_t afi, safi_t safi, const struct prefix *p);

/* fn runs for p of bgp, afi and safi from an event. */
extern void bgp_revalidate_prefix(struct bgp *bgp, afi_t afi, safi_t safi, const struct prefix *p,
				  bgp_revalidate_fn fn);
/* bgp ends: no revalidation of it runs any more. */
extern void bgp_revalidate_end(struct bgp *bgp);

#endif /* _FRR_BGP_REVALIDATE_H */
