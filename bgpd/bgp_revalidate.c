// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frrevent.h"

#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_revalidate.h"

DEFINE_MTYPE(BGPD, BGP_REVALIDATE, "BGP prefix revalidation");

struct bgp_revalidate_rec {
	struct bgp *bgp;
	struct prefix prefix;
	afi_t afi;
	safi_t safi;
	bgp_revalidate_fn fn;
};

static void bgp_revalidate_run(struct event *event)
{
	struct bgp_revalidate_rec *rec = EVENT_ARG(event);

	rec->fn(rec->bgp, rec->afi, rec->safi, &rec->prefix);
	XFREE(MTYPE_BGP_REVALIDATE, rec);
}

void bgp_revalidate_prefix(struct bgp *bgp, afi_t afi, safi_t safi, const struct prefix *p,
			   bgp_revalidate_fn fn)
{
	struct bgp_revalidate_rec *rec;

	rec = XCALLOC(MTYPE_BGP_REVALIDATE, sizeof(*rec));
	rec->bgp = bgp;
	rec->prefix = *p;
	rec->afi = afi;
	rec->safi = safi;
	rec->fn = fn;
	event_add_event(bm->master, bgp_revalidate_run, rec, 0, &bgp->t_revalidate[afi][safi]);
}

void bgp_revalidate_end(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi)
		event_cancel(&bgp->t_revalidate[afi][safi]);
}
