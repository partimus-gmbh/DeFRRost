// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a client of redistribution takes back when a zebra comes back, without I/O
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "redist_zapi.h"

static bool same_table(const struct zapi_redist_request *a, const struct zapi_redist_request *b)
{
	return a->vrf_id == b->vrf_id && a->afi == b->afi;
}

/* The place of the request among those that wait, -1 for none. */
static int waits_at(const struct zapi_redist_waits *waits,
		    const struct zapi_redist_request *request)
{
	const struct zapi_redist_request *each;

	darr_foreach_p (waits->requests, each)
		if (same_table(each, request) && each->type == request->type &&
		    each->instance == request->instance)
			return each - waits->requests;
	return -1;
}

void zapi_redist_asked(struct zapi_redist_waits *waits, const struct zapi_redist_request *request)
{
	if (waits_at(waits, request) < 0)
		*darr_append(waits->requests) = *request;
}

bool zapi_redist_given(struct zapi_redist_waits *waits, const struct zapi_redist_request *request)
{
	const struct zapi_redist_request *each;
	int at = waits_at(waits, request);

	if (at < 0)
		return false;
	darr_remove(waits->requests, at);
	darr_foreach_p (waits->requests, each)
		if (same_table(each, request))
			return false;
	return true;
}

void zapi_redist_lost(struct zapi_redist_waits *waits)
{
	darr_free(waits->requests);
}
