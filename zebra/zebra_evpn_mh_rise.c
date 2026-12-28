// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the port of a segment counts as up behind a link that came
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_rise.h"

bool zevpn_rise_step(struct zevpn_rise *rise, const struct zevpn_rise_facts *facts, int64_t now,
		     int64_t *look_at)
{
	*look_at = 0;
	if (!facts->link) {
		*rise = (struct zevpn_rise){};
		return false;
	}
	if (!rise->since)
		rise->since = now;
	if (!(facts->waits || facts->unknown) || !facts->other || facts->distributes ||
	    now - rise->since >= ZEVPN_RISE_WAIT)
		rise->up = true;
	if (rise->up)
		rise->since = 0;
	else
		*look_at = rise->since + ZEVPN_RISE_WAIT;
	if (*look_at && facts->unknown)
		*look_at = MIN(*look_at, now + ZEVPN_RISE_ASK);
	return rise->up;
}

enum zapi_evpn_es_link zevpn_rise_says(const struct zevpn_rise *rise, bool serves)
{
	if (serves)
		return ZAPI_EVPN_ES_UP;
	return rise->since ? ZAPI_EVPN_ES_WAITS : ZAPI_EVPN_ES_DOWN;
}
