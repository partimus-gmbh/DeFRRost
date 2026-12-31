// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the port of a segment counts as up behind a link that came
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if_bonding.h>

#include "zebra/zebra_evpn_mh_rise.h"

bool zevpn_rise_hear_each_other(uint8_t own, uint8_t host)
{
	return !CHECK_FLAG(own | host, LACP_STATE_DEFAULTED | LACP_STATE_EXPIRED);
}

/* Since when something is so, 0: it is not */
static void rise_since(int64_t *since, bool is_so, int64_t now)
{
	if (!is_so)
		*since = 0;
	else if (!*since)
		*since = now;
}

/* Where one node serves the whole port, and another one does. */
static bool rise_whole(struct zevpn_rise *rise, const struct zevpn_rise_facts *facts, int64_t now)
{
	rise_since(&rise->heard_since, facts->hear_each_other && !facts->unknown, now);
	rise_since(&rise->unknown_since, facts->unknown, now);
	return facts->announced ||
	       (rise->heard_since && now - rise->heard_since >= ZEVPN_RISE_SETTLES) ||
	       (rise->unknown_since && now - rise->unknown_since >= ZEVPN_RISE_WAIT);
}

/* When to look again at a port that waits */
static int64_t rise_look_at(const struct zevpn_rise *rise, const struct zevpn_rise_facts *facts,
			    int64_t now)
{
	const bool late = now - rise->since >= ZEVPN_RISE_WAIT;
	int64_t at = now + (facts->unknown ? ZEVPN_RISE_ASK
			    : late	   ? ZEVPN_RISE_LOOK_LATER
					   : ZEVPN_RISE_LOOK);

	if (!facts->whole)
		return MIN(at, rise->since + ZEVPN_RISE_WAIT);
	if (rise->heard_since)
		at = MIN(at, rise->heard_since + ZEVPN_RISE_SETTLES);
	if (rise->unknown_since)
		at = MIN(at, rise->unknown_since + ZEVPN_RISE_WAIT);
	return at;
}

bool zevpn_rise_step(struct zevpn_rise *rise, const struct zevpn_rise_facts *facts, int64_t now,
		     int64_t *look_at)
{
	bool there;

	*look_at = 0;
	if (!facts->link || facts->held) {
		*rise = (struct zevpn_rise){};
		return false;
	}
	if (rise->up)
		return true;
	rise_since(&rise->since, true, now);
	if (facts->whole) {
		there = rise_whole(rise, facts, now);
	} else {
		rise->heard_since = rise->unknown_since = 0;
		there = facts->host_takes || now - rise->since >= ZEVPN_RISE_WAIT;
	}
	if (there || !(facts->waits || facts->unknown) || !facts->other) {
		*rise = (struct zevpn_rise){ .up = true };
		return true;
	}
	*look_at = rise_look_at(rise, facts, now);
	return false;
}

enum zapi_evpn_es_link zevpn_rise_says(const struct zevpn_rise *rise, bool serves, bool whole)
{
	if (serves)
		return ZAPI_EVPN_ES_UP;
	return rise->since && !whole ? ZAPI_EVPN_ES_WAITS : ZAPI_EVPN_ES_DOWN;
}
