// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the node that serves a port-active segment gives it to another one
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_rise.h"
#include "zebra/zebra_evpn_mh_yield.h"

/* What is heard on the link. No answer of the kernel is none of the host */
static void yield_listen(struct zevpn_yield *yield, const struct zevpn_yield_facts *facts,
			 int64_t now)
{
	if (!facts->hear_each_other) {
		yield->heard_since = 0;
		return;
	}
	if (!yield->heard_since)
		yield->heard_since = now;
	if (now - yield->heard_since >= ZEVPN_RISE_SETTLES) {
		yield->heard = true;
		yield->gave = false;
	}
}

enum zevpn_yield_does zevpn_yield_step(struct zevpn_yield *yield,
				       const struct zevpn_yield_facts *facts, int64_t now,
				       int64_t *look_at)
{
	const bool closed = yield->closes && facts->shut;

	*look_at = 0;
	if (!facts->whole || !facts->link || !(facts->lacp || facts->unknown)) {
		*yield = (struct zevpn_yield){};
		return ZEVPN_YIELD_STAYS;
	}
	yield_listen(yield, facts, now);
	if (facts->came)
		yield->gave = false;
	if (!facts->up) {
		yield->closes = false;
		return ZEVPN_YIELD_STAYS;
	}
	if (!facts->unknown)
		yield->closes = yield->heard && !facts->hear_each_other;
	yield->closes &= facts->elected && facts->other && !yield->gave;
	if (yield->closes && closed) {
		yield->closes = false;
		yield->gave = true;
		return ZEVPN_YIELD_GOES;
	}
	if (yield->heard_since && (!yield->heard || yield->gave))
		*look_at = yield->heard_since + ZEVPN_RISE_SETTLES;
	else if (facts->unknown || (yield->heard && facts->elected && facts->other))
		*look_at = now + ZEVPN_YIELD_LOOK;
	return yield->closes ? ZEVPN_YIELD_CLOSES : ZEVPN_YIELD_STAYS;
}

bool zevpn_yield_stays_away(const struct zevpn_yield *yield, bool other)
{
	return yield->gave && other;
}
