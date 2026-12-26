// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How a node tells the host of an Ethernet segment to use another node
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_signal.h"

void zevpn_signal_found(struct zevpn_signal *signal, bool held)
{
	*signal = (struct zevpn_signal){ .down = held };
}

/* Nobody answers. Returns when that is long enough, 0: it is, or somebody does */
static int64_t signal_listen(struct zevpn_signal *signal, const struct zevpn_signal_facts *facts,
			     int64_t now)
{
	if (signal->down)
		return 0;
	if (!facts->link || facts->partner) {
		signal->silent_since = 0;
		return 0;
	}
	if (!signal->silent_since)
		signal->silent_since = now;
	if (now - signal->silent_since < ZEVPN_SIGNAL_SILENT)
		return signal->silent_since + ZEVPN_SIGNAL_SILENT;
	signal->down = true;
	signal->silent_since = 0;
	return 0;
}

struct zevpn_signal_wish zevpn_signal_step(struct zevpn_signal *signal,
					   const struct zevpn_signal_facts *facts, int64_t now)
{
	bool whole = facts->whole_here && facts->whole_there;
	struct zevpn_signal_wish wish = { .short_timeout = whole && facts->lacp };

	if (!whole || facts->any_open) {
		*signal = (struct zevpn_signal){};
		return wish;
	}
	if (!facts->lacp) {
		*signal = (struct zevpn_signal){};
		wish.down = true;
		return wish;
	}
	/* also beside links that are down: whoever sets one up finds the sign there */
	wish.out_of_sync = true;
	wish.look_at = signal_listen(signal, facts, now);
	wish.down = signal->down;
	return wish;
}
