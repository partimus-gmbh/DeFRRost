// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How a node tells the host of an Ethernet segment to use another node
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_signal.h"

void zevpn_signal_found(struct zevpn_signal *signal, enum zevpn_signal_hold hold)
{
	const bool found = hold == ZEVPN_SIGNAL_HOLD_FOUND;

	*signal = (struct zevpn_signal){ .given = hold != ZEVPN_SIGNAL_HOLD_NONE,
					 .down = found,
					 .given_up = found };
}

/*
 * Whether somebody answers, where the links are to go down if not. Returns when to ask again,
 * 0: with the next fact. That a host ends its LACP and keeps its link is no event, so it is
 * also asked again while one answers.
 */
static int64_t signal_listen(struct zevpn_signal *signal, const struct zevpn_signal_facts *facts,
			     int64_t now)
{
	const bool asked = facts->lacp_known && facts->silent_down && facts->link;

	if (signal->down)
		return 0;
	if (!asked || facts->partner) {
		signal->silent_since = 0;
		return asked ? now + ZEVPN_SIGNAL_SILENT : 0;
	}
	if (!signal->silent_since)
		signal->silent_since = now;
	if (now - signal->silent_since < ZEVPN_SIGNAL_SILENT)
		return signal->silent_since + ZEVPN_SIGNAL_SILENT;
	signal->down = signal->given_up = true;
	signal->silent_since = 0;
	return 0;
}

struct zevpn_signal_wish zevpn_signal_step(struct zevpn_signal *signal,
					   const struct zevpn_signal_facts *facts, int64_t now)
{
	const bool shared = !facts->whole_here || facts->there == ZEVPN_SIGNAL_THERE_SHARED;
	struct zevpn_signal_wish wish = { .short_timeout = !shared && facts->lacp };

	if (shared || facts->any_open)
		signal->given = false;
	else if (facts->there == ZEVPN_SIGNAL_THERE_WHOLE && facts->all_closed)
		signal->given = true;
	wish.known = shared || facts->any_open || signal->given;
	if (!signal->given) {
		*signal = (struct zevpn_signal){};
		return wish;
	}
	if (!facts->lacp) {
		signal->silent_since = 0;
		signal->down |= facts->link || facts->had_link;
		wish.down = signal->down;
		return wish;
	}
	/* the bond speaks LACP now and went down when it did not, or nobody asks for that any more */
	if (facts->lacp_known && !(signal->given_up && facts->silent_down))
		signal->down = signal->given_up = false;
	/* also beside links that are down: whoever sets one up finds the sign there */
	wish.out_of_sync = true;
	wish.look_at = signal_listen(signal, facts, now);
	wish.down = signal->down;
	return wish;
}

bool zevpn_signal_out(const struct zevpn_signal *signal, const struct zevpn_signal_wish *wish,
		      const struct zevpn_signal_seen *seen)
{
	if (!signal->given)
		return false;
	if (wish->down)
		return seen->down;
	return wish->out_of_sync ? seen->rows : seen->no_link;
}

enum zevpn_signal_hears zevpn_signal_hears(bool said, bool unread)
{
	if (said)
		return ZEVPN_SIGNAL_HEARS_HOST;
	return unread ? ZEVPN_SIGNAL_HEARS_NOT_KNOWN : ZEVPN_SIGNAL_HEARS_NOBODY;
}

bool zevpn_serves_step(struct zevpn_serves *serves, const struct zevpn_serves_facts *facts,
		       int64_t now, int64_t *look_at)
{
	const bool held = facts->whole_here && facts->down && !facts->other;

	*look_at = 0;
	if (!facts->whole_here || facts->link || facts->other || held)
		serves->rises_until = 0;
	else if (serves->held)
		serves->rises_until = now + ZEVPN_SIGNAL_RISES;
	else if (now >= serves->rises_until)
		serves->rises_until = 0;
	serves->held = held;
	*look_at = serves->rises_until;
	return facts->link || held || serves->rises_until;
}
