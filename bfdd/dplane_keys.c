// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The keys the BFD data plane is sent, see dplane_keys.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/keychain_time.h"

#include "dplane_keys.h"

/* How a key stands relative to the moment it is being offloaded. */
enum key_class {
	/* Cannot go on the wire at all, or neither signs nor verifies again. */
	KEY_LEFT_OUT,
	/* Signs or verifies now, so the data plane needs it now. */
	KEY_LIVE,
	/* Signs or verifies from a later second on: a future rollover. */
	KEY_FUTURE,
};

/* Whether the span holds at a second after now (and not at now). */
static bool key_range_opens(const struct key_range *range, time_t now)
{
	return !key_range_holds(range, now) && key_range_next_change(range, now) != 0;
}

/*
 * The data plane signs and verifies, so a key counts for both: it is
 * needed while software signs with it or a peer's packet may carry it.
 */
static enum key_class key_classify(const struct bfd_dplane_key_view *key, time_t now)
{
	if (!key->usable)
		return KEY_LEFT_OUT;
	if (key_range_holds(&key->send, now) || key_range_holds(&key->accept, now))
		return KEY_LIVE;
	if (key_range_opens(&key->send, now) || key_range_opens(&key->accept, now))
		return KEY_FUTURE;
	return KEY_LEFT_OUT;
}

/*
 * Passes, because the message holds fewer keys than a chain may.
 *
 * The key software signs with now goes first: the data plane signs with
 * it. Then the other keys that sign or verify now, which the data plane
 * needs for the packets arriving at it; they cannot be displaced. Whatever
 * room is left goes to the keys the chain has yet to roll on to, in chain
 * order, so the next handover is covered before a distant one. Taking the
 * list as it comes would let key ids that sorted early spend every slot
 * on rollovers years away.
 */
size_t bfd_dplane_keys_choose(const struct bfd_dplane_key_view *keys, size_t nkeys, size_t signing,
			      time_t now, size_t slots, size_t *chosen, bool *truncated)
{
	static const enum key_class passes[] = { KEY_LIVE, KEY_FUTURE };
	bool signs = signing < nkeys && key_classify(&keys[signing], now) == KEY_LIVE;
	size_t count = 0;

	*truncated = false;
	if (signs) {
		if (!slots) {
			*truncated = true;
			return 0;
		}
		chosen[count++] = signing;
	}
	for (size_t pass = 0; pass < array_size(passes); pass++)
		for (size_t i = 0; i < nkeys; i++) {
			if ((signs && i == signing) || key_classify(&keys[i], now) != passes[pass])
				continue;
			if (count == slots) {
				*truncated = true;
				return count;
			}
			chosen[count++] = i;
		}
	return count;
}
