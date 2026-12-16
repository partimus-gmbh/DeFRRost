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
	/* Cannot go on the wire at all. */
	KEY_UNUSABLE,
	/* Its accept period has closed; it can never verify anything again. */
	KEY_CLOSED,
	/* Acceptable now, so the data plane needs it now. */
	KEY_LIVE,
	/* Its accept period has not opened yet; it is a future rollover. */
	KEY_FUTURE,
};

static enum key_class key_classify(const struct bfd_dplane_key_view *key, time_t now)
{
	if (!key->usable)
		return KEY_UNUSABLE;
	if (key_range_holds(&key->accept, now))
		return KEY_LIVE;
	if (key->accept.start > now)
		return KEY_FUTURE;
	return KEY_CLOSED;
}

/*
 * Two passes, because the message holds fewer keys than a chain may.
 *
 * A key that is acceptable now is one the data plane needs to verify the
 * packets arriving at it, so those go in first and cannot be displaced.
 * Whatever room is left goes to the keys the chain has yet to roll on to,
 * in chain order, so the next handover is covered before a distant one.
 * Taking the list as it comes would let key ids that sorted early spend
 * every slot on rollovers years away.
 */
size_t bfd_dplane_keys_choose(const struct bfd_dplane_key_view *keys, size_t nkeys, size_t signing,
			      time_t now, size_t slots, size_t *chosen, bool *truncated)
{
	static const enum key_class passes[] = { KEY_LIVE, KEY_FUTURE };
	size_t count = 0;

	*truncated = false;
	for (size_t pass = 0; pass < array_size(passes); pass++)
		for (size_t i = 0; i < nkeys; i++) {
			if (key_classify(&keys[i], now) != passes[pass])
				continue;
			if (count == slots) {
				*truncated = true;
				return count;
			}
			chosen[count++] = i;
		}
	return count;
}
