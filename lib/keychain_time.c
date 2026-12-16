// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the keys of a key chain sign and verify, see keychain_time.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "keychain_time.h"
#include "linklist.h"

bool key_range_holds(const struct key_range *range, time_t now)
{
	if (range->start != 0 && now < range->start)
		return false;
	return range->end == -1 || now <= range->end;
}

time_t key_range_next_change(const struct key_range *range, time_t now)
{
	/* a span that ends before it starts never holds */
	if (range->start != 0 && range->end != -1 && range->end < range->start)
		return 0;
	if (range->start != 0 && now < range->start)
		return range->start;
	if (range->end != -1 && now <= range->end)
		return range->end + 1;
	return 0;
}

struct key *keychain_send_key_at(const struct keychain *keychain, time_t now,
				 bool (*usable)(const struct key *key))
{
	struct listnode *node;
	struct key *key;

	if (!keychain)
		return NULL;
	for (ALL_LIST_ELEMENTS_RO(keychain->key, node, key))
		if (key_range_holds(&key->send, now) && (!usable || usable(key)))
			return key;
	return NULL;
}

struct key *keychain_accept_key_at(const struct keychain *keychain, uint32_t id, bool exact,
				   time_t now)
{
	struct listnode *node;
	struct key *key;

	if (!keychain)
		return NULL;
	for (ALL_LIST_ELEMENTS_RO(keychain->key, node, key)) {
		if (exact ? key->index != id : key->index < id)
			continue;
		if (key_range_holds(&key->accept, now))
			return key;
	}
	return NULL;
}

time_t keychain_next_change(const struct keychain *keychain, bool send, time_t now)
{
	struct listnode *node;
	struct key *key;
	time_t next = 0;

	if (!keychain)
		return 0;
	for (ALL_LIST_ELEMENTS_RO(keychain->key, node, key)) {
		time_t change = key_range_next_change(send ? &key->send : &key->accept, now);

		if (change && (!next || change < next))
			next = change;
	}
	return next;
}
