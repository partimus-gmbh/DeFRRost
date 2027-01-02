// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_BGP_STATES_H
#define _TEST_BGP_STATES_H

#include "memory.h"
#include "printfrr.h"

/* ---- the states seen, each a number, with the way that led there ---- */

struct seen {
	uint64_t *keys;
	uint32_t *from;
	uint8_t *by;
	uint32_t *slots;
	uint32_t count, room, mask;
};

static inline void seen_index(struct seen *seen, uint32_t at)
{
	uint64_t h = seen->keys[at] * 0x9e3779b97f4a7c15ULL;
	uint32_t i = (h >> 32) & seen->mask;

	while (seen->slots[i])
		i = (i + 1) & seen->mask;
	seen->slots[i] = at + 1;
}

static inline bool seen_has(const struct seen *seen, uint64_t key)
{
	uint64_t h = key * 0x9e3779b97f4a7c15ULL;

	for (uint32_t i = (h >> 32) & seen->mask; seen->slots && seen->slots[i];
	     i = (i + 1) & seen->mask)
		if (seen->keys[seen->slots[i] - 1] == key)
			return true;
	return false;
}

static inline void seen_add(struct seen *seen, uint64_t key, uint32_t from, uint8_t by)
{
	if (seen_has(seen, key))
		return;
	if (seen->count == seen->room) {
		seen->room = seen->room ? seen->room * 2 : 1024;
		seen->keys = XREALLOC(MTYPE_TMP, seen->keys, seen->room * sizeof(*seen->keys));
		seen->from = XREALLOC(MTYPE_TMP, seen->from, seen->room * sizeof(*seen->from));
		seen->by = XREALLOC(MTYPE_TMP, seen->by, seen->room * sizeof(*seen->by));
		XFREE(MTYPE_TMP, seen->slots);
		seen->mask = seen->room * 2 - 1;
		seen->slots = XCALLOC(MTYPE_TMP, seen->room * 2 * sizeof(*seen->slots));
		for (uint32_t i = 0; i < seen->count; i++)
			seen_index(seen, i);
	}
	seen->keys[seen->count] = key;
	seen->from[seen->count] = from;
	seen->by[seen->count] = by;
	seen_index(seen, seen->count++);
}

static inline void seen_free(struct seen *seen)
{
	XFREE(MTYPE_TMP, seen->keys);
	XFREE(MTYPE_TMP, seen->from);
	XFREE(MTYPE_TMP, seen->by);
	XFREE(MTYPE_TMP, seen->slots);
}

/* the events from the start to the state at, and the one behind it */
static inline void seen_print(const struct seen *seen, uint32_t at, uint8_t by,
			      const char *(*name)(uint8_t by, char *buf, size_t len))
{
	char buf[64];

	if (at)
		seen_print(seen, seen->from[at], seen->by[at], name);
	printf("  %s\n", name(by, buf, sizeof(buf)));
}

/* put and take the fields of a state */
static inline uint64_t put(uint64_t *key, uint64_t value, unsigned int bits)
{
	assert(value < (1ULL << bits));
	*key = (*key << bits) | value;
	return *key;
}

static inline unsigned int take(uint64_t *key, unsigned int bits)
{
	unsigned int value = *key & ((1ULL << bits) - 1);

	*key >>= bits;
	return value;
}

#endif /* _TEST_BGP_STATES_H */
