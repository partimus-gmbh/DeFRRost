// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The RD indexes, see bgp_rd_index.h. No index past 65535 is given (a
 * holder field has 16 bits, it would hold 0 or another holder's index),
 * and no caller releases an index it does not hold, 0 included.
 */

#include <zebra.h>

#include "jhash.h"
#include "log.h"
#include "memory.h"
#include "typesafe.h"

#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_rd_index.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_RD_INDEX, "BGP RD index holder");

#define RD_INDEX_WORDS ((BGP_RD_INDEX_MAX + 1) / 64)

PREDECL_HASH(rd_index_holders);

struct rd_index_entry {
	struct rd_index_holders_item item;
	uint16_t index;
	struct bgp_rd_index_holder holder;
};

static int rd_index_entry_cmp(const struct rd_index_entry *a, const struct rd_index_entry *b)
{
	return (int)a->index - (int)b->index;
}

static uint32_t rd_index_entry_hash(const struct rd_index_entry *e)
{
	return jhash_1word(e->index, 0x52446964);
}

DECLARE_HASH(rd_index_holders, struct rd_index_entry, item, rd_index_entry_cmp,
	     rd_index_entry_hash);

static struct {
	bool inited;
	uint64_t held[RD_INDEX_WORDS];
	uint64_t reserved[RD_INDEX_WORDS];
	struct rd_index_holders_head holders;
	bgp_rd_index_release_fn on_release;
} rdx;

static bool bit_test(const uint64_t *map, uint16_t index)
{
	return (map[index / 64] >> (index % 64)) & 1;
}

static void bit_set(uint64_t *map, uint16_t index)
{
	map[index / 64] |= (uint64_t)1 << (index % 64);
}

static void bit_clear(uint64_t *map, uint16_t index)
{
	map[index / 64] &= ~((uint64_t)1 << (index % 64));
}

static struct rd_index_entry *rd_index_find(uint16_t index)
{
	struct rd_index_entry ref = { .index = index };

	return rd_index_holders_find(&rdx.holders, &ref);
}

static void rd_index_hold(uint16_t index, enum bgp_rd_index_kind kind, const void *object,
			  bool dynamic)
{
	struct rd_index_entry *e = XCALLOC(MTYPE_BGP_RD_INDEX, sizeof(*e));

	e->index = index;
	e->holder.kind = kind;
	e->holder.object = object;
	e->holder.dynamic = dynamic;
	rd_index_holders_add(&rdx.holders, e);
	bit_set(rdx.held, index);
}

void bgp_rd_index_init(void)
{
	if (rdx.inited)
		return;
	memset(rdx.held, 0, sizeof(rdx.held));
	memset(rdx.reserved, 0, sizeof(rdx.reserved));
	rd_index_holders_init(&rdx.holders);
	rdx.on_release = NULL;
	/* 0 is no index: held by nobody, given to nobody */
	bit_set(rdx.held, 0);
	rdx.inited = true;
}

void bgp_rd_index_finish(void)
{
	struct rd_index_entry *e;

	if (!rdx.inited)
		return;
	while ((e = rd_index_holders_pop(&rdx.holders)))
		XFREE(MTYPE_BGP_RD_INDEX, e);
	rd_index_holders_fini(&rdx.holders);
	rdx.on_release = NULL;
	rdx.inited = false;
}

bool bgp_rd_index_alloc(uint16_t *index, enum bgp_rd_index_kind kind, const void *object)
{
	unsigned int w;

	assert(rdx.inited);
	for (w = 0; w < RD_INDEX_WORDS; w++) {
		uint64_t taken = rdx.held[w] | rdx.reserved[w];

		if (taken == UINT64_MAX)
			continue;
		*index = (uint16_t)(w * 64 + __builtin_ctzll(~taken));
		rd_index_hold(*index, kind, object, true);
		return true;
	}

	*index = 0;
	zlog_warn("RD index: none left for a holder of kind %d, it derives no auto RD", kind);
	return false;
}

const struct bgp_rd_index_holder *bgp_rd_index_claim(uint16_t index, enum bgp_rd_index_kind kind,
						     const void *object)
{
	struct rd_index_entry *e;

	assert(rdx.inited);
	if (index == 0)
		return NULL;
	e = rd_index_find(index);
	if (e) {
		if (e->holder.object == object)
			return NULL;
		return &e->holder;
	}
	rd_index_hold(index, kind, object, false);
	return NULL;
}

void bgp_rd_index_release(uint16_t index, const void *object)
{
	struct rd_index_entry *e;

	/* a holder freed after bgp_rd_index_finish() at shutdown */
	if (index == 0 || !rdx.inited)
		return;
	e = rd_index_find(index);
	if (!e || e->holder.object != object)
		return;
	rd_index_holders_del(&rdx.holders, e);
	XFREE(MTYPE_BGP_RD_INDEX, e);
	bit_clear(rdx.held, index);

	if (bit_test(rdx.reserved, index) && rdx.on_release)
		rdx.on_release(index);
}

const struct bgp_rd_index_holder *bgp_rd_index_holder(uint16_t index)
{
	struct rd_index_entry *e;

	if (index == 0 || !rdx.inited)
		return NULL;
	e = rd_index_find(index);
	return e ? &e->holder : NULL;
}

void bgp_rd_index_reserve_begin(void)
{
	memset(rdx.reserved, 0, sizeof(rdx.reserved));
}

const struct bgp_rd_index_holder *bgp_rd_index_reserve(uint16_t index)
{
	if (index == 0)
		return NULL;
	bit_set(rdx.reserved, index);
	return bgp_rd_index_holder(index);
}

bool bgp_rd_index_reserved(uint16_t index)
{
	return index != 0 && bit_test(rdx.reserved, index);
}

void bgp_rd_index_on_release(bgp_rd_index_release_fn fn)
{
	rdx.on_release = fn;
}
