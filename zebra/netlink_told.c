// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rows that the kernel tells of while zebra reads some
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "jhash.h"
#include "memory.h"

#include "zebra/netlink_told.h"
#include "zebra/rib.h"

DEFINE_MTYPE_STATIC(ZEBRA, NETLINK_TOLD, "Row told by the kernel");

struct netlink_told_row {
	struct netlink_told_rows_item item;
	struct netlink_row_key key;
	uint64_t number;
};

static int row_cmp(const struct netlink_told_row *a, const struct netlink_told_row *b)
{
	const struct netlink_row_key *ka = &a->key, *kb = &b->key;

	return numcmp(ka->family, kb->family) ?: numcmp(ka->flags, kb->flags) ?:
	       numcmp(ka->ifindex, kb->ifindex) ?: numcmp(ka->vlan, kb->vlan) ?:
	       numcmp(ka->vni, kb->vni) ?: memcmp(&ka->mac, &kb->mac, sizeof(ka->mac)) ?:
	       ipaddr_cmp(&ka->ip, &kb->ip) ?: ipaddr_cmp(&ka->path.to, &kb->path.to) ?:
	       numcmp(ka->path.group, kb->path.group) ?: numcmp(ka->path.vni, kb->path.vni) ?:
	       numcmp(ka->path.ifindex, kb->path.ifindex) ?: numcmp(ka->path.port, kb->path.port);
}

uint32_t netlink_row_key_hash(const struct netlink_row_key *key)
{
	uint32_t hash = jhash(&key->mac, sizeof(key->mac), key->ifindex);

	hash = jhash_3words(key->family << 8 | key->flags, key->vlan, key->vni, hash);
	hash = jhash_2words(ipaddr_hash(&key->ip), ipaddr_hash(&key->path.to), hash);
	/* the flood rows of a VNI have nothing but the path to tell them apart */
	hash = jhash_2words(key->path.group, key->path.vni, hash);
	return jhash_2words(key->path.ifindex, key->path.port, hash);
}

static uint32_t row_hash(const struct netlink_told_row *row)
{
	return netlink_row_key_hash(&row->key);
}

DECLARE_HASH(netlink_told_rows, struct netlink_told_row, item, row_cmp, row_hash);

void netlink_told_init(struct netlink_told *told)
{
	*told = (struct netlink_told){};
	netlink_told_rows_init(&told->rows);
}

static struct netlink_told_row *row_of(struct netlink_told *told, const struct netlink_row_key *key)
{
	const struct netlink_told_row ref = { .key = *key };

	return netlink_told_rows_find(&told->rows, &ref);
}

void netlink_told_hear(struct netlink_told *told, const struct netlink_row_key *key)
{
	struct netlink_told_row *row;

	told->number++;
	if (!told->reads)
		return;
	row = row_of(told, key);
	if (!row) {
		row = XCALLOC(MTYPE_NETLINK_TOLD, sizeof(*row));
		row->key = *key;
		netlink_told_rows_add(&told->rows, row);
	}
	row->number = told->number;
}

size_t netlink_told_count(const struct netlink_told *told)
{
	return netlink_told_rows_count(&told->rows);
}

uint64_t netlink_told_begin(struct netlink_told *told)
{
	told->reads++;
	return told->number;
}

bool netlink_told_since(struct netlink_told *told, const struct netlink_row_key *key,
			uint64_t began)
{
	const struct netlink_told_row *row = row_of(told, key);

	return row && row->number > began;
}

size_t netlink_told_end(struct netlink_told *told)
{
	struct netlink_told_row *row;
	uint32_t bucket = 0;
	size_t rows = 0;

	assert(told->reads);
	if (--told->reads)
		return 0;
	/* pop_all goes over the buckets once, pop from the first one each time */
	while ((row = netlink_told_rows_pop_all(&told->rows, &bucket))) {
		XFREE(MTYPE_NETLINK_TOLD, row);
		rows++;
	}
	netlink_told_rows_fini(&told->rows);
	netlink_told_rows_init(&told->rows);
	return rows + bucket;
}
