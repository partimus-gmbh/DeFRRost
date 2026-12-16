// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bfdd's sessions by their local discriminator, in its order.
 *
 * The walk of the operational list session reads one entry at a time and
 * goes on from the discriminator of the last one it gave (bfd_id_next()),
 * also when that session is gone by then. The successor is the lowest
 * discriminator above the given one among the sessions that exist at the
 * call, so a walk that stops and goes on later gives each session that
 * exists for the whole walk once, none that is gone, and ends.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bfd.h"

static int bfd_discr_cmp(const struct bfd_session *a, const struct bfd_session *b)
{
	return numcmp(a->discrs.my_discr, b->discrs.my_discr);
}

DECLARE_RBTREE_UNIQ(bfd_discrs, struct bfd_session, discr_item, bfd_discr_cmp);

static struct bfd_discrs_head bfd_discrs;

void bfd_id_init(void)
{
	bfd_discrs_init(&bfd_discrs);
}

void bfd_id_fini(void)
{
	bfd_discrs_fini(&bfd_discrs);
}

/* The key of a search: a session that holds nothing but its discriminator. */
static struct bfd_session search;

struct bfd_session *bfd_id_lookup(uint32_t id)
{
	search.discrs.my_discr = id;

	return bfd_discrs_find(&bfd_discrs, &search);
}

struct bfd_session *bfd_id_next(uint32_t id)
{
	if (id == UINT32_MAX)
		return NULL;
	search.discrs.my_discr = id + 1;

	return bfd_discrs_find_gteq(&bfd_discrs, &search);
}

bool bfd_id_insert(struct bfd_session *bs)
{
	return bfd_discrs_add(&bfd_discrs, bs) == NULL;
}

struct bfd_session *bfd_id_delete(uint32_t id)
{
	struct bfd_session *bs = bfd_id_lookup(id);

	if (bs)
		bfd_discrs_del(&bfd_discrs, bs);
	return bs;
}

void bfd_id_iterate(void (*func)(struct bfd_session *bs, void *arg), void *arg)
{
	struct bfd_session *bs;

	frr_each_safe (bfd_discrs, &bfd_discrs, bs)
		func(bs, arg);
}
