// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one publisher of static routes: its records and decisions, without
 * I/O (static_publisher.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "staticd/static_publisher.h"

int static_pub_key_cmp(const struct static_pub_key *a, const struct static_pub_key *b)
{
	return 0;
}

bool static_pub_hop_same(const struct static_pub_hop *a, const struct static_pub_hop *b)
{
	return false;
}

int static_pub_hop_cmp(const struct static_pub_hop *a, const struct static_pub_hop *b)
{
	return 0;
}

bool static_pub_image_same(const struct static_pub_image *a, const struct static_pub_image *b)
{
	return false;
}

void static_pub_path_init(struct static_pub_path_rec *rec, struct static_pub_key key)
{
	memset(rec, 0, sizeof(*rec));
}

void static_pub_path_fini(struct static_pub_path_rec *rec)
{
}

void static_pub_dest_fini(struct static_pub_dest_rec *rec)
{
}

void static_pub_path_leave(struct static_pub_dest_rec *dest, struct static_pub_path_rec *rec,
			   uint32_t gen)
{
}

size_t static_pub_paths(const struct static_plan_nh *nhs, size_t n, struct static_pub_key *keys)
{
	return 0;
}

size_t static_pub_phase_a(const struct static_plan_nh *held, size_t nheld,
			  const struct static_plan_nh *want, size_t nwant, uint32_t table,
			  struct static_plan_op *ops, struct static_pub_path_rec *recs,
			  size_t *nrecs, struct static_pub_dest_rec *dest, uint32_t gen)
{
	return 0;
}
