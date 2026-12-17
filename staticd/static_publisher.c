// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one publisher of static routes: its records and decisions, without
 * I/O (static_publisher.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/memory.h"

#include "staticd/static_publisher.h"

DECLARE_MGROUP(STATIC);
DEFINE_MTYPE_STATIC(STATIC, STATIC_PUB_HOPS, "Static route image");
DEFINE_MTYPE_STATIC(STATIC, STATIC_PUB_ORPHANS, "Static route withdrawals");

#define CMP(a, b) ((a) < (b) ? -1 : (a) > (b) ? 1 : 0)

int static_pub_key_cmp(const struct static_pub_key *a, const struct static_pub_key *b)
{
	int r = CMP(a->distance, b->distance);

	return r ? r : CMP(a->metric, b->metric);
}

static bool place_same(const struct static_pub_place *a, const struct static_pub_place *b)
{
	return a->vrf_id == b->vrf_id && a->table == b->table;
}

static int hop_id_cmp(const struct static_pub_hop *a, const struct static_pub_hop *b)
{
	int r = CMP(a->kind, b->kind);

	if (!r)
		r = ipaddr_cmp(&a->addr, &b->addr);
	if (!r)
		r = CMP(a->ifindex, b->ifindex);
	if (!r)
		r = CMP(a->vrf_id, b->vrf_id);
	return r;
}

bool static_pub_hop_same(const struct static_pub_hop *a, const struct static_pub_hop *b)
{
	return !hop_id_cmp(a, b);
}

int static_pub_hop_cmp(const struct static_pub_hop *a, const struct static_pub_hop *b)
{
	int r = hop_id_cmp(a, b);

	if (!r)
		r = CMP(a->weight, b->weight);
	if (!r)
		r = CMP(a->color, b->color);
	if (!r)
		r = CMP(a->onlink, b->onlink);
	if (!r)
		r = CMP(a->drop, b->drop);
	if (!r)
		r = CMP(a->num_labels, b->num_labels);
	if (!r)
		r = memcmp(a->labels, b->labels, a->num_labels * sizeof(a->labels[0]));
	if (!r)
		r = CMP(a->num_segs, b->num_segs);
	if (!r)
		r = memcmp(a->segs, b->segs, a->num_segs * sizeof(a->segs[0]));
	if (!r)
		r = CMP(a->encap_behavior, b->encap_behavior);
	if (!r)
		r = memcmp(&a->encap_source, &b->encap_source, sizeof(a->encap_source));
	return r;
}

bool static_pub_image_same(const struct static_pub_image *a, const struct static_pub_image *b)
{
	if (!place_same(&a->place, &b->place) || static_pub_key_cmp(&a->key, &b->key) ||
	    a->tag != b->tag || a->nhops != b->nhops)
		return false;
	for (uint32_t i = 0; i < a->nhops; i++)
		if (static_pub_hop_cmp(&a->hops[i], &b->hops[i]))
			return false;
	return true;
}

void static_pub_path_init(struct static_pub_path_rec *rec, struct static_pub_key key)
{
	memset(rec, 0, sizeof(*rec));
	rec->key = key;
}

void static_pub_path_fini(struct static_pub_path_rec *rec)
{
	XFREE(MTYPE_STATIC_PUB_HOPS, rec->last.hops);
	static_pub_path_init(rec, rec->key);
}

void static_pub_dest_fini(struct static_pub_dest_rec *rec)
{
	XFREE(MTYPE_STATIC_PUB_ORPHANS, rec->orphans);
	rec->norphans = 0;
}

/* The orphan of dest at place and key, -1 if none. */
static int orphan_at(const struct static_pub_dest_rec *dest, const struct static_pub_place *place,
		     const struct static_pub_key *key)
{
	for (size_t i = 0; i < dest->norphans; i++)
		if (place_same(&dest->orphans[i].place, place) &&
		    !static_pub_key_cmp(&dest->orphans[i].key, key))
			return i;
	return -1;
}

/* A withdrawal owed at place and key on the connection gen, once. */
static void orphan_add(struct static_pub_dest_rec *dest, const struct static_pub_place *place,
		       const struct static_pub_key *key, uint32_t gen)
{
	int i = orphan_at(dest, place, key);

	if (i >= 0) {
		dest->orphans[i].generation = gen;
		return;
	}
	dest->orphans = XREALLOC(MTYPE_STATIC_PUB_ORPHANS, dest->orphans,
				 (dest->norphans + 1) * sizeof(*dest->orphans));
	dest->orphans[dest->norphans++] = (struct static_pub_orphan){
		.place = *place,
		.key = *key,
		.generation = gen,
	};
}

void static_pub_path_leave(struct static_pub_dest_rec *dest, struct static_pub_path_rec *rec,
			   uint32_t gen)
{
	if (rec->has_last && rec->last_generation == gen)
		orphan_add(dest, &rec->last.place, &rec->last.key, gen);
	static_pub_path_fini(rec);
}

static struct static_pub_key key_of(const struct static_plan_nh *nh)
{
	return (struct static_pub_key){ .distance = nh->distance, .metric = nh->metric };
}

static int key_qcmp(const void *a, const void *b)
{
	return static_pub_key_cmp(a, b);
}

size_t static_pub_paths(const struct static_plan_nh *nhs, size_t n, struct static_pub_key *keys)
{
	size_t nkeys = 0;

	for (size_t i = 0; i < n; i++) {
		struct static_pub_key key = key_of(&nhs[i]);
		bool seen = false;

		for (size_t j = 0; j < nkeys && !seen; j++)
			seen = !static_pub_key_cmp(&keys[j], &key);
		if (!seen)
			keys[nkeys++] = key;
	}
	qsort(keys, nkeys, sizeof(*keys), key_qcmp);
	return nkeys;
}

static int rec_qcmp(const void *a, const void *b)
{
	return static_pub_key_cmp(&((const struct static_pub_path_rec *)a)->key,
				  &((const struct static_pub_path_rec *)b)->key);
}

/* The record of key in recs[0..n), NULL if none. */
static struct static_pub_path_rec *rec_of(struct static_pub_path_rec *recs, size_t n,
					  const struct static_pub_key *key)
{
	for (size_t i = 0; i < n; i++)
		if (!static_pub_key_cmp(&recs[i].key, key))
			return &recs[i];
	return NULL;
}

size_t static_pub_phase_a(const struct static_plan_nh *held, size_t nheld,
			  const struct static_plan_nh *want, size_t nwant, uint32_t table,
			  struct static_plan_op *ops, struct static_pub_path_rec *recs,
			  size_t *nrecs, struct static_pub_dest_rec *dest, uint32_t gen)
{
	size_t nops = static_plan_diff(held, nheld, want, nwant, table, ops);
	size_t n = 0;

	/* the records whose path keeps a next hop stay, the others leave */
	for (size_t i = 0; i < *nrecs; i++) {
		bool stays = false;

		for (size_t j = 0; j < nwant && !stays; j++) {
			struct static_pub_key key = key_of(&want[j]);

			stays = !static_pub_key_cmp(&recs[i].key, &key);
		}
		if (stays)
			recs[n++] = recs[i];
		else
			static_pub_path_leave(dest, &recs[i], gen);
	}
	/* a new record for each path without one */
	for (size_t j = 0; j < nwant; j++) {
		struct static_pub_key key = key_of(&want[j]);

		if (!rec_of(recs, n, &key))
			static_pub_path_init(&recs[n++], key);
	}
	qsort(recs, n, sizeof(*recs), rec_qcmp);
	*nrecs = n;
	return nops;
}

void static_pub_image_copy(struct static_pub_image *to, const struct static_pub_image *from)
{
	*to = *from;
	to->hops = NULL;
	to->nhops = 0;
}

void static_pub_image_fini(struct static_pub_image *image)
{
}

bool static_pub_eligible(const struct static_plan_nh *nh, const struct static_pub_facts *f,
			 uint32_t gen)
{
	return false;
}

void static_pub_phase_b(const struct static_pub_input *in, const struct static_pub_global *g,
			struct static_pub_projection *out)
{
	for (size_t i = 0; i < in->nrecs; i++) {
		out->reasons[i] = 0;
		out->images[i] = (struct static_pub_image){};
	}
	out->nsends = 0;
}
