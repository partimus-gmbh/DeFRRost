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
DEFINE_MTYPE_STATIC(STATIC, STATIC_PUB_ORDER, "Static route send order");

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
	if (!r)
		r = CMP(a->answer, b->answer);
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
	if (!from->nhops)
		return;
	to->hops = XMALLOC(MTYPE_STATIC_PUB_HOPS, from->nhops * sizeof(*to->hops));
	memcpy(to->hops, from->hops, from->nhops * sizeof(*to->hops));
}

void static_pub_image_fini(struct static_pub_image *image)
{
	XFREE(MTYPE_STATIC_PUB_HOPS, image->hops);
	image->nhops = 0;
}

bool static_pub_eligible(const struct static_plan_nh *nh, const struct static_pub_facts *f,
			 uint32_t gen)
{
	if (nh->kind == STATIC_PLAN_BLACKHOLE)
		return true;
	if (f->vrf_id == VRF_UNKNOWN || f->gate_closed)
		return false;
	if (nh->kind == STATIC_PLAN_GATEWAY)
		return f->nht == STATIC_PUB_NHT_ROUTES && f->nht_generation == gen;
	return f->ifindex != IFINDEX_INTERNAL;
}

/*
 * Whether zebra resolves the gateway of nh in its RIB (zebra_nhg.c
 * nexthop_active()): a gateway, and a gateway on an interface unless it is
 * onlink or an IPv6 link-local address, which need the interface only.
 */
static bool resolved_in_rib(const struct static_plan_nh *nh)
{
	if (nh->kind == STATIC_PLAN_GATEWAY)
		return true;
	if (nh->kind != STATIC_PLAN_GATEWAY_IF || nh->onlink)
		return false;
	return !(IS_IPADDR_V6(&nh->addr) && IN6_IS_ADDR_LINKLOCAL(&nh->addr.ipaddr_v6));
}

bool static_pub_tracks_source(safi_t safi, bool auto_source)
{
	return auto_source && safi != SAFI_UNICAST;
}

/* The hop of the eligible member nh with the facts f. */
static void hop_of(const struct static_plan_nh *nh, const struct static_pub_facts *f,
		   struct static_pub_hop *hop)
{
	memset(hop, 0, sizeof(*hop));
	hop->kind = nh->kind;
	if (nh->kind == STATIC_PLAN_BLACKHOLE) {
		hop->drop = nh->drop;
		return;
	}
	hop->addr = nh->addr;
	if (nh->kind != STATIC_PLAN_GATEWAY)
		hop->ifindex = f->ifindex;
	hop->vrf_id = f->vrf_id;
	hop->weight = nh->weight;
	hop->color = nh->color;
	hop->onlink = nh->onlink;
	hop->num_labels = nh->num_labels;
	memcpy(hop->labels, nh->labels, nh->num_labels * sizeof(nh->labels[0]));
	hop->num_segs = nh->num_segs;
	memcpy(hop->segs, nh->segs, nh->num_segs * sizeof(nh->segs[0]));
	if (nh->num_segs)
		hop->encap_behavior = nh->encap_behavior;
	hop->encap_source = nh->encap_source;
	if (resolved_in_rib(nh))
		hop->answer = f->nht_answer;
}

/* The reasons every path of the destination of in has. */
static uint32_t dest_reasons(const struct static_pub_input *in, const struct static_pub_global *g)
{
	uint32_t reasons = 0, table = in->dest->table;

	if (!g->capabilities)
		reasons |= STATIC_PUB_R_CAPABILITIES;
	if (in->vrf_id == VRF_UNKNOWN)
		reasons |= STATIC_PUB_R_VRF;
	if (!table)
		return reasons;
	if (!g->default_table_known)
		return reasons | STATIC_PUB_R_TABLE_FACTS;
	if (table == g->default_table)
		return reasons | STATIC_PUB_R_TABLE;
	for (size_t i = 0; i < g->nvrf_tables; i++)
		if (table == g->vrf_tables[i])
			return reasons | STATIC_PUB_R_TABLE;
	return reasons;
}

static int hop_qcmp(const void *a, const void *b)
{
	return static_pub_hop_cmp(a, b);
}

/*
 * The reasons the configuration gives the path key under g: the members
 * of nhs with that key, of table where table is given.
 */
static uint32_t config_reasons(const struct static_plan_nh *nhs, size_t n, const uint32_t *table,
			       const struct static_pub_key *key, const struct static_pub_global *g)
{
	bool blackhole = false, forwarding = false, labels = false;
	uint32_t reasons = 0;
	size_t count = 0;

	for (size_t i = 0; i < n; i++) {
		struct static_pub_key k = key_of(&nhs[i]);

		if (static_pub_key_cmp(&k, key) || (table && nhs[i].table != *table))
			continue;
		count++;
		if (nhs[i].kind == STATIC_PLAN_BLACKHOLE)
			blackhole = true;
		else
			forwarding = true;
		labels = labels || nhs[i].num_labels;
	}
	if (g->capabilities && count > g->ecmp)
		reasons |= STATIC_PUB_R_ECMP;
	if (g->capabilities && labels && !g->mpls)
		reasons |= STATIC_PUB_R_MPLS;
	if (blackhole && forwarding)
		reasons |= STATIC_PUB_R_BLACKHOLE;
	return reasons;
}

/*
 * The image of the path of rec into image, its hops at hops: the path's
 * reasons returned, the image without hops where it has any.
 */
static uint32_t project_path(const struct static_pub_input *in, const struct static_pub_global *g,
			     uint32_t reasons, const struct static_pub_path_rec *rec,
			     struct static_pub_hop *hops, struct static_pub_image *image)
{
	*image = (struct static_pub_image){
		.place = { .vrf_id = in->vrf_id,
			   .table = in->dest->table,
			   .ztable = in->dest->table ? in->dest->table : in->vrf_table },
		.key = rec->key,
		.hops = hops,
	};
	for (size_t i = 0; i < in->n; i++) {
		const struct static_plan_nh *nh = &in->nhs[i];
		struct static_pub_key key = key_of(nh);

		if (static_pub_key_cmp(&key, &rec->key))
			continue;
		image->tag = MAX(image->tag, nh->tag);
		if (static_pub_eligible(nh, &in->facts[i], g->generation))
			hop_of(nh, &in->facts[i], &hops[image->nhops++]);
	}
	reasons |= config_reasons(in->nhs, in->n, NULL, &rec->key, g);
	if (reasons)
		image->nhops = 0;
	qsort(image->hops, image->nhops, sizeof(*image->hops), hop_qcmp);
	return reasons;
}

/* The last image of rec submitted on the connection gen, NULL if none. */
static const struct static_pub_image *last_of(const struct static_pub_path_rec *rec, uint32_t gen)
{
	return rec->has_last && rec->last_generation == gen ? &rec->last : NULL;
}

static bool image_has(const struct static_pub_image *image, const struct static_pub_hop *hop)
{
	for (uint32_t i = 0; i < image->nhops; i++)
		if (static_pub_hop_same(&image->hops[i], hop))
			return true;
	return false;
}

/* Whether the image send of path x waits for that of path y: a next hop leaves x for y. */
static bool waits_for(const struct static_pub_image *last_x, const struct static_pub_image *x,
		      const struct static_pub_image *y)
{
	if (!last_x)
		return false;
	for (uint32_t i = 0; i < last_x->nhops; i++)
		if (!image_has(x, &last_x->hops[i]) && image_has(y, &last_x->hops[i]))
			return true;
	return false;
}

/*
 * Whether path x is on a cycle of waits among the paths not done:
 * wait[a * n + b] where a waits for b, reach a scratch array of n.
 */
static bool on_cycle(size_t x, size_t n, const bool *wait, const bool *done, bool *reach)
{
	bool grew = true;

	for (size_t b = 0; b < n; b++)
		reach[b] = !done[b] && wait[x * n + b];
	while (grew) {
		grew = false;
		for (size_t a = 0; a < n; a++) {
			if (!reach[a])
				continue;
			for (size_t b = 0; b < n; b++)
				if (!done[b] && !reach[b] && wait[a * n + b]) {
					reach[b] = true;
					grew = true;
				}
		}
	}
	return reach[x];
}

/* The image sends of the paths whose image differs from their last one, in their order. */
static void image_sends(const struct static_pub_input *in, uint32_t gen,
			struct static_pub_projection *out)
{
	size_t n = in->nrecs, todo = 0;
	bool *scratch = XCALLOC(MTYPE_STATIC_PUB_ORDER, n * n + 3 * n + 1);
	bool *wait = scratch, *done = scratch + n * n, *reach = done + n, *sends = reach + n;

	for (size_t x = 0; x < n; x++) {
		const struct static_pub_image *last = last_of(&in->recs[x], gen);

		sends[x] = out->images[x].nhops &&
			   (!last || !static_pub_image_same(last, &out->images[x]));
		done[x] = !sends[x];
		todo += sends[x];
	}
	for (size_t x = 0; x < n; x++)
		for (size_t y = 0; y < n; y++)
			wait[x * n + y] = sends[x] && sends[y] && x != y &&
					  waits_for(last_of(&in->recs[x], gen), &out->images[x],
						    &out->images[y]);
	for (; todo; todo--) {
		size_t pick = n;

		/* the first path, by key, that waits for none not sent yet */
		for (size_t x = 0; x < n && pick == n; x++) {
			bool ready = !done[x];

			for (size_t y = 0; y < n && ready; y++)
				ready = done[y] || !wait[x * n + y];
			if (ready)
				pick = x;
		}
		/* none: a cycle, broken at its lowest distance and metric */
		for (size_t x = 0; x < n && pick == n; x++)
			if (!done[x] && on_cycle(x, n, wait, done, reach))
				pick = x;
		assert(pick < n);
		done[pick] = true;
		out->sends[out->nsends++] = (struct static_pub_send){
			.kind = STATIC_PUB_SEND_IMAGE,
			.place = out->images[pick].place,
			.key = out->images[pick].key,
			.image = &out->images[pick],
			.path = pick,
		};
	}
	XFREE(MTYPE_STATIC_PUB_ORDER, scratch);
}

bool static_pub_commit_ok(const struct static_pub_dest *dest, vrf_id_t vrf_id,
			  const struct static_plan_nh *from, size_t nfrom,
			  const struct static_plan_nh *to, size_t nto, bool from_unknown,
			  const struct static_pub_global *g, struct static_pub_added *added)
{
	struct static_pub_dest d = *dest;
	struct static_pub_input in = { .dest = &d, .vrf_id = vrf_id };

	if (from_unknown)
		return true;
	for (size_t i = 0; i < nto; i++) {
		struct static_pub_key key = key_of(&to[i]);
		uint32_t reasons, was = 0;

		d.table = to[i].table;
		reasons = (dest_reasons(&in, g) | config_reasons(to, nto, &d.table, &key, g)) &
			  STATIC_PUB_R_REFUSED;
		for (size_t j = 0; j < nfrom && !was; j++) {
			struct static_pub_key k = key_of(&from[j]);

			if (from[j].table == d.table && !static_pub_key_cmp(&k, &key))
				was = dest_reasons(&in, g) |
				      config_reasons(from, nfrom, &d.table, &key, g);
		}
		if (reasons & ~was) {
			*added = (struct static_pub_added){ d.table, key, reasons & ~was, 0,
							    g->ecmp };
			for (size_t j = 0; j < nto; j++) {
				struct static_pub_key k = key_of(&to[j]);

				added->count += to[j].table == d.table &&
						!static_pub_key_cmp(&k, &key);
			}
			return false;
		}
	}
	return true;
}

void static_pub_phase_b(const struct static_pub_input *in, const struct static_pub_global *g,
			struct static_pub_projection *out)
{
	uint32_t gen = g->generation, reasons = dest_reasons(in, g);
	size_t used = 0;

	for (size_t i = 0; i < in->nrecs; i++) {
		out->reasons[i] = project_path(in, g, reasons, &in->recs[i], &out->hops[used],
					       &out->images[i]);
		used += out->images[i].nhops;
	}
	out->nsends = 0;
	image_sends(in, gen, out);
	/* the paths without an image, or with an image at another place */
	for (size_t i = 0; i < in->nrecs; i++) {
		const struct static_pub_image *last = last_of(&in->recs[i], gen);

		if (last &&
		    (!out->images[i].nhops || !place_same(&last->place, &out->images[i].place)))
			out->sends[out->nsends++] = (struct static_pub_send){
				.kind = STATIC_PUB_SEND_DELETE,
				.place = last->place,
				.key = last->key,
				.path = i,
			};
	}
	/* the orphans of this connection that no image takes */
	for (size_t j = 0; in->rec && j < in->rec->norphans; j++) {
		const struct static_pub_orphan *o = &in->rec->orphans[j];
		bool taken = false;

		for (size_t i = 0; i < in->nrecs && !taken; i++)
			taken = out->images[i].nhops &&
				place_same(&out->images[i].place, &o->place) &&
				!static_pub_key_cmp(&out->images[i].key, &o->key);
		if (o->generation == gen && !taken)
			out->sends[out->nsends++] = (struct static_pub_send){
				.kind = STATIC_PUB_SEND_DELETE,
				.place = o->place,
				.key = o->key,
				.path = -1,
			};
	}
}

static void orphan_remove(struct static_pub_dest_rec *dest, int i)
{
	dest->orphans[i] = dest->orphans[--dest->norphans];
	if (!dest->norphans)
		static_pub_dest_fini(dest);
}

bool static_pub_transition(struct static_pub_path_rec *recs, size_t nrecs,
			   struct static_pub_dest_rec *dest, const struct static_pub_send *s,
			   enum static_pub_result r, uint32_t gen)
{
	struct static_pub_path_rec *rec = s->path >= 0 && (size_t)s->path < nrecs ? &recs[s->path]
										  : NULL;
	int orphan = orphan_at(dest, &s->place, &s->key);

	if (s->kind == STATIC_PUB_SEND_IMAGE) {
		const struct static_pub_image *last;

		assert(rec);
		if (r == STATIC_PUB_FAILED) {
			rec->owed = STATIC_PUB_OWED_IMAGE;
			return true;
		}
		last = last_of(rec, gen);
		if (last && !place_same(&last->place, &s->place))
			orphan_add(dest, &last->place, &last->key, gen);
		static_pub_image_fini(&rec->last);
		static_pub_image_copy(&rec->last, s->image);
		rec->has_last = true;
		rec->last_buffered = r == STATIC_PUB_BUFFERED;
		rec->last_generation = gen;
		rec->owed = STATIC_PUB_OWED_NOTHING;
		orphan = orphan_at(dest, &s->place, &s->key);
		if (orphan >= 0)
			orphan_remove(dest, orphan);
		return false;
	}
	if (orphan >= 0) {
		if (r != STATIC_PUB_FAILED)
			orphan_remove(dest, orphan);
		return r == STATIC_PUB_FAILED;
	}
	if (!rec)
		return r == STATIC_PUB_FAILED;
	if (r == STATIC_PUB_FAILED) {
		rec->owed = STATIC_PUB_OWED_DELETE;
		return true;
	}
	if (last_of(rec, gen) && place_same(&rec->last.place, &s->place)) {
		static_pub_image_fini(&rec->last);
		rec->has_last = false;
		rec->last_buffered = false;
	}
	rec->owed = STATIC_PUB_OWED_NOTHING;
	return false;
}

bool static_pub_owes(const struct static_pub_path_rec *recs, size_t nrecs,
		     const struct static_pub_dest_rec *dest, uint32_t gen)
{
	for (size_t i = 0; i < nrecs; i++)
		if (recs[i].owed != STATIC_PUB_OWED_NOTHING)
			return true;
	for (size_t j = 0; dest && j < dest->norphans; j++)
		if (dest->orphans[j].generation == gen)
			return true;
	return false;
}

/* What an earlier connection submitted or owed, forgotten. */
static void forget(struct static_pub_path_rec *recs, size_t nrecs,
		   struct static_pub_dest_rec *dest, uint32_t gen)
{
	for (size_t i = 0; i < nrecs; i++)
		if (recs[i].has_last && recs[i].last_generation != gen) {
			static_pub_image_fini(&recs[i].last);
			recs[i].has_last = false;
			recs[i].last_buffered = false;
		}
	for (size_t j = 0; dest && j < dest->norphans;)
		if (dest->orphans[j].generation != gen)
			orphan_remove(dest, j);
		else
			j++;
}

/* Phase B of in into work, the reasons of its paths recorded, nothing owed yet. */
static void project_dest(const struct static_pub_input *in, const struct static_pub_global *g,
			 struct static_pub_projection *work, const struct static_pub_io *io)
{
	static_pub_phase_b(in, g, work);
	for (size_t p = 0; p < in->nrecs; p++) {
		struct static_pub_path_rec *rec = &in->recs[p];
		uint32_t from = rec->reasons;

		rec->owed = STATIC_PUB_OWED_NOTHING;
		rec->reasons = work->reasons[p];
		if (from != rec->reasons && io->reasons)
			io->reasons(in->dest, rec, from, io->arg);
	}
}

/* Whether a and b name one route of zebra at one route node. */
static bool zroute_same(const struct static_pub_place *a, const struct static_pub_key *ka,
			const struct static_pub_place *b, const struct static_pub_key *kb)
{
	return a->ztable && a->ztable == b->ztable && !static_pub_key_cmp(ka, kb);
}

/* Whether the delete s of ins[i] would remove an image another destination sends. */
static bool takes_image(const struct static_pub_projection *works, size_t n, size_t i,
			const struct static_pub_send *s)
{
	if (s->kind != STATIC_PUB_SEND_DELETE)
		return false;
	for (size_t j = 0; j < n; j++)
		for (size_t k = 0; j != i && k < works[j].nsends; k++)
			if (works[j].sends[k].kind == STATIC_PUB_SEND_IMAGE &&
			    zroute_same(&s->place, &s->key, &works[j].sends[k].place,
					&works[j].sends[k].key))
				return true;
	return false;
}

/*
 * The delete s of ins[i] was sent: zebra's route there is gone whoever
 * submitted it. Another destination's last image there is no longer
 * submitted, its withdrawals there are done. Returns whether an image
 * lost its route.
 */
static bool withdrawn(const struct static_pub_input *ins, size_t n, size_t i,
		      const struct static_pub_send *s, uint32_t gen)
{
	bool lost = false;

	for (size_t j = 0; j < n; j++) {
		struct static_pub_dest_rec *dest = ins[j].rec;

		if (j == i)
			continue;
		for (size_t p = 0; p < ins[j].nrecs; p++) {
			struct static_pub_path_rec *rec = &ins[j].recs[p];

			if (!last_of(rec, gen) ||
			    !zroute_same(&rec->last.place, &rec->last.key, &s->place, &s->key))
				continue;
			static_pub_image_fini(&rec->last);
			rec->has_last = false;
			rec->last_buffered = false;
			lost = true;
		}
		for (size_t o = 0; dest && o < dest->norphans;)
			if (zroute_same(&dest->orphans[o].place, &dest->orphans[o].key, &s->place,
					&s->key))
				orphan_remove(dest, o);
			else
				o++;
	}
	return lost;
}

bool static_pub_flush_group(const struct static_pub_input *ins, size_t n,
			    const struct static_pub_global *g, struct static_pub_projection *works,
			    const struct static_pub_io *io)
{
	uint32_t gen = g->generation;
	bool failed = false, again = true;

	for (size_t i = 0; i < n; i++)
		forget(ins[i].recs, ins[i].nrecs, ins[i].rec, gen);
	/* a second round sends the images whose routes a delete removed */
	while (again && !failed) {
		size_t total = 0, at = 0;
		bool *made;

		again = false;
		for (size_t i = 0; i < n; i++) {
			project_dest(&ins[i], g, &works[i], io);
			total += works[i].nsends;
		}
		made = XCALLOC(MTYPE_STATIC_PUB_ORDER, total + 1);
		/* the deletes an image of another destination would meet go first */
		for (int pass = 0; pass < 2; pass++) {
			at = 0;
			for (size_t i = 0; i < n; i++)
				for (size_t k = 0; k < works[i].nsends; k++, at++) {
					const struct static_pub_send *s = &works[i].sends[k];
					enum static_pub_result r;

					if (failed || made[at] ||
					    (pass == 0 && !takes_image(works, n, i, s)))
						continue;
					made[at] = true;
					r = io->send(ins[i].dest, s, io->arg);
					failed = static_pub_transition(ins[i].recs, ins[i].nrecs,
								       ins[i].rec, s, r, gen);
					if (!failed && s->kind == STATIC_PUB_SEND_DELETE &&
					    withdrawn(ins, n, i, s, gen))
						again = true;
				}
		}
		/* the sends not made are owed by their paths; an orphan owes by being there */
		at = 0;
		for (size_t i = 0; i < n; i++)
			for (size_t k = 0; k < works[i].nsends; k++, at++) {
				const struct static_pub_send *s = &works[i].sends[k];
				struct static_pub_path_rec *rec;

				if (made[at] || s->path < 0)
					continue;
				rec = &ins[i].recs[s->path];
				if (s->kind == STATIC_PUB_SEND_IMAGE)
					rec->owed = STATIC_PUB_OWED_IMAGE;
				else if (rec->owed == STATIC_PUB_OWED_NOTHING)
					rec->owed = STATIC_PUB_OWED_DELETE;
			}
		XFREE(MTYPE_STATIC_PUB_ORDER, made);
	}
	return failed;
}

bool static_pub_flush(const struct static_pub_input *in, const struct static_pub_global *g,
		      struct static_pub_projection *work, const struct static_pub_io *io)
{
	return static_pub_flush_group(in, 1, g, work, io);
}

enum static_pub_retry_action static_pub_retry_update(struct static_pub_retry *r, bool failed,
						     bool owed)
{
	if (failed) {
		r->delay_ms = r->delay_ms ? MIN(2 * r->delay_ms, STATIC_PUB_RETRY_MAX_MS)
					  : STATIC_PUB_RETRY_FIRST_MS;
		r->armed = true;
		return STATIC_PUB_RETRY_ARM;
	}
	if (!owed) {
		r->delay_ms = 0;
		r->armed = false;
		return STATIC_PUB_RETRY_STOP;
	}
	if (r->armed)
		return STATIC_PUB_RETRY_KEEP;
	if (!r->delay_ms)
		r->delay_ms = STATIC_PUB_RETRY_FIRST_MS;
	r->armed = true;
	return STATIC_PUB_RETRY_ARM;
}

void static_pub_retry_fired(struct static_pub_retry *r)
{
	r->armed = false;
}

void static_pub_retry_reset(struct static_pub_retry *r)
{
	r->delay_ms = 0;
	r->armed = false;
}
