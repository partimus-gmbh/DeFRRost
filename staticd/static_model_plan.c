// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The next hops of one route entry of frr-static as staticd holds them,
 * without I/O (static_model_plan.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/bfd_key.h"

#include "staticd/static_model_plan.h"

static bool same_set(const struct static_plan_nh *a, const struct static_plan_nh *b)
{
	return a->table == b->table && a->distance == b->distance && a->metric == b->metric;
}

size_t static_plan_paths(const struct static_plan_nh *nhs, size_t n,
			 struct static_plan_path *paths, size_t *idx)
{
	size_t npaths = 0, used = 0;

	for (size_t i = 0; i < n; i++) {
		struct static_plan_path *p;
		bool placed = false;

		/* a next hop whose set came before is placed with it */
		for (size_t j = 0; j < i && !placed; j++)
			placed = same_set(&nhs[j], &nhs[i]);
		if (placed)
			continue;
		p = &paths[npaths++];
		*p = (struct static_plan_path){
			.table = nhs[i].table,
			.distance = nhs[i].distance,
			.metric = nhs[i].metric,
			.first = used,
		};
		for (size_t j = i; j < n; j++) {
			if (!same_set(&nhs[j], &nhs[i]))
				continue;
			idx[used++] = j;
			p->count++;
			p->tag = MAX(p->tag, nhs[j].tag);
			if (nhs[j].kind == STATIC_PLAN_BLACKHOLE)
				p->has_blackhole = true;
			else
				p->has_forwarding = true;
		}
	}
	return npaths;
}

const struct static_plan_path *static_plan_mixed(const struct static_plan_path *paths, size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (paths[i].has_blackhole && paths[i].has_forwarding)
			return &paths[i];
	return NULL;
}

bool static_plan_same_nh(const struct static_plan_nh *a, const struct static_plan_nh *b)
{
	return a->kind == b->kind && !ipaddr_cmp(&a->addr, &b->addr) &&
	       !strcmp(a->ifname, b->ifname) && !strcmp(a->vrf, b->vrf);
}

bool static_plan_same_bfd(const struct static_plan_bfd *a, const struct static_plan_bfd *b)
{
	if (a->on != b->on)
		return false;
	if (!a->on)
		return true;
	return a->multi_hop == b->multi_hop && a->has_source == b->has_source &&
	       (!a->has_source || !ipaddr_cmp(&a->source, &b->source)) &&
	       !strcmp(a->profile, b->profile);
}

void static_plan_bfd_key(const struct static_plan_nh *nh, struct bfd_key *key)
{
	const struct static_plan_bfd *bfd = &nh->bfd;

	/* multi-hop is refused on an onlink gateway, which staticd runs single hop */
	bfd_key_of_client(key, IS_IPADDR_V4(&nh->addr) ? AF_INET : AF_INET6, &nh->addr.ip,
			  bfd->has_source ? &bfd->source.ip : NULL, bfd->multi_hop,
			  nh->kind == STATIC_PLAN_GATEWAY_IF ? nh->ifname : NULL, nh->vrf);
}

enum static_plan_bfd_pair static_plan_bfd_pair(const struct static_plan_nh *a,
					       const struct static_plan_nh *b)
{
	struct bfd_key ka, kb;

	if (!a->bfd.on || !b->bfd.on)
		return STATIC_PLAN_BFD_APART;
	static_plan_bfd_key(a, &ka);
	static_plan_bfd_key(b, &kb);
	if (!bfd_key_same(&ka, &kb))
		return STATIC_PLAN_BFD_APART;
	if (memcmp(&ka, &kb, sizeof(ka)))
		return STATIC_PLAN_BFD_OVERLAP;
	return strcmp(a->bfd.profile, b->bfd.profile) ? STATIC_PLAN_BFD_DIFFER
						      : STATIC_PLAN_BFD_AGREE;
}

enum static_plan_bfd_op static_plan_bfd_op(const struct static_plan_bfd *held,
					   const struct static_plan_bfd *want)
{
	bool held_on = held && held->on, want_on = want && want->on;

	if (!held_on)
		return want_on ? STATIC_PLAN_BFD_START : STATIC_PLAN_BFD_KEEP;
	if (!want_on)
		return STATIC_PLAN_BFD_STOP;
	return static_plan_same_bfd(held, want) ? STATIC_PLAN_BFD_KEEP : STATIC_PLAN_BFD_CHANGE;
}

bool static_plan_same_settings(const struct static_plan_nh *a, const struct static_plan_nh *b)
{
	return a->tag == b->tag && a->weight == b->weight && a->color == b->color &&
	       a->onlink == b->onlink && a->drop == b->drop && a->num_labels == b->num_labels &&
	       !memcmp(a->labels, b->labels, a->num_labels * sizeof(a->labels[0])) &&
	       a->num_segs == b->num_segs &&
	       !memcmp(a->segs, b->segs, a->num_segs * sizeof(a->segs[0])) &&
	       (!a->num_segs || a->encap_behavior == b->encap_behavior) &&
	       !memcmp(&a->encap_source, &b->encap_source, sizeof(a->encap_source)) &&
	       static_plan_same_bfd(&a->bfd, &b->bfd);
}

#define CMP(a, b) ((a) < (b) ? -1 : (a) > (b) ? 1 : 0)

int static_plan_nh_id_cmp(const struct static_plan_nh *a, const struct static_plan_nh *b)
{
	int r = CMP(a->kind, b->kind);

	if (!r)
		r = ipaddr_cmp(&a->addr, &b->addr);
	if (!r)
		r = strcmp(a->ifname, b->ifname);
	if (!r)
		r = strcmp(a->vrf, b->vrf);
	return r;
}

static int bfd_cmp(const struct static_plan_bfd *a, const struct static_plan_bfd *b)
{
	int r = CMP(a->on, b->on);

	if (!r)
		r = CMP(a->multi_hop, b->multi_hop);
	if (!r)
		r = CMP(a->has_source, b->has_source);
	if (!r && a->has_source)
		r = ipaddr_cmp(&a->source, &b->source);
	if (!r)
		r = strcmp(a->profile, b->profile);
	return r;
}

int static_plan_nh_cmp(const struct static_plan_nh *a, const struct static_plan_nh *b)
{
	int r = static_plan_nh_id_cmp(a, b);

	if (!r)
		r = CMP(a->table, b->table);
	if (!r)
		r = CMP(a->distance, b->distance);
	if (!r)
		r = CMP(a->metric, b->metric);
	if (!r)
		r = CMP(a->tag, b->tag);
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
	if (!r && a->num_segs)
		r = CMP(a->encap_behavior, b->encap_behavior);
	if (!r)
		r = memcmp(&a->encap_source, &b->encap_source, sizeof(a->encap_source));
	if (!r)
		r = bfd_cmp(&a->bfd, &b->bfd);
	return r;
}

/* The held next hop of table that is want, -1 if none. */
static int held_of(const struct static_plan_nh *held, size_t nheld,
		   const struct static_plan_nh *want, uint32_t table)
{
	for (size_t i = 0; i < nheld; i++)
		if (held[i].table == table && static_plan_same_nh(&held[i], want))
			return i;
	return -1;
}

/* Whether the held next hop held of table is configured in want[0..nwant). */
static bool wanted(const struct static_plan_nh *held, const struct static_plan_nh *want,
		   size_t nwant)
{
	for (size_t i = 0; i < nwant; i++)
		if (static_plan_same_nh(held, &want[i]))
			return true;
	return false;
}

size_t static_plan_diff(const struct static_plan_nh *held, size_t nheld,
			const struct static_plan_nh *want, size_t nwant, uint32_t table,
			struct static_plan_op *ops)
{
	size_t n = 0;
	int h;

	/* into the new sets first: adds and moves */
	for (size_t i = 0; i < nwant; i++) {
		h = held_of(held, nheld, &want[i], table);
		if (h < 0)
			ops[n++] = (struct static_plan_op){
				STATIC_PLAN_ADD, -1, i, static_plan_bfd_op(NULL, &want[i].bfd)
			};
		else if (!same_set(&held[h], &want[i]))
			ops[n++] = (struct static_plan_op){ STATIC_PLAN_MOVE, h, i,
							    static_plan_bfd_op(&held[h].bfd,
									       &want[i].bfd) };
	}
	/* in place: what a next hop carries */
	for (size_t i = 0; i < nwant; i++) {
		h = held_of(held, nheld, &want[i], table);
		if (h >= 0 && same_set(&held[h], &want[i]) &&
		    !static_plan_same_settings(&held[h], &want[i]))
			ops[n++] = (struct static_plan_op){ STATIC_PLAN_UPDATE, h, i,
							    static_plan_bfd_op(&held[h].bfd,
									       &want[i].bfd) };
	}
	/* out of the old sets last */
	for (size_t i = 0; i < nheld; i++)
		if (held[i].table == table && !wanted(&held[i], want, nwant))
			ops[n++] = (struct static_plan_op){
				STATIC_PLAN_REMOVE, i, -1, static_plan_bfd_op(&held[i].bfd, NULL)
			};
	return n;
}
