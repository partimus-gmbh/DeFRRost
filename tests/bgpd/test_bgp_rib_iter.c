// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The walks of test_bgp_rib_walk_model.c played on the tables of bgpd: the
 * RIB of IPv4 VPN, whose RDs and routes are in tries, and the RIB of EVPN,
 * whose RDs and routes are in unique-mode tables. Every walk the model
 * tries (every start, every sequence of up to two changes between the
 * steps, early exits, two walks at once) is played step by step on the
 * model and on the RIB side by side, the walks of the RIB through struct
 * bgp_rib_iter. The RIB's walk visits what the model's visits, in the same
 * order, the release event of emptied RDs is due when the model's is, and
 * after the walks the RIB holds the RDs the model holds and gives back
 * every lock and table.
 */

#include <zebra.h>

#include "frrevent.h"
#include "hash.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_rib_walk_world.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static struct bgp bgp;
static size_t tables_before, nodes_before;

static const char *const rules[] = {
#define SAME_VISITS 0
	"the walk of the RIB visits what the model's visits, in its order",
#define SAME_RELEASE 1
	"the release event is due when the model's is",
#define SAME_RDS 2
	"after the walks the RIB holds the RDs the model holds",
#define ALL_GIVEN_BACK 3
	"every lock, hold and table is given back",
};

#define RULES array_size(rules)
static unsigned long broken[RULES];
static char first_broken[RULES][200];
static unsigned long played;

/* The RIB the walks are played on and its keys. */
static struct bgp_table *rib;
static struct prefix_rd rd_key[RDS];
static struct prefix key_prefix[ALL];

static void rule(unsigned int r, bool ok, const char *what)
{
	if (ok)
		return;
	if (!broken[r]++)
		snprintfrr(first_broken[r], sizeof(first_broken[r]), "%s", what);
}

static void keys_init(bool evpn)
{
	struct prefix_evpn *evp;
	int rd, key;

	for (rd = 0; rd < RDS; rd++) {
		memset(&rd_key[rd], 0, sizeof(rd_key[rd]));
		rd_key[rd].family = AF_UNSPEC;
		rd_key[rd].prefixlen = 64;
		/* type 0: 65000:rd+1, the RDs in the model's order */
		rd_key[rd].val[2] = 65000 >> 8;
		rd_key[rd].val[3] = 65000 & 0xff;
		rd_key[rd].val[7] = rd + 1;
	}
	for (key = 0; key < ALL; key++) {
		struct prefix *p = &key_prefix[key];

		memset(p, 0, sizeof(*p));
		if (!evpn) {
			/* 10.0.n.0/24, n the key's place in its RD */
			p->family = AF_INET;
			p->prefixlen = 24;
			p->u.prefix4.s_addr = htonl(0x0a000000 | (key % KEYS) << 8);
			continue;
		}
		evp = (struct prefix_evpn *)p;
		evp->family = AF_EVPN;
		evp->prefixlen = EVPN_ROUTE_PREFIXLEN;
		evp->prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
		evp->prefix.prefix_addr.ip.ipa_type = IPADDR_V4;
		evp->prefix.prefix_addr.ip.ipaddr_v4.s_addr = htonl(0x0a000000 | (key % KEYS) << 8);
		evp->prefix.prefix_addr.ip_prefix_length = 24;
	}
}

/* The model's key of a destination of the RIB, -1 for none. */
static int key_of(struct bgp_dest *dest)
{
	const struct prefix_rd *prd;
	int key;

	if (!dest)
		return -1;
	prd = bgp_dest_rd(dest);
	for (key = 0; key < ALL; key++)
		if (prd && !memcmp(prd, &rd_key[rd_of(key)], sizeof(*prd)) &&
		    prefix_same(bgp_dest_get_prefix(dest), &key_prefix[key]))
			return key;
	return -2;
}

/* The routes of the RIB: a route is a lock of its destination. */
struct rib_side {
	struct bgp_dest *route[ALL];
};

struct walker_side {
	struct bgp_rib_iter it;
	struct bgp_rib_key key;
	bool paused;
};

static void rib_route_add(struct rib_side *r, int key)
{
	r->route[key] = bgp_afi_node_get(rib, rib->afi, rib->safi, &key_prefix[key],
					 &rd_key[rd_of(key)]);
}

static void rib_route_remove(struct rib_side *r, int key)
{
	bgp_dest_unlock_node(r->route[key]);
	r->route[key] = NULL;
}

static bool rib_release_due(void)
{
	return event_is_scheduled(bgp.t_emptied_rd_tables);
}

/* Run the release event if it is due. */
static void rib_run_release(void)
{
	struct event ev;

	if (!rib_release_due())
		return;
	while (event_fetch(master, &ev)) {
		bool ours = ev.arg == &bgp;

		event_call(&ev);
		if (ours)
			return;
	}
}

/* One change of the model's change(), on the RIB. */
static void rib_change(struct rib_side *r, const struct rib *before, unsigned int c)
{
	if (c == 0)
		return;
	if (c <= ALL) {
		rib_route_add(r, c - 1);
		return;
	}
	if (c <= 2 * ALL) {
		rib_route_remove(r, c - 1 - ALL);
		return;
	}
	assert(before->pending);
	rib_run_release();
}

static void side_first(struct walker_side *ws)
{
	memset(ws, 0, sizeof(*ws));
	bgp_rib_first(&ws->it, rib);
}

/* The pause of the model's walker w, played on the RIB. */
static void side_pause(struct walker_side *ws, const struct walker *w)
{
	if (w->kind == WALK_HOLD || !ws->it.dest)
		return;
	bgp_rib_iter_save(&ws->it, &ws->key);
	bgp_rib_iter_done(&ws->it);
	ws->paused = true;
}

static void side_next(struct walker_side *ws, const struct walker *w)
{
	if (!ws->it.dest && !ws->paused)
		return;
	if (!ws->paused) {
		bgp_rib_next(&ws->it);
		return;
	}
	ws->paused = false;
	bgp_rib_resume(&ws->it, rib, &ws->key, w->resume);
}

static void side_done(struct walker_side *ws)
{
	bgp_rib_iter_done(&ws->it);
	bgp_rib_key_free(&ws->key);
}

/* What was chosen in one walk: replayed on model and RIB from the start. */
#define MAX_TURNS (2 * MAX_PARTS + 2)
struct play {
	unsigned int set;
	unsigned int walkers;
	enum walk_kind kind[2];
	unsigned int turns;
	unsigned int change[MAX_TURNS];
	/* the walker that takes the turn */
	unsigned int who[MAX_TURNS];
	/* the walk stops early after the turn */
	bool early;
};

static void same_visit(const struct walker *w, const struct walker_side *ws, const char *what)
{
	rule(SAME_VISITS, key_of(ws->it.dest) == (w->done ? -1 : w->cur), what);
}

static void play(const struct play *pl)
{
	struct rib model = {};
	struct rib_side side = {};
	struct walker w[2];
	struct walker_side ws[2];
	bool always[ALL] = {};
	char what[160];
	unsigned int t, i;
	int key, rd;

	snprintfrr(what, sizeof(what), "%s walks %s%s%s from routes %#x",
		   rib == bgp.rib[AFI_L2VPN][SAFI_EVPN] ? "EVPN" : "VPN", kind_name[pl->kind[0]],
		   pl->walkers > 1 ? " and " : "", pl->walkers > 1 ? kind_name[pl->kind[1]] : "",
		   pl->set);
	for (key = 0; key < ALL; key++)
		if (pl->set & (1u << key)) {
			route_add(&model, key);
			rib_route_add(&side, key);
		}
	while (model.pending)
		run_release(&model);
	rib_run_release();
	rule(SAME_RELEASE, !rib_release_due(), what);

	for (i = 0; i < pl->walkers; i++) {
		walker_first(&model, &w[i], pl->kind[i]);
		side_first(&ws[i]);
		same_visit(&w[i], &ws[i], what);
	}
	for (t = 0; t < pl->turns; t++) {
		struct walker *mw = &w[pl->who[t]];
		struct walker_side *sw = &ws[pl->who[t]];
		struct rib before;

		walker_visit(mw);
		walker_pause(&model, mw);
		side_pause(sw, mw);
		before = model;
		if (!change(&model, pl->change[t], always))
			abort();
		rib_change(&side, &before, pl->change[t]);
		walker_next(&model, mw);
		side_next(sw, mw);
		same_visit(mw, sw, what);
		rule(SAME_RELEASE, rib_release_due() == model.pending, what);
	}
	for (i = 0; i < pl->walkers; i++) {
		walker_done(&model, &w[i]);
		side_done(&ws[i]);
	}
	rule(SAME_RELEASE, rib_release_due() == model.pending, what);
	while (model.pending)
		run_release(&model);
	rib_run_release();
	for (rd = 0; rd < RDS; rd++)
		rule(SAME_RDS,
		     (bgp_rd_table_lookup(rib, &rd_key[rd]) != NULL) ==
			     (model.entry[rd] && model.es[rd].phase == BGP_RD_ENTRY_ATTACHED),
		     what);

	/* the RIB empty again */
	for (key = 0; key < ALL; key++)
		if (side.route[key])
			rib_route_remove(&side, key);
	rib_run_release();
	rule(ALL_GIVEN_BACK, bgp_rd_tables_count(rib) == 0, what);
	rule(ALL_GIVEN_BACK, !rib_release_due(), what);
	rule(ALL_GIVEN_BACK, MTYPE_BGP_TABLE->n_alloc == tables_before, what);
	rule(ALL_GIVEN_BACK, MTYPE_BGP_NODE->n_alloc == nodes_before, what);
	played++;
}

/*
 * The walks of the model: after each visit and pause one change, at most
 * changes_left of them. Each walk that ends is played.
 */
static void walk_from(const struct rib *start, const struct walker *wstart, struct play *pl,
		      unsigned int changes_left, unsigned int stop)
{
	unsigned int c;

	if (pl->turns >= MAX_PARTS)
		return;
	for (c = 0; c < CHANGES; c++) {
		struct rib r = *start;
		struct walker w = *wstart;
		bool always[ALL] = {};

		if (c && !changes_left)
			break;
		walker_visit(&w);
		walker_pause(&r, &w);
		if (!change(&r, c, always))
			continue;
		walker_next(&r, &w);
		if (r.dead_step)
			continue;
		pl->change[pl->turns] = c;
		pl->who[pl->turns] = 0;
		pl->turns++;
		if (w.done || (stop && pl->turns >= stop))
			play(pl);
		else
			walk_from(&r, &w, pl, changes_left - (c != 0), stop);
		pl->turns--;
	}
}

static void nested_from(const struct rib *start, const struct walker *astart,
			const struct walker *bstart, struct play *pl, unsigned int changes_left)
{
	unsigned int c;

	if (pl->turns >= 2 * MAX_PARTS)
		return;
	for (c = 0; c < CHANGES; c++) {
		struct rib r = *start;
		struct walker a = *astart, b = *bstart;
		unsigned int who = pl->turns % 2;
		struct walker *w = who ? &b : &a;
		bool always[ALL] = {};

		if (c && !changes_left)
			break;
		if (w->done) {
			who = !who;
			w = who ? &b : &a;
		}
		walker_visit(w);
		walker_pause(&r, w);
		if (!change(&r, c, always))
			continue;
		walker_next(&r, w);
		if (r.dead_step)
			continue;
		pl->change[pl->turns] = c;
		pl->who[pl->turns] = who;
		pl->turns++;
		if (a.done && b.done)
			play(pl);
		else
			nested_from(&r, &a, &b, pl, changes_left - (c != 0));
		pl->turns--;
	}
}

static void play_all(void)
{
	unsigned int set, kind, kind2, stop;

	for (set = 0; set < (1u << ALL); set++) {
		struct rib start = {};
		struct play pl = { .set = set };
		int key;

		for (key = 0; key < ALL; key++)
			if (set & (1u << key))
				route_add(&start, key);
		while (start.pending)
			run_release(&start);
		pl.walkers = 1;
		for (kind = 0; kind < WALK_KINDS; kind++)
			for (stop = 0; stop < 3; stop++) {
				struct rib r = start;
				struct walker w;

				pl.kind[0] = kind;
				walker_first(&r, &w, kind);
				if (w.done) {
					pl.turns = 0;
					play(&pl);
					continue;
				}
				walk_from(&r, &w, &pl, 2, stop);
			}
		pl.walkers = 2;
		for (kind = 0; kind < WALK_KINDS; kind++)
			for (kind2 = 0; kind2 < WALK_KINDS; kind2++) {
				struct rib r = start;
				struct walker a, b;

				pl.kind[0] = kind;
				pl.kind[1] = kind2;
				walker_first(&r, &a, kind);
				walker_first(&r, &b, kind2);
				if (a.done || b.done)
					continue;
				nested_from(&r, &a, &b, &pl, 1);
			}
	}
}

int main(void)
{
	afi_t afi;
	safi_t safi;
	unsigned int r, round;
	int failed = 0;

	qobj_init();
	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());

	memset(&bgp, 0, sizeof(bgp));
	FOREACH_AFI_SAFI (afi, safi)
		bgp.rib[afi][safi] = bgp_safi_two_level(safi) ? bgp_rd_root_init(&bgp, afi, safi)
							      : bgp_table_init(&bgp, afi, safi);
	bgp_emptied_rd_tables_init(&bgp.emptied_rd_tables);
	tables_before = MTYPE_BGP_TABLE->n_alloc;
	nodes_before = MTYPE_BGP_NODE->n_alloc;

	for (round = 0; round < 2; round++) {
		const char *name = round ? "in unique mode, " : "";

		rib = round ? bgp.rib[AFI_L2VPN][SAFI_EVPN] : bgp.rib[AFI_IP][SAFI_MPLS_VPN];
		keys_init(round);
		memset(broken, 0, sizeof(broken));
		played = 0;
		play_all();
		printf("rib iter, %s%lu walks played\n", name, played);
		for (r = 0; r < RULES; r++) {
			if (!broken[r]) {
				printf("rib iter, %s%s: OK\n", name, rules[r]);
				continue;
			}
			printf("rib iter, %s%s: failed %lu times, first in %s\n", name, rules[r],
			       broken[r], first_broken[r]);
			failed = 1;
		}
	}

	SET_FLAG(bgp.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_rd_tables_release_stop(&bgp);
	FOREACH_AFI_SAFI (afi, safi)
		bgp_table_finish(&bgp.rib[afi][safi]);
	bgp_emptied_rd_tables_fini(&bgp.emptied_rd_tables);
	return failed;
}
