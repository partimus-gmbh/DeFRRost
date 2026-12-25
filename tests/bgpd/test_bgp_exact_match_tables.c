// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The tables of the two families whose routes are only ever found by their
 * whole key, FlowSpec and BGP-LS, made with bgp_table_init() as an
 * instance makes its RIBs. Each case fills a table in several orders and
 * checks the walk, the lookup of a key and the walk that goes on after a
 * pause at a destination that went meanwhile, as the clearing of a peer
 * does across events. The order of a walk is the order of prefix_cmp(),
 * whatever order the routes came in.
 */

#include <zebra.h>

#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ls_nlri.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_table.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static char case_bad[4096];
static int failed;

static void bad(const char *fmt, ...) PRINTFRR(1, 2);
static void bad(const char *fmt, ...)
{
	size_t len = strlen(case_bad);
	va_list ap;

	va_start(ap, fmt);
	vsnprintfrr(case_bad + len, sizeof(case_bad) - len, fmt, ap);
	va_end(ap);
}

static void begin(void)
{
	case_bad[0] = '\0';
}

static void end(const char *name)
{
	if (!case_bad[0]) {
		printf("exact match tables, %s: OK\n", name);
		return;
	}
	printf("exact match tables, %s: failed\n%s", name, case_bad);
	failed = 1;
}

/* FlowSpec NLRIs of IPv4, of several lengths, one a byte prefix of another */
static uint8_t fs0[] = { 1, 24, 10, 0, 0 };	  /* destination 10.0.0.0/24 */
static uint8_t fs1[] = { 1, 8, 10 };		  /* destination 10.0.0.0/8 */
static uint8_t fs2[] = { 1, 8, 10, 3, 0x81, 6 };  /* the same, IP protocol TCP */
static uint8_t fs3[] = { 2, 16, 192, 168 };	  /* source 192.168.0.0/16 */
static uint8_t fs4[] = { 1, 32, 1, 2, 3, 4 };	  /* destination 1.2.3.4/32 */
static uint8_t fs5[] = { 1, 8, 10, 3, 0x81, 17 }; /* destination 10/8, IP protocol UDP */
static uint8_t fs_absent[] = { 1, 8, 11 };	  /* destination 11.0.0.0/8, never added */

static const struct {
	const uint8_t *nlri;
	uint16_t len;
} fs_keys[] = {
	{ fs0, sizeof(fs0) }, { fs1, sizeof(fs1) }, { fs2, sizeof(fs2) },
	{ fs3, sizeof(fs3) }, { fs4, sizeof(fs4) }, { fs5, sizeof(fs5) },
};

#define KEYS 6

/* The orders of insertion tried: as listed, reversed, and two mixed ones. */
static const unsigned int orders[][KEYS] = {
	{ 0, 1, 2, 3, 4, 5 },
	{ 5, 4, 3, 2, 1, 0 },
	{ 2, 5, 0, 4, 1, 3 },
	{ 3, 1, 4, 0, 5, 2 },
};

#define ORDERS array_size(orders)

/* A FlowSpec prefix that borrows nlri, as bgp_nlri_parse_flowspec() makes it. */
static struct prefix fs_prefix(const uint8_t *nlri, uint16_t len)
{
	struct prefix p = { .family = AF_FLOWSPEC };

	p.u.prefix_flowspec.family = AF_INET;
	p.u.prefix_flowspec.prefixlen = len;
	p.u.prefix_flowspec.ptr = (uintptr_t)nlri;
	return p;
}

/* A BGP-LS prefix for the id of an interned NLRI, as bgp_ls.c makes it. */
static struct prefix ls_prefix(uint32_t id)
{
	struct prefix p = { .family = AF_UNSPEC, .prefixlen = 32 };

	p.u.val32[0] = id;
	return p;
}

static const uint32_t ls_ids[KEYS] = { 1, 2, 3, 255, 256, 65536 };

static struct prefix key_of(safi_t safi, unsigned int i)
{
	if (safi == SAFI_FLOWSPEC)
		return fs_prefix(fs_keys[i].nlri, fs_keys[i].len);
	return ls_prefix(ls_ids[i]);
}

static struct bgp_table *table_new(safi_t safi)
{
	return safi == SAFI_FLOWSPEC ? bgp_table_init(NULL, AFI_IP, SAFI_FLOWSPEC)
				     : bgp_table_init(NULL, AFI_BGP_LS, SAFI_BGP_LS);
}

/*
 * The keys of safi in the order of prefix_cmp(): the order a walk gives.
 * sorted[k] is the index of the k-th key.
 */
static void sorted_keys(safi_t safi, unsigned int sorted[KEYS])
{
	struct prefix a, b;
	unsigned int i, j, t;

	for (i = 0; i < KEYS; i++)
		sorted[i] = i;
	for (i = 1; i < KEYS; i++)
		for (j = i; j > 0; j--) {
			a = key_of(safi, sorted[j - 1]);
			b = key_of(safi, sorted[j]);
			if (prefix_cmp(&a, &b) <= 0)
				break;
			t = sorted[j];
			sorted[j] = sorted[j - 1];
			sorted[j - 1] = t;
		}
}

/* Fill a new table of safi in order; each destination keeps one lock, a path's. */
static struct bgp_table *table_filled(safi_t safi, const unsigned int order[KEYS],
				      struct bgp_dest *dests[KEYS])
{
	struct bgp_table *table = table_new(safi);
	struct prefix p;
	unsigned int i;

	for (i = 0; i < KEYS; i++) {
		p = key_of(safi, order[i]);
		dests[order[i]] = bgp_node_get(table, &p);
	}
	return table;
}

static void table_emptied(struct bgp_table *table, struct bgp_dest *dests[KEYS])
{
	unsigned int i;

	for (i = 0; i < KEYS; i++)
		if (dests[i])
			bgp_dest_unlock_node(dests[i]);
	if (bgp_table_count(table))
		bad("  %lu destinations left in the emptied table\n", bgp_table_count(table));
	bgp_table_unlock(table);
}

/* The index of the key at dest, KEYS if it is none of them. */
static unsigned int index_of(safi_t safi, const struct bgp_dest *dest)
{
	struct prefix p;
	unsigned int i;

	for (i = 0; i < KEYS; i++) {
		p = key_of(safi, i);
		if (!prefix_cmp(&p, bgp_dest_get_prefix(dest)))
			return i;
	}
	return KEYS;
}

/*
 * A walk visits every destination once, in the order of prefix_cmp(),
 * whatever the order of insertion.
 */
static void case_walk_order(safi_t safi, const char *name)
{
	struct bgp_dest *dests[KEYS];
	unsigned int sorted[KEYS];
	struct bgp_table *table;
	struct bgp_dest *dest;
	unsigned int o, k;

	begin();
	sorted_keys(safi, sorted);
	for (o = 0; o < ORDERS; o++) {
		table = table_filled(safi, orders[o], dests);
		k = 0;
		for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
			if (k >= KEYS) {
				bad("  insertion order %u: more than %u destinations\n", o, KEYS);
				break;
			}
			if (index_of(safi, dest) != sorted[k])
				bad("  insertion order %u: key %u at place %u, not key %u\n", o,
				    index_of(safi, dest), k, sorted[k]);
			k++;
		}
		if (dest)
			bgp_dest_unlock_node(dest);
		if (k < KEYS)
			bad("  insertion order %u: %u destinations walked, not %u\n", o, k, KEYS);
		table_emptied(table, dests);
	}
	end(name);
}

/*
 * A lookup finds the destination of a key and nothing for a key that is
 * not there, also not for a byte prefix of a key or a key of which a key
 * is a byte prefix. A longest match answers no more than a lookup.
 */
static void case_exact_lookup(safi_t safi, const char *name)
{
	struct bgp_dest *dests[KEYS];
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct prefix p;
	unsigned int o, i;

	begin();
	for (o = 0; o < ORDERS; o++) {
		table = table_filled(safi, orders[o], dests);
		for (i = 0; i < KEYS; i++) {
			p = key_of(safi, i);
			dest = bgp_node_lookup(table, &p);
			if (dest != dests[i])
				bad("  insertion order %u: the lookup of key %u found another\n",
				    o, i);
			if (dest)
				bgp_dest_unlock_node(dest);
			dest = bgp_node_match(table, &p);
			if (dest != dests[i])
				bad("  insertion order %u: the match of key %u found another\n", o,
				    i);
			if (dest)
				bgp_dest_unlock_node(dest);
		}
		if (safi == SAFI_FLOWSPEC)
			p = fs_prefix(fs_absent, sizeof(fs_absent));
		else
			p = ls_prefix(4);
		dest = bgp_node_lookup(table, &p);
		if (dest) {
			bad("  insertion order %u: the lookup of an absent key found one\n", o);
			bgp_dest_unlock_node(dest);
		}
		dest = bgp_node_match(table, &p);
		if (dest) {
			bad("  insertion order %u: the match of an absent key found one\n", o);
			bgp_dest_unlock_node(dest);
		}
		/* gone: the match finds neither the key nor its byte prefix */
		bgp_dest_unlock_node(dests[2]);
		dests[2] = NULL;
		p = key_of(safi, 2);
		dest = bgp_node_match(table, &p);
		if (dest) {
			bad("  insertion order %u: the match of a removed key found key %u\n", o,
			    index_of(safi, dest));
			bgp_dest_unlock_node(dest);
		}
		table_emptied(table, dests);
	}
	end(name);
}

/*
 * A walk in parts: it pauses at each destination in turn, saves its key and
 * lets go, the destination goes, and the walk goes on after the saved key.
 * It finds the next destination of the order, and none after the last.
 */
static void case_paused_walk(safi_t safi, const char *name)
{
	struct bgp_dest *dests[KEYS];
	unsigned int sorted[KEYS];
	struct bgp_table *table;
	struct bgp_dest *dest, *next;
	struct prefix saved;
	unsigned int o, k, at;

	begin();
	sorted_keys(safi, sorted);
	for (o = 0; o < ORDERS; o++) {
		for (at = 0; at < KEYS; at++) {
			table = table_filled(safi, orders[o], dests);
			dest = bgp_table_top(table);
			for (k = 0; dest && k < at; k++)
				dest = bgp_route_next(dest);
			if (!dest) {
				bad("  insertion order %u: the walk ends before place %u\n", o, at);
				table_emptied(table, dests);
				continue;
			}
			prefix_copy(&saved, bgp_dest_get_prefix(dest));
			bgp_dest_unlock_node(dest);
			bgp_dest_unlock_node(dests[sorted[at]]);
			dests[sorted[at]] = NULL;
			next = bgp_table_get_next(table, &saved);
			if (at + 1 < KEYS && (!next || index_of(safi, next) != sorted[at + 1]))
				bad("  insertion order %u: after place %u went on at key %u, not %u\n",
				    o, at, next ? index_of(safi, next) : KEYS, sorted[at + 1]);
			if (at + 1 == KEYS && next)
				bad("  insertion order %u: after the last went on at key %u\n", o,
				    index_of(safi, next));
			if (next)
				bgp_dest_unlock_node(next);
			prefix_flowspec_ptr_free(&saved);
			table_emptied(table, dests);
		}
	}
	end(name);
}

/* The memory type named name, found by a walk of all of them (bgp_ls_nlri.c keeps its own). */
static int mtype_named(void *arg, struct memgroup *mg, struct memtype *mt)
{
	struct memtype **found = arg;

	if (mt && !strcmp(mt->name, (*found)->name)) {
		*found = mt;
		return 1;
	}
	return 0;
}

static size_t nlris_allocated(void)
{
	static struct memtype named = { .name = "BGP-LS NLRI" };
	struct memtype *found = &named;

	qmem_walk(mtype_named, &found);
	return found == &named ? 0 : mtype_stats_alloc(found);
}

/*
 * A destination of BGP-LS whose last lock is the walk's: the walk's step
 * frees it, and its NLRI with it, as the give back of a last lock does.
 */
static void case_step_frees_nlri(void)
{
	struct bgp_table *table = table_new(SAFI_BGP_LS);
	size_t nlris_before = nlris_allocated();
	struct prefix p = ls_prefix(ls_ids[0]);
	struct bgp_dest *dest, *walked;

	begin();
	/* the lock of the get stands in for a path */
	dest = bgp_node_get(table, &p);
	dest->ls_nlri = bgp_ls_nlri_alloc();
	walked = bgp_table_top(table);
	/* the path goes while the walk stands on its destination */
	bgp_dest_unlock_node(dest);
	walked = bgp_route_next(walked);
	if (walked)
		bad("  the walk goes on to a destination after the only one\n");
	if (bgp_table_count(table))
		bad("  %lu destinations left\n", bgp_table_count(table));
	if (nlris_allocated() != nlris_before)
		bad("  %zu NLRIs allocated, not %zu\n", nlris_allocated(), nlris_before);
	bgp_table_finish(&table);
	end("BGP-LS frees the NLRI of a destination a walk's step frees");
}

int main(void)
{
	size_t nodes_before, tables_before;

	/* each line out at once, also before an abort */
	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());

	nodes_before = mtype_stats_alloc(MTYPE_BGP_NODE);
	tables_before = mtype_stats_alloc(MTYPE_BGP_TABLE);

	case_walk_order(SAFI_BGP_LS, "BGP-LS walks in the order of its keys");
	case_exact_lookup(SAFI_BGP_LS, "BGP-LS finds a key and nothing else");
	case_paused_walk(SAFI_BGP_LS, "BGP-LS goes on after a destination gone while paused");
	case_walk_order(SAFI_FLOWSPEC, "FlowSpec walks in the order of its keys");
	case_exact_lookup(SAFI_FLOWSPEC, "FlowSpec finds a key and nothing else");
	case_paused_walk(SAFI_FLOWSPEC, "FlowSpec goes on after a destination gone while paused");
	case_step_frees_nlri();

	begin();
	if (mtype_stats_alloc(MTYPE_BGP_NODE) != nodes_before)
		bad("  %zu destinations allocated, not %zu\n", mtype_stats_alloc(MTYPE_BGP_NODE),
		    nodes_before);
	if (mtype_stats_alloc(MTYPE_BGP_TABLE) != tables_before)
		bad("  %zu tables allocated, not %zu\n", mtype_stats_alloc(MTYPE_BGP_TABLE),
		    tables_before);
	end("every destination and table is freed");

	return failed;
}
