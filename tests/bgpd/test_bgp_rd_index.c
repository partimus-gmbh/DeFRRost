// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The RD indexes (bgpd/bgp_rd_index.h). Each case starts from
 * a fresh owner (bgp_rd_index_finish(), then bgp_rd_index_init()). The
 * holders are the addresses of the objects below; nothing else of bgpd
 * runs.
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_rd_index.h"

static int obj_a, obj_b, obj_c, obj_tree;

static char case_bad[1024];
static int failed;

static void due(const char *what, long got, long want)
{
	size_t len = strlen(case_bad);

	if (got == want)
		return;
	snprintfrr(case_bad + len, sizeof(case_bad) - len, "  %s: %ld, due %ld\n", what, got, want);
}

static void case_end(const char *name)
{
	if (!case_bad[0]) {
		printf("rd index, %s: OK\n", name);
	} else {
		printf("rd index, %s: failed\n%s", name, case_bad);
		failed = 1;
	}
	fflush(stdout);
	case_bad[0] = '\0';
}

static void fresh(void)
{
	bgp_rd_index_finish();
	bgp_rd_index_init();
}

static uint16_t alloc_one(const void *object)
{
	uint16_t index = 4711;

	due("the allocation succeeds", bgp_rd_index_alloc(&index, BGP_RD_INDEX_VNI, object), true);
	return index;
}

static unsigned int released_count;
static uint16_t released_last;

static void on_release(uint16_t index)
{
	released_count++;
	released_last = index;
}

static void first_index_case(void)
{
	fresh();
	due("the first index", alloc_one(&obj_a), 1);
	due("the second index", alloc_one(&obj_b), 2);
	due("index 0 has no holder", bgp_rd_index_holder(0) == NULL, true);
	case_end("the first index is 1, never 0");
}

static void release_case(void)
{
	const struct bgp_rd_index_holder *h;

	fresh();
	alloc_one(&obj_a);
	alloc_one(&obj_b);
	bgp_rd_index_release(1, &obj_a);
	due("index 1 free after its release", bgp_rd_index_holder(1) == NULL, true);
	due("the index given next", alloc_one(&obj_c), 1);
	h = bgp_rd_index_holder(1);
	due("index 1 held by the new holder", h && h->object == &obj_c, true);
	case_end("a released index is given again");
}

static void foreign_release_case(void)
{
	const struct bgp_rd_index_holder *h;

	fresh();
	alloc_one(&obj_a);
	bgp_rd_index_release(1, &obj_b);
	h = bgp_rd_index_holder(1);
	due("index 1 still held by its holder", h && h->object == &obj_a, true);
	bgp_rd_index_release(0, &obj_a);
	due("index 1 still held after a release of 0", bgp_rd_index_holder(1) != NULL, true);
	due("the next index", alloc_one(&obj_b), 2);
	case_end("a release by another object or of 0 changes nothing");
}

static void reserved_skip_case(void)
{
	fresh();
	alloc_one(&obj_a);
	alloc_one(&obj_b);
	bgp_rd_index_reserve_begin();
	due("reserving a free index names no holder", bgp_rd_index_reserve(3) == NULL, true);
	due("reserving a free index names no holder", bgp_rd_index_reserve(4) == NULL, true);
	due("3 reserved", bgp_rd_index_reserved(3), true);
	due("the index given past the reservations", alloc_one(&obj_c), 5);
	bgp_rd_index_reserve_begin();
	due("3 no longer reserved", bgp_rd_index_reserved(3), false);
	due("the index given after the reservations went", alloc_one(&obj_tree), 3);
	case_end("the allocation skips reserved indexes");
}

static void reserve_over_holder_case(void)
{
	const struct bgp_rd_index_holder *h;

	fresh();
	alloc_one(&obj_a);
	bgp_rd_index_reserve_begin();
	h = bgp_rd_index_reserve(1);
	due("the reservation names a holder", h != NULL, true);
	due("the holder is the dynamic one", h && h->object == &obj_a, true);
	due("its kind", h ? (long)h->kind : -1, BGP_RD_INDEX_VNI);
	due("it is dynamic", h && h->dynamic, true);
	h = bgp_rd_index_holder(1);
	due("the holder keeps the index (no relocation)", h && h->object == &obj_a, true);
	h = bgp_rd_index_claim(1, BGP_RD_INDEX_TREE, &obj_tree);
	due("the claim of the held index names the holder", h && h->object == &obj_a, true);
	case_end("a reservation over a holder reports the holder");
}

static void release_notifies_case(void)
{
	fresh();
	released_count = 0;
	released_last = 0;
	bgp_rd_index_on_release(on_release);
	alloc_one(&obj_a);
	alloc_one(&obj_b);
	bgp_rd_index_reserve_begin();
	bgp_rd_index_reserve(1);
	bgp_rd_index_release(2, &obj_b);
	due("the release of an index not reserved notifies nobody", released_count, 0);
	bgp_rd_index_release(1, &obj_a);
	due("the release of a reserved index notifies once", released_count, 1);
	due("with that index", released_last, 1);
	due("the claim of the released index succeeds",
	    bgp_rd_index_claim(1, BGP_RD_INDEX_TREE, &obj_tree) == NULL, true);
	due("its holder is the tree's object",
	    bgp_rd_index_holder(1) && bgp_rd_index_holder(1)->object == &obj_tree, true);
	due("a claimed holder is not dynamic",
	    bgp_rd_index_holder(1) && !bgp_rd_index_holder(1)->dynamic, true);
	bgp_rd_index_on_release(NULL);
	case_end("the release of a reserved index notifies its owner");
}

static void claim_case(void)
{
	fresh();
	due("a claim of a free index succeeds",
	    bgp_rd_index_claim(7, BGP_RD_INDEX_TREE, &obj_tree) == NULL, true);
	due("the same claim again succeeds",
	    bgp_rd_index_claim(7, BGP_RD_INDEX_TREE, &obj_tree) == NULL, true);
	due("another object's claim names the holder",
	    bgp_rd_index_claim(7, BGP_RD_INDEX_TREE, &obj_a) != NULL, true);
	due("a claim of 0 takes nothing",
	    bgp_rd_index_claim(0, BGP_RD_INDEX_TREE, &obj_a) == NULL &&
		    bgp_rd_index_holder(0) == NULL,
	    true);
	due("the allocation passes the claimed index", alloc_one(&obj_b), 1);
	bgp_rd_index_reserve_begin();
	due("0 is never reserved", bgp_rd_index_reserve(0) == NULL && !bgp_rd_index_reserved(0),
	    true);
	case_end("a claim takes a free index or names the holder");
}

static void exhaustion_case(void)
{
	unsigned int i;
	unsigned int wrong = 0;
	uint16_t index = 4711;

	fresh();
	for (i = 1; i <= BGP_RD_INDEX_MAX; i++) {
		if (!bgp_rd_index_alloc(&index, BGP_RD_INDEX_ES_FRAG, &obj_a) || index != i)
			wrong++;
	}
	due("allocations out of order or refused", wrong, 0);
	index = 4711;
	due("the allocation past the last index fails",
	    bgp_rd_index_alloc(&index, BGP_RD_INDEX_ES_FRAG, &obj_b), false);
	due("and writes no index", index, 0);
	bgp_rd_index_release(100, &obj_a);
	due("after one release the allocation gives that index", alloc_one(&obj_b), 100);
	case_end("exhaustion returns false, never an index taken");
}

static void exhaustion_reserved_case(void)
{
	unsigned int i;
	uint16_t index = 4711;

	fresh();
	bgp_rd_index_reserve_begin();
	for (i = 1; i <= BGP_RD_INDEX_MAX; i++)
		bgp_rd_index_reserve(i);
	due("the allocation with every index reserved fails",
	    bgp_rd_index_alloc(&index, BGP_RD_INDEX_INSTANCE, &obj_a), false);
	due("and writes no index", index, 0);
	case_end("every index reserved, the allocation fails");
}

int main(void)
{
	bgp_rd_index_init();

	first_index_case();
	release_case();
	foreign_release_case();
	reserved_skip_case();
	reserve_over_holder_case();
	release_notifies_case();
	claim_case();
	exhaustion_case();
	exhaustion_reserved_case();

	bgp_rd_index_finish();
	return failed;
}
