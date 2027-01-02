// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The RD indexes (bgpd/bgp_rd_index.h). Each case starts from
 * a fresh owner (bgp_rd_index_finish(), then bgp_rd_index_init()). The
 * holders are the addresses of the objects below; nothing else of bgpd
 * runs. Without bgpd's loop the program runs the grant itself
 * (bgp_rd_index_grant()), where bgpd runs it as an event after a release.
 * The index space is filled by reservations, never by 65,535 holders,
 * except where a case says otherwise.
 */

#include <zebra.h>

#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgp_rd_index.h"

/* the program links bgpd's library, which names them */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int obj_a, obj_b, obj_c, obj_tree, obj_tree2;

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

static uint16_t alloc_one(void *object)
{
	uint16_t index = 4711;

	due("the allocation succeeds", bgp_rd_index_alloc(&index, BGP_RD_INDEX_VNI, object), true);
	return index;
}

/* What the grant functions were called with, in order. */
#define GRANTS_MAX 8
static struct {
	enum bgp_rd_index_kind kind;
	void *object;
	uint16_t index;
} grants[GRANTS_MAX];
static unsigned int grant_count;

static void granted(enum bgp_rd_index_kind kind, void *object, uint16_t index)
{
	if (grant_count < GRANTS_MAX) {
		grants[grant_count].kind = kind;
		grants[grant_count].object = object;
		grants[grant_count].index = index;
	}
	grant_count++;
}

static void granted_instance(void *object, uint16_t index)
{
	granted(BGP_RD_INDEX_INSTANCE, object, index);
}

static void granted_vni(void *object, uint16_t index)
{
	granted(BGP_RD_INDEX_VNI, object, index);
}

static void granted_es_frag(void *object, uint16_t index)
{
	granted(BGP_RD_INDEX_ES_FRAG, object, index);
}

static void granted_tree(void *object, uint16_t index)
{
	granted(BGP_RD_INDEX_TREE, object, index);
}

static void granted_tree_ipvrf(void *object, uint16_t index)
{
	granted(BGP_RD_INDEX_TREE_IPVRF, object, index);
}

/* A fresh owner with a grant function for every holder kind, no grant seen. */
static void fresh_with_grants(void)
{
	fresh();
	bgp_rd_index_on_grant(BGP_RD_INDEX_INSTANCE, granted_instance);
	bgp_rd_index_on_grant(BGP_RD_INDEX_VNI, granted_vni);
	bgp_rd_index_on_grant(BGP_RD_INDEX_ES_FRAG, granted_es_frag);
	bgp_rd_index_on_grant(BGP_RD_INDEX_TREE, granted_tree);
	bgp_rd_index_on_grant(BGP_RD_INDEX_TREE_IPVRF, granted_tree_ipvrf);
	grant_count = 0;
	memset(grants, 0, sizeof(grants));
}

/* Every index reserved but those in keep (0 ends the list). */
static void reserve_all_but(const uint16_t *keep)
{
	unsigned int i, k;
	bool kept;

	bgp_rd_index_reserve_begin();
	for (i = 1; i <= BGP_RD_INDEX_MAX; i++) {
		kept = false;
		for (k = 0; keep[k]; k++)
			kept = kept || keep[k] == i;
		if (!kept)
			bgp_rd_index_reserve(i);
	}
}

/* whether index is held by object, and so (dynamic or claimed) */
static bool held_by(uint16_t index, const void *object, bool dynamic)
{
	const struct bgp_rd_index_holder *h = bgp_rd_index_holder(index);

	return h && h->object == object && h->dynamic == dynamic;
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

/*
 * Exhaustion with each holder kind: every index reserved, the dynamic
 * kinds (an instance, a classic VNI, an ES fragment) get no index, 0
 * written, and wait for any; the claimed kinds (a bridge domain, an
 * IP-VRF of the tree) whose index another holder has, wait for that one.
 */
static void exhaustion_kinds_case(void)
{
	static const uint16_t keep[] = { 0 };
	static const enum bgp_rd_index_kind dynamic_kinds[] = {
		BGP_RD_INDEX_INSTANCE,
		BGP_RD_INDEX_VNI,
		BGP_RD_INDEX_ES_FRAG,
	};
	static int objects[3];
	uint16_t index, waited;
	unsigned int k;

	fresh_with_grants();
	alloc_one(&obj_a);
	reserve_all_but(keep);
	for (k = 0; k < array_size(dynamic_kinds); k++) {
		index = 4711;
		due("an allocation of a dynamic kind fails",
		    bgp_rd_index_alloc(&index, dynamic_kinds[k], &objects[k]), false);
		due("and writes no index", index, 0);
		waited = 4711;
		due("its holder waits", bgp_rd_index_waiting(&objects[k], &waited), true);
		due("for any index", waited, 0);
	}
	due("a bridge domain's claim of a held index names the holder",
	    bgp_rd_index_claim(1, BGP_RD_INDEX_TREE, &obj_tree) != NULL, true);
	due("the bridge domain waits", bgp_rd_index_waiting(&obj_tree, &waited) && waited == 1,
	    true);
	due("an IP-VRF's claim of a held index names the holder",
	    bgp_rd_index_claim(1, BGP_RD_INDEX_TREE_IPVRF, &obj_tree2) != NULL, true);
	due("the IP-VRF waits", bgp_rd_index_waiting(&obj_tree2, &waited) && waited == 1, true);
	bgp_rd_index_grant();
	due("nothing is free: no grant", grant_count, 0);
	due("index 0 has no holder", bgp_rd_index_holder(0) == NULL, true);
	case_end("exhaustion with each holder kind: no index, a wait");
}

/*
 * A release gives the index to the holder that waited for any, with no
 * reservation changed in between (no commit): the grant function of its
 * kind is called with it, the index is held for it, its wait is over.
 */
static void release_grants_any_case(void)
{
	static const uint16_t keep[] = { 7, 0 };
	uint16_t index = 4711;

	fresh_with_grants();
	reserve_all_but(keep);
	due("the one free index", alloc_one(&obj_a), 7);
	due("the next allocation fails", bgp_rd_index_alloc(&index, BGP_RD_INDEX_ES_FRAG, &obj_b),
	    false);
	bgp_rd_index_release(7, &obj_a);
	bgp_rd_index_grant();
	due("one grant", grant_count, 1);
	due("to the waiter's kind", grants[0].kind, BGP_RD_INDEX_ES_FRAG);
	due("to the waiter", grants[0].object == &obj_b, true);
	due("of the released index", grants[0].index, 7);
	due("held for the waiter, dynamic", held_by(7, &obj_b, true), true);
	due("its wait is over", bgp_rd_index_waiting(&obj_b, NULL), false);
	bgp_rd_index_grant();
	due("a second grant run grants nothing", grant_count, 1);
	case_end("a release gives the index to a waiter, no commit in between");
}

/*
 * A waiter for one index against a waiter for any: the released index
 * goes to the one that needs it, and no allocation takes it before the
 * grant runs; the waiter for any gets the next released index.
 */
static void one_against_any_case(void)
{
	static const uint16_t keep[] = { 5, 9, 0 };
	uint16_t index = 4711;

	fresh_with_grants();
	reserve_all_but(keep);
	due("the first free index", alloc_one(&obj_a), 5);
	due("the second free index", alloc_one(&obj_c), 9);
	due("an allocation fails", bgp_rd_index_alloc(&index, BGP_RD_INDEX_VNI, &obj_b), false);
	due("a claim of 5 names its holder",
	    bgp_rd_index_claim(5, BGP_RD_INDEX_TREE, &obj_tree) != NULL, true);
	bgp_rd_index_release(5, &obj_a);
	index = 4711;
	due("before the grant, no allocation takes the index a claim waits for",
	    bgp_rd_index_alloc(&index, BGP_RD_INDEX_INSTANCE, &obj_tree2), false);
	bgp_rd_index_release(0, &obj_tree2);
	bgp_rd_index_grant();
	due("one grant", grant_count, 1);
	due("to the bridge domain", grants[0].object == &obj_tree, true);
	due("of 5", grants[0].index, 5);
	due("held for it, claimed", held_by(5, &obj_tree, false), true);
	due("the waiter for any still waits", bgp_rd_index_waiting(&obj_b, NULL), true);
	bgp_rd_index_release(9, &obj_c);
	bgp_rd_index_grant();
	due("a second grant", grant_count, 2);
	due("to the waiter for any", grants[1].object == &obj_b, true);
	due("of 9", grants[1].index, 9);
	due("held for it, dynamic", held_by(9, &obj_b, true), true);
	case_end("a waiter for one index against a waiter for any");
}

/*
 * The router-id changes under a configured RD (router-id:k): the bridge
 * domain claims k, which an ES fragment holds, and k was not reserved at
 * the last commit (the configured RD was not the router-id's then). The
 * fragment's release gives k to the bridge domain, with no commit in
 * between.
 */
static void router_id_claim_case(void)
{
	uint16_t k;

	fresh_with_grants();
	k = alloc_one(&obj_a);
	/* the last commit reserved nothing of the bridge domain */
	bgp_rd_index_reserve_begin();
	due("k is not reserved", bgp_rd_index_reserved(k), false);
	/* the router-id moves the configured RD onto k */
	due("the claim of k names the fragment",
	    bgp_rd_index_claim(k, BGP_RD_INDEX_TREE, &obj_tree) != NULL, true);
	bgp_rd_index_release(k, &obj_a);
	bgp_rd_index_grant();
	due("one grant", grant_count, 1);
	due("to the bridge domain", grants[0].object == &obj_tree, true);
	due("of k", grants[0].index, k);
	due("k held for it", held_by(k, &obj_tree, false), true);
	case_end("a claim moved by the router-id gets its index at the release");
}

/*
 * A wait ends with the release of the waiter (a holder freed while it
 * waits releases its 0), with a later claim of another index (the
 * router-id moved the RD again), and with a successful allocation.
 */
static void wait_ends_case(void)
{
	static const uint16_t keep[] = { 0 };
	uint16_t index = 4711, waited = 0;

	fresh_with_grants();
	alloc_one(&obj_a);
	alloc_one(&obj_c);
	reserve_all_but(keep);
	due("an allocation fails", bgp_rd_index_alloc(&index, BGP_RD_INDEX_VNI, &obj_b), false);
	bgp_rd_index_release(0, &obj_b);
	due("the freed waiter waits no longer", bgp_rd_index_waiting(&obj_b, NULL), false);
	bgp_rd_index_claim(1, BGP_RD_INDEX_TREE, &obj_tree);
	bgp_rd_index_claim(2, BGP_RD_INDEX_TREE, &obj_tree);
	due("a later claim replaces the wait",
	    bgp_rd_index_waiting(&obj_tree, &waited) && waited == 2, true);
	bgp_rd_index_release(1, &obj_a);
	bgp_rd_index_reserve_begin();
	bgp_rd_index_grant();
	due("no grant: nobody waits for 1 or any", grant_count, 0);
	due("1 free", bgp_rd_index_holder(1) == NULL, true);
	due("an allocation takes the free index 1", alloc_one(&obj_b), 1);
	bgp_rd_index_release(2, &obj_c);
	bgp_rd_index_grant();
	due("2 to the bridge domain", grant_count == 1 && grants[0].index == 2, true);
	case_end("a wait ends with the release, a later claim or a success");
}

/*
 * The reservations of a commit end: a waiter for any gets an index they
 * kept, with no release.
 */
static void reservation_end_grants_case(void)
{
	static const uint16_t keep[] = { 0 };
	uint16_t index = 4711;

	fresh_with_grants();
	reserve_all_but(keep);
	due("an allocation fails", bgp_rd_index_alloc(&index, BGP_RD_INDEX_INSTANCE, &obj_b),
	    false);
	bgp_rd_index_reserve_begin();
	bgp_rd_index_grant();
	due("one grant", grant_count, 1);
	due("of the lowest index", grants[0].index, 1);
	due("to the instance",
	    grants[0].kind == BGP_RD_INDEX_INSTANCE && grants[0].object == &obj_b, true);
	case_end("the end of the reservations gives an index to a waiter");
}

/* A kind without a grant function keeps waiting; one is set, the next grant gives it the index. */
static void no_grant_function_case(void)
{
	static const uint16_t keep[] = { 3, 0 };
	uint16_t index = 4711;

	fresh();
	grant_count = 0;
	reserve_all_but(keep);
	alloc_one(&obj_a);
	due("an allocation fails", bgp_rd_index_alloc(&index, BGP_RD_INDEX_VNI, &obj_b), false);
	bgp_rd_index_release(3, &obj_a);
	bgp_rd_index_grant();
	due("no grant without a grant function", grant_count, 0);
	due("still waiting", bgp_rd_index_waiting(&obj_b, NULL), true);
	bgp_rd_index_on_grant(BGP_RD_INDEX_VNI, granted_vni);
	bgp_rd_index_grant();
	due("the grant with one", grant_count == 1 && grants[0].index == 3, true);
	case_end("a kind without a grant function keeps waiting");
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
	claim_case();
	exhaustion_case();
	exhaustion_reserved_case();
	exhaustion_kinds_case();
	release_grants_any_case();
	one_against_any_case();
	router_id_claim_case();
	wait_ends_case();
	reservation_end_grants_case();
	no_grant_function_case();

	bgp_rd_index_finish();
	return failed;
}
