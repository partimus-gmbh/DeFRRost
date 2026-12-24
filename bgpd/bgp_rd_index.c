// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The RD indexes, see bgp_rd_index.h. No index past 65535 is given (a
 * holder field has 16 bits, it would hold 0 or another holder's index),
 * and no caller releases an index it does not hold, 0 included.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "jhash.h"
#include "log.h"
#include "memory.h"
#include "typesafe.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_rd_index.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_RD_INDEX, "BGP RD index holder");
DEFINE_MTYPE_STATIC(BGPD, BGP_RD_INDEX_WAITER, "BGP RD index waiter");

#define RD_INDEX_WORDS ((BGP_RD_INDEX_MAX + 1) / 64)

PREDECL_HASH(rd_index_holders);

struct rd_index_entry {
	struct rd_index_holders_item item;
	uint16_t index;
	struct bgp_rd_index_holder holder;
};

static int rd_index_entry_cmp(const struct rd_index_entry *a, const struct rd_index_entry *b)
{
	return (int)a->index - (int)b->index;
}

static uint32_t rd_index_entry_hash(const struct rd_index_entry *e)
{
	return jhash_1word(e->index, 0x52446964);
}

DECLARE_HASH(rd_index_holders, struct rd_index_entry, item, rd_index_entry_cmp,
	     rd_index_entry_hash);

PREDECL_DLIST(rd_index_waiters);

/* A holder that waits for an index: want, or any (0). */
struct rd_index_waiter {
	struct rd_index_waiters_item item;
	enum bgp_rd_index_kind kind;
	void *object;
	uint16_t want;
};

DECLARE_DLIST(rd_index_waiters, struct rd_index_waiter, item);

static struct {
	bool inited;
	uint64_t held[RD_INDEX_WORDS];
	uint64_t reserved[RD_INDEX_WORDS];
	/* the indexes a waiter of a claim waits for: no allocation takes them */
	uint64_t wanted[RD_INDEX_WORDS];
	struct rd_index_holders_head holders;
	struct rd_index_waiters_head waiters;
	bgp_rd_index_grant_fn on_grant[BGP_RD_INDEX_KIND_MAX];
	struct event *t_grant;
} rdx;

#ifdef DEV_BUILD
/* the holder of `test bgp rd-index hold-free` */
static int rd_index_test_holder;
#endif

static bool bit_test(const uint64_t *map, uint16_t index)
{
	return (map[index / 64] >> (index % 64)) & 1;
}

static void bit_set(uint64_t *map, uint16_t index)
{
	map[index / 64] |= (uint64_t)1 << (index % 64);
}

static void bit_clear(uint64_t *map, uint16_t index)
{
	map[index / 64] &= ~((uint64_t)1 << (index % 64));
}

static struct rd_index_entry *rd_index_find(uint16_t index)
{
	struct rd_index_entry ref = { .index = index };

	return rd_index_holders_find(&rdx.holders, &ref);
}

static void rd_index_hold(uint16_t index, enum bgp_rd_index_kind kind, const void *object,
			  bool dynamic)
{
	struct rd_index_entry *e = XCALLOC(MTYPE_BGP_RD_INDEX, sizeof(*e));

	e->index = index;
	e->holder.kind = kind;
	e->holder.object = object;
	e->holder.dynamic = dynamic;
	rd_index_holders_add(&rdx.holders, e);
	bit_set(rdx.held, index);
}

/* The lowest index an allocation gives, 0: none. */
static uint16_t rd_index_lowest_free(void)
{
	unsigned int w;
	uint64_t taken;

	for (w = 0; w < RD_INDEX_WORDS; w++) {
		taken = rdx.held[w] | rdx.reserved[w] | rdx.wanted[w];
		if (taken != UINT64_MAX)
			return (uint16_t)(w * 64 + __builtin_ctzll(~taken));
	}
	return 0;
}

static struct rd_index_waiter *rd_index_waiter_of(const void *object)
{
	struct rd_index_waiter *w;

	frr_each (rd_index_waiters, &rdx.waiters, w)
		if (w->object == object)
			return w;
	return NULL;
}

/* w waits no longer; the index it wanted is free for allocations unless another waits for it. */
static void rd_index_waiter_del(struct rd_index_waiter *w)
{
	struct rd_index_waiter *other;
	uint16_t want = w->want;

	rd_index_waiters_del(&rdx.waiters, w);
	XFREE(MTYPE_BGP_RD_INDEX_WAITER, w);
	if (!want)
		return;
	frr_each (rd_index_waiters, &rdx.waiters, other)
		if (other->want == want)
			return;
	bit_clear(rdx.wanted, want);
}

static void rd_index_unwait(const void *object)
{
	struct rd_index_waiter *w = rd_index_waiter_of(object);

	if (w)
		rd_index_waiter_del(w);
}

/* (kind, object) waits for want (0: any), in place of what it waited for. */
static void rd_index_wait(enum bgp_rd_index_kind kind, void *object, uint16_t want)
{
	struct rd_index_waiter *w = rd_index_waiter_of(object);

	if (w && w->kind == kind && w->want == want)
		return;
	if (w)
		rd_index_waiter_del(w);
	w = XCALLOC(MTYPE_BGP_RD_INDEX_WAITER, sizeof(*w));
	w->kind = kind;
	w->object = object;
	w->want = want;
	rd_index_waiters_add_tail(&rdx.waiters, w);
	if (want)
		bit_set(rdx.wanted, want);
}

static void rd_index_grant_event(struct event *event)
{
	bgp_rd_index_grant();
}

/* An index may have become free for a waiter: the grant, as an event of bgpd's loop. */
static void rd_index_wake(void)
{
	if (!rd_index_waiters_count(&rdx.waiters) || !bm || !bm->master)
		return;
	event_add_event(bm->master, rd_index_grant_event, NULL, 0, &rdx.t_grant);
}

void bgp_rd_index_init(void)
{
	if (rdx.inited)
		return;
	memset(rdx.held, 0, sizeof(rdx.held));
	memset(rdx.reserved, 0, sizeof(rdx.reserved));
	memset(rdx.wanted, 0, sizeof(rdx.wanted));
	memset(rdx.on_grant, 0, sizeof(rdx.on_grant));
	rd_index_holders_init(&rdx.holders);
	rd_index_waiters_init(&rdx.waiters);
	/* 0 is no index: held by nobody, given to nobody */
	bit_set(rdx.held, 0);
	rdx.inited = true;
}

void bgp_rd_index_finish(void)
{
	struct rd_index_entry *e;
	struct rd_index_waiter *w;

	if (!rdx.inited)
		return;
	event_cancel(&rdx.t_grant);
	while ((e = rd_index_holders_pop(&rdx.holders)))
		XFREE(MTYPE_BGP_RD_INDEX, e);
	rd_index_holders_fini(&rdx.holders);
	while ((w = rd_index_waiters_pop(&rdx.waiters)))
		XFREE(MTYPE_BGP_RD_INDEX_WAITER, w);
	rd_index_waiters_fini(&rdx.waiters);
	memset(rdx.on_grant, 0, sizeof(rdx.on_grant));
	rdx.inited = false;
}

bool bgp_rd_index_alloc(uint16_t *index, enum bgp_rd_index_kind kind, void *object)
{
	assert(rdx.inited);
	*index = rd_index_lowest_free();
	if (*index) {
		rd_index_hold(*index, kind, object, true);
		rd_index_unwait(object);
		return true;
	}

	rd_index_wait(kind, object, 0);
	zlog_warn("RD index: none left for a holder of kind %d, it derives no auto RD and waits for one",
		  kind);
	return false;
}

const struct bgp_rd_index_holder *bgp_rd_index_claim(uint16_t index, enum bgp_rd_index_kind kind,
						     void *object)
{
	struct rd_index_entry *e;

	assert(rdx.inited);
	if (index == 0)
		return NULL;
	e = rd_index_find(index);
	if (e && e->holder.object != object) {
		rd_index_wait(kind, object, index);
		return &e->holder;
	}
	if (!e)
		rd_index_hold(index, kind, object, false);
	rd_index_unwait(object);
	return NULL;
}

void bgp_rd_index_release(uint16_t index, const void *object)
{
	struct rd_index_entry *e;

	/* a holder freed after bgp_rd_index_finish() at shutdown */
	if (!rdx.inited)
		return;
	rd_index_unwait(object);
	if (index == 0)
		return;
	e = rd_index_find(index);
	if (!e || e->holder.object != object)
		return;
	rd_index_holders_del(&rdx.holders, e);
	XFREE(MTYPE_BGP_RD_INDEX, e);
	bit_clear(rdx.held, index);
	rd_index_wake();
}

const struct bgp_rd_index_holder *bgp_rd_index_holder(uint16_t index)
{
	struct rd_index_entry *e;

	if (index == 0 || !rdx.inited)
		return NULL;
	e = rd_index_find(index);
	return e ? &e->holder : NULL;
}

bool bgp_rd_index_waiting(const void *object, uint16_t *index)
{
	struct rd_index_waiter *w = rdx.inited ? rd_index_waiter_of(object) : NULL;

	if (index)
		*index = w ? w->want : 0;
	return w != NULL;
}

void bgp_rd_index_reserve_begin(void)
{
	memset(rdx.reserved, 0, sizeof(rdx.reserved));
}

void bgp_rd_index_reserve_end(void)
{
	/* what the reservations kept from the waiters of any index may be free now */
	rd_index_wake();
}

const struct bgp_rd_index_holder *bgp_rd_index_reserve(uint16_t index)
{
	if (index == 0)
		return NULL;
	bit_set(rdx.reserved, index);
	return bgp_rd_index_holder(index);
}

bool bgp_rd_index_reserved(uint16_t index)
{
	return index != 0 && bit_test(rdx.reserved, index);
}

void bgp_rd_index_on_grant(enum bgp_rd_index_kind kind, bgp_rd_index_grant_fn fn)
{
	if (kind > 0 && kind < BGP_RD_INDEX_KIND_MAX)
		rdx.on_grant[kind] = fn;
}

/*
 * The first waiter that can get an index now, with that index; NULL: none.
 * A waiter for one index gets it when nobody holds it; a waiter for any the
 * lowest index an allocation gives.
 */
static struct rd_index_waiter *rd_index_next_grant(uint16_t *index)
{
	struct rd_index_waiter *w;
	uint16_t lowest = rd_index_lowest_free();

	frr_each (rd_index_waiters, &rdx.waiters, w) {
		if (!rdx.on_grant[w->kind])
			continue;
		if (w->want && !bit_test(rdx.held, w->want)) {
			*index = w->want;
			return w;
		}
		if (!w->want && lowest) {
			*index = lowest;
			return w;
		}
	}
	return NULL;
}

void bgp_rd_index_grant(void)
{
	struct rd_index_waiter *w;
	enum bgp_rd_index_kind kind;
	uint16_t index = 0;
	void *object;
	bool dynamic;

	if (!rdx.inited)
		return;
	/*
	 * One waiter at a time: its kind's grant function may allocate,
	 * claim, release or end other waits.
	 */
	while ((w = rd_index_next_grant(&index))) {
		kind = w->kind;
		object = w->object;
		dynamic = !w->want;
		rd_index_waiter_del(w);
		rd_index_hold(index, kind, object, dynamic);
		rdx.on_grant[kind](object, index);
	}
}

struct bgp_rd_want bgp_rd_want_of(bool automatic, uint32_t number, const struct prefix_rd *rd,
				  struct in_addr router_id)
{
	struct bgp_rd_want want = {
		.kind = automatic ? BGP_RD_WANT_AUTOMATIC : BGP_RD_WANT_CONFIGURED,
	};
	struct rd_ip rd_ip;

	if (automatic) {
		if (number <= BGP_RD_INDEX_MAX)
			want.number = number;
		return want;
	}
	if (decode_rd_type(rd->val) != RD_TYPE_IP)
		return want;
	decode_rd_ip(rd->val + 2, &rd_ip);
	if (router_id.s_addr != INADDR_ANY && rd_ip.ip.s_addr == router_id.s_addr)
		want.number = rd_ip.val;
	return want;
}

/* Who has each number in the pass that runs: its place in the array + 1, 0: nobody. */
static uint32_t rd_places[BGP_RD_INDEX_MAX + 1];

static bool rd_give(struct bgp_rd_answer *answers, unsigned int i, uint16_t number)
{
	if (rd_places[number])
		return false;
	rd_places[number] = i + 1;
	answers[i].status = BGP_RD_GIVEN;
	answers[i].number = number;
	return true;
}

static void rd_assign_configuration(const struct bgp_rd_want *wants, struct bgp_rd_answer *answers,
				    unsigned int count, enum bgp_rd_want_kind kind,
				    bool router_id_known)
{
	bool automatic = kind == BGP_RD_WANT_AUTOMATIC;
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (wants[i].kind != kind)
			continue;
		if (automatic && !router_id_known) {
			answers[i].status = BGP_RD_NO_ROUTER_ID;
		} else if (!router_id_known || !wants[i].number) {
			answers[i].status = automatic ? BGP_RD_NO_NUMBER : BGP_RD_NOT_NEEDED;
		} else if (!rd_give(answers, i, wants[i].number)) {
			answers[i].status = BGP_RD_TAKEN;
			answers[i].holder = rd_places[wants[i].number] - 1;
		}
	}
}

/* The first free number from start upwards, behind max from 1 on. */
static bool rd_give_from(struct bgp_rd_answer *answers, unsigned int i, uint16_t start,
			 uint16_t max)
{
	uint16_t number = start;

	do {
		if (rd_give(answers, i, number))
			return true;
		number = number < max ? number + 1 : 1;
	} while (number != start);
	return false;
}

/* A fragment that has no number yet in the pass that runs. */
static bool rd_frag_open(const struct bgp_rd_want *want, const struct bgp_rd_answer *answer)
{
	return want->kind == BGP_RD_WANT_FRAGMENT && answer->status != BGP_RD_GIVEN;
}

static void rd_assign_fragments(const struct bgp_rd_want *wants, struct bgp_rd_answer *answers,
				unsigned int count, uint16_t max)
{
	unsigned int i;
	bool given;

	for (i = 0; i < count; i++)
		if (rd_frag_open(&wants[i], &answers[i]) && wants[i].number == wants[i].start)
			rd_give(answers, i, wants[i].start);

	/* a start given here can be the number of a displaced one, which then needs its own */
	do {
		given = false;
		for (i = 0; i < count; i++) {
			if (!rd_frag_open(&wants[i], &answers[i]))
				continue;
			if (wants[i].number && !rd_places[wants[i].number])
				continue;
			if (rd_give(answers, i, wants[i].start))
				given = true;
		}
	} while (given);

	for (i = 0; i < count; i++)
		if (rd_frag_open(&wants[i], &answers[i]) && wants[i].number)
			rd_give(answers, i, wants[i].number);

	for (i = 0; i < count; i++)
		if (rd_frag_open(&wants[i], &answers[i]) &&
		    !rd_give_from(answers, i, wants[i].start, max))
			return;
}

void bgp_rd_assign(const struct bgp_rd_want *wants, struct bgp_rd_answer *answers,
		   unsigned int count, bool router_id_known, uint16_t max)
{
	unsigned int i;

	memset(rd_places, 0, (max + 1) * sizeof(rd_places[0]));
	memset(answers, 0, count * sizeof(*answers));

	rd_assign_configuration(wants, answers, count, BGP_RD_WANT_AUTOMATIC, router_id_known);
	rd_assign_configuration(wants, answers, count, BGP_RD_WANT_CONFIGURED, router_id_known);
	if (router_id_known) {
		rd_assign_fragments(wants, answers, count, max);
		return;
	}
	for (i = 0; i < count; i++)
		if (wants[i].kind == BGP_RD_WANT_FRAGMENT)
			answers[i].status = BGP_RD_NO_ROUTER_ID;
}

enum bgp_rd_act bgp_rd_step(bool was_held, const struct prefix_rd *before, bool is_held,
			    const struct prefix_rd *now)
{
	if (!was_held)
		return is_held ? BGP_RD_ACT_ENTER : BGP_RD_ACT_NOTHING;
	if (!is_held)
		return BGP_RD_ACT_LEAVE;
	return memcmp(before->val, now->val, sizeof(now->val)) ? BGP_RD_ACT_MOVE
							       : BGP_RD_ACT_NOTHING;
}

bool bgp_rd_frag_entitled(bool local, bool evpn_on, const struct bgp *table, const struct bgp *evpn)
{
	return local && evpn_on && table && table == evpn;
}

const char *bgp_rd_none_text(enum bgp_rd_status status)
{
	switch (status) {
	case BGP_RD_NONE_FREE:
		return "no RD number is free";
	case BGP_RD_NO_ROUTER_ID:
		return "no router ID is known";
	case BGP_RD_NO_NUMBER:
		return "its VNI is above 65535 and no auto-index is set";
	case BGP_RD_TAKEN:
		return "its RD is held by another one";
	case BGP_RD_GIVEN:
	case BGP_RD_NOT_NEEDED:
		break;
	}
	return "its RD is not derived yet";
}

#ifdef DEV_BUILD
/*
 * Test hooks, in a development build only (they take indexes from every
 * holder to come): the index space filled by a test holder, and given
 * back index by index, so that a test reaches exhaustion without 65,535
 * objects.
 */
DEFUN_HIDDEN (test_bgp_rd_index_hold_free,
	      test_bgp_rd_index_hold_free_cmd,
	      "test bgp rd-index hold-free",
	      "Test\n"
	      BGP_STR
	      "RD indexes\n"
	      "Hold every index an allocation would give, for a test holder\n")
{
	unsigned int count = 0;
	uint16_t index;

	while ((index = rd_index_lowest_free())) {
		rd_index_hold(index, BGP_RD_INDEX_TEST, &rd_index_test_holder, true);
		count++;
	}
	vty_out(vty, "%u indexes held by the test holder\n", count);
	return CMD_SUCCESS;
}

DEFUN_HIDDEN (test_bgp_rd_index_release,
	      test_bgp_rd_index_release_cmd,
	      "test bgp rd-index release <(1-65535)|all>",
	      "Test\n"
	      BGP_STR
	      "RD indexes\n"
	      "Give back what the test holder holds\n"
	      "One index\n"
	      "Every index\n")
{
	const struct bgp_rd_index_holder *h;
	unsigned int index;

	/* test bgp rd-index release WHAT: the argument is argv[4] */
	if (strmatch(argv[4]->text, "all")) {
		for (index = 1; index <= BGP_RD_INDEX_MAX; index++) {
			h = bgp_rd_index_holder(index);
			if (h && h->kind == BGP_RD_INDEX_TEST)
				bgp_rd_index_release(index, &rd_index_test_holder);
		}
		return CMD_SUCCESS;
	}
	index = strtoul(argv[4]->arg, NULL, 10);
	h = bgp_rd_index_holder(index);
	if (!h || h->kind != BGP_RD_INDEX_TEST) {
		vty_out(vty, "%% index %u is not held by the test holder\n", index);
		return CMD_WARNING;
	}
	bgp_rd_index_release(index, &rd_index_test_holder);
	return CMD_SUCCESS;
}
#endif /* DEV_BUILD */

void bgp_rd_index_vty_init(void)
{
#ifdef DEV_BUILD
	install_element(ENABLE_NODE, &test_bgp_rd_index_hold_free_cmd);
	install_element(ENABLE_NODE, &test_bgp_rd_index_release_cmd);
#endif
}
