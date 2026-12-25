// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of a restarting table (bgpd/bgp_gr_table.h).
 *
 * First each function over every input, against a table of what it answers.
 * Then a model of a router that restarts: the instances, their selection
 * queues, the queue to zebra and the neighbors, with the real functions in the
 * places where bgpd asks them. Every state that can be reached is visited, and
 * every event is tried in it, so every order of events is. What a hearer must
 * have when a word reaches it is worked out from the routes, not from the
 * functions. Then the model is run with one fault at a time, and the check that
 * is there for the fault has to find it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_gr_table.h"

static bool failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

/* ---- the functions, input by input ---- */

static void wait_opens_table(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 2048; bits++) {
		const struct bgp_gr_wait w = {
			.opened = bits & 1,
			.first_tier_over = bits & 2,
			.first_timer_runs = bits & 4,
			.second_tier_over = bits & 8,
			.second_timer_runs = bits & 16,
			.complete = bits & 32,
			.own_wait_to_come = bits & 64,
			.owing = bits & 128,
			.unsaid = bits & 256,
			.imports_wait = bits & 512,
			.can_open = bits & 1024,
		};

		ok &= bgp_gr_wait_opens(BGP_GR_OPENER_LOAD, &w) == !(bits & (2 | 4));
		ok &= bgp_gr_wait_opens(BGP_GR_OPENER_NEIGHBOR, &w) ==
		      (!(bits & 4) && (bits & (1 | 2)) != (1 | 2));
		ok &= bgp_gr_wait_opens(BGP_GR_OPENER_EVPN_WAIT, &w) == !(bits & (1 | 64));
		ok &= bgp_gr_wait_opens(BGP_GR_OPENER_SECOND_TIER, &w) == !(bits & (8 | 16 | 32));
		ok &= bgp_gr_wait_opens(BGP_GR_OPENER_EVPN_ROLE, &w) ==
		      ((bits & (1 | 4 | 1024)) == 1024);
		ok &= bgp_gr_wait_opens(BGP_GR_OPENER_EVPN_MOVE, &w) ==
		      ((bits & (2 | 8 | 128 | 256 | 512)) == (2 | 8 | 128 | 256 | 512) &&
		       !(bits & (4 | 16)));
	}
	result("when a wait opens", ok);
}

static void own_ended_table(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 64; bits++) {
		const struct bgp_gr_own own = {
			.opened = bits & 1,
			.complete = bits & 2,
			.mark_served = bits & 4,
			.can_open = bits & 8,
			.waits_for_evpn = bits & 16,
			.timer_runs = bits & 32,
		};
		/* opened, complete and the mark served, or not opened and no way to open */
		bool ended = (bits & (1 | 2 | 4 | 16 | 32)) == (1 | 2 | 4) ||
			     (bits & (1 | 8 | 16 | 32)) == 0;

		ok &= bgp_gr_own_ended(&own) == ended;
	}
	result("when an own wait has ended", ok);
}

static void word_due_table(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 256; bits++) {
		const bool said = (bits & (1 | 2 | 4)) == 1;
		struct bgp_gr_due due = {
			.hearer = BGP_GR_ZEBRA,
			.own_ended = bits & 1,
			.feeds_open = bits & 2 ? 2 : 0,
			.feeds_owing = bits & 4 ? 1 : 0,
			.held_back = bits & 8,
			.told = bits & 16,
			.pending_can_go = bits & 32,
			.complete_can_go = bits & 64,
			.installing = bits & 128,
		};

		ok &= bgp_gr_word_due(&due) ==
		      ((bits & (1 | 2 | 8 | 64)) == (1 | 64) && (bits & (16 | 32)) != 32);
		ok &= !bgp_gr_word_waits_for_install(&due);
		due.hearer = BGP_GR_NEIGHBORS;
		ok &= bgp_gr_word_due(&due) == (said && !(bits & 128));
		ok &= bgp_gr_word_waits_for_install(&due) == (said && (bits & 128));
	}
	result("when a word is due", ok);
}

#define N BGP_GR_WORD_NONE
#define O BGP_GR_WORD_OWED
#define M BGP_GR_WORD_MARKED
#define Q BGP_GR_WORD_QUEUED

/* the state after an event, for each state before it, and what is done */
struct word_row {
	enum bgp_gr_word_event event;
	enum bgp_gr_hearer hearer;
	/* 0 not due, 1 due, 2 both */
	int due;
	enum bgp_gr_word_state to[4];
	enum bgp_gr_word_action act[4];
	/* told afterwards: 0 no, 1 yes, 2 as before */
	int told[4];
};

#define NOTHING { BGP_GR_ACT_NONE, BGP_GR_ACT_NONE, BGP_GR_ACT_NONE, BGP_GR_ACT_NONE }
#define OUT	{ BGP_GR_ACT_NONE, BGP_GR_ACT_NONE, BGP_GR_ACT_LET_GO, BGP_GR_ACT_LET_GO }
#define KEEPS	{ 2, 2, 2, 2 }
#define UNTOLD	{ 0, 0, 0, 0 }

static const struct word_row word_rows[] = {
	{ BGP_GR_WORD_OPENS, BGP_GR_ZEBRA, 2, { O, O, O, O }, OUT, UNTOLD },
	{ BGP_GR_WORD_OPENS, BGP_GR_NEIGHBORS, 2, { O, O, O, O }, OUT, UNTOLD },
	{ BGP_GR_WORD_COMPLETED_UNOPENED, BGP_GR_ZEBRA, 2, { O, O, M, Q }, NOTHING, KEEPS },
	{ BGP_GR_WORD_COMPLETED_UNOPENED, BGP_GR_NEIGHBORS, 2, { N, O, M, Q }, NOTHING, KEEPS },
	{ BGP_GR_WORD_NOT_YET, BGP_GR_ZEBRA, 2, { N, O, O, O }, OUT, KEEPS },
	{ BGP_GR_WORD_NOT_YET, BGP_GR_NEIGHBORS, 2, { O, O, O, O }, OUT, KEEPS },
	{ BGP_GR_WORD_GOES_BEHIND, BGP_GR_ZEBRA, 2, { N, O, O, O }, OUT, KEEPS },
	{ BGP_GR_WORD_GOES_BEHIND, BGP_GR_NEIGHBORS, 2, { N, O, O, O }, OUT, KEEPS },
	{ BGP_GR_WORD_PENDING_CAN_GO, BGP_GR_NEIGHBORS, 2, { N, O, M, Q }, NOTHING, KEEPS },
	{ BGP_GR_WORD_SEND_FAILED, BGP_GR_ZEBRA, 2, { O, O, O, O }, OUT, UNTOLD },
	{ BGP_GR_WORD_SEND_FAILED, BGP_GR_NEIGHBORS, 2, { N, O, M, Q }, NOTHING, KEEPS },
	{ BGP_GR_WORD_DUE,
	  BGP_GR_ZEBRA,
	  2,
	  { N, M, M, Q },
	  { BGP_GR_ACT_NONE, BGP_GR_ACT_PUT_MARK, BGP_GR_ACT_NONE, BGP_GR_ACT_NONE },
	  KEEPS },
	{ BGP_GR_WORD_DUE,
	  BGP_GR_NEIGHBORS,
	  2,
	  { N, M, M, Q },
	  { BGP_GR_ACT_NONE, BGP_GR_ACT_PUT_MARK, BGP_GR_ACT_NONE, BGP_GR_ACT_NONE },
	  KEEPS },
	{ BGP_GR_WORD_MARK_TURN, BGP_GR_ZEBRA, 0, { N, O, O, Q }, NOTHING, KEEPS },
	{ BGP_GR_WORD_MARK_TURN, BGP_GR_NEIGHBORS, 0, { N, O, O, Q }, NOTHING, KEEPS },
	{ BGP_GR_WORD_MARK_TURN,
	  BGP_GR_ZEBRA,
	  1,
	  { N, O, Q, Q },
	  { BGP_GR_ACT_NONE, BGP_GR_ACT_NONE, BGP_GR_ACT_PUT_ENTRY, BGP_GR_ACT_NONE },
	  KEEPS },
	{ BGP_GR_WORD_MARK_TURN,
	  BGP_GR_NEIGHBORS,
	  1,
	  { N, O, N, Q },
	  { BGP_GR_ACT_NONE, BGP_GR_ACT_NONE, BGP_GR_ACT_ASK_NEIGHBORS, BGP_GR_ACT_NONE },
	  KEEPS },
	{ BGP_GR_WORD_ENTRY_TURN, BGP_GR_ZEBRA, 0, { N, O, M, O }, NOTHING, KEEPS },
	{ BGP_GR_WORD_ENTRY_TURN,
	  BGP_GR_ZEBRA,
	  1,
	  { N, O, M, N },
	  { BGP_GR_ACT_NONE, BGP_GR_ACT_NONE, BGP_GR_ACT_NONE, BGP_GR_ACT_SEND_COMPLETE },
	  KEEPS },
	{ BGP_GR_WORD_RELATION_ENDS, BGP_GR_ZEBRA, 2, { N, O, O, O }, OUT, UNTOLD },
	{ BGP_GR_WORD_RELATION_ENDS, BGP_GR_NEIGHBORS, 2, { N, O, M, Q }, NOTHING, KEEPS },
	{ BGP_GR_WORD_INSTANCE_ENDS, BGP_GR_ZEBRA, 2, { N, N, N, N }, OUT, UNTOLD },
	{ BGP_GR_WORD_INSTANCE_ENDS, BGP_GR_NEIGHBORS, 2, { N, N, N, N }, OUT, UNTOLD },
};

#undef N
#undef O
#undef M
#undef Q

static void word_step_table(void)
{
	bool ok = true;

	for (size_t i = 0; i < array_size(word_rows); i++) {
		const struct word_row *row = &word_rows[i];

		for (unsigned int bits = 0; bits < 16; bits++) {
			struct bgp_gr_word word = { .state = bits & 3, .told = bits & 4 };
			const struct bgp_gr_word old = word;
			bool due = bits & 8;

			if (row->due != 2 && row->due != due)
				continue;
			ok &= bgp_gr_word_step(&word, row->hearer, row->event, due) ==
			      row->act[old.state];
			ok &= word.state == row->to[old.state];
			ok &= word.told ==
			      (row->told[old.state] == 2 ? old.told : row->told[old.state] == 1);
		}
	}
	/* PENDING asks for told too: only a word that is owed, and only once */
	for (unsigned int bits = 0; bits < 8; bits++) {
		struct bgp_gr_word word = { .state = bits & 3, .told = bits & 4 };
		const struct bgp_gr_word old = word;
		bool says = old.state == BGP_GR_WORD_OWED && !old.told;

		ok &= bgp_gr_word_step(&word, BGP_GR_ZEBRA, BGP_GR_WORD_PENDING_CAN_GO, false) ==
		      (says ? BGP_GR_ACT_SEND_PENDING : BGP_GR_ACT_NONE);
		ok &= word.state == old.state && word.told == (old.told || says);
	}
	result("the steps of a word", ok);
}

/* ---- the model ---- */

/*
 * D is the default instance, with the EVPN role and the VPN table. A is a
 * tenant, with an L3VNI, it sends type 5 routes. B is a VRF without one. A and
 * B can import from each other. P does no graceful restart and imports from A.
 */
enum inst { D, A, B, P, INSTS };

enum tab {
	T_EVPN,
	T_A,
	T_B,
	T_P,
	T_VPN,
	/* L2VPN EVPN of B, for the role that moves */
	T_FAB,
	TABS
};

static const enum inst inst_of[TABS] = { D, A, B, P, D, B };

enum item {
	/* a route of A's neighbor, its copy in B and in P, its type 5 route */
	X_A,
	X_A_B,
	X_A_P,
	X_A_T5,
	/* a route of B's neighbor, its copies, and the type 5 route of the one in A */
	X_B,
	X_B_A,
	X_B_V,
	X_B_A_T5,
	/* an EVPN route and its import in A */
	X_E,
	X_E_A,
	/* a labeled type 5 route and its copy in B, by the VPN table */
	X_L,
	X_L_B,
	/* an EVPN route of B's neighbor and its import in A */
	X_F,
	X_F_A,
	ITEMS,
	NO_ITEM = ITEMS
};

/* when a route is made from another one */
enum when {
	MADE_ROOT,
	/* when it is received (or, for a leak, as the world says) */
	MADE_RECEIVED,
	MADE_LEAK,
	MADE_SELECTED,
};

static const struct {
	enum tab tab;
	enum item parent;
	enum when when;
} items[ITEMS] = {
	[X_A] = { T_A, NO_ITEM, MADE_ROOT },	[X_A_B] = { T_B, X_A, MADE_LEAK },
	[X_A_P] = { T_P, X_A, MADE_LEAK },	[X_A_T5] = { T_EVPN, X_A, MADE_SELECTED },
	[X_B] = { T_B, NO_ITEM, MADE_ROOT },	[X_B_A] = { T_A, X_B, MADE_LEAK },
	[X_B_V] = { T_VPN, X_B, MADE_LEAK },	[X_B_A_T5] = { T_EVPN, X_B_A, MADE_SELECTED },
	[X_E] = { T_EVPN, NO_ITEM, MADE_ROOT }, [X_E_A] = { T_A, X_E, MADE_RECEIVED },
	[X_L] = { T_EVPN, NO_ITEM, MADE_ROOT }, [X_L_B] = { T_B, X_L, MADE_RECEIVED },
	[X_F] = { T_FAB, NO_ITEM, MADE_ROOT },	[X_F_A] = { T_A, X_F, MADE_RECEIVED },
};

enum item_state {
	I_NO,
	I_HELD,
	I_SELQ,
	/* selected, zebra does not have it (or never gets it) */
	I_SELECTED,
	I_ZQ,
	I_WRITTEN,
};

/* what stands in a queue: a kind and a table or an item */
#define K_ITEM	    0x10
#define K_OWN	    0x20
#define K_ZEBRA	    0x30
#define K_NEIGHBORS 0x40
#define K_KIND	    0xf0

#define QLEN 13

struct table_state {
	uint8_t opened : 1, first_over : 1, second_over : 1, complete : 1;
	uint8_t first_run : 1, second_run : 1, second_req : 1, select_run : 1;
	uint8_t mark_served : 1, mark : 1, told : 1, pending_late : 1;
	uint8_t said : 1, first_ended : 1, second_ended : 1, timed_out : 1;
	uint8_t zword : 2, nword : 2;
	/* the timer of its own wait for zebra's answers, that of its End-of-RIB */
	uint8_t install_run : 1, late_run : 1, late_over : 1;
};

struct item_info {
	uint8_t state : 3, in_wait : 1, nh_open : 1;
	/* made by a commit when the word of its table was given: to zebra, to the neighbors */
	uint8_t late_zebra : 1, late_neighbors : 1;
	/* selected, and no update has it before zebra answers */
	uint8_t installing : 1;
};

struct model {
	struct table_state t[TABS];
	struct item_info x[ITEMS];
	uint8_t selq[INSTS][QLEN];
	uint8_t zq[QLEN];
	/* bits by instance */
	uint8_t up, eor, gr, record, deleted;
	/* bits by table: a session of a neighbor that hears of the table */
	uint8_t sess, sess_eor, sess_dirty, sess_started;
	uint8_t a_imports_b : 1, b_imports_a : 1, loaded : 1, window : 1;
	uint8_t restarting : 1, conn : 1, held_back : 1;
	/* the pass is asked for, one other event can still come before it */
	uint8_t pass : 2;
	uint8_t role_b : 1, send_fails : 1, moved_back : 1;
	/* the tenant was complete when the role moved: that was a change like any other */
	uint8_t role_late : 1;
	uint8_t budget;
};

enum event_kind {
	EV_LOAD,
	EV_WINDOW,
	EV_PASS,
	EV_ZQ,
	EV_CONNECT,
	EV_HOLD_ENDS,
	/* by instance */
	EV_UP,
	EV_EOR = EV_UP + INSTS,
	EV_SELQ = EV_EOR + INSTS,
	/* by table */
	EV_FIRST = EV_SELQ + INSTS,
	EV_SECOND = EV_FIRST + TABS,
	EV_SELECT = EV_SECOND + TABS,
	EV_SESSION = EV_SELECT + TABS,
	EV_SENDER = EV_SESSION + TABS,
	/* by item */
	EV_RECEIVE = EV_SENDER + TABS,
	EV_NEXT_HOP = EV_RECEIVE + ITEMS,
	EV_INSTALLED = EV_NEXT_HOP + ITEMS,
	/* by table again: zebra did not answer in time */
	EV_OWN_INSTALL = EV_INSTALLED + ITEMS,
	EV_LATE_INSTALL = EV_OWN_INSTALL + TABS,
	/* what disturbs, each takes one of the budget */
	EV_BREAK = EV_LATE_INSTALL + TABS,
	EV_SEND_FAILS,
	EV_VRF_NUMBER,
	EV_IMPORT,
	EV_ROLE,
	EV_MODE,
	EV_DELETE,
	EV_LOAD_AGAIN,
	EVENTS
};

#define DIST(ev) (1u << ((ev) - EV_BREAK))

enum fault {
	F_NONE,
	F_PAST_THE_QUEUE,
	F_ENTRY_MOVES_BACK,
	F_OWN_END_WITHOUT_MARK,
	F_WORD_WITHOUT_MARK,
	F_FEED_LEFT_OUT,
	F_PROJECTION_LEFT_OUT,
	F_FEED_BY_LISTS_ONLY,
	F_TYPE5_NO_FEED,
	F_OWN_WAIT_FOR_WORD,
	F_ITEM_KEPT_AT_OPENING,
	F_ITEM_KEPT_AT_RELATION,
	F_ITEM_KEPT_AT_DELETION,
	F_PAID_WORD_OWED_AGAIN,
	F_PENDING_BEHIND_ROUTES,
	F_PENDING_WITHOUT_RECORD,
	F_LOAD_OPENS_AGAIN,
	F_SECOND_TIER_AGAIN,
	F_EVPN_END_TAKES_OWN_WAIT,
	F_WORD_FOR_OWN_WAIT,
	F_NO_PASS_WORD,
	F_NO_PASS_OWN_END,
	F_NO_PASS_WINDOW,
	F_NO_PASS_COMMIT,
	F_NO_PASS_DELETION,
	F_NO_PASS_CONNECT,
	F_NO_PASS_HOLD,
	F_NO_ASK_RESTART,
	F_TWO_QUESTIONS_EOR,
	F_TWO_QUESTIONS_UPDATES,
	F_ASKED_BEFORE_MARK,
	F_ROLE_LEAVES_ENDED,
	F_COMMIT_LEAVES_WORDS,
	F_INSTALL_NOT_ASKED,
	F_INSTALL_WITHOUT_TIME,
	F_NO_PASS_INSTALLED,
	FAULTS
};

struct world {
	const char *name;
	uint32_t items;
	uint32_t disturb;
	uint8_t neighbors, gr;
	uint8_t sessions;
	uint8_t budget;
	bool a_imports_b, b_imports_a;
	/* B imports by route target, the route has a target that no list names */
	bool by_target;
	/* when a leak is made: received, next hop answered, selected */
	uint8_t leak;
	bool multihop_b, fabric_b, daemon_restarts, held_back;
	/* what does not happen: a neighbor before the load, the window's end, a timer */
	bool loaded, no_window_end, no_timers;
	/* the neighbors of B get the EVPN family with the role, not before */
	bool family_moves;
	/* a route is advertised when zebra has installed it */
	bool suppress;
};

enum { L_RECEIVED, L_NEXT_HOP, L_SELECTED };

#define X(item) (1u << (item))
#define BIT(n)	(1u << (n))

static const struct world *w;
static enum fault fault;
static struct model m;
/* the invariant that broke, 0: none */
static int broken;
static const char *broken_why;

static void breaks(int invariant, const char *why)
{
	if (broken)
		return;
	broken = invariant;
	broken_why = why;
}

static void ask_pass(void)
{
	if (!m.pass)
		m.pass = 2;
}

static bool q_put(uint8_t *q, uint8_t what)
{
	for (int i = 0; i < QLEN; i++) {
		if (!q[i]) {
			q[i] = what;
			return true;
		}
	}
	breaks(99, "a queue of the model is too short");
	return false;
}

static void q_drop(uint8_t *q, uint8_t what)
{
	int to = 0;

	for (int i = 0; i < QLEN; i++)
		if (q[i] != what)
			q[to++] = q[i];
	while (to < QLEN)
		q[to++] = 0;
}

static int q_count(const uint8_t *q, uint8_t what)
{
	int n = 0;

	for (int i = 0; i < QLEN; i++)
		n += q[i] == what;
	return n;
}

static bool has_zebra(enum tab t)
{
	return t != T_VPN;
}

static bool has_wait(enum tab t)
{
	return t != T_VPN && t != T_P && (t != T_FAB || w->fabric_b);
}

static bool is_l2vpn(enum tab t)
{
	return t == T_EVPN || t == T_FAB;
}

static enum tab role_table(void)
{
	return m.role_b ? T_FAB : T_EVPN;
}

static bool gone(enum tab t)
{
	return m.deleted & BIT(inst_of[t]);
}

static bool tiers_over(enum tab t)
{
	const struct table_state *s = &m.t[t];

	if (t == T_B && w->multihop_b && s->second_req)
		return s->second_over;
	return s->first_over;
}

/* a neighbor that comes up opens a wait of the instance */
static bool inst_can_open(enum inst i)
{
	if ((!m.window && !m.restarting) || !(m.gr & BIT(i)) || (m.deleted & BIT(i)))
		return false;
	for (enum tab t = 0; t < TABS; t++)
		if (inst_of[t] == i && has_wait(t) && !tiers_over(t))
			return true;
	return false;
}

static bool can_open(enum tab t)
{
	return has_wait(t) && inst_can_open(inst_of[t]);
}

static bool evpn_wait_ended(void)
{
	enum tab t = role_table();

	if (gone(t))
		return true;
	return m.t[t].opened ? m.t[t].complete : !can_open(t);
}

static bool waits_for_evpn(enum tab t)
{
	return t == T_A && !evpn_wait_ended();
}

static bool own_wait_to_come(enum tab t)
{
	return !m.t[t].opened && !m.t[t].first_over && !m.loaded && can_open(t) &&
	       (w->neighbors & BIT(inst_of[t]));
}

/* the neighbor of a table owes End-of-RIB */
static bool owing(enum tab t)
{
	enum inst i = inst_of[t];

	if (w->family_moves && is_l2vpn(t) && t != role_table())
		return false;
	return (w->neighbors & BIT(i)) && !(m.eor & BIT(i)) && !m.t[t].timed_out;
}

static bool opens(enum bgp_gr_opener opener, enum tab t)
{
	struct bgp_gr_wait wait = {
		.opened = m.t[t].opened,
		.first_tier_over = m.t[t].first_over,
		.first_timer_runs = m.t[t].first_run,
		.second_tier_over = m.t[t].second_over,
		.second_timer_runs = m.t[t].second_run,
		.complete = m.t[t].complete,
		.own_wait_to_come = own_wait_to_come(t),
		.can_open = m.loaded && can_open(t),
		.owing = owing(t),
		.unsaid = m.t[t].zword != BGP_GR_WORD_NONE,
		.imports_wait = m.t[T_A].opened && !m.t[T_A].complete && !gone(T_A),
	};

	if (opener == BGP_GR_OPENER_EVPN_MOVE)
		wait.second_tier_over = tiers_over(t);
	if (fault == F_LOAD_OPENS_AGAIN && opener == BGP_GR_OPENER_LOAD)
		wait.first_tier_over = false;
	if (fault == F_SECOND_TIER_AGAIN && opener == BGP_GR_OPENER_SECOND_TIER)
		wait.second_tier_over = wait.complete = false;
	if (fault == F_EVPN_END_TAKES_OWN_WAIT)
		wait.own_wait_to_come = false;
	return bgp_gr_wait_opens(opener, &wait);
}

/* a route of the table is selected, and zebra has not answered */
static bool installing(enum tab t)
{
	for (enum item x = 0; x < ITEMS; x++)
		if (items[x].tab == t && m.x[x].installing)
			return true;
	return false;
}

static bool own_ended(enum tab t)
{
	struct bgp_gr_own own = {
		.opened = m.t[t].opened,
		.complete = m.t[t].complete,
		.mark_served = m.t[t].mark_served,
		.can_open = can_open(t),
		.waits_for_evpn = waits_for_evpn(t),
		.timer_runs = m.t[t].first_run || m.t[t].second_run || m.t[t].select_run ||
			      m.t[t].install_run,
	};

	if (gone(t))
		return true;
	if (fault == F_OWN_END_WITHOUT_MARK)
		own.mark_served = true;
	return bgp_gr_own_ended(&own);
}

/* the tables that feed t, as a bit set */
static uint32_t feeds(enum tab t, enum bgp_gr_hearer hearer)
{
	uint32_t set = 0;

	if (fault == F_FEED_LEFT_OUT)
		return 0;
	switch (t) {
	case T_A:
		if (m.a_imports_b)
			set |= BIT(T_B);
		break;
	case T_B:
		if (m.b_imports_a && !(w->by_target && fault == F_FEED_BY_LISTS_ONLY))
			set |= BIT(T_A);
		if (w->by_target && fault != F_PROJECTION_LEFT_OUT)
			set |= BIT(T_EVPN);
		break;
	case T_P:
		set |= BIT(T_A);
		break;
	case T_EVPN:
		if (hearer == BGP_GR_NEIGHBORS && fault != F_TYPE5_NO_FEED)
			set |= BIT(T_A);
		break;
	case T_VPN:
		if (hearer == BGP_GR_NEIGHBORS)
			set |= BIT(T_A) | BIT(T_B) | BIT(T_EVPN);
		break;
	case T_FAB:
	case TABS:
		break;
	}
	for (enum tab f = 0; f < TABS; f++)
		if (gone(f))
			set &= ~BIT(f);
	return set;
}

static bool pending_can_go(enum tab t)
{
	enum inst i = inst_of[t];

	if (!m.conn || !m.t[t].opened || !has_zebra(t))
		return false;
	if (!(m.record & BIT(i)) && fault != F_PENDING_WITHOUT_RECORD)
		return false;
	return !is_l2vpn(t) || role_table() == t;
}

static bool complete_can_go(enum tab t)
{
	return m.conn && has_zebra(t) && !gone(t) &&
	       (!is_l2vpn(t) || role_table() == t || m.t[t].told);
}

/* the word of a unicast table for its neighbors, that also of one not asked yet */
static bool word_given(enum tab t)
{
	uint32_t set = feeds(t, BGP_GR_NEIGHBORS);

	if (m.t[t].nword != BGP_GR_WORD_NONE)
		return false;
	for (enum tab f = 0; f < TABS; f++)
		if ((set & BIT(f)) && !own_ended(f))
			return false;
	return true;
}

static bool word_due(enum tab t, enum bgp_gr_hearer hearer)
{
	struct bgp_gr_due due = {
		.hearer = hearer,
		.own_ended = own_ended(t),
		.held_back = m.held_back && inst_of[t] == A,
		.told = m.t[t].told,
		.pending_can_go = pending_can_go(t),
		.complete_can_go = complete_can_go(t),
	};
	uint32_t set = feeds(t, hearer);

	for (enum tab f = 0; f < TABS; f++) {
		if (!(set & BIT(f)))
			continue;
		due.feeds_open += !own_ended(f);
		if ((t == T_EVPN || t == T_VPN) && f != T_EVPN && fault != F_OWN_WAIT_FOR_WORD)
			due.feeds_owing += !word_given(f);
		if (fault == F_WORD_FOR_OWN_WAIT && t != T_EVPN && t != T_VPN)
			due.feeds_open += m.t[f].nword != BGP_GR_WORD_NONE;
	}
	if (hearer == BGP_GR_NEIGHBORS && fault != F_INSTALL_NOT_ASKED) {
		due.installing = installing(t) && m.t[t].nword != BGP_GR_WORD_NONE &&
				 !m.t[t].late_over;
		if (bgp_gr_word_waits_for_install(&due) && fault != F_INSTALL_WITHOUT_TIME)
			m.t[t].late_run = 1;
	}
	return bgp_gr_word_due(&due);
}

static void step(enum tab t, enum bgp_gr_hearer hearer, enum bgp_gr_word_event event);
static void go_on(enum tab t, bool walked);
static void go_on_without(enum tab t, bool walked, bool answers);
static void walk(enum tab t);
static void sender_wanted(enum tab t);
static void relation_end(enum inst i);

/* ---- the routes, and what a hearer must have ---- */

static bool edge(enum item x)
{
	if (!(w->items & X(x)))
		return false;
	if (x == X_A_B)
		return m.b_imports_a;
	if (x == X_F_A)
		return m.role_b;
	if (x == X_E_A)
		return !w->family_moves || !m.role_b;
	return x != X_B_A || m.a_imports_b;
}

static enum item root_of(enum item x, bool zebra, bool *there)
{
	*there = true;
	while (items[x].parent != NO_ITEM) {
		*there &= edge(x) && !(zebra ? m.x[x].late_zebra : m.x[x].late_neighbors);
		x = items[x].parent;
	}
	return x;
}

/*
 * Whether the hearer of a word of t still misses a route: one that came in a
 * wait and has not reached him, or one that can come in a wait that is open.
 */
static bool misses_a_route(enum tab t, bool zebra)
{
	for (enum item x = 0; x < ITEMS; x++) {
		bool there;
		enum item root = root_of(x, zebra, &there);
		enum tab src = items[root].tab;
		const struct table_state *s = &m.t[src];
		enum inst i = inst_of[src];

		if (items[x].tab != t || !(w->items & X(x)) || !there)
			continue;
		/* a type 5 route of its own is no route for zebra */
		if (zebra && items[x].when == MADE_SELECTED)
			continue;
		if (gone(src) || !(m.gr & BIT(i)) || !(w->neighbors & BIT(i)))
			continue;
		/* the neighbors do not have the family (any more) */
		if (w->family_moves && is_l2vpn(src) && src != role_table())
			continue;
		if (src == T_FAB && m.role_late)
			continue;
		if (m.x[root].state == I_NO) {
			if (!(m.eor & BIT(i)) && !s->timed_out && m.window &&
			    (s->opened || can_open(src)))
				return true;
			if (s->first_run)
				return true;
			continue;
		}
		if (!m.x[root].in_wait || m.x[root].nh_open)
			continue;
		if (zebra ? m.x[x].state != I_WRITTEN : m.x[x].state < I_SELECTED)
			return true;
		if (!zebra && m.x[x].installing && !m.t[t].late_over)
			return true;
	}
	return false;
}

/* ---- what bgpd does ---- */

static void write_route(enum item x)
{
	enum tab t = items[x].tab;

	if (!m.conn) {
		m.x[x].state = I_SELECTED;
		return;
	}
	if (m.t[t].pending_late)
		breaks(5, "a route of a new connection before PENDING");
	m.x[x].state = I_WRITTEN;
}

/* what is told goes, or fails and takes the connection with it */
static bool message_goes(void)
{
	if (!m.send_fails)
		return true;
	m.send_fails = 0;
	m.conn = 0;
	for (enum inst i = 0; i < INSTS; i++)
		relation_end(i);
	return false;
}

static void act(enum tab t, enum bgp_gr_hearer hearer, enum bgp_gr_word_action action,
		enum bgp_gr_word_event event)
{
	const bool zebra = hearer == BGP_GR_ZEBRA;
	uint8_t what = (zebra ? K_ZEBRA : K_NEIGHBORS) | t;
	struct table_state *s = &m.t[t];

	switch (action) {
	case BGP_GR_ACT_NONE:
		break;
	case BGP_GR_ACT_SEND_PENDING:
		if (!message_goes()) {
			step(t, hearer, BGP_GR_WORD_SEND_FAILED);
			break;
		}
		if (!(m.record & BIT(inst_of[t])))
			breaks(5, "PENDING without a record");
		s->pending_late = 0;
		break;
	case BGP_GR_ACT_SEND_COMPLETE:
		if (!message_goes()) {
			step(t, hearer, BGP_GR_WORD_SEND_FAILED);
			break;
		}
		if (misses_a_route(t, true))
			breaks(1, "COMPLETE before a route");
		if (s->said)
			breaks(4, "a second COMPLETE");
		if (s->pending_late)
			breaks(5, "COMPLETE before PENDING");
		s->said = 1;
		break;
	case BGP_GR_ACT_PUT_MARK:
		if (fault == F_WORD_WITHOUT_MARK) {
			step(t, hearer, BGP_GR_WORD_MARK_TURN);
			break;
		}
		q_put(m.selq[inst_of[t]], what);
		break;
	case BGP_GR_ACT_PUT_ENTRY:
		if (fault == F_PAST_THE_QUEUE) {
			step(t, hearer, BGP_GR_WORD_ENTRY_TURN);
			break;
		}
		q_put(m.zq, what);
		break;
	case BGP_GR_ACT_LET_GO:
		if ((fault == F_ITEM_KEPT_AT_OPENING && event == BGP_GR_WORD_OPENS) ||
		    (fault == F_ITEM_KEPT_AT_RELATION && event == BGP_GR_WORD_RELATION_ENDS) ||
		    (fault == F_ITEM_KEPT_AT_DELETION && event == BGP_GR_WORD_INSTANCE_ENDS))
			break;
		q_drop(m.selq[inst_of[t]], what);
		if (zebra)
			q_drop(m.zq, what);
		break;
	case BGP_GR_ACT_ASK_NEIGHBORS:
		s->late_run = 0;
		sender_wanted(t);
		/* the word of a table is waited for by the tables it feeds */
		if (fault != F_NO_PASS_WORD)
			ask_pass();
		break;
	}
}

static void step(enum tab t, enum bgp_gr_hearer hearer, enum bgp_gr_word_event event)
{
	const bool zebra = hearer == BGP_GR_ZEBRA;
	struct table_state *s = &m.t[t];
	struct bgp_gr_word word = {
		.state = zebra ? s->zword : s->nword,
		.told = zebra && s->told,
	};
	enum bgp_gr_word_action action;
	bool due = word_due(t, hearer);

	action = bgp_gr_word_step(&word, hearer, event, due);
	if (zebra) {
		s->zword = word.state;
		s->told = word.told;
	} else {
		s->nword = word.state;
	}
	act(t, hearer, action, event);
}

static void pending(enum tab t)
{
	if (pending_can_go(t))
		step(t, BGP_GR_ZEBRA, BGP_GR_WORD_PENDING_CAN_GO);
}

static void own_mark_drop(enum tab t)
{
	q_drop(m.selq[inst_of[t]], K_OWN | t);
	m.t[t].mark = 0;
}

static void own_mark_put(enum tab t)
{
	own_mark_drop(t);
	m.t[t].mark_served = 0;
	m.t[t].mark = q_put(m.selq[inst_of[t]], K_OWN | t);
}

static void wait_open(enum tab t)
{
	struct table_state *s = &m.t[t];

	if (s->opened && s->first_ended)
		breaks(6, "a first tier that ended opens again");
	s->first_over = s->second_over = s->complete = 0;
	s->first_run = s->second_run = s->second_req = s->select_run = 0;
	s->install_run = s->late_run = s->late_over = 0;
	s->opened = 1;
	s->said = 0;
	own_mark_drop(t);
	s->mark_served = 0;
	step(t, BGP_GR_ZEBRA, BGP_GR_WORD_OPENS);
	step(t, BGP_GR_NEIGHBORS, BGP_GR_WORD_OPENS);
	pending(t);
	ask_pass();
}

static bool deferred(enum tab t)
{
	for (enum item x = 0; x < ITEMS; x++)
		if (items[x].tab == t && m.x[x].state == I_HELD)
			return true;
	return false;
}

/* the table completes when nothing holds it any more */
static void go_on(enum tab t, bool walked)
{
	go_on_without(t, walked, false);
}

/* without the answers of zebra, when their time is over */
static void go_on_without(enum tab t, bool walked, bool answers)
{
	struct table_state *s = &m.t[t];
	enum bgp_gr_table_hold hold;

	if (s->first_over) {
		s->first_run = 0;
		s->first_ended |= s->opened;
	}
	if (t == T_B && w->multihop_b && s->first_over && opens(BGP_GR_OPENER_SECOND_TIER, t)) {
		if (s->second_ended)
			breaks(6, "a second tier that ended opens again");
		s->second_run = s->second_req = 1;
	}
	hold = bgp_gr_table_hold(&(struct bgp_gr_table){
		.complete = s->complete,
		.first_tier_over = s->first_over,
		.tiers_over = tiers_over(t),
		.installing = installing(t) && !answers,
		.deferred = deferred(t),
		.evpn_wait = is_l2vpn(t) ? !s->opened && can_open(t) : waits_for_evpn(t),
	});
	if (hold == BGP_GR_HOLD_INSTALLATION) {
		s->install_run = 1;
		return;
	}
	s->install_run = 0;
	if (hold == BGP_GR_HOLD_NONE) {
		s->complete = 1;
		if (!s->opened)
			step(t, BGP_GR_ZEBRA, BGP_GR_WORD_COMPLETED_UNOPENED);
	}
	/* also behind a later selection of a table that is complete */
	if (hold == BGP_GR_HOLD_NONE || (hold == BGP_GR_COMPLETE && walked))
		own_mark_put(t);
	if (fault != F_ASKED_BEFORE_MARK)
		ask_pass();

	if (m.restarting) {
		bool open = false;

		for (enum tab o = 0; o < TABS; o++)
			open |= m.t[o].opened && !m.t[o].complete && !gone(o);
		if (fault == F_NO_ASK_RESTART)
			for (enum tab o = 0; o < TABS; o++)
				if (inst_of[o] == inst_of[t])
					sender_wanted(o);
		if (!open) {
			m.restarting = 0;
			if (fault != F_NO_ASK_RESTART) {
				ask_pass();
				for (enum tab o = 0; o < TABS; o++)
					sender_wanted(o);
			}
		}
	}
}

static void evpn_wait_check(void)
{
	enum tab e = role_table();

	if (!evpn_wait_ended())
		return;
	if (!gone(e) && !m.t[e].complete && tiers_over(e) && !deferred(e))
		go_on(e, false);
	ask_pass();
	if (gone(T_A) || m.t[T_A].first_run || m.t[T_A].second_run || m.t[T_A].select_run)
		return;
	if (!deferred(T_A)) {
		if (!m.t[T_A].complete && tiers_over(T_A))
			go_on(T_A, false);
		return;
	}
	if (fault != F_EVPN_END_TAKES_OWN_WAIT && own_wait_to_come(T_A))
		return;
	if (opens(BGP_GR_OPENER_EVPN_WAIT, T_A)) {
		/* its neighbor sends End-of-RIB later, and nobody waits for it */
		wait_open(T_A);
		m.t[T_A].first_over = 1;
	}
	m.t[T_A].select_run = 1;
}

static void to_zebra(enum item x)
{
	if (m.held_back && inst_of[items[x].tab] == A)
		return;
	if (has_zebra(items[x].tab) && items[x].when != MADE_SELECTED) {
		m.x[x].state = I_ZQ;
		q_put(m.zq, K_ITEM | x);
	}
}

static void copy_made(enum item x)
{
	enum tab t = items[x].tab;
	const struct table_state *s = &m.t[t];

	if (!edge(x) || gone(t) || m.x[x].state != I_NO)
		return;
	if (s->first_run || s->second_run || ((x == X_E_A || x == X_F_A) && waits_for_evpn(t))) {
		m.x[x].state = I_HELD;
	} else {
		m.x[x].state = I_SELQ;
		q_put(m.selq[inst_of[t]], K_ITEM | x);
	}
	/* a copy is no source of a leak, but of a type 5 route */
}

static void copies(enum item x, enum when when)
{
	for (enum item c = 0; c < ITEMS; c++) {
		enum when made = items[c].when;

		if (items[c].parent != x)
			continue;
		if (made == MADE_LEAK)
			made = w->leak == L_SELECTED ? MADE_SELECTED : MADE_RECEIVED;
		if (made == when && !m.x[x].nh_open)
			copy_made(c);
	}
}

static void update_wanted(enum tab t)
{
	if (m.sess & BIT(t))
		m.sess_dirty |= BIT(t);
	sender_wanted(t);
}

static void select_route(enum item x)
{
	enum tab t = items[x].tab;

	m.x[x].state = I_SELECTED;
	m.x[x].installing = w->suppress && has_zebra(t) && !is_l2vpn(t);
	to_zebra(x);
	copies(x, MADE_SELECTED);
	if (!m.x[x].installing)
		update_wanted(t);
}

/* zebra has installed a route, or the time for it is over */
static void installed(enum item x)
{
	enum tab t = items[x].tab;

	m.x[x].installing = 0;
	update_wanted(t);
	if (installing(t))
		return;
	if (m.t[t].nword != BGP_GR_WORD_NONE && fault != F_NO_PASS_INSTALLED)
		ask_pass();
	if (m.t[t].install_run)
		go_on(t, false);
}

/* the selection of what a table deferred, one route a time */
static void walk(enum tab t)
{
	struct table_state *s = &m.t[t];

	s->select_run = 0;
	if (waits_for_evpn(t)) {
		if (s->first_over) {
			s->first_run = 0;
			s->first_ended |= s->opened;
		}
		return;
	}
	for (enum item x = 0; x < ITEMS; x++) {
		if (items[x].tab == t && m.x[x].state == I_HELD) {
			select_route(x);
			break;
		}
	}
	if (deferred(t))
		s->select_run = 1;
	else
		go_on(t, true);
	if (t == role_table())
		evpn_wait_check();
}

static void loaded(void)
{
	m.loaded = 1;
	for (enum tab t = 0; t < TABS; t++) {
		enum inst i = inst_of[t];

		if (!has_wait(t) || !(m.gr & BIT(i)) || gone(t) || (!m.window && !m.restarting))
			continue;
		if (!opens(BGP_GR_OPENER_LOAD, t))
			continue;
		wait_open(t);
		if (owing(t)) {
			m.t[t].first_run = 1;
		} else {
			m.t[t].first_over = 1;
			walk(t);
		}
	}
	evpn_wait_check();
	ask_pass();
}

static void neighbor_up(enum inst i)
{
	bool applies = inst_can_open(i);

	m.up |= BIT(i);
	for (enum tab t = 0; t < TABS && applies; t++) {
		if (inst_of[t] != i || !has_wait(t) || !opens(BGP_GR_OPENER_NEIGHBOR, t))
			continue;
		wait_open(t);
		m.t[t].first_run = 1;
	}
}

/*
 * The sessions of D and B start again: those of D without the EVPN family, those
 * of B with it. D's table has nobody left, B's has someone.
 */
static void family_moved(void)
{
	m.up &= ~BIT(B);
	m.eor &= ~BIT(B);
	m.role_late = m.t[T_A].complete;
	if (fault != F_ROLE_LEAVES_ENDED &&
	    (opens(BGP_GR_OPENER_EVPN_ROLE, T_FAB) || opens(BGP_GR_OPENER_EVPN_MOVE, T_FAB))) {
		m.t[T_FAB].first_ended = 0;
		wait_open(T_FAB);
		m.t[T_FAB].first_run = 1;
	}
	if (m.t[T_EVPN].first_run) {
		m.t[T_EVPN].first_run = 0;
		m.t[T_EVPN].first_over = 1;
		walk(T_EVPN);
	}
}

static void end_of_rib(enum inst i)
{
	m.eor |= BIT(i);
	for (enum tab t = 0; t < TABS; t++) {
		if (inst_of[t] != i || !has_wait(t) || m.t[t].first_over)
			continue;
		m.t[t].first_over = 1;
		m.t[t].first_run = 0;
		walk(t);
	}
}

static void route_received(enum item x)
{
	enum tab t = items[x].tab;
	const struct table_state *s = &m.t[t];

	m.x[x].in_wait = s->opened && !s->complete;
	m.x[x].nh_open = w->leak == L_NEXT_HOP && (x == X_A || x == X_B);
	if (s->first_run || s->second_run) {
		m.x[x].state = I_HELD;
	} else {
		m.x[x].state = I_SELQ;
		q_put(m.selq[inst_of[t]], K_ITEM | x);
	}
	copies(x, MADE_RECEIVED);
}

static void route_gone(enum item x)
{
	q_drop(m.selq[inst_of[items[x].tab]], K_ITEM | x);
	q_drop(m.zq, K_ITEM | x);
	m.x[x].state = I_NO;
	m.x[x].late_zebra = m.x[x].late_neighbors = m.x[x].installing = 0;
	for (enum item c = 0; c < ITEMS; c++)
		if (items[c].parent == x)
			route_gone(c);
}

static void serve_selection(enum inst i)
{
	uint8_t what = m.selq[i][0];
	uint8_t which = what & 0xf;

	memmove(m.selq[i], m.selq[i] + 1, QLEN - 1);
	m.selq[i][QLEN - 1] = 0;
	switch (what & K_KIND) {
	case K_ITEM:
		select_route(which);
		break;
	case K_OWN:
		/* a route without an answer for its next hop is not waited for */
		for (enum item x = 0; x < ITEMS; x++)
			if (items[x].tab == which && m.x[x].nh_open)
				m.x[x].in_wait = 0;
		m.t[which].mark = 0;
		m.t[which].mark_served = 1;
		if (fault != F_NO_PASS_OWN_END)
			ask_pass();
		break;
	case K_ZEBRA:
		step(which, BGP_GR_ZEBRA, BGP_GR_WORD_MARK_TURN);
		break;
	case K_NEIGHBORS:
		step(which, BGP_GR_NEIGHBORS, BGP_GR_WORD_MARK_TURN);
		break;
	}
}

static void serve_zebra(void)
{
	uint8_t what = m.zq[0];

	memmove(m.zq, m.zq + 1, QLEN - 1);
	m.zq[QLEN - 1] = 0;
	if ((what & K_KIND) == K_ZEBRA) {
		step(what & 0xf, BGP_GR_ZEBRA, BGP_GR_WORD_ENTRY_TURN);
	} else if (fault == F_ENTRY_MOVES_BACK && !m.moved_back) {
		m.moved_back = 1;
		q_put(m.zq, what);
	} else {
		write_route(what & 0xf);
	}
}

static void pass(void)
{
	for (enum tab t = 0; t < TABS; t++) {
		if (gone(t))
			continue;
		if (has_zebra(t)) {
			pending(t);
			if (word_due(t, BGP_GR_ZEBRA))
				step(t, BGP_GR_ZEBRA, BGP_GR_WORD_DUE);
			else
				step(t, BGP_GR_ZEBRA, BGP_GR_WORD_NOT_YET);
		}
		step(t, BGP_GR_NEIGHBORS,
		     word_due(t, BGP_GR_NEIGHBORS) ? BGP_GR_WORD_DUE : BGP_GR_WORD_NOT_YET);
	}
}

/* ---- the connection to zebra ---- */

static void relation_end(enum inst i)
{
	m.record &= ~BIT(i);
	for (enum tab t = 0; t < TABS; t++) {
		if (inst_of[t] != i)
			continue;
		if (fault == F_PAID_WORD_OWED_AGAIN && m.t[t].opened && has_zebra(t))
			m.t[t].zword = m.t[t].zword ?: BGP_GR_WORD_OWED;
		step(t, BGP_GR_ZEBRA, BGP_GR_WORD_RELATION_ENDS);
		m.t[t].pending_late = 0;
	}
	for (enum item x = 0; x < ITEMS; x++)
		if (inst_of[items[x].tab] == i && m.x[x].state == I_WRITTEN)
			m.x[x].state = I_SELECTED;
}

static void relation_begin(enum inst i)
{
	if (m.deleted & BIT(i))
		return;
	if (m.gr & BIT(i))
		m.record |= BIT(i);
	for (enum tab t = 0; t < TABS; t++) {
		if (inst_of[t] != i)
			continue;
		/* also a word that was on its way without a record starts again */
		step(t, BGP_GR_ZEBRA, BGP_GR_WORD_RELATION_ENDS);
		if (fault != F_PENDING_BEHIND_ROUTES)
			pending(t);
		m.t[t].pending_late = m.conn && pending_can_go(t) && !m.t[t].told &&
				      (m.record & BIT(i)) && m.t[t].zword != BGP_GR_WORD_NONE;
	}
	for (enum item x = 0; x < ITEMS; x++)
		if (inst_of[items[x].tab] == i && m.x[x].state == I_SELECTED)
			to_zebra(x);
}

/* ---- the neighbors ---- */

static bool updates_held(enum tab t)
{
	return m.restarting && (t == T_EVPN || t == T_VPN);
}

static bool eor_due(enum tab t)
{
	if (m.restarting)
		return false;
	if (m.t[t].nword != BGP_GR_WORD_NONE)
		return false;
	if (word_due(t, BGP_GR_NEIGHBORS))
		return true;
	step(t, BGP_GR_NEIGHBORS, BGP_GR_WORD_NOT_YET);
	return false;
}

static void sender_wanted(enum tab t)
{
	uint8_t bit = BIT(t);

	if (!(m.sess & bit))
		return;
	if (m.sess_dirty & bit) {
		if (!updates_held(t) || fault == F_TWO_QUESTIONS_UPDATES)
			m.sess_started |= bit;
	} else if (!(m.sess_eor & bit) && (fault == F_TWO_QUESTIONS_EOR || eor_due(t))) {
		m.sess_started |= bit;
	}
}

static void sender_runs(enum tab t)
{
	uint8_t bit = BIT(t);
	bool sent = false;

	m.sess_started &= ~bit;
	if (!updates_held(t)) {
		if (m.sess_dirty & bit) {
			m.sess_dirty &= ~bit;
			sent = true;
		} else if (!(m.sess_eor & bit) && eor_due(t)) {
			m.sess_eor |= bit;
			sent = true;
			if (misses_a_route(t, false))
				breaks(2, "End-of-RIB before a route");
		}
	}
	sender_wanted(t);
	if (!sent && (m.sess_started & bit))
		breaks(8, "the sender starts itself while it may not send");
}

/* ---- the events ---- */

static void commit_ends(bool looks)
{
	for (enum tab t = 0; t < TABS && fault != F_COMMIT_LEAVES_WORDS; t++) {
		if (gone(t))
			continue;
		step(t, BGP_GR_ZEBRA, BGP_GR_WORD_GOES_BEHIND);
		step(t, BGP_GR_NEIGHBORS, BGP_GR_WORD_GOES_BEHIND);
	}
	if (looks)
		ask_pass();
}

static bool possible(unsigned int ev)
{
	unsigned int n;

	/* an event is served before what comes later, from a socket or a timer */
	if (m.pass == 1 && ev != EV_PASS)
		return false;

	if (ev >= EV_BREAK) {
		if (!m.budget || !(w->disturb & DIST(ev)))
			return false;
		switch (ev) {
		case EV_BREAK:
		case EV_VRF_NUMBER:
			return m.conn;
		case EV_SEND_FAILS:
			return m.conn && !m.send_fails;
		case EV_LOAD_AGAIN:
			return m.loaded;
		case EV_DELETE:
		case EV_MODE:
			return !(m.deleted & BIT(B));
		case EV_ROLE:
			return !w->family_moves || !m.role_b;
		default:
			return true;
		}
	}
	if (ev >= EV_LATE_INSTALL)
		return m.t[ev - EV_LATE_INSTALL].late_run;
	if (ev >= EV_OWN_INSTALL)
		return m.t[ev - EV_OWN_INSTALL].install_run;
	if (ev >= EV_INSTALLED) {
		n = ev - EV_INSTALLED;
		return m.x[n].installing && m.x[n].state == I_WRITTEN && m.conn;
	}
	if (ev >= EV_NEXT_HOP) {
		n = ev - EV_NEXT_HOP;
		return m.x[n].nh_open;
	}
	if (ev >= EV_RECEIVE) {
		enum inst i;

		n = ev - EV_RECEIVE;
		i = inst_of[items[n].tab];
		if (w->family_moves && is_l2vpn(items[n].tab) && items[n].tab != role_table())
			return false;
		return (w->items & X(n)) && items[n].when == MADE_ROOT && m.x[n].state == I_NO &&
		       (m.up & BIT(i)) && !(m.eor & BIT(i)) && !(m.deleted & BIT(i));
	}
	if (ev >= EV_SENDER)
		return m.sess_started & BIT(ev - EV_SENDER);
	if (ev >= EV_SESSION)
		return (w->sessions & ~m.sess) & BIT(ev - EV_SESSION);
	if (ev >= EV_SELECT)
		return m.t[ev - EV_SELECT].select_run;
	if (ev >= EV_SECOND)
		return m.t[ev - EV_SECOND].second_run && !w->no_timers;
	if (ev >= EV_FIRST)
		return m.t[ev - EV_FIRST].first_run && !w->no_timers;
	if (ev >= EV_SELQ)
		return m.selq[ev - EV_SELQ][0];
	if (ev >= EV_EOR) {
		n = BIT(ev - EV_EOR);
		return (m.up & n) && !(m.eor & n) && !(m.deleted & n);
	}
	if (ev >= EV_UP)
		return (w->neighbors & ~m.up & ~m.deleted) & BIT(ev - EV_UP);
	switch (ev) {
	case EV_LOAD:
		return !m.loaded;
	case EV_WINDOW:
		return m.window && m.loaded && !w->no_window_end;
	case EV_PASS:
		return m.pass;
	case EV_ZQ:
		return m.zq[0];
	case EV_CONNECT:
		return !m.conn;
	case EV_HOLD_ENDS:
		return m.held_back;
	}
	return false;
}

static void happens(unsigned int ev)
{
	if (m.pass)
		m.pass--;
	if (ev >= EV_BREAK)
		m.budget--;

	if (ev >= EV_LATE_INSTALL && ev < EV_BREAK) {
		m.t[ev - EV_LATE_INSTALL].late_run = 0;
		m.t[ev - EV_LATE_INSTALL].late_over = 1;
		ask_pass();
	} else if (ev >= EV_OWN_INSTALL && ev < EV_LATE_INSTALL) {
		enum tab t = ev - EV_OWN_INSTALL;

		m.t[t].install_run = 0;
		go_on_without(t, false, true);
		m.t[t].late_over = m.t[t].complete;
		ask_pass();
	} else if (ev >= EV_INSTALLED && ev < EV_OWN_INSTALL) {
		installed(ev - EV_INSTALLED);
	} else if (ev >= EV_NEXT_HOP && ev < EV_INSTALLED) {
		m.x[ev - EV_NEXT_HOP].nh_open = 0;
		copies(ev - EV_NEXT_HOP, MADE_RECEIVED);
	} else if (ev >= EV_RECEIVE && ev < EV_NEXT_HOP) {
		route_received(ev - EV_RECEIVE);
	} else if (ev >= EV_SENDER && ev < EV_RECEIVE) {
		sender_runs(ev - EV_SENDER);
	} else if (ev >= EV_SESSION && ev < EV_SENDER) {
		enum tab t = ev - EV_SESSION;

		m.sess |= BIT(t);
		for (enum item x = 0; x < ITEMS; x++)
			if (items[x].tab == t && m.x[x].state >= I_SELECTED && !m.x[x].installing)
				m.sess_dirty |= BIT(t);
		sender_wanted(t);
	} else if (ev >= EV_SELECT && ev < EV_SESSION) {
		walk(ev - EV_SELECT);
	} else if (ev >= EV_SECOND && ev < EV_SELECT) {
		m.t[ev - EV_SECOND].second_run = 0;
		m.t[ev - EV_SECOND].second_over = 1;
		m.t[ev - EV_SECOND].second_ended = 1;
		walk(ev - EV_SECOND);
	} else if (ev >= EV_FIRST && ev < EV_SECOND) {
		m.t[ev - EV_FIRST].first_run = 0;
		m.t[ev - EV_FIRST].first_over = 1;
		m.t[ev - EV_FIRST].timed_out = 1;
		walk(ev - EV_FIRST);
	} else if (ev >= EV_SELQ && ev < EV_FIRST) {
		serve_selection(ev - EV_SELQ);
	} else if (ev >= EV_EOR && ev < EV_SELQ) {
		end_of_rib(ev - EV_EOR);
	} else if (ev >= EV_UP && ev < EV_EOR) {
		neighbor_up(ev - EV_UP);
	}

	switch (ev) {
	case EV_LOAD:
	case EV_LOAD_AGAIN:
		loaded();
		break;
	case EV_WINDOW:
		m.window = 0;
		evpn_wait_check();
		if (fault != F_NO_PASS_WINDOW)
			ask_pass();
		else
			m.pass = 0;
		break;
	case EV_PASS:
		m.pass = 0;
		pass();
		break;
	case EV_ZQ:
		serve_zebra();
		break;
	case EV_CONNECT:
		m.conn = 1;
		for (enum inst i = 0; i < INSTS; i++)
			relation_begin(i);
		if (fault != F_NO_PASS_CONNECT)
			ask_pass();
		break;
	case EV_HOLD_ENDS:
		m.held_back = 0;
		for (enum item x = 0; x < ITEMS; x++)
			if (inst_of[items[x].tab] == A && m.x[x].state == I_SELECTED)
				to_zebra(x);
		if (fault != F_NO_PASS_HOLD)
			ask_pass();
		break;
	case EV_BREAK:
		m.conn = 0;
		for (enum inst i = 0; i < INSTS; i++)
			relation_end(i);
		break;
	case EV_SEND_FAILS:
		m.send_fails = 1;
		break;
	case EV_VRF_NUMBER:
		relation_end(A);
		relation_begin(A);
		ask_pass();
		break;
	case EV_IMPORT:
		m.a_imports_b ^= 1;
		if (!m.a_imports_b)
			route_gone(X_B_A);
		else if (m.x[X_B].state && !m.x[X_B].nh_open &&
			 (w->leak != L_SELECTED || m.x[X_B].state >= I_SELECTED)) {
			copy_made(X_B_A);
			m.x[X_B_A].late_zebra = m.t[T_A].zword == BGP_GR_WORD_NONE;
			m.x[X_B_A].late_neighbors = m.t[T_A].nword == BGP_GR_WORD_NONE;
		}
		commit_ends(fault != F_NO_PASS_COMMIT);
		break;
	case EV_ROLE:
		m.role_b ^= 1;
		if (w->family_moves)
			family_moved();
		evpn_wait_check();
		commit_ends(true);
		break;
	case EV_MODE:
		m.gr ^= BIT(B);
		if (m.gr & BIT(B)) {
			if (m.conn)
				relation_begin(B);
		} else {
			/* zebra lets go of the record, not of the routes */
			struct item_info keep[ITEMS];

			memcpy(keep, m.x, sizeof(keep));
			relation_end(B);
			memcpy(m.x, keep, sizeof(keep));
		}
		evpn_wait_check();
		commit_ends(true);
		break;
	case EV_DELETE:
		for (enum tab t = 0; t < TABS; t++) {
			if (inst_of[t] != B)
				continue;
			own_mark_drop(t);
			step(t, BGP_GR_ZEBRA, BGP_GR_WORD_INSTANCE_ENDS);
			step(t, BGP_GR_NEIGHBORS, BGP_GR_WORD_INSTANCE_ENDS);
			m.t[t].first_run = m.t[t].second_run = m.t[t].select_run = 0;
		}
		for (enum item x = 0; x < ITEMS; x++)
			if (inst_of[items[x].tab] == B)
				route_gone(x);
		m.deleted |= BIT(B);
		m.record &= ~BIT(B);
		commit_ends(fault != F_NO_PASS_DELETION);
		break;
	}
}

/* ---- what holds in every state ---- */

static void items_match(void)
{
	for (enum tab t = 0; t < TABS; t++) {
		const uint8_t *selq = m.selq[inst_of[t]];
		const struct table_state *s = &m.t[t];

		if (q_count(selq, K_ZEBRA | t) != (s->zword == BGP_GR_WORD_MARKED) ||
		    q_count(m.zq, K_ZEBRA | t) != (s->zword == BGP_GR_WORD_QUEUED) ||
		    q_count(selq, K_NEIGHBORS | t) != (s->nword == BGP_GR_WORD_MARKED) ||
		    q_count(selq, K_OWN | t) != s->mark)
			breaks(3, "a word and what stands for it in a queue differ");
	}
}

/* nothing but time is left: whoever can go has gone */
static void at_rest(void)
{
	bool timers = (m.window && !w->no_window_end) || m.held_back;

	if (!m.loaded || !m.conn || m.pass || m.zq[0])
		return;
	for (enum inst i = 0; i < INSTS; i++)
		if (m.selq[i][0])
			return;
	for (enum tab t = 0; t < TABS; t++) {
		if (m.t[t].select_run || (m.sess_started & BIT(t)))
			return;
		timers |= m.t[t].first_run || m.t[t].second_run || m.t[t].install_run ||
			  m.t[t].late_run;
	}

	for (enum tab t = 0; t < TABS; t++) {
		if (gone(t))
			continue;
		if (m.t[t].zword != BGP_GR_WORD_NONE && word_due(t, BGP_GR_ZEBRA))
			breaks(7, "COMPLETE is due and nobody looks");
		if (m.t[t].nword != BGP_GR_WORD_NONE && word_due(t, BGP_GR_NEIGHBORS))
			breaks(7, "End-of-RIB is due and nobody looks");
	}

	for (enum tab t = 0; t < TABS; t++) {
		bool zebra = m.t[t].zword != BGP_GR_WORD_NONE, neighbors = m.t[t].nword;
		uint8_t bit = BIT(t);

		if (gone(t))
			continue;
		if (!timers && zebra && complete_can_go(t))
			breaks(9, "COMPLETE never goes");
		if (!timers && neighbors)
			breaks(9, "End-of-RIB never goes");
		if (!(m.sess & bit))
			continue;
		if ((m.sess_dirty & bit) && !updates_held(t))
			breaks(8, "an update may go and nobody sends it");
		if (!(m.sess_dirty & bit) && !(m.sess_eor & bit) && !m.restarting && !neighbors &&
		    word_due(t, BGP_GR_NEIGHBORS))
			breaks(8, "End-of-RIB may go and nobody sends it");
		if (!timers && !(m.sess_eor & bit) && !m.restarting)
			breaks(9, "a neighbor never gets End-of-RIB");
	}
}

/* ---- the search ---- */

#define MAX_STATES 3000000u

struct trail {
	uint32_t from;
	uint8_t event;
};

static uint64_t *seen;
static size_t seen_size;
static struct trail *trail;

static uint64_t hash_model(void)
{
	const uint8_t *p = (const uint8_t *)&m;
	uint64_t h = 0x9e3779b97f4a7c15ULL;

	for (size_t i = 0; i < sizeof(m); i += 8) {
		uint64_t v = 0;

		memcpy(&v, p + i, MIN(sizeof(v), sizeof(m) - i));
		h = (h ^ v) * 0xff51afd7ed558ccdULL;
		h ^= h >> 32;
	}
	return h ?: 1;
}

static bool is_new(void)
{
	uint64_t h = hash_model();
	size_t at = h & (seen_size - 1);

	while (seen[at]) {
		if (seen[at] == h)
			return false;
		at = (at + 1) & (seen_size - 1);
	}
	seen[at] = h;
	return true;
}

static void start(void)
{
	memset(&m, 0, sizeof(m));
	m.window = m.conn = 1;
	m.a_imports_b = w->a_imports_b;
	m.b_imports_a = w->b_imports_a;
	m.gr = m.record = w->gr;
	m.restarting = w->daemon_restarts;
	m.held_back = w->held_back;
	m.budget = w->budget;
	if (w->loaded)
		loaded();
}

static void print_trail(uint32_t at)
{
	uint8_t steps[256];
	int n = 0;

	for (; at && n < 256; at = trail[at].from)
		steps[n++] = trail[at].event;
	printf("  events:");
	while (n)
		printf(" %u", steps[--n]);
	printf("\n");
}

/* breadth first, every state once. Returns the number of states */
static uint32_t visit_all(bool show)
{
	struct model *now = NULL, *next = NULL;
	uint32_t n_now = 0, n_next = 0, room = 0, states = 1, base = 0;
	bool full = false;

	broken = 0;
	memset(seen, 0, seen_size * sizeof(*seen));
	start();
	is_new();
	now = malloc(sizeof(m));
	now[0] = m;
	n_now = 1;
	while (n_now && !broken && !full) {
		uint32_t next_base = base + n_now;

		n_next = 0;
		for (uint32_t i = 0; i < n_now && !broken && !full; i++) {
			for (unsigned int ev = 0; ev < EVENTS; ev++) {
				m = now[i];
				if (!possible(ev))
					continue;
				happens(ev);
				items_match();
				at_rest();
				if (broken) {
					if (show) {
						printf("%s: I%d, %s\n", w->name, broken,
						       broken_why);
						print_trail(base + i);
						printf("  then %u\n", ev);
					}
					break;
				}
				if (!is_new())
					continue;
				if (states >= MAX_STATES) {
					full = true;
					break;
				}
				if (n_next == room) {
					room = room ? 2 * room : 1024;
					next = realloc(next, room * sizeof(m));
				}
				trail[states] = (struct trail){ base + i, ev };
				states++;
				next[n_next++] = m;
			}
		}
		base = next_base;
		{
			struct model *swap = now;

			now = next;
			next = swap;
		}
		n_now = n_next;
		room = 0;
		free(next);
		next = NULL;
	}
	free(now);
	free(next);
	if (full)
		breaks(98, "more states than the search has room for");
	return states;
}

#define ALL_GR	     (BIT(D) | BIT(A) | BIT(B))
#define LEAKED_TYPE5 (X(X_B) | X(X_B_A) | X(X_B_A_T5))

enum world_id {
	W_TENANT,
	W_NO_NEIGHBOR,
	W_TYPE5,
	W_TYPE5_NEXT_HOP,
	W_TYPE5_SELECTED,
	W_LEAK,
	W_MUTUAL,
	W_NO_RESTART,
	W_TARGET,
	W_LABELED,
	W_SWITCHED_ON,
	W_MULTIHOP,
	W_ROLE,
	W_ROLE_FAMILY,
	W_ROLE_FAMILY_BREAK,
	W_DAEMON,
	W_DAEMON_LATE,
	W_HELD_BACK,
	W_SUPPRESS,
};

static const struct world worlds[] = {
	[W_TENANT] = { .name = "a tenant, its imports and its type 5 route",
		       .items = X(X_A) | X(X_A_T5) | X(X_E) | X(X_E_A),
		       .gr = BIT(D) | BIT(A),
		       .neighbors = BIT(D) | BIT(A),
		       .sessions = BIT(T_EVPN),
		       .budget = 1,
		       .no_timers = true,
		       .disturb = DIST(EV_BREAK) | DIST(EV_SEND_FAILS) | DIST(EV_VRF_NUMBER) |
				  DIST(EV_LOAD_AGAIN) },
	[W_NO_NEIGHBOR] = { .name = "a tenant without neighbors",
			    .items = X(X_E) | X(X_E_A),
			    .gr = BIT(D) | BIT(A),
			    .neighbors = BIT(D),
			    .sessions = BIT(T_A) | BIT(T_EVPN),
			    .budget = 2,
			    .no_window_end = true,
			    .no_timers = true,
			    .disturb = DIST(EV_BREAK) | DIST(EV_SEND_FAILS) | DIST(EV_VRF_NUMBER) |
				       DIST(EV_LOAD_AGAIN) },
	[W_TYPE5] = { .name = "a leaked route becomes a type 5 route, made when received",
		      .items = LEAKED_TYPE5 | X(X_B_V),
		      .gr = ALL_GR,
		      .neighbors = BIT(A) | BIT(B),
		      .sessions = BIT(T_EVPN),
		      .budget = 1,
		      .a_imports_b = true,
		      .leak = L_RECEIVED,
		      .loaded = true,
		      .no_window_end = true,
		      .no_timers = true,
		      .disturb = DIST(EV_BREAK) | DIST(EV_IMPORT) | DIST(EV_DELETE) |
				 DIST(EV_MODE) },
	[W_TYPE5_NEXT_HOP] = { .name = "the same, made when the next hop is answered",
			       .items = LEAKED_TYPE5 | X(X_B_V),
			       .gr = ALL_GR,
			       .neighbors = BIT(A) | BIT(B),
			       .sessions = BIT(T_EVPN),
			       .budget = 1,
			       .a_imports_b = true,
			       .leak = L_NEXT_HOP,
			       .loaded = true,
			       .no_window_end = true,
			       .no_timers = true,
			       .disturb = DIST(EV_BREAK) | DIST(EV_DELETE) },
	[W_TYPE5_SELECTED] = { .name = "the same, made when selected",
			       .items = LEAKED_TYPE5 | X(X_B_V),
			       .gr = ALL_GR,
			       .neighbors = BIT(A) | BIT(B),
			       .sessions = BIT(T_VPN),
			       .budget = 1,
			       .a_imports_b = true,
			       .leak = L_SELECTED,
			       .loaded = true,
			       .no_window_end = true,
			       .no_timers = true,
			       .disturb = DIST(EV_BREAK) | DIST(EV_IMPORT) | DIST(EV_DELETE) },
	[W_LEAK] = { .name = "a leak alone, three disturbances",
		     .items = X(X_B) | X(X_B_A),
		     .gr = ALL_GR,
		     .neighbors = BIT(B),
		     .budget = 3,
		     .a_imports_b = true,
		     .leak = L_SELECTED,
		     .loaded = true,
		     .no_window_end = true,
		     .no_timers = true,
		     .disturb = DIST(EV_BREAK) | DIST(EV_SEND_FAILS) | DIST(EV_VRF_NUMBER) |
				DIST(EV_IMPORT) | DIST(EV_DELETE) | DIST(EV_MODE) |
				DIST(EV_LOAD_AGAIN) },
	[W_MUTUAL] = { .name = "two instances import from each other",
		       .items = X(X_A) | X(X_A_B) | X(X_B) | X(X_B_A),
		       .gr = ALL_GR,
		       .neighbors = BIT(A) | BIT(B),
		       .sessions = BIT(T_B),
		       .budget = 1,
		       .a_imports_b = true,
		       .b_imports_a = true,
		       .leak = L_SELECTED,
		       .loaded = true,
		       .no_window_end = true,
		       .no_timers = true,
		       .disturb = DIST(EV_BREAK) },
	[W_NO_RESTART] = { .name = "an instance without graceful restart imports",
			   .items = X(X_A) | X(X_A_P),
			   .gr = BIT(D) | BIT(A),
			   .neighbors = BIT(A),
			   .sessions = BIT(T_P),
			   .budget = 1,
			   .leak = L_SELECTED,
			   .disturb = DIST(EV_BREAK) | DIST(EV_LOAD_AGAIN) },
	[W_TARGET] = { .name = "imports by route target, and a labeled type 5 route",
		       .items = X(X_A) | X(X_A_B) | X(X_L) | X(X_L_B),
		       .gr = ALL_GR,
		       .neighbors = BIT(D) | BIT(A),
		       .budget = 1,
		       .b_imports_a = true,
		       .by_target = true,
		       .leak = L_RECEIVED,
		       .loaded = true,
		       .no_window_end = true,
		       .no_timers = true,
		       .disturb = DIST(EV_BREAK) },
	[W_LABELED] = { .name = "a labeled type 5 route alone",
			.items = X(X_L) | X(X_L_B),
			.gr = ALL_GR,
			.neighbors = BIT(D),
			.budget = 1,
			.by_target = true,
			.loaded = true,
			.no_window_end = true,
			.disturb = DIST(EV_BREAK) },
	[W_SWITCHED_ON] = { .name = "graceful restart switched on in the wait",
			    .items = X(X_A) | X(X_A_B),
			    .gr = BIT(D) | BIT(A),
			    .neighbors = BIT(A) | BIT(B),
			    .sessions = BIT(T_B),
			    .budget = 1,
			    .b_imports_a = true,
			    .leak = L_RECEIVED,
			    .loaded = true,
			    .no_timers = true,
			    .disturb = DIST(EV_MODE) },
	[W_MULTIHOP] = { .name = "a multihop neighbor that stays away",
			 .items = X(X_B) | X(X_B_A),
			 .gr = ALL_GR,
			 .neighbors = BIT(B),
			 .budget = 1,
			 .a_imports_b = true,
			 .multihop_b = true,
			 .leak = L_RECEIVED,
			 .no_window_end = true,
			 .disturb = DIST(EV_BREAK) | DIST(EV_LOAD_AGAIN) },
	[W_ROLE] = { .name = "the EVPN role moves",
		     .items = X(X_F),
		     .gr = ALL_GR,
		     .neighbors = BIT(D) | BIT(B),
		     .budget = 2,
		     .fabric_b = true,
		     .loaded = true,
		     .no_window_end = true,
		     .no_timers = true,
		     .disturb = DIST(EV_ROLE) | DIST(EV_BREAK) },
	[W_ROLE_FAMILY] = { .name = "the EVPN role moves, and the family with it",
			    .items = X(X_E) | X(X_E_A) | X(X_F) | X(X_F_A),
			    .gr = ALL_GR,
			    .neighbors = BIT(D) | BIT(B),
			    .budget = 1,
			    .fabric_b = true,
			    .loaded = true,
			    .no_window_end = true,
			    .no_timers = true,
			    .family_moves = true,
			    .disturb = DIST(EV_ROLE) },
	/* without the routes of the old role: the search has no room for both */
	[W_ROLE_FAMILY_BREAK] = { .name = "the same, and zebra goes away",
				  .items = X(X_F) | X(X_F_A),
				  .gr = ALL_GR,
				  .neighbors = BIT(D) | BIT(B),
				  .budget = 2,
				  .fabric_b = true,
				  .loaded = true,
				  .no_window_end = true,
				  .no_timers = true,
				  .family_moves = true,
				  .disturb = DIST(EV_ROLE) | DIST(EV_BREAK) },
	[W_DAEMON] = { .name = "the daemon restarts",
		       .items = LEAKED_TYPE5,
		       .gr = ALL_GR,
		       .neighbors = BIT(A) | BIT(B),
		       .sessions = BIT(T_EVPN),
		       .budget = 1,
		       .a_imports_b = true,
		       .daemon_restarts = true,
		       .leak = L_RECEIVED,
		       .loaded = true,
		       .no_window_end = true,
		       .no_timers = true,
		       .disturb = DIST(EV_BREAK) },
	[W_DAEMON_LATE] = { .name = "the daemon restarts, an instance that feeds nobody is late",
			    .items = X(X_A) | X(X_A_T5) | X(X_B),
			    .gr = ALL_GR,
			    .neighbors = BIT(D) | BIT(A) | BIT(B),
			    .sessions = BIT(T_EVPN),
			    .budget = 1,
			    .daemon_restarts = true,
			    .leak = L_RECEIVED,
			    .loaded = true,
			    .no_window_end = true,
			    .no_timers = true,
			    .disturb = DIST(EV_BREAK) },
	[W_HELD_BACK] = { .name = "routes held back from zebra",
			  .items = X(X_A) | X(X_E) | X(X_E_A),
			  .gr = BIT(D) | BIT(A),
			  .neighbors = BIT(D) | BIT(A),
			  .budget = 1,
			  .held_back = true,
			  .loaded = true,
			  .no_window_end = true,
			  .no_timers = true,
			  .disturb = DIST(EV_BREAK) | DIST(EV_VRF_NUMBER) },
	[W_SUPPRESS] = { .name = "a leak, and updates behind the installation",
			 .items = X(X_B) | X(X_B_A),
			 .gr = ALL_GR,
			 .neighbors = BIT(A) | BIT(B),
			 .sessions = BIT(T_A),
			 .budget = 1,
			 .a_imports_b = true,
			 .leak = L_SELECTED,
			 .suppress = true,
			 .loaded = true,
			 .no_window_end = true,
			 .no_timers = true,
			 .disturb = DIST(EV_BREAK) | DIST(EV_IMPORT) },
};

/* each fault, and the invariants of which one has to break */
static const struct {
	enum fault fault;
	const char *name;
	uint32_t invariants;
	enum world_id world;
} faults[] = {
	{ F_PAST_THE_QUEUE, "COMPLETE past the queue to zebra", BIT(1), W_TARGET },
	{ F_ENTRY_MOVES_BACK, "a queued route moves behind COMPLETE", BIT(1), W_HELD_BACK },
	{ F_OWN_END_WITHOUT_MARK, "an own wait ends without its mark", BIT(1) | BIT(2),
	  W_NO_RESTART },
	{ F_WORD_WITHOUT_MARK, "a word without a mark of its own", BIT(1) | BIT(2), W_SWITCHED_ON },
	{ F_FEED_LEFT_OUT, "no table feeds another", BIT(1) | BIT(2), W_NO_RESTART },
	{ F_PROJECTION_LEFT_OUT, "labeled type 5 routes feed nobody", BIT(1), W_LABELED },
	{ F_FEED_BY_LISTS_ONLY, "a route target that no list names", BIT(1), W_TARGET },
	{ F_TYPE5_NO_FEED, "tenants do not feed the EVPN table", BIT(2), W_DAEMON },
	{ F_OWN_WAIT_FOR_WORD, "an own wait asked in place of the word", BIT(2), W_DAEMON },
	{ F_ITEM_KEPT_AT_OPENING, "a mark stays when a wait opens", BIT(3), W_ROLE_FAMILY },
	{ F_ITEM_KEPT_AT_RELATION, "a mark stays without a connection", BIT(3), W_DAEMON },
	{ F_ITEM_KEPT_AT_DELETION, "a mark stays behind its instance", BIT(3), W_TYPE5_NEXT_HOP },
	{ F_PAID_WORD_OWED_AGAIN, "a given word is owed again", BIT(4), W_DAEMON },
	{ F_PENDING_BEHIND_ROUTES, "PENDING behind the routes", BIT(5), W_TARGET },
	{ F_PENDING_WITHOUT_RECORD, "PENDING without a record", BIT(5), W_TYPE5 },
	{ F_LOAD_OPENS_AGAIN, "a load opens a tier that ended", BIT(6), W_MULTIHOP },
	{ F_SECOND_TIER_AGAIN, "the second tier opens again", BIT(6), W_MULTIHOP },
	{ F_EVPN_END_TAKES_OWN_WAIT, "the EVPN wait ends a wait to come", BIT(1), W_TENANT },
	{ F_WORD_FOR_OWN_WAIT, "the word asked in place of the own wait", BIT(9), W_MUTUAL },
	{ F_NO_PASS_WORD, "nobody looks after a neighbors' word", BIT(7), W_HELD_BACK },
	{ F_NO_PASS_OWN_END, "nobody looks after an own end", BIT(7), W_MUTUAL },
	{ F_NO_PASS_WINDOW, "nobody looks after the startup window", BIT(7), W_SWITCHED_ON },
	{ F_NO_PASS_COMMIT, "nobody looks after a commit", BIT(7), W_LEAK },
	{ F_NO_PASS_DELETION, "nobody looks after a deletion", BIT(7), W_LEAK },
	{ F_NO_PASS_CONNECT, "nobody looks after the connect", BIT(7), W_DAEMON },
	{ F_NO_PASS_HOLD, "nobody looks after the hold", BIT(7), W_HELD_BACK },
	{ F_NO_ASK_RESTART, "the neighbors asked before the restart ends", BIT(8), W_DAEMON_LATE },
	{ F_TWO_QUESTIONS_EOR, "the starter asks another question", BIT(8), W_NO_RESTART },
	{ F_TWO_QUESTIONS_UPDATES, "the starter sees held updates", BIT(8), W_DAEMON_LATE },
	{ F_ROLE_LEAVES_ENDED, "a table that ended for nobody gets the role", BIT(1),
	  W_ROLE_FAMILY },
	{ F_COMMIT_LEAVES_WORDS, "a word stays in front of what a commit queued", BIT(1) | BIT(2),
	  W_LEAK },
	{ F_INSTALL_NOT_ASKED, "End-of-RIB does not ask for the installation", BIT(2), W_SUPPRESS },
	{ F_INSTALL_WITHOUT_TIME, "End-of-RIB waits for an installation without a time", BIT(9),
	  W_SUPPRESS },
	{ F_NO_PASS_INSTALLED, "nobody looks after the last answer", BIT(7), W_SUPPRESS },
};

int main(int argc, char **argv)
{
	uint64_t all = 0;

	wait_opens_table();
	own_ended_table();
	word_due_table();
	word_step_table();

	seen_size = 1u << 23;
	seen = calloc(seen_size, sizeof(*seen));
	trail = calloc(MAX_STATES, sizeof(*trail));

	for (w = worlds; w < worlds + array_size(worlds); w++) {
		uint32_t states = visit_all(true);

		all += states;
		printf("  %u states\n", states);
		result(w->name, !broken);
		fflush(stdout);
	}
	printf("  %" PRIu64 " states in all\n", all);

	for (size_t i = 0; i < array_size(faults); i++) {
		fault = faults[i].fault;
		w = &worlds[faults[i].world];
		visit_all(false);
		result(faults[i].name,
		       broken && broken < 32 && (faults[i].invariants & BIT(broken)));
		if (broken)
			printf("  I%d, %s: %s\n", broken, w->name, broken_why);
		else
			printf("  not found: %s\n", w->name);
		fflush(stdout);
	}
	free(seen);
	free(trail);
	return failed ? 1 : 0;
}
