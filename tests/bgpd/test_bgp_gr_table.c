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
 * The largest worlds get fewer disturbances, or are left out, unless the
 * argument is --all: for a change of the rules or of the model, some minutes.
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
		ok &= bgp_gr_wait_opens(BGP_GR_OPENER_SECOND_TIER, &w) ==
		      ((bits & (1 | 8 | 16 | 32)) == 1);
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

/* each hold in its place: what is asked first keeps the table */
static void table_hold_table(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 512; bits++) {
		const struct bgp_gr_table t = {
			.complete = bits & 1,
			.first_tier_over = bits & 2,
			.tiers_over = bits & 4,
			.installing = bits & 8,
			.deferred = bits & 16,
			.opened = bits & 32,
			.work_open = bits & 64,
			.answers_over = bits & 128,
			.evpn_wait = bits & 256,
		};
		enum bgp_gr_table_hold want = BGP_GR_HOLD_NONE;

		if (bits & 256)
			want = BGP_GR_HOLD_EVPN;
		if ((bits & (32 | 64 | 128)) == (32 | 64))
			want = BGP_GR_HOLD_ANSWERS;
		if (bits & 16)
			want = BGP_GR_HOLD_SELECTION;
		if (!(bits & 4))
			want = BGP_GR_HOLD_NEIGHBORS;
		if (bits & 8)
			want = BGP_GR_HOLD_INSTALLATION;
		if (!(bits & 2))
			want = BGP_GR_HOLD_NEIGHBORS;
		if (bits & 1)
			want = BGP_GR_COMPLETE;
		ok &= bgp_gr_table_hold(&t) == want;
	}
	result("what holds a table", ok);
}

static void question_table(void)
{
	bool ok = true;

	for (uint32_t conn = 0; conn < 4; conn++) {
		for (uint32_t answered = 0; answered <= conn; answered++) {
			ok &= !bgp_gr_question_open(false, answered, conn, false);
			ok &= !bgp_gr_question_open(false, answered, conn, true);
			ok &= !bgp_gr_question_open(true, answered, conn, false);
			ok &= bgp_gr_question_open(true, answered, conn, true) == (answered < conn);
		}
	}
	result("when a question is open", ok);
}

static void answers_over_table(void)
{
	bool ok = true;

	for (uint32_t limit = 0; limit < 5; limit++) {
		for (time_t now = 1; now < 10; now++) {
			ok &= !bgp_gr_answers_over(0, now, limit);
			for (time_t since = 1; since <= now; since++)
				ok &= bgp_gr_answers_over(since, now, limit) ==
				      (now >= since + (time_t)limit);
		}
	}
	result("when the answers are waited for no longer", ok);
}

static void look_again_table(void)
{
	static const uint32_t pauses[] = { 100, 200, 400, 800, 1000, 1000, 1000 };
	uint32_t pause = 0;
	bool ok = true;

	for (size_t i = 0; i < array_size(pauses); i++) {
		ok &= !bgp_gr_look_again(pause, true, false);
		ok &= !bgp_gr_look_again(pause, false, false);
		pause = bgp_gr_look_again(pause, true, true);
		ok &= pause == pauses[i];
		ok &= bgp_gr_look_again(pause, false, true) == pause;
	}
	ok &= bgp_gr_look_again(0, false, true) == 100;
	result("when the next look comes", ok);
}

static void word_due_table(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 1024; bits++) {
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
			.work_open = bits & 128,
			.installing = bits & 256,
			.words_unsaid = bits & 512,
		};

		ok &= bgp_gr_word_due(&due) == ((bits & (1 | 2 | 8 | 64 | 128 | 512)) == (1 | 64) &&
						(bits & (16 | 32)) != 32);
		ok &= !bgp_gr_word_waits_for_install(&due);
		due.hearer = BGP_GR_NEIGHBORS;
		ok &= bgp_gr_word_due(&due) == (said && !(bits & (256 | 512)));
		ok &= bgp_gr_word_waits_for_install(&due) == (said && (bits & (256 | 512)) == 256);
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
	/* the EVPN route in two VNIs, a host and a subnet of this router */
	X_V1,
	X_V2,
	X_H,
	X_S,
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
	/* when the VNI is there and the route valid, else by the walk */
	MADE_WALK,
	/* by zebra's replay of its EVPN state */
	MADE_REPLAY,
};

static const struct {
	enum tab tab;
	enum item parent;
	enum when when;
} items[ITEMS] = {
	[X_A] = { T_A, NO_ITEM, MADE_ROOT },	  [X_A_B] = { T_B, X_A, MADE_LEAK },
	[X_A_P] = { T_P, X_A, MADE_LEAK },	  [X_A_T5] = { T_EVPN, X_A, MADE_SELECTED },
	[X_B] = { T_B, NO_ITEM, MADE_ROOT },	  [X_B_A] = { T_A, X_B, MADE_LEAK },
	[X_B_V] = { T_VPN, X_B, MADE_LEAK },	  [X_B_A_T5] = { T_EVPN, X_B_A, MADE_SELECTED },
	[X_E] = { T_EVPN, NO_ITEM, MADE_ROOT },	  [X_E_A] = { T_A, X_E, MADE_RECEIVED },
	[X_L] = { T_EVPN, NO_ITEM, MADE_ROOT },	  [X_L_B] = { T_B, X_L, MADE_RECEIVED },
	[X_F] = { T_FAB, NO_ITEM, MADE_ROOT },	  [X_F_A] = { T_A, X_F, MADE_RECEIVED },
	[X_V1] = { T_EVPN, X_E, MADE_WALK },	  [X_V2] = { T_EVPN, X_E, MADE_WALK },
	[X_H] = { T_EVPN, NO_ITEM, MADE_REPLAY }, [X_S] = { T_EVPN, NO_ITEM, MADE_REPLAY },
};

enum item_state {
	I_NO,
	/* received, and its next hop is not valid: the selection took nothing */
	I_INVALID,
	I_HELD,
	I_SELQ,
	/* selected, zebra does not have it (or never gets it) */
	I_SELECTED,
	I_ZQ,
	I_WRITTEN,
};

/* what stands in a queue: a kind and a table or an item */
#define K_ITEM	    0x20
#define K_OWN	    0x40
#define K_ZEBRA	    0x60
#define K_NEIGHBORS 0x80
#define K_KIND	    0xe0
#define K_WHICH	    0x1f

#define QLEN 13

struct table_state {
	uint8_t opened : 1, first_over : 1, second_over : 1, complete : 1;
	uint8_t first_run : 1, second_run : 1, second_req : 1, select_run : 1;
	uint8_t mark_served : 1, mark : 1, told : 1, pending_late : 1;
	uint8_t said : 1, first_ended : 1, second_ended : 1, timed_out : 1;
	uint8_t zword : 2, nword : 2;
	/* the timer of its own wait for zebra's answers, that of its End-of-RIB */
	uint8_t install_run : 1, late_run : 1, late_over : 1;
	/* that of its own wait has expired: what is selected so far is waited for no more */
	uint8_t install_over : 1;
	/* it waits for answers since then, and that as long as it may */
	uint8_t since : 1, over : 1;
	/* what holds before the answers was over then. The time ended before it */
	uint8_t begun : 1, early : 1;
	/* a look found no work open for it in this connection */
	uint8_t work_over : 1;
};

struct item_info {
	uint8_t state : 3, in_wait : 1, nh_open : 1;
	/* made by a commit when the word of its table was given: to zebra, to the neighbors */
	uint8_t late_zebra : 1, late_neighbors : 1;
	/* selected, and no update has it before zebra answers */
	uint8_t installing : 1;
	/* its table ended when nobody could be asked about its next hop */
	uint8_t unasked : 1;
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
	/*
	 * The next hop of the world: bgpd has an entry, zebra was asked in this
	 * connection, the last answer (0 none, 1 of a connection before, 2 of this
	 * one), what it said. nh_owed is zebra's side: it has the question.
	 */
	uint8_t nh_entry : 1, nh_asked : 1, nh_answered : 2, nh_yes : 1, nh_owed : 1;
	uint8_t ask_fails : 1;
	/* the repeated look is asked for */
	uint8_t look : 1;
	/*
	 * EVPN: on, the replay is asked and its end is not here, neither is the
	 * echo. zreplay is zebra's side: 1 the adds, 2 what is behind the end.
	 */
	uint8_t evpn_on : 1, rp_all : 1, rp_sync : 1, zreplay : 2;
	/* by VNI: live, in the list of the walk, added in this replay, deleted */
	uint8_t vni_live : 2, vni_list : 2, vni_added : 2, vni_dead : 2;
	/* the VNIs were taken away, the replay was asked, when the table was complete */
	uint8_t vnis_late : 1, rp_late : 1;
	/* the import was deferred when the tenant's mode was written off */
	uint8_t off_held : 1;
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
	/* by table: it has waited for answers as long as it may */
	EV_LIMIT = EV_LATE_INSTALL + TABS,
	EV_LOOK = EV_LIMIT + TABS,
	EV_ANSWER_YES,
	EV_ANSWER_NO,
	/* by VNI */
	EV_ADD,
	EV_DONE = EV_ADD + 2,
	EV_SUBNET,
	EV_ECHO,
	EV_WALK,
	/* what disturbs, each takes one of the budget */
	EV_BREAK,
	EV_SEND_FAILS,
	EV_VRF_NUMBER,
	EV_IMPORT,
	EV_ROLE,
	EV_MODE,
	EV_DELETE,
	EV_LOAD_AGAIN,
	/* the route goes, another question in place of the old one, one is not sent */
	EV_PATH_GOES,
	EV_QUESTION_NEW,
	EV_ASK_FAILS,
	EV_EVPN_OFF,
	EV_EVPN_ON,
	EV_VNI_GOES,
	/* the mode of the tenant is written off, or taken back */
	EV_MODE_A,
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
	F_NO_QUESTION,
	F_ANSWERED_BEFORE,
	F_NO_WALK,
	F_NO_ECHO,
	F_WORD_ASKS_ITSELF,
	F_ANSWERS_BEFORE_TIER,
	F_TIME_OF_THE_TIER,
	F_NOTHING_KEPT_ENDS,
	F_LOOK_ONCE,
	F_NO_MARK_BEHIND_WORK,
	F_TURN_ASKS_NO_LOOK,
	F_REPLAY_WITHOUT_CONN,
	F_HELD_GOES_ON,
	F_NOT_SENT_IS_OPEN,
	F_HOLD_UNOPENED,
	F_NOTHING_KEPT_DEFERS,
	F_NOTHING_KEPT_STAYS,
	F_LATE_WORK_COUNTS,
	FAULTS
};

struct world {
	const char *name;
	uint32_t items;
	uint32_t disturb;
	uint8_t neighbors, gr;
	uint8_t sessions;
	uint8_t budget;
	/* how many disturbances fewer without --all, for a world that is large */
	uint8_t cut;
	/* only with --all */
	bool long_only;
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
	/* the routes that have the next hop, of one table */
	uint32_t next_hop;
	/* a peer keeps the entry of it when the last path goes */
	bool peer_keeps;
	/* EVPN is on, zebra has two VNIs */
	bool vnis;
};

enum { L_RECEIVED, L_NEXT_HOP, L_SELECTED };

#define X(item) (1u << (item))
#define BIT(n)	(1u << (n))

static const struct world *w;
static enum fault fault;
static struct model m;
static bool all_states;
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
		.waits_for_evpn = waits_for_evpn(t) &&
				  (fault != F_NOTHING_KEPT_ENDS || (m.gr & BIT(A))),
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
		if (hearer == BGP_GR_ZEBRA)
			set |= BIT(role_table());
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

/* ---- the work of zebra and of the walk ---- */

/* the instance that has the next hop */
static bool has_next_hop(enum tab t)
{
	for (enum item x = 0; x < ITEMS; x++)
		if ((w->next_hop & X(x)) && inst_of[items[x].tab] == inst_of[t])
			return true;
	return false;
}

static bool next_hop_used(void)
{
	for (enum item x = 0; x < ITEMS; x++)
		if ((w->next_hop & X(x)) && m.x[x].state != I_NO)
			return true;
	return false;
}

static bool nh_valid(enum item x)
{
	return !(w->next_hop & X(x)) || m.nh_yes;
}

/* what is known of zebra and the list, not what bgpd thinks: work is to come */
static bool work_to_come(enum tab t)
{
	if (has_next_hop(t) && next_hop_used() && m.nh_owed)
		return true;
	return t == role_table() && ((m.evpn_on && m.zreplay) || m.vni_list);
}

/* bgpd's question */
static bool work_open(enum tab t)
{
	const uint8_t answered = fault == F_ANSWERED_BEFORE && m.nh_answered ? 2 : m.nh_answered;
	const bool asked = m.nh_asked || (fault == F_NOT_SENT_IS_OPEN && m.nh_entry);

	if (gone(t) || fault == F_NO_QUESTION)
		return false;
	if (has_next_hop(t) && bgp_gr_question_open(asked, answered, 2, next_hop_used()))
		return true;
	if (t != role_table())
		return false;
	if ((m.conn || fault == F_REPLAY_WITHOUT_CONN) && m.evpn_on &&
	    (m.rp_all || (m.rp_sync && fault != F_NO_ECHO)))
		return true;
	return m.vni_list && fault != F_NO_WALK;
}

static void ask_next_hop(void)
{
	m.nh_entry = 1;
	if (m.nh_asked || !m.conn)
		return;
	if (m.ask_fails) {
		m.ask_fails = 0;
		return;
	}
	m.nh_asked = m.nh_owed = 1;
}

static void ask_replay(void)
{
	m.rp_sync = 0;
	m.rp_all = m.evpn_on && m.conn;
	m.zreplay = m.rp_all;
	m.rp_late = m.t[T_EVPN].complete;
	m.vni_added = 0;
}

static bool word_due_but(enum tab t, enum bgp_gr_hearer hearer, bool but_for_work)
{
	struct bgp_gr_due due = {
		.hearer = hearer,
		.own_ended = own_ended(t),
		.held_back = m.held_back && inst_of[t] == A,
		.told = m.t[t].told,
		.pending_can_go = pending_can_go(t),
		.complete_can_go = complete_can_go(t),
		.work_open = !but_for_work && work_open(t),
	};
	uint32_t set = feeds(t, hearer);

	for (enum tab f = 0; f < TABS; f++) {
		if (!(set & BIT(f)))
			continue;
		due.feeds_open += !own_ended(f);
		if (!but_for_work && fault != F_WORD_ASKS_ITSELF)
			due.work_open |= work_open(f);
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

static bool word_due(enum tab t, enum bgp_gr_hearer hearer)
{
	return word_due_but(t, hearer, false);
}

static void step(enum tab t, enum bgp_gr_hearer hearer, enum bgp_gr_word_event event);
static void go_on(enum tab t, bool walked);
static void walk(enum tab t);
static void sender_wanted(enum tab t);
static void connection_ends(void);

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
	if (x == X_V1 || x == X_V2)
		return m.vni_live & BIT(x - X_V1);
	return x != X_B_A || m.a_imports_b;
}

/* zebra's replay will still bring the VNI of x */
static bool vni_to_come(enum item x)
{
	return m.evpn_on && m.zreplay == 1 && !(m.vni_dead & BIT(x - X_V1)) &&
	       !(m.vni_added & BIT(x - X_V1));
}

/* what the replay brings for the neighbors has not reached them */
static bool misses_own(enum item x)
{
	if (m.vnis_late || !m.t[T_EVPN].opened || m.t[T_EVPN].over || !m.evpn_on)
		return false;
	if (m.x[x].state == I_NO)
		return !m.rp_late &&
		       (x == X_H ? vni_to_come(X_V1) || vni_to_come(X_V2) : m.zreplay != 0);
	return m.x[x].in_wait && m.x[x].state < I_SELECTED;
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

		if (items[x].tab != t || !(w->items & X(x)))
			continue;
		if (items[x].when == MADE_REPLAY) {
			if (!zebra && misses_own(x))
				return true;
			continue;
		}
		if (items[x].when == MADE_WALK) {
			/* no neighbor hears of the VNIs of this router */
			if (!zebra || m.vnis_late)
				continue;
			there |= vni_to_come(x);
		}
		if (!there)
			continue;
		/* zebra has the route by the VNIs */
		if (zebra && x == X_E && w->vnis)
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
		/* the neighbors do not wait longer than that, or for no question */
		if (!zebra && (s->over || m.t[t].over || m.x[root].unasked))
			continue;
		if (!nh_valid(root)) {
			if (m.nh_owed)
				return true;
			continue;
		}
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
	connection_ends();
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
	s->install_run = s->install_over = s->late_run = s->late_over = 0;
	s->opened = 1;
	s->since = s->over = s->begun = s->early = 0;
	s->said = 0;
	own_mark_drop(t);
	s->mark_served = 0;
	step(t, BGP_GR_ZEBRA, BGP_GR_WORD_OPENS);
	step(t, BGP_GR_NEIGHBORS, BGP_GR_WORD_OPENS);
	pending(t);
	ask_pass();
}

/* bgpd's own rule for an import: not of a tenant that keeps nothing */
static bool import_waits(enum item x)
{
	return (x == X_E_A || x == X_F_A) && waits_for_evpn(T_A) &&
	       ((m.gr & BIT(A)) || fault == F_NOTHING_KEPT_DEFERS);
}

static bool deferred(enum tab t)
{
	for (enum item x = 0; x < ITEMS; x++)
		if (items[x].tab == t && m.x[x].state == I_HELD)
			return true;
	return false;
}

static enum bgp_gr_table_hold table_hold(enum tab t)
{
	const struct table_state *s = &m.t[t];
	struct bgp_gr_table table = {
		.complete = s->complete,
		.first_tier_over = s->first_over,
		.tiers_over = tiers_over(t),
		.installing = installing(t) && !s->install_over,
		.deferred = deferred(t),
		.opened = s->opened || fault == F_HOLD_UNOPENED,
		.work_open = work_open(t),
		.answers_over = bgp_gr_answers_over(s->since, s->over ? 11 : 1, 10),
		.evpn_wait = is_l2vpn(t) ? !s->opened && can_open(t) : waits_for_evpn(t),
	};

	if (fault == F_ANSWERS_BEFORE_TIER && table.first_tier_over && !table.complete &&
	    table.opened && table.work_open && !table.answers_over)
		return BGP_GR_HOLD_ANSWERS;
	return bgp_gr_table_hold(&table);
}

/* the table completes when nothing holds it any more */
static void go_on(enum tab t, bool walked)
{
	struct table_state *s = &m.t[t];
	enum bgp_gr_table_hold hold;

	if (fault == F_TIME_OF_THE_TIER && s->first_over)
		s->since = 1;
	if (s->first_over) {
		s->first_run = 0;
		s->first_ended |= s->opened;
	}
	if (t == T_B && w->multihop_b && s->first_over && opens(BGP_GR_OPENER_SECOND_TIER, t)) {
		if (s->second_ended)
			breaks(6, "a second tier that ended opens again");
		s->second_run = s->second_req = 1;
	}
	hold = table_hold(t);
	if (hold == BGP_GR_HOLD_INSTALLATION) {
		s->install_run = 1;
		return;
	}
	s->install_run = 0;
	if (hold == BGP_GR_HOLD_ANSWERS) {
		if (!s->opened)
			breaks(13, "a table that never waited waits for answers");
		s->since = 1;
		s->begun |= tiers_over(t) && !deferred(t);
	}
	if (hold == BGP_GR_HOLD_NONE) {
		if (s->opened && s->early && work_to_come(t))
			breaks(11, "the answers were not waited for long enough");
		for (enum item x = 0; x < ITEMS; x++)
			if (items[x].tab == t && m.x[x].state != I_NO && !nh_valid(x))
				m.x[x].unasked = !m.nh_owed;
		s->complete = 1;
		/* the neighbors have waited for zebra as well */
		s->late_over |= s->install_over;
		s->install_over = 0;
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
	if (fault == F_NOTHING_KEPT_STAYS && !(m.gr & BIT(A)))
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
	if (x == X_E && w->vnis)
		return;
	if (has_zebra(items[x].tab) && items[x].when != MADE_SELECTED &&
	    items[x].when != MADE_REPLAY) {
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
	if (s->first_run || s->second_run || import_waits(x)) {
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
		if (made == MADE_WALK)
			made = MADE_RECEIVED;
		if (made == when && !m.x[x].nh_open && nh_valid(x))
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

	if (!nh_valid(x)) {
		m.x[x].state = I_INVALID;
		return;
	}
	m.x[x].state = I_SELECTED;
	m.x[x].installing = w->suppress && has_zebra(t) && !is_l2vpn(t);
	to_zebra(x);
	copies(x, MADE_SELECTED);
	if (m.x[x].installing)
		return;
	if (items[x].when != MADE_WALK)
		update_wanted(t);
	else
		sender_wanted(t);
}

/* zebra has installed a route, or the time for it is over */
static void installed(enum item x)
{
	enum tab t = items[x].tab;

	m.x[x].installing = 0;
	update_wanted(t);
	if (installing(t))
		return;
	m.t[t].install_over = 0;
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
			s->install_over = 0;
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

static void route_gone(enum item x);

static void to_selection(enum item x)
{
	enum tab t = items[x].tab;

	if (m.t[t].first_run || m.t[t].second_run) {
		m.x[x].state = I_HELD;
	} else {
		m.x[x].state = I_SELQ;
		q_put(m.selq[inst_of[t]], K_ITEM | x);
	}
}

/* a route stays without a valid next hop, what was made from it goes */
static void path_invalid(enum item x)
{
	for (enum item c = 0; c < ITEMS; c++)
		if (items[c].parent == x)
			route_gone(c);
	if (m.x[x].state == I_HELD)
		return;
	q_drop(m.selq[inst_of[items[x].tab]], K_ITEM | x);
	q_drop(m.zq, K_ITEM | x);
	m.x[x].state = I_INVALID;
}

static void route_received(enum item x)
{
	enum tab t = items[x].tab;
	const struct table_state *s = &m.t[t];

	m.x[x].in_wait = s->opened && !s->complete;
	m.x[x].nh_open = w->leak == L_NEXT_HOP && (x == X_A || x == X_B);
	if (w->next_hop & X(x))
		ask_next_hop();
	to_selection(x);
	copies(x, MADE_RECEIVED);
}

/* the paths whose next hop has an answer now */
static void answered(bool yes)
{
	m.nh_owed = 0;
	m.nh_answered = 2;
	m.nh_yes = yes;
	for (enum item x = 0; x < ITEMS; x++) {
		if (!(w->next_hop & X(x)) || m.x[x].state == I_NO)
			continue;
		if (yes) {
			if (m.x[x].state == I_INVALID)
				to_selection(x);
			copies(x, MADE_RECEIVED);
		} else {
			/* what another answer brings later is no work of this restart */
			path_invalid(x);
			m.x[x].in_wait = 0;
		}
	}
}

/* the entry asks something else: its answer ended, zebra is asked again */
static void question_new(void)
{
	m.nh_asked = m.nh_owed = m.nh_yes = 0;
	m.nh_answered = 0;
	for (enum item x = 0; x < ITEMS; x++) {
		if (!(w->next_hop & X(x)) || m.x[x].state == I_NO)
			continue;
		path_invalid(x);
		if (m.t[items[x].tab].complete && fault != F_LATE_WORK_COUNTS)
			m.x[x].in_wait = 0;
	}
	ask_next_hop();
}

static void path_goes(void)
{
	for (enum item x = 0; x < ITEMS; x++)
		if (w->next_hop & X(x))
			route_gone(x);
	if (!w->peer_keeps)
		m.nh_entry = m.nh_asked = m.nh_owed = m.nh_yes = m.nh_answered = 0;
}

/* ---- EVPN: the replay and the walk ---- */

static void own_route(enum item x)
{
	if (!(w->items & X(x)) || m.x[x].state != I_NO)
		return;
	m.x[x].in_wait = m.t[T_EVPN].opened && !m.t[T_EVPN].complete;
	to_selection(x);
}

static void vni_added(unsigned int vni)
{
	m.vni_added |= BIT(vni);
	m.vni_live |= BIT(vni);
	m.vni_list |= BIT(vni);
	own_route(X_H);
}

static void vni_goes(unsigned int vni)
{
	m.vni_live &= ~BIT(vni);
	m.vni_list &= ~BIT(vni);
	route_gone(X_V1 + vni);
}

/* one VNI a turn */
static void vni_walk(void)
{
	unsigned int vni = m.vni_list & 1 ? 0 : 1;
	enum item x = X_V1 + vni;

	m.vni_list &= ~BIT(vni);
	if (!(w->items & X(x)) || m.x[X_E].state == I_NO || !nh_valid(X_E))
		return;
	if (m.x[x].state == I_NO)
		copy_made(x);
	else if (m.x[x].state == I_SELECTED)
		to_zebra(x);
}

static void evpn_switched(bool on)
{
	m.evpn_on = on;
	m.vnis_late |= m.t[T_EVPN].complete;
	if (on) {
		ask_replay();
		return;
	}
	m.zreplay = 0;
	vni_goes(0);
	vni_goes(1);
	route_gone(X_H);
	route_gone(X_S);
}

static void route_gone(enum item x)
{
	q_drop(m.selq[inst_of[items[x].tab]], K_ITEM | x);
	q_drop(m.zq, K_ITEM | x);
	m.x[x].state = I_NO;
	m.x[x].late_zebra = m.x[x].late_neighbors = m.x[x].installing = 0;
	m.x[x].unasked = 0;
	for (enum item c = 0; c < ITEMS; c++)
		if (items[c].parent == x)
			route_gone(c);
}

/* a word has its turn. One that is not due is looked at again */
static void turn(enum tab t, enum bgp_gr_hearer hearer, enum bgp_gr_word_event event)
{
	if (!word_due(t, hearer) && fault != F_TURN_ASKS_NO_LOOK)
		ask_pass();
	step(t, hearer, event);
}

static void serve_selection(enum inst i)
{
	uint8_t what = m.selq[i][0];
	uint8_t which = what & K_WHICH;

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
		turn(which, BGP_GR_ZEBRA, BGP_GR_WORD_MARK_TURN);
		break;
	case K_NEIGHBORS:
		turn(which, BGP_GR_NEIGHBORS, BGP_GR_WORD_MARK_TURN);
		break;
	}
}

static void serve_zebra(void)
{
	uint8_t what = m.zq[0];

	memmove(m.zq, m.zq + 1, QLEN - 1);
	m.zq[QLEN - 1] = 0;
	if ((what & K_KIND) == K_ZEBRA) {
		turn(what & K_WHICH, BGP_GR_ZEBRA, BGP_GR_WORD_ENTRY_TURN);
	} else if (fault == F_ENTRY_MOVES_BACK && !m.moved_back) {
		m.moved_back = 1;
		q_put(m.zq, what);
	} else {
		write_route(what & K_WHICH);
	}
}

/* the tables that wait for answers: is another hold their first one now? */
static bool answers_look(void)
{
	bool held = false;

	for (enum tab t = 0; t < TABS; t++) {
		const struct table_state *s = &m.t[t];
		enum bgp_gr_table_hold hold;

		if (gone(t) || !s->since || !s->opened || s->complete)
			continue;
		hold = table_hold(t);
		held |= hold == BGP_GR_HOLD_ANSWERS;
		if (hold == BGP_GR_HOLD_NONE || fault == F_HELD_GOES_ON) {
			go_on(t, false);
			if (t == role_table())
				evpn_wait_check();
		}
	}
	return held;
}

/* what the work brought to a table that had ended is selected behind a new mark */
static void work_ended(void)
{
	bool owed = false;

	for (enum tab t = 0; m.conn && t < TABS; t++)
		owed |= m.t[t].zword != BGP_GR_WORD_NONE;
	for (enum tab t = 0; owed && t < TABS; t++) {
		const bool open = work_open(t);

		if (gone(t))
			continue;
		if (!m.t[t].work_over && !open && m.t[t].complete && fault != F_NO_MARK_BEHIND_WORK)
			own_mark_put(t);
		m.t[t].work_over = !open;
	}
}

static void pass(void)
{
	bool again = answers_look(), owed = false;

	work_ended();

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
		if (m.t[t].zword == BGP_GR_WORD_OWED) {
			owed = true;
			again |= !word_due(t, BGP_GR_ZEBRA) && word_due_but(t, BGP_GR_ZEBRA, true);
		}
	}
	m.look = bgp_gr_look_again(0, true, again) && fault != F_LOOK_ONCE;

	for (enum tab t = 0; t < TABS; t++) {
		if (gone(t) || !m.t[t].opened || m.t[t].complete ||
		    table_hold(t) != BGP_GR_HOLD_ANSWERS)
			continue;
		owed = true;
		if (!work_to_come(t))
			breaks(m.nh_entry && !m.nh_asked ? 13 : 10,
			       "a table waits for an answer that nobody owes");
		if (m.t[t].over)
			breaks(11, "a table waits for answers longer than it may");
	}
	if (m.look && !owed)
		breaks(12, "a look is asked for and nothing is left");
}

/* one look, and whether it asks for the next one at once with nothing done */
static void look_at_all(void)
{
	struct model before, behind;

	m.pass = 0;
	m.look = 0;
	before = m;
	pass();
	behind = m;
	behind.pass = 0;
	behind.look = 0;
	if (m.pass && !memcmp(&before, &behind, sizeof(before)))
		breaks(12, "a look follows the other without a pause");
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

static void connection_ends(void)
{
	m.conn = 0;
	for (enum tab t = 0; t < TABS; t++)
		m.t[t].work_over = 0;
	for (enum inst i = 0; i < INSTS; i++)
		relation_end(i);
	/* the resolution stays in use, zebra owes nothing any more */
	m.nh_asked = m.nh_owed = 0;
	m.nh_answered = m.nh_answered ? 1 : 0;
	m.zreplay = 0;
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
	/* those of a VNI go when zebra has said the VNI again */
	for (enum item x = 0; x < ITEMS; x++)
		if (inst_of[items[x].tab] == i && m.x[x].state == I_SELECTED &&
		    items[x].when != MADE_WALK)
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
		case EV_PATH_GOES:
			return next_hop_used();
		case EV_QUESTION_NEW:
			return m.nh_entry;
		case EV_ASK_FAILS:
			return !m.ask_fails && !m.nh_entry;
		case EV_EVPN_OFF:
			return m.evpn_on;
		case EV_EVPN_ON:
			return !m.evpn_on;
		case EV_VNI_GOES:
			return m.vni_live & BIT(1);
		default:
			return true;
		}
	}
	switch (ev) {
	case EV_LOOK:
		return m.look;
	case EV_ANSWER_YES:
	case EV_ANSWER_NO:
		return m.nh_owed;
	case EV_ADD:
	case EV_ADD + 1:
		return m.zreplay == 1 && !((m.vni_added | m.vni_dead) & BIT(ev - EV_ADD));
	case EV_DONE:
		return m.zreplay == 1 && (m.vni_added | m.vni_dead) == 3;
	case EV_SUBNET:
		return m.zreplay == 2 && (w->items & X(X_S)) && m.x[X_S].state == I_NO;
	case EV_ECHO:
		return m.zreplay == 2 && (!(w->items & X(X_S)) || m.x[X_S].state != I_NO);
	case EV_WALK:
		return m.vni_list;
	}
	if (ev >= EV_LIMIT) {
		n = ev - EV_LIMIT;
		return m.t[n].since && !m.t[n].over && !m.t[n].complete;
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

	if (ev >= EV_LIMIT && ev < EV_LOOK) {
		m.t[ev - EV_LIMIT].over = 1;
		m.t[ev - EV_LIMIT].early = !m.t[ev - EV_LIMIT].begun;
	} else if (ev >= EV_LATE_INSTALL && ev < EV_LIMIT) {
		m.t[ev - EV_LATE_INSTALL].late_run = 0;
		m.t[ev - EV_LATE_INSTALL].late_over = 1;
		ask_pass();
	} else if (ev >= EV_OWN_INSTALL && ev < EV_LATE_INSTALL) {
		enum tab t = ev - EV_OWN_INSTALL;

		m.t[t].install_run = 0;
		m.t[t].install_over = 1;
		go_on(t, false);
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
	case EV_LOOK:
		look_at_all();
		break;
	case EV_ANSWER_YES:
	case EV_ANSWER_NO:
		answered(ev == EV_ANSWER_YES);
		break;
	case EV_ADD:
	case EV_ADD + 1:
		vni_added(ev - EV_ADD);
		break;
	case EV_DONE:
		m.zreplay = 2;
		m.rp_all = 0;
		m.rp_sync = 1;
		break;
	case EV_SUBNET:
		own_route(X_S);
		break;
	case EV_ECHO:
		m.zreplay = 0;
		m.rp_sync = 0;
		break;
	case EV_WALK:
		vni_walk();
		break;
	case EV_PATH_GOES:
		path_goes();
		break;
	case EV_QUESTION_NEW:
		question_new();
		break;
	case EV_ASK_FAILS:
		m.ask_fails = 1;
		break;
	case EV_EVPN_OFF:
	case EV_EVPN_ON:
		evpn_switched(ev == EV_EVPN_ON);
		break;
	case EV_VNI_GOES:
		m.vni_dead |= BIT(1);
		vni_goes(1);
		break;
	case EV_MODE_A:
		m.gr ^= BIT(A);
		if (m.gr & BIT(A)) {
			m.off_held = 0;
			if (m.conn)
				relation_begin(A);
		} else {
			struct item_info keep[ITEMS];

			m.off_held = m.x[X_E_A].state == I_HELD;
			memcpy(keep, m.x, sizeof(keep));
			relation_end(A);
			memcpy(m.x, keep, sizeof(keep));
		}
		ask_pass();
		break;
	case EV_ZQ:
		serve_zebra();
		break;
	case EV_CONNECT:
		m.conn = 1;
		for (enum inst i = 0; i < INSTS; i++)
			relation_begin(i);
		if (m.nh_entry)
			ask_next_hop();
		ask_replay();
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
		connection_ends();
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

/* a tenant that keeps nothing defers no import, but what it did before that */
static void imports_free(void)
{
	if (m.x[X_E_A].state != I_HELD)
		m.off_held = 0;
	else if (!(m.gr & BIT(A)) && !m.off_held && !m.t[T_A].first_run && !m.t[T_A].select_run)
		breaks(14, "an import of a tenant that keeps nothing is deferred");
}

/* nothing but time is left: whoever can go has gone */
static void at_rest(void)
{
	bool timers = (m.window && !w->no_window_end) || m.held_back;

	/* the look repeats itself, it is seen behind the next one */
	if (!m.loaded || !m.conn || m.pass || m.look || m.zq[0])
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

	if (evpn_wait_ended() && m.x[X_E_A].state == I_HELD && !m.t[T_A].select_run &&
	    !m.t[T_A].first_run && !m.t[T_A].second_run)
		breaks(14, "a deferred import stays behind the EVPN wait");
	for (enum tab t = 0; t < TABS; t++) {
		if (gone(t))
			continue;
		if (m.t[t].opened && !m.t[t].complete && m.t[t].since &&
		    table_hold(t) == BGP_GR_HOLD_NONE)
			breaks(10, "nothing holds a table any more and nobody looks");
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

#define MAX_STATES 4000000u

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
	m.budget = w->budget - (all_states || fault ? 0 : w->cut);
	m.evpn_on = w->vnis;
	ask_replay();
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
				imports_free();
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
	W_ANSWER,
	W_ANSWER_LEAK,
	W_ANSWER_LEAK_SELECTED,
	W_ANSWER_MULTIHOP,
	W_ANSWER_TENANT,
	W_ANSWER_UNOPENED,
	W_REPLAY,
	W_REPLAY_ANSWER,
	W_REPLAY_TENANT,
	W_NOTHING_KEPT,
	W_MODE_WRITTEN_OFF,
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
			    .cut = 1,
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
			       .cut = 1,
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
		     .cut = 2,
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
		       .cut = 1,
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
		       .cut = 1,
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
			.cut = 1,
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
			 .cut = 1,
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
		     .cut = 1,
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
			    .long_only = true,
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
				  .cut = 1,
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
			    .cut = 1,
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
	[W_ANSWER] = { .name = "an EVPN route waits for its next hop",
		       .items = X(X_E),
		       .next_hop = X(X_E),
		       .gr = BIT(D),
		       .neighbors = BIT(D),
		       .sessions = BIT(T_EVPN),
		       .budget = 2,
		       .peer_keeps = true,
		       .no_window_end = true,
		       .no_timers = true,
		       .disturb = DIST(EV_BREAK) | DIST(EV_SEND_FAILS) | DIST(EV_PATH_GOES) |
				  DIST(EV_QUESTION_NEW) | DIST(EV_ASK_FAILS) },
	[W_ANSWER_LEAK] = { .name = "a leaked route waits for its next hop",
			    .items = X(X_B) | X(X_B_A),
			    .next_hop = X(X_B),
			    .gr = ALL_GR,
			    .neighbors = BIT(B),
			    .sessions = BIT(T_A),
			    .budget = 1,
			    .cut = 1,
			    .a_imports_b = true,
			    .leak = L_RECEIVED,
			    .loaded = true,
			    .no_window_end = true,
			    .no_timers = true,
			    .disturb = DIST(EV_BREAK) | DIST(EV_PATH_GOES) | DIST(EV_ASK_FAILS) |
				       DIST(EV_DELETE) },
	[W_ANSWER_LEAK_SELECTED] = { .name = "the same, leaked when it is selected",
				     .items = X(X_B) | X(X_B_A),
				     .next_hop = X(X_B),
				     .gr = ALL_GR,
				     .neighbors = BIT(B),
				     .sessions = BIT(T_A),
				     .budget = 1,
				     .cut = 1,
				     .a_imports_b = true,
				     .leak = L_SELECTED,
				     .loaded = true,
				     .no_window_end = true,
				     .no_timers = true,
				     .disturb = DIST(EV_BREAK) | DIST(EV_PATH_GOES) |
						DIST(EV_ASK_FAILS) | DIST(EV_DELETE) },
	[W_ANSWER_MULTIHOP] = { .name = "the answers behind the second tier",
				.items = X(X_B),
				.next_hop = X(X_B),
				.gr = ALL_GR,
				.neighbors = BIT(B),
				.sessions = BIT(T_B),
				.multihop_b = true,
				.loaded = true,
				.no_window_end = true },
	[W_ANSWER_TENANT] = { .name = "a next hop, and the import of its route",
			      .items = X(X_E) | X(X_E_A),
			      .next_hop = X(X_E),
			      .gr = BIT(D) | BIT(A),
			      .neighbors = BIT(D),
			      .sessions = BIT(T_A),
			      .budget = 1,
			      .loaded = true,
			      .no_window_end = true,
			      .no_timers = true,
			      .disturb = DIST(EV_BREAK) | DIST(EV_QUESTION_NEW) },
	[W_ANSWER_UNOPENED] = { .name = "a next hop of an instance that never waited",
				.items = X(X_B),
				.next_hop = X(X_B),
				.gr = BIT(D) | BIT(A),
				.neighbors = BIT(B),
				.sessions = BIT(T_B),
				.budget = 1,
				.cut = 1,
				.loaded = true,
				.disturb = DIST(EV_BREAK) },
	[W_REPLAY] = { .name = "zebra replays two VNIs, a host and a subnet",
		       .items = X(X_E) | X(X_V1) | X(X_V2) | X(X_H) | X(X_S),
		       .gr = BIT(D),
		       .neighbors = BIT(D),
		       .sessions = BIT(T_EVPN),
		       .budget = 1,
		       .cut = 1,
		       .vnis = true,
		       .loaded = true,
		       .no_window_end = true,
		       .no_timers = true,
		       .disturb = DIST(EV_BREAK) | DIST(EV_EVPN_OFF) | DIST(EV_EVPN_ON) |
				  DIST(EV_VNI_GOES) },
	[W_REPLAY_ANSWER] = { .name = "the replay, the walk and a next hop",
			      .items = X(X_E) | X(X_V1) | X(X_V2),
			      .next_hop = X(X_E),
			      .gr = BIT(D),
			      .neighbors = BIT(D),
			      .budget = 1,
			      .cut = 1,
			      .vnis = true,
			      .loaded = true,
			      .no_window_end = true,
			      .disturb = DIST(EV_BREAK) | DIST(EV_VNI_GOES) |
					 DIST(EV_QUESTION_NEW) },
	[W_REPLAY_TENANT] = { .name = "the replay, and a tenant",
			      .items = X(X_E) | X(X_E_A) | X(X_V1),
			      .gr = BIT(D) | BIT(A),
			      .neighbors = BIT(D),
			      .budget = 1,
			      .vnis = true,
			      .loaded = true,
			      .no_window_end = true,
			      .no_timers = true,
			      .disturb = DIST(EV_BREAK) | DIST(EV_EVPN_OFF) | DIST(EV_VNI_GOES) },
	[W_NOTHING_KEPT] = { .name = "a tenant that keeps nothing",
			     .items = X(X_E) | X(X_E_A),
			     .next_hop = X(X_E),
			     .gr = BIT(D),
			     .neighbors = BIT(D),
			     .sessions = BIT(T_A),
			     .budget = 1,
			     .cut = 1,
			     .loaded = true,
			     .disturb = DIST(EV_BREAK) },
	[W_MODE_WRITTEN_OFF] = { .name = "a tenant that keeps nothing any more",
				 .items = X(X_E) | X(X_E_A),
				 .next_hop = X(X_E),
				 .gr = BIT(D) | BIT(A),
				 .neighbors = BIT(D),
				 .sessions = BIT(T_A),
				 .budget = 2,
				 .cut = 1,
				 .loaded = true,
				 .no_timers = true,
				 .disturb = DIST(EV_BREAK) | DIST(EV_MODE_A) },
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
	{ F_NO_QUESTION, "nobody asks for open work", BIT(1), W_ANSWER },
	{ F_ANSWERED_BEFORE, "the answer of a zebra before counts", BIT(1), W_ANSWER },
	{ F_NO_WALK, "the replay without the walk", BIT(1), W_REPLAY },
	{ F_NO_ECHO, "the end of the replay without the echo", BIT(2), W_REPLAY },
	{ F_WORD_ASKS_ITSELF, "the word asks of its own table only", BIT(1), W_ANSWER_LEAK },
	{ F_ANSWERS_BEFORE_TIER, "the answers asked before the second tier", BIT(11),
	  W_ANSWER_MULTIHOP },
	{ F_TIME_OF_THE_TIER, "the time begins with the end of the first tier", BIT(11),
	  W_ANSWER_MULTIHOP },
	{ F_NOTHING_KEPT_ENDS, "a tenant that keeps nothing ends before EVPN", BIT(2),
	  W_NOTHING_KEPT },
	{ F_LOOK_ONCE, "the look does not repeat itself", BIT(9) | BIT(10), W_ANSWER },
	{ F_NO_MARK_BEHIND_WORK, "no new mark behind late work", BIT(1), W_ANSWER_LEAK_SELECTED },
	{ F_TURN_ASKS_NO_LOOK, "a turn that is not due asks for no look", BIT(7) | BIT(9),
	  W_ANSWER },
	{ F_REPLAY_WITHOUT_CONN, "a replay is open without a connection", BIT(10), W_REPLAY },
	{ F_HELD_GOES_ON, "a held table goes on at each look", BIT(12), W_ANSWER },
	{ F_NOT_SENT_IS_OPEN, "a question that was not sent is open", BIT(13), W_ANSWER },
	{ F_HOLD_UNOPENED, "a table that never waited is held", BIT(13), W_ANSWER_UNOPENED },
	{ F_NOTHING_KEPT_DEFERS, "a tenant that keeps nothing defers", BIT(14), W_NOTHING_KEPT },
	{ F_NOTHING_KEPT_STAYS, "the end of EVPN leaves its imports", BIT(9) | BIT(14),
	  W_MODE_WRITTEN_OFF },
	/* no fault but a limit: a question that begins and ends behind a word */
	{ F_LATE_WORK_COUNTS, "limit: work that begins behind the end", BIT(1), W_ANSWER },
};

int main(int argc, char **argv)
{
	uint64_t all = 0;

	all_states = argc > 1 && !strcmp(argv[1], "--all");

	wait_opens_table();
	own_ended_table();
	table_hold_table();
	question_table();
	answers_over_table();
	look_again_table();
	word_due_table();
	word_step_table();

	seen_size = 1u << 23;
	seen = calloc(seen_size, sizeof(*seen));
	trail = calloc(MAX_STATES, sizeof(*trail));

	for (w = worlds; w < worlds + array_size(worlds); w++) {
		uint32_t states;

		if (w->long_only && !all_states)
			continue;
		states = visit_all(true);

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
