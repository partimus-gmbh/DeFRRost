// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Nodes at a segment and one host that says nothing by itself: every order of what can
 * happen, with the rule and the judge that zebra calls.
 *
 * The host's bond sends each answer to one of the nodes. With one gateway MAC on all of them
 * that node keeps it, whoever has asked. The host leaves and comes back without a word,
 * daemons end and start with their routes kept or not, the port of a node goes down, a
 * row is deleted, the kernel asks for traffic of its own, the Ethernet Segment route of a node
 * goes and comes, the hold times end or are set to other ones, and all of it while routes, questions and answers are
 * on their way.
 *
 * Traffic for the host makes the kernel ask by itself. It waits for 5 seconds first, in which
 * it tells nobody, and then tells that it asks. What zebra's question does to a row that
 * waits like that is found out from the operation itself (zneigh_next()).
 *
 * The promises:
 *
 * - A host that is there, and that all nodes have announced, stays announced by one of them.
 * - A word is held for the long time only while a node is lost. So with all of them there
 *   a host that is gone is withdrawn behind the short time and one more question.
 * - A missing answer ends no word in front of the end of its hold time as it is set now.
 *
 * No world is left out of it. What is not promised is an event that this walk does not have:
 *
 * - A second blow in front of the end of the first: a node, its daemons or its port are
 *   lost, or its row is deleted, while no other node works, has its port up and announces the
 *   host. Nor if that one says it by a word alone for which the short time is over, or has
 *   not heard yet that the node was back from the blow before. covers() says so.
 * - The bond turns to a node whose routes are kept over its restart: turns_to_kept. That is
 *   walked by itself, to show what comes of it.
 * - A short time in which a question, a route or the hosts of a node that says its segment
 *   are not through: soon_done().
 * - Half a long time in which a restart is not over: EV_TIME. With the default that is 9
 *   minutes.
 *
 * Two nodes are walked from the start on. The blows to the daemons and those to the ports have
 * a walk each, and traffic comes while a word is held. All of it together is walked at random:
 * once with the promise, once with second blows and any time, for what holds in any world:
 * the nodes come to rest, and a host that is gone is withdrawn.
 *
 * Three nodes have too many worlds for that. They are walked from a host on that stays and that
 * all of them announce, with one blow, and at random like two.
 *
 * A walk by itself has a clock: a host that is gone, somebody who sends to it by any node at
 * any moment, and zebra reads the rows at any moment. It gives the longest time until nobody
 * announces the host. There is none, and that is not promised, if the kernel asks with each
 * packet at once, or if each question of zebra waits for its turn for longer than the kernel
 * does with its own.
 *
 * Also not here: another MAC, segment, instance or SVI for the address, an operation that
 * fails, the queue and its delay, and messages that wait (test_evpn_neigh_ask_turn), the
 * numbers of the routes, the row of the MAC in the bridge.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <sys/wait.h>
#include <unistd.h>

#include "lib/memory.h"
#include "lib/printfrr.h"

#include "zebra/zebra_evpn_addr_owner.h"
#include "zebra/zebra_evpn_neigh_ask.h"
#include "zebra/zebra_evpn_neigh_row.h"

DEFINE_MGROUP(ZEBRA, "zebra");

#define MAX2(a, b) ((a) > (b) ? (a) : (b))

/* What is wrong on purpose, to see that the walk finds it */
enum fault {
	FAULT_NONE = 0,
	/* nobody asks a host that has grown silent */
	FAULT_NO_QUESTION,
	/* a missing answer ends the word at once */
	FAULT_NO_HOLD,
	/* the end of the hold time ends the word, without a question */
	FAULT_NO_LAST,
	/* a row that has failed is taken for a deleted one */
	FAULT_FAILED_IS_DELETED,
	/* a port that is down hears the host */
	FAULT_PORT_HEARS,
	/* a node asks while a peer says that it hears the host */
	FAULT_TWO_ASK,
	/* the end of a peer's word is no reason to ask again */
	FAULT_PEER_LESS,
	/* the short time counts beside a node that is lost */
	FAULT_SHORT_ALONE,
	/* the long time counts beside a node that is there */
	FAULT_LONG_BESIDE,
	/* a node that goes while a word is held changes nothing of its time */
	FAULT_GOES_UNSEEN,
	/* nor does one that comes */
	FAULT_COMES_UNSEEN,
	/* a node that comes gets no time to hear the host */
	FAULT_COMES_AT_ONCE,
	/* a longer time does not call back the question that decides */
	FAULT_LONGER_UNSEEN,
	/* a shorter time does not count for a word that is held already */
	FAULT_SHORTER_UNSEEN,
	/* nobody asks a host whose row was there when zebra started */
	FAULT_FOUND_UNASKED,
	/* nor one whose row has the mark of an earlier zebra: it goes at the end of the start */
	FAULT_MARKED_UNASKED,
	/* no answer leaves the host as it was found, and the row is asked for anew */
	FAULT_FOUND_FOR_EVER,
	/* a question leaves a row whose host the kernel is going to ask */
	FAULT_LEFT_TO_THE_KERNEL,
};

static enum fault fault;
static int failed;
/* a missing answer has ended a word in front of the end of its hold time */
static bool early;

static void check(const char *mac, const char *name, bool ok)
{
	printf("%s: %s: %s\n", mac, name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

enum word { WORD_NONE = 0, WORD_PROXY, WORD_ACTIVE };

enum row {
	ROW_NONE = 0,
	ROW_STALE,
	ROW_ASKED,
	ROW_REACHABLE,
	/* somebody sends to the host, and the kernel is going to ask it. It tells nobody of that */
	ROW_WAITS,
};

enum phase {
	PHASE_UP = 0,
	/* bgpd is not there */
	PHASE_AWAY,
	/* it reads and tells its routes, what it said before stands where it is kept */
	PHASE_REPLAY,
};

/* What a node knows of another one by its Ethernet Segment route */
enum other {
	OTHER_THERE = 0,
	/* it went, or was never there since this node has begun */
	OTHER_GONE,
	/* for half of the long time at least, and for all of it */
	OTHER_GONE_HALF,
	OTHER_GONE_LONG,
};

#define NODES_MAX 3

struct node {
	/* zebra's: gone when it ends */
	enum zaddr_host host;
	bool since; /* the word is of the time since the port came up last */
	bool asked; /* the judge has had its question for that */
	bool held;
	bool short_over; /* the short time since it is held, and since a node came last */
	bool turned_not; /* by a fault alone: its time is the long one whoever is there */
	enum other others[NODES_MAX - 1]; /* the node behind this one first */
	struct zask ask;
	enum word peer;

	/* the kernel's */
	enum row row;
	bool leftover; /* a row with the mark of an earlier zebra, no entry knows it */

	/* zebra has read the row while it waits */
	bool read_waits;

	/*
	 * in the walk with a clock alone: seconds, of ROW_WAITS and ROW_ASKED, of the hold, and
	 * until the question has its turn
	 */
	uint8_t row_left, hold_left, ask_left;

	bool port_up;
	bool zebra;
	enum phase phase;
	enum word kept; /* the route of before the restart that the others keep */
	bool kept_segment; /* and that of the segment */
	bool long_away;
};

struct world {
	struct node node[NODES_MAX];
	bool there;
	uint8_t way;
	uint8_t blows; /* so far, where a walk has a most of them */
	/* the host is there and all have announced it. It ends when the host leaves */
	bool known;
};

static int nodes = 2;
static bool one_mac;
/* with the blows and the times that nobody promises anything for */
static bool any_order;
/* the blows of a walk, and the most of them one after the other. 0: any number */
static bool with_daemons, with_ports;
/* the operator sets other hold times, each node by itself */
static bool with_settings = true;
static uint32_t most_blows;
/* a walk begins with a host that all nodes announce. It stays, and no traffic is for it */
static bool from_rest;
/*
 * The bond turns to a node whose routes are kept over its restart, or has done so since the
 * host has answered last. Nothing is promised for that: a kept route of the segment counts as
 * that of a node that is there, so the other node gives the host up behind the short time
 */
static bool turns_to_kept;
/* the walk with a clock */
static bool with_clock;

/* The kernel's: in front of its question, which can be set, and the question */
static uint8_t waits_seconds = 5;
#define ASKED_SECONDS 3
/* unanswered-hold */
#define SHORT_SECONDS 10
/* how long a question waits for its turn, as many hosts are asked */
static uint8_t turn_seconds;

/* ---- the operation that has a question ---- */

/* The kernel asks when the operation with a question has met a row in this state */
static bool is_asked_in(uint16_t state)
{
	const struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 0, 1 } };
	struct zneigh_operation op = {
		.wish = { .want = ZNEIGH_WANT_SYNC, .mac = mac, .question = 1 },
	};
	struct zneigh_answer answer = {};
	enum zfdb_dev_msg msg = zneigh_next(&op, NULL);

	for (int i = 0; i < 8 && msg != ZFDB_DEV_MSG_END; i++) {
		answer = (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_TAKEN };
		if (msg == ZFDB_DEV_MSG_CREATE)
			answer = (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR,
							 .err = EEXIST };
		if (msg == ZFDB_DEV_MSG_LOOK)
			answer = (struct zneigh_answer){
				.kind = ZFDB_DEV_ANSWER_ROW,
				.row = zneigh_row(RTPROT_ZEBRA, 0, NTF_E_MH_PEER_SYNC, state, &mac),
			};
		msg = zneigh_next(&op, &answer);
	}
	assert(msg == ZFDB_DEV_MSG_END);
	return op.result.questioned;
}

static bool is_asked(enum row row)
{
	static int stale = -1, waits = -1;

	if (stale < 0) {
		stale = is_asked_in(NUD_STALE);
		waits = is_asked_in(NUD_DELAY);
	}
	if (row == ROW_WAITS)
		return waits && fault != FAULT_LEFT_TO_THE_KERNEL;
	return row == ROW_STALE && stale;
}

/* ---- one node ---- */

static bool hold_is_over(const struct node *n);

static struct zaddr_verdict judge(const struct node *n)
{
	const struct zaddr_place at = {
		.at_node = true,
		.port_up = n->port_up || fault == FAULT_PORT_HEARS,
		.heard = true,
		.segment = 1,
		.segment_ready = true,
	};
	const struct zaddr_facts facts = {
		.host = n->host,
		.host_since = n->since || fault == FAULT_PORT_HEARS,
		.host_near = true,
		.host_asked = n->asked,
		.host_at = at,
		.route = n->peer == WORD_NONE ? ZADDR_ROUTE_NONE : ZADDR_ROUTE_PEER,
		.proxy = n->peer == WORD_PROXY,
		.route_segment = 1,
		.route_wins = true,
		.route_hosts_mac = true,
		.route_helds_mac = true,
		.route_at = at,
		.held = n->held,
		.held_hosts_mac = true,
		.held_segment = 1,
		.held_at = at,
	};

	return zaddr_judge(&facts);
}

/* zebra's judge is asked once for each set of the facts */
static struct {
	bool there;
	struct zaddr_verdict verdict;
} judged[1 << 9];

static struct zaddr_verdict verdict_of(const struct node *n)
{
	const uint32_t i = n->host | n->since << 3 | n->asked << 4 | n->held << 5 |
			   n->port_up << 6 | n->peer << 7;

	if (!judged[i].there) {
		judged[i].verdict = judge(n);
		judged[i].there = true;
	}
	return judged[i].verdict;
}

static enum word own_word(const struct node *n)
{
	const struct zaddr_verdict verdict = verdict_of(n);

	if (!verdict.said)
		return WORD_NONE;
	return verdict.said_proxy ? WORD_PROXY : WORD_ACTIVE;
}

static enum word says(const struct node *n)
{
	return n->phase == PHASE_UP ? own_word(n) : n->kept;
}

static bool row_marked(const struct node *n)
{
	return n->leftover || (n->zebra && (n->held || n->peer != WORD_NONE));
}

/* What zebra makes of a row that it reads while the kernel waits */
static bool is_silent_in_delay(void)
{
	static int silent = -1;

	if (silent < 0) {
		const struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 0, 1 } };
		const struct zneigh_row row = zneigh_row(RTPROT_ZEBRA, 0, NTF_E_MH_PEER_SYNC,
							 NUD_DELAY, &mac);

		silent = zneigh_row_silent(&row, &mac);
	}
	return silent;
}

/*
 * Nobody tells zebra that the row waits. It was stale before, as the last message says, or
 * reachable, unless zebra has read it since
 */
static bool row_is_silent(const struct node *n)
{
	if (n->row == ROW_WAITS && n->read_waits)
		return is_silent_in_delay();
	return n->row == ROW_STALE || (n->row == ROW_WAITS && n->host != ZADDR_HOST_ANSWERED);
}

static struct zask_facts facts_of(const struct node *n)
{
	return (struct zask_facts){
		.shared = true,
		.in_reach = n->port_up || fault == FAULT_PORT_HEARS,
		.silent = row_is_silent(n) && n->host != ZADDR_HOST_CLAIMED &&
			  fault != FAULT_NO_QUESTION &&
			  !(n->host == ZADDR_HOST_FOUND && fault == FAULT_FOUND_UNASKED),
		.peer_active = n->peer == WORD_ACTIVE && fault != FAULT_TWO_ASK,
		.active = verdict_of(n).active,
		.held = n->held,
		.hold_over = n->held && hold_is_over(n),
	};
}

static void hold(struct node *n, bool held)
{
	n->held = held;
	n->short_over = false;
	n->turned_not = false;
	n->hold_left = with_clock && held ? SHORT_SECONDS : 0;
}

/* there: the kernel has a row of the host still */
static void tell_row(struct node *n, enum zask_event event, bool there)
{
	const struct zask_facts facts = facts_of(n);
	struct zask_do todo;

	if (event == ZASK_EV_PEER_LESS && fault == FAULT_PEER_LESS)
		event = ZASK_EV_FACTS;
	todo = zask_step(&n->ask, &facts, event, n->ask.number);
	/* here an operation has ended before anything else happens */
	n->ask.number = 0;
	if (todo.queue)
		n->ask_left = with_clock ? turn_seconds : 0;
	if (n->ask.state != ZASK_DUE)
		n->ask_left = 0;
	if (fault == FAULT_NO_HOLD)
		todo.hold = false;
	if (n->ask.over && fault == FAULT_NO_LAST) {
		n->ask = (struct zask){ .unanswered = n->ask.unanswered };
		todo.hold_ends = true;
	}
	n->host = zask_host(n->host, event, there, &todo);
	if (todo.hold)
		hold(n, true);
	early |= todo.hold_ends && event == ZASK_EV_NO_ANSWER && !facts.hold_over;
	if (todo.hold_ends)
		hold(n, false);
}

static void tell(struct node *n, enum zask_event event)
{
	tell_row(n, event, true);
}

/* What zebra does at once when a word on the address is another one */
static void look(struct node *n)
{
	struct zaddr_verdict verdict;

	if (!n->zebra)
		return;
	for (int i = 0; i < 3; i++) {
		if (n->row == ROW_STALE && !n->leftover && n->host == ZADDR_HOST_ANSWERED)
			n->host = ZADDR_HOST_SILENT;
		verdict = verdict_of(n);
		if (n->host == ZADDR_HOST_SILENT && !verdict.active)
			n->host = ZADDR_HOST_OLD;
		if (!verdict.held)
			hold(n, false);
		if (verdict.who == ZADDR_NOBODY) {
			n->ask = (struct zask){};
			n->since = n->asked = false;
			/* a marked row goes with its entry */
			if (!n->leftover)
				n->row = ROW_NONE;
			return;
		}
		n->leftover = false;
		if (n->row == ROW_NONE && (verdict.peer_active || verdict.peer_proxy))
			n->row = ROW_STALE;
		if (verdict.ask) {
			n->asked = true;
			n->row = ROW_ASKED;
		}
		tell(n, ZASK_EV_FACTS);
	}
}

static void event_at(struct node *n, enum zask_event event)
{
	if (!n->zebra)
		return;
	tell(n, event);
	look(n);
}

static void peer_says(struct node *n, enum word word)
{
	const bool counted = n->peer == WORD_ACTIVE && word != WORD_ACTIVE;
	const bool less = word < n->peer;

	/* the word of an active peer is held behind its end */
	if (counted && !n->held) {
		hold(n, true);
		n->ask.own = false;
	}
	n->peer = word;
	if (less)
		tell(n, ZASK_EV_PEER_LESS);
	look(n);
}

/* The times of a hold are only long and short here, and now is 0 */
#define SHORT_MSEC 10
#define LONG_MSEC  1000

static bool hold_is_over(const struct node *n)
{
	static const int64_t since[] = {
		[OTHER_GONE] = 0,
		[OTHER_GONE_HALF] = -LONG_MSEC / 2,
		[OTHER_GONE_LONG] = -LONG_MSEC,
	};
	const int64_t held = n->short_over ? -SHORT_MSEC : 0;
	struct zask_other others[NODES_MAX - 1];

	if (n->turned_not)
		return false;
	for (int k = 0; k < nodes - 1; k++) {
		others[k].there = n->others[k] == OTHER_THERE;
		others[k].since_msec = others[k].there ? held : since[n->others[k]];
		if (fault == FAULT_SHORT_ALONE && !others[k].there)
			others[k] = (struct zask_other){ .there = true, .since_msec = held };
		if (fault == FAULT_LONG_BESIDE && others[k].there)
			others[k].there = false;
	}
	return zask_hold_until(held, others, nodes - 1, SHORT_MSEC, LONG_MSEC) <= 0;
}

/* The k-th of the others goes, or comes */
static void other_is(struct node *n, int k, bool there)
{
	const bool was_held = n->held;

	n->others[k] = there ? OTHER_THERE : OTHER_GONE;
	if (was_held && !there && fault == FAULT_GOES_UNSEEN)
		n->others[k] = OTHER_GONE_LONG;
	if (was_held && there && fault == FAULT_COMES_UNSEEN)
		n->turned_not = true;
	else if (there && fault != FAULT_COMES_AT_ONCE)
		n->short_over = false;
	tell(n, !there && fault == FAULT_GOES_UNSEEN ? ZASK_EV_FACTS : ZASK_EV_TIMES);
	look(n);
}

/* The short time is a longer one at n, and the long time is. False: nothing changes by that */
static bool longer_short(struct node *n)
{
	if (!n->held || !n->short_over)
		return false;
	n->short_over = false;
	return true;
}

static bool longer_long(struct node *n)
{
	bool changes = false;

	for (int k = 0; k < nodes - 1; k++) {
		if (n->others[k] != OTHER_GONE_HALF && n->others[k] != OTHER_GONE_LONG)
			continue;
		n->others[k] = OTHER_GONE;
		changes = true;
	}
	return changes;
}

/* Half the long time has passed at n */
static bool half_passes(struct node *n)
{
	bool changes = false;

	for (int k = 0; n->zebra && k < nodes - 1; k++) {
		if (n->others[k] == OTHER_THERE || n->others[k] == OTHER_GONE_LONG)
			continue;
		n->others[k]++;
		changes = true;
	}
	return changes;
}

static void nobody_there(struct node *n)
{
	for (int k = 0; k < nodes - 1; k++)
		n->others[k] = OTHER_GONE;
}

static void others_go(struct node *n)
{
	for (int k = 0; k < nodes - 1; k++)
		if (n->others[k] == OTHER_THERE)
			other_is(n, k, false);
}

/* ---- the world ---- */

enum happening {
	/* what happens by itself */
	EV_EXPIRE = 0,
	EV_ASK,
	EV_RESULT,
	EV_ROUTE,
	EV_SEGMENT,
	EV_SEGMENT_2,
	EV_REPLAYED,
	EV_KEPT_OVER,
	EV_HOLD_OVER,
	EV_LEFTOVER_GOES,
	EV_KERNEL_ASKS,
	EV_SHORT_TIME,
	EV_TIME,
	/* what happens to the nodes and to the host */
	EV_ALL_END,
	EV_ALL_END_KEPT,
	EV_BGPD_ENDS,
	EV_BGPD_ENDS_KEPT,
	EV_START,
	EV_PORT_DOWN,
	EV_PORT_UP,
	EV_TALKS,
	EV_TRAFFIC,
	EV_DELETED,
	EV_LONGER_SHORT,
	EV_LONGER_LONG,
	EV_SHORTER_SHORT,
	EV_SHORTER_LONG,
	EV_LEAVES,
	EV_COMES,
	EV_OTHER_WAY,
	EV_READ,
	/* in the walk with a clock alone */
	EV_SECOND,
	EV_MAX,
};

#define BY_ITSELF (EV_TIME + 1)

static const char *const names[] = {
	[EV_EXPIRE] = "row stale",
	[EV_ASK] = "asked",
	[EV_RESULT] = "result",
	[EV_ROUTE] = "route read",
	[EV_SEGMENT] = "segment's route read",
	[EV_SEGMENT_2] = "segment's route of the other read",
	[EV_REPLAYED] = "replay over",
	[EV_KEPT_OVER] = "kept route over",
	[EV_HOLD_OVER] = "hold over",
	[EV_LEFTOVER_GOES] = "leftover goes",
	[EV_KERNEL_ASKS] = "the kernel asks",
	[EV_SHORT_TIME] = "the short time",
	[EV_TIME] = "half the long time",
	[EV_ALL_END] = "zebra and bgpd end",
	[EV_ALL_END_KEPT] = "both end, routes kept",
	[EV_BGPD_ENDS] = "bgpd ends",
	[EV_BGPD_ENDS_KEPT] = "bgpd ends, routes kept",
	[EV_START] = "start",
	[EV_PORT_DOWN] = "port down",
	[EV_PORT_UP] = "port up",
	[EV_TALKS] = "host talks",
	[EV_TRAFFIC] = "traffic",
	[EV_DELETED] = "row deleted",
	[EV_LONGER_SHORT] = "a longer short time is set",
	[EV_LONGER_LONG] = "a longer long time is set",
	[EV_SHORTER_SHORT] = "a shorter short time is set",
	[EV_SHORTER_LONG] = "a shorter long time is set",
	[EV_LEAVES] = "host leaves",
	[EV_COMES] = "host comes",
	[EV_OTHER_WAY] = "other way",
	[EV_READ] = "rows read",
	[EV_SECOND] = "a second",
};

static bool works(const struct node *n)
{
	return n->zebra && n->phase == PHASE_UP;
}

/* The k-th of the others of node i */
static int other_of(int i, int k)
{
	return (i + 1 + k) % nodes;
}

/* What the others say of the host together, as bgpd gives it to zebra */
static enum word others_say(const struct world *w, int i)
{
	enum word most = WORD_NONE;

	for (int k = 0; k < nodes - 1; k++)
		most = MAX2(most, says(&w->node[other_of(i, k)]));
	return most;
}

/* By its Ethernet Segment route the node is there */
static bool says_segment(const struct node *n)
{
	return n->kept_segment || (n->phase != PHASE_AWAY && n->zebra && n->port_up);
}

/* A route of another node that node i has not read yet */
static bool unread(const struct world *w, int i)
{
	const struct node *n = &w->node[i];

	if (!n->zebra || n->phase == PHASE_AWAY)
		return false;
	if (n->peer != others_say(w, i))
		return true;
	for (int k = 0; k < nodes - 1; k++)
		if ((n->others[k] == OTHER_THERE) != says_segment(&w->node[other_of(i, k)]))
			return true;
	return false;
}

/* The node that hears an answer to a question of node n, or -1 */
static int hears(const struct world *w, int n)
{
	if (!w->there || !w->node[n].port_up)
		return -1;
	if (!one_mac)
		return n;
	for (int k = 0; k < nodes; k++)
		if (w->node[(w->way + k) % nodes].port_up)
			return (w->way + k) % nodes;
	return -1;
}

static bool hears_now(const struct node *n)
{
	return works(n) && n->port_up && n->row == ROW_REACHABLE && says(n) == WORD_ACTIVE;
}

/*
 * The host stays announced by node i if something happens to node lost: what i says by a word
 * that is held it says for the long time from then on. Not if the time of that is over, or if
 * i does not know yet that the node was back from an earlier blow
 */
static bool covers(const struct world *w, int i, int lost)
{
	const struct node *n = &w->node[i];
	const enum other other = n->others[(lost - i - 1 + nodes) % nodes];

	if (!works(n) || !n->port_up || (other != OTHER_THERE && other != OTHER_GONE))
		return false;
	return says(n) == WORD_ACTIVE ||
	       (says(n) == WORD_PROXY && (n->peer == WORD_ACTIVE || !n->short_over));
}

static bool covered(const struct world *w, int lost)
{
	for (int k = 0; k < nodes - 1; k++)
		if (covers(w, other_of(lost, k), lost))
			return true;
	return false;
}

static void result(struct world *w, int i)
{
	const int at = hears(w, i);
	struct node *n = &w->node[i];
	const bool marked = row_marked(n);

	/* a kernel without a row for the address does not make one of an answer */
	if (at >= 0 && w->node[at].row != ROW_NONE) {
		struct node *hearer = &w->node[at];

		hearer->row = ROW_REACHABLE;
		if (hearer->zebra) {
			hearer->host = ZADDR_HOST_ANSWERED;
			hearer->since = true;
			hearer->asked = false;
			hearer->leftover = false;
			event_at(hearer, ZASK_EV_ANSWERED);
		}
	}
	if (at == i)
		return;
	n->row = marked ? ROW_STALE : ROW_NONE;
	if (!n->zebra || n->leftover)
		return;
	/* the kernel's own row has failed: there is no host in it any more */
	if (fault == FAULT_FOUND_FOR_EVER && n->host == ZADDR_HOST_FOUND) {
		n->row = ROW_STALE;
		n->ask = (struct zask){};
		look(n);
		return;
	}
	tell_row(n, marked || fault != FAULT_FAILED_IS_DELETED ? ZASK_EV_NO_ANSWER : ZASK_EV_ENDED,
		 marked);
	look(n);
}

/*
 * Nothing is on its way that ends by itself within the short time. A node that says its
 * segment says its hosts in that time too
 */
static bool soon_done(const struct world *w)
{
	for (int i = 0; i < nodes; i++) {
		const struct node *n = &w->node[i];

		if (n->row == ROW_ASKED || n->row == ROW_WAITS || unread(w, i) ||
		    (n->zebra && n->ask.state == ZASK_DUE) ||
		    (n->phase == PHASE_REPLAY && !n->kept_segment && says_segment(n)))
			return false;
	}
	return true;
}

/*
 * Nor within seconds or, a restart, minutes. So at most one half of the long time begins
 * while a node is away
 */
static bool all_is_done(const struct world *w)
{
	if (!soon_done(w))
		return false;
	for (int i = 0; i < nodes; i++) {
		const struct node *n = &w->node[i];

		if (n->long_away || n->phase == PHASE_REPLAY || n->leftover)
			return false;
		if (n->held && (!n->short_over || (!n->ask.over && hold_is_over(n))))
			return false;
	}
	return true;
}

/* A word is held for the long time, and there is nobody who is lost */
static bool held_for_nobody(const struct world *w)
{
	if (!all_is_done(w))
		return false;
	for (int i = 0; i < nodes; i++) {
		bool lost = false;

		for (int k = 0; k < nodes - 1; k++)
			lost |= w->node[i].others[k] != OTHER_THERE;
		if (w->node[i].held && !w->node[i].ask.over && !lost)
			return true;
	}
	return false;
}

static void bgpd_ends(struct node *n, bool kept)
{
	n->kept_segment = kept && says_segment(n);
	n->kept = kept ? says(n) : WORD_NONE;
	n->phase = PHASE_AWAY;
}

/* Can a node restart now with its routes kept: nobody waits, and its bond has not turned */
static bool may_be_kept(const struct world *w)
{
	if (!one_mac || turns_to_kept || any_order)
		return true;
	for (int i = 0; i < nodes; i++)
		if (w->node[i].held)
			return false;
	return soon_done(w) && (!w->there || says(&w->node[w->way]) == WORD_ACTIVE);
}

static bool one_is_kept(const struct world *w)
{
	for (int i = 0; i < nodes; i++)
		if (w->node[i].kept_segment)
			return true;
	return false;
}

static bool is_of_the_host(enum happening ev)
{
	return ev == EV_TALKS || ev == EV_TRAFFIC || ev == EV_LEAVES || ev == EV_COMES;
}

static bool is_blow(enum happening ev)
{
	return (ev >= EV_ALL_END && ev <= EV_BGPD_ENDS_KEPT) || ev == EV_PORT_DOWN ||
	       ev == EV_DELETED;
}

static bool step(struct world *w, enum happening ev, int i)
{
	struct node *n = &w->node[i];
	const bool blow = any_order || (covered(w, i) && (!most_blows || w->blows < most_blows));
	bool moves = false, known = true, hears_one = false;
	int k;

	switch (ev) {
	case EV_EXPIRE:
		if (n->row != ROW_REACHABLE)
			return false;
		n->row = ROW_STALE;
		look(n);
		break;
	case EV_ASK:
		if (!n->zebra || n->ask.state != ZASK_DUE)
			return false;
		tell(n, ZASK_EV_TURN);
		if (n->ask.state != ZASK_TURN)
			break;
		if (!is_asked(n->row)) {
			tell(n, ZASK_EV_LEFT);
			break;
		}
		n->row = ROW_ASKED;
		tell(n, ZASK_EV_SENT);
		break;
	case EV_RESULT:
		if (n->row != ROW_ASKED)
			return false;
		result(w, i);
		break;
	case EV_ROUTE:
		if (!n->zebra || n->phase == PHASE_AWAY || n->peer == others_say(w, i))
			return false;
		peer_says(n, others_say(w, i));
		break;
	case EV_SEGMENT:
	case EV_SEGMENT_2:
		k = ev - EV_SEGMENT;
		if (k >= nodes - 1 || !n->zebra || n->phase == PHASE_AWAY ||
		    (n->others[k] == OTHER_THERE) == says_segment(&w->node[other_of(i, k)]))
			return false;
		other_is(n, k, n->others[k] != OTHER_THERE);
		break;
	case EV_REPLAYED:
		if (n->phase != PHASE_REPLAY)
			return false;
		n->phase = PHASE_UP;
		n->kept = WORD_NONE;
		n->kept_segment = false;
		break;
	case EV_KEPT_OVER:
		if (n->phase == PHASE_UP || (n->kept == WORD_NONE && !n->kept_segment))
			return false;
		n->kept = WORD_NONE;
		n->kept_segment = false;
		break;
	case EV_HOLD_OVER:
		if (!n->zebra || !n->held || n->ask.over || (!hold_is_over(n) && !any_order))
			return false;
		event_at(n, ZASK_EV_HOLD_OVER);
		break;
	case EV_LEFTOVER_GOES:
		if (!n->zebra || !n->leftover)
			return false;
		n->leftover = false;
		n->row = ROW_NONE;
		break;
	case EV_KERNEL_ASKS:
		if (n->row != ROW_WAITS)
			return false;
		n->row = ROW_ASKED;
		look(n);
		break;
	case EV_SHORT_TIME:
		if (i || any_order || !soon_done(w))
			return false;
		for (k = 0; k < nodes; k++) {
			moves |= w->node[k].held && !w->node[k].short_over;
			w->node[k].short_over = w->node[k].held;
		}
		if (!moves)
			return false;
		break;
	case EV_TIME:
		if (i || any_order || !all_is_done(w))
			return false;
		for (int j = 0; j < nodes; j++) {
			struct node *each = &w->node[j];

			moves |= half_passes(each);
			each->long_away = each->phase == PHASE_AWAY;
		}
		if (!moves)
			return false;
		break;
	case EV_ALL_END:
	case EV_ALL_END_KEPT:
		if (!with_daemons || !works(n) || !blow)
			return false;
		if (ev == EV_ALL_END_KEPT && !may_be_kept(w))
			return false;
		bgpd_ends(n, ev == EV_ALL_END_KEPT);
		*n = (struct node){
			.row = n->row,
			.leftover = row_marked(n) && n->row != ROW_NONE,
			.port_up = n->port_up,
			.phase = n->phase,
			.kept = n->kept,
			.kept_segment = n->kept_segment,
		};
		break;
	case EV_BGPD_ENDS:
	case EV_BGPD_ENDS_KEPT:
		if (!with_daemons || !works(n) || !blow)
			return false;
		if (ev == EV_BGPD_ENDS_KEPT && !may_be_kept(w))
			return false;
		bgpd_ends(n, ev == EV_BGPD_ENDS_KEPT);
		if (ev == EV_BGPD_ENDS) {
			others_go(n);
			peer_says(n, WORD_NONE);
		}
		break;
	case EV_START:
		if (n->phase != PHASE_AWAY)
			return false;
		n->phase = PHASE_REPLAY;
		n->long_away = false;
		if (n->zebra)
			break;
		n->zebra = true;
		nobody_there(n);
		if (n->row == ROW_REACHABLE) {
			n->host = ZADDR_HOST_ANSWERED;
			n->since = true;
			n->leftover = false;
			event_at(n, ZASK_EV_ANSWERED);
		} else if (n->row != ROW_NONE && !(n->leftover && fault == FAULT_MARKED_UNASKED)) {
			n->host = ZADDR_HOST_FOUND;
			n->read_waits = n->row == ROW_WAITS;
			n->since = true;
			n->leftover = false;
			look(n);
		}
		break;
	case EV_PORT_DOWN:
	case EV_PORT_UP:
		if (!with_ports || n->port_up == (ev == EV_PORT_UP) ||
		    (ev == EV_PORT_DOWN && !blow))
			return false;
		n->port_up = !n->port_up;
		n->since = n->asked = false;
		look(n);
		break;
	case EV_TALKS:
		if (!w->there || !n->port_up || n->row != ROW_NONE)
			return false;
		n->row = ROW_STALE;
		if (!n->zebra)
			break;
		n->host = ZADDR_HOST_CLAIMED;
		n->since = n->asked = false;
		look(n);
		break;
	case EV_TRAFFIC:
		/* an earlier question matters while a word is held */
		if (n->row != ROW_STALE || !n->port_up || !(n->held || any_order || with_clock))
			return false;
		n->row = ROW_WAITS;
		break;
	case EV_DELETED:
		if (n->row == ROW_NONE || !blow)
			return false;
		n->row = ROW_NONE;
		if (!n->zebra || n->leftover) {
			n->leftover = false;
			break;
		}
		tell_row(n, ZASK_EV_ENDED, false);
		look(n);
		break;
	case EV_LONGER_SHORT:
	case EV_LONGER_LONG:
		if (!with_settings || !n->zebra ||
		    !(ev == EV_LONGER_SHORT ? longer_short(n) : longer_long(n)))
			return false;
		event_at(n, fault == FAULT_LONGER_UNSEEN ? ZASK_EV_FACTS : ZASK_EV_TIMES);
		break;
	case EV_SHORTER_SHORT:
		/* to less than a question and a route need is not promised either */
		if (!with_settings || any_order || !n->zebra || !n->held || n->short_over ||
		    !soon_done(w))
			return false;
		n->short_over = true;
		if (fault == FAULT_SHORTER_UNSEEN)
			n->turned_not = true;
		event_at(n, ZASK_EV_TIMES);
		break;
	case EV_SHORTER_LONG:
		/* nor to less than a restart needs */
		if (!with_settings || any_order || !all_is_done(w) || !half_passes(n))
			return false;
		for (k = 0; k < nodes; k++)
			w->node[k].long_away = w->node[k].phase == PHASE_AWAY;
		event_at(n, ZASK_EV_TIMES);
		break;
	case EV_LEAVES:
	case EV_COMES:
		if (i || w->there == (ev == EV_COMES))
			return false;
		w->there = !w->there;
		break;
	case EV_OTHER_WAY:
		if (i || !one_mac || (one_is_kept(w) && !turns_to_kept && !any_order))
			return false;
		w->way = (w->way + 1) % nodes;
		break;
	case EV_READ:
		/*
		 * A read of any other row says what the last message has said. Without the clock a row
		 * that waits is read at a start alone: more of it makes the walks half as long again
		 */
		if (!with_clock || !n->zebra || n->leftover || n->row != ROW_WAITS || n->read_waits)
			return false;
		n->read_waits = true;
		look(n);
		break;
	case EV_SECOND:
	case EV_MAX:
		return false;
	}
	for (k = 0; k < nodes; k++)
		w->node[k].read_waits &= w->node[k].row == ROW_WAITS;
	if (most_blows && is_blow(ev))
		w->blows++;
	for (k = 0; k < nodes; k++) {
		known &= says(&w->node[k]) != WORD_NONE && works(&w->node[k]);
		hears_one |= hears_now(&w->node[k]);
	}
	w->known = w->there && (w->known || (known && hears_one));
	return true;
}

/* A peer says less of a silent host than before, and this node does not ask it */
static bool lets_it_go(const struct node *n, enum word before)
{
	return n->zebra && n->peer < before && n->peer != WORD_ACTIVE && n->port_up &&
	       row_is_silent(n) && !n->leftover && n->ask.state != ZASK_DUE;
}

/* A node says that the host answers there, and no answer can come to it */
static bool hears_by_a_dead_port(const struct world *w)
{
	for (int i = 0; i < nodes; i++)
		if (works(&w->node[i]) && !w->node[i].port_up && says(&w->node[i]) == WORD_ACTIVE)
			return true;
	return false;
}

static bool announced(const struct world *w)
{
	for (int i = 0; i < nodes; i++)
		if (says(&w->node[i]) != WORD_NONE)
			return true;
	return false;
}

/* ---- every way ---- */

/* The seconds are of two nodes alone */
#define NODE_BITS (with_clock ? 46 : 35)

static uint64_t put(uint64_t key, uint32_t field, int bits)
{
	assert(field < 1U << bits);
	return key << bits | field;
}

static uint64_t pack_node(const struct node *n)
{
	uint64_t key = 0;

	key = put(key, n->host, 3);
	key = put(key, n->since, 1);
	key = put(key, n->asked, 1);
	key = put(key, n->held, 1);
	key = put(key, n->short_over, 1);
	key = put(key, n->turned_not, 1);
	for (int k = 0; k < NODES_MAX - 1; k++)
		key = put(key, n->others[k], 2);
	key = put(key, n->ask.state, 3);
	key = put(key, n->ask.over, 1);
	key = put(key, n->ask.decides, 1);
	key = put(key, n->ask.unanswered, 1);
	key = put(key, n->ask.own, 1);
	key = put(key, n->peer, 2);
	key = put(key, n->row, 3);
	key = put(key, n->read_waits, 1);
	if (with_clock) {
		key = put(key, n->row_left, 3);
		key = put(key, n->hold_left, 4);
		key = put(key, n->ask_left, 4);
	}
	key = put(key, n->leftover, 1);
	key = put(key, n->port_up, 1);
	key = put(key, n->zebra, 1);
	key = put(key, n->phase, 2);
	key = put(key, n->kept, 2);
	key = put(key, n->kept_segment, 1);
	return put(key, n->long_away, 1);
}

/*
 * The way, the nodes, the blows, and of the host whether it is known and there.
 *
 * The nodes are alike: of a world and those with the nodes counted from another one, one is kept
 */
static unsigned __int128 pack(const struct world *w)
{
	uint64_t keys[NODES_MAX];
	unsigned __int128 least = 0;

	for (int i = 0; i < nodes; i++)
		keys[i] = pack_node(&w->node[i]);
	for (int first = 0; first < nodes; first++) {
		unsigned __int128 key = one_mac ? (w->way - first + nodes) % nodes : 0;

		for (int i = 0; i < nodes; i++)
			key = key << NODE_BITS | keys[(first + i) % nodes];
		key = key << 4 | w->blows << 2 | w->known << 1 | w->there;
		if (!first || key < least)
			least = key;
	}
	return least;
}

static uint32_t take(uint64_t *key, int bits)
{
	const uint32_t field = *key & ((1U << bits) - 1);

	*key >>= bits;
	return field;
}

/* From the last field to the first */
static struct node unpack_node(uint64_t key)
{
	struct node n = {};

	n.long_away = take(&key, 1);
	n.kept_segment = take(&key, 1);
	n.kept = take(&key, 2);
	n.phase = take(&key, 2);
	n.zebra = take(&key, 1);
	n.port_up = take(&key, 1);
	n.leftover = take(&key, 1);
	if (with_clock) {
		n.ask_left = take(&key, 4);
		n.hold_left = take(&key, 4);
		n.row_left = take(&key, 3);
	}
	n.read_waits = take(&key, 1);
	n.row = take(&key, 3);
	n.peer = take(&key, 2);
	n.ask.own = take(&key, 1);
	n.ask.unanswered = take(&key, 1);
	n.ask.decides = take(&key, 1);
	n.ask.over = take(&key, 1);
	n.ask.state = take(&key, 3);
	for (int k = NODES_MAX - 1; k--;)
		n.others[k] = take(&key, 2);
	n.turned_not = take(&key, 1);
	n.short_over = take(&key, 1);
	n.held = take(&key, 1);
	n.asked = take(&key, 1);
	n.since = take(&key, 1);
	n.host = take(&key, 3);
	return n;
}

static struct world unpack(unsigned __int128 key)
{
	struct world w = {};

	w.there = key & 1;
	w.known = key >> 1 & 1;
	w.blows = key >> 2 & 3;
	key >>= 4;
	for (int i = nodes; i--; key >>= NODE_BITS)
		w.node[i] = unpack_node(key & ((UINT64_C(1) << NODE_BITS) - 1));
	w.way = key;
	return w;
}

static struct {
	uint32_t *slots;
	uint32_t slot_count;
	unsigned __int128 *keys;
	uint32_t *from; /* the world before, for the first way there */
	uint8_t *by;
	/* where each event leads that happens by itself: the number of the world + 1 */
	uint32_t *next;
	uint32_t count, room;
} walk;

#define EVENTS	      (EV_MAX * nodes)
#define EVENTS_ITSELF (BY_ITSELF * nodes)

static uint32_t slot_of(unsigned __int128 key)
{
	const uint64_t mixed = ((uint64_t)key ^
				(uint64_t)(key >> 64) * UINT64_C(0xff51afd7ed558ccd)) *
			       UINT64_C(0x9e3779b97f4a7c15);

	return mixed >> 32 & (walk.slot_count - 1);
}

static void more_room(void)
{
	walk.room = walk.room ? walk.room * 2 : 1U << 16;
	walk.keys = realloc(walk.keys, walk.room * sizeof(*walk.keys));
	walk.from = realloc(walk.from, walk.room * sizeof(*walk.from));
	walk.by = realloc(walk.by, walk.room);
	/* the walk of three nodes alone is too long to be looked at again */
	if (nodes <= 2)
		walk.next = realloc(walk.next,
				    (size_t)walk.room * EVENTS_ITSELF * sizeof(*walk.next));
	free(walk.slots);
	walk.slot_count = walk.room * 2;
	walk.slots = calloc(walk.slot_count, sizeof(*walk.slots));
	assert(walk.keys && walk.from && walk.by && (walk.next || nodes > 2) && walk.slots);
	for (uint32_t at = 0; at < walk.count; at++) {
		uint32_t slot = slot_of(walk.keys[at]);

		while (walk.slots[slot])
			slot = (slot + 1) & (walk.slot_count - 1);
		walk.slots[slot] = at + 1;
	}
}

static void walk_ends(void)
{
	free(walk.slots);
	free(walk.keys);
	free(walk.from);
	free(walk.by);
	free(walk.next);
	memset(&walk, 0, sizeof(walk));
}

/* The number of the world, a new one if it was not seen */
static uint32_t number_of(unsigned __int128 key)
{
	uint32_t slot;

	if (walk.count == walk.room)
		more_room();
	for (slot = slot_of(key); walk.slots[slot]; slot = (slot + 1) & (walk.slot_count - 1))
		if (walk.keys[walk.slots[slot] - 1] == key)
			return walk.slots[slot] - 1;
	walk.keys[walk.count] = key;
	walk.slots[slot] = ++walk.count;
	return walk.count - 1;
}

static bool there(uint32_t at)
{
	return walk.keys[at] & 1;
}

static void print_world(const struct world *w)
{
	static const char *const hosts[] = { "none",  "written", "old",	     "silent",
					     "found", "claimed", "contests", "answered" };
	static const char *const words[] = { "nothing", "proxy", "active" };
	static const char *const rows[] = { "none", "stale", "asked", "reachable", "waits" };
	static const char *const phases[] = { "", "away ", "replay " };
	static const char *const asks[] = { "", " due", " turn", " out", " waits" };
	static const char others[] = "TGHL";

	for (int i = 0; i < nodes; i++) {
		const struct node *n = &w->node[i];

		printf(" [%s%s%s host, row %s, says %s, hears %s%s%s%s%s%s%s",
		       n->zebra ? "" : "dead ", phases[n->phase], hosts[n->host], rows[n->row],
		       words[says(n)], words[n->peer], asks[n->ask.state], n->held ? " held" : "",
		       n->short_over ? " short" : "", n->ask.over ? " over" : "",
		       n->ask.unanswered ? " unanswered" : "", n->port_up ? "" : " port down");
		printf(" others ");
		for (int k = 0; k < nodes - 1; k++)
			putchar(others[n->others[k]]);
		printf("]");
	}
	printf("%s%s way %d\n", w->there ? " there" : " gone", w->known ? " known" : "", w->way);
}

static void print_way(uint32_t at)
{
	uint32_t way[256];
	int len = 0;

	for (; at && len < 256; at = walk.from[at])
		way[len++] = at;
	while (len--) {
		const struct world w = unpack(walk.keys[way[len]]);

		printf("  %s, node %d:", names[walk.by[way[len]] / nodes],
		       walk.by[way[len]] % nodes);
		print_world(&w);
	}
}

static struct world all_works(void)
{
	struct world w = {};

	for (int i = 0; i < nodes; i++) {
		w.node[i] = (struct node){ .port_up = true, .zebra = true };
		nobody_there(&w.node[i]);
	}
	return w;
}

/* The host has spoken to node 0, and all has followed that follows by itself */
static struct world all_rest(void)
{
	struct world w = all_works();

	step(&w, EV_COMES, 0);
	step(&w, EV_TALKS, 0);
	for (bool more = true; more;) {
		more = false;
		for (int i = 0; i < nodes; i++) {
			more |= step(&w, EV_RESULT, i);
			more |= step(&w, EV_ROUTE, i);
			more |= step(&w, EV_SEGMENT, i);
			more |= step(&w, EV_SEGMENT_2, i);
		}
	}
	assert(w.known);
	return w;
}

static uint32_t *next_at(uint32_t at, int ev)
{
	return &walk.next[(size_t)at * EVENTS_ITSELF + ev];
}

/*
 * All worlds that can be. False: in one a host that is there is announced by nobody, or a
 * word is held for the long time and no node is lost
 */
static bool walk_all(bool verbose)
{
	struct world w = from_rest ? all_rest() : all_works();

	/* a fault can be one of the judge's */
	memset(judged, 0, sizeof(judged));
	walk_ends();
	number_of(pack(&w));

	for (uint32_t at = 0; at < walk.count; at++) {
		const struct world here = unpack(walk.keys[at]);

		for (int ev = 0; ev < EVENTS; ev++) {
			const uint32_t before = walk.count;
			enum word peers[NODES_MAX];
			bool lost = false;
			uint32_t now;

			if (from_rest && is_of_the_host(ev / nodes))
				continue;
			w = here;
			early = false;
			if (walk.next && ev < EVENTS_ITSELF)
				*next_at(at, ev) = 0;
			for (int i = 0; i < nodes; i++)
				peers[i] = w.node[i].peer;
			if (!step(&w, ev / nodes, ev % nodes))
				continue;
			now = number_of(pack(&w));
			for (int i = 0; i < nodes; i++)
				lost |= lets_it_go(&w.node[i], peers[i]);
			if (lost) {
				if (verbose) {
					printf("  nobody asks behind: %s\n", names[ev / nodes]);
					print_way(at);
				}
				return false;
			}
			if (walk.next && ev < EVENTS_ITSELF)
				*next_at(at, ev) = now + 1;
			if (now < before && !early)
				continue;
			walk.by[now] = ev;
			walk.from[now] = at;
			if ((!w.known || announced(&w)) && !hears_by_a_dead_port(&w) &&
			    !held_for_nobody(&w) && !early)
				continue;
			if (verbose) {
				printf("  %s\n", early ? "ended in front of its time"
						 : held_for_nobody(&w) ? "held for nobody"
								       : "lost");
				print_way(now);
			}
			return false;
		}
	}
	return true;
}

/* The world behind event ev, which happens by itself, or UINT32_MAX */
static uint32_t next_of(uint32_t at, int ev)
{
	return *next_at(at, ev) - 1;
}

static bool one_is_away(const struct world *w)
{
	for (int i = 0; i < nodes; i++)
		if (w->node[i].phase == PHASE_AWAY)
			return true;
	return false;
}

/*
 * A host that is gone: whatever happens by itself ends, and with nobody announcing it.
 * *most: the questions of zebra on the longest way there
 */
static bool gone_ends(bool verbose, uint32_t *most)
{
	uint32_t *before = calloc(walk.count, sizeof(*before));
	uint32_t *order = calloc(walk.count, sizeof(*order));
	uint8_t *asked = calloc(walk.count, 1);
	uint32_t gone = 0, done = 0, next;
	bool ok = true;

	assert(before && order && asked);
	*most = 0;
	for (uint32_t at = 0; at < walk.count; at++) {
		if (there(at))
			continue;
		gone++;
		for (int ev = 0; ev < EVENTS_ITSELF; ev++) {
			next = next_of(at, ev);
			if (next != UINT32_MAX)
				before[next]++;
		}
	}
	for (uint32_t at = 0; at < walk.count; at++)
		if (!there(at) && !before[at])
			order[done++] = at;
	for (uint32_t i = 0; i < done && ok; i++) {
		const uint32_t at = order[i];
		bool last = true;

		for (int ev = 0; ev < EVENTS_ITSELF; ev++) {
			next = next_of(at, ev);
			if (next == UINT32_MAX)
				continue;
			last = false;
			asked[next] = MAX2(asked[next], asked[at] + (ev / nodes == EV_ASK));
			*most = MAX2(*most, asked[next]);
			if (!--before[next])
				order[done++] = next;
		}
		if (last) {
			const struct world w = unpack(walk.keys[at]);

			/* the time of a hold does not end while a node is away for good */
			ok = !announced(&w) || one_is_away(&w);
			if (!ok && verbose)
				print_way(at);
		}
	}
	/* what is left is on a way that does not end */
	for (uint32_t at = 0; at < walk.count && ok && done != gone; at++) {
		if (there(at) || !before[at])
			continue;
		ok = false;
		if (verbose) {
			printf("  %u of %u worlds go round\n", gone - done, gone);
			print_way(at);
		}
	}
	free(before);
	free(order);
	free(asked);
	return ok;
}

/* One node hears the host and is the one that asks, the others announce it for that */
static bool rests_at(const struct world *w, int i)
{
	const struct node *asks = &w->node[i];

	if (!works(asks) || hears(w, i) != i || says(asks) != WORD_ACTIVE ||
	    asks->peer != WORD_PROXY || asks->row == ROW_NONE || asks->ask.unanswered)
		return false;
	for (int k = 0; k < nodes - 1; k++) {
		const struct node *other = &w->node[other_of(i, k)];

		if (!works(other) || says(other) != WORD_PROXY || other->peer != WORD_ACTIVE ||
		    other->row != ROW_STALE || other->ask.state != ZASK_NONE)
			return false;
	}
	return true;
}

static bool at_rest(const struct world *w)
{
	for (int i = 0; i < nodes; i++)
		if (rests_at(w, i))
			return true;
	return false;
}

/* A node says something of the host itself, not by a route that is kept */
static bool one_says(const struct world *w)
{
	for (int i = 0; i < nodes; i++)
		if (w->node[i].phase == PHASE_UP && says(&w->node[i]) != WORD_NONE)
			return true;
	return false;
}

static bool one_port_is_down(const struct world *w)
{
	for (int i = 0; i < nodes; i++)
		if (!w->node[i].port_up)
			return true;
	return false;
}

/*
 * A host that is there, and nothing but what happens by itself: what is at rest stays so,
 * and from each world with both nodes in which it is announced there is a way to rest
 */
static bool comes_to_rest(bool verbose)
{
	uint8_t *mark = calloc(walk.count, 1);
	bool more = true, ok = true;

	assert(mark);
	for (uint32_t at = 0; at < walk.count; at++) {
		const struct world w = unpack(walk.keys[at]);

		mark[at] = w.there && at_rest(&w);
	}
	for (uint32_t at = 0; at < walk.count && ok; at++)
		for (int ev = 0; mark[at] && ev < EVENTS_ITSELF && ok; ev++) {
			const uint32_t next = next_of(at, ev);

			ok = next == UINT32_MAX || mark[next];
			if (!ok && verbose) {
				printf("  no rest behind: %s\n", names[ev / nodes]);
				print_way(next);
			}
		}
	while (more && ok) {
		more = false;
		for (uint32_t at = walk.count; at--;) {
			if (mark[at] || !there(at))
				continue;
			for (int ev = 0; ev < EVENTS_ITSELF && !mark[at]; ev++) {
				const uint32_t next = next_of(at, ev);

				mark[at] = next != UINT32_MAX && mark[next];
			}
			more |= mark[at];
		}
	}
	for (uint32_t at = 0; at < walk.count && ok; at++) {
		const struct world w = unpack(walk.keys[at]);

		if (mark[at] || !w.there || !(w.known || one_says(&w)) || one_is_away(&w) ||
		    one_port_is_down(&w))
			continue;
		ok = false;
		if (verbose)
			print_way(at);
	}
	free(mark);
	return ok;
}

/* ---- zebra starts on a kernel that has rows ---- */

/* The world in which a start went wrong */
static uint32_t wrong_at;

/* What the nodes have when their daemons start, all of them at any time */
static struct world starts_with(const uint8_t *kinds, bool there, uint8_t way)
{
	struct world w = { .there = there, .way = way };

	for (int i = 0; i < nodes; i++) {
		const enum row row = kinds[i] % 4;

		w.node[i] = (struct node){
			.row = row,
			.leftover = row != ROW_NONE && kinds[i] & 4,
			.port_up = !(kinds[i] & 8),
			.phase = PHASE_AWAY,
		};
	}
	return w;
}

static bool is_of_the_start(enum happening ev)
{
	return ev < BY_ITSELF || ev == EV_START || ev == EV_PORT_UP;
}

/* Nothing is on its way any more. The row of a host that is there grows old again and again */
static bool is_quiet(const struct world *w)
{
	for (int ev = 0; ev < EVENTS; ev++) {
		struct world next = *w;

		if (is_of_the_start(ev / nodes) && !(w->there && ev / nodes == EV_EXPIRE) &&
		    step(&next, ev / nodes, ev % nodes))
			return false;
	}
	return true;
}

/*
 * The host of a row answers a node that has the row. Where the bond chooses the node, each of
 * them needs one: a kernel makes none of an answer that it has not asked for
 */
static bool is_to_be_found(const uint8_t *kinds)
{
	bool one = false, all = true;

	for (int i = 0; i < nodes; i++) {
		const bool row = kinds[i] % 4 != ROW_NONE &&
				 !(kinds[i] % 4 == ROW_ASKED && kinds[i] & 8);

		one |= row;
		all &= row;
	}
	return one_mac ? all : one;
}

/*
 * From one set of rows every order in which the nodes start, their ports come up, and the
 * questions, answers and routes are read. *most: the questions of zebra to a host that is gone
 */
static const char *start_is_wrong(const uint8_t *kinds, bool there, uint8_t way, uint32_t *most)
{
	struct world w = starts_with(kinds, there, way);

	walk_ends();
	number_of(pack(&w));
	for (uint32_t at = 0; at < walk.count; at++) {
		const struct world here = unpack(walk.keys[at]);

		wrong_at = at;
		if (is_quiet(&here)) {
			if (!there && announced(&here))
				return "a host that is gone is announced";
			if (there && is_to_be_found(kinds) && !announced(&here))
				return "a host that answers is announced by nobody";
		}
		for (int ev = 0; ev < EVENTS; ev++) {
			const uint32_t before = walk.count;
			uint32_t now;

			w = here;
			if (!is_of_the_start(ev / nodes) || !step(&w, ev / nodes, ev % nodes))
				continue;
			/* the blows are none here, so their place counts the questions */
			if (!there && ev / nodes == EV_ASK && w.blows < 3)
				w.blows++;
			*most = MAX2(*most, w.blows);
			now = number_of(pack(&w));
			if (now >= before) {
				walk.by[now] = ev;
				walk.from[now] = at;
			}
		}
	}
	return NULL;
}

/* Every set of rows that the nodes can have */
static bool starts(bool verbose)
{
	uint32_t sets = 1;

	memset(judged, 0, sizeof(judged));
	for (int i = 0; i < nodes; i++)
		sets *= 16;
	for (uint32_t set = 0; set < sets * 2 * nodes; set++) {
		const bool there = set % 2;
		const uint8_t way = set / 2 % nodes;
		uint8_t kinds[NODES_MAX];
		uint32_t left = set / 2 / nodes, most = 0, rows = 0;
		bool heard = false;
		const char *wrong;

		for (int i = 0; i < nodes; i++, left /= 16) {
			kinds[i] = left % 16;
			/* what the kernel asks can have ended when zebra starts */
			rows += kinds[i] % 4 == ROW_STALE || kinds[i] % 4 == ROW_ASKED;
			heard |= kinds[i] % 4 == ROW_REACHABLE;
		}
		if (!one_mac && way)
			continue;
		wrong = start_is_wrong(kinds, there, way, &most);
		/* one that has answered lately is asked again behind the time of its word */
		if (!wrong && !heard && most > rows)
			wrong = "a host that is gone is asked more than once by a node";
		if (!wrong)
			continue;
		if (verbose) {
			const struct world w = starts_with(kinds, there, way);

			printf("  %s, from:", wrong);
			print_world(&w);
			print_way(wrong_at);
		}
		return false;
	}
	return true;
}

/* ---- a host that is gone, with a clock ---- */

#define FOR_EVER UINT32_MAX

static const enum happening of_the_clock[] = {
	EV_SECOND, EV_TRAFFIC, EV_ASK, EV_KERNEL_ASKS, EV_RESULT, EV_ROUTE, EV_HOLD_OVER, EV_READ,
};

#define CLOCK_EVENTS (array_size(of_the_clock) * nodes)

/* What takes no second happens first, in any order */
static bool second_passes(struct world *w)
{
	for (int i = 0; i < nodes; i++) {
		const struct node *n = &w->node[i];

		if (unread(w, i) || (n->ask.state == ZASK_DUE && !n->ask_left) ||
		    ((n->row == ROW_WAITS || n->row == ROW_ASKED) && !n->row_left) ||
		    (n->held && !n->ask.over && !n->hold_left))
			return false;
	}
	for (int i = 0; i < nodes; i++) {
		struct node *n = &w->node[i];

		n->row_left -= n->row_left ? 1 : 0;
		n->hold_left -= n->hold_left ? 1 : 0;
		n->ask_left -= n->ask_left ? 1 : 0;
	}
	return true;
}

static bool clock_step(struct world *w, enum happening ev, int i)
{
	struct node *n = &w->node[i];
	const enum row row = n->row;

	if (ev == EV_SECOND)
		return !i && second_passes(w);
	if (((ev == EV_KERNEL_ASKS || ev == EV_RESULT) && n->row_left) ||
	    (ev == EV_ASK && n->ask_left))
		return false;
	if (ev == EV_HOLD_OVER) {
		if (n->hold_left)
			return false;
		n->short_over = n->held;
	}
	if (!step(w, ev, i))
		return false;
	if (n->row != row)
		n->row_left = n->row == ROW_WAITS   ? waits_seconds
			      : n->row == ROW_ASKED ? ASKED_SECONDS
						    : 0;
	return true;
}

/* Every way from here. The seconds of the longest until nobody announces the host */
static uint32_t longest_from(struct world w, bool sends, uint32_t limit)
{
	uint32_t *before, *order, *seconds;
	uint32_t done = 0, last = 0, longest = 0;

	walk_ends();
	number_of(pack(&w));
	early = false;
	for (uint32_t at = 0; at < walk.count; at++) {
		const struct world here = unpack(walk.keys[at]);

		for (uint32_t ev = 0; ev < CLOCK_EVENTS; ev++) {
			const uint32_t count = walk.count;
			const enum happening what = of_the_clock[ev / nodes];
			uint32_t now;

			w = here;
			*next_at(at, ev) = 0;
			if (!announced(&here) ||
			    ((what == EV_TRAFFIC || what == EV_READ) && !sends) ||
			    !clock_step(&w, what, ev % nodes))
				continue;
			now = number_of(pack(&w));
			*next_at(at, ev) = now + 1;
			if (now < count)
				continue;
			walk.by[now] = what * nodes + ev % nodes;
			walk.from[now] = at;
		}
	}

	before = calloc(walk.count, sizeof(*before));
	order = calloc(walk.count, sizeof(*order));
	seconds = calloc(walk.count, sizeof(*seconds));
	assert(before && order && seconds);
	for (uint32_t at = 0; at < walk.count; at++)
		for (uint32_t ev = 0; ev < CLOCK_EVENTS; ev++)
			if (next_of(at, ev) != UINT32_MAX)
				before[next_of(at, ev)]++;
	if (!before[0])
		order[done++] = 0;
	for (uint32_t i = 0; i < done; i++) {
		const uint32_t at = order[i];

		for (uint32_t ev = 0; ev < CLOCK_EVENTS; ev++) {
			const enum happening what = of_the_clock[ev / nodes];
			const uint32_t next = next_of(at, ev);

			if (next == UINT32_MAX)
				continue;
			if (seconds[at] + (what == EV_SECOND) >= seconds[next]) {
				seconds[next] = seconds[at] + (what == EV_SECOND);
				walk.by[next] = what * nodes + ev % nodes;
				walk.from[next] = at;
			}
			if (!--before[next])
				order[done++] = next;
		}
		if (seconds[at] >= longest) {
			longest = seconds[at];
			last = at;
		}
	}
	/* what is left is on a way that does not end */
	if (done != walk.count) {
		longest = FOR_EVER;
		for (last = 0; !before[last];)
			last++;
	}
	if (longest > limit)
		print_way(last);
	free(before);
	free(order);
	free(seconds);
	return longest;
}

/*
 * The host has answered node 0 and leaves. Its row there grows old, or waits at once as
 * somebody sends to it. The other kernel is at any point of its own question
 */
static uint32_t longest_gone(bool sends, uint32_t limit)
{
	uint32_t longest = 0;

	memset(judged, 0, sizeof(judged));
	for (int waits = 0; waits <= sends; waits++) {
		for (int other = 0; other <= (sends ? waits_seconds + ASKED_SECONDS : 0); other++) {
			struct world w = all_rest();
			struct node *n = &w.node[1];
			uint32_t seconds;

			with_clock = true;
			w.there = false;
			w.known = false;
			if (waits) {
				w.node[0].row = ROW_WAITS;
				w.node[0].row_left = waits_seconds;
			} else {
				step(&w, EV_EXPIRE, 0);
			}
			assert(n->row == ROW_STALE);
			if (other) {
				n->row = other > ASKED_SECONDS ? ROW_WAITS : ROW_ASKED;
				n->row_left = other > ASKED_SECONDS ? other - ASKED_SECONDS : other;
			}
			seconds = longest_from(w, sends, limit);
			with_clock = false;
			longest = MAX2(longest, seconds);
			if (longest == FOR_EVER || early)
				return FOR_EVER;
		}
	}
	return longest;
}

static void check_clock(const char *mac)
{
	/* two questions of zebra and the hold time */
	const uint32_t silence = 2 * ASKED_SECONDS + SHORT_SECONDS;
	/* the kernel waits and asks, the hold time, the kernel asks already, zebra asks */
	const uint32_t packets = waits_seconds + 3 * ASKED_SECONDS + SHORT_SECONDS;
	uint32_t seconds;
	char name[96];

	snprintfrr(name, sizeof(name), "with a clock, %s", mac);
	seconds = longest_gone(false, silence);
	check(name, "a host that is gone is withdrawn", seconds <= silence);
	printf("  within %d seconds\n", (int)seconds);
	seconds = longest_gone(true, packets);
	check(name, "and in time if somebody sends to it", seconds <= packets);
	printf("  within %d seconds\n", (int)seconds);

	fault = FAULT_LEFT_TO_THE_KERNEL;
	check(name, "fault is found: a question leaves a row that waits",
	      longest_gone(true, FOR_EVER) > packets);
	fault = FAULT_NONE;

	waits_seconds = 0;
	check(name, "not promised: the kernel asks with each packet at once",
	      longest_gone(true, FOR_EVER) == FOR_EVER);
	waits_seconds = 5;
	turn_seconds = waits_seconds + 1;
	check(name, "not promised: each question waits for longer than the kernel does",
	      longest_gone(true, FOR_EVER) == FOR_EVER);
	turn_seconds = 0;
}

/* ---- at random ---- */

static uint64_t dice = 88172645463325252;

static uint32_t roll(uint32_t sides)
{
	dice ^= dice << 13;
	dice ^= dice >> 7;
	dice ^= dice << 17;
	return (dice >> 20) % sides;
}

/* Both nodes work again, and then only what happens by itself. True: it ends as it is to */
static bool calms_down(struct world w)
{
	for (int i = 0; i < nodes; i++) {
		step(&w, EV_START, i);
		step(&w, EV_PORT_UP, i);
	}
	for (int turns = 0; turns < 5000; turns++) {
		if (w.there ? at_rest(&w) || !announced(&w) : !announced(&w))
			return true;
		step(&w, roll(BY_ITSELF), roll(nodes));
	}
	print_world(&w);
	return false;
}

static void at_random(const char *mac, const char *name, bool any)
{
	struct world w = all_works();
	bool ok = true;

	any_order = any;
	early = false;
	with_daemons = with_ports = true;
	for (int turns = 0; turns < 6000000 / nodes / nodes * 2 && ok; turns++) {
		/* what happens by itself is more than half of it, else blows are all there is */
		if (!step(&w, roll(roll(3) ? BY_ITSELF : EV_MAX), roll(nodes)))
			continue;
		if (!any && ((w.known && !announced(&w)) || hears_by_a_dead_port(&w) || early)) {
			print_world(&w);
			ok = false;
		}
		if (!roll(100))
			ok &= calms_down(w);
	}
	any_order = false;
	check(mac, name, ok);
}

/* ---- the checks ---- */

struct planted {
	enum fault fault;
	const char *name;
	/* what finds it */
	enum { BY_PROMISE, BY_REST, BY_GONE } by;
	bool two_macs;
};

static const struct planted planted[] = {
	{ FAULT_NO_QUESTION, "nobody asks", BY_GONE },
	{ FAULT_NO_HOLD, "a missing answer ends the word", BY_PROMISE },
	{ FAULT_NO_LAST, "the hold time ends the word", BY_PROMISE },
	{ FAULT_FAILED_IS_DELETED, "a failed row is a deleted one", BY_PROMISE },
	{ FAULT_PORT_HEARS, "a port that is down hears", BY_PROMISE },
	{ FAULT_TWO_ASK, "a proxy asks too", BY_REST, true },
	{ FAULT_PEER_LESS, "a peer that says less is no reason", BY_PROMISE },
	{ FAULT_SHORT_ALONE, "the short time beside a lost node", BY_PROMISE },
	{ FAULT_LONG_BESIDE, "the long time beside a node that is there", BY_PROMISE },
	{ FAULT_GOES_UNSEEN, "a node that goes changes no time", BY_PROMISE },
	{ FAULT_COMES_UNSEEN, "a node that comes changes no time", BY_PROMISE },
	{ FAULT_COMES_AT_ONCE, "a node that comes gets no time", BY_PROMISE },
	{ FAULT_LONGER_UNSEEN, "a longer time leaves the last question", BY_PROMISE },
	{ FAULT_SHORTER_UNSEEN, "a shorter time counts for new words alone", BY_PROMISE },
};

static void walks(const char *mac, const char *blows)
{
	char name[96];
	uint32_t most;
	bool stays;

	snprintfrr(name, sizeof(name), "%s, %s", mac, blows);
	stays = walk_all(true);
	check(name, "a host that is there stays announced", stays);
	printf("  %u worlds\n", walk.count);
	if (!stays)
		return;
	check(name, "one node asks and hears the answer", comes_to_rest(true));
	check(name, "a host that is gone is withdrawn", gone_ends(true, &most));
	printf("  at most %u questions\n", most);
}

/* What is not promised, and how it comes */
static void check_turn(const char *mac)
{
	char name[96];

	with_daemons = true;
	with_ports = false;
	turns_to_kept = true;
	from_rest = true;
	most_blows = 1;
	snprintfrr(name, sizeof(name), "%s, its bond turns to a node whose routes are kept", mac);
	check(name, "the host is withdrawn", !walk_all(true));
	turns_to_kept = false;
	from_rest = false;
	most_blows = 0;
}

static void check_three(const char *mac, bool ports)
{
	char name[96];

	nodes = 3;
	from_rest = true;
	most_blows = 1;
	with_ports = ports;
	with_daemons = !ports;
	snprintfrr(name, sizeof(name), "three nodes, %s, %s", mac, ports ? "ports" : "daemons");
	check(name, "a host that is there stays announced", walk_all(true));
	printf("  %u worlds\n", walk.count);
}

static void check_three_daemons(const char *mac)
{
	check_three(mac, false);
}

static void check_three_ports(const char *mac)
{
	char name[96];

	check_three(mac, true);
	from_rest = false;
	most_blows = 0;
	snprintfrr(name, sizeof(name), "three nodes, %s", mac);
	at_random(name, "all blows at random", false);
	at_random(name, "any order at random", true);
}

/* The daemons start on kernels that have rows of the host, or not */
static void check_starts(const char *mac)
{
	static const struct {
		enum fault fault;
		const char *name;
	} wrong[] = {
		{ FAULT_FOUND_UNASKED, "a host that was found is not asked" },
		{ FAULT_MARKED_UNASKED, "the host of a row with a mark is not asked" },
		{ FAULT_FOUND_FOR_EVER, "without an answer it is found anew" },
	};
	char name[96];

	with_daemons = with_ports = true;
	for (nodes = 1; nodes <= 2; nodes++) {
		snprintfrr(name, sizeof(name), "%d of the nodes start, %s", nodes, mac);
		check(name, "a host that answers is announced, one that is gone is asked once",
		      starts(true));
		for (size_t i = 0; i < sizeof(wrong) / sizeof(wrong[0]); i++) {
			char what[96];

			fault = wrong[i].fault;
			snprintfrr(what, sizeof(what), "fault is found: %s", wrong[i].name);
			check(name, what, !starts(false));
		}
		fault = FAULT_NONE;
	}
	nodes = 2;
}

static void check_daemons(const char *mac)
{
	with_daemons = true;
	with_ports = false;
	walks(mac, "daemons");
}

static void check_ports(const char *mac)
{
	with_daemons = false;
	with_ports = true;
	walks(mac, "ports");
	at_random(mac, "all blows at random", false);
	at_random(mac, "any order at random", true);
}

static void check_faults(const char *mac)
{
	uint32_t most;

	for (size_t i = 0; i < sizeof(planted) / sizeof(planted[0]); i++) {
		char name[96];
		bool found = false;

		if (planted[i].two_macs == one_mac)
			continue;
		fault = planted[i].fault;
		for (int ports = 1; ports >= 0 && !found; ports--) {
			with_ports = ports;
			with_daemons = !ports;
			found = !walk_all(false);
			if (planted[i].by != BY_PROMISE && found) {
				printf("  found by the promise\n");
				break;
			}
			if (planted[i].by == BY_REST)
				found = !comes_to_rest(false);
			if (planted[i].by == BY_GONE)
				found = !gone_ends(false, &most);
		}
		snprintfrr(name, sizeof(name), "fault is found: %s", planted[i].name);
		check(mac, name, found);
	}
	fault = FAULT_NONE;
}

/* ---- the parts, each in a process of its own ---- */

#define ONE_MAC	    "one gateway MAC"
#define MAC_OF_EACH "a gateway MAC for each node"

static const struct part {
	void (*run)(const char *mac);
	const char *mac;
} parts[] = {
	{ check_clock, ONE_MAC },	    { check_starts, ONE_MAC },
	{ check_daemons, ONE_MAC },	    { check_ports, ONE_MAC },
	{ check_faults, ONE_MAC },	    { check_turn, ONE_MAC },
	{ check_three_daemons, ONE_MAC },   { check_three_ports, ONE_MAC },
	{ check_clock, MAC_OF_EACH },	    { check_starts, MAC_OF_EACH },
	{ check_daemons, MAC_OF_EACH },	    { check_ports, MAC_OF_EACH },
	{ check_faults, MAC_OF_EACH },	    { check_three_daemons, MAC_OF_EACH },
	{ check_three_ports, MAC_OF_EACH },
};

/* So many run at the same time */
#define AT_ONCE 4

static struct {
	pid_t pid;
	FILE *says;
	bool ended;
} runs[array_size(parts)];

static void part_starts(size_t i)
{
	runs[i].says = tmpfile();
	assert(runs[i].says);
	fflush(stdout);
	runs[i].pid = fork();
	assert(runs[i].pid >= 0);
	if (runs[i].pid)
		return;
	if (dup2(fileno(runs[i].says), STDOUT_FILENO) < 0)
		exit(1);
	one_mac = !strcmp(parts[i].mac, ONE_MAC);
	parts[i].run(parts[i].mac);
	walk_ends();
	exit(failed);
}

static void one_ends(void)
{
	int status;
	const pid_t pid = wait(&status);

	assert(pid > 0);
	for (size_t i = 0; i < array_size(parts); i++) {
		if (runs[i].pid != pid)
			continue;
		runs[i].ended = true;
		if (!WIFEXITED(status) || WEXITSTATUS(status))
			failed = 1;
	}
}

static void part_is_shown(size_t i)
{
	char line[512];

	rewind(runs[i].says);
	while (fgets(line, sizeof(line), runs[i].says))
		fputs(line, stdout);
	fclose(runs[i].says);
}

int main(int argc, char **argv)
{
	size_t started = 0, shown = 0;

	setvbuf(stdout, NULL, _IOLBF, 0);
	while (shown < array_size(parts)) {
		if (started < array_size(parts)) {
			part_starts(started++);
			if (started < AT_ONCE)
				continue;
		}
		one_ends();
		for (; shown < started && runs[shown].ended; shown++)
			part_is_shown(shown);
	}
	return failed;
}
