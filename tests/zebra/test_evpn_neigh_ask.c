// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Two nodes at a segment and one host that says nothing by itself: every order of what
 * can happen, with the rule and the judge that zebra calls.
 *
 * The host's bond sends each answer to one of the nodes. With one gateway MAC on both
 * that node keeps it, whoever has asked. The host leaves and comes back without a word,
 * daemons end and start with their routes kept or not, the port of a node goes down, a
 * row is deleted, the kernel asks for traffic of its own, the hold time ends, and all of
 * it while routes, questions and answers are on their way.
 *
 * The promise: a host that is there, and that both nodes have announced, stays announced
 * by one of them. No world is left out of it. What is not promised is an event that this
 * walk does not have:
 *
 * - A second blow in front of the end of the first: a node, its daemons or its port are
 *   lost, or its row is deleted, while the other node does not work, has its port down,
 *   does not announce the host, or does so by a word alone that it has held for half the
 *   hold time already. covered() says so.
 * - Half a hold time in which a question, a route or a restart is not over: EV_TIME. With
 *   the default that is 9 minutes. A question waits for that with 270,000 silent hosts.
 *
 * The blows to the daemons and those to the ports have a walk each, and traffic comes while
 * a word is held. All of it together is walked at random: once with the promise, once with
 * second blows and any time, for what holds in any world: the nodes come to rest, and a
 * host that is gone is withdrawn.
 *
 * Also not here: another MAC, segment, instance or SVI for the address, an operation that
 * fails, the queue and its delay, and messages that wait (test_evpn_neigh_ask_turn), a
 * third node at the segment, the numbers of the routes, the row of the MAC in the bridge.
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

#include "lib/printfrr.h"

#include "zebra/zebra_evpn_addr_owner.h"
#include "zebra/zebra_evpn_neigh_ask.h"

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
};

static enum fault fault;
static int failed;

static void check(const char *mac, const char *name, bool ok)
{
	printf("%s: %s: %s\n", mac, name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

enum word { WORD_NONE = 0, WORD_PROXY, WORD_ACTIVE };

enum row { ROW_NONE = 0, ROW_STALE, ROW_ASKED, ROW_REACHABLE };

enum phase {
	PHASE_UP = 0,
	/* bgpd is not there */
	PHASE_AWAY,
	/* it reads and tells its routes, what it said before stands where it is kept */
	PHASE_REPLAY,
};

struct node {
	/* zebra's: gone when it ends */
	enum zaddr_host host;
	bool since; /* the word is of the time since the port came up last */
	bool asked; /* the judge has had its question for that */
	bool held;
	uint8_t half_times; /* that have begun since it is held. It ends behind the second one */
	struct zask ask;
	enum word peer;

	/* the kernel's */
	enum row row;
	bool leftover; /* a row with the mark of an earlier zebra, no entry knows it */

	bool port_up;
	bool zebra;
	enum phase phase;
	enum word kept; /* the route of before the restart that the others keep */
	bool long_away;
};

struct world {
	struct node node[2];
	bool there;
	uint8_t way;
	/* the host is there and both have announced it. It ends when the host leaves */
	bool known;
};

static bool one_mac;
/* with the blows and the times that nobody promises anything for */
static bool any_order;
/* the blows of a walk */
static bool with_daemons, with_ports;

/* ---- one node ---- */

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

static struct zask_facts facts_of(const struct node *n)
{
	return (struct zask_facts){
		.shared = true,
		.in_reach = n->port_up || fault == FAULT_PORT_HEARS,
		.silent = n->row == ROW_STALE && n->host != ZADDR_HOST_CLAIMED &&
			  fault != FAULT_NO_QUESTION,
		.peer_active = n->peer == WORD_ACTIVE && fault != FAULT_TWO_ASK,
		.active = verdict_of(n).active,
		.held = n->held,
	};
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
	if (fault == FAULT_NO_HOLD)
		todo.hold = false;
	if (n->ask.over && fault == FAULT_NO_LAST) {
		n->ask = (struct zask){ .unanswered = n->ask.unanswered };
		todo.hold_ends = true;
	}
	n->host = zask_host(n->host, event, there, &todo);
	if (todo.hold) {
		n->held = true;
		n->half_times = 0;
	}
	if (todo.hold_ends) {
		n->held = false;
		n->half_times = 0;
	}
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
		if (!verdict.held) {
			n->held = false;
			n->half_times = 0;
		}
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
		n->held = true;
		n->half_times = 0;
		n->ask.own = false;
	}
	n->peer = word;
	if (less)
		tell(n, ZASK_EV_PEER_LESS);
	look(n);
}

/* ---- the world ---- */

enum happening {
	/* what happens by itself */
	EV_EXPIRE = 0,
	EV_ASK,
	EV_RESULT,
	EV_ROUTE,
	EV_REPLAYED,
	EV_KEPT_OVER,
	EV_HOLD_OVER,
	EV_LEFTOVER_GOES,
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
	EV_LEAVES,
	EV_COMES,
	EV_OTHER_WAY,
	EV_MAX,
};

#define BY_ITSELF (EV_TIME + 1)

static const char *const names[] = {
	[EV_EXPIRE] = "row stale",
	[EV_ASK] = "asked",
	[EV_RESULT] = "result",
	[EV_ROUTE] = "route read",
	[EV_REPLAYED] = "replay over",
	[EV_KEPT_OVER] = "kept route over",
	[EV_HOLD_OVER] = "hold over",
	[EV_LEFTOVER_GOES] = "leftover goes",
	[EV_TIME] = "half a hold time",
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
	[EV_LEAVES] = "host leaves",
	[EV_COMES] = "host comes",
	[EV_OTHER_WAY] = "other way",
};

static bool works(const struct node *n)
{
	return n->zebra && n->phase == PHASE_UP;
}

/* The node that hears an answer to a question of node n, or -1 */
static int hears(const struct world *w, int n)
{
	if (!w->there || !w->node[n].port_up)
		return -1;
	if (!one_mac)
		return n;
	return w->node[w->way].port_up ? w->way : !w->way;
}

static bool hears_now(const struct node *n)
{
	return works(n) && n->port_up && n->row == ROW_REACHABLE && says(n) == WORD_ACTIVE;
}

/*
 * The host stays announced if something happens to the other node. A word that is held for
 * more than half its time is of an earlier blow, and can end before the other node is back
 */
static bool covered(const struct node *n)
{
	return works(n) && n->port_up &&
	       (says(n) == WORD_ACTIVE ||
		(says(n) == WORD_PROXY && (n->peer == WORD_ACTIVE || !n->half_times)));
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
	tell_row(n, marked || fault != FAULT_FAILED_IS_DELETED ? ZASK_EV_NO_ANSWER : ZASK_EV_ENDED,
		 marked);
	look(n);
}

/*
 * Nothing is on its way that ends by itself within seconds or, a restart, minutes. So at
 * most one half time begins while a node is away, and two while a word is held
 */
static bool all_is_done(const struct world *w)
{
	if (!w->node[0].held && !w->node[1].held)
		return false;
	for (int i = 0; i < 2; i++) {
		const struct node *n = &w->node[i], *other = &w->node[!i];

		if (n->long_away || n->phase == PHASE_REPLAY || n->row == ROW_ASKED || n->leftover)
			return false;
		if (n->zebra &&
		    (n->ask.state == ZASK_DUE || (n->phase == PHASE_UP && n->peer != says(other))))
			return false;
	}
	return true;
}

static void bgpd_ends(struct node *n, bool kept)
{
	n->kept = kept ? says(n) : WORD_NONE;
	n->phase = PHASE_AWAY;
}

static bool step(struct world *w, enum happening ev, int i)
{
	struct node *n = &w->node[i], *other = &w->node[!i];
	const bool blow = any_order || covered(other);
	bool moves = false;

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
		n->row = ROW_ASKED;
		tell(n, ZASK_EV_SENT);
		break;
	case EV_RESULT:
		if (n->row != ROW_ASKED)
			return false;
		result(w, i);
		break;
	case EV_ROUTE:
		if (!n->zebra || n->phase == PHASE_AWAY || n->peer == says(other))
			return false;
		peer_says(n, says(other));
		break;
	case EV_REPLAYED:
		if (n->phase != PHASE_REPLAY)
			return false;
		n->phase = PHASE_UP;
		n->kept = WORD_NONE;
		break;
	case EV_KEPT_OVER:
		if (n->phase == PHASE_UP || n->kept == WORD_NONE)
			return false;
		n->kept = WORD_NONE;
		break;
	case EV_HOLD_OVER:
		if (!n->zebra || !n->held || n->ask.over || (n->half_times < 2 && !any_order))
			return false;
		event_at(n, ZASK_EV_HOLD_OVER);
		break;
	case EV_LEFTOVER_GOES:
		if (!n->zebra || !n->leftover)
			return false;
		n->leftover = false;
		n->row = ROW_NONE;
		break;
	case EV_TIME:
		if (i || any_order || !all_is_done(w))
			return false;
		for (int k = 0; k < 2; k++) {
			struct node *each = &w->node[k];

			moves |= each->held && each->half_times < 2;
			if (each->held && each->half_times < 2)
				each->half_times++;
			each->long_away = each->phase == PHASE_AWAY;
		}
		if (!moves)
			return false;
		break;
	case EV_ALL_END:
	case EV_ALL_END_KEPT:
		if (!with_daemons || !works(n) || !blow)
			return false;
		bgpd_ends(n, ev == EV_ALL_END_KEPT);
		*n = (struct node){
			.row = n->row,
			.leftover = row_marked(n) && n->row != ROW_NONE,
			.port_up = n->port_up,
			.phase = n->phase,
			.kept = n->kept,
		};
		break;
	case EV_BGPD_ENDS:
	case EV_BGPD_ENDS_KEPT:
		if (!with_daemons || !works(n) || !blow)
			return false;
		bgpd_ends(n, ev == EV_BGPD_ENDS_KEPT);
		if (ev == EV_BGPD_ENDS)
			peer_says(n, WORD_NONE);
		break;
	case EV_START:
		if (n->phase != PHASE_AWAY)
			return false;
		n->phase = PHASE_REPLAY;
		n->long_away = false;
		if (n->zebra)
			break;
		n->zebra = true;
		if (n->row == ROW_REACHABLE) {
			n->host = ZADDR_HOST_ANSWERED;
			n->since = true;
			n->leftover = false;
			event_at(n, ZASK_EV_ANSWERED);
		} else if (n->row != ROW_NONE && !n->leftover) {
			n->host = ZADDR_HOST_OLD;
			n->since = true;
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
		if (n->row != ROW_STALE || !n->port_up || !(n->held || any_order))
			return false;
		n->row = ROW_ASKED;
		look(n);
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
	case EV_LEAVES:
	case EV_COMES:
		if (i || w->there == (ev == EV_COMES))
			return false;
		w->there = !w->there;
		break;
	case EV_OTHER_WAY:
		if (i || !one_mac)
			return false;
		w->way = !w->way;
		break;
	case EV_MAX:
		return false;
	}
	if (!w->there)
		w->known = false;
	else if (says(n) != WORD_NONE && says(other) != WORD_NONE && works(n) && works(other) &&
		 (hears_now(n) || hears_now(other)))
		w->known = true;
	return true;
}

/* A peer says less of a silent host than before, and this node does not ask it */
static bool lets_it_go(const struct node *n, enum word before)
{
	return n->zebra && n->peer < before && n->peer != WORD_ACTIVE && n->port_up &&
	       n->row == ROW_STALE && !n->leftover && n->ask.state != ZASK_DUE;
}

/* A node says that the host answers there, and no answer can come to it */
static bool hears_by_a_dead_port(const struct world *w)
{
	for (int i = 0; i < 2; i++)
		if (works(&w->node[i]) && !w->node[i].port_up && says(&w->node[i]) == WORD_ACTIVE)
			return true;
	return false;
}

static bool announced(const struct world *w)
{
	return says(&w->node[0]) != WORD_NONE || says(&w->node[1]) != WORD_NONE;
}

/* ---- every way ---- */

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
	key = put(key, n->half_times, 2);
	key = put(key, n->ask.state, 3);
	key = put(key, n->ask.over, 1);
	key = put(key, n->ask.decides, 1);
	key = put(key, n->ask.unanswered, 1);
	key = put(key, n->ask.own, 1);
	key = put(key, n->peer, 2);
	key = put(key, n->row, 2);
	key = put(key, n->leftover, 1);
	key = put(key, n->port_up, 1);
	key = put(key, n->zebra, 1);
	key = put(key, n->phase, 2);
	key = put(key, n->kept, 2);
	return put(key, n->long_away, 1);
}

#define NODE_BITS 27

/* The nodes are alike: of a world and the one with the nodes the other way round one is kept */
static uint64_t pack(const struct world *w)
{
	const uint64_t a = pack_node(&w->node[0]), b = pack_node(&w->node[1]);
	const uint64_t all = w->there | w->known << 1;
	const uint64_t one = ((a << NODE_BITS | b) << 1 | w->way) << 2 | all;
	const uint64_t two = ((b << NODE_BITS | a) << 1 | (one_mac && !w->way)) << 2 | all;

	return one < two ? one : two;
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
	n.kept = take(&key, 2);
	n.phase = take(&key, 2);
	n.zebra = take(&key, 1);
	n.port_up = take(&key, 1);
	n.leftover = take(&key, 1);
	n.row = take(&key, 2);
	n.peer = take(&key, 2);
	n.ask.own = take(&key, 1);
	n.ask.unanswered = take(&key, 1);
	n.ask.decides = take(&key, 1);
	n.ask.over = take(&key, 1);
	n.ask.state = take(&key, 3);
	n.half_times = take(&key, 2);
	n.held = take(&key, 1);
	n.asked = take(&key, 1);
	n.since = take(&key, 1);
	n.host = take(&key, 3);
	return n;
}

static struct world unpack(uint64_t key)
{
	struct world w = {};

	w.there = take(&key, 1);
	w.known = take(&key, 1);
	w.way = take(&key, 1);
	w.node[1] = unpack_node(take(&key, NODE_BITS));
	w.node[0] = unpack_node(take(&key, NODE_BITS));
	return w;
}

static struct {
	uint32_t *slots;
	uint32_t slot_count;
	uint64_t *keys;
	uint32_t *from; /* the world before, for the first way there */
	uint8_t *by;
	/* where each event leads that happens by itself: the number of the world + 1 */
	uint32_t *next;
	uint32_t count, room;
} walk;

static uint32_t slot_of(uint64_t key)
{
	return key * UINT64_C(0x9e3779b97f4a7c15) >> 32 & (walk.slot_count - 1);
}

static void more_room(void)
{
	walk.room = walk.room ? walk.room * 2 : 1U << 16;
	walk.keys = realloc(walk.keys, walk.room * sizeof(*walk.keys));
	walk.from = realloc(walk.from, walk.room * sizeof(*walk.from));
	walk.by = realloc(walk.by, walk.room);
	walk.next = realloc(walk.next, (size_t)walk.room * BY_ITSELF * 2 * sizeof(*walk.next));
	free(walk.slots);
	walk.slot_count = walk.room * 2;
	walk.slots = calloc(walk.slot_count, sizeof(*walk.slots));
	assert(walk.keys && walk.from && walk.by && walk.next && walk.slots);
	for (uint32_t at = 0; at < walk.count; at++) {
		uint32_t slot = slot_of(walk.keys[at]);

		while (walk.slots[slot])
			slot = (slot + 1) & (walk.slot_count - 1);
		walk.slots[slot] = at + 1;
	}
}

/* The number of the world, a new one if it was not seen */
static uint32_t number_of(uint64_t key)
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
	static const char *const hosts[] = { "none",	"written",  "old",     "silent",
					     "claimed", "contests", "answered" };
	static const char *const words[] = { "nothing", "proxy", "active" };
	static const char *const rows[] = { "none", "stale", "asked", "reachable" };
	static const char *const phases[] = { "", "away ", "replay " };
	static const char *const asks[] = { "", " due", " turn", " out", " waits" };

	for (int i = 0; i < 2; i++) {
		const struct node *n = &w->node[i];

		printf(" [%s%s%s host, row %s, says %s, hears %s%s%s%s%s%s]",
		       n->zebra ? "" : "dead ", phases[n->phase], hosts[n->host], rows[n->row],
		       words[says(n)], words[n->peer], asks[n->ask.state], n->held ? " held" : "",
		       n->ask.over ? " over" : "", n->ask.unanswered ? " unanswered" : "",
		       n->port_up ? "" : " port down");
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

		printf("  %s, node %d:", names[walk.by[way[len]] / 2], walk.by[way[len]] % 2);
		print_world(&w);
	}
}

/* All worlds that can be. False: in one a host that is there is announced by nobody */
static bool walk_all(bool verbose)
{
	struct world w = {};

	for (int i = 0; i < 2; i++)
		w.node[i] = (struct node){ .port_up = true, .zebra = true };
	/* a fault can be one of the judge's */
	memset(judged, 0, sizeof(judged));
	if (walk.slots)
		memset(walk.slots, 0, walk.slot_count * sizeof(*walk.slots));
	walk.count = 0;
	number_of(pack(&w));

	for (uint32_t at = 0; at < walk.count; at++)
		for (int ev = 0; ev < EV_MAX * 2; ev++) {
			const uint32_t before = walk.count;
			enum word peers[2];
			uint32_t now;

			w = unpack(walk.keys[at]);
			if (ev < BY_ITSELF * 2)
				walk.next[(size_t)at * BY_ITSELF * 2 + ev] = 0;
			peers[0] = w.node[0].peer;
			peers[1] = w.node[1].peer;
			if (!step(&w, ev / 2, ev % 2))
				continue;
			now = number_of(pack(&w));
			if (lets_it_go(&w.node[0], peers[0]) || lets_it_go(&w.node[1], peers[1])) {
				if (verbose) {
					printf("  nobody asks behind: %s\n", names[ev / 2]);
					print_way(at);
				}
				return false;
			}
			if (ev < BY_ITSELF * 2)
				walk.next[(size_t)at * BY_ITSELF * 2 + ev] = now + 1;
			if (now < before)
				continue;
			walk.by[now] = ev;
			walk.from[now] = at;
			if ((!w.known || announced(&w)) && !hears_by_a_dead_port(&w))
				continue;
			if (verbose)
				print_way(now);
			return false;
		}
	return true;
}

/* The world behind event ev, which happens by itself, or UINT32_MAX */
static uint32_t next_of(uint32_t at, int ev)
{
	return walk.next[(size_t)at * BY_ITSELF * 2 + ev] - 1;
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
		for (int ev = 0; ev < BY_ITSELF * 2; ev++) {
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

		for (int ev = 0; ev < BY_ITSELF * 2; ev++) {
			next = next_of(at, ev);
			if (next == UINT32_MAX)
				continue;
			last = false;
			asked[next] = MAX2(asked[next], asked[at] + (ev / 2 == EV_ASK));
			*most = MAX2(*most, asked[next]);
			if (!--before[next])
				order[done++] = next;
		}
		if (last) {
			const struct world w = unpack(walk.keys[at]);

			/* the time of a hold does not end while a node is away for good */
			ok = !announced(&w) || w.node[0].phase == PHASE_AWAY ||
			     w.node[1].phase == PHASE_AWAY;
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

/* One node hears the host and is the one that asks, the other one announces it for that */
static bool at_rest(const struct world *w)
{
	for (int i = 0; i < 2; i++) {
		const struct node *asks = &w->node[i], *other = &w->node[!i];

		if (works(asks) && works(other) && hears(w, i) == i && says(asks) == WORD_ACTIVE &&
		    says(other) == WORD_PROXY && asks->peer == WORD_PROXY &&
		    other->peer == WORD_ACTIVE && asks->row != ROW_NONE &&
		    other->row == ROW_STALE && other->ask.state == ZASK_NONE &&
		    !asks->ask.unanswered)
			return true;
	}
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
		for (int ev = 0; mark[at] && ev < BY_ITSELF * 2 && ok; ev++) {
			const uint32_t next = next_of(at, ev);

			ok = next == UINT32_MAX || mark[next];
			if (!ok && verbose) {
				printf("  no rest behind: %s\n", names[ev / 2]);
				print_way(next);
			}
		}
	while (more && ok) {
		more = false;
		for (uint32_t at = walk.count; at--;) {
			if (mark[at] || !there(at))
				continue;
			for (int ev = 0; ev < BY_ITSELF * 2 && !mark[at]; ev++) {
				const uint32_t next = next_of(at, ev);

				mark[at] = next != UINT32_MAX && mark[next];
			}
			more |= mark[at];
		}
	}
	for (uint32_t at = 0; at < walk.count && ok; at++) {
		const struct world w = unpack(walk.keys[at]);

		if (mark[at] || !w.there || !announced(&w) || w.node[0].phase == PHASE_AWAY ||
		    w.node[1].phase == PHASE_AWAY || !w.node[0].port_up || !w.node[1].port_up)
			continue;
		ok = false;
		if (verbose)
			print_way(at);
	}
	free(mark);
	return ok;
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
	for (int i = 0; i < 2; i++) {
		step(&w, EV_START, i);
		step(&w, EV_PORT_UP, i);
	}
	for (int turns = 0; turns < 5000; turns++) {
		if (w.there ? at_rest(&w) || !announced(&w) : !announced(&w))
			return true;
		step(&w, roll(BY_ITSELF), roll(2));
	}
	print_world(&w);
	return false;
}

static void at_random(const char *mac, const char *name, bool any)
{
	struct world w = {};
	bool ok = true;

	any_order = any;
	with_daemons = with_ports = true;
	for (int i = 0; i < 2; i++)
		w.node[i] = (struct node){ .port_up = true, .zebra = true };
	for (int turns = 0; turns < 3000000 && ok; turns++) {
		/* what happens by itself is more than half of it, else blows are all there is */
		if (!step(&w, roll(roll(3) ? BY_ITSELF : EV_MAX), roll(2)))
			continue;
		if (!any && ((w.known && !announced(&w)) || hears_by_a_dead_port(&w))) {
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
};

static void walks(const char *mac, const char *blows)
{
	char name[96];
	uint32_t most;

	snprintfrr(name, sizeof(name), "%s, %s", mac, blows);
	check(name, "a host that is there stays announced", walk_all(true));
	printf("  %u worlds\n", walk.count);
	if (failed)
		return;
	check(name, "one node asks and hears the answer", comes_to_rest(true));
	check(name, "a host that is gone is withdrawn", gone_ends(true, &most));
	printf("  at most %u questions\n", most);
}

static void check_all(const char *mac)
{
	uint32_t most;

	with_daemons = true;
	with_ports = false;
	walks(mac, "daemons");
	with_daemons = false;
	with_ports = true;
	walks(mac, "ports");
	at_random(mac, "all blows at random", false);
	at_random(mac, "any order at random", true);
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

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	one_mac = true;
	check_all("one gateway MAC");
	one_mac = false;
	check_all("a gateway MAC for each node");
	free(walk.slots);
	free(walk.keys);
	free(walk.from);
	free(walk.by);
	free(walk.next);
	return failed;
}
