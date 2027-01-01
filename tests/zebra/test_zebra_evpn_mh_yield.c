// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the node that serves a port-active segment gives it to another one, without I/O: one port
 * with every fact at any time, and a segment of two and of three nodes in every state that it can
 * get into
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include <linux/if_bonding.h>

#include "zebra/zebra_evpn_es_vtep_said.h"
#include "zebra/zebra_evpn_mh_rise.h"
#include "zebra/zebra_evpn_mh_yield.h"

enum fault {
	FAULT_NONE,
	/* seen at one port */
	FAULT_OLD_STATE,
	FAULT_KEPT_OVER_A_LINK,
	FAULT_NOT_ASKED_AGAIN,
	FAULT_ASKED_ALL_THE_TIME,
	FAULT_NO_ANSWER_IS_SILENCE,
	FAULT_STANDBY,
	FAULT_OPEN_AGAIN_LATE,
	/* seen in a segment */
	FAULT_SEGMENT,
	FAULT_KEEPS = FAULT_SEGMENT,
	FAULT_ONE_WAY,
	FAULT_NOT_CLOSED,
	FAULT_TO_NOBODY,
	FAULT_OLD_ROUTE,
	FAULT_OLD_SESSION,
	FAULT_NEXT_HOP_ALONE,
	FAULT_BACK_UNHEARD,
	FAULT_FORGETS,
	FAULT_NEVER_HEARD,
	FAULT_GIVES_AGAIN,
	FAULT_KEEPS_BESIDE_A_NEW_ONE,
	FAULT_BACK_BY_THE_SIGN,
	FAULT_MAX,
};

static const char *const fault_names[FAULT_MAX] = {
	[FAULT_OLD_STATE] = "what the kernel shows of the old link counts as heard",
	[FAULT_KEPT_OVER_A_LINK] = "what was heard on the old link counts on the new one",
	[FAULT_NOT_ASKED_AGAIN] = "nobody looks whether LACP is lost",
	[FAULT_ASKED_ALL_THE_TIME] =
		"a port that can not be given to another node is asked all the time",
	[FAULT_NO_ANSWER_IS_SILENCE] = "no answer of the kernel counts as LACP that is lost",
	[FAULT_STANDBY] = "a node that does not serve gives the port away",
	[FAULT_OPEN_AGAIN_LATE] = "a port stays closed when the host is heard again",
	[FAULT_KEEPS] = "the node that serves keeps the role without LACP",
	[FAULT_ONE_WAY] = "it is enough that the node hears the host",
	[FAULT_NOT_CLOSED] = "the ES route goes before the port is closed",
	[FAULT_TO_NOBODY] = "the role is given away with no other node there",
	[FAULT_OLD_ROUTE] =
		"the role is given to a node that is gone by what zebra has not read yet",
	[FAULT_OLD_SESSION] = "the role is given to a node of the session before",
	[FAULT_NEXT_HOP_ALONE] = "a node stays away for one that is a next hop and no more",
	[FAULT_BACK_UNHEARD] = "a node comes back beside another one without LACP",
	[FAULT_FORGETS] = "a node that gave the role away forgets that the host speaks LACP",
	[FAULT_NEVER_HEARD] = "a host that was never heard has lost LACP",
	[FAULT_GIVES_AGAIN] = "two nodes give the role to each other again and again",
	[FAULT_KEEPS_BESIDE_A_NEW_ONE] =
		"a node that gave the role away keeps it when one more comes",
	[FAULT_BACK_BY_THE_SIGN] = "a silent link that is set down brings the role back",
};

static enum fault fault;
static unsigned long failures;
/* the first of them */
static const char *failed;

/* Returns whether it is to be told with its way there */
static bool fails(const char *what)
{
	if (failures++)
		return false;
	failed = what;
	return fault == FAULT_NONE;
}

static enum zevpn_yield_does step(struct zevpn_yield *yield, struct zevpn_yield_facts facts,
				  int64_t now, int64_t *look_at)
{
	const struct zevpn_yield before = *yield;
	enum zevpn_yield_does does;

	if (fault == FAULT_ASKED_ALL_THE_TIME)
		facts.other = facts.elected = true;
	if (fault == FAULT_OLD_STATE)
		yield->heard |= facts.hear_each_other;
	if (fault == FAULT_NO_ANSWER_IS_SILENCE) {
		facts.lacp |= facts.unknown;
		facts.unknown = false;
	}
	if (fault == FAULT_STANDBY)
		facts.elected = true;
	if (fault == FAULT_NOT_CLOSED)
		facts.shut = true;
	if (fault == FAULT_TO_NOBODY)
		facts.other = true;
	if (fault == FAULT_NEVER_HEARD)
		yield->heard = true;
	if (fault == FAULT_KEEPS)
		facts.elected = false;
	if (fault == FAULT_GIVES_AGAIN)
		yield->gave = false;
	if (fault == FAULT_KEEPS_BESIDE_A_NEW_ONE)
		facts.came = false;
	does = zevpn_yield_step(yield, &facts, now, look_at);
	if (fault == FAULT_KEPT_OVER_A_LINK && !facts.link)
		yield->heard = before.heard;
	if (fault == FAULT_NOT_ASKED_AGAIN)
		*look_at = 0;
	if (fault == FAULT_OPEN_AGAIN_LATE && before.closes && facts.up &&
	    does == ZEVPN_YIELD_STAYS)
		return ZEVPN_YIELD_CLOSES;
	if (fault == FAULT_FORGETS && does == ZEVPN_YIELD_GOES)
		*yield = (struct zevpn_yield){};
	return does;
}

/* ---- one port ---- */

/*
 * Each state that can be reached, with each set of facts behind it, at once and some time later.
 * What must hold comes from ages of its own. In ticks of 100 ms.
 */
#define TICK	100
#define SETTLED (ZEVPN_RISE_SETTLES / TICK)
#define ONE_NOW ((int64_t)100000000)

enum {
	P_WHOLE,
	P_LINK,
	P_UP,
	P_ELECTED,
	P_OTHER,
	P_LACP,
	P_HEAR,
	P_UNKNOWN,
	P_SHUT,
	P_CAME,
	P_FACTS
};

static const char *const one_names[P_FACTS] = {
	"one serves",	   "link",	"up",	  "elected",	   "another node", "LACP",
	"hear each other", "no answer", "closed", "one more came",
};

struct one {
	struct zevpn_yield yield;
	/* for how long each look has shown that they hear each other, from 1, 0: not now */
	uint8_t shown;
	bool heard, closes, gave;
};

#define ONE_STATES 256
static struct one one_seen[ONE_STATES];
static unsigned int one_count;

static void one_note(const struct one *o)
{
	for (unsigned int i = 0; i < one_count; i++) {
		const struct one *s = &one_seen[i];

		if (s->yield.heard_since == o->yield.heard_since &&
		    s->yield.heard == o->yield.heard && s->yield.closes == o->yield.closes &&
		    s->yield.gave == o->yield.gave && s->shown == o->shown &&
		    s->heard == o->heard && s->closes == o->closes && s->gave == o->gave)
			return;
	}
	assert(one_count < ONE_STATES);
	one_seen[one_count++] = *o;
}

static void one_say(const char *what, const struct one *from, const bool *f, int ticks)
{
	if (!fails(what))
		return;
	printf("FAIL %s\n  heard for %u ticks%s%s%s, %d ticks later:", what, from->shown,
	       from->heard ? ", heard" : "", from->closes ? ", closes" : "",
	       from->gave ? ", gave it away" : "", ticks);
	for (int i = 0; i < P_FACTS; i++)
		if (f[i])
			printf(" [%s]", one_names[i]);
	printf("\n");
}

static void one_look(const struct one *from, const bool *f, int ticks)
{
	const int64_t now = ONE_NOW + ticks * TICK;
	const struct zevpn_yield_facts facts = {
		.whole = f[P_WHOLE],
		.link = f[P_LINK],
		.up = f[P_UP],
		.elected = f[P_ELECTED],
		.other = f[P_OTHER],
		.lacp = f[P_LACP] && !f[P_UNKNOWN],
		.hear_each_other = f[P_LACP] && f[P_HEAR] && !f[P_UNKNOWN],
		.unknown = f[P_UNKNOWN],
		.shut = f[P_SHUT],
		.came = f[P_CAME],
	};
	const bool there = f[P_WHOLE] && f[P_LINK] && (f[P_LACP] || f[P_UNKNOWN]);
	enum zevpn_yield_does does, due = ZEVPN_YIELD_STAYS;
	struct one o = *from;
	int64_t look_at, look_due = 0;

	if (!there || !facts.hear_each_other)
		o.shown = 0;
	else
		o.shown = from->shown ? MIN(from->shown + ticks, SETTLED + 1) : 1;
	o.heard = there && (from->heard || o.shown > SETTLED);
	o.gave = there && from->gave && !f[P_CAME] && o.shown <= SETTLED;
	o.closes = there && f[P_UP] && f[P_ELECTED] && f[P_OTHER] && !o.gave &&
		   (f[P_UNKNOWN] ? from->closes : o.heard && !f[P_HEAR]);
	if (o.closes)
		due = from->closes && f[P_SHUT] ? ZEVPN_YIELD_GOES : ZEVPN_YIELD_CLOSES;
	if (due == ZEVPN_YIELD_GOES) {
		o.closes = false;
		o.gave = true;
	}

	does = step(&o.yield, facts, now, &look_at);
	if (does != due)
		one_say(does == ZEVPN_YIELD_STAYS    ? "the port stays"
			: does == ZEVPN_YIELD_CLOSES ? "the port is closed"
						     : "the port is given away",
			from, f, ticks);
	/* what is not heard long enough to count yet, and what no message tells of */
	if (there && f[P_UP] && due != ZEVPN_YIELD_GOES) {
		if (o.shown && (!o.heard || o.gave))
			look_due = now + (SETTLED + 1 - o.shown) * TICK;
		else if (f[P_UNKNOWN] || (o.heard && f[P_ELECTED] && f[P_OTHER]))
			look_due = now + ZEVPN_YIELD_LOOK;
	}
	if (look_at != look_due)
		one_say("the time is wrong", from, f, ticks);

	/* back to the time of all states */
	if (o.yield.heard_since)
		o.yield.heard_since = MAX(o.yield.heard_since - ticks * TICK,
					  ONE_NOW - ZEVPN_RISE_SETTLES);
	one_note(&o);
}

static void one_walk(void)
{
	static const int waits[] = { 0, 1, SETTLED, ZEVPN_YIELD_LOOK / TICK };
	bool f[P_FACTS];

	one_count = 0;
	one_note(&(struct one){});
	for (unsigned int at = 0; at < one_count; at++)
		for (size_t wait = 0; wait < array_size(waits); wait++)
			for (int set = 0; set < 1 << P_FACTS; set++) {
				const struct one from = one_seen[at];

				for (int i = 0; i < P_FACTS; i++)
					f[i] = set & (1 << i);
				one_look(&from, f, waits[wait]);
				if (failures)
					return;
			}
}

/* ---- a segment ---- */

/*
 * Each node has its link, its ear for the host, the two steps of zebra, its ES route, what it
 * has of the routes of the others, the word of bgpd and its port. Each of these moves in a step of
 * its own, in any order, so a route is as late as it can be.
 *
 * The 3 s of the election are one step too: it waits for what the routes, the words and the ports
 * need, as they do in time. "late" is the same without that, for a route that is later than 3 s
 * or lost for a while. Then two nodes can serve at once, as they can without all that is checked
 * here. So that is not asked until the routes are in again.
 */
#define NODES_MAX 3

enum election { PREFERENCE, NON_REVERTIVE, MODULO };

static const char *const election_names[] = { "preference", "non-revertive", "modulo" };

struct node {
	bool link, hears;
	struct zevpn_yield yield;
	struct zevpn_rise rise;
	bool announced;
	/* the 3 s behind its own route are over */
	bool knows;
	/* non-revertive: who came first has the lowest, and so the role */
	uint8_t place;
	/* its A-D routes stay though it goes: somebody holds them */
	bool held;
	/* of the others, a bit for each: bgpd has the ES route, and has it as a next hop by the A-D routes */
	uint8_t routes, hops;
	/* and it does not know yet whether they are there */
	uint8_t unheard, unhopped;
	uint8_t places[NODES_MAX];
	/* what zebra has of both */
	struct zevpn_es_vtep_facts peers[NODES_MAX];
	/* the word of bgpd */
	bool elected;
	/* another node came since zebra has looked, and since this one gave the role away */
	bool came, newer;
	/* it was heard on this link, by what is so and not by what zebra has of it */
	bool spoke;
	/* the sign holds the link down, since nobody answers there */
	bool down;
	/* how often it has given the role away since something has happened to the segment */
	uint8_t given;
	bool open;
};

struct world {
	struct node node[NODES_MAX];
	/* a route was later than the election */
	bool late;
};

static struct {
	int nodes;
	enum election election;
	/* modulo: who of them it is, by the identifier of the segment */
	unsigned int v;
	/* the host never speaks LACP */
	bool no_lacp;
	/* the links of a silent host are to go down behind 10 s (link-hold admin-down) */
	bool silent_down;
	/*
	 * Only the routes, the 3 s and what happens have steps of their own. Without it zebra
	 * hears of a route apart from the word of bgpd, and each look and the port come alone
	 */
	bool coarse;
	/*
	 * The ES route and the A-D routes of a node come and go apart from each other, and bgpd
	 * starts while the other nodes go on with what it said (graceful restart). In place of what else
	 * happens to zebra and of routes that are later than the election
	 */
	bool apart;
} setup;

enum act {
	/* what happens to the segment */
	A_LINK,
	A_HEARS,
	A_NODE_STARTS,
	A_ZEBRA_STARTS,
	A_NO_ANSWER,
	A_LATE,
	A_BGPD_STARTS,
	A_HELD,
	/* what the nodes do */
	A_LOOK,
	A_PASS,
	A_KNOWS,
	A_WORD,
	A_HOPS,
	A_SILENT,
	A_SWEEP,
	/* and two for each of the others */
	A_ROUTE,
	A_REACH = A_ROUTE + NODES_MAX,
	ACTS = A_REACH + NODES_MAX,
};

static const char *const act_names[ACTS] = {
	[A_LINK] = "the link comes or goes",
	[A_HEARS] = "the host is heard or not",
	[A_NODE_STARTS] = "the node starts",
	[A_ZEBRA_STARTS] = "zebra starts",
	[A_NO_ANSWER] = "zebra looks, the kernel does not answer",
	[A_LATE] = "3 s are over and a route is late",
	[A_BGPD_STARTS] = "bgpd starts gracefully",
	[A_HELD] = "its A-D routes stay though it goes, or go",
	[A_LOOK] = "zebra looks",
	[A_PASS] = "the port opens or closes",
	[A_KNOWS] = "3 s are over",
	[A_WORD] = "bgpd says who serves",
	[A_HOPS] = "zebra hears who is there",
	[A_SILENT] = "nobody has answered for 10 s, the link goes down",
	[A_SWEEP] = "what the bgpd before said ends",
	[A_ROUTE] = "bgpd has the ES route of the first one, or not",
	[A_ROUTE + 1] = "bgpd has the ES route of the second one, or not",
	[A_ROUTE + 2] = "bgpd has the ES route of the third one, or not",
	[A_REACH] = "bgpd has the A-D routes of the first one, or not",
	[A_REACH + 1] = "bgpd has the A-D routes of the second one, or not",
	[A_REACH + 2] = "bgpd has the A-D routes of the third one, or not",
};

#define WORLDS (1 << 22)
/*
 * While nothing happens a node gives the role away once at most, where no node hears the host. Where
 * one does it can come late, when this node has the role again, and then it is given to that one.
 * So it is to one whose silent link was set down: that is announced without LACP.
 */
#define GIVEN_MOST    1
#define GIVEN_TO_LATE 1
struct key {
	uint64_t node[NODES_MAX];
};
static struct key *keys;
static uint32_t *slots, *parents;
static uint8_t *by;
static uint32_t count;
static uint8_t most_given;
/* ends in all, and those where a node serves that does not hear the host, and another one does */
static unsigned long darks, ends;
/* what a node that serves a host without LACP has in the end, all of it */
#define KEPT_MAX 32
static struct {
	uint64_t node;
	int self;
} kept[KEPT_MAX];
static unsigned int kept_count;
/* the same of one that serves a host that another node hears, 0: there is none */
static uint32_t alike;

static uint64_t node_pack(const struct node *n, int self)
{
	uint64_t key = n->link | n->hears << 1 | n->yield.heard << 2 | n->yield.closes << 3 |
		       (n->yield.heard_since && (!n->yield.heard || n->yield.gave)) << 4 |
		       n->rise.up << 5 | !!n->rise.since << 6 | !!n->rise.heard_since << 7 |
		       n->announced << 8 | n->knows << 9 | n->elected << 10 | n->open << 11 |
		       n->place << 12 | (n->came && n->yield.gave) << 15 |
		       (n->newer && (n->yield.gave || n->spoke)) << 16 | n->yield.gave << 17 |
		       n->spoke << 18 | n->given << 19 | n->down << 21 | n->held << 22;
	int at = 23;

	for (int i = 0; i < NODES_MAX; i++) {
		const struct zevpn_es_vtep_facts *peer = &n->peers[i];
		const uint8_t bit = 1 << i;

		if (i == self)
			continue;
		key |= (uint64_t)((n->routes & bit ? 1 : 0) | (n->hops & bit ? 2 : 0) |
				  (n->unheard & bit ? 4 : 0) | (n->unhopped & bit ? 8 : 0) |
				  n->places[i] << 4 | peer->es_route_session << 7 |
				  peer->next_hop_session << 9)
		       << at;
		at += 11;
	}
	return key;
}

/* Times do not count but for "longer than the kernel shows an old state": a look comes 1 s later */
#define NOW ((int64_t)1000000)
/* The bgpd that is connected, and the one before */
#define SESSION	       2
#define SESSION_BEFORE 1
#define BEFORE	       (NOW - ZEVPN_YIELD_LOOK)

static struct node node_unpack(uint64_t key, int self)
{
	struct node n = {
		.link = key & 1,
		.hears = key >> 1 & 1,
		.yield = { .heard = key >> 2 & 1,
			   .closes = key >> 3 & 1,
			   .gave = key >> 17 & 1,
			   .heard_since = key >> 4 & 1 ? BEFORE : 0 },
		.rise = { .up = key >> 5 & 1,
			  .since = key >> 6 & 1 ? BEFORE : 0,
			  .heard_since = key >> 7 & 1 ? BEFORE : 0 },
		.announced = key >> 8 & 1,
		.knows = key >> 9 & 1,
		.elected = key >> 10 & 1,
		.open = key >> 11 & 1,
		.place = key >> 12 & 7,
		.came = key >> 15 & 1,
		.newer = key >> 16 & 1,
		.spoke = key >> 18 & 1,
		.given = key >> 19 & 3,
		.down = key >> 21 & 1,
		.held = key >> 22 & 1,
	};
	int at = 23;

	for (int i = 0; i < NODES_MAX; i++) {
		struct zevpn_es_vtep_facts *peer = &n.peers[i];

		if (i == self)
			continue;
		n.routes |= (key >> at & 1) << i;
		n.hops |= (key >> (at + 1) & 1) << i;
		n.unheard |= (key >> (at + 2) & 1) << i;
		n.unhopped |= (key >> (at + 3) & 1) << i;
		n.places[i] = key >> (at + 4) & 7;
		peer->session = SESSION;
		peer->es_route_session = key >> (at + 7) & 3;
		peer->es_route = peer->es_route_session;
		peer->next_hop_session = key >> (at + 9) & 3;
		peer->next_hop = peer->next_hop_session;
		at += 11;
	}
	return n;
}

/* 45 bits for each node, and one for all */
#define KEY_LATE 45
static struct key world_pack(const struct world *w)
{
	struct key key;

	for (int i = 0; i < NODES_MAX; i++)
		key.node[i] = node_pack(&w->node[i], i);
	key.node[0] |= (uint64_t)w->late << KEY_LATE;
	return key;
}

static bool key_same(const struct key *a, const struct key *b)
{
	return a->node[0] == b->node[0] && a->node[1] == b->node[1] && a->node[2] == b->node[2];
}

static struct world world_unpack(struct key key)
{
	struct world w = { .late = key.node[0] >> KEY_LATE & 1 };

	for (int i = 0; i < NODES_MAX; i++)
		w.node[i] = node_unpack(key.node[i], i);
	return w;
}

/* Only the order of the places counts */
static void places_settle(struct world *w)
{
	uint8_t used = 0, to[8] = {};

	for (int i = 0; i < setup.nodes; i++) {
		struct node *n = &w->node[i];

		if (!n->announced)
			n->place = 0;
		else
			used |= 1 << n->place;
		for (int j = 0; j < setup.nodes; j++) {
			if (!(n->routes & (1 << j)))
				n->places[j] = 0;
			else
				used |= 1 << n->places[j];
		}
	}
	for (int i = 0, next = 0; i < 8; i++)
		if (used & (1 << i))
			to[i] = next++;
	for (int i = 0; i < setup.nodes; i++) {
		struct node *n = &w->node[i];

		if (n->announced)
			n->place = to[n->place];
		for (int j = 0; j < setup.nodes; j++)
			if (n->routes & (1 << j))
				n->places[j] = to[n->places[j]];
	}
}

static void path_say(uint32_t at)
{
	uint8_t path[256];
	int len = 0;

	for (; at && len < (int)sizeof(path); at = parents[at])
		path[len++] = by[at];
	while (len--)
		printf("  node %d: %s\n", path[len] / ACTS + 1, act_names[path[len] % ACTS]);
}

static void segment_say(const char *what, uint32_t at)
{
	if (!fails(what))
		return;
	printf("FAIL %s, %d nodes, %s %u\n", what, setup.nodes, election_names[setup.election],
	       setup.v);
	path_say(at);
}

/* Returns whether it is a new state */
static bool world_note(struct world *w, uint32_t from, int act)
{
	struct key key;
	uint32_t slot;

	if (setup.election == NON_REVERTIVE)
		places_settle(w);
	key = world_pack(w);
	slot = (key.node[0] * 0x9e3779b97f4a7c15 ^ key.node[1] * 0xc2b2ae3d27d4eb4f ^
		key.node[2] * 0x165667b19e3779f9) >>
	       32;
	for (;; slot++) {
		slot &= WORLDS * 2 - 1;
		if (!slots[slot])
			break;
		if (key_same(&keys[slots[slot] - 1], &key))
			return false;
	}
	assert(count < WORLDS);
	keys[count] = key;
	parents[count] = from;
	by[count] = act;
	slots[slot] = ++count;
	return true;
}

/* Whether bgpd of node i has it serve, by what it knows */
static bool elects(const struct node *n, int i)
{
	const uint8_t there = n->routes | 1 << i;
	int best = -1, nth = 0;

	if (!n->announced || !n->knows || n->unheard || n->unhopped)
		return false;
	for (int j = 0; j < setup.nodes; j++)
		nth += !!(there & 1 << j);
	nth = setup.v % nth;
	for (int j = 0; j < setup.nodes; j++) {
		if (!(there & 1 << j))
			continue;
		if (setup.election == MODULO) {
			if (!nth--)
				return j == i;
		} else if (best < 0) {
			best = j;
		} else if (setup.election == NON_REVERTIVE) {
			const int mine = j == i ? n->place : n->places[j];

			if (mine < (best == i ? n->place : n->places[best]))
				best = j;
		}
	}
	return best == i;
}

static bool passes(const struct node *n)
{
	return n->link && !n->down && n->announced && n->elected && !n->yield.closes;
}

/* zebra has what this bgpd has of the others */
static bool zebra_has(const struct node *n)
{
	for (int j = 0; j < setup.nodes; j++)
		if ((n->peers[j].es_route_session == SESSION) != !!(n->routes & 1 << j) ||
		    (n->peers[j].next_hop_session == SESSION) != !!(n->hops & 1 << j))
			return false;
	return true;
}

/* All that i and the others say of each other is there, and who does not serve is closed */
static bool settled(const struct world *w, int i)
{
	const struct node *own = &w->node[i];

	for (int j = 0; j < setup.nodes; j++) {
		const struct node *n = &w->node[j];

		if (j == i)
			continue;
		if (!(n->routes & n->hops & 1 << i) || !zebra_has(n) || !zebra_has(own) ||
		    n->places[i] != own->place || !!(own->routes & 1 << j) != n->announced ||
		    !!(own->hops & 1 << j) != (n->announced || n->held) ||
		    ((n->open || n->elected) && !elects(n, j)))
			return false;
	}
	return !own->unheard && !own->unhopped;
}

/* The routes are in, and one node serves at most */
static void late_ends(struct world *w)
{
	int open = 0;

	for (int i = 0; i < setup.nodes; i++) {
		const struct node *n = &w->node[i];

		open += n->open;
		if ((n->announced && !settled(w, i)) || n->elected != elects(n, i))
			return;
	}
	if (open <= 1)
		w->late = false;
}

/* With the modulo each node that comes or goes can move the role between two others, who do not wait */
static void moves_others(struct world *w)
{
	w->late |= setup.election == MODULO && setup.nodes > 2;
}

static void withdrawn(struct world *w, struct node *n)
{
	if (n->announced && !n->elected)
		moves_others(w);
	n->announced = n->knows = n->elected = n->open = false;
}

/* This bgpd has named another node in zebra, by both of its routes, and has not taken that back */
static bool named(const struct node *n)
{
	for (int j = 0; j < setup.nodes; j++)
		if (n->peers[j].es_route_session == SESSION &&
		    n->peers[j].next_hop_session == SESSION)
			return true;
	return false;
}

/* Whether there is another node by what zebra has: for the handover, and for the way back */
static bool takes(const struct node *n)
{
	for (int j = 0; j < setup.nodes; j++)
		if (zevpn_es_vtep_can_take(&n->peers[j], SESSION) ||
		    (fault == FAULT_OLD_SESSION && n->peers[j].es_route && n->peers[j].next_hop))
			return true;
	return false;
}

static bool keeps_away(const struct node *n)
{
	for (int j = 0; j < setup.nodes; j++)
		if (fault == FAULT_NEXT_HOP_ALONE ? n->peers[j].next_hop
						  : zevpn_es_vtep_can_take(&n->peers[j], SESSION))
			return true;
	return n->unheard || n->unhopped;
}

static void looks(struct world *w, int i, bool unknown, uint32_t at)
{
	/* in each of these the two do not hear each other */
	static const uint8_t deaf[NODES_MAX][2] = {
		{ LACP_STATE_EXPIRED, 0 },
		{ 0, LACP_STATE_DEFAULTED },
		{ LACP_STATE_DEFAULTED, 0 },
	};
	struct node *n = &w->node[i];
	const bool link = n->link && !n->down;
	const bool other = keeps_away(n);
	const uint8_t own = n->hears ? 0 : deaf[i][0], host = n->hears ? 0 : deaf[i][1];
	const bool hear = !unknown && link &&
			  zevpn_rise_hear_each_other(own, fault == FAULT_ONE_WAY ? 0 : host);
	const struct zevpn_yield_facts yields = {
		.whole = true,
		.link = n->link || n->down,
		.up = n->rise.up,
		.elected = n->elected,
		.other = takes(n),
		.lacp = !unknown,
		.hear_each_other = hear,
		.unknown = unknown,
		.shut = !n->open,
		.came = n->came,
	};
	struct zevpn_rise_facts facts = {
		.link = link,
		.waits = !unknown,
		.whole = true,
		.other = other && !(fault == FAULT_BACK_UNHEARD),
		.hear_each_other = hear,
		.unknown = unknown,
	};
	int64_t look_at;
	bool up;

	n->came = false;
	if (step(&n->yield, yields, NOW, &look_at) == ZEVPN_YIELD_GOES) {
		if (n->hears && !unknown)
			segment_say("the role is given away and LACP is there", at);
		if (n->open)
			segment_say("the ES route goes and the port is open", at);
		if (!named(n))
			segment_say("the role is given to a node that bgpd does not name", at);
		withdrawn(w, n);
		n->rise = (struct zevpn_rise){};
		n->newer = false;
		n->given = MIN(n->given + 1, 3);
	}
	n->spoke = (n->link || n->down) && (n->spoke || n->yield.heard);
	facts.announced = n->announced;
	up = zevpn_rise_step(&n->rise, &facts, NOW, &look_at);
	n->rise.unknown_since = 0;
	up |= n->down &&
	      !(zevpn_yield_stays_away(&n->yield, other) && fault != FAULT_BACK_BY_THE_SIGN);
	if (!up) {
		withdrawn(w, n);
	} else if (!n->announced) {
		if (other && !n->hears && !unknown && !n->down)
			segment_say("a node comes beside another one without LACP", at);
		n->announced = true;
		moves_others(w);
		n->place = 0;
		for (int j = 0; j < setup.nodes; j++)
			if (setup.election == NON_REVERTIVE && n->routes & 1 << j)
				n->place = MAX(n->place, n->places[j] + 1);
	}
}

/* zebra takes over what bgpd has said of the others */
static void hops_follow(struct node *n)
{
	for (int j = 0; j < setup.nodes; j++) {
		const struct zevpn_es_vtep_word word = {
			.session = SESSION,
			.es_route = n->routes & 1 << j,
			.next_hop = n->hops & 1 << j,
		};
		struct zevpn_es_vtep_facts *peer = &n->peers[j];
		const bool before = zevpn_es_vtep_can_take(peer, SESSION);

		/* of one that it does not have and has not named it says nothing */
		if (!word.es_route && !word.next_hop && peer->es_route_session != SESSION &&
		    peer->next_hop_session != SESSION)
			continue;
		peer->session = SESSION;
		zevpn_es_vtep_hear(peer, &word);
		if (n->elected && !before && zevpn_es_vtep_can_take(peer, SESSION))
			n->came = n->newer = true;
	}
}

/* The word of bgpd, and what it has said in front of that */
static void word_follows(struct node *n, int i)
{
	if (fault != FAULT_OLD_ROUTE)
		hops_follow(n);
	n->elected = elects(n, i);
}

static uint8_t others_of(int i)
{
	return ((1 << setup.nodes) - 1) & ~(1 << i);
}

/* Returns false if that can not happen now */
static bool acts(struct world *w, int i, int act, uint32_t at)
{
	const bool reach = act >= A_REACH;
	const int other = act - (reach ? A_REACH : A_ROUTE);
	struct node *n = &w->node[i];
	const struct node *from;

	switch (act) {
	case A_LINK:
		if (setup.coarse || setup.apart)
			return false;
		n->link = !n->link;
		/* the link is back later than zebra and the port hear that it went */
		if (!n->link)
			looks(w, i, false, at);
		break;
	case A_HEARS:
		if (setup.no_lacp)
			return false;
		n->hears = !n->hears;
		break;
	case A_NODE_STARTS:
		withdrawn(w, n);
		*n = (struct node){ .link = n->link,
				    .hears = n->hears,
				    .held = n->held,
				    .unheard = others_of(i),
				    .unhopped = others_of(i) };
		break;
	case A_BGPD_STARTS:
		if (!setup.apart || n->unheard || n->unhopped)
			return false;
		for (int j = 0; j < setup.nodes; j++) {
			n->peers[j].es_route_session = n->peers[j].es_route ? SESSION_BEFORE : 0;
			n->peers[j].next_hop_session = n->peers[j].next_hop ? SESSION_BEFORE : 0;
			n->places[j] = 0;
		}
		n->routes = n->hops = 0;
		n->unheard = n->unhopped = others_of(i);
		break;
	case A_HELD:
		if (!setup.apart || (!n->held && !n->announced))
			return false;
		n->held = !n->held;
		break;
	case A_ZEBRA_STARTS:
		if (setup.coarse || setup.apart)
			return false;
		n->yield = (struct zevpn_yield){};
		n->spoke = false;
		n->rise = (struct zevpn_rise){ .up = n->rise.up };
		break;
	case A_NO_ANSWER:
		if (setup.coarse || setup.apart)
			return false;
		looks(w, i, true, at);
		break;
	case A_LATE:
	case A_KNOWS:
		if ((setup.coarse || setup.apart) && act == A_LATE)
			return false;
		if (!n->announced || n->knows || n->unheard || (act == A_KNOWS) != settled(w, i))
			return false;
		w->late |= act == A_LATE;
		n->knows = true;
		word_follows(n, i);
		if (setup.coarse || setup.apart)
			n->open = passes(n);
		break;
	case A_LOOK:
		looks(w, i, false, at);
		for (int again = 0; (setup.coarse || setup.apart) && again < 2; again++) {
			n->open = passes(n);
			looks(w, i, false, at);
		}
		break;
	case A_PASS:
		n->open = passes(n);
		break;
	case A_WORD:
		/* a bgpd that starts says nothing before it has the first routes */
		if (n->unheard || n->unhopped)
			return false;
		word_follows(n, i);
		if (setup.apart)
			n->open = passes(n);
		break;
	case A_HOPS:
		hops_follow(n);
		break;
	case A_SILENT:
		if (!setup.silent_down || n->down || !n->link || n->hears || n->open ||
		    n->elected || !(n->rise.up || n->rise.since))
			return false;
		n->down = true;
		looks(w, i, false, at);
		break;
	case A_SWEEP:
		if (!setup.apart || n->unheard || n->unhopped)
			return false;
		for (int j = 0; j < setup.nodes; j++)
			zevpn_es_vtep_sweep(&n->peers[j], SESSION_BEFORE);
		break;
	default:
		if (other == i || other >= setup.nodes || (reach && !setup.apart))
			return false;
		from = &w->node[other];
		if (reach || !setup.apart) {
			n->hops = (n->hops & ~(1 << other)) | (from->announced || from->held)
								      << other;
			n->unhopped &= ~(1 << other);
		}
		if (!reach) {
			n->routes = (n->routes & ~(1 << other)) | from->announced << other;
			n->places[other] = from->announced ? from->place : 0;
			n->unheard &= ~(1 << other);
		}
		if (setup.coarse) {
			word_follows(n, i);
			n->open = passes(n);
		} else if (setup.apart) {
			hops_follow(n);
		}
	}
	/* the node is elected, so the sign is over */
	n->down &= !n->elected;
	for (int j = 0; j < setup.nodes && act < A_LOOK; j++)
		w->node[j].given = 0;
	late_ends(w);
	return true;
}

/* Nothing moves any more until something happens */
static void segment_ends(const struct world *w, uint32_t at)
{
	const struct node *serves = NULL;
	bool link = false, hears = false;
	int open = 0;

	ends++;
	for (int i = 0; i < setup.nodes; i++) {
		const struct node *n = &w->node[i];

		link |= n->link;
		hears |= n->link && !n->down && n->hears;
		if (n->open) {
			serves = n;
			open++;
		}
	}
	if (open != link)
		segment_say(open ? "two nodes serve for good" : "nobody serves", at);
	if (serves && setup.no_lacp && setup.nodes == 2 && kept_count < KEPT_MAX) {
		kept[kept_count].self = serves - w->node;
		kept[kept_count].node = node_pack(serves, serves - w->node);
		kept_count++;
	}
	if (!serves || !hears || serves->hears)
		return;
	for (unsigned int i = 0; i < kept_count && !alike; i++)
		if (kept[i].self == serves - w->node &&
		    kept[i].node == node_pack(serves, serves - w->node))
			alike = at;
	if (serves->spoke && (!serves->yield.gave || serves->newer))
		segment_say("a node hears the host, and one serves that has lost LACP", at);
	darks++;
}

static void segment_walk(int nodes, enum election election, unsigned int v, bool no_lacp,
			 bool coarse, bool silent_down, bool apart)
{
	struct world w = {};

	setup.nodes = nodes;
	setup.election = election;
	setup.v = v;
	setup.no_lacp = no_lacp;
	setup.coarse = coarse;
	setup.silent_down = silent_down;
	setup.apart = apart;
	memset(slots, 0, WORLDS * 2 * sizeof(*slots));
	count = 0;
	most_given = 0;
	darks = ends = 0;
	for (int i = 0; i < nodes; i++) {
		w.node[i].unheard = w.node[i].unhopped = others_of(i);
		w.node[i].link = coarse || apart;
	}
	world_note(&w, 0, 0);
	for (uint32_t at = 0; at < count && !failures; at++) {
		const struct world from = world_unpack(keys[at]);
		bool moves = false;
		int open = 0, given = 0,
		    most = GIVEN_MOST + (setup.silent_down ? GIVEN_TO_LATE : 0);

		for (int i = 0; i < nodes; i++)
			if (from.node[i].link && from.node[i].hears)
				most = GIVEN_MOST + GIVEN_TO_LATE;
		for (int i = 0; i < nodes; i++) {
			open += from.node[i].open && from.node[i].link;
			given += from.node[i].given;
			if (from.node[i].given > most)
				segment_say("the role goes round", at);
		}
		if (open > 1 && !from.late)
			segment_say("two nodes serve at once", at);
		most_given = MAX(most_given, given);
		if (given && no_lacp)
			segment_say("the role moves, and the host speaks no LACP", at);
		for (int i = 0; i < nodes; i++)
			for (int act = 0; act < ACTS; act++) {
				struct key key;

				if ((coarse && act == A_WORD) ||
				    ((coarse || apart) && (act == A_HOPS || act == A_PASS)))
					continue;
				w = from;
				if (!acts(&w, i, act, at))
					continue;
				key = world_pack(&w);
				world_note(&w, at, i * ACTS + act);
				moves |= act >= A_LOOK && !key_same(&key, &keys[at]);
			}
		if (!moves)
			segment_ends(&from, at);
	}
}

static void segments(bool say)
{
	static const struct {
		int nodes;
		enum election election;
		unsigned int v;
		bool no_lacp, coarse, silent_down, apart;
	} walks[] = {
		{ 3, MODULO, 2, false, true, false, false },
		{ 2, PREFERENCE, 0, true, false, false, false },
		{ 2, NON_REVERTIVE, 0, true, false, false, false },
		{ 2, PREFERENCE, 0, true, false, true, false },
		{ 3, PREFERENCE, 0, true, true, false, false },
		{ 2, PREFERENCE, 0, false, false, false, true },
		{ 2, PREFERENCE, 0, false, false, false, false },
		{ 2, PREFERENCE, 0, false, false, true, false },
		{ 2, NON_REVERTIVE, 0, false, false, false, false },
		{ 2, MODULO, 0, false, false, false, false },
		{ 3, PREFERENCE, 0, false, true, false, false },
	};

	for (size_t i = 0; i < array_size(walks) && !failures; i++) {
		segment_walk(walks[i].nodes, walks[i].election, walks[i].v, walks[i].no_lacp,
			     walks[i].coarse, walks[i].silent_down, walks[i].apart);
		if (say)
			printf("%d nodes, %s %u%s%s: %u states, %lu ends, given away %u times, %lu ends with a node that hears and does not serve\n",
			       walks[i].nodes, election_names[walks[i].election], walks[i].v,
			       walks[i].no_lacp ? ", no LACP" : "",
			       walks[i].silent_down ? ", silent links down"
			       : walks[i].apart	    ? ", routes apart"
						    : "",
			       count, ends, most_given, darks);
	}
}

/*
 * Two nodes come up at once, and the one that is elected never hears the host. Whether the other
 * one does, or the host speaks no LACP, is the same to it: the same routes, and the same of its
 * own. In the first case it should give the role away, and in the second one keep it. It keeps it.
 */
static bool not_to_be_told(void)
{
	kept_count = alike = 0;
	segment_walk(2, PREFERENCE, 0, true, false, false, false);
	segment_walk(2, PREFERENCE, 0, false, false, false, false);
	if (alike)
		path_say(alike);
	return alike && !failures;
}

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	fflush(stdout);
	if (!ok)
		failures++;
}

int main(void)
{
	unsigned long bad = 0;
	char what[128];

	keys = calloc(WORLDS, sizeof(*keys));
	slots = calloc(WORLDS * 2, sizeof(*slots));
	parents = calloc(WORLDS, sizeof(*parents));
	by = calloc(WORLDS, sizeof(*by));
	assert(keys && slots && parents && by);

	one_walk();
	check("one port, every state with every fact", !failures);
	bad += failures;
	failures = 0;
	segments(true);
	check("a segment, every state that it gets into", !failures);
	bad += failures;
	failures = 0;
	check("a node can not tell a host without LACP from one that another node hears",
	      not_to_be_told());
	bad += failures;
	for (int i = FAULT_NONE + 1; i < FAULT_MAX; i++) {
		fault = i;
		failures = 0;
		if (i < FAULT_SEGMENT)
			one_walk();
		else
			segments(false);
		snprintfrr(what, sizeof(what), "fault: %s", fault_names[i]);
		if (!failures)
			bad++;
		printf("seen as: %s\n", failures ? failed : "nothing");
		printf("%s: %s\n", what, failures ? "OK" : "failed");
	}
	free(keys);
	free(slots);
	free(parents);
	free(by);
	return bad ? 1 : 0;
}
