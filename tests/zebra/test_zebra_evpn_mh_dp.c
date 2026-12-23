// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The role of a node on an Ethernet segment, what the segment's port is told,
 * and the steps of the loop that keeps its tc filters
 * (zebra/zebra_evpn_mh_dp_fsm.c).
 *
 * The role is computed for every input with up to two peers, for ten and
 * eleven peers, and for two and three nodes that look at each other. The
 * port is driven through every sequence of two events from every state, also
 * with a message the dataplane refuses. What has to be is said by rules of
 * this file, which sort the nodes where the function walks them.
 *
 * The evidence goes through every sequence of three events, the indexes through
 * every three rhythms of passes. The rules here keep each filter and each pass,
 * where the functions keep what follows from them.
 *
 * Faults: each is one wrong step around a function. It has to break a check,
 * or the checks see less than they say.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"

#include "zebra/zebra_evpn_mh_dp_fsm.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- faults ---- */

enum fault {
	FAULT_NONE,
	FAULT_ADDRESS_TURNED,
	FAULT_FIRST_PEER_ALONE,
	FAULT_TEN_VOTE,
	FAULT_LEAVING_VOTES,
	FAULT_NO_ROUTE_VOTES,
	FAULT_BYPASS_FILTERS,
	FAULT_DOWN_OPEN,
	/* the port */
	FAULT_BACKUP_LATE,
	FAULT_BRIDGE_KEEPS,
	FAULT_DEVICE_KEEPS,
	FAULT_NEVER_AGAIN,
	/* the evidence */
	FAULT_PUT_NOT_ENTERED,
	FAULT_FAILED_LOOK_EMPTIES,
	FAULT_DEVICE_STAYS,
	FAULT_PART_IS_NOTHING,
	FAULT_HANDLE_ALONE,
	FAULT_CLEAR_OF_BRIDGE_MARKS,
	FAULT_CLEAR_ANYWHERE,
	FAULT_OLD_DROP_NEVER,
	FAULT_OLD_DROP_LATER,
	/* the list */
	FAULT_PORT_LEFT_OUT,
	FAULT_BRIDGE_LEFT_OUT,
	/* the indexes */
	FAULT_UNREAD_FORGOTTEN,
	FAULT_UNREAD_USES_ALL,
	FAULT_FILTER_FORGOTTEN,
	FAULT_NO_REST,
	FAULT_ONE_PASS_RESTS,
	FAULT_WAITS_FOR_HELD,
	FAULT_KEEPS_ONE_OF_TWO,
	/* the plan */
	FAULT_CLEAR_AT_ONCE,
	FAULT_NO_START,
	FAULT_EVERY_DROP_OLD,
	FAULT_FAILED_LOOK_SHOWS_NONE,
};

static enum fault fault;

/* 192.0.2.last, all zeros for 0 */
static struct ipaddr addr(uint8_t last)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };

	if (last)
		ip.ipaddr_v4.s_addr = htonl(0xc0000200 | last);
	return ip;
}

static uint8_t addr_last(const struct ipaddr *ip)
{
	return ntohl(ip->ipaddr_v4.s_addr) & 0xff;
}

#define PEERS 12

static void decide(const struct zevpn_role_facts *facts, struct zevpn_role_answer *answer)
{
	struct zevpn_role_peer peers[PEERS];
	struct zevpn_role_facts wrong = *facts;
	struct zevpn_role_answer other;
	unsigned int i;

	zevpn_role_decide(facts, answer);
	if (fault == FAULT_NONE || fault >= FAULT_BACKUP_LATE)
		return;

	assert(facts->peer_count <= PEERS);
	for (i = 0; i < facts->peer_count; i++) {
		peers[i] = facts->peers[i];
		if (fault == FAULT_ADDRESS_TURNED)
			peers[i].vtep_ip = addr(255 - addr_last(&peers[i].vtep_ip));
		if (fault == FAULT_LEAVING_VOTES)
			peers[i].leaving = false;
		if (fault == FAULT_NO_ROUTE_VOTES)
			peers[i].es_route = true;
	}
	wrong.peers = peers;
	if (fault == FAULT_ADDRESS_TURNED && addr_last(&facts->originator))
		wrong.originator = addr(255 - addr_last(&facts->originator));
	if (fault == FAULT_FIRST_PEER_ALONE)
		wrong.peer_count = MIN(facts->peer_count, 1U);
	if (fault == FAULT_TEN_VOTE)
		wrong.peer_count = MIN(facts->peer_count, (unsigned int)ES_VTEP_MAX_CNT);
	if (fault == FAULT_BYPASS_FILTERS)
		wrong.bypass = false;
	if (fault == FAULT_DOWN_OPEN)
		wrong.up = true;
	zevpn_role_decide(&wrong, &other);
	if (fault == FAULT_BYPASS_FILTERS) {
		other.role = answer->role;
		other.reason = answer->reason;
		*answer = other;
		return;
	}
	answer->role = other.role;
	answer->reason = other.reason;
}

/* ---- what the role has to be ---- */

struct node {
	uint16_t pref;
	uint8_t last;
};

/* the designated forwarder first */
static int node_cmp(const void *a, const void *b)
{
	const struct node *x = a, *y = b;

	if (x->pref != y->pref)
		return y->pref - x->pref;
	return x->last - y->last;
}

static bool role_right(const struct zevpn_role_facts *f, const struct zevpn_role_answer *a)
{
	struct node nodes[PEERS + 1] = { { f->df_pref, addr_last(&f->originator) } };
	unsigned int i, voters = 1, others = 0, filtered = 0;
	bool silent = !f->local || f->bypass || !addr_last(&f->originator);
	enum zevpn_role role = ZEVPN_ROLE_DF;
	enum zevpn_role_reason reason = ZEVPN_ROLE_ELECTED;

	for (i = 0; i < f->peer_count; i++) {
		if (f->peers[i].leaving)
			continue;
		if (!silent) {
			if (a->peer_count <= ES_VTEP_MAX_CNT &&
			    !ipaddr_is_same(&a->peers[filtered], &f->peers[i].vtep_ip))
				return false;
			filtered++;
		}
		if (!f->peers[i].es_route)
			continue;
		if (f->peers[i].df_alg != EVPN_MH_DF_ALG_PREF)
			others++;
		nodes[voters].pref = f->peers[i].df_pref;
		nodes[voters++].last = addr_last(&f->peers[i].vtep_ip);
	}
	if (a->peer_count != filtered || zevpn_role_too_many_peers(a) != (filtered > 10))
		return false;
	for (i = filtered > 10 ? 0 : filtered; i < ES_VTEP_MAX_CNT; i++)
		if (addr_last(&a->peers[i]))
			return false;

	qsort(nodes, voters, sizeof(nodes[0]), node_cmp);
	if (nodes[0].last != addr_last(&f->originator))
		role = ZEVPN_ROLE_NOT_DF;
	/* from the last row to the first */
	if (others) {
		role = ZEVPN_ROLE_NOT_DF;
		reason = ZEVPN_ROLE_ALGORITHM;
	}
	if (f->delay) {
		role = ZEVPN_ROLE_NOT_DF;
		reason = ZEVPN_ROLE_DELAY;
	}
	if (!f->up) {
		role = ZEVPN_ROLE_NOT_DF;
		reason = ZEVPN_ROLE_DOWN;
	}
	if (!addr_last(&f->originator)) {
		role = ZEVPN_ROLE_DF;
		reason = ZEVPN_ROLE_NOT_READY;
	}
	if (f->bypass) {
		role = ZEVPN_ROLE_DF;
		reason = ZEVPN_ROLE_BYPASS;
	}
	if (!f->local) {
		role = ZEVPN_ROLE_NONE;
		reason = ZEVPN_ROLE_REMOTE;
	}
	return a->role == role && a->reason == reason;
}

/* ---- every input ---- */

/* leaving or not, with an ES route or not, two algorithms, three preferences */
#define PEER_KINDS 24

static struct zevpn_role_peer peer_kind(unsigned int kind, uint8_t last)
{
	struct zevpn_role_peer peer = {
		.vtep_ip = addr(last),
		.leaving = kind & 1,
		.es_route = kind & 2,
		.df_alg = kind & 4 ? EVPN_MH_DF_ALG_PREF : EVPN_MH_DF_ALG_SERVICE_CARVING,
		.df_pref = 1 + kind / 8,
	};

	return peer;
}

static unsigned long inputs;

static bool input_right(const struct zevpn_role_facts *f)
{
	struct zevpn_role_answer answer;

	inputs++;
	/* what was there before does not count */
	memset(&answer, 0xff, sizeof(answer));
	decide(f, &answer);
	return role_right(f, &answer);
}

/* f with none, one and two peers of every kind. The node is 192.0.2.5, peers are below it or above */
static bool every_two_peers(struct zevpn_role_facts *f)
{
	static const uint8_t lasts[][2] = { { 3, 4 }, { 3, 7 }, { 7, 8 } };
	struct zevpn_role_peer peers[2];
	unsigned int at, kinds;

	f->peers = peers;
	for (at = 0; at < array_size(lasts); at++)
		for (kinds = 0; kinds < PEER_KINDS * PEER_KINDS; kinds++) {
			peers[0] = peer_kind(kinds % PEER_KINDS, lasts[at][0]);
			peers[1] = peer_kind(kinds / PEER_KINDS, lasts[at][1]);
			for (f->peer_count = 0; f->peer_count <= 2; f->peer_count++)
				if (!input_right(f))
					return false;
		}
	return true;
}

static bool every_input(void)
{
	unsigned int flags, pref;

	for (flags = 0; flags < 32; flags++)
		for (pref = 1; pref <= 3; pref++) {
			struct zevpn_role_facts f = {
				.local = flags & 1,
				.bypass = flags & 2,
				.up = flags & 4,
				.delay = flags & 8,
				.originator = addr(flags & 16 ? 5 : 0),
				.df_pref = pref,
			};

			if (!every_two_peers(&f))
				return false;
		}
	return true;
}

/* Nine to twelve peers, one of another kind at each place, one more that leaves or not */
static bool many_peers(void)
{
	struct zevpn_role_peer peers[PEERS];
	struct zevpn_role_facts f = {
		.local = true,
		.up = true,
		.originator = addr(5),
		.df_pref = 2,
		.peers = peers,
	};
	unsigned int count, at, kind, away, i;

	for (count = 9; count <= PEERS; count++)
		for (at = 0; at < count; at++)
			for (kind = 0; kind < PEER_KINDS; kind++)
				for (away = 0; away <= count; away++) {
					/* the others are weaker */
					for (i = 0; i < count; i++)
						peers[i] = peer_kind(2 | 4, 20 + i);
					peers[at] = peer_kind(kind, 20 + at);
					if (away < count)
						peers[away].leaving = true;
					f.peer_count = count;
					if (!input_right(&f))
						return false;
				}
	return true;
}

/*
 * Nodes that see each other's routes: exactly one is the designated
 * forwarder, the one with the highest preference, then the lowest address.
 */
static bool one_forwarder(unsigned int count)
{
	static const uint8_t orders[][3] = { { 1, 2, 3 }, { 1, 3, 2 }, { 2, 1, 3 },
					     { 2, 3, 1 }, { 3, 1, 2 }, { 3, 2, 1 } };
	unsigned int order, prefs, i, j, n;

	for (order = 0; order < array_size(orders); order++)
		for (prefs = 0; prefs < 27; prefs++) {
			struct node nodes[3], best[3];
			unsigned int forwarders = 0;

			for (i = 0, j = prefs; i < 3; i++, j /= 3) {
				nodes[i].pref = 1 + j % 3;
				nodes[i].last = orders[order][i];
			}
			memcpy(best, nodes, sizeof(best));
			qsort(best, count, sizeof(best[0]), node_cmp);
			for (i = 0; i < count; i++) {
				struct zevpn_role_peer peers[2];
				struct zevpn_role_facts f = {
					.local = true,
					.up = true,
					.originator = addr(nodes[i].last),
					.df_pref = nodes[i].pref,
					.peers = peers,
				};
				struct zevpn_role_answer answer;

				for (j = 0, n = 0; j < count; j++) {
					if (j == i)
						continue;
					peers[n].vtep_ip = addr(nodes[j].last);
					peers[n].leaving = false;
					peers[n].es_route = true;
					peers[n].df_alg = EVPN_MH_DF_ALG_PREF;
					peers[n++].df_pref = nodes[j].pref;
				}
				f.peer_count = n;
				decide(&f, &answer);
				if (answer.role != ZEVPN_ROLE_DF)
					continue;
				forwarders++;
				if (nodes[i].last != best[0].last)
					return false;
			}
			if (forwarders != 1)
				return false;
		}
	return true;
}

static bool addresses_of_both_families(void)
{
	struct zevpn_role_peer peer = {
		.es_route = true,
		.df_alg = EVPN_MH_DF_ALG_PREF,
		.df_pref = 2,
	};
	struct zevpn_role_facts f = {
		.local = true,
		.up = true,
		.df_pref = 2,
		.peers = &peer,
		.peer_count = 1,
	};
	struct zevpn_role_answer here, there;

	str2ipaddr("2001:db8::1", &f.originator);
	str2ipaddr("2001:db8::2", &peer.vtep_ip);
	zevpn_role_decide(&f, &here);
	str2ipaddr("2001:db8::2", &f.originator);
	str2ipaddr("2001:db8::1", &peer.vtep_ip);
	zevpn_role_decide(&f, &there);
	return here.role == ZEVPN_ROLE_DF && there.role == ZEVPN_ROLE_NOT_DF &&
	       here.peer_count == 1 && there.peer_count == 1;
}

/* ---- the port ---- */

/* what surrounds the port: the facts, each peer absent or of a kind */
struct world {
	bool local, bypass, up, delay, ready, group;
	uint8_t peer[2];
	uint8_t bridge;
	/* the device, 0: the kernel has none */
	uint8_t device;
	/* what zebra holds, and what the kernel's port has */
	struct zevpn_role_answer role;
	struct zevpn_es_port told, kernel;
	uint32_t late_backup;
};

/* a peer: 0 absent, then without a route, weaker, stronger, another algorithm */
#define PEER_STATES 5
#define BRIDGES	    3
#define DEVICES	    3
#define WORLDS	    (64 * PEER_STATES * PEER_STATES * BRIDGES * DEVICES)
#define EVENTS	    (6 + 2 * PEER_STATES + BRIDGES + DEVICES)

static bool port_same(const struct zevpn_es_port *a, const struct zevpn_es_port *b)
{
	unsigned int i;

	for (i = 0; i < ES_VTEP_MAX_CNT; i++)
		if (addr_last(&a->peers[i]) != addr_last(&b->peers[i]))
			return false;
	return a->non_df == b->non_df && a->backup_nhg == b->backup_nhg &&
	       a->peer_count == b->peer_count;
}

/* zebra's work behind a change of the facts. refused: the dataplane drops what it is told. */
static bool world_settle(struct world *w, bool refused)
{
	static const struct zevpn_role_peer states[PEER_STATES] = {
		{},
		{ .df_alg = EVPN_MH_DF_ALG_PREF, .df_pref = 3 },
		{ .es_route = true, .df_alg = EVPN_MH_DF_ALG_PREF, .df_pref = 1 },
		{ .es_route = true, .df_alg = EVPN_MH_DF_ALG_PREF, .df_pref = 3 },
		{ .es_route = true, .df_alg = EVPN_MH_DF_ALG_SERVICE_CARVING, .df_pref = 1 },
	};
	struct zevpn_role_peer peers[2];
	struct zevpn_role_facts f = {
		.local = w->local,
		.bypass = w->bypass,
		.up = w->up,
		.delay = w->delay,
		.originator = addr(w->ready ? 5 : 0),
		.df_pref = 2,
		.peers = peers,
	};
	ifindex_t device = w->device, bridge = w->bridge;
	uint32_t backup = w->local && w->group ? 77 : 0;
	struct zevpn_es_port was = w->told;
	unsigned int i;
	bool tell;

	for (i = 0; i < 2; i++)
		if (w->peer[i]) {
			peers[f.peer_count] = states[w->peer[i]];
			peers[f.peer_count++].vtep_ip = addr(7 + i);
		}
	decide(&f, &w->role);

	if (fault == FAULT_BACKUP_LATE) {
		uint32_t late = w->late_backup;

		w->late_backup = backup;
		tell = zevpn_es_port_step(&w->told, &w->role, device, bridge, late);
	} else if (fault == FAULT_BRIDGE_KEEPS) {
		tell = zevpn_es_port_step(&w->told, &w->role, device, bridge ? 1 : 0, backup);
	} else if (fault == FAULT_DEVICE_KEEPS) {
		tell = zevpn_es_port_step(&w->told, &w->role, device ? 1 : 0, bridge, backup);
	} else {
		tell = zevpn_es_port_step(&w->told, &w->role, device, bridge, backup);
	}
	if (fault == FAULT_NEVER_AGAIN && was.bridge == w->told.bridge &&
	    was.port == w->told.port && was.peer_count)
		tell = false;
	if (tell && !refused)
		w->kernel = w->told;
	return tell;
}

/* the port of the kernel is what the segment is to have now */
static bool world_right(const struct world *w)
{
	struct zevpn_es_port want = {};
	bool filters = w->local && !w->bypass && w->ready;
	bool stronger = w->peer[0] >= 3 || w->peer[1] >= 3;

	if (!w->bridge || !w->device)
		return true;
	want.non_df = filters && (!w->up || w->delay || stronger);
	want.backup_nhg = w->local && w->group ? 77 : 0;
	if (filters && w->peer[0])
		want.peers[want.peer_count++] = addr(7);
	if (filters && w->peer[1])
		want.peers[want.peer_count++] = addr(8);
	return port_same(&want, &w->kernel);
}

static void world_event(struct world *w, unsigned int event)
{
	bool *const flags[] = { &w->local, &w->bypass, &w->up, &w->delay, &w->ready, &w->group };

	if (event < array_size(flags)) {
		*flags[event] = !*flags[event];
		return;
	}
	event -= array_size(flags);
	if (event < 2 * PEER_STATES) {
		w->peer[event / PEER_STATES] = event % PEER_STATES;
		return;
	}
	event -= 2 * PEER_STATES;
	if (event < BRIDGES) {
		if (w->bridge != event)
			memset(&w->kernel, 0, sizeof(w->kernel));
		w->bridge = event;
		return;
	}
	/* the kernel's device of the name is another one, zebra saw no end of the one before */
	event -= BRIDGES;
	if (w->device != event)
		memset(&w->kernel, 0, sizeof(w->kernel));
	w->device = event;
}

static unsigned long steps;

/* One event: the port is right behind it, and nothing is told that the dataplane has. */
static bool world_step(struct world *w, unsigned int event)
{
	struct zevpn_es_port before;
	bool told;

	steps++;
	world_event(w, event);
	before = w->kernel;
	told = world_settle(w, false);
	if (told && (!w->bridge || !w->device || port_same(&before, &w->kernel)))
		return false;
	return world_right(w);
}

static struct world world_nth(unsigned int n)
{
	struct world w = {
		.local = n & 1,
		.bypass = n & 2,
		.up = n & 4,
		.delay = n & 8,
		.ready = n & 16,
		.group = n & 32,
	};

	n /= 64;
	w.peer[0] = n % PEER_STATES;
	n /= PEER_STATES;
	w.peer[1] = n % PEER_STATES;
	n /= PEER_STATES;
	w.bridge = n % BRIDGES;
	w.device = n / BRIDGES;
	world_settle(&w, false);
	return w;
}

static bool two_events(void)
{
	unsigned int n, first, second;

	for (n = 0; n < WORLDS; n++) {
		struct world start = world_nth(n);

		if (fault != FAULT_BACKUP_LATE && !world_right(&start))
			return false;
		for (first = 0; first < EVENTS; first++) {
			struct world w = start;

			if (!world_step(&w, first))
				return false;
			for (second = 0; second < EVENTS; second++) {
				struct world next = w;

				if (!world_step(&next, second))
					return false;
			}
		}
	}
	return true;
}

/* What was refused is not repeated by itself, but the next that is told holds all of it. */
static bool refused_then_told(void)
{
	unsigned int n, first, second;

	for (n = 0; n < WORLDS; n++)
		for (first = 0; first < EVENTS; first++)
			for (second = 0; second < EVENTS; second++) {
				struct world w = world_nth(n);

				world_event(&w, first);
				world_settle(&w, true);
				world_event(&w, second);
				if (world_settle(&w, false) && !world_right(&w))
					return false;
			}
	return true;
}

/* The eleventh peer comes and goes: none is filtered between, the ten others are again behind it */
static bool eleventh_peer(void)
{
	struct zevpn_role_peer peers[11];
	struct zevpn_role_facts f = {
		.local = true,
		.up = true,
		.originator = addr(5),
		.df_pref = 2,
		.peers = peers,
	};
	struct zevpn_role_answer answer;
	struct zevpn_es_port told = {};
	unsigned int i;

	for (i = 0; i < 11; i++)
		peers[i] = peer_kind(2 | 4, 20 + i);
	f.peer_count = 10;
	decide(&f, &answer);
	if (!zevpn_es_port_step(&told, &answer, 1, 1, 0) || told.peer_count != 10)
		return false;
	f.peer_count = 11;
	decide(&f, &answer);
	if (!zevpn_es_port_step(&told, &answer, 1, 1, 0) || told.peer_count != 0 ||
	    addr_last(&told.peers[0]))
		return false;
	peers[3].leaving = true;
	decide(&f, &answer);
	return zevpn_es_port_step(&told, &answer, 1, 1, 0) && told.peer_count == 10 &&
	       addr_last(&told.peers[3]) == 24;
}

static bool reasons_told(void)
{
	return strmatch(zevpn_role_reason_text(ZEVPN_ROLE_REMOTE), "not local") &&
	       strmatch(zevpn_role_reason_text(ZEVPN_ROLE_BYPASS), "bypass") &&
	       strmatch(zevpn_role_reason_text(ZEVPN_ROLE_NOT_READY), "not ready") &&
	       strmatch(zevpn_role_reason_text(ZEVPN_ROLE_DOWN), "down") &&
	       strmatch(zevpn_role_reason_text(ZEVPN_ROLE_DELAY), "delay") &&
	       strmatch(zevpn_role_reason_text(ZEVPN_ROLE_ALGORITHM), "algorithm mismatch") &&
	       strmatch(zevpn_role_reason_text(ZEVPN_ROLE_ELECTED), "elected");
}

static bool two_nodes(void)
{
	return one_forwarder(2);
}

static bool three_nodes(void)
{
	return one_forwarder(3);
}

/* ---- the filters as a look shows them ---- */

#define IN  TC_FILTER_PARENT_CLSACT_INGRESS
#define OUT TC_FILTER_PARENT_CLSACT_EGRESS

/* The filter of a row, with the content zebra writes. vtep: addr(vtep) */
static struct zebra_tc_seen shown_row(enum zebra_tc_row row, enum tc_filter_parent hook,
				      uint8_t index, uint8_t vtep)
{
	struct zebra_tc_seen seen = {};
	struct zebra_tc_own own;
	struct ipaddr src = addr(vtep);

	assert(zebra_tc_own_make(&own, row, hook, index, &src));
	seen.key = own.key;
	seen.kind = own.kind;
	seen.content = own.content;
	if (own.content.act == ZEBRA_TC_ACT_MARK)
		seen.marks = zebra_tc_marks_of(own.content.mark_mask);
	return seen;
}

/* What a filter can do, use: a bit for each index below 32, all bits for every index. */
struct effect {
	bool mark;
	bool drop;
	bool clear;
	uint32_t use;
};

#define EVERYTHING { true, true, true, UINT32_MAX }

enum shown {
	SHOWN_MARKER,
	SHOWN_PEER_3,
	SHOWN_JUMP,
	SHOWN_BIAS_3,
	SHOWN_NON_DF,
	SHOWN_CLEAR,
	/* those zebra puts end here */
	SHOWN_NON_DF_AS_KNOWN,
	SHOWN_PEER_3_SAYS_4,
	SHOWN_PEER_3_PART,
	SHOWN_PEER_3_UNREADABLE,
	SHOWN_NON_DF_OTHER_MASK,
	SHOWN_CLEAR_MARKS,
	SHOWN_GATEWAY_DROP,
	SHOWNS,
};
#define SHOWN_PUTS SHOWN_NON_DF_AS_KNOWN

static const struct {
	/* on a device that is no bridge, on a bridge */
	struct effect plain;
	struct effect bridge;
} effects[SHOWNS] = {
	[SHOWN_MARKER] = { { .mark = true }, { .mark = true } },
	[SHOWN_PEER_3] = { { .mark = true, .use = 1 << 3 }, { .mark = true, .use = 1 << 3 } },
	[SHOWN_JUMP] = { { .drop = true }, { .drop = true } },
	[SHOWN_BIAS_3] = { { .drop = true, .use = 1 << 3 }, { .drop = true, .use = 1 << 3 } },
	[SHOWN_NON_DF] = { { .drop = true }, { .drop = true } },
	[SHOWN_CLEAR] = { { .clear = true }, { .clear = true } },
	[SHOWN_NON_DF_AS_KNOWN] = { { .drop = true }, { .drop = true } },
	[SHOWN_PEER_3_SAYS_4] = { { .mark = true, .use = 1 << 3 | 1 << 4 },
				  { .mark = true, .use = 1 << 3 | 1 << 4 } },
	[SHOWN_PEER_3_PART] = { EVERYTHING, EVERYTHING },
	[SHOWN_PEER_3_UNREADABLE] = { EVERYTHING, EVERYTHING },
	[SHOWN_NON_DF_OTHER_MASK] = { EVERYTHING, EVERYTHING },
	[SHOWN_CLEAR_MARKS] = { EVERYTHING, { false, true, true, UINT32_MAX } },
	[SHOWN_GATEWAY_DROP] = { {}, {} },
};

static struct zebra_tc_seen shown(enum shown what)
{
	struct zebra_tc_seen seen = {};

	switch (what) {
	case SHOWN_MARKER:
		return shown_row(ZEBRA_TC_ROW_MARKER, IN, 0, 0);
	case SHOWN_PEER_3:
	case SHOWN_PEER_3_SAYS_4:
	case SHOWN_PEER_3_PART:
	case SHOWN_PEER_3_UNREADABLE:
		seen = shown_row(ZEBRA_TC_ROW_PEER_MARKER, IN, 3, 31);
		if (what == SHOWN_PEER_3_SAYS_4)
			seen.content.mark = 0x84000000;
		if (what == SHOWN_PEER_3_PART) {
			seen.content.mark_mask = 0x03000000;
			seen.content.mark = 0x03000000;
			seen.marks = ZEBRA_TC_MARKS_UNREADABLE;
		}
		if (what == SHOWN_PEER_3_UNREADABLE) {
			seen.content.act = ZEBRA_TC_ACT_OTHER;
			seen.marks = ZEBRA_TC_MARKS_UNREADABLE;
		}
		return seen;
	case SHOWN_JUMP:
		return shown_row(ZEBRA_TC_ROW_JUMP, OUT, 0, 0);
	case SHOWN_BIAS_3:
		return shown_row(ZEBRA_TC_ROW_BIAS_DROP, OUT, 3, 0);
	case SHOWN_NON_DF:
	case SHOWN_NON_DF_AS_KNOWN:
	case SHOWN_NON_DF_OTHER_MASK:
		seen = shown_row(ZEBRA_TC_ROW_NON_DF_DROP, OUT, 0, 0);
		seen.unknown = what == SHOWN_NON_DF_AS_KNOWN;
		if (what == SHOWN_NON_DF_OTHER_MASK)
			seen.content.fw_mask = UINT32_MAX;
		return seen;
	case SHOWN_CLEAR:
	case SHOWN_CLEAR_MARKS:
		seen = shown_row(ZEBRA_TC_ROW_CLEAR, IN, 0, 0);
		if (what == SHOWN_CLEAR_MARKS)
			seen.content.mark = ZEBRA_TC_MARK_OVERLAY;
		return seen;
	case SHOWN_GATEWAY_DROP:
		seen.key.parent = IN;
		seen.key.pref = ZEBRA_TC_SVC_PREF;
		seen.key.protocol = TC_PROTOCOL_ALL;
		seen.key.handle = ZEBRA_TC_SVC_HANDLE_MIN;
		seen.kind = ZEBRA_TC_KIND_FLOWER;
		seen.content.match = ZEBRA_TC_MATCH_MAC;
		seen.content.mac.octet[5] = 1;
		seen.content.act = ZEBRA_TC_ACT_DROP;
		return seen;
	case SHOWNS:
		break;
	}
	return seen;
}

static struct zebra_tc_own own_of(enum shown what)
{
	struct zebra_tc_seen seen = shown(what);
	struct zebra_tc_own own = { .key = seen.key, .kind = seen.kind, .content = seen.content };

	return own;
}

static void look_shows(struct zebra_tc_look *look, struct zebra_tc_seen seen)
{
	zebra_tc_look_add(look, &seen);
}

/* ---- the evidence of a device ---- */

/* A wrong step around the function: what it is told, or what it leaves. */
static void evidence_step(struct zevpn_dp_evidence *e, const struct zevpn_dp_evidence_event *event)
{
	const struct zevpn_dp_evidence_dev *was = zevpn_dp_evidence_find(e, event->ifindex), *is;
	bool looked = was && was->looked && was->record == event->record;
	struct zevpn_dp_evidence_event wrong = *event;
	struct zebra_tc_look look = {};

	if (fault < FAULT_PUT_NOT_ENTERED || fault > FAULT_OLD_DROP_LATER) {
		zevpn_dp_evidence_step(e, event);
		return;
	}
	if (fault == FAULT_PUT_NOT_ENTERED && event->kind == ZEVPN_DP_EVIDENCE_PUT)
		return;
	if (fault == FAULT_DEVICE_STAYS && was && event->record)
		wrong.record = was->record;
	if (event->kind == ZEVPN_DP_EVIDENCE_LOOK) {
		look = *event->look;
		look.own = NULL;
		wrong.look = &look;
		if (fault == FAULT_FAILED_LOOK_EMPTIES && look.error) {
			look.error = 0;
			look.place = ZEBRA_TC_PLACE_NONE;
		}
		if (fault == FAULT_CLEAR_OF_BRIDGE_MARKS)
			wrong.bridge = false;
		if (fault == FAULT_CLEAR_ANYWHERE)
			wrong.bridge = true;
		for (unsigned int i = 0; i < darr_len(event->look->own); i++) {
			struct zebra_tc_seen own = event->look->own[i];

			if (fault == FAULT_PART_IS_NOTHING &&
			    own.marks == ZEBRA_TC_MARKS_UNREADABLE)
				continue;
			if (fault == FAULT_HANDLE_ALONE && own.id.row == ZEBRA_TC_ROW_PEER_MARKER &&
			    own.marks == ZEBRA_TC_MARKS_BYTE)
				own.content.mark = 0x80000000 | (uint32_t)own.id.index << 24;
			darr_push(look.own, own);
		}
	}
	zevpn_dp_evidence_step(e, &wrong);
	is = zevpn_dp_evidence_find(e, event->ifindex);
	if (is && fault == FAULT_OLD_DROP_NEVER)
		e->devs[is - e->devs].old_drop = false;
	if (is && fault == FAULT_OLD_DROP_LATER && looked && darr_len(look.own) &&
	    look.own[0].id.row == ZEBRA_TC_ROW_NON_DF_DROP)
		e->devs[is - e->devs].old_drop = true;
	darr_free(look.own);
}

static bool effect_same(const struct zevpn_dp_evidence_dev *dev, struct effect want)
{
	/* the index 0 is none */
	if (dev->mark != want.mark || dev->drop != want.drop || dev->clear != want.clear ||
	    (dev->use[0] | 1) != (want.use | 1))
		return false;
	for (size_t i = 1; i < array_size(dev->use); i++)
		if (dev->use[i] != (want.use == UINT32_MAX ? UINT32_MAX : 0))
			return false;
	return true;
}

/*
 * What has to be known of the device 7: which filters it could have, by the
 * last look that counts and the puts since, one by one and not summed up.
 */
struct ledger {
	bool here;
	int64_t record;
	bool seen;
	bool looked;
	bool old_drop;
	/* a bit for each enum shown */
	unsigned int plain;
	unsigned int bridge;
};

static struct effect ledger_effect(const struct ledger *l)
{
	struct effect sum = {}, all = EVERYTHING;

	if (!l->seen)
		return all;
	for (unsigned int i = 0; i < 2 * SHOWNS; i++) {
		const struct effect *one = i < SHOWNS ? &effects[i].plain
						      : &effects[i - SHOWNS].bridge;

		if (!CHECK_FLAG(i < SHOWNS ? l->plain : l->bridge, 1u << (i % SHOWNS)))
			continue;
		sum.mark |= one->mark;
		sum.drop |= one->drop;
		sum.clear |= one->clear;
		sum.use |= one->use;
	}
	return sum;
}

static bool ledger_empty(const struct ledger *l)
{
	return l->seen && !((l->plain | l->bridge) & ~(1u << SHOWN_GATEWAY_DROP));
}

enum answer {
	ANSWER_FAILED,
	ANSWER_NO_DEVICE,
	ANSWER_NO_QDISC,
	/* a filter alone, then two pairs */
	ANSWER_SHOWS,
	ANSWER_DROP_AND_MARKER = ANSWER_SHOWS + SHOWNS,
	ANSWER_DROP_AND_CLEAR,
	ANSWERS,
};

struct happening {
	enum zevpn_dp_evidence_event_kind kind;
	int64_t record;
	bool bridge;
	enum shown put;
	enum answer answer;
};

static unsigned int answer_shows(enum answer answer)
{
	if (answer == ANSWER_DROP_AND_MARKER)
		return 1u << SHOWN_NON_DF | 1u << SHOWN_MARKER;
	if (answer == ANSWER_DROP_AND_CLEAR)
		return 1u << SHOWN_NON_DF | 1u << SHOWN_CLEAR;
	return answer < ANSWER_SHOWS ? 0 : 1u << (answer - ANSWER_SHOWS);
}

static void ledger_write(struct ledger *l, const struct happening *h)
{
	const unsigned int drops = 1u << SHOWN_NON_DF | 1u << SHOWN_NON_DF_AS_KNOWN;
	unsigned int shows = answer_shows(h->answer);

	if (h->kind == ZEVPN_DP_EVIDENCE_ENDED) {
		l->record = 0;
		if (l->here && ledger_empty(l))
			*l = (struct ledger){};
		return;
	}
	/* a new device: nothing that was known holds */
	if (h->record && (!l->here || l->record != h->record)) {
		l->here = true;
		l->record = h->record;
		l->seen = false;
		return;
	}
	if (!l->here && h->kind == ZEVPN_DP_EVIDENCE_LOOK && h->answer == ANSWER_FAILED)
		return;
	if (!l->here)
		*l = (struct ledger){ .here = true };
	l->record = h->record;
	if (h->kind == ZEVPN_DP_EVIDENCE_PUT)
		l->plain |= 1u << h->put;
	if (h->kind != ZEVPN_DP_EVIDENCE_LOOK || h->answer == ANSWER_FAILED)
		return;
	l->old_drop = (shows & drops) && (l->old_drop || !l->looked);
	l->seen = true;
	l->looked = true;
	l->plain = h->bridge ? 0 : shows;
	l->bridge = h->bridge ? shows : 0;
	if (!h->record && ledger_empty(l))
		*l = (struct ledger){};
}

static struct zebra_tc_look answers[ANSWERS];

static void answers_make(void)
{
	for (unsigned int i = 0; i < ANSWERS; i++) {
		answers[i].ifindex = 7;
		answers[i].place = ZEBRA_TC_PLACE_CLSACT;
		if (i == ANSWER_FAILED)
			answers[i].error = EIO;
		if (i == ANSWER_NO_DEVICE)
			answers[i].place = ZEBRA_TC_PLACE_NO_DEVICE;
		if (i == ANSWER_NO_QDISC)
			answers[i].place = ZEBRA_TC_PLACE_NONE;
		for (unsigned int j = 0; j < SHOWNS; j++)
			if (CHECK_FLAG(answer_shows(i), 1u << j))
				look_shows(&answers[i], shown(j));
	}
}

static void happen(struct zevpn_dp_evidence *e, const struct happening *h)
{
	struct zebra_tc_own own = own_of(h->put);
	struct zevpn_dp_evidence_event event = {
		.kind = h->kind,
		.ifindex = 7,
		.record = h->record,
		.bridge = h->bridge,
		.look = &answers[h->answer],
		.own = &own,
	};

	evidence_step(e, &event);
}

static bool ledger_right(const struct ledger *l, const struct zevpn_dp_evidence *e)
{
	const struct zevpn_dp_evidence_dev *dev = zevpn_dp_evidence_find(e, 7);

	if (!l->here)
		return !dev && !darr_len(e->devs);
	return dev && dev->ifindex == 7 && dev->record == l->record && dev->seen == l->seen &&
	       dev->looked == l->looked && dev->old_drop == l->old_drop &&
	       effect_same(dev, ledger_effect(l));
}

static struct happening *happenings;

static void happenings_make(void)
{
	struct happening h;

	for (int64_t record = 0; record < 3; record++) {
		h = (struct happening){ ZEVPN_DP_EVIDENCE_LISTED, record };
		darr_push(happenings, h);
		h.kind = ZEVPN_DP_EVIDENCE_PUT;
		for (h.put = 0; h.put < SHOWN_PUTS; h.put++)
			darr_push(happenings, h);
		h = (struct happening){ ZEVPN_DP_EVIDENCE_LOOK, record };
		for (h.answer = 0; h.answer < ANSWERS; h.answer++) {
			h.bridge = false;
			darr_push(happenings, h);
			h.bridge = true;
			if (record)
				darr_push(happenings, h);
		}
	}
	h = (struct happening){ ZEVPN_DP_EVIDENCE_ENDED };
	darr_push(happenings, h);
}

static unsigned long evidences;

static bool evidence_from(const struct zevpn_dp_evidence *start, struct ledger l,
			  unsigned int depth)
{
	bool ok = true;

	for (unsigned int i = 0; ok && i < darr_len(happenings); i++) {
		struct zevpn_dp_evidence e = {};
		struct ledger next = l;

		if (darr_len(start->devs))
			darr_push(e.devs, start->devs[0]);
		happen(&e, &happenings[i]);
		ledger_write(&next, &happenings[i]);
		evidences++;
		ok = ledger_right(&next, &e) && (depth == 1 || evidence_from(&e, next, depth - 1));
		darr_free(e.devs);
	}
	return ok;
}

static bool evidence_three_events(void)
{
	const struct zevpn_dp_evidence none = {};

	return evidence_from(&none, (struct ledger){}, 3);
}

/* The events in their order, then what the device 7 can do. */
static bool evidence_after(const struct happening *h, unsigned int count, struct effect want,
			   bool old_drop)
{
	struct zevpn_dp_evidence e = {};
	const struct zevpn_dp_evidence_dev *dev;
	bool ok;

	for (unsigned int i = 0; i < count; i++)
		happen(&e, &h[i]);
	dev = zevpn_dp_evidence_find(&e, 7);
	ok = dev && effect_same(dev, want) && dev->old_drop == old_drop;
	darr_free(e.devs);
	return ok;
}

#define LISTED(r)      { ZEVPN_DP_EVIDENCE_LISTED, r }
#define PUT(what)      { ZEVPN_DP_EVIDENCE_PUT, 1, false, what }
#define LOOK(r, a)     { ZEVPN_DP_EVIDENCE_LOOK, r, false, 0, a }
#define BRIDGE_LOOK(a) { ZEVPN_DP_EVIDENCE_LOOK, 1, true, 0, a }
#define SHOWS(what)    (ANSWER_SHOWS + (what))

static const struct effect everything = EVERYTHING;
static const struct effect only_drop = { .drop = true };

/* The put is refused: nothing says so to the evidence, and the next look fails. */
static bool evidence_put_refused(void)
{
	const struct happening h[] = { LISTED(1), LOOK(1, ANSWER_NO_QDISC), PUT(SHOWN_PEER_3),
				       LOOK(1, ANSWER_FAILED) };

	return evidence_after(h, array_size(h), effects[SHOWN_PEER_3].plain, false);
}

static bool evidence_failed_look(void)
{
	const struct happening never[] = { LISTED(1), LOOK(1, ANSWER_FAILED) };
	const struct happening after[] = { LISTED(1), LOOK(1, SHOWS(SHOWN_BIAS_3)),
					   LOOK(1, ANSWER_FAILED) };

	return evidence_after(never, array_size(never), everything, false) &&
	       evidence_after(after, array_size(after), effects[SHOWN_BIAS_3].plain, false);
}

/* On a bridge it cannot mark, or it would wait for itself to go. */
static bool evidence_mark_at_clear(void)
{
	const struct happening bridge[] = { LISTED(1), BRIDGE_LOOK(SHOWS(SHOWN_CLEAR_MARKS)) };
	const struct happening bond[] = { LISTED(1), LOOK(1, SHOWS(SHOWN_CLEAR_MARKS)) };
	const struct happening none[] = { LISTED(0), LOOK(0, SHOWS(SHOWN_CLEAR_MARKS)) };
	const struct effect but_mark = { false, true, true, UINT32_MAX };

	return evidence_after(bridge, array_size(bridge), but_mark, false) &&
	       evidence_after(bond, array_size(bond), everything, false) &&
	       evidence_after(none, array_size(none), everything, false);
}

/* With and without the drop at the first good look, and the same from then on. */
static bool evidence_old_drop(void)
{
	const struct happening with[] = { LISTED(1), LOOK(1, ANSWER_FAILED),
					  LOOK(1, SHOWS(SHOWN_NON_DF)), PUT(SHOWN_NON_DF),
					  LOOK(1, SHOWS(SHOWN_NON_DF)) };
	const struct happening without[] = { LISTED(1), LOOK(1, ANSWER_FAILED),
					     LOOK(1, ANSWER_NO_QDISC), PUT(SHOWN_NON_DF),
					     LOOK(1, SHOWS(SHOWN_NON_DF)) };
	const struct happening gone[] = { LISTED(1), LOOK(1, SHOWS(SHOWN_NON_DF)),
					  LOOK(1, SHOWS(SHOWN_JUMP)), PUT(SHOWN_NON_DF),
					  LOOK(1, SHOWS(SHOWN_NON_DF)) };

	return evidence_after(with, array_size(with), only_drop, true) &&
	       evidence_after(without, array_size(without), only_drop, false) &&
	       evidence_after(gone, array_size(gone), only_drop, false);
}

/* The look was sent to the device before. */
static bool evidence_another_device(void)
{
	const struct happening h[] = { LISTED(1), LOOK(1, ANSWER_NO_QDISC), LISTED(1),
				       LOOK(2, ANSWER_NO_QDISC) };

	return evidence_after(h, array_size(h), everything, false);
}

/* Each device keeps what is known of it, wherever the others come in and go. */
static bool evidence_side_by_side(void)
{
	static const ifindex_t order[] = { 5, 9, 7, 3, 8 };
	const struct zebra_tc_look none = { .place = ZEBRA_TC_PLACE_NO_DEVICE };
	struct zevpn_dp_evidence e = {};
	bool ok = true;

	for (size_t i = 0; i < 2 * array_size(order); i++) {
		struct zevpn_dp_evidence_event event = {
			.kind = ZEVPN_DP_EVIDENCE_LOOK,
			.ifindex = order[i % array_size(order)],
			.look = i < array_size(order) ? &answers[SHOWS(i)] : &none,
		};

		evidence_step(&e, &event);
		for (size_t j = 0; j < array_size(order); j++) {
			const struct zevpn_dp_evidence_dev *dev = zevpn_dp_evidence_find(&e,
											 order[j]);

			/* they come in this order, then they go in it */
			if (j <= i && i < j + array_size(order))
				ok = ok && dev && effect_same(dev, effects[j].plain);
			else
				ok = ok && !dev;
		}
		for (unsigned int j = 1; j < darr_len(e.devs); j++)
			ok = ok && e.devs[j - 1].ifindex < e.devs[j].ifindex;
	}
	ok = ok && !darr_len(e.devs);
	darr_free(e.devs);
	return ok;
}

/* ---- the list of a pass ---- */

static bool list_is(const struct zevpn_dp_facts *facts, const struct zevpn_dp_evidence *e,
		    const ifindex_t *want, unsigned int count)
{
	ifindex_t *list = zevpn_dp_list(facts, e);
	bool ok = darr_len(list) == count;

	for (unsigned int i = 0; ok && i < count; i++)
		ok = list[i] == want[i];
	darr_free(list);
	return ok;
}

/*
 * The bridge 10 with the port 11 and the VXLAN devices 12 and 13, the port 21
 * of a segment without a bridge, the access port 31 in the bridge 30, the port
 * 41 that nobody knows the bridge of, and the VXLAN device 42 of no bridge.
 */
static bool list_devices(void)
{
	struct zevpn_dp_dev devs[] = {
		{ 10, 1, ZEVPN_DP_KIND_BRIDGE, true, 0 },
		{ 11, 2, ZEVPN_DP_KIND_BOND, true, 10 },
		{ 12, 3, ZEVPN_DP_KIND_VXLAN_SINGLE, true, 10 },
		{ 13, 4, ZEVPN_DP_KIND_VXLAN_UNKNOWN, true, 10 },
		{ 21, 5, ZEVPN_DP_KIND_BOND, true, 0 },
		{ 30, 6, ZEVPN_DP_KIND_BRIDGE, true, 0 },
		{ 31, 7, ZEVPN_DP_KIND_OTHER, true, 30 },
		{ 41, 8, ZEVPN_DP_KIND_BOND, false, 0 },
		{ 42, 9, ZEVPN_DP_KIND_VXLAN_SINGLE, true, 0 },
	};
	struct zevpn_dp_es ess[] = {
		{ .port = 41, .port_known = true }, { .port = 11, .port_known = true },
		{ .port = 21, .port_known = true }, { .port = 77 },
		{ .port = IFINDEX_INTERNAL },
	};
	const struct zevpn_dp_facts facts = { devs, array_size(devs), ess, array_size(ess) };
	const struct zevpn_dp_facts no_es = { devs, array_size(devs) };
	const ifindex_t segments[] = { 10, 11, 12, 13, 21, 41, 77 };
	const ifindex_t stray[] = { 7, 30, 31 };
	const ifindex_t both[] = { 7, 10, 11, 12, 13, 21, 30, 31, 41, 77 };
	/* not read yet, with a drop, and one that has nothing any more */
	const struct zevpn_dp_evidence_dev known[] = {
		{ .ifindex = 7 },
		{ .ifindex = 31, .seen = true, .drop = true },
		{ .ifindex = 42, .seen = true },
	};
	struct zevpn_dp_evidence none = {}, e = {};
	bool ok;

	for (size_t i = 0; i < array_size(known); i++)
		darr_push(e.devs, known[i]);
	if (fault == FAULT_PORT_LEFT_OUT)
		ess[2].port = IFINDEX_INTERNAL;
	if (fault == FAULT_BRIDGE_LEFT_OUT)
		devs[6].bridge = IFINDEX_INTERNAL;
	ok = list_is(&facts, &none, segments, array_size(segments)) &&
	     list_is(&no_es, &e, stray, array_size(stray)) &&
	     list_is(&facts, &e, both, array_size(both)) && list_is(&no_es, &none, NULL, 0);
	darr_free(e.devs);
	return ok;
}

/* ---- the indexes ---- */

#define SEC	1000000L
#define POOL	2
#define LONGEST 24

/* How a pass finds the indexes, a bit of used for each. */
struct found {
	/* the peers of the one segment: a bit for each of addr(31) to addr(33) */
	unsigned int peers;
	unsigned int used;
	/* a device was not read yet */
	bool unread;
};

/* The passes so far, and in which an index was held by a filter or by its peer. */
struct passes {
	unsigned int count;
	int64_t ended[LONGEST];
	unsigned int held[LONGEST];
};

static bool vtep_in(const struct ipaddr *vtep, unsigned int peers)
{
	return vtep->ipa_type == IPADDR_V4 && CHECK_FLAG(peers, 1u << (addr_last(vtep) - 31));
}

static struct zevpn_dp_evidence index_evidence(const struct found *f)
{
	struct zevpn_dp_evidence_dev dev = { .ifindex = 7, .seen = true, .use = { f->used } };
	struct zevpn_dp_evidence e = { .qdiscs = ZEVPN_DP_QDISCS_READ };

	darr_push(e.devs, dev);
	if (f->unread) {
		dev = (struct zevpn_dp_evidence_dev){ .ifindex = 8, .mark = true };
		memset(dev.use, 0xff, sizeof(dev.use));
		darr_push(e.devs, dev);
	}
	return e;
}

static int64_t index_step(struct zevpn_dp_indexes *t, const struct found *f, int64_t now,
			  const struct zebra_tc_look *looks, unsigned int look_count)
{
	struct zevpn_dp_es es = { .port = 1 };
	struct zevpn_dp_facts facts = { .ess = &es, .es_count = 1 };
	struct zevpn_dp_pass pass = { now - 1000, now, looks, look_count };
	struct zevpn_dp_evidence e;
	struct found wrong = *f;
	int64_t due;

	for (unsigned int i = 0; i < 3; i++)
		if (CHECK_FLAG(f->peers, 1u << i))
			es.role.peers[es.role.peer_count++] = addr(31 + i);
	if (fault == FAULT_UNREAD_FORGOTTEN)
		wrong.unread = false;
	if (fault == FAULT_UNREAD_USES_ALL && f->unread)
		wrong.used = UINT32_MAX;
	if (fault == FAULT_FILTER_FORGOTTEN)
		wrong.used = 0;
	e = index_evidence(&wrong);
	for (unsigned int i = 1; i <= t->pool; i++) {
		if (fault == FAULT_NO_REST && t->idx[i].free_since)
			t->idx[i].free_since = 1;
		if (fault == FAULT_ONE_PASS_RESTS && t->idx[i].free_since)
			t->idx[i].free_passes++;
	}
	due = zevpn_dp_index_step(t, &facts, &e, &pass);
	if (fault == FAULT_WAITS_FOR_HELD && !due && es.role.peer_count > 1)
		due = now + SEC;
	darr_free(e.devs);
	return due;
}

/* The first pass of those in a row that found the index free, -1: the last did not. */
static int free_from(const struct passes *p, unsigned int index)
{
	int from = -1;

	for (int i = p->count - 1; i >= 0 && !CHECK_FLAG(p->held[i], 1u << index); i--)
		from = i;
	return from;
}

static unsigned long index_passes;

static bool index_pass(struct zevpn_dp_indexes *t, struct passes *p, const struct found *f,
		       int64_t now)
{
	struct zevpn_dp_index before[POOL + 1];
	unsigned int i, waiting = 0, k = p->count, held = f->used;
	int64_t due, want = 0;
	int from[POOL + 1], given = -1;

	assert(k < LONGEST);
	memcpy(before, t->idx, sizeof(before));
	for (i = 1; i <= POOL; i++)
		if (vtep_in(&before[i].vtep, f->peers))
			held |= 1u << i;
	p->ended[k] = now;
	p->held[k] = held;
	p->count++;
	for (i = 1; i <= POOL; i++)
		from[i] = free_from(p, i);

	index_passes++;
	due = index_step(t, f, now, NULL, 0);

	for (i = 1; i <= POOL; i++) {
		const struct ipaddr *vtep = &t->idx[i].vtep;

		if (ipaddr_is_same(vtep, &before[i].vtep))
			continue;
		/* a new address: a peer, everything read, a second and two passes later */
		if (f->unread || !vtep_in(vtep, f->peers) || from[i] < 0 || from[i] + 2 > (int)k ||
		    now - p->ended[from[i]] < SEC)
			return false;
		p->held[k] |= 1u << i;
		given = MAX(given, from[i]);
	}
	if (t->idx[1].vtep.ipa_type && ipaddr_is_same(&t->idx[1].vtep, &t->idx[2].vtep))
		return false;
	for (i = 0; i < 3; i++) {
		struct ipaddr vtep = addr(31 + i);
		uint8_t index = zevpn_dp_index_of(t, &vtep);

		if (index && !ipaddr_is_same(&t->idx[index].vtep, &vtep))
			return false;
		if (CHECK_FLAG(f->peers, 1u << i) && !index)
			waiting++;
	}
	for (i = 1; i <= POOL; i++) {
		int64_t rested;

		if (CHECK_FLAG(p->held[k], 1u << i))
			continue;
		rested = p->ended[from[i]] + SEC;
		/* one that was free longer is given first, and none is kept back */
		if (from[i] < given ||
		    (waiting && !f->unread && from[i] + 2 <= (int)k && rested <= now))
			return false;
		rested = MAX(rested, now);
		want = want ? MIN(want, rested) : rested;
	}
	return due == (waiting && !f->unread ? want : 0);
}

static const struct {
	unsigned int count;
	int64_t apart;
} rhythms[] = { { 4, SEC / 10 }, { 2, SEC * 6 / 10 }, { 1, SEC * 11 / 10 } };

static const unsigned int peer_sets[] = { 0, 1, 1 | 2, 4, 2 | 4 };

static bool index_from(const struct zevpn_dp_indexes *start, const struct passes *p, int64_t now,
		       unsigned int depth)
{
	const unsigned int kinds = array_size(peer_sets) * 4 * 2 * array_size(rhythms);

	for (unsigned int n = 0; n < kinds; n++) {
		struct found f = {
			.peers = peer_sets[n % array_size(peer_sets)],
			.used = n / array_size(peer_sets) % 4 << 1,
			.unread = n / (4 * array_size(peer_sets)) % 2,
		};
		unsigned int rhythm = n / (8 * array_size(peer_sets));
		struct zevpn_dp_indexes t = *start;
		struct passes next = *p;
		int64_t at = now;

		for (unsigned int i = 0; i < rhythms[rhythm].count; i++) {
			at += rhythms[rhythm].apart;
			if (!index_pass(&t, &next, &f, at))
				return false;
		}
		if (depth > 1 && !index_from(&t, &next, at, depth - 1))
			return false;
	}
	return true;
}

static bool index_three_rhythms(void)
{
	const struct zevpn_dp_indexes none = { .pool = POOL };
	const struct passes p = {};

	return index_from(&none, &p, 1000 * SEC, 3);
}

/*
 * The delete of the last filter of the one free index takes 1.5 s. The pass
 * behind it is the first that finds the index free, and two quick ones do not
 * make up for the second.
 */
static bool index_slow_delete(void)
{
	const struct found shown_last = { .peers = 1 | 2, .used = 1 << 2 };
	const struct found gone = { .peers = 1 | 2 };
	struct zevpn_dp_indexes t = { .pool = POOL };
	const struct ipaddr second = addr(32);
	int64_t deleted = 1500 * SEC / 1000;
	bool ok;

	t.idx[1].vtep = addr(31);
	t.idx[2].vtep = addr(33);
	ok = index_step(&t, &shown_last, SEC, NULL, 0) == 0;
	ok = ok && index_step(&t, &gone, SEC + deleted, NULL, 0) == 2 * SEC + deleted;
	ok = ok && index_step(&t, &gone, SEC + deleted + 10000, NULL, 0) == 2 * SEC + deleted;
	ok = ok && index_step(&t, &gone, SEC + deleted + 20000, NULL, 0) == 2 * SEC + deleted;
	ok = ok && !zevpn_dp_index_of(&t, &second);
	ok = ok && index_step(&t, &gone, 2 * SEC + deleted, NULL, 0) == 0;
	return ok && zevpn_dp_index_of(&t, &second) == 2;
}

/* The markers two devices can show: the index and the last byte of the address. */
static const struct {
	uint8_t index;
	uint8_t vtep;
	/* the mark names the index 2 */
	bool says_2;
} markers[] = { { 1, 31 }, { 1, 32 }, { 2, 31 }, { 2, 32 }, { 1, 31, true } };

static struct zebra_tc_look marker_look(ifindex_t ifindex, unsigned int set)
{
	struct zebra_tc_look look = { .ifindex = ifindex, .place = ZEBRA_TC_PLACE_CLSACT };

	for (size_t i = 0; i < array_size(markers); i++) {
		struct zebra_tc_seen seen = shown_row(ZEBRA_TC_ROW_PEER_MARKER, IN,
						      markers[i].index, markers[i].vtep);

		if (!CHECK_FLAG(set, 1u << i))
			continue;
		if (markers[i].says_2)
			seen.content.mark = 0x82000000;
		look_shows(&look, seen);
	}
	return look;
}

/* The indexes have the addresses first and second (0: none) and see the markers. */
static bool taken_right(uint8_t first, uint8_t second, const struct zebra_tc_look looks[2],
			unsigned int set)
{
	struct zevpn_dp_indexes t = { .pool = POOL };
	const struct found f = { .used = 6 };
	uint8_t want[POOL + 1] = { 0, first, second };
	struct zevpn_dp_index *idx = t.idx;

	if (first)
		idx[1].vtep = addr(first);
	if (second)
		idx[2].vtep = addr(second);
	for (uint8_t i = 1; i <= POOL; i++) {
		bool a = CHECK_FLAG(set, 1u << (2 * i - 2)), b = CHECK_FLAG(set, 1u << (2 * i - 1));
		uint8_t vtep = a ? 31 : 32;

		if (!want[i] && a != b && want[1] != vtep && want[2] != vtep)
			want[i] = vtep;
	}
	index_step(&t, &f, SEC, looks, 2);
	if (fault == FAULT_KEEPS_ONE_OF_TWO && !first && (set & 3) == 3)
		idx[1].vtep = addr(31);
	return addr_last(&idx[1].vtep) == want[1] && addr_last(&idx[2].vtep) == want[2];
}

static bool index_taken_over(void)
{
	static const uint8_t table[][2] = { { 0, 0 },  { 31, 0 },  { 0, 31 },
					    { 33, 0 }, { 32, 31 }, { 33, 32 } };
	const unsigned int sets = 1u << array_size(markers);
	bool ok = true;

	for (unsigned int n = 0; ok && n < sets * sets; n++) {
		struct zebra_tc_look looks[2] = { marker_look(5, n % sets),
						  marker_look(6, n / sets) };

		for (size_t i = 0; i < array_size(table); i++)
			ok = ok &&
			     taken_right(table[i][0], table[i][1], looks, n % sets | n / sets);
		/* what a look that failed holds does not count */
		looks[0].error = EIO;
		ok = ok && taken_right(0, 0, looks, n / sets);
		zebra_tc_look_fini(&looks[0]);
		zebra_tc_look_fini(&looks[1]);
	}
	return ok;
}

/* While the read of the qdiscs is out nothing is given, and markers are taken over. */
static bool index_qdiscs_not_read(void)
{
	struct zevpn_dp_es es = { .port = 1, .role = { .peer_count = 2 } };
	const struct zevpn_dp_facts facts = { .ess = &es, .es_count = 1 };
	struct zebra_tc_look look = marker_look(5, 1);
	struct zevpn_dp_evidence e = { .qdiscs = ZEVPN_DP_QDISCS_FAILED };
	struct zevpn_dp_indexes t = { .pool = POOL };
	struct zevpn_dp_pass pass = { 0, SEC, &look, 1 };
	bool ok = true;

	es.role.peers[0] = addr(31);
	es.role.peers[1] = addr(32);
	for (unsigned int i = 0; i < 4; i++, pass.ended += SEC)
		ok = ok && !zevpn_dp_index_step(&t, &facts, &e, &pass) &&
		     addr_last(&t.idx[1].vtep) == 31 && !addr_last(&t.idx[2].vtep);
	e.qdiscs = ZEVPN_DP_QDISCS_READ;
	ok = ok && !zevpn_dp_index_step(&t, &facts, &e, &pass) && addr_last(&t.idx[2].vtep) == 32;
	/* more peers than can be filtered: none of them is one */
	es.role.peer_count = ES_VTEP_MAX_CNT + 1;
	t = (struct zevpn_dp_indexes){ .pool = POOL };
	pass.look_count = 0;
	for (unsigned int i = 0; i < 4; i++, pass.ended += SEC)
		ok = ok && !zevpn_dp_index_step(&t, &facts, &e, &pass) &&
		     !addr_last(&t.idx[1].vtep);
	zebra_tc_look_fini(&look);
	return ok;
}

/* ---- what is written behind a pass ---- */

/*
 * The bridge BR with the port PORT of a segment, the VXLAN devices VX and VX_2,
 * and the access port ACC. The peers addr(31) and addr(32) have the indexes 1
 * and 2. A case changes what it needs, then lets the looks into the evidence.
 */
enum { BR = 10, PORT = 11, VX = 12, VX_2 = 13, ACC = 14 };
#define DEVS 5

struct scene {
	struct zevpn_dp_dev devs[DEVS];
	struct zevpn_dp_es es;
	struct zebra_tc_look looks[DEVS];
	/* seen since the start, or this is its first look */
	bool looked[DEVS];
	struct zevpn_dp_indexes indexes;
	struct zevpn_dp_evidence evidence;
	struct zevpn_dp_loop loop;
	int64_t now;
};

static struct zebra_tc_look *look_of(struct scene *s, ifindex_t ifindex)
{
	return &s->looks[ifindex - BR];
}

static void show(struct scene *s, ifindex_t ifindex, enum zebra_tc_row row,
		 enum tc_filter_parent hook, uint8_t index, uint8_t vtep)
{
	look_shows(look_of(s, ifindex), shown_row(row, hook, index, vtep));
}

static void show_markers(struct scene *s, ifindex_t ifindex)
{
	show(s, ifindex, ZEBRA_TC_ROW_MARKER, IN, 0, 0);
	show(s, ifindex, ZEBRA_TC_ROW_PEER_MARKER, IN, 1, 31);
	show(s, ifindex, ZEBRA_TC_ROW_PEER_MARKER, IN, 2, 32);
}

static void show_clears(struct scene *s)
{
	show(s, BR, ZEBRA_TC_ROW_CLEAR, IN, 0, 0);
	show(s, BR, ZEBRA_TC_ROW_CLEAR, OUT, 0, 0);
}

static void show_port(struct scene *s)
{
	show(s, PORT, ZEBRA_TC_ROW_JUMP, OUT, 0, 0);
	show(s, PORT, ZEBRA_TC_ROW_BIAS_DROP, OUT, 1, 0);
	show(s, PORT, ZEBRA_TC_ROW_BIAS_DROP, OUT, 2, 0);
	show(s, PORT, ZEBRA_TC_ROW_NON_DF_DROP, OUT, 0, 0);
}

/* Every device has a clsact without a filter, and the start is over. */
static struct scene scene_bare(void)
{
	struct scene s = {
		.devs = { { BR, 1, ZEVPN_DP_KIND_BRIDGE, true },
			  { PORT, 2, ZEVPN_DP_KIND_BOND, true, BR },
			  { VX, 3, ZEVPN_DP_KIND_VXLAN_SINGLE, true, BR },
			  { VX_2, 4, ZEVPN_DP_KIND_VXLAN_SINGLE, true, BR },
			  { ACC, 5, ZEVPN_DP_KIND_OTHER, true, BR } },
		.es = { .port = PORT, .port_known = true, .peer_routed = true },
		.indexes = { .pool = ZEBRA_TC_INDEX_MAX },
		.evidence = { .qdiscs = ZEVPN_DP_QDISCS_READ },
		.loop = { .start_over = true, .phase = ZEVPN_DP_DECIDING },
		.now = 1000 * SEC,
	};

	s.es.role.role = ZEVPN_ROLE_NOT_DF;
	s.es.role.reason = ZEVPN_ROLE_ELECTED;
	s.es.role.peer_count = 2;
	s.es.role.peers[0] = addr(31);
	s.es.role.peers[1] = addr(32);
	s.indexes.idx[1].vtep = addr(31);
	s.indexes.idx[2].vtep = addr(32);
	for (unsigned int i = 0; i < DEVS; i++) {
		s.looks[i].ifindex = BR + i;
		s.looks[i].place = ZEBRA_TC_PLACE_CLSACT;
		s.looked[i] = true;
	}
	return s;
}

/* All filters are there. */
static struct scene scene_right(void)
{
	struct scene s = scene_bare();

	show_clears(&s);
	show_port(&s);
	show_markers(&s, VX);
	show_markers(&s, VX_2);
	return s;
}

static const struct zevpn_dp_dev *scene_dev(const struct scene *s, ifindex_t ifindex)
{
	return &s->devs[ifindex - BR];
}

/* A device without a kind that is known has no record. */
static void forget_record(struct scene *s, ifindex_t ifindex)
{
	s->devs[ifindex - BR].record = 0;
}

/* The looks go into the evidence. One that is no first look has a good one before it. */
static void scene_enter(struct scene *s)
{
	const struct zebra_tc_look empty = { .place = ZEBRA_TC_PLACE_NONE };

	for (unsigned int i = 0; i < DEVS; i++) {
		struct zevpn_dp_evidence_event event = {
			.kind = ZEVPN_DP_EVIDENCE_LISTED,
			.ifindex = BR + i,
			.record = s->devs[i].record,
			.bridge = s->devs[i].kind == ZEVPN_DP_KIND_BRIDGE && s->devs[i].record,
		};

		zevpn_dp_evidence_step(&s->evidence, &event);
		event.kind = ZEVPN_DP_EVIDENCE_LOOK;
		event.look = &empty;
		if (s->looked[i])
			zevpn_dp_evidence_step(&s->evidence, &event);
		event.look = &s->looks[i];
		zevpn_dp_evidence_step(&s->evidence, &event);
	}
}

static void scene_fini(struct scene *s)
{
	for (unsigned int i = 0; i < DEVS; i++)
		zebra_tc_look_fini(&s->looks[i]);
	darr_free(s->evidence.devs);
	zevpn_dp_loop_fini(&s->loop);
}

/* The view of the scene, with a wrong step before it: the evidence is a copy. */
struct seen_by {
	struct zevpn_dp_dev devs[DEVS];
	struct zevpn_dp_facts facts;
	struct zebra_tc_look looks[DEVS];
	struct zevpn_dp_pass pass;
	struct zevpn_dp_evidence evidence;
	struct zevpn_dp_loop loop;
	struct zevpn_dp_view view;
};

static void view_make(struct seen_by *v, const struct scene *s)
{
	memset(v, 0, sizeof(*v));
	for (unsigned int i = 0; i < DEVS; i++) {
		if (s->devs[i].record)
			v->devs[v->facts.dev_count++] = s->devs[i];
		v->looks[i] = s->looks[i];
		if (fault == FAULT_FAILED_LOOK_SHOWS_NONE)
			v->looks[i].error = 0;
	}
	v->facts.devs = v->devs;
	v->facts.ess = &s->es;
	v->facts.es_count = 1;
	v->pass = (struct zevpn_dp_pass){ s->now - 1000, s->now, v->looks, DEVS };
	v->evidence.qdiscs = s->evidence.qdiscs;
	for (unsigned int i = 0; i < darr_len(s->evidence.devs); i++) {
		darr_push(v->evidence.devs, s->evidence.devs[i]);
		if (fault == FAULT_CLEAR_AT_ONCE)
			v->evidence.devs[i].mark = false;
		if (fault == FAULT_EVERY_DROP_OLD)
			v->evidence.devs[i].old_drop = true;
	}
	v->loop = s->loop;
	if (fault == FAULT_NO_START)
		v->loop.start_over = true;
	v->view = (struct zevpn_dp_view){ &v->facts, &v->evidence, &s->indexes, &v->pass,
					  &v->loop };
}

static const char *device_name(ifindex_t ifindex)
{
	static const char *const names[] = { "br", "port", "vx", "vx2", "acc" };

	return ifindex < BR || ifindex >= BR + DEVS ? "?" : names[ifindex - BR];
}

/* "put port jump, del vx peer-marker 1", a clear with its hook */
static void plan_text(char *buf, size_t len, const struct zevpn_dp_plan *plan)
{
	static const char *const ops[] = { "put", "del", "clsact" };
	size_t at = 0;

	buf[0] = '\0';
	for (unsigned int i = 0; i < darr_len(plan->writes) && at < len; i++) {
		const struct zevpn_dp_write *w = &plan->writes[i];
		enum tc_filter_parent hook;
		struct zebra_tc_row_id id = zebra_tc_row_of(&w->own.key, w->own.kind, false, &hook);

		at += snprintfrr(buf + at, len - at, "%s%s %s", i ? ", " : "", ops[w->op],
				 device_name(w->ifindex));
		if (w->op == ZEVPN_DP_CLSACT || at >= len)
			continue;
		at += snprintfrr(buf + at, len - at, " %s", zebra_tc_row2str(id.row));
		if (id.index && at < len)
			at += snprintfrr(buf + at, len - at, " %u", id.index);
		if (id.row == ZEBRA_TC_ROW_CLEAR && at < len)
			at += snprintfrr(buf + at, len - at, " %s", hook == IN ? "in" : "out");
	}
}

/* The plan for the scene, which goes with it, is want. */
static bool plan_is(struct scene *s, const char *want)
{
	struct zevpn_dp_plan plan;
	struct seen_by v;
	char text[1024];
	bool ok;

	scene_enter(s);
	view_make(&v, s);
	zevpn_dp_decide(&plan, &v.view, s->now);
	plan_text(text, sizeof(text), &plan);
	ok = strmatch(text, want);
	if (!ok && fault == FAULT_NONE)
		printf("  want: %s\n  plan: %s\n", want, text);
	zevpn_dp_plan_fini(&plan);
	darr_free(v.evidence.devs);
	scene_fini(s);
	return ok;
}

static bool plan_steps_in(void)
{
	struct scene right = scene_right(), bare = scene_bare(), clears = scene_bare(),
		     none = scene_bare();
	bool ok = plan_is(&right, "");

	for (unsigned int i = 0; i < DEVS; i++)
		none.looks[i].place = ZEBRA_TC_PLACE_NONE;
	/* the VXLAN devices need one when the clears are there */
	ok = plan_is(&none, "clsact br, clsact port") && ok;
	ok = plan_is(&bare,
		     "put br clear in, put br clear out, put port jump, put port bias-drop 1, put port bias-drop 2, put port non-df-drop") &&
	     ok;
	show_clears(&clears);
	show_port(&clears);
	look_of(&clears, VX_2)->place = ZEBRA_TC_PLACE_NONE;
	return plan_is(&clears,
		       "put vx marker, put vx peer-marker 1, put vx peer-marker 2, clsact vx2") &&
	       ok;
}

/* The clear at the ingress of the bridge writes a mark. */
static void damage_clear(struct scene *s)
{
	look_of(s, BR)->own[0].content.mark = ZEBRA_TC_MARK_OVERLAY;
}

#define NO_MARKERS                                                                                \
	"del vx marker, del vx peer-marker 1, del vx peer-marker 2, del vx2 marker, del vx2 peer-marker 1, del vx2 peer-marker 2"

/* The markers go before a broken clear, and the clear comes before them. */
static bool plan_broken_clear(void)
{
	struct scene s = scene_right(), missing = scene_right(), unmarked = scene_bare(),
		     unread = scene_bare(), lost = scene_bare();
	bool ok;

	damage_clear(&s);
	ok = plan_is(&s, NO_MARKERS);
	darr_remove(look_of(&missing, BR)->own, 1);
	ok = plan_is(&missing, "put br clear out, " NO_MARKERS) && ok;
	show_clears(&unmarked);
	show_port(&unmarked);
	damage_clear(&unmarked);
	ok = plan_is(&unmarked, "del br clear in") && ok;

	/* a device nobody has read, and one nobody knows the bridge of */
	show_clears(&unread);
	show_port(&unread);
	damage_clear(&unread);
	unread.looked[ACC - BR] = false;
	look_of(&unread, ACC)->error = EIO;
	ok = plan_is(&unread, "") && ok;
	show_clears(&lost);
	show_port(&lost);
	damage_clear(&lost);
	show(&lost, VX_2, ZEBRA_TC_ROW_MARKER, IN, 0, 0);
	lost.devs[VX_2 - BR].bridge_known = false;
	return plan_is(&lost, "") && ok;
}

/* It waits for nobody there: no mark of the bridge comes by it. */
static bool plan_clear_elsewhere(void)
{
	struct scene s = scene_right(), start = scene_right(), acc = scene_right(),
		     no_record = scene_right();
	bool ok;

	show(&s, VX_2, ZEBRA_TC_ROW_CLEAR, IN, 0, 0);
	ok = plan_is(&s, "del vx2 clear in");
	show(&start, VX_2, ZEBRA_TC_ROW_CLEAR, OUT, 0, 0);
	start.loop.start_over = false;
	ok = plan_is(&start, "del vx2 clear out") && ok;
	show(&acc, ACC, ZEBRA_TC_ROW_CLEAR, IN, 0, 0);
	look_of(&acc, ACC)->own[0].content.mark = ZEBRA_TC_MARK_OVERLAY;
	ok = plan_is(&acc, "del acc clear in") && ok;
	show(&no_record, ACC, ZEBRA_TC_ROW_CLEAR, IN, 0, 0);
	forget_record(&no_record, ACC);
	return plan_is(&no_record, "") && ok;
}

static bool plan_gateway_drop(void)
{
	struct scene s = scene_right(), start = scene_right();
	struct zebra_tc_seen damaged = shown(SHOWN_GATEWAY_DROP);

	damaged.content.match = ZEBRA_TC_MATCH_ALL;
	look_shows(look_of(&s, VX), shown(SHOWN_GATEWAY_DROP));
	look_shows(look_of(&s, ACC), damaged);
	look_shows(look_of(&s, BR), damaged);
	darr_setlen(look_of(&s, PORT)->own, 3);
	start.loop.start_over = false;
	look_shows(look_of(&start, PORT), damaged);
	return plan_is(&start, "") && plan_is(&s, "put port non-df-drop");
}

/* A drop of an earlier run says that the node was not DF, one of this run does not. */
static bool plan_start_drop(void)
{
	struct scene old = scene_right(), young = scene_right(), over = scene_right();
	bool ok;

	old.es.role.role = ZEVPN_ROLE_DF;
	young.es = old.es;
	over.es = old.es;
	old.loop.start_over = false;
	old.looked[PORT - BR] = false;
	ok = plan_is(&old, "");
	young.loop.start_over = false;
	ok = plan_is(&young, "del port non-df-drop") && ok;
	over.looked[PORT - BR] = false;
	return plan_is(&over, "del port non-df-drop") && ok;
}

/* Before the segment is configured: all of it stays but what does harm. */
static bool plan_start_unwanted(void)
{
	struct scene s = scene_right(), harm = scene_bare(), over = scene_right();
	bool ok;

	s.es.port = IFINDEX_INTERNAL;
	s.loop.start_over = false;
	s.looked[PORT - BR] = false;
	harm.es.port = IFINDEX_INTERNAL;
	harm.loop.start_over = false;
	show(&harm, VX, ZEBRA_TC_ROW_MARKER, IN, 0, 0);
	show(&harm, ACC, ZEBRA_TC_ROW_MARKER, IN, 0, 0);
	show(&harm, PORT, ZEBRA_TC_ROW_NON_DF_DROP, OUT, 0, 0);
	look_of(&harm, PORT)->own[0].content.fw_mask = UINT32_MAX;
	/* no clear in the bridge, no such row on a port, another content */
	ok = plan_is(&harm, "del port non-df-drop, del vx marker, del acc marker");
	ok = plan_is(&s, "") && ok;
	over.es.port = IFINDEX_INTERNAL;
	return plan_is(&over,
		       "del port jump, del port bias-drop 1, del port bias-drop 2, del port non-df-drop, " NO_MARKERS) &&
	       ok;
}

/* No look at the bridge says nothing about its clears: the markers stay as they are. */
static bool plan_bridge_unread(void)
{
	struct scene s = scene_right(), bare = scene_bare(), no_es = scene_right();
	bool ok;

	look_of(&s, BR)->error = EIO;
	look_of(&s, VX)->own[1].content.tunnel_src = addr(77);
	ok = plan_is(&s, "");
	look_of(&bare, BR)->error = EIO;
	show_port(&bare);
	ok = plan_is(&bare, "") && ok;
	/* a bridge without a segment needs no look for it */
	look_of(&no_es, BR)->error = EIO;
	no_es.es.role.reason = ZEVPN_ROLE_BYPASS;
	no_es.es.role.role = ZEVPN_ROLE_DF;
	no_es.es.role.peer_count = 0;
	return plan_is(&no_es,
		       "del port jump, del port bias-drop 1, del port bias-drop 2, del port non-df-drop, " NO_MARKERS) &&
	       ok;
}

static bool plan_not_there(void)
{
	struct scene unread = scene_bare(), gone = scene_bare(), shared = scene_bare(),
		     plain = scene_bare(), marked = scene_right();
	bool ok;

	show_clears(&unread);
	show_markers(&unread, VX);
	show_markers(&unread, VX_2);
	look_of(&unread, PORT)->error = EBADMSG;
	ok = plan_is(&unread, "");
	show_clears(&gone);
	show_markers(&gone, VX_2);
	show_port(&gone);
	look_of(&gone, VX)->place = ZEBRA_TC_PLACE_NO_DEVICE;
	ok = plan_is(&gone, "") && ok;
	show_clears(&shared);
	show_markers(&shared, VX);
	show_markers(&shared, VX_2);
	look_of(&shared, PORT)->shared_egress = true;
	ok = plan_is(&shared, "") && ok;
	/* a drop there takes what arrives, also a wanted one and in the start */
	show_clears(&plain);
	show_markers(&plain, VX);
	show_markers(&plain, VX_2);
	look_of(&plain, PORT)->place = ZEBRA_TC_PLACE_INGRESS;
	show(&plain, PORT, ZEBRA_TC_ROW_NON_DF_DROP, OUT, 0, 0);
	plain.loop.start_over = false;
	plain.looked[PORT - BR] = false;
	ok = plan_is(&plain, "del port non-df-drop") && ok;
	/* a marker is right there, and none is put there */
	look_of(&marked, VX)->place = ZEBRA_TC_PLACE_INGRESS;
	darr_remove(look_of(&marked, VX)->own, 2);
	return plan_is(&marked, "") && ok;
}

/* An address under a second index keeps the first one out. */
static bool plan_makes_room(void)
{
	struct scene s = scene_right(), start = scene_right();
	bool ok;

	darr_setlen(look_of(&s, VX)->own, 2);
	show(&s, VX, ZEBRA_TC_ROW_PEER_MARKER, IN, 7, 32);
	ok = plan_is(&s, "del vx peer-marker 7");
	darr_setlen(look_of(&start, VX)->own, 2);
	show(&start, VX, ZEBRA_TC_ROW_PEER_MARKER, IN, 7, 32);
	show(&start, PORT, ZEBRA_TC_ROW_BIAS_DROP, OUT, 7, 0);
	start.loop.start_over = false;
	return plan_is(&start, "del port bias-drop 7, del vx peer-marker 7") && ok;
}

/* In the start: the peers of the run before are not back, and an index has two. */
static bool plan_start_indexes(void)
{
	struct scene s = scene_right();

	s.es.role.peer_count = 0;
	s.loop.start_over = false;
	s.indexes.idx[2] = (struct zevpn_dp_index){};
	look_of(&s, VX_2)->own[2].content.tunnel_src = addr(33);
	return plan_is(&s, "del port bias-drop 2, del vx peer-marker 2, del vx2 peer-marker 2");
}

static bool plan_unknown_facts(void)
{
	struct scene port = scene_right(), mode = scene_right(), rename = scene_right();
	bool ok;

	/* the bridge has no port of a segment then: its marks go, then its clears */
	port.devs[PORT - BR].bridge_known = false;
	ok = plan_is(&port, NO_MARKERS);
	mode.devs[VX - BR].kind = ZEVPN_DP_KIND_VXLAN_UNKNOWN;
	ok = plan_is(&mode, "") && ok;
	rename.es.port_known = false;
	return plan_is(&rename, NO_MARKERS) && ok;
}

static bool plan_other_wishes(void)
{
	struct scene many = scene_right(), per_vni = scene_right(), as_known = scene_right(),
		     new_peer = scene_right(), moved = scene_right();
	bool ok;

	many.es.role.peer_count = ES_VTEP_MAX_CNT + 1;
	ok = plan_is(&many,
		     "del port bias-drop 1, del port bias-drop 2, del vx peer-marker 1, del vx peer-marker 2, del vx2 peer-marker 1, del vx2 peer-marker 2");
	per_vni.devs[VX_2 - BR].kind = ZEVPN_DP_KIND_VXLAN_PER_VNI;
	ok = plan_is(&per_vni, "del vx2 marker, del vx2 peer-marker 1, del vx2 peer-marker 2") &&
	     ok;
	look_of(&as_known, PORT)->own[0].unknown = true;
	look_of(&as_known, BR)->own[0].unknown = true;
	ok = plan_is(&as_known, "") && ok;
	/* it has no index yet */
	new_peer.es.role.peers[new_peer.es.role.peer_count++] = addr(33);
	ok = plan_is(&new_peer, "") && ok;
	/* it left the bridge during the pass */
	moved.devs[VX - BR].bridge = IFINDEX_INTERNAL;
	return plan_is(&moved, "del vx marker, del vx peer-marker 1, del vx peer-marker 2") && ok;
}

/* The device is under a hold for 10 s, its last try was a second ago or less. */
static bool plan_held(ifindex_t ifindex, int64_t tried_ago, bool facts_changed, const char *want,
		      int64_t due)
{
	struct zevpn_dp_loop_dev held = { .ifindex = ifindex, .tries = 9 };
	struct scene s = scene_right();
	struct zevpn_dp_plan plan;
	struct seen_by v;
	char text[1024];
	bool ok;

	darr_setlen(look_of(&s, BR)->own, 1);
	darr_setlen(look_of(&s, PORT)->own, 3);
	held.last_try = s.now - tried_ago;
	held.hold = 10 * SEC;
	held.held_until = held.last_try + held.hold;
	held.tried_for.dev = *scene_dev(&s, ifindex);
	if (facts_changed)
		held.tried_for.dev.record = 77;
	darr_push(s.loop.devs, held);
	scene_enter(&s);
	view_make(&v, &s);
	zevpn_dp_decide(&plan, &v.view, s.now);
	plan_text(text, sizeof(text), &plan);
	/* the four devices need something, held or not */
	ok = strmatch(text, want) && plan.held_until == (due ? held.last_try + due : 0) &&
	     darr_len(plan.needing) == 4;
	if (!ok && fault == FAULT_NONE)
		printf("  want: %s\n  plan: %s\n", want, text);
	zevpn_dp_plan_fini(&plan);
	darr_free(v.evidence.devs);
	scene_fini(&s);
	return ok;
}

static bool plan_holds(void)
{
	const char *const all = "put br clear out, put port non-df-drop, " NO_MARKERS;
	const char *const no_port = "put br clear out, " NO_MARKERS;
	const char *const no_vx =
		"put br clear out, put port non-df-drop, del vx2 marker, del vx2 peer-marker 1, del vx2 peer-marker 2";

	return plan_held(PORT, SEC / 2, false, no_port, 10 * SEC) &&
	       plan_held(PORT, 10 * SEC, false, all, 0) &&
	       plan_held(PORT, SEC / 2, true, all, 0) &&
	       plan_held(VX, SEC / 2, false, no_vx, SEC) && plan_held(VX, SEC, false, all, 0);
}

/* Until the qdiscs are read any device could mark. */
static bool plan_qdiscs_not_read(void)
{
	struct scene s = scene_bare(), over = scene_right();
	bool ok;

	show_clears(&s);
	show_port(&s);
	damage_clear(&s);
	s.evidence.qdiscs = ZEVPN_DP_QDISCS_FAILED;
	ok = plan_is(&s, "");
	over.es.port = IFINDEX_INTERNAL;
	over.evidence.qdiscs = ZEVPN_DP_QDISCS_ASKED;
	return plan_is(&over,
		       "del port jump, del port bias-drop 1, del port bias-drop 2, del port non-df-drop, " NO_MARKERS) &&
	       ok;
}

/* the fault breaks the check that is there for it */
static void check_fault(const char *name, enum fault planted, bool (*rows)(void))
{
	bool ok;

	fault = planted;
	ok = rows();
	fault = FAULT_NONE;
	check(name, !ok);
}

int main(void)
{
	answers_make();
	happenings_make();

	check("role: every input with up to two peers", every_input());
	check("role: nine to twelve peers", many_peers());
	check("role: two nodes, one forwards", two_nodes());
	check("role: three nodes, one forwards", three_nodes());
	check("role: IPv6 addresses", addresses_of_both_families());
	check("role: the texts of the reasons", reasons_told());
	check("port: every two events from every state", two_events());
	check("port: a message that was refused", refused_then_told());
	check("port: the eleventh peer comes and goes", eleventh_peer());
	check("evidence: every three events", evidence_three_events());
	check("evidence: a put that is refused stays", evidence_put_refused());
	check("evidence: a look that failed keeps it", evidence_failed_look());
	check("evidence: a mark at the key of a clear", evidence_mark_at_clear());
	check("evidence: a drop of an earlier run", evidence_old_drop());
	check("evidence: another device under the number", evidence_another_device());
	check("evidence: devices beside each other", evidence_side_by_side());
	check("list: segments and what could do something", list_devices());
	check("index: every three rhythms of passes", index_three_rhythms());
	check("index: a delete that takes 1.5 s", index_slow_delete());
	check("index: taken over from markers", index_taken_over());
	check("index: the qdiscs are not read", index_qdiscs_not_read());
	check("plan: the filters come in", plan_steps_in());
	check("plan: a broken clear", plan_broken_clear());
	check("plan: a clear on a device that is no bridge", plan_clear_elsewhere());
	check("plan: a gateway's drop stays", plan_gateway_drop());
	check("plan: the drop of the run before, in the start", plan_start_drop());
	check("plan: what nobody wants yet, in the start", plan_start_unwanted());
	check("plan: the indexes of the run before", plan_start_indexes());
	check("plan: the bridge cannot be read", plan_bridge_unread());
	check("plan: a device where nothing can be put", plan_not_there());
	check("plan: a filter that keeps another out", plan_makes_room());
	check("plan: facts nobody knows", plan_unknown_facts());
	check("plan: other wishes", plan_other_wishes());
	check("plan: holds", plan_holds());
	check("plan: the qdiscs are not read", plan_qdiscs_not_read());
	printf("%lu inputs, %lu steps, %lu evidence events, %lu index passes\n", inputs, steps,
	       evidences, index_passes);

	check_fault("fault: the address comparison is turned round, two nodes",
		    FAULT_ADDRESS_TURNED, two_nodes);
	check_fault("fault: the address comparison is turned round, three nodes",
		    FAULT_ADDRESS_TURNED, three_nodes);
	check_fault("fault: only the first peer is looked at", FAULT_FIRST_PEER_ALONE, every_input);
	check_fault("fault: only ten peers are looked at", FAULT_TEN_VOTE, many_peers);
	check_fault("fault: a peer that leaves votes", FAULT_LEAVING_VOTES, every_input);
	check_fault("fault: a peer without an ES route votes", FAULT_NO_ROUTE_VOTES, every_input);
	check_fault("fault: bypass keeps the filters", FAULT_BYPASS_FILTERS, two_events);
	check_fault("fault: a port that is down is open", FAULT_DOWN_OPEN, two_events);
	check_fault("fault: the backup group is told one change late", FAULT_BACKUP_LATE,
		    two_events);
	check_fault("fault: another bridge is not seen", FAULT_BRIDGE_KEEPS, two_events);
	check_fault("fault: another device is not seen", FAULT_DEVICE_KEEPS, two_events);
	check_fault("fault: a port with peers is not told again", FAULT_NEVER_AGAIN, two_events);
	check_fault("fault: a put is not entered", FAULT_PUT_NOT_ENTERED, evidence_put_refused);
	check_fault("fault: a look that failed empties the evidence", FAULT_FAILED_LOOK_EMPTIES,
		    evidence_failed_look);
	check_fault("fault: a new device keeps the evidence of the old", FAULT_DEVICE_STAYS,
		    evidence_another_device);
	check_fault("fault: a part of the mark's byte counts as nothing", FAULT_PART_IS_NOTHING,
		    evidence_three_events);
	check_fault("fault: the mark of a peer marker is not read", FAULT_HANDLE_ALONE,
		    evidence_three_events);
	check_fault("fault: a mark at a bridge's clear marks", FAULT_CLEAR_OF_BRIDGE_MARKS,
		    evidence_mark_at_clear);
	check_fault("fault: a mark at an access port's clear is a clear", FAULT_CLEAR_ANYWHERE,
		    evidence_mark_at_clear);
	check_fault("fault: no drop is of an earlier run", FAULT_OLD_DROP_NEVER, evidence_old_drop);
	check_fault("fault: a later look makes a drop an old one", FAULT_OLD_DROP_LATER,
		    evidence_old_drop);
	check_fault("fault: a port without a bridge is not asked", FAULT_PORT_LEFT_OUT,
		    list_devices);
	check_fault("fault: the bridge of a stray filter is not asked", FAULT_BRIDGE_LEFT_OUT,
		    list_devices);
	check_fault("fault: a device that was never read is forgotten", FAULT_UNREAD_FORGOTTEN,
		    index_three_rhythms);
	check_fault("fault: a device that was never read starts the rest anew",
		    FAULT_UNREAD_USES_ALL, index_three_rhythms);
	check_fault("fault: an index is free when its peer goes", FAULT_FILTER_FORGOTTEN,
		    index_three_rhythms);
	check_fault("fault: an index does not rest", FAULT_NO_REST, index_slow_delete);
	check_fault("fault: one pass is enough for the rest", FAULT_ONE_PASS_RESTS,
		    index_three_rhythms);
	check_fault("fault: an index that is held is waited for", FAULT_WAITS_FOR_HELD,
		    index_three_rhythms);
	check_fault("fault: the index keeps one of two addresses", FAULT_KEEPS_ONE_OF_TWO,
		    index_taken_over);
	check_fault("fault: a clear does not wait for the markers", FAULT_CLEAR_AT_ONCE,
		    plan_broken_clear);
	check_fault("fault: the start holds nothing", FAULT_NO_START, plan_start_drop);
	check_fault("fault: the start holds the drop of this run", FAULT_EVERY_DROP_OLD,
		    plan_start_drop);
	check_fault("fault: a look that failed shows no clear", FAULT_FAILED_LOOK_SHOWS_NONE,
		    plan_bridge_unread);

	for (unsigned int i = 0; i < ANSWERS; i++)
		zebra_tc_look_fini(&answers[i]);
	darr_free(happenings);
	return failed;
}
