// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The role of a node on an Ethernet segment and what the segment's port is
 * told (zebra/zebra_evpn_mh_dp_fsm.c).
 *
 * The role is computed for every input with up to two peers, for ten and
 * eleven peers, and for two and three nodes that look at each other. The
 * port is driven through every sequence of two events from every state, also
 * with a message the dataplane refuses. What has to be is said by rules of
 * this file, which sort the nodes where the function walks them.
 *
 * Faults: each is one wrong step around a function. It has to break a check,
 * or the checks see less than they say.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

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
	check("role: every input with up to two peers", every_input());
	check("role: nine to twelve peers", many_peers());
	check("role: two nodes, one forwards", two_nodes());
	check("role: three nodes, one forwards", three_nodes());
	check("role: IPv6 addresses", addresses_of_both_families());
	check("role: the texts of the reasons", reasons_told());
	check("port: every two events from every state", two_events());
	check("port: a message that was refused", refused_then_told());
	check("port: the eleventh peer comes and goes", eleventh_peer());
	printf("%lu inputs, %lu steps\n", inputs, steps);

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
	return failed;
}
