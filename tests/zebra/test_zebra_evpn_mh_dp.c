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
	FAULT_LEAVING_FILTERED,
	FAULT_NO_ROUTE_FILTERED,
	FAULT_BYPASS_FILTERS,
	FAULT_BYPASS_ASKS,
	FAULT_DOWN_OPEN,
	FAULT_NO_EVI_OPEN,
	FAULT_ONE_IS_ALL,
	FAULT_SOME_IS_NONE,
	FAULT_KEPT_IS_SAID,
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
	FAULT_BIAS_NEVER_OLD,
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
	FAULT_ONE_WORD_IS_ALL,
	FAULT_WORDS_NEVER_ALL,
	FAULT_FAILED_LOOK_SHOWS_NONE,
	FAULT_NEWCOMER_IGNORED,
	/* the loop */
	FAULT_LOOK_BESIDE_WRITE,
	FAULT_LOOK_SETS_BACK,
	FAULT_HOLD_WITHOUT_END,
	FAULT_BELL_MOVES_PERIOD,
	FAULT_START_UNCONFIGURED,
	FAULT_START_NO_PEERS,
	FAULT_START_FOR_GOOD,
	FAULT_REFUSED_IS_FORGOTTEN,
	/* the verdict */
	FAULT_CHANGE_BACK_IS_NONE,
	FAULT_ACCESS_PORT_LEFT_OUT,
	FAULT_FOREIGN_LEFT_OUT,
	FAULT_WAIT_ANEW,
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
		if (fault == FAULT_LEAVING_FILTERED)
			peers[i].leaving = false;
		if (fault == FAULT_NO_ROUTE_FILTERED)
			peers[i].es_route = true;
	}
	wrong.peers = peers;
	if (fault == FAULT_BYPASS_FILTERS || fault == FAULT_BYPASS_ASKS)
		wrong.bypass = false;
	if (fault == FAULT_DOWN_OPEN)
		wrong.up = true;
	if (fault == FAULT_NO_EVI_OPEN && !facts->evis)
		wrong.evis = wrong.evis_announced = wrong.evis_said = wrong.evis_forwarding = 1;
	if (fault == FAULT_ONE_IS_ALL && facts->evis_forwarding)
		wrong.evis_forwarding = facts->evis;
	if (fault == FAULT_SOME_IS_NONE && facts->evis_forwarding < facts->evis)
		wrong.evis_forwarding = 0;
	if (fault == FAULT_KEPT_IS_SAID)
		wrong.evis_kept = 0;
	zevpn_role_decide(&wrong, &other);
	if (fault == FAULT_BYPASS_FILTERS) {
		other.role = answer->role;
		other.reason = answer->reason;
	}
	*answer = other;
}

/* ---- what the role has to be ---- */

static bool role_right(const struct zevpn_role_facts *f, const struct zevpn_role_answer *a)
{
	const bool open = f->local && !f->bypass && f->up;
	unsigned int i, filtered = 0;
	/* from the last row to the first */
	enum zevpn_role role = f->evis && f->evis_forwarding == f->evis ? ZEVPN_ROLE_DF
									: ZEVPN_ROLE_NOT_DF;
	enum zevpn_role_reason reason = ZEVPN_ROLE_ELECTED;

	for (i = 0; f->local && !f->bypass && i < f->peer_count; i++) {
		if (f->peers[i].leaving || !f->peers[i].es_route)
			continue;
		if (a->peer_count <= ES_VTEP_MAX_CNT &&
		    !ipaddr_is_same(&a->peers[filtered], &f->peers[i].vtep_ip))
			return false;
		filtered++;
	}
	if (a->peer_count != filtered || zevpn_role_too_many_peers(a) != (filtered > 10))
		return false;
	for (i = filtered > 10 ? 0 : filtered; i < ES_VTEP_MAX_CNT; i++)
		if (addr_last(&a->peers[i]))
			return false;

	if (!f->evis_said)
		reason = ZEVPN_ROLE_NO_WORD;
	if (!f->evis_announced)
		reason = ZEVPN_ROLE_NO_EVI;
	if (!f->up) {
		role = ZEVPN_ROLE_NOT_DF;
		reason = ZEVPN_ROLE_DOWN;
	}
	if (f->bypass) {
		role = ZEVPN_ROLE_DF;
		reason = ZEVPN_ROLE_BYPASS;
	}
	if (!f->local) {
		role = ZEVPN_ROLE_NONE;
		reason = ZEVPN_ROLE_REMOTE;
	}
	return a->role == role && a->reason == reason &&
	       a->some == (open && f->evis_forwarding && f->evis_forwarding < f->evis) &&
	       a->said_all == (open && f->evis && f->evis_said == f->evis && !f->evis_kept);
}

/* ---- every input ---- */

/* leaving or not, with an ES route or not */
#define PEER_KINDS 4

static struct zevpn_role_peer peer_kind(unsigned int kind, uint8_t last)
{
	return (struct zevpn_role_peer){
		.vtep_ip = addr(last),
		.leaving = kind & 1,
		.es_route = kind & 2,
	};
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

/* f with none, one and two peers of every kind */
static bool every_two_peers(struct zevpn_role_facts *f)
{
	struct zevpn_role_peer peers[2];

	f->peers = peers;
	for (unsigned int kinds = 0; kinds < PEER_KINDS * PEER_KINDS; kinds++) {
		peers[0] = peer_kind(kinds % PEER_KINDS, 3);
		peers[1] = peer_kind(kinds / PEER_KINDS, 7);
		for (f->peer_count = 0; f->peer_count <= 2; f->peer_count++)
			if (!input_right(f))
				return false;
	}
	return true;
}

/* Up to four EVIs, all announced or one not, every number of words and of those for "forwarder" */
static bool every_input(void)
{
	for (unsigned int flags = 0; flags < 8; flags++)
		for (unsigned int evis = 0; evis <= 4; evis++)
			for (unsigned int said = 0; said <= evis; said++)
				for (unsigned int forwarding = 0; forwarding <= said;
				     forwarding++) {
					struct zevpn_role_facts f = {
						.local = flags & 1,
						.bypass = flags & 2,
						.up = flags & 4,
						.evis = evis,
						.evis_announced = evis,
						.evis_said = said,
						.evis_forwarding = forwarding,
					};

					if (!every_two_peers(&f))
						return false;
					f.evis_kept = !!said;
					if (!every_two_peers(&f))
						return false;
					f.evis_kept = 0;
					f.evis++;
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
		.evis = 1,
		.peers = peers,
	};
	unsigned int count, at, kind, away, i;

	for (count = 9; count <= PEERS; count++)
		for (at = 0; at < count; at++)
			for (kind = 0; kind < PEER_KINDS; kind++)
				for (away = 0; away <= count; away++) {
					for (i = 0; i < count; i++)
						peers[i] = peer_kind(2, 20 + i);
					peers[at] = peer_kind(kind, 20 + at);
					if (away < count)
						peers[away].leaving = true;
					f.peer_count = count;
					if (!input_right(&f))
						return false;
				}
	return true;
}

/* ---- the port ---- */

/* what surrounds the port: the facts, each peer absent or of a kind */
struct world {
	bool local, bypass, up, group;
	/* of the two EVIs zebra has none, or bgpd says its word for some of them */
	uint8_t words;
	uint8_t peer[2];
	uint8_t bridge;
	/* the device, 0: the kernel has none */
	uint8_t device;
	/* what zebra holds, and what the kernel's port has */
	struct zevpn_role_answer role;
	struct zevpn_es_port told, kernel;
	uint32_t late_backup;
};

/* how many of the EVIs are there, have a word, and are this node's */
static const struct {
	uint8_t evis, said, forwarding;
} words[] = { { 0, 0, 0 }, { 2, 0, 0 }, { 2, 2, 0 }, { 2, 1, 1 }, { 2, 2, 2 } };

/* a peer: 0 absent, then without a route, with one, leaving */
#define PEER_STATES 4
#define FLAGS	    4
#define WORDS	    array_size(words)
#define BRIDGES	    3
#define DEVICES	    3
#define WORLDS	    ((1 << FLAGS) * WORDS * PEER_STATES * PEER_STATES * BRIDGES * DEVICES)
#define EVENTS	    (FLAGS + WORDS + 2 * PEER_STATES + BRIDGES + DEVICES)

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
		{ .es_route = false },
		{ .es_route = true },
		{ .es_route = true, .leaving = true },
	};
	struct zevpn_role_peer peers[2];
	struct zevpn_role_facts f = {
		.local = w->local,
		.bypass = w->bypass,
		.up = w->up,
		.evis = words[w->words].evis,
		.evis_announced = words[w->words].evis,
		.evis_said = words[w->words].said,
		.evis_forwarding = words[w->words].forwarding,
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
	bool filters = w->local && !w->bypass;

	if (!w->bridge || !w->device)
		return true;
	want.non_df = filters && (!w->up || !words[w->words].forwarding);
	want.backup_nhg = w->local && w->group ? 77 : 0;
	if (filters && w->peer[0] == 2)
		want.peers[want.peer_count++] = addr(7);
	if (filters && w->peer[1] == 2)
		want.peers[want.peer_count++] = addr(8);
	return port_same(&want, &w->kernel);
}

static void world_event(struct world *w, unsigned int event)
{
	bool *const flags[FLAGS] = { &w->local, &w->bypass, &w->up, &w->group };

	if (event < FLAGS) {
		*flags[event] = !*flags[event];
		return;
	}
	event -= FLAGS;
	if (event < WORDS) {
		w->words = event;
		return;
	}
	event -= WORDS;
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
		.group = n & 8,
	};

	n >>= FLAGS;
	w.words = n % WORDS;
	n /= WORDS;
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
		.peers = peers,
	};
	struct zevpn_role_answer answer;
	struct zevpn_es_port told = {};
	unsigned int i;

	for (i = 0; i < 11; i++)
		peers[i] = peer_kind(2, 20 + i);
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
	       strmatch(zevpn_role_reason_text(ZEVPN_ROLE_DOWN), "down") &&
	       strmatch(zevpn_role_reason_text(ZEVPN_ROLE_NO_EVI), "no EVI") &&
	       strmatch(zevpn_role_reason_text(ZEVPN_ROLE_NO_WORD), "no word of bgpd") &&
	       strmatch(zevpn_role_reason_text(ZEVPN_ROLE_ELECTED), "elected");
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

	if (fault < FAULT_PUT_NOT_ENTERED || fault > FAULT_BIAS_NEVER_OLD) {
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
			if (fault == FAULT_BIAS_NEVER_OLD && own.id.row == ZEBRA_TC_ROW_BIAS_DROP)
				own = shown(SHOWN_JUMP);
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

	if (l->here && !l->seen)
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
	/* the qdisc or the device went between two questions: what is there now is not told */
	ANSWER_CHANGED,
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

/* nothing is there any more, but the number was looked at, whichever device has it next */
static void ledger_leave(struct ledger *l)
{
	*l = (struct ledger){ .looked = l->looked };
}

static void ledger_write(struct ledger *l, const struct happening *h)
{
	const unsigned int drops = 1u << SHOWN_NON_DF | 1u << SHOWN_NON_DF_AS_KNOWN;
	unsigned int shows = answer_shows(h->answer);

	if (h->kind == ZEVPN_DP_EVIDENCE_ENDED) {
		l->record = 0;
		if (l->here && ledger_empty(l))
			ledger_leave(l);
		return;
	}
	/* a new device: nothing that was known holds */
	if (h->record && (!l->here || l->record != h->record)) {
		l->here = true;
		l->record = h->record;
		l->seen = false;
		return;
	}
	if (!l->here && h->kind == ZEVPN_DP_EVIDENCE_LOOK && h->answer <= ANSWER_CHANGED)
		return;
	l->here = true;
	l->record = h->record;
	if (h->kind == ZEVPN_DP_EVIDENCE_PUT)
		l->plain |= 1u << h->put;
	if (h->kind != ZEVPN_DP_EVIDENCE_LOOK || h->answer <= ANSWER_CHANGED)
		return;
	l->old_drop = (shows & drops) && (l->old_drop || !l->looked);
	l->seen = true;
	l->looked = true;
	l->plain = h->bridge ? 0 : shows;
	l->bridge = h->bridge ? shows : 0;
	if (!h->record && ledger_empty(l))
		ledger_leave(l);
}

static struct zebra_tc_look answers[ANSWERS];

static void answers_make(void)
{
	for (unsigned int i = 0; i < ANSWERS; i++) {
		answers[i].ifindex = 7;
		answers[i].place = ZEBRA_TC_PLACE_CLSACT;
		if (i == ANSWER_FAILED)
			answers[i].error = EIO;
		if (i == ANSWER_CHANGED)
			answers[i].error = EAGAIN;
		if (i == ANSWER_NO_DEVICE || i == ANSWER_CHANGED)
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
		return !dev || (!dev->record && dev->seen && !dev->old_drop &&
				dev->looked == l->looked && effect_same(dev, ledger_effect(l)));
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
#define ENDED	       { ZEVPN_DP_EVIDENCE_ENDED }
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
	const struct happening changed[] = { LISTED(1), LOOK(1, SHOWS(SHOWN_BIAS_3)),
					     LOOK(1, ANSWER_CHANGED) };

	return evidence_after(never, array_size(never), everything, false) &&
	       evidence_after(after, array_size(after), effects[SHOWN_BIAS_3].plain, false) &&
	       evidence_after(changed, array_size(changed), effects[SHOWN_BIAS_3].plain, false);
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

/* The accepts of a look are sets: one VLAN there counts as any other filter. */
static bool evidence_accepts(void)
{
	static const struct {
		enum zebra_tc_row row;
		enum tc_filter_parent hook;
	} accepts[] = { { ZEBRA_TC_ROW_ACCEPT, IN },
			{ ZEBRA_TC_ROW_ACCEPT, OUT },
			{ ZEBRA_TC_ROW_OVERLAY_ACCEPT, OUT } };
	struct zevpn_dp_evidence_event listed = { .kind = ZEVPN_DP_EVIDENCE_LISTED,
						  .ifindex = 5,
						  .record = 1 };
	bool ok = true;

	for (size_t i = 0; i < array_size(accepts) * 2; i++) {
		const bool changed = i % 2;
		struct zebra_tc_look look = { .ifindex = 5, .place = ZEBRA_TC_PLACE_CLSACT };
		struct zebra_tc_look none = look;
		struct zevpn_dp_evidence_event looked = listed;
		const struct zevpn_dp_evidence_dev *dev;
		struct zevpn_dp_evidence evidence = {};
		struct zebra_tc_own own;

		zebra_tc_own_make_vlan(&own, accepts[i / 2].row, accepts[i / 2].hook, 4094);
		if (changed)
			own.content.act = ZEBRA_TC_ACT_DROP;
		look_shows(&look, (struct zebra_tc_seen){ .key = own.key,
							  .kind = own.kind,
							  .content = own.content });
		looked.kind = ZEVPN_DP_EVIDENCE_LOOK;
		looked.look = &look;
		zevpn_dp_evidence_step(&evidence, &listed);
		zevpn_dp_evidence_step(&evidence, &looked);
		dev = zevpn_dp_evidence_find(&evidence, 5);
		ok &= dev && dev->drop && dev->mark == changed && dev->clear == changed;
		looked.look = &none;
		zevpn_dp_evidence_step(&evidence, &looked);
		dev = zevpn_dp_evidence_find(&evidence, 5);
		ok &= dev && !dev->drop && !dev->mark && !dev->clear;
		zebra_tc_look_fini(&look);
		darr_free(evidence.devs);
	}
	return ok;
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
	/* another device got the number of one that had none */
	const struct happening again[] = { LISTED(1), LOOK(1, ANSWER_NO_QDISC), ENDED, LISTED(2),
					   LOOK(2, SHOWS(SHOWN_NON_DF)) };

	return evidence_after(with, array_size(with), only_drop, true) &&
	       evidence_after(without, array_size(without), only_drop, false) &&
	       evidence_after(gone, array_size(gone), only_drop, false) &&
	       evidence_after(again, array_size(again), only_drop, false);
}

/* The rows of a closed port, by who put them. What the looks of the device 7 show in turn. */
static bool evidence_old_closed(void)
{
	enum { FAILS, NOTHING, CLOSED, PUTS, OVER, ANOTHER };
	static const struct {
		int events[5];
		unsigned int count;
		bool old;
	} rows[] = {
		{ { CLOSED }, 1, true },
		/* the first look that tells something is the first, whenever it comes */
		{ { FAILS, CLOSED }, 2, true },
		{ { FAILS, OVER, FAILS, CLOSED }, 4, true },
		{ { OVER, CLOSED }, 2, true },
		{ { CLOSED, OVER }, 2, true },
		{ { CLOSED, OVER, CLOSED }, 3, true },
		{ { CLOSED, FAILS, OVER }, 3, true },
		{ { CLOSED, NOTHING, OVER, CLOSED }, 4, false },
		{ { NOTHING, PUTS, CLOSED }, 3, false },
		{ { NOTHING, OVER, PUTS, CLOSED }, 4, false },
		/* what it adds beside those that it found changes nothing */
		{ { CLOSED, PUTS, CLOSED, OVER }, 4, true },
		/* the device ended, and another one got its number */
		{ { CLOSED, FAILS, ANOTHER, FAILS }, 4, false },
	};
	bool ok = true;

	for (size_t i = 0; i < array_size(rows); i++) {
		struct zebra_tc_look closed = { .ifindex = 7, .place = ZEBRA_TC_PLACE_CLSACT };
		struct zebra_tc_look nothing = closed;
		struct zebra_tc_look fails = { .ifindex = 7, .error = EIO };
		struct zevpn_dp_evidence e = {};
		struct zebra_tc_own own;
		int64_t record = 1;
		bool old;

		zebra_tc_own_make_vlan(&own, ZEBRA_TC_ROW_ACCEPT, IN, 10);
		look_shows(&closed, (struct zebra_tc_seen){ .key = own.key,
							    .kind = own.kind,
							    .content = own.content });
		for (unsigned int j = 0; j < rows[i].count; j++) {
			struct zevpn_dp_evidence_event event = { .ifindex = 7 };

			if (rows[i].events[j] == ANOTHER) {
				event.kind = ZEVPN_DP_EVIDENCE_ENDED;
				zevpn_dp_evidence_step(&e, &event);
				record++;
				continue;
			}
			event.record = record;
			event.kind = ZEVPN_DP_EVIDENCE_LISTED;
			zevpn_dp_evidence_step(&e, &event);
			event.kind = rows[i].events[j] == PUTS	 ? ZEVPN_DP_EVIDENCE_PUT
				     : rows[i].events[j] == OVER ? ZEVPN_DP_EVIDENCE_START_OVER
								 : ZEVPN_DP_EVIDENCE_LOOK;
			event.own = &own;
			event.look = rows[i].events[j] == CLOSED    ? &closed
				     : rows[i].events[j] == NOTHING ? &nothing
								    : &fails;
			zevpn_dp_evidence_step(&e, &event);
		}
		old = zevpn_dp_was_closed(&e, 7);
		if (old != rows[i].old)
			printf("  row %zu: %s\n", i, old ? "of an earlier zebra" : "of nobody");
		ok = ok && old == rows[i].old;
		zebra_tc_look_fini(&closed);
		darr_free(e.devs);
	}
	return ok;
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
	const struct zevpn_dp_evidence_event over = { .kind = ZEVPN_DP_EVIDENCE_START_OVER };
	struct zevpn_dp_evidence e = {};
	bool ok = true;

	evidence_step(&e, &over);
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

/* A number without a filter is kept in the start, and gone behind it. */
static bool evidence_kept_in_start(void)
{
	const struct happening h[] = { LISTED(1), LOOK(1, ANSWER_NO_QDISC), ENDED };
	const struct zevpn_dp_evidence_event over = { .kind = ZEVPN_DP_EVIDENCE_START_OVER };
	struct zevpn_dp_evidence e = {};
	bool ok;

	for (size_t i = 0; i < array_size(h); i++)
		happen(&e, &h[i]);
	ok = darr_len(e.devs) == 1 && e.devs[0].looked && !e.devs[0].record;
	evidence_step(&e, &over);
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
	const ifindex_t lacp[] = { 31 };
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
	/* the member of a bond, by its wish and by what it has */
	devs[6].short_timeout = true;
	ok = ok && list_is(&no_es, &none, lacp, array_size(lacp));
	devs[6].short_timeout = false;
	e.devs[1].drop = false;
	e.devs[1].lacp = true;
	ok = ok && list_is(&no_es, &e, stray, array_size(stray));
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
	struct zevpn_dp_es es = {};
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

static const unsigned int peer_sets[] = { 0, 1, 1 | 2, 2 | 4 };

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
	struct zevpn_dp_es es = { .role = { .peer_count = 2 } };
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
	/* another segment, there if it has a port */
	struct zevpn_dp_es other;
	struct zebra_tc_look looks[DEVS];
	/* seen since the start, or this is its first look */
	bool looked[DEVS];
	/* came into its bridge during the pass, which did not ask it */
	ifindex_t arrived;
	/* was made anew behind its look */
	ifindex_t remade;
	/* its look is one of an earlier pass, this one did not ask it */
	ifindex_t unasked;
	struct zevpn_dp_indexes indexes;
	struct zevpn_dp_evidence evidence;
	struct zevpn_dp_loop loop;
	int64_t now;
	/* what is known of the kernel's word on flooded frames */
	enum zebra_tc_miss_row miss;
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

/* What the port of each scene is: a bond, or a device that is none */
static enum zevpn_dp_kind port_kind = ZEVPN_DP_KIND_BOND;

/* Every device has a clsact without a filter, and the start is over. */
static struct scene scene_bare(void)
{
	struct scene s = {
		.devs = { { BR, 1, ZEVPN_DP_KIND_BRIDGE, true },
			  { PORT, 2, port_kind, true, BR },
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

		if (s->arrived == BR + (ifindex_t)i)
			continue;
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
	struct zevpn_dp_es ess[2];
	struct zevpn_dp_facts facts;
	struct zebra_tc_look looks[DEVS];
	int64_t records[DEVS];
	struct zevpn_dp_pass pass;
	struct zevpn_dp_evidence evidence;
	struct zevpn_dp_loop loop;
	struct zevpn_dp_view view;
};

static void view_make(struct seen_by *v, const struct scene *s)
{
	memset(v, 0, sizeof(*v));
	for (unsigned int i = 0; i < DEVS; i++) {
		struct zevpn_dp_dev dev = s->devs[i];

		if (s->remade == dev.ifindex)
			dev.record += 100;
		if (dev.record && !(fault == FAULT_NEWCOMER_IGNORED && s->arrived == dev.ifindex))
			v->devs[v->facts.dev_count++] = dev;
		if (s->arrived == dev.ifindex || s->unasked == dev.ifindex)
			continue;
		v->records[v->pass.look_count] = s->devs[i].record;
		v->looks[v->pass.look_count] = s->looks[i];
		if (fault == FAULT_FAILED_LOOK_SHOWS_NONE)
			v->looks[v->pass.look_count].error = 0;
		v->pass.look_count++;
	}
	v->facts.devs = v->devs;
	v->ess[0] = s->es;
	v->ess[1] = s->other;
	v->facts.ess = v->ess;
	v->facts.es_count = s->other.port ? 2 : 1;
	v->facts.miss = s->miss;
	v->pass.began = s->now - 1000;
	v->pass.ended = s->now;
	v->pass.looks = v->looks;
	v->pass.records = v->records;
	v->evidence.qdiscs = s->evidence.qdiscs;
	for (unsigned int i = 0; i < darr_len(s->evidence.devs); i++) {
		darr_push(v->evidence.devs, s->evidence.devs[i]);
		if (fault == FAULT_CLEAR_AT_ONCE)
			v->evidence.devs[i].mark = false;
		if (fault == FAULT_EVERY_DROP_OLD)
			v->evidence.devs[i].old_drop = true;
	}
	if (fault == FAULT_ONE_WORD_IS_ALL)
		v->ess[0].role.said_all = true;
	if (fault == FAULT_WORDS_NEVER_ALL)
		v->ess[0].role.said_all = false;
	v->loop = s->loop;
	if (fault == FAULT_WAIT_ANEW)
		v->loop.waits = NULL;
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

/* " +10,20" */
static size_t vlans_text(char *buf, size_t len, char sign, const struct zebra_tc_vlans *vlans)
{
	size_t at = 0;

	for (unsigned int vid = 0; vid <= VLANID_MAX && at < len; vid++) {
		if (!zebra_tc_vlans_has(vlans, vid))
			continue;
		if (at)
			at += snprintfrr(buf + at, len - at, ",%u", vid);
		else
			at += snprintfrr(buf + at, len - at, " %c%u", sign, vid);
	}
	return at;
}

/* " in +10,20 -30 out +10", what is put and what goes at each place */
static size_t accepts_text(char *buf, size_t len, const struct zebra_tc_vlans_write *vlans)
{
	static const char *const places[] = { " in", " out", " chain" };
	size_t at = 0;

	for (unsigned int p = 0; p < ZEBRA_TC_VLANS_PLACES && at < len; p++) {
		if (zebra_tc_vlans_none(&vlans[p].put) && zebra_tc_vlans_none(&vlans[p].del))
			continue;
		at += snprintfrr(buf + at, len - at, "%s", places[p]);
		at += vlans_text(buf + at, len - at, '+', &vlans[p].put);
		at += vlans_text(buf + at, len - at, '-', &vlans[p].del);
	}
	return at;
}

/* "put port jump, del vx peer-marker 1", what can stand at both hooks with its hook */
static void plan_text(char *buf, size_t len, const struct zevpn_dp_plan *plan)
{
	static const char *const ops[] = { "put", "del", "clsact", "vlans" };
	size_t at = 0;

	buf[0] = '\0';
	for (unsigned int i = 0; i < darr_len(plan->writes) && at < len; i++) {
		const struct zevpn_dp_write *w = &plan->writes[i];
		enum tc_filter_parent hook;
		struct zebra_tc_row_id id = zebra_tc_row_of(&w->own.key, w->own.kind, false, &hook);

		at += snprintfrr(buf + at, len - at, "%s%s %s", i ? ", " : "", ops[w->op],
				 device_name(w->ifindex));
		if (w->op == ZEVPN_DP_VLANS && at < len)
			at += accepts_text(buf + at, len - at, w->vlans);
		if (w->op == ZEVPN_DP_CLSACT || w->op == ZEVPN_DP_VLANS || at >= len)
			continue;
		at += snprintfrr(buf + at, len - at, " %s", zebra_tc_row2str(id.row));
		if (id.index && at < len)
			at += snprintfrr(buf + at, len - at, " %u", id.index);
		if ((id.row == ZEBRA_TC_ROW_CLEAR || id.row == ZEBRA_TC_ROW_TAGGED_DROP ||
		     id.row == ZEBRA_TC_ROW_ALL_DROP) &&
		    at < len)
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
	for (unsigned int i = 1; i < darr_len(plan.needing); i++)
		ok = ok && plan.needing[i - 1] < plan.needing[i];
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
		     "put br clear in, put br clear out, put port bias-drop 1, put port bias-drop 2, put port non-df-drop, put port jump") &&
	     ok;
	show_clears(&clears);
	show_port(&clears);
	look_of(&clears, VX_2)->place = ZEBRA_TC_PLACE_NONE;
	return plan_is(&clears,
		       "put vx peer-marker 1, put vx peer-marker 2, put vx marker, clsact vx2") &&
	       ok;
}

/* The access port is a member of the segment's bond, and its host is told by LACP. */
static struct scene scene_member(bool out_of_sync, bool short_timeout)
{
	struct scene s = scene_right();

	s.devs[ACC - BR].bridge = IFINDEX_INTERNAL;
	s.devs[ACC - BR].bond = PORT;
	s.devs[ACC - BR].out_of_sync = out_of_sync;
	s.devs[ACC - BR].short_timeout = short_timeout;
	return s;
}

static void show_lacp(struct scene *s, ifindex_t ifindex)
{
	show(s, ifindex, ZEBRA_TC_ROW_LACP_OUT_OF_SYNC, OUT, 0, 0);
	show(s, ifindex, ZEBRA_TC_ROW_LACP_SHORT_TIMEOUT, IN, 0, 0);
}

static bool plan_lacp(void)
{
	static const char *const go = "del acc lacp-out-of-sync, del acc lacp-short-timeout";
	struct scene s = scene_member(true, true);
	bool ok = plan_is(&s, "put acc lacp-short-timeout, put acc lacp-out-of-sync");

	s = scene_member(false, true);
	ok &= plan_is(&s, "put acc lacp-short-timeout");
	s = scene_member(true, true);
	look_of(&s, ACC)->place = ZEBRA_TC_PLACE_NONE;
	ok &= plan_is(&s, "clsact acc");
	s = scene_member(true, true);
	show_lacp(&s, ACC);
	ok &= plan_is(&s, "");

	/* the node serves the port: the sign goes, and what makes the next one quick stays */
	s = scene_member(false, true);
	show_lacp(&s, ACC);
	ok &= plan_is(&s, "del acc lacp-out-of-sync");
	/* it is no member any more, or nobody asks for a sign */
	s = scene_member(false, false);
	show_lacp(&s, ACC);
	ok &= plan_is(&s, go);
	/* in the start nobody knows that yet of a member, nor of what could be one */
	s = scene_member(false, false);
	show_lacp(&s, ACC);
	s.loop.start_over = false;
	ok &= plan_is(&s, "");
	s = scene_member(false, false);
	show_lacp(&s, ACC);
	s.loop.start_over = s.devs[ACC - BR].bridge_known = false;
	s.devs[ACC - BR].bond = IFINDEX_INTERNAL;
	ok &= plan_is(&s, "");
	/* the node serves the port, so the host may not be kept away for the rest of the start */
	s = scene_member(false, true);
	show_lacp(&s, ACC);
	s.loop.start_over = false;
	s.devs[ACC - BR].sign_known = true;
	ok &= plan_is(&s, "del acc lacp-out-of-sync");
	/* what is in no bond is no member, whatever is still to be heard of */
	s = scene_member(false, false);
	show_lacp(&s, ACC);
	s.loop.start_over = false;
	s.devs[ACC - BR].bond = IFINDEX_INTERNAL;
	ok &= plan_is(&s, go);

	/* another bit is changed */
	s = scene_member(true, true);
	show_lacp(&s, ACC);
	look_of(&s, ACC)->own[0].content.edit_mask |= ZEBRA_TC_LACP_SHORT;
	ok &= plan_is(&s, "del acc lacp-out-of-sync");
	/* such a row at the bond itself is nobody's */
	s = scene_member(false, false);
	show_lacp(&s, PORT);
	return plan_is(&s, "del port lacp-out-of-sync, del port lacp-short-timeout") && ok;
}

/*
 * The looks of a pass go out, and the access port, a member of the bond, is another device with
 * the same number before the answers come: what they show there is of the one before.
 */
static bool look_replaced(bool gone, bool another, bool listed, bool in_front, const char *want)
{
	const int64_t record = 5 + 100 * another;
	const bool about = !another || in_front;
	struct zevpn_dp_evidence_event ended = { .kind = ZEVPN_DP_EVIDENCE_ENDED, .ifindex = ACC };
	struct zevpn_dp_evidence_event again = { .kind = ZEVPN_DP_EVIDENCE_LISTED,
						 .ifindex = ACC,
						 .record = record };
	struct scene s = scene_member(true, false);
	const struct zevpn_dp_evidence_dev *known;
	struct zevpn_dp_looks out = {};
	struct zevpn_dp_plan plan;
	struct seen_by v;
	char text[1024];
	bool ok, row;

	for (unsigned int i = 0; i < DEVS; i++) {
		struct zevpn_dp_evidence_event listed_first = { .kind = ZEVPN_DP_EVIDENCE_LISTED,
								.ifindex = BR + i,
								.record = s.devs[i].record };

		zevpn_dp_looks_add(&out, BR + i);
		zevpn_dp_evidence_step(&s.evidence, &listed_first);
		if (!in_front || BR + i != ACC)
			zevpn_dp_looks_sent(&out, BR + i, s.devs[i].record);
	}
	if (gone || another)
		zevpn_dp_evidence_step(&s.evidence, &ended);
	if (listed)
		zevpn_dp_evidence_step(&s.evidence, &again);
	if (in_front)
		zevpn_dp_looks_sent(&out, ACC, record);
	s.devs[ACC - BR].record = gone ? 0 : record;
	for (unsigned int i = 0; i < DEVS; i++)
		zevpn_dp_evidence_answer(&s.evidence, &out, &s.looks[i], s.devs[i].record,
					 BR + i == BR);

	ok = zevpn_dp_looks_about(&out, ACC, s.devs[ACC - BR].record) == about;
	known = zevpn_dp_evidence_find(&s.evidence, ACC);
	/* it takes nobody's look for one that was never listed */
	ok &= gone || (known && known->seen == (about && (!another || listed)));
	view_make(&v, &s);
	v.pass.records = out.records;
	ok &= zevpn_dp_link_seen(&v.view, ACC, &row) == (about && !gone);
	zevpn_dp_decide(&plan, &v.view, s.now);
	plan_text(text, sizeof(text), &plan);
	ok &= strmatch(text, want);
	if (!ok && fault == FAULT_NONE)
		printf("  gone %d, another %d, listed %d, in front %d\n  want: %s\n  plan: %s\n",
		       gone, another, listed, in_front, want, text);
	zevpn_dp_plan_fini(&plan);
	darr_free(v.evidence.devs);
	zevpn_dp_looks_fini(&out);
	scene_fini(&s);
	return ok;
}

static bool look_of_another(void)
{
	static const char *const put = "put acc lacp-out-of-sync";
	bool ok = look_replaced(false, false, false, false, put);

	ok &= look_replaced(false, false, true, false, put);
	ok &= look_replaced(true, false, false, false, "");
	ok &= look_replaced(false, true, false, false, "");
	/* the start reads the qdiscs meanwhile, and that names the new one */
	ok &= look_replaced(false, true, true, false, "");
	/* a look can wait for others, and the device is replaced before it goes out */
	ok &= look_replaced(false, true, false, true, put);
	return look_replaced(false, true, true, true, put) && ok;
}

/* What goes out next where every write is wanted. */
static void next_wanted(struct zevpn_dp_sending *sending, const struct zevpn_dp_facts *facts,
			struct zevpn_dp_send_next *next)
{
	zevpn_dp_sending_next(sending, facts, 2, next);
	if (next->what != ZEVPN_DP_SEND_ASK)
		return;
	sending->asked = sending->at + 1;
	memset(sending->accepts, 0xff, sizeof(sending->accepts));
	zevpn_dp_sending_next(sending, facts, 2, next);
}

/*
 * A row for LACP that was planned for another wish does not go out: an old sign
 * takes the host away from a VLAN that is open by now.
 */
static bool sending_lacp(void)
{
	bool ok = true;

	/* bit 0: the wish has changed, bit 1: the write is a delete */
	for (unsigned int i = 0; i < 4; i++) {
		struct scene s = scene_member(!(i & 2), true);
		struct zevpn_dp_facts facts = { .devs = s.devs, .dev_count = DEVS };
		struct zevpn_dp_write write = { .ifindex = ACC,
						.op = i & 2 ? ZEVPN_DP_DELETE : ZEVPN_DP_PUT };
		struct zevpn_dp_sending sending = {};
		struct zevpn_dp_plan plan = {};
		struct zevpn_dp_send_next next;

		zebra_tc_own_make(&write.own, ZEBRA_TC_ROW_LACP_OUT_OF_SYNC, OUT, 0, NULL);
		darr_push(plan.writes, write);
		zevpn_dp_sending_begin(&sending, &plan, &facts);
		if (i & 1)
			s.devs[ACC - BR].out_of_sync = !s.devs[ACC - BR].out_of_sync;
		next_wanted(&sending, &facts, &next);
		ok &= next.what == (i & 1 ? ZEVPN_DP_SEND_DONE : ZEVPN_DP_SEND_WRITE) &&
		      next.withdrawn == !!(i & 1);
		zevpn_dp_sending_fini(&sending);
		scene_fini(&s);
	}
	return ok;
}

/*
 * What drops by a mark is there before what writes it, also where the VXLAN
 * device has the lower number.
 */
static bool plan_drops_first(void)
{
	struct scene s = scene_bare();

	s.devs[PORT - BR].kind = ZEVPN_DP_KIND_VXLAN_SINGLE;
	s.devs[VX - BR].kind = ZEVPN_DP_KIND_BOND;
	s.es.port = VX;
	show_clears(&s);
	show_markers(&s, VX_2);
	return plan_is(&s,
		       "put vx bias-drop 1, put vx bias-drop 2, put vx non-df-drop, put vx jump, put port peer-marker 1, put port peer-marker 2, put port marker");
}

/* The clear at the ingress of the bridge writes a mark. */
static void damage_clear(struct scene *s)
{
	look_of(s, BR)->own[0].content.mark = ZEBRA_TC_MARK_OVERLAY;
}

/* A clear nobody wants stays while the damaged one beside it could mark; two of those both go. */
static bool plan_clear_beside_a_broken_one(void)
{
	struct scene one = scene_bare(), both = scene_bare();
	bool ok;

	one.es.port = both.es.port = IFINDEX_INTERNAL;
	show_clears(&one);
	damage_clear(&one);
	ok = plan_is(&one, "del br clear in");
	show_clears(&both);
	damage_clear(&both);
	look_of(&both, BR)->own[1].content.mark = ZEBRA_TC_MARK_OVERLAY;
	return plan_is(&both, "del br clear in, del br clear out") && ok;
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

/* A clear is damaged, no marker is there, and a VXLAN device was not asked. */
static struct scene scene_newcomer(ifindex_t arrived, ifindex_t remade)
{
	struct scene s = scene_bare();

	show_clears(&s);
	show_port(&s);
	damage_clear(&s);
	s.arrived = arrived;
	s.remade = remade;
	return s;
}

/* It can have markers, so the clear waits for the pass that asks it. */
static bool plan_newcomer(void)
{
	struct scene arrived = scene_newcomer(VX_2, 0), remade = scene_newcomer(0, VX),
		     none = scene_newcomer(0, 0), no_es = scene_newcomer(VX_2, 0);
	bool ok = plan_is(&arrived, "");

	ok = plan_is(&remade, "") && ok;
	ok = plan_is(&none, "del br clear in") && ok;
	/* no pass asks the VXLAN devices of a bridge without a segment */
	no_es.es.port = IFINDEX_INTERNAL;
	return plan_is(&no_es,
		       "del br clear in, del port jump, del port bias-drop 1, del port bias-drop 2, del port non-df-drop") &&
	       ok;
}

/* And it can use every index: none is given before it was asked. */
static bool index_newcomer(ifindex_t arrived, ifindex_t remade)
{
	struct scene s = scene_right();
	const struct ipaddr third = addr(33);
	struct seen_by v;
	bool given;

	s.arrived = arrived;
	s.remade = remade;
	s.es.role.peers[s.es.role.peer_count++] = third;
	s.indexes.idx[3].free_since = SEC;
	s.indexes.idx[3].free_passes = 2;
	scene_enter(&s);
	view_make(&v, &s);
	zevpn_dp_index_step(&s.indexes, &v.facts, &v.evidence, &v.pass);
	given = zevpn_dp_index_of(&s.indexes, &third) == 3;
	darr_free(v.evidence.devs);
	scene_fini(&s);
	return given;
}

static bool index_newcomers(void)
{
	return index_newcomer(0, 0) && index_newcomer(ACC, 0) && !index_newcomer(VX_2, 0) &&
	       !index_newcomer(PORT, 0) && !index_newcomer(0, VX);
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
	ok = plan_is(&harm, "del port non-df-drop, del acc marker, del vx marker");
	ok = plan_is(&s, "") && ok;
	over.es.port = IFINDEX_INTERNAL;
	return plan_is(&over,
		       "del port jump, del port bias-drop 1, del port bias-drop 2, del port non-df-drop, " NO_MARKERS) &&
	       ok;
}

/*
 * The jump for what the bridge floods: at a port that needs the one for broadcast, that
 * needs none, that has left its segment, and in the start. By what is known of the kernel,
 * with the row not there, as zebra writes it, and with another content.
 */
static bool plan_miss(void)
{
	static const enum zebra_tc_miss_row known[] = {
		ZEBRA_TC_MISS_ROW_KEPT,
		ZEBRA_TC_MISS_ROW_WANTED,
		ZEBRA_TC_MISS_ROW_GOES,
	};
	enum { NEEDED, ALONE, LEFT, START, AT_ALL };
#define NO_PEERS                                                                                  \
	"del vx peer-marker 1, del vx peer-marker 2, del vx2 peer-marker 1, del vx2 peer-marker 2"
#define NO_DROPS "del port bias-drop 1, del port bias-drop 2, del port non-df-drop, "
	bool ok = true;

	for (unsigned int i = 0; i < array_size(known) * 3 * AT_ALL; i++) {
		const enum zebra_tc_miss_row miss = known[i % array_size(known)];
		const unsigned int there = i / array_size(known) % 3;
		const unsigned int at = i / array_size(known) / 3;
		const bool goes = there == 2 || (there && miss == ZEBRA_TC_MISS_ROW_GOES);
		struct scene s = scene_right();
		const char *want = "";

		s.miss = miss;
		if (there)
			show(&s, PORT, ZEBRA_TC_ROW_JUMP_MISS, OUT, 0, 0);
		if (there == 2)
			look_of(&s, PORT)->own[darr_len(look_of(&s, PORT)->own) - 1].content.match =
				ZEBRA_TC_MATCH_ALL;
		switch (at) {
		case NEEDED:
			/* one with another content stands in the way of the put for one pass */
			if (goes)
				want = "del port jump-miss";
			else if (!there && miss == ZEBRA_TC_MISS_ROW_WANTED)
				want = "put port jump-miss";
			break;
		case ALONE:
			s.es.role.role = ZEVPN_ROLE_DF;
			s.es.role.peer_count = 0;
			want = there ? "del port jump, del port jump-miss, " NO_DROPS NO_PEERS
				     : "del port jump, " NO_DROPS NO_PEERS;
			break;
		case LEFT:
			s.es.port = IFINDEX_INTERNAL;
			want = there ? "del port jump, del port jump-miss, " NO_DROPS NO_MARKERS
				     : "del port jump, " NO_DROPS NO_MARKERS;
			break;
		case START:
			s.es.port = IFINDEX_INTERNAL;
			s.loop.start_over = false;
			s.looked[PORT - BR] = false;
			want = goes ? "del port jump-miss" : "";
			break;
		}
		if (plan_is(&s, want))
			continue;
		if (fault == FAULT_NONE)
			printf("  known %u, there %u, at %u\n", miss, there, at);
		ok = false;
	}
	return ok;
}

/* Whether every device that can have a filter was read, by what went wrong. */
static bool pass_whole(void)
{
	enum { RIGHT, FAILED, NOT_TOLD, ARRIVED, REMADE, NOT_ASKED, QDISCS, WRONGS };
	bool ok = true;

	for (unsigned int i = 0; i < WRONGS * DEVS; i++) {
		const ifindex_t ifindex = BR + i % DEVS;
		const unsigned int wrong = i / DEVS;
		struct scene s = scene_right();
		struct seen_by v;
		bool whole;

		/* one beside the segment is in the list until it was seen without a filter */
		if (ifindex == ACC) {
			show(&s, ACC, ZEBRA_TC_ROW_JUMP_MISS, OUT, 0, 0);
			s.looked[ACC - BR] = false;
		}
		if (wrong == FAILED)
			look_of(&s, ifindex)->error = EIO;
		if (wrong == NOT_TOLD)
			look_of(&s, ifindex)->place = ZEBRA_TC_PLACE_UNKNOWN;
		if (wrong == ARRIVED)
			s.arrived = ifindex;
		if (wrong == REMADE)
			s.remade = ifindex;
		if (wrong == NOT_ASKED)
			s.unasked = ifindex;
		if (wrong == QDISCS)
			s.evidence.qdiscs = ZEVPN_DP_QDISCS_ASKED;
		scene_enter(&s);
		view_make(&v, &s);
		whole = zevpn_dp_pass_whole(&v.view);
		/* nothing points to one that came during the pass and is no part of a segment */
		if (whole != (wrong == RIGHT || (wrong == ARRIVED && ifindex == ACC))) {
			if (fault == FAULT_NONE)
				printf("  wrong %u at %s: %s\n", wrong, device_name(ifindex),
				       whole ? "whole" : "not whole");
			ok = false;
		}
		darr_free(v.evidence.devs);
		scene_fini(&s);
	}
	return ok;
}

/* The jumps are put behind every drop, and only where the port has none of the rows. */
static bool plan_miss_last(void)
{
	struct scene s = scene_bare();

	s.miss = ZEBRA_TC_MISS_ROW_WANTED;
	return plan_is(&s,
		       "put br clear in, put br clear out, put port bias-drop 1, put port bias-drop 2, put port non-df-drop, put port jump, put port jump-miss");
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
/* All filters that a look shows were there at the last decision, and wanted. */
static void scene_had(struct scene *s)
{
	for (ifindex_t ifindex = BR; ifindex < BR + DEVS; ifindex++) {
		const struct zebra_tc_look *look = look_of(s, ifindex);

		for (unsigned int i = 0; i < darr_len(look->own); i++) {
			const struct zebra_tc_seen *seen = &look->own[i];
			struct zevpn_dp_row row = {
				.ifindex = ifindex,
				.record = scene_dev(s, ifindex)->record,
				.own = { .key = seen->key,
					 .kind = seen->kind,
					 .content = seen->content },
				.wanted = true,
			};

			darr_push(s->loop.rows, row);
		}
	}
}

/* had: what is missing was there, else it is a wish of this pass. */
static bool plan_held(ifindex_t ifindex, bool had, int64_t tried_ago, bool facts_changed,
		      const char *want, int64_t due)
{
	struct zevpn_dp_loop_dev held = { .ifindex = ifindex, .tries = 9 };
	struct scene s = scene_right();
	struct zevpn_dp_plan plan;
	struct seen_by v;
	char text[1024];
	bool ok;

	if (had)
		scene_had(&s);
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

	return plan_held(PORT, true, SEC / 2, false, no_port, SEC) &&
	       plan_held(PORT, true, SEC, false, all, 0) &&
	       plan_held(PORT, true, SEC / 2, true, all, 0) &&
	       plan_held(PORT, false, SEC / 2, false, all, 0) &&
	       /* the markers go because their clear did, that is no try */
	       plan_held(VX, true, SEC / 2, false, all, 0) &&
	       plan_held(VX, false, SEC / 2, false, no_vx, SEC) &&
	       plan_held(VX, false, SEC, false, all, 0);
}

/* ---- the rows for single VLANs ---- */

static struct zebra_tc_vlans vids(vlanid_t a, vlanid_t b, vlanid_t c)
{
	struct zebra_tc_vlans vlans = {};

	zebra_tc_vlans_set(&vlans, a);
	zebra_tc_vlans_set(&vlans, b);
	zebra_tc_vlans_set(&vlans, c);
	return vlans;
}

static void show_accept(struct scene *s, ifindex_t ifindex, enum zebra_tc_vlan_place place,
			vlanid_t vid)
{
	struct zebra_tc_seen seen = {};
	struct zebra_tc_own own;

	assert(zebra_tc_own_make_vlan(&own,
				      place == ZEBRA_TC_VLANS_CHAIN ? ZEBRA_TC_ROW_OVERLAY_ACCEPT
								    : ZEBRA_TC_ROW_ACCEPT,
				      place == ZEBRA_TC_VLANS_IN ? IN : OUT, vid));
	seen.key = own.key;
	seen.kind = own.kind;
	seen.content = own.content;
	zebra_tc_look_add(look_of(s, ifindex), &seen);
}

/* The drops only a closed port has. */
static void show_closed(struct scene *s)
{
	show(s, PORT, ZEBRA_TC_ROW_TAGGED_DROP, IN, 0, 0);
	show(s, PORT, ZEBRA_TC_ROW_ALL_DROP, IN, 0, 0);
	show(s, PORT, ZEBRA_TC_ROW_TAGGED_DROP, OUT, 0, 0);
	show(s, PORT, ZEBRA_TC_ROW_ALL_DROP, OUT, 0, 0);
}

static void show_open(struct scene *s, vlanid_t vid)
{
	show_accept(s, PORT, ZEBRA_TC_VLANS_IN, vid);
	show_accept(s, PORT, ZEBRA_TC_VLANS_OUT, vid);
}

#define CLOSES                                                                                    \
	"put port tagged-drop in, put port all-drop in, put port tagged-drop out, put port all-drop out"
#define PATH_GOES "del port jump, del port bias-drop 1, del port bias-drop 2, del port non-df-drop"

/* VLAN 10 and 20 are open, 30 has an EVI and is not, 1 is native and has none. */
static void close_port(struct scene *s)
{
	s->es.closed = true;
	s->es.vlans = (struct zevpn_dp_vlans){
		.answers = vids(10, 20, 20),
		.evis = vids(10, 20, 30),
		.port_seen = true,
		.pvid = 1,
		.untagged = vids(1, 1, 1),
	};
}

/* What an all-active port needs is not there. 0: nothing is missing. */
static void scene_without(struct scene *s, int without)
{
	if (without == 1)
		s->es.role.reason = ZEVPN_ROLE_BYPASS;
	else if (without == 2)
		s->es.role.reason = ZEVPN_ROLE_NO_EVI;
	else if (without == 3)
		s->devs[PORT - BR].bridge = IFINDEX_INTERNAL;
	else if (without == 4)
		s->devs[VX - BR].kind = s->devs[VX_2 - BR].kind = ZEVPN_DP_KIND_VXLAN_PER_VNI;
	else if (without == 5)
		s->devs[VX - BR].bridge = s->devs[VX_2 - BR].bridge = IFINDEX_INTERNAL;
}

/* A closed port needs no bridge, no EVI and no VXLAN device, and tells no peer apart. */
static bool plan_closes(void)
{
	bool ok = true;

	for (int without = 0; without < 6; without++) {
		struct scene s = scene_bare();

		close_port(&s);
		scene_without(&s, without);
		ok = plan_is(&s, CLOSES ", vlans port in +10,20 out +10,20") && ok;
	}
	return ok;
}

/* One VLAN closes, another one opens. A port in doubt opens none. */
static bool plan_vlan_changes(void)
{
	struct scene right = scene_bare(), other = scene_bare(), doubt = scene_bare(),
		     native = scene_bare(), changed = scene_bare();
	struct scene *all[] = { &right, &other, &doubt, &native, &changed };
	struct zebra_tc_seen seen;
	bool ok;

	for (size_t i = 0; i < array_size(all); i++) {
		close_port(all[i]);
		show_closed(all[i]);
		show_open(all[i], 10);
		if (i != 4)
			show_open(all[i], 20);
	}
	ok = plan_is(&right, "");
	other.es.vlans.answers = vids(20, 30, 30);
	doubt.es.vlans = other.es.vlans;
	doubt.es.vlans.doubt = ZEVPN_ROWS_DOUBT_ASKED;
	ok = plan_is(&other, "vlans port in +30 -10 out +30 -10") && ok;
	ok = plan_is(&doubt, "vlans port in -10 out -10") && ok;
	/* the native one opens: what has no tag goes with it */
	native.es.vlans.pvid = 10;
	native.es.vlans.untagged = vids(10, 10, 10);
	ok = plan_is(&native, "del port all-drop in, del port all-drop out, vlans port in +0") &&
	     ok;
	/* somebody has changed one: it goes, and as long as it is there no other comes */
	seen = shown_row(ZEBRA_TC_ROW_TAGGED_DROP, IN, 0, 0);
	seen.key.pref--;
	seen.key.handle += 20;
	zebra_tc_look_add(look_of(&changed, PORT), &seen);
	return plan_is(&changed, "vlans port in -20 out +20") && ok;
}

/* From all-active to closed: the path stays until the new drops were seen. */
static bool plan_path_waits(void)
{
	struct scene first = scene_right(), seen = scene_right();
	bool ok;

	close_port(&first);
	ok = plan_is(&first, CLOSES ", vlans port in +10,20 out +10,20");
	close_port(&seen);
	show_closed(&seen);
	show_open(&seen, 10);
	show_open(&seen, 20);
	return plan_is(&seen, PATH_GOES ", " NO_MARKERS) && ok;
}

/* And back: the port stays closed until all of the path was seen. */
static bool plan_closed_waits(void)
{
	struct scene first = scene_bare(), marks = scene_right(), seen = scene_right(),
		     unread = scene_right();
	bool ok;

	show_closed(&first);
	show_open(&first, 10);
	ok = plan_is(&first,
		     "put br clear in, put br clear out, put port bias-drop 1, put port bias-drop 2, put port non-df-drop, put port jump, vlans port in -10 out -10");
	marks.es.role.role = ZEVPN_ROLE_DF;
	show_closed(&marks);
	darr_setlen(look_of(&marks, VX_2)->own, 2);
	ok = plan_is(&marks, "put vx2 peer-marker 2") && ok;
	show_closed(&seen);
	ok = plan_is(&seen,
		     "del port tagged-drop in, del port all-drop in, del port tagged-drop out, del port all-drop out") &&
	     ok;
	/* the bridge was not read: nothing touches the markers, and they mark */
	show_closed(&unread);
	look_of(&unread, BR)->error = EIO;
	return plan_is(&unread,
		       "del port tagged-drop in, del port all-drop in, del port tagged-drop out, del port all-drop out") &&
	       ok;
}

/* A closed port of a bridge that is one domain, whose EVI is open: it needs no row. */
static struct scene scene_whole_open(void)
{
	struct scene s = scene_bare();

	close_port(&s);
	s.es.vlans.answers = s.es.vlans.evis = (struct zebra_tc_vlans){};
	s.es.vlans.whole_open = true;
	return s;
}

static bool plan_whole_open(void)
{
	struct scene opens = scene_whole_open(), filtered = scene_whole_open(),
		     rest = scene_whole_open(), closes = scene_whole_open(),
		     asked = scene_whole_open();
	bool ok;

	show_closed(&opens);
	ok = plan_is(&opens,
		     "del port tagged-drop in, del port all-drop in, del port tagged-drop out, del port all-drop out");
	/* the bridge had VLANs a moment ago */
	show_closed(&filtered);
	show_open(&filtered, 10);
	ok = plan_is(&filtered,
		     "del port tagged-drop in, del port all-drop in, del port tagged-drop out, del port all-drop out, vlans port in -10 out -10") &&
	     ok;
	ok = plan_is(&rest, "") && ok;
	closes.es.vlans.whole_open = false;
	ok = plan_is(&closes, CLOSES) && ok;
	/* in doubt nothing opens */
	show_closed(&asked);
	asked.es.vlans.doubt = ZEVPN_ROWS_DOUBT_ASKED;
	return plan_is(&asked, "") && ok;
}

/* The answers of the EVIs differ: the drop of today, with accepts in front. */
static bool plan_split(void)
{
	struct scene was_all = scene_right(), was_none = scene_right(), all = scene_right(),
		     lost = scene_right();
	bool ok;

	was_all.es.role.role = ZEVPN_ROLE_DF;
	was_all.es.vlans.evis = vids(10, 20, 20);
	was_all.es.vlans.answers = vids(10, 10, 10);
	was_all.es.vlans.port_seen = true;
	was_none.es = all.es = was_all.es;
	darr_setlen(look_of(&was_all, PORT)->own, 3);
	/* the open VLAN does not lose its broadcast in between */
	ok = plan_is(&was_all, "vlans port chain +10, put port non-df-drop");
	ok = plan_is(&was_none, "vlans port chain +10") && ok;
	all.es.vlans.answers = vids(10, 20, 20);
	show_accept(&all, PORT, ZEBRA_TC_VLANS_CHAIN, 10);
	ok = plan_is(&all, "del port non-df-drop, vlans port chain -10") && ok;
	/* nobody can say which bridge it is in: what is open stays so */
	lost.es = was_none.es;
	show_accept(&lost, PORT, ZEBRA_TC_VLANS_CHAIN, 10);
	lost.devs[PORT - BR].bridge_known = false;
	return plan_is(&lost, NO_MARKERS) && ok;
}

/* A port that an earlier run had closed is closed before any segment is known. */
static bool plan_start_closed(void)
{
	struct scene drop = scene_bare(), accept = scene_bare(), young = scene_bare(),
		     over = scene_bare(), changed = scene_bare();
	struct scene *all[] = { &drop, &accept, &young, &over };
	struct zebra_tc_seen seen;
	bool ok;

	for (size_t i = 0; i < array_size(all); i++) {
		all[i]->es.port = IFINDEX_INTERNAL;
		all[i]->loop.start_over = all[i] == &over;
		all[i]->looked[PORT - BR] = all[i] == &young;
		show_open(all[i], 10);
		if (all[i] != &accept)
			show(all[i], PORT, ZEBRA_TC_ROW_TAGGED_DROP, IN, 0, 0);
	}
	ok = plan_is(&drop,
		     "put port all-drop in, put port tagged-drop out, put port all-drop out, vlans port in -10 out -10");
	/* the last trace of it stays until a drop was seen */
	ok = plan_is(&accept, CLOSES) && ok;
	ok = plan_is(&young, "del port tagged-drop in, vlans port in -10 out -10") && ok;
	ok = plan_is(&over, "del port tagged-drop in, vlans port in -10 out -10") && ok;
	/* somebody has changed the one row that is left: it is the last trace */
	changed.es.port = IFINDEX_INTERNAL;
	changed.loop.start_over = changed.looked[PORT - BR] = false;
	seen = shown_row(ZEBRA_TC_ROW_TAGGED_DROP, IN, 0, 0);
	seen.content.act = ZEBRA_TC_ACT_PASS;
	zebra_tc_look_add(look_of(&changed, PORT), &seen);
	return plan_is(&changed,
		       "put port all-drop in, put port tagged-drop out, put port all-drop out") &&
	       ok;
}

/* ---- what an earlier run left, and what this one has heard ---- */

enum start_left {
	LEFT_NONE,
	/* the drop of all, as the node that forwards for none has it */
	LEFT_ALL,
	/* that of what has a tag, behind the accept of VLAN 10 */
	LEFT_TAGGED,
	LEFT_BOTH,
	/* without the accept */
	LEFT_BOTH_SHUT,
	/* the drop of all, by this run */
	LEFT_OWN,
	LEFT_KINDS,
};
enum start_said {
	SAID_NOTHING,
	/* this node forwards for VLAN 10, and nobody knows yet for 20 */
	SAID_PART,
	/* for each, and a word is that of a session that is over */
	SAID_KEPT,
	/* for each, by two sessions */
	SAID_TWICE,
	SAID_FORWARDS,
	/* for VLAN 10 alone */
	SAID_SPLIT,
	SAID_OTHER,
	SAID_KINDS,
};
enum start_time { TIME_UNCONFIGURED, TIME_RUNS, TIME_OVER, TIME_KINDS };
enum start_peers {
	PEERS_NONE,
	/* with what filters them, or one without it */
	PEERS_HERE,
	PEERS_BARE,
	/* one of the two that the port has drops for */
	PEERS_ONE,
	PEERS_TOO_MANY,
	PEERS_KINDS,
};
enum start_place {
	PLACE_RIGHT,
	/* nobody knows yet whether the VXLAN devices mark */
	PLACE_NO_MODE,
	/* they are not in the port's bridge */
	PLACE_NO_VXLAN,
	/* nobody knows yet in which bridge the port is */
	PLACE_UNKNOWN,
	PLACE_KINDS,
};

struct start_case {
	enum start_left left;
	enum start_said said;
	enum start_time time;
	enum start_peers peers;
	enum start_place place;
};

static struct scene start_scene(const struct start_case *c)
{
	struct scene s = scene_bare();
	struct zevpn_role_answer *role = &s.es.role;
	const bool split = c->said == SAID_PART || c->said == SAID_SPLIT;

	show_clears(&s);
	show_markers(&s, VX);
	show_markers(&s, VX_2);
	show(&s, PORT, ZEBRA_TC_ROW_JUMP, OUT, 0, 0);
	show(&s, PORT, ZEBRA_TC_ROW_BIAS_DROP, OUT, 1, 0);
	if (c->peers != PEERS_BARE)
		show(&s, PORT, ZEBRA_TC_ROW_BIAS_DROP, OUT, 2, 0);
	if (c->left != LEFT_NONE && c->left != LEFT_TAGGED)
		show(&s, PORT, ZEBRA_TC_ROW_NON_DF_DROP, OUT, 0, 0);
	if (c->left == LEFT_TAGGED || c->left == LEFT_BOTH || c->left == LEFT_BOTH_SHUT)
		show(&s, PORT, ZEBRA_TC_ROW_OVERLAY_TAGGED_DROP, OUT, 0, 0);
	if (c->left == LEFT_TAGGED || c->left == LEFT_BOTH)
		show_accept(&s, PORT, ZEBRA_TC_VLANS_CHAIN, 10);
	s.looked[PORT - BR] = c->left == LEFT_OWN;

	s.es.session = c->said == SAID_TWICE ? 0 : 7;
	role->role = c->said == SAID_KEPT || c->said == SAID_TWICE || c->said == SAID_FORWARDS
			     ? ZEVPN_ROLE_DF
			     : ZEVPN_ROLE_NOT_DF;
	role->reason = c->said == SAID_NOTHING ? ZEVPN_ROLE_NO_WORD : ZEVPN_ROLE_ELECTED;
	role->some = split;
	role->said_all = c->said >= SAID_TWICE;
	if (split)
		s.es.vlans = (struct zevpn_dp_vlans){
			.answers = vids(10, 10, 10),
			.evis = vids(10, 20, 20),
			.port_seen = true,
			.untagged = vids(10, 10, 10),
		};
	if (c->peers == PEERS_NONE || c->peers == PEERS_TOO_MANY)
		memset(role->peers, 0, sizeof(role->peers));
	if (c->peers == PEERS_NONE)
		role->peer_count = 0;
	if (c->peers == PEERS_ONE) {
		role->peers[1] = addr(0);
		role->peer_count = 1;
	}
	if (c->peers == PEERS_TOO_MANY)
		role->peer_count = ES_VTEP_MAX_CNT + 1;
	s.es.peer_routed = c->peers != PEERS_NONE;

	s.loop.start_over = c->time == TIME_OVER;
	s.loop.configured_since = c->time == TIME_UNCONFIGURED ? 0 : s.now - SEC;
	if (c->place == PLACE_NO_VXLAN)
		s.devs[VX - BR].bridge = s.devs[VX_2 - BR].bridge = IFINDEX_INTERNAL;
	if (c->place == PLACE_NO_MODE)
		s.devs[VX - BR].kind = s.devs[VX_2 - BR].kind = ZEVPN_DP_KIND_VXLAN_UNKNOWN;
	if (c->place == PLACE_UNKNOWN)
		s.devs[PORT - BR].bridge_known = false;
	return s;
}

static bool plan_drops_row(const struct zevpn_dp_plan *plan, enum zebra_tc_row row)
{
	enum tc_filter_parent hook;

	for (unsigned int i = 0; i < darr_len(plan->writes); i++) {
		const struct zevpn_dp_write *w = &plan->writes[i];

		if (w->ifindex == PORT && w->op == ZEVPN_DP_DELETE &&
		    zebra_tc_row_of(&w->own.key, w->own.kind, false, &hook).row == row)
			return true;
	}
	return false;
}

/*
 * A drop of an earlier run goes when the start is over, or when bgpd has said all of the port
 * to this run and the other nodes are known: no matter how long the node as a whole still
 * waits. A drop that is wanted stays, and so does each until what keeps the frames of the
 * peers out is there.
 */
static bool start_case_right(const struct start_case *c)
{
	const bool split = c->said == SAID_PART || c->said == SAID_SPLIT;
	const bool forwards = c->said == SAID_KEPT || c->said == SAID_TWICE ||
			      c->said == SAID_FORWARDS;
	const bool active = c->place == PLACE_RIGHT || c->place == PLACE_NO_MODE;
	const bool both = c->left == LEFT_BOTH || c->left == LEFT_BOTH_SHUT;
	const bool all = c->left == LEFT_ALL || c->left == LEFT_OWN || both;
	const bool tagged = c->left == LEFT_TAGGED || both;
	const bool knows = c->said >= SAID_FORWARDS && c->time != TIME_UNCONFIGURED && active &&
			   (c->peers == PEERS_HERE || c->peers == PEERS_BARE);
	/* without the marks nothing shows that the one drop stops what the other one does */
	const bool may = c->place != PLACE_UNKNOWN && (c->place != PLACE_NO_MODE || forwards) &&
			 (c->time == TIME_OVER || c->left == LEFT_OWN || knows);
	const bool waits = active && (c->peers == PEERS_BARE ||
				      (c->place == PLACE_NO_MODE &&
				       (c->peers == PEERS_HERE || c->peers == PEERS_ONE)));
	const bool all_wanted = active && !forwards && !split;
	const bool tagged_wanted = active && split;
	/*
	 * The one drop goes when the other is there, and for a port without a tag that
	 * nobody knows when no accept is in front of that
	 */
	const bool instead_of_all = !tagged_wanted || both;
	const bool instead_of_tagged = all_wanted ? c->left == LEFT_BOTH_SHUT : !waits;
	struct scene s = start_scene(c);
	struct zevpn_dp_plan plan;
	struct seen_by v;
	bool ok, goes_all, goes_tagged;

	scene_enter(&s);
	view_make(&v, &s);
	zevpn_dp_decide(&plan, &v.view, s.now);
	goes_all = plan_drops_row(&plan, ZEBRA_TC_ROW_NON_DF_DROP);
	goes_tagged = plan_drops_row(&plan, ZEBRA_TC_ROW_OVERLAY_TAGGED_DROP);
	ok = goes_all == (all && !all_wanted && may && !waits && instead_of_all) &&
	     goes_tagged == (tagged && !tagged_wanted && may && instead_of_tagged);
	/* whatever goes, those of the peers stay */
	if (active && (c->peers == PEERS_HERE || c->peers == PEERS_BARE))
		ok = ok && !plan_drops_row(&plan, ZEBRA_TC_ROW_BIAS_DROP) &&
		     !plan_drops_row(&plan, ZEBRA_TC_ROW_JUMP);
	if (!ok && fault == FAULT_NONE) {
		char text[1024];

		plan_text(text, sizeof(text), &plan);
		printf("  left %u, said %u, time %u, peers %u, place %u: %s\n", c->left, c->said,
		       c->time, c->peers, c->place, text);
	}
	zevpn_dp_plan_fini(&plan);
	darr_free(v.evidence.devs);
	scene_fini(&s);
	return ok;
}

static bool plan_start_every_word(void)
{
	bool ok = true;

	for (unsigned int i = 0;
	     i < LEFT_KINDS * SAID_KINDS * TIME_KINDS * PEERS_KINDS * PLACE_KINDS; i++) {
		unsigned int rest = i;
		struct start_case c;

		c.left = rest % LEFT_KINDS, rest /= LEFT_KINDS;
		c.said = rest % SAID_KINDS, rest /= SAID_KINDS;
		c.time = rest % TIME_KINDS, rest /= TIME_KINDS;
		c.peers = rest % PEERS_KINDS, rest /= PEERS_KINDS;
		c.place = rest;
		ok = start_case_right(&c) && ok;
	}
	return ok;
}

/* An accept is at home on a port alone. Without a record nobody knows what the device is. */
static bool plan_accept_elsewhere(void)
{
	struct scene s = scene_right(), gone = scene_right();
	bool ok;

	show_accept(&s, ACC, ZEBRA_TC_VLANS_IN, 10);
	show_accept(&s, VX, ZEBRA_TC_VLANS_CHAIN, 20);
	ok = plan_is(&s, "vlans acc in -10, vlans vx chain -20");
	show_accept(&gone, ACC, ZEBRA_TC_VLANS_IN, 10);
	forget_record(&gone, ACC);
	return plan_is(&gone, "") && ok;
}

/* A closed port with VLAN 10 and 20 open, as it is at rest. */
static struct scene scene_closed(void)
{
	struct scene s = scene_bare();

	close_port(&s);
	show_closed(&s);
	show_open(&s, 10);
	show_open(&s, 20);
	return s;
}

/* What closed the port goes when it is a member of a bond, also in the start: the bond closes */
static bool plan_closed_joins(void)
{
	static const char *const go =
		"del port tagged-drop in, del port all-drop in, del port tagged-drop out, del port all-drop out, vlans port in -10,20 out -10,20";
	struct scene s;
	bool ok = true;

	for (int start_over = 0; start_over < 2; start_over++) {
		s = scene_closed();
		s.devs[PORT - BR].kind = ZEVPN_DP_KIND_OTHER;
		s.devs[PORT - BR].bridge = IFINDEX_INTERNAL;
		s.devs[PORT - BR].bond = ACC;
		s.es.port = IFINDEX_INTERNAL;
		s.loop.start_over = start_over;
		ok = plan_is(&s, go) && ok;
	}
	/* nobody can say yet what it is a port of: no drop goes */
	s = scene_closed();
	s.devs[PORT - BR].kind = ZEVPN_DP_KIND_OTHER;
	s.devs[PORT - BR].bridge_known = false;
	s.es.port = IFINDEX_INTERNAL;
	return plan_is(&s, "vlans port in -10,20 out -10,20") && ok;
}

/* A member of a port whose VLANs are closed gets a row for LACP if it is asked for, and none else */
static bool plan_lacp_closed(void)
{
	struct scene none = scene_closed(), sign = scene_closed();

	none.devs[ACC - BR].bridge = sign.devs[ACC - BR].bridge = IFINDEX_INTERNAL;
	none.devs[ACC - BR].bond = sign.devs[ACC - BR].bond = PORT;
	sign.devs[ACC - BR].out_of_sync = true;
	return plan_is(&none, "") & plan_is(&sign, "put acc lacp-out-of-sync");
}

/* The port is under a hold for 10 s. */
static bool plan_held_vlans(struct scene *s, int64_t tried_ago, const char *want, int64_t due)
{
	struct zevpn_dp_loop_dev held = {
		.ifindex = PORT,
		.tries = 9,
		.last_try = s->now - tried_ago,
		.hold = 10 * SEC,
		.held_until = s->now - tried_ago + 10 * SEC,
	};
	struct zevpn_dp_plan plan;
	struct seen_by v;
	char text[1024];
	bool ok;

	held.tried_for.dev = *scene_dev(s, PORT);
	darr_push(s->loop.devs, held);
	scene_enter(s);
	view_make(&v, s);
	zevpn_dp_decide(&plan, &v.view, s->now);
	plan_text(text, sizeof(text), &plan);
	ok = strmatch(text, want) && plan.held_until == (due ? held.last_try + due : 0);
	if (!ok && fault == FAULT_NONE)
		printf("  want: %s\n  plan: %s\n  held until %" PRId64 "\n", want, text,
		       plan.held_until ? plan.held_until - held.last_try : 0);
	zevpn_dp_plan_fini(&plan);
	darr_free(v.evidence.devs);
	scene_fini(s);
	return ok;
}

static bool plan_holds_vlans(void)
{
	struct scene early = scene_closed(), later = scene_closed(), opens = scene_closed(),
		     gone = scene_bare(), split = scene_right();
	bool ok;

	/* 20 closes and 30 opens: the first is tried again each second */
	early.es.vlans.answers = later.es.vlans.answers = vids(10, 30, 30);
	ok = plan_held_vlans(&early, SEC / 2, "", SEC);
	ok = plan_held_vlans(&later, SEC, "vlans port in -20 out -20", 10 * SEC) && ok;
	opens.es.vlans.answers = vids(10, 20, 30);
	ok = plan_held_vlans(&opens, SEC, "", 10 * SEC) && ok;
	/* somebody takes the clsact again and again */
	close_port(&gone);
	look_of(&gone, PORT)->place = ZEBRA_TC_PLACE_NONE;
	ok = plan_held_vlans(&gone, SEC, "clsact port", 0) && ok;
	/* all-active with one answer: a missing drop is held as ever */
	split.es.vlans.evis = vids(10, 20, 20);
	scene_had(&split);
	darr_setlen(look_of(&split, PORT)->own, 3);
	return plan_held_vlans(&split, SEC / 2, "", SEC) && ok;
}

/* It stops nothing, so it does not keep the index from a peer that waits for one. */
static bool plan_unmarked_index(void)
{
	struct scene idle = scene_right(), marked = scene_right();
	bool ok;

	/* the port closes: the path waits until its drops were seen */
	close_port(&idle);
	close_port(&marked);
	/* the index is still that of a VTEP which is no peer any more */
	idle.indexes.idx[9].vtep = marked.indexes.idx[9].vtep = addr(9);
	show(&idle, PORT, ZEBRA_TC_ROW_BIAS_DROP, OUT, 9, 0);
	ok = plan_is(&idle, "del port bias-drop 9, " CLOSES ", vlans port in +10,20 out +10,20");
	show(&marked, PORT, ZEBRA_TC_ROW_BIAS_DROP, OUT, 9, 0);
	show(&marked, VX, ZEBRA_TC_ROW_PEER_MARKER, IN, 9, 9);
	return plan_is(&marked, CLOSES ", vlans port in +10,20 out +10,20") && ok;
}

/* The frames of its peers are not told apart, so none of them takes an index. */
static bool closed_no_index(void)
{
	bool ok = true;

	for (int closed = 0; closed < 2; closed++) {
		struct scene s = scene_bare();
		struct seen_by v;

		if (closed)
			close_port(&s);
		memset(s.indexes.idx, 0, sizeof(s.indexes.idx));
		/* each is free for long */
		for (unsigned int i = 1; i <= s.indexes.pool; i++) {
			s.indexes.idx[i].free_since = 1;
			s.indexes.idx[i].free_passes = 9;
		}
		scene_enter(&s);
		view_make(&v, &s);
		zevpn_dp_index_step(&s.indexes, v.view.facts, v.view.evidence, v.view.pass);
		ok &= (zevpn_dp_index_of(&s.indexes, &s.es.role.peers[0]) == 0) == closed;
		darr_free(v.evidence.devs);
		scene_fini(&s);
	}
	return ok;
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

/* ---- what is sent of a plan ---- */

/* What can happen while a part of the accepts is out. */
enum {
	NOTHING,
	ES_CHANGES,
	OTHER_ES_CHANGES,
	OTHER_ES_GOES,
	PORT_REPLACED,
	VX_GOES,
	HAPPENINGS,
};

/* Two segments of one bridge, at PORT and ACC. */
struct outlet {
	struct zevpn_dp_dev devs[DEVS];
	struct zevpn_dp_es ess[2];
	unsigned int es_count;
	uint64_t changes;
	/* by what happened */
	bool was[HAPPENINGS];
};

static struct zevpn_dp_facts outlet_facts(const struct outlet *o)
{
	return (struct zevpn_dp_facts){
		.devs = o->devs, .dev_count = DEVS, .ess = o->ess, .es_count = o->es_count
	};
}

static void outlet_happens(struct outlet *o, unsigned int what)
{
	o->was[what] = true;
	if (what == ES_CHANGES)
		o->ess[0].changes = ++o->changes;
	else if (what == OTHER_ES_CHANGES)
		o->ess[1].changes = ++o->changes;
	else if (what == OTHER_ES_GOES)
		o->es_count = 1;
	else if (what == PORT_REPLACED)
		o->devs[PORT - BR].record = 77;
	else if (what == VX_GOES)
		o->devs[VX - BR].record = 0;
}

/* What a write stands on is not as it was, by the list above. */
static bool outlet_moved(const struct outlet *o, ifindex_t ifindex)
{
	bool other = o->was[OTHER_ES_CHANGES] || o->was[OTHER_ES_GOES];

	switch (ifindex) {
	case PORT:
		return o->was[ES_CHANGES] || o->was[PORT_REPLACED];
	case ACC:
		return other;
	case VX:
		return o->was[ES_CHANGES] || other || o->was[VX_GOES];
	}
	return o->was[ES_CHANGES] || other;
}

static bool outlet_gone(const struct outlet *o, ifindex_t ifindex)
{
	return (ifindex == PORT && o->was[PORT_REPLACED]) || (ifindex == VX && o->was[VX_GOES]);
}

static const struct {
	ifindex_t ifindex;
	enum zevpn_dp_op op;
	/* of the accepts: a delete in the first place, puts in the last */
	vlanid_t del, put[3];
} outlet_writes[] = {
	{ BR, ZEVPN_DP_PUT },
	{ PORT, ZEVPN_DP_PUT },
	{ PORT, ZEVPN_DP_VLANS, 10, { 20, 63, 64 } },
	{ PORT, ZEVPN_DP_DELETE },
	{ ACC, ZEVPN_DP_VLANS, 30, { 20, 1, 4094 } },
	{ VX, ZEVPN_DP_PUT },
	{ VX, ZEVPN_DP_DELETE },
	{ BR, ZEVPN_DP_CLSACT },
};

static void outlet_plan(struct zevpn_dp_plan *plan)
{
	memset(plan, 0, sizeof(*plan));
	for (unsigned int i = 0; i < array_size(outlet_writes); i++) {
		struct zevpn_dp_write write = {
			.ifindex = outlet_writes[i].ifindex,
			.op = outlet_writes[i].op,
			.own.key.pref = i,
		};

		if (write.op == ZEVPN_DP_VLANS) {
			darr_append_nz(write.vlans, ZEBRA_TC_VLANS_PLACES);
			zebra_tc_vlans_set(&write.vlans[0].del, outlet_writes[i].del);
			for (unsigned int n = 0; n < 3; n++)
				zebra_tc_vlans_set(&write.vlans[ZEBRA_TC_VLANS_CHAIN].put,
						   outlet_writes[i].put[n]);
		}
		darr_push(plan->writes, write);
	}
}

static bool outlet_part_is(const struct zebra_tc_vlans_write part[], vlanid_t del,
			   const vlanid_t *puts, unsigned int count)
{
	struct zebra_tc_vlans want_del = {}, want_put = {};

	if (del)
		zebra_tc_vlans_set(&want_del, del);
	for (unsigned int i = 0; i < count; i++)
		zebra_tc_vlans_set(&want_put, puts[i]);
	return !memcmp(&part[0].del, &want_del, sizeof(want_del)) &&
	       !memcmp(&part[ZEBRA_TC_VLANS_CHAIN].put, &want_put, sizeof(want_put)) &&
	       zebra_tc_vlans_count(part) == count + (del ? 1 : 0);
}

static const int outlet_errors[] = { 0, EIO, ENODATA };

/* An answer to a part is a number: what happened before it, and the errno. */
#define OUTLET_ANSWERS (HAPPENINGS * array_size(outlet_errors))
/* two devices with two parts each */
#define OUTLET_PARTS 4

/*
 * order has the answers to the parts that go out, used is how many of them there were.
 * Each write is completed once, in the order of the plan.
 */
static bool outlet_run(const struct zevpn_dp_dev devs[DEVS],
		       const unsigned int order[OUTLET_PARTS], unsigned int *used)
{
	struct outlet o = { .es_count = 2, .changes = 5 };
	struct zevpn_dp_sending sending = {};
	struct zevpn_dp_facts facts;
	struct zevpn_dp_plan plan;
	bool ok = true, sent;

	*used = 0;
	memcpy(o.devs, devs, sizeof(o.devs));
	o.ess[0] = (struct zevpn_dp_es){ .port = PORT, .port_known = true, .changes = 5 };
	/* when this one goes the newest change is still the other's */
	o.ess[1] = (struct zevpn_dp_es){ .port = ACC, .port_known = true, .changes = 4 };
	facts = outlet_facts(&o);
	outlet_plan(&plan);
	zevpn_dp_sending_begin(&sending, &plan, &facts);
	ok = !plan.writes;
	for (unsigned int i = 0; ok && i < array_size(outlet_writes); i++) {
		ifindex_t ifindex = outlet_writes[i].ifindex;
		enum zevpn_dp_op op = outlet_writes[i].op;
		struct zevpn_dp_send_next next;
		vlanid_t puts[3], del = outlet_writes[i].del;
		unsigned int left = op == ZEVPN_DP_VLANS ? 3 : 0;
		int error = 0, answer;

		sent = false;
		/* the lowest first */
		memcpy(puts, outlet_writes[i].put, sizeof(puts));
		if (puts[0] > puts[1])
			puts[0] = outlet_writes[i].put[1], puts[1] = outlet_writes[i].put[0];
		while (op == ZEVPN_DP_VLANS && (left || del)) {
			bool moved = outlet_moved(&o, ifindex);
			unsigned int count = MIN(left, del ? 1U : 2U);

			if (outlet_gone(&o, ifindex) || (moved && !del)) {
				error = error ? error : ENODATA;
				break;
			}
			if (moved)
				left = count = 0;
			facts = outlet_facts(&o);
			next_wanted(&sending, &facts, &next);
			ok = ok && next.what == ZEVPN_DP_SEND_PART &&
			     next.write.ifindex == ifindex && !next.write.vlans &&
			     outlet_part_is(next.part, del, &puts[3 - left], count);
			sent = true;
			del = 0;
			left -= count;
			/* nothing goes out beside it */
			next_wanted(&sending, &facts, &next);
			ok = ok && next.what == ZEVPN_DP_SEND_NONE;
			if (*used == OUTLET_PARTS) {
				ok = false;
				break;
			}
			outlet_happens(&o, order[*used] % HAPPENINGS);
			answer = outlet_errors[order[*used] / HAPPENINGS];
			(*used)++;
			zevpn_dp_sending_answered(&sending, answer);
			error = error ? error : answer;
		}
		facts = outlet_facts(&o);
		next_wanted(&sending, &facts, &next);
		if (op != ZEVPN_DP_VLANS && (outlet_gone(&o, ifindex) ||
					     (op == ZEVPN_DP_DELETE && outlet_moved(&o, ifindex))))
			error = ENODATA;
		ok = ok && next.write.own.key.pref == i && next.write.op == op &&
		     next.write.ifindex == ifindex && !next.write.vlans && next.error == error &&
		     next.withdrawn == (error && !sent) &&
		     next.what == (op == ZEVPN_DP_VLANS || error ? ZEVPN_DP_SEND_DONE
								 : ZEVPN_DP_SEND_WRITE);
	}
	if (ok) {
		struct zevpn_dp_send_next next;

		next_wanted(&sending, &facts, &next);
		ok = next.what == ZEVPN_DP_SEND_NONE;
	}
	zevpn_dp_sending_fini(&sending);
	return ok;
}

/* The last answer that was used takes its next value, so no order comes twice. */
static bool sending_every_order(void)
{
	struct scene s = scene_bare();
	unsigned int order[OUTLET_PARTS] = {}, used;
	bool ok;

	do {
		ok = outlet_run(s.devs, order, &used);
		if (!ok)
			printf("  order %u %u %u %u\n", order[0], order[1], order[2], order[3]);
		for (unsigned int i = used; i < OUTLET_PARTS; i++)
			order[i] = 0;
		while (used && ++order[used - 1] == OUTLET_ANSWERS)
			order[--used] = 0;
	} while (ok && used);
	scene_fini(&s);
	return ok;
}

/* What goes out for the view, up to a part or the end: the parts and the writes, as a text. */
static bool turn_sends(struct zevpn_dp_sending *sending, const struct seen_by *v, int64_t now,
		       char *buf, size_t len)
{
	struct zevpn_dp_send_next next;
	size_t at = strlen(buf);

	for (;;) {
		zevpn_dp_sending_next(sending, &v->facts, 2, &next);
		switch (next.what) {
		case ZEVPN_DP_SEND_NONE:
			return false;
		case ZEVPN_DP_SEND_ASK:
			zevpn_dp_sending_ask(sending, &v->view, now);
			break;
		case ZEVPN_DP_SEND_PART:
			at += snprintfrr(buf + at, len - at, "part");
			accepts_text(buf + at, len - at, next.part);
			return true;
		case ZEVPN_DP_SEND_WRITE:
			if (next.write.own.key.pref == 21 && !next.write.own.key.chain)
				snprintfrr(buf + at, len - at, ", jump-miss");
			at = strlen(buf);
			break;
		case ZEVPN_DP_SEND_DONE:
			break;
		}
	}
}

/*
 * Five accepts go in three parts, and the jump for flooded frames is behind them. At each
 * turn the last accept and that jump are wanted or not, in every order: each goes out when
 * it is wanted at its own turn, whatever was wanted before.
 */
static bool sending_asks_in_turn(void)
{
	bool ok = true;

	for (unsigned int order = 0; order < 1U << 8; order++) {
		char text[256] = "", want[256];
		struct zevpn_dp_sending sending = {};
		struct zevpn_dp_plan plan;
		struct scene s = scene_right();
		bool accept, jump, more = true;
		struct seen_by v;

		s.miss = ZEBRA_TC_MISS_ROW_WANTED;
		s.es.role.role = ZEVPN_ROLE_DF;
		s.es.vlans.port_seen = true;
		/* the drop for broadcast is not there yet: the accepts go in front of it */
		darr_setlen(look_of(&s, PORT)->own, 3);
		for (vlanid_t vid = 10; vid <= 60; vid += 10)
			zebra_tc_vlans_set(&s.es.vlans.evis, vid);
		s.es.vlans.answers = s.es.vlans.evis;
		zebra_tc_vlans_unset(&s.es.vlans.answers, 60);
		scene_enter(&s);
		view_make(&v, &s);
		zevpn_dp_decide(&plan, &v.view, s.now);
		zevpn_dp_sending_begin(&sending, &plan, &v.facts);
		darr_free(v.evidence.devs);
		for (unsigned int turn = 0; more && turn < 5; turn++) {
			accept = !(order & 1U << turn % 4);
			jump = !(order & 16U << turn % 4);
			s.miss = jump ? ZEBRA_TC_MISS_ROW_WANTED : ZEBRA_TC_MISS_ROW_GOES;
			zebra_tc_vlans_unset(&s.es.vlans.answers, 50);
			if (accept)
				zebra_tc_vlans_set(&s.es.vlans.answers, 50);
			view_make(&v, &s);
			more = turn_sends(&sending, &v, s.now, text, sizeof(text));
			darr_free(v.evidence.devs);
			if (more)
				zevpn_dp_sending_answered(&sending, 0);
		}
		/* the third part is the turn of the fifth accept, and the jump comes behind */
		accept = !(order & 4);
		jump = !(order & (accept ? 16U << 3 : 16U << 2));
		snprintfrr(want, sizeof(want), "part chain +10,20part chain +30,40%s%s",
			   accept ? "part chain +50" : "", jump ? ", jump-miss" : "");
		if (!strmatch(text, want)) {
			if (ok)
				printf("  order %u, want: %s\n  sent: %s\n", order, want, text);
			ok = false;
		}
		zevpn_dp_sending_fini(&sending);
		scene_fini(&s);
	}
	return ok;
}

/* ---- the loop ---- */

/* A wrong step around the function: what it is told, or what it leaves. */
static enum zevpn_dp_todo loop_step(struct zevpn_dp_loop *loop,
				    const struct zevpn_dp_loop_event *event,
				    const struct zevpn_dp_start *start, int64_t now)
{
	struct zevpn_dp_start wrong = *start;
	struct zevpn_dp_loop_event told = *event;
	struct zevpn_dp_plan plan = {};
	enum zevpn_dp_todo todo;

	if (fault == FAULT_START_UNCONFIGURED)
		wrong.configured = true;
	if (fault == FAULT_START_NO_PEERS)
		wrong.peers_here = true;
	if (fault == FAULT_START_FOR_GOOD && !start->peers_here)
		loop->configured_since = 0;
	if (fault == FAULT_LOOK_BESIDE_WRITE && event->kind == ZEVPN_DP_LOOP_WRITTEN)
		loop->out = 1;
	if (event->kind == ZEVPN_DP_LOOP_DECIDED) {
		plan = *event->plan;
		told.plan = &plan;
		if (fault == FAULT_HOLD_WITHOUT_END)
			plan.held_until = 0;
	}
	if (event->kind == ZEVPN_DP_LOOP_LOOKED && !event->error)
		for (unsigned int i = 0; i < darr_len(loop->devs); i++)
			if (fault == FAULT_LOOK_SETS_BACK)
				loop->devs[i].tries = 0;
	if (fault == FAULT_BELL_MOVES_PERIOD && event->kind == ZEVPN_DP_LOOP_BELL && loop->ended)
		loop->ended = now;
	todo = zevpn_dp_loop_step(loop, &told, &wrong, now);
	if (fault == FAULT_REFUSED_IS_FORGOTTEN && event->kind == ZEVPN_DP_LOOP_DECIDED &&
	    plan.held_until)
		darr_reset(loop->sent);
	return todo;
}

/* The start is over a while: nothing more to wait for. */
static const struct zevpn_dp_start started = { true, true, true, true, true };

/* What a pass can find: the kernel keeps what the scene shows, whatever is written. */
struct play {
	struct scene s;
	struct zevpn_dp_start start;
	/* a look takes this long, and a write */
	int64_t look_takes;
	int64_t write_takes;
	int write_error;
	/* the times of the passes, and of the tries on each device: darrs */
	int64_t *passes;
	int64_t *tries[DEVS];
	/* the loop stopped, or did two things at once */
	bool broken;
};

static void play_note(struct play *p, const struct zevpn_dp_plan *plan)
{
	for (unsigned int i = 0; i < darr_len(plan->writes); i++)
		if (!i || plan->writes[i].ifindex != plan->writes[i - 1].ifindex)
			darr_push(p->tries[plan->writes[i].ifindex - BR], p->s.now);
}

/* A write that is told has no sets: they were the plan's, which is gone. */
static bool sent_without_sets(const struct zevpn_dp_loop *loop)
{
	for (unsigned int i = 0; i < darr_len(loop->sent); i++)
		if (loop->sent[i].write.vlans)
			return false;
	return true;
}

/* The writes go out and answer one behind the other. */
static enum zevpn_dp_todo play_writes(struct play *p, const struct zevpn_dp_plan *plan)
{
	enum zevpn_dp_todo todo = ZEVPN_DP_TODO_NONE;

	for (unsigned int i = 0; i < darr_len(plan->writes); i++) {
		/* what the kernel answers to, and nothing that the plan knew beside it */
		const struct zevpn_dp_write answer = {
			.ifindex = plan->writes[i].ifindex,
			.op = plan->writes[i].op,
			.own = plan->writes[i].own,
		};
		struct zevpn_dp_loop_event event = {
			.kind = ZEVPN_DP_LOOP_WRITTEN,
			.write = &answer,
			.error = p->write_error,
		};

		if (todo != ZEVPN_DP_TODO_NONE)
			p->broken = true;
		p->s.now += p->write_takes;
		todo = loop_step(&p->s.loop, &event, &p->start, p->s.now);
		p->broken |= !sent_without_sets(&p->s.loop);
	}
	return todo;
}

static enum zevpn_dp_todo play_decide(struct play *p)
{
	struct zevpn_dp_loop_event event = { .kind = ZEVPN_DP_LOOP_DECIDED };
	struct zevpn_dp_plan plan;
	enum zevpn_dp_todo todo;
	struct seen_by v;

	view_make(&v, &p->s);
	event.index_due = zevpn_dp_index_step(&p->s.indexes, &v.facts, &p->s.evidence, &v.pass);
	zevpn_dp_decide(&plan, &v.view, p->s.now);
	event.plan = &plan;
	event.facts = &v.facts;
	event.pass = &v.pass;
	play_note(p, &plan);
	todo = loop_step(&p->s.loop, &event, &p->start, p->s.now);
	if (darr_len(plan.writes))
		todo = play_writes(p, &plan);
	zevpn_dp_plan_fini(&plan);
	darr_free(v.evidence.devs);
	return todo;
}

/* A whole pass over the five devices, with what is written behind it. */
static enum zevpn_dp_todo play_pass(struct play *p)
{
	const ifindex_t list[DEVS] = { BR, PORT, VX, VX_2, ACC };
	struct zevpn_dp_loop_event event = {
		.kind = ZEVPN_DP_LOOP_PASS,
		.list = list,
		.list_count = DEVS,
	};
	enum zevpn_dp_todo todo = loop_step(&p->s.loop, &event, &p->start, p->s.now);

	darr_push(p->passes, p->s.now);
	darr_reset(p->s.evidence.devs);
	scene_enter(&p->s);
	event.kind = ZEVPN_DP_LOOP_LOOKED;
	for (unsigned int i = 0; i < DEVS; i++) {
		if (todo != ZEVPN_DP_TODO_NONE)
			p->broken = true;
		p->s.now += p->look_takes;
		event.ifindex = list[i];
		event.error = p->s.looks[i].error;
		todo = loop_step(&p->s.loop, &event, &p->start, p->s.now);
	}
	if (todo != ZEVPN_DP_TODO_DECIDE) {
		p->broken = true;
		return ZEVPN_DP_TODO_NONE;
	}
	return play_decide(p);
}

/* Go on until the time, waked by nothing but the loop itself. */
static void play_until(struct play *p, int64_t until)
{
	const struct zevpn_dp_loop_event timer = { .kind = ZEVPN_DP_LOOP_TIMER };
	enum zevpn_dp_todo todo = loop_step(&p->s.loop, &timer, &p->start, p->s.now);

	while (!p->broken && p->s.now < until) {
		/* a loop that does not come to rest */
		if (darr_len(p->passes) > 5000)
			p->broken = true;
		if (todo == ZEVPN_DP_TODO_PASS) {
			todo = play_pass(p);
			continue;
		}
		if (p->s.loop.wake <= p->s.now) {
			p->broken = true;
			return;
		}
		if (p->s.loop.wake > until) {
			p->s.now = until;
			return;
		}
		p->s.now = p->s.loop.wake;
		todo = loop_step(&p->s.loop, &timer, &p->start, p->s.now);
	}
}

static enum zevpn_dp_todo play_event(struct play *p, enum zevpn_dp_loop_event_kind kind)
{
	const struct zevpn_dp_loop_event event = { .kind = kind };

	return loop_step(&p->s.loop, &event, &p->start, p->s.now);
}

static void play_begin(struct play *p, struct scene s)
{
	memset(p, 0, sizeof(*p));
	p->s = s;
	p->start = started;
	p->look_takes = 200;
	p->write_takes = 200;
	p->write_error = ENOSPC;
	zevpn_dp_loop_init(&p->s.loop, p->s.now);
	p->s.loop.start_over = true;
}

static void play_end(struct play *p)
{
	scene_fini(&p->s);
	darr_free(p->passes);
	for (unsigned int i = 0; i < DEVS; i++)
		darr_free(p->tries[i]);
}

/* The most of the times in any span of a minute. */
static unsigned int most_in_a_minute(const int64_t *times)
{
	unsigned int from = 0, most = 0;

	for (unsigned int i = 0; i < darr_len(times); i++) {
		while (times[i] - times[from] >= 60 * SEC)
			from++;
		most = MAX(most, i - from + 1);
	}
	return most;
}

static bool about(int64_t is, int64_t want)
{
	return is >= want && is < want + SEC / 50;
}

/* A put that never holds: four tries at once, then with 200 ms between, up to 10 s. */
static bool loop_rival(void)
{
	/* the first put is no try yet */
	static const int64_t gaps[] = { 0, 0, 0, 0, SEC / 5, SEC * 2 / 5, SEC * 4 / 5 };
	struct scene s = scene_right();
	struct play p;
	int64_t *tries;
	bool ok;

	darr_setlen(look_of(&s, PORT)->own, 3);
	play_begin(&p, s);
	play_until(&p, p.s.now + 600 * SEC);
	tries = p.tries[PORT - BR];
	ok = !p.broken && darr_len(tries) > array_size(gaps) && most_in_a_minute(tries) <= 70;
	for (unsigned int i = 0; ok && i + 1 < darr_len(tries); i++)
		ok = i < array_size(gaps) ? about(tries[i + 1] - tries[i], gaps[i])
					  : tries[i + 1] - tries[i] < SEC + SEC / 50;
	/* and nobody else is written */
	ok = ok && !darr_len(p.tries[0]) && !darr_len(p.tries[VX - BR]);
	play_end(&p);
	return ok;
}

/*
 * What closes the port never holds: while a frame of a closed VLAN passes, the
 * next try is a second away at most. An accept that never holds waits as ever.
 */
static bool loop_rival_closed(void)
{
	static const int64_t longest[] = { SEC, SEC, SEC, SEC, 10 * SEC };
	bool ok = true;

	for (unsigned int i = 0; i < array_size(longest); i++) {
		struct scene s = scene_closed();
		int64_t *tries, most = 0;
		struct play p;

		if (i == 0)
			darr_setlen(look_of(&s, PORT)->own, 3);
		else if (i == 1)
			s.es.vlans.answers = vids(10, 10, 10);
		else if (i == 2)
			look_of(&s, PORT)->own[0].content.act = ZEBRA_TC_ACT_PASS;
		else if (i == 3)
			zebra_tc_look_fini(look_of(&s, PORT));
		else
			s.es.vlans.answers = vids(10, 20, 30);
		if (i == 3)
			look_of(&s, PORT)->place = ZEBRA_TC_PLACE_NONE;
		play_begin(&p, s);
		play_until(&p, p.s.now + 600 * SEC);
		tries = p.tries[PORT - BR];
		for (unsigned int n = 0; n + 1 < darr_len(tries); n++)
			most = MAX(most, tries[n + 1] - tries[n]);
		if (p.broken || !about(most, longest[i])) {
			ok = false;
			if (fault == FAULT_NONE)
				printf("  case %u: %u tries, %" PRId64 " us between two\n", i,
				       darr_len(tries), most);
		}
		play_end(&p);
	}
	return ok;
}

/* The clear is taken out again and again: no marker is without one for more than a second. */
static bool loop_marker_without_clear(void)
{
	struct scene s = scene_right();
	struct play p;
	int64_t *tries;
	bool ok;

	darr_setlen(look_of(&s, BR)->own, 1);
	play_begin(&p, s);
	play_until(&p, p.s.now + 600 * SEC);
	tries = p.tries[VX - BR];
	ok = !p.broken && darr_len(tries) > 500 && most_in_a_minute(tries) <= 70 &&
	     most_in_a_minute(p.tries[0]) <= 70;
	for (unsigned int i = 0; ok && i + 1 < darr_len(tries); i++)
		ok = tries[i + 1] - tries[i] < SEC + SEC / 50;
	play_end(&p);
	return ok;
}

/*
 * One VLAN of an all-active port is closed. Its frames pass until the peers' are
 * marked, and no marker comes before the clear at the bridge, which never holds.
 */
static bool loop_clear_closes(void)
{
	struct scene s = scene_bare();
	int64_t *tries, most = 0;
	struct play p;
	bool ok;

	show_port(&s);
	show_accept(&s, PORT, ZEBRA_TC_VLANS_CHAIN, 10);
	s.es.role.role = ZEVPN_ROLE_DF;
	s.es.vlans.evis = vids(10, 20, 20);
	s.es.vlans.answers = vids(10, 10, 10);
	s.es.vlans.port_seen = true;
	play_begin(&p, s);
	play_until(&p, p.s.now + 600 * SEC);
	tries = p.tries[0];
	for (unsigned int i = 0; i + 1 < darr_len(tries); i++)
		most = MAX(most, tries[i + 1] - tries[i]);
	ok = !p.broken && darr_len(tries) > 500 && about(most, SEC);
	play_end(&p);
	return ok;
}

static bool loop_count_starts_anew(void)
{
	struct scene s = scene_right();
	struct zebra_tc_seen *own, *less = NULL;
	unsigned int before;
	struct play p;
	bool ok;

	own = look_of(&s, PORT)->own;
	for (unsigned int i = 0; i < 3; i++)
		darr_push(less, own[i]);
	look_of(&s, PORT)->own = less;
	play_begin(&p, s);
	play_until(&p, p.s.now + 40 * SEC);
	/* 50 s without a write do not free it */
	look_of(&p.s, PORT)->own = own;
	play_until(&p, p.s.now + 50 * SEC);
	look_of(&p.s, PORT)->own = less;
	before = darr_len(p.tries[PORT - BR]);
	play_event(&p, ZEVPN_DP_LOOP_CHANGE);
	play_until(&p, p.s.now + SEC / 10);
	ok = !p.broken && darr_len(p.tries[PORT - BR]) - before == 1;
	/* 100 s do */
	look_of(&p.s, PORT)->own = own;
	play_until(&p, p.s.now + 100 * SEC);
	look_of(&p.s, PORT)->own = less;
	before = darr_len(p.tries[PORT - BR]);
	play_event(&p, ZEVPN_DP_LOOP_CHANGE);
	play_until(&p, p.s.now + SEC / 10);
	ok = ok && !p.broken && darr_len(p.tries[PORT - BR]) - before == 4;
	play_until(&p, p.s.now + 35 * SEC);
	/* and another role does at once */
	p.s.es.changes++;
	before = darr_len(p.tries[PORT - BR]);
	ok = ok && play_event(&p, ZEVPN_DP_LOOP_CHANGE) == ZEVPN_DP_TODO_PASS;
	play_until(&p, p.s.now + SEC / 10);
	ok = ok && !p.broken && darr_len(p.tries[PORT - BR]) - before == 4;
	darr_free(own);
	play_end(&p);
	return ok;
}

/* Its own look is asked again, later each time, and the others' passes go on. */
static bool loop_look_fails(void)
{
	struct play p;
	int64_t begin;
	bool ok;

	play_begin(&p, scene_right());
	look_of(&p.s, ACC)->error = EIO;
	begin = p.s.now;
	play_until(&p, begin + 100 * SEC);
	/* 200 ms, doubled up to 10 s: 0 0.2 0.6 1.4 3 6.2 12.6 22.6 ... */
	ok = !p.broken && darr_len(p.passes) == 15 && about(p.passes[1] - begin, SEC / 5) &&
	     about(p.passes[5] - begin, 62 * SEC / 10) &&
	     about(p.passes[7] - begin, 226 * SEC / 10);
	look_of(&p.s, ACC)->error = 0;
	play_until(&p, begin + 200 * SEC);
	begin = p.s.now;
	darr_reset(p.passes);
	play_until(&p, begin + 90 * SEC);
	ok = ok && !p.broken && darr_len(p.passes) <= 3;
	play_end(&p);
	return ok;
}

/* It failed, and it is not in the list any more. */
static bool loop_failed_leaves(void)
{
	const ifindex_t list[] = { BR };
	struct zevpn_dp_loop_event event = { .kind = ZEVPN_DP_LOOP_PASS,
					     .list = list,
					     .list_count = 1 };
	struct zevpn_dp_facts facts = {};
	struct zevpn_dp_pass pass = {};
	struct zevpn_dp_plan plan = {};
	struct zevpn_dp_loop loop;
	int64_t now = 10 * SEC;
	bool ok;

	zevpn_dp_loop_init(&loop, now);
	loop.start_over = true;
	loop_step(&loop, &event, &started, now);
	event = (struct zevpn_dp_loop_event){ .kind = ZEVPN_DP_LOOP_LOOKED,
					      .ifindex = BR,
					      .error = EIO };
	ok = loop_step(&loop, &event, &started, now) == ZEVPN_DP_TODO_DECIDE;
	event = (struct zevpn_dp_loop_event){
		.kind = ZEVPN_DP_LOOP_DECIDED, .plan = &plan, .facts = &facts, .pass = &pass
	};
	ok = ok && loop_step(&loop, &event, &started, now) == ZEVPN_DP_TODO_NONE &&
	     loop.wake == now + SEC / 5;
	/* an empty list is a pass that has ended */
	now += SEC / 5;
	event.kind = ZEVPN_DP_LOOP_PASS;
	ok = ok && loop_step(&loop, &event, &started, now) == ZEVPN_DP_TODO_DECIDE;
	event.kind = ZEVPN_DP_LOOP_DECIDED;
	ok = ok && loop_step(&loop, &event, &started, now) == ZEVPN_DP_TODO_NONE &&
	     loop.wake == now + 30 * SEC && !darr_len(loop.devs);
	zevpn_dp_loop_fini(&loop);
	return ok;
}

/* The answer comes behind the time of the next pass: it waits, then it is sent at once. */
static bool loop_slow_write(void)
{
	struct scene s = scene_right();
	struct play p;
	bool ok;

	darr_setlen(look_of(&s, PORT)->own, 2);
	play_begin(&p, s);
	p.write_takes = 31 * SEC;
	/* two writes a pass */
	play_until(&p, p.s.now + 70 * SEC);
	ok = !p.broken && darr_len(p.passes) == 2 &&
	     about(p.passes[1] - p.passes[0], 62 * SEC + SEC / 4);
	play_end(&p);
	return ok;
}

/*
 * Passes leave half of the time to others: each waits as long as the one before
 * it took with its writes, 250 ms at most. A write that is to be tried anew waits
 * for the later of its hold and the pause.
 */
static bool loop_pauses(void)
{
	static const struct {
		int64_t look, write, gap;
	} takes[] = {
		{ 200, 200, 2800 },	  { 10000, 0, 100000 },	    { 0, 20000, 80000 },
		{ 10000, 20000, 180000 }, { 40000, 50000, 550000 }, { SEC, 0, 5 * SEC + SEC / 4 },
	};
	bool ok = true;

	for (unsigned int i = 0; i < array_size(takes); i++) {
		struct scene s = scene_right();
		struct play p;
		bool right;

		/* two filters are missing: two writes a pass */
		darr_setlen(look_of(&s, PORT)->own, 2);
		play_begin(&p, s);
		p.look_takes = takes[i].look;
		p.write_takes = takes[i].write;
		play_until(&p, p.s.now + 300 * SEC);
		right = !p.broken && darr_len(p.passes) > 12 &&
			p.passes[1] - p.passes[0] == takes[i].gap;
		/* nor does a hold end it. Some passes write nothing */
		for (unsigned int n = 0; n + 1 < darr_len(p.passes); n++)
			right = right &&
				p.passes[n + 1] - p.passes[n] >=
					5 * takes[i].look + MIN(5 * takes[i].look, SEC / 4);
		if (!right && fault == FAULT_NONE)
			printf("  case %u: %" PRId64 " us between the first two of %u\n", i,
			       p.passes[1] - p.passes[0], darr_len(p.passes));
		ok = ok && right;
		/* nothing has happened for long: a change waits for nothing */
		p.s.now = p.s.loop.ended + 5 * SEC;
		if (i < 5)
			ok = ok && play_event(&p, ZEVPN_DP_LOOP_CHANGE) == ZEVPN_DP_TODO_PASS;
		play_end(&p);
	}
	return ok;
}

/* Nothing is wrong: a pass every 30 s, and one behind a bell or a change. */
static bool loop_paces(void)
{
	struct play p;
	int64_t begin, ended;
	bool ok;

	play_begin(&p, scene_right());
	begin = p.s.now;
	play_until(&p, begin + 100 * SEC);
	ok = !p.broken && darr_len(p.passes) == 4 && about(p.passes[3] - begin, 90 * SEC) &&
	     p.s.loop.wake - p.s.loop.ended == 30 * SEC;
	/* a bell in the pause: 100 ms behind the end is long over */
	ok = ok && play_event(&p, ZEVPN_DP_LOOP_BELL) == ZEVPN_DP_TODO_PASS;
	p.look_takes = 20000;
	ok = ok && play_pass(&p) == ZEVPN_DP_TODO_NONE;
	ended = p.s.loop.ended;
	/* that one took 100 ms: four times as long behind it for a bell */
	ok = ok && play_event(&p, ZEVPN_DP_LOOP_BELL) == ZEVPN_DP_TODO_NONE &&
	     p.s.loop.wake == ended + 400000;
	/* a change waits as long as the pass took */
	ok = ok && play_event(&p, ZEVPN_DP_LOOP_CHANGE) == ZEVPN_DP_TODO_NONE &&
	     p.s.loop.wake == ended + 100000;
	p.s.now = ended + 100000;
	ok = ok && play_event(&p, ZEVPN_DP_LOOP_TIMER) == ZEVPN_DP_TODO_PASS;
	/* and 100 ms from the begin of a short one */
	p.look_takes = 0;
	ok = ok && play_pass(&p) == ZEVPN_DP_TODO_NONE;
	ok = ok && play_event(&p, ZEVPN_DP_LOOP_CHANGE) == ZEVPN_DP_TODO_NONE &&
	     p.s.loop.wake == p.s.loop.began + 100000;
	/* a bell every second does not move the pass that is due anyway */
	play_end(&p);
	play_begin(&p, scene_right());
	play_until(&p, p.s.now + SEC);
	p.look_takes = 100000;
	for (unsigned int i = 0; ok && i < 400; i++) {
		ended = p.s.loop.ended;
		p.s.now += SEC / 100;
		if (play_event(&p, ZEVPN_DP_LOOP_BELL) == ZEVPN_DP_TODO_PASS)
			ok = play_pass(&p) == ZEVPN_DP_TODO_NONE;
		else
			ok = p.s.loop.wake <= ended + SEC;
	}
	play_end(&p);
	return ok;
}

/* The new peer gets its index when the pool has one, and the loop asks for that itself. */
static bool loop_index_waits(void)
{
	const struct ipaddr third = addr(33);
	struct play p;
	bool ok;

	play_begin(&p, scene_right());
	p.s.es.role.peers[2] = third;
	p.s.es.role.peer_count = 3;
	play_until(&p, p.s.now + SEC * 11 / 10);
	ok = !p.broken && zevpn_dp_index_of(&p.s.indexes, &third) == 3;
	play_end(&p);
	/* two peers, a pool of two, and every index held: nothing to come back for */
	play_begin(&p, scene_right());
	p.s.indexes.pool = 2;
	p.s.es.role.peers[2] = third;
	p.s.es.role.peer_count = 3;
	play_until(&p, p.s.now + 100 * SEC);
	ok = ok && !p.broken && !zevpn_dp_index_of(&p.s.indexes, &third) && darr_len(p.passes) == 4;
	play_end(&p);
	return ok;
}

/* ---- the start ---- */

/* When the start is over, in ms after the loop began, -1: not within 200 s. */
static int64_t start_takes(int64_t configured, int64_t overlay, int64_t echoed, int64_t drained,
			   int64_t peers, int64_t peers_gone)
{
	struct zevpn_dp_start none = {};
	struct play p;
	int64_t begin, over = -1;

	play_begin(&p, scene_right());
	p.s.loop.start_over = false;
	begin = p.s.now;
	/* the caller tells each change, and here in every step of 100 ms */
	for (int64_t ms = 0; ms <= 200000 && over < 0 && !p.broken; ms += 100) {
		p.start = none;
		p.start.configured = configured >= 0 && ms >= configured;
		p.start.overlay = overlay >= 0 && ms >= overlay;
		p.start.echoed = echoed >= 0 && ms >= echoed;
		p.start.queue_empty = drained >= 0 && ms >= drained;
		p.start.peers_here = peers >= 0 && ms >= peers &&
				     (peers_gone < 0 || ms < peers_gone || ms >= peers_gone + 500);
		play_until(&p, begin + ms * 1000);
		if (p.s.loop.start_over)
			over = ms;
		p.s.now = MAX(p.s.now, begin + ms * 1000 + 1);
	}
	if (p.broken)
		over = -2;
	play_end(&p);
	return over;
}

static bool within(int64_t ms, int64_t want)
{
	return ms >= want && ms <= want + 200;
}

static bool start_conditions(void)
{
	/* 3 s behind the last of them, whichever it is */
	return within(start_takes(0, 0, 0, 0, 0, -1), 3000) &&
	       within(start_takes(9000, 0, 0, 0, 0, -1), 12000) &&
	       within(start_takes(0, 9000, 0, 0, 0, -1), 12000) &&
	       within(start_takes(0, 0, 9000, 0, 0, -1), 12000) &&
	       within(start_takes(0, 0, 1000, 9000, 0, -1), 12000) &&
	       within(start_takes(0, 0, 0, 0, 9000, -1), 12000) &&
	       /* one that breaks off begins anew */
	       within(start_takes(0, 0, 0, 0, 0, 2000), 5500);
}

static bool start_configuration(void)
{
	/* nobody can say what is wanted without it */
	return start_takes(-1, 0, 0, 0, 0, -1) == -1 &&
	       start_takes(-1, -1, -1, -1, -1, -1) == -1 &&
	       /* the minute begins with it */
	       within(start_takes(80000, -1, -1, -1, -1, -1), 140000);
}

/* An old drop whose segment has no peer holds the start, but not for good. */
static bool start_peers(void)
{
	return within(start_takes(0, 0, 0, 0, -1, -1), 60000) &&
	       within(start_takes(0, 0, 0, 0, 30000, -1), 33000) &&
	       within(start_takes(0, -1, 0, 0, 0, -1), 60000);
}

/* The queue is asked every second, and its emptiness counts once and behind the echo. */
static bool start_queue(void)
{
	struct play p;
	bool ok;

	play_begin(&p, scene_right());
	p.s.loop.start_over = false;
	p.start = (struct zevpn_dp_start){ true, true, false, true, true };
	play_until(&p, p.s.now + SEC);
	ok = !p.broken && !p.s.loop.queue_drained;
	p.start.echoed = true;
	p.start.queue_empty = false;
	ok = ok && play_event(&p, ZEVPN_DP_LOOP_TIMER) == ZEVPN_DP_TODO_NONE &&
	     p.s.loop.wake == p.s.now + SEC && !p.s.loop.queue_drained;
	p.s.now += SEC;
	p.start.queue_empty = true;
	play_event(&p, ZEVPN_DP_LOOP_TIMER);
	p.start.queue_empty = false;
	p.start.echoed = false;
	ok = ok && p.s.loop.queue_drained && p.s.loop.wake == p.s.now + 3 * SEC;
	p.s.now += 3 * SEC;
	/* what it kept goes at once */
	ok = ok && play_event(&p, ZEVPN_DP_LOOP_TIMER) == ZEVPN_DP_TODO_PASS && p.s.loop.start_over;
	play_end(&p);
	return ok;
}

static bool start_peers_of(bool seen, bool old_drop, bool routed, enum zevpn_role_reason reason)
{
	const struct zevpn_dp_evidence_dev port = { .ifindex = PORT,
						    .seen = seen,
						    .old_drop = old_drop };
	struct zevpn_dp_es es = { .port = PORT, .peer_routed = routed };
	const struct zevpn_dp_facts facts = { .ess = &es, .es_count = 1 };
	struct zevpn_dp_evidence e = {};
	bool here;

	es.role.reason = reason;
	darr_push(e.devs, port);
	here = zevpn_dp_start_peers(&facts, &e);
	darr_free(e.devs);
	return here;
}

static bool start_ports(void)
{
	return start_peers_of(true, false, false, ZEVPN_ROLE_ELECTED) &&
	       !start_peers_of(true, true, false, ZEVPN_ROLE_ELECTED) &&
	       !start_peers_of(false, false, false, ZEVPN_ROLE_NO_WORD) &&
	       start_peers_of(true, true, true, ZEVPN_ROLE_ELECTED) &&
	       start_peers_of(true, true, false, ZEVPN_ROLE_BYPASS);
}

/* Whether a port waits for a peer once these happened to it, the last one a look. */
static bool port_waits(const struct happening *h, size_t count, bool routed)
{
	const struct zevpn_dp_es es = { .port = 7, .peer_routed = routed };
	const struct zevpn_dp_facts facts = { .ess = &es, .es_count = 1 };
	struct zevpn_dp_evidence e = {};
	bool here;

	for (size_t i = 0; i < count; i++)
		happen(&e, &h[i]);
	here = zevpn_dp_start_peers(&facts, &e);
	darr_free(e.devs);
	return !here;
}

/* A drop of what a peer sent says that there was one, if an earlier run put it. */
static bool start_split_horizon(void)
{
	const struct happening bias[] = { LISTED(1), LOOK(1, SHOWS(SHOWN_BIAS_3)),
					  LOOK(1, SHOWS(SHOWN_BIAS_3)) };
	const struct happening non_df[] = { LISTED(1), LOOK(1, SHOWS(SHOWN_NON_DF)) };
	const struct happening jump[] = { LISTED(1), LOOK(1, SHOWS(SHOWN_JUMP)) };
	const struct happening gone[] = { LISTED(1), LOOK(1, SHOWS(SHOWN_BIAS_3)),
					  LOOK(1, ANSWER_NO_QDISC) };
	const struct happening own[] = { LISTED(1), LOOK(1, ANSWER_NO_QDISC), PUT(SHOWN_BIAS_3),
					 LOOK(1, SHOWS(SHOWN_BIAS_3)) };

	return port_waits(bias, array_size(bias), false) &&
	       !port_waits(bias, array_size(bias), true) &&
	       port_waits(non_df, array_size(non_df), false) &&
	       !port_waits(jump, array_size(jump), false) &&
	       !port_waits(gone, array_size(gone), false) &&
	       !port_waits(own, array_size(own), false);
}

/* ---- every order of what can happen to the loop ---- */

/*
 * Two devices, 1 and 2. What is out is counted here, and the time of the next
 * pass follows from a list of what asked for one.
 */
struct order {
	struct zevpn_dp_loop loop;
	int64_t now;
	unsigned int looks_out;
	unsigned int writes_out;
	bool deciding;
	int64_t began;
	int64_t ended;
	/* the last look or write has answered */
	int64_t done;
	/* the earliest that a change, a bell or a plan asked for, 0: none */
	int64_t asked;
	bool changed;
	bool bell;
	/* the looks of a device that failed in a row, and the time of the last */
	unsigned int failed[2];
	int64_t failed_at[2];
};

enum happens {
	/* wait for the timer, or half as long */
	HAPPENS_WAKE,
	HAPPENS_HALF,
	HAPPENS_CHANGE,
	HAPPENS_BELL,
	/* the next answer, quick or slow, good or not */
	HAPPENS_ANSWER,
	HAPPENS_ANSWER_SLOW,
	HAPPENS_REFUSED,
	/* the plan: nothing, two writes, one that waits for a hold or an index */
	HAPPENS_PLAN_NONE,
	HAPPENS_PLAN_WRITES,
	HAPPENS_PLAN_WAITS,
	HAPPENS,
};

static unsigned long orders;

static int64_t order_due(const struct order *o)
{
	int64_t due = o->ended + 30 * SEC, pause = 4 * MIN(o->ended - o->began, SEC / 4);

	if (o->asked)
		due = MIN(due, o->asked);
	if (o->changed)
		due = MIN(due, o->began + SEC / 10);
	if (o->bell)
		due = MIN(due, o->ended + MAX(pause, SEC / 10));
	for (unsigned int i = 0; i < 2; i++)
		if (o->failed[i])
			due = MIN(due, o->failed_at[i] + MIN((SEC / 10) << o->failed[i], 10 * SEC));
	/* and not before the last pass is over as long as it took */
	return MAX(due, o->done + MIN(o->done - o->began, SEC / 4));
}

static bool order_pass(struct order *o)
{
	const ifindex_t list[] = { 1, 2 };
	const struct zevpn_dp_loop_event event = { .kind = ZEVPN_DP_LOOP_PASS,
						   .list = list,
						   .list_count = 2 };

	o->looks_out = 2;
	o->began = o->now;
	o->asked = 0;
	o->changed = false;
	o->bell = false;
	return loop_step(&o->loop, &event, &started, o->now) == ZEVPN_DP_TODO_NONE;
}

/* What the loop said is right for the state it is in, and a pass that is due begins. */
static bool order_right(struct order *o, enum zevpn_dp_todo todo)
{
	bool busy = o->looks_out || o->writes_out || o->deciding;
	int64_t due;

	if (busy)
		return todo == ZEVPN_DP_TODO_NONE && !o->loop.wake;
	due = o->ended ? order_due(o) : o->now;
	if (o->now < due)
		return todo == ZEVPN_DP_TODO_NONE && o->loop.wake == due;
	return todo == ZEVPN_DP_TODO_PASS && order_pass(o);
}

static bool order_answer(struct order *o, struct zevpn_dp_loop_event *event)
{
	const struct zevpn_dp_write write = { .ifindex = o->writes_out };
	unsigned int device = 2 - o->looks_out;

	if (!o->looks_out) {
		o->writes_out--;
		event->kind = ZEVPN_DP_LOOP_WRITTEN;
		event->write = &write;
		if (!o->writes_out)
			o->asked = o->done = o->now;
		return order_right(o, loop_step(&o->loop, event, &started, o->now));
	}
	event->kind = ZEVPN_DP_LOOP_LOOKED;
	event->ifindex = device + 1;
	o->failed[device] = event->error ? o->failed[device] + 1 : 0;
	o->failed_at[device] = o->now;
	o->looks_out--;
	if (o->looks_out)
		return order_right(o, loop_step(&o->loop, event, &started, o->now));
	o->deciding = true;
	o->ended = o->done = o->now;
	return loop_step(&o->loop, event, &started, o->now) == ZEVPN_DP_TODO_DECIDE;
}

static bool order_plan(struct order *o, enum happens what)
{
	const struct zebra_tc_look looks[2] = { { 1, 0, ZEBRA_TC_PLACE_CLSACT },
						{ 2, 0, ZEBRA_TC_PLACE_CLSACT } };
	const struct zevpn_dp_pass pass = { o->began, o->ended, looks, 2 };
	const struct zevpn_dp_facts facts = {};
	struct zevpn_dp_plan plan = {};
	struct zevpn_dp_loop_event event = {
		.kind = ZEVPN_DP_LOOP_DECIDED, .plan = &plan, .facts = &facts, .pass = &pass
	};
	enum zevpn_dp_todo todo;

	for (ifindex_t i = 1; what == HAPPENS_PLAN_WRITES && i <= 2; i++) {
		const struct zevpn_dp_write write = { .ifindex = i };

		darr_push(plan.writes, write);
		darr_push(plan.needing, i);
		o->writes_out++;
	}
	if (what == HAPPENS_PLAN_WAITS) {
		plan.held_until = o->now + 5 * SEC;
		event.index_due = o->now + SEC;
		o->asked = event.index_due;
	}
	o->deciding = false;
	todo = loop_step(&o->loop, &event, &started, o->now);
	zevpn_dp_plan_fini(&plan);
	return order_right(o, todo);
}

/* 0: it cannot happen now, 1: it did and all is right, -1: it is wrong */
static int order_happens(struct order *o, enum happens what)
{
	struct zevpn_dp_loop_event event = { .kind = ZEVPN_DP_LOOP_TIMER };
	bool out = o->looks_out || o->writes_out, idle = !out && !o->deciding;

	switch (what) {
	case HAPPENS_WAKE:
	case HAPPENS_HALF:
		if (!idle)
			return 0;
		o->now += (o->loop.wake - o->now + 1) / (what == HAPPENS_WAKE ? 1 : 2);
		break;
	case HAPPENS_CHANGE:
		event.kind = ZEVPN_DP_LOOP_CHANGE;
		o->changed = true;
		break;
	case HAPPENS_BELL:
		event.kind = ZEVPN_DP_LOOP_BELL;
		o->bell = true;
		break;
	case HAPPENS_ANSWER:
	case HAPPENS_ANSWER_SLOW:
	case HAPPENS_REFUSED:
		if (!out)
			return 0;
		o->now += what == HAPPENS_ANSWER_SLOW ? 40 * SEC : 1000;
		event.error = what == HAPPENS_REFUSED ? EIO : 0;
		return order_answer(o, &event) ? 1 : -1;
	case HAPPENS_PLAN_NONE:
	case HAPPENS_PLAN_WRITES:
	case HAPPENS_PLAN_WAITS:
		if (!o->deciding)
			return 0;
		return order_plan(o, what) ? 1 : -1;
	case HAPPENS:
		return 0;
	}
	return order_right(o, loop_step(&o->loop, &event, &started, o->now)) ? 1 : -1;
}

static void order_copy(struct order *to, const struct order *from)
{
	*to = *from;
	to->loop.devs = NULL;
	to->loop.sent = NULL;
	for (unsigned int i = 0; i < darr_len(from->loop.devs); i++)
		darr_push(to->loop.devs, from->loop.devs[i]);
	for (unsigned int i = 0; i < darr_len(from->loop.sent); i++)
		darr_push(to->loop.sent, from->loop.sent[i]);
}

static bool order_from(const struct order *start, unsigned int depth)
{
	bool ok = true;

	for (unsigned int what = 0; ok && depth && what < HAPPENS; what++) {
		struct order o;
		int happened;

		order_copy(&o, start);
		happened = order_happens(&o, what);
		if (happened) {
			orders++;
			ok = happened > 0 && order_from(&o, depth - 1);
		}
		zevpn_dp_loop_fini(&o.loop);
	}
	return ok;
}

static bool loop_every_order(void)
{
	const struct zevpn_dp_loop_event timer = { .kind = ZEVPN_DP_LOOP_TIMER };
	struct order o = { .now = 1000 * SEC };
	bool ok;

	zevpn_dp_loop_init(&o.loop, o.now);
	o.loop.start_over = true;
	ok = order_right(&o, loop_step(&o.loop, &timer, &started, o.now)) && order_from(&o, 8);
	zevpn_dp_loop_fini(&o.loop);
	return ok;
}

/* ---- what is told of a segment ---- */

static const char *const reason_names[ZEVPN_DP_REASON_MAX] = {
	[ZEVPN_DP_REASON_START] = "start",
	[ZEVPN_DP_REASON_STALE] = "stale",
	[ZEVPN_DP_REASON_UNREADABLE] = "unreadable",
	[ZEVPN_DP_REASON_QDISCS] = "qdiscs",
	[ZEVPN_DP_REASON_STRAY] = "stray",
	[ZEVPN_DP_REASON_VLANS_FAILED] = "vlans-failed",
	[ZEVPN_DP_REASON_VLANS_ASKED] = "vlans-asked",
	[ZEVPN_DP_REASON_NOT_KNOWN] = "not-known",
	[ZEVPN_DP_REASON_NOT_BRIDGED] = "not-bridged",
	[ZEVPN_DP_REASON_NO_VXLAN] = "no-vxlan",
	[ZEVPN_DP_REASON_BYPASS] = "bypass",
	[ZEVPN_DP_REASON_NO_BOND] = "no-bond",
	[ZEVPN_DP_REASON_PER_VNI] = "per-vni",
	[ZEVPN_DP_REASON_ON_TOP] = "on-top",
	[ZEVPN_DP_REASON_TOO_MANY_PEERS] = "too-many-peers",
	[ZEVPN_DP_REASON_NO_INDEX] = "no-index",
	[ZEVPN_DP_REASON_NO_CLEAR] = "no-clear",
	[ZEVPN_DP_REASON_MISSING] = "missing",
	[ZEVPN_DP_REASON_FOREIGN] = "foreign",
	[ZEVPN_DP_REASON_MANY_FOREIGN] = "many-foreign",
	[ZEVPN_DP_REASON_SHARED_BLOCK] = "shared-block",
	[ZEVPN_DP_REASON_UNKNOWN_ATTRIBUTE] = "unknown-attribute",
	[ZEVPN_DP_REASON_CHANGED] = "changed",
	[ZEVPN_DP_REASON_STAYS_CLOSED] = "stays-closed",
};

/* "not-enforced: missing port 23 error 28 held, changed port" */
static void verdict_text(char *buf, size_t len, const struct zevpn_dp_verdict *verdict)
{
	static const char *const states[] = { "in-progress", "unknown", "not-enforced", "none",
					      "enforced" };
	static const char *const whys[] = { "",		  " in-work",	    " error",
					    " no-error",  " plain-ingress", " shared-block",
					    " no-device", " start",	    " waits",
					    " not-known", " stops" };
	size_t at = snprintfrr(buf, len, "%s", states[verdict->state]);

	for (unsigned int i = 0; i < verdict->reason_count && at < len; i++) {
		const struct zevpn_dp_reason *r = &verdict->reasons[i];

		at += snprintfrr(buf + at, len - at, "%s %s", i ? "," : ":", reason_names[r->kind]);
		if (r->device && at < len)
			at += snprintfrr(buf + at, len - at, " %s", device_name(r->device));
		if (r->pref && at < len)
			at += snprintfrr(buf + at, len - at, " %u", r->pref);
		if (r->count && at < len)
			at += snprintfrr(buf + at, len - at, " %u", r->count);
		if (at < len)
			at += snprintfrr(buf + at, len - at, "%s", whys[r->why]);
		if (r->error && at < len)
			at += snprintfrr(buf + at, len - at, " %d", r->error);
		if (r->why_device && at < len)
			at += snprintfrr(buf + at, len - at, " %s", device_name(r->why_device));
		if (r->has_vid && at < len)
			at += snprintfrr(buf + at, len - at, " vlan %u", r->vid);
		if (r->held_until && at < len)
			at += snprintfrr(buf + at, len - at, " held");
	}
}

/*
 * A line for a state that lasts, for every nine passes: once four passes in
 * a row have the same reason, and once until the filters are in force.
 */
static bool told_once(void)
{
	/* a letter for each verdict: the state, the first reason and its device */
	static const struct {
		enum zevpn_dp_state state;
		enum zevpn_dp_reason_kind kind;
		ifindex_t device;
		bool start;
	} says[] = {
		{ ZEVPN_DP_ENFORCED },
		{ ZEVPN_DP_IN_PROGRESS, ZEVPN_DP_REASON_CHANGED, PORT },
		{ ZEVPN_DP_NOT_ENFORCED, ZEVPN_DP_REASON_STRAY, PORT },
		{ ZEVPN_DP_NOT_ENFORCED, ZEVPN_DP_REASON_STRAY, VX },
		{ ZEVPN_DP_UNKNOWN, ZEVPN_DP_REASON_FOREIGN, PORT },
		{ ZEVPN_DP_NOT_ENFORCED, ZEVPN_DP_REASON_STRAY, PORT, true },
	};
	enum { PASSES = 9, KINDS = array_size(says) };
	struct zevpn_dp_verdict verdicts[KINDS] = {};
	unsigned int all = 1, lines = 0;

	for (unsigned int i = 0; i < KINDS; i++) {
		verdicts[i].state = says[i].state;
		verdicts[i].reason_count = i ? 1 : 0;
		verdicts[i].reasons[0].kind = says[i].kind;
		verdicts[i].reasons[0].device = says[i].device;
	}

	for (unsigned int i = 0; i < PASSES; i++)
		all *= KINDS;
	for (unsigned int n = 0; n < all; n++) {
		struct zevpn_dp_lasting lasting = {};
		unsigned int was[PASSES], rest = n;
		/* what the last line was about, 0: it is in force since */
		unsigned int line = 0;

		for (unsigned int i = 0; i < PASSES; i++, rest /= KINDS) {
			unsigned int is = rest % KINDS;
			bool want = i >= 3 && is >= 2 && is <= 4 && line != is &&
				    was[i - 1] == is && was[i - 2] == is && was[i - 3] == is;

			was[i] = is;
			if (!is)
				line = 0;
			if (zevpn_dp_lasting_step(&lasting, &verdicts[is], !says[is].start) != want)
				return false;
			if (want)
				line = is;
			lines += want;
		}
	}
	return lines;
}

/*
 * Five times four passes, each time with one of three reasons or in force: a line
 * for each reason, whichever came between, until the filters are in force.
 */
static bool told_once_in_turns(void)
{
	enum { TURNS = 5, REASONS = 3 };
	unsigned int all = 1;

	for (unsigned int i = 0; i < TURNS; i++)
		all *= REASONS + 1;
	for (unsigned int n = 0; n < all; n++) {
		struct zevpn_dp_lasting lasting = {};
		unsigned int rest = n, told = 0;

		for (unsigned int i = 0; i < TURNS * 4; i++) {
			unsigned int is = rest % (REASONS + 1);
			struct zevpn_dp_verdict verdict = { .state = ZEVPN_DP_ENFORCED };
			bool want = is && i % 4 == 3 && !(told >> is & 1);

			if (is) {
				verdict.state = ZEVPN_DP_NOT_ENFORCED;
				verdict.reason_count = 1;
				verdict.reasons[0].kind = is == 1 ? ZEVPN_DP_REASON_FOREIGN
								  : ZEVPN_DP_REASON_STRAY;
				verdict.reasons[0].device = is == 3 ? VX : PORT;
			} else {
				told = 0;
			}
			/* the same reason twice in a row lasted before */
			if (zevpn_dp_lasting_step(&lasting, &verdict, true) != want)
				return false;
			told |= want << is;
			if (i % 4 == 3)
				rest /= REASONS + 1;
		}
	}
	return true;
}

/* A wrong step before the function. */
static void verdict_of(struct zevpn_dp_verdict *verdict, const struct scene *s)
{
	struct seen_by v;

	view_make(&v, s);
	if (s->loop.ended)
		v.pass.ended = s->loop.ended;
	if (s->loop.phase == ZEVPN_DP_LOOKING)
		v.pass = (struct zevpn_dp_pass){};
	if (fault == FAULT_CHANGE_BACK_IS_NONE)
		v.ess[0].changes = v.ess[0].changes_began;
	if (fault == FAULT_ACCESS_PORT_LEFT_OUT)
		darr_setlen(v.evidence.devs, 4);
	for (unsigned int i = 0; i < DEVS; i++)
		if (fault == FAULT_FOREIGN_LEFT_OUT)
			v.looks[i].others_count = 0;
	zevpn_dp_verdict(verdict, &v.view, &v.ess[0], s->now);
	darr_free(v.evidence.devs);
}

/* ---- no VLAN is open at a port ---- */

/* The scene, which goes with it. */
static bool shut_is(struct scene *s, ifindex_t ifindex, bool want)
{
	struct seen_by v;
	bool shut;

	scene_enter(s);
	view_make(&v, s);
	/* a pass that has not ended */
	if (s->loop.phase == ZEVPN_DP_LOOKING)
		v.pass = (struct zevpn_dp_pass){};
	shut = zevpn_dp_shut(&v.view, ifindex, s->now);
	darr_free(v.evidence.devs);
	scene_fini(s);
	return shut == want;
}

/* All VLANs of the port are to be closed, and have the rows for it. */
static struct scene scene_shut(void)
{
	struct scene s = scene_bare();

	close_port(&s);
	memset(&s.es.vlans.answers, 0, sizeof(s.es.vlans.answers));
	show_closed(&s);
	return s;
}

static bool port_shut(void)
{
	struct scene s = scene_shut();
	bool ok = shut_is(&s, PORT, true);

	s = scene_shut();
	s.es.vlans.answers = vids(10, 10, 10);
	ok = shut_is(&s, PORT, false) && ok;
	s = scene_shut();
	s.es.vlans.whole_open = true;
	ok = shut_is(&s, PORT, false) && ok;
	s = scene_shut();
	show_open(&s, 10);
	ok = shut_is(&s, PORT, false) && ok;
	s = scene_shut();
	s.es.changes = s.es.changes_began + 1;
	ok = shut_is(&s, PORT, false) && ok;
	s = scene_shut();
	look_of(&s, PORT)->error = EIO;
	ok = shut_is(&s, PORT, false) && ok;
	/* a row for LACP at a link of its bond is missing, which opens nothing */
	s = scene_shut();
	s.devs[ACC - BR].bridge = IFINDEX_INTERNAL;
	s.devs[ACC - BR].bond = PORT;
	s.devs[ACC - BR].out_of_sync = true;
	ok = shut_is(&s, PORT, true) && ok;
	s = scene_bare();
	close_port(&s);
	memset(&s.es.vlans.answers, 0, sizeof(s.es.vlans.answers));
	return shut_is(&s, PORT, false) && ok;
}

/* listed: zebra has heard of the device that has the number of ACC now */
static bool link_seen_is(struct scene *s, bool listed, bool want, bool want_row)
{
	struct seen_by v;
	unsigned int count = 0;
	bool seen, row;

	scene_enter(s);
	view_make(&v, s);
	for (unsigned int i = 0; i < v.facts.dev_count; i++)
		if (listed || v.devs[i].ifindex != ACC)
			v.devs[count++] = v.devs[i];
	v.facts.dev_count = count;
	seen = zevpn_dp_link_seen(&v.view, ACC, &row);
	darr_free(v.evidence.devs);
	scene_fini(s);
	return seen == want && row == want_row;
}

/* What a pass read at a link of the bond is said of the device that was read, and of no other */
static bool link_seen(void)
{
	struct scene s = scene_member(true, true);
	bool ok = link_seen_is(&s, true, true, false);

	s = scene_member(true, true);
	show_lacp(&s, ACC);
	ok = link_seen_is(&s, true, true, true) && ok;
	s = scene_member(true, true);
	show_lacp(&s, ACC);
	look_of(&s, ACC)->error = EIO;
	ok = link_seen_is(&s, true, false, false) && ok;
	s = scene_member(true, true);
	show_lacp(&s, ACC);
	s.remade = ACC;
	ok = link_seen_is(&s, true, false, false) && ok;
	/* the number is another device's already, and that one is not known yet */
	s = scene_member(true, true);
	show_lacp(&s, ACC);
	return link_seen_is(&s, false, false, false) && ok;
}

static bool rows_seen_is(struct scene *s, bool want)
{
	struct zevpn_dp_verdict verdict;
	struct seen_by v;
	bool seen;

	scene_enter(s);
	view_make(&v, s);
	if (s->loop.phase == ZEVPN_DP_LOOKING)
		v.pass = (struct zevpn_dp_pass){};
	zevpn_dp_verdict(&verdict, &v.view, &s->es, s->now);
	seen = zevpn_dp_rows_seen(&verdict);
	darr_free(v.evidence.devs);
	scene_fini(s);
	if (seen != want)
		fprintf(stderr, "rows seen: %d, state %d, reason %d\n", seen, verdict.state,
			verdict.reason_count ? (int)verdict.reasons[0].kind : -1);
	return seen == want;
}

/* What holds the link of a closed port may go when the pass has shown that the rows are there. */
static bool port_rows_seen(void)
{
	struct zevpn_dp_verdict verdict = { .reason_count = 1 };
	struct scene s = scene_shut();
	unsigned int hide = 0;
	bool ok = rows_seen_is(&s, true);

	s = scene_bare();
	close_port(&s);
	ok = rows_seen_is(&s, false) && ok;
	s = scene_shut();
	show_open(&s, 10);
	memset(&s.es.vlans.answers, 0, sizeof(s.es.vlans.answers));
	ok = rows_seen_is(&s, false) && ok;
	s = scene_shut();
	s.es.changes = s.es.changes_began + 1;
	ok = rows_seen_is(&s, false) && ok;
	s = scene_shut();
	look_of(&s, PORT)->error = EIO;
	ok = rows_seen_is(&s, false) && ok;
	s = scene_shut();
	s.loop.phase = ZEVPN_DP_LOOKING;
	ok = rows_seen_is(&s, false) && ok;

	/* what the next pass can say more of hides a row, a filter of another does not */
	for (int kind = 0; kind < ZEVPN_DP_REASON_MAX; kind++) {
		verdict.reasons[0].kind = kind;
		if (!zevpn_dp_rows_seen(&verdict))
			hide++;
		else
			ok = zevpn_dp_reason_state(kind) != ZEVPN_DP_IN_PROGRESS && ok;
	}
	verdict.reasons[0].kind = ZEVPN_DP_REASON_FOREIGN;
	return zevpn_dp_rows_seen(&verdict) && hide == 10 && ok;
}

static bool covered_is(struct scene s, enum zebra_evpn_es_covered *covered,
		       enum zebra_evpn_es_covered want)
{
	struct zevpn_dp_picture picture;
	struct zevpn_dp_verdict verdict;
	struct seen_by v;

	scene_enter(&s);
	view_make(&v, &s);
	zevpn_dp_picture_make(&picture, &v.view, s.now);
	zevpn_dp_picture_verdict(&verdict, &picture, &s.es);
	*covered = zevpn_dp_covered_step(*covered, &verdict, &picture, &s.es);
	zevpn_dp_picture_fini(&picture);
	darr_free(v.evidence.devs);
	scene_fini(&s);
	if (*covered != want)
		fprintf(stderr, "covered: %d, not %d, reason %d\n", *covered, want,
			verdict.reason_count ? (int)verdict.reasons[0].kind : -1);
	return *covered == want;
}

static struct scene scene_shut_bare(void)
{
	struct scene s = scene_bare();

	close_port(&s);
	memset(&s.es.vlans.answers, 0, sizeof(s.es.vlans.answers));
	return s;
}

/*
 * The link of the port was held by the zebra before, or by this one while the port was one
 * that no filter covers. It may go up behind the pass that shows the port closed.
 */
static bool port_covered(void)
{
	enum zebra_evpn_es_covered covered = ZEBRA_EVPN_ES_COVERED_NOT_KNOWN;
	bool ok = covered_is(scene_shut_bare(), &covered, ZEBRA_EVPN_ES_COVERED_NOT_KNOWN);
	struct scene s;

	ok = covered_is(scene_shut_bare(), &covered, ZEBRA_EVPN_ES_COVERED_NOT_KNOWN) && ok;
	ok = covered_is(scene_shut(), &covered, ZEBRA_EVPN_ES_COVERED_BY_FILTERS) && ok;
	/* it has been up since, and a row that is lost sets no link down */
	ok = covered_is(scene_shut_bare(), &covered, ZEBRA_EVPN_ES_COVERED_BY_FILTERS) && ok;

	/* a row for LACP at a link of its bond is missing, which opens nothing */
	s = scene_shut();
	s.devs[ACC - BR].bridge = IFINDEX_INTERNAL;
	s.devs[ACC - BR].bond = PORT;
	s.devs[ACC - BR].out_of_sync = true;
	covered = ZEBRA_EVPN_ES_COVERED_NOT_KNOWN;
	ok = covered_is(s, &covered, ZEBRA_EVPN_ES_COVERED_BY_FILTERS) && ok;

	/* an open port is known at once, its frames are no reason to hold it */
	covered = ZEBRA_EVPN_ES_COVERED_NOT_KNOWN;
	ok = covered_is(scene_bare(), &covered, ZEBRA_EVPN_ES_COVERED_BY_FILTERS) && ok;

	for (unsigned int i = 0; i < 3; i++) {
		const enum zebra_evpn_es_covered from = i;

		covered = zevpn_dp_covered_form(from, false, true);
		ok = covered_is(scene_shut_bare(), &covered, ZEBRA_EVPN_ES_COVERED_NOT_KNOWN) && ok;
		ok = covered_is(scene_shut(), &covered, ZEBRA_EVPN_ES_COVERED_BY_FILTERS) && ok;
		ok = zevpn_dp_covered_form(from, true, true) == from && ok;
		ok = zevpn_dp_covered_form(from, true, false) == from && ok;
		ok = zevpn_dp_covered_form(from, false, false) == from && ok;
	}
	return ok;
}

/*
 * The scene, which goes with it: whether frames of VLAN 10 and of 20 are stopped at the
 * port, 'y' or 'n', or "?" when nobody can say.
 */
static bool closed_are(struct scene *s, const char *want)
{
	struct zevpn_dp_picture picture;
	struct zebra_tc_vlans closed;
	char text[3] = "?";
	struct seen_by v;

	scene_enter(s);
	view_make(&v, s);
	if (s->loop.phase == ZEVPN_DP_LOOKING)
		v.pass = (struct zevpn_dp_pass){};
	zevpn_dp_picture_make(&picture, &v.view, s->now);
	if (zevpn_dp_picture_closed(&closed, &picture, &v.ess[0])) {
		text[0] = zebra_tc_vlans_has(&closed, 10) ? 'y' : 'n';
		text[1] = zebra_tc_vlans_has(&closed, 20) ? 'y' : 'n';
	}
	zevpn_dp_picture_fini(&picture);
	darr_free(v.evidence.devs);
	scene_fini(s);
	if (strcmp(text, want))
		printf("  want: %s\n  told: %s\n", want, text);
	return !strcmp(text, want);
}

static bool port_vlans_closed(void)
{
	struct scene s = scene_shut();
	bool ok = closed_are(&s, "yy");

	/* one is open, or was and its accept is still there */
	s = scene_shut();
	s.es.vlans.answers = vids(10, 10, 10);
	show_open(&s, 10);
	ok = closed_are(&s, "ny") && ok;
	s = scene_shut();
	show_open(&s, 10);
	ok = closed_are(&s, "ny") && ok;
	/* it stays so whatever else has changed of the segment */
	s = scene_shut();
	s.es.changes = s.es.changes_began + 1;
	ok = closed_are(&s, "yy") && ok;
	/* the drops are not there yet */
	s = scene_bare();
	close_port(&s);
	memset(&s.es.vlans.answers, 0, sizeof(s.es.vlans.answers));
	ok = closed_are(&s, "nn") && ok;
	/* nobody has looked, or the look has failed, or it was at another device */
	s = scene_shut();
	s.loop.phase = ZEVPN_DP_LOOKING;
	ok = closed_are(&s, "?") && ok;
	s = scene_shut();
	look_of(&s, PORT)->error = EIO;
	ok = closed_are(&s, "?") && ok;
	/* the form is another one now */
	s = scene_right();
	show_closed(&s);
	return closed_are(&s, "?") && ok;
}

/* A port that was closed and whose segment is all-active now, or that has none. */
static bool port_left(void)
{
	struct scene s = scene_right();
	bool ok = shut_is(&s, PORT, true);

	s = scene_right();
	show_closed(&s);
	ok = shut_is(&s, PORT, false) && ok;
	s = scene_right();
	show_open(&s, 10);
	ok = shut_is(&s, PORT, false) && ok;
	s = scene_right();
	s.es.changes = s.es.changes_began + 1;
	ok = shut_is(&s, PORT, false) && ok;

	s = scene_right();
	ok = shut_is(&s, ACC, true) && ok;
	s = scene_right();
	show_accept(&s, ACC, ZEBRA_TC_VLANS_IN, 10);
	ok = shut_is(&s, ACC, false) && ok;
	s = scene_right();
	look_of(&s, ACC)->error = EIO;
	ok = shut_is(&s, ACC, false) && ok;
	s = scene_right();
	s.evidence.qdiscs = ZEVPN_DP_QDISCS_FAILED;
	ok = shut_is(&s, ACC, false) && ok;
	s = scene_right();
	s.loop.phase = ZEVPN_DP_LOOKING;
	ok = shut_is(&s, ACC, false) && ok;
	/* what the pass saw is of the device that had the number before */
	s = scene_right();
	s.remade = ACC;
	ok = shut_is(&s, ACC, false) && ok;
	s = scene_shut();
	s.remade = PORT;
	ok = shut_is(&s, PORT, false) && ok;
	/* no pass asks a device that can have no filter */
	s = scene_right();
	return shut_is(&s, ACC + 100, true) && ok;
}

/* The pass asks no device at which an earlier one has seen nothing: there still is nothing. */
static bool port_left_unasked(void)
{
	struct scene s = scene_right();
	bool ok;

	s.unasked = ACC;
	ok = shut_is(&s, ACC, true);
	s = scene_right();
	s.unasked = ACC;
	show_accept(&s, ACC, ZEBRA_TC_VLANS_IN, 10);
	ok = shut_is(&s, ACC, false) && ok;
	/* nobody has seen it yet */
	s = scene_right();
	s.unasked = ACC;
	s.looked[ACC - BR] = false;
	look_of(&s, ACC)->error = EIO;
	return shut_is(&s, ACC, false) && ok;
}

/* The scene, which goes with it, is told as want. */
static bool told_as(struct scene *s, const char *want)
{
	struct zevpn_dp_verdict verdict;
	char text[1024];
	bool ok;

	if (!s->loop.started)
		s->loop.started = s->now - 1000 * SEC;
	scene_enter(s);
	verdict_of(&verdict, s);
	verdict_text(text, sizeof(text), &verdict);
	ok = strmatch(text, want);
	if (!ok && fault == FAULT_NONE)
		printf("  want: %s\n  told: %s\n", want, text);
	scene_fini(s);
	return ok;
}

static bool told_right(void)
{
	struct scene s = scene_right(), df = scene_right(), gateway = scene_right();
	bool ok = told_as(&s, "enforced");

	df.es.role.role = ZEVPN_ROLE_DF;
	df.es.role.peer_count = 0;
	darr_setlen(look_of(&df, PORT)->own, 0);
	darr_setlen(look_of(&df, VX)->own, 1);
	darr_setlen(look_of(&df, VX_2)->own, 1);
	ok = told_as(&df, "enforced") && ok;
	look_shows(look_of(&gateway, VX), shown(SHOWN_GATEWAY_DROP));
	return told_as(&gateway, "enforced") && ok;
}

/* No pass yet, or none for a minute, and the read of the qdiscs. */
static bool told_time(void)
{
	struct scene first = scene_right(), late = scene_right(), old = scene_right(),
		     asked = scene_right(), long_asked = scene_right(), failing = scene_right();
	bool ok;

	first.loop.phase = ZEVPN_DP_LOOKING;
	first.loop.started = first.now - 59 * SEC;
	ok = told_as(&first, "in-progress: start, not-known port");
	late.loop.phase = ZEVPN_DP_LOOKING;
	late.loop.started = late.now - 60 * SEC;
	ok = told_as(&late, "unknown: stale, not-known port") && ok;
	old.loop.ended = old.now - 60 * SEC;
	ok = told_as(&old, "unknown: stale") && ok;
	asked.loop.started = asked.now - 59 * SEC;
	asked.evidence.qdiscs = ZEVPN_DP_QDISCS_ASKED;
	ok = told_as(&asked, "in-progress: start") && ok;
	long_asked.evidence.qdiscs = ZEVPN_DP_QDISCS_ASKED;
	ok = told_as(&long_asked, "unknown: qdiscs") && ok;
	failing.evidence.qdiscs = ZEVPN_DP_QDISCS_FAILED;
	return told_as(&failing, "unknown: qdiscs") && ok;
}

static bool told_unreadable(void)
{
	struct scene port = scene_right(), access_port = scene_right(), harmless = scene_right();
	bool ok;

	look_of(&port, PORT)->error = EIO;
	ok = told_as(&port, "unknown: unreadable port 5");
	/* it was never read, so it could drop */
	look_of(&access_port, ACC)->error = EIO;
	access_port.looked[ACC - BR] = false;
	ok = told_as(&access_port, "unknown: unreadable acc 5") && ok;
	look_of(&harmless, ACC)->error = EIO;
	return told_as(&harmless, "enforced") && ok;
}

static bool told_strays(void)
{
	struct scene s = scene_right(), start = scene_right(), waits = scene_right(),
		     acc = scene_right(), other_bridge = scene_right(), lost = scene_right(),
		     plain = scene_right();
	bool ok;

	s.es.role.role = ZEVPN_ROLE_DF;
	start.es = s.es;
	ok = told_as(&s, "not-enforced: stray port 23 in-work");
	start.loop.start_over = false;
	start.looked[PORT - BR] = false;
	ok = told_as(&start, "not-enforced: stray port 23 start") && ok;
	damage_clear(&waits);
	ok = told_as(&waits, "not-enforced: stray br 22 waits vx, no-clear br 22 in-work") && ok;
	show(&acc, ACC, ZEBRA_TC_ROW_MARKER, IN, 0, 0);
	ok = told_as(&acc, "not-enforced: stray acc 17 in-work") && ok;
	/* it is in no bridge, so it is no device of the segment */
	show(&other_bridge, ACC, ZEBRA_TC_ROW_MARKER, IN, 0, 0);
	other_bridge.devs[ACC - BR].bridge = IFINDEX_INTERNAL;
	ok = told_as(&other_bridge, "enforced") && ok;
	show(&lost, ACC, ZEBRA_TC_ROW_NON_DF_DROP, OUT, 0, 0);
	lost.devs[ACC - BR].bridge_known = false;
	ok = told_as(&lost, "not-enforced: stray acc 23 not-known, not-known acc") && ok;
	darr_setlen(look_of(&plain, PORT)->own, 0);
	look_of(&plain, PORT)->place = ZEBRA_TC_PLACE_INGRESS;
	show(&plain, PORT, ZEBRA_TC_ROW_JUMP, OUT, 0, 0);
	return told_as(&plain,
		       "not-enforced: stray port 20 in-work, missing port 20 plain-ingress") &&
	       ok;
}

static bool told_facts(void)
{
	struct scene port = scene_right(), bridge = scene_bare(), mode = scene_right(),
		     gone = scene_right();
	bool ok;

	port.es.port_known = false;
	darr_setlen(look_of(&port, PORT)->own, 0);
	ok = told_as(&port, "in-progress: not-known port");
	bridge.devs[PORT - BR].bridge_known = false;
	ok = told_as(&bridge, "in-progress: not-known port") && ok;
	mode.devs[VX - BR].kind = ZEVPN_DP_KIND_VXLAN_UNKNOWN;
	darr_setlen(look_of(&mode, VX)->own, 0);
	ok = told_as(&mode, "in-progress: not-known vx") && ok;
	darr_setlen(look_of(&gone, VX_2)->own, 0);
	look_of(&gone, VX_2)->place = ZEBRA_TC_PLACE_NO_DEVICE;
	return told_as(&gone, "in-progress: not-known vx2, missing vx2 17 no-device") && ok;
}

static bool told_nothing_wanted(void)
{
	struct scene free_port = scene_bare(), no_vxlan = scene_bare(), bypass = scene_bare(),
		     both = scene_bare();
	bool ok;

	free_port.devs[PORT - BR].bridge = IFINDEX_INTERNAL;
	/* what changes there changes nothing, and foreign filters are nobody's business */
	free_port.es.changes = 7;
	look_of(&free_port, PORT)->others_count = 20;
	ok = told_as(&free_port, "none: not-bridged port");
	no_vxlan.devs[VX - BR].bridge = IFINDEX_INTERNAL;
	no_vxlan.devs[VX_2 - BR].bridge = IFINDEX_INTERNAL;
	ok = told_as(&no_vxlan, "none: no-vxlan br") && ok;
	bypass.es.role.role = ZEVPN_ROLE_DF;
	bypass.es.role.reason = ZEVPN_ROLE_BYPASS;
	bypass.es.role.peer_count = 0;
	/* a port in bypass has no filter, and its frames reach a VXLAN device all the same */
	ok = told_as(&bypass, "not-enforced: bypass port") && ok;
	both.es.role = bypass.es.role;
	both.devs[PORT - BR].bridge = IFINDEX_INTERNAL;
	both.devs[PORT - BR].kind = ZEVPN_DP_KIND_OTHER;
	return told_as(&both, "none: not-bridged port, bypass port, no-bond port") && ok;
}

static bool told_unsupported(void)
{
	struct scene bond = scene_bare(), per_vni = scene_right(), many = scene_right(),
		     index = scene_right();
	bool ok;

	bond.devs[PORT - BR].kind = ZEVPN_DP_KIND_OTHER;
	ok = told_as(&bond, "not-enforced: no-bond port");
	per_vni.devs[VX_2 - BR].kind = ZEVPN_DP_KIND_VXLAN_PER_VNI;
	darr_setlen(look_of(&per_vni, VX_2)->own, 0);
	ok = told_as(&per_vni, "not-enforced: per-vni vx2") && ok;
	many.es.role.peer_count = 11;
	darr_remove_n(look_of(&many, PORT)->own, 1, 2);
	darr_setlen(look_of(&many, VX)->own, 1);
	darr_setlen(look_of(&many, VX_2)->own, 1);
	ok = told_as(&many, "not-enforced: too-many-peers port 11") && ok;
	index.es.role.peers[index.es.role.peer_count++] = addr(33);
	return told_as(&index, "not-enforced: no-index port") && ok;
}

/* A sub-interface of the port in a bridge: its frames pass the port's filters by. */
/* A closed port in no bridge and a sub-interface in one: no EVI opens its VLAN. */
static bool told_stays_closed(void)
{
	static const char *const want[] = {
		"enforced: stays-closed acc br",
		/* the kernel tells no VLANs of a port that is in no bridge */
		"enforced: stays-closed acc br",
		"in-progress: vlans-asked port, stays-closed acc br",
	};
	bool ok = true;

	for (unsigned int i = 0; i < array_size(want); i++) {
		struct scene s = scene_bare();

		close_port(&s);
		show_closed(&s);
		s.es.vlans.answers = s.es.vlans.evis = (struct zebra_tc_vlans){};
		s.devs[PORT - BR].bridge = IFINDEX_INTERNAL;
		s.devs[ACC - BR].lower = PORT;
		if (i) {
			s.es.vlans.port_seen = false;
			s.es.vlans.doubt = ZEVPN_ROWS_DOUBT_ASKED;
		}
		s.devs[PORT - BR].bridge_known = i != 2;
		ok = told_as(&s, want[i]) && ok;
	}
	return ok;
}

static bool told_on_top(void)
{
	struct scene tagged = scene_bare(), deep = scene_bare(), no_vxlan = scene_bare(),
		     alone = scene_bare(), unplaced = scene_bare(), beside = scene_right(),
		     other = scene_right(), two = scene_right(), bypass = scene_bare(),
		     gap = scene_bare(), nowhere = scene_bare(), vxlan = scene_bare();
	bool ok;

	tagged.devs[PORT - BR].bridge = IFINDEX_INTERNAL;
	tagged.devs[ACC - BR].lower = PORT;
	tagged.devs[VX - BR].kind = tagged.devs[VX_2 - BR].kind = ZEVPN_DP_KIND_VXLAN_PER_VNI;
	ok = told_as(&tagged, "not-enforced: on-top acc br");
	deep.devs[PORT - BR].bridge = IFINDEX_INTERNAL;
	deep.devs[VX_2 - BR] = (struct zevpn_dp_dev){ VX_2, 4, ZEVPN_DP_KIND_OTHER, true };
	deep.devs[VX_2 - BR].lower = PORT;
	deep.devs[ACC - BR].lower = VX_2;
	ok = told_as(&deep, "not-enforced: on-top acc br") && ok;
	no_vxlan.devs[PORT - BR].bridge = IFINDEX_INTERNAL;
	no_vxlan.devs[ACC - BR].lower = PORT;
	no_vxlan.devs[VX - BR].bridge = no_vxlan.devs[VX_2 - BR].bridge = IFINDEX_INTERNAL;
	ok = told_as(&no_vxlan, "none: no-vxlan br") && ok;
	alone.devs[PORT - BR].bridge = alone.devs[ACC - BR].bridge = IFINDEX_INTERNAL;
	alone.devs[ACC - BR].lower = PORT;
	ok = told_as(&alone, "none: not-bridged port") && ok;
	unplaced.devs[PORT - BR].bridge = IFINDEX_INTERNAL;
	unplaced.devs[ACC - BR].lower = PORT;
	unplaced.devs[ACC - BR].bridge_known = false;
	ok = told_as(&unplaced, "in-progress: not-known acc, not-bridged port") && ok;
	/* the port's own filters are all there */
	beside.devs[ACC - BR].lower = PORT;
	ok = told_as(&beside, "not-enforced: on-top acc br") && ok;
	bypass.devs[PORT - BR].bridge = IFINDEX_INTERNAL;
	bypass.devs[ACC - BR].lower = PORT;
	bypass.es.role.reason = ZEVPN_ROLE_BYPASS;
	ok = told_as(&bypass, "not-enforced: bypass port, on-top acc br") && ok;
	ok = told_stays_closed() && ok;
	/* the device beneath has no record: it can be one on the port */
	gap.devs[PORT - BR].bridge = IFINDEX_INTERNAL;
	gap.devs[ACC - BR].lower = BR + DEVS;
	ok = told_as(&gap, "in-progress: not-known acc, not-bridged port") && ok;
	/* wherever its frames come from, they reach no VXLAN device */
	nowhere.devs[PORT - BR].bridge = nowhere.devs[ACC - BR].bridge = IFINDEX_INTERNAL;
	nowhere.devs[ACC - BR].lower = BR + DEVS;
	ok = told_as(&nowhere, "none: not-bridged port") && ok;
	/* nobody can say that the bridge has no VXLAN device */
	vxlan.devs[VX - BR].bridge = IFINDEX_INTERNAL;
	vxlan.devs[VX_2 - BR].bridge = IFINDEX_INTERNAL;
	vxlan.devs[VX_2 - BR].bridge_known = false;
	ok = told_as(&vxlan, "in-progress: not-known vx2, no-vxlan br") && ok;
	other.devs[ACC - BR].lower = VX;
	ok = told_as(&other, "enforced") && ok;
	two.devs[ACC - BR].lower = PORT;
	two.devs[VX_2 - BR].kind = ZEVPN_DP_KIND_VXLAN_PER_VNI;
	darr_setlen(look_of(&two, VX_2)->own, 0);
	return told_as(&two, "not-enforced: per-vni vx2, on-top acc br") && ok;
}

/*
 * Every way a port, two sub-interfaces and two VXLAN devices can stand to two
 * bridges. A model finds the bridges the port's frames reach.
 */
enum { W_PORT = 1, W_BR, W_BR_2, W_VX, W_VX_2, W_SUB, W_SUB_2, W_DEVS = W_SUB_2 };

static void world_make(struct zevpn_dp_dev devs[W_DEVS], const unsigned int at[9])
{
	static const enum zevpn_dp_kind kinds[] = { ZEVPN_DP_KIND_VXLAN_SINGLE,
						    ZEVPN_DP_KIND_VXLAN_PER_VNI,
						    ZEVPN_DP_KIND_VXLAN_UNKNOWN };
	/* the last one has no record */
	static const ifindex_t lowers[] = { IFINDEX_INTERNAL, W_PORT, W_SUB_2, W_VX, W_DEVS + 1 };
	static const ifindex_t placed[] = { W_PORT, W_VX, W_VX_2, W_SUB, W_SUB_2 };

	for (unsigned int i = 0; i < W_DEVS; i++)
		devs[i] = (struct zevpn_dp_dev){ i + 1, i + 1, ZEVPN_DP_KIND_OTHER, true };
	devs[W_PORT - 1].kind = port_kind;
	devs[W_BR - 1].kind = devs[W_BR_2 - 1].kind = ZEVPN_DP_KIND_BRIDGE;
	/* 0: in none, 1 and 2: in a bridge, 3: nobody knows */
	for (unsigned int i = 0; i < array_size(placed); i++) {
		devs[placed[i] - 1].bridge_known = at[i] != 3;
		if (at[i] == 1 || at[i] == 2)
			devs[placed[i] - 1].bridge = at[i] == 1 ? W_BR : W_BR_2;
	}
	devs[W_VX - 1].kind = kinds[at[5]];
	devs[W_VX_2 - 1].kind = kinds[at[6]];
	devs[W_SUB - 1].lower = lowers[at[7]];
	devs[W_SUB_2 - 1].lower = lowers[at[8] == 2 ? 4 : at[8]];
}

/* What the port's frames meet, by the model. */
struct world_says {
	bool per_vni;
	bool on_top;
	bool overlay;
	bool not_known;
	/* a VXLAN device nobody can place, which the state waits for if there is no other */
	bool unplaced;
};

static struct world_says world_model(const struct zevpn_dp_dev devs[W_DEVS],
				     const unsigned int at[9])
{
	const bool sub_2 = at[8] == 1, sub = at[7] == 1 || (at[7] == 2 && sub_2);
	/* nobody knows whether these stand on the port */
	const bool gap_2 = at[8] == 2, gap = at[7] == 4 || (at[7] == 2 && gap_2);
	const struct zevpn_dp_dev *port = &devs[W_PORT - 1];
	struct world_says says = { .not_known = !port->bridge_known };

	for (ifindex_t vx = W_VX; vx <= W_VX_2; vx++) {
		const struct zevpn_dp_dev *dev = &devs[vx - 1];
		bool subs_there = (sub && devs[W_SUB - 1].bridge) ||
				  (sub_2 && devs[W_SUB_2 - 1].bridge);
		bool with_port = port->bridge && dev->bridge == port->bridge;

		says.unplaced |= !dev->bridge_known && (port->bridge || subs_there);
		says.overlay |= with_port;
		says.per_vni |= with_port && dev->kind == ZEVPN_DP_KIND_VXLAN_PER_VNI;
		says.not_known |= with_port && dev->kind == ZEVPN_DP_KIND_VXLAN_UNKNOWN;
		says.on_top |= dev->bridge && ((sub && devs[W_SUB - 1].bridge == dev->bridge) ||
					       (sub_2 && devs[W_SUB_2 - 1].bridge == dev->bridge));
	}
	says.not_known |= (sub && !devs[W_SUB - 1].bridge_known) ||
			  (sub_2 && !devs[W_SUB_2 - 1].bridge_known) ||
			  (gap && (!devs[W_SUB - 1].bridge_known || devs[W_SUB - 1].bridge)) ||
			  (gap_2 && (!devs[W_SUB_2 - 1].bridge_known || devs[W_SUB_2 - 1].bridge));
	return says;
}

static bool world_told(const struct zevpn_dp_view *view, const struct zevpn_dp_es *es,
		       const struct world_says *says)
{
	enum zevpn_dp_reason_kind want = says->per_vni	? ZEVPN_DP_REASON_PER_VNI
					 : says->on_top ? ZEVPN_DP_REASON_ON_TOP
							: ZEVPN_DP_REASON_START;
	bool covered = !says->per_vni && !says->on_top, ok;
	struct zevpn_dp_verdict verdict;

	zevpn_dp_verdict(&verdict, view, es, 1000 * SEC);
	/* a closed port needs nothing of the devices, but says which ones it keeps closed */
	if (es->closed) {
		const struct zevpn_dp_reason *last =
			verdict.reason_count ? &verdict.reasons[verdict.reason_count - 1] : NULL;

		want = says->on_top ? ZEVPN_DP_REASON_STAYS_CLOSED : ZEVPN_DP_REASON_START;
		return verdict.uncovered.kind == want &&
		       verdict.uncovered.not_known ==
			       (!says->on_top && (says->not_known || says->unplaced)) &&
		       says->on_top == (last && last->kind == ZEVPN_DP_REASON_STAYS_CLOSED) &&
		       (!says->on_top || (verdict.uncovered.device && verdict.uncovered.bridge &&
					  last->device == verdict.uncovered.device &&
					  last->why_device == verdict.uncovered.bridge));
	}
	ok = verdict.uncovered.kind == want &&
	     verdict.uncovered.not_known == (covered && (says->not_known || says->unplaced));
	if (!covered)
		ok = ok && verdict.uncovered.device && verdict.uncovered.bridge;
	/* "none" is for a port whose frames reach no VXLAN device, and only once that is known */
	return ok &&
	       (verdict.state == ZEVPN_DP_NONE) ==
		       (covered && !says->overlay && !says->not_known && !says->unplaced) &&
	       (covered || verdict.state == ZEVPN_DP_NOT_ENFORCED || says->not_known);
}

static bool told_every_way(void)
{
	static const unsigned int counts[9] = { 4, 4, 4, 4, 4, 3, 3, 5, 3 };
	struct zebra_tc_look looks[W_DEVS] = {};
	int64_t records[W_DEVS];
	struct scene right = scene_bare();
	struct zevpn_dp_pass pass = { .began = 999 * SEC,
				      .ended = 1000 * SEC,
				      .looks = looks,
				      .look_count = W_DEVS,
				      .records = records };
	unsigned int at[9] = {}, i;
	bool ok = true;

	for (i = 0; i < W_DEVS; i++) {
		looks[i].ifindex = records[i] = i + 1;
		looks[i].place = ZEBRA_TC_PLACE_CLSACT;
	}
	close_port(&right);
	right.es.port = W_PORT;
	do {
		struct zevpn_dp_dev devs[W_DEVS];
		struct zevpn_dp_facts facts = { devs, W_DEVS, &right.es, 1 };
		struct zevpn_dp_view view = { &facts, &right.evidence, &right.indexes, &pass,
					      &right.loop };
		struct world_says says;

		world_make(devs, at);
		says = world_model(devs, at);
		for (int form = 0; form < 3; form++) {
			right.es.closed = form == 1;
			right.es.role.reason = form == 2 ? ZEVPN_ROLE_BYPASS : ZEVPN_ROLE_ELECTED;
			/* no bond, no segment that is all-active */
			if (port_kind != ZEVPN_DP_KIND_BOND && !right.es.closed)
				continue;
			if (world_told(&view, &right.es, &says))
				continue;
			ok = false;
			printf("  places %u %u %u %u %u, kinds %u %u, beneath %u %u, %s\n", at[0],
			       at[1], at[2], at[3], at[4], at[5], at[6], at[7], at[8],
			       form == 2 ? "bypass"
			       : form	 ? "closed"
					 : "all-active");
		}
		for (i = 0; i < array_size(at) && ++at[i] == counts[i]; i++)
			at[i] = 0;
	} while (ok && i < array_size(at));
	scene_fini(&right);
	return ok;
}

/* Every five passes in a row: a line when one begins, one when it is known to be over. */
static bool warned_once(void)
{
	static const struct zevpn_dp_uncovered says[] = {
		{ ZEVPN_DP_REASON_START },
		{ ZEVPN_DP_REASON_START, .not_known = true },
		{ ZEVPN_DP_REASON_PER_VNI, VX, BR },
		{ ZEVPN_DP_REASON_PER_VNI, VX_2, BR },
		{ ZEVPN_DP_REASON_ON_TOP, ACC, BR },
		{ ZEVPN_DP_REASON_ON_TOP, PORT, BR },
		{ ZEVPN_DP_REASON_STAYS_CLOSED, ACC, BR },
	};
	enum { PASSES = 5, KINDS = array_size(says) };
	unsigned int all = 1;

	for (unsigned int i = 0; i < PASSES; i++)
		all *= KINDS;
	for (unsigned int n = 0; n < all; n++) {
		enum zevpn_dp_reason_kind warned = ZEVPN_DP_REASON_START;
		unsigned int rest = n, had = 0;

		for (unsigned int i = 0; i < PASSES; i++, rest /= KINDS) {
			/*
			 * 1: a device for one VNI, whichever, 2: a sub-interface, 3: the
			 * same at a closed port
			 */
			unsigned int is = rest % KINDS, now = is / 2;
			enum zevpn_dp_warning want = ZEVPN_DP_WARNING_NONE;

			if (is != 1 && now != had) {
				want = now ? ZEVPN_DP_WARNING_BEGINS : ZEVPN_DP_WARNING_OVER;
				had = now;
			}
			if (zevpn_dp_warned_step(&warned, &says[is]) != want)
				return false;
		}
	}
	return true;
}

static bool told_missing(void)
{
	struct scene clear = scene_right(), drop = scene_right(), peer = scene_right(),
		     shared = scene_right(), plain = scene_right();
	bool ok;

	darr_setlen(look_of(&clear, BR)->own, 1);
	darr_setlen(look_of(&clear, VX)->own, 0);
	darr_setlen(look_of(&clear, VX_2)->own, 0);
	ok = told_as(&clear, "not-enforced: no-clear br 22 in-work");
	darr_setlen(look_of(&drop, PORT)->own, 3);
	ok = told_as(&drop, "not-enforced: missing port 23 in-work") && ok;
	darr_setlen(look_of(&peer, VX_2)->own, 2);
	ok = told_as(&peer, "not-enforced: missing vx2 18 in-work") && ok;
	darr_setlen(look_of(&shared, PORT)->own, 0);
	look_of(&shared, PORT)->shared_egress = true;
	ok = told_as(&shared, "not-enforced: missing port 20 shared-block, shared-block port") &&
	     ok;
	darr_setlen(look_of(&plain, PORT)->own, 0);
	look_of(&plain, PORT)->place = ZEBRA_TC_PLACE_INGRESS;
	return told_as(&plain, "not-enforced: missing port 20 plain-ingress") && ok;
}

static void show_foreign(struct scene *s, ifindex_t ifindex, enum tc_filter_parent hook,
			 uint16_t pref)
{
	struct zebra_tc_seen seen = {
		.key = { .parent = hook, .pref = pref, .protocol = TC_PROTOCOL_ALL, .handle = 1 },
		.kind = ZEBRA_TC_KIND_OTHER,
	};

	look_shows(look_of(s, ifindex), seen);
}

static bool told_foreign(void)
{
	static const struct {
		ifindex_t ifindex;
		enum tc_filter_parent hook;
		const char *want;
	} hooks[] = {
		{ PORT, OUT, "unknown: foreign port 5" },
		{ PORT, IN, "enforced" },
		{ VX, IN, "unknown: foreign vx 5" },
		{ VX, OUT, "enforced" },
		{ VX_2, IN, "unknown: foreign vx2 5" },
		{ BR, IN, "unknown: foreign br 5" },
		{ BR, OUT, "unknown: foreign br 5" },
		{ ACC, OUT, "enforced" },
		{ ACC, IN, "enforced" },
	};
	struct zebra_tc_seen damaged = shown(SHOWN_GATEWAY_DROP);
	struct scene many = scene_right(), shared = scene_right(), known = scene_right(),
		     gateway = scene_right(), gateway_port = scene_right(), df = scene_right();
	bool ok = true;

	for (size_t i = 0; i < array_size(hooks); i++) {
		struct scene s = scene_right();

		show_foreign(&s, hooks[i].ifindex, hooks[i].hook, 5);
		ok = told_as(&s, hooks[i].want) && ok;
	}
	/* a node that forwards and has no peer wants nothing at its port, and says it too */
	df.es.role.role = ZEVPN_ROLE_DF;
	df.es.role.peer_count = 0;
	darr_setlen(look_of(&df, PORT)->own, 0);
	darr_setlen(look_of(&df, VX)->own, 1);
	darr_setlen(look_of(&df, VX_2)->own, 1);
	show_foreign(&df, PORT, OUT, 5);
	ok = told_as(&df, "unknown: foreign port 5") && ok;
	/* the 17th could stand anywhere */
	for (unsigned int i = 0; i < 17; i++)
		show_foreign(&many, PORT, IN, 40 + i);
	ok = told_as(&many, "unknown: many-foreign port 17") && ok;
	look_of(&shared, VX)->shared_egress = true;
	look_of(&shared, PORT)->shared_ingress = true;
	ok = told_as(&shared, "enforced") && ok;
	look_of(&known, PORT)->own[1].unknown = true;
	ok = told_as(&known, "unknown: unknown-attribute port 20") && ok;
	damaged.content.match = ZEBRA_TC_MATCH_ALL;
	look_shows(look_of(&gateway, VX), damaged);
	ok = told_as(&gateway, "unknown: foreign vx 16") && ok;
	look_shows(look_of(&gateway_port, PORT), damaged);
	return told_as(&gateway_port, "enforced") && ok;
}

/* Its own two hooks say it all: what the others need is no reason here. */
static bool told_closed(void)
{
	struct scene drop = scene_closed(), accept = scene_closed(), stray = scene_closed(),
		     front = scene_closed(), behind = scene_closed(), asked = scene_closed(),
		     no_answer = scene_closed(), known = scene_closed(), path = scene_right(),
		     no_bond = scene_closed(), unread = scene_closed(), native = scene_closed(),
		     whole = scene_whole_open(), shut = scene_whole_open(),
		     in_front = scene_whole_open();
	static const vlanid_t far[] = { 1, 2000, 4094 };
	bool ok = true;

	for (int without = 0; without < 6; without++) {
		struct scene s = scene_closed();

		scene_without(&s, without);
		ok = told_as(&s, "enforced") && ok;
	}
	darr_setlen(look_of(&drop, PORT)->own, 3);
	ok = told_as(&drop, "not-enforced: missing port 19 in-work") && ok;
	accept.es.vlans.answers = vids(10, 20, 30);
	ok = told_as(&accept, "not-enforced: missing port 17 in-work vlan 30") && ok;
	/* in the first, a middle and the last word of a set */
	for (unsigned int i = 0; i < array_size(far); i++) {
		struct scene s = scene_closed();
		char text[80];

		/* VLAN 1 is not the PVID here */
		s.es.vlans.pvid = 0;
		memset(&s.es.vlans.untagged, 0, sizeof(s.es.vlans.untagged));
		s.es.vlans.answers = vids(10, 20, far[i]);
		zebra_tc_vlans_set(&s.es.vlans.evis, far[i]);
		snprintfrr(text, sizeof(text), "not-enforced: missing port 17 in-work vlan %u",
			   far[i]);
		ok = told_as(&s, text) && ok;
	}
	stray.es.vlans.answers = vids(10, 10, 10);
	ok = told_as(&stray, "not-enforced: stray port 17 in-work vlan 20") && ok;
	show_foreign(&front, PORT, IN, 5);
	ok = told_as(&front, "unknown: foreign port 5") && ok;
	show_foreign(&behind, PORT, IN, 40);
	ok = told_as(&behind, "enforced") && ok;
	asked.es.vlans.doubt = ZEVPN_ROWS_DOUBT_ASKED;
	ok = told_as(&asked, "in-progress: vlans-asked port") && ok;
	no_answer.es.vlans.doubt = ZEVPN_ROWS_DOUBT_FAILED;
	ok = told_as(&no_answer, "unknown: vlans-failed port") && ok;
	look_of(&known, PORT)->own[0].unknown = true;
	ok = told_as(&known, "unknown: unknown-attribute port 18") && ok;
	/* what the all-active port left goes when the drops were seen */
	close_port(&path);
	ok = told_as(&path, "not-enforced: stray port 20 stops, missing port 18 in-work") && ok;
	/* the port is a member of a bond by now */
	no_bond.devs[PORT - BR].kind = ZEVPN_DP_KIND_OTHER;
	no_bond.devs[PORT - BR].bridge = IFINDEX_INTERNAL;
	no_bond.devs[PORT - BR].bond = ACC;
	ok = told_as(&no_bond, "not-enforced: stray port 18 in-work, no-bond port") && ok;
	look_of(&unread, PORT)->error = EIO;
	ok = told_as(&unread, "unknown: unreadable port 5") && ok;
	/* the EVI of a bridge that is one domain is open: a drop is one too many */
	ok = told_as(&whole, "enforced") && ok;
	show_closed(&shut);
	ok = told_as(&shut, "not-enforced: stray port 18 in-work") && ok;
	show_foreign(&in_front, PORT, IN, 5);
	ok = told_as(&in_front, "unknown: foreign port 5") && ok;
	/* VLAN 10 leaves without a tag beside one that is closed: that is how it is configured */
	native.es.vlans.untagged = vids(1, 10, 10);
	return told_as(&native, "enforced") && ok;
}

/* The access port is a link of the segment's bond, and the host is told by LACP there. */
static struct scene scene_told(bool closed, bool shown_too)
{
	struct scene s = closed ? scene_closed() : scene_right();

	s.devs[ACC - BR].bridge = IFINDEX_INTERNAL;
	s.devs[ACC - BR].bond = PORT;
	s.devs[ACC - BR].out_of_sync = s.devs[ACC - BR].short_timeout = true;
	if (shown_too)
		show_lacp(&s, ACC);
	return s;
}

/* What the links of the port need counts for the segment, whatever form the port has. */
static bool told_members(void)
{
	bool ok = true;

	for (int closed = 0; closed < 2; closed++) {
		struct scene s = scene_told(closed, true);

		ok = told_as(&s, "enforced") && ok;
		/* none, one of the two, one with another content */
		s = scene_told(closed, false);
		ok = told_as(&s, "not-enforced: missing acc 25 in-work") && ok;
		s = scene_told(closed, true);
		darr_remove(look_of(&s, ACC)->own, 0);
		ok = told_as(&s, "not-enforced: missing acc 24 in-work") && ok;
		s = scene_told(closed, true);
		look_of(&s, ACC)->own[0].content.edit_mask |= ZEBRA_TC_LACP_SHORT;
		ok = told_as(&s, "not-enforced: stray acc 24 in-work, missing acc 24 in-work") &&
		     ok;
		/* one that nobody can read, or that has gone, and one that nobody asked yet */
		s = scene_told(closed, true);
		look_of(&s, ACC)->error = EIO;
		ok = told_as(&s, "unknown: unreadable acc 5") && ok;
		s = scene_told(closed, false);
		look_of(&s, ACC)->place = ZEBRA_TC_PLACE_NO_DEVICE;
		ok = told_as(&s, "in-progress: not-known acc, missing acc 25 no-device") && ok;
		s = scene_told(closed, false);
		s.arrived = ACC;
		ok = told_as(&s, "in-progress: not-known acc") && ok;
		/* a filter of somebody else takes the frames in front of the row, one behind does not */
		s = scene_told(closed, true);
		show_foreign(&s, ACC, OUT, 5);
		ok = told_as(&s, "unknown: foreign acc 5") && ok;
		s = scene_told(closed, true);
		show_foreign(&s, ACC, OUT, 40);
		ok = told_as(&s, "enforced") && ok;
		s = scene_told(closed, true);
		look_of(&s, ACC)->own[0].unknown = true;
		ok = told_as(&s, "unknown: unknown-attribute acc 24") && ok;
		/* the node serves the port, and the host is still told to go elsewhere */
		s = scene_told(closed, true);
		s.devs[ACC - BR].out_of_sync = false;
		ok = told_as(&s, "not-enforced: stray acc 24 in-work") && ok;
		/* a member of another bond is none of this segment's */
		s = scene_told(closed, false);
		s.devs[ACC - BR].bond = VX;
		ok = told_as(&s, "enforced") && ok;
	}
	return ok;
}

/*
 * The answers differ, and VLAN 10 leaves without a tag beside one that is closed
 * here: the drop of all has to go for it, and stays where nobody knows what the
 * drop of the tagged ones does.
 */
static bool told_dark(void)
{
	struct scene ports[4];
	static const char *const wants[] = {
		"not-enforced: stray port 23 in-work",
		"not-enforced: stray port 23 stops vlan 10, unknown-attribute port 22",
		"not-enforced: stray port 23 stops vlan 10, foreign vx 5",
		"unknown: vlans-failed port vlan 10",
	};
	bool ok = true;

	for (unsigned int i = 0; i < array_size(ports); i++) {
		struct scene *s = &ports[i];

		*s = scene_right();
		s->es.vlans = (struct zevpn_dp_vlans){
			.answers = vids(10, 10, 10),
			.evis = vids(10, 20, 20),
			.port_seen = true,
			.pvid = 10,
			.untagged = vids(10, 10, 10),
		};
		show_accept(s, PORT, ZEBRA_TC_VLANS_CHAIN, 10);
		if (i != 3)
			show(s, PORT, ZEBRA_TC_ROW_OVERLAY_TAGGED_DROP, OUT, 0, 0);
		if (i == 1)
			darr_last(look_of(s, PORT)->own)->unknown = true;
		if (i == 2)
			show_foreign(s, VX, IN, 5);
		if (i == 3)
			s->es.vlans.doubt = ZEVPN_ROWS_DOUBT_FAILED;
		ok = told_as(s, wants[i]) && ok;
	}
	return ok;
}

/* The peer whose broadcast comes back to the site is told. */
/* The port lets broadcast out while a filter for a peer is missing: which peer. */
/* The longest time without one of these moments, from then until now. */
static int64_t longest_gap(const int64_t *at, int64_t then, int64_t now)
{
	int64_t most = 0;

	for (unsigned int i = 0; i < darr_len(at); i++) {
		if (at[i] < then)
			continue;
		most = MAX(most, at[i] - then);
		then = at[i];
	}
	return MAX(most, now - then);
}

/*
 * One VLAN more opens at the port of a single-active segment. Only the elected node has it
 * open, so it stands on no filter for the peers: it opens at once with two of them and with
 * more than can be filtered, on a VXLAN device with the mark and on those for one VNI.
 */
static bool closed_opens_without_filters(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 8; bits++) {
		struct scene s = scene_closed();
		struct zevpn_dp_verdict verdict;
		char text[1024];

		s.es.vlans.answers = vids(10, 20, 30);
		if (bits & 1) {
			s.es.role.peer_count = ES_VTEP_MAX_CNT + 1;
			memset(s.es.role.peers, 0, sizeof(s.es.role.peers));
		}
		if (bits & 2) {
			s.devs[VX - BR].kind = s.devs[VX_2 - BR].kind = ZEVPN_DP_KIND_VXLAN_PER_VNI;
			darr_setlen(look_of(&s, VX)->own, 0);
			darr_setlen(look_of(&s, VX_2)->own, 0);
		}
		/* the peers of other segments have all of them */
		if (bits & 4) {
			memset(s.indexes.idx, 0, sizeof(s.indexes.idx));
			s.indexes.pool = 0;
		}
		s.loop.started = s.now - 1000 * SEC;
		scene_enter(&s);
		verdict_of(&verdict, &s);
		verdict_text(text, sizeof(text), &verdict);
		if (!strstr(text, "missing port 17 in-work vlan 30") || verdict.closed_since) {
			if (fault == FAULT_NONE)
				printf("  %u: %s, waits since %" PRId64 "\n", bits, text,
				       verdict.closed_since);
			ok = false;
		}
		scene_fini(&s);
	}
	return ok;
}

/*
 * A segment that was single-active is all-active now, and its port still shows the
 * rows of a closed one. It can be a loop, so it stays closed for as long as a
 * peer's filters are missing. Somebody goes on trying all the time, the operator is
 * told once, and each way out ends the wait.
 */
static bool closed_waits(void)
{
	enum why { REFUSED, UNREAD, INDEX_HELD, NO_INDEX, TOO_MANY, WHYS };
	enum way { WRITTEN, PEERS_GONE, SEGMENT_GONE, MODE_BACK, WAYS };
	static const char *const whys[] = { "refused", "unread", "index held", "no index left",
					    "too many" };
	static const char *const ways[] = { "written", "peers gone", "segment gone", "mode back" };
	bool ok = true;

	for (unsigned int i = 0; i < WHYS * WAYS; i++) {
		enum why why = i / WAYS;
		enum way way = i % WAYS;
		struct scene s = scene_right();
		struct zevpn_dp_verdict verdict;
		int64_t began, tries, passes, since = 0;
		unsigned int lines = 0;
		bool told = false, right = true;
		struct play p;

		s.es.role.role = ZEVPN_ROLE_DF;
		darr_remove(look_of(&s, PORT)->own, 3);
		show_closed(&s);
		/* the filters for the peers */
		darr_remove(look_of(&s, PORT)->own, 2);
		darr_remove(look_of(&s, PORT)->own, 1);
		if (why == UNREAD)
			look_of(&s, VX)->error = EIO;
		/* who marks with an index cannot be told, so none is given */
		if (why == INDEX_HELD) {
			memset(s.indexes.idx, 0, sizeof(s.indexes.idx));
			look_of(&s, ACC)->error = EIO;
		}
		/* the peers of other segments have all of them */
		if (why == NO_INDEX) {
			memset(s.indexes.idx, 0, sizeof(s.indexes.idx));
			s.indexes.pool = 0;
		}
		if (why == TOO_MANY) {
			s.es.role.peer_count = ES_VTEP_MAX_CNT + 1;
			memset(s.es.role.peers, 0, sizeof(s.es.role.peers));
		}
		play_begin(&p, s);
		began = p.s.now;
		for (unsigned int sec = 1; sec <= 120; sec++) {
			/* nobody knows the bridge, or can read the port: once short, once long */
			p.s.devs[PORT - BR].bridge_known = sec != 4 && (sec < 8 || sec > 17);
			look_of(&p.s, PORT)->error = sec == 40 || (sec > 50 && sec < 61) ? EIO : 0;
			play_event(&p, ZEVPN_DP_LOOP_BELL);
			play_until(&p, began + sec * SEC);
			verdict_of(&verdict, &p.s);
			if (zevpn_dp_waited_step(&told, &verdict, p.s.now)) {
				lines++;
				right = right && p.s.now - began >= 10 * SEC &&
					p.s.now - began <= 12 * SEC;
			}
			since = since ? since : verdict.closed_since;
			if (right && !(verdict.closed_since && verdict.closed_since == since &&
				       verdict.closed_since - began <= SEC &&
				       (verdict.closed_without.ipa_type == IPADDR_NONE) ==
					       (why == TOO_MANY) &&
				       verdict.open_without.ipa_type == IPADDR_NONE)) {
				right = false;
				if (fault == FAULT_NONE)
					printfrr("  after %u s: since %" PRId64
						 ", closed %pIA, open %pIA\n",
						 sec, verdict.closed_since,
						 &verdict.closed_without, &verdict.open_without);
			}
		}
		/* nothing is written on a port that nobody can read */
		tries = longest_gap(p.tries[PORT - BR], began + 60 * SEC, p.s.now);
		passes = longest_gap(p.passes, began, p.s.now);
		right = right && !p.broken && lines == 1 && passes <= 31 * SEC &&
			(why != REFUSED || tries <= 2 * SEC);

		if (way == WRITTEN) {
			struct scene there = scene_right();

			for (unsigned int d = 0; d < DEVS; d++) {
				zebra_tc_look_fini(&p.s.looks[d]);
				p.s.looks[d] = there.looks[d];
			}
			memcpy(&p.s.indexes, &there.indexes, sizeof(there.indexes));
			p.s.es.role.peer_count = there.es.role.peer_count;
			memcpy(p.s.es.role.peers, there.es.role.peers, sizeof(there.es.role.peers));
			darr_remove(look_of(&p.s, PORT)->own, 3);
		} else if (way == PEERS_GONE) {
			p.s.es.role.peer_count = 0;
		} else if (way == SEGMENT_GONE) {
			p.s.es.port = 0;
		} else {
			p.s.es.closed = true;
		}
		play_until(&p, p.s.now + 31 * SEC);
		verdict_of(&verdict, &p.s);
		right = right && !p.broken && !verdict.closed_since && !darr_len(p.s.loop.waits) &&
			!zevpn_dp_waited_step(&told, &verdict, p.s.now) && !told;
		if (!right && fault == FAULT_NONE)
			printf("  %s, %s: %u lines, %" PRId64 " us between tries, %" PRId64
			       " us between passes, since %" PRId64 ", %u waits\n",
			       whys[why], ways[way], lines, tries, passes, verdict.closed_since,
			       (unsigned int)darr_len(p.s.loop.waits));
		ok = ok && right;
		play_end(&p);
	}
	return ok;
}

static bool told_open_without(void)
{
	struct zevpn_dp_verdict verdict;
	bool ok = true;

	/* the drop of all, and the one for the first peer: each there or not */
	for (unsigned int i = 0; i < 4; i++) {
		struct scene s = scene_right();
		bool open = i & 1, bare = i & 2;

		if (open)
			s.es.role.role = ZEVPN_ROLE_DF;
		if (open)
			darr_remove(look_of(&s, PORT)->own, 3);
		if (bare)
			darr_remove(look_of(&s, PORT)->own, 1);
		scene_enter(&s);
		verdict_of(&verdict, &s);
		ok = ok &&
		     (open && bare ? ipaddr_is_same(&verdict.open_without, &s.es.role.peers[0])
				   : verdict.open_without.ipa_type == IPADDR_NONE);
		scene_fini(&s);
	}
	return ok;
}

static bool told_peer(void)
{
	struct scene drop = scene_right(), index = scene_right();
	struct zevpn_dp_verdict verdict;
	bool ok;

	darr_remove(look_of(&drop, PORT)->own, 1);
	scene_enter(&drop);
	verdict_of(&verdict, &drop);
	ok = verdict.reason_count == 1 && verdict.reasons[0].kind == ZEVPN_DP_REASON_MISSING &&
	     ipaddr_is_same(&verdict.reasons[0].peer, &drop.es.role.peers[0]);
	scene_fini(&drop);
	index.es.role.peers[index.es.role.peer_count++] = addr(33);
	scene_enter(&index);
	verdict_of(&verdict, &index);
	ok = ok && verdict.reason_count == 1 &&
	     verdict.reasons[0].kind == ZEVPN_DP_REASON_NO_INDEX &&
	     ipaddr_is_same(&verdict.reasons[0].peer, &index.es.role.peers[2]);
	scene_fini(&index);
	return ok;
}

/*
 * The segments of a bridge have its VXLAN devices together: what nobody can
 * read in the marker of a peer of one of them is unknown for the other one
 * too. A drop at the port of the other one is that one's alone.
 */
static struct scene scene_of_two(void)
{
	struct scene s = scene_right();

	s.devs[ACC - BR].kind = ZEVPN_DP_KIND_BOND;
	s.other = (struct zevpn_dp_es){ .port = ACC, .port_known = true, .peer_routed = true };
	s.other.role.role = ZEVPN_ROLE_NOT_DF;
	s.other.role.reason = ZEVPN_ROLE_ELECTED;
	s.other.role.peer_count = 1;
	s.other.role.peers[0] = addr(33);
	s.indexes.idx[3].vtep = addr(33);
	show(&s, VX, ZEBRA_TC_ROW_PEER_MARKER, IN, 3, 33);
	show(&s, VX_2, ZEBRA_TC_ROW_PEER_MARKER, IN, 3, 33);
	show(&s, ACC, ZEBRA_TC_ROW_JUMP, OUT, 0, 0);
	show(&s, ACC, ZEBRA_TC_ROW_BIAS_DROP, OUT, 3, 0);
	show(&s, ACC, ZEBRA_TC_ROW_NON_DF_DROP, OUT, 0, 0);
	return s;
}

static bool told_unknown_of_another(void)
{
	struct scene right = scene_of_two(), marker = scene_of_two(), drop = scene_of_two();
	bool ok = told_as(&right, "enforced");

	look_of(&marker, VX)->own[3].unknown = true;
	ok = told_as(&marker, "unknown: unknown-attribute vx 18") && ok;
	look_of(&drop, ACC)->own[1].unknown = true;
	return told_as(&drop, "enforced") && ok;
}

/* The role went and came back during the pass. */
static bool told_changed(void)
{
	struct scene s = scene_right(), more = scene_right();
	bool ok;

	s.es.changes = 9;
	s.es.changes_began = 7;
	ok = told_as(&s, "in-progress: changed port");
	more.es = s.es;
	show_foreign(&more, VX, IN, 5);
	return told_as(&more, "unknown: foreign vx 5, changed port") && ok;
}

/* A write that is refused is named with its error, also while the next one is held. */
static bool told_refused(void)
{
	struct scene s = scene_right();
	struct zevpn_dp_verdict verdict;
	char text[2][1024];
	struct play p;
	bool ok;

	darr_setlen(look_of(&s, PORT)->own, 3);
	play_begin(&p, s);
	play_until(&p, p.s.now + SEC / 10);
	p.s.now += SEC / 20;
	verdict_of(&verdict, &p.s);
	verdict_text(text[0], sizeof(text[0]), &verdict);
	/* it was answered well since, and is not to be seen */
	p.write_error = 0;
	play_until(&p, p.s.now + SEC / 5);
	verdict_of(&verdict, &p.s);
	verdict_text(text[1], sizeof(text[1]), &verdict);
	ok = !p.broken && strmatch(text[0], "not-enforced: missing port 23 error 28 held") &&
	     strmatch(text[1], "not-enforced: missing port 23 no-error held") &&
	     verdict.reasons[0].held_until == p.s.loop.wake;
	/* a look shows it, and another role makes the word old */
	show(&p.s, PORT, ZEBRA_TC_ROW_NON_DF_DROP, OUT, 0, 0);
	play_until(&p, p.s.now + SEC);
	ok = ok && !darr_len(p.s.loop.sent);
	darr_setlen(look_of(&p.s, PORT)->own, 3);
	p.write_error = EINVAL;
	play_until(&p, p.s.now + 60 * SEC);
	ok = ok && darr_len(p.s.loop.sent) == 1;
	p.s.es.changes++;
	p.s.es.changes_began++;
	verdict_of(&verdict, &p.s);
	verdict_text(text[0], sizeof(text[0]), &verdict);
	ok = ok && strmatch(text[0], "not-enforced: missing port 23 in-work");
	if (!ok && fault == FAULT_NONE)
		printf("  told: %s\n  then: %s\n", text[0], text[1]);
	play_end(&p);
	return ok;
}

/* What can be wrong beside each other, in the order of the reasons. */
static void go_wrong(struct scene *s, unsigned int what)
{
	switch (what) {
	case 0:
		s->loop.ended = s->now - 100 * SEC;
		break;
	case 1:
		look_of(s, VX)->error = EIO;
		break;
	case 2:
		s->evidence.qdiscs = ZEVPN_DP_QDISCS_FAILED;
		break;
	case 3:
		show(s, ACC, ZEBRA_TC_ROW_JUMP, OUT, 0, 0);
		break;
	case 4:
		look_of(s, VX_2)->place = ZEBRA_TC_PLACE_NO_DEVICE;
		darr_setlen(look_of(s, VX_2)->own, 0);
		break;
	case 5:
		s->es.role.peers[s->es.role.peer_count++] = addr(33);
		break;
	case 6:
		darr_remove(look_of(s, PORT)->own, 0);
		break;
	case 7:
		show_foreign(s, PORT, OUT, 5);
		break;
	case 8:
		look_of(s, PORT)->own[1].unknown = true;
		break;
	case 9:
		s->es.changes++;
		break;
	default:
		break;
	}
}

static bool told_in_order(void)
{
	static const enum zevpn_dp_reason_kind kinds[] = {
		ZEVPN_DP_REASON_STALE,
		ZEVPN_DP_REASON_UNREADABLE,
		ZEVPN_DP_REASON_QDISCS,
		ZEVPN_DP_REASON_STRAY,
		ZEVPN_DP_REASON_NOT_KNOWN,
		ZEVPN_DP_REASON_NO_INDEX,
		ZEVPN_DP_REASON_MISSING,
		ZEVPN_DP_REASON_FOREIGN,
		ZEVPN_DP_REASON_UNKNOWN_ATTRIBUTE,
		ZEVPN_DP_REASON_CHANGED,
	};
	bool ok = true;

	/* every set of them: the first gives the state, and each is told */
	for (unsigned int set = 1; ok && set < 1u << array_size(kinds); set++) {
		struct zevpn_dp_verdict verdict;
		struct scene s = scene_right();
		unsigned int told = 0;

		s.loop.started = SEC;
		for (int i = array_size(kinds) - 1; i >= 0; i--)
			if (CHECK_FLAG(set, 1u << i))
				go_wrong(&s, i);
		scene_enter(&s);
		verdict_of(&verdict, &s);
		for (unsigned int i = 0; i < array_size(kinds); i++) {
			if (!CHECK_FLAG(set, 1u << i))
				continue;
			while (told < verdict.reason_count &&
			       verdict.reasons[told].kind != kinds[i])
				told++;
			ok = ok && told < verdict.reason_count;
		}
		ok = ok && verdict.reasons[0].kind == kinds[ffs(set) - 1] &&
		     verdict.state == zevpn_dp_reason_state(verdict.reasons[0].kind) &&
		     verdict.state != ZEVPN_DP_ENFORCED;
		scene_fini(&s);
	}
	return ok;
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
	check("role: the texts of the reasons", reasons_told());
	check("port: every two events from every state", two_events());
	check("port: a message that was refused", refused_then_told());
	check("port: the eleventh peer comes and goes", eleventh_peer());
	check("evidence: every three events", evidence_three_events());
	check("evidence: a put that is refused stays", evidence_put_refused());
	check("evidence: a look that failed keeps it", evidence_failed_look());
	check("evidence: a mark at the key of a clear", evidence_mark_at_clear());
	check("evidence: accepts of VLANs", evidence_accepts());
	check("evidence: a drop of an earlier run", evidence_old_drop());
	check("evidence: the rows of a closed port", evidence_old_closed());
	check("evidence: kept in the start", evidence_kept_in_start());
	check("evidence: another device under the number", evidence_another_device());
	check("evidence: devices beside each other", evidence_side_by_side());
	check("list: segments and what could do something", list_devices());
	check("index: every three rhythms of passes", index_three_rhythms());
	check("index: a delete that takes 1.5 s", index_slow_delete());
	check("index: taken over from markers", index_taken_over());
	check("index: the qdiscs are not read", index_qdiscs_not_read());
	check("plan: the filters come in", plan_steps_in());
	check("plan: what drops by a mark comes before what writes it", plan_drops_first());
	check("plan: the jump for flooded frames, by what is known of the kernel", plan_miss());
	check("pass: every device that can have a filter was read", pass_whole());
	check("plan: the jumps come behind the drops they lead to", plan_miss_last());
	check("plan: the rows for LACP at a member of the bond", plan_lacp());
	check("plan: the rows for LACP beside a port whose VLANs are closed", plan_lacp_closed());
	check("look: another device has the number when the answer comes", look_of_another());
	check("sending: a row for LACP that nobody wants any more", sending_lacp());
	check("plan: a broken clear", plan_broken_clear());
	check("plan: a clear beside a broken one", plan_clear_beside_a_broken_one());
	check("plan: a clear on a device that is no bridge", plan_clear_elsewhere());
	check("plan: a device that came during the pass", plan_newcomer());
	check("index: a device that came during the pass", index_newcomers());
	check("plan: a gateway's drop stays", plan_gateway_drop());
	check("plan: the drop of the run before, in the start", plan_start_drop());
	check("plan: the drop of the run before, by all that this run has heard",
	      plan_start_every_word());
	check("plan: what nobody wants yet, in the start", plan_start_unwanted());
	check("plan: the indexes of the run before", plan_start_indexes());
	check("plan: the bridge cannot be read", plan_bridge_unread());
	check("plan: a device where nothing can be put", plan_not_there());
	check("plan: a filter that keeps another out", plan_makes_room());
	check("plan: facts nobody knows", plan_unknown_facts());
	check("plan: other wishes", plan_other_wishes());
	check("plan: holds", plan_holds());
	check("plan: the qdiscs are not read", plan_qdiscs_not_read());
	check("plan: a closed port, whatever the bridge has", plan_closes());
	check("plan: a VLAN closes, another one opens", plan_vlan_changes());
	check("plan: the whole port, where the bridge is one domain", plan_whole_open());
	check("plan: the path of a port that closes waits", plan_path_waits());
	check("plan: a port that was closed waits for the path", plan_closed_waits());
	check("plan: single VLANs of an all-active port", plan_split());
	check("plan: a closed port of the run before, in the start", plan_start_closed());
	check("plan: a closed port that joins a bond", plan_closed_joins());
	check("plan: accepts where there is no port", plan_accept_elsewhere());
	check("plan: what closes a port is held a second at most", plan_holds_vlans());
	check("plan: a drop of an index nobody marks with", plan_unmarked_index());
	check("index: none for the peers of a closed port", closed_no_index());
	check("sending: parts, their answers and changes in between", sending_every_order());
	check("sending: each write is asked at its own turn", sending_asks_in_turn());
	check("loop: every order of eight events", loop_every_order());
	check("loop: a put that never holds", loop_rival());
	check("loop: a closed port that somebody opens again and again", loop_rival_closed());
	check("loop: a marker whose clear goes again and again", loop_marker_without_clear());
	check("loop: the clear that a closed VLAN waits for", loop_clear_closes());
	check("loop: the count of the tries starts anew", loop_count_starts_anew());
	check("loop: a look that fails", loop_look_fails());
	check("loop: a look that failed leaves the list", loop_failed_leaves());
	check("loop: a write that takes 31 s", loop_slow_write());
	check("loop: half of the time is for others", loop_pauses());
	check("loop: the pace", loop_paces());
	check("loop: a peer waits for an index", loop_index_waits());
	check("start: 3 s behind the last condition", start_conditions());
	check("start: no configuration, no end", start_configuration());
	check("start: a drop without a peer", start_peers());
	check("start: the queue behind the echo", start_queue());
	check("start: the ports that wait for a peer", start_ports());
	check("start: a drop of what a peer sent", start_split_horizon());
	check("verdict: enforced", told_right());
	check("verdict: a closed port", told_closed());
	check("verdict: the rows for LACP at the links of the port", told_members());
	check("verdict: a VLAN that stays dark, and why", told_dark());
	check("verdict: one line for a state that lasts", told_once());
	check("verdict: one line for each reason, also when they take turns", told_once_in_turns());
	check("verdict: the peer whose filter is missing", told_peer());
	check("verdict: the peer a port is open without", told_open_without());
	check("loop: a port that was closed waits for the filters of its peers", closed_waits());
	check("port: a VLAN of a single-active segment opens without a peer's filter",
	      closed_opens_without_filters());
	check("verdict: no pass and no read of the qdiscs", told_time());
	check("verdict: a device that cannot be read", told_unreadable());
	check("verdict: filters nobody wants", told_strays());
	check("verdict: facts nobody knows", told_facts());
	check("verdict: nothing is wanted", told_nothing_wanted());
	check("verdict: what is not supported", told_unsupported());
	check("verdict: a sub-interface of the port in a bridge", told_on_top());
	check("verdict: every way to a VXLAN device", told_every_way());
	check("warning: once when it begins, once when it is over", warned_once());
	check("verdict: a filter is missing", told_missing());
	check("verdict: filters of others", told_foreign());
	check("verdict: an unknown attribute at another segment's filter",
	      told_unknown_of_another());
	check("verdict: changed and back", told_changed());
	check("verdict: a write that was refused", told_refused());
	check("verdict: every set of reasons, in their order", told_in_order());
	check("shut: a port whose VLANs are closed, all of them", port_shut());
	check("link: the rows of LACP were read at this device", link_seen());
	check("shut: a port that was closed before, none of its rows", port_left());
	check("shut: a port that had no row, and that no pass asks", port_left_unasked());
	check("shut: each VLAN of a closed port", port_vlans_closed());
	check("seen: the rows of a closed port", port_rows_seen());
	check("covered: a held port, at the start and as one that becomes closed", port_covered());

	/* the same at a port that is no bond */
	port_kind = ZEVPN_DP_KIND_OTHER;
	check("no bond: a closed port, whatever the bridge has", plan_closes());
	check("no bond: a VLAN closes, another one opens", plan_vlan_changes());
	check("no bond: the whole port, where the bridge is one domain", plan_whole_open());
	check("no bond: a closed port of the run before, in the start", plan_start_closed());
	check("no bond: a closed port that somebody opens again and again", loop_rival_closed());
	check("no bond: the verdict of a closed port", told_closed());
	check("no bond: a sub-interface of a closed port in a bridge", told_stays_closed());
	check("no bond: every way to a VXLAN device", told_every_way());
	check("no bond: a VLAN opens without a peer's filter", closed_opens_without_filters());
	check("no bond: all of the VLANs are closed", port_shut());
	check("no bond: each VLAN of a closed port", port_vlans_closed());
	check("no bond: the rows of a closed port are seen", port_rows_seen());
	check("no bond: a held port is covered", port_covered());
	port_kind = ZEVPN_DP_KIND_BOND;
	printf("%lu inputs, %lu steps, %lu evidence events, %lu index passes, %lu loop events\n",
	       inputs, steps, evidences, index_passes, orders);

	check_fault("fault: a peer that leaves is filtered", FAULT_LEAVING_FILTERED, every_input);
	check_fault("fault: a peer without an ES route is filtered", FAULT_NO_ROUTE_FILTERED,
		    every_input);
	check_fault("fault: bypass keeps the filters", FAULT_BYPASS_FILTERS, two_events);
	check_fault("fault: bypass asks for a word", FAULT_BYPASS_ASKS, two_events);
	check_fault("fault: a port that is down is open", FAULT_DOWN_OPEN, two_events);
	check_fault("fault: without an EVI the port is open", FAULT_NO_EVI_OPEN, two_events);
	check_fault("fault: one EVI is all of them", FAULT_ONE_IS_ALL, every_input);
	check_fault("fault: some EVIs are none", FAULT_SOME_IS_NONE, two_events);
	check_fault("fault: a word that is kept is one of now", FAULT_KEPT_IS_SAID, every_input);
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
	check_fault("fault: a device that came during the pass is ignored", FAULT_NEWCOMER_IGNORED,
		    plan_newcomer);
	check_fault("fault: the start holds nothing", FAULT_NO_START, plan_start_drop);
	check_fault("fault: the start holds the drop of this run", FAULT_EVERY_DROP_OLD,
		    plan_start_drop);
	check_fault("fault: one word is said for each EVI", FAULT_ONE_WORD_IS_ALL,
		    plan_start_every_word);
	check_fault("fault: the words for each EVI are not heard", FAULT_WORDS_NEVER_ALL,
		    plan_start_every_word);
	check_fault("fault: a look that failed shows no clear", FAULT_FAILED_LOOK_SHOWS_NONE,
		    plan_bridge_unread);
	check_fault("fault: a look goes out beside a write", FAULT_LOOK_BESIDE_WRITE,
		    loop_every_order);
	check_fault("fault: what a look shows sets the count back", FAULT_LOOK_SETS_BACK,
		    loop_rival);
	check_fault("fault: a hold leaves no time for the next pass", FAULT_HOLD_WITHOUT_END,
		    loop_rival);
	check_fault("fault: a bell moves the time of the next pass", FAULT_BELL_MOVES_PERIOD,
		    loop_paces);
	check_fault("fault: the start ends without a configuration", FAULT_START_UNCONFIGURED,
		    start_configuration);
	check_fault("fault: a drop without a peer does not hold the start", FAULT_START_NO_PEERS,
		    start_peers);
	check_fault("fault: a drop of what a peer sent does not hold it", FAULT_BIAS_NEVER_OLD,
		    start_split_horizon);
	check_fault("fault: a drop without a peer holds it for good", FAULT_START_FOR_GOOD,
		    start_peers);
	check_fault("fault: the error is forgotten when the hold begins",
		    FAULT_REFUSED_IS_FORGOTTEN, told_refused);
	check_fault("fault: a change and back is none", FAULT_CHANGE_BACK_IS_NONE, told_changed);
	check_fault("fault: a marker on the access port is not told", FAULT_ACCESS_PORT_LEFT_OUT,
		    told_strays);
	check_fault("fault: filters of others are not told", FAULT_FOREIGN_LEFT_OUT, told_foreign);
	check_fault("fault: each pass begins a wait anew", FAULT_WAIT_ANEW, closed_waits);

	for (unsigned int i = 0; i < ANSWERS; i++)
		zebra_tc_look_fini(&answers[i]);
	darr_free(happenings);
	return failed;
}
