// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which routes of its own a node has out for a local Ethernet segment
 * (bgpd/bgp_evpn_es_want.h).
 *
 * The answers are checked against rules written out by hand, for every fact.
 * Then a segment with two EVIs in one or two fragments is run through every
 * event from every state that any order of events reaches: a port, one whose host
 * takes no frame yet, bypass, the preference, the originator address, its end, an EVI that comes, goes or gets
 * other route targets, the settings, the router ID, and RDs of which there are
 * none, or one too few. A table of routes by their keys follows the answers
 * the way bgp_evpn_mh.c follows them. Behind each event
 * - the table has the routes the facts of now want, and what they hold,
 * - none is there under a key that no object has any more,
 * - no route went and came back as it was.
 * The same runs with one step of the model left out have to find that.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_evpn_es_want.h"

#define EVIS	  2
#define FRAGS	  2
#define ADDRESSES 2
#define ROUTERS	  2

/* A place in the table: 0 no route, else what it holds and OUT. */
#define OUT 0x80

struct table {
	/* the ES route by address and RD (router ID, place of the fragment) */
	uint8_t es[ADDRESSES][ROUTERS][FRAGS];
	uint8_t ead_es[ADDRESSES][ROUTERS][FRAGS];
	uint8_t ead_evi[ADDRESSES][EVIS];
};

struct frag {
	bool there, rd_held;
	/* the router ID in its RD */
	uint8_t router;
	/* the EVIs in it, a bit each */
	uint8_t evis;
};

struct evi {
	bool local;
	uint8_t targets;
};

enum rds { RDS_ALL, RDS_BASE_ONLY, RDS_NONE };

struct node {
	/* the segment */
	bool local, ends, up, waits, bypass, evis_out;
	uint8_t address, preference;
	/* enum evpn_es_entry: the settings of its entry */
	uint8_t entry;
	struct frag frags[FRAGS];
	struct evi evis[EVIS];
	/* the settings */
	bool evi_tx, evi_down_links, non_revertive;
	/* the ES route was decided, and is out. Else this node is away */
	bool decided;
	uint8_t limit;
	/* the RDs: which there are, and the router ID */
	uint8_t rds, router;
	struct table table;
};

/* What a model that is wrong leaves out. */
enum leave_out {
	NOTHING,
	THE_OLD_ADDRESS,
	THE_OLD_ADDRESS_WHEN_DOWN,
	THE_FREED_FRAGMENT,
	THE_EMPTY_FRAGMENT,
	THE_OLD_RD,
	THE_ES_ROUTE_OF_AN_RD,
	THE_FRAGMENT_OF_A_NEW_EVI,
	THE_TARGETS,
	THE_PREFERENCE,
	THE_ROUTES_OF_AN_EVI,
	THE_WAIT_FOR_THE_NEW_FRAGMENTS,
	THE_NOTE_THAT_IT_IS_AWAY,
	THE_NOTE_THAT_IT_IS_OUT,
	THE_ENTRY,
	THE_END_OF_THE_WAIT,
	LEFT_OUT_COUNT
};

static const char *const left_out_names[LEFT_OUT_COUNT] = {
	[THE_OLD_ADDRESS] = "the withdrawal under the old address",
	[THE_OLD_ADDRESS_WHEN_DOWN] = "the same while the segment is not reachable",
	[THE_FREED_FRAGMENT] = "the withdrawal before a fragment is freed",
	[THE_EMPTY_FRAGMENT] = "the withdrawal of the last EVI's fragment",
	[THE_OLD_RD] = "the withdrawal under the old RD",
	[THE_ES_ROUTE_OF_AN_RD] = "the ES route at a change of the RD",
	[THE_FRAGMENT_OF_A_NEW_EVI] = "the fragment of a new EVI",
	[THE_TARGETS] = "the fragment of changed route targets",
	[THE_PREFERENCE] = "the ES route at a change of the preference",
	[THE_ROUTES_OF_AN_EVI] = "the withdrawal of an EVI that leaves",
	[THE_WAIT_FOR_THE_NEW_FRAGMENTS] = "the wait for all new fragments at another limit",
	[THE_NOTE_THAT_IT_IS_AWAY] = "the note that the ES route went",
	[THE_NOTE_THAT_IT_IS_OUT] = "the note that the ES route went out undecided",
	[THE_ENTRY] = "all routes at a change of the mode or the administrative state",
	[THE_END_OF_THE_WAIT] = "the EAD per ES routes when the host takes frames",
};

static enum leave_out left_out;
/* what the event withdrew, as it was */
static struct table gone;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The model: the steps of bgp_evpn_mh.c on the table. */

static void act(struct node *n, uint8_t *place, bool wanted, uint8_t holds)
{
	switch (bgp_evpn_es_act(wanted, *place)) {
	case BGP_EVPN_ES_ACT_NOTHING:
		break;
	case BGP_EVPN_ES_ACT_WITHDRAW:
		((uint8_t *)&gone)[place - (uint8_t *)&n->table] = *place;
		*place = 0;
		break;
	case BGP_EVPN_ES_ACT_ORIGINATE:
		*place = OUT | holds;
		break;
	}
}

static struct bgp_evpn_es_want wants(const struct node *n)
{
	const bool disabled = n->entry == EVPN_ES_ENTRY_DISABLED;
	const struct bgp_evpn_es_facts facts = {
		.local = n->local && !n->ends,
		/* as with EVIs that are closed at once: evpn_ho_es_step() has the others */
		.out = n->up && !n->bypass && !disabled,
		.waits = n->waits,
		.single_active = n->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE,
		.disabled = disabled,
		.evi_tx = n->evi_tx,
		.evi_down_links = n->evi_down_links,
		.say_waits = n->non_revertive && !n->decided,
	};

	return bgp_evpn_es_want(&facts);
}

/* what the EAD per ES route of a fragment holds: the route targets of its EVIs, and the mode */
static uint8_t targets_of(const struct node *n, uint8_t evis)
{
	uint8_t holds = n->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE ? 0x40 : 0;

	for (int i = 0; i < EVIS; i++)
		if (evis & 1 << i)
			holds |= (1 + n->evis[i].targets) << (2 * i);
	return holds;
}

static void frag_settle(struct node *n, int place, const struct bgp_evpn_es_want *want)
{
	struct frag *f = &n->frags[place];

	if (!f->rd_held)
		return;
	if (!place) {
		if (!bgp_evpn_es_may_have_es(want, true)) {
			if (left_out != THE_NOTE_THAT_IT_IS_AWAY)
				n->decided = false;
		} else if (!want->say_waits) {
			if (left_out != THE_NOTE_THAT_IT_IS_OUT)
				n->decided = true;
		}
		act(n, &n->table.es[n->address][f->router][place], bgp_evpn_es_want_es(want, true),
		    n->preference);
	}
	act(n, &n->table.ead_es[n->address][f->router][place],
	    bgp_evpn_es_want_ead_es(want, true, __builtin_popcount(f->evis)),
	    targets_of(n, f->evis));
}

static void evi_settle(struct node *n, int i, bool stays)
{
	const struct bgp_evpn_es_want want = { .evis = n->evis_out };

	act(n, &n->table.ead_evi[n->address][i],
	    bgp_evpn_es_want_ead_evi(&want, stays && n->evis[i].local, true), n->evis[i].targets);
}

static void es_settle_as(struct node *n, const struct bgp_evpn_es_want *want)
{
	for (int place = 0; place < FRAGS; place++)
		if (n->frags[place].there)
			frag_settle(n, place, want);
	if (want->evis == n->evis_out)
		return;
	n->evis_out = want->evis;
	for (int i = 0; i < EVIS; i++)
		evi_settle(n, i, true);
}

static void es_settle(struct node *n)
{
	const struct bgp_evpn_es_want want = wants(n);

	es_settle_as(n, &want);
}

static void rd_leave(struct node *n, int place)
{
	const struct bgp_evpn_es_want nothing = {};
	struct frag *f = &n->frags[place];
	uint8_t es = n->table.es[n->address][f->router][place];

	if (f->rd_held)
		frag_settle(n, place, &nothing);
	if (left_out == THE_ES_ROUTE_OF_AN_RD)
		n->table.es[n->address][f->router][place] = es;
	f->rd_held = false;
}

static void frag_free(struct node *n, int place)
{
	if (left_out != THE_FREED_FRAGMENT)
		rd_leave(n, place);
	n->frags[place] = (struct frag){};
}

static void evi_link(struct node *n, int i)
{
	int place;

	for (place = 0; place < FRAGS; place++)
		if (n->frags[place].there && __builtin_popcount(n->frags[place].evis) < n->limit)
			break;
	if (place == FRAGS)
		for (place = 0; n->frags[place].there; place++)
			;
	n->frags[place].there = true;
	n->frags[place].evis |= 1 << i;
}

static int evi_place(const struct node *n, int i)
{
	for (int place = 0; place < FRAGS; place++)
		if (n->frags[place].evis & 1 << i)
			return place;
	return FRAGS;
}

static void evi_unlink(struct node *n, int i, bool settles)
{
	const struct bgp_evpn_es_want want = wants(n);
	int place = evi_place(n, i);

	if (place == FRAGS)
		return;
	n->frags[place].evis &= ~(1 << i);
	if (settles && !(left_out == THE_EMPTY_FRAGMENT && !n->frags[place].evis))
		frag_settle(n, place, &want);
	if (place && !n->frags[place].evis)
		frag_free(n, place);
}

static void evi_leaves(struct node *n, int i)
{
	if (!n->evis[i].local)
		return;
	evi_unlink(n, i, true);
	if (left_out != THE_ROUTES_OF_AN_EVI)
		evi_settle(n, i, false);
	n->evis[i] = (struct evi){};
}

static void segment_ends(struct node *n)
{
	if (!n->local)
		return;
	n->ends = true;
	es_settle(n);
	n->evis_out = false;
	n->up = n->waits = false;
	for (int i = 0; i < EVIS; i++)
		evi_leaves(n, i);
	for (int place = 0; place < FRAGS; place++)
		if (n->frags[place].there)
			frag_free(n, place);
	n->local = n->ends = n->bypass = false;
	n->address = n->preference = 0;
}

static void segment_is(struct node *n, uint8_t address, bool up, bool waits, bool bypass,
		       uint8_t preference)
{
	const struct bgp_evpn_es_want nothing = {};
	const bool agreed = up && n->up && n->waits && !waits;
	bool reachable = n->up && !n->bypass;

	if (n->local && n->address != address) {
		if (left_out != THE_OLD_ADDRESS &&
		    (left_out != THE_OLD_ADDRESS_WHEN_DOWN || reachable))
			es_settle_as(n, &nothing);
		n->evis_out = false;
	}
	n->address = address;
	n->up = up;
	n->waits = waits;
	n->bypass = bypass;
	if (left_out != THE_PREFERENCE || !n->local)
		n->preference = preference;
	if (!n->local) {
		n->local = true;
		n->frags[0].there = true;
	}
	if (left_out != THE_END_OF_THE_WAIT || !agreed)
		es_settle(n);
}

static void evi_comes(struct node *n, int i)
{
	const struct bgp_evpn_es_want want = wants(n);

	if (!n->local || n->evis[i].local)
		return;
	n->evis[i].local = true;
	evi_link(n, i);
	evi_settle(n, i, true);
	if (left_out != THE_FRAGMENT_OF_A_NEW_EVI)
		frag_settle(n, evi_place(n, i), &want);
}

static void targets_change(struct node *n, int i)
{
	const struct bgp_evpn_es_want want = wants(n);

	if (!n->evis[i].local)
		return;
	n->evis[i].targets ^= 1;
	if (left_out != THE_TARGETS)
		frag_settle(n, evi_place(n, i), &want);
	evi_settle(n, i, true);
}

static void limit_is(struct node *n, uint8_t limit)
{
	if (n->limit == limit)
		return;
	n->limit = limit;
	if (!n->local)
		return;
	for (int i = 0; i < EVIS; i++)
		evi_unlink(n, i, left_out == THE_WAIT_FOR_THE_NEW_FRAGMENTS);
	for (int i = 0; i < EVIS; i++)
		if (n->evis[i].local)
			evi_link(n, i);
	es_settle(n);
}

/* The pass of the RDs: withdraws before it writes any, then gives. */
static void rd_pass(struct node *n)
{
	const struct bgp_evpn_es_want want = wants(n);

	for (int place = 0; place < FRAGS; place++) {
		struct frag *f = &n->frags[place];
		bool gets = f->there && (n->rds == RDS_ALL || (n->rds == RDS_BASE_ONLY && !place));

		if (f->rd_held && (!gets || f->router != n->router) && left_out != THE_OLD_RD)
			rd_leave(n, place);
		if (!f->there)
			continue;
		f->router = n->router;
		f->rd_held = gets;
	}
	for (int place = 0; place < FRAGS; place++)
		if (n->frags[place].rd_held)
			frag_settle(n, place, &want);
}

static void router_moves(struct node *n)
{
	for (int place = 0; place < FRAGS; place++)
		if (left_out != THE_OLD_RD)
			rd_leave(n, place);
	n->router ^= 1;
}

/* What happens. */
static const struct what {
	enum {
		SEGMENT,
		SEGMENT_ENDS,
		EVI_COMES,
		EVI_LEAVES,
		TARGETS,
		TX,
		DOWN_LINKS,
		ENTRY,
		LIMIT,
		RDS,
		ROUTER,
		RD_PASS,
		NON_REVERTIVE,
		STEP
	} kind;
	uint8_t address, value;
	bool up, bypass, waits;
} events[] = {
	{ SEGMENT, 0, 0, true, false },
	{ SEGMENT, 0, 1, true, false },
	{ SEGMENT, 0, 0, true, false, true },
	{ SEGMENT, 0, 1, true, false, true },
	{ SEGMENT, 0, 0, true, true, true },
	{ SEGMENT, 0, 0, false, false },
	{ SEGMENT, 0, 0, true, true },
	{ SEGMENT, 0, 0, false, true },
	{ SEGMENT, 1, 0, true, false },
	{ SEGMENT, 1, 0, true, false, true },
	{ SEGMENT, 1, 0, false, false },
	{ SEGMENT, 1, 0, true, true },
	{ .kind = SEGMENT_ENDS },
	{ EVI_COMES, .value = 0 },
	{ EVI_COMES, .value = 1 },
	{ EVI_LEAVES, .value = 0 },
	{ EVI_LEAVES, .value = 1 },
	{ TARGETS, .value = 0 },
	{ TARGETS, .value = 1 },
	{ .kind = TX },
	{ .kind = DOWN_LINKS },
	{ ENTRY, .value = EVPN_ES_ENTRY_ALL_ACTIVE },
	{ ENTRY, .value = EVPN_ES_ENTRY_SINGLE_ACTIVE },
	{ ENTRY, .value = EVPN_ES_ENTRY_DISABLED },
	{ LIMIT, .value = 1 },
	{ LIMIT, .value = 2 },
	{ RDS, .value = RDS_ALL },
	{ RDS, .value = RDS_BASE_ONLY },
	{ RDS, .value = RDS_NONE },
	{ .kind = ROUTER },
	{ .kind = RD_PASS },
	{ .kind = NON_REVERTIVE },
	{ .kind = STEP },
};

static void happens(struct node *n, const struct what *what)
{
	switch (what->kind) {
	case SEGMENT:
		segment_is(n, what->address, what->up, what->waits, what->bypass, what->value);
		break;
	case SEGMENT_ENDS:
		segment_ends(n);
		break;
	case EVI_COMES:
		evi_comes(n, what->value);
		break;
	case EVI_LEAVES:
		evi_leaves(n, what->value);
		break;
	case TARGETS:
		targets_change(n, what->value);
		break;
	case TX:
		n->evi_tx = !n->evi_tx;
		if (n->local)
			es_settle(n);
		break;
	case DOWN_LINKS:
		n->evi_down_links = !n->evi_down_links;
		if (n->local)
			es_settle(n);
		break;
	case ENTRY:
		n->entry = what->value;
		if (n->local && left_out != THE_ENTRY)
			es_settle(n);
		break;
	case LIMIT:
		limit_is(n, what->value);
		break;
	case RDS:
		n->rds = what->value;
		break;
	case ROUTER:
		router_moves(n);
		break;
	case RD_PASS:
		rd_pass(n);
		break;
	case NON_REVERTIVE:
		n->non_revertive = !n->non_revertive;
		if (n->local)
			es_settle(n);
		break;
	case STEP:
		/* of a route that could be out and waits */
		if (wants(n).say_waits && n->frags[0].rd_held) {
			n->decided = true;
			es_settle(n);
		}
		break;
	}
}

/* The promise: the table the facts of n make, from nothing. */
static struct table table_of(const struct node *n)
{
	const bool disabled = n->entry == EVPN_ES_ENTRY_DISABLED;
	const bool single = n->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE;
	const bool reachable = n->local && n->up && !n->bypass && !disabled;
	/* the others send to its hosts by this node */
	const bool serves = reachable && !n->waits;
	struct table t = {};

	for (int place = 0; place < FRAGS; place++) {
		const struct frag *f = &n->frags[place];

		if (!reachable || !f->there || !f->rd_held)
			continue;
		if (!place && n->decided)
			t.es[n->address][f->router][0] = OUT | n->preference;
		if (f->evis && !n->waits)
			t.ead_es[n->address][f->router][place] = OUT | targets_of(n, f->evis);
	}
	for (int i = 0; i < EVIS; i++)
		if (n->local && n->evis[i].local && !disabled &&
		    (single ? serves : n->evi_tx && (serves || n->evi_down_links)))
			t.ead_evi[n->address][i] = OUT | n->evis[i].targets;
	return t;
}

/* Every EVI of the segment is in one fragment, and no fragment but the first is there for none. */
static bool fragments_right(const struct node *n)
{
	uint8_t all = 0, both = 0, local = 0;

	for (int place = 0; place < FRAGS; place++) {
		const struct frag *f = &n->frags[place];

		both |= all & f->evis;
		all |= f->evis;
		if (__builtin_popcount(f->evis) > n->limit || (place && f->there && !f->evis))
			return false;
	}
	for (int i = 0; i < EVIS; i++)
		local |= n->evis[i].local << i;
	return !both && all == local;
}

static bool preference_right(const struct node *n, const struct what *what)
{
	return what->kind != SEGMENT || n->preference == what->value;
}

/* What is noted of the ES route is so, and without the setting it waits for nothing. */
static bool note_right(const struct node *n)
{
	const struct table none = {};
	const bool may = n->local && n->up && !n->bypass && n->frags[0].rd_held &&
			 n->entry != EVPN_ES_ENTRY_DISABLED;

	return n->decided == !!memcmp(n->table.es, none.es, sizeof(none.es)) &&
	       (n->decided || !may || n->non_revertive);
}

/* A commit of the setting takes no route back. */
static bool nothing_taken_back(const struct what *what)
{
	const struct table none = {};

	return what->kind != NON_REVERTIVE || !memcmp(&gone, &none, sizeof(none));
}

/* No route went in the event and came back as it was. */
static bool nothing_flapped(const struct node *n)
{
	const uint8_t *was = (const uint8_t *)&gone, *is = (const uint8_t *)&n->table;

	for (size_t i = 0; i < sizeof(gone); i++)
		if (was[i] && was[i] == is[i])
			return false;
	return true;
}

/* Every event in every state that is reached, by a queue of the states. */
#define STATES (1 << 18)

static struct node *states;
static uint32_t *places;

static bool state_new(const struct node *n, uint32_t *count)
{
	const uint8_t *octets = (const uint8_t *)n;
	uint32_t at = 2166136261U;

	for (size_t i = 0; i < sizeof(*n); i++)
		at = (at ^ octets[i]) * 16777619U;
	for (at %= STATES * 2; places[at]; at = (at + 1) % (STATES * 2))
		if (!memcmp(&states[places[at] - 1], n, sizeof(*n)))
			return false;
	if (*count == STATES) {
		printf("setup failed: more states than there is room for\n");
		exit(2);
	}
	states[*count] = *n;
	places[at] = ++*count;
	return true;
}

/* How many events went wrong, over all states. says: print the first ones. */
static unsigned int wrong_events(bool says, uint32_t *reached)
{
	unsigned int wrong = 0;
	uint32_t count = 0;
	struct node start, n;
	struct table due;

	memset(places, 0, STATES * 2 * sizeof(*places));
	memset(&start, 0, sizeof(start));
	start.evi_tx = start.evi_down_links = true;
	start.limit = 2;
	state_new(&start, &count);
	for (uint32_t i = 0; i < count; i++)
		for (size_t e = 0; e < array_size(events); e++) {
			memcpy(&n, &states[i], sizeof(n));
			memset(&gone, 0, sizeof(gone));
			happens(&n, &events[e]);
			due = table_of(&n);
			if (!memcmp(&due, &n.table, sizeof(due)) && fragments_right(&n) &&
			    preference_right(&n, &events[e]) && nothing_flapped(&n) &&
			    note_right(&n) && nothing_taken_back(&events[e])) {
				state_new(&n, &count);
				continue;
			}
			if (says && wrong < 5)
				printf("event %zu in state %u: the routes are not those of the facts\n",
				       e, i);
			/* a wrong state is not gone on from, one of them says enough */
			if (!says)
				return 1;
			wrong++;
		}
	*reached = count;
	return wrong;
}

/* The answers, against the rules by hand. */
static bool answers_right(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 1 << 8; bits++) {
		const struct bgp_evpn_es_facts facts = {
			.local = bits & 1,
			.out = bits & 2,
			.single_active = bits & 4,
			.evi_tx = bits & 8,
			.evi_down_links = bits & 16,
			.say_waits = bits & 32,
			.disabled = bits & 64,
			.waits = bits & 128,
		};
		const struct bgp_evpn_es_want want = bgp_evpn_es_want(&facts);
		/* local and out, for as long as it is not closed also when it is disabled */
		const bool es = (bits & 3) == 3;
		/* and the host takes frames from the port */
		const bool reach = es && !(bits & 128);
		/* local, sent, and out or kept for down links */
		bool evis = (bits & 9) == 9 && (reach || (bits & (16 | 64)) == 16);

		/* who may open a port has these routes just as long, whatever the settings say */
		if (facts.single_active)
			evis = reach;

		ok = ok && want.es == es && want.reach == reach && want.evis == evis;
		for (int rd = 0; rd < 2; rd++) {
			ok = ok && bgp_evpn_es_may_have_es(&want, rd) == (es && rd);
			/* it alone waits for what it says */
			ok = ok && bgp_evpn_es_want_es(&want, rd) == (es && rd && !(bits & 32));
			for (unsigned int n = 0; n < 3; n++)
				ok = ok && bgp_evpn_es_want_ead_es(&want, rd, n) ==
						   (reach && rd && n > 0);
		}
		for (int stays = 0; stays < 2; stays++)
			for (int live = 0; live < 2; live++)
				ok = ok && bgp_evpn_es_want_ead_evi(&want, stays, live) ==
						   (evis && stays && live);
	}
	return ok;
}

static bool acts_right(void)
{
	return bgp_evpn_es_act(false, false) == BGP_EVPN_ES_ACT_NOTHING &&
	       bgp_evpn_es_act(false, true) == BGP_EVPN_ES_ACT_WITHDRAW &&
	       bgp_evpn_es_act(true, false) == BGP_EVPN_ES_ACT_ORIGINATE &&
	       bgp_evpn_es_act(true, true) == BGP_EVPN_ES_ACT_ORIGINATE;
}

int main(int argc, char **argv)
{
	uint32_t reached = 0;
	char name[128];
	bool ok;

	states = calloc(STATES, sizeof(*states));
	places = calloc(STATES * 2, sizeof(*places));
	if (!states || !places) {
		printf("setup failed: no memory\n");
		return 2;
	}
	check("what is wanted, over all facts", answers_right());
	check("what is done for a route", acts_right());
	ok = !wrong_events(true, &reached);
	fprintf(stderr, "%u states, %zu events each\n", reached, array_size(events));
	check("every event in every state", ok && reached > 1000);
	for (left_out = NOTHING + 1; left_out < LEFT_OUT_COUNT; left_out++) {
		snprintfrr(name, sizeof(name), "found when left out: %s", left_out_names[left_out]);
		check(name, wrong_events(false, &reached) != 0);
	}
	free(states);
	free(places);
	return failed;
}
