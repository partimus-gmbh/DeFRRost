// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What becomes of paths when something changes that their next-hop question
 * depends on, while the paths stay as they are.
 *
 * First the two functions alone. Every combination of what is known of a path,
 * and each input of its question changed: a path that would ask something else
 * is among the readers of that input. And every case of a path that was
 * compared again, against a table.
 *
 * Then a world: a neighbor and its route, the copy of it in the VPN table and
 * the import of that, next-hop entries, zebra's answers, the event that a
 * changed input waits for. The route has a next hop beyond the subnet, itself,
 * or a link-local address, or it is a route of the VPN in an encapsulation that
 * is refused. The settings change, also two in one commit, the interface goes
 * or is another one, answers come late, change, or cannot be asked for, the
 * route goes and comes, the neighbor restarts and is back, the instance ends.
 * Every state is reached breadth first and takes every event. After each the
 * world is left alone until nothing is queued: then every path is as a route
 * is that comes now. What that is, is worked out here a second time. Then the
 * same with one fault at a time: each has to break the rule named with it.
 */

#include <zebra.h>

#include "jhash.h"
#include "printfrr.h"

#include "bgpd/bgp_path_nht.h"

/*
 * The functions alone
 */

#define BITS 13

static struct bgp_path_nht_facts facts_of(unsigned int bits)
{
	return (struct bgp_path_nht_facts){
		.removed = bits & (1 << 0),
		.import_check = bits & (1 << 1),
		.gateway = bits & (1 << 2),
		.untracked = bits & (1 << 3),
		.own_next_hop = bits & (1 << 4),
		.client = bits & (1 << 5),
		.single_hop = bits & (1 << 6),
		.refused = bits & (1 << 7),
		.source_valid = bits & (1 << 8),
		.other_family = bits & (1 << 9),
		.labeled = bits & (1 << 10),
		.entry_single_hop = bits & (1 << 11),
		.no_link = bits & (1 << 12),
	};
}

/* the sets that a path of facts is in, which asked want */
static unsigned int sets_of(const struct bgp_path_nht_facts *facts,
			    const struct bgp_path_nht_want *want, bool link_local)
{
	unsigned int sets = 0;

	if (want->ask == BGP_PNHT_ASK_NEXT_HOP || want->ask == BGP_PNHT_ASK_SOURCE) {
		sets |= BGP_NHT_READERS_ENTRIES;
		if (link_local)
			sets |= BGP_NHT_READERS_LINK_LOCAL;
		if (facts->own_next_hop)
			sets |= BGP_NHT_READERS_OWN;
	}
	if (want->ask == BGP_PNHT_ASK_NONE && want->by == BGP_PNHT_BY_NEIGHBOR)
		sets |= BGP_NHT_READERS_BY_NEIGHBOR;
	if (want->ask == BGP_PNHT_ASK_NONE && want->by == BGP_PNHT_BY_CHECK)
		sets |= BGP_NHT_READERS_BY_CHECK;
	return sets;
}

static void flip(struct bgp_path_nht_facts *facts, enum bgp_nht_input input)
{
	switch (input) {
	case BGP_NHT_INPUT_IMPORT_CHECK:
		facts->import_check = !facts->import_check;
		break;
	case BGP_NHT_INPUT_CONNECTED:
		facts->single_hop = !facts->single_hop;
		facts->entry_single_hop = !facts->entry_single_hop;
		break;
	case BGP_NHT_INPUT_LINK:
		facts->no_link = !facts->no_link;
		break;
	case BGP_NHT_INPUT_CAPABILITY:
		facts->untracked = !facts->untracked;
		break;
	case BGP_NHT_INPUT_CLIENT:
		facts->client = !facts->client;
		break;
	case BGP_NHT_INPUTS:
		break;
	}
}

static bool same_question(const struct bgp_path_nht_want *a, const struct bgp_path_nht_want *b)
{
	return a->ask == b->ask && a->says == b->says && a->valid == b->valid &&
	       a->single_hop == b->single_hop;
}

static unsigned long changes;

static bool readers_are_found(const struct bgp_path_nht_facts *facts)
{
	const struct bgp_path_nht_want before = bgp_path_nht_want(facts);

	for (enum bgp_nht_input input = 0; input < BGP_NHT_INPUTS; input++) {
		/* these two are of a link-local address alone */
		bool link_local = input == BGP_NHT_INPUT_LINK || input == BGP_NHT_INPUT_CAPABILITY;
		struct bgp_path_nht_facts other = *facts;
		struct bgp_path_nht_want after;

		flip(&other, input);
		after = bgp_path_nht_want(&other);
		if (same_question(&before, &after))
			continue;
		/* the import check has a walk of its own over the networks */
		if (facts->kind == BGP_PNHT_NETWORK && input == BGP_NHT_INPUT_IMPORT_CHECK)
			continue;
		changes++;
		if (!(sets_of(facts, &before, link_local) & bgp_nht_input_readers(1U << input)))
			return false;
	}
	return true;
}

static bool every_reader(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 1U << BITS; bits++) {
		struct bgp_path_nht_facts facts = facts_of(bits);

		for (facts.kind = 0; facts.kind < BGP_PNHT_KINDS; facts.kind++)
			for (facts.table = 0; facts.table < BGP_PNHT_TABLES; facts.table++)
				for (facts.source = 0; facts.source < BGP_PNHT_SOURCES;
				     facts.source++)
					for (facts.holds = 0; facts.holds < BGP_PNHT_HOLDS;
					     facts.holds++)
						ok = ok && readers_are_found(&facts);
	}
	return ok && changes;
}

static bool readers_add_up(void)
{
	for (unsigned int inputs = 0; inputs < 1U << BGP_NHT_INPUTS; inputs++) {
		unsigned int all = 0;

		for (unsigned int i = 0; i < BGP_NHT_INPUTS; i++)
			if (inputs & (1U << i))
				all |= bgp_nht_input_readers(1U << i);
		if (bgp_nht_input_readers(inputs) != all)
			return false;
	}
	return true;
}

/* the first line that fits counts, of the bits "of" with the values "are" */
enum {
	SAYS = 1 << 0,
	ANSWERED = 1 << 1,
	VALID = 1 << 2,
	WAS = 1 << 3,
	MOVED = 1 << 4,
	HISTORY = 1 << 5,
	KEPT = 1 << 6,
	ALL = 1 << 7,
};

static const struct {
	unsigned int of, are;
	enum bgp_path_nht_again does;
} cases[] = {
	{ SAYS, 0, BGP_PNHT_AGAIN_NOTHING },
	{ ANSWERED, 0, BGP_PNHT_AGAIN_NOTHING },
	{ HISTORY, HISTORY, BGP_PNHT_AGAIN_NOTHING },
	{ VALID | WAS | MOVED, VALID | WAS | MOVED, BGP_PNHT_AGAIN_INSTALL },
	{ VALID | WAS, VALID | WAS, BGP_PNHT_AGAIN_NOTHING },
	{ VALID | WAS, VALID, BGP_PNHT_AGAIN_VALID },
	{ VALID | WAS | KEPT, WAS | KEPT, BGP_PNHT_AGAIN_END },
	{ VALID | WAS, WAS, BGP_PNHT_AGAIN_INVALID },
	{ 0, 0, BGP_PNHT_AGAIN_NOTHING },
};

static bool every_case(void)
{
	for (unsigned int bits = 0; bits < ALL; bits++) {
		const struct bgp_path_nht_again_facts facts = {
			.says = bits & SAYS,
			.answered = bits & ANSWERED,
			.valid = bits & VALID,
			.was_valid = bits & WAS,
			.moved = bits & MOVED,
			.history = bits & HISTORY,
			.kept = bits & KEPT,
		};
		unsigned int c = 0;

		while ((bits & cases[c].of) != cases[c].are)
			c++;
		if (bgp_path_nht_again(&facts) != cases[c].does)
			return false;
	}
	return true;
}

/*
 * The world
 */

enum rule {
	AS_A_ROUTE_NOW = 0,
	INSTALLED_NOW,
	OPEN_QUESTION_KEEPS,
	OUT_IS_NOWHERE,
	KEPT_COUNTS_OR_GOES,
	RULES,
};

static const char *const rule_names[RULES] = {
	[AS_A_ROUTE_NOW] = "left alone, a path is as a route that comes now",
	[INSTALLED_NOW] = "left alone, a valid path is installed over the link of now",
	[OPEN_QUESTION_KEEPS] = "a question that is open takes no path away",
	[OUT_IS_NOWHERE] = "a path out of its table is on no entry and no list",
	[KEPT_COUNTS_OR_GOES] = "a kept route that stops being valid goes until it is sent again",
};

enum fault {
	NO_FAULT = 0,
	INPUT_WITHOUT_READERS,
	COPY_FIRST,
	COPIES_LEFT_OUT,
	OPEN_IS_REFUSED,
	MOVE_NOT_INSTALLED,
	RELINK_NOT_INSTALLED,
	NO_LIST,
	ASKS_WITHOUT_LINK,
	ENCAPSULATION_NOT_ASKED,
	REAP_LEAVES_LIST,
	KEPT_LEFT_OUT,
	SECOND_INPUT_LOST,
	START_NOTES_NOTHING,
	CONNECT_NOTES_NOTHING,
	KEPT_BY_THE_SESSION,
	FAULTS,
};

static const struct {
	const char *name;
	enum rule breaks;
} faults[FAULTS] = {
	[INPUT_WITHOUT_READERS] = { "the import check looks at entries alone", AS_A_ROUTE_NOW },
	[COPY_FIRST] = { "a copy is asked before its source", AS_A_ROUTE_NOW },
	[COPIES_LEFT_OUT] = { "the copies are not asked", AS_A_ROUTE_NOW },
	[OPEN_IS_REFUSED] = { "an entry without an answer is a refusal", OPEN_QUESTION_KEEPS },
	[MOVE_NOT_INSTALLED] = { "a path on another entry is not installed again", INSTALLED_NOW },
	[RELINK_NOT_INSTALLED] = { "a path without an entry is not installed again",
				   INSTALLED_NOW },
	[NO_LIST] = { "a path without an entry is on no list", AS_A_ROUTE_NOW },
	[ASKS_WITHOUT_LINK] = { "a link-local address is asked for without its link",
				AS_A_ROUTE_NOW },
	[ENCAPSULATION_NOT_ASKED] = { "the encapsulation is not asked", AS_A_ROUTE_NOW },
	[REAP_LEAVES_LIST] = { "a reaped path stays on its list", OUT_IS_NOWHERE },
	[KEPT_LEFT_OUT] = { "a route kept over a restart is not asked", AS_A_ROUTE_NOW },
	[SECOND_INPUT_LOST] = { "the second input of a commit is lost", AS_A_ROUTE_NOW },
	[START_NOTES_NOTHING] = { "a session that is back asks for nothing", AS_A_ROUTE_NOW },
	[CONNECT_NOTES_NOTHING] = { "a new connection on another link asks for nothing",
				    AS_A_ROUTE_NOW },
	[KEPT_BY_THE_SESSION] = { "a route is kept as long as its session is gone",
				  KEPT_COUNTS_OR_GOES },
};

static enum fault fault;
static unsigned long broken[RULES];

static void rule(enum rule r, bool holds)
{
	if (!holds)
		broken[r]++;
}

enum hop { FAR = 0, ITSELF, LINK_LOCAL, VPN_REFUSED, HOPS };
enum { SOURCE = 0, COPY, IMPORT, PATHS };
enum phase { OUT = 0, IN, MARKED };
enum answer { NOT_ASKED = 0, OPEN, GOOD, BAD };

/* an entry: 1 to 6, by the link 0 to 2 and by "must be connected" */
#define ENTRIES 7

static unsigned int entry_of(unsigned int link, bool connected)
{
	return 1 + 2 * link + connected;
}

static unsigned int link_of(unsigned int entry)
{
	return (entry - 1) / 2;
}

/* bytes alone, compared as memory */
struct world {
	/* the import check of the source's instance, the VPN's and the importer's */
	uint8_t check[PATHS];
	uint8_t connected, capability, client;
	/* the link the session is on, what bgpd has of it, 0 for none, and those that are up */
	uint8_t link, known, up;
	/* zebra has a route to the address, not a connected one. bgpd can ask */
	uint8_t route, conn;
	/* the session is gone, a restart is open */
	uint8_t restarting;
	/* the route is kept over a restart, and was not sent again */
	uint8_t stale;
	uint8_t ended;
	/* the inputs that the event will look at */
	uint8_t inputs;
	uint8_t phase[PATHS], entry[PATHS], by[PATHS], valid[PATHS];
	/* what zebra has: 0 nothing, else 1 + the link */
	uint8_t installed[PATHS];
	uint8_t answer[ENTRIES];
};

static enum hop hop;

static void input_changed(struct world *w, enum bgp_nht_input input)
{
	if (fault == SECOND_INPUT_LOST && w->inputs)
		return;
	w->inputs |= 1U << input;
}

static struct bgp_path_nht_facts look(const struct world *w, unsigned int p)
{
	struct bgp_path_nht_facts facts = {
		.kind = p == SOURCE ? BGP_PNHT_RECEIVED : BGP_PNHT_COPY,
		.table = p == COPY || hop == VPN_REFUSED ? BGP_PNHT_TABLE_VPN
							 : BGP_PNHT_TABLE_UNICAST,
		.removed = w->phase[p] == MARKED,
		.import_check = w->check[p],
		.untracked = hop == LINK_LOCAL && w->capability,
		.no_link = hop == LINK_LOCAL && !w->known && fault != ASKS_WITHOUT_LINK,
		.own_next_hop = hop == ITSELF || hop == VPN_REFUSED,
		.client = w->client,
		.single_hop = hop == FAR && w->connected,
		.source = BGP_PNHT_SOURCE_RECEIVED,
		.source_valid = w->valid[SOURCE],
	};

	if (p != SOURCE && w->entry[SOURCE]) {
		facts.holds = BGP_PNHT_HOLDS_ADDRESS;
		facts.entry_single_hop = (w->entry[SOURCE] - 1) % 2;
	}
	return facts;
}

static bool on_entry(const struct world *w, unsigned int e)
{
	return w->entry[SOURCE] == e || w->entry[COPY] == e || w->entry[IMPORT] == e;
}

static void ask(struct world *w, unsigned int e)
{
	/* one with a link is answered by the interface */
	if (w->answer[e] == NOT_ASKED && (link_of(e) || w->conn))
		w->answer[e] = OPEN;
}

static void place(struct world *w, unsigned int p, unsigned int entry, enum bgp_path_nht_by by)
{
	unsigned int held = w->entry[p];

	w->entry[p] = entry;
	w->by[p] = fault == NO_LIST ? BGP_PNHT_BY_ITSELF : by;
	if (held && !on_entry(w, held))
		w->answer[held] = NOT_ASKED;
}

/* The compare. Whether the path is on another entry than before. */
static bool compare(struct world *w, unsigned int p, bool *says, bool *valid)
{
	const struct bgp_path_nht_facts facts = look(w, p);
	const struct bgp_path_nht_want want = bgp_path_nht_want(&facts);
	unsigned int held = w->entry[p], e;
	unsigned int link = hop == LINK_LOCAL ? w->known : 0;

	*says = want.says;
	*valid = want.valid;
	if (want.ask == BGP_PNHT_ASK_NO_WORD)
		return false;
	if (want.ask == BGP_PNHT_ASK_NONE) {
		place(w, p, 0, want.by);
		return held;
	}
	if (p != SOURCE && w->entry[SOURCE])
		link = link_of(w->entry[SOURCE]);
	e = entry_of(link, want.single_hop);
	ask(w, e);
	place(w, p, e, BGP_PNHT_BY_ITSELF);
	*says = true;
	*valid = w->answer[e] == GOOD;
	return held != e;
}

/* what the owner of a path asks beside its next hop */
static bool owner_accepts(void)
{
	return hop != VPN_REFUSED || fault == ENCAPSULATION_NOT_ASKED;
}

static void install(struct world *w, unsigned int p)
{
	unsigned int link = w->entry[p] ? link_of(w->entry[p]) : hop == LINK_LOCAL ? w->known : 0;

	w->installed[p] = w->valid[p] ? 1 + link : 0;
}

/* the export writes the copies of a valid route, and ends those of another */
static void export(struct world *w)
{
	if (hop == VPN_REFUSED)
		return;
	for (unsigned int p = COPY; p <= IMPORT; p++) {
		bool says, valid;

		if (w->phase[SOURCE] != IN || !w->valid[SOURCE]) {
			if (w->phase[p] == IN)
				w->phase[p] = MARKED;
			continue;
		}
		w->phase[p] = IN;
		compare(w, p, &says, &valid);
		w->valid[p] = valid;
		install(w, p);
	}
}

/* the route is one that a restart keeps, now or when an event was scheduled */
static bool is_kept(const struct world *w)
{
	return fault == KEPT_BY_THE_SESSION ? w->restarting && w->stale : w->stale;
}

static void publish(struct world *w, unsigned int p, bool valid)
{
	rule(KEPT_COUNTS_OR_GOES, p != SOURCE || !w->stale || !w->valid[p] || valid);
	w->valid[p] = valid;
	install(w, p);
	if (p == SOURCE)
		export(w);
}

static void end_route(struct world *w)
{
	if (w->phase[SOURCE] == IN)
		w->phase[SOURCE] = MARKED;
	export(w);
}

/* an answer is handed to the paths of the entry */
static void evaluate(struct world *w, unsigned int e, bool good)
{
	w->answer[e] = good ? GOOD : BAD;
	for (unsigned int p = 0; p < PATHS; p++) {
		bool valid = good && (p != SOURCE || owner_accepts());

		if (w->entry[p] != e || w->phase[p] != IN)
			continue;
		if (w->valid[p] && !valid && p == SOURCE && is_kept(w)) {
			end_route(w);
			continue;
		}
		if (!!w->valid[p] != valid)
			publish(w, p, valid);
		else
			install(w, p);
	}
}

static void ask_again(struct world *w, unsigned int p, unsigned int inputs)
{
	bool relinked, moved, says, valid, was = w->valid[p];
	struct bgp_path_nht_again_facts facts;
	enum bgp_path_nht_again does;

	if (p == SOURCE && w->restarting && fault == KEPT_LEFT_OUT)
		return;
	moved = compare(w, p, &says, &valid);
	relinked = (inputs & (1U << BGP_NHT_INPUT_LINK)) && !w->entry[p] &&
		   fault != RELINK_NOT_INSTALLED;
	facts = (struct bgp_path_nht_again_facts){
		.says = says,
		.answered = !w->entry[p] || w->answer[w->entry[p]] >= GOOD ||
			    fault == OPEN_IS_REFUSED,
		.valid = valid && (p != SOURCE || owner_accepts()),
		.was_valid = was,
		.moved = (moved && fault != MOVE_NOT_INSTALLED) || relinked,
		.kept = p == SOURCE && is_kept(w),
	};
	does = bgp_path_nht_again(&facts);
	if (does == BGP_PNHT_AGAIN_VALID || does == BGP_PNHT_AGAIN_INVALID)
		publish(w, p, does == BGP_PNHT_AGAIN_VALID);
	else if (does == BGP_PNHT_AGAIN_INSTALL)
		install(w, p);
	else if (does == BGP_PNHT_AGAIN_END)
		end_route(w);
	rule(OPEN_QUESTION_KEEPS, !w->entry[p] || w->answer[w->entry[p]] >= GOOD ||
					  w->phase[p] != IN || !!w->valid[p] == was);
}

/* the event that the changed inputs wait for */
static void look_at_inputs(struct world *w)
{
	static const unsigned int orders[2][PATHS] = { { SOURCE, COPY, IMPORT },
						       { COPY, IMPORT, SOURCE } };
	const unsigned int *order = orders[fault == COPY_FIRST];
	unsigned int inputs = w->inputs, sets = bgp_nht_input_readers(inputs);
	bool reads[PATHS];

	if (fault == INPUT_WITHOUT_READERS)
		sets &= ~BGP_NHT_READERS_BY_CHECK;
	w->inputs = 0;
	for (unsigned int p = 0; p < PATHS; p++) {
		unsigned int in = 0;

		if (w->entry[p])
			in = BGP_NHT_READERS_ENTRIES |
			     (hop == LINK_LOCAL ? BGP_NHT_READERS_LINK_LOCAL : 0) |
			     (hop == ITSELF || hop == VPN_REFUSED ? BGP_NHT_READERS_OWN : 0);
		else if (w->by[p])
			in = w->by[p] == BGP_PNHT_BY_CHECK ? BGP_NHT_READERS_BY_CHECK
							   : BGP_NHT_READERS_BY_NEIGHBOR;
		reads[p] = in & sets;
		if (p != SOURCE && fault == COPIES_LEFT_OUT)
			reads[p] = false;
	}
	for (unsigned int i = 0; i < PATHS; i++)
		if (reads[order[i]] && w->phase[order[i]] == IN)
			ask_again(w, order[i], inputs);
}

static bool truth(const struct world *w, unsigned int e)
{
	/* without a link zebra finds another one with the same subnet */
	if (hop == LINK_LOCAL)
		return !link_of(e) || (w->up & (1U << link_of(e)));
	return w->route && (e - 1) % 2 == 0;
}

static void answers(struct world *w)
{
	for (unsigned int e = 1; e < ENTRIES; e++)
		if (w->answer[e] == OPEN && (link_of(e) || w->conn))
			evaluate(w, e, truth(w, e));
}

static void connect_zebra(struct world *w)
{
	w->conn = true;
	/* an answer counts until the next one, to the question asked again */
	for (unsigned int e = 1; e < ENTRIES; e++)
		if (w->answer[e] >= GOOD)
			evaluate(w, e, truth(w, e));
		else if (on_entry(w, e))
			ask(w, e);
}

static void reap(struct world *w)
{
	for (unsigned int p = 0; p < PATHS; p++) {
		if (w->phase[p] != MARKED)
			continue;
		place(w, p, 0, fault == REAP_LEAVES_LIST ? w->by[p] : BGP_PNHT_BY_ITSELF);
		w->phase[p] = OUT;
		if (p == SOURCE)
			w->stale = false;
		w->valid[p] = false;
		w->installed[p] = 0;
	}
}

static void receive(struct world *w)
{
	bool says, valid;

	/* a duplicate asks nothing, but is no kept route any more */
	w->stale = false;
	if (w->phase[SOURCE] == IN)
		return;
	w->phase[SOURCE] = IN;
	compare(w, SOURCE, &says, &valid);
	publish(w, SOURCE, valid && (hop != VPN_REFUSED));
}

enum event {
	EV_CHECK_SOURCE = 0,
	EV_CHECK_VPN,
	EV_CHECK_IMPORTER,
	EV_CONNECTED,
	EV_CAPABILITY,
	EV_CLIENT,
	/* two in one commit */
	EV_CHECK_AND_CLIENT,
	EV_CHECKS,
	/* the interface goes, is another one or is back */
	EV_LINK_GONE,
	EV_LINK_OTHER,
	EV_INPUTS,
	EV_ANSWERS,
	EV_ROUTE,
	EV_CONN,
	EV_WITHDRAW,
	EV_REAP,
	EV_RECEIVE,
	EV_RESTART,
	/* the neighbor opens a connection, its session is back, it has sent all */
	EV_CONNECT,
	EV_BACK,
	EV_SENT,
	EV_END,
	EVENTS,
};

static void check_switched(struct world *w, unsigned int p)
{
	w->check[p] = !w->check[p];
	input_changed(w, BGP_NHT_INPUT_IMPORT_CHECK);
}

static void client_switched(struct world *w)
{
	w->client = !w->client;
	input_changed(w, BGP_NHT_INPUT_CLIENT);
}

/* false for an event that nothing here depends on */
static bool happens(struct world *w, enum event ev)
{
	bool itself = hop == ITSELF || hop == VPN_REFUSED;
	unsigned int e;

	if (w->ended)
		return ev == EV_REAP;
	switch (ev) {
	case EV_CHECK_SOURCE:
	case EV_CHECK_VPN:
	case EV_CHECK_IMPORTER:
		if (itself)
			check_switched(w, ev - EV_CHECK_SOURCE);
		return itself;
	case EV_CHECKS:
		check_switched(w, SOURCE);
		check_switched(w, IMPORT);
		return itself;
	case EV_CLIENT:
		client_switched(w);
		return itself;
	case EV_CHECK_AND_CLIENT:
		client_switched(w);
		check_switched(w, IMPORT);
		return itself;
	case EV_CONNECTED:
		w->connected = !w->connected;
		input_changed(w, BGP_NHT_INPUT_CONNECTED);
		return hop == FAR;
	case EV_CAPABILITY:
		w->capability = !w->capability;
		input_changed(w, BGP_NHT_INPUT_CAPABILITY);
		return hop == LINK_LOCAL;
	case EV_LINK_GONE:
		if (hop != LINK_LOCAL || !w->link)
			return false;
		e = entry_of(w->link, false);
		w->up &= ~(1U << w->link);
		w->link = 0;
		if (w->answer[e])
			evaluate(w, e, false);
		w->known = 0;
		input_changed(w, BGP_NHT_INPUT_LINK);
		return true;
	case EV_LINK_OTHER:
		if (hop != LINK_LOCAL)
			return false;
		/* its address goes to another interface, or it is made again */
		w->link = w->link == 1 ? 2 : 1;
		w->up |= 1U << w->link;
		e = entry_of(w->link, false);
		if (w->answer[e] >= GOOD)
			evaluate(w, e, true);
		/* without a session there is no address to look at */
		if (!w->restarting) {
			w->known = w->link;
			input_changed(w, BGP_NHT_INPUT_LINK);
		}
		return true;
	case EV_INPUTS:
		look_at_inputs(w);
		return true;
	case EV_ANSWERS:
		answers(w);
		return true;
	case EV_ROUTE:
		w->route = !w->route;
		for (e = 1; e < ENTRIES && w->conn; e++)
			if (w->answer[e] >= GOOD)
				evaluate(w, e, truth(w, e));
		return hop != LINK_LOCAL;
	case EV_CONN:
		if (w->conn)
			w->conn = false;
		else
			connect_zebra(w);
		return hop != LINK_LOCAL;
	case EV_WITHDRAW:
		end_route(w);
		return !w->restarting;
	case EV_REAP:
		reap(w);
		return true;
	case EV_RECEIVE:
		receive(w);
		return !w->restarting;
	case EV_RESTART:
		w->restarting = true;
		w->stale = w->phase[SOURCE] == IN;
		return true;
	case EV_CONNECT:
		if (!w->restarting)
			return false;
		if (w->known != w->link && fault != CONNECT_NOTES_NOTHING)
			input_changed(w, BGP_NHT_INPUT_LINK);
		w->known = w->link;
		return true;
	case EV_SENT:
		if (w->restarting || !w->stale)
			return false;
		end_route(w);
		w->stale = false;
		return true;
	case EV_BACK:
		if (!w->restarting)
			return false;
		w->restarting = false;
		w->known = w->link;
		if (fault != START_NOTES_NOTHING) {
			input_changed(w, BGP_NHT_INPUT_LINK);
			input_changed(w, BGP_NHT_INPUT_CAPABILITY);
			input_changed(w, BGP_NHT_INPUT_CONNECTED);
			input_changed(w, BGP_NHT_INPUT_CLIENT);
		}
		return true;
	case EV_END:
		w->ended = true;
		w->inputs = 0;
		end_route(w);
		return true;
	case EVENTS:
		break;
	}
	return false;
}

/* What a route that comes now is, by the world and not by the functions */
static void expected(const struct world *w, unsigned int p, unsigned int *entry,
		     enum bgp_path_nht_by *by, bool *valid)
{
	*entry = 0;
	*by = BGP_PNHT_BY_ITSELF;
	*valid = false;
	switch (hop) {
	case FAR:
		*entry = entry_of(0, w->connected);
		*valid = w->route && !w->connected;
		break;
	case VPN_REFUSED:
	case ITSELF:
		if (w->check[p] && !(p == SOURCE && w->client)) {
			*by = BGP_PNHT_BY_CHECK;
			break;
		}
		*entry = entry_of(0, false);
		*valid = w->route && hop == ITSELF;
		break;
	case LINK_LOCAL:
		if (!w->known || w->capability) {
			*by = BGP_PNHT_BY_NEIGHBOR;
			*valid = w->known;
			break;
		}
		*entry = entry_of(w->known, false);
		*valid = w->up & (1U << w->known);
		break;
	case HOPS:
		break;
	}
}

static void left_alone(struct world w)
{
	struct world before;

	if (!w.conn)
		connect_zebra(&w);
	do {
		before = w;
		look_at_inputs(&w);
		answers(&w);
		reap(&w);
	} while (memcmp(&before, &w, sizeof(w)));

	for (unsigned int p = 0; p < PATHS; p++) {
		enum bgp_path_nht_by by;
		unsigned int entry;
		bool valid;

		if (w.phase[p] == OUT) {
			/* a valid route has its copies */
			rule(AS_A_ROUTE_NOW, p == SOURCE || hop == VPN_REFUSED ||
						     w.phase[SOURCE] == OUT || !w.valid[SOURCE]);
			continue;
		}
		expected(&w, p, &entry, &by, &valid);
		rule(AS_A_ROUTE_NOW, w.entry[p] == entry && !!w.valid[p] == valid &&
					     (w.by[p] == by || fault == NO_LIST));
		rule(INSTALLED_NOW, w.installed[p] == (w.valid[p] ? 1 + w.known : 0));
	}
}

static void nowhere_when_out(const struct world *w)
{
	for (unsigned int p = 0; p < PATHS; p++)
		if (w->phase[p] == OUT)
			rule(OUT_IS_NOWHERE, !w->entry[p] && !w->by[p]);
}

/* the worlds that were reached, in order, and a table of them */
#define WORLDS (1U << 21)
static struct world *reached;
static unsigned int *slots, nreached;

static void reach(const struct world *w)
{
	uint32_t slot = jhash(w, sizeof(*w), 0) & (2 * WORLDS - 1);

	while (slots[slot]) {
		if (!memcmp(&reached[slots[slot] - 1], w, sizeof(*w)))
			return;
		slot = (slot + 1) & (2 * WORLDS - 1);
	}
	assert(nreached < WORLDS);
	reached[nreached++] = *w;
	slots[slot] = nreached;
}

static unsigned long worlds, steps;

static void run(void)
{
	memset(broken, 0, sizeof(broken));
	for (hop = 0; hop < HOPS; hop++) {
		struct world start;

		memset(&start, 0, sizeof(start));
		memset(slots, 0, 2 * WORLDS * sizeof(*slots));
		start.route = start.conn = true;
		if (hop == LINK_LOCAL)
			start.link = start.known = 1, start.up = 1U << 1;
		nreached = 0;
		reach(&start);
		for (unsigned int at = 0; at < nreached; at++) {
			for (enum event ev = 0; ev < EVENTS; ev++) {
				struct world w = reached[at];

				if (!happens(&w, ev))
					continue;
				steps++;
				nowhere_when_out(&w);
				left_alone(w);
				reach(&w);
			}
			/* a fault is found, no need for the rest */
			if (fault && broken[faults[fault].breaks])
				return;
		}
		worlds += nreached;
	}
}

static bool failed;

static void report(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		failed = true;
}

int main(void)
{
	report("a path that would ask something else is among the readers", every_reader());
	report("inputs that change together have the readers of each", readers_add_up());
	report("a path that is compared again, every case", every_case());

	reached = calloc(WORLDS, sizeof(*reached));
	slots = calloc(2 * WORLDS, sizeof(*slots));
	assert(reached && slots);

	run();
	for (enum rule r = 0; r < RULES; r++)
		report(rule_names[r], !broken[r]);
	printf("%lu worlds, %lu steps\n", worlds, steps);

	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		char what[128];

		run();
		snprintfrr(what, sizeof(what), "fault found: %s", faults[fault].name);
		report(what, broken[faults[fault].breaks]);
	}

	free(reached);
	free(slots);
	return failed;
}
