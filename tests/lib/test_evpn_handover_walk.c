// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The handover of a bridge domain between the nodes of a single-active Ethernet
 * segment, by the functions of lib/evpn_handover.h alone.
 *
 * Two or three nodes, each with a bgpd and a zebra of a few lines, one or two EVIs,
 * and one or two reflectors between them. Whatever is on its way arrives alone and in
 * any order against everything else: a route, a word to zebra, its report, the pass
 * for one EVI. Behind a start at rest come the events of the row, each at any moment,
 * and every state that they lead to is looked at.
 *
 * There is no clock. A wait ends by time when that has arrived and was worked off which
 * was under way as it began, and what follows from it at the peer. Once in each walk it may
 * end before: then the peer is slower than the wait. In this case alone a second port may be
 * open for a while, if that peer said nothing against it. These are counted and printed.
 *
 * Asked in each state:
 * - never two ports open for one EVI, but for the case above
 * - no route says closed, and none is withdrawn, while the port is open
 * - nothing goes round without an event
 * - when all is at rest one port is open, if one node can have it open, and each node has
 *   announced what it is set to
 *
 * The rows with a goodbye have one more thing on the way: a node that gives an EVI up says so,
 * and withdraws a second later. BGP may join the two, and a reflector may stand with an old
 * goodbye until its session ends.
 *
 * Each row is a sequence that broke a rule of another form. It has to hold with the
 * rules as they are, and to fail with that other form.
 */

#include <zebra.h>

#include "lib/evpn_handover.h"

#define NODES 3
#define EVIS  2
#define PATHS 2

#define NOW INT64_C(1000000)
/* longer ago than any wait */
#define LONG 100000

/* a route: it is here, it has the mark, P, a question, whose question it answers and which */
#define HERE	   1U
#define MARK	   2U
#define OPENS	   4U
#define ASKS(w)	   ((w) >> 3 & 7U)
#define ANSWERS(w) ((w) >> 6 & 3U)
#define ANSWER(w)  ((w) >> 8 & 7U)
/* it says goodbye. The question beside it and beside an answer is the last one, and asks nothing */
#define BYE (1U << 11)
#define WORD(p, q, node, a)                                                                       \
	(HERE | MARK | ((p) ? OPENS : 0) | (q) << 3 | ((a) ? (node) << 6 | (a) << 8 : 0))

enum form {
	AS_IT_IS,
	/* what a word stands for */
	ONE_NUMBER_FOR_ALL,
	ANSWERS_ANY_EVI,
	WRITTEN_LAST,
	ONE_PATH,
	UNRESOLVED_IS_GONE,
	NOT_FILLED,
	/* who is waited for */
	OPEN_TIMES_OUT,
	ASKING_IS_CLEAR,
	CLOSED_IS_CLEAR,
	GONE_IS_CLEAR,
	/* the machine */
	SAME_NUMBER,
	ANSWERS_CLOSING,
	CLOSED_WITH_WORD,
	ANY_REPORT,
	FORGOT_STAYS,
	BOTH_GIVE_WAY,
	NONE_GIVES_WAY,
	FIRST_IS_CLOSED,
	/* what is given up */
	SETTING_AT_ONCE,
	SETTING_BY_TIME,
	DISABLE_AT_ONCE,
	DISABLE_BY_TIME,
	LEAVES_AT_ONCE,
	OMITTED_IS_CLOSED,
	/* the goodbye */
	BYE_BY_AN_END,
	BYE_BY_ORDER,
	BYE_FOR_ALL,
	BYE_WITH_WORD,
	BYE_STAYS,
	BYE_BY_GUESS,
	LEFT_OUT_IS_KEPT,
	FORMS,
};

static enum form form;

/* bits of what is longer ago than the wait for it */
#define OWN	 1U
#define SAID	 2U
#define WON	 4U
#define ASKED	 8U
#define SINCE(m) (16U << (m))
#define FAREWELL 128U

enum { NONE, NOT, FORWARDS };
/* reports of zebra: for its last word, for an older one, the EVI has left the port */
enum { NO_REPORT, REPORT, OLD_REPORT, DELETED };
/* the port has lost the EVI: zebra has still to look, or has told bgpd */
enum { LEAVES = 1, HAS_LEFT };

/* a route from the member, one to it, and what it has to do itself */
enum awaited { FROM = 1, TO = 2, WORK = 4 };

/* struct evpn_ho_left, its two flags and numbers */
#define LEFT_BYE  8U
#define LEFT_OPEN 128U
#define LEFT(bye, last, open, question)                                                           \
	(((bye) ? LEFT_BYE | (last) : 0) | ((open) ? LEFT_OPEN | (question) << 4 : 0))

/* octets alone, here and below, so that a state can be taken as memory */
struct evi {
	/* the port has it, and bgpd knows that */
	uint8_t vlan;
	uint8_t known;
	/* struct evpn_ho_state, the times as bits */
	uint8_t where;
	uint8_t due;
	uint8_t unseen;
	uint8_t won;
	uint8_t question;
	/* whose question was answered, one more than the node, and which */
	uint8_t whose;
	uint8_t answer;
	uint8_t past;
	uint8_t heard;
	/* what came since the last pass */
	uint8_t pass;
	uint8_t forgot;
	uint8_t report;
	/* zebra: its word, a pass that is due, the port as the kernel has it, a report under way */
	uint8_t word;
	uint8_t look;
	uint8_t open;
	uint8_t under_way;
	uint8_t leaves;
	/* a wait for this member ended before it had come so far */
	uint8_t late;
	/* it opened by such a wait: bits of enum evpn_ho_clear */
	uint8_t early;
	/* WRITTEN_LAST: the path of each member that spoke last */
	uint8_t last[NODES];
	/* what a wait for each member began with: enum awaited */
	uint8_t awaits[NODES];
	/* the last question, also behind its end */
	uint8_t newest;
	uint8_t left[NODES];
	/* bgpd has it, and the zebra that is there did not name it */
	uint8_t left_out;
	uint16_t out;
};

struct node {
	uint8_t bgpd;
	uint8_t zebra;
	uint8_t session;
	uint8_t first;
	/* a bit for each route of others that a new session begins with */
	uint16_t begins;
	uint8_t port;
	uint8_t disabled;
	uint8_t pref;
	/* a pass for the segment, struct evpn_ho_es and what it said */
	uint8_t pass;
	uint8_t out;
	uint8_t may;
	uint8_t waits;
	/* the port is down: 1 now, 2 for 3 s */
	uint8_t down;
	/* a bit for each member whose next hop does not resolve */
	uint8_t unresolved;
	/* the preference of the ES routes and one more, 0: none. Its own is what it announced */
	uint8_t es[NODES];
	uint16_t path[NODES][PATHS][EVIS];
	struct evi evi[EVIS];
};

struct way {
	uint16_t n;
	uint16_t v[2];
};

struct world {
	struct node node[NODES];
	/* from, to */
	struct way es[NODES][NODES];
	struct way evi[NODES][NODES][PATHS][EVIS];
	/* to, from: the second reflector stands, and keeps what it gave. The first one is lost */
	uint8_t stands[NODES][NODES];
	uint8_t lost[NODES][NODES];
	uint8_t events;
	/* waits that may still end too early */
	uint8_t slow;
	uint8_t pad[3];
};

enum event {
	PREFERENCE,
	SESSION,
	BGPD,
	ZEBRA,
	PORT,
	DISABLE,
	VLAN,
	VLAN_2,
	NEXT_HOP,
	REFLECTOR = NEXT_HOP + NODES,
	LOST = REFLECTOR + NODES,
	EVENTS = LOST + NODES,
};

#define ON(event)  (1U << (event))
#define NEXT_HOPS  (7U << NEXT_HOP)
#define REFLECTORS (7U << REFLECTOR)
#define LOSES	   (7U << LOST)

struct row {
	const char *name;
	uint8_t nodes;
	uint8_t evis;
	uint8_t paths;
	/* this one is an SR OS: no mark, and it opens 3 s behind its election */
	int8_t foreign;
	bool same_targets;
	/* all nodes start in place of a rest */
	bool cold;
	/* what comes, and how often in all */
	uint32_t events[NODES];
	uint8_t count;
	/* waits that may end before the peer has come so far */
	uint8_t slow;
	/* what the foreign one waits for: a port that is slow to close excuses nobody */
	bool sharp;
	/* two nodes that lost each other, are open both and meet. Each elects itself */
	bool apart;
	/*
	 * the first node answered the second one, did not hear it any more and opened. The
	 * second one still asks, and has the answer by one path and "open" by the other
	 */
	bool answered;
	/* a node that gives an EVI up says goodbye */
	bool farewell;
	/*
	 * the first node said goodbye, started anew, asked, has the answer and is open. The
	 * goodbye comes late by a reflector that stands then. Its number: 1 below or 2 above
	 */
	uint8_t stale;
	/* and the second one has just the better preference */
	bool turned;
	/* a goodbye has to spare a wait somewhere in the walk */
	bool spares;
	/* bits: an EVI that a node does not have */
	uint8_t without[NODES];
	/* it takes minutes: only when it is asked for */
	bool wide;
	/* the other forms that fail, up to a 0 */
	enum form fails[12];
};

static const struct row *row;
/* a row with nodes that are apart, before they meet */
static bool alone;
static const char *broken;
/* in place of the count of a row */
static uint8_t events_most;
static uint32_t only_events = UINT32_MAX;
static unsigned long long early[8];
/* ports that a goodbye let open */
static unsigned long long spared;

static const uint8_t prefs[NODES][2] = { { 6, 0 }, { 4, 7 }, { 2, 8 } };

static void broke(const char *what)
{
	if (!broken)
		broken = what;
}

static bool foreign(unsigned int i)
{
	return row->foreign == (int)i;
}

static bool lets_out(const struct world *w, unsigned int i, unsigned int e)
{
	const struct node *node = &w->node[i];

	return node->evi[e].open && node->evi[e].vlan && node->port;
}

static void awaits(struct world *w, unsigned int i, unsigned int m, unsigned int e);

/* A wait of the node for all begins. */
static void begins_anew(struct world *w, unsigned int i, unsigned int e, uint8_t which)
{
	w->node[i].evi[e].past &= ~which;
	for (unsigned int m = 0; m < row->nodes; m++)
		awaits(w, i, m, e);
}

/* ---- routes ---- */

static void put(struct way *way, uint16_t v)
{
	/* one that was not sent yet is replaced */
	if (way->n == 2)
		way->n = 1;
	way->v[way->n++] = v;
}

/* The session with a reflector that stands ends with its hold time. */
enum { STANDS = 1, ENDED };

/* From i to j by the reflector r. */
static void evi_put(struct world *w, unsigned int i, unsigned int j, unsigned int r,
		    unsigned int e, uint16_t v)
{
	if (r ? w->stands[j][i] != ENDED : !w->lost[j][i])
		put(&w->evi[i][j][r][e], v);
}

static uint16_t take(struct way *way)
{
	const uint16_t v = way->v[0];

	way->v[0] = way->v[1];
	way->v[1] = 0;
	way->n--;
	return v;
}

static void es_sends(struct world *w, unsigned int i, uint8_t v)
{
	w->node[i].es[i] = v;
	for (unsigned int j = 0; j < row->nodes && !alone; j++)
		if (j != i && w->node[i].session && w->node[j].session)
			put(&w->es[i][j], v);
}

static void evi_sends(struct world *w, unsigned int i, unsigned int e, uint16_t v)
{
	struct evi *evi = &w->node[i].evi[e];

	if (evi->out == v)
		return;
	if (!foreign(i) && lets_out(w, i, e) && !(v & OPENS) && !(v && !(v & MARK)))
		broke(v ? "it says closed while the port is open"
			: "it withdraws while the port is open");
	evi->out = v;
	for (unsigned int j = 0; j < row->nodes && !alone; j++)
		for (unsigned int r = 0; r < row->paths; r++)
			if (j != i && w->node[i].session && w->node[j].session)
				evi_put(w, i, j, r, e, v);
}

static void leaves_behind(struct world *w, unsigned int i, unsigned int m, unsigned int r,
			  unsigned int f, unsigned int e, uint16_t v);

static void evi_hears(struct world *w, unsigned int i, unsigned int j, unsigned int r,
		      unsigned int e, uint16_t v)
{
	struct node *node = &w->node[i];

	if (node->path[j][r][e] == v)
		return;
	for (unsigned int f = 0; row->farewell && !foreign(i) && f < row->evis; f++)
		if (f == e || row->same_targets)
			leaves_behind(w, i, j, r, e, f, v);
	node->path[j][r][e] = v;
	for (unsigned int f = 0; f < row->evis; f++) {
		if (f != e && !row->same_targets)
			continue;
		node->evi[f].past &= ~SINCE(j);
		node->evi[f].late &= ~(1U << j);
		awaits(w, i, j, f);
		node->evi[f].pass = 1;
		/* it counts from here on, also if it goes before the pass */
		if (v && (f == e || !node->evi[e].known))
			node->evi[f].heard |= 1U << j;
		if (form == WRITTEN_LAST && f == e && v && ASKS(v) && !ANSWER(v))
			node->evi[f].last[j] = r;
	}
}

static void passes(struct node *node)
{
	for (unsigned int e = 0; e < row->evis; e++)
		node->evi[e].pass = 1;
	node->pass = 1;
}

static void first_routes(struct world *w, unsigned int i)
{
	struct node *node = &w->node[i];

	if (node->first || !node->session || node->begins)
		return;
	node->first = 1;
	for (unsigned int e = 0; e < row->evis; e++)
		begins_anew(w, i, e, OWN);
	passes(node);
}

static void session_ends(struct world *w, unsigned int i)
{
	struct node *node = &w->node[i];

	for (unsigned int j = 0; j < row->nodes; j++) {
		if (j == i)
			continue;
		w->es[j][i] = (struct way){};
		node->es[j] = 0;
		if (w->node[j].session && (w->node[j].es[i] || w->es[i][j].n))
			put(&w->es[i][j], 0);
		for (unsigned int r = 0; r < row->paths; r++)
			for (unsigned int e = 0; e < row->evis; e++) {
				w->evi[j][i][r][e] = (struct way){};
				evi_hears(w, i, j, r, e, 0);
				if (w->node[j].session &&
				    (w->node[j].path[i][r][e] || w->evi[i][j][r][e].n))
					evi_put(w, i, j, r, e, 0);
			}
	}
	node->session = node->first = node->begins = 0;
	passes(node);
}

static void session_begins(struct world *w, unsigned int i)
{
	struct node *node = &w->node[i];

	node->session = 1;
	for (unsigned int j = 0; j < row->nodes; j++) {
		if (j == i || !w->node[j].session || alone)
			continue;
		if (w->node[j].es[j]) {
			put(&w->es[j][i], w->node[j].es[j]);
			node->begins |= 1U << j;
		}
		if (node->es[i])
			put(&w->es[i][j], node->es[i]);
		for (unsigned int r = 0; r < row->paths; r++)
			for (unsigned int e = 0; e < row->evis; e++) {
				if (w->node[j].evi[e].out &&
				    (r ? w->stands[i][j] != ENDED : !w->lost[i][j])) {
					put(&w->evi[j][i][r][e], w->node[j].evi[e].out);
					node->begins |= 1U << (3 + (j * PATHS + r) * EVIS + e);
				}
				if (node->evi[e].out)
					evi_put(w, i, j, r, e, node->evi[e].out);
			}
	}
	first_routes(w, i);
}

/* ---- what a node makes of it ---- */

/* the two EVIs of a segment, and numbers that no two nodes share */
static uint64_t number(unsigned int e, unsigned int whose, unsigned int count)
{
	return evpn_ho_number(form == ONE_NUMBER_FOR_ALL || form == ANSWERS_ANY_EVI ? 10 : 10 + e,
			      count ? whose << 16 | count : 0);
}

static uint64_t asked_with(const struct world *w, unsigned int i, unsigned int e)
{
	const uint8_t count = w->node[i].evi[e].question;

	return count ? number(e, i + 1, count) : 0;
}

static struct evpn_ho_path said(uint16_t v, unsigned int m, unsigned int e)
{
	return (struct evpn_ho_path){
		.mark = v & MARK,
		.p = v & OPENS,
		.question = number(e, m + 1, ASKS(v)),
		.answer = ANSWER(v) ? number(e, ANSWERS(v), ANSWER(v)) : 0,
		.bye = v & BYE,
	};
}

/* The paths of m that are a word about e. at: the place of (r, f) among them, if it is one. */
static unsigned int paths_of(const struct world *w, unsigned int i, unsigned int m, unsigned int e,
			     struct evpn_ho_path *paths, unsigned int at_path, unsigned int at_evi,
			     unsigned int *at)
{
	const struct node *node = &w->node[i];
	const struct evi *evi = &node->evi[e];
	unsigned int count = 0;

	for (unsigned int r = 0; r < row->paths; r++)
		for (unsigned int f = 0; f < row->evis; f++) {
			const uint16_t v = node->path[m][r][f];
			struct evpn_ho_path *path = &paths[count];

			if (!v || (f != e && !row->same_targets))
				continue;
			*path = said(v, m, f);
			if (!evpn_ho_wanted(path, evpn_ho_names(number(e, 0, 0)),
					    node->evi[f].known))
				continue;
			if (form == ONE_PATH && r != row->paths - 1U)
				continue;
			if (form == WRITTEN_LAST && r != evi->last[m])
				path->question = number(f, 0, 0);
			if (at && r == at_path && f == at_evi)
				*at = count;
			count++;
		}
	return count;
}

static struct evpn_ho_left left_of(const struct evi *evi, unsigned int m, unsigned int e)
{
	const uint8_t left = evi->left[m];

	return (struct evpn_ho_left){
		.bye = left & LEFT_BYE,
		.last = left & LEFT_BYE ? number(e, m + 1, left & 7U) : 0,
		.open = left & LEFT_OPEN && form != BYE_BY_AN_END,
		.question = left >> 4 & 7U ? number(e, m + 1, left >> 4 & 7U) : 0,
	};
}

/* The path (r, f) of m is written, or ends, and is a word about e. */
static void leaves_behind(struct world *w, unsigned int i, unsigned int m, unsigned int r,
			  unsigned int f, unsigned int e, uint16_t v)
{
	struct evi *evi = &w->node[i].evi[e];
	struct evpn_ho_left left = left_of(evi, m, e);
	const struct evpn_ho_path now = said(v, m, f);
	struct evpn_ho_path paths[PATHS * EVIS];
	unsigned int at = PATHS * EVIS, count = paths_of(w, i, m, e, paths, r, f, &at);

	if (!evi->known || (!v && at == PATHS * EVIS) ||
	    (v && !evpn_ho_wanted(&now, evpn_ho_names(number(e, 0, 0)), w->node[i].evi[f].known)))
		return;
	evpn_ho_leaves_behind(&left, paths, count, at, v ? &now : NULL,
			      evpn_ho_names(number(e, 0, 0)));
	evi->left[m] = LEFT(left.bye, left.last & 7U, left.open, left.question & 7U);
}

/* Goodbyes by the order of the numbers: one that is not later than the goodbye is over. */
static void by_order(struct evpn_ho_path *paths, unsigned int count, struct evpn_ho_left *left)
{
	for (unsigned int i = 0; i < count; i++) {
		if (!paths[i].bye)
			continue;
		for (unsigned int j = 0; j < count; j++)
			if (evpn_ho_asks(paths[j].question) &&
			    !evpn_ho_later(paths[j].question, paths[i].question))
				paths[j].question = paths[i].question;
		if (left->open && evpn_ho_asks(left->question) &&
		    !evpn_ho_later(left->question, paths[i].question))
			left->open = false;
	}
}

static struct evpn_ho_member member(const struct world *w, unsigned int i, unsigned int m,
				    unsigned int e)
{
	const struct node *node = &w->node[i];
	const struct evi *evi = &node->evi[e];
	struct evpn_ho_left left = left_of(evi, m, e);
	struct evpn_ho_path paths[PATHS * EVIS];
	struct evpn_ho_member member = {
		.heard = evi->heard >> m & 1,
		.lower = m < i,
		.changed_at = NOW - (evi->past & SINCE(m) ? LONG : 0),
	};
	unsigned int count = paths_of(w, i, m, e, paths, 0, 0, NULL);

	if (form == UNRESOLVED_IS_GONE && node->unresolved >> m & 1)
		count = 0;
	if (form == BYE_BY_ORDER)
		by_order(paths, count, &left);
	evpn_ho_hear(&member, paths, count, &left, evpn_ho_names(number(e, 0, 0)),
		     asked_with(w, i, e));
	for (unsigned int r = 0; form == BYE_FOR_ALL && r < row->paths; r++)
		if (node->path[m][r][!e] & BYE) {
			member.bye = true;
			member.p = false;
			member.question = 0;
		}
	return member;
}

/* Who is the forwarder, if node i says pref. The election itself is evpn_df_elect(). */
static int elected(const struct world *w, unsigned int i, unsigned int e, uint8_t pref)
{
	const struct node *node = &w->node[i];
	int best = EVPN_HO_NOBODY;
	uint8_t most = 0;

	for (unsigned int m = 0; m < row->nodes; m++) {
		uint8_t says = m == i ? pref : node->es[m];
		bool stands = m == i ? node->es[i] && node->evi[e].out && !(node->evi[e].out & BYE)
				     : false;
		uint16_t all = 0;

		for (unsigned int r = 0; m != i && r < row->paths; r++)
			all |= node->path[m][r][e];
		stands |= all && (foreign(i) || !row->farewell || !member(w, i, m, e).bye);
		if (!stands || node->unresolved >> m & 1 || says <= most)
			continue;
		most = says;
		best = m == i ? EVPN_HO_SELF : (int)m;
	}
	return best;
}

static void says(struct world *w, unsigned int i, unsigned int e, uint8_t word)
{
	struct evi *evi = &w->node[i].evi[e];

	evi->past &= ~SAID;
	/* zebra has no EVI for this word any more */
	if (!w->node[i].zebra || evi->leaves)
		return;
	evi->word = word;
	evi->look = 1;
	/* zebra tells all the same, and it counts for nothing */
	if (evi->under_way == REPORT)
		evi->under_way = form == ANY_REPORT ? OLD_REPORT : NO_REPORT;
}

static struct evpn_ho_state state_of(const struct world *w, unsigned int i, unsigned int e)
{
	const struct evi *evi = &w->node[i].evi[e];

	return (struct evpn_ho_state){
		.where = evi->where,
		.due = evi->due,
		.unseen = evi->unseen,
		.word = 5,
		.said_at = NOW - (evi->past & SAID ? LONG : 0),
		.question = asked_with(w, i, e),
		.last = evi->newest ? number(e, i + 1, evi->newest) : 0,
		.asked_at = NOW - (evi->past & ASKED ? LONG : 0),
		.answer = evi->answer ? number(e, evi->whose, evi->answer) : 0,
		.won_at = evi->won ? NOW - (evi->past & WON ? LONG : 0) : 0,
	};
}

static void facts_of(const struct world *w, unsigned int i, unsigned int e,
		     struct evpn_ho_member *members, struct evpn_ho_facts *facts)
{
	const struct node *node = &w->node[i];
	const struct evi *evi = &node->evi[e];
	const int wished = elected(w, i, e, node->pref + 1);

	*facts = (struct evpn_ho_facts){
		.now = NOW,
		.own_since = NOW - (evi->past & OWN ? LONG : 0),
		.may = node->first && node->session && node->zebra && node->may,
		.forgot = evi->forgot,
		.reported = evi->report != NO_REPORT,
		/* one from before the word was dropped is none for the new word */
		.report = evi->report == DELETED || form == ANY_REPORT ? 5 + evi->forgot
			  : evi->report == REPORT && !evi->forgot      ? 5
								       : 4,
		.winner = evpn_ho_winner(wished, elected(w, i, e, node->es[i])),
		.members = members,
		.count = row->nodes,
	};
	for (unsigned int m = 0; m < row->nodes; m++)
		members[m] = m == i ? (struct evpn_ho_member){} : member(w, i, m, e);
}

/* What is under way between node i and member m, and due at that one. */
static uint8_t under_way(const struct world *w, unsigned int i, unsigned int m, unsigned int e)
{
	const struct node *node = &w->node[m];
	const struct evi *evi = &node->evi[e];
	uint8_t all = 0;

	if (w->es[m][i].n)
		all |= FROM;
	if (w->es[i][m].n)
		all |= TO;
	for (unsigned int r = 0; r < row->paths; r++) {
		if (w->evi[m][i][r][e].n && !(r && w->stands[i][m]))
			all |= FROM;
		if (w->evi[i][m][r][e].n && !(r && w->stands[m][i]))
			all |= TO;
	}
	if ((node->bgpd && (node->pass || evi->pass)) ||
	    (node->zebra ? evi->look || evi->under_way : evi->open))
		all |= WORK;
	return all;
}

/* A wait for m begins. */
static void awaits(struct world *w, unsigned int i, unsigned int m, unsigned int e)
{
	struct evi *evi = &w->node[i].evi[e];

	if (m == i || m >= row->nodes)
		return;
	evi->awaits[m] |= under_way(w, i, m, e);
}

/* A route that arrives is work there, and the work may lead to a route back. */
static void arrives(struct world *w)
{
	for (unsigned int i = 0; i < row->nodes; i++)
		for (unsigned int e = 0; e < row->evis; e++)
			for (unsigned int m = 0; m < row->nodes; m++) {
				uint8_t *left = &w->node[i].evi[e].awaits[m];
				uint8_t is;

				if (!*left)
					continue;
				is = under_way(w, i, m, e);
				if (*left & TO && !(is & TO))
					*left = (*left & ~TO) | WORK;
				if (*left & WORK && !(is & WORK))
					*left = (*left & ~WORK) | FROM;
				if (*left & FROM && !(is & FROM))
					*left &= ~FROM;
				/* it has come so far: no wait was too short for it */
				if (!*left)
					w->node[i].evi[e].late &= ~(1U << m);
			}
}

/* It opens: whether time let it that was too short for a peer. */
static void opens(struct world *w, unsigned int i, unsigned int e,
		  const struct evpn_ho_state *state, const struct evpn_ho_facts *facts)
{
	struct evi *evi = &w->node[i].evi[e];

	evi->early = 0;
	for (unsigned int m = 0; m < row->nodes; m++) {
		enum evpn_ho_clear by = EVPN_HO_UNHEARD;
		uint16_t all = 0;
		bool asks = false;
		int64_t due;

		for (unsigned int r = 0; r < row->paths; r++) {
			const uint16_t v = w->node[i].path[m][r][e];

			all |= v;
			asks |= ASKS(v) && !ANSWER(v);
		}
		if (m == i)
			continue;
		if (state && evpn_ho_clear(state, facts, m, &due) == EVPN_HO_LEFT) {
			spared++;
			continue;
		}
		if (!(evi->late >> m & 1))
			continue;
		/* a node of ours waits for these whatever time it is */
		if (state && (all & OPENS || asks ||
			      evpn_ho_clear(state, facts, m, &due) == EVPN_HO_ANSWERED))
			continue;
		if (!state)
			by = EVPN_HO_NO_MARK;
		else if (all)
			by = all & MARK ? EVPN_HO_SILENT : EVPN_HO_NO_MARK;
		else if (evi->heard >> m & 1)
			by = EVPN_HO_GONE;
		evi->early |= 1U << by;
	}
}

static uint8_t numbers_in_use(const struct world *w, unsigned int i, unsigned int e);

static void begins(struct world *w, unsigned int i, unsigned int e)
{
	struct node *node = &w->node[i];
	struct evi *evi = &node->evi[e];

	evi->known = 1;
	evi->where = EVPN_HO_CLOSING;
	evi->due = 1;
	evi->past = evi->heard = 0;
	evi->pass = 1;
	says(w, i, e, NOT);
	for (unsigned int m = 0; m < row->nodes; m++)
		for (unsigned int r = 0; form == NOT_FILLED && r < row->paths; r++)
			node->path[m][r][e] = 0;
}

static void ends(struct world *w, unsigned int i, unsigned int e)
{
	struct evi *evi = &w->node[i].evi[e];
	const struct evi was = *evi;

	memset(evi, 0, sizeof(*evi));
	evi->vlan = was.vlan;
	evi->word = was.word;
	evi->look = was.look;
	evi->open = was.open;
	evi->early = was.early;
	evi->newest = was.newest;
	evi->out = was.out & BYE ? was.out : 0;
}

/* an SR OS: it closes when it hears of a better one, and opens 3 s behind its election */
static void foreign_pass(struct world *w, unsigned int i, unsigned int e)
{
	struct evi *evi = &w->node[i].evi[e];

	evi->pass = 0;
	if (!evi->vlan)
		return;
	evi_sends(w, i, e, HERE);
	if (elected(w, i, e, w->node[i].es[i]) != EVPN_HO_SELF) {
		evi->where = EVPN_HO_CLOSED;
		evi->open = evi->early = 0;
	} else if (evi->where != EVPN_HO_OPEN && evi->where != EVPN_HO_ASKING) {
		evi->where = EVPN_HO_ASKING;
		begins_anew(w, i, e, WON);
	}
}

static uint8_t fresh_number(const struct world *w, unsigned int i, unsigned int e)
{
	const struct evi *other = &w->node[i].evi[!e];
	uint8_t used = numbers_in_use(w, i, e), next = 1;

	if (form == SAME_NUMBER)
		return 1;
	/* both were elected in one pass */
	if (form == ONE_NUMBER_FOR_ALL && other->question && !(other->past & ASKED))
		return other->question;
	if (form == ONE_NUMBER_FOR_ALL || form == ANSWERS_ANY_EVI)
		used |= numbers_in_use(w, i, !e);
	while (used >> next)
		next++;
	if (next > 7)
		broke("the program has too few numbers");
	return next;
}

static void another_form(const struct evi *evi, struct evpn_ho_facts *facts,
			 struct evpn_ho_member *members)
{
	const bool wins = facts->winner == EVPN_HO_SELF;

	if (form == FORGOT_STAYS && evi->where == EVPN_HO_OPEN)
		facts->forgot = false;
	for (unsigned int m = 0; m < row->nodes; m++) {
		struct evpn_ho_member *member = &members[m];
		const bool closed = member->here && member->mark && !member->p;

		if (form == OPEN_TIMES_OUT && member->p)
			member->mark = member->p = false, member->question = 0;
		if ((form == ASKING_IS_CLEAR && wins && closed && member->question) ||
		    (form == CLOSED_IS_CLEAR && wins && closed && !member->question) ||
		    (form == GONE_IS_CLEAR && !member->here))
			member->here = member->heard = false;
		if (form == BOTH_GIVE_WAY || form == NONE_GIVES_WAY)
			member->lower = form == BOTH_GIVE_WAY;
	}
}

/* What the farewell does to the route. True: the route is its own, no other word goes out. */
static bool farewell(struct world *w, unsigned int i, unsigned int e,
		     const struct evpn_ho_state *state, bool detached, bool ready)
{
	const struct node *node = &w->node[i];
	struct evi *evi = &w->node[i].evi[e];
	const struct evpn_ho_es_facts es = {
		.port = !node->zebra && form != BYE_BY_GUESS ? EVPN_HO_PORT_UNKNOWN
			: node->port || !node->zebra	     ? EVPN_HO_PORT_UP
							     : EVPN_HO_PORT_DOWN,
		.disabled = node->disabled && form != BYE_STAYS,
	};
	const enum evpn_ho_evi place = detached ? EVPN_HO_EVI_GONE
				       : evi->left_out && form != LEFT_OUT_IS_KEPT
					       ? EVPN_HO_EVI_UNKNOWN
					       : EVPN_HO_EVI_AT_PORT;
	const struct evpn_ho_farewell_facts facts = {
		.now = NOW,
		.use = evpn_ho_use(place, &es),
		.closed = state && (evpn_ho_is_closed(state) ||
				    (form == BYE_WITH_WORD && state->where == EVPN_HO_CLOSING)),
		.out = evi->out,
		.ready = ready,
	};
	struct evpn_ho_farewell farewell = {
		.since = !(evi->out & BYE)	? 0
			 : evi->past & FAREWELL ? NOW - LONG
						: NOW,
	};
	int64_t wake;

	if (!row->farewell)
		return false;
	switch (evpn_ho_farewell_step(&farewell, &facts, &wake)) {
	case EVPN_HO_FAREWELL_SAYS:
		evi->past &= ~FAREWELL;
		evi_sends(w, i, e, HERE | MARK | BYE | evi->newest << 3);
		return true;
	case EVPN_HO_FAREWELL_WITHDRAWS:
		evi->past &= ~FAREWELL;
		evi_sends(w, i, e, 0);
		return true;
	case EVPN_HO_FAREWELL_ENDS:
		if (!node->port)
			broke("a goodbye is taken back while the port is down");
		if (evi->left_out)
			broke("a goodbye is taken back for an EVI that zebra did not name");
		evi->past &= ~FAREWELL;
		return false;
	case EVPN_HO_FAREWELL_KEEPS:
		break;
	}
	/* one that leaves has no word but the goodbye */
	return evi->out & BYE || (!evi->out && facts.use != EVPN_HO_USE_KEPT);
}

static bool evi_pass(struct world *w, unsigned int i, unsigned int e)
{
	struct node *node = &w->node[i];
	struct evi *evi = &node->evi[e];
	struct evpn_ho_member members[NODES];
	struct evpn_ho_state state, had;
	struct evpn_ho_facts facts;
	struct evpn_ho_out out;
	const bool deleted = evi->report == DELETED;
	bool goes_out, ready;
	uint8_t asks, p;

	if (!evi->pass || !node->bgpd)
		return false;
	if (foreign(i)) {
		foreign_pass(w, i, e);
		return true;
	}
	evi->pass = 0;
	if (!evi->known) {
		(void)farewell(w, i, e, NULL, true, false);
		return true;
	}
	state = had = state_of(w, i, e);
	facts_of(w, i, e, members, &facts);
	facts.fresh = number(e, i + 1, fresh_number(w, i, e));
	another_form(evi, &facts, members);
	evi->forgot = evi->report = 0;
	evpn_ho_step(&state, &facts, &out);

	if (out.word != EVPN_HO_SAY_NOTHING)
		says(w, i, e, out.word == EVPN_HO_SAY_OPEN ? FORWARDS : NOT);
	if (out.word == EVPN_HO_SAY_OPEN)
		opens(w, i, e, &state, &facts);
	for (unsigned int m = 0; m < row->nodes; m++) {
		if (m == i)
			continue;
		if (members[m].here)
			evi->heard |= 1U << m;
		else if (evi->past & SINCE(m))
			evi->heard &= ~(1U << m);
		if (!(evi->heard >> m & 1)) {
			evi->past &= ~SINCE(m);
			evi->left[m] = 0;
		}
	}
	evi->where = state.where;
	evi->due = state.due;
	evi->unseen = state.unseen;
	evi->won = !!state.won_at;
	if (state.won_at == NOW && !had.won_at)
		begins_anew(w, i, e, WON);
	if (state.where == EVPN_HO_ASKING && had.where != EVPN_HO_ASKING)
		begins_anew(w, i, e, ASKED);
	if (!state.won_at)
		evi->past &= ~WON;
	if (state.where != EVPN_HO_ASKING)
		evi->past &= ~ASKED;
	evi->question = state.question & 0xffff;
	evi->newest = state.last & 0xffff;
	asks = out.question & 0xffff;
	evi->answer = state.answer & 0xffff;
	evi->whose = (state.answer & EVPN_HO_COUNT_MASK) >> 16;
	if (node->waits)
		node->pass = 1;

	p = out.p;
	if (state.where == EVPN_HO_CLOSING &&
	    (form == CLOSED_WITH_WORD || (form == FIRST_IS_CLOSED && !evi->out)))
		p = 0;
	if (form == ANSWERS_CLOSING && state.where == EVPN_HO_CLOSING && facts.winner >= 0)
		out.answer = members[facts.winner].question;
	ready = node->out && (state.where != EVPN_HO_CLOSING || evi->past & SAID);
	if (farewell(w, i, e, &state, deleted, ready))
		goes_out = false;
	else
		goes_out = node->out && (evi->out || state.where != EVPN_HO_CLOSING ||
					 evi->past & SAID || form == FIRST_IS_CLOSED);
	if (goes_out) {
		const bool was_out = evi->out && !(evi->out & BYE);

		if (row->farewell && !evi->out && evi->left_out)
			broke("a route comes for an EVI that zebra did not name");
		evi_sends(w, i, e,
			  WORD(p, asks, (out.answer & EVPN_HO_COUNT_MASK) >> 16,
			       (unsigned int)(out.answer & 0xffff)));
		if (!was_out) {
			begins_anew(w, i, e, OWN);
			evi->pass = 1;
		}
	}
	if (deleted) {
		if (!(evi->out & BYE))
			evi_sends(w, i, e, 0);
		ends(w, i, e);
		if (evi->vlan)
			begins(w, i, e);
	}
	return true;
}

/* ---- the segment ---- */

/* The route of an EVI that is closed belongs to its farewell. */
static bool goes_with_a_word(const struct node *node, unsigned int e)
{
	const struct evi *evi = &node->evi[e];

	return row->farewell &&
	       (evi->out & BYE || (evi->known && evi->where == EVPN_HO_CLOSED && !evi->due));
}

static bool es_pass(struct world *w, unsigned int i)
{
	struct node *node = &w->node[i];
	struct evpn_ho_es es = {
		.out = node->out,
		.single_active = true,
		.down_since = node->down == 1	? NOW
			      : node->down == 2 ? NOW - LONG
						: 0,
	};
	struct evpn_ho_es_facts facts = {
		.now = NOW,
		.port = !node->zebra ? EVPN_HO_PORT_UNKNOWN
			: node->port ? EVPN_HO_PORT_UP
				     : EVPN_HO_PORT_DOWN,
		.disabled = node->disabled,
		.single_active = true,
		.changed = node->es[i] != node->pref + 1,
		.closed = true,
	};
	struct evpn_ho_es_out out;

	if (!node->pass || !node->bgpd)
		return false;
	node->pass = 0;
	if (foreign(i)) {
		if (facts.changed)
			es_sends(w, i, node->pref + 1);
		node->out = 1;
		passes(node);
		node->pass = 0;
		return true;
	}
	for (unsigned int e = 0; e < row->evis; e++) {
		const struct evpn_ho_state state = state_of(w, i, e);
		const int wished = elected(w, i, e, node->pref + 1);

		if (!node->evi[e].known)
			continue;
		facts.closed &= evpn_ho_is_closed(&state);
		facts.held |= evpn_ho_holds(&state, wished,
					    wished >= 0 && member(w, i, wished, e).mark);
	}
	if (form == SETTING_AT_ONCE || (form == SETTING_BY_TIME && node->down == 3))
		facts.held = false;
	if (form == DISABLE_AT_ONCE || (form == DISABLE_BY_TIME && node->down == 3))
		facts.closed = true;
	evpn_ho_es_step(&es, &facts, &out);

	if (out.does == EVPN_HO_ES_WITHDRAWS) {
		for (unsigned int e = 0; e < row->evis; e++)
			if (!goes_with_a_word(node, e))
				evi_sends(w, i, e, 0);
		es_sends(w, i, 0);
	} else if (out.does != EVPN_HO_ES_KEEPS) {
		es_sends(w, i, node->pref + 1);
	}
	for (unsigned int e = 0; e < row->evis; e++) {
		if (out.does == EVPN_HO_ES_ANNOUNCES)
			begins_anew(w, i, e, OWN);
		if (out.does != EVPN_HO_ES_KEEPS || node->may != out.may)
			node->evi[e].pass = 1;
	}
	node->out = es.out;
	node->may = out.may;
	node->waits = out.waits;
	if (node->down != 3 || !out.waits)
		node->down = !es.down_since ? 0 : node->down == 2 ? 2 : 1;
	if (!node->out)
		node->down = 0;
	return true;
}

/* ---- zebra ---- */

static bool zebra_looks(struct world *w, unsigned int i, unsigned int e)
{
	struct node *node = &w->node[i];
	struct evi *evi = &node->evi[e];

	if (!evi->look || !node->zebra || foreign(i))
		return false;
	evi->look = 0;
	evi->open = evi->word == FORWARDS;
	if (!evi->open)
		evi->early = 0;
	if (evi->leaves == LEAVES && node->bgpd) {
		evi->under_way = DELETED;
		evi->leaves = HAS_LEFT;
		return true;
	}
	if (evi->word == NOT && node->bgpd)
		evi->under_way = REPORT;
	if (evi->leaves == LEAVES)
		evi->leaves = 0;
	return true;
}

/* the word is dropped, and the EVI closed with the next look */
static void zebra_drops(struct world *w, unsigned int i, unsigned int e)
{
	struct evi *evi = &w->node[i].evi[e];

	evi->word = NONE;
	evi->look = 1;
	/* it is a new one when bgpd has read that this one ended */
	if (evi->under_way == DELETED || evi->report == DELETED)
		return;
	evi->leaves = evi->left_out = 0;
	evi->under_way = NO_REPORT;
	if (!evi->known)
		return;
	evi->forgot = 1;
	evi->pass = 1;
}

static void zebra_begins(struct world *w, unsigned int i)
{
	struct node *node = &w->node[i];

	node->zebra = 1;
	for (unsigned int e = 0; e < row->evis; e++) {
		struct evi *evi = &node->evi[e];

		evi->look = 1;
		if (!node->bgpd)
			continue;
		if (!evi->known) {
			if (evi->vlan)
				begins(w, i, e);
		} else if (evi->vlan) {
			zebra_drops(w, i, e);
		} else if (form == OMITTED_IS_CLOSED) {
			evi->left_out = 1;
			evi->under_way = DELETED;
			evi->leaves = HAS_LEFT;
		} else {
			evi->left_out = 1;
			evi->leaves = LEAVES;
		}
	}
	passes(node);
}

static void bgpd_begins(struct world *w, unsigned int i)
{
	struct node *node = &w->node[i];

	node->bgpd = 1;
	for (unsigned int e = 0; e < row->evis; e++)
		if (node->zebra && node->evi[e].vlan)
			begins(w, i, e);
	session_begins(w, i);
	passes(node);
}

static void vlan_turns(struct world *w, unsigned int i, unsigned int e)
{
	struct node *node = &w->node[i];
	struct evi *evi = &node->evi[e];

	evi->vlan = !evi->vlan;
	if (!node->zebra)
		return;
	evi->look = 1;
	if (!node->bgpd) {
		evi->word = NONE;
	} else if (!evi->known) {
		if (evi->vlan)
			begins(w, i, e);
	} else if (evi->under_way == DELETED || evi->report == DELETED) {
		evi->word = NONE;
	} else if (evi->vlan) {
		/* back before it was looked at: another number, and nothing else */
		zebra_drops(w, i, e);
	} else {
		evi->word = NONE;
		evi->under_way = NO_REPORT;
		if (form == LEAVES_AT_ONCE)
			evi->under_way = DELETED, evi->leaves = HAS_LEFT;
		else
			evi->leaves = LEAVES;
	}
}

/* ---- what can happen ---- */

/* Of two reflectors one always works: a member that none tells of any more is no question here. */
static bool happens(struct world *w, unsigned int i, enum event event)
{
	struct node *node = &w->node[i];

	if (event == PREFERENCE) {
		node->pref = node->pref == prefs[i][0] ? prefs[i][1] : prefs[i][0];
		node->pass = 1;
		passes(node);
		return true;
	}
	if (event == SESSION && node->bgpd && node->session) {
		session_ends(w, i);
		return true;
	}
	if (event == BGPD && node->bgpd) {
		session_ends(w, i);
		node->bgpd = node->es[i] = node->pass = 0;
		node->out = node->may = node->waits = node->down = 0;
		for (unsigned int e = 0; e < row->evis; e++) {
			ends(w, i, e);
			node->evi[e].word = NONE;
			node->evi[e].newest = 0;
			node->evi[e].out = 0;
			node->evi[e].look = node->zebra;
			node->evi[e].leaves = 0;
		}
		return true;
	}
	if (event == ZEBRA && node->zebra) {
		node->zebra = 0;
		for (unsigned int e = 0; e < row->evis; e++) {
			struct evi *evi = &node->evi[e];

			evi->word = evi->look = evi->under_way = evi->leaves = 0;
		}
		passes(node);
		return true;
	}
	if (event == PORT) {
		node->port = !node->port;
		for (unsigned int e = 0; node->zebra && e < row->evis; e++)
			if (node->evi[e].vlan)
				zebra_drops(w, i, e);
		passes(node);
		return true;
	}
	if (event == DISABLE) {
		node->disabled = !node->disabled;
		passes(node);
		return true;
	}
	if (event == VLAN || event == VLAN_2) {
		if (event - VLAN >= row->evis)
			return false;
		vlan_turns(w, i, event - VLAN);
		return true;
	}
	if (event >= NEXT_HOP && event < NEXT_HOP + NODES) {
		if (event - NEXT_HOP == i || event - NEXT_HOP >= row->nodes)
			return false;
		node->unresolved ^= 1U << (event - NEXT_HOP);
		passes(node);
		return true;
	}
	if (event >= REFLECTOR && event < LOST) {
		if (event - REFLECTOR == i || event - REFLECTOR >= row->nodes ||
		    w->stands[i][event - REFLECTOR] || w->lost[i][event - REFLECTOR])
			return false;
		w->stands[i][event - REFLECTOR] = 1;
		return true;
	}
	if (event >= LOST && event < EVENTS) {
		const unsigned int j = event - LOST;

		if (j == i || j >= row->nodes || w->lost[i][j] || w->stands[i][j])
			return false;
		w->lost[i][j] = 1;
		for (unsigned int e = 0; e < row->evis; e++) {
			w->evi[j][i][0][e] = (struct way){};
			evi_hears(w, i, j, 0, e, 0);
			node->begins &= ~(1U << (3 + j * PATHS * EVIS + e));
		}
		first_routes(w, i);
		return true;
	}
	return false;
}

/* Whether a wait for these members can end. */
static bool ends_now(struct world *w, unsigned int i, unsigned int e, uint8_t members)
{
	struct evi *evi = &w->node[i].evi[e];
	uint8_t late = 0;

	for (unsigned int m = 0; m < row->nodes; m++)
		if (members >> m & 1 && evi->awaits[m] & (row->sharp && foreign(i) ? FROM | TO : 7))
			late |= 1U << m;
	if (!late)
		return true;
	if (!w->slow)
		return false;
	w->slow--;
	evi->late |= late;
	return true;
}

/* False: it was sent to all. */
static bool goodbye_is_joined(struct world *w, unsigned int i, unsigned int e)
{
	bool joined = false;

	for (unsigned int j = 0; j < row->nodes; j++)
		for (unsigned int r = 0; r < row->paths; r++) {
			struct way *way = &w->evi[i][j][r][e];

			if (!way->n || !(way->v[way->n - 1] & BYE))
				continue;
			way->v[--way->n] = 0;
			joined = true;
		}
	return joined;
}

static bool wait_ends(struct world *w, unsigned int i, unsigned int e, unsigned int n)
{
	struct node *node = &w->node[i];
	struct evi *evi = &node->evi[e];
	struct evpn_ho_member members[NODES];
	struct evpn_ho_state state;
	struct evpn_ho_facts facts;
	uint8_t bits = 0;
	int64_t due;

	if (foreign(i)) {
		if (n || evi->where != EVPN_HO_ASKING || evi->pass || node->pass ||
		    !ends_now(w, i, e, 7))
			return false;
		evi->where = EVPN_HO_OPEN;
		evi->open = 1;
		opens(w, i, e, NULL, NULL);
		return true;
	}
	if (n >= NODES + 2) {
		/* its second behind the goodbye, which was sent or is not yet: BGP joins them then */
		if (!(evi->out & BYE) || evi->past & FAREWELL ||
		    (n == NODES + 3 && !goodbye_is_joined(w, i, e)))
			return false;
		evi->past |= FAREWELL;
		evi->pass = 1;
		return true;
	}
	if (!evi->known || !node->bgpd)
		return false;
	state = state_of(w, i, e);
	facts_of(w, i, e, members, &facts);
	another_form(evi, &facts, members);
	if (n < NODES && n != i && n < row->nodes && !members[n].here && evi->left[n]) {
		bits = SINCE(n);
	} else if (n < NODES) {
		if (n == i || n >= row->nodes || state.where != EVPN_HO_ASKING ||
		    evpn_ho_clear(&state, &facts, n, &due) != EVPN_HO_WAITS || !due)
			return false;
		bits = SINCE(n) | (!members[n].here ? 0 : members[n].mark ? ASKED : WON);
	} else if (n == NODES) {
		if (facts.winner == EVPN_HO_SELF && facts.may && state.where != EVPN_HO_OPEN)
			bits = OWN;
	} else if (state.where == EVPN_HO_CLOSING &&
		   ((node->out && !evi->out) ||
		    (facts.winner == EVPN_HO_SELF && facts.may && evi->past & OWN))) {
		bits = SAID;
	}
	if (!(bits & ~evi->past) || (bits != SAID && !ends_now(w, i, e, n < NODES ? 1U << n : 7)))
		return false;
	evi->past |= bits;
	evi->pass = 1;
	return true;
}

/* The steps of one node, the first ones before the waits, which are the last. */
enum { ROUTE_STEPS = NODES * PATHS * EVIS, WAIT_STEPS = EVIS * (NODES + 4) + 1 };
enum {
	STEP_ES = 0,
	STEP_EVI = STEP_ES + NODES,
	STEP_PASS = STEP_EVI + ROUTE_STEPS,
	STEP_LOOK = STEP_PASS + EVIS + 1,
	STEP_REPORT = STEP_LOOK + EVIS,
	STEP_BEGIN = STEP_REPORT + EVIS,
	STEP_HOLD = STEP_BEGIN + 3,
	STEP_WAIT = STEP_HOLD + NODES,
	STEPS = STEP_WAIT + WAIT_STEPS,
};

static bool step(struct world *w, unsigned int i, unsigned int n)
{
	struct node *node = &w->node[i];

	if (n < STEP_EVI) {
		if (!w->es[n][i].n)
			return false;
		node->es[n] = take(&w->es[n][i]);
		node->begins &= ~(1U << n);
		first_routes(w, i);
		passes(node);
		return true;
	}
	if (n < STEP_PASS) {
		const unsigned int at = n - STEP_EVI, e = at % EVIS, r = at / EVIS % PATHS,
				   j = at / EVIS / PATHS;

		if (!w->evi[j][i][r][e].n || (r && w->stands[i][j]))
			return false;
		evi_hears(w, i, j, r, e, take(&w->evi[j][i][r][e]));
		node->begins &= ~(1U << (3 + at));
		first_routes(w, i);
		return true;
	}
	if (n < STEP_PASS + EVIS)
		return evi_pass(w, i, n - STEP_PASS);
	if (n < STEP_LOOK)
		return es_pass(w, i);
	if (n < STEP_REPORT)
		return zebra_looks(w, i, n - STEP_LOOK);
	if (n < STEP_BEGIN) {
		struct evi *evi = &node->evi[n - STEP_REPORT];

		if (!evi->under_way || !node->zebra)
			return false;
		evi->report = evi->known ? evi->under_way : NO_REPORT;
		evi->under_way = NO_REPORT;
		evi->pass = evi->known;
		return true;
	}
	switch (n) {
	case STEP_BEGIN:
		if (node->zebra)
			return false;
		zebra_begins(w, i);
		return true;
	case STEP_BEGIN + 1:
		if (node->bgpd)
			return false;
		bgpd_begins(w, i);
		return true;
	case STEP_BEGIN + 2:
		if (!node->bgpd || node->session)
			return false;
		session_begins(w, i);
		return true;
	default:
		break;
	}
	if (n < STEP_WAIT) {
		const unsigned int j = n - STEP_HOLD;

		/* the rows without a goodbye do not need that */
		if (!row->farewell || w->stands[i][j] != STANDS)
			return false;
		w->stands[i][j] = ENDED;
		for (unsigned int e = 0; e < row->evis; e++) {
			w->evi[j][i][1][e] = (struct way){};
			evi_hears(w, i, j, 1, e, 0);
			node->begins &= ~(1U << (3 + (j * PATHS + 1) * EVIS + e));
		}
		first_routes(w, i);
		return true;
	}
	n -= STEP_WAIT;
	if (n < EVIS * (NODES + 4))
		return wait_ends(w, i, n / (NODES + 4), n % (NODES + 4));
	if (!node->waits || !node->bgpd || !node->zebra || node->pass)
		return false;
	if (node->down == 1)
		node->down = 2;
	else if (!node->down && (form == SETTING_BY_TIME || form == DISABLE_BY_TIME))
		node->down = 3;
	else
		return false;
	node->pass = 1;
	return true;
}

/* ---- a state ---- */

/* The questions of (i, e) are numbered in their order from 1 on. */
static uint8_t numbers_in_use(const struct world *w, unsigned int i, unsigned int e)
{
	const struct node *node = &w->node[i];
	uint8_t used = 1U << node->evi[e].question | 1U << node->evi[e].newest |
		       1U << ASKS(node->evi[e].out);

	for (unsigned int j = 0; j < row->nodes; j++) {
		const struct evi *other = &w->node[j].evi[e];

		if (other->whose == i + 1)
			used |= 1U << other->answer;
		if (other->left[i] & LEFT_BYE)
			used |= 1U << (other->left[i] & 7U);
		used |= 1U << (other->left[i] >> 4 & 7U);
		if (ANSWERS(other->out) == i + 1)
			used |= 1U << ANSWER(other->out);
		for (unsigned int k = 0; k < row->nodes; k++)
			for (unsigned int r = 0; r < row->paths; r++) {
				const struct way *way = &w->evi[j][k][r][e];
				const uint16_t v[] = { w->node[k].path[j][r][e], way->v[0],
						       way->v[1] };

				for (unsigned int n = 0; n < array_size(v); n++) {
					if (j == i)
						used |= 1U << ASKS(v[n]);
					if (ANSWERS(v[n]) == i + 1)
						used |= 1U << ANSWER(v[n]);
				}
			}
	}
	return used | 1;
}

static uint8_t rank(uint8_t used, uint8_t number)
{
	return __builtin_popcount(used & ((1U << number) - 1));
}

static uint16_t ranked(const uint8_t *used, unsigned int owner, uint16_t v)
{
	if (!v)
		return 0;
	if (ASKS(v))
		v = (v & ~(7U << 3)) | rank(used[owner], ASKS(v)) << 3;
	if (ANSWERS(v))
		v = (v & ~(7U << 8)) | rank(used[ANSWERS(v) - 1], ANSWER(v)) << 8;
	return v;
}

static void renumber(struct world *w)
{
	uint8_t used[EVIS][NODES] = {};
	bool in_order = true;

	if (form == SAME_NUMBER)
		return;
	for (unsigned int i = 0; i < row->nodes; i++) {
		for (unsigned int e = 0; e < row->evis; e++)
			used[e][i] = numbers_in_use(w, i, e);
		if (form == ONE_NUMBER_FOR_ALL || form == ANSWERS_ANY_EVI)
			used[0][i] = used[1][i] = used[0][i] | used[1][i];
		for (unsigned int e = 0; e < row->evis; e++)
			in_order &= !(used[e][i] & (used[e][i] + 1));
	}
	if (in_order)
		return;
	for (unsigned int j = 0; j < row->nodes; j++)
		for (unsigned int e = 0; e < row->evis; e++) {
			struct evi *evi = &w->node[j].evi[e];

			if (evi->question)
				evi->question = rank(used[e][j], evi->question);
			if (evi->newest)
				evi->newest = rank(used[e][j], evi->newest);
			if (evi->answer)
				evi->answer = rank(used[e][evi->whose - 1], evi->answer);
			evi->out = ranked(used[e], j, evi->out);
			for (unsigned int k = 0; k < row->nodes; k++) {
				const uint8_t left = evi->left[k];

				evi->left[k] = LEFT(left & LEFT_BYE, rank(used[e][k], left & 7U),
						    left & LEFT_OPEN,
						    rank(used[e][k], left >> 4 & 7U));
			}
			for (unsigned int k = 0; k < row->nodes; k++)
				for (unsigned int r = 0; r < row->paths; r++) {
					uint16_t *path = &w->node[k].path[j][r][e];
					struct way *way = &w->evi[j][k][r][e];

					*path = ranked(used[e], j, *path);
					way->v[0] = ranked(used[e], j, way->v[0]);
					way->v[1] = ranked(used[e], j, way->v[1]);
				}
		}
}

/* Two open, and none of them was early. An early one is over when all of it has arrived. */
static void look(struct world *w)
{
	for (unsigned int e = 0; e < row->evis; e++) {
		unsigned int open = 0;
		uint8_t by = 0;
		bool rest = true;

		for (unsigned int i = 0; i < row->nodes; i++) {
			if (!lets_out(w, i, e))
				continue;
			open++;
			by |= w->node[i].evi[e].early;
		}
		if (open > 1 && !by)
			broke("two are open");
		for (unsigned int b = 0; open > 1 && b < array_size(early); b++)
			early[b] += by >> b & 1;
		for (unsigned int i = 0; by && open < 2 && i < row->nodes; i++)
			for (unsigned int m = 0; m < row->nodes; m++)
				rest &= m == i || !under_way(w, i, m, e);
		for (unsigned int i = 0; by && open < 2 && rest && i < row->nodes; i++)
			w->node[i].evi[e].early = 0;
	}
}

static void look_at_rest(const struct world *w)
{
	bool resolved = true;

	for (unsigned int i = 0; i < row->nodes; i++) {
		const struct node *node = &w->node[i];

		resolved &= !node->unresolved;
		for (unsigned int e = 0; e < row->evis; e++)
			if (node->evi[e].out & BYE ||
			    (!foreign(i) && node->evi[e].out &&
			     (!node->port || node->disabled || !node->evi[e].vlan)))
				broke("at rest, and a route of what was given up is out");
		if (node->es[i] != (node->port && !node->disabled ? node->pref + 1 : 0))
			broke("at rest, and a setting is not announced");
	}
	for (unsigned int e = 0; e < row->evis; e++) {
		unsigned int open = 0, able = 0;

		for (unsigned int i = 0; i < row->nodes; i++) {
			open += lets_out(w, i, e);
			able += w->node[i].port && !w->node[i].disabled && w->node[i].evi[e].vlan;
		}
		if (open > 1)
			broke("two are open at rest");
		if (!open && able && (resolved || row->apart))
			broke("none is open at rest");
	}
}

/* ---- every state ---- */

/* 62 bits of each state that was seen, the lowest two: it was left, it is still under way */
static uint64_t *seen;
static size_t seen_size, seen_count, seen_most;

struct visit {
	struct world world;
	uint64_t mark;
	unsigned int next;
	bool moved;
};

static struct visit *visits;
static size_t visits_size, visits_count;
static bool told;

/* 9 GB. A walk with more states ends there, and says so */
#define STATES_MOST 500000000ULL
static bool cut;

static uint64_t digest(const struct world *w)
{
	uint64_t octets[sizeof(*w) / 8], a = 0x9e3779b97f4a7c15ULL;

	static_assert(sizeof(*w) % 8 == 0, "a state is taken in words of 8 octets");
	memcpy(octets, w, sizeof(*w));
	for (size_t i = 0; i < array_size(octets); i++) {
		a = (a ^ octets[i]) * 0xff51afd7ed558ccdULL;
		a ^= a >> 32;
	}
	a *= 0xc4ceb9fe1a85ec53ULL;
	a ^= a >> 29;
	return (a & ~3ULL) ? a & ~3ULL : 4;
}

static void seen_grows(void)
{
	uint64_t *before = seen;
	const size_t size = seen_size;

	seen_size = size ? 2 * size : 1U << 16;
	seen = calloc(seen_size, sizeof(*seen));
	assert(seen);
	for (size_t i = 0; i < size; i++) {
		size_t at = before[i] >> 8 & (seen_size - 1);

		if (!before[i])
			continue;
		while (seen[at])
			at = (at + 1) & (seen_size - 1);
		seen[at] = before[i];
	}
	free(before);
}

static uint64_t *seen_find(uint64_t key)
{
	size_t at = key >> 8 & (seen_size - 1);

	while (seen[at] && (seen[at] & ~3ULL) != key)
		at = (at + 1) & (seen_size - 1);
	return &seen[at];
}

static void visit(const struct world *w)
{
	const uint64_t key = digest(w);
	uint64_t *mark;

	if (2 * seen_count >= seen_size)
		seen_grows();
	mark = seen_find(key);
	if (*mark) {
		if (*mark & 1)
			broke("it goes round without an event");
		return;
	}
	*mark = key | 1;
	seen_count++;
	if (visits_count == visits_size) {
		visits_size = visits_size ? 2 * visits_size : 1024;
		visits = realloc(visits, visits_size * sizeof(*visits));
		assert(visits);
	}
	memcpy(&visits[visits_count].world, w, sizeof(*w));
	visits[visits_count].mark = key;
	visits[visits_count].moved = false;
	visits[visits_count++].next = 0;
}

static const char *const event_names[] = { "preference", "session", "bgpd", "zebra",
					   "port",	 "disable", "vlan", "vlan 2" };

static void tell_step(const struct world *before, const struct world *after, unsigned int i,
		      unsigned int n)
{
	static const char *const where[] = { "CLOSING", "closed", "asking", "OPEN" };

	if (n >= STEPS)
		printf("  *** node %u: %s\n", i,
		       n - STEPS < NEXT_HOP    ? event_names[n - STEPS]
		       : n - STEPS < REFLECTOR ? "a next hop"
		       : n - STEPS < LOST      ? "a reflector stands"
					       : "a reflector ends its session");
	else
		printf("  node %u step %u%s\n", i, n, n >= STEP_WAIT ? " (time)" : "");
	for (unsigned int k = 0; k < row->nodes; k++)
		for (unsigned int e = 0; e < row->evis; e++) {
			const struct evi *a = &before->node[k].evi[e], *b = &after->node[k].evi[e];

			if (a->where == b->where && a->open == b->open && a->out == b->out)
				continue;
			printf("      node %u evi %u: %s%s, port %s, says P=%d Q=%u A=%u/%u\n", k,
			       e, where[b->where], b->unseen ? " unseen" : "",
			       b->open ? "OPEN" : "closed", !!(b->out & OPENS), ASKS(b->out),
			       ANSWERS(b->out), ANSWER(b->out));
		}
}

/*
 * A pass that is due and changes nothing is as good as done: whatever it looks at marks it
 * again when it changes. So there are fewer states, and none is missed.
 */
static void settles(struct world *w)
{
	for (unsigned int i = 0; i < row->nodes; i++)
		for (unsigned int n = 0; n <= row->evis; n++) {
			uint8_t *due = n ? &w->node[i].evi[n - 1].pass : &w->node[i].pass;
			const char *before = broken;
			struct world after;

			if (!*due)
				continue;
			memcpy(&after, w, sizeof(after));
			if (!step(&after, i, n ? STEP_PASS + n - 1 : STEP_PASS + EVIS))
				continue;
			broken = before;
			*due = 0;
			if (memcmp(&after, w, sizeof(after)))
				*due = 1;
		}
}

/* What comes first in state w as number n. False: that cannot be now, and w is as it was. */
static bool moves(struct world *w, unsigned int n, bool *by_itself)
{
	const unsigned int i = n / (STEPS + EVENTS), what = n % (STEPS + EVENTS);

	*by_itself = what < STEPS;
	if (*by_itself) {
		if (!step(w, i, what))
			return false;
	} else if (w->events && row->events[i] & only_events & ON(what - STEPS)) {
		if (!happens(w, i, what - STEPS))
			return false;
		w->events--;
	} else {
		return false;
	}
	renumber(w);
	settles(w);
	arrives(w);
	look(w);
	return true;
}

/* A shortest way to a fault, but for one that goes round. */
static void tell(const struct world *start)
{
	struct way_to {
		struct world world;
		size_t from;
		unsigned int by;
	} *ways = NULL;
	const unsigned int most = row->nodes * (STEPS + EVENTS);
	size_t count = 0, room = 0, last = 0, *back, steps = 0;

	memset(seen, 0, seen_size * sizeof(*seen));
	seen_count = 0;
	broken = NULL;
	for (size_t at = 0; !broken && (!at || at < count); at++)
		for (unsigned int n = 0, moved = 0; !broken && n <= most; n++) {
			struct world next = at ? ways[at].world : *start;
			bool by_itself;
			uint64_t *mark;

			if (n == most) {
				if (!moved)
					look_at_rest(&next);
				last = at;
				continue;
			}
			if (!moves(&next, n, &by_itself))
				continue;
			moved |= by_itself;
			if (2 * seen_count >= seen_size)
				seen_grows();
			mark = seen_find(digest(&next));
			if (*mark && !broken)
				continue;
			*mark = digest(&next);
			seen_count++;
			if (count + 2 > room) {
				room = room ? 2 * room : 4096;
				ways = realloc(ways, room * sizeof(*ways));
				assert(ways);
			}
			count += !count;
			memcpy(&ways[count].world, &next, sizeof(next));
			ways[count].from = at;
			ways[count++].by = n;
			if (broken)
				last = count - 1;
		}
	if (!broken) {
		printf("%s: no shortest way was found\n", row->name);
		free(ways);
		return;
	}
	back = calloc(count, sizeof(*back));
	assert(back);
	for (size_t at = last; at; at = ways[at].from)
		back[steps++] = at;
	printf("%s: %s, behind %zu steps\n", row->name, broken, steps);
	while (steps--)
		tell_step(ways[back[steps]].from ? &ways[ways[back[steps]].from].world : start,
			  &ways[back[steps]].world, ways[back[steps]].by / (STEPS + EVENTS),
			  ways[back[steps]].by % (STEPS + EVENTS));
	free(back);
	free(ways);
}

/* All that can follow. False: a rule does not hold. */
static bool walk(const struct world *start)
{
	const unsigned int most = row->nodes * (STEPS + EVENTS);
	struct world next;

	if (seen)
		memset(seen, 0, seen_size * sizeof(*seen));
	else
		seen_grows();
	seen_count = visits_count = 0;
	cut = false;
	visit(start);
	while (visits_count && !broken && !cut) {
		struct visit *top = &visits[visits_count - 1];
		bool by_itself = false, moved = false;

		memcpy(&next, &top->world, sizeof(next));
		while (!moved && top->next < most)
			moved = moves(&next, top->next++, &by_itself);
		if (!moved) {
			if (!top->moved)
				look_at_rest(&top->world);
			*seen_find(top->mark) = top->mark | 2;
			visits_count--;
			continue;
		}
		top->moved |= by_itself;
		if (!broken)
			visit(&next);
		cut = seen_count >= STATES_MOST;
	}
	if (broken && told) {
		const char *what = broken;

		tell(start);
		broken = what;
	}
	seen_most = MAX(seen_most, seen_count);
	return !broken;
}

/* Each has come to rest alone. */
static void meet(struct world *w)
{
	for (unsigned int i = 0; i < 2; i++) {
		struct node *node = &w->node[i];

		put(&w->es[i][!i], node->es[i]);
		put(&w->evi[i][!i][0][0], node->evi[0].out);
		node->unresolved = 1U << !i;
		node->evi[0].early = 1U << EVPN_HO_UNHEARD;
	}
}

/* The path with the answer stands. */
static void opened_behind_an_answer(struct world *w)
{
	struct node *opened = &w->node[0], *asks = &w->node[1];
	struct evi *evi = &asks->evi[0];

	opened->evi[0].question = opened->evi[0].newest = 2;
	opened->evi[0].out = WORD(1, 2, 0, 0);
	asks->path[0][0][0] = WORD(1, 2, 0, 0);
	/* the number beside an answer is the last one of the node that gives it */
	asks->path[0][1][0] = WORD(0, 1, 2, 1);
	w->stands[1][0] = 1;

	asks->pref = prefs[1][1];
	es_sends(w, 1, asks->pref + 1);
	evi->where = EVPN_HO_ASKING;
	evi->won = 1;
	evi->question = evi->newest = 1;
	evi->past |= OWN;
	evi_sends(w, 1, 0, WORD(0, 1, 0, 0));
	passes(asks);
}

/* The second node answered, and hears of the goodbye behind that. */
static void started_behind_a_goodbye(struct world *w)
{
	struct node *anew = &w->node[0], *heard = &w->node[1];
	const uint8_t before = row->stale, now = 3 - before;

	anew->evi[0].question = anew->evi[0].newest = now;
	anew->evi[0].out = WORD(1, now, 0, 0);
	heard->evi[0].whose = 1;
	heard->evi[0].answer = now;
	heard->evi[0].out = WORD(0, 0, 1, now);
	anew->path[1][0][0] = anew->path[1][1][0] = heard->evi[0].out;

	heard->path[0][0][0] = WORD(0, now, 0, 0);
	put(&w->evi[0][1][0][0], WORD(1, now, 0, 0));
	heard->path[0][1][0] = WORD(1, before, 0, 0);
	put(&w->evi[0][1][1][0], HERE | MARK | BYE | before << 3);
	put(&w->evi[0][1][1][0], WORD(1, now, 0, 0));
	if (!row->turned)
		return;
	heard->pref = prefs[1][1];
	es_sends(w, 1, heard->pref + 1);
	passes(heard);
}

/* From nothing to rest, each wait ends behind all that is under way. */
static void begin(struct world *w)
{
	bool moved = true;

	memset(w, 0, sizeof(*w));
	for (unsigned int i = 0; i < row->nodes; i++) {
		struct node *node = &w->node[i];

		node->port = 1;
		node->zebra = 1;
		node->pref = prefs[i][0];
		for (unsigned int e = 0; e < row->evis; e++)
			node->evi[e].vlan = !(row->without[i] >> e & 1);
		if (foreign(i))
			node->bgpd = node->session = node->first = node->pass = 1;
	}
	w->slow = 0;
	w->events = events_most ? events_most : row->count;
	if (row->cold) {
		w->slow = row->slow;
		return;
	}
	alone = row->apart;
	while (moved && !broken) {
		moved = false;
		for (unsigned int n = 0; n < STEPS && !moved; n++)
			for (unsigned int i = 0; i < row->nodes && !moved; i++)
				moved = step(w, i, n);
		arrives(w);
		if (!alone)
			look(w);
		renumber(w);
	}
	alone = false;
	if (row->apart)
		meet(w);
	else if (row->stale)
		started_behind_a_goodbye(w);
	else if (row->answered)
		opened_behind_an_answer(w);
	else
		look_at_rest(w);
	w->slow = row->slow;
}

#define EVERY                                                                                     \
	(ON(PREFERENCE) | ON(SESSION) | ON(BGPD) | ON(ZEBRA) | ON(PORT) | ON(DISABLE) | ON(VLAN))
#define BOTH(...) { __VA_ARGS__, __VA_ARGS__ }

static const struct row rows[] = {
	{ .name = "two nodes, one event of any kind",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .events = BOTH(EVERY | NEXT_HOPS),
	  .count = 1,
	  .slow = 1,
	  .fails = { UNRESOLVED_IS_GONE, ASKING_IS_CLEAR, GONE_IS_CLEAR, SAME_NUMBER,
		     ANSWERS_CLOSING, CLOSED_WITH_WORD, FORGOT_STAYS, FIRST_IS_CLOSED,
		     DISABLE_AT_ONCE, DISABLE_BY_TIME } },
	{ .name = "a preference turns and turns back, beside a peer slower than a wait",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .events = BOTH(ON(PREFERENCE)),
	  .count = 2,
	  .slow = 1,
	  .fails = { OPEN_TIMES_OUT } },
	{ .name = "three nodes, a preference turns",
	  .nodes = 3,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .events = { ON(PREFERENCE), ON(PREFERENCE), ON(PREFERENCE) },
	  .count = 1 },
	{ .name = "a VLAN leaves and comes back",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .events = BOTH(ON(VLAN)),
	  .count = 2,
	  .slow = 1,
	  .fails = { NOT_FILLED, LEAVES_AT_ONCE } },
	{ .name = "a preference turns while zebra restarts",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .events = BOTH(ON(PREFERENCE) | ON(ZEBRA)),
	  .count = 2,
	  .slow = 1,
	  .fails = { CLOSED_IS_CLEAR, ANY_REPORT } },
	{ .name = "a VLAN leaves and comes back while zebra restarts",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .events = { ON(VLAN) | ON(ZEBRA) },
	  .count = 3,
	  .fails = { OMITTED_IS_CLOSED } },
	{ .name = "two nodes start", .nodes = 2, .evis = 1, .paths = 1, .foreign = -1, .cold = true },
	{ .name = "two EVIs with the same route targets, their routes one by one",
	  .nodes = 2,
	  .evis = 2,
	  .paths = 1,
	  .foreign = -1,
	  .same_targets = true,
	  .events = BOTH(ON(PREFERENCE)),
	  .count = 1,
	  .fails = { ONE_NUMBER_FOR_ALL } },
	{ .name = "two EVIs with the same route targets, and a VLAN leaves",
	  .nodes = 2,
	  .evis = 2,
	  .paths = 1,
	  .foreign = -1,
	  .same_targets = true,
	  .events = BOTH(ON(VLAN)),
	  .count = 1,
	  .fails = { ANSWERS_ANY_EVI } },
	{ .name = "two reflectors, and one stands",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 2,
	  .foreign = -1,
	  .events = BOTH(ON(PREFERENCE) | REFLECTORS),
	  .count = 2,
	  .fails = { ONE_PATH } },
	{ .name = "an older answer by one path, open by the other",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 2,
	  .foreign = -1,
	  .answered = true },
	{ .name = "two that lost each other meet, and each elects itself",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .apart = true,
	  .fails = { BOTH_GIVE_WAY, NONE_GIVES_WAY } },
	{ .name = "a preference by which an SR OS takes over, and it turns back",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = 1,
	  .sharp = true,
	  .events = { ON(PREFERENCE) },
	  .count = 2,
	  .fails = { SETTING_AT_ONCE, SETTING_BY_TIME } },
	{ .name = "a preference gives one EVI to an SR OS and one to a node of ours",
	  .nodes = 3,
	  .evis = 2,
	  .paths = 1,
	  .foreign = 2,
	  .sharp = true,
	  .without = { 0, 1, 2 },
	  .events = { ON(PREFERENCE) },
	  .count = 1,
	  .fails = { SETTING_AT_ONCE } },
	{ .name = "beside an SR OS, one event of any kind",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = 1,
	  .events = { EVERY, ON(PREFERENCE) },
	  .count = 1,
	  .slow = 1 },
	{ .name = "with a goodbye: two nodes, one event of any kind",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .farewell = true,
	  .events = BOTH(EVERY | NEXT_HOPS),
	  .count = 1,
	  .slow = 1,
	  .spares = true,
	  .fails = { BYE_WITH_WORD } },
	{ .name = "with a goodbye: two EVIs, one is closed before the other",
	  .nodes = 2,
	  .evis = 2,
	  .paths = 1,
	  .foreign = -1,
	  .farewell = true,
	  .events = { ON(DISABLE) },
	  .count = 1,
	  .spares = true,
	  .fails = { BYE_FOR_ALL } },
	/* the ES route stays out for the one that is not closed yet */
	{ .name = "with a goodbye: a node alone with two EVIs, its port and zebra",
	  .nodes = 1,
	  .evis = 2,
	  .paths = 1,
	  .foreign = -1,
	  .farewell = true,
	  .events = { ON(PORT) | ON(ZEBRA) },
	  .count = 3,
	  .fails = { BYE_BY_GUESS } },
	{ .name = "with a goodbye: a segment is disabled and enabled",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .farewell = true,
	  .events = { ON(DISABLE) },
	  .count = 2,
	  .spares = true,
	  .fails = { BYE_STAYS } },
	{ .name = "with a goodbye: a port comes back while the segment is disabled",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .farewell = true,
	  .events = { ON(PORT) | ON(DISABLE) },
	  .count = 3,
	  .spares = true,
	  .wide = true,
	  .fails = { BYE_STAYS } },
	{ .name = "with a goodbye: a VLAN leaves and comes back",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .farewell = true,
	  .events = { ON(VLAN) },
	  .count = 3,
	  .slow = 1,
	  .spares = true,
	  .fails = { LEAVES_AT_ONCE } },
	{ .name = "with a goodbye: a VLAN leaves and comes back while zebra restarts",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .farewell = true,
	  .events = { ON(VLAN) | ON(ZEBRA) },
	  .count = 3,
	  .spares = true,
	  .fails = { OMITTED_IS_CLOSED } },
	/* the ES route is out again before zebra has looked at the port */
	{ .name = "with a goodbye: a node alone, its port, a VLAN and zebra",
	  .nodes = 1,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .farewell = true,
	  .events = { ON(PORT) | ON(VLAN) | ON(ZEBRA) },
	  .count = 4,
	  .fails = { LEFT_OUT_IS_KEPT } },
	{ .name = "with a goodbye: three nodes, a segment is disabled",
	  .nodes = 3,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .farewell = true,
	  .events = { ON(DISABLE) },
	  .count = 1,
	  .spares = true },
	{ .name = "with a goodbye: two reflectors, and one stands",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 2,
	  .foreign = -1,
	  .farewell = true,
	  .events = { ON(DISABLE), REFLECTORS },
	  .count = 2,
	  .spares = true },
	{ .name = "a goodbye with a lower number stands, that node is open again",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 2,
	  .foreign = -1,
	  .farewell = true,
	  .stale = 1,
	  .events = { 0, ON(PREFERENCE) | LOSES },
	  .count = 2,
	  .fails = { BYE_BY_AN_END } },
	{ .name = "a goodbye with a higher number stands, that node is open again",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 2,
	  .foreign = -1,
	  .farewell = true,
	  .stale = 2,
	  .events = { 0, ON(PREFERENCE) | LOSES },
	  .count = 2,
	  .fails = { BYE_BY_ORDER } },
	{ .name = "the same, and the record begins later",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 2,
	  .foreign = -1,
	  .farewell = true,
	  .stale = 2,
	  .turned = true,
	  .events = { 0, ON(VLAN) },
	  .count = 2,
	  .fails = { BYE_BY_ORDER } },
	{ .name = "the same, a preference turns before or behind",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 2,
	  .foreign = -1,
	  .farewell = true,
	  .stale = 2,
	  .events = { 0, ON(PREFERENCE) | ON(VLAN) },
	  .count = 3,
	  .wide = true,
	  .fails = { BYE_BY_ORDER } },
	{ .name = "with a goodbye: beside an SR OS, one event of any kind",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = 1,
	  .farewell = true,
	  .events = { EVERY, ON(PREFERENCE) },
	  .count = 1,
	  .slow = 1 },
	{ .name = "with a goodbye: two nodes, two events of any kind",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .farewell = true,
	  .events = BOTH(EVERY | NEXT_HOPS),
	  .count = 2,
	  .slow = 1,
	  .spares = true,
	  .wide = true },
	{ .name = "with a goodbye: two reflectors, two events of any kind",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 2,
	  .foreign = -1,
	  .farewell = true,
	  .events = BOTH(EVERY | REFLECTORS | LOSES),
	  .count = 2,
	  .spares = true,
	  .wide = true },
	{ .name = "with a goodbye: two EVIs with the same route targets, one event of any kind",
	  .nodes = 2,
	  .evis = 2,
	  .paths = 1,
	  .foreign = -1,
	  .same_targets = true,
	  .farewell = true,
	  .events = BOTH(EVERY),
	  .count = 1,
	  .slow = 1,
	  .spares = true,
	  .wide = true },
	{ .name = "with a goodbye: three nodes, one event of any kind",
	  .nodes = 3,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .farewell = true,
	  .events = { EVERY, EVERY, EVERY },
	  .count = 1,
	  .spares = true,
	  .wide = true },
	{ .name = "two nodes, two events of any kind",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .events = BOTH(EVERY | NEXT_HOPS),
	  .count = 2,
	  .slow = 1,
	  .wide = true },
	{ .name = "two EVIs with the same route targets, one event of any kind",
	  .nodes = 2,
	  .evis = 2,
	  .paths = 1,
	  .foreign = -1,
	  .same_targets = true,
	  .events = BOTH(EVERY),
	  .count = 1,
	  .slow = 1,
	  .wide = true },
	{ .name = "three nodes start",
	  .nodes = 3,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .cold = true,
	  .wide = true },
	{ .name = "three nodes, one event of any kind",
	  .nodes = 3,
	  .evis = 1,
	  .paths = 1,
	  .foreign = -1,
	  .events = { EVERY, EVERY, EVERY },
	  .count = 1,
	  .wide = true },
	{ .name = "three nodes, two EVIs, one event of any kind",
	  .nodes = 3,
	  .evis = 2,
	  .paths = 1,
	  .foreign = -1,
	  .same_targets = true,
	  .events = { EVERY, EVERY, EVERY },
	  .count = 1,
	  .wide = true },
	{ .name = "beside an SR OS, two events",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 1,
	  .foreign = 1,
	  .events = { EVERY & ~(ON(SESSION) | ON(BGPD)), ON(PREFERENCE) },
	  .count = 2,
	  .slow = 1,
	  .wide = true },
	{ .name = "an older question comes last, and its reflector stands",
	  .nodes = 2,
	  .evis = 1,
	  .paths = 2,
	  .foreign = -1,
	  .events = { ON(REFLECTOR + 1), ON(PREFERENCE) },
	  .count = 4,
	  .wide = true,
	  .fails = { WRITTEN_LAST } },
};

static const char *const form_names[FORMS] = {
	[ONE_NUMBER_FOR_ALL] = "all EVIs of a pass ask with one number",
	[ANSWERS_ANY_EVI] = "a question does not name its EVI",
	[WRITTEN_LAST] = "the question that was written last is answered",
	[ONE_PATH] = "one path of a member counts",
	[UNRESOLVED_IS_GONE] = "a member whose next hop does not resolve is gone",
	[NOT_FILLED] = "a new EVI does not look for the routes that are there",
	[OPEN_TIMES_OUT] = "3 s are enough for a peer that is open",
	[ASKING_IS_CLEAR] = "one that asks is not waited for",
	[CLOSED_IS_CLEAR] = "one that says closed is not asked",
	[GONE_IS_CLEAR] = "one that went is not waited for",
	[SAME_NUMBER] = "each question has the same number",
	[ANSWERS_CLOSING] = "it answers before it is seen closed",
	[CLOSED_WITH_WORD] = "it says closed with the word to zebra",
	[ANY_REPORT] = "a report for an older word counts",
	[FORGOT_STAYS] = "it stays open when zebra dropped the word",
	[BOTH_GIVE_WAY] = "of two that are open both give way",
	[NONE_GIVES_WAY] = "of two that are open none gives way",
	[FIRST_IS_CLOSED] = "the first route says closed before a report",
	[SETTING_AT_ONCE] = "another preference is announced at once",
	[SETTING_BY_TIME] = "another preference is announced after 3 s",
	[DISABLE_AT_ONCE] = "a disabled segment is withdrawn at once",
	[DISABLE_BY_TIME] = "a disabled segment is withdrawn after 3 s",
	[LEAVES_AT_ONCE] = "a VLAN that leaves is told before it is seen closed",
	[BYE_BY_AN_END] = "a path that ended counts for nothing",
	[BYE_BY_ORDER] = "a goodbye ends each question with a lower number",
	[BYE_FOR_ALL] = "a goodbye counts for all EVIs of the segment",
	[BYE_WITH_WORD] = "the goodbye goes with the word to zebra",
	[BYE_STAYS] = "a port that is back takes the goodbye of a disabled segment back",
	[BYE_BY_GUESS] = "a port that nobody knows takes a goodbye back",
	[OMITTED_IS_CLOSED] = "an EVI that a new zebra does not tell of is closed",
	[LEFT_OUT_IS_KEPT] = "an EVI that a new zebra does not tell of is at the port",
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	fflush(stdout);
	if (!ok)
		failed = 1;
}

static bool row_holds(enum form with)
{
	struct world start;

	/* what one number for all does to a node that starts is not the question */
	form = with == ONE_NUMBER_FOR_ALL ? AS_IT_IS : with;
	broken = NULL;
	seen_most = 0;
	begin(&start);
	form = with;
	return !broken && walk(&start);
}

/* ---- the numbers, and what the paths of a member say together ---- */

static bool numbers_right(void)
{
	static const uint32_t evis[] = { 0, 1, 4094, 16777215 };

	for (unsigned int n = 0; n < array_size(evis); n++)
		for (uint32_t from = 0; from <= EVPN_HO_COUNT_MASK; from += 4095) {
			const uint64_t first = evpn_ho_number(evis[n], from);
			uint64_t last = first;

			for (unsigned int asks = 0; asks < 16; asks++) {
				const uint64_t next = evpn_ho_next(last, asks & 1 ? 0 : UINT32_MAX);

				if (evpn_ho_names(next) != evis[n] || !evpn_ho_asks(next) ||
				    next == last || !evpn_ho_later(next, last) ||
				    evpn_ho_later(last, next) || !evpn_ho_later(next, first))
					return false;
				last = next;
			}
		}
	return !evpn_ho_asks(evpn_ho_number(16777215, 0)) &&
	       !evpn_ho_later(evpn_ho_number(1, 5), evpn_ho_number(1, 5));
}

/* An answer hides what path says, if that was over when it was given. */
static bool hidden(const struct evpn_ho_path *path, const struct evpn_ho_path *paths,
		   unsigned int count, uint64_t ours)
{
	for (unsigned int i = 0; i < count; i++) {
		if (evpn_ho_names(paths[i].question) != 7 || paths[i].answer != ours)
			continue;
		if (path->mark &&
		    (evpn_ho_names(path->question) != 7 ||
		     (evpn_ho_asks(path->question) && path->question == paths[i].question)))
			return true;
	}
	return false;
}

/* Every two and three paths out of the words a member can say, for the EVI 7. */
static bool paths_right(void)
{
	const struct evpn_ho_left nothing = {};
	const uint64_t none = evpn_ho_number(7, 0), old = evpn_ho_number(7, 100),
		       new = evpn_ho_next(old, 0), ours = evpn_ho_number(7, 500);
	const struct evpn_ho_path says[] = {
		{},
		{ .p = true },
		{ .mark = true, .question = none },
		/* with an answer: the last number of the one that gives it, and no question */
		{ .mark = true, .question = none, .answer = ours },
		{ .mark = true, .question = old, .answer = ours },
		{ .mark = true, .question = new, .answer = ours },
		{ .mark = true, .question = new, .answer = evpn_ho_number(7, 499) },
		{ .mark = true, .question = old },
		{ .mark = true, .question = new },
		{ .mark = true, .p = true, .question = none },
		{ .mark = true, .p = true, .question = old },
		{ .mark = true, .p = true, .question = new },
		/* of another EVI, with the count that this one asks with */
		{ .mark = true, .p = true, .question = evpn_ho_number(8, 200) },
		{ .mark = true, .question = evpn_ho_number(8, 0), .answer = ours },
	};
	const unsigned int count = array_size(says);

	for (unsigned int n = 0; n < count * count * count * 2; n++) {
		const unsigned int at[] = { n % count, n / count % count,
					    n / count / count % count };
		const unsigned int paths = 2 + n / count / count / count;
		struct evpn_ho_path path[3];
		struct evpn_ho_member member = {};
		bool open = false, any_open = false, answered = false, mark = false;
		bool another = false;
		uint64_t asks = 0;

		for (unsigned int i = 0; i < paths; i++)
			path[i] = says[at[i]];
		for (unsigned int i = 0; i < paths; i++) {
			const bool counts = !hidden(&path[i], path, paths, ours);

			any_open |= path[i].p;
			open |= path[i].p && counts;
			mark |= path[i].mark && evpn_ho_names(path[i].question) == 7;
			another |= path[i].mark && evpn_ho_names(path[i].question) == 8;
			answered |= at[i] >= 3 && at[i] <= 5;
			if (evpn_ho_names(path[i].question) != 7 || path[i].answer || !counts ||
			    !evpn_ho_asks(path[i].question))
				continue;
			if (path[i].question == new || !asks)
				asks = path[i].question;
		}
		evpn_ho_hear(&member, path, paths, &nothing, 7, ours);
		/* by one path it has this node's number: the other one is of another EVI, or late */
		if (member.differs != (another && !mark) || (member.differs && member.other != 8))
			return false;
		if (!member.here || !member.heard || member.mark != mark || member.p != open ||
		    member.question != asks ||
		    member.answer != (answered && !open && !asks ? ours : 0))
			return false;
		/* a node that asks nothing has no answer */
		evpn_ho_hear(&member, path, paths, &nothing, 7, 0);
		if (member.answer || member.p != any_open)
			return false;
	}
	return true;
}

/*
 * What a node says one behind the other. Each path shows it at its own pace, leaves words out,
 * ends, and begins again no older than it was. A record can begin at any moment of that.
 */
struct tale {
	const struct evpn_ho_path *says;
	unsigned int words;
	unsigned int paths;
	/* where each path is, one more than the word, 0: it is not here */
	unsigned int at[3];
	unsigned int was[3];
	unsigned int ends;
	struct evpn_ho_left left;
	/* the youngest that was heard: of being open or asking, and the goodbye. One more */
	unsigned int holds;
	unsigned int bye;
};

static unsigned long long tales, byes;

static bool tale_right(const struct tale *tale)
{
	struct evpn_ho_member member = {};
	struct evpn_ho_path paths[3];
	unsigned int count = 0;
	bool all = !tale->ends;
	struct evpn_ho_left left = tale->left;

	for (unsigned int i = 0; i < tale->paths; i++) {
		if (tale->at[i])
			paths[count++] = tale->says[tale->at[i] - 1];
		all &= tale->at[i] && tale->says[tale->at[i] - 1].bye && tale->at[i] == tale->at[0];
	}
	left.open &= form != BYE_BY_AN_END;
	if (form == BYE_BY_ORDER)
		by_order(paths, count, &left);
	evpn_ho_hear(&member, paths, count, &left, 7, 0);
	tales++;
	byes += member.bye;
	/* never behind a younger word, and always when each path has come to it */
	return member.bye ? tale->bye > tale->holds : !all;
}

/* It was here before, in the same place with the same record. */
static bool tale_seen(const struct tale *tale)
{
	const uint64_t second = tale->says[3].question;
	uint64_t key = tale->ends;
	uint64_t *mark;

	for (unsigned int i = 0; i < 3; i++)
		key = key << 6 | tale->at[i] << 3 | tale->was[i];
	key = key << 6 | tale->holds << 3 | tale->bye;
	key = key << 3 | tale->left.bye << 2 | (tale->left.last == second) << 1 |
	      evpn_ho_asks(tale->left.last);
	key = key << 3 | tale->left.open << 2 | (tale->left.question == second) << 1 |
	      evpn_ho_asks(tale->left.question);
	key = ((key << 1 | 1) * 0x9e3779b97f4a7c15ULL & ~3ULL) | 4;
	if (2 * seen_count >= seen_size)
		seen_grows();
	mark = seen_find(key);
	if (*mark)
		return true;
	*mark = key;
	seen_count++;
	return false;
}

static bool tale_goes_on(const struct tale *tale)
{
	if (tale_seen(tale))
		return true;
	if (!tale_right(tale))
		return false;
	for (unsigned int i = 0; i < tale->paths; i++)
		for (unsigned int to = tale->was[i]; to <= tale->words; to++) {
			/* to where it is: it ends. From nowhere it begins, there too */
			const bool ends = tale->at[i] && to == tale->at[i];
			struct evpn_ho_path paths[3] = {};
			struct tale next = *tale;
			const struct evpn_ho_path *now = to ? &tale->says[to - 1] : NULL;
			unsigned int count = 0, at = 3;

			if (!to || (ends && tale->ends == 2))
				continue;
			for (unsigned int j = 0; j < tale->paths; j++) {
				if (j == i)
					at = tale->at[j] ? count : 3;
				if (tale->at[j])
					paths[count++] = tale->says[tale->at[j] - 1];
			}
			if (at == 3)
				at = count;
			evpn_ho_leaves_behind(&next.left, paths, count, at, ends ? NULL : now, 7);
			next.at[i] = ends ? 0 : to;
			next.was[i] = to;
			next.ends += ends;
			if (!ends && now->bye)
				next.bye = MAX(next.bye, to);
			else if (!ends && (now->p || evpn_ho_asks(now->question)))
				next.holds = MAX(next.holds, to);
			if (!tale_goes_on(&next))
				return false;
		}
	return true;
}

/* The second life of the node has numbers below and above those of the first one. */
static bool tales_right(enum form with)
{
	form = with;
	for (unsigned int n = 0; n < 4; n++) {
		const uint64_t first = evpn_ho_number(7, 500),
			       second = evpn_ho_number(7, n & 1 ? 100 : 900);
		const struct evpn_ho_path says[] = {
			{ .mark = true, .p = true, .question = first },
			{ .mark = true, .question = first, .bye = true },
			/* it started anew, and nothing showed its port closed */
			{ .mark = true, .p = n & 2, .question = evpn_ho_number(7, 0) },
			{ .mark = true, .question = second },
			{ .mark = true, .p = true, .question = second },
			{ .mark = true, .question = second, .bye = true },
		};
		struct tale two = { .says = says, .words = 6, .paths = 2 };
		struct tale three = { .says = says, .words = 4, .paths = 3 };

		if (seen)
			memset(seen, 0, seen_size * sizeof(*seen));
		seen_count = 0;
		/* a record that begins with what is there */
		for (unsigned int at = 0; at < 7 * 7; at++) {
			two.at[0] = two.was[0] = at % 7;
			two.at[1] = two.was[1] = at / 7;
			two.holds = two.bye = 0;
			for (unsigned int i = 0; i < 2; i++) {
				if (!two.at[i])
					continue;
				if (says[two.at[i] - 1].bye)
					two.bye = MAX(two.bye, two.at[i]);
				else if (two.at[i] != 3 || n & 2)
					two.holds = MAX(two.holds, two.at[i]);
			}
			if (!tale_goes_on(&two))
				return false;
		}
		memset(seen, 0, seen_size * sizeof(*seen));
		seen_count = 0;
		if (!tale_goes_on(&three))
			return false;
	}
	return byes;
}

/*
 * A node that has the EVI with another number says goodbye with that one. It can be meant for
 * another EVI, so it spares nothing: that node is one without the mark, or one that went.
 */
static bool other_number_right(void)
{
	const uint64_t there = evpn_ho_number(8, 500), here = evpn_ho_number(7, 500);
	const struct evpn_ho_path says[] = {
		{ .mark = true, .question = there, .bye = true },
		{ .mark = true, .question = there },
		{ .mark = true, .p = true, .question = there },
		{ .mark = true, .question = here, .bye = true },
		{ .mark = true, .p = true, .question = here },
	};
	const unsigned int count = array_size(says);
	struct evpn_ho_member member;
	const struct evpn_ho_facts facts = {
		.now = EVPN_HO_WAIT_MS,
		.may = true,
		.winner = EVPN_HO_SELF,
		.members = &member,
		.count = 1,
	};
	const struct evpn_ho_state state = { .where = EVPN_HO_ASKING, .question = here };
	struct evpn_ho_left left = {};
	int64_t due;

	for (unsigned int n = 0; n < count * count * count; n++) {
		const unsigned int at[] = { n % count, n / count % count, n / count / count };
		struct evpn_ho_path paths[array_size(at)];
		bool ours = false, holds = false;

		for (unsigned int i = 0; i < array_size(at); i++) {
			paths[i] = says[at[i]];
			ours |= at[i] == 3;
			holds |= at[i] == 1 || at[i] == 2;
		}
		member = (struct evpn_ho_member){};
		evpn_ho_hear(&member, paths, array_size(at), &left, 7, 0);
		if (member.bye != (ours && !holds))
			return false;
	}

	/* each path says it, and then none is left */
	member = (struct evpn_ho_member){ .changed_at = 1 };
	evpn_ho_hear(&member, says, 1, &left, 7, 0);
	if (member.differs || evpn_ho_clear(&state, &facts, 0, &due) != EVPN_HO_WAITS ||
	    due != 1 + EVPN_HO_WAIT_MS)
		return false;
	member.changed_at = 0;
	if (evpn_ho_clear(&state, &facts, 0, &due) != EVPN_HO_NO_MARK)
		return false;
	evpn_ho_leaves_behind(&left, says, 1, 0, NULL, 7);
	evpn_ho_hear(&member, says, 0, &left, 7, 0);
	return evpn_ho_clear(&state, &facts, 0, &due) == EVPN_HO_GONE;
}

/* The farewell of an EVI, every state with all facts. */
static bool farewell_right(void)
{
	static const int64_t since[] = { 0, NOW, NOW - EVPN_HO_FAREWELL_MS };
	static const enum evpn_ho_use uses[] = { EVPN_HO_USE_UNKNOWN, EVPN_HO_USE_GIVEN_UP,
						 EVPN_HO_USE_KEPT };

	for (unsigned int n = 0; n < 3 * 3 * 8; n++) {
		const struct evpn_ho_farewell_facts facts = {
			.now = NOW,
			.use = uses[n / 3 % 3],
			.closed = n / 9 & 1,
			.out = n / 9 & 2,
			.ready = n / 9 & 4,
		};
		const bool kept = facts.use == EVPN_HO_USE_KEPT;
		struct evpn_ho_farewell farewell = { .since = since[n % 3] };
		const bool stood = farewell.since, late = n % 3 == 2;
		enum evpn_ho_farewell_does due = EVPN_HO_FAREWELL_KEEPS, does;
		int64_t wake;

		if (!stood && facts.use == EVPN_HO_USE_GIVEN_UP && facts.closed && facts.out)
			due = EVPN_HO_FAREWELL_SAYS;
		else if (stood && kept && facts.ready)
			due = EVPN_HO_FAREWELL_ENDS;
		else if (stood && !kept && late)
			due = EVPN_HO_FAREWELL_WITHDRAWS;
		does = evpn_ho_farewell_step(&farewell, &facts, &wake);
		if (does != due ||
		    !!farewell.since != (does == EVPN_HO_FAREWELL_SAYS ||
					 (does == EVPN_HO_FAREWELL_KEEPS && stood)) ||
		    wake != (farewell.since && !kept ? farewell.since + EVPN_HO_FAREWELL_MS : 0))
			return false;
	}
	return true;
}

/* What this node has with an EVI, by every port, setting and place. */
static bool use_right(void)
{
	for (unsigned int n = 0; n < 3 * 3 * 2; n++) {
		const struct evpn_ho_es_facts facts = { .port = n % 3, .disabled = n / 9 };
		const enum evpn_ho_evi evi = n / 3 % 3;
		const enum evpn_ho_use use = evpn_ho_use(evi, &facts);

		if ((use == EVPN_HO_USE_KEPT) !=
			    (evi == EVPN_HO_EVI_AT_PORT && facts.port == EVPN_HO_PORT_UP &&
			     !facts.disabled) ||
		    (use == EVPN_HO_USE_UNKNOWN) !=
			    (evi == EVPN_HO_EVI_UNKNOWN || facts.port == EVPN_HO_PORT_UNKNOWN))
			return false;
	}
	return true;
}

/* A path that names an EVI of the segment here is a word about that one alone. */
static bool named_right(void)
{
	const struct evpn_ho_path mine = { .mark = true, .question = evpn_ho_number(7, 0) },
				  other = { .mark = true, .question = evpn_ho_number(8, 3) },
				  without = { .p = true };

	return evpn_ho_wanted(&mine, 7, true) && evpn_ho_wanted(&mine, 7, false) &&
	       !evpn_ho_wanted(&other, 7, true) && evpn_ho_wanted(&other, 7, false) &&
	       evpn_ho_wanted(&without, 7, true);
}

/* ---- what a segment gives up ---- */

/* Every state of a segment with every set of facts, each step by the conditions alone. */
static bool segment_right(void)
{
	static const int64_t since[] = { 0, NOW, NOW - LONG };

	for (unsigned int n = 0; n < 2 * 2 * 3 * 3 * 32; n++) {
		const struct evpn_ho_es before = {
			.out = n & 1,
			.single_active = n & 2,
			.down_since = since[n / 4 % 3],
		};
		struct evpn_ho_es_facts facts = {
			.now = NOW,
			.port = n / 12 % 3,
			.disabled = n / 36 & 1,
			.single_active = n / 36 & 2,
			.changed = n / 36 & 4,
			.held = n / 36 & 8,
			.closed = n / 36 & 16,
		};
		const bool up = facts.port == EVPN_HO_PORT_UP,
			   down = facts.port == EVPN_HO_PORT_DOWN;
		const bool wanted = up && !facts.disabled;
		const bool long_down = down && before.down_since == NOW - LONG;
		struct evpn_ho_es es = before;
		struct evpn_ho_es_out out, again;

		evpn_ho_es_step(&es, &facts, &out);
		/* a route that is out goes, or says something else, behind a closed port alone */
		if (before.out && !facts.closed && !long_down &&
		    (out.does == EVPN_HO_ES_WITHDRAWS || out.does == EVPN_HO_ES_ANNOUNCES))
			return false;
		if (out.does == EVPN_HO_ES_CHANGES && (facts.held || !facts.changed || !wanted))
			return false;
		if (facts.port == EVPN_HO_PORT_UNKNOWN &&
		    (out.does != EVPN_HO_ES_KEEPS || es.down_since || es.out != before.out))
			return false;
		if (out.may != (wanted && es.out && es.single_active == facts.single_active))
			return false;
		/* the settings are waited for, and time ends the wait of a port that is down alone */
		if (out.waits && !down && out.wake)
			return false;
		if (out.waits && down && out.wake != es.down_since + EVPN_HO_WAIT_MS)
			return false;
		if (!!es.down_since != down ||
		    (down && before.down_since && es.down_since != before.down_since))
			return false;
		/* with all closed and nothing held it comes to what is wanted, and stays there */
		facts.closed = true;
		facts.held = false;
		if (facts.port != EVPN_HO_PORT_UNKNOWN) {
			evpn_ho_es_step(&es, &facts, &again);
			facts.changed = false;
			evpn_ho_es_step(&es, &facts, &again);
			if (again.does != EVPN_HO_ES_KEEPS || again.waits || es.out != wanted ||
			    (wanted && es.single_active != facts.single_active))
				return false;
		}
	}
	return true;
}

enum es_form {
	ES_AS_IT_IS,
	PORT_ENDS_DISABLE,
	TIME_WITHOUT_ZEBRA,
	ONE_TIME_FOR_ALL,
	WAITS_FOR_CLOSED_ROUTES,
	WAIT_HAS_AN_END,
};

struct es_moment {
	/* ms since the one before */
	unsigned int later;
	enum evpn_ho_port port;
	bool disabled;
	bool all_active;
	bool closed;
	/* what comes of it */
	enum evpn_ho_es_does does;
	bool may;
};

struct es_row {
	const char *name;
	bool all_active;
	enum es_form fails;
	const char *form;
	struct es_moment moments[8];
	unsigned int count;
};

#define UP   EVPN_HO_PORT_UP
#define DOWN EVPN_HO_PORT_DOWN
#define AWAY EVPN_HO_PORT_UNKNOWN

static const struct es_row es_rows[] = {
	{ "a port that comes back leaves the segment disabled",
	  false,
	  PORT_ENDS_DISABLE,
	  "a port that comes back ends every reason",
	  { { 10, UP, true, false, false, EVPN_HO_ES_KEEPS, false },
	    { 10, DOWN, true, false, false, EVPN_HO_ES_KEEPS, false },
	    { 10, UP, true, false, false, EVPN_HO_ES_KEEPS, false },
	    { 60000, UP, true, false, false, EVPN_HO_ES_KEEPS, false },
	    { 10, UP, true, false, true, EVPN_HO_ES_WITHDRAWS, false },
	    { 10, UP, false, false, true, EVPN_HO_ES_ANNOUNCES, true } },
	  6 },
	{ "a port has its own 3 s",
	  false,
	  ONE_TIME_FOR_ALL,
	  "one time for all reasons",
	  { { 10, UP, true, false, false, EVPN_HO_ES_KEEPS, false },
	    { 10000, DOWN, true, false, false, EVPN_HO_ES_KEEPS, false },
	    { 2900, DOWN, true, false, false, EVPN_HO_ES_KEEPS, false },
	    { 100, DOWN, true, false, false, EVPN_HO_ES_WITHDRAWS, false } },
	  4 },
	{ "a disabled segment waits for a zebra however late",
	  false,
	  WAIT_HAS_AN_END,
	  "the wait for a closed port ends after 3 s",
	  { { 10, UP, true, false, false, EVPN_HO_ES_KEEPS, false },
	    { 8000, UP, true, false, false, EVPN_HO_ES_KEEPS, false },
	    { 3600000, UP, true, false, false, EVPN_HO_ES_KEEPS, false },
	    { 10, UP, true, false, true, EVPN_HO_ES_WITHDRAWS, false } },
	  4 },
	{ "from all-active to single-active",
	  true,
	  WAITS_FOR_CLOSED_ROUTES,
	  "a route has to say closed that has no room for it",
	  { { 10, UP, false, false, false, EVPN_HO_ES_KEEPS, false },
	    { 8000, UP, false, false, false, EVPN_HO_ES_KEEPS, false },
	    { 10, UP, false, false, true, EVPN_HO_ES_ANNOUNCES, true },
	    { 10, UP, false, false, true, EVPN_HO_ES_KEEPS, true } },
	  4 },
	{ "from single-active to all-active",
	  false,
	  WAIT_HAS_AN_END,
	  "the wait for a closed port ends after 3 s",
	  { { 10, UP, false, true, false, EVPN_HO_ES_KEEPS, false },
	    { 8000, UP, false, true, false, EVPN_HO_ES_KEEPS, false },
	    { 10, UP, false, true, true, EVPN_HO_ES_ANNOUNCES, true } },
	  3 },
	{ "another mode and disabled at once",
	  false,
	  WAIT_HAS_AN_END,
	  "the wait for a closed port ends after 3 s",
	  { { 10, UP, true, true, false, EVPN_HO_ES_KEEPS, false },
	    { 8000, UP, true, true, false, EVPN_HO_ES_KEEPS, false },
	    { 10, UP, true, true, true, EVPN_HO_ES_WITHDRAWS, false },
	    { 10, UP, false, true, true, EVPN_HO_ES_ANNOUNCES, true } },
	  4 },
	{ "a setting is taken back before anything was announced",
	  false,
	  PORT_ENDS_DISABLE,
	  NULL,
	  { { 10, UP, false, true, false, EVPN_HO_ES_KEEPS, false },
	    { 10, UP, false, false, false, EVPN_HO_ES_KEEPS, true },
	    { 10, UP, true, false, false, EVPN_HO_ES_KEEPS, false },
	    { 10, UP, false, false, true, EVPN_HO_ES_KEEPS, true } },
	  4 },
	{ "a port that is down when zebra ends",
	  false,
	  TIME_WITHOUT_ZEBRA,
	  "the 3 s go on without a zebra",
	  { { 10, DOWN, false, false, false, EVPN_HO_ES_KEEPS, false },
	    { 100, AWAY, false, false, false, EVPN_HO_ES_KEEPS, false },
	    { 4000, AWAY, false, false, false, EVPN_HO_ES_KEEPS, false },
	    { 10, UP, false, false, false, EVPN_HO_ES_KEEPS, true },
	    { 10, DOWN, false, false, false, EVPN_HO_ES_KEEPS, false },
	    { 2900, DOWN, false, false, false, EVPN_HO_ES_KEEPS, false },
	    { 100, DOWN, false, false, false, EVPN_HO_ES_WITHDRAWS, false } },
	  7 },
};

static bool es_row_holds(const struct es_row *es_row, enum es_form with)
{
	struct evpn_ho_es es = { .out = true, .single_active = !es_row->all_active };
	int64_t now = NOW, reason_since = 0;
	bool was_down = false, forgiven = false;

	for (unsigned int n = 0; n < es_row->count; n++) {
		const struct es_moment *moment = &es_row->moments[n];
		struct evpn_ho_es_facts facts = {
			.now = now += moment->later,
			.port = moment->port,
			.disabled = moment->disabled,
			.single_active = !moment->all_active,
			.closed = moment->closed,
		};
		struct evpn_ho_es_out out;

		if (!reason_since && (moment->disabled || moment->port == DOWN ||
				      moment->all_active == es.single_active))
			reason_since = now;
		if (with == PORT_ENDS_DISABLE) {
			forgiven |= was_down && moment->port == UP;
			facts.disabled &= !forgiven;
		}
		if (with == TIME_WITHOUT_ZEBRA && moment->port == AWAY)
			facts.port = DOWN;
		if (with == ONE_TIME_FOR_ALL && moment->port == DOWN)
			es.down_since = reason_since;
		if (with == WAITS_FOR_CLOSED_ROUTES)
			facts.closed &= es.single_active;
		if (with == WAIT_HAS_AN_END && reason_since)
			facts.closed |= now >= reason_since + EVPN_HO_WAIT_MS;
		was_down = moment->port == DOWN;
		evpn_ho_es_step(&es, &facts, &out);
		if (out.does != moment->does || out.may != moment->may)
			return false;
	}
	return true;
}

int main(int argc, char **argv)
{
	/*
	 * "all": the wide rows too. Else the name of a row, a form or 0, a count of events and
	 * which: that alone, with a shortest way to the fault
	 */
	const bool all = argc > 1 && !strcmp(argv[1], "all");
	const char *only = argc > 1 && !all ? argv[1] : NULL;
	const int with = argc > 2 ? atoi(argv[2]) : -1;

	events_most = argc > 3 ? atoi(argv[3]) : 0;
	if (argc > 4)
		only_events = strtoul(argv[4], NULL, 0);
	told = only;
	if (!only) {
		check("the numbers of questions", numbers_right());
		check("every two and three paths of a member", paths_right());
		check("a path that names another EVI", named_right());
		check("a goodbye never counts behind a younger word", tales_right(AS_IT_IS));
		printf("(%llu words of a member out of its paths, %llu goodbyes that count)\n",
		       tales, byes);
		printf("planted: ");
		check(form_names[BYE_BY_AN_END], !tales_right(BYE_BY_AN_END));
		printf("planted: ");
		check(form_names[BYE_BY_ORDER], !tales_right(BYE_BY_ORDER));
		check("a goodbye with another number for the EVI spares nothing",
		      other_number_right());
		check("what a node has with an EVI", use_right());
		check("the farewell of an EVI, every state and all facts", farewell_right());
		check("a segment, every state and all facts", segment_right());
		for (const struct es_row *es = es_rows; es < es_rows + array_size(es_rows); es++) {
			check(es->name, es_row_holds(es, ES_AS_IT_IS));
			if (!es->form)
				continue;
			printf("planted: ");
			check(es->form, !es_row_holds(es, es->fails));
		}
	}
	for (row = rows; row < rows + array_size(rows); row++) {
		if (only ? strncmp(only, row->name, strlen(only)) != 0 : row->wide && !all)
			continue;
		if (with > 0 && with < FORMS) {
			check(form_names[with], !row_holds(with));
			continue;
		}
		memset(early, 0, sizeof(early));
		spared = 0;
		check(row->name, row_holds(AS_IT_IS) && (!row->spares || spared || only));
		if (row->farewell)
			printf("(%llu times a goodbye let a port open)\n", spared);
		printf("(%zu states%s. Two open beside a peer slower than a wait: %llu unheard, %llu gone, %llu without the mark, %llu silent)\n",
		       seen_most, cut ? ", ended there" : "", early[EVPN_HO_UNHEARD],
		       early[EVPN_HO_GONE], early[EVPN_HO_NO_MARK], early[EVPN_HO_SILENT]);
		for (unsigned int n = 0; with && n < array_size(row->fails) && row->fails[n]; n++) {
			bool holds = row_holds(row->fails[n]);

			printf("(%s, %zu states) planted: ", broken ? broken : "nothing broke",
			       seen_most);
			check(form_names[row->fails[n]], !holds);
		}
	}
	free(seen);
	free(visits);
	return failed;
}
