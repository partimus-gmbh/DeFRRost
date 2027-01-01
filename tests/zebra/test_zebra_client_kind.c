// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra keeps of a daemon's words over every order of its connections, for
 * each kind of state there is. No I/O: the program walks every state that is
 * reachable and does each event in it.
 *
 * A daemon has an ordinary connection and one for the label manager, and up to two
 * lives of it are there at a time. Another daemon is there with them. What is asked:
 * what a connection said that is there and heard stands, and what an ended one said
 * is gone, or a record of a graceful restart keeps it until the restart ends.
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/jhash.h"
#include "lib/printfrr.h"

#include "zebra/zebra_client_kind.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* the daemon */
#define PROTO	 9
#define INSTANCE 1

#define NCONNS 4
#define NWORDS 2
/* as many pieces as there can be, and as many as another one is added to */
#define NKEPT	2
#define NPIECES (NKEPT + 1 + NWORDS)
/* the number of the other daemon's connection: every end of an ordinary one covers it */
#define OTHER 1

struct conn {
	/* 0: none. A connection that came later has a higher one */
	uint8_t number;
	bool label, hello, followed;
	uint8_t life;
	/* the session's record of its graceful restart, and that it gave that up */
	bool restarts, gave_up;
	struct zebra_gr_record record;
	/* the last session before it that ended, 0 for none */
	uint8_t cut;
};

/* a piece of state in zebra, by the number of who said it */
struct piece {
	uint8_t number;
	/* its removal failed */
	bool left;
};

/* a piece that has to be there */
struct due {
	uint8_t number;
	/* the session ended, a record keeps it */
	bool stale;
};

struct state {
	/* in the order of the numbers, the free ones last */
	struct conn conn[NCONNS];
	/* what is left of the daemon while it restarts */
	bool away;
	struct conn rest;
	/* said, and not done yet */
	uint8_t word[NWORDS];
	struct piece piece[NPIECES];
	struct due due[NPIECES];
	/* what another daemon said, by the connection that came first of all */
	bool other_there;
};

enum fault {
	NO_FAULT,
	/* what goes is what the protocol said, whoever of it */
	BY_PROTOCOL,
	BY_INSTANCE,
	/* an entry that is said again stays with who said it first */
	FIRST_SAYER,
	/* the words that wait are done behind the end */
	WORDS_STAY,
	/* only the own number goes, never what an earlier end left */
	OWN_NUMBER,
	/* the record is not asked */
	NOT_KEPT,
	/* everything outlives the session that has a record */
	ALL_KEPT,
	/* the label manager session takes what the sessions before it said */
	LABEL_TAKES_ALL,
	/* what fails for one kind ends the walk over the others */
	WALK_STOPS,
	NFAULTS,
};

static const char *const fault_names[NFAULTS] = {
	"none",
	"by protocol",
	"by protocol and instance",
	"the first sayer stays",
	"words stay",
	"own number alone",
	"a record keeps nothing",
	"a record keeps all",
	"the label session takes all",
	"a failure stops the walk",
};

/* one walk: which kind, and how the daemon uses it */
static struct setup {
	enum zebra_client_kind_id kind;
	/* a word of a later session about the same thing takes the place of the first */
	bool shared;
	/* the label manager session says it */
	bool label;
	/* words wait in zebra's queue */
	bool queued;
	/* the other daemon is another instance of this one, not another protocol */
	bool instance;
	enum fault fault;
} setup;

/* the end that runs */
static struct {
	struct state *s;
	const struct conn *c;
	/* the removal that fails: none, that of the kind, that of the first one */
	enum { FAILS_NOT, FAILS, FAILS_OTHER } fails;
	unsigned int rows;
	bool order, stopped;
} ending;

static const char *wrong;

static void is_wrong(const char *what)
{
	if (!wrong)
		wrong = what;
}

static unsigned long kind_ends(struct zserv *client, const struct zebra_client_end *end);

static const struct zebra_client_kind kinds[] = {
#define KIND_ROW(id, text, keeper_, ended)                                                        \
	[ZEBRA_KIND_##id] = { .name = text,                                                       \
			      .keeper = GR_KEPT_BY_##keeper_,                                     \
			      .ended_by = GR_ENDED_BY_##ended,                                    \
			      .remove = kind_ends },
	ZEBRA_CLIENT_KINDS(KIND_ROW)
#undef KIND_ROW
};

static bool takes(const struct zebra_client_end *end, uint8_t number, bool other)
{
	struct zebra_sayer by = {
		.number = number,
		.proto = PROTO + (other && !setup.instance),
		.instance = INSTANCE + (other && setup.instance),
		.kind = setup.kind,
	};
	struct zebra_client_end e = *end;

	switch (setup.fault) {
	case BY_PROTOCOL:
		return by.proto == e.proto;
	case BY_INSTANCE:
		return by.proto == e.proto && by.instance == e.instance;
	case OWN_NUMBER:
		e.said.first = e.said.last;
		break;
	case LABEL_TAKES_ALL:
		e.said.first = 0;
		break;
	case NO_FAULT:
	case FIRST_SAYER:
	case WORDS_STAY:
	case NOT_KEPT:
	case ALL_KEPT:
	case WALK_STOPS:
	case NFAULTS:
		break;
	}
	return zebra_client_end_takes(&e, &by);
}

static void piece_del(struct state *s, unsigned int i)
{
	memmove(&s->piece[i], &s->piece[i + 1], (NPIECES - i - 1) * sizeof(s->piece[0]));
	memset(&s->piece[NPIECES - 1], 0, sizeof(s->piece[0]));
}

static void due_del(struct state *s, unsigned int i)
{
	memmove(&s->due[i], &s->due[i + 1], (NPIECES - i - 1) * sizeof(s->due[0]));
	memset(&s->due[NPIECES - 1], 0, sizeof(s->due[0]));
}

static void word_del(struct state *s, unsigned int i)
{
	memmove(&s->word[i], &s->word[i + 1], NWORDS - i - 1);
	s->word[NWORDS - 1] = 0;
}

/* the row of each kind, one of them is the one that the walk is about */
static unsigned long kind_ends(struct zserv *client, const struct zebra_client_end *end)
{
	struct state *s = ending.s;
	const struct zebra_client_kind *kind = &kinds[end->kind];
	bool kept = kind->keeper != GR_KEPT_BY_NOBODY && ending.c && ending.c->restarts;
	unsigned long n = 0;

	if (end->kind != ending.rows++)
		ending.order = false;
	if (!end->kind && ending.fails == FAILS_OTHER && setup.fault == WALK_STOPS)
		ending.stopped = true;
	if (end->kind != setup.kind || ending.stopped)
		return 0;

	if (setup.fault == NOT_KEPT)
		kept = false;
	if (setup.fault == ALL_KEPT)
		kept = ending.c && ending.c->restarts;
	for (unsigned int i = 0; i < NWORDS && s->word[i];)
		if (setup.fault != WORDS_STAY && takes(end, s->word[i], false))
			word_del(s, i);
		else
			i++;
	if (kept)
		return 0;
	if (takes(end, OTHER, true))
		s->other_there = false;
	for (unsigned int i = 0; i < NPIECES && s->piece[i].number;) {
		if (!takes(end, s->piece[i].number, false)) {
			i++;
		} else if (ending.fails == FAILS) {
			s->piece[i++].left = true;
		} else {
			piece_del(s, i);
			n++;
		}
	}
	return n;
}

/* The word is done. */
static void said(struct state *s, uint8_t number)
{
	unsigned int i, at;

	for (i = 0; i < NPIECES && s->piece[i].number; i++)
		if (setup.shared || s->piece[i].number == number)
			break;
	assert(i < NPIECES);
	if (!s->piece[i].number || setup.fault != FIRST_SAYER)
		s->piece[i].number = number;
	s->piece[i].left = false;

	for (at = 0; at < NPIECES && s->due[at].number; at++)
		if (setup.shared || s->due[at].number == number)
			break;
	assert(at < NPIECES);
	s->due[at] = (struct due){ .number = number };
}

static void words_done(struct state *s)
{
	while (s->word[0]) {
		uint8_t number = s->word[0];

		word_del(s, 0);
		said(s, number);
	}
}

/* What the record says, on c, which has it. */
static void record_says(struct state *s, struct conn *c, struct zebra_gr_todo todo)
{
	const struct zebra_client_kind *kind = &kinds[setup.kind];

	if (todo.sweep) {
		/* behind all that waits */
		words_done(s);
		for (unsigned int i = 0; i < NPIECES && s->due[i].number;)
			if (s->due[i].stale && s->due[i].number <= c->cut)
				due_del(s, i);
			else
				i++;
		for (unsigned int i = 0; i < NPIECES && s->piece[i].number;)
			if ((kind->ended_by & todo.sweep) && s->piece[i].number <= c->cut)
				piece_del(s, i);
			else
				i++;
	}
	if (!todo.ends)
		return;
	c->restarts = false;
	memset(&c->record, 0, sizeof(c->record));
	if (c == &s->rest) {
		memset(c, 0, sizeof(*c));
		s->away = false;
	}
}

static bool guards_evpn(void)
{
	return kinds[setup.kind].keeper == GR_KEPT_BY_EVPN_VRF;
}

static void record_step(struct state *s, struct conn *c, enum zebra_gr_event event,
			enum zebra_gr_family family)
{
	if (c->restarts)
		record_says(s, c, zebra_gr_record_step(&c->record, event, family, guards_evpn()));
}

/* The records of a session that ended, as zebra_gr_client_disconnect() hands them on. */
static void record_goes_on(struct state *s, const struct conn *c)
{
	struct conn *next = NULL;

	for (unsigned int i = 0; i < NCONNS; i++)
		if (s->conn[i].hello && !s->conn[i].label && s->conn[i].number > c->number)
			next = &s->conn[i];
	if (!next && s->away && s->rest.cut >= c->number)
		next = &s->rest;
	if (!next) {
		s->away = true;
		s->rest = *c;
		s->rest.number = 0;
		s->rest.hello = s->rest.followed = s->rest.gave_up = false;
		s->rest.life = 0;
		s->rest.cut = MAX(c->cut, c->number);
		record_step(s, &s->rest, ZEBRA_GR_SESSION_ENDS, 0);
		return;
	}
	next->cut = MAX(next->cut, c->number);
	if (next->restarts) {
		record_says(s, next,
			    zebra_gr_record_older_ends(&next->record, &c->record, false,
						       guards_evpn()));
		return;
	}
	next->restarts = true;
	next->record = c->record;
	record_step(s, next, ZEBRA_GR_SESSION_ENDS, 0);
	if (next->gave_up)
		record_step(s, next, ZEBRA_GR_SESSION_BACK_WITHOUT, 0);
	else if (next != &s->rest)
		record_step(s, next, ZEBRA_GR_SESSION_BACK, 0);
}

static void conn_del(struct state *s, unsigned int i)
{
	memmove(&s->conn[i], &s->conn[i + 1], (NCONNS - i - 1) * sizeof(s->conn[0]));
	memset(&s->conn[NCONNS - 1], 0, sizeof(s->conn[0]));
}

static void session_ends(struct state *s, unsigned int at)
{
	const struct conn c = s->conn[at];
	const struct zebra_client_kind *kind = &kinds[setup.kind];
	bool kept = kind->keeper != GR_KEPT_BY_NOBODY && c.restarts;
	unsigned long removed[ZEBRA_NKINDS];

	conn_del(s, at);
	ending.s = s;
	ending.c = &c;
	ending.rows = 0;
	ending.order = true;
	ending.stopped = false;
	zebra_client_kinds_end(kinds, ZEBRA_NKINDS, NULL, PROTO, INSTANCE,
			       zebra_gr_session_ends(c.label, c.label, c.number), removed);
	if (!ending.order || ending.rows != ZEBRA_NKINDS)
		is_wrong("a kind is left out");

	/*
	 * An ordinary session is the end of the ones before it too: what connected
	 * earlier is of the same life of the daemon or of one before that.
	 */
	for (unsigned int i = 0; i < NPIECES && s->due[i].number;) {
		if (c.label ? s->due[i].number != c.number : s->due[i].number > c.number)
			i++;
		else if (kept)
			s->due[i++].stale = true;
		else
			due_del(s, i);
	}
	for (unsigned int i = 0; i < NPIECES && s->piece[i].number; i++)
		if (s->piece[i].left && !kept && !c.label && ending.fails != FAILS &&
		    s->piece[i].number <= c.number)
			is_wrong("what an end left is not taken by the next one");

	if (c.restarts)
		record_goes_on(s, &c);
}

/* One connection closes, and the others of its life with it: the ordinary ones first. */
static void closes(struct state *s, unsigned int at)
{
	uint8_t life = s->conn[at].life;

	if (!s->conn[at].hello) {
		conn_del(s, at);
		return;
	}
	for (unsigned int label = 0; label < 2; label++)
		for (unsigned int i = 0; i < NCONNS;)
			if (s->conn[i].hello && s->conn[i].life == life &&
			    s->conn[i].label == label)
				session_ends(s, i);
			else
				i++;
}

static bool life_has(const struct state *s, uint8_t life, bool label)
{
	for (unsigned int i = 0; i < NCONNS; i++)
		if (s->conn[i].hello && s->conn[i].life == life && s->conn[i].label == label)
			return true;
	return false;
}

/* The hello, as zserv_client_identified() and zebra_gr_client_reconnect() have it. */
static void says_hello(struct state *s, struct conn *c)
{
	uint8_t before = 0, behind = 0, last = 0;

	for (unsigned int i = 0; i < NCONNS; i++) {
		struct conn *o = &s->conn[i];

		if (!o->hello)
			continue;
		last = MAX(last, o->life);
		if (o->label == c->label) {
			if (o->number < c->number)
				o->followed = true;
			else
				c->followed = true;
		}
		if (o->number < c->number)
			before = o->life;
		else if (!behind)
			behind = o->life;
	}
	if (before && !life_has(s, before, c->label))
		c->life = before;
	else if (behind && !life_has(s, behind, c->label))
		c->life = behind;
	else
		c->life = last + 1;
	c->hello = true;

	if (c->label || !s->away || s->rest.cut >= c->number)
		return;
	c->cut = s->rest.cut;
	c->restarts = s->rest.restarts;
	c->record = s->rest.record;
	memset(&s->rest, 0, sizeof(s->rest));
	s->away = false;
	record_step(s, c, ZEBRA_GR_SESSION_BACK, 0);
}

static bool is_heard(const struct state *s, const struct conn *c)
{
	return c->hello && !c->followed && !(s->away && s->rest.cut >= c->number);
}

static uint8_t highest(const struct state *s)
{
	uint8_t n = OTHER;

	for (unsigned int i = 0; i < NCONNS; i++)
		n = MAX(n, s->conn[i].number);
	return MAX(n, s->rest.cut);
}

/* The numbers from 1 on without gaps, and the lives too: what counts is the order. */
static void order_only(struct state *s)
{
	bool used[64] = {};
	uint8_t rank[64] = {}, life[16] = {}, n = OTHER, lives = 0;

#define NUMBERS(DO)                                                                               \
	do {                                                                                      \
		DO(s->rest.cut);                                                                  \
		for (unsigned int i = 0; i < NCONNS; i++) {                                       \
			DO(s->conn[i].number);                                                    \
			DO(s->conn[i].cut);                                                       \
		}                                                                                 \
		for (unsigned int i = 0; i < NWORDS; i++)                                         \
			DO(s->word[i]);                                                           \
		for (unsigned int i = 0; i < NPIECES; i++) {                                      \
			DO(s->piece[i].number);                                                   \
			DO(s->due[i].number);                                                     \
		}                                                                                 \
	} while (0)
#define USE(number)  (used[number] = true)
#define RANK(number) (number = rank[number])
	NUMBERS(USE);
	for (unsigned int i = OTHER + 1; i < array_size(used); i++)
		if (used[i])
			rank[i] = ++n;
	NUMBERS(RANK);
#undef USE
#undef RANK
#undef NUMBERS
	for (unsigned int i = 0; i < NCONNS; i++) {
		if (!s->conn[i].life)
			continue;
		if (!life[s->conn[i].life])
			life[s->conn[i].life] = ++lives;
		s->conn[i].life = life[s->conn[i].life];
	}
}

static void look(const struct state *s)
{
	bool ends = s->away && s->rest.record.timer;
	unsigned int there = 0, due = 0;

	for (unsigned int i = 0; i < NCONNS; i++)
		ends |= s->conn[i].restarts && s->conn[i].record.timer;
	for (unsigned int i = 0; i < NPIECES && s->due[i].number; i++, due++) {
		bool found = false;

		for (unsigned int j = 0; j < NPIECES; j++)
			found |= s->piece[j].number == s->due[i].number;
		if (!found)
			is_wrong(s->due[i].stale ? "a record keeps it and it is gone"
						 : "what a connection said is gone");
		if (s->due[i].stale && !ends)
			is_wrong("something is kept that no record ends");
	}
	for (unsigned int i = 0; i < NPIECES && s->piece[i].number; i++) {
		bool found = s->piece[i].left;

		for (unsigned int j = 0; j < NPIECES; j++)
			found |= s->piece[i].number == s->due[j].number;
		if (!found)
			is_wrong("something is there that nobody says");
		there++;
	}
	if (setup.shared && (there > 1 || due > 1))
		is_wrong("one thing is there twice");
	if (!s->other_there)
		is_wrong("another daemon loses what it said");
}

enum event {
	CONNECTS,
	CONNECTS_LABEL,
	WORDS_DONE,
	TIME_OVER,
	OTHER_ENDS,
	/* of a connection, each with every one */
	HELLO,
	SAYS,
	ASKS_RESTART,
	GIVES_RESTART_UP,
	COMPLETE,
	CLOSES,
	CLOSES_FAILS,
	CLOSES_OTHER_FAILS,
	NEVENTS,
};

static const char *const event_names[NEVENTS] = {
	"an ordinary connection comes",
	"a label manager connection comes",
	"the queue is done",
	"the stale time is over",
	"a later connection of the other daemon ends",
	"hello",
	"says something",
	"asks for a graceful restart",
	"gives graceful restart up",
	"is complete",
	"closes",
	"closes, the removal fails",
	"closes, the removal of another kind fails",
};

static bool connects(struct state *s, bool label)
{
	unsigned int same = 0, at;

	for (at = 0; at < NCONNS && s->conn[at].number; at++)
		same += s->conn[at].label == label;
	/* two lives, and the second label session only where it says something */
	if (same == (label && !setup.label ? 1 : 2))
		return false;
	/* one that said no hello is nothing to zebra, one of them is enough */
	for (unsigned int i = 0; i < at; i++)
		if (!s->conn[i].hello && s->conn[i].label == label)
			return false;
	s->conn[at].number = highest(s) + 1;
	s->conn[at].label = label;
	return true;
}

/* Whether the event can happen. It happened then. */
static bool happens(struct state *s, enum event event, unsigned int at)
{
	struct conn *c = &s->conn[at], *keeper = s->away ? &s->rest : NULL;
	unsigned long removed[ZEBRA_NKINDS];

	if (event >= HELLO && !c->number)
		return false;
	ending.fails = FAILS_NOT;
	switch (event) {
	case CONNECTS:
	case CONNECTS_LABEL:
		return connects(s, event == CONNECTS_LABEL);
	case WORDS_DONE:
		if (!s->word[0])
			return false;
		words_done(s);
		return true;
	case TIME_OVER:
		for (unsigned int i = 0; i < NCONNS; i++)
			if (s->conn[i].restarts && s->conn[i].record.timer)
				keeper = &s->conn[i];
		if (!keeper || !keeper->record.timer)
			return false;
		record_step(s, keeper, ZEBRA_GR_TIME_OVER, 0);
		record_step(s, keeper, ZEBRA_GR_END_DUE, 0);
		return true;
	case OTHER_ENDS:
		ending.s = s;
		ending.c = NULL;
		ending.rows = 0;
		ending.stopped = false;
		zebra_client_kinds_end(kinds, ZEBRA_NKINDS, NULL, PROTO + !setup.instance,
				       INSTANCE + setup.instance,
				       zebra_gr_session_ends(false, 0, highest(s) + 1), removed);
		if (s->other_there)
			is_wrong("what the other daemon said is left");
		s->other_there = true;
		return true;
	case HELLO:
		if (c->hello)
			return false;
		says_hello(s, c);
		return true;
	case SAYS:
		if (c->label != setup.label || !is_heard(s, c))
			return false;
		/* restart upon restart would add to it without an end */
		if (s->piece[NKEPT].number)
			return false;
		if (!setup.queued) {
			said(s, c->number);
			return true;
		}
		for (unsigned int i = 0; i < NWORDS; i++) {
			if (s->word[i] == c->number)
				return false;
			if (!s->word[i]) {
				s->word[i] = c->number;
				return true;
			}
		}
		return false;
	case ASKS_RESTART:
		if (c->label || !is_heard(s, c))
			return false;
		c->restarts = true;
		c->gave_up = false;
		record_step(s, c, ZEBRA_GR_ENABLED, 0);
		return true;
	case GIVES_RESTART_UP:
		if (c->label || !is_heard(s, c))
			return false;
		c->gave_up = true;
		record_step(s, c, ZEBRA_GR_DISABLED, 0);
		return true;
	case COMPLETE:
		if (c->label || !is_heard(s, c) || !c->restarts)
			return false;
		for (enum zebra_gr_family f = 0; f < ZEBRA_GR_NFAMILIES; f++)
			record_step(s, c, ZEBRA_GR_COMPLETE, f);
		return true;
	case CLOSES_FAILS:
		/* one that failed before is enough */
		for (unsigned int i = 0; i < NPIECES; i++)
			if (s->piece[i].left)
				return false;
		ending.fails = FAILS;
		closes(s, at);
		return true;
	case CLOSES_OTHER_FAILS:
		ending.fails = FAILS_OTHER;
		closes(s, at);
		return true;
	case CLOSES:
		closes(s, at);
		return true;
	case NEVENTS:
		break;
	}
	return false;
}

/* zebra ends: every session closes on its own. What is left is what a record keeps. */
static void zebra_ends(struct state s)
{
	ending.fails = FAILS_NOT;
	while (s.conn[0].number) {
		if (s.conn[0].hello)
			session_ends(&s, 0);
		else
			conn_del(&s, 0);
	}
	if (s.word[0])
		is_wrong("a word waits behind the end of its session");
	look(&s);
}

struct node {
	struct state s;
	unsigned int from;
	uint8_t event, at;
};

#define NNODES (1 << 18)
#define NSLOTS (1 << 19)

static struct node *nodes;
static unsigned int *slots, nnodes;

static bool add(const struct state *s, unsigned int from, enum event event, unsigned int at)
{
	unsigned int slot = jhash(s, sizeof(*s), 1) % NSLOTS;

	for (; slots[slot]; slot = (slot + 1) % NSLOTS)
		if (!memcmp(&nodes[slots[slot] - 1].s, s, sizeof(*s)))
			return false;
	assert(nnodes < NNODES);
	nodes[nnodes].s = *s;
	nodes[nnodes].from = from;
	nodes[nnodes].event = event;
	nodes[nnodes].at = at;
	slots[slot] = ++nnodes;
	return true;
}

static void tell_way(unsigned int to)
{
	if (!to)
		return;
	tell_way(nodes[to].from);
	printf("    %s", event_names[nodes[to].event]);
	if (nodes[to].event >= HELLO)
		printf(" (connection %u)", nodes[nodes[to].from].s.conn[nodes[to].at].number);
	printf("\n");
}

/* Every event in every state that some order of events leads to. NULL: all is right. */
static const char *every_order(bool tell)
{
	struct state s;
	static unsigned int done;

	memset(slots, 0, NSLOTS * sizeof(*slots));
	nnodes = 0;
	wrong = NULL;
	memset(&s, 0, sizeof(s));
	s.other_there = true;
	add(&s, 0, NEVENTS, 0);
	for (done = 0; done < nnodes; done++) {
		for (unsigned int choice = 0; choice < HELLO + (NEVENTS - HELLO) * NCONNS;
		     choice++) {
			enum event event = choice < HELLO ? choice
							  : HELLO + (choice - HELLO) / NCONNS;
			unsigned int at = choice < HELLO ? 0 : (choice - HELLO) % NCONNS;

			s = nodes[done].s;
			if (!happens(&s, event, at))
				continue;
			look(&s);
			if (!wrong)
				zebra_ends(s);
			if (wrong) {
				if (tell) {
					printf("  %s\n", wrong);
					tell_way(done);
					printf("    %s (place %u)\n", event_names[event], at);
				}
				return wrong;
			}
			order_only(&s);
			add(&s, done, event, at);
		}
	}
	return NULL;
}

/* Whether a kind before it is kept and ended like this one, and was walked in every way. */
static bool like_another(enum zebra_client_kind_id kind)
{
	for (unsigned int i = 0; i < kind; i++)
		if (kinds[i].keeper == kinds[kind].keeper &&
		    kinds[i].ended_by == kinds[kind].ended_by)
			return true;
	return false;
}

/* each way in which a daemon can use the kind */
static bool next_setup(unsigned int *way)
{
	for (; *way < 16; (*way)++) {
		if (like_another(setup.kind) && *way != 1)
			continue;
		setup.shared = *way & 1;
		setup.label = *way & 2;
		setup.queued = *way & 4;
		setup.instance = *way & 8;
		/* a label manager session has no record and its words do not wait */
		if (setup.label && (setup.queued || kinds[setup.kind].keeper != GR_KEPT_BY_NOBODY))
			continue;
		(*way)++;
		return true;
	}
	return false;
}

#define NREQUESTS 4

/*
 * An object that is asked for some times while the answers come in their order, each of
 * them good or bad, behind the good answer about an object that had the same key before.
 * bit i of refused: request i is refused. bit i of asks: the next thing that happens is a
 * request, else an answer.
 */
static const char *one_object(unsigned int asks, unsigned int refused)
{
	struct zebra_asked asked = {};
	unsigned int nasked = 0, nanswered = 0;
	bool installed = false;

	if (zebra_asked_answered(&asked, 0, true) || zebra_asked_again(&asked) != ZEBRA_ASK)
		return "an answer without a request";
	for (unsigned int i = 0; i < 2 * NREQUESTS; i++) {
		if (CHECK_FLAG(asks, 1 << i)) {
			if (nasked == NREQUESTS)
				return NULL;
			zebra_asked_by(&asked, 10 + nasked++);
			if (zebra_asked_answered(&asked, 9, true))
				return "an answer about an earlier object";
		} else {
			const bool done = !CHECK_FLAG(refused, 1 << nanswered);

			if (nanswered == nasked)
				return NULL;
			nanswered++;
			installed = installed || done;
			if (zebra_asked_answered(&asked, 9 + nanswered, done) !=
			    (nanswered == nasked))
				return "not the last answer";
		}
		if (nanswered < nasked && zebra_asked_again(&asked) != ZEBRA_ASK_WAITS)
			return "a request without an answer";
		if (nanswered == nasked &&
		    zebra_asked_again(&asked) != (installed ? ZEBRA_ASK_INSTALLED : ZEBRA_ASK))
			return "what there is";
	}
	return NULL;
}

static void every_object(void)
{
	const char *fault = NULL;

	for (unsigned int asks = 0; !fault && asks < 1 << 2 * NREQUESTS; asks++)
		for (unsigned int refused = 0; !fault && refused < 1 << NREQUESTS; refused++)
			fault = one_object(asks, refused);
	if (fault)
		printf("  %s\n", fault);
	check("an object and its answers, every order", !fault);
}

int main(int argc, char **argv)
{
	unsigned int states = 0, fewest = UINT_MAX;

	nodes = calloc(NNODES, sizeof(*nodes));
	slots = calloc(NSLOTS, sizeof(*slots));
	assert(nodes && slots);

	for (setup.kind = 0; setup.kind < ZEBRA_NKINDS; setup.kind++) {
		char name[128];
		bool ok = true;

		for (unsigned int way = 0; ok && next_setup(&way);) {
			ok = !every_order(true);
			states = MAX(states, nnodes);
			fewest = MIN(fewest, nnodes);
		}
		snprintfrr(name, sizeof(name), "every order, %s", kinds[setup.kind].name);
		check(name, ok);
	}
	printf("  %u to %u states\n", fewest, states);
	check("the walks reached more than a few states", fewest > 1000);

	for (enum fault fault = NO_FAULT + 1; fault < NFAULTS; fault++) {
		const char *found = NULL;
		char name[128];

		setup.fault = fault;
		for (setup.kind = 0; !found && setup.kind < ZEBRA_NKINDS; setup.kind++)
			for (unsigned int way = 0; !found && next_setup(&way);)
				found = every_order(false);
		printf("  %s: %s\n", fault_names[fault], found ?: "not found");
		snprintfrr(name, sizeof(name), "a fault is found, %s", fault_names[fault]);
		check(name, found);
	}

	every_object();
	free(nodes);
	free(slots);
	printf("end.\n");
	return failed;
}
