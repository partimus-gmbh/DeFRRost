// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The parts of two VXLAN ports and the loop that asks about them
 * (zebra/zebra_evpn_port.c, zebra/zebra_evpn_pace.c).
 *
 * The walk: from a set of histories (nothing, ports that were seen, one to
 * five answers in a row that were not taken) every sequence of events up to
 * a fixed length. Each port has a log of its messages and of its questions.
 * The due time, the doubt, the hold and the next question are computed from
 * the logs alone by rules written here, and compared with what the code has
 * behind every event. States that are the same but for the clock are
 * followed once.
 *
 * Beside the walk: the pace as a table, the choice of 32 among many ports
 * against a sort, and named sequences.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_pace.h"
#include "zebra/zebra_evpn_port.h"

#include "test_zebra_evpn_port.h"

#define MS    1000LL
#define SEC   (1000 * MS)
#define LOG   28
#define PORTS 2

enum outcome { SAW_1, SAW_2, FAILED, UNREACHED };

/* What happened to a port since its part was made. seq orders equal times */
struct port_log {
	bool exists;
	int64_t made;
	int bells;
	struct {
		int64_t at;
		int seq;
	} bell[LOG];
	/* the questions that reached it, or came back without any read */
	int questions;
	struct {
		int64_t sent, back, began;
		int sent_seq, back_seq;
		enum outcome got;
		enum zevpn_port_why why;
	} question[LOG];
	/* the open question was sent with this part in it */
	bool named;
};

struct world {
	int64_t now;
	int seq;
	int depth;
	struct zevpn_port_loop loop;
	bool has[PORTS];
	struct zevpn_port_part part[PORTS];
	int64_t numbers;
	/* the open question, as sent */
	unsigned int names;
	struct zevpn_port_id name[PORTS];
	int64_t sent;
	int sent_seq;
	/* the loop by the log: the last answer and what its reads took */
	bool stopped;
	bool open;
	bool answered;
	int64_t back;
	int64_t read_time;
	struct port_log log[PORTS];
};

static const char *broken;

static void expect(bool ok, const char *what)
{
	if (!ok && !broken)
		broken = what;
}

/*
 * The rules, from the log
 */

static int last_ok(const struct port_log *l)
{
	for (int q = l->questions - 1; q >= 0; q--)
		if (l->question[q].got != FAILED)
			return q;
	return -1;
}

/* The first message behind the sending of question q, or behind the make */
static int first_bell(const struct port_log *l, int q)
{
	for (int b = 0; b < l->bells; b++)
		if (q < 0 || l->bell[b].seq > l->question[q].sent_seq)
			return b;
	return -1;
}

static int64_t due_by_log(const struct port_log *l)
{
	static const int64_t holds[] = { 200 * MS, 400 * MS, 800 * MS, 1000 * MS };
	int q = l->questions - 1, ok = last_ok(l), b;
	int64_t due, soon;

	if (q < 0)
		return l->made;
	if (l->question[q].got == FAILED) {
		int row = q - ok;

		return l->question[q].back + holds[row > 4 ? 3 : row - 1];
	}
	due = l->question[q].sent + 30 * SEC;
	b = first_bell(l, q);
	if (b < 0)
		return due;
	/* the message, or the answer it came before, and the gap */
	soon = l->bell[b].seq < l->question[q].back_seq ? l->question[q].back : l->bell[b].at;
	if (soon < l->question[q].sent + 100 * MS)
		soon = l->question[q].sent + 100 * MS;
	return soon < due ? soon : due;
}

/*
 * The reason of the last question that was not taken. One that did not reach the
 * port says nothing about it: a failure the port gave before stays the reason.
 */
static enum zevpn_port_why why_by_log(const struct port_log *l, int ok)
{
	enum zevpn_port_why why = ZEVPN_PORT_WHY_BELL;

	for (int n = ok + 1; n < l->questions; n++)
		if (l->question[n].why != ZEVPN_PORT_WHY_NOT_READ ||
		    why != ZEVPN_PORT_WHY_UNREADABLE)
			why = l->question[n].why;
	return why;
}

static void check_part(const struct zevpn_port_part *p, const struct port_log *l)
{
	int ok = last_ok(l), b = first_bell(l, ok), q = l->questions - 1;
	bool failed_last = q >= 0 && l->question[q].got == FAILED;
	int64_t since = INT64_MAX, asked_at = 0;
	bool asked = false;

	for (int n = 0; n < l->questions; n++)
		if (l->question[n].why != ZEVPN_PORT_WHY_NOT_READ) {
			asked = true;
			asked_at = l->question[n].sent;
		}
	expect(p->asked == asked && p->asked_at == asked_at,
	       "asked when the last question that reached the port was sent");
	expect(p->seen == (ok >= 0), "seen exactly behind an answer that was taken");
	if (ok >= 0) {
		expect(p->facts.pvid == (l->question[ok].got == SAW_1 ? 1 : 2),
		       "the facts are those of the last answer taken");
		expect(p->seen_at == l->question[ok].began,
		       "the time is that of the first read of the answer taken");
	} else {
		expect(p->facts.pvid == 0 && p->seen_at == 0, "no facts before the first answer");
	}

	if (b >= 0)
		since = l->bell[b].at;
	if (q > ok && l->question[ok + 1].back < since)
		since = l->question[ok + 1].back;
	expect((p->why != ZEVPN_PORT_WHY_NONE) == (since != INT64_MAX),
	       "in doubt from a message or a failure to an answer asked behind it");
	if (since != INT64_MAX) {
		expect(p->doubt_since == since, "in doubt since the first reason");
		expect(p->why == why_by_log(l, ok),
		       "the reason is the last failure, else a message");
	}
	expect(p->in_question == l->named, "the open question names the parts it was sent with");
	expect((p->hold > 0) == failed_last, "a hold exactly behind an answer not taken");
	expect(p->hold <= 1 * SEC, "a hold of at most a second");
	if (!l->named)
		expect(p->due == due_by_log(l), "the due time is that of the log");
}

/* The next question by the log. Gives the time, or INT64_MAX */
static int64_t next_by_log(const struct world *w, unsigned int *count, unsigned int which[PORTS])
{
	int64_t due[PORTS] = { INT64_MAX, INT64_MAX }, at, pause;

	*count = 0;
	if (w->stopped || w->open)
		return INT64_MAX;
	for (int i = 0; i < PORTS; i++)
		if (w->log[i].exists)
			due[i] = due_by_log(&w->log[i]);
	at = due[0] < due[1] ? due[0] : due[1];
	if (at == INT64_MAX)
		return at;
	pause = w->read_time < 250 * MS ? w->read_time : 250 * MS;
	if (w->answered && at < w->back + 4 * pause)
		at = w->back + 4 * pause;
	if (at > w->now)
		return at;
	if (due[0] <= w->now && due[0] <= due[1])
		which[(*count)++] = 0;
	if (due[1] <= w->now)
		which[(*count)++] = 1;
	if (due[0] <= w->now && due[0] > due[1])
		which[(*count)++] = 0;
	return w->now;
}

static void ask_code(const struct world *w, struct zevpn_port_ask *ask, unsigned int at[PORTS])
{
	const struct zevpn_port_part *parts[PORTS];
	unsigned int n = 0;

	for (int i = 0; i < PORTS; i++)
		if (w->has[i]) {
			at[n] = i;
			parts[n++] = &w->part[i];
		}
	zevpn_port_next(&w->loop, parts, n, w->now, ask);
}

static void check_world(const struct world *w)
{
	unsigned int count, which[PORTS], at[PORTS];
	struct zevpn_port_ask ask;
	int64_t next = next_by_log(w, &count, which);

	for (int i = 0; i < PORTS; i++) {
		expect(w->has[i] == w->log[i].exists, "driver: the parts are those of the log");
		if (w->has[i])
			check_part(&w->part[i], &w->log[i]);
	}
	expect(w->loop.open == w->open, "one question is open until it is back");
	ask_code(w, &ask, at);
	expect(ask.count == count, "the question names the ports that are due");
	if (ask.count != count)
		return;
	if (!count)
		expect(ask.at == next, "the time of the next question is that of the log");
	for (unsigned int i = 0; i < count; i++)
		expect(at[ask.which[i]] == which[i],
		       "the port that is due for longest comes first");
}

/*
 * The events, each on the code and in the log
 */

static struct zevpn_port_out step(struct world *w, int i, struct zevpn_port_event e)
{
	return zevpn_port_step(&w->part[i], &e, w->loop.sent, w->now);
}

static void do_bell(struct world *w, int i)
{
	struct port_log *l = &w->log[i];

	assert(l->bells < LOG);
	l->bell[l->bells].at = w->now;
	l->bell[l->bells++].seq = ++w->seq;
	step(w, i, (struct zevpn_port_event){ .type = ZEVPN_PORT_EV_BELL });
}

static void do_end(struct world *w, int i)
{
	zevpn_port_end(&w->part[i]);
	w->has[i] = false;
	memset(&w->log[i], 0, sizeof(w->log[i]));
}

/* A part, of a new attachment or of the one that the part before it had */
static void do_make(struct world *w, int i, bool new_number)
{
	struct zevpn_port_id id = { .ifindex = i + 1, .incarnation = 1 };

	id.attachment = w->part[i].id.attachment;
	if (w->has[i])
		do_end(w, i);
	if (new_number || !id.attachment)
		id.attachment = ++w->numbers;
	zevpn_port_make(&w->part[i], &id, w->now);
	w->has[i] = true;
	w->log[i].exists = true;
	w->log[i].made = w->now;
}

/* The next question goes out at its time. False if there is none */
static bool do_ask(struct world *w)
{
	unsigned int count, which[PORTS], at[PORTS];
	struct zevpn_port_ask ask;
	int64_t next = next_by_log(w, &count, which);

	if (next == INT64_MAX)
		return false;
	w->now = next;
	next_by_log(w, &count, which);
	ask_code(w, &ask, at);
	expect(count > 0 && ask.count == count, "at the time given a question goes out");
	if (broken)
		return false;
	zevpn_port_sent(&w->loop, w->now);
	w->names = count;
	w->sent = w->now;
	w->sent_seq = ++w->seq;
	w->open = true;
	for (unsigned int n = 0; n < count; n++) {
		int i = at[ask.which[n]];

		w->name[n] = w->part[i].id;
		w->log[i].named = true;
		step(w, i, (struct zevpn_port_event){ .type = ZEVPN_PORT_EV_ASKED });
	}
	return true;
}

/*
 * The question is back after waited and read_time. got is by port, all
 * unreached: no port was read.
 */
static void do_answer(struct world *w, const enum outcome got[PORTS], int64_t waited,
		      int64_t read_time)
{
	bool any = false;

	for (unsigned int n = 0; n < w->names; n++)
		if (got[w->name[n].ifindex - 1] != UNREACHED)
			any = true;
	if (!any)
		read_time = 0;
	w->now += waited + read_time;
	w->open = false;
	w->answered = true;
	w->back = w->now;
	w->read_time = read_time;
	zevpn_port_back(&w->loop, read_time, w->now);

	for (unsigned int n = 0; n < w->names; n++) {
		int i = w->name[n].ifindex - 1;
		struct port_log *l = &w->log[i];
		struct zevpn_port_verdict v = {};
		struct zevpn_port_event e;
		struct zevpn_port_out out;
		bool named = w->has[i] && zevpn_port_named(&w->part[i], &w->name[n]);
		int before = last_ok(l), seq = ++w->seq;
		bool told = false;

		expect(named == l->named, "an answer reaches exactly the parts it was asked for");
		if (!named)
			continue;
		l->named = false;
		if (got[i] == FAILED) {
			v.why = i ? ZEVPN_PORT_WHY_UNREADABLE : ZEVPN_PORT_WHY_DIFFER;
			v.bad = i ? ZEVPN_PORT_BAD_VNI : ZEVPN_PORT_BAD_NONE;
		}
		e = zevpn_port_result(got[i] != UNREACHED, any, &v, w->now - read_time);
		if (e.type == ZEVPN_PORT_EV_TAKEN)
			e.facts.pvid = got[i] == SAW_1 ? 1 : 2;
		out = step(w, i, e);
		expect(out.changed == (got[i] <= SAW_2 &&
				       (before < 0 || l->question[before].got != got[i])),
		       "changed exactly when an answer taken says something new");
		for (int q = before + 1; q < l->questions; q++)
			if (l->question[q].why == ZEVPN_PORT_WHY_UNREADABLE)
				told = true;
		expect((w->part[i].bad != ZEVPN_PORT_BAD_NONE) == (w->part[i].unreadable > 0),
		       "unreadable answers since one was taken have their reason, whatever came behind them");
		expect(out.tell_unreadable == (!told && any && got[i] == FAILED && i == 1),
		       "the first unreadable answer behind one taken is told, no other");
		if (any && got[i] == UNREACHED)
			continue;
		assert(l->questions < LOG);
		l->question[l->questions].sent = w->sent;
		l->question[l->questions].sent_seq = w->sent_seq;
		l->question[l->questions].back = w->now;
		l->question[l->questions].back_seq = seq;
		l->question[l->questions].began = w->now - read_time;
		l->question[l->questions].got = got[i] == UNREACHED ? FAILED : got[i];
		l->question[l->questions++].why = any ? v.why : ZEVPN_PORT_WHY_NOT_READ;
	}
	w->names = 0;
}

/*
 * The walk
 */

#define EVENTS 32

/* One event. False if it cannot happen in this state */
static bool drive(struct world *w, int event)
{
	enum outcome got[PORTS];
	static const enum outcome other[4][PORTS] = {
		{ SAW_1, SAW_1 }, { FAILED, SAW_1 }, { SAW_2, UNREACHED }, { UNREACHED, UNREACHED }
	};

	switch (event) {
	case 0:
	case 1:
		if (!w->has[event])
			return false;
		do_bell(w, event);
		return true;
	case 2:
	case 3:
		do_make(w, event - 2, true);
		return true;
	case 4:
	case 5:
		/* the part goes and comes back, the attachment stays */
		if (!w->has[event - 4])
			return false;
		do_make(w, event - 4, false);
		return true;
	case 6:
	case 7:
		if (!w->has[event - 6])
			return false;
		do_end(w, event - 6);
		return true;
	case 8:
		w->now += 60 * MS;
		return true;
	case 9:
		return do_ask(w);
	case 10:
		/* it cannot be queued: it ends in the same step */
		if (!do_ask(w))
			return false;
		do_answer(w, other[3], 0, 0);
		return true;
	case 11:
		w->loop.stopped = true;
		w->stopped = true;
		return true;
	default:
		break;
	}
	if (!w->open)
		return false;
	event -= 12;
	if (event < 16) {
		got[0] = event & 3;
		got[1] = event >> 2;
		do_answer(w, got, 0, 2 * MS);
		return true;
	}
	event -= 16;
	/* one that waited, and one whose reads took long */
	got[0] = other[event][0];
	got[1] = other[event][1];
	do_answer(w, got, event & 1 ? 15 * SEC : 0, event & 1 ? 2 * MS : 400 * MS);
	return true;
}

static uint64_t mix(uint64_t h, int64_t v)
{
	h ^= (uint64_t)v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
	h *= 0xff51afd7ed558ccdULL;
	return h ^ (h >> 33);
}

/* What decides about everything to come: times by their distance */
static uint64_t key_of(const struct world *w)
{
	uint64_t h = mix(1, w->loop.stopped);

	h = mix(h, w->loop.open);
	h = mix(h, w->loop.open ? w->now - w->loop.sent : MAX(w->loop.next - w->now, 0));
	for (int i = 0; i < PORTS; i++) {
		const struct zevpn_port_part *p = &w->part[i];

		h = mix(h, w->has[i]);
		if (!w->has[i])
			continue;
		h = mix(h, p->seen ? p->facts.pvid : 0);
		h = mix(h, p->why);
		h = mix(h, p->unreadable > 0);
		h = mix(h, p->asked);
		h = mix(h, p->asked ? MAX(p->asked_at - w->now, -100 * MS) : 0);
		h = mix(h, p->due - w->now);
		h = mix(h, p->hold);
		h = mix(h, p->in_question);
		h = mix(h, p->rang);
	}
	for (unsigned int n = 0; n < w->names; n++) {
		h = mix(h, w->name[n].ifindex);
		h = mix(h, w->name[n].attachment == w->part[w->name[n].ifindex - 1].id.attachment);
	}
	return h ? h : 1;
}

struct key_set {
	uint64_t *slot;
	size_t size;
	size_t used;
};

/* False if it was there */
static bool key_add(struct key_set *s, uint64_t key)
{
	size_t at;

	if (s->used * 2 >= s->size) {
		struct key_set more = { .size = s->size ? s->size * 2 : 1 << 16 };

		more.slot = calloc(more.size, sizeof(*more.slot));
		for (size_t i = 0; i < s->size; i++)
			if (s->slot[i])
				key_add(&more, s->slot[i]);
		free(s->slot);
		*s = more;
	}
	for (at = key & (s->size - 1); s->slot[at]; at = (at + 1) & (s->size - 1))
		if (s->slot[at] == key)
			return false;
	s->slot[at] = key;
	s->used++;
	return true;
}

struct worlds {
	struct world *w;
	size_t used;
	size_t room;
};

static void push(struct worlds *l, const struct world *w)
{
	if (l->used == l->room) {
		l->room = l->room ? l->room * 2 : 1024;
		l->w = realloc(l->w, l->room * sizeof(*l->w));
	}
	l->w[l->used++] = *w;
}

/* Histories the walk starts from */
static void start_worlds(struct worlds *l)
{
	static const enum outcome seen[PORTS] = { SAW_1, SAW_1 };
	static const enum outcome first_fails[PORTS] = { FAILED, SAW_1 };
	static const enum outcome both_fail[PORTS] = { FAILED, FAILED };
	struct world w = { .now = 1000 * SEC };

	push(l, &w);
	do_make(&w, 0, true);
	push(l, &w);
	do_make(&w, 1, true);
	do_ask(&w);
	do_answer(&w, seen, 0, 2 * MS);
	push(l, &w);
	for (int fails = 1; fails <= 5; fails++) {
		do_bell(&w, 0);
		do_ask(&w);
		do_answer(&w, first_fails, 0, 2 * MS);
		push(l, &w);
	}
	do_bell(&w, 1);
	do_ask(&w);
	do_answer(&w, both_fail, 0, 2 * MS);
	push(l, &w);
}

#define WALK_LENGTH 7

static void walk_all(void)
{
	struct worlds level = {}, next = {}, swap;
	struct key_set seen = {};
	size_t states = 0, steps = 0;

	start_worlds(&level);
	for (size_t i = 0; i < level.used; i++) {
		check_world(&level.w[i]);
		key_add(&seen, key_of(&level.w[i]));
	}
	for (int length = 0; length < WALK_LENGTH && !broken; length++) {
		next.used = 0;
		for (size_t i = 0; i < level.used && !broken; i++) {
			states++;
			for (int event = 0; event < EVENTS && !broken; event++) {
				struct world w = level.w[i];

				if (!drive(&w, event))
					continue;
				steps++;
				check_world(&w);
				if (broken)
					printf("event %d behind %d others: %s\n", event, length,
					       broken);
				else if (length + 1 < WALK_LENGTH && key_add(&seen, key_of(&w)))
					push(&next, &w);
			}
		}
		swap = level;
		level = next;
		next = swap;
	}
	free(level.w);
	free(next.w);
	free(seen.slot);
	printf("walk: %zu states, %zu steps\n", states, steps);
	check("walk: the parts, the due times and each next question are those of the log",
	      !broken);
	check("walk: it has the size it was written for", states == 99409 && steps == 1853228);
	broken = NULL;
}

/*
 * Beside the walk
 */

static void pace_table(void)
{
	static const struct {
		int64_t began, ended, gap, next;
	} rows[] = {
		{ 1000, 1000, 0, 1000 },
		{ 1000, 3000, 0, 11000 },
		{ 1000, 3000, 100000, 103000 },
		{ 1000, 31000, 100000, 151000 },
		{ 0, 250000, 0, 1250000 },
		{ 0, 250001, 0, 1250001 },
		{ 0, 15000000, 0, 16000000 },
		{ 0, 15000000, 2000000, 17000000 },
		/* a clock that seems to go back */
		{ 2000, 1000, 0, 1000 },
	};
	static const int64_t holds[] = { 200000, 400000, 800000, 1000000, 1000000 };
	int64_t hold = 0;
	bool ok = true;

	for (size_t i = 0; i < array_size(rows); i++)
		ok = ok &&
		     zevpn_pace_next(rows[i].began, rows[i].ended, rows[i].gap) == rows[i].next;
	check("pace: four times the read time, that counts to 250 ms, or the gap", ok);

	ok = true;
	for (size_t i = 0; i < array_size(holds); i++) {
		hold = zevpn_pace_hold(hold, 1000000);
		ok = ok && hold == holds[i];
	}
	ok = ok && zevpn_pace_hold(0, 150000) == 150000;
	ok = ok && zevpn_pace_hold(25600000, 30000000) == 30000000;
	check("pace: a hold doubles from 200 ms up to its limit", ok);
}

static uint32_t draw(uint32_t *seed)
{
	*seed = *seed * 1103515245 + 12345;
	return *seed >> 16;
}

/* The 32 that are due for longest, against a sort of all */
static void choice_of_32(void)
{
	enum { MANY = 100 };
	static struct zevpn_port_part parts[MANY];
	const struct zevpn_port_part *at[MANY];
	struct zevpn_port_loop loop = {};
	struct zevpn_port_ask ask;
	uint32_t seed = 1;
	bool ok = true;

	for (int round = 0; round < 20000; round++) {
		unsigned int n = draw(&seed) % (MANY + 1), order[MANY], due = 0;
		/* few different times: many are due as long as another */
		unsigned int times = 1 + draw(&seed) % 60;

		for (unsigned int i = 0; i < n; i++) {
			unsigned int place = due;

			parts[i].due = 1000 + draw(&seed) % times;
			at[i] = &parts[i];
			if (parts[i].due > 1040)
				continue;
			while (place > 0 && parts[order[place - 1]].due > parts[i].due) {
				order[place] = order[place - 1];
				place--;
			}
			order[place] = i;
			due++;
		}
		zevpn_port_next(&loop, at, n, 1040, &ask);
		ok = ok && ask.count == MIN(due, (unsigned int)ZEVPN_PORT_ASK_MAX);
		for (unsigned int i = 0; ok && i < ask.count; i++)
			ok = ask.which[i] == order[i];
	}
	check("choice: at most 32 ports, those due for longest, in that order", ok);
}

static struct world two_seen(void)
{
	static const enum outcome seen[PORTS] = { SAW_1, SAW_1 };
	struct world w = { .now = 1000 * SEC };

	do_make(&w, 0, true);
	do_make(&w, 1, true);
	do_ask(&w);
	do_answer(&w, seen, 0, 2 * MS);
	return w;
}

static void finish(const char *name, bool ok)
{
	if (broken)
		printf("%s\n", broken);
	check(name, ok && !broken);
	broken = NULL;
}

static void sequences(void)
{
	static const enum outcome none[PORTS] = { UNREACHED, UNREACHED };
	static const enum outcome first[PORTS] = { SAW_1, UNREACHED };
	static const enum outcome fail[PORTS] = { FAILED, FAILED };
	static const enum outcome seen[PORTS] = { SAW_1, SAW_1 };
	struct world w = two_seen();
	int64_t start = w.now, sent;
	bool ok;

	/* a message every 50 ms does not move the look away */
	do_bell(&w, 0);
	sent = w.part[0].due;
	for (int i = 0; i < 4 && w.now < sent; i++) {
		w.now += 50 * MS;
		if (w.now <= sent)
			do_bell(&w, 0);
		check_world(&w);
	}
	ok = w.part[0].due == sent && sent <= start + 100 * MS;
	finish("sequence: a port that rings every 50 ms is asked 100 ms after it was", ok);

	/* the timer was for 30 s, a message moves it */
	w = two_seen();
	{
		struct zevpn_port_ask ask;
		unsigned int at[PORTS];

		ask_code(&w, &ask, at);
		ok = ask.count == 0 && ask.at == w.sent + 30 * SEC;
		w.now += 1 * SEC;
		do_bell(&w, 0);
		ask_code(&w, &ask, at);
		ok = ok && ask.count == 1 && at[ask.which[0]] == 0;
	}
	check_world(&w);
	finish("sequence: a message makes a port due that had 29 s left", ok);

	/* B was named and not reached. A rings behind it: B goes first */
	w = two_seen();
	w.now += 200 * MS;
	do_bell(&w, 0);
	do_bell(&w, 1);
	do_ask(&w);
	ok = w.names == 2;
	do_bell(&w, 0);
	do_answer(&w, first, 0, 5 * MS);
	check_world(&w);
	w.now += 200 * MS;
	do_ask(&w);
	ok = ok && w.names == 2 && w.name[0].ifindex == 2;
	finish("sequence: a port that was not reached keeps its place", ok);

	/* new attachments behind each other do not pass a port that is due */
	w = two_seen();
	w.now += 40 * SEC;
	do_make(&w, 0, true);
	do_ask(&w);
	ok = w.names == 2 && w.name[0].ifindex == 2 && w.name[1].ifindex == 1;
	finish("sequence: a new part goes behind a port that has been due for longer", ok);

	/* the doubt stands while the question is out */
	w = two_seen();
	do_bell(&w, 0);
	do_ask(&w);
	check_world(&w);
	ok = w.part[0].why == ZEVPN_PORT_WHY_BELL;
	do_answer(&w, seen, 0, 2 * MS);
	ok = ok && w.part[0].why == ZEVPN_PORT_WHY_NONE;
	finish("sequence: sending a question does not end the doubt, its answer does", ok);

	/* a hold is of the attachment */
	w = two_seen();
	do_bell(&w, 0);
	do_ask(&w);
	do_answer(&w, fail, 0, 2 * MS);
	ok = w.part[0].hold == 200 * MS && w.part[0].seen;
	do_make(&w, 0, true);
	ok = ok && w.part[0].hold == 0 && w.part[0].due == w.now && !w.part[0].seen;
	check_world(&w);
	finish("sequence: a new attachment is not seen yet, without a hold and due now", ok);

	/* five failures, one success, a failure: the hold begins anew */
	w = two_seen();
	do_bell(&w, 0);
	ok = true;
	for (int i = 0; i < 5; i++) {
		static const int64_t holds[] = { 200, 400, 800, 1000, 1000 };

		do_ask(&w);
		do_answer(&w, fail, 0, 2 * MS);
		check_world(&w);
		do_bell(&w, 0);
		ok = ok && w.part[0].hold == holds[i] * MS &&
		     w.part[0].due == w.now + holds[i] * MS;
	}
	do_ask(&w);
	do_answer(&w, seen, 0, 2 * MS);
	ok = ok && w.part[0].hold == 0;
	do_bell(&w, 0);
	do_ask(&w);
	do_answer(&w, fail, 0, 2 * MS);
	ok = ok && w.part[0].hold == 200 * MS;
	check_world(&w);
	finish("sequence: a hold doubles, stops at a second, ignores messages and ends", ok);

	/* the part goes and comes back with the same numbers: no answer for it */
	w = two_seen();
	do_bell(&w, 0);
	do_ask(&w);
	{
		struct zevpn_port_id id = w.part[0].id;

		do_make(&w, 0, false);
		ok = id.attachment == w.part[0].id.attachment && !w.part[0].in_question;
	}
	do_answer(&w, seen, 0, 2 * MS);
	ok = ok && !w.part[0].seen && !w.loop.open;
	check_world(&w);
	finish("sequence: a part made anew under the same numbers gets no old answer", ok);

	/* A moved, B stays, no port was read: the hold is B's alone */
	w = two_seen();
	w.now += 200 * MS;
	do_bell(&w, 0);
	do_bell(&w, 1);
	do_ask(&w);
	ok = w.names == 2;
	do_make(&w, 0, true);
	do_answer(&w, none, 15 * SEC, 0);
	ok = ok && w.part[0].hold == 0 && w.part[0].why == ZEVPN_PORT_WHY_NONE &&
	     w.part[1].hold == 200 * MS && w.part[1].why == ZEVPN_PORT_WHY_NOT_READ;
	check_world(&w);
	finish("sequence: a question without a read holds only the parts it named", ok);

	/* all its ports are gone: it still ends, and the next one goes out */
	w = two_seen();
	do_bell(&w, 0);
	do_ask(&w);
	do_end(&w, 0);
	do_answer(&w, seen, 0, 2 * MS);
	do_bell(&w, 1);
	ok = !w.loop.open && do_ask(&w) && w.names == 1 && w.name[0].ifindex == 2;
	finish("sequence: a question whose port is gone ends with its answer", ok);

	/* 15 s in a queue are no read time, 2 ms of reads give a pause of 8 */
	w = two_seen();
	w.now += 200 * MS;
	do_bell(&w, 0);
	do_ask(&w);
	do_answer(&w, seen, 15 * SEC, 2 * MS);
	ok = w.loop.next == w.now + 8 * MS;
	finish("sequence: the time in a queue gives no pause, the reads do", ok);

	/* shutting down: nothing is asked, an answer still ends its question */
	w = two_seen();
	do_bell(&w, 0);
	do_ask(&w);
	w.stopped = w.loop.stopped = true;
	do_answer(&w, seen, 0, 2 * MS);
	do_bell(&w, 0);
	w.now += 60 * SEC;
	ok = !w.loop.open && !do_ask(&w);
	check_world(&w);
	finish("sequence: no question goes out once zebra is shutting down", ok);
}

void loop_checks(void)
{
	pace_table();
	choice_of_32();
	walk_all();
	sequences();
}
