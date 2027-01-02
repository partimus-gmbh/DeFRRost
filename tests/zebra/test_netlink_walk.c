// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The read of a whole kernel table in turns (zebra/netlink_walk.c): every order
 * of up to DEPTH events, each failure as one that can pass and one that cannot,
 * against a model of the kernel's side of the socket. And every order of
 * changes of a small table, of what zebra hears of them, of the rows that are
 * read and of the rows that are handed on.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/netlink_walk.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- the turns ---- */

#define DEPTH 9
#define ERR   (-EIO)

/* What the socket and the buffer hold, as the driver of the read has it */
struct model {
	bool running;	    /* the kernel has a dump on the socket */
	unsigned int asked; /* requests */
	unsigned int whole; /* dumps that ended whole */
	bool went;	    /* a row left since the last request */
	bool given;	    /* rows went to zebra */
	int err;	    /* the last failure's */
};

static struct {
	bool one_dump, only_whole, bound, misplaced, second, ends_err, ends_ok, no_retry;
} holds;

/* The event is one the driver can have in this state */
static bool in_place(enum netlink_walk_state state, enum netlink_walk_event ev)
{
	switch (ev) {
	case NETLINK_WALK_EV_BEGIN:
		return state == NETLINK_WALK_OVER;
	case NETLINK_WALK_EV_ASKED:
	case NETLINK_WALK_EV_NOT_ASKED:
		return state == NETLINK_WALK_ASK;
	case NETLINK_WALK_EV_WHOLE:
	case NETLINK_WALK_EV_FAILED:
	case NETLINK_WALK_EV_BROKEN:
		return state == NETLINK_WALK_TAKE;
	case NETLINK_WALK_EV_ROW_WENT:
		return state == NETLINK_WALK_TAKE || state == NETLINK_WALK_LISTEN;
	case NETLINK_WALK_EV_LISTENED:
		return state == NETLINK_WALK_LISTEN;
	case NETLINK_WALK_EV_SETTLED:
		return state == NETLINK_WALK_SETTLE;
	case NETLINK_WALK_EV_GIVEN:
		return state == NETLINK_WALK_GIVE;
	case NETLINK_WALK_EV_MAX:
		break;
	}
	return false;
}

static void model_step(struct model *m, enum netlink_walk_event ev)
{
	switch (ev) {
	case NETLINK_WALK_EV_BEGIN:
		*m = (struct model){};
		break;
	case NETLINK_WALK_EV_ASKED:
		m->asked++;
		m->running = true;
		m->went = false;
		break;
	case NETLINK_WALK_EV_NOT_ASKED:
		m->asked++;
		m->err = ERR;
		break;
	case NETLINK_WALK_EV_WHOLE:
		m->running = false;
		m->whole++;
		break;
	case NETLINK_WALK_EV_FAILED:
		m->running = false;
		m->err = ERR;
		break;
	case NETLINK_WALK_EV_BROKEN:
		m->err = ERR;
		break;
	case NETLINK_WALK_EV_SETTLED:
		m->running = false;
		break;
	case NETLINK_WALK_EV_LISTENED:
		break;
	case NETLINK_WALK_EV_GIVEN:
		m->given = true;
		break;
	case NETLINK_WALK_EV_ROW_WENT:
		m->went = true;
		break;
	case NETLINK_WALK_EV_MAX:
		break;
	}
}

static bool can_fail(enum netlink_walk_event ev)
{
	return ev == NETLINK_WALK_EV_NOT_ASKED || ev == NETLINK_WALK_EV_FAILED ||
	       ev == NETLINK_WALK_EV_BROKEN || ev == NETLINK_WALK_EV_SETTLED;
}

static void look(const struct netlink_walk *walk, const struct model *m)
{
	if (walk->state == NETLINK_WALK_ASK && m->running)
		holds.one_dump = false;
	if ((walk->state == NETLINK_WALK_TAKE || walk->state == NETLINK_WALK_SETTLE) != m->running)
		holds.one_dump = false;
	if (walk->state == NETLINK_WALK_GIVE && !m->whole)
		holds.only_whole = false;
	if (walk->asked > walk->most || m->asked != walk->asked)
		holds.bound = false;
	if (m->whole > 2)
		holds.second = false;
	if (walk->state == NETLINK_WALK_OVER && m->asked) {
		if (m->given ? walk->err != 0 : walk->err != ERR)
			holds.ends_err = false;
		if (!m->given && m->whole)
			holds.ends_ok = false;
	}
}

static void every_order(struct netlink_walk walk, struct model m, unsigned int depth)
{
	if (depth == DEPTH)
		return;
	for (enum netlink_walk_event ev = 0; ev < NETLINK_WALK_EV_MAX; ev++)
		for (int pass = 0; pass <= (can_fail(ev) ? 1 : 0); pass++) {
			struct netlink_walk next = walk;
			struct model after = m;
			bool placed = in_place(walk.state, ev);

			netlink_walk_step(&next, ev, ERR, pass);
			if (!placed) {
				if (memcmp(&next, &walk, sizeof(walk)))
					holds.misplaced = false;
				continue;
			}
			model_step(&after, ev);
			look(&next, &after);
			/* the first whole dump: a second one for a row that went, and for nothing else */
			if (ev == NETLINK_WALK_EV_LISTENED &&
			    (next.state == NETLINK_WALK_ASK) !=
				    (m.went && m.whole == 1 && m.asked < walk.most))
				holds.second = false;
			/* what the kernel told before the dump's end may be on its way */
			if (ev == NETLINK_WALK_EV_WHOLE &&
			    next.state != (m.whole ? NETLINK_WALK_GIVE : NETLINK_WALK_LISTEN))
				holds.second = false;
			if (can_fail(ev) && ev != NETLINK_WALK_EV_BROKEN && !pass &&
			    next.state == NETLINK_WALK_ASK)
				holds.no_retry = false;
			if (can_fail(ev) && ev != NETLINK_WALK_EV_BROKEN && pass && !m.whole &&
			    (next.state == NETLINK_WALK_ASK) != (after.asked < walk.most))
				holds.no_retry = false;
			every_order(next, after, depth + 1);
		}
}

static void turns(void)
{
	memset(&holds, true, sizeof(holds));
	for (unsigned int most = 1; most <= 3; most++)
		every_order((struct netlink_walk){ .most = most }, (struct model){}, 0);
	check("every order: a dump is asked for only when none is on the socket", holds.one_dump);
	check("every order: rows are handed on only when a dump ended whole", holds.only_whole);
	check("every order: no more dumps than allowed", holds.bound);
	check("every order: an event out of its place changes nothing", holds.misplaced);
	check("every order: a second dump for a row that went, no third", holds.second);
	check("every order: the end has the last error, or none and the rows", holds.ends_err);
	check("every order: a whole dump is not lost by a second one that fails", holds.ends_ok);
	check("every order: a failure that can pass is asked again, another one is not",
	      holds.no_retry);
}

/* A kernel that fails each dump, and a table that never stands still */
static void it_ends(void)
{
	struct netlink_walk walk = { .most = 10 };
	unsigned int asked = 0, turn;

	netlink_walk_step(&walk, NETLINK_WALK_EV_BEGIN, 0, false);
	for (turn = 0; turn < 100 && walk.state != NETLINK_WALK_OVER; turn++) {
		if (walk.state == NETLINK_WALK_ASK) {
			asked++;
			netlink_walk_step(&walk, NETLINK_WALK_EV_ASKED, 0, false);
		} else if (walk.state == NETLINK_WALK_TAKE)
			netlink_walk_step(&walk, NETLINK_WALK_EV_BROKEN, ERR, true);
		else
			netlink_walk_step(&walk, NETLINK_WALK_EV_SETTLED, 0, true);
	}
	check("ten dumps that fail are the end", asked == 10 && walk.err == ERR && !walk.whole);

	netlink_walk_step(&walk, NETLINK_WALK_EV_BEGIN, 0, false);
	for (asked = 0, turn = 0; turn < 100 && walk.state != NETLINK_WALK_OVER; turn++) {
		netlink_walk_step(&walk, NETLINK_WALK_EV_ROW_WENT, 0, false);
		if (walk.state == NETLINK_WALK_ASK) {
			asked++;
			netlink_walk_step(&walk, NETLINK_WALK_EV_ASKED, 0, false);
		} else if (walk.state == NETLINK_WALK_TAKE)
			netlink_walk_step(&walk, NETLINK_WALK_EV_WHOLE, 0, false);
		else if (walk.state == NETLINK_WALK_LISTEN)
			netlink_walk_step(&walk, NETLINK_WALK_EV_LISTENED, 0, false);
		else
			netlink_walk_step(&walk, NETLINK_WALK_EV_GIVEN, 0, false);
	}
	check("a table that loses rows all the time is dumped twice", asked == 2 && !walk.err);
}

/* ---- a dump, and rows that change under it ---- */

/*
 * A table of places, a dump that goes on where it was by counting rows, and
 * who reads it. The rows stand from 0 to n - 1, a new one goes to the front.
 */
#define KEYS	3
#define CHANGES 3
#define VALUES	3 /* 0: no row */

struct rules {
	bool one_dump;	  /* and a row that left is of no interest */
	bool own_go;	  /* zebra's own writes go out during the first dump too */
	bool rows_behind; /* words do not wait for the rows */
};

/* A read in one go: the kernel changes the table under it as well, zebra does not */
static const struct rules in_one_go = { .one_dump = true };

struct word {
	int key, value;
};

struct world {
	const struct rules *rules;
	struct netlink_walk walk;
	struct word table[KEYS + CHANGES];
	int n, at; /* the rows, the kernel's place in them */
	struct word writes[CHANGES], told[CHANGES];
	int n_writes, n_told, heard; /* own ones that wait, the kernel's words */
	int read[KEYS];		     /* the newest row that was read, 0: none */
	int zebra[KEYS];	     /* the last it was told, 0: no row */
};

static int row_of(const struct world *w, int key)
{
	for (int i = 0; i < w->n; i++)
		if (w->table[i].key == key)
			return i;
	return -1;
}

/* The row of the key gets the value, or a row that is none, or it goes */
static void change(struct world *w, struct word to)
{
	int i = row_of(w, to.key);

	if (i < 0 && !to.value)
		return;
	w->told[w->n_told++] = to;
	if (i >= 0 && to.value) {
		w->table[i].value = to.value;
	} else if (i >= 0) {
		w->n--;
		memmove(&w->table[i], &w->table[i + 1], (w->n - i) * sizeof(w->table[0]));
	} else {
		memmove(&w->table[1], &w->table[0], w->n * sizeof(w->table[0]));
		w->table[0] = to;
		w->n++;
	}
}

static void write_own(struct world *w, struct word to)
{
	if (!w->rules->own_go && netlink_walk_still(&w->walk))
		w->writes[w->n_writes++] = to;
	else
		change(w, to);
}

static void hear(struct world *w)
{
	while (w->heard < w->n_told) {
		struct word word = w->told[w->heard++];

		if (!word.value && !w->rules->one_dump)
			netlink_walk_step(&w->walk, NETLINK_WALK_EV_ROW_WENT, 0, false);
		if (w->rules->rows_behind)
			w->zebra[word.key] = word.value;
	}
}

/* One turn of the read, as its driver does it, and what is done between two */
static void turn(struct world *w)
{
	switch (w->walk.state) {
	case NETLINK_WALK_ASK:
		w->at = 0;
		netlink_walk_step(&w->walk, NETLINK_WALK_EV_ASKED, 0, false);
		break;
	case NETLINK_WALK_TAKE:
		if (w->at < w->n) {
			w->read[w->table[w->at].key] = w->table[w->at].value;
			w->at++;
		} else {
			netlink_walk_step(&w->walk, NETLINK_WALK_EV_WHOLE, 0, false);
		}
		break;
	case NETLINK_WALK_LISTEN:
		netlink_walk_step(&w->walk, NETLINK_WALK_EV_LISTENED, 0, false);
		break;
	case NETLINK_WALK_GIVE:
		for (int key = 0; key < KEYS; key++)
			if (w->read[key])
				w->zebra[key] = w->read[key];
		netlink_walk_step(&w->walk, NETLINK_WALK_EV_GIVEN, 0, false);
		break;
	case NETLINK_WALK_SETTLE:
	case NETLINK_WALK_PAUSE:
	case NETLINK_WALK_OVER:
		break;
	}
	hear(w);
	for (int i = 0; !netlink_walk_still(&w->walk) && i < w->n_writes; i++)
		change(w, w->writes[i]);
	if (!netlink_walk_still(&w->walk))
		w->n_writes = 0;
}

static struct seen {
	unsigned int orders, wrong, passed_over, passed_over_alone;
} seen;

/* At the end: a word that waited is the last one of its key */
static unsigned int look_at(struct world *w)
{
	unsigned int missing = 0;

	hear(w);
	for (int i = 0; !w->rules->rows_behind && i < w->n_told; i++)
		w->zebra[w->told[i].key] = w->told[i].value;
	for (int key = 0; key < KEYS; key++) {
		int i = row_of(w, key);

		if (i >= 0 && !w->zebra[key])
			missing |= 1 << key;
		else if (w->zebra[key] != (i < 0 ? 0 : w->table[i].value))
			seen.wrong++;
	}
	return missing;
}

/* The read under its rules, and one in one go beside it that is given the same */
static void every_mix(struct world w, struct world base, int changes)
{
	if (w.walk.state == NETLINK_WALK_OVER) {
		unsigned int missing = look_at(&w), base_missing;
		unsigned int wrong = seen.wrong;

		base_missing = look_at(&base);
		seen.wrong = wrong;
		seen.orders++;
		seen.passed_over += missing != 0;
		seen.passed_over_alone += (missing & ~base_missing) != 0;
		return;
	}
	for (int c = 0; changes < CHANGES && c < 2 * KEYS * VALUES; c++) {
		struct word to = { .key = c / 2 / VALUES, .value = c / 2 % VALUES };
		struct world n = w, nb = base;

		if (c % 2) {
			write_own(&n, to);
			write_own(&nb, to);
		} else {
			if (to.value ==
			    (row_of(&w, to.key) < 0 ? 0 : w.table[row_of(&w, to.key)].value))
				continue;
			change(&n, to);
			change(&nb, to);
		}
		every_mix(n, nb, changes + 1);
	}
	turn(&w);
	turn(&base);
	every_mix(w, base, changes);
}

static struct seen under(const struct rules *rules)
{
	memset(&seen, 0, sizeof(seen));
	for (int n = 0; n <= KEYS; n++) {
		struct world w = { .rules = rules, .walk.most = 10, .n = n }, base;

		for (int i = 0; i < n; i++)
			w.table[i] = (struct word){ i, 1 };
		netlink_walk_step(&w.walk, NETLINK_WALK_EV_BEGIN, 0, false);
		base = w;
		base.rules = &in_one_go;
		every_mix(w, base, 0);
	}
	return seen;
}

static void mixes(void)
{
	static const struct rules in_turns, behind = { .rows_behind = true },
					    own_go = { .own_go = true };
	const struct seen turns = under(&in_turns), one_go = under(&in_one_go);

	printf("of %u orders a row is passed over in %u, by a read in one go in %u\n",
	       turns.orders, turns.passed_over, one_go.passed_over);
	check("every mix: zebra ends with no row that the kernel has not", !turns.wrong);
	check("every mix: with the rows behind the words it would", under(&behind).wrong);
	check("every mix: no row is passed over that a read in one go has",
	      !turns.passed_over_alone);
	check("every mix: fewer are passed over than by a read in one go",
	      turns.passed_over < one_go.passed_over);
	check("every mix: with zebra's own writes during the first dump others would be",
	      under(&own_go).passed_over_alone);
}

/* ---- rows without room ---- */

#define ROOM  2 /* so many may wait when rows go on */
#define ROWS  5
#define BATCH 2

struct crowd {
	struct netlink_walk walk;
	int given, waiting, taken;
};

static bool room_kept, moved_without, ends_with;

/* Every order of turns of the read and of rows that are taken, up to the end or a stop */
static void every_crowd(struct crowd c, int depth)
{
	bool room = c.waiting < ROOM;
	struct crowd n = c;

	/* from here on all are taken: the read comes to its end, and so does a stopped one */
	while (n.walk.state != NETLINK_WALK_OVER) {
		if (netlink_walk_next(&n.walk, true) != NETLINK_WALK_GIVE)
			ends_with = false;
		n.given = MIN(n.given + BATCH, ROWS);
		if (n.given == ROWS)
			netlink_walk_step(&n.walk, NETLINK_WALK_EV_GIVEN, 0, false);
	}
	if (!depth || c.walk.state == NETLINK_WALK_OVER)
		return;
	n = c;
	if (netlink_walk_next(&c.walk, room) == NETLINK_WALK_GIVE) {
		int batch = MIN(BATCH, ROWS - n.given);

		if (!room)
			moved_without = true;
		n.given += batch;
		n.waiting += batch;
		if (n.waiting > ROOM - 1 + BATCH)
			room_kept = false;
		if (n.given == ROWS)
			netlink_walk_step(&n.walk, NETLINK_WALK_EV_GIVEN, 0, false);
		every_crowd(n, depth - 1);
	} else if (room) {
		ends_with = false;
	}
	if (c.waiting) {
		c.waiting--;
		c.taken++;
		every_crowd(c, depth - 1);
	}
}

static void crowds(void)
{
	static const enum netlink_walk_state states[] = {
		NETLINK_WALK_OVER,   NETLINK_WALK_ASK,	  NETLINK_WALK_TAKE,
		NETLINK_WALK_LISTEN, NETLINK_WALK_SETTLE, NETLINK_WALK_GIVE,
	};
	struct crowd c = { .walk = { .state = NETLINK_WALK_GIVE, .most = 1, .whole = true } };
	bool only_rows = true;

	for (unsigned int i = 0; i < array_size(states); i++) {
		const struct netlink_walk walk = { .state = states[i] };

		only_rows = only_rows && netlink_walk_next(&walk, true) == states[i] &&
			    netlink_walk_next(&walk, false) == (states[i] == NETLINK_WALK_GIVE
									? NETLINK_WALK_PAUSE
									: states[i]);
	}
	check("without room only rows wait, the dump goes on", only_rows);
	room_kept = ends_with = true;
	moved_without = false;
	every_crowd(c, 2 * ROWS + 2);
	check("every crowd: no row goes on without room", !moved_without);
	check("every crowd: what waits for zebra has a bound", room_kept);
	check("every crowd: the read ends when there is room", ends_with);
}

int main(void)
{
	turns();
	it_ends();
	mixes();
	crowds();
	return failed;
}
