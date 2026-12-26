// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a row on a VXLAN device says and when to look for leftovers, without
 * I/O: every row against every wish, every event in every state of the look,
 * and every order of six events. The decisions are held against tables written
 * by hand, and each planted fault has to break the walk that is there for it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/memory.h"
#include "lib/printfrr.h"

#include "zebra/zebra_evpn_fdb_look.h"

/* the memory group of the rows, zebra/main.c has it in zebra */
DEFINE_MGROUP(ZEBRA, "zebra");

static int failures;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		failures++;
}

/* ---- planted faults ---- */

enum fault {
	FAULT_NONE,
	/* what is heard */
	FAULT_ECHO_RINGS,
	FAULT_DELETE_DROPPED,
	FAULT_UNMARKED_RINGS,
	FAULT_LEFTOVER_RINGS_IN_START,
	FAULT_KNOWN_WAITS_FOR_THE_START,
	FAULT_FOREIGN_KEY_RINGS,
	FAULT_ONE_HALF_ALONE,
	FAULT_OVER_AN_ACCESS_ROW_DROPPED,
	FAULT_NO_OWN_PATH,
	FAULT_NO_STATE,
	/* the look */
	FAULT_START_ENDS_BY_WORD,
	FAULT_ONE_READ,
	FAULT_FAILED_IS_WHOLE,
	FAULT_ASKED_IN_A_READ_IS_LOST,
	FAULT_ASKED_IN_A_PAUSE_IS_LOST,
	FAULT_ASKED_BEHIND_THE_END_IS_LOST,
	FAULT_FOUND_IS_LOST,
	FAULT_FOUND_IS_KEPT,
	FAULT_NO_LAST_READ,
	FAULT_ASKED_SHORTENS_THE_PAUSE,
	FAULT_STOP_GOES_ON,
	/* the places */
	FAULT_PLACE_ASKS_FOR_NO_READ,
	FAULT_PLACE_ASKS_AGAIN,
	FAULT_MAX
};

static enum fault fault;

static enum zfdb_heard_ring heard(struct zfdb_heard h)
{
	enum zfdb_heard_ring ring;

	if (fault == FAULT_DELETE_DROPPED && h.row == ZFDB_HEARD_NO_ROW)
		return ZFDB_HEARD_NOTHING;
	if (fault == FAULT_OVER_AN_ACCESS_ROW_DROPPED && h.sent == ZFDB_HEARD_SENT_ACCESS)
		return ZFDB_HEARD_NOTHING;
	if (fault == FAULT_ECHO_RINGS && h.row == ZFDB_HEARD_AS_SENT)
		h.row = ZFDB_HEARD_MARKED;
	if (fault == FAULT_UNMARKED_RINGS && h.row == ZFDB_HEARD_UNMARKED)
		h.row = ZFDB_HEARD_MARKED;
	if (fault == FAULT_LEFTOVER_RINGS_IN_START)
		h.started = true;
	if (fault == FAULT_KNOWN_WAITS_FOR_THE_START)
		h.known = false;
	if (fault == FAULT_FOREIGN_KEY_RINGS)
		h.of_evpn = true;
	ring = zfdb_heard(&h);
	if (fault == FAULT_ONE_HALF_ALONE && ring == ZFDB_HEARD_BOTH_KEYS)
		return ZFDB_HEARD_KEY;
	return ring;
}

static enum zfdb_heard_row heard_dev_row(const struct zfdb_dev_row *row,
					 const struct zfdb_dev_wish *sent)
{
	struct zfdb_dev_row seen;

	if (!row)
		return zfdb_heard_dev_row(NULL, sent);
	seen = *row;
	if (fault == FAULT_NO_OWN_PATH)
		seen.own_path = false;
	if (fault == FAULT_NO_STATE)
		seen.state = seen.sticky ? ZFDB_DEV_ROW_STATIC : ZFDB_DEV_ROW_DYNAMIC;
	return zfdb_heard_dev_row(&seen, sent);
}

static enum zfdb_look_do step(struct zfdb_look *look, enum zfdb_look_event event)
{
	const struct zfdb_look before = *look;
	enum zfdb_look_do todo;

	if (event == ZFDB_LOOK_EV_ASKED) {
		if (fault == FAULT_START_ENDS_BY_WORD && look->state == ZFDB_LOOK_START)
			event = ZFDB_LOOK_EV_STARTED;
		if ((fault == FAULT_ASKED_IN_A_READ_IS_LOST && look->state == ZFDB_LOOK_READING) ||
		    (fault == FAULT_ASKED_IN_A_PAUSE_IS_LOST && look->state == ZFDB_LOOK_PAUSE) ||
		    (fault == FAULT_ASKED_BEHIND_THE_END_IS_LOST && look->state == ZFDB_LOOK_OVER))
			return ZFDB_LOOK_DO_NOTHING;
	}
	if (fault == FAULT_FOUND_IS_LOST && event == ZFDB_LOOK_EV_FOUND)
		return ZFDB_LOOK_DO_NOTHING;
	if (fault == FAULT_STOP_GOES_ON && event == ZFDB_LOOK_EV_STOP)
		return ZFDB_LOOK_DO_NOTHING;
	if (fault == FAULT_FAILED_IS_WHOLE && event == ZFDB_LOOK_EV_READ_FAILED)
		event = ZFDB_LOOK_EV_READ;
	if (event == ZFDB_LOOK_EV_READ && look->state == ZFDB_LOOK_READING) {
		if (fault == FAULT_ONE_READ && !look->reads && !look->asked)
			look->reads = 1;
		if (fault == FAULT_NO_LAST_READ && look->found && look->reads)
			look->reads = 1;
	}

	todo = zfdb_look_step(look, event);

	if (fault == FAULT_FOUND_IS_KEPT && todo == ZFDB_LOOK_DO_READ)
		look->found = before.found;
	if (fault == FAULT_ASKED_SHORTENS_THE_PAUSE && event == ZFDB_LOOK_EV_ASKED)
		look->pause = 0;
	return todo;
}

/* ---- walk 1: what is heard ---- */

static unsigned long cases;

/* Which rows ring, for each thing that was sent. O: both keys, only where asked for */
static const struct {
	enum zfdb_heard_sent sent;
	/* no row, as sent, marked, unmarked */
	const char *ring;
} heard_table[] = {
	{ ZFDB_HEARD_SENT_NET, "K-KK" },
	{ ZFDB_HEARD_SENT_ACCESS, "--KK" },
	{ ZFDB_HEARD_SENT_NO_ROW, "--K-" },
	{ ZFDB_HEARD_SENT_BY_NOBODY, "--O-" },
};

/* Of EVPN, known, started: when a marked row nobody has an object for rings */
static const char leftover_table[2][2][2] = {
	{ "--", "--" },
	{ "-B", "BB" },
};

static enum zfdb_heard_ring heard_wanted(const struct zfdb_heard *h)
{
	char ring = '?';

	for (unsigned int i = 0; i < array_size(heard_table); i++)
		if (heard_table[i].sent == h->sent)
			ring = heard_table[i].ring[h->row];
	if (ring == 'O')
		ring = leftover_table[h->of_evpn][h->known][h->started];
	assert(ring == '-' || ring == 'K' || ring == 'B');
	return ring == '-'   ? ZFDB_HEARD_NOTHING
	       : ring == 'K' ? ZFDB_HEARD_KEY
			     : ZFDB_HEARD_BOTH_KEYS;
}

/* The row against what was sent, wherever the MAC is and whenever it is */
static bool heard_in_each_situation(struct zfdb_heard h)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 8; bits++) {
		h.of_evpn = bits & 1;
		h.known = bits & 2;
		h.started = bits & 4;
		cases++;
		if (heard(h) == heard_wanted(&h))
			continue;
		if (fault == FAULT_NONE)
			printf("sent %d row %d evpn %d known %d started %d\n", h.sent, h.row,
			       h.of_evpn, h.known, h.started);
		ok = false;
	}
	return ok;
}

/* The bridge's rows too: here it is given what each says */
static bool walk_heard(void)
{
	bool ok = true;

	for (int sent = ZFDB_HEARD_SENT_BY_NOBODY; sent <= ZFDB_HEARD_SENT_ACCESS; sent++)
		for (int row = ZFDB_HEARD_NO_ROW; row <= ZFDB_HEARD_UNMARKED; row++)
			ok &= heard_in_each_situation(
				(struct zfdb_heard){ .sent = sent, .row = row });
	return ok;
}

static struct ipaddr address(uint8_t last)
{
	struct ipaddr ip = {};

	SET_IPADDR_V4(&ip);
	ip.ipaddr_v4.s_addr = htonl(0x0a000000 | last);
	return ip;
}

#define DESTINATIONS 5

/* none, two VTEPs and two groups */
static struct zfdb_dev_wish wish_to(int i)
{
	if (i == 1 || i == 2)
		return (struct zfdb_dev_wish){ .to = ZFDB_DEV_TO_ADDRESS, .vtep = address(i) };
	if (i > 2)
		return (struct zfdb_dev_wish){ .to = ZFDB_DEV_TO_GROUP, .group = 70000 + i };
	return (struct zfdb_dev_wish){};
}

/* A row of the device: each destination with each state, mark and path */
#define DEV_ROWS (DESTINATIONS * 3 * 2 * 2 * 2)

static struct zfdb_dev_row dev_row(int i)
{
	static const enum zfdb_dev_row_state states[] = { ZFDB_DEV_ROW_DYNAMIC,
							  ZFDB_DEV_ROW_STATIC, ZFDB_DEV_ROW_OTHER };
	struct zfdb_dev_wish to = wish_to(i % DESTINATIONS);
	struct zfdb_dev_row row = { .to = to.to, .vtep = to.vtep, .group = to.group };

	i /= DESTINATIONS;
	row.state = states[i % 3];
	i /= 3;
	row.extern_learn = i & 1;
	row.sticky = i & 2;
	row.own_path = i & 4;
	return row;
}

/* The one row that the kernel has behind a put of the wish */
static bool dev_row_of(const struct zfdb_dev_row *row, int wished, bool is_static)
{
	struct zfdb_dev_wish wish = wish_to(wished);

	return wished && row->to == wish.to && row->group == wish.group &&
	       !memcmp(&row->vtep, &wish.vtep, sizeof(wish.vtep)) &&
	       row->state == (is_static ? ZFDB_DEV_ROW_STATIC : ZFDB_DEV_ROW_DYNAMIC) &&
	       row->sticky == is_static && row->extern_learn == !is_static && !row->own_path;
}

/* Every row of the device against every wish that was sent */
static bool walk_dev_rows(void)
{
	bool ok = true;

	/* the last one: there is no object */
	for (int w = 0; w <= 2 * DESTINATIONS; w++) {
		int wished = w < 2 * DESTINATIONS ? w % DESTINATIONS : 0;
		struct zfdb_dev_wish wish = wish_to(wished);
		const struct zfdb_dev_wish *sent = w < 2 * DESTINATIONS ? &wish : NULL;

		wish.is_static = w >= DESTINATIONS;
		for (int r = 0; r <= DEV_ROWS; r++) {
			struct zfdb_dev_row row = dev_row(r % DEV_ROWS);
			const struct zfdb_dev_row *told = r < DEV_ROWS ? &row : NULL;
			enum zfdb_heard_sent sent_wanted = !sent    ? ZFDB_HEARD_SENT_BY_NOBODY
							   : wished ? ZFDB_HEARD_SENT_NET
								    : ZFDB_HEARD_SENT_NO_ROW;
			enum zfdb_heard_row row_wanted;
			struct zfdb_heard h = { .sent = zfdb_heard_dev_sent(sent),
						.row = heard_dev_row(told, sent) };

			if (!told)
				row_wanted = ZFDB_HEARD_NO_ROW;
			else if (dev_row_of(&row, wished, wish.is_static))
				row_wanted = ZFDB_HEARD_AS_SENT;
			else
				row_wanted = row.extern_learn || row.sticky ? ZFDB_HEARD_MARKED
									    : ZFDB_HEARD_UNMARKED;
			if (h.sent != sent_wanted || h.row != row_wanted) {
				if (fault == FAULT_NONE)
					printf("wish %d row %d: sent %d row %d\n", w, r, h.sent,
					       h.row);
				ok = false;
			}
			ok &= heard_in_each_situation(h);
		}
	}
	return ok;
}

/* ---- walk 2: the look ---- */

#define ANY (-1)

/*
 * What an event leads to. reads: 0, or + for one more, or = for as many as
 * before. The first line that fits counts, and what has none changes nothing.
 */
static const struct {
	int state, event;
	/* the reads so far, and what happened during this one */
	int reads, found, asked;
	enum zfdb_look_state next;
	char next_reads;
	enum zfdb_look_do todo;
} look_table[] = {
	{ ZFDB_LOOK_START, ZFDB_LOOK_EV_STARTED, ANY, ANY, ANY, ZFDB_LOOK_READING, '=',
	  ZFDB_LOOK_DO_READ },

	{ ZFDB_LOOK_READING, ZFDB_LOOK_EV_READ, ANY, ANY, true, ZFDB_LOOK_PAUSE, '0',
	  ZFDB_LOOK_DO_PAUSE },
	{ ZFDB_LOOK_READING, ZFDB_LOOK_EV_READ, 0, ANY, false, ZFDB_LOOK_PAUSE, '+',
	  ZFDB_LOOK_DO_PAUSE },
	{ ZFDB_LOOK_READING, ZFDB_LOOK_EV_READ, 1, true, false, ZFDB_LOOK_PAUSE, '+',
	  ZFDB_LOOK_DO_PAUSE },
	{ ZFDB_LOOK_READING, ZFDB_LOOK_EV_READ, 2, true, false, ZFDB_LOOK_PAUSE, '+',
	  ZFDB_LOOK_DO_PAUSE },
	{ ZFDB_LOOK_READING, ZFDB_LOOK_EV_READ, ANY, ANY, false, ZFDB_LOOK_OVER, '+',
	  ZFDB_LOOK_DO_NOTHING },
	{ ZFDB_LOOK_READING, ZFDB_LOOK_EV_READ_FAILED, ANY, ANY, true, ZFDB_LOOK_PAUSE, '0',
	  ZFDB_LOOK_DO_PAUSE },
	{ ZFDB_LOOK_READING, ZFDB_LOOK_EV_READ_FAILED, ANY, ANY, false, ZFDB_LOOK_PAUSE, '=',
	  ZFDB_LOOK_DO_PAUSE },

	{ ZFDB_LOOK_PAUSE, ZFDB_LOOK_EV_ASKED, ANY, ANY, ANY, ZFDB_LOOK_PAUSE, '0',
	  ZFDB_LOOK_DO_NOTHING },
	{ ZFDB_LOOK_PAUSE, ZFDB_LOOK_EV_PAUSE_ENDS, ANY, ANY, ANY, ZFDB_LOOK_READING, '=',
	  ZFDB_LOOK_DO_READ },

	{ ZFDB_LOOK_OVER, ZFDB_LOOK_EV_ASKED, ANY, ANY, ANY, ZFDB_LOOK_PAUSE, '0',
	  ZFDB_LOOK_DO_PAUSE },

	{ ANY, ZFDB_LOOK_EV_STOP, ANY, ANY, ANY, ZFDB_LOOK_OVER, '=', ZFDB_LOOK_DO_NOTHING },
};

static bool fits(int want, int have)
{
	return want == ANY || want == have;
}

/* Seconds, each pause behind the one before. None: the look was over */
static uint8_t pause_behind(uint8_t pause)
{
	static const uint8_t pauses[] = { 0, 1, 2, 4, 8, 10, 10 };

	for (unsigned int i = 0; i + 1 < array_size(pauses); i++)
		if (pauses[i] == pause)
			return pauses[i + 1];
	return 0;
}

static struct zfdb_look look_wanted(const struct zfdb_look *look, enum zfdb_look_event event,
				    enum zfdb_look_do *todo)
{
	struct zfdb_look next = *look;
	bool found = false;

	*todo = ZFDB_LOOK_DO_NOTHING;
	for (unsigned int i = 0; i < array_size(look_table); i++) {
		if (!fits(look_table[i].state, look->state) || look_table[i].event != (int)event ||
		    !fits(look_table[i].reads, look->reads) ||
		    !fits(look_table[i].found, look->found) ||
		    !fits(look_table[i].asked, look->asked))
			continue;
		found = true;
		*todo = look_table[i].todo;
		next.state = look_table[i].next;
		if (look_table[i].next_reads != '=')
			next.reads = look_table[i].next_reads == '+' ? look->reads + 1 : 0;
		break;
	}
	if (look->state == ZFDB_LOOK_READING && next.state == ZFDB_LOOK_READING) {
		next.found |= event == ZFDB_LOOK_EV_FOUND;
		next.asked |= event == ZFDB_LOOK_EV_ASKED;
	} else if (*todo == ZFDB_LOOK_DO_READ) {
		next.found = next.asked = false;
	}
	if (*todo == ZFDB_LOOK_DO_PAUSE)
		next.pause = pause_behind(look->pause);
	else if (found && next.state == ZFDB_LOOK_OVER)
		next.pause = 0;
	return next;
}

static bool look_same(const struct zfdb_look *a, const struct zfdb_look *b)
{
	return a->state == b->state && a->reads == b->reads && a->found == b->found &&
	       a->asked == b->asked && a->pause == b->pause;
}

/* An event against the table */
static bool step_as_written(struct zfdb_look *look, enum zfdb_look_event event,
			    enum zfdb_look_do *todo)
{
	const struct zfdb_look before = *look;
	enum zfdb_look_do todo_wanted;
	struct zfdb_look wanted = look_wanted(look, event, &todo_wanted);

	*todo = step(look, event);
	if (*todo == todo_wanted && look_same(look, &wanted))
		return true;
	if (fault == FAULT_NONE)
		printf("state %d reads %d found %d asked %d pause %d: event %d, %d %d %d, do %d\n",
		       before.state, before.reads, before.found, before.asked, before.pause, event,
		       look->state, look->reads, look->pause, *todo);
	return false;
}

#define EVENTS (ZFDB_LOOK_EV_STOP + 1)

/* Each state, reachable or not, with each event */
static bool walk_look_states(void)
{
	bool ok = true;

	for (int state = ZFDB_LOOK_START; state <= ZFDB_LOOK_OVER; state++)
		for (int i = 0; i < ZFDB_LOOK_READS_MAX * 4 * (ZFDB_LOOK_PAUSE_MAX + 1); i++)
			for (int event = 0; event < EVENTS; event++) {
				struct zfdb_look look = {
					.state = state,
					.reads = i / 4 % ZFDB_LOOK_READS_MAX,
					.found = i & 1,
					.asked = i & 2,
					.pause = i / 4 / ZFDB_LOOK_READS_MAX,
				};
				enum zfdb_look_do todo;

				/* a length that no pause has */
				if (look.pause && !pause_behind(look.pause))
					continue;
				cases++;
				ok &= step_as_written(&look, event, &todo);
			}
	return ok;
}

/* What the order did, counted beside the look */
struct seen {
	bool started;
	bool stopped;
	bool read_is_out;
	/* a row was found while it is out, and somebody asked behind its begin */
	bool found;
	bool stale;
	/* whole reads that began behind the last who asked, or behind the start */
	unsigned int whole;
	/* the last of them found something */
	bool last_found;
	/* pauses since the look was over */
	unsigned int pauses;
};

/* What an event means for the counts, before the look hears of it */
static void count_event(struct seen *seen, enum zfdb_look_event event)
{
	switch (event) {
	case ZFDB_LOOK_EV_STARTED:
		if (!seen->started)
			seen->whole = 0;
		seen->started = true;
		break;
	case ZFDB_LOOK_EV_ASKED:
		seen->whole = 0;
		seen->stale = true;
		break;
	case ZFDB_LOOK_EV_FOUND:
		seen->found = true;
		break;
	case ZFDB_LOOK_EV_READ:
		if (seen->read_is_out && !seen->stale) {
			seen->whole++;
			seen->last_found = seen->found;
		}
		seen->read_is_out = false;
		break;
	case ZFDB_LOOK_EV_READ_FAILED:
		seen->read_is_out = false;
		break;
	case ZFDB_LOOK_EV_PAUSE_ENDS:
		break;
	case ZFDB_LOOK_EV_STOP:
		seen->started = seen->stopped = true;
		seen->read_is_out = false;
		break;
	}
}

/* One read at a time, and only when a pause or the start ends */
static bool read_holds(struct seen *seen, enum zfdb_look_event event)
{
	if (seen->read_is_out ||
	    (event != ZFDB_LOOK_EV_STARTED && event != ZFDB_LOOK_EV_PAUSE_ENDS))
		return false;
	seen->read_is_out = true;
	seen->found = seen->stale = false;
	return true;
}

/* Who asks makes the next pause no shorter, only the end of the look does */
static bool pause_holds(const struct zfdb_look *look, struct seen *seen, enum zfdb_look_state was)
{
	static const uint8_t lengths[] = { 1, 2, 4, 8, 10 };

	if (was == ZFDB_LOOK_OVER)
		seen->pauses = 0;
	seen->pauses++;
	return look->pause == lengths[MIN(seen->pauses, array_size(lengths)) - 1];
}

/*
 * The event with what must hold in each order, by the counts of the caller
 * alone. Events that cannot come are walked too, they change nothing.
 */
static bool step_holds(struct zfdb_look *look, struct seen *seen, enum zfdb_look_event event)
{
	enum zfdb_look_state was = look->state;
	enum zfdb_look_do todo;

	count_event(seen, event);
	todo = step(look, event);

	/* only its time or the stop ends the start */
	if (zfdb_look_started(look) != seen->started)
		return false;
	if (event == ZFDB_LOOK_EV_STOP)
		return look->state == ZFDB_LOOK_OVER && todo == ZFDB_LOOK_DO_NOTHING;
	if (todo == ZFDB_LOOK_DO_READ && !read_holds(seen, event))
		return false;
	if (seen->read_is_out != (look->state == ZFDB_LOOK_READING))
		return false;
	if ((todo == ZFDB_LOOK_DO_PAUSE) !=
	    (was != ZFDB_LOOK_PAUSE && look->state == ZFDB_LOOK_PAUSE))
		return false;
	if (todo == ZFDB_LOOK_DO_PAUSE && !pause_holds(look, seen, was))
		return false;
	/* it ends by itself behind two whole reads, and behind four at the latest */
	if (look->state == ZFDB_LOOK_OVER && was != ZFDB_LOOK_OVER &&
	    (seen->whole < ZFDB_LOOK_READS_MIN ||
	     (seen->last_found && seen->whole < ZFDB_LOOK_READS_MAX)))
		return false;
	return seen->whole <= ZFDB_LOOK_READS_MAX;
}

/* Nothing happens any more but what the look asked for: the reads end like this */
enum reads_end {
	READS_FIND_NOTHING,
	/* each finds something */
	READS_FIND,
	/* the first three fail */
	READS_FAIL_FIRST,
	READS_END_MAX,
};

static bool comes_to_its_end(struct zfdb_look look, struct seen seen, enum reads_end end)
{
	int fail = end == READS_FAIL_FIRST ? 3 : 0;

	if (!seen.started && !step_holds(&look, &seen, ZFDB_LOOK_EV_STARTED))
		return false;
	for (int i = 0; i < 40 && look.state != ZFDB_LOOK_OVER; i++) {
		bool ok;

		if (look.state == ZFDB_LOOK_PAUSE) {
			ok = step_holds(&look, &seen, ZFDB_LOOK_EV_PAUSE_ENDS);
		} else if (fail) {
			fail--;
			ok = step_holds(&look, &seen, ZFDB_LOOK_EV_READ_FAILED);
		} else {
			ok = (end != READS_FIND || step_holds(&look, &seen, ZFDB_LOOK_EV_FOUND)) &&
			     step_holds(&look, &seen, ZFDB_LOOK_EV_READ);
		}
		if (!ok)
			return false;
	}
	return look.state == ZFDB_LOOK_OVER && (seen.stopped || seen.whole >= 2);
}

#define LOOKS ((ZFDB_LOOK_OVER + 1) * (ZFDB_LOOK_READS_MAX + 1) * 4 * (ZFDB_LOOK_PAUSE_MAX + 1))

static bool reached[LOOKS];
static unsigned long orders;

static void reach(const struct zfdb_look *look)
{
	unsigned int i = look->state;

	assert(look->reads <= ZFDB_LOOK_READS_MAX && look->pause <= ZFDB_LOOK_PAUSE_MAX);
	i = i * (ZFDB_LOOK_READS_MAX + 1) + look->reads;
	i = i * 4 + look->found + 2 * look->asked;
	i = i * (ZFDB_LOOK_PAUSE_MAX + 1) + look->pause;
	reached[i] = true;
}

/* Every order of so many events. The other way round has to give the same numbers */
static bool walk_look_orders(struct zfdb_look look, struct seen seen, int left, bool reverse)
{
	bool ok = true;

	reach(&look);
	if (!left) {
		orders++;
		for (int end = 0; end < READS_END_MAX; end++)
			ok &= comes_to_its_end(look, seen, end);
		return ok;
	}
	for (int i = 0; i < EVENTS; i++) {
		struct zfdb_look next = look;
		struct seen next_seen = seen;

		if (!step_holds(&next, &next_seen, reverse ? EVENTS - 1 - i : i)) {
			ok = false;
			continue;
		}
		ok &= walk_look_orders(next, next_seen, left - 1, reverse);
	}
	return ok;
}

static unsigned int count_reached(void)
{
	unsigned int n = 0;

	for (int i = 0; i < LOOKS; i++)
		n += reached[i];
	return n;
}

/* As many as follow from each other, whatever comes: a depth of its own, no orders */
static bool walk_look_reachable(bool reverse, unsigned int *states)
{
	static struct zfdb_look todo[LOOKS];
	unsigned int first = 0, last = 0;
	bool ok = true;

	memset(reached, 0, sizeof(reached));
	reach(&(struct zfdb_look){});
	todo[last++] = (struct zfdb_look){};
	while (first < last) {
		/* the oldest first, or the newest */
		struct zfdb_look look = reverse ? todo[--last] : todo[first++];

		for (int i = 0; i < EVENTS; i++) {
			struct zfdb_look next = look;
			unsigned int before = count_reached();
			enum zfdb_look_do what;

			ok &= step_as_written(&next, reverse ? EVENTS - 1 - i : i, &what);
			reach(&next);
			if (count_reached() == before)
				continue;
			assert(last < LOOKS);
			todo[last++] = next;
		}
	}
	*states = count_reached();
	return ok;
}

static bool walk_orders(bool reverse, unsigned int *states)
{
	bool ok;

	orders = 0;
	memset(reached, 0, sizeof(reached));
	ok = walk_look_orders((struct zfdb_look){}, (struct seen){}, 6, reverse);
	*states = count_reached();
	return ok;
}

static bool orders_hold(void)
{
	unsigned int states;

	return walk_orders(false, &states);
}

/* ---- walk 3: the places that were left ---- */

/* A device's VNI, another one on it, and two VLANs of a bridge. The last device is gone */
static const struct zfdb_place_key places[] = {
	{ .ifindex = 7, .incarnation = 1, .vni = 100 },
	{ .ifindex = 7, .incarnation = 1, .vni = 50 },
	{ .ifindex = 5, .incarnation = 3, .vlan = 10 },
	{ .ifindex = 5, .incarnation = 3 },
	{ .ifindex = 6, .vni = 100 },
};

#define PLACES	  ((int)array_size(places))
#define LEFT_OPS  (PLACES + ZFDB_LOOK_EV_STOP + 1)
#define LEFT_DEEP 6

/* Beside the list: a bit for each place that has to be in it */
static bool left_right(const struct zfdb_left *left, unsigned int wanted)
{
	static const struct zfdb_place_key later = { .ifindex = 7, .incarnation = 2, .vni = 100 };
	unsigned int n = 0;

	for (int i = 0; i < PLACES; i++) {
		if (zfdb_left_has(left, &places[i]) != !!(wanted & 1U << i))
			return false;
		n += !!(wanted & 1U << i);
	}
	return darr_len(left->places) == n && !zfdb_left_has(left, &later);
}

static void note(struct zfdb_left *left, struct zfdb_look *look, const struct zfdb_place_key *place)
{
	const struct zfdb_look before = *look;

	if (fault == FAULT_PLACE_ASKS_AGAIN && look->state != ZFDB_LOOK_OVER)
		(void)zfdb_look_step(look, ZFDB_LOOK_EV_ASKED);
	zfdb_left_note(left, look, place);
	if (fault == FAULT_PLACE_ASKS_FOR_NO_READ)
		*look = before;
}

/*
 * A place that is left, by the counts of the caller alone: one that is new wants
 * the whole reads behind it, one that is known or that nobody has changes nothing.
 */
static bool note_holds(struct zfdb_left *left, struct zfdb_look *look, struct seen *seen, int what,
		       unsigned int *wanted)
{
	const struct zfdb_look before = *look;
	bool is_new = look->state != ZFDB_LOOK_OVER && places[what].incarnation &&
		      !(*wanted & 1U << what);

	note(left, look, &places[what]);
	if (!is_new)
		return look_same(look, &before);
	*wanted |= 1U << what;
	count_event(seen, ZFDB_LOOK_EV_ASKED);
	return look->state == before.state && look->pause == before.pause;
}

/* Every order of so many events of the look and places that are left */
static bool walk_left(void)
{
	unsigned long all = 1;

	for (int i = 0; i < LEFT_DEEP; i++)
		all *= LEFT_OPS;
	for (unsigned long order = 0; order < all; order++) {
		struct zfdb_look look = {};
		struct zfdb_left left = {};
		struct seen seen = {};
		unsigned int wanted = 0;
		unsigned long rest = order;
		bool ok = true;

		for (int i = 0; ok && i < LEFT_DEEP; i++, rest /= LEFT_OPS) {
			int what = rest % LEFT_OPS;

			if (what < PLACES) {
				ok = note_holds(&left, &look, &seen, what, &wanted);
			} else {
				ok = step_holds(&look, &seen, what - PLACES);
				zfdb_left_follow(&left, &look);
				if (look.state == ZFDB_LOOK_OVER)
					wanted = 0;
			}
			ok &= left_right(&left, wanted);
		}
		darr_free(left.places);
		if (!ok)
			return false;
		cases++;
	}
	return true;
}

/* ---- the faults, each with the walk that has to see it ---- */

static const struct {
	const char *name;
	bool (*walk)(void);
} faults[FAULT_MAX] = {
	[FAULT_ECHO_RINGS] = { "an echo rings", walk_dev_rows },
	[FAULT_DELETE_DROPPED] = { "a delete of an own row is dropped", walk_heard },
	[FAULT_UNMARKED_RINGS] = { "an unmarked row rings", walk_heard },
	[FAULT_LEFTOVER_RINGS_IN_START] = { "a leftover rings in the start", walk_heard },
	[FAULT_KNOWN_WAITS_FOR_THE_START] = { "a MAC that is known waits for the start",
					      walk_heard },
	[FAULT_FOREIGN_KEY_RINGS] = { "a key that is not EVPN's rings", walk_heard },
	[FAULT_ONE_HALF_ALONE] = { "one half rings alone", walk_heard },
	[FAULT_OVER_AN_ACCESS_ROW_DROPPED] = { "a row over that of an access port is dropped",
					       walk_heard },
	[FAULT_NO_OWN_PATH] = { "the message has no path of its own", walk_dev_rows },
	[FAULT_NO_STATE] = { "the message has no state of its own", walk_dev_rows },
	[FAULT_START_ENDS_BY_WORD] = { "somebody's word ends the start", orders_hold },
	[FAULT_ONE_READ] = { "the look ends with its first read", orders_hold },
	[FAULT_FAILED_IS_WHOLE] = { "a failed read is taken for a whole one", orders_hold },
	[FAULT_ASKED_IN_A_READ_IS_LOST] = { "nobody hears who asks during a read", orders_hold },
	[FAULT_ASKED_IN_A_PAUSE_IS_LOST] = { "nobody hears who asks in a pause", orders_hold },
	[FAULT_ASKED_BEHIND_THE_END_IS_LOST] = { "nobody hears who asks behind the end",
						 orders_hold },
	[FAULT_FOUND_IS_LOST] = { "what a read found is lost", orders_hold },
	[FAULT_FOUND_IS_KEPT] = { "what the read before found counts again", walk_look_states },
	[FAULT_NO_LAST_READ] = { "the look goes on while it finds", orders_hold },
	[FAULT_ASKED_SHORTENS_THE_PAUSE] = { "who asks shortens the pause", orders_hold },
	[FAULT_STOP_GOES_ON] = { "the stop does not end the look", orders_hold },
	[FAULT_PLACE_ASKS_FOR_NO_READ] = { "a place that is new asks for no read", walk_left },
	[FAULT_PLACE_ASKS_AGAIN] = { "a place that is known asks again", walk_left },
};

static void check_faults(void)
{
	char what[128];

	for (int i = FAULT_NONE + 1; i < FAULT_MAX; i++) {
		fault = i;
		snprintfrr(what, sizeof(what), "fault: %s", faults[i].name);
		check(what, !faults[i].walk());
	}
	fault = FAULT_NONE;
}

static void check_number(const char *what, unsigned long got, unsigned long wanted)
{
	/* fewer: something is not walked any more */
	printf("%s: %lu\n", what, got);
	if (got != wanted) {
		printf("wanted %lu\n", wanted);
		failures++;
	}
}

int main(int argc, char **argv)
{
	unsigned int states, states_reverse;
	unsigned long n;
	bool ok;

	cases = 0;
	ok = walk_heard();
	check("heard: every row over everything that was sent", ok);
	check_number("cases", cases, 128);
	cases = 0;
	ok = walk_dev_rows();
	check("heard: every row of a device over every wish", ok);
	check_number("cases", cases, 10648);

	cases = 0;
	ok = walk_look_states();
	check("look: every event in every state", ok);
	check_number("cases", cases, 2688);

	ok = walk_look_reachable(false, &states);
	ok &= walk_look_reachable(true, &states_reverse);
	check("look: every state that can be reached", ok && states == states_reverse);
	check_number("states", states, 133);

	ok = walk_orders(false, &states);
	n = orders;
	ok &= walk_orders(true, &states_reverse);
	check("look: every order of six events", ok && states == states_reverse && n == orders);
	check_number("orders", n, 117649);
	check_number("states", states, 45);

	cases = 0;
	ok = walk_left();
	check("left: every order of six events", ok);
	check_number("cases", cases, 2985984);

	check_faults();
	return failures ? 1 : 0;
}
