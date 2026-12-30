// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * When a neighbor without a session is dialled (bgp_dial_pace.h) as its address
 * comes and goes. The two functions are checked against tables. Then every
 * sequence of six events runs through a small neighbor with the timers of its
 * connection and the reactions of bgp_nht_reaction(): its address comes and goes,
 * also both within one round of the loop, in either order, time passes, a dial is refused or
 * answered, the session ends, the neighbor is shut down, damped by its prefix
 * limit, passive. After each event the rules are checked, each by name. At the end
 * parts of the model are left out one by one, and a rule has to notice.
 */

#include <zebra.h>

#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_dial_pace.h"
#include "bgpd/bgp_nht.h"

/* required symbols of libbgp */
struct zebra_privs_t bgpd_privs = {};

#define MAX_WAIT BGP_MAX_CONNECT_RETRY
#define NEVER	 INT64_MAX

/* A part of the model that is left out. */
enum fault { NO_FAULT, F_NO_PACE, F_NO_RESET, F_ROUND_NOT_SEEN, F_DUE_IS_MADE, F_COUNT };

static const char *const fault_names[F_COUNT] = {
	[F_NO_PACE] = "a dial for each flap",
	[F_NO_RESET] = "the wait goes on where it was",
	[F_ROUND_NOT_SEEN] = "a flap within one round of the loop is not seen",
	[F_DUE_IS_MADE] = "a dial that is only due counts as made",
};

static enum fault fault;
static bool failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

enum act {
	LOSS,
	BACK,
	/* lost and back before the end of the dial is worked off */
	ROUND,
	/* back and lost before the start is worked off */
	MISSED,
	SECOND,
	FIRST_WAIT,
	LONG,
	REFUSED,
	ANSWERED,
	SESSION_ENDS,
	SHUTDOWN,
	PASSIVE,
	ACTS
};

static const char *const act_names[ACTS] = {
	[LOSS] = "lost",
	[BACK] = "back",
	[ROUND] = "lost and back at once",
	[MISSED] = "back and lost at once",
	[SECOND] = "a second",
	[FIRST_WAIT] = "the first wait",
	[LONG] = "a long time",
	[REFUSED] = "refused",
	[ANSWERED] = "answered",
	[SESSION_ENDS] = "the session ends",
	[SHUTDOWN] = "shut down or damped, or no longer",
	[PASSIVE] = "passive, or no longer",
};

struct neighbor {
	uint32_t first;
	bool backoff;
	/* the address, what it was before (struct bgp_nht_listener) */
	bool up, was_up;
	/* no start: shut down, or damped by the prefix limit */
	bool stopped;
	bool passive;
	enum bgp_fsm_status status;
	bool nht_back;
	/* a dial has gone out in this Connect, else it waits for the next hop there */
	bool dialled;
	int64_t now, timer;
	/* the timer starts a dial for an address that came back: its wait does not double */
	bool timer_back;
	uint32_t wait, start_wait;
	struct bgp_dial_back dial_back;

	/* the address is lost again before a start is worked off */
	bool goes;

	/*
	 * For the rules, since the last session: the last dial, the last one for an
	 * address that came back, and whether one that came back waits for it.
	 */
	int64_t last_dial, back_dial;
	bool word;
	bool too_early;
	/* the last event was an address that came back, and it could be dialled for it */
	unsigned int dials;
	bool wrong_dial;
};

static void timer_in(struct neighbor *n, int64_t ms, bool back)
{
	n->timer = n->now + ms;
	n->timer_back = back;
}

static int64_t due(const struct neighbor *n)
{
	if (fault == F_NO_PACE)
		return n->now;
	if (fault == F_DUE_IS_MADE && n->dial_back.made > n->now)
		return n->dial_back.made;
	return bgp_dial_back_due(&n->dial_back, n->now, n->first, MAX_WAIT);
}

/* as bgp_dial_back() */
static int64_t address_back(struct neighbor *n)
{
	int64_t at = due(n);

	n->dial_back.pending = true;
	if (fault == F_DUE_IS_MADE)
		n->dial_back.made = at;
	if (fault != F_NO_RESET)
		n->wait = bgp_dial_wait(BGP_DIAL_BACK, n->wait, n->first, MAX_WAIT, n->backoff);
	n->start_wait = BGP_INIT_START_TIMER;
	n->word = true;
	return at - n->now;
}

/* as bgp_timer_set() for Idle */
static void idle(struct neighbor *n)
{
	n->status = Idle;
	if (n->stopped)
		n->timer = NEVER;
	else if (n->nht_back)
		timer_in(n, address_back(n), true);
	else
		timer_in(n, n->start_wait * INT64_C(1000), false);
	n->nht_back = false;
}

static void active(struct neighbor *n)
{
	n->status = Active;
	if (n->passive)
		n->timer = NEVER;
	else
		timer_in(n, n->wait * INT64_C(1000), false);
}

/* as bgp_start() */
static void start(struct neighbor *n, bool back)
{
	n->nht_back = false;
	n->status = Connect;
	n->timer = NEVER;
	if (!n->up || n->goes || n->passive) {
		active(n);
		return;
	}
	n->dials++;
	n->wrong_dial |= n->stopped;
	if (back && n->back_dial && n->now - n->back_dial < MIN(n->first, MAX_WAIT) * INT64_C(1000))
		n->too_early = true;
	if (n->word)
		n->back_dial = n->now;
	n->word = false;
	n->last_dial = n->now;
	if (fault != F_DUE_IS_MADE)
		bgp_dial_back_made(&n->dial_back, n->now);
	timer_in(n, n->wait * INT64_C(1000), false);
}

static void timer_out(struct neighbor *n)
{
	bool back = n->timer_back;

	n->timer = NEVER;
	if (n->status != Idle && !back)
		n->wait = bgp_dial_wait(BGP_DIAL_OVER, n->wait, n->first, MAX_WAIT, n->backoff);
	start(n, back);
}

static void pass(struct neighbor *n, int64_t ms)
{
	int64_t end = n->now + ms;

	while (n->timer <= end) {
		n->now = n->timer;
		timer_out(n);
	}
	n->now = end;
}

/* as bgp_fsm_nht_react(). Returns whether the attempt or the session ends. */
static bool told(struct neighbor *n, bool up)
{
	struct bgp_nht_listener listener = {
		.status = n->status,
		.passive = n->passive,
		.may_start = !n->stopped,
		.was_up = n->was_up,
		.early = due(n) > n->now,
	};

	n->up = n->was_up = up;
	switch (bgp_nht_reaction(&listener, up)) {
	case BGP_NHT_REACT_NOTHING:
		if (up && n->status == Connect && fault != F_ROUND_NOT_SEEN)
			n->nht_back = true;
		break;
	case BGP_NHT_REACT_START:
	case BGP_NHT_REACT_RETRY:
		address_back(n);
		start(n, true);
		break;
	case BGP_NHT_REACT_LATER:
		timer_in(n, address_back(n), true);
		break;
	case BGP_NHT_REACT_END:
		return true;
	}
	return false;
}

/* as bgp_stop_with_error() */
static void attempt_ends(struct neighbor *n)
{
	n->start_wait = MIN(n->start_wait * 2, 120U);
	idle(n);
}

static void act(struct neighbor *n, enum act a)
{
	bool ends;

	switch (a) {
	case LOSS:
		if (n->up && told(n, false))
			attempt_ends(n);
		return;
	case BACK:
		if (!n->up)
			told(n, true);
		return;
	case ROUND:
		if (!n->up)
			return;
		ends = told(n, false);
		told(n, true);
		if (ends)
			attempt_ends(n);
		return;
	case MISSED:
		if (n->up)
			return;
		n->goes = true;
		told(n, true);
		n->goes = false;
		if (told(n, false))
			attempt_ends(n);
		return;
	case SECOND:
		pass(n, 1000);
		return;
	case FIRST_WAIT:
		pass(n, n->first * INT64_C(1000));
		return;
	case LONG:
		pass(n, 900 * INT64_C(1000));
		return;
	case REFUSED:
		if (n->status == Connect)
			active(n);
		return;
	case ANSWERED:
		if (n->status != Connect)
			return;
		n->status = Established;
		n->timer = NEVER;
		n->wait = bgp_dial_wait(BGP_DIAL_ESTABLISHED, n->wait, n->first, MAX_WAIT,
					n->backoff);
		n->dial_back = (struct bgp_dial_back){};
		n->last_dial = n->back_dial = 0;
		n->word = false;
		return;
	case SESSION_ENDS:
		if (n->status == Established)
			idle(n);
		return;
	case SHUTDOWN:
		n->stopped = !n->stopped;
		idle(n);
		return;
	case PASSIVE:
		n->passive = !n->passive;
		idle(n);
		return;
	case ACTS:
		return;
	}
}

static bool breaks(const char *rule, bool holds)
{
	if (!holds && fault == NO_FAULT)
		printf("  broken: %s\n", rule);
	return !holds;
}

/* The rules behind the event a, before the neighbor was as in was. */
static bool rules(const struct neighbor *was, const struct neighbor *n, enum act a)
{
	const int64_t first = MIN(n->first, MAX_WAIT) * INT64_C(1000);
	bool can = !n->stopped && !n->passive;
	bool waits = n->status == Idle || n->status == Active;
	bool came = a == ROUND ? was->up : a == BACK && !was->up;
	/* when it is dialled at the latest */
	int64_t latest = was->last_dial ? MAX(n->now, was->last_dial + first) : n->now;
	bool bad = false;

	bad |= breaks("one dial for an address that came back in each first wait", !n->too_early);
	bad |= breaks("no dial of a neighbor that is shut down or damped", !n->wrong_dial);
	bad |= breaks("a passive neighbor is not dialled", !n->passive || n->dials == was->dials);
	bad |= breaks("a dial or a start is always due", !can || !waits || n->timer != NEVER);
	if (!came || !can || was->status == Established)
		return !bad;
	bad |= breaks("an address that comes back is dialled at once, or a first wait behind the last dial",
		      n->status == Connect || n->timer <= latest);
	bad |= breaks("a dial that is due is not put off by another flap",
		      !was->timer_back || was->timer == NEVER || was->timer <= n->now ||
			      n->timer == was->timer);
	bad |= breaks("the first time is at once",
		      was->back_dial || n->status == Connect || n->timer == n->now);
	bad |= breaks("the time between dials starts anew", n->wait == n->first);
	return !bad;
}

static bool sequence(unsigned int number, uint32_t first, bool backoff)
{
	struct neighbor n = {
		.first = first,
		.backoff = backoff,
		.now = 1000000,
		.wait = first,
		.start_wait = BGP_INIT_START_TIMER,
	};
	struct neighbor was;
	unsigned int rest = number;

	idle(&n);
	for (int i = 0; i < 6; i++, rest /= ACTS) {
		was = n;
		act(&n, rest % ACTS);
		if (rules(&was, &n, rest % ACTS))
			continue;
		if (fault != NO_FAULT)
			return false;
		printf("  event %d of:", i + 1);
		for (int j = 0; j <= i; j++, number /= ACTS)
			printf(" %s,", act_names[number % ACTS]);
		printf(" status %d, wait %u, timer in %" PRId64 " ms\n", n.status, n.wait,
		       n.timer == NEVER ? -1 : n.timer - n.now);
		return false;
	}
	return true;
}

static bool sequences(uint32_t first, bool backoff)
{
	unsigned int count = 1;

	for (int i = 0; i < 6; i++)
		count *= ACTS;
	for (unsigned int number = 0; number < count; number++)
		if (!sequence(number, first, backoff))
			return false;
	return true;
}

static void wait_table(void)
{
	bool ok = true;

	for (int ev = 0; ev < BGP_DIAL_EVENT_MAX; ev++)
		for (int backoff = 0; backoff < 2; backoff++) {
			bool doubles = ev == BGP_DIAL_OVER && backoff;

			ok &= bgp_dial_wait(ev, 1, 1, 120, backoff) == (doubles ? 2 : 1);
			ok &= bgp_dial_wait(ev, 32, 1, 120, backoff) == (doubles ? 64 : 1);
			ok &= bgp_dial_wait(ev, 64, 1, 120, backoff) == (doubles ? 120 : 1);
			ok &= bgp_dial_wait(ev, 120, 30, 120, backoff) == (doubles ? 120 : 30);
			ok &= bgp_dial_wait(ev, 300, 300, 120, backoff) == 300;
			/* the wait that is left from another configuration */
			ok &= bgp_dial_wait(ev, 65535, 7, 120, backoff) == (doubles ? 65535 : 7);
		}
	result("the wait behind each event", ok);
}

static void due_table(void)
{
	static const struct {
		int64_t made, now;
		uint32_t first;
		int64_t due;
	} rows[] = {
		{ 0, 50000, 10, 50000 },
		{ 50000, 50000, 10, 60000 },
		{ 50000, 59999, 10, 60000 },
		{ 50000, 60000, 10, 60000 },
		{ 50000, 60001, 10, 60001 },
		/* a long first wait */
		{ 50000, 51000, 65535, 170000 },
	};
	bool ok = true;

	for (size_t i = 0; i < array_size(rows); i++)
		for (int pending = 0; pending < 2; pending++) {
			struct bgp_dial_back back = { .made = rows[i].made, .pending = pending };

			ok &= bgp_dial_back_due(&back, rows[i].now, rows[i].first, 120) ==
			      rows[i].due;
			/* a dial for another reason is not one for the address */
			bgp_dial_back_made(&back, rows[i].now);
			ok &= !back.pending;
			ok &= back.made == (pending ? rows[i].now : rows[i].made);
		}
	result("when an address that is back is dialled", ok);
}

/* the milliseconds until the neighbor is dialled, 0: it is just now */
static int64_t dialled_in(const struct neighbor *n)
{
	if (n->status == Connect)
		return n->now - n->last_dial;
	return n->timer - n->now;
}

/*
 * An idle neighbor and one in Active, connect-retry 5: it was dialled for an
 * address that came back, the address is lost, and comes back again. Before that
 * it came one time more and was lost before the dial for it.
 */
static void word_table(void)
{
	static const struct {
		const char *name;
		/* the seconds since the dial, none was made: -1 */
		int dialled;
		/* the word before, and the seconds between its loss and the next one */
		enum act before;
		unsigned int between;
		int64_t due;
	} rows[] = {
		{ "never dialled", -1, ACTS, 0, 0 },
		{ "dialled a second ago", 1, ACTS, 0, 4000 },
		{ "dialled a first wait ago", 5, ACTS, 0, 0 },
		{ "a dial is due, lost, back before it", 1, BACK, 1, 3000 },
		{ "a dial is due, lost, back when it is over", 1, BACK, 4, 0 },
		{ "a dial is due, lost, back a second behind it", 1, BACK, 5, 0 },
		{ "never dialled, lost before the start", -1, MISSED, 1, 0 },
		{ "dialled a first wait ago, lost before the start", 5, MISSED, 1, 0 },
	};
	bool all = true;

	for (size_t i = 0; i < array_size(rows); i++)
		for (int in_idle = 0; in_idle < 2; in_idle++) {
			struct neighbor n = {
				.first = 5,
				.backoff = true,
				.now = 1000000,
				.wait = 5,
				.start_wait = BGP_INIT_START_TIMER,
			};
			int64_t due, next;

			active(&n);
			if (rows[i].dialled >= 0) {
				act(&n, BACK);
				act(&n, REFUSED);
				act(&n, LOSS);
				pass(&n, rows[i].dialled * INT64_C(1000));
			}
			if (in_idle)
				idle(&n);
			if (rows[i].before != ACTS) {
				act(&n, rows[i].before);
				act(&n, LOSS);
				pass(&n, rows[i].between * INT64_C(1000));
			}
			act(&n, BACK);
			due = dialled_in(&n);
			/* the dial that is made counts for the next flap */
			pass(&n, due);
			act(&n, REFUSED);
			act(&n, LOSS);
			pass(&n, 1000);
			act(&n, BACK);
			next = dialled_in(&n);
			if (due == rows[i].due && next == 4000)
				continue;
			printf("  %s, %s: dialled in %" PRId64 " ms, for the next flap in %" PRId64
			       "\n",
			       in_idle ? "idle" : "active", rows[i].name, due, next);
			all = false;
		}
	result("a dial that was due and was not made does not count", all);
}

int main(void)
{
	char name[120];

	wait_table();
	due_table();
	word_table();
	result("every sequence of six events, connect-retry 5", sequences(5, true));
	result("every sequence of six events, connect-retry 5, without the backoff",
	       sequences(5, false));
	result("every sequence of six events, connect-retry 300", sequences(300, true));
	for (fault = NO_FAULT + 1; fault < F_COUNT; fault++) {
		snprintfrr(name, sizeof(name), "found: %s", fault_names[fault]);
		result(name, !sequences(5, true));
	}
	return failed;
}
