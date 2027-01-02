// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * bgp_dual_as_refused() and bgp_dual_as_session(): the AS that the next OPEN of
 * a neighbor with dual-as carries.
 *
 * The neighbor is a model: two connections, each with an OPEN on its way, a
 * verdict on its way or nothing, and a router at the other end that takes one
 * AS, the other, both or none. Every order of what can happen is gone through:
 * an OPEN is sent, judged, its refusal arrives or is lost with the connection,
 * its connection is the session, the session ends, the other router comes to
 * expect another AS. In every state that is reached the rules below hold.
 */

#include <zebra.h>

#include "bgpd/bgp_dual_as.h"

#define CONFIGURED 65100
#define INSTANCE   65000

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed++;
}

enum way {
	/* no OPEN was sent on it */
	WAY_NONE,
	/* the OPEN is on its way */
	WAY_SENT,
	/* it was refused, the NOTIFICATION is on its way */
	WAY_REFUSED,
	/* it was accepted */
	WAY_ACCEPTED,
	/* it is the session */
	WAY_SESSION,
	WAYS,
};

/* the two numbers are 0, the configured one, and 1, that of the instance */
static const as_t numbers[] = { CONFIGURED, INSTANCE };

struct state {
	int in_use;
	/* the numbers that the other router takes, a bit each */
	int takes;
	struct {
		enum way way;
		int opened;
		/* the other router judged it as it does now */
		bool current;
	} side[2];
};

#define TAKES  4
#define STATES (2 * TAKES * (WAYS * 2 * 2) * (WAYS * 2 * 2))

static int index_of(const struct state *s)
{
	int at = s->in_use * TAKES + s->takes;

	for (int i = 0; i < 2; i++)
		at = ((at * WAYS + s->side[i].way) * 2 + s->side[i].opened) * 2 +
		     s->side[i].current;
	return at;
}

static struct state state_of(int at)
{
	struct state s;

	for (int i = 1; i >= 0; i--) {
		s.side[i].current = at % 2;
		at /= 2;
		s.side[i].opened = at % 2;
		at /= 2;
		s.side[i].way = at % WAYS;
		at /= WAYS;
	}
	s.takes = at % TAKES;
	s.in_use = at / TAKES;
	return s;
}

static bool reached[STATES];
static int queue[STATES];
static int queued;

static void reach(const struct state *s)
{
	int at = index_of(s);

	if (!reached[at]) {
		reached[at] = true;
		queue[queued++] = at;
	}
}

static bool has_session(const struct state *s)
{
	return s->side[0].way == WAY_SESSION || s->side[1].way == WAY_SESSION;
}

static int number_of(as_t as)
{
	return as == INSTANCE;
}

static as_t refused(int in_use, int opened, bool established)
{
	const struct bgp_dual_as dual = { CONFIGURED, INSTANCE, numbers[in_use] };

	return bgp_dual_as_refused(&dual, numbers[opened], established);
}

static as_t session(int in_use, int opened)
{
	const struct bgp_dual_as dual = { CONFIGURED, INSTANCE, numbers[in_use] };

	return bgp_dual_as_session(&dual, numbers[opened]);
}

/* the rules, cleared by the first state that breaks one */
static bool refusal_counts = true, right_stays = true, session_has_its_as = true;
static bool one_is_enough = true;

static void arrives(const struct state *s, int i)
{
	struct state next = *s;
	int opened = s->side[i].opened;

	next.in_use = number_of(refused(s->in_use, opened, has_session(s)));
	next.side[i].way = WAY_NONE;
	next.side[i].opened = 0;
	next.side[i].current = false;

	/* whatever ended first and whatever has begun since */
	if (!has_session(s) && next.in_use == opened)
		refusal_counts = false;
	if (s->side[i].current && s->takes == 1 << s->in_use && next.in_use != s->in_use)
		right_stays = false;
	reach(&next);
}

static void step(const struct state *s)
{
	struct state next;

	for (int i = 0; i < 2; i++) {
		next = *s;
		switch (s->side[i].way) {
		case WAY_NONE:
			if (has_session(s))
				break;
			next.side[i].way = WAY_SENT;
			next.side[i].opened = s->in_use;
			reach(&next);
			break;
		case WAY_SENT:
			next.side[i].way = s->takes & 1 << s->side[i].opened ? WAY_ACCEPTED
									     : WAY_REFUSED;
			next.side[i].current = true;
			reach(&next);
			break;
		case WAY_REFUSED:
			arrives(s, i);
			break;
		case WAY_ACCEPTED:
			if (has_session(s))
				break;
			next.in_use = number_of(session(s->in_use, s->side[i].opened));
			next.side[i].way = WAY_SESSION;
			reach(&next);
			break;
		case WAY_SESSION:
			if (s->in_use != s->side[i].opened)
				session_has_its_as = false;
			break;
		case WAYS:
			break;
		}
		/* the connection ends, and what was on its way is lost */
		next = *s;
		next.side[i].way = WAY_NONE;
		next.side[i].opened = 0;
		next.side[i].current = false;
		reach(&next);
	}
	for (int takes = 0; takes < TAKES; takes++) {
		next = *s;
		next.takes = takes;
		for (int i = 0; i < 2; i++)
			next.side[i].current = s->side[i].current && takes == s->takes;
		reach(&next);
	}
}

/*
 * The refusals on their way arrive, first the one of the connection first. The
 * other router takes one AS and judged them as it does now: that AS is in use.
 */
static void refusals_arrive(struct state s, int first)
{
	bool told = false;

	if (has_session(&s) || (s.takes != 1 && s.takes != 2))
		return;
	for (int n = 0; n < 2; n++) {
		int i = n ? !first : first;

		if (s.side[i].way != WAY_REFUSED)
			continue;
		if (!s.side[i].current)
			return;
		s.in_use = number_of(refused(s.in_use, s.side[i].opened, false));
		told = true;
	}
	if (told && !(s.takes & 1 << s.in_use))
		one_is_enough = false;
}

static void test_orders(void)
{
	for (int in_use = 0; in_use < 2; in_use++) {
		for (int takes = 0; takes < TAKES; takes++) {
			const struct state start = { .in_use = in_use, .takes = takes };

			reach(&start);
		}
	}
	for (int n = 0; n < queued; n++) {
		const struct state s = state_of(queue[n]);

		step(&s);
		refusals_arrive(s, 0);
		refusals_arrive(s, 1);
	}
	printf("%d states\n", queued);
	result("the next OPEN has not the AS that was refused last", refusal_counts);
	result("the AS that the other router takes stays", right_stays);
	result("one refusal on either connection is enough", one_is_enough);
	result("the AS in use is that of the session", session_has_its_as);
}

static void test_named(void)
{
	result("a refusal changes the AS",
	       refused(0, 0, false) == INSTANCE && refused(1, 1, false) == CONFIGURED);
	result("two refusals of one attempt change it once",
	       refused(number_of(refused(0, 0, false)), 0, false) == INSTANCE);
	result("a refusal beside the session changes nothing",
	       refused(0, 0, true) == CONFIGURED && refused(1, 1, true) == INSTANCE);
	result("the session has the AS of its OPEN",
	       session(0, 1) == INSTANCE && session(1, 0) == CONFIGURED);
}

/* the local-as was configured anew after the OPEN was sent */
static void test_other_number(void)
{
	const struct bgp_dual_as dual = { CONFIGURED, INSTANCE, CONFIGURED };

	result("an AS that is no longer configured changes nothing",
	       bgp_dual_as_refused(&dual, 65110, false) == CONFIGURED &&
		       bgp_dual_as_session(&dual, 65110) == CONFIGURED);
}

int main(void)
{
	test_named();
	test_other_number();
	test_orders();
	return failed ? 1 : 0;
}
