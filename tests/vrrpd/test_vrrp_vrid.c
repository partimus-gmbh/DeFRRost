// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds the virtual router of one VRID on one interface, a classic
 * group or a vrrp set (vrrpd/vrrp_vrid.c): every order of the events up to
 * a length, the failure to make the set's router included, played on a
 * model of the routers that does what the actions say.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/printfrr.h"

#include "vrrpd/vrrp_vrid.h"

#define DEPTH 8

static const char *const names[] = {
	[VRRP_VRID_CLASSIC_ADD] = "classic-add", [VRRP_VRID_CLASSIC_DEL] = "classic-del",
	[VRRP_VRID_SET_TAKE] = "set-take",	 [VRRP_VRID_SET_FAIL] = "set-fail",
	[VRRP_VRID_SET_GO] = "set-go",
};
#define NEVENTS (int)(sizeof(names) / sizeof(names[0]))

/* The routers on the VRID as the caller keeps them */
struct model {
	struct vrrp_vrid_holders h;
	bool classic;	      /* the classic group's router exists */
	bool classic_running; /* and has its devices, it may start */
	bool set;	      /* a set's router runs */
	bool made;	      /* the last event made the set's router: it may fail */
};

static int failed;
static long sequences;
/* the first violation of each rule, with the sequence that led to it */
static char first[5][256];

enum rule {
	RULE_HOLDER,
	RULE_SET_WINS,
	RULE_ACTIONS,
	RULE_NOT_FITTING,
	RULE_ONE_ROUTER,
};

static void violated(enum rule rule, const int *seq, int len, const char *what)
{
	char buf[256];
	int n;

	if (first[rule][0])
		return;
	n = snprintfrr(buf, sizeof(buf), "%s after", what);
	for (int i = 0; i < len && n < (int)sizeof(buf); i++)
		n += snprintfrr(buf + n, sizeof(buf) - n, " %s", names[seq[i]]);
	memcpy(first[rule], buf, sizeof(buf));
}

/*
 * Play ev on m as the caller does: the step, then the actions in their
 * order. False when ev is no event the caller sends in m's state (a
 * failure of a make that did not happen just before).
 */
static bool play(struct model *m, int ev, const int *seq, int len)
{
	struct vrrp_vrid_holders before = m->h;
	struct vrrp_vrid_actions a;
	bool fits;

	if (ev == VRRP_VRID_SET_FAIL && !m->made)
		return false;

	switch (ev) {
	case VRRP_VRID_CLASSIC_ADD:
		fits = !m->classic;
		break;
	case VRRP_VRID_CLASSIC_DEL:
		fits = m->classic;
		break;
	case VRRP_VRID_SET_GO:
	case VRRP_VRID_SET_FAIL:
		fits = m->set;
		break;
	default:
		fits = true;
		break;
	}

	a = vrrp_vrid_step(&m->h, ev);
	m->made = false;

	if (!fits) {
		if (memcmp(&before, &m->h, sizeof(before)) || a.classic_stop || a.set_make ||
		    a.classic_start)
			violated(RULE_NOT_FITTING, seq, len, "a change");
		return true;
	}

	if (ev == VRRP_VRID_SET_TAKE && !m->set && !a.set_make)
		violated(RULE_SET_WINS, seq, len, "a set waits for a classic group");
	if (ev == VRRP_VRID_SET_TAKE && m->set && a.set_make)
		violated(RULE_ACTIONS, seq, len, "a second set's router");

	/* the event itself */
	switch (ev) {
	case VRRP_VRID_CLASSIC_ADD:
		m->classic = true;
		m->classic_running = false;
		break;
	case VRRP_VRID_CLASSIC_DEL:
		if (a.classic_stop || a.classic_start || a.set_make)
			violated(RULE_ACTIONS, seq, len, "an action at a delete");
		m->classic = false;
		m->classic_running = false;
		break;
	case VRRP_VRID_SET_FAIL:
	case VRRP_VRID_SET_GO:
		m->set = false;
		break;
	default:
		break;
	}

	/* the actions, in their order */
	if (a.classic_stop) {
		if (!m->classic_running)
			violated(RULE_ACTIONS, seq, len, "a stop of a waiting router");
		m->classic_running = false;
	}
	if (a.set_make) {
		m->set = true;
		m->made = true;
	}
	if (a.classic_start) {
		if (!m->classic || m->classic_running)
			violated(RULE_ACTIONS, seq, len, "a start of no waiting router");
		m->classic_running = true;
	}

	if (m->h.classic != m->classic || m->h.set != m->set)
		violated(RULE_HOLDER, seq, len, "holders unlike the routers");
	if (m->classic_running != (m->classic && !m->set))
		violated(RULE_HOLDER, seq, len, "the classic router's state");
	if (m->classic_running != vrrp_vrid_classic_runs(&m->h))
		violated(RULE_HOLDER, seq, len, "vrrp_vrid_classic_runs()");
	if (m->classic_running && m->set)
		violated(RULE_ONE_ROUTER, seq, len, "two routers");
	return true;
}

static void walk(struct model m, int *seq, int len)
{
	sequences++;
	if (len == DEPTH)
		return;
	for (int ev = 0; ev < NEVENTS; ev++) {
		struct model next = m;

		seq[len] = ev;
		if (play(&next, ev, seq, len + 1))
			walk(next, seq, len + 1);
	}
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The model after the events of seq (terminated by -1) from nothing. */
static struct model after(const int *seq)
{
	struct model m = {};
	int buf[DEPTH];
	int len = 0;

	for (; *seq >= 0; seq++) {
		buf[len] = *seq;
		play(&m, *seq, buf, ++len);
	}
	return m;
}

int main(void)
{
	static const char *const rules[] = {
		[RULE_HOLDER] =
			"the classic router runs exactly when its group is configured and no set runs on the VRID",
		[RULE_SET_WINS] =
			"a set bound where no set runs makes its router, whatever the classic group",
		[RULE_ACTIONS] =
			"no action for a router in another state, none at a delete, a second set waits",
		[RULE_NOT_FITTING] = "an event that does not fit the state changes nothing",
		[RULE_ONE_ROUTER] = "never two running routers on the VRID",
	};
	int seq[DEPTH];
	struct model m;
	char name[512];

	walk((struct model){}, seq, 0);
	for (unsigned int r = 0; r < sizeof(rules) / sizeof(rules[0]); r++) {
		snprintfrr(name, sizeof(name), "every order of up to %d events: %s", DEPTH,
			   rules[r]);
		check(name, !first[r][0]);
		if (first[r][0])
			printf("  %s\n", first[r]);
	}
	printf("%ld sequences\n", sequences);

	m = after((const int[]){ VRRP_VRID_CLASSIC_ADD, VRRP_VRID_SET_TAKE, -1 });
	check("classic group first, then the set: the set runs, the classic router waits",
	      m.set && m.classic && !m.classic_running);
	m = after((const int[]){ VRRP_VRID_SET_TAKE, VRRP_VRID_CLASSIC_ADD, -1 });
	check("the set first, then the classic group: the set runs, the classic router waits",
	      m.set && m.classic && !m.classic_running);
	m = after((const int[]){ VRRP_VRID_CLASSIC_ADD, VRRP_VRID_SET_TAKE, VRRP_VRID_SET_FAIL,
				 -1 });
	check("the set's router could not be made: the classic router runs again",
	      !m.set && m.classic_running);
	m = after((const int[]){ VRRP_VRID_SET_TAKE, VRRP_VRID_CLASSIC_ADD, VRRP_VRID_SET_GO, -1 });
	check("the set goes: the classic router runs", !m.set && m.classic_running);
	m = after((const int[]){ VRRP_VRID_SET_TAKE, VRRP_VRID_CLASSIC_ADD, VRRP_VRID_CLASSIC_DEL,
				 VRRP_VRID_SET_GO, -1 });
	check("the classic group goes while it waits: the set runs on, nothing is left",
	      !m.set && !m.classic && !m.classic_running);
	m = after((const int[]){ VRRP_VRID_SET_TAKE, VRRP_VRID_SET_TAKE, -1 });
	check("a second set waits for the first", m.set && !m.made);

	return failed;
}
