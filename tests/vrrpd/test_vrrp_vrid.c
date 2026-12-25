// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds the virtual router of one VRID on one interface, a classic
 * group or a vrrp set (vrrpd/vrrp_vrid.c): every order of the events up to
 * a length, the failure to make the set's router and a commit that changes
 * the classic group included, played on a model of the routers that does
 * what the actions say.
 *
 * Then who has a macvlan there (vrrp_dev_step()): a set bound, bound in
 * part, not bound or gone, a classic group of its VRID or of another one,
 * the device there or not, in every order.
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
	[VRRP_VRID_SET_GO] = "set-go",		 [VRRP_VRID_CLASSIC_APPLY] = "classic-apply",
};
#define NEVENTS (int)(sizeof(names) / sizeof(names[0]))

/* The routers on the VRID as the caller keeps them */
struct model {
	struct vrrp_vrid_holders h;
	bool classic;	      /* the classic group's router exists */
	bool classic_running; /* and has its devices, it may start */
	bool set;	      /* a set's router runs */
	bool made;	      /* the last event made the set's router: it may fail */
	/*
	 * A set held the VRID while the classic group was configured, and no
	 * commit changed the group since at a moment no set held the VRID.
	 */
	bool set_seen;
};

static int failed;
static long sequences;

enum rule {
	RULE_HOLDER,
	RULE_SET_WINS,
	RULE_ACTIONS,
	RULE_NOT_FITTING,
	RULE_ONE_ROUTER,
	RULE_START_AT_APPLY,
	RULE_COUNT,
};

/* the first violation of each rule, with the sequence that led to it */
static char first[RULE_COUNT][256];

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
	case VRRP_VRID_CLASSIC_APPLY:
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
	if (a.classic_start && ev != VRRP_VRID_CLASSIC_APPLY && ev != VRRP_VRID_CLASSIC_ADD)
		violated(RULE_START_AT_APPLY, seq, len, "a start without a commit of the group");

	/* the event itself */
	switch (ev) {
	case VRRP_VRID_CLASSIC_ADD:
		m->classic = true;
		m->classic_running = false;
		m->set_seen = m->set;
		break;
	case VRRP_VRID_CLASSIC_DEL:
		if (a.classic_stop || a.classic_start || a.set_make)
			violated(RULE_ACTIONS, seq, len, "an action at a delete");
		m->classic = false;
		m->classic_running = false;
		m->set_seen = false;
		break;
	case VRRP_VRID_SET_FAIL:
	case VRRP_VRID_SET_GO:
		m->set = false;
		break;
	case VRRP_VRID_CLASSIC_APPLY:
		if (a.classic_stop || a.set_make)
			violated(RULE_ACTIONS, seq, len,
				 "a stop or a make at a commit of the group");
		if (!m->set)
			m->set_seen = false;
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
		if (m->classic)
			m->set_seen = true;
	}
	if (a.classic_start) {
		if (!m->classic || m->classic_running)
			violated(RULE_ACTIONS, seq, len, "a start of no waiting router");
		m->classic_running = true;
	}

	if (m->h.classic != m->classic || m->h.set != m->set)
		violated(RULE_HOLDER, seq, len, "holders unlike the routers");
	if (m->classic_running != (m->classic && !m->set && !m->set_seen))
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

/* ------------------------------------------------------------------ */
/* the device                                                         */
/* ------------------------------------------------------------------ */

#define DEV_DEPTH 6

enum dev_event {
	/* zebra holds the set's device while it is there and the set is not gone */
	DEV_SET_BOUND,
	DEV_SET_IN_PART, /* one of its two instances is bound: it has a router */
	DEV_SET_NOT_BOUND,
	DEV_SET_GONE,
	DEV_THERE,
	DEV_GONE,
	DEV_COMMIT, /* of the classic group */
	DEV_EVENTS,
};

static const char *const dev_names[] = {
	[DEV_SET_BOUND] = "set-bound",
	[DEV_SET_IN_PART] = "set-in-part",
	[DEV_SET_NOT_BOUND] = "set-not-bound",
	[DEV_SET_GONE] = "set-gone",
	[DEV_THERE] = "device-there",
	[DEV_GONE] = "device-gone",
	[DEV_COMMIT] = "commit",
};

struct dev_model {
	struct vrrp_dev_use use;
	bool same_vrid;	    /* the classic group has the set's VRID */
	bool elsewhere;	    /* the set's devices are others, this one is the classic router's */
	bool set, set_vrid; /* the set is configured, it has a router on the VRID */
	bool reason;	    /* vrrpd asks for the device's protodown */
};

enum dev_rule {
	DEV_RULE_HAS,
	DEV_RULE_KEEPS,
	DEV_RULE_WITHDRAWS,
	DEV_RULES,
};

static char dev_first[DEV_RULES][256];
static long dev_sequences;

static void dev_violated(enum dev_rule rule, bool same_vrid, const int *seq, int len)
{
	int n;

	if (dev_first[rule][0])
		return;
	n = snprintfrr(dev_first[rule], sizeof(dev_first[rule]),
		       "%s VRID:", same_vrid ? "the same" : "another");
	for (int i = 0; i < len; i++)
		n += snprintfrr(dev_first[rule] + n, sizeof(dev_first[rule]) - n, " %s",
				dev_names[seq[i]]);
}

static void dev_play(struct dev_model *m, enum dev_event ev, const int *seq, int len)
{
	struct vrrp_dev_actions a;
	bool had = m->use.has, held = m->use.held, reason;

	switch (ev) {
	case DEV_SET_BOUND:
	case DEV_SET_IN_PART:
		m->set = m->set_vrid = true;
		m->use.runs = m->use.runs && !m->same_vrid;
		break;
	case DEV_SET_NOT_BOUND:
		m->set = true;
		m->set_vrid = false;
		break;
	case DEV_SET_GONE:
		m->set = m->set_vrid = false;
		break;
	case DEV_THERE:
		m->use.known = true;
		break;
	case DEV_GONE:
		m->use.known = m->reason = false;
		break;
	case DEV_COMMIT:
		m->use.runs = !m->same_vrid || !m->set_vrid;
		break;
	case DEV_EVENTS:
		assert(0);
	}
	m->use.held = m->set && !m->elsewhere && m->use.known;
	m->use.taken = m->use.held && !held;
	reason = m->reason;

	a = vrrp_dev_step(&m->use);
	if (a.classic_stop) {
		m->use.has = false;
		/* a router that stops leaves its device protodown */
		m->reason = m->use.known;
	}
	if (a.withdraw)
		m->reason = false;
	if (a.classic_take) {
		/* and one that starts is backup first */
		m->use.has = true;
		m->reason = true;
	}

	if (m->use.has != (m->use.known && !m->use.held && m->use.runs))
		dev_violated(DEV_RULE_HAS, m->same_vrid, seq, len);
	if (m->use.known && !m->use.held && (had || reason) && !m->reason)
		dev_violated(DEV_RULE_KEEPS, m->same_vrid, seq, len);
	if (m->use.held && m->reason)
		dev_violated(DEV_RULE_WITHDRAWS, m->same_vrid, seq, len);
}

static void dev_walk(struct dev_model m, int *seq, int len)
{
	dev_sequences++;
	if (len == DEV_DEPTH)
		return;
	for (int ev = 0; ev < DEV_EVENTS; ev++) {
		struct dev_model next = m;

		seq[len] = ev;
		dev_play(&next, ev, seq, len + 1);
		dev_walk(next, seq, len + 1);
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
			"the classic router runs exactly when its group is configured, no set runs on the VRID and no set held it since the group's last commit without a set",
		[RULE_SET_WINS] =
			"a set bound where no set runs makes its router, whatever the classic group",
		[RULE_ACTIONS] =
			"no action for a router in another state, none at a delete, a second set waits",
		[RULE_NOT_FITTING] = "an event that does not fit the state changes nothing",
		[RULE_ONE_ROUTER] = "never two running routers on the VRID",
		[RULE_START_AT_APPLY] =
			"the classic router starts only with its group's creation or a commit of it",
	};
	static const char *const dev_rules[] = {
		[DEV_RULE_HAS] =
			"a classic router has the device exactly while it is there, no set holds it and the router holds its VRID",
		[DEV_RULE_KEEPS] =
			"a device no set holds stays protodown when its classic router stops",
		[DEV_RULE_WITHDRAWS] = "vrrpd asks for no protodown of a device a set holds",
	};
	int seq[DEPTH];
	struct model m;
	char name[512];

	walk((struct model){}, seq, 0);
	for (unsigned int r = 0; r < RULE_COUNT; r++) {
		snprintfrr(name, sizeof(name), "every order of up to %d events: %s", DEPTH,
			   rules[r]);
		check(name, !first[r][0]);
		if (first[r][0])
			printf("  %s\n", first[r]);
	}
	printf("%ld sequences\n", sequences);

	m = after((const int[]){ VRRP_VRID_CLASSIC_ADD, -1 });
	check("a classic group without a set runs", m.classic_running);
	m = after((const int[]){ VRRP_VRID_CLASSIC_ADD, VRRP_VRID_CLASSIC_APPLY, -1 });
	check("a commit of a running classic group leaves it running", m.classic_running);
	m = after((const int[]){ VRRP_VRID_CLASSIC_ADD, VRRP_VRID_SET_TAKE, -1 });
	check("classic group first, then the set: the set runs, the classic router waits",
	      m.set && m.classic && !m.classic_running);
	m = after((const int[]){ VRRP_VRID_SET_TAKE, VRRP_VRID_CLASSIC_ADD, -1 });
	check("the set first, then the classic group: the set runs, the classic router waits",
	      m.set && m.classic && !m.classic_running);
	m = after((const int[]){ VRRP_VRID_CLASSIC_ADD, VRRP_VRID_SET_TAKE, VRRP_VRID_SET_FAIL,
				 -1 });
	check("the set's router could not be made: the classic router stays inactive",
	      !m.set && m.classic && !m.classic_running);
	m = after((const int[]){ VRRP_VRID_CLASSIC_ADD, VRRP_VRID_SET_TAKE, VRRP_VRID_SET_GO, -1 });
	check("the set that took the running classic group goes: the classic router stays inactive",
	      !m.set && m.classic && !m.classic_running);
	m = after((const int[]){ VRRP_VRID_SET_TAKE, VRRP_VRID_CLASSIC_ADD, VRRP_VRID_SET_GO, -1 });
	check("the set that held the VRID at the group's creation goes: the classic router stays inactive",
	      !m.set && m.classic && !m.classic_running);
	m = after((const int[]){ VRRP_VRID_SET_TAKE, VRRP_VRID_CLASSIC_ADD, VRRP_VRID_SET_GO,
				 VRRP_VRID_CLASSIC_APPLY, -1 });
	check("a commit of the group after the set went: the classic router runs",
	      !m.set && m.classic_running);
	m = after((const int[]){ VRRP_VRID_SET_TAKE, VRRP_VRID_CLASSIC_ADD,
				 VRRP_VRID_CLASSIC_APPLY, VRRP_VRID_SET_GO, -1 });
	check("a commit of the group while the set holds the VRID: inactive after the set went",
	      !m.set && m.classic && !m.classic_running);
	m = after((const int[]){ VRRP_VRID_CLASSIC_ADD, VRRP_VRID_SET_TAKE, VRRP_VRID_SET_GO,
				 VRRP_VRID_SET_TAKE, VRRP_VRID_SET_GO, VRRP_VRID_CLASSIC_APPLY,
				 -1 });
	check("two sets in turn, then a commit of the group: the classic router runs",
	      !m.set && m.classic_running);
	m = after((const int[]){ VRRP_VRID_SET_TAKE, VRRP_VRID_CLASSIC_ADD, VRRP_VRID_CLASSIC_DEL,
				 VRRP_VRID_SET_GO, -1 });
	check("the classic group goes while it waits: the set runs on, nothing is left",
	      !m.set && !m.classic && !m.classic_running);
	m = after((const int[]){ VRRP_VRID_CLASSIC_ADD, VRRP_VRID_SET_TAKE, VRRP_VRID_SET_GO,
				 VRRP_VRID_CLASSIC_DEL, VRRP_VRID_CLASSIC_ADD, -1 });
	check("the inactive group deleted and created again: the classic router runs",
	      !m.set && m.classic_running);
	m = after((const int[]){ VRRP_VRID_SET_TAKE, VRRP_VRID_SET_TAKE, -1 });
	check("a second set waits for the first", m.set && !m.made);

	for (int i = 0; i < 4; i++)
		dev_walk((struct dev_model){ .same_vrid = i & 1,
					     .elsewhere = i & 2,
					     .use.runs = true },
			 seq, 0);
	for (unsigned int r = 0; r < DEV_RULES; r++) {
		snprintfrr(name, sizeof(name), "every order of up to %d events of a device: %s",
			   DEV_DEPTH, dev_rules[r]);
		check(name, !dev_first[r][0]);
		if (dev_first[r][0])
			printf("  %s\n", dev_first[r]);
	}
	printf("%ld sequences of a device\n", dev_sequences);

	return failed;
}
