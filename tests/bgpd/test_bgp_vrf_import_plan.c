// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The gate and the plan of the VRF imports of a VPN path
 * (bgpd/bgp_vrf_import.c), on every input of a bounded domain and on every
 * sequence of events up to a depth, against what is due written here apart
 * from them.
 *
 * Inputs: the four operations, the path live, removed or kept as history,
 * a leak hold taken or not, the target in scope or not, its three answers
 * and every ordered list of up to four imports of which at most two are
 * live and at most two removed.
 *
 * Sequences: two paths of one RD and prefix and two targets. The model has
 * a small version of the pass, of the hold's release and of the policy
 * writers around the gate and the plan. A target has its policy apart from
 * its answer: the route targets it matches, whether its import map denies
 * the first path, and whether it has ended. The states a depth reaches are
 * kept with the number of sequences that reach them, so each event is run
 * once per state, and the numbers printed are those of the sequences.
 *
 * Requests: every step of a running pass (struct vrf_import_run) from every
 * state it reaches. Then two paths and two targets where an import that is
 * made or removed asks for a pass of either path or a drain of either target
 * while it is in hand, to any depth: every choice of the first of these inner
 * requests, and every rule that answers each write in the same way for ever.
 *
 * Planted faults: each is one wrong rule in the pass or the plan, and has
 * to be found by the check named for it.
 */

#include <zebra.h>

#include "bgpd/bgp_vrf_import.h"

#define SOURCES 2
#define TARGETS 2
#define MAXC	10
/* the events of a sequence, from the empty state and from the others */
#define DEPTH_EMPTY 7
#define DEPTH_OTHER 6

/* The checks after a step, each with its name in the output. */
enum check {
	CHECK_ONE_WANTED,
	CHECK_NONE_UNWANTED,
	CHECK_CONTENT,
	CHECK_OUT_NONE,
	CHECK_REAP_NONE,
	CHECK_ENDED_NONE,
	CHECK_HELD_UNCHANGED,
	CHECK_HELD_NOTED,
	CHECK_SCOPE,
	CHECK_WANTED_FLAGGED,
	CHECK_TWO_LIVE,
	CHECK_RELEASE,
	CHECK_AGAIN,
	CHECK_HALF_POLICY,
	CHECK_NOT_A_ROUTE,
	CHECKS,
};

static const char *const check_names[CHECKS] = {
	[CHECK_ONE_WANTED] = "one live import where it is wanted",
	[CHECK_NONE_UNWANTED] = "no live import where it is not wanted",
	[CHECK_CONTENT] = "the import is of the path and the policy of now",
	[CHECK_OUT_NONE] = "no live import after an OUT",
	[CHECK_REAP_NONE] = "no live import after the reap",
	[CHECK_ENDED_NONE] = "an ended target imports nothing",
	[CHECK_HELD_UNCHANGED] = "a held update changes no import",
	[CHECK_HELD_NOTED] = "a held update is noted",
	[CHECK_SCOPE] = "an update of one target leaves the other alone",
	[CHECK_WANTED_FLAGGED] = "an import wanted before and after is not flagged",
	[CHECK_TWO_LIVE] = "never two live imports",
	[CHECK_RELEASE] = "the release decides every live path of the noted prefix",
	[CHECK_AGAIN] = "a second plan changes nothing",
	[CHECK_HALF_POLICY] = "no question while a policy is half written",
	[CHECK_NOT_A_ROUTE] = "no import of a path that is no route",
};

enum fault {
	FAULT_NONE,
	/* an OUT in a hold is held as an update is */
	FAULT_OUT_HELD,
	/* an OUT respects the one target */
	FAULT_OUT_ONLY,
	/* a removed import is restored while a live one follows it */
	FAULT_RESTORE_FIRST,
	/* the release visits only the path that was noted */
	FAULT_RELEASE_NOTED,
	/* an OUT removes where the route targets of now meet */
	FAULT_OUT_BY_RT,
	/* a target outside the scope is an inactive one */
	FAULT_SCOPE_INACTIVE,
	/* a path kept as history is a live one */
	FAULT_HISTORY_LIVE,
	/* the reap runs no pass */
	FAULT_NO_REAP,
	FAULTS,
};

static const struct {
	const char *name;
	enum check check;
} faults[FAULTS] = {
	[FAULT_OUT_HELD] = { "an OUT in a hold treated as an update", CHECK_OUT_NONE },
	[FAULT_OUT_ONLY] = { "an OUT that respects the one target", CHECK_OUT_NONE },
	[FAULT_RESTORE_FIRST] = { "a removed import restored before a live one", CHECK_TWO_LIVE },
	[FAULT_RELEASE_NOTED] = { "a release that visits the noted path only", CHECK_RELEASE },
	[FAULT_OUT_BY_RT] = { "a removal by the route targets of now", CHECK_OUT_NONE },
	[FAULT_SCOPE_INACTIVE] = { "a target outside the scope treated as inactive", CHECK_SCOPE },
	[FAULT_HISTORY_LIVE] = { "an import of a path kept as history", CHECK_NOT_A_ROUTE },
	[FAULT_NO_REAP] = { "no pass at the reap", CHECK_REAP_NONE },
};

static enum fault fault;
static bool found[CHECKS];
/* the step being checked */
static const char *step_name;
static int step_arg;

static void violated(enum check check)
{
	if (fault != FAULT_NONE) {
		found[check] = true;
		return;
	}
	printf("vrf import plan: failed: %s (%s %d)\n", check_names[check], step_name, step_arg);
	exit(1);
}

static void broken(const char *what)
{
	printf("vrf import plan: failed: %s (%s %d)\n", what, step_name ? step_name : "inputs",
	       step_arg);
	exit(1);
}

/* The single inputs. */

/* What is due of one live or removed import list: written from the rules alone. */
static void check_input(enum vrf_import_op op, enum vrf_import_source source, bool held,
			bool in_scope, enum vrf_import_answer answer, const bool *removed,
			unsigned int n)
{
	struct vrf_import_have have[4] = {};
	struct vrf_import_plan_op ops[VRF_IMPORT_PLAN_MAX(4)];
	enum vrf_import_gate gate = vrf_import_gate(op, source, held), due_gate;
	unsigned int live = 0, gone = 0, count, first_live = n, first_removed = n, removes = 0;
	bool seen[4] = {}, decides, wants;

	if (op == VRF_IMPORT_OUT || op == VRF_IMPORT_REAP)
		due_gate = VRF_IMPORT_GATE_REMOVE_EVERYWHERE;
	else if (op == VRF_IMPORT_DRAIN)
		due_gate = VRF_IMPORT_GATE_REMOVE_IN_SCOPE;
	else if (source == VRF_IMPORT_SOURCE_REMOVED || source == VRF_IMPORT_SOURCE_HISTORY)
		due_gate = VRF_IMPORT_GATE_REMOVE_IN_SCOPE;
	else if (held)
		due_gate = VRF_IMPORT_GATE_NOTE;
	else
		due_gate = VRF_IMPORT_GATE_ASK;
	if (gate != due_gate)
		broken("the gate");

	for (unsigned int i = 0; i < n; i++) {
		have[i].removed = removed[i];
		if (removed[i]) {
			gone++;
			if (first_removed == n)
				first_removed = i;
		} else {
			live++;
			if (first_live == n)
				first_live = i;
		}
	}
	decides = gate == VRF_IMPORT_GATE_REMOVE_EVERYWHERE ||
		  (in_scope && gate != VRF_IMPORT_GATE_NOTE);
	wants = decides && gate == VRF_IMPORT_GATE_ASK && answer == VRF_IMPORT_WANTED;

	count = vrf_import_plan(gate, in_scope, answer, have, n, ops);
	if (count > VRF_IMPORT_PLAN_MAX(n))
		broken("more ops than the bound");
	if (!decides && count)
		broken("an op where nothing is decided");
	if (decides && !wants && count != live)
		broken("not one op per live import");
	if (wants && count != (live ? live : 1))
		broken("the number of ops of a wanted path");
	for (unsigned int j = 0; j < count; j++) {
		const struct vrf_import_plan_op *o = &ops[j];
		bool last = j == count - 1;

		if (o->kind != VRF_IMPORT_PLAN_ADD) {
			if (o->have >= n || seen[o->have])
				broken("an op of an import that is none, or of one twice");
			seen[o->have] = true;
		}
		switch (o->kind) {
		case VRF_IMPORT_PLAN_REMOVE:
			if (have[o->have].removed || (wants && (o->have == first_live || last)))
				broken("a REMOVE");
			if (o->duplicate != wants)
				broken("the mark of a second import");
			removes++;
			break;
		case VRF_IMPORT_PLAN_WRITE:
			if (!wants || !last || o->have != first_live)
				broken("a WRITE");
			break;
		case VRF_IMPORT_PLAN_RESTORE:
			if (!wants || live || o->have != first_removed)
				broken("a RESTORE");
			break;
		case VRF_IMPORT_PLAN_ADD:
			if (!wants || live || gone)
				broken("an ADD");
			break;
		default:
			broken("an op of no kind");
		}
	}
	if (removes != (!decides ? 0 : wants && live ? live - 1 : live))
		broken("the live imports that go");
}

/* One list under every operation, source, hold, scope and answer. Returns the inputs. */
static unsigned long run_list(const bool *removed, unsigned int n)
{
	unsigned long inputs = 0;
	int op, source, held, scope, answer;

	for (op = VRF_IMPORT_UPDATE; op <= VRF_IMPORT_DRAIN; op++)
		for (source = VRF_IMPORT_SOURCE_LIVE; source <= VRF_IMPORT_SOURCE_HISTORY; source++)
			for (held = 0; held < 2; held++)
				for (scope = 0; scope < 2; scope++)
					for (answer = VRF_IMPORT_WANTED;
					     answer <= VRF_IMPORT_INACTIVE; answer++, inputs++)
						check_input(op, source, held, scope, answer,
							    removed, n);
	return inputs;
}

static void run_inputs(void)
{
	unsigned long inputs = 0, lists = 0;
	unsigned int n, bits, i;
	bool removed[4];

	for (n = 0; n <= 4; n++)
		for (bits = 0; bits < 1u << n; bits++) {
			unsigned int gone = 0;

			for (i = 0; i < n; i++) {
				removed[i] = CHECK_FLAG(bits, 1u << i);
				gone += removed[i];
			}
			if (gone > 2 || n - gone > 2)
				continue;
			lists++;
			inputs += run_list(removed, n);
		}
	/* a list of l live and r removed ones has (l + r)! / (l! r!) orders */
	if (lists != 1 + 1 + 1 + 1 + 2 + 3 + 1 + 3 + 6)
		broken("the number of lists");
	if (inputs != 4 * 3 * 2 * 2 * 3 * lists)
		broken("the number of inputs");
	printf("vrf import plan: %lu inputs\n", inputs);
}

/* The model. */

enum place {
	/* not in its table: never received, or reaped (its removed imports hold it) */
	PLACE_NONE,
	PLACE_LINKED,
	/* taken off its destination, not reaped yet */
	PLACE_DETACHED,
};

struct msource {
	uint8_t place;
	/* enum vrf_import_source */
	uint8_t state;
	/* its route target: bit 0 or bit 1 */
	uint8_t rt;
};

struct mtarget {
	uint8_t policy;
	bool ended;
	/* a policy writer wrote the first half */
	bool half;
	/* the hold's release walks the table for it */
	bool walk;
};

struct mimport {
	uint8_t source;
	uint8_t target;
	bool removed;
	/* written from the path and the policy of now */
	bool fresh;
};

struct model {
	struct msource s[SOURCES];
	struct mtarget t[TARGETS];
	/* in the order of the record of each path */
	struct mimport c[MAXC];
	uint8_t n;
	bool held;
	/* the hold has the prefix of the two paths, noted for path noted_source */
	bool noted;
	uint8_t noted_source;
	/* it began with two live imports of one path in one target */
	bool doubled;
};

/* The policies a target goes through: the route targets it matches, its map, on or off. */
static const struct {
	uint8_t rts;
	bool denies_first;
	bool active;
} policies[] = {
	{ .rts = 1, .active = true },
	{ .rts = 3, .active = true },
	{ .rts = 3, .denies_first = true, .active = true },
	{ .rts = 2, .active = true },
	{ .rts = 3 },
};

static bool rts_meet(const struct model *m, int s, int t)
{
	return CHECK_FLAG(policies[m->t[t].policy].rts, m->s[s].rt);
}

static bool active(const struct model *m, int t)
{
	return policies[m->t[t].policy].active && !m->t[t].ended;
}

/* What is due, asked by the checks. */
static bool wanted(const struct model *m, int s, int t)
{
	return m->s[s].place == PLACE_LINKED && m->s[s].state == VRF_IMPORT_SOURCE_LIVE &&
	       active(m, t) && rts_meet(m, s, t) && !(policies[m->t[t].policy].denies_first && !s);
}

static enum vrf_import_answer ask(const struct model *m, int s, int t)
{
	if (m->t[t].half)
		violated(CHECK_HALF_POLICY);
	if (!active(m, t))
		return VRF_IMPORT_INACTIVE;
	if (!rts_meet(m, s, t) || (policies[m->t[t].policy].denies_first && !s))
		return VRF_IMPORT_REFUSED;
	return VRF_IMPORT_WANTED;
}

static unsigned int live(const struct model *m, int s, int t)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < m->n; i++)
		n += m->c[i].source == s && (t < 0 || m->c[i].target == t) && !m->c[i].removed;
	return n;
}

static void stale(struct model *m, int s, int t)
{
	for (unsigned int i = 0; i < m->n; i++)
		if ((s < 0 || m->c[i].source == s) && (t < 0 || m->c[i].target == t))
			m->c[i].fresh = false;
}

static unsigned int plan(enum vrf_import_gate gate, bool in_scope, enum vrf_import_answer answer,
			 const struct vrf_import_have *have, unsigned int n,
			 struct vrf_import_plan_op *ops)
{
	unsigned int count = vrf_import_plan(gate, in_scope, answer, have, n, ops);

	if (fault == FAULT_RESTORE_FIRST && gate == VRF_IMPORT_GATE_ASK && in_scope &&
	    answer == VRF_IMPORT_WANTED && n && have[0].removed) {
		ops[0] = (struct vrf_import_plan_op){ .kind = VRF_IMPORT_PLAN_RESTORE };
		return 1;
	}
	return count;
}

/* The pass of the path s for op. only: the one target, or -1. */
static void pass(struct model *m, int s, enum vrf_import_op op, int only)
{
	enum vrf_import_source source = m->s[s].state;
	struct model before = *m;
	enum vrf_import_gate gate;
	bool held = m->held;

	if (fault == FAULT_HISTORY_LIVE && source == VRF_IMPORT_SOURCE_HISTORY)
		source = VRF_IMPORT_SOURCE_LIVE;
	gate = vrf_import_gate(op, source, held);
	if (fault == FAULT_OUT_HELD && op == VRF_IMPORT_OUT && held)
		gate = VRF_IMPORT_GATE_NOTE;
	if (gate == VRF_IMPORT_GATE_NOTE) {
		if (!m->noted)
			m->noted_source = s;
		m->noted = true;
	}

	for (int t = 0; t < TARGETS; t++) {
		struct vrf_import_have have[MAXC];
		struct vrf_import_plan_op ops[VRF_IMPORT_PLAN_MAX(MAXC)];
		unsigned int copies[MAXC], n = 0, count;
		bool in_scope = only < 0 || only == t;
		enum vrf_import_answer answer = VRF_IMPORT_INACTIVE;

		if (fault == FAULT_OUT_ONLY && op == VRF_IMPORT_OUT && !in_scope)
			continue;
		if (fault == FAULT_OUT_BY_RT && op == VRF_IMPORT_OUT &&
		    (!active(m, t) || !rts_meet(m, s, t)))
			continue;
		if (gate == VRF_IMPORT_GATE_ASK && in_scope)
			answer = ask(m, s, t);
		if (fault == FAULT_SCOPE_INACTIVE)
			in_scope = true;
		for (unsigned int i = 0; i < m->n; i++)
			if (m->c[i].source == s && m->c[i].target == t) {
				copies[n] = i;
				have[n++].removed = m->c[i].removed;
			}
		count = plan(gate, in_scope, answer, have, n, ops);
		for (unsigned int j = 0; j < count; j++) {
			struct mimport *c;

			if (ops[j].kind == VRF_IMPORT_PLAN_ADD) {
				if (m->n == MAXC)
					broken("too many imports for the model");
				c = &m->c[m->n++];
				*c = (struct mimport){ .source = s, .target = t };
			} else {
				c = &m->c[copies[ops[j].have]];
			}
			c->removed = ops[j].kind == VRF_IMPORT_PLAN_REMOVE;
			c->fresh = ops[j].kind != VRF_IMPORT_PLAN_REMOVE;
		}

		/* the same question again: nothing, or the rewrite of what is there */
		n = 0;
		for (unsigned int i = 0; i < m->n; i++)
			if (m->c[i].source == s && m->c[i].target == t)
				have[n++].removed = m->c[i].removed;
		count = plan(gate, in_scope, answer, have, n, ops);
		if (count > 1 || (count && (ops[0].kind != VRF_IMPORT_PLAN_WRITE ||
					    answer != VRF_IMPORT_WANTED)))
			violated(CHECK_AGAIN);

		if (op != VRF_IMPORT_UPDATE)
			continue;
		if (only >= 0 && only != t) {
			if (live(m, s, t) != live(&before, s, t))
				violated(CHECK_SCOPE);
			continue;
		}
		if (m->s[s].state != VRF_IMPORT_SOURCE_LIVE) {
			if (live(m, s, t))
				violated(CHECK_NOT_A_ROUTE);
			continue;
		}
		if (held)
			continue;
		if (wanted(m, s, t) && live(m, s, t) != 1)
			violated(CHECK_ONE_WANTED);
		if (!wanted(m, s, t) && live(m, s, t))
			violated(CHECK_NONE_UNWANTED);
		for (unsigned int i = 0; i < m->n; i++) {
			struct mimport *c = &m->c[i];

			if (c->source != s || c->target != t)
				continue;
			if (!c->removed && !c->fresh)
				violated(CHECK_CONTENT);
			/* one import before, wanted now: it stays the one */
			if (wanted(m, s, t) && live(&before, s, t) == 1 && i < before.n &&
			    !before.c[i].removed && c->removed)
				violated(CHECK_WANTED_FLAGGED);
		}
	}

	if (op == VRF_IMPORT_UPDATE && held && m->s[s].state == VRF_IMPORT_SOURCE_LIVE) {
		if (m->n != before.n || memcmp(m->c, before.c, sizeof(m->c)))
			violated(CHECK_HELD_UNCHANGED);
		if (!m->noted)
			violated(CHECK_HELD_NOTED);
	}
	if (op == VRF_IMPORT_OUT && live(m, s, -1))
		violated(CHECK_OUT_NONE);
	if (op == VRF_IMPORT_REAP && live(m, s, -1))
		violated(CHECK_REAP_NONE);
}

/* The path leaves the table: the copies that go with it are its removed ones. */
static void imports_drop(struct model *m, int s, int t)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < m->n; i++) {
		if (m->c[i].removed && (s < 0 || m->c[i].source == s) &&
		    (t < 0 || m->c[i].target == t))
			continue;
		m->c[n++] = m->c[i];
	}
	memset(&m->c[n], 0, (MAXC - n) * sizeof(m->c[0]));
	m->n = n;
}

static void drain(struct model *m, int t)
{
	for (int s = 0; s < SOURCES; s++)
		pass(m, s, VRF_IMPORT_DRAIN, t);
	if (live(m, -1, t))
		broken("an import left in a target that takes all back");
}

static void walk(struct model *m, int t)
{
	for (int s = 0; s < SOURCES; s++)
		if (m->s[s].place == PLACE_LINKED)
			pass(m, s, VRF_IMPORT_UPDATE, t);
}

static void policy_next(struct model *m, int t)
{
	m->t[t].policy = (m->t[t].policy + 1) % array_size(policies);
	stale(m, -1, t);
}

static bool any_half(const struct model *m)
{
	return m->t[0].half || m->t[1].half;
}

/* The events. Each returns false where the state does not allow it. */

static bool ev_received(struct model *m, int s)
{
	if (m->s[s].place == PLACE_DETACHED ||
	    (m->s[s].place == PLACE_LINKED && m->s[s].state != VRF_IMPORT_SOURCE_LIVE))
		return false;
	if (m->s[s].place == PLACE_NONE) {
		/* a new path: the imports of the one before are not on its record */
		imports_drop(m, s, -1);
		m->s[s] = (struct msource){ PLACE_LINKED, VRF_IMPORT_SOURCE_LIVE, 1 };
	}
	pass(m, s, VRF_IMPORT_UPDATE, -1);
	return true;
}

static bool is_live(const struct model *m, int s)
{
	return m->s[s].place == PLACE_LINKED && m->s[s].state == VRF_IMPORT_SOURCE_LIVE;
}

static bool ev_changed(struct model *m, int s)
{
	if (!is_live(m, s))
		return false;
	m->s[s].rt ^= 3;
	stale(m, s, -1);
	pass(m, s, VRF_IMPORT_UPDATE, -1);
	return true;
}

/* An OUT, given a target it must not read. */
static bool ev_out(struct model *m, int s)
{
	if (m->s[s].place != PLACE_LINKED)
		return false;
	pass(m, s, VRF_IMPORT_OUT, 0);
	return true;
}

static bool ev_flagged(struct model *m, int s)
{
	if (m->s[s].place != PLACE_LINKED || m->s[s].state == VRF_IMPORT_SOURCE_REMOVED)
		return false;
	m->s[s].state = VRF_IMPORT_SOURCE_REMOVED;
	return true;
}

static bool ev_history(struct model *m, int s)
{
	if (!is_live(m, s))
		return false;
	m->s[s].state = VRF_IMPORT_SOURCE_HISTORY;
	return true;
}

static bool ev_reaped(struct model *m, int s)
{
	if (m->s[s].place != PLACE_LINKED || m->s[s].state != VRF_IMPORT_SOURCE_REMOVED)
		return false;
	m->s[s].place = PLACE_DETACHED;
	if (fault != FAULT_NO_REAP)
		pass(m, s, VRF_IMPORT_REAP, -1);
	if (live(m, s, -1))
		violated(CHECK_REAP_NONE);
	m->s[s].place = PLACE_NONE;
	return true;
}

static bool ev_restored(struct model *m, int s)
{
	if (m->s[s].place != PLACE_LINKED || m->s[s].state == VRF_IMPORT_SOURCE_LIVE)
		return false;
	m->s[s].state = VRF_IMPORT_SOURCE_LIVE;
	pass(m, s, VRF_IMPORT_UPDATE, -1);
	return true;
}

/* The end of a policy change: held it is the release's, else the walk runs. */
static void postchange(struct model *m, int t)
{
	if (m->held)
		m->t[t].walk = true;
	else
		walk(m, t);
}

static bool ev_decide(struct model *m, int t)
{
	if (m->t[t].half)
		return false;
	postchange(m, t);
	return true;
}

static bool ev_drain(struct model *m, int t)
{
	drain(m, t);
	return true;
}

static bool ev_policy_half(struct model *m, int t)
{
	if (!m->held || m->t[t].half)
		return false;
	m->t[t].half = true;
	return true;
}

static bool ev_policy_final(struct model *m, int t)
{
	if (!m->t[t].half)
		return false;
	m->t[t].half = false;
	policy_next(m, t);
	postchange(m, t);
	return true;
}

static bool ev_hold(struct model *m, int unused)
{
	if (m->held)
		return false;
	m->held = true;
	return true;
}

static bool ev_release(struct model *m, int unused)
{
	bool noted = m->noted, walked[TARGETS];

	if (!m->held || any_half(m))
		return false;
	m->held = m->noted = false;
	for (int t = 0; t < TARGETS; t++) {
		walked[t] = m->t[t].walk;
		if (m->t[t].walk)
			walk(m, t);
		m->t[t].walk = false;
	}
	for (int s = 0; noted && s < SOURCES; s++)
		if (m->s[s].place == PLACE_LINKED &&
		    (fault != FAULT_RELEASE_NOTED || s == m->noted_source))
			pass(m, s, VRF_IMPORT_UPDATE, -1);
	m->noted_source = 0;

	for (int s = 0; s < SOURCES; s++)
		for (int t = 0; t < TARGETS; t++) {
			if (m->s[s].place != PLACE_LINKED || (!noted && !walked[t]))
				continue;
			if (live(m, s, t) != wanted(m, s, t))
				violated(CHECK_RELEASE);
			for (unsigned int i = 0; i < m->n; i++)
				if (m->c[i].source == s && m->c[i].target == t &&
				    !m->c[i].removed && !m->c[i].fresh)
					violated(CHECK_RELEASE);
		}
	return true;
}

static bool ev_target_ends(struct model *m, int t)
{
	if (m->t[t].ended || m->t[t].half)
		return false;
	drain(m, t);
	m->t[t].ended = true;
	return true;
}

static bool ev_policy_of_ended(struct model *m, int t)
{
	if (!m->t[t].ended || m->t[t].half)
		return false;
	policy_next(m, t);
	postchange(m, t);
	return true;
}

/* A new instance of the name, without the imports of the one before. */
static bool ev_target_returns(struct model *m, int t)
{
	if (!m->t[t].ended || m->t[t].half)
		return false;
	if (live(m, 0, t) || live(m, 1, t))
		violated(CHECK_ENDED_NONE);
	imports_drop(m, -1, t);
	m->t[t] = (struct mtarget){};
	postchange(m, t);
	return true;
}

static bool ev_imports_reaped(struct model *m, int unused)
{
	imports_drop(m, -1, -1);
	return true;
}

static const struct {
	const char *name;
	bool (*run)(struct model *m, int arg);
	int args;
} events[] = {
	{ "received", ev_received, SOURCES },
	{ "changed", ev_changed, SOURCES },
	{ "OUT", ev_out, SOURCES },
	{ "flagged removed", ev_flagged, SOURCES },
	{ "kept as history", ev_history, SOURCES },
	{ "reaped", ev_reaped, SOURCES },
	{ "restored", ev_restored, SOURCES },
	{ "target decided again", ev_decide, TARGETS },
	{ "target drained", ev_drain, TARGETS },
	{ "policy half", ev_policy_half, TARGETS },
	{ "policy final", ev_policy_final, TARGETS },
	{ "target ends", ev_target_ends, TARGETS },
	{ "policy of an ended target", ev_policy_of_ended, TARGETS },
	{ "target returns", ev_target_returns, TARGETS },
	{ "hold taken", ev_hold, 1 },
	{ "hold released", ev_release, 1 },
	{ "imports reaped", ev_imports_reaped, 1 },
};

static void check_always(const struct model *m)
{
	for (int t = 0; t < TARGETS; t++)
		for (int s = 0; s < SOURCES; s++) {
			if (m->t[t].ended && live(m, s, t))
				violated(CHECK_ENDED_NONE);
			if (!m->doubled && live(m, s, t) > 1)
				violated(CHECK_TWO_LIVE);
		}
}

/* The states of one depth, each with the number of sequences that reach it. */
struct entry {
	struct model m;
	uint64_t sequences;
};

struct states {
	struct entry *e;
	size_t size;
	size_t used;
};

static void states_add(struct states *st, const struct model *m, uint64_t sequences);

static void states_init(struct states *st, size_t size)
{
	st->e = calloc(size, sizeof(*st->e));
	assert(st->e);
	st->size = size;
	st->used = 0;
}

static void states_grow(struct states *st)
{
	struct states bigger;

	states_init(&bigger, st->size * 2);
	for (size_t i = 0; i < st->size; i++)
		if (st->e[i].sequences)
			states_add(&bigger, &st->e[i].m, st->e[i].sequences);
	free(st->e);
	*st = bigger;
}

static void states_add(struct states *st, const struct model *m, uint64_t sequences)
{
	const uint8_t *bytes = (const uint8_t *)m;
	uint64_t h = 1469598103934665603ULL;
	size_t i;

	for (size_t b = 0; b < sizeof(*m); b++)
		h = (h ^ bytes[b]) * 1099511628211ULL;
	for (i = h & (st->size - 1); st->e[i].sequences; i = (i + 1) & (st->size - 1))
		if (!memcmp(&st->e[i].m, m, sizeof(*m))) {
			st->e[i].sequences += sequences;
			return;
		}
	st->e[i].m = *m;
	st->e[i].sequences = sequences;
	if (++st->used * 2 > st->size)
		states_grow(st);
}

/*
 * Every sequence of up to depth events from start. Returns their number at
 * the full depth, the states run in *visited. With a fault it stops when the
 * check it names has found it.
 */
static uint64_t explore(const struct model *start, int depth, uint64_t *visited)
{
	struct states now, next;
	uint64_t total = 0;

	*visited = 0;
	states_init(&now, 1024);
	states_add(&now, start, 1);
	for (int d = 0; d < depth; d++) {
		states_init(&next, 1024);
		total = 0;
		for (size_t i = 0; i < now.size; i++) {
			if (!now.e[i].sequences)
				continue;
			(*visited)++;
			for (size_t e = 0; e < array_size(events); e++)
				for (int arg = 0; arg < events[e].args; arg++) {
					struct model m = now.e[i].m;

					step_name = events[e].name;
					step_arg = arg;
					if (!events[e].run(&m, arg))
						continue;
					check_always(&m);
					if (fault && found[faults[fault].check]) {
						free(now.e);
						free(next.e);
						return 0;
					}
					states_add(&next, &m, now.e[i].sequences);
					total += now.e[i].sequences;
				}
		}
		free(now.e);
		now = next;
	}
	free(now.e);
	return total;
}

static void import_add(struct model *m, int s, int t, bool removed)
{
	m->c[m->n++] = (struct mimport){ s, t, removed, !removed };
}

#define STARTS 6

static const char *start_make(int start, struct model *m)
{
	/* the bytes between the fields count in the comparison of two states */
	memset(m, 0, sizeof(*m));
	if (!start)
		return "the empty state";
	m->s[0] = (struct msource){ PLACE_LINKED, VRF_IMPORT_SOURCE_LIVE, 1 };
	switch (start) {
	case 1:
		m->held = true;
		import_add(m, 0, 0, false);
		/* the other target is drained, its policy not written yet */
		import_add(m, 0, 1, true);
		return "a hold, a live import and a drained target";
	case 2:
		import_add(m, 0, 0, false);
		import_add(m, 0, 0, false);
		m->doubled = true;
		return "two live imports of one path";
	case 3:
		import_add(m, 0, 0, true);
		import_add(m, 0, 0, false);
		return "a removed import in front of a live one";
	case 4:
		m->s[0].state = VRF_IMPORT_SOURCE_REMOVED;
		import_add(m, 0, 0, false);
		import_add(m, 0, 1, false);
		return "a removed path without an OUT";
	case 5:
		m->t[1].ended = true;
		import_add(m, 0, 0, false);
		return "an ended target";
	}
	return NULL;
}

static void run_sequences(void)
{
	struct model start;
	const char *name;
	uint64_t sequences, visited;

	for (int i = 0; i < STARTS; i++) {
		int depth = i ? DEPTH_OTHER : DEPTH_EMPTY;

		name = start_make(i, &start);
		sequences = explore(&start, depth, &visited);
		printf("vrf import plan: %" PRIu64 " sequences of %d events from %s, %" PRIu64
		       " states\n",
		       sequences, depth, name, visited);
	}
}

static void run_faults(void)
{
	struct model start;
	uint64_t visited;

	for (fault = FAULT_NONE + 1; fault < FAULTS; fault++) {
		memset(found, 0, sizeof(found));
		for (int i = 0; i < STARTS && !found[faults[fault].check]; i++) {
			start_make(i, &start);
			explore(&start, i ? DEPTH_OTHER : DEPTH_EMPTY, &visited);
		}
		if (!found[faults[fault].check]) {
			printf("vrf import plan: failed: %s is not found by: %s\n",
			       faults[fault].name, check_names[faults[fault].check]);
			exit(1);
		}
		printf("vrf import plan: fault found: %s\n", faults[fault].name);
	}
	fault = FAULT_NONE;
}

/* The requests that reach a running pass. */

/* One step of a run against what is due. started: the op the pass was started for. */
static void check_take(const struct vrf_import_run *before, enum vrf_import_op started,
		       enum vrf_import_op op, bool same)
{
	bool out = op == VRF_IMPORT_OUT || op == VRF_IMPORT_REAP;
	bool was_out = before->op == VRF_IMPORT_OUT || before->op == VRF_IMPORT_REAP;
	bool stays = started == VRF_IMPORT_OUT || started == VRF_IMPORT_REAP || before->gave_up;
	struct vrf_import_run run = *before;
	bool recorded = vrf_import_run_take(&run, op, same);

	if (recorded == (was_out && out))
		broken("an inner request covered or recorded");
	if (!recorded) {
		if (memcmp(&run, before, sizeof(run)))
			broken("a covered request that changes the run");
		return;
	}
	if (!run.again || run.asks != before->asks || run.asked != before->asked ||
	    run.gave_up != before->gave_up)
		broken("the record of a request");
	if (run.all != (before->all || !same))
		broken("the targets of the next run");
	if (stays && run.op != before->op)
		broken("a pass of an OUT that turns into another");
	if (stays)
		return;
	if (out && run.op != op)
		broken("an OUT recorded as another request");
	if (op == VRF_IMPORT_UPDATE && run.op != VRF_IMPORT_UPDATE)
		broken("an UPDATE recorded as another request");
	if (op == VRF_IMPORT_DRAIN) {
		bool alone = before->op == VRF_IMPORT_DRAIN && same && !before->all;

		if (run.op != (was_out ? before->op
			       : alone ? VRF_IMPORT_DRAIN
				       : VRF_IMPORT_UPDATE))
			broken("a DRAIN recorded as another request");
	}
	/* it would empty the targets that do not drain */
	if (run.op == VRF_IMPORT_DRAIN && run.all)
		broken("a DRAIN of every target");
}

static void check_run_again(const struct vrf_import_run *before)
{
	struct vrf_import_run run = *before;
	bool more = vrf_import_run_again(&run);

	if (more != before->again || run.again || run.all != before->all)
		broken("whether another run follows");
	if (!more)
		return;
	if (before->op != VRF_IMPORT_UPDATE) {
		if (run.op != before->op || run.asks != before->asks || run.asked != before->asked)
			broken("a run that removes");
	} else if (before->asks) {
		if (run.op != VRF_IMPORT_UPDATE || run.asks != before->asks - 1 || run.gave_up)
			broken("a run that asks");
	} else if (run.op != VRF_IMPORT_OUT || run.asked != VRF_IMPORT_OUT || !run.gave_up) {
		broken("the runs used up");
	}
}

#define RUN_STATES 512

static void run_steps(void)
{
	struct {
		struct vrf_import_run run;
		enum vrf_import_op started;
		bool one;
	} st[RUN_STATES] = {};
	unsigned int n = 0, steps = 0, i, j;
	int op, one, same;

	for (op = VRF_IMPORT_UPDATE; op <= VRF_IMPORT_DRAIN; op++)
		for (one = op == VRF_IMPORT_DRAIN; one < 2; one++) {
			vrf_import_run_start(&st[n].run, op, !one, 3);
			if (st[n].run.op != (enum vrf_import_op)op || st[n].run.again ||
			    st[n].run.gave_up || st[n].run.all == one ||
			    st[n].run.asks != (op == VRF_IMPORT_UPDATE ? 2 : 3))
				broken("the start of a pass");
			st[n].started = op;
			st[n++].one = one;
		}
	for (i = 0; i < n; i++)
		/* the last event is the end of the run in hand */
		for (op = VRF_IMPORT_UPDATE; op <= VRF_IMPORT_DRAIN + 1; op++)
			for (same = 0; same <= (st[i].one && op <= VRF_IMPORT_DRAIN); same++) {
				struct vrf_import_run next = st[i].run;

				steps++;
				if (op <= VRF_IMPORT_DRAIN) {
					check_take(&st[i].run, st[i].started, op, same);
					vrf_import_run_take(&next, op, same);
				} else {
					check_run_again(&st[i].run);
					vrf_import_run_again(&next);
				}
				for (j = 0; j < n; j++)
					if (st[j].started == st[i].started &&
					    st[j].one == st[i].one && st[j].run.op == next.op &&
					    st[j].run.asked == next.asked &&
					    st[j].run.all == next.all &&
					    st[j].run.again == next.again &&
					    st[j].run.asks == next.asks &&
					    st[j].run.gave_up == next.gave_up)
						break;
				if (j < n)
					continue;
				if (n == RUN_STATES)
					broken("too many states of a run");
				st[n].run = next;
				st[n].started = st[i].started;
				st[n++].one = st[i].one;
			}
	printf("vrf import plan: %u steps from %u states of a running pass\n", steps, n);
}

/* The passes within passes. */

enum nest_check {
	NEST_IN_HAND,
	NEST_ENDS,
	NEST_GONE_NONE,
	NEST_AS_WANTED,
	NEST_OFF_NONE,
	NEST_GAVE_UP_NONE,
	NEST_CHECKS,
};

static const char *const nest_check_names[NEST_CHECKS] = {
	[NEST_IN_HAND] = "an import in hand is left alone",
	[NEST_ENDS] = "a pass ends",
	[NEST_GONE_NONE] = "no import of a path that is gone",
	[NEST_AS_WANTED] = "the imports are what is wanted at the end",
	[NEST_OFF_NONE] = "no import in a target that drained",
	[NEST_GAVE_UP_NONE] = "no import left by a pass that gave up",
};

enum nest_fault {
	NEST_FAULT_NONE,
	NEST_FAULT_AT_ONCE,
	NEST_FAULT_DROPPED,
	NEST_FAULT_FIRST_WINS,
	NEST_FAULT_OUT_TURNS,
	NEST_FAULT_NO_END,
	NEST_FAULT_DRAIN_BARE,
	NEST_FAULT_DRAIN_ASKED,
	NEST_FAULTS,
};

static const struct {
	const char *name;
	enum nest_check check;
} nest_faults[NEST_FAULTS] = {
	[NEST_FAULT_AT_ONCE] = { "an inner request run at once", NEST_IN_HAND },
	[NEST_FAULT_DROPPED] = { "an inner request dropped", NEST_AS_WANTED },
	[NEST_FAULT_FIRST_WINS] = { "the first of two inner requests kept", NEST_AS_WANTED },
	[NEST_FAULT_OUT_TURNS] = { "a pass of an OUT turned into an UPDATE", NEST_GONE_NONE },
	[NEST_FAULT_NO_END] = { "a pass that may ask for ever", NEST_ENDS },
	[NEST_FAULT_DRAIN_BARE] = { "a drain that no request of the path finds", NEST_IN_HAND },
	[NEST_FAULT_DRAIN_ASKED] = { "a target asked while it drains", NEST_OFF_NONE },
};

/* what a write, or the caller outside, asks for */
enum nest_event {
	NEST_NOTHING,
	/* a path is back or changed, for every target */
	NEST_BACK,
	/* a path is withdrawn, then flagged */
	NEST_GONE = NEST_BACK + SOURCES,
	/* a path is reaped */
	NEST_REAPED = NEST_GONE + SOURCES,
	/* a target decides one path again */
	NEST_ONE = NEST_REAPED + SOURCES,
	/* a target drains, then its import is off */
	NEST_DRAIN = NEST_ONE + SOURCES * TARGETS,
	NEST_EVENTS = NEST_DRAIN + TARGETS,
};

/* the inner requests chosen freely, before writes ask for nothing more */
#define NEST_CHOICES 4
/* the runs that ask, as the code takes them: two for each target */
#define NEST_ASKS (2 * TARGETS)
/* more writes than any case that ends takes, and more nesting */
#define NEST_WRITES 20000
#define NEST_DEPTH  64

struct nest_frame {
	/* the path of a pass, -1 for a drain */
	int path;
	int target;
	struct vrf_import_run run;
	struct nest_frame *outer;
};

static struct nest {
	bool live[SOURCES];
	bool wants[SOURCES][TARGETS];
	bool on[TARGETS];
	bool held;
	/* the import of the path in the target: none, and flagged removed */
	bool made[SOURCES][TARGETS];
	bool removed[SOURCES][TARGETS];
	bool in_hand[SOURCES][TARGETS];
	/* an update in the hold, whose release decides every target */
	bool noted[SOURCES];
	/* the start or a pass that gave up left it, and nothing decided it since */
	bool undecided[SOURCES][TARGETS];
	struct nest_frame *running;
	unsigned int depth;
	unsigned int writes;
	/* the choices: one each write, or by the path and whether it removes */
	bool forever;
	unsigned int choice[NEST_CHOICES];
	unsigned int chosen;
} nest;

static enum nest_fault nest_fault;
static bool nest_found[NEST_CHECKS];
static bool nest_stopped;
static unsigned int nest_deepest, nest_most_writes;
static unsigned long nest_gave_up;

static void nest_violated(enum nest_check check)
{
	nest_stopped = true;
	nest_found[check] = true;
	if (nest_fault != NEST_FAULT_NONE)
		return;
	printf("vrf import plan: failed: %s (%s, choices %u %u %u %u)\n", nest_check_names[check],
	       nest.forever ? "for ever" : "chosen", nest.choice[0], nest.choice[1],
	       nest.choice[2], nest.choice[3]);
	exit(1);
}

static void nest_event(unsigned int event);

/* A write of one import, which asks for something while it is in hand. */
static void nest_write(int s, int t, bool remove)
{
	unsigned int event = NEST_NOTHING;

	if (nest_stopped)
		return;
	if (nest.in_hand[s][t]) {
		nest_violated(NEST_IN_HAND);
		return;
	}
	if (++nest.writes == NEST_WRITES) {
		nest_violated(NEST_ENDS);
		return;
	}
	if (!remove) {
		nest.made[s][t] = true;
		nest.removed[s][t] = false;
	}
	if (nest.forever)
		event = nest.choice[2 * s + remove];
	else if (nest.chosen < NEST_CHOICES)
		event = nest.choice[nest.chosen++];
	nest.in_hand[s][t] = true;
	nest_event(event);
	nest.in_hand[s][t] = false;
	/* the flag of a removed one is written last */
	if (remove)
		nest.removed[s][t] = true;
}

static bool nest_draining(int t)
{
	const struct nest_frame *f;

	for (f = nest.running; f; f = f->outer)
		if (f->path < 0 && f->target == t)
			return true;
	return false;
}

static void nest_run_once(const struct nest_frame *f)
{
	enum vrf_import_gate gate = vrf_import_gate(f->run.op,
						    nest.live[f->path] ? VRF_IMPORT_SOURCE_LIVE
								       : VRF_IMPORT_SOURCE_REMOVED,
						    nest.held);

	nest.noted[f->path] |= gate == VRF_IMPORT_GATE_NOTE;
	for (int t = 0; t < TARGETS && !f->run.again && !nest_stopped; t++) {
		enum vrf_import_answer answer = VRF_IMPORT_REFUSED;
		struct vrf_import_plan_op ops[VRF_IMPORT_PLAN_MAX(1)];
		struct vrf_import_have have = { .removed = nest.removed[f->path][t] };
		bool in_scope = f->run.all || f->target == t;

		if (!nest.on[t] || (nest_draining(t) && nest_fault != NEST_FAULT_DRAIN_ASKED))
			answer = VRF_IMPORT_INACTIVE;
		else if (nest.wants[f->path][t])
			answer = VRF_IMPORT_WANTED;
		if (vrf_import_plan(gate, in_scope, answer, &have, nest.made[f->path][t], ops))
			nest_write(f->path, t, ops[0].kind == VRF_IMPORT_PLAN_REMOVE);
	}
}

static void nest_take(struct nest_frame *f, enum vrf_import_op op, bool same)
{
	if (nest_fault == NEST_FAULT_DROPPED ||
	    (nest_fault == NEST_FAULT_FIRST_WINS && f->run.again))
		return;
	vrf_import_run_take(&f->run, op, same);
	if (nest_fault == NEST_FAULT_OUT_TURNS && op == VRF_IMPORT_UPDATE)
		f->run.op = op;
}

/* The pass, in the shape it has in the code. */
static void nest_pass(int s, enum vrf_import_op op, int only)
{
	struct nest_frame frame = { .path = s, .target = only, .outer = nest.running };
	struct nest_frame *f;

	if (nest_stopped)
		return;
	for (f = nest.running; f && nest_fault != NEST_FAULT_AT_ONCE; f = f->outer)
		if (f->path == s) {
			nest_take(f, op, only >= 0 && only == f->target);
			return;
		}
	if (++nest.depth > NEST_DEPTH) {
		nest_violated(NEST_ENDS);
		return;
	}
	nest_deepest = MAX(nest_deepest, nest.depth);
	nest.running = &frame;
	vrf_import_run_start(&frame.run, op, only < 0, NEST_ASKS);
	do {
		nest_run_once(&frame);
		if (nest_fault == NEST_FAULT_NO_END)
			frame.run.asks = NEST_ASKS;
	} while (!nest_stopped && vrf_import_run_again(&frame.run));
	nest_gave_up += frame.run.gave_up;
	for (int t = 0; t < TARGETS && frame.run.gave_up && !nest_stopped; t++) {
		if (nest.made[s][t] && !nest.removed[s][t])
			nest_violated(NEST_GAVE_UP_NONE);
		nest.undecided[s][t] = true;
	}
	nest.running = frame.outer;
	nest.depth--;
}

static void nest_drain(int t)
{
	struct nest_frame frame = { .path = -1, .target = t, .outer = nest.running };

	nest.running = &frame;
	for (int s = 0; s < SOURCES; s++) {
		if (!nest.made[s][t] || nest.removed[s][t])
			continue;
		if (nest_fault == NEST_FAULT_DRAIN_BARE)
			nest_write(s, t, true);
		else
			nest_pass(s, VRF_IMPORT_DRAIN, t);
	}
	nest.running = frame.outer;
}

static void nest_event(unsigned int event)
{
	int s, t;

	if (event == NEST_NOTHING)
		return;
	if (event < NEST_GONE) {
		s = event - NEST_BACK;
		nest.live[s] = true;
		for (t = 0; t < TARGETS; t++)
			nest.undecided[s][t] = false;
		nest_pass(s, VRF_IMPORT_UPDATE, -1);
	} else if (event < NEST_ONE) {
		bool reaped = event >= NEST_REAPED;

		s = event - (reaped ? NEST_REAPED : NEST_GONE);
		nest_pass(s, reaped ? VRF_IMPORT_REAP : VRF_IMPORT_OUT, -1);
		nest.live[s] = false;
	} else if (event < NEST_DRAIN) {
		s = (event - NEST_ONE) / TARGETS;
		t = (event - NEST_ONE) % TARGETS;
		nest.undecided[s][t] = false;
		nest_pass(s, VRF_IMPORT_UPDATE, t);
	} else {
		t = event - NEST_DRAIN;
		nest_drain(t);
		nest.on[t] = false;
	}
}

/* One case from its start to its end, and what is due then. */
static void nest_case(const struct nest *start, unsigned int event)
{
	nest = *start;
	nest_stopped = false;
	nest_event(event);
	nest_most_writes = MAX(nest_most_writes, nest.writes);
	if (nest_stopped)
		return;
	for (int s = 0; s < SOURCES; s++)
		for (int t = 0; t < TARGETS; t++) {
			bool has = nest.made[s][t] && !nest.removed[s][t];

			if (has && !nest.live[s])
				nest_violated(NEST_GONE_NONE);
			else if (has && !nest.on[t] && !nest.noted[s])
				nest_violated(NEST_OFF_NONE);
			else if (nest.live[s] && !nest.held && !nest.undecided[s][t] &&
				 has != (nest.on[t] && nest.wants[s][t]))
				nest_violated(NEST_AS_WANTED);
		}
}

/*
 * The starts: what each target wants of each path, which paths are live, a
 * hold or none. The first path has its imports or none yet, the second has
 * what is wanted.
 */
#define NEST_STARTS (1u << (SOURCES * TARGETS + SOURCES + 2))

static void nest_start(struct nest *start, unsigned int bits)
{
	bool have_first;

	memset(start, 0, sizeof(*start));
	for (int s = 0; s < SOURCES; s++) {
		start->live[s] = CHECK_FLAG(bits, 1u << s);
		for (int t = 0; t < TARGETS; t++)
			start->wants[s][t] = CHECK_FLAG(bits, 1u << (SOURCES + s * TARGETS + t));
	}
	start->held = CHECK_FLAG(bits, 1u << (SOURCES + SOURCES * TARGETS));
	have_first = CHECK_FLAG(bits, 1u << (SOURCES + SOURCES * TARGETS + 1));
	for (int t = 0; t < TARGETS; t++) {
		start->on[t] = true;
		for (int s = 0; s < SOURCES; s++) {
			bool due = start->live[s] && start->wants[s][t];

			start->made[s][t] = due && (s || have_first);
			start->undecided[s][t] = start->made[s][t] != due;
		}
	}
}

/* Every case, or up to the one that check finds. Returns their number. */
static unsigned long nest_cases(bool forever, enum nest_check check)
{
	unsigned long cases = 0;
	struct nest start;
	unsigned int i;

	for (unsigned int bits = 0; bits < NEST_STARTS; bits++)
		for (unsigned int event = NEST_BACK; event < NEST_EVENTS; event++) {
			nest_start(&start, bits);
			start.forever = forever;
			do {
				cases++;
				nest_case(&start, event);
				if (nest_fault != NEST_FAULT_NONE && nest_found[check])
					return cases;
				/* the next choice, of those the case came to */
				i = forever ? NEST_CHOICES : nest.chosen;
				while (i && ++start.choice[i - 1] == NEST_EVENTS)
					start.choice[--i] = NEST_NOTHING;
			} while (i);
		}
	return cases;
}

static void run_nested(void)
{
	unsigned long cases = nest_cases(false, NEST_CHECKS);

	printf("vrf import plan: %lu cases of %d inner requests, %u passes deep, %u writes at most\n",
	       cases, NEST_CHOICES, nest_deepest, nest_most_writes);
	nest_deepest = nest_most_writes = 0;
	nest_gave_up = 0;
	cases = nest_cases(true, NEST_CHECKS);
	printf("vrf import plan: %lu cases that ask for ever, %u passes deep, %u writes at most\n",
	       cases, nest_deepest, nest_most_writes);
	if (!nest_gave_up)
		broken("no pass that used its runs up");
	for (nest_fault = NEST_FAULT_NONE + 1; nest_fault < NEST_FAULTS; nest_fault++) {
		memset(nest_found, 0, sizeof(nest_found));
		nest_cases(false, nest_faults[nest_fault].check);
		if (!nest_found[nest_faults[nest_fault].check])
			nest_cases(true, nest_faults[nest_fault].check);
		if (!nest_found[nest_faults[nest_fault].check]) {
			printf("vrf import plan: failed: %s is not found by: %s\n",
			       nest_faults[nest_fault].name,
			       nest_check_names[nest_faults[nest_fault].check]);
			exit(1);
		}
		printf("vrf import plan: fault found: %s\n", nest_faults[nest_fault].name);
	}
	nest_fault = NEST_FAULT_NONE;
}

int main(int argc, char **argv)
{
	run_inputs();
	run_steps();
	run_nested();
	run_sequences();
	run_faults();
	printf("vrf import plan: all: OK\n");
	return 0;
}
