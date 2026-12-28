// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which Ethernet segments are attached to which bonds, without I/O: every
 * configuration of two entries over two devices, every set of attached
 * segments, right or wrong, every sequence of two events, and a step that
 * did not take place. The steps are applied to a model of zebra's ports.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "zebra/zebra_evpn_es_plan.h"

static int failures;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failures += !ok;
}

/* ---- what has to hold after each run ---- */

enum rule {
	/* the attached pairs are those of the entries whose port is a bond */
	RULE_RESULT,
	/* the next run has no step */
	RULE_SETTLED,
	/* detaches first, no ESI at two ports, no port with two ESIs */
	RULE_ORDER,
	/* a pair that stays has no step but one for its settings */
	RULE_KEPT,
	/* the same result from no segment at all */
	RULE_PATH,
	/* the state says attached where the pair is */
	RULE_STATE,
	RULES,
};

static const char *const rule_text[RULES] = {
	[RULE_RESULT] = "each entry with a bond is attached there, and nothing else is",
	[RULE_SETTLED] = "a second run has no step",
	[RULE_ORDER] = "no ESI is ever at two ports, no port has two, all detaches come first",
	[RULE_KEPT] = "a segment that stays is left alone, but for changed settings",
	[RULE_PATH] = "the way there makes no difference",
	[RULE_STATE] = "the state says attached where the segment is, and why it is not",
};

static unsigned long broken[RULES];

static void hold(enum rule rule, bool ok)
{
	broken[rule] += !ok;
}

/* the rules since the last report, and how many runs they were asked after */
static void report(const char *what, unsigned long runs)
{
	char name[160];

	printf("%s: %lu runs\n", what, runs);
	for (int rule = 0; rule < RULES; rule++) {
		snprintfrr(name, sizeof(name), "%s, %s", what, rule_text[rule]);
		check(name, runs && !broken[rule]);
		broken[rule] = 0;
	}
}

/* ---- the model ---- */

#define ESIS	2
#define DEVICES 2
/* the indexes a device can have, the first two are those of device 0 */
#define INDEXES 4

enum dev_kind { ABSENT = 0, BOND, OTHER };

struct dev {
	enum dev_kind kind;
	/* 1 to INDEXES */
	ifindex_t ifindex;
};

struct entry {
	bool there;
	/* 0 to ESIS - 1 */
	uint8_t esi;
	/* 0: none, else the number of the device it names plus one */
	uint8_t names;
	enum evpn_es_entry kind;
};

struct conf {
	struct entry entry[2];
};

/* by ESI: the index it is attached at, 0: not attached */
struct ports {
	ifindex_t at[ESIS];
	enum evpn_es_entry kind[ESIS];
};

struct world {
	struct conf conf;
	struct dev dev[DEVICES];
	struct ports ports;
};

static struct conf confs[256];
static size_t n_confs;

static void confs_make(void)
{
	struct entry one[32] = {};
	size_t n = 1;

	for (int esi = 0; esi < ESIS; esi++)
		for (int names = 0; names <= DEVICES; names++)
			for (int kind = 0; kind < 2; kind++)
				one[n++] = (struct entry){ true, esi, names, kind };

	for (size_t a = 0; a < n; a++)
		for (size_t b = 0; b < n; b++) {
			/* one kind is enough at the second entry */
			if (one[b].there && one[b].kind)
				continue;
			/* the two that a commit refuses */
			if (one[a].there && one[b].there &&
			    (one[a].esi == one[b].esi ||
			     (one[a].names && one[a].names == one[b].names)))
				continue;
			assert(n_confs < array_size(confs));
			confs[n_confs++] = (struct conf){ { one[a], one[b] } };
		}
}

static esi_t esi_of(int esi)
{
	esi_t val = { .val = { 0x00, 0x11 } };

	val.val[ESI_BYTES - 1] = esi + 1;
	return val;
}

/* what plan() is given, and the way back from its steps to the model */
struct input {
	struct zebra_es_plan_entry entries[2];
	struct zebra_es_plan_attached attached[ESIS];
	size_t n_entries, n_attached;
	uint8_t entry_esi[2], attached_esi[ESIS];
};

static struct input input_of(const struct world *w)
{
	struct input in = {};

	for (int esi = 0; esi < ESIS; esi++) {
		for (int i = 0; i < 2; i++) {
			const struct entry *e = &w->conf.entry[i];
			struct zebra_es_plan_entry *to = &in.entries[in.n_entries];

			if (!e->there || e->esi != esi)
				continue;
			to->esi = esi_of(esi);
			to->names_interface = e->names;
			to->kind = e->kind;
			if (e->names) {
				const struct dev *dev = &w->dev[e->names - 1];

				to->port.found = dev->kind != ABSENT;
				to->port.bond = dev->kind == BOND;
				to->port.ifindex = dev->ifindex;
			}
			in.entry_esi[in.n_entries++] = esi;
		}
		if (w->ports.at[esi]) {
			in.attached[in.n_attached] = (struct zebra_es_plan_attached){
				esi_of(esi), w->ports.at[esi], w->ports.kind[esi]
			};
			in.attached_esi[in.n_attached++] = esi;
		}
	}
	return in;
}

/* the result that is wanted, written down without the lists of plan() */
static struct ports wanted(const struct world *w)
{
	struct ports to = {};

	for (int i = 0; i < 2; i++) {
		const struct entry *e = &w->conf.entry[i];

		if (!e->there || !e->names || w->dev[e->names - 1].kind != BOND)
			continue;
		to.at[e->esi] = w->dev[e->names - 1].ifindex;
		to.kind[e->esi] = e->kind;
	}
	return to;
}

static bool same(const struct ports *a, const struct ports *b)
{
	for (int esi = 0; esi < ESIS; esi++)
		if (a->at[esi] != b->at[esi] || (a->at[esi] && a->kind[esi] != b->kind[esi]))
			return false;
	return true;
}

/*
 * One run: the steps applied to the ports, but for the step number lost,
 * which does nothing (-1: every step does what it says). An attach does
 * nothing at a segment that is attached or a port that has one, as in zebra.
 * Returns the number of steps.
 */
static size_t run(struct world *w, int lost)
{
	const struct input in = input_of(w);
	const struct ports before = w->ports, to = wanted(w);
	struct zebra_es_plan_step steps[2 + ESIS];
	size_t n = zebra_es_plan(in.entries, in.n_entries, in.attached, in.n_attached, steps);
	bool coming = false;

	assert(n <= in.n_entries + in.n_attached);
	for (size_t i = 0; i < n; i++) {
		bool detach = steps[i].op == ZEBRA_ES_PLAN_DETACH;
		int esi = detach ? in.attached_esi[steps[i].at] : in.entry_esi[steps[i].at];
		const struct zebra_es_plan_entry *e = &in.entries[steps[i].at];
		bool taken = false;

		hold(RULE_ORDER, !(detach && coming));
		coming |= !detach;
		if (before.at[esi] && before.at[esi] == to.at[esi])
			hold(RULE_KEPT, steps[i].op == ZEBRA_ES_PLAN_SETTINGS &&
						before.kind[esi] != to.kind[esi]);
		if ((int)i == lost)
			continue;
		switch (steps[i].op) {
		case ZEBRA_ES_PLAN_DETACH:
			w->ports.at[esi] = 0;
			break;
		case ZEBRA_ES_PLAN_ATTACH:
			for (int other = 0; other < ESIS; other++)
				taken |= w->ports.at[other] == e->port.ifindex;
			taken |= !!w->ports.at[esi];
			/* only behind a detach that was lost */
			hold(RULE_ORDER, !taken || lost >= 0);
			if (taken)
				break;
			w->ports.at[esi] = e->port.ifindex;
			w->ports.kind[esi] = e->kind;
			break;
		case ZEBRA_ES_PLAN_SETTINGS:
			w->ports.kind[esi] = e->kind;
			break;
		}
	}
	return n;
}

/* the state of each entry against what is attached and the devices */
static void states_hold(const struct world *w)
{
	const struct input in = input_of(w);

	for (size_t i = 0; i < in.n_entries; i++) {
		const struct zebra_es_plan_entry *e = &in.entries[i];
		ifindex_t at = w->ports.at[in.entry_esi[i]];
		enum zebra_es_attachment_state state = zebra_es_plan_state(e);

		hold(RULE_STATE, (state == ZEBRA_ES_ATTACHED) == !!at);
		if (at)
			hold(RULE_STATE, at == e->port.ifindex);
		else if (!e->names_interface)
			hold(RULE_STATE, state == ZEBRA_ES_NO_ATTACHMENT);
		else
			hold(RULE_STATE, state == (e->port.found ? ZEBRA_ES_NOT_A_BOND
								 : ZEBRA_ES_INTERFACE_MISSING));
	}
}

/* a run in which every step does what it says, and all that holds after it */
static void run_holds(struct world *w)
{
	const struct ports to = wanted(w);
	struct world again, empty = *w;

	run(w, -1);
	hold(RULE_RESULT, same(&w->ports, &to));
	again = *w;
	hold(RULE_SETTLED, run(&again, -1) == 0);
	memset(&empty.ports, 0, sizeof(empty.ports));
	run(&empty, -1);
	hold(RULE_PATH, same(&w->ports, &empty.ports));
	states_hold(w);
}

/* ---- the events ---- */

enum dev_event {
	COMES_AS_BOND,
	COMES_AS_OTHER,
	/* the name has another device, no delete was told */
	NEW_INDEX,
	GOES,
	/* down, and renamed to the name of the other device, which is not there */
	RENAMED,
	DEV_EVENTS,
};

static size_t n_events(void)
{
	return n_confs + DEVICES * DEV_EVENTS;
}

/* what zebra does by itself where a device ends: its segment is detached */
static void device_ends(struct world *w, ifindex_t ifindex, bool by_itself)
{
	for (int esi = 0; esi < ESIS; esi++)
		if (by_itself && w->ports.at[esi] == ifindex)
			w->ports.at[esi] = 0;
}

/* false: the event cannot happen here */
static bool event(struct world *w, size_t what, bool by_itself)
{
	struct dev *dev, *other;
	ifindex_t base;

	if (what < n_confs) {
		w->conf = confs[what];
		return true;
	}
	what -= n_confs;
	dev = &w->dev[what / DEV_EVENTS];
	other = &w->dev[1 - what / DEV_EVENTS];
	/* an index that neither device has */
	for (base = 1; base == dev->ifindex || base == other->ifindex; base++)
		;
	switch ((enum dev_event)(what % DEV_EVENTS)) {
	case COMES_AS_BOND:
	case COMES_AS_OTHER:
		if (dev->kind != ABSENT)
			return false;
		dev->kind = what % DEV_EVENTS == COMES_AS_BOND ? BOND : OTHER;
		dev->ifindex = base;
		return true;
	case NEW_INDEX:
		if (dev->kind == ABSENT)
			return false;
		dev->ifindex = base;
		return true;
	case GOES:
		if (dev->kind == ABSENT)
			return false;
		device_ends(w, dev->ifindex, by_itself);
		*dev = (struct dev){};
		return true;
	case RENAMED:
		if (dev->kind == ABSENT || other->kind != ABSENT)
			return false;
		device_ends(w, dev->ifindex, by_itself);
		*other = *dev;
		*dev = (struct dev){};
		return true;
	case DEV_EVENTS:
		break;
	}
	return false;
}

/* each device absent, a bond or another kind, under one of its own indexes */
#define DEV_STATES 5

static struct dev dev_state(int device, int state)
{
	if (!state)
		return (struct dev){};
	return (struct dev){ state <= 2 ? BOND : OTHER, device * 2 + 1 + (state - 1) % 2 };
}

/* ---- all of it ---- */

/* every configuration and devices, every set of attached segments, also those no entry has */
static void every_state(void)
{
	unsigned long runs = 0;

	for (size_t c = 0; c < n_confs; c++)
		for (int d = 0; d < DEV_STATES * DEV_STATES; d++)
			for (int p = 0; p < (INDEXES * 2 + 1) * (INDEXES * 2 + 1); p++) {
				int one = p % (INDEXES * 2 + 1), two = p / (INDEXES * 2 + 1);
				struct world w = { .conf = confs[c] };

				w.dev[0] = dev_state(0, d % DEV_STATES);
				w.dev[1] = dev_state(1, d / DEV_STATES);
				w.ports.at[0] = (one + 1) / 2;
				w.ports.kind[0] = one % 2;
				w.ports.at[1] = (two + 1) / 2;
				w.ports.kind[1] = two % 2;
				/* a port has one segment at most */
				if (w.ports.at[0] && w.ports.at[0] == w.ports.at[1])
					continue;
				run_holds(&w);
				runs++;
			}
	report("states", runs);
}

/*
 * Every sequence of two events from every state that a run left. The run
 * after the first event loses each of its steps once, or none. lost_twice:
 * the run after the second one does too, and the next one puts it right.
 */
static void every_event(void)
{
	unsigned long runs = 0, lost_runs = 0;

	for (size_t s = 0; s < n_confs * DEV_STATES * DEV_STATES; s++)
		for (size_t x = 0; x < n_events() * 2; x++) {
			struct world start = { .conf = confs[s / (DEV_STATES * DEV_STATES)] };
			bool by_itself = x % 2;
			size_t n;

			start.dev[0] = dev_state(0, s % DEV_STATES);
			start.dev[1] = dev_state(1, s / DEV_STATES % DEV_STATES);
			run(&start, -1);
			if (!event(&start, x / 2, by_itself))
				continue;
			n = run(&(struct world){ start.conf,
						 { start.dev[0], start.dev[1] },
						 start.ports },
				-1);
			for (int lost = -1; lost < (int)n; lost++) {
				struct world first = start;

				if (lost < 0) {
					run_holds(&first);
				} else {
					run(&first, lost);
					/* the next message or commit, with nothing new */
					struct world next = first;

					run_holds(&next);
					lost_runs++;
				}
				for (size_t y = 0; y < n_events(); y++) {
					struct world second = first;

					if (!event(&second, y, by_itself))
						continue;
					run_holds(&second);
					runs++;
				}
			}
		}
	report("two events", runs);
	check("a step that did not take place, the next run has it again", lost_runs > 0);
}

/* ---- the lists ---- */

#define LIST_ESIS 5

/*
 * Five ESIs, each in neither list, in one of them or in both, at the same
 * index or at another one: the two lists are walked side by side.
 */
static void every_pair_of_lists(void)
{
	enum { NEITHER, ENTRY, ATTACHED, BOTH, MOVED, WAYS };
	unsigned long wrong = 0, runs = 0;
	int ways = 1;

	for (int i = 0; i < LIST_ESIS; i++)
		ways *= WAYS;
	for (int way = 0; way < ways; way++) {
		struct zebra_es_plan_entry entries[LIST_ESIS] = {};
		struct zebra_es_plan_attached attached[LIST_ESIS] = {};
		struct zebra_es_plan_step steps[2 * LIST_ESIS], want[2 * LIST_ESIS];
		size_t n_entries = 0, n_attached = 0, n = 0, n_attaches = 0;
		struct zebra_es_plan_step attaches[LIST_ESIS];

		for (int esi = 0, left = way; esi < LIST_ESIS; esi++, left /= WAYS) {
			int is = left % WAYS;

			if (is == ATTACHED || is == MOVED)
				want[n++] = (struct zebra_es_plan_step){ ZEBRA_ES_PLAN_DETACH,
									 n_attached };
			if (is == ENTRY || is == MOVED)
				attaches[n_attaches++] = (struct zebra_es_plan_step){
					ZEBRA_ES_PLAN_ATTACH, n_entries
				};
			if (is == ATTACHED || is == BOTH || is == MOVED)
				attached[n_attached++] =
					(struct zebra_es_plan_attached){ esi_of(esi), esi + 1, 0 };
			if (is == ENTRY || is == BOTH || is == MOVED)
				entries[n_entries++] = (struct zebra_es_plan_entry){
					.esi = esi_of(esi),
					.names_interface = true,
					.port = { .found = true,
						  .bond = true,
						  .ifindex = is == MOVED ? esi + 11 : esi + 1 },
					.kind = EVPN_ES_ENTRY_ALL_ACTIVE,
				};
		}
		for (size_t i = 0; i < n_attaches; i++)
			want[n++] = attaches[i];

		if (zebra_es_plan(entries, n_entries, attached, n_attached, steps) != n)
			wrong++;
		else
			for (size_t i = 0; i < n; i++)
				wrong += steps[i].op != want[i].op || steps[i].at != want[i].at;
		runs++;
	}
	printf("lists: %lu runs\n", runs);
	check("lists: five ESIs, each in either list or in both", runs == 3125 && !wrong);
}

/* ---- the link that is held down ---- */

/*
 * Each entry at each device. What is held is written down as the few that are, not as
 * the condition: a plain port, or what a VLAN device in a bridge is on.
 */
static void every_hold(void)
{
	static const enum evpn_es_entry kinds[] = {
		EVPN_ES_ENTRY_ALL_ACTIVE,
		EVPN_ES_ENTRY_SINGLE_ACTIVE,
		EVPN_ES_ENTRY_DISABLED,
	};
	unsigned int wrong = 0, held = 0, runs = 0;

	for (unsigned int bits = 0; bits < 64; bits++)
		for (size_t k = 0; k < array_size(kinds); k++) {
			const struct zebra_es_plan_entry entry = {
				.names_interface = bits & 1,
				.port = { .found = bits & 2,
					  .bond = bits & 4,
					  .vxlan = bits & 8,
					  .bridged = bits & 16,
					  .closed_by_bond = bits & 32,
					  .ifindex = 1 },
				.kind = kinds[k],
			};
			bool want = bits == (1 | 2 | 16) && k > 0;

			wrong += zebra_es_plan_holds(&entry) != want;
			/* what has a segment is closed by the segment */
			wrong += zebra_es_plan_holds(&entry) &&
				 zebra_es_plan_state(&entry) == ZEBRA_ES_ATTACHED;
			held += want;
			runs++;
		}
	check("holds: a port in a bridge that is no bond, for an entry that closes it",
	      runs == 192 && held == 2 && !wrong);
}

/* The entry names a member, and its bond is in a bridge */
static void member_holds(void)
{
	struct zebra_es_plan_entry entry = {
		.names_interface = true,
		.port = { .found = true, .bridged = true, .ifindex = 1 },
		.kind = EVPN_ES_ENTRY_SINGLE_ACTIVE,
	};

	check("holds: the member of a bond in a bridge", zebra_es_plan_holds(&entry));
	entry.port.closed_by_bond = true;
	check("holds: not one whose bond another entry closes", !zebra_es_plan_holds(&entry));
}

/*
 * From each configuration of a bond and of its member, or of a plain port, to each other
 * one: what an entry closes before and behind the commit is closed at each moment of it.
 */
enum { NO_ENTRY = -1, ENTRY_KINDS = EVPN_ES_ENTRY_DISABLED + 1 };

struct port_world {
	/* the kinds of the entries that name the bond and the port */
	int bond, port;
	bool member;
	bool held;
	/* the kind of the segment at the bond, or NO_ENTRY */
	int segment;
	/* a pass has seen that the filters of the segment close the bond */
	bool seen;
};

static bool closes(int kind)
{
	return kind != NO_ENTRY && kind != EVPN_ES_ENTRY_ALL_ACTIVE;
}

static bool port_closed(const struct port_world *w)
{
	return w->held || (w->member && closes(w->segment) && w->seen);
}

static bool wants_closed(const struct port_world *w)
{
	return closes(w->port) || (w->member && closes(w->bond));
}

static void port_turn(struct port_world *w, enum zebra_es_plan_turn turn)
{
	const struct zebra_es_plan_entry entry = {
		.names_interface = w->port != NO_ENTRY,
		.port = { .found = true,
			  .bridged = true,
			  .closed_by_bond = w->member && closes(w->bond),
			  .bond_unjudged = !w->seen,
			  .ifindex = 1 },
		.kind = w->port == NO_ENTRY ? EVPN_ES_ENTRY_ALL_ACTIVE : w->port,
	};

	w->held ^= zebra_es_plan_hold_turns(&entry, w->held, turn);
}

/* The steps of the plan for the bond, one by one. open: how often the port was open behind one */
static void port_pass(struct port_world *w, bool stays, unsigned int *open)
{
	const struct zebra_es_plan_entry entry = {
		.esi = esi_of(0),
		.names_interface = true,
		.port = { .found = true, .bond = true, .ifindex = 2 },
		.kind = w->bond,
	};
	const struct zebra_es_plan_attached attached = { esi_of(0), 2, w->segment };
	struct zebra_es_plan_step steps[2];
	size_t n = zebra_es_plan(&entry, w->bond != NO_ENTRY, &attached, w->segment != NO_ENTRY,
				 steps);

	for (size_t i = 0; i < n; i++) {
		w->seen &= steps[i].op == ZEBRA_ES_PLAN_SETTINGS && closes(w->segment);
		w->segment = steps[i].op == ZEBRA_ES_PLAN_DETACH ? NO_ENTRY : w->bond;
		*open += stays && !port_closed(w);
	}
}

static void every_commit(void)
{
	unsigned int open = 0, late = 0, wrong = 0, runs = 0;

	for (int way = 0; way < 2 * 4 * 4 * 4 * 4; way++) {
		struct port_world w = { .member = way & 1, .segment = NO_ENTRY };
		int from_bond = way / 2 % 4 - 1, from_port = way / 8 % 4 - 1;
		bool stays;

		if (!w.member && (from_bond != NO_ENTRY || way / 32 % 4))
			continue;
		w.bond = w.segment = from_bond;
		w.port = from_port;
		w.seen = closes(from_bond);
		port_turn(&w, ZEBRA_ES_PLAN_CLOSES);
		wrong += closes(from_port) && !port_closed(&w);

		stays = wants_closed(&w);
		w.bond = way / 32 % 4 - 1;
		w.port = way / 128 - 1;
		stays &= wants_closed(&w);
		port_turn(&w, ZEBRA_ES_PLAN_CLOSES);
		open += stays && !port_closed(&w);
		late += closes(w.port) && !closes(w.bond) && !w.held;
		port_pass(&w, stays, &open);
		wrong += w.segment != w.bond;
		port_turn(&w, ZEBRA_ES_PLAN_OPENS);
		open += stays && !port_closed(&w);
		/* the pass behind the commit */
		w.seen = closes(w.segment);
		port_turn(&w, ZEBRA_ES_PLAN_OPENS);
		open += stays && !port_closed(&w);
		wrong += closes(w.port) != port_closed(&w) && !(w.member && closes(w.bond));
		wrong += w.held && w.member && closes(w.bond);
		runs++;
	}
	check("a commit: a port that is closed before it and behind it is never open",
	      runs == 272 && !open);
	check("a commit: a new hold is there in front of the first step", !late);
	check("a commit: a port is held for as long as nothing else closes it", !wrong);
}

/* ---- the cases that have a name ---- */

static struct world two_segments(void)
{
	struct world w = { .conf = { { { true, 0, 1 }, { true, 1, 2 } } },
			   .dev = { { BOND, 1 }, { BOND, 3 } } };

	run(&w, -1);
	return w;
}

static void named_cases(void)
{
	struct world w = two_segments();

	check("case: two entries, two bonds", w.ports.at[0] == 1 && w.ports.at[1] == 3);
	w.conf.entry[0].names = 2;
	w.conf.entry[1].names = 1;
	check("case: they swap their interfaces: two detaches, two attaches",
	      run(&w, -1) == 4 && w.ports.at[0] == 3 && w.ports.at[1] == 1);
	w.conf = (struct conf){ { w.conf.entry[1], w.conf.entry[0] } };
	check("case: they swap their names: no step", run(&w, -1) == 0);
	w.dev[0].ifindex = 2;
	check("case: a new bond of the same name: detached and attached",
	      run(&w, -1) == 2 && w.ports.at[1] == 2);
	w.dev[1].kind = OTHER;
	check("case: another kind of device under the name: detached",
	      run(&w, -1) == 1 && !w.ports.at[0]);
	w.conf.entry[0].kind = EVPN_ES_ENTRY_DISABLED;
	check("case: another mode: one step",
	      run(&w, -1) == 1 && w.ports.kind[1] == EVPN_ES_ENTRY_DISABLED && w.ports.at[1] == 2);
	w.conf.entry[0].names = 0;
	check("case: an entry without an interface: detached", run(&w, -1) == 1 && !w.ports.at[1]);
	check("case: no entry and no segment: no step", zebra_es_plan(NULL, 0, NULL, 0, NULL) == 0);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	confs_make();
	printf("%zu configurations, %zu events\n", n_confs, n_events());
	named_cases();
	every_pair_of_lists();
	every_hold();
	member_holds();
	every_commit();
	every_state();
	every_event();
	return failures ? 1 : 0;
}
