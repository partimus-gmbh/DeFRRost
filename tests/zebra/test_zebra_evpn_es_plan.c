// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which Ethernet segments are attached to which ports, without I/O: every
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
	/* the attached pairs are those of the entries whose device can be their port */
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
	[RULE_RESULT] = "each entry with a port for it is attached there, and nothing else is",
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

/* PLAIN: a port of a bridge that is no bond. It is the port of an entry that closes it alone */
enum dev_kind { ABSENT = 0, BOND, PLAIN, OTHER };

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
				to->port.plain = dev->kind == PLAIN;
				to->port.in_bridge = dev->kind == PLAIN;
				to->port.bridged = dev->kind == PLAIN;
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

static bool can_be_port(const struct dev *dev, enum evpn_es_entry kind)
{
	return dev->kind == BOND || (dev->kind == PLAIN && kind != EVPN_ES_ENTRY_ALL_ACTIVE);
}

/* the result that is wanted, written down without the lists of plan() */
static struct ports wanted(const struct world *w)
{
	struct ports to = {};

	for (int i = 0; i < 2; i++) {
		const struct entry *e = &w->conf.entry[i];

		if (!e->there || !e->names || !can_be_port(&w->dev[e->names - 1], e->kind))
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
	COMES_AS_PLAIN,
	COMES_AS_OTHER,
	/* a device that is no bond leaves its bridge, or comes into one */
	BRIDGED,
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
	case COMES_AS_PLAIN:
	case COMES_AS_OTHER:
		if (dev->kind != ABSENT)
			return false;
		dev->kind = BOND + what % DEV_EVENTS - COMES_AS_BOND;
		dev->ifindex = base;
		return true;
	case BRIDGED:
		if (dev->kind != PLAIN && dev->kind != OTHER)
			return false;
		dev->kind = dev->kind == PLAIN ? OTHER : PLAIN;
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

/* each device absent, a bond, a port of a bridge or another kind, under one of its own indexes */
#define DEV_STATES 7

static struct dev dev_state(int device, int state)
{
	if (!state)
		return (struct dev){};
	return (struct dev){ BOND + (state - 1) / 2, device * 2 + 1 + (state - 1) % 2 };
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

/* The devices that an entry can name, and what becomes of one that closes its port */
static const struct {
	const char *what;
	struct zebra_es_plan_port port;
	enum zebra_es_attachment_state state;
	bool held;
} devices[] = {
	{ "none", {}, ZEBRA_ES_INTERFACE_MISSING },
	{ "a bond", { .found = true, .bond = true }, ZEBRA_ES_ATTACHED },
	{ "a port of a bridge",
	  { .found = true, .plain = true, .in_bridge = true, .bridged = true },
	  ZEBRA_ES_ATTACHED },
	{ "an uplink", { .found = true, .plain = true }, ZEBRA_ES_NOT_BRIDGED },
	{ "a port whose VLAN device is in a bridge",
	  { .found = true, .plain = true, .bridged = true },
	  ZEBRA_ES_NOT_A_BOND,
	  true },
	{ "a member of a bond in a bridge",
	  { .found = true, .plain = true, .member = true, .bridged = true },
	  ZEBRA_ES_NOT_A_BOND,
	  true },
	{ "a member of a bond that an entry closes",
	  { .found = true, .plain = true, .member = true, .bridged = true, .closed_by_bond = true },
	  ZEBRA_ES_NOT_A_BOND },
	{ "a member of a bond in no bridge",
	  { .found = true, .plain = true, .member = true },
	  ZEBRA_ES_NOT_A_BOND },
	{ "a VLAN device in a bridge",
	  { .found = true, .in_bridge = true, .bridged = true },
	  ZEBRA_ES_NOT_A_BOND,
	  true },
	{ "a VXLAN device in a bridge",
	  { .found = true, .vxlan = true, .in_bridge = true, .bridged = true },
	  ZEBRA_ES_NOT_A_BOND },
	{ "a bridge", { .found = true }, ZEBRA_ES_NOT_A_BOND },
};

static void every_device(void)
{
	char name[160];

	for (size_t d = 0; d < array_size(devices); d++) {
		bool ok = true;

		for (int kind = EVPN_ES_ENTRY_ALL_ACTIVE; kind <= EVPN_ES_ENTRY_DISABLED; kind++) {
			const bool closes = kind != EVPN_ES_ENTRY_ALL_ACTIVE;
			struct zebra_es_plan_entry entry = {
				.names_interface = true,
				.port = devices[d].port,
				.kind = kind,
			};
			enum zebra_es_attachment_state state = devices[d].state;

			/* all-active is for a bond alone */
			if (!closes && devices[d].port.found && !devices[d].port.bond)
				state = ZEBRA_ES_NOT_A_BOND;
			ok &= zebra_es_plan_state(&entry) == state;
			ok &= zebra_es_plan_holds(&entry) == (closes && devices[d].held);
			entry.names_interface = false;
			ok &= zebra_es_plan_state(&entry) == ZEBRA_ES_NO_ATTACHMENT &&
			      !zebra_es_plan_holds(&entry);
		}
		snprintfrr(name, sizeof(name), "an entry that names %s", devices[d].what);
		check(name, ok);
	}
}

/* Also what no device is: an entry that is to close a device in a bridge has a way to it */
static void every_hold(void)
{
	unsigned int open = 0, both = 0, wrong = 0, held = 0, runs = 0;

	for (unsigned int bits = 0; bits < 256; bits++)
		for (int kind = EVPN_ES_ENTRY_ALL_ACTIVE; kind <= EVPN_ES_ENTRY_DISABLED; kind++) {
			const struct zebra_es_plan_entry entry = {
				.names_interface = true,
				.port = { .found = bits & 1,
					  .bond = bits & 2,
					  .plain = bits & 4,
					  .vxlan = bits & 8,
					  .member = bits & 16,
					  .in_bridge = bits & 32,
					  .bridged = bits & (32 | 64),
					  .closed_by_bond = bits & 128,
					  .ifindex = 1 },
				.kind = kind,
			};
			const bool hold = zebra_es_plan_holds(&entry);
			const bool there = zebra_es_plan_state(&entry) == ZEBRA_ES_ATTACHED;

			both += hold && there;
			wrong += hold && (kind == EVPN_ES_ENTRY_ALL_ACTIVE ||
					  !entry.port.bridged || entry.port.vxlan);
			wrong += there && !entry.port.bond &&
				 (kind == EVPN_ES_ENTRY_ALL_ACTIVE || !entry.port.in_bridge ||
				  entry.port.member || !entry.port.plain);
			open += kind != EVPN_ES_ENTRY_ALL_ACTIVE && entry.port.found &&
				entry.port.bridged && !entry.port.vxlan &&
				!entry.port.closed_by_bond && !hold && !there;
			held += hold;
			runs++;
		}
	check("holds: no device in a bridge is left open by an entry that closes it",
	      runs == 768 && held && !open);
	check("holds: what has a segment is closed by the segment", !both);
	check("holds: not for all-active, nor without a bridge, nor a VXLAN device", !wrong);
}

/*
 * From each configuration of a bond and of a port, the port in each place, to each other
 * one: by a commit, or by a message that has the port elsewhere. What an entry closes
 * before and behind it is closed at each moment of it.
 */
enum { NO_ENTRY = -1, ENTRY_KINDS = EVPN_ES_ENTRY_DISABLED + 1 };

enum place {
	/* the port is in the bridge */
	IN_BRIDGE,
	/* a VLAN device on it is */
	ON_TOP,
	/* the bond is, and the port is a member of it */
	MEMBER,
	PLACES,
};

/* The segment of one of the two */
struct port_segment {
	/* the kind of its entry, or NO_ENTRY */
	int kind;
	/* a pass has seen that its filters close the device */
	bool seen;
};

struct port_world {
	/* the kinds of the entries that name the bond and the port */
	int bond, port;
	enum place place;
	bool held;
	struct port_segment at_bond, at_port;
	/* the ESI of the bond's entry is behind that of the port's */
	bool bond_last;
};

static bool closes(int kind)
{
	return kind != NO_ENTRY && kind != EVPN_ES_ENTRY_ALL_ACTIVE;
}

/* The rows of the port's own segment go with that, also where it is a member by now */
static bool port_closed(const struct port_world *w)
{
	return w->held || (closes(w->at_port.kind) && w->at_port.seen) ||
	       (w->place == MEMBER && closes(w->at_bond.kind) && w->at_bond.seen);
}

static bool wants_closed(const struct port_world *w)
{
	return closes(w->port) || (w->place == MEMBER && closes(w->bond));
}

static struct zebra_es_plan_entry port_entry(const struct port_world *w)
{
	const struct port_segment *segment = w->place == MEMBER ? &w->at_bond : &w->at_port;

	return (struct zebra_es_plan_entry){
		.esi = esi_of(!w->bond_last),
		.names_interface = w->port != NO_ENTRY,
		.port = { .found = true,
			  .plain = true,
			  .member = w->place == MEMBER,
			  .in_bridge = w->place == IN_BRIDGE,
			  .bridged = true,
			  .closed_by_bond = w->place == MEMBER && closes(w->bond),
			  .has_segment = w->at_port.kind != NO_ENTRY,
			  .unjudged = !closes(segment->kind) || !segment->seen,
			  .ifindex = 1 },
		.kind = w->port == NO_ENTRY ? EVPN_ES_ENTRY_ALL_ACTIVE : w->port,
	};
}

static void port_turn(struct port_world *w, enum zebra_es_plan_turn turn)
{
	const struct zebra_es_plan_entry entry = port_entry(w);

	w->held ^= zebra_es_plan_hold_turns(&entry, w->held, turn);
}

/* The steps of the plan, one by one. open: how often the port was open behind one */
static void port_pass(struct port_world *w, bool stays, unsigned int *open)
{
	const struct zebra_es_plan_entry bond = {
		.esi = esi_of(w->bond_last),
		.names_interface = true,
		.port = { .found = true, .bond = true, .ifindex = 2 },
		.kind = w->bond,
	};
	struct zebra_es_plan_attached attached[2];
	struct zebra_es_plan_entry entries[2];
	struct zebra_es_plan_step steps[4];
	size_t n_entries = 0, n_attached = 0, n;

	for (int i = 0; i < 2; i++) {
		const bool at_bond = i == w->bond_last;
		const struct port_segment *segment = at_bond ? &w->at_bond : &w->at_port;

		if ((at_bond ? w->bond : w->port) != NO_ENTRY)
			entries[n_entries++] = at_bond ? bond : port_entry(w);
		if (segment->kind != NO_ENTRY)
			attached[n_attached++] = (struct zebra_es_plan_attached){ esi_of(i),
										  at_bond ? 2 : 1,
										  segment->kind };
	}
	n = zebra_es_plan(entries, n_entries, attached, n_attached, steps);

	for (size_t i = 0; i < n; i++) {
		const bool detach = steps[i].op == ZEBRA_ES_PLAN_DETACH;
		const ifindex_t at = detach ? attached[steps[i].at].ifindex
					    : entries[steps[i].at].port.ifindex;
		struct port_segment *segment = at == 2 ? &w->at_bond : &w->at_port;

		segment->seen &= steps[i].op == ZEBRA_ES_PLAN_SETTINGS && closes(segment->kind);
		segment->kind = detach ? NO_ENTRY : (int)entries[steps[i].at].kind;
		*open += stays && !port_closed(w);
	}
}

static unsigned int commit_open, commit_late, commit_wrong;

/* The world has the entries and the place of now: what zebra does, up to the pass behind it */
static void port_event(struct port_world *w, bool stays)
{
	port_turn(w, ZEBRA_ES_PLAN_CLOSES);
	commit_open += stays && !port_closed(w);
	commit_late += closes(w->port) && !closes(w->bond) && w->place != IN_BRIDGE && !w->held;
	port_pass(w, stays, &commit_open);
	port_turn(w, ZEBRA_ES_PLAN_OPENS);
	commit_open += stays && !port_closed(w);
	/* one pass sees the port's, the next one the bond's */
	w->at_port.seen = closes(w->at_port.kind);
	port_turn(w, ZEBRA_ES_PLAN_OPENS);
	commit_open += stays && !port_closed(w);
	w->at_bond.seen = closes(w->at_bond.kind);
	port_turn(w, ZEBRA_ES_PLAN_OPENS);
	commit_open += stays && !port_closed(w);

	commit_wrong += port_closed(w) != wants_closed(w);
	commit_wrong += w->at_bond.kind != w->bond;
	commit_wrong += w->at_port.kind !=
			(w->place == IN_BRIDGE && closes(w->port) ? w->port : NO_ENTRY);
	commit_wrong += w->held != (closes(w->port) && w->place != IN_BRIDGE &&
				    !(w->place == MEMBER && closes(w->bond)));
}

static void every_commit(void)
{
	enum { WORLDS = 4 * 4 * PLACES };
	unsigned int runs = 0;

	for (int way = 0; way < WORLDS * WORLDS * 2; way++) {
		const int from = way % WORLDS, to = way / WORLDS % WORLDS;
		struct port_world w = {
			.bond = from % 4 - 1,
			.port = from / 4 % 4 - 1,
			.place = from / 16,
			.at_bond = { .kind = NO_ENTRY },
			.at_port = { .kind = NO_ENTRY },
			.bond_last = way / WORLDS / WORLDS,
		};
		bool stays;

		/* a commit, or a message */
		if (from % 16 != to % 16 && from / 16 != to / 16)
			continue;
		port_event(&w, false);
		stays = wants_closed(&w);
		w.bond = to % 4 - 1;
		w.port = to / 4 % 4 - 1;
		w.place = to / 16;
		stays &= wants_closed(&w);
		/*
		 * The kernel sets a link down that leaves a bond, and it is in no bridge before
		 * the next one: it comes there as any port that is new.
		 */
		if (from / 16 == MEMBER && w.place == IN_BRIDGE)
			stays = false;
		port_event(&w, stays);
		runs++;
	}
	check("a commit or a message: a port that is closed before and behind it is never open",
	      runs == 48 * 18 * 2 && !commit_open);
	check("a commit or a message: a new hold is there in front of the first step",
	      !commit_late);
	check("a commit or a message: each port is closed by the one thing that has to",
	      !commit_wrong);
}

/* A port in service that gets an entry is closed by its filters, as a bond is: no hold */
static void new_segment(void)
{
	struct port_world w = {
		.bond = NO_ENTRY,
		.port = EVPN_ES_ENTRY_SINGLE_ACTIVE,
		.at_bond = { .kind = NO_ENTRY },
		.at_port = { .kind = NO_ENTRY },
	};
	unsigned int open = 0;

	port_turn(&w, ZEBRA_ES_PLAN_CLOSES);
	port_pass(&w, false, &open);
	port_turn(&w, ZEBRA_ES_PLAN_OPENS);
	check("case: a port that gets a segment keeps its link",
	      !w.held && w.at_port.kind == EVPN_ES_ENTRY_SINGLE_ACTIVE);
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
	w.conf.entry[0].names = 1;
	w.dev[0].kind = PLAIN;
	check("case: a port of a bridge that is closed: attached",
	      run(&w, -1) == 1 && w.ports.at[1] == 2);
	w.conf.entry[0].kind = EVPN_ES_ENTRY_ALL_ACTIVE;
	check("case: it becomes all-active: detached", run(&w, -1) == 1 && !w.ports.at[1]);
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
	every_device();
	every_commit();
	new_segment();
	every_state();
	every_event();
	return failures ? 1 : 0;
}
