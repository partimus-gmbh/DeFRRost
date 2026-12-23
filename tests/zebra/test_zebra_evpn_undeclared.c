// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which VNIs of the kernel are declared by nobody, and which of them a look
 * logs.
 *
 * First three VNIs, each carried or not, declared or not, and new, waiting or
 * logged, before and after the first configuration, with and without a domain:
 * one look from each state. The result is worked out a second time from the
 * state, VNI by VNI. Then one VNI from zebra's start through every sequence of
 * four looks, with other inputs at each. The rules below hold after each look.
 * Then the same with one fault at a time: each has to break the rule named
 * with it.
 */

#include <zebra.h>

#include "printfrr.h"

#include "tests/zebra/test_zebra_evpn_undeclared.h"

#define VNIS  3
#define LOOKS 4
/* carried, declared, ready, domain */
#define INPUTS 16

/* the first, one in the middle and the last there is */
static vni_t vni_of[VNIS] = { 1, 4097, VNI_MAX };

enum rule {
	LIST = 0,
	CHANGE_ONLY,
	LOOK_BEFORE,
	LOGGED_AT_SECOND,
	NOT_BOTH,
	TIMER,
	ONCE,
	SILENT,
	NOTHING_WAITS,
	RULES,
};

static const char *const rule_names[RULES] = {
	[LIST] = "the list has each VNI that is carried and not declared once, in rising order",
	[CHANGE_ONLY] = "a third look without a change logs nothing",
	[LOOK_BEFORE] = "what is logged was in the list at the look before too",
	[LOGGED_AT_SECOND] = "what is in the list at two looks in a row is logged, unless it is",
	[NOT_BOTH] = "no VNI waits and is logged",
	[TIMER] = "there is another look exactly if a VNI waits",
	[ONCE] = "a VNI is logged twice only if a look between saw it declared",
	[SILENT] = "nothing is logged before the first configuration or without a domain",
	[NOTHING_WAITS] = "nothing waits behind a look that may not log, what was logged stays",
};

enum fault {
	FAULT_NONE = 0,
	LAST_DECLARED_LEFT_OUT,
	LOGGED_NOT_WRITTEN,
	FIRST_LOOK_LOGS,
	DECLARED_STAYS_LOGGED,
	LOGGED_WAITS,
	TIMER_BY_LINES,
	FORGETS_GONE,
	READY_NOT_ASKED,
	DOMAIN_NOT_ASKED,
	WAITING_OUTLIVES,
	FAULTS,
};

static const struct {
	const char *name;
	enum rule breaks;
} faults[FAULTS] = {
	[LAST_DECLARED_LEFT_OUT] = { "the last declared VNI is not compared", LIST },
	[LOGGED_NOT_WRITTEN] = { "what was logged is not kept", CHANGE_ONLY },
	[FIRST_LOOK_LOGS] = { "the first look logs", LOOK_BEFORE },
	[DECLARED_STAYS_LOGGED] = { "a VNI that is declared stays logged", LOGGED_AT_SECOND },
	[LOGGED_WAITS] = { "a VNI that is logged waits on", NOT_BOTH },
	[TIMER_BY_LINES] = { "there is another look if something was logged", TIMER },
	[FORGETS_GONE] = { "a VNI that went is forgotten", ONCE },
	[READY_NOT_ASKED] = { "the first configuration is not waited for", SILENT },
	[DOMAIN_NOT_ASKED] = { "the domain is not asked for", SILENT },
	[WAITING_OUTLIVES] = { "what waits outlives a look without a domain", NOTHING_WAITS },
};

static enum fault fault;
static bool broken[RULES];
static int failed;

static void check(const char *name, bool ok)
{
	printfrr("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void hold(enum rule rule, bool ok)
{
	if (!ok)
		broken[rule] = true;
}

/* Sets of the VNIs as bits, and as the lists the functions take */

struct room {
	vni_t vni[2 * VNIS];
	struct zevpn_vnis set;
};

static const struct zevpn_vnis *list_of(unsigned int bits, struct room *room)
{
	room->set = (struct zevpn_vnis){ .vni = room->vni };
	for (int i = 0; i < VNIS; i++)
		if (bits & (1U << i))
			room->vni[room->set.n++] = vni_of[i];
	return &room->set;
}

/* false: not in rising order, or a VNI that is none of the three */
static bool bits_of(const struct zevpn_vnis *set, unsigned int *bits)
{
	int i = 0;

	*bits = 0;
	for (size_t n = 0; n < set->n; n++) {
		while (i < VNIS && vni_of[i] != set->vni[n])
			i++;
		if (i == VNIS)
			return false;
		*bits |= 1U << i++;
	}
	return true;
}

struct world {
	/* the inputs of a look */
	unsigned int carried, declared;
	bool ready, domain;
	/* what zebra remembers */
	unsigned int waiting, logged;
	/* what the look gave */
	unsigned int list, lines;
	bool again;
};

/* The two functions at w, as zebra calls them, with the fault in hand. */
static void look(struct world *w)
{
	struct room carried, declared, none, waiting, logged;
	struct room list = {}, lines = {}, new_waiting = {}, new_logged = {};
	struct zevpn_undeclared_step step = {
		.lines.vni = lines.vni,
		.waiting.vni = new_waiting.vni,
		.logged.vni = new_logged.vni,
	};
	unsigned int before = w->waiting, compared = w->declared;
	bool may_log = w->ready && w->domain;

	if (fault == LAST_DECLARED_LEFT_OUT && (compared & (1U << (VNIS - 1))))
		compared &= ~(1U << (VNIS - 1));
	list.set.vni = list.vni;
	zevpn_undeclared(list_of(w->carried, &carried), list_of(compared, &declared), &list.set);
	hold(LIST, bits_of(&list.set, &w->list));

	list_of(w->declared, &declared);
	list_of(0, &none);
	zevpn_undeclared_look(&list.set, fault == DECLARED_STAYS_LOGGED ? &none.set : &declared.set,
			      list_of(fault == FIRST_LOOK_LOGS ? w->list : w->waiting, &waiting),
			      list_of(w->logged, &logged), w->ready || fault == READY_NOT_ASKED,
			      w->domain || fault == DOMAIN_NOT_ASKED, &step);
	hold(LIST, bits_of(&step.lines, &w->lines) && bits_of(&step.waiting, &w->waiting));
	if (fault != LOGGED_NOT_WRITTEN)
		hold(LIST, bits_of(&step.logged, &w->logged));
	w->again = step.again;

	if (fault == LOGGED_WAITS && may_log) {
		w->waiting = w->list;
		w->again = w->waiting != 0;
	}
	if (fault == TIMER_BY_LINES)
		w->again = w->lines != 0;
	if (fault == FORGETS_GONE)
		w->logged &= w->carried;
	if (fault == WAITING_OUTLIVES && !may_log) {
		w->waiting = before;
		w->again = before != 0;
	}
}

/* What holds after every look, from was to w, for each VNI by itself. */
static void rules_of_a_look(const struct world *was, const struct world *w)
{
	hold(LIST, w->list == (w->carried & ~w->declared));
	hold(NOT_BOTH, !(w->waiting & w->logged));
	hold(TIMER, w->again == (w->waiting != 0));
	if (!w->ready || !w->domain) {
		hold(SILENT, !w->lines);
		hold(NOTHING_WAITS, !w->waiting && w->logged == was->logged);
		return;
	}
	for (unsigned int bit = 1; bit < 1U << VNIS; bit <<= 1) {
		bool in_list = (was->carried & bit) && !(was->declared & bit);

		if (!in_list || (was->logged & bit) || !(was->waiting & bit))
			hold(LOOK_BEFORE, !(w->lines & bit));
		else
			hold(LOGGED_AT_SECOND, w->lines & bit);
		if (was->logged & bit)
			hold((was->declared & bit) ? LOGGED_AT_SECOND : ONCE,
			     !(w->logged & bit) == !!(was->declared & bit));
	}
}

/* One look from every state of the three VNIs. Gives how many there are. */
static unsigned int all_states(void)
{
	unsigned int states = 0;

	for (unsigned int in = 0; in < 1U << (2 * VNIS + 2); in++)
		for (unsigned int memory = 0; memory < 27; memory++) {
			struct world was = {
				.carried = in & 7,
				.declared = (in >> VNIS) & 7,
				.ready = in & 64,
				.domain = in & 128,
			};
			struct world w;

			for (unsigned int i = 0, m = memory; i < VNIS; i++, m /= 3) {
				was.waiting |= (m % 3 == 1) << i;
				was.logged |= (m % 3 == 2) << i;
			}
			w = was;
			look(&w);
			rules_of_a_look(&was, &w);
			states++;
		}
	return states;
}

/* One VNI from zebra's start through every sequence of looks. What it was is
 * kept here from the inputs and the lines alone.
 */
static unsigned int all_sequences(void)
{
	unsigned int sequences = 0;

	for (unsigned int all = 0; all < 1U << (4 * LOOKS); all++) {
		struct world w = {};
		/* the look before found it and could log */
		bool found = false;
		/* it is in the log and no look saw it declared since */
		bool in_log = false;
		unsigned int same = 0, last = INPUTS;

		for (unsigned int n = 0; n < LOOKS; n++) {
			unsigned int in = (all >> (4 * n)) % INPUTS;
			struct world was;
			bool may_log, in_list;

			w.carried = !!(in & 1);
			w.declared = !!(in & 2);
			w.ready = in & 4;
			w.domain = in & 8;
			was = w;
			look(&w);
			rules_of_a_look(&was, &w);

			may_log = w.ready && w.domain;
			in_list = w.carried && !w.declared;
			same = in == last ? same + 1 : 1;
			last = in;
			if (same >= 3)
				hold(CHANGE_ONLY, !w.lines);
			if (w.lines) {
				hold(LOOK_BEFORE, found);
				hold(ONCE, !in_log);
			}
			if (may_log && in_list && found && !in_log)
				hold(LOGGED_AT_SECOND, w.lines);
			if (may_log && w.declared)
				in_log = false;
			if (w.lines)
				in_log = true;
			found = may_log && in_list;
		}
		sequences++;
	}
	return sequences;
}

int main(void)
{
	unsigned int states = all_states(), sequences = all_sequences();

	for (int rule = 0; rule < RULES; rule++)
		check(rule_names[rule], !broken[rule]);
	check("every state and every sequence was there", states == 6912 && sequences == 65536);

	for (fault = FAULT_NONE + 1; fault < FAULTS; fault++) {
		char name[128];

		memset(broken, 0, sizeof(broken));
		all_states();
		all_sequences();
		snprintfrr(name, sizeof(name), "fault found: %s", faults[fault].name);
		check(name, broken[faults[fault].breaks]);
	}
	return failed;
}
