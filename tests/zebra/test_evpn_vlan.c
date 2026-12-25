// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which instance has a VLAN: one step from every state with every set of
 * claims and every age, and every sequence of steps. Behind each step of a
 * sequence the holder is the one that the whole past gives.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_vlan.h"

/* the claims are a set of these: bit 0 is the first one */
static const vni_t vnis[] = { 100, 200, 300 };
#define SETS	 (1U << array_size(vnis))
#define START	 (INT64_C(5) * 1000000)
#define SHARED	 ZEVPN_VLAN_SHARED_USEC
#define SEQUENCE 4

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The step with the claims of a set, turned: in the other order */
static struct zevpn_vlan_state step(const struct zevpn_vlan_state *before, unsigned int set,
				    int64_t now, bool turned)
{
	vni_t claims[array_size(vnis)];
	unsigned int n = 0;

	for (unsigned int i = 0; i < array_size(vnis); i++) {
		unsigned int at = turned ? array_size(vnis) - 1 - i : i;

		if (set & (1U << at))
			claims[n++] = vnis[at];
	}
	return zevpn_vlan_step(before, claims, n, now);
}

static bool same(const struct zevpn_vlan_state *a, const struct zevpn_vlan_state *b)
{
	return a->holder == b->holder && a->shared == b->shared &&
	       (!a->shared || a->since == b->since);
}

static bool has(unsigned int set, vni_t vni)
{
	for (unsigned int i = 0; i < array_size(vnis); i++)
		if (vnis[i] == vni)
			return set & (1U << i);
	return false;
}

/* The table of the rules, line by line */
static struct zevpn_vlan_state wanted(const struct zevpn_vlan_state *before, unsigned int set,
				      int64_t now)
{
	const struct zevpn_vlan_state none = {};
	const unsigned int count = __builtin_popcount(set);

	if (count == 1)
		return (struct zevpn_vlan_state){ .holder = vnis[__builtin_ctz(set)] };
	if (!count || !before->holder || !has(set, before->holder))
		return none;
	if (!before->shared)
		return (struct zevpn_vlan_state){ before->holder, true, now };
	return now < before->since + SHARED ? *before : none;
}

static void every_step(void)
{
	static const int64_t ages[] = { 0, 1, SHARED - 1, SHARED, SHARED + 1, 3 * SHARED };
	unsigned int wrong = 0, order = 0, again = 0, n = 0;

	for (unsigned int state = 0; state < 2 * array_size(vnis) + 1; state++)
		for (unsigned int set = 0; set < SETS; set++)
			for (unsigned int age = 0; age < array_size(ages); age++) {
				const struct zevpn_vlan_state before = {
					.holder = state ? vnis[(state - 1) / 2] : 0,
					.shared = state && state % 2,
					.since = state % 2 ? START : 0,
				};
				const int64_t now = START + ages[age];
				const struct zevpn_vlan_state want = wanted(&before, set, now);
				const struct zevpn_vlan_state got = step(&before, set, now, false);
				const struct zevpn_vlan_state turned = step(&before, set, now,
									    true);
				const struct zevpn_vlan_state twice = step(&got, set, now, false);

				n++;
				wrong += !same(&got, &want);
				order += !same(&got, &turned);
				again += !same(&got, &twice);
			}
	printf("%u steps, %u wrong\n", n, wrong);
	result("step: every state, set of claims and age", !wrong);
	result("step: the order of the claims does not matter", !order);
	result("step: a second one with nothing changed changes nothing", !again);
}

/* The claims that were there and when, one step behind the other */
struct past {
	unsigned int set[SEQUENCE];
	int64_t at[SEQUENCE];
	unsigned int n;
};

/*
 * Who has the VLAN by the whole past: the last one that was alone, if it was
 * there ever since and no step found it beside others for the whole time. A
 * step is what sees that others came.
 */
static vni_t holder_of(const struct past *past)
{
	unsigned int first = past->n;
	vni_t vni;

	while (first && __builtin_popcount(past->set[first - 1]) != 1)
		first--;
	if (!first)
		return 0;
	vni = vnis[__builtin_ctz(past->set[first - 1])];
	for (unsigned int i = first; i < past->n; i++)
		if (!has(past->set[i], vni) || past->at[i] - past->at[first] >= SHARED)
			return 0;
	return vni;
}

static unsigned int n_ends, n_ill;

static void sequence(struct past *past, const struct zevpn_vlan_state *state)
{
	static const int64_t waits[] = { 0, SHARED / 2 - 1, SHARED / 2, SHARED };

	if (past->n == SEQUENCE) {
		n_ends++;
		return;
	}
	for (unsigned int set = 0; set < SETS; set++)
		for (unsigned int wait = 0; wait < array_size(waits); wait++) {
			const int64_t before = past->n ? past->at[past->n - 1] : START;
			struct zevpn_vlan_state then;

			past->set[past->n] = set;
			past->at[past->n] = before + waits[wait];
			then = step(state, set, past->at[past->n], false);
			past->n++;
			/* a holder claims, and the time runs beside others alone */
			if (then.holder != holder_of(past) ||
			    (then.holder && !has(set, then.holder)) ||
			    then.shared != (then.holder && __builtin_popcount(set) > 1))
				n_ill++;
			sequence(past, &then);
			past->n--;
		}
}

int main(int argc, char **argv)
{
	const struct zevpn_vlan_state none = {};
	struct past past = {};

	every_step();
	sequence(&past, &none);
	printf("%u sequences, %u steps of them wrong\n", n_ends, n_ill);
	result("sequence: the holder is the one that the past gives", !n_ill);
	printf("end.\n");
	return failed;
}
