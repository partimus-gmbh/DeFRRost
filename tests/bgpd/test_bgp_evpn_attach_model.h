// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the two models of the attachment of an EVPN domain
 * (bgpd/bgp_evpn_attach_decide.h) share: the count of the broken rules, and the set of
 * the states that were reached. Each program includes this once.
 */

#ifndef _TESTS_BGPD_EVPN_ATTACH_MODEL_H
#define _TESTS_BGPD_EVPN_ATTACH_MODEL_H

#include <zebra.h>

#include "jhash.h"

#include "bgpd/bgp_evpn_attach_decide.h"

/*
 * the rules
 */

#define ATTACH_RULES_MAX 24

static unsigned long broken[ATTACH_RULES_MAX];
static bool any_broken;

static void rule(unsigned int which, bool holds)
{
	broken[which] += !holds;
	any_broken |= !holds;
}

/*
 * the set of the states that were reached
 */

struct state_key {
	uint64_t bits[2];
};

static struct state_key *seen;
static size_t seen_n, seen_room;
static uint32_t *slots;
static size_t slots_n;

static size_t slot_of(const struct state_key *key)
{
	return jhash2((const uint32_t *)key->bits, 4, 0) & (slots_n - 1);
}

static void states_grow(void)
{
	size_t slot;

	seen_room = seen_room ? 2 * seen_room : 1u << 16;
	seen = realloc(seen, seen_room * sizeof(*seen));
	free(slots);
	slots_n = 4 * seen_room;
	slots = calloc(slots_n, sizeof(*slots));
	assert(seen && slots);
	for (size_t i = 0; i < seen_n; i++) {
		for (slot = slot_of(&seen[i]); slots[slot]; slot = (slot + 1) & (slots_n - 1))
			;
		slots[slot] = i + 1;
	}
}

/* true: key was not there */
static bool state_add(struct state_key key)
{
	size_t slot;

	if (seen_n == seen_room)
		states_grow();
	for (slot = slot_of(&key); slots[slot]; slot = (slot + 1) & (slots_n - 1))
		if (!memcmp(&seen[slots[slot] - 1], &key, sizeof(key)))
			return false;
	seen[seen_n] = key;
	slots[slot] = ++seen_n;
	return true;
}

static void states_none(void)
{
	seen_n = 0;
	if (slots_n)
		memset(slots, 0, slots_n * sizeof(*slots));
	memset(broken, 0, sizeof(broken));
	any_broken = false;
}

static void states_free(void)
{
	free(seen);
	free(slots);
}

/* The rules without a fault, then each fault, which has to break one. */
static int attach_model_run(void (*explore)(void), const char *const *rules, size_t rules_n,
			    unsigned int *fault, const char *const *faults, size_t faults_n)
{
	int failed = 0;

	assert(rules_n <= ATTACH_RULES_MAX);
	explore();
	for (size_t i = 0; i < rules_n; i++) {
		printf("%s: %s\n", rules[i], broken[i] ? "failed" : "OK");
		failed |= broken[i] != 0;
	}
	fprintf(stderr, "%zu states\n", seen_n);

	for (*fault = 1; *fault < faults_n; (*fault)++) {
		explore();
		printf("planted, %s: %s\n", faults[*fault], any_broken ? "OK" : "failed");
		for (size_t i = 0; i < rules_n; i++)
			if (broken[i])
				fprintf(stderr, "%s: breaks \"%s\" at state %zu\n", faults[*fault],
					rules[i], seen_n);
		failed |= !any_broken;
	}
	states_free();
	return failed;
}

#endif /* _TESTS_BGPD_EVPN_ATTACH_MODEL_H */
