// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a path asks of next-hop tracking.
 *
 * The answer: every combination of what is known of a path and of its source
 * against a table of its own, whose first line that fits counts. The step from
 * what a path holds to what it wants: every case against a table.
 */

#include <zebra.h>

#include "tests/bgpd/test_bgp_path_nht.h"

/* the facts of yes or no, a bit each */
enum {
	REMOVED = 1 << 0,
	CHECK = 1 << 1,
	GATEWAY = 1 << 2,
	UNTRACKED = 1 << 3,
	ITSELF = 1 << 4,
	CLIENT = 1 << 5,
	SINGLE = 1 << 6,
	REFUSED = 1 << 7,
	SOURCE_VALID = 1 << 8,
	FOREIGN = 1 << 9,
	LABELED = 1 << 10,
	ENTRY_SINGLE = 1 << 11,
	ALL_BITS = 1 << 12,
};

#define BIT(value) (1U << (value))
#define ANY	   0

/* where "single hop" comes from */
enum single { NEVER = 0, OF_NEIGHBOR, OF_ENTRY };

/*
 * One line: the kinds, tables, sources and held entries it is for, ANY for all,
 * and the bits "of" with the values "are". Then the answer.
 */
static const struct {
	unsigned int kinds, tables, sources, holds, of, are;
	enum bgp_path_nht_ask ask;
	bool says, valid;
	enum single single;
} lines[] = {
#define COPY	BIT(PATH_COPY)
#define TRACKS	(BIT(TABLE_UNICAST) | BIT(TABLE_LABELED) | BIT(TABLE_VPN) | BIT(TABLE_EVPN))
#define PLAIN	(BIT(TABLE_UNICAST) | BIT(TABLE_LABELED))
#define NOWHERE (BIT(TABLE_VPN) | BIT(TABLE_EVPN) | BIT(TABLE_EVPN_OTHER) | BIT(TABLE_OTHER))
	/* removed */
	{ ANY, ANY, ANY, ANY, REMOVED, REMOVED, ASK_NO_WORD, false, false, NEVER },
	/* a copy that forwards nowhere */
	{ COPY, ANY, ANY, ANY, REFUSED, REFUSED, ASK_NONE, true, false, NEVER },
	/* an import of an EVPN route, with a gateway and without */
	{ BIT(PATH_EVPN_IMPORT), ANY, ANY, ANY, GATEWAY, GATEWAY, ASK_NEXT_HOP, false, false,
	  NEVER },
	{ BIT(PATH_EVPN_IMPORT), ANY, ANY, ANY, 0, 0, ASK_NONE, true, true, NEVER },
	/* a copy of what has no next hop to reach */
	{ COPY, ANY, BIT(SOURCE_REDISTRIBUTED) | BIT(SOURCE_ACCEPTED_OWN), ANY, 0, 0, ASK_NONE,
	  true, true, NEVER },
	{ COPY, ANY, BIT(SOURCE_EVPN), ANY, LABELED, 0, ASK_NONE, true, true, NEVER },
	/* a copy of a network has the verdict of the network, one of an aggregate is valid */
	{ COPY, ANY, BIT(SOURCE_NETWORK), ANY, SOURCE_VALID, SOURCE_VALID, ASK_NONE, true, true,
	  NEVER },
	{ COPY, ANY, BIT(SOURCE_NETWORK), ANY, 0, 0, ASK_NONE, true, false, NEVER },
	{ COPY, ANY, BIT(SOURCE_AGGREGATE), ANY, 0, 0, ASK_NONE, true, true, NEVER },
	/* any other copy: another family, not tracked, its own next hop */
	{ COPY, ANY, ANY, ANY, FOREIGN, FOREIGN, ASK_NONE, true, false, NEVER },
	{ COPY, ANY, ANY, BIT(HOLDS_NONE) | BIT(HOLDS_OTHER), UNTRACKED, UNTRACKED, ASK_NONE, true,
	  true, NEVER },
	{ COPY, ANY, ANY, ANY, ITSELF | CHECK, ITSELF | CHECK, ASK_NONE, true, false, NEVER },
	/* it asks what its source asked, or would ask */
	{ COPY, ANY, ANY, BIT(HOLDS_ADDRESS), 0, 0, ASK_SOURCE, false, false, OF_ENTRY },
	{ COPY, ANY, BIT(SOURCE_RECEIVED), ANY, 0, 0, ASK_SOURCE, false, false, OF_NEIGHBOR },
	{ COPY, ANY, ANY, ANY, 0, 0, ASK_SOURCE, false, false, NEVER },
	/* what is not tracked */
	{ BIT(PATH_ACCEPTED_OWN) | BIT(PATH_PROJECTION), ANY, ANY, ANY, 0, 0, ASK_NONE, true, true,
	  NEVER },
	{ BIT(PATH_RECEIVED), BIT(TABLE_EVPN_OTHER) | BIT(TABLE_OTHER), ANY, ANY, 0, 0, ASK_NONE,
	  true, true, NEVER },
	{ BIT(PATH_NETWORK) | BIT(PATH_REDISTRIBUTED) | BIT(PATH_AGGREGATE) | BIT(PATH_OWN),
	  NOWHERE, ANY, ANY, 0, 0, ASK_NONE, true, true, NEVER },
	/* a network, with the import check and without */
	{ BIT(PATH_NETWORK), PLAIN, ANY, ANY, CHECK, CHECK, ASK_PREFIX, false, false, NEVER },
	{ BIT(PATH_NETWORK), PLAIN, ANY, ANY, 0, 0, ASK_NONE, true, true, NEVER },
	/* other paths of this router */
	{ BIT(PATH_REDISTRIBUTED) | BIT(PATH_AGGREGATE) | BIT(PATH_OWN), PLAIN, ANY, ANY, 0, 0,
	  ASK_NONE, false, false, NEVER },
	/* received: not tracked, its own next hop, any other */
	{ BIT(PATH_RECEIVED), TRACKS, ANY, ANY, UNTRACKED, UNTRACKED, ASK_NONE, true, true, NEVER },
	{ BIT(PATH_RECEIVED), TRACKS, ANY, ANY, ITSELF | CHECK | CLIENT, ITSELF | CHECK, ASK_NONE,
	  true, false, NEVER },
	{ BIT(PATH_RECEIVED), TRACKS, ANY, ANY, 0, 0, ASK_NEXT_HOP, false, false, OF_NEIGHBOR },
};

static bool among(unsigned int set, unsigned int value)
{
	return set == ANY || (set & BIT(value));
}

static bool fits(unsigned int l, const struct bgp_path_nht_facts *facts, unsigned int bits)
{
	return (bits & lines[l].of) == lines[l].are && among(lines[l].kinds, facts->kind) &&
	       among(lines[l].tables, facts->table) && among(lines[l].sources, facts->source) &&
	       among(lines[l].holds, facts->holds);
}

static unsigned long inputs;
static unsigned long used[array_size(lines)];

/* one combination of kind, table, source and held entry with every combination of the bits */
static bool answers_are_the_table(struct bgp_path_nht_facts facts)
{
	for (unsigned int bits = 0; bits < ALL_BITS; bits++) {
		struct bgp_path_nht_want want;
		unsigned int l = 0;
		bool single;

		facts.removed = bits & REMOVED;
		facts.import_check = bits & CHECK;
		facts.gateway = bits & GATEWAY;
		facts.untracked = bits & UNTRACKED;
		facts.own_next_hop = bits & ITSELF;
		facts.client = bits & CLIENT;
		facts.single_hop = bits & SINGLE;
		facts.refused = bits & REFUSED;
		facts.source_valid = bits & SOURCE_VALID;
		facts.other_family = bits & FOREIGN;
		facts.labeled = bits & LABELED;
		facts.entry_single_hop = bits & ENTRY_SINGLE;
		want = bgp_path_nht_want(&facts);
		inputs++;

		while (l < array_size(lines) && !fits(l, &facts, bits))
			l++;
		if (l == array_size(lines))
			return false;
		used[l]++;
		single = lines[l].single == OF_NEIGHBOR ? facts.single_hop
			 : lines[l].single == OF_ENTRY	? facts.entry_single_hop
							: false;
		if (want.ask != lines[l].ask || want.says != lines[l].says ||
		    want.valid != lines[l].valid || want.single_hop != single)
			return false;
	}
	return true;
}

static bool every_answer(void)
{
	struct bgp_path_nht_facts facts = {};
	bool ok = true;

	for (facts.kind = 0; facts.kind < PATH_KINDS; facts.kind++)
		for (facts.table = 0; facts.table < TABLES; facts.table++)
			for (facts.source = 0; facts.source < SOURCES; facts.source++)
				for (facts.holds = 0; facts.holds < HOLDS; facts.holds++)
					ok = ok && answers_are_the_table(facts);
	return ok;
}

static bool every_line_is_used(void)
{
	for (unsigned int l = 0; l < array_size(lines); l++)
		if (!used[l])
			return false;
	return true;
}

/* by what the path holds and wants: one entry K, another one L */
#define K 1
#define L 2
static const struct {
	unsigned int holds, wants;
	bool asked;
	enum bgp_path_nht_do actions[BGP_PATH_NHT_ACTIONS];
	unsigned int n;
	bool moved;
} steps[] = {
	{ 0, 0, false, {}, 0, false },
	{ 0, 0, true, {}, 0, false },
	{ 0, K, false, { DO_FIND, DO_LINK, DO_ASK, DO_METRIC }, 4, true },
	{ 0, K, true, { DO_FIND, DO_LINK, DO_ASK, DO_METRIC }, 4, true },
	{ K, K, false, { DO_ASK, DO_METRIC }, 2, false },
	{ K, K, true, { DO_METRIC }, 1, false },
	{ K, L, false, { DO_FIND, DO_LEAVE, DO_LINK, DO_ASK, DO_METRIC }, 5, true },
	{ K, L, true, { DO_FIND, DO_LEAVE, DO_LINK, DO_ASK, DO_METRIC }, 5, true },
	{ K, 0, false, { DO_LEAVE }, 1, true },
	{ K, 0, true, { DO_LEAVE }, 1, true },
};

static bool every_step(void)
{
	for (unsigned int s = 0; s < array_size(steps); s++) {
		struct bgp_path_nht_step step = bgp_path_nht_step(steps[s].holds, steps[s].wants,
								  steps[s].asked);

		if (step.n != steps[s].n || step.moved != steps[s].moved)
			return false;
		for (unsigned int a = 0; a < step.n; a++)
			if (step.actions[a] != steps[s].actions[a])
				return false;
	}
	return true;
}

static bool view_is_valid(void)
{
	return bgp_path_nht_verdict(true, false) && bgp_path_nht_verdict(true, true) &&
	       bgp_path_nht_verdict(false, true) && !bgp_path_nht_verdict(false, false);
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

int main(int argc, char **argv)
{
	check("the answer is the table's for every path", every_answer());
	printf("%lu inputs\n", inputs);
	check("every line of the table is used", every_line_is_used());
	check("the step is the table's for every pair of entries", every_step());
	check("a path of a view is valid on any entry", view_is_valid());
	return failed;
}
