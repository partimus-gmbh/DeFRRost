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

#include "bgpd/bgp_path_nht.h"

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
#define COPY BIT(BGP_PNHT_COPY)
#define TRACKS                                                                                    \
	(BIT(BGP_PNHT_TABLE_UNICAST) | BIT(BGP_PNHT_TABLE_LABELED) | BIT(BGP_PNHT_TABLE_VPN) |    \
	 BIT(BGP_PNHT_TABLE_EVPN))
#define PLAIN (BIT(BGP_PNHT_TABLE_UNICAST) | BIT(BGP_PNHT_TABLE_LABELED))
#define NOWHERE                                                                                   \
	(BIT(BGP_PNHT_TABLE_VPN) | BIT(BGP_PNHT_TABLE_EVPN) | BIT(BGP_PNHT_TABLE_EVPN_OTHER) |    \
	 BIT(BGP_PNHT_TABLE_OTHER))
	/* removed */
	{ ANY, ANY, ANY, ANY, REMOVED, REMOVED, BGP_PNHT_ASK_NO_WORD, false, false, NEVER },
	/* a copy that forwards nowhere */
	{ COPY, ANY, ANY, ANY, REFUSED, REFUSED, BGP_PNHT_ASK_NONE, true, false, NEVER },
	/* an import of an EVPN route or a copy of one, with a gateway, and an import without */
	{ BIT(BGP_PNHT_EVPN_IMPORT) | COPY, ANY, ANY, ANY, GATEWAY, GATEWAY, BGP_PNHT_ASK_NEXT_HOP,
	  false, false, NEVER },
	{ BIT(BGP_PNHT_EVPN_IMPORT), ANY, ANY, ANY, 0, 0, BGP_PNHT_ASK_NONE, true, true, NEVER },
	/* a copy of what has no next hop to reach */
	{ COPY, ANY, BIT(BGP_PNHT_SOURCE_REDISTRIBUTED) | BIT(BGP_PNHT_SOURCE_ACCEPTED_OWN), ANY,
	  0, 0, BGP_PNHT_ASK_NONE, true, true, NEVER },
	{ COPY, ANY, BIT(BGP_PNHT_SOURCE_EVPN), ANY, LABELED, 0, BGP_PNHT_ASK_NONE, true, true,
	  NEVER },
	/* a copy of a network has the verdict of the network, one of an aggregate is valid */
	{ COPY, ANY, BIT(BGP_PNHT_SOURCE_NETWORK), ANY, SOURCE_VALID, SOURCE_VALID,
	  BGP_PNHT_ASK_NONE, true, true, NEVER },
	{ COPY, ANY, BIT(BGP_PNHT_SOURCE_NETWORK), ANY, 0, 0, BGP_PNHT_ASK_NONE, true, false,
	  NEVER },
	{ COPY, ANY, BIT(BGP_PNHT_SOURCE_AGGREGATE), ANY, 0, 0, BGP_PNHT_ASK_NONE, true, true,
	  NEVER },
	/* any other copy: another family, not tracked, its own next hop */
	{ COPY, ANY, ANY, ANY, FOREIGN, FOREIGN, BGP_PNHT_ASK_NONE, true, false, NEVER },
	{ COPY, ANY, ANY, BIT(BGP_PNHT_HOLDS_NONE) | BIT(BGP_PNHT_HOLDS_OTHER), UNTRACKED,
	  UNTRACKED, BGP_PNHT_ASK_NONE, true, true, NEVER },
	{ COPY, ANY, ANY, ANY, ITSELF | CHECK, ITSELF | CHECK, BGP_PNHT_ASK_NONE, true, false,
	  NEVER },
	/* it asks what its source asked, or would ask */
	{ COPY, ANY, ANY, BIT(BGP_PNHT_HOLDS_ADDRESS), 0, 0, BGP_PNHT_ASK_SOURCE, false, false,
	  OF_ENTRY },
	{ COPY, ANY, BIT(BGP_PNHT_SOURCE_RECEIVED), ANY, 0, 0, BGP_PNHT_ASK_SOURCE, false, false,
	  OF_NEIGHBOR },
	{ COPY, ANY, ANY, ANY, 0, 0, BGP_PNHT_ASK_SOURCE, false, false, NEVER },
	/* what is not tracked */
	{ BIT(BGP_PNHT_ACCEPTED_OWN) | BIT(BGP_PNHT_PROJECTION), ANY, ANY, ANY, 0, 0,
	  BGP_PNHT_ASK_NONE, true, true, NEVER },
	{ BIT(BGP_PNHT_RECEIVED), BIT(BGP_PNHT_TABLE_EVPN_OTHER) | BIT(BGP_PNHT_TABLE_OTHER), ANY,
	  ANY, 0, 0, BGP_PNHT_ASK_NONE, true, true, NEVER },
	{ BIT(BGP_PNHT_NETWORK) | BIT(BGP_PNHT_REDISTRIBUTED) | BIT(BGP_PNHT_AGGREGATE) |
		  BIT(BGP_PNHT_OWN),
	  NOWHERE, ANY, ANY, 0, 0, BGP_PNHT_ASK_NONE, true, true, NEVER },
	/* a network, with the import check and without */
	{ BIT(BGP_PNHT_NETWORK), PLAIN, ANY, ANY, CHECK, CHECK, BGP_PNHT_ASK_PREFIX, false, false,
	  NEVER },
	{ BIT(BGP_PNHT_NETWORK), PLAIN, ANY, ANY, 0, 0, BGP_PNHT_ASK_NONE, true, true, NEVER },
	/* other paths of this router */
	{ BIT(BGP_PNHT_REDISTRIBUTED) | BIT(BGP_PNHT_AGGREGATE) | BIT(BGP_PNHT_OWN), PLAIN, ANY,
	  ANY, 0, 0, BGP_PNHT_ASK_NONE, false, false, NEVER },
	/* received: not tracked, its own next hop, any other */
	{ BIT(BGP_PNHT_RECEIVED), TRACKS, ANY, ANY, UNTRACKED, UNTRACKED, BGP_PNHT_ASK_NONE, true,
	  true, NEVER },
	{ BIT(BGP_PNHT_RECEIVED), TRACKS, ANY, ANY, ITSELF | CHECK | CLIENT, ITSELF | CHECK,
	  BGP_PNHT_ASK_NONE, true, false, NEVER },
	{ BIT(BGP_PNHT_RECEIVED), TRACKS, ANY, ANY, 0, 0, BGP_PNHT_ASK_NEXT_HOP, false, false,
	  OF_NEIGHBOR },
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

	for (facts.kind = 0; facts.kind < BGP_PNHT_KINDS; facts.kind++)
		for (facts.table = 0; facts.table < BGP_PNHT_TABLES; facts.table++)
			for (facts.source = 0; facts.source < BGP_PNHT_SOURCES; facts.source++)
				for (facts.holds = 0; facts.holds < BGP_PNHT_HOLDS; facts.holds++)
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
	enum bgp_path_nht_do actions[BGP_PNHT_ACTIONS];
	unsigned int n;
	bool moved;
} steps[] = {
	{ 0, 0, false, {}, 0, false },
	{ 0, 0, true, {}, 0, false },
	{ 0,
	  K,
	  false,
	  { BGP_PNHT_DO_FIND, BGP_PNHT_DO_ASK, BGP_PNHT_DO_MOVE, BGP_PNHT_DO_METRIC },
	  4,
	  true },
	{ 0,
	  K,
	  true,
	  { BGP_PNHT_DO_FIND, BGP_PNHT_DO_ASK, BGP_PNHT_DO_MOVE, BGP_PNHT_DO_METRIC },
	  4,
	  true },
	{ K, K, false, { BGP_PNHT_DO_ASK, BGP_PNHT_DO_METRIC }, 2, false },
	{ K, K, true, { BGP_PNHT_DO_METRIC }, 1, false },
	{ K,
	  L,
	  false,
	  { BGP_PNHT_DO_FIND, BGP_PNHT_DO_ASK, BGP_PNHT_DO_MOVE, BGP_PNHT_DO_RELEASE,
	    BGP_PNHT_DO_METRIC },
	  5,
	  true },
	{ K,
	  L,
	  true,
	  { BGP_PNHT_DO_FIND, BGP_PNHT_DO_ASK, BGP_PNHT_DO_MOVE, BGP_PNHT_DO_RELEASE,
	    BGP_PNHT_DO_METRIC },
	  5,
	  true },
	{ K, 0, false, { BGP_PNHT_DO_MOVE, BGP_PNHT_DO_RELEASE }, 2, true },
	{ K, 0, true, { BGP_PNHT_DO_MOVE, BGP_PNHT_DO_RELEASE }, 2, true },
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

/*
 * A path moves from K to L, and nobody else holds either. With shared the two
 * hold one request of zebra, their keys differ in the color alone. How many
 * unregisters go out, or -1 where the path is on an entry that does not ask.
 */
static int unregisters_of_a_move(const enum bgp_path_nht_do *actions, unsigned int n, bool shared)
{
	/* the holders of the request of K, and of that of L if it is another */
	int holders[2] = { 1, 0 };
	int *of_l = &holders[shared ? 0 : 1];
	bool there = false, on_l = false, released = false;
	int sent = 0;

	for (unsigned int a = 0; a < n; a++) {
		switch (actions[a]) {
		case BGP_PNHT_DO_FIND:
			there = true;
			break;
		case BGP_PNHT_DO_ASK:
			(*of_l)++;
			break;
		case BGP_PNHT_DO_MOVE:
			on_l = true;
			break;
		case BGP_PNHT_DO_RELEASE:
			released = true;
			if (--holders[0] == 0)
				sent++;
			break;
		case BGP_PNHT_DO_METRIC:
		case BGP_PNHT_DO_NOTHING:
			break;
		}
		if (on_l ? !there || !*of_l : released)
			return -1;
	}
	return on_l && released ? sent : -1;
}

static bool a_shared_request_stays(void)
{
	static const enum bgp_path_nht_do early[] = { BGP_PNHT_DO_FIND, BGP_PNHT_DO_RELEASE,
						      BGP_PNHT_DO_MOVE, BGP_PNHT_DO_ASK };
	const struct bgp_path_nht_step step = bgp_path_nht_step(K, L, true);

	return unregisters_of_a_move(step.actions, step.n, true) == 0 &&
	       unregisters_of_a_move(step.actions, step.n, false) == 1 &&
	       /* the order that lets go first is seen */
	       unregisters_of_a_move(early, array_size(early), true) != 0;
}

/* what a user asks of an entry, a bit each */
enum {
	NEEDS = 1 << 0,
	COLOR = 1 << 1,
	INTERFACE = 1 << 2,
	UNSPECIFIED = 1 << 3,
	GATEWAY_IP = 1 << 4,
	IMPORT = 1 << 5,
	VIEW = 1 << 6,
	ALL_NEEDS = 1 << 7,
	/* never asked with the need */
	EXEMPT = INTERFACE | UNSPECIFIED | GATEWAY_IP | IMPORT | VIEW,
};

static struct bgp_nht_need need_of(unsigned int bits)
{
	const struct bgp_nht_need_facts facts = {
		.needs = bits & NEEDS,
		.color = bits & COLOR,
		.interface = bits & INTERFACE,
		.unspecified = bits & UNSPECIFIED,
		.gateway = bits & GATEWAY_IP,
		.import = bits & IMPORT,
		.view = bits & VIEW,
	};

	return bgp_nht_need(&facts);
}

static bool every_need(void)
{
	for (unsigned int bits = 0; bits < ALL_NEEDS; bits++) {
		struct bgp_nht_need need = need_of(bits);
		bool asks = (bits & NEEDS) && !(bits & EXEMPT);

		if (need.key != (asks && !(bits & COLOR)) || need.raise != (asks && (bits & COLOR)))
			return false;
	}
	return true;
}

/*
 * Two users of one address that differ in nothing but the need come one behind
 * the other. Without a color each has an entry whose question never changes.
 * With one they share it: the question gets the need and never loses it, and
 * zebra hears of the second user only when it brings the need.
 */
static bool every_two_users(void)
{
	for (unsigned int bits = 0; bits < ALL_NEEDS; bits++) {
		struct bgp_nht_need first = need_of(bits), second = need_of(bits ^ NEEDS);
		bool shared = first.key == second.key;
		bool before = first.key || first.raise;
		bool after = before || second.raise;

		if (shared != ((bits & COLOR) || (bits & EXEMPT)))
			return false;
		if (!shared && (first.raise || second.raise))
			return false;
		if (shared && (after != before) != (second.raise && !first.raise))
			return false;
		if (shared && (bits & EXEMPT) && after)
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
	check("no unregister for a request that both entries share", a_shared_request_stays());
	check("the need is in the key of an entry without a color alone", every_need());
	check("two users with other needs share an entry only with a color", every_two_users());
	check("a path of a view is valid on any entry", view_is_valid());
	return failed;
}
