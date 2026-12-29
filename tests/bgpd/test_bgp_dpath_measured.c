// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The fabric of test_bgp_dpath_net.c against what routers did: with the rules of a
 * bgpd without D-PATH it has to give what the topotests of leaking tenants measured.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "tests/bgpd/test_bgp_dpath_net.h"

#define ST (BIT(S) | BIT(T))
/* what leaks on a leaf */
enum { NO, S_TO_T, T_TO_S, BOTH };

struct leaf {
	uint8_t has, leaks;
};

enum seen {
	NOT_LOOKED_AT,
	/* every flow of every host arrived, the withdrawn prefix went */
	FINE,
	/* a host at each leaf reached it, one flow each: others can have been lost */
	ONE_FLOW,
	/* some hosts did not reach it, the withdrawn prefix stayed */
	FAULT,
};

struct measured {
	const char *name;
	enum fabric fabric;
	struct leaf leaf[LEAVES];
	/* where P is, in S */
	uint8_t at;
	enum mode mode;
	uint8_t disable;
	uint8_t as_s, as_t;
	uint8_t own_as_neighbor, own_as_spine, own_as_import;
	bool direct, by_targets;
	enum seen live, dead;
	/* T, on these leaves, has no route: a bit for each */
	uint8_t without;
};

#define FABRIC_AS 0
#define OWN_ASES  .as_s = AS_TENANT, .as_t = AS_TENANT + 1
#define BOTH_LEAVES                                                                               \
	{                                                                                         \
		{ ST, BOTH }, { ST, BOTH },                                                       \
		{                                                                                 \
			BIT(S), NO                                                                \
		}                                                                                 \
	}
#define CROSSED                                                                                   \
	{                                                                                         \
		{ ST, S_TO_T }, { ST, T_TO_S },                                                   \
		{                                                                                 \
			BIT(S), NO                                                                \
		}                                                                                 \
	}
#define ONE_WAY                                                                                   \
	{                                                                                         \
		{ ST, S_TO_T }, { ST, S_TO_T },                                                   \
		{                                                                                 \
			BIT(S), NO                                                                \
		}                                                                                 \
	}
#define BORDER                                                                                    \
	{                                                                                         \
		{ ST, BOTH }, { 0, NO }, { BIT(S), NO },                                          \
		{                                                                                 \
			BIT(T), NO                                                                \
		}                                                                                 \
	}
#define BORDERS                                                                                   \
	{                                                                                         \
		{ ST, BOTH }, { ST, BOTH }, { BIT(S), NO },                                       \
		{                                                                                 \
			BIT(T), NO                                                                \
		}                                                                                 \
	}
#define EVERYWHERE                                                                                \
	{                                                                                         \
		{ ST, BOTH }, { ST, BOTH },                                                       \
		{                                                                                 \
			ST, BOTH                                                                  \
		}                                                                                 \
	}

static const struct measured measured[] = {
	/* iBGP, both tenants in the fabric's AS */
	{ "both ways", FABRIC_IBGP, BOTH_LEAVES, 2, .live = FAULT, .dead = FAULT },
	{ "both ways, disable", FABRIC_IBGP, BOTH_LEAVES, 2, .disable = 3, .live = ONE_FLOW,
	  .dead = FINE },
	{ "both ways, disable on leaf1", FABRIC_IBGP, BOTH_LEAVES, 2, .disable = 1,
	  .live = ONE_FLOW, .dead = FINE },
	{ "one way", FABRIC_IBGP, ONE_WAY, 2, .live = ONE_FLOW, .dead = FINE },
	{ "crossed", FABRIC_IBGP, CROSSED, 2, .live = FAULT, .dead = FAULT },
	{ "crossed, disable", FABRIC_IBGP, CROSSED, 2, .disable = 3, .live = ONE_FLOW,
	  .dead = FINE, .without = 2 },
	{ "crossed, disable on leaf1", FABRIC_IBGP, CROSSED, 2, .disable = 1, .live = ONE_FLOW,
	  .dead = FINE, .without = 2 },
	{ "crossed, disable on leaf2", FABRIC_IBGP, CROSSED, 2, .disable = 2, .live = ONE_FLOW,
	  .dead = FINE },
	{ "one border", FABRIC_IBGP, BORDER, 2, .live = ONE_FLOW, .dead = FINE },
	{ "one border, disable", FABRIC_IBGP, BORDER, 2, .disable = 3, .live = ONE_FLOW,
	  .dead = FINE, .without = 8 },
	{ "two borders", FABRIC_IBGP, BORDERS, 2, .live = FAULT, .dead = FAULT },
	{ "two borders, disable", FABRIC_IBGP, BORDERS, 2, .disable = 3, .live = ONE_FLOW,
	  .dead = FINE, .without = 8 },
	{ "two borders, disable on leaf1", FABRIC_IBGP, BORDERS, 2, .disable = 1, .live = FAULT,
	  .dead = FINE },
	{ "direct", FABRIC_IBGP, BOTH_LEAVES, 2, .direct = true, .live = FAULT, .dead = FAULT },
	{ "EVPN route targets",
	  FABRIC_IBGP,
	  { { ST, NO }, { ST, NO }, { BIT(S), NO } },
	  2,
	  .by_targets = true,
	  .live = ONE_FLOW,
	  .dead = FINE },
	{ "every leaf has both", FABRIC_IBGP, EVERYWHERE, 2, .live = FAULT, .dead = FINE },
	{ "every leaf has both, gateway-ip", FABRIC_IBGP, EVERYWHERE, 2, MODE_GATEWAY,
	  .live = FAULT, .dead = FAULT },
	{ "P at leaf1", FABRIC_IBGP, BOTH_LEAVES, 0, .live = ONE_FLOW, .dead = FINE },
	{ "P at leaf2", FABRIC_IBGP, BOTH_LEAVES, 1, .live = ONE_FLOW, .dead = FINE },
	{ "P at leaf2, crossed", FABRIC_IBGP, CROSSED, 1, .live = ONE_FLOW, .dead = FAULT },
	{ "P at leaf2, crossed, disable", FABRIC_IBGP, CROSSED, 1, .disable = 3, .live = ONE_FLOW,
	  .dead = FINE, .without = 2 },
	{ "P at leaf2, gateway-ip", FABRIC_IBGP, BOTH_LEAVES, 1, MODE_GATEWAY, .live = ONE_FLOW,
	  .dead = FAULT },
	/* T has an AS of its own, S that of the fabric */
	{ "two ASes", FABRIC_IBGP, BOTH_LEAVES, 2, .as_t = AS_TENANT, .live = FINE, .dead = FINE },
	{ "two ASes, crossed", FABRIC_IBGP, CROSSED, 2, .as_t = AS_TENANT, .live = FINE,
	  .dead = FINE, .without = 2 },
	{ "two ASes, two borders", FABRIC_IBGP, BORDERS, 2, .as_t = AS_TENANT, .live = FINE,
	  .dead = FINE, .without = 8 },
	{ "two ASes, direct", FABRIC_IBGP, BOTH_LEAVES, 2, .as_t = AS_TENANT, .direct = true,
	  .live = FINE, .dead = FINE },
	{ "two ASes, every leaf has both", FABRIC_IBGP, EVERYWHERE, 2, .as_t = AS_TENANT,
	  .live = FINE, .dead = FINE },
	/* one AS for both that is not the fabric's */
	{ "one tenant AS", FABRIC_IBGP, BOTH_LEAVES, 2, .as_s = AS_TENANT, .as_t = AS_TENANT,
	  .live = FINE, .dead = FINE, .without = 3 },
	/* an AS for each tenant */
	{ "own ASes", FABRIC_IBGP, BOTH_LEAVES, 2, OWN_ASES, .live = FINE, .dead = FINE },
	{ "own ASes, crossed", FABRIC_IBGP, CROSSED, 2, OWN_ASES, .live = FINE, .dead = FINE },
	{ "own ASes, two borders", FABRIC_IBGP, BORDERS, 2, OWN_ASES, .live = FINE, .dead = FINE },
	{ "own ASes, direct", FABRIC_IBGP, BOTH_LEAVES, 2, OWN_ASES, .direct = true, .live = FINE,
	  .dead = FINE },
	{ "own ASes, every leaf has both", FABRIC_IBGP, EVERYWHERE, 2, OWN_ASES, .live = FINE,
	  .dead = FINE },
	/* and an own AS allowed at the import, 3 times or without a limit */
	{ "own ASes, every leaf has both, 3", FABRIC_IBGP, EVERYWHERE, 2, OWN_ASES,
	  .own_as_neighbor = 3, .own_as_import = 3, .dead = FINE },
	{ "own ASes, direct, 3", FABRIC_IBGP, BOTH_LEAVES, 2, OWN_ASES, .direct = true,
	  .own_as_neighbor = 3, .own_as_import = 3, .dead = FINE },
	{ "own ASes, every leaf has both, unlimited", FABRIC_IBGP, EVERYWHERE, 2, OWN_ASES,
	  .own_as_neighbor = 99, .own_as_import = 99, .dead = FAULT },
	{ "own ASes, direct, unlimited", FABRIC_IBGP, BOTH_LEAVES, 2, OWN_ASES, .direct = true,
	  .own_as_neighbor = 99, .own_as_import = 99, .dead = FAULT },
	/* eBGP over a spine, an AS for each leaf */
	{ "spine", FABRIC_SPINE, BOTH_LEAVES, 2, .live = NOT_LOOKED_AT, .dead = FINE },
	{ "spine, one border", FABRIC_SPINE, BORDER, 2, .live = ONE_FLOW, .dead = FINE,
	  .without = 8 },
	{ "spine, two borders", FABRIC_SPINE, BORDERS, 2, .dead = FINE, .without = 8 },
	{ "spine, crossed", FABRIC_SPINE, CROSSED, 2, .dead = FINE, .without = 2 },
	{ "spine, every leaf has both", FABRIC_SPINE, EVERYWHERE, 2, .live = FAULT, .dead = FINE },
	{ "spine, own AS taken, one border", FABRIC_SPINE, BORDER, 2, .own_as_neighbor = 3,
	  .own_as_spine = 3, .live = ONE_FLOW, .dead = FINE },
	{ "spine, own AS taken, every leaf has both", FABRIC_SPINE, EVERYWHERE, 2,
	  .own_as_neighbor = 3, .own_as_spine = 3, .live = FAULT, .dead = FINE },
	/* one AS on all leaves */
	{ "one AS on all leaves", FABRIC_ONE_AS, BOTH_LEAVES, 2, .own_as_neighbor = 3,
	  .live = ONE_FLOW, .dead = FINE, .without = 3 },
	{ "one AS on all leaves, own ASes", FABRIC_ONE_AS, BOTH_LEAVES, 2, OWN_ASES,
	  .own_as_neighbor = 3, .live = ONE_FLOW, .dead = FINE },
	{ "one AS on all leaves, taken at the import", FABRIC_ONE_AS, BOTH_LEAVES, 2,
	  .own_as_neighbor = 3, .own_as_import = 3, .dead = FINE },
	{ "one AS on all leaves, taken at the import, every leaf has both", FABRIC_ONE_AS,
	  EVERYWHERE, 2, .own_as_neighbor = 3, .own_as_import = 3, .live = FAULT, .dead = FINE },
};

static void leaf_set(struct net *net, uint8_t leaf, uint8_t has, uint8_t leaks)
{
	net->has[leaf] = has;
	if (leaks == S_TO_T || leaks == BOTH)
		net->imports[leaf][T] = BIT(S);
	if (leaks == T_TO_S || leaks == BOTH)
		net->imports[leaf][S] = BIT(T);
}

static const char *const often[] = { "never", "in some orders", "always" };

static bool measured_same(const struct measured *run)
{
	struct net net = {
		.leaves = LEAVES,
		.fabric = run->fabric,
		.mode = run->mode,
		.direct = run->direct,
		.disable = run->disable,
		.tenant_as = { run->as_s, run->as_t },
		.own_as_neighbor = run->own_as_neighbor,
		.own_as_spine = run->own_as_spine,
		.own_as_import = run->own_as_import,
		.homes = 1,
		.home = { { .leaf = run->at, .tenant = S, .source = SOURCE_CONNECTED } },
	};
	struct verdict verdict;
	unsigned int lost, stays;
	uint8_t without = 0;
	bool same, arrives = true;

	for (uint8_t leaf = 0; leaf < LEAVES; leaf++) {
		leaf_set(&net, leaf, run->leaf[leaf].has, run->leaf[leaf].leaks);
		if (run->by_targets && net.has[leaf] == ST)
			net.targets[leaf][S] = net.targets[leaf][T] = ST;
	}
	verdict = net_ask(&net, true);
	for (uint8_t leaf = 0; leaf < LEAVES; leaf++)
		without |= verdict.absent[leaf] & BIT(T) ? BIT(leaf) : 0;
	/* the host of a leaf is in S where the leaf has it */
	for (uint8_t leaf = 0; leaf < LEAVES; leaf++)
		if (verdict.present[leaf])
			arrives &= !!verdict.exits[leaf][verdict.present[leaf] & BIT(S) ? S : T];
	lost = !verdict.lost ? 0 : verdict.fine ? 1 : 2;
	stays = !verdict.stays ? 0 : !verdict.always_stays ? 1 : 2;
	same = without == run->without && (run->live != FAULT || lost > 0) &&
	       (run->live != FINE || !lost) && (run->live != ONE_FLOW || arrives) &&
	       (run->dead != FAULT || stays > 0) && (run->dead != FINE || stays < 2);
	printf("%s: packets lost %s, stays %s%s%s: %s\n", run->name, often[lost], often[stays],
	       verdict.restless ? ", can go on for ever" : "",
	       verdict.drawn ? ", orders drawn" : "", same ? "OK" : "failed");
	return same;
}

/* Two customers' routers with the same prefix, CE-S in S and CE-T in T, an AS for each tenant */
#define CE_S BIT(0)
#define CE_T BIT(1)

struct customers {
	const char *name;
	uint8_t leaves;
	/* the leaf of CE-T, CE-S is at leaf1 */
	uint8_t second;
	bool one_as, direct, any_as, one_path, imported, longer;
	/* by which router the hosts of s and t leave, at each leaf */
	uint8_t s[3], t[3];
	/* leaves where flows were lost */
	uint8_t lost;
};

#define ALL(ce) { ce, ce, ce }
#define EITHER	(CE_S | CE_T)

static const struct customers customers[] = {
	{ "one leaf, 2 leaves", 2, 0, .s = ALL(CE_S), .t = ALL(CE_S) },
	{ "one leaf", 3, 0, .s = ALL(CE_S), .t = ALL(CE_S) },
	{ "one leaf, direct", 3, 0, .direct = true, .s = ALL(CE_S), .t = ALL(CE_S) },
	{ "one leaf, one path", 3, 0, .one_path = true, .s = ALL(CE_S), .t = ALL(CE_S) },
	{ "one leaf, one AS", 3, 0, .one_as = true, .s = ALL(EITHER), .t = ALL(EITHER) },
	{ "one leaf, one AS, direct", 3, 0, .one_as = true, .direct = true, .s = ALL(EITHER),
	  .t = ALL(EITHER) },
	{ "one leaf, any AS", 3, 0, .any_as = true, .s = ALL(EITHER), .t = ALL(EITHER) },
	{ "one leaf, one AS, imported", 3, 0, .one_as = true, .imported = true, .s = ALL(CE_S),
	  .t = ALL(CE_T) },
	{ "one leaf, one AS, CE-S longer", 3, 0, .one_as = true, .longer = true, .s = ALL(CE_T),
	  .t = ALL(CE_T) },
	{ "two leaves, 2 leaves", 2, 1, .s = { CE_S, CE_T }, .t = { CE_S, CE_T } },
	{ "two leaves", 3, 1, .s = { CE_S, CE_T, CE_S }, .t = { CE_S, CE_T, CE_S } },
	{ "two leaves, direct", 3, 1, .direct = true, .s = { CE_S, CE_T, CE_S },
	  .t = { CE_S, CE_T, CE_S } },
	{ "two leaves, one AS", 3, 1, .one_as = true, .s = { CE_S, CE_T, CE_S },
	  .t = { CE_S, CE_T, CE_S } },
	{ "two leaves, any AS", 3, 1, .any_as = true, .s = { CE_S, CE_T, EITHER },
	  .t = { CE_S, CE_T, EITHER }, .lost = 4 },
	{ "two leaves, any AS, direct", 3, 1, .any_as = true, .direct = true,
	  .s = { CE_S, CE_T, EITHER }, .t = { CE_S, CE_T, EITHER } },
	{ "two leaves, any AS, imported", 3, 1, .any_as = true, .imported = true,
	  .s = { CE_S, CE_T, CE_S }, .t = { CE_S, CE_T, CE_T } },
	{ "two leaves, one AS, imported", 3, 1, .one_as = true, .imported = true,
	  .s = { CE_S, CE_T, CE_S }, .t = { CE_S, CE_T, CE_T } },
};

static bool customers_same(const struct customers *run)
{
	struct net net = {
		.leaves = run->leaves,
		.direct = run->direct,
		.any_as = run->any_as,
		.one_path = run->one_path,
		.imported_attributes = run->imported,
		.tenant_as = { AS_TENANT, AS_TENANT + 1 },
		.customer_first = CE_S,
		.homes = 2,
		.home = { { .leaf = 0,
			    .tenant = S,
			    .source = SOURCE_CUSTOMER,
			    .as = AS_CUSTOMER,
			    .times = run->longer ? 2 : 1 },
			  { .leaf = run->second,
			    .tenant = T,
			    .source = SOURCE_CUSTOMER,
			    .as = AS_CUSTOMER + !run->one_as,
			    .times = 1 } },
	};
	struct verdict verdict;
	bool same;

	for (uint8_t leaf = 0; leaf < run->leaves; leaf++)
		leaf_set(&net, leaf, ST, BOTH);
	verdict = net_ask(&net, true);
	same = !verdict.drawn && !verdict.stays && !verdict.missing;
	printf("customers at %s:", run->name);
	for (uint8_t leaf = 0; leaf < run->leaves; leaf++) {
		printf(" %u/%u", verdict.exits[leaf][S], verdict.exits[leaf][T]);
		same &= verdict.exits[leaf][S] == run->s[leaf] &&
			verdict.exits[leaf][T] == run->t[leaf] &&
			!!verdict.lost_at[leaf] == !!(run->lost & BIT(leaf));
	}
	printf(", lost at %u%u%u: %s\n", verdict.lost_at[0], verdict.lost_at[1],
	       verdict.lost_at[2], same ? "OK" : "failed");
	return same;
}

int main(void)
{
	bool same = true;

	for (unsigned int i = 0; i < array_size(measured); i++)
		same &= measured_same(&measured[i]);
	for (unsigned int i = 0; i < array_size(customers); i++)
		same &= customers_same(&customers[i]);
	return same ? 0 : 1;
}
