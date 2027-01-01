// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of bgpd/bgp_dpath.c in every fabric of a few leaves whose tenants leak, with
 * the prefix at every place, for every order of arrival. In each end
 *
 * - every tenant that has to have the prefix has it,
 * - every packet arrives, by each path that shares the load,
 * - a prefix that is gone is gone everywhere,
 * - it comes to rest,
 * - a leaf says what its best path says, and a D-PATH begins where the prefix is.
 *
 * Then one wrong rule at a time, which has to fail in the way that is named for it.
 *
 * Without an argument the fabrics have three leaves at most, with "all" four, and each
 * session is down once in each of them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "tests/bgpd/test_bgp_dpath_net.h"

#define ST  (BIT(S) | BIT(T))
#define STU (BIT(S) | BIT(T) | BIT(U))

/* What a leaf has, and from whom each of its tenants imports */
struct kind {
	uint8_t has;
	uint8_t s, t, u;
};

static const struct kind two[] = {
	{ BIT(S) },	     { BIT(T) },	  { ST },
	{ ST, .t = BIT(S) }, { ST, .s = BIT(T) }, { ST, .s = BIT(T), .t = BIT(S) },
};

static const struct kind three[] = {
	{ BIT(S) },
	{ BIT(T) },
	{ BIT(U) },
	{ ST, .s = BIT(T), .t = BIT(S) },
	{ ST, .t = BIT(S) },
	{ BIT(T) | BIT(U), .t = BIT(U), .u = BIT(T) },
	/* each from each, in a ring, both by one shared tenant */
	{ STU, .s = BIT(T) | BIT(U), .t = BIT(S) | BIT(U), .u = ST },
	{ STU, .t = BIT(S), .u = BIT(T), .s = BIT(U) },
	{ STU, .s = BIT(U), .t = BIT(S), .u = BIT(T) },
	{ STU, .s = BIT(U), .t = BIT(U), .u = ST },
};

/* How often something was found */
struct found {
	unsigned long cases, missing, lost, stays, restless, untrue, astray;
	/* not counted as a fault: see struct verdict, and without any leak it is the same */
	unsigned long hidden, barred, unleaked;
	unsigned long proved, drawn;
};

static bool all;

static void found_add(struct found *found, const struct verdict *verdict)
{
	found->cases++;
	found->missing += verdict->missing;
	found->lost += verdict->lost;
	found->stays += verdict->stays;
	found->restless += verdict->restless;
	found->untrue += verdict->untrue;
	found->astray += verdict->astray;
	found->hidden += verdict->hidden;
	found->barred += verdict->barred;
	found->proved += verdict->proved;
	found->drawn += verdict->drawn;
}

static bool clean(const struct found *found)
{
	return found->cases && !found->missing && !found->lost && !found->stays &&
	       !found->restless && !found->untrue && !found->astray;
}

static void found_print(const char *name, const struct found *found)
{
	printf("%s: %lu cases, missing %lu, lost %lu, stays %lu, restless %lu, untrue %lu, astray %lu",
	       name, found->cases, found->missing, found->lost, found->stays, found->restless,
	       found->untrue, found->astray);
	if (found->hidden)
		printf(", hidden %lu", found->hidden);
	if (found->unleaked)
		printf(", the same without a leak %lu", found->unleaked);
	if (found->barred)
		printf(", barred by an AS %lu", found->barred);
	printf(", proved %lu", found->proved);
	if (found->drawn)
		printf(", drawn %lu", found->drawn);
}

static bool right(const char *name, const struct found *found)
{
	found_print(name, found);
	printf(": %s\n", clean(found) ? "OK" : "failed");
	return clean(found);
}

/* What a family of fabrics has in common, and what goes through every value */
struct family {
	const struct kind *kind;
	uint8_t kinds, tenants;
	uint8_t leaves;
	/* one place, two places */
	bool one, pairs;
	/* no session down, each session and each leaf in turn */
	bool down;
	bool explore;
	/* what is missing without ids as well does not count */
	bool as_without;
	/* leaves without ids: SOME_IDS_LEAKING has them where a leaf leaks */
	enum { ALL_IDS, NO_IDS, IDS_WHERE_LEAKING, IDS_NOT_ON_ONE, IDS_NOT_ON_TWO } ids;
	void (*tune)(struct net *net);
	struct net net;
};

/*
 * Two leaves that both have the prefix in one tenant can each prefer what the other one
 * says: a route from an IGP (distance 110) over eBGP (20), or a map that makes what is
 * announced better than what it is made of. No leak and no id has a part in that.
 */
static bool without_leaks(const struct family *family, const struct net *net,
			  struct verdict *verdict)
{
	struct net plain = *net;

	struct verdict found;

	if (!(verdict->restless || verdict->lost) || net->homes < 2)
		return false;
	plain.ids = 0;
	plain.faults = 0;
	memset(plain.imports, 0, sizeof(plain.imports));
	found = net_ask(&plain, family->explore);
	if (!found.restless && !found.lost)
		return false;
	verdict->restless = verdict->lost = verdict->missing = false;
	return true;
}

static void sessions(const struct family *family, struct net *net, struct found *found)
{
	struct verdict verdict = net_ask(net, family->explore);
	/* over a spine only a whole leaf can be cut off */
	bool leaves_alone = net->fabric == FABRIC_SPINE || net->fabric == FABRIC_ONE_AS;

	if (verdict.missing && family->as_without) {
		struct net without = *net;

		without.ids = 0;
		if (net_ask(&without, false).missing) {
			verdict.missing = false;
			verdict.hidden = true;
		}
	}
	found->unleaked += without_leaks(family, net, &verdict);
	found_add(found, &verdict);
	if (!family->down)
		return;
	for (uint8_t one = 0; one < net->leaves; one++)
		for (uint8_t other = one; other < net->leaves; other++) {
			if (one != other && leaves_alone)
				continue;
			for (uint8_t leaf = 0; leaf < net->leaves; leaf++) {
				if (one == other ? leaf == one : leaf != other)
					continue;
				net->down[leaf] |= BIT(one);
				net->down[one] |= BIT(leaf);
			}
			verdict = net_ask(net, family->explore);
			found->unleaked += without_leaks(family, net, &verdict);
			found_add(found, &verdict);
			memset(net->down, 0, sizeof(net->down));
		}
}

static void places(const struct family *family, struct net *net, struct found *found)
{
	const unsigned int count = family->leaves * family->tenants;

	for (unsigned int one = 0; one < count; one++) {
		net->home[0].leaf = one / family->tenants;
		net->home[0].tenant = one % family->tenants;
		if (!(net->has[net->home[0].leaf] & BIT(net->home[0].tenant)))
			continue;
		net->homes = 1;
		if (family->one)
			sessions(family, net, found);
		net->homes = 2;
		for (unsigned int other = one + 1; family->pairs && other < count; other++) {
			net->home[1].leaf = other / family->tenants;
			net->home[1].tenant = other % family->tenants;
			if (!(net->has[net->home[1].leaf] & BIT(net->home[1].tenant)))
				continue;
			sessions(family, net, found);
		}
	}
}

static void family_walk(const struct family *family, struct found *found)
{
	static struct net net;
	unsigned int fabrics = 1;

	for (uint8_t leaf = 0; leaf < family->leaves; leaf++)
		fabrics *= family->kinds;
	for (unsigned int fabric = 0; fabric < fabrics; fabric++) {
		unsigned int rest = fabric;
		uint8_t leaking = 0, without = 0;

		memcpy(&net, &family->net, sizeof(net));
		net.leaves = family->leaves;
		for (uint8_t leaf = 0; leaf < family->leaves; leaf++, rest /= family->kinds) {
			const struct kind *kind = &family->kind[rest % family->kinds];

			net.has[leaf] = kind->has;
			net.imports[leaf][S] = kind->s;
			net.imports[leaf][T] = kind->t;
			net.imports[leaf][U] = kind->u;
			if (kind->s || kind->t || kind->u)
				leaking |= BIT(leaf);
		}
		net.ids = BIT(net.leaves) - 1;
		if (family->ids == NO_IDS)
			net.ids = 0;
		if (family->ids == IDS_WHERE_LEAKING)
			net.ids = leaking;
		for (uint8_t leaf = 0; leaf < net.leaves; leaf++)
			if (leaking & BIT(leaf) &&
			    __builtin_popcount(without) < (family->ids == IDS_NOT_ON_ONE   ? 1
							   : family->ids == IDS_NOT_ON_TWO ? 2
											   : 0))
				without |= BIT(leaf);
		net.ids &= ~without;
		if ((family->ids == IDS_NOT_ON_ONE && !without) ||
		    (family->ids == IDS_NOT_ON_TWO && __builtin_popcount(without) < 2))
			continue;
		if (family->tune)
			family->tune(&net);
		places(family, &net, found);
	}
}

static struct family family_of(uint8_t leaves, enum fabric fabric, enum mode mode, bool direct,
			       enum source source)
{
	struct family family = {
		.kind = two,
		.kinds = array_size(two),
		.tenants = 2,
		.leaves = leaves,
		.one = true,
		.pairs = true,
	};

	family.net.fabric = fabric;
	family.net.mode = mode;
	family.net.direct = direct;
	family.net.copy_shares_not = true;
	/* one AS on all leaves needs it */
	family.net.own_as_neighbor = fabric == FABRIC_ONE_AS ? 3 : 0;
	family.net.own_as_import = fabric == FABRIC_ONE_AS ? 3 : 0;
	for (uint8_t h = 0; h < HOMES; h++) {
		family.net.home[h].source = source;
		family.net.home[h].as = AS_CUSTOMER;
		family.net.home[h].times = 1;
	}
	return family;
}

static const char *const fabric_name[] = { "iBGP", "eBGP over a spine", "one AS on all leaves",
					   "iBGP and eBGP" };
static const char *const mode_name[] = { "best path", "gateway-ip", "gateway-ip, ADD-PATH" };
static const char *const source_name[] = { "connected", "customers", "IGP" };

/* Which of them this run looks at. *down: with each session down in turn */
static bool looked_at(uint8_t leaves, enum fabric fabric, enum mode mode, enum source source,
		      bool *down)
{
	*down = leaves < 3 ||
		(all && (leaves == 3 || (mode == MODE_BEST && source == SOURCE_CUSTOMER)));
	if (leaves < 3)
		return true;
	if (!all)
		return source == SOURCE_CUSTOMER && mode != MODE_GATEWAY_ALL &&
		       (fabric == FABRIC_IBGP || fabric == FABRIC_MIXED);
	return leaves == 3 || source != SOURCE_IGP || fabric == FABRIC_IBGP;
}

static bool two_tenants(uint8_t leaves)
{
	bool same = true, down;
	char name[160];

	for (enum fabric fabric = 0; fabric < FABRICS; fabric++)
		for (enum mode mode = 0; mode < MODES; mode++)
			for (enum source source = 0; source <= SOURCE_IGP; source++) {
				struct found found = {};

				if (!looked_at(leaves, fabric, mode, source, &down))
					continue;
				for (int direct = 0; direct < 2; direct++) {
					struct family family = family_of(leaves, fabric, mode,
									 direct, source);

					family.down = down;
					family_walk(&family, &found);
				}
				snprintfrr(name, sizeof(name),
					   "two tenants, %u leaves%s, %s, %s, %s", leaves,
					   down ? ", sessions down" : "", fabric_name[fabric],
					   mode_name[mode], source_name[source]);
				same &= right(name, &found);
			}
	return same;
}

/* All customers' router IDs, and the options of the selection */
static bool selection_options(uint8_t leaves)
{
	bool same = true;
	char name[160];

	for (enum fabric fabric = 0; fabric < FABRICS; fabric++) {
		struct found found = {};

		for (unsigned int options = 0; options < 64; options++) {
			struct family family = family_of(leaves, fabric,
							 options & BIT(5) ? MODE_GATEWAY
									  : MODE_BEST,
							 false, SOURCE_CUSTOMER);

			family.one = false;
			family.net.any_as = options & BIT(0);
			family.net.imported_attributes = options & BIT(1);
			family.net.customer_first = options >> 2 & 7;
			family.net.home[1].as = AS_CUSTOMER + !!(options & BIT(0));
			family.net.home[1].times = options & BIT(1) ? 2 : 1;
			family_walk(&family, &found);
		}
		snprintfrr(name, sizeof(name), "options of the selection, %u leaves, %s", leaves,
			   fabric_name[fabric]);
		same &= right(name, &found);
	}
	return same;
}

static bool three_tenants(uint8_t leaves)
{
	bool same = true;
	char name[160];

	for (enum fabric fabric = 0; fabric < FABRICS; fabric++) {
		struct found found = {};

		for (enum mode mode = 0; mode < MODES; mode++) {
			struct family family = family_of(leaves, fabric, mode,
							 mode == MODE_GATEWAY, SOURCE_CUSTOMER);

			family.kind = three;
			family.kinds = array_size(three);
			family.tenants = 3;
			family_walk(&family, &found);
		}
		snprintfrr(name, sizeof(name), "three tenants, %u leaves, %s", leaves,
			   fabric_name[fabric]);
		same &= right(name, &found);
	}
	return same;
}

/* An AS of its own for each tenant beside the ids, without a limit for own ASes */
static bool own_ases(void)
{
	struct family family = family_of(3, FABRIC_IBGP, MODE_BEST, false, SOURCE_CUSTOMER);
	struct found found = {};

	family.net.tenant_as[S] = AS_TENANT;
	family.net.tenant_as[T] = AS_TENANT + 1;
	family.net.own_as_neighbor = family.net.own_as_import = 99;
	family_walk(&family, &found);
	return right("an AS for each tenant, own ASes without a limit", &found);
}

/* What the AS path of a spine keeps from a tenant comes where the spine takes it */
static bool spine_allows(void)
{
	struct family family = family_of(3, FABRIC_SPINE, MODE_BEST, false, SOURCE_CUSTOMER);
	struct found found = {};

	family.net.own_as_neighbor = family.net.own_as_import = family.net.own_as_spine = 99;
	family_walk(&family, &found);
	return right("eBGP over a spine, own ASes without a limit", &found) && !found.barred;
}

/* A tenant takes the EVPN routes of the other one by their route targets */
static void tune_targets(struct net *net)
{
	for (uint8_t leaf = 0; leaf < net->leaves; leaf++)
		if (net->has[leaf] & BIT(T))
			net->targets[leaf][T] = BIT(S);
}

static bool by_targets(void)
{
	struct family family = family_of(3, FABRIC_IBGP, MODE_BEST, false, SOURCE_CUSTOMER);
	struct found found = {};

	family.tune = tune_targets;
	family.as_without = true;
	family_walk(&family, &found);
	return right("EVPN route targets beside the leaks", &found);
}

static bool some_ids(void)
{
	struct family family = family_of(3, FABRIC_IBGP, MODE_BEST, false, SOURCE_CUSTOMER);
	struct found leaking = {}, one = {}, two_of = {};
	bool same;

	family.net.any_as = true;
	family.ids = IDS_WHERE_LEAKING;
	family_walk(&family, &leaking);
	same = right("ids on the leaves that leak alone", &leaking);
	family.ids = IDS_NOT_ON_ONE;
	family_walk(&family, &one);
	same &= right("ids on all leaking leaves but one", &one);
	/* the reason why they come on all of them together */
	family.leaves = all ? 3 : 2;
	family.ids = IDS_NOT_ON_TWO;
	family_walk(&family, &two_of);
	found_print("ids on all leaking leaves but two", &two_of);
	printf(": %s\n", clean(&two_of) ? "failed" : "OK");
	return same && !clean(&two_of);
}

/* A map gives what leaks or what is announced another LOCAL_PREF or MED */
static uint8_t maps;
/* and every leak on every leaf gives a lower LOCAL_PREF than a route has without it */
static bool leaks_lower;

static void tune_maps(struct net *net)
{
	for (uint8_t leaf = 0; leaf < 2 && leaf < net->leaves; leaf++)
		for (uint8_t tenant = 0; tenant < 2; tenant++) {
			uint8_t map = maps >> 4 * leaf & 15;

			if (map & 1)
				net->leak_pref[leaf][tenant] = 200;
			if (map & 2)
				net->out_pref[leaf][tenant] = 150 + 10 * leaf;
			if (map & 4) {
				net->out_med[leaf][tenant] = 5 - leaf;
				net->home[0].med = net->home[1].med = 20;
			}
			if (map & 8 && tenant == S)
				net->leak_pref[leaf][tenant] = 50;
			if (leaks_lower)
				net->leak_pref[leaf][tenant] = 50;
		}
}

/*
 * Two customers of one AS, one in S and one in T, and two leaves that announce a lower
 * MED than they got: each leaf can prefer what the other one announces, and withdraws its
 * own. Two leaves do that without any leak as well. So many of the fabrics have an order
 * of arrival in which they never rest.
 */
#define MED_RESTLESS 56

static void tune_weights(struct net *net)
{
	for (uint8_t leaf = 0; leaf < 2 && leaf < net->leaves; leaf++)
		for (uint8_t tenant = 0; tenant < 2; tenant++)
			if (maps >> (2 * leaf + tenant) & 1)
				net->leak_weight[leaf][tenant] = 40000;
}

static bool with_maps(void)
{
	struct family family = family_of(2, FABRIC_IBGP, MODE_BEST, false, SOURCE_CUSTOMER);
	struct found med = {}, lower = {}, pref = {}, weight = {};
	bool same;

	family.tune = tune_maps;
	for (unsigned int map = 0; map < 256; map++) {
		maps = map;
		family.leaves = 2;
		if (map & 0xbb && !all && map % 10)
			continue;
		family_walk(&family, map & 0xbb ? &pref : &med);
		family.leaves = 3;
		if (!(map & 0xbb) || (all && !(map % 17)))
			family_walk(&family, map & 0xbb ? &pref : &med);
	}
	found_print("maps that set MED", &med);
	same = med.restless == MED_RESTLESS;
	med.restless = 0;
	same &= clean(&med);
	printf(": %s\n", same ? "OK" : "failed");
	leaks_lower = true;
	for (unsigned int map = 0; map < 256; map += map & 4 ? 60 : 4) {
		maps = map;
		for (family.leaves = 2; family.leaves < 4; family.leaves++)
			family_walk(&family, &lower);
	}
	leaks_lower = false;
	same &= right("maps that set MED, and a lower LOCAL_PREF at every leak", &lower);
	/* LOCAL_PREF stands in front of the D-PATH: what an operator asks for he gets */
	found_print("maps that set LOCAL_PREF", &pref);
	printf(": %s\n", !pref.stays && !pref.astray ? "OK" : "failed");
	same &= !pref.stays && !pref.astray;
	/* so does the weight, above the 32768 of what a leaf makes itself */
	family.tune = tune_weights;
	for (maps = 1; maps < 16; maps++)
		for (uint8_t igp = 0; igp < 2; igp++) {
			family = family_of(all ? 3 : 2, igp ? FABRIC_SPINE : FABRIC_IBGP,
					   MODE_BEST, false, igp ? SOURCE_IGP : SOURCE_CUSTOMER);
			family.tune = tune_weights;
			family_walk(&family, &weight);
		}
	found_print("imports that set the weight", &weight);
	printf(": %s\n", !weight.stays && !weight.astray ? "OK" : "failed");
	return same && !weight.stays && !weight.astray;
}

/*
 * The best of three paths of one table, in each order in which they can stand there. In
 * front of MED, which compares some pairs alone, no order may count. A leaf has written
 * the first domain of what it leaked itself.
 */
static struct model_path order_path(unsigned int number)
{
	static const uint8_t length[] = { 0, 1, 2 };
	struct model_path path = { .weight = 0, .pref = 100, .distance = 200, .router_id = 5 };
	struct bgp_dpath_domain domain[2] = { { { 5002, 1 }, 70 }, { { 5003, 1 }, 70 } };
	struct bgp_dpath dpath = { .domain = domain };
	const uint8_t as[] = { AS_CUSTOMER, AS_CUSTOMER + 1 };
	enum bgp_dpath_way way = BGP_DPATH_WAY_FABRIC;

	path.leaf = number;
	if (number % 12 == 0) {
		/* from an IGP */
		path.redistributed = path.local = true;
		path.weight = 32768;
		path.distance = 110;
		path.from = bgp_dpath_from(BGP_DPATH_WAY_MADE_HERE, path_view(0));
	} else {
		path.leaked = number / 3 % 2;
		dpath.length = length[number % 3];
		dpath.written = path.leaked && dpath.length;
		path.dpath = path_index(&dpath);
		path.ebgp = number / 6 % 2;
		path.fabric = !path.leaked;
		path.distance = path.ebgp ? 20 : 200;
		if (path.leaked)
			way = BGP_DPATH_WAY_LEAKED;
		path.from = bgp_dpath_from(way, path_view(path.dpath));
	}
	path.pref = number / 12 % 2 ? 200 : 100;
	path.as = path.source_as = as_index(&as[number / 24 % 2], 1);
	path.med = path.source_med = number / 48 % 2 ? 10 : 20;
	return path;
}

static uint16_t received(const struct model_path *path)
{
	const struct bgp_dpath *dpath = path_view(path->dpath);

	return dpath->length - dpath->written;
}

/* Nothing in front of the AS path tells the two apart */
static bool order_alike(const struct model_path *a, const struct model_path *b)
{
	return a->redistributed == b->redistributed && a->pref == b->pref &&
	       received(a) == received(b);
}

static unsigned long orders_count(uint32_t faults)
{
	static const uint8_t order[6][3] = { { 0, 1, 2 }, { 0, 2, 1 }, { 1, 0, 2 },
					     { 1, 2, 0 }, { 2, 0, 1 }, { 2, 1, 0 } };
	const struct net net = { .leaves = 1, .has = { ST }, .ids = 1, .faults = faults };
	unsigned long wrong = 0;

	for (unsigned int code = 0; code < 96 * 96 * 96; code++) {
		const unsigned int number[] = { code % 96, code / 96 % 96, code / 96 / 96 };
		struct model_path of[3], stand[3];
		uint8_t best = 0;
		bool same = true, alike;

		if (number[0] > number[1] || number[1] > number[2])
			continue;
		for (int i = 0; i < 3; i++)
			of[i] = order_path(number[i]);
		/* these three are left to the steps behind it */
		alike = order_alike(&of[0], &of[1]) && order_alike(&of[1], &of[2]);
		for (int i = 0; i < 6 && !alike; i++) {
			for (int k = 0; k < 3; k++)
				stand[k] = of[order[i][k]];
			if (!i)
				best = best_of(&net, 0, S, stand, 3)->leaf;
			same &= best_of(&net, 0, S, stand, 3)->leaf == best;
		}
		wrong += !same;
	}
	return wrong;
}

/* A redistributed route against one with a higher weight: the distance alone decides */
static bool weight_in_front(uint32_t faults)
{
	const struct net net = { .leaves = 1, .has = { ST }, .ids = 1, .faults = faults };
	const struct model_path igp = order_path(0);
	bool same = true, equal;

	for (unsigned int number = 1; number < 96; number++) {
		struct model_path other = order_path(number);

		if (other.redistributed || other.pref != igp.pref)
			continue;
		other.weight = 40000;
		same &= (model_cmp(&net, 0, S, &igp, &other, &equal) < 0) ==
			(igp.distance < other.distance);
		same &= (model_cmp(&net, 0, S, &other, &igp, &equal) < 0) ==
			(other.distance < igp.distance);
		/* with the weights as they are the fewer domains do */
		other.weight = 0;
		if (other.dpath)
			same &= model_cmp(&net, 0, S, &igp, &other, &equal) < 0;
	}
	return same;
}

static bool order_of_paths(void)
{
	static const struct {
		const char *name;
		uint32_t faults;
	} rule[] = {
		{ "three paths in every order", 0 },
		{ "WRONG: a redistributed route is compared with each path on its own",
		  BIT(FAULT_DISTANCE_PAIRWISE) },
	};
	bool same = weight_in_front(0) && !weight_in_front(BIT(FAULT_DOMAINS_OVER_WEIGHT)) &&
		    !weight_in_front(BIT(FAULT_DISTANCE_FIRST));

	printf("a weight above that of a redistributed route: %s\n", same ? "OK" : "failed");
	for (unsigned int i = 0; i < array_size(rule); i++) {
		unsigned long wrong = orders_count(rule[i].faults);

		same &= !wrong == !rule[i].faults;
		printf("%s: the order counts in %lu: %s\n", rule[i].name, wrong,
		       !wrong == !rule[i].faults ? "OK" : "failed");
	}
	return same;
}

/* The proof against a look at every order */
static bool by_both(uint8_t leaves)
{
	bool same = true;

	for (enum mode mode = 0; mode < MODES; mode++) {
		struct family family = family_of(leaves, FABRIC_IBGP, mode, false, SOURCE_CUSTOMER);
		struct found found = {};

		family.explore = true;
		family_walk(&family, &found);
		same &= right("every order one by one", &found) && !found.drawn;
	}
	return same;
}

/*
 * Aggregates: two routes, one covers both and is made at some place that has at least one
 * of them. suppress: the two are not announced there (summary-only).
 */

struct covered {
	struct verdict route[2];
	struct verdict cover;
	uint8_t at;
};

static bool covered_arrive(const struct covered *covered, uint8_t which, uint8_t leaf,
			   uint8_t tenant, uint32_t been)
{
	const struct verdict *use = &covered->route[which];

	if (been & BIT(leaf * TENANTS + tenant))
		return false;
	been |= BIT(leaf * TENANTS + tenant);
	/* the longer prefix first */
	if (!(use->present[leaf] & BIT(tenant)))
		use = &covered->cover;
	if (!(use->present[leaf] & BIT(tenant)))
		return false;
	for (uint8_t i = 0; i < use->hops[leaf][tenant]; i++) {
		const struct hop *hop = &use->hop[leaf][tenant][i];

		/* where the aggregate is made it leads nowhere */
		if (hop->kind == HOP_THERE && use == &covered->cover)
			return false;
		if (hop->kind == HOP_TO &&
		    !covered_arrive(covered, which, hop->leaf, hop->tenant, been))
			return false;
	}
	return true;
}

static bool members_same(const struct bgp_dpath *a, const struct bgp_dpath *b)
{
	const struct bgp_dpath *path[] = { a, b };

	for (int way = 0; way < 2; way++)
		for (uint16_t i = 0; i < path[way]->length; i++) {
			const struct bgp_dpath_tenant id = { true, path[way]->domain[i].id };

			if (!bgp_dpath_looped(path[!way], &id))
				return false;
		}
	return true;
}

static void aggregate_case(const struct family *family, struct net *net, bool suppress,
			   bool suppress_always, struct found *found)
{
	struct covered covered;
	struct bgp_dpath_aggregate aggregate = {};
	struct net cover = *net, routes[2] = { *net, *net };
	struct verdict whole[2], sum = {};
	bool out;

	for (int which = 0; which < 2; which++) {
		routes[which].homes = 1;
		routes[which].home[0] = net->home[which];
		whole[which] = net_ask(&routes[which], false);
	}
	for (unsigned int place = 0; place < family->leaves * family->tenants; place++) {
		const uint8_t l = place / family->tenants, t = place % family->tenants;

		aggregate = (struct bgp_dpath_aggregate){};
		/* bgpd adds what this leaf leaked behind the others */
		for (int pass = 0; pass < 4; pass++) {
			const struct verdict *route = &whole[pass % 2];

			if (route->present[l] & BIT(t) && route->from[l][t].leaked == pass / 2)
				bgp_dpath_aggregate_add(&aggregate, &route->from[l][t],
							path_view(route->dpath[l][t]));
		}
		if (!aggregate.begun)
			continue;
		out = aggregate.from.origin != BGP_DPATH_NOT_KNOWN;
		cover.homes = 1;
		cover.home[0] = (struct home){ .leaf = l, .tenant = t, .source = SOURCE_AGGREGATE };
		cover.home[0].from = aggregate.from;
		cover.home[0].dpath = path_index(&aggregate.path);
		if (net->faults & BIT(FAULT_AGGREGATE_FORGETS)) {
			cover.home[0].from = bgp_dpath_from(BGP_DPATH_WAY_MADE_HERE, path_view(0));
			cover.home[0].dpath = 0;
			out = true;
		}
		covered.cover = net_ask(&cover, false);
		/* it does not go back into a tenant that its routes come from: they are there */
		covered.cover.missing = false;
		for (int which = 0; which < 2; which++) {
			struct net route = routes[which];

			if (suppress && (out || suppress_always))
				route.suppressed[l] = BIT(t);
			covered.route[which] = net_ask(&route, false);
			covered.route[which].missing = false;
			/* it is made of what is still there */
			if ((covered.route[which].present[l] ^ whole[which].present[l]) & BIT(t))
				covered.route[which].untrue = true;
			/* it has passed what each of its routes has passed */
			if (out && whole[which].present[l] & BIT(t) &&
			    !members_same(path_view(cover.home[0].dpath),
					  path_view(whole[which].dpath[l][t])))
				covered.cover.astray = true;
			for (uint8_t i = 0; i < net->leaves; i++)
				for (uint8_t k = 0; k < TENANTS; k++)
					if (whole[which].present[i] & BIT(k) &&
					    !covered_arrive(&covered, which, i, k, 0))
						covered.cover.missing = true;
		}
		sum = covered.cover;
		for (int which = 0; which < 2; which++) {
			sum.lost |= covered.route[which].lost;
			sum.stays |= covered.route[which].stays;
			sum.restless |= covered.route[which].restless;
			sum.untrue |= covered.route[which].untrue;
		}
		found_add(found, &sum);
	}
}

static uint32_t aggregate_faults;
static bool aggregate_suppress, aggregate_suppress_always;

static void aggregates(uint8_t leaves, struct found *found)
{
	struct family family = family_of(leaves, FABRIC_IBGP, MODE_BEST, false, SOURCE_CUSTOMER);
	unsigned int fabrics = 1;

	for (uint8_t leaf = 0; leaf < leaves; leaf++)
		fabrics *= family.kinds;
	for (unsigned int fabric = 0; fabric < fabrics; fabric++) {
		struct net net = family.net;
		unsigned int rest = fabric;

		net.leaves = leaves;
		net.ids = BIT(leaves) - 1;
		net.faults = aggregate_faults;
		for (uint8_t leaf = 0; leaf < leaves; leaf++, rest /= family.kinds) {
			net.has[leaf] = family.kind[rest % family.kinds].has;
			net.imports[leaf][S] = family.kind[rest % family.kinds].s;
			net.imports[leaf][T] = family.kind[rest % family.kinds].t;
		}
		for (unsigned int one = 0; one < leaves * 2u; one++)
			for (unsigned int other = 0; other < leaves * 2u; other++) {
				net.home[0].leaf = one / 2;
				net.home[0].tenant = one % 2;
				net.home[1].leaf = other / 2;
				net.home[1].tenant = other % 2;
				if (net.has[one / 2] & BIT(one % 2) &&
				    net.has[other / 2] & BIT(other % 2))
					aggregate_case(&family, &net, aggregate_suppress,
						       aggregate_suppress_always, found);
			}
	}
}

static bool with_aggregates(uint8_t leaves)
{
	struct found beside = {}, alone = {};
	bool same;

	aggregates(leaves, &beside);
	same = right("an aggregate beside its routes", &beside);
	aggregate_suppress = true;
	aggregates(leaves, &alone);
	aggregate_suppress = false;
	return right("an aggregate in place of its routes", &alone) && same;
}

/*
 * One wrong rule, or a set that belongs together, and how it has to show
 */

struct wrong {
	const char *name;
	uint32_t faults;
	unsigned long found; /* offset in struct found */
	enum fabric fabric;
	enum mode mode;
	enum source source;
	bool down;
	void (*tune)(struct net *net);
	uint8_t maps;
};

#define SHOWS(member) .found = offsetof(struct found, member)

static const struct wrong wrongs[] = {
	{ "a route at home is announced with its tenant's id", BIT(FAULT_HOME_HAS_ID),
	  SHOWS(missing) },
	{ "a VPN neighbor's route is announced with the tenant's id", BIT(FAULT_VPN_HAS_TENANT_ID),
	  SHOWS(missing), .source = SOURCE_VPN },
	{ "a path that is not in use is announced", BIT(FAULT_TELLS_UNUSED), SHOWS(untrue) },
	{ "the paths beside the best one change what is announced", BIT(FAULT_TELLS_MULTIPATH),
	  SHOWS(untrue) },
	{ "all tenants of the fabric have one id", BIT(FAULT_ONE_ID), SHOWS(missing) },
	{ "a route of the fabric in VPN form counts as made here, and leaks without a mark",
	  BIT(FAULT_FABRIC_AS_HOME) | BIT(FAULT_HOME_LEAKS_BARE), SHOWS(stays) },
	{ "a route at home leaks with an id that is not its tenant's",
	  BIT(FAULT_HOME_LEAKS_FOREIGN), SHOWS(astray) },
	{ "a leaked EVPN route is not announced again", BIT(FAULT_NOT_AGAIN), SHOWS(missing) },
	{ "a route at home leaks without a mark", BIT(FAULT_HOME_LEAKS_BARE), SHOWS(astray) },
	{ "the domain of the own leak counts like the others", BIT(FAULT_OWN_DOMAIN_COUNTS),
	  SHOWS(restless) },
	{ "a leaked copy shares the load with the tenant's own route", BIT(FAULT_COPY_SHARES),
	  SHOWS(lost) },
	{ "the domain of the own leak does not count against a redistributed route",
	  BIT(FAULT_RECEIVED_BEFORE_DISTANCE), SHOWS(restless), .fabric = FABRIC_SPINE,
	  .source = SOURCE_IGP },
	{ "a leaked copy stands behind what another gateway leaked", BIT(FAULT_COPY_LAST),
	  SHOWS(restless) },
	{ "a leak is refused where the route has been in the target", BIT(FAULT_TARGET_REFUSES),
	  SHOWS(missing), .down = true },
	{ "the administrative distance comes in front of the D-PATH", BIT(FAULT_DISTANCE_FIRST),
	  SHOWS(missing), .fabric = FABRIC_SPINE, .source = SOURCE_IGP },
};

static bool wrong_rules(void)
{
	bool same = true, shows;

	for (unsigned int i = 0; i < array_size(wrongs); i++) {
		const struct wrong *wrong = &wrongs[i];
		struct found found = {};
		struct family family = family_of(2, wrong->fabric, wrong->mode, false,
						 wrong->source ? wrong->source : SOURCE_CUSTOMER);

		family.net.faults = wrong->faults;
		family.net.any_as = wrong->faults & BIT(FAULT_TELLS_MULTIPATH);
		family.down = wrong->down;
		family.tune = wrong->tune;
		maps = wrong->maps;
		shows = false;
		/* a third leaf only where two do not show it */
		for (family.leaves = 2; family.leaves < 4 && !shows; family.leaves++) {
			family_walk(&family, &found);
			shows = *(const unsigned long *)((const char *)&found + wrong->found);
		}
		same &= shows;
		printf("WRONG: ");
		found_print(wrong->name, &found);
		printf(": %s\n", shows ? "OK" : "failed");
	}
	for (int which = 0; which < 2; which++) {
		struct found found = {};

		aggregate_faults = which ? 0 : BIT(FAULT_AGGREGATE_FORGETS);
		aggregate_suppress = aggregate_suppress_always = which;
		aggregates(2, &found);
		aggregate_faults = 0;
		aggregate_suppress = aggregate_suppress_always = false;
		shows = which ? found.missing : found.astray;
		same &= shows;
		printf("WRONG: ");
		found_print(which ? "the routes of an aggregate that stays here are suppressed"
				  : "an aggregate forgets what its routes have passed",
			    &found);
		printf(": %s\n", shows ? "OK" : "failed");
	}
	return same;
}

int main(int argc, char **argv)
{
	bool same = true;

	all = argc > 1 && !strcmp(argv[1], "all");
	for (uint8_t leaves = 1; leaves < (all ? 5 : 4); leaves++)
		same &= two_tenants(leaves);
	same &= selection_options(all ? 3 : 2);
	same &= three_tenants(2);
	if (all)
		same &= three_tenants(3);
	same &= own_ases();
	same &= spine_allows();
	same &= by_targets();
	same &= some_ids();
	same &= with_maps();
	same &= order_of_paths();
	same &= by_both(all ? 3 : 2);
	same &= with_aggregates(all ? 3 : 2);
	same &= wrong_rules();
	return same ? 0 : 1;
}
