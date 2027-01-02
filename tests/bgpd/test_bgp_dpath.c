// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Each rule of bgpd/bgp_dpath.c for every combination of what it is asked with. The
 * sections are those of RFC 10039.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_dpath.h"

static const struct bgp_dpath_id admin_s = { 5001, 1 }, admin_t = { 5002, 1 },
				 admin_u = { 5001, 2 };

static const struct bgp_dpath_domain of_s[] = { { admin_s, BGP_DPATH_ISF_EVPN } };
static const struct bgp_dpath_domain of_t[] = { { admin_t, BGP_DPATH_ISF_LOCAL } };
static const struct bgp_dpath_domain of_u[] = { { admin_u, 1 } };
static const struct bgp_dpath_domain of_ts[] = { { admin_t, BGP_DPATH_ISF_IPVPN },
						 { admin_s, BGP_DPATH_ISF_EVPN } };
static const struct bgp_dpath_domain of_st[] = { { admin_s, 0 }, { admin_t, 0 } };

static const struct bgp_dpath paths[] = {
	{ 0, NULL }, { 1, of_s }, { 1, of_t }, { 1, of_u }, { 2, of_ts }, { 2, of_st },
};

/* whether S and T are in each of them */
static const bool has_s[] = { false, true, false, false, true, true };

static const struct bgp_dpath_tenant tenant_s = { true, admin_s }, no_id = { false, { 5001, 1 } };

static unsigned int asked, failed;

static void expect(bool holds)
{
	asked++;
	failed += !holds;
}

static bool result(const char *name)
{
	const bool good = asked && !failed;

	printf("%s: %u asked, %u wrong: %s\n", name, asked, failed, good ? "OK" : "failed");
	asked = failed = 0;
	return good;
}

/* No way in gives the answer of another one, and nothing said is no answer */
static bool ask_ways(void)
{
	static const struct bgp_dpath_from zero;

	expect(zero.origin == BGP_DPATH_NOT_KNOWN);
	for (enum bgp_dpath_way way = 0; way < BGP_DPATH_WAYS; way++)
		for (unsigned int p = 0; p < array_size(paths); p++) {
			struct bgp_dpath_from from = bgp_dpath_from(way, &paths[p]);
			enum bgp_dpath_origin origin = BGP_DPATH_NOT_KNOWN;

			if (way == BGP_DPATH_WAY_MADE_HERE)
				origin = BGP_DPATH_HOME;
			if (way == BGP_DPATH_WAY_FABRIC)
				origin = p ? BGP_DPATH_BY_GATEWAY : BGP_DPATH_THIS_DOMAIN;
			if (way == BGP_DPATH_WAY_LEAKED)
				origin = BGP_DPATH_BY_GATEWAY;
			expect(from.origin == origin);
			expect(from.leaked == (way == BGP_DPATH_WAY_LEAKED));
			expect(from.crossed_fabric == (way == BGP_DPATH_WAY_FABRIC));
		}
	return result("where a path comes from");
}

/* 4 item 4: any id of the tenant, whatever the ISF_SAFI_TYPE. 0 and an unknown one too. */
static bool ask_looped(void)
{
	for (unsigned int p = 0; p < array_size(paths); p++) {
		expect(bgp_dpath_looped(&paths[p], &tenant_s) == has_s[p]);
		expect(!bgp_dpath_looped(&paths[p], &no_id));
	}
	return result("a looped path");
}

/* 4 items 2, 3 and 6, 8.2: the domain that the route leaves, and none twice */
static bool ask_leak(void)
{
	for (enum bgp_dpath_way way = 0; way < BGP_DPATH_WAYS; way++)
		for (unsigned int p = 0; p < array_size(paths); p++) {
			struct bgp_dpath_from from = bgp_dpath_from(way, &paths[p]);
			struct bgp_dpath_domain mark = {};
			enum bgp_dpath_door door = bgp_dpath_leak(&tenant_s, &from, &paths[p],
								  &mark);

			if (has_s[p])
				expect(door == BGP_DPATH_REFUSED_LOOPED);
			else if (from.origin == BGP_DPATH_NOT_KNOWN)
				expect(door == BGP_DPATH_REFUSED_NOT_KNOWN);
			else {
				expect(door == BGP_DPATH_WITH_DOMAIN);
				expect(mark.id.global_admin == admin_s.global_admin &&
				       mark.id.local_admin == admin_s.local_admin);
				expect(mark.isf == (way == BGP_DPATH_WAY_FABRIC
							    ? BGP_DPATH_ISF_EVPN
							    : BGP_DPATH_ISF_LOCAL));
			}
			/* 4: nothing is added where no id is written, and nothing is taken off */
			expect(bgp_dpath_leak(&no_id, &from, &paths[p], &mark) ==
			       BGP_DPATH_AS_IT_IS);
		}
	return result("a leak");
}

/* 4 items 3 and 4, 8.1: never a mark, never a looped one, of a gateway the best alone */
static bool ask_announce(void)
{
	for (enum bgp_dpath_way way = 0; way < BGP_DPATH_WAYS; way++)
		for (unsigned int p = 0; p < array_size(paths); p++)
			for (int selected = 0; selected < 2; selected++) {
				struct bgp_dpath_from from = bgp_dpath_from(way, &paths[p]);
				enum bgp_dpath_door door = bgp_dpath_announce(&tenant_s, &from,
									      &paths[p], selected);

				if (has_s[p])
					expect(door == BGP_DPATH_REFUSED_LOOPED);
				else if (from.origin == BGP_DPATH_NOT_KNOWN)
					expect(door == BGP_DPATH_REFUSED_NOT_KNOWN);
				else if (from.origin == BGP_DPATH_BY_GATEWAY && !selected)
					expect(door == BGP_DPATH_REFUSED_NOT_SELECTED);
				else
					expect(door == BGP_DPATH_AS_IT_IS);
				expect(bgp_dpath_announce(&no_id, &from, &paths[p], selected) ==
				       BGP_DPATH_AS_IT_IS);
			}
	return result("an announcement");
}

/* 6.1 rule 1: the shortest first, then a total order without a circle */
static bool ask_selection(void)
{
	struct {
		struct bgp_dpath_from from;
		const struct bgp_dpath *path;
	} all[BGP_DPATH_WAYS * array_size(paths)];
	unsigned int count = 0;

	for (enum bgp_dpath_way way = 0; way < BGP_DPATH_WAYS; way++)
		for (unsigned int p = 0; p < array_size(paths); p++) {
			all[count].from = bgp_dpath_from(way, &paths[p]);
			all[count++].path = &paths[p];
		}
	for (int ids = 0; ids < 2; ids++) {
		const struct bgp_dpath_tenant *tenant = ids ? &tenant_s : &no_id;
#define CMP(a, b) bgp_dpath_cmp(tenant, &all[a].from, all[a].path, &all[b].from, all[b].path)

		for (unsigned int a = 0; a < count; a++)
			for (unsigned int b = 0; b < count; b++) {
				expect((CMP(a, b) < 0) == (CMP(b, a) > 0));
				if (all[a].path->length < all[b].path->length)
					expect(CMP(a, b) < 0);
				if (!ids && all[a].path->length == all[b].path->length)
					expect(!CMP(a, b));
				for (unsigned int c = 0; c < count; c++)
					if (CMP(a, b) <= 0 && CMP(b, c) <= 0)
						expect(CMP(a, c) <= 0);
			}
	}
	/* a copy of this node behind the tenant's own route, in front of another gateway's */
	const struct bgp_dpath_from own = bgp_dpath_from(BGP_DPATH_WAY_FABRIC, &paths[0]);
	const struct bgp_dpath_from copy = bgp_dpath_from(BGP_DPATH_WAY_LEAKED, &paths[0]);
	const struct bgp_dpath_from here = bgp_dpath_from(BGP_DPATH_WAY_LEAKED, &paths[2]);
	const struct bgp_dpath_from there = bgp_dpath_from(BGP_DPATH_WAY_FABRIC, &paths[2]);

	expect(bgp_dpath_cmp(&tenant_s, &own, &paths[0], &copy, &paths[0]) < 0);
	expect(bgp_dpath_cmp(&tenant_s, &here, &paths[2], &there, &paths[2]) < 0);
	return result("the step of the selection");
}

/* 5.3: the same members in any order, or no aggregate goes out */
static bool ask_aggregate(void)
{
	for (enum bgp_dpath_way one = 0; one < BGP_DPATH_WAYS; one++)
		for (enum bgp_dpath_way other = 0; other < BGP_DPATH_WAYS; other++)
			for (unsigned int p = 0; p < array_size(paths); p++)
				for (unsigned int q = 0; q < array_size(paths); q++) {
					struct bgp_dpath_from from[] = {
						bgp_dpath_from(one, &paths[p]),
						bgp_dpath_from(other, &paths[q]),
					};
					struct bgp_dpath_aggregate sum = {};
					bool known = from[0].origin != BGP_DPATH_NOT_KNOWN &&
						     from[1].origin != BGP_DPATH_NOT_KNOWN;
					/* the last two have the same members */
					bool same = p == q || (p > 3 && q > 3);

					expect(sum.from.origin == BGP_DPATH_NOT_KNOWN);
					bgp_dpath_aggregate_add(&sum, &from[0], &paths[p]);
					expect(sum.from.origin == from[0].origin);
					bgp_dpath_aggregate_add(&sum, &from[1], &paths[q]);
					expect((sum.from.origin != BGP_DPATH_NOT_KNOWN) ==
					       (known && same));
					if (!known || !same)
						continue;
					expect(sum.path.length == paths[p].length);
					expect(sum.from.crossed_fabric ==
					       (from[0].crossed_fabric || from[1].crossed_fabric));
				}
	return result("an aggregate");
}

static bool ask_refusals(void)
{
	const struct bgp_dpath_tenant tenants[] = {
		no_id, tenant_s, { true, admin_t }, { true, admin_u }, { true, { 0, 0 } },
	};

	for (unsigned int a = 0; a < array_size(tenants); a++)
		for (unsigned int b = 0; b < array_size(tenants); b++)
			for (unsigned int rest = 0; rest < 8; rest++) {
				struct bgp_dpath_facts one = { tenants[a], rest & 1 };
				struct bgp_dpath_facts other = { tenants[b], rest & 2 };
				bool leaks = rest & 4;
				enum bgp_dpath_refusal why = bgp_dpath_refuses(&one, &other, leaks);

				expect((why == BGP_DPATH_ID_ZERO) == (a == 4 || b == 4));
				expect((why == BGP_DPATH_ID_TWICE) == (a == b && a && a != 4));
				expect(why != BGP_DPATH_ID_ON_ONE_SIDE || (leaks && !a != !b));
				expect(why != BGP_DPATH_ID_AND_VPN || (a && rest & 1) ||
				       (b && rest & 2));
				/* without an id nothing is refused */
				expect(a || b || why == BGP_DPATH_ACCEPTED);
				/* two ids, no VPN table: taken, leaking or not */
				if (a && b && a != b && a != 4 && b != 4 && !(rest & 3))
					expect(why == BGP_DPATH_ACCEPTED);
				expect(why == bgp_dpath_refuses(&other, &one, leaks));
			}
	return result("what a commit refuses");
}

int main(void)
{
	bool same = true;

	same &= ask_ways();
	same &= ask_looped();
	same &= ask_leak();
	same &= ask_announce();
	same &= ask_selection();
	same &= ask_aggregate();
	same &= ask_refusals();
	return same ? 0 : 1;
}
