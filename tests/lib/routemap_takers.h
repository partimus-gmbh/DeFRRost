// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who takes which value of a route-map clause that several daemons apply,
 * written by hand. Each daemon's program asks its rules and the table
 * (lib/routemap_clauses.c) for the same.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TESTS_ROUTEMAP_TAKERS_H
#define _FRR_TESTS_ROUTEMAP_TAKERS_H

#include "lib/routemap.h"
#include "lib/routemap_clauses.h"

#define T_BGP	ROUTEMAP_DAEMON_BGPD
#define T_ZEBRA ROUTEMAP_DAEMON_ZEBRA
#define T_OSPF	ROUTEMAP_DAEMON_OSPFD
#define T_OSPF6 ROUTEMAP_DAEMON_OSPF6D
#define T_ISIS	(ROUTEMAP_DAEMON_ISISD | ROUTEMAP_DAEMON_FABRICD)
#define T_PIM	(ROUTEMAP_DAEMON_PIMD | ROUTEMAP_DAEMON_PIM6D)

struct routemap_taker {
	const char *clause;
	/* as the rule gets it */
	const char *text;
	unsigned int takers;
	/* no leaf of the clause can have the value */
	bool no_leaf;
};

static const struct routemap_taker routemap_takers[] = {
	{ "frr-route-map:interface", "eth0", T_BGP | T_ZEBRA | T_OSPF | T_OSPF6 },
	{ "frr-route-map:interface", "a-name.of-15.ch", T_BGP | T_ZEBRA | T_OSPF | T_OSPF6 },
	{ "frr-route-map:ipv4-address-list", "L", T_BGP | T_ZEBRA | T_OSPF | T_ISIS },
	{ "frr-route-map:ipv4-prefix-list", "L", T_BGP | T_ZEBRA | T_OSPF | T_ISIS },
	{ "frr-route-map:ipv4-next-hop-list", "L", T_BGP | T_ZEBRA | T_OSPF },
	{ "frr-route-map:ipv4-next-hop-prefix-list", "L", T_BGP | T_ZEBRA | T_OSPF },
	{ "frr-route-map:ipv4-next-hop-type", "blackhole", T_BGP | T_ZEBRA | T_OSPF },
	{ "frr-route-map:ipv6-address-list", "L", T_BGP | T_ZEBRA | T_ISIS },
	{ "frr-route-map:ipv6-prefix-list", "L", T_BGP | T_ZEBRA | T_OSPF6 | T_ISIS },
	{ "frr-route-map:ipv6-next-hop-type", "blackhole", T_BGP | T_ZEBRA },

	{ "frr-route-map:match-tag", "0", T_BGP | T_ZEBRA | T_OSPF | T_OSPF6 | T_ISIS },
	{ "frr-route-map:match-tag", "4294967295", T_BGP | T_ZEBRA | T_OSPF | T_OSPF6 | T_ISIS },
	{ "frr-route-map:match-tag", "4294967296", 0, true },
	{ "frr-route-map:match-tag", "red", 0, true },
	{ "frr-route-map:set-tag", "0", T_BGP | T_OSPF | T_OSPF6 },
	{ "frr-route-map:set-tag", "4294967295", T_BGP | T_OSPF | T_OSPF6 },
	{ "frr-route-map:set-tag", "4294967296", 0, true },

	/* 0xfe000000 is the largest metric of a wide path of IS-IS */
	{ "frr-route-map:set-metric", "0", T_BGP | T_OSPF | T_OSPF6 | T_ISIS },
	{ "frr-route-map:set-metric", "4261412864", T_BGP | T_OSPF | T_OSPF6 | T_ISIS },
	{ "frr-route-map:set-metric", "4261412865", T_BGP | T_OSPF | T_OSPF6 },
	{ "frr-route-map:set-metric", "4294967295", T_BGP | T_OSPF | T_OSPF6 },
	{ "frr-route-map:set-metric", "+5", T_BGP | T_OSPF | T_OSPF6 },
	{ "frr-route-map:set-metric", "+4294967295", T_BGP | T_OSPF | T_OSPF6 },
	{ "frr-route-map:set-metric", "-5", T_BGP | T_OSPF | T_OSPF6 },
	{ "frr-route-map:set-metric", "-4294967295", T_BGP | T_OSPF | T_OSPF6 },
	/* of these ospfd and ospf6d leave the metric as it is */
	{ "frr-route-map:set-metric", "rtt", T_BGP | T_OSPF | T_OSPF6 },
	{ "frr-route-map:set-metric", "+rtt", T_BGP | T_OSPF | T_OSPF6 },
	{ "frr-route-map:set-metric", "-rtt", T_BGP | T_OSPF | T_OSPF6 },
	{ "frr-route-map:set-metric", "igp", T_BGP | T_OSPF | T_OSPF6 },
	{ "frr-route-map:set-metric", "aigp", T_BGP | T_OSPF | T_OSPF6 },

	{ "frr-ospf-route-map:metric-type", "type-1", T_OSPF | T_OSPF6 },
	{ "frr-ospf-route-map:metric-type", "type-2", T_OSPF | T_OSPF6 },

	{ "frr-pim-route-map:ipv4-multicast-source", "192.0.2.1", T_PIM },
	{ "frr-pim-route-map:ipv6-multicast-source", "2001:db8::1", T_PIM },
	{ "frr-pim-route-map:ipv4-multicast-source-prefix-list", "L", T_PIM },
	{ "frr-pim-route-map:ipv6-multicast-source-prefix-list", "L", T_PIM },
	{ "frr-pim-route-map:ipv4-multicast-group", "239.1.1.1", T_PIM },
	{ "frr-pim-route-map:ipv6-multicast-group", "ff0e::1", T_PIM },
	{ "frr-pim-route-map:ipv4-multicast-group-prefix-list", "L", T_PIM },
	{ "frr-pim-route-map:ipv6-multicast-group-prefix-list", "L", T_PIM },
	{ "frr-pim-route-map:multicast-interface", "eth0", T_PIM },
	{ "frr-pim-route-map:multicast-source-interface", "eth0", T_PIM },
};

/* Whether several daemons apply the clause of row. */
static inline bool routemap_clause_shared(const struct routemap_clause *row)
{
	return (row->daemons & (row->daemons - 1)) != 0;
}

/*
 * Whether the rules of daemon, which the process is, take what the list
 * says, and its table says of each value that daemon does not take whether
 * another one does.
 */
static inline bool routemap_takers_check(unsigned int daemon)
{
	const struct routemap_clause *row;
	bool takes, ok = true;
	char errmsg[256];
	size_t i, k;

	for (i = 0; i < array_size(routemap_takers); i++) {
		const struct routemap_taker *t = &routemap_takers[i];

		row = routemap_clause_by_value(t->clause);
		if (!row || !routemap_clause_shared(row) ||
		    (!t->no_leaf && (t->takers | row->narrow) != row->daemons)) {
			printf("   %s %s: the table has other daemons\n", t->clause, t->text);
			ok = false;
			continue;
		}
		if (!CHECK_FLAG(row->daemons, daemon))
			continue;
		errmsg[0] = '\0';
		takes = route_map_rule_takes(row->kind == ROUTEMAP_CLAUSE_SET, row->rule, t->text,
					     errmsg, sizeof(errmsg));
		if (takes != !!CHECK_FLAG(t->takers, daemon) ||
		    (!takes && !t->no_leaf && !routemap_clause_narrow_here(row))) {
			printf("   %s %s: %s here\n", t->clause, t->text,
			       takes ? "taken" : "not taken");
			ok = false;
		}
	}
	for (i = 0; i < routemap_clauses_count; i++) {
		row = &routemap_clauses[i];
		if (!routemap_clause_shared(row))
			continue;
		for (k = 0; k < array_size(routemap_takers); k++)
			if (routemap_clause_by_value(routemap_takers[k].clause) == row)
				break;
		if (k < array_size(routemap_takers))
			continue;
		printf("   %s:%s is not in the list\n", row->module, row->identity);
		ok = false;
	}
	return ok;
}

#endif /* _FRR_TESTS_ROUTEMAP_TAKERS_H */
