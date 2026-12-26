// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Who reads the two next hops of a route that is copied between a VRF and the
 * VPN, and what each of them makes of it.
 *
 * Told: the next hop that a copy is given for others, by a setting or a route
 * map, on every kind of session. Gateway: the gateway IP of the IP prefix route
 * that is made from a copy. Moves: the source goes elsewhere while the copy's
 * attribute stays, and each reader has something made from the way of before.
 * Every combination is worked out by the rules and compared with what is written
 * down for it, then again with one wrong rule at a time, which has to be found.
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_type5.h"

enum fault {
	NO_FAULT = 0,
	/* told */
	MAP_LEAVES_THE_LENGTH,
	SETTING_LEAVES_THE_OTHER_FAMILY,
	IPV4_NOT_MAPPED,
	EXPORT_MAP_IS_RESET_TO_SELF,
	ANY_MAP_ENDS_SELF,
	MAP_OF_THE_OTHER_FAMILY_FIRST,
	/* gateway */
	LINK_LOCAL_GATEWAY,
	GATEWAY_OF_THE_OTHER_FAMILY,
	GLOBAL_ADDRESS_NOT_SEEN,
	GATEWAY_AS_TOLD,
	/* moves */
	NO_MARK,
	MARK_OF_THE_METRIC,
	LINK_NOT_COMPARED,
	ONLY_THE_FIRST_COPY,
	NOT_ZEBRA,
	NOT_ZEBRA_OF_A_MULTIPATH,
	NOT_THE_PREFIX_ROUTE,
	NOT_THE_NEIGHBORS,
	FAULTS,
};

static const char *const fault_names[FAULTS] = {
	[NO_FAULT] = "none",
	[MAP_LEAVES_THE_LENGTH] = "a route map leaves the next hop of the other family",
	[SETTING_LEAVES_THE_OTHER_FAMILY] = "a setting leaves the next hop of the other family",
	[IPV4_NOT_MAPPED] = "an IPv4 next hop goes with an IPv6 prefix as it is",
	[EXPORT_MAP_IS_RESET_TO_SELF] = "the next hop of an export map is told to nobody",
	[ANY_MAP_ENDS_SELF] = "an import map without a next hop tells that of the source",
	[MAP_OF_THE_OTHER_FAMILY_FIRST] = "a map that sets both gives the one of the other family",
	[LINK_LOCAL_GATEWAY] = "a link-local address is a gateway IP",
	[GATEWAY_OF_THE_OTHER_FAMILY] = "a gateway IP is of another family than the prefix",
	[GLOBAL_ADDRESS_NOT_SEEN] = "the global address beside a link-local one is not taken",
	[GATEWAY_AS_TOLD] = "the gateway IP is the next hop for others",
	[NO_MARK] = "a copy whose source moves has no mark",
	[MARK_OF_THE_METRIC] = "a copy whose source moves has the mark of a metric",
	[LINK_NOT_COMPARED] = "a move to another link is none",
	[ONLY_THE_FIRST_COPY] = "the copy of the copy has no mark",
	[NOT_ZEBRA] = "the route at zebra does not look",
	[NOT_ZEBRA_OF_A_MULTIPATH] = "a route with several paths looks at the best one alone",
	[NOT_THE_PREFIX_ROUTE] = "the IP prefix route does not look",
	[NOT_THE_NEIGHBORS] = "the neighbors do not look",
};

static enum fault fault;

enum family { NONE = 0, V4, V6, LINK_LOCAL, MAPPED };

/* whose address it is */
enum { NOBODY = 0, SOURCE, MOVED, OF_SETTING, OF_MAP, SELF };

struct address {
	enum family family;
	unsigned int id, link;
};

static const struct address nothing, self = { NONE, SELF, 0 };

static bool same(const struct address *a, const struct address *b)
{
	return a->family == b->family && a->id == b->id && a->link == b->link;
}

/* an attribute has a field for each family, and says by its length which one counts */
struct attribute {
	struct address v4, v6;
	bool is_v6;
	/* the announcement puts this router's address there */
	bool next_hop_self;
};

/* The next hop of attr is hop, and nothing is left of another one */
static void attribute_next_hop(struct attribute *attr, const struct address *hop, bool v6_prefix)
{
	struct address a = *hop;

	if (v6_prefix && a.family == V4 && fault != IPV4_NOT_MAPPED)
		a.family = MAPPED;
	attr->is_v6 = a.family != V4;
	attr->v4 = attr->is_v6 ? nothing : a;
	attr->v6 = attr->is_v6 ? a : nothing;
}

/*
 * Told
 */

struct given {
	bool v6_prefix;
	struct address source;
	/* of the setting, an export alone has it. Of a map: for IPv4, for IPv6 */
	struct address setting, map4, map6;
	bool export, map;
};

/* The one that a copy is given for others: the setting's, else the map's of the prefix's family */
static struct address given_next_hop(const struct given *g)
{
	const struct address *first = g->v6_prefix ? &g->map6 : &g->map4;
	const struct address *second = g->v6_prefix ? &g->map4 : &g->map6;

	if (g->setting.family)
		return g->setting;
	if (fault == MAP_OF_THE_OTHER_FAMILY_FIRST && second->family)
		return *second;
	return first->family ? *first : *second;
}

static struct attribute copied(const struct given *g)
{
	const struct address hop = given_next_hop(g);
	struct attribute attr = {};

	attribute_next_hop(&attr, &g->source, g->v6_prefix);
	attr.next_hop_self = !hop.family;
	if (fault == EXPORT_MAP_IS_RESET_TO_SELF && g->export && !g->setting.family)
		attr.next_hop_self = true;
	if (fault == ANY_MAP_ENDS_SELF && !g->export && g->map)
		attr.next_hop_self = false;
	if (!hop.family)
		return attr;
	if (fault == MAP_LEAVES_THE_LENGTH && !g->setting.family && hop.family == V6) {
		attr.v6 = hop;
		return attr;
	}
	if (fault == SETTING_LEAVES_THE_OTHER_FAMILY && g->setting.family == V4) {
		attr.v4 = hop;
		return attr;
	}
	attribute_next_hop(&attr, &hop, g->v6_prefix);
	return attr;
}

/* What a neighbor gets: the session chooses the field for IPv4 prefixes, the length for IPv6 */
static struct address announced(const struct attribute *attr, bool v6_prefix, bool extended,
				bool unchanged)
{
	const struct address *a = (v6_prefix ? attr->is_v6 : extended) ? &attr->v6 : &attr->v4;

	if ((attr->next_hop_self && !unchanged) || !a->family || a->family == LINK_LOCAL)
		return self;
	return *a;
}

/* Written down: what a neighbor is to get */
static struct address announced_expected(const struct given *g, bool extended, bool unchanged)
{
	struct address hop = g->source;

	if (g->setting.family)
		hop = g->setting;
	else if (g->v6_prefix && g->map6.family)
		hop = g->map6;
	else if (!g->v6_prefix && (g->map4.family || g->map6.family))
		hop = g->map4.family ? g->map4 : g->map6;
	else if (!unchanged)
		return self;
	if (hop.family == LINK_LOCAL)
		return self;
	if (g->v6_prefix) {
		if (hop.family == V4)
			hop.family = MAPPED;
		return hop;
	}
	/* a session without extended next hops has no room for IPv6, one with them none for IPv4 */
	return (hop.family == V4) == !extended ? hop : self;
}

static unsigned long cases;

static const char *every_announcement(void)
{
	static const struct address settings[] = { { NONE, NOBODY, 0 },
						   { V4, OF_SETTING, 0 },
						   { V6, OF_SETTING, 0 } };
	static const enum family sources[] = { V4, V6, LINK_LOCAL };

	for (unsigned int i = 0; i < 128 * 3 * 3; i++) {
		const bool v6_prefix = i & 1, extended = i & 2, unchanged = i & 4;
		const struct given g = {
			.v6_prefix = v6_prefix,
			.export = i & 8,
			.map = (i & 16) || (i & 32) || (i & 64),
			/* "set ip next-hop" does nothing to an IPv6 prefix */
			.map4 = (i & 16) && !v6_prefix ? (struct address){ V4, OF_MAP, 0 }
						       : nothing,
			.map6 = i & 32 ? (struct address){ V6, OF_MAP, 0 } : nothing,
			.setting = settings[i / 128 % 3],
			.source = { sources[i / 384], SOURCE, sources[i / 384] == LINK_LOCAL },
		};
		struct attribute attr;
		struct address got, want;

		if ((g.setting.family && !g.export) || (v6_prefix && extended))
			continue;
		cases++;
		attr = copied(&g);
		if (attr.v4.family && attr.v6.family)
			return "an attribute with two next hops";
		got = announced(&attr, v6_prefix, extended, unchanged);
		want = announced_expected(&g, extended, unchanged);
		if (!same(&got, &want))
			return "a neighbor gets another next hop";
	}
	return NULL;
}

/*
 * Gateway
 */

enum no_gateway { HAS_GATEWAY = 0, NO_NEXT_HOP, ON_A_LINK, OTHER_FAMILY };

struct gateway_facts {
	bool v6_prefix;
	/* where the packets go, none for a device. The global address the source has beside it */
	struct address way, global;
	/* of the export map of the IP prefix routes */
	struct address map;
	struct address told;
};

/*
 * RFC 9136 3.1: the gateway IP is of the family of the prefix. A link means
 * nothing on another router. Without a gateway IP the route goes to this VTEP.
 */
static enum no_gateway type5_gateway(const struct gateway_facts *facts, struct address *gateway)
{
	struct address a = facts->map.family ? facts->map : facts->way;

	*gateway = nothing;
	if (fault == GATEWAY_AS_TOLD && facts->told.family && !facts->map.family)
		a = facts->told;
	if (a.family == LINK_LOCAL && facts->global.family && fault != GLOBAL_ADDRESS_NOT_SEEN)
		a = facts->global;
	if (!a.family)
		return NO_NEXT_HOP;
	if (a.family == LINK_LOCAL && fault != LINK_LOCAL_GATEWAY)
		return ON_A_LINK;
	/* an IPv4 address in an IPv6 route is a VTEP of the other family, in its mapped form */
	if ((a.family != V4) != facts->v6_prefix && fault != GATEWAY_OF_THE_OTHER_FAMILY)
		return OTHER_FAMILY;
	*gateway = a;
	return HAS_GATEWAY;
}

static const char *every_gateway(void)
{
	/* the way, the global address beside it, and what it gives for an IPv4 and an IPv6 prefix */
	static const struct {
		struct address way, global;
		enum no_gateway v4, v6;
		bool takes_global;
	} lines[] = {
		{ { NONE, NOBODY, 0 }, { NONE, NOBODY, 0 }, NO_NEXT_HOP, NO_NEXT_HOP, false },
		{ { V4, SOURCE, 0 }, { NONE, NOBODY, 0 }, HAS_GATEWAY, OTHER_FAMILY, false },
		{ { V6, SOURCE, 0 }, { NONE, NOBODY, 0 }, OTHER_FAMILY, HAS_GATEWAY, false },
		{ { MAPPED, SOURCE, 0 }, { NONE, NOBODY, 0 }, OTHER_FAMILY, HAS_GATEWAY, false },
		{ { LINK_LOCAL, SOURCE, 7 }, { NONE, NOBODY, 0 }, ON_A_LINK, ON_A_LINK, false },
		{ { LINK_LOCAL, SOURCE, 7 }, { V6, SOURCE, 0 }, OTHER_FAMILY, HAS_GATEWAY, true },
	};

	for (unsigned int i = 0; i < array_size(lines) * 8; i++) {
		const unsigned int line = i / 8;
		const bool v6_prefix = i & 1;
		const struct address of_map = { v6_prefix ? V6 : V4, OF_MAP, 0 };
		const struct gateway_facts facts = {
			.v6_prefix = v6_prefix,
			.way = lines[line].way,
			.global = lines[line].global,
			.map = i & 2 ? of_map : nothing,
			.told = i & 4 ? (struct address){ v6_prefix ? V6 : V4, OF_SETTING, 0 }
				      : nothing,
		};
		enum no_gateway want = v6_prefix ? lines[line].v6 : lines[line].v4;
		struct address address = lines[line].takes_global ? facts.global : facts.way;
		struct address got;

		cases++;
		if (facts.map.family) {
			want = HAS_GATEWAY;
			address = of_map;
		}
		if (want != HAS_GATEWAY)
			address = nothing;
		if (type5_gateway(&facts, &got) != want || !same(&got, &address))
			return "another gateway IP";
	}
	return NULL;
}

/*
 * Moves
 */

enum mark { ATTR_CHANGED = 1 << 0, IGP_CHANGED = 1 << 1 };

/* a route of the VRF, its VPN copy and the import, with what each reader made of the import */
struct chain {
	struct address source, told;
	unsigned int vpn, import;
	/* its route at zebra, or its share in the route of a multipath */
	struct address zebra, share;
	/* the gateway IP of the IP prefix route, and what the neighbors have */
	struct address gateway, neighbors;
};

static struct address gateway_of(const struct chain *c)
{
	const struct gateway_facts facts = { .v6_prefix = c->source.family != V4,
					     .way = c->source };
	struct address gateway;

	type5_gateway(&facts, &gateway);
	return gateway;
}

/* The same next hop: its address, and its link where the address is of a link */
static bool goes_elsewhere(const struct address *a, const struct address *b)
{
	if (a->family != b->family || a->id != b->id)
		return true;
	return a->family == LINK_LOCAL && a->link != b->link && fault != LINK_NOT_COMPARED;
}

/* The source gets another attribute: the copies down the chain are marked where it goes elsewhere */
static void source_write(struct chain *c, const struct address *hop)
{
	const unsigned int mark = fault == NO_MARK		? 0
				  : fault == MARK_OF_THE_METRIC ? IGP_CHANGED
								: ATTR_CHANGED;

	if (goes_elsewhere(&c->source, hop)) {
		c->vpn |= mark;
		if (fault != ONLY_THE_FIRST_COPY)
			c->import |= mark;
	}
	c->source = *hop;
}

/* The export has another next hop for others: both copies are written, which marks them */
static void setting_write(struct chain *c, const struct address *told)
{
	c->told = *told;
	c->vpn |= ATTR_CHANGED;
	c->import |= ATTR_CHANGED;
}

/* The selection of the import's prefix: each reader by the marks that it looks at in bgpd */
static void selection(struct chain *c)
{
	const struct bgp_evpn_type5_changes changes = { .marked = c->import & ATTR_CHANGED };

	if ((c->import & (ATTR_CHANGED | IGP_CHANGED)) && fault != NOT_ZEBRA)
		c->zebra = c->source;
	if ((c->import & (ATTR_CHANGED | IGP_CHANGED)) && fault != NOT_ZEBRA_OF_A_MULTIPATH)
		c->share = c->source;
	if (!bgp_evpn_type5_attr_stands(&changes) && fault != NOT_THE_PREFIX_ROUTE)
		c->gateway = gateway_of(c);
	if ((c->import & ATTR_CHANGED) && fault != NOT_THE_NEIGHBORS)
		c->neighbors = c->told;
	c->import = c->vpn = 0;
}

static const char *stale(const struct chain *c)
{
	const struct address gateway = gateway_of(c);

	if (!same(&c->zebra, &c->source))
		return "zebra has the way of before";
	if (!same(&c->share, &c->source))
		return "a multipath has the way of before";
	if (!same(&c->gateway, &gateway))
		return "the gateway IP is that of before";
	if (!same(&c->neighbors, &c->told))
		return "the neighbors have the next hop of before";
	return NULL;
}

/* Every sequence of two events from every start, with or without a selection between them */
static const char *every_move(void)
{
	static const struct address hops[] = {
		{ V4, SOURCE, 0 },	  { V4, MOVED, 0 },	     { V6, SOURCE, 0 },
		{ V6, MOVED, 0 },	  { LINK_LOCAL, SOURCE, 7 }, { LINK_LOCAL, SOURCE, 8 },
		{ LINK_LOCAL, MOVED, 7 }, { NONE, NOBODY, 0 }
	};
	static const struct address tolds[] = { { V4, OF_SETTING, 0 }, { V6, OF_SETTING, 0 } };
	const unsigned int n = array_size(hops), events = n + array_size(tolds);

	for (unsigned int i = 0; i < n * events * events * 2; i++) {
		const unsigned int event[] = { i % events, i / events % events };
		const struct address start = hops[i / events / events % n];
		struct chain c = { .source = start,
				   .told = tolds[0],
				   .zebra = start,
				   .share = start,
				   .neighbors = tolds[0] };
		const char *wrong;

		cases++;
		c.gateway = gateway_of(&c);
		for (unsigned int e = 0; e < array_size(event); e++) {
			if (event[e] < n)
				source_write(&c, &hops[event[e]]);
			else
				setting_write(&c, &tolds[event[e] - n]);
			if (e || i / events / events / n)
				selection(&c);
		}
		wrong = stale(&c);
		if (wrong)
			return wrong;
	}
	return NULL;
}

static int failed;

static void check(const char *what, const char *name, bool ok)
{
	printf("%s%s: %s\n", what, name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static const char *every_part(void)
{
	const char *wrong = every_announcement();

	if (!wrong)
		wrong = every_gateway();
	return wrong ? wrong : every_move();
}

int main(int argc, char **argv)
{
	const char *wrong = every_announcement();

	if (wrong)
		printf("%s\n", wrong);
	check("", "every neighbor gets the next hop that the copy was given", !wrong);
	check("", "a gateway IP is an address that another router can reach", !every_gateway());
	wrong = every_move();
	if (wrong)
		printf("%s\n", wrong);
	check("", "every reader follows the source of the copy", !wrong);
	printf("%lu cases\n", cases);
	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		wrong = every_part();
		if (wrong)
			printf("  by: %s\n", wrong);
		check("found: ", fault_names[fault], wrong != NULL);
	}
	return failed;
}
