// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The EVPN IP prefix route (type 5) of a source, a path of a tenant's unicast
 * table: whether it is due (bgp_evpn_type5_wanted()), what gateway IP it has
 * (bgp_evpn_type5_gateway_ip()) and what to do with the one that is there
 * (bgp_evpn_type5_step()). All three are pure.
 *
 * The question is asked over every combination of its facts and compared with
 * a second statement of the rules. So is the gateway IP, over every combination
 * of what the export map set, gateway-ip and the next hop of the source.
 *
 * The step runs in a model: one prefix of one tenant, its source, the routes
 * made from it with their links, and the route of the same prefix that has no
 * source (default-originate, a subnet of zebra). Every sequence of up to
 * DEPTH events is run and the invariants are looked at after each event:
 *
 *  one live route    a source has at most one live route
 *  a source          a live route made from a path has a link, its source is
 *                    there, and a link leads to a route that is there
 *  the RD            a live route is under the RD of its tenant
 *  the L3VNI         there is no live route without an L3VNI, whatever waits
 *  as wished         while no selection of the prefix waits, the live route is
 *                    what the question wants, where it wants it, with the
 *                    value of the source
 *  without a source  the route without a source is there if and only if the
 *                    configuration or zebra wants it
 *
 * The same sequences are run with one rule of the model left out, for each
 * rule: the invariant that hangs on it has to fail.
 *
 * A walk over the tenant asks each prefix, or it leaves one whose selection
 * waits to that selection, as in best path mode where the selected path has
 * been removed. The sequences are run in both ways: in the second the source
 * is the selected path, whose mark the selection takes before it asks.
 *
 * A pass writes the attribute of a route only where it can have changed
 * (bgp_evpn_type5_attr_stands()). The value of the source leaves a mark on it,
 * a setting of the tenant brings a walk, and an export map can read more than
 * the value: the metric, whose change leaves no mark. So each sequence is run
 * with an export map and without one.
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_type5.h"

static unsigned int map_asked;

/* The export map, arg is whether it denies the source. */
static bool map_denies(void *arg)
{
	map_asked++;
	return *(bool *)arg;
}

/* The question over every combination of its facts */

/* One line of the question, left out to see that the comparison finds it */
enum line {
	LINE_ALL_THERE,
	LINE_ENDING,
	LINE_MODE_OFF,
	LINE_UNUSABLE,
	LINE_UNREACHABLE,
	LINE_SUPPRESSED,
	LINE_SELECTED,
	LINE_EVPN_IMPORT,
	LINE_DPATH,
	LINE_L3VNI,
	LINE_MAP,
	LINE_COUNT,
};

static const char *const line_names[LINE_COUNT] = {
	[LINE_ENDING] = "the end of an instance",
	[LINE_MODE_OFF] = "the mode off",
	[LINE_UNUSABLE] = "not valid, removed, history and damped",
	[LINE_UNREACHABLE] = "a prefix announced as unreachable",
	[LINE_SUPPRESSED] = "suppressed by an aggregate",
	[LINE_SELECTED] = "best path mode takes the selected path",
	[LINE_EVPN_IMPORT] = "imported from EVPN",
	[LINE_DPATH] = "D-PATH keeps it in the tenant",
	[LINE_L3VNI] = "no L3VNI",
	[LINE_MAP] = "the export map",
};

static bool wanted_without(struct bgp_evpn_type5_facts f, bool denies, enum line line)
{
	switch (line) {
	case LINE_ENDING:
		f.ending = false;
		break;
	case LINE_MODE_OFF:
		if (f.mode == BGP_EVPN_TYPE5_OFF)
			f.mode = BGP_EVPN_TYPE5_GATEWAY;
		break;
	case LINE_UNUSABLE:
		f.unusable = false;
		break;
	case LINE_UNREACHABLE:
		f.unreachable = false;
		break;
	case LINE_SUPPRESSED:
		f.suppressed = false;
		break;
	case LINE_SELECTED:
		f.selected = true;
		break;
	case LINE_EVPN_IMPORT:
		f.evpn_import = false;
		break;
	case LINE_DPATH:
		f.dpath_stays = false;
		break;
	case LINE_L3VNI:
		f.l3vni = true;
		break;
	case LINE_MAP:
		denies = false;
		break;
	case LINE_ALL_THERE:
	case LINE_COUNT:
		break;
	}
	return bgp_evpn_type5_wanted(&f, map_denies, &denies);
}

/*
 * The number of combinations where the question answers wrongly without line.
 * A route is due in one combination of each mode, but for "selected", which
 * gateway mode does not ask. The map is asked only where the rest lets the
 * source pass.
 */
static unsigned int question_errors(enum line line)
{
	unsigned int errors = 0;

	for (unsigned int bits = 0; bits < 1U << 9; bits++) {
		for (int mode = BGP_EVPN_TYPE5_OFF; mode < BGP_EVPN_TYPE5_MODES; mode++) {
			/* the bits in the order of the fields, each set one a reason for none */
			struct bgp_evpn_type5_facts f = {
				.ending = bits & 1,
				.mode = mode,
				.unusable = bits & 2,
				.unreachable = bits & 4,
				.suppressed = bits & 8,
				.selected = !(bits & 16),
				.evpn_import = bits & 32,
				.dpath_stays = bits & 64,
				.l3vni = !(bits & 128),
			};
			unsigned int against = mode == BGP_EVPN_TYPE5_GATEWAY ? bits & ~16U : bits;
			bool asks_map = mode != BGP_EVPN_TYPE5_OFF && (against & 255) == 0;
			bool due = mode != BGP_EVPN_TYPE5_OFF && against == 0;

			map_asked = 0;
			if (wanted_without(f, bits & 256, line) != due)
				errors++;
			else if (line == LINE_ALL_THERE && map_asked != asks_map)
				errors++;
		}
	}
	return errors;
}

/* The gateway IP over every combination of what decides over it */

/* The kind of an address */
enum hop {
	HOP_NONE,
	HOP_IPV4,
	HOP_IPV6,
	/* 0.0.0.0 and :: */
	HOP_ZERO_IPV4,
	HOP_ZERO_IPV6,
	HOP_LINK_LOCAL,
	HOP_COUNT,
};

/* What the clause of the export map gives: an address of the family of the prefix */
enum clause {
	CLAUSE_NONE,
	CLAUSE_ADDRESS,
	CLAUSE_ZERO,
	CLAUSE_LINK_LOCAL,
	CLAUSE_COUNT,
};

enum gateway_line {
	GATEWAY_ALL_THERE,
	GATEWAY_CLAUSE,
	GATEWAY_CLAUSE_WITHOUT_THE_MODE,
	GATEWAY_MODE,
	GATEWAY_MAP,
	GATEWAY_WAY,
	GATEWAY_GLOBAL,
	GATEWAY_COUNT,
};

static const char *const gateway_line_names[GATEWAY_COUNT] = {
	[GATEWAY_CLAUSE] = "the gateway IP that the map sets",
	[GATEWAY_CLAUSE_WITHOUT_THE_MODE] = "that one without gateway-ip enable",
	[GATEWAY_MODE] = "gateway-ip enable",
	[GATEWAY_MAP] = "the next hop that the map sets",
	[GATEWAY_WAY] = "the next hop of the source",
	[GATEWAY_GLOBAL] = "the global address beside a link-local one",
};

/* The address of owner (1 the clause, 2 the map, 3 the source, 4 its global one) */
static struct prefix hop_address(enum hop hop, uint8_t owner)
{
	struct prefix p = {};
	static const char *const texts[HOP_COUNT] = {
		[HOP_IPV4] = "192.0.2.0",    [HOP_IPV6] = "2001:db8::",
		[HOP_ZERO_IPV4] = "0.0.0.0", [HOP_ZERO_IPV6] = "::/128",
		[HOP_LINK_LOCAL] = "fe80::",
	};

	if (hop == HOP_NONE)
		return p;
	str2prefix(texts[hop], &p);
	if (hop == HOP_ZERO_IPV4 || hop == HOP_ZERO_IPV6)
		return p;
	if (p.family == AF_INET)
		p.u.prefix4.s_addr |= htonl(owner);
	else
		p.u.prefix6.s6_addr[15] = owner;
	return p;
}

static struct ipaddr clause_address(enum clause clause, uint8_t family)
{
	struct ipaddr ip = { .ipa_type = family == AF_INET ? IPADDR_V4 : IPADDR_V6 };
	struct prefix p;

	if (clause == CLAUSE_NONE)
		return (struct ipaddr){};
	if (clause == CLAUSE_ZERO)
		return ip;
	p = hop_address(clause == CLAUSE_LINK_LOCAL ? HOP_LINK_LOCAL
			: family == AF_INET	    ? HOP_IPV4
						    : HOP_IPV6,
			1);
	if (family == AF_INET)
		ipaddr_set_v4(&ip, p.u.prefix4);
	else
		ipaddr_set_v6(&ip, &p.u.prefix6);
	return ip;
}

/* The answer written once more: the reason, or the owner of the address in *owner. */
static enum bgp_evpn_type5_gateway gateway_due(uint8_t family, enum clause clause, bool wanted,
					       enum hop map, enum hop way, bool global,
					       uint8_t *owner)
{
	static const enum bgp_evpn_type5_gateway of_clause[CLAUSE_COUNT] = {
		[CLAUSE_ADDRESS] = BGP_EVPN_TYPE5_HAS_GATEWAY,
		[CLAUSE_ZERO] = BGP_EVPN_TYPE5_NO_NEXT_HOP,
		[CLAUSE_LINK_LOCAL] = BGP_EVPN_TYPE5_ON_A_LINK,
	};
	enum hop hop = map ? map : way;

	*owner = clause ? 1 : map ? 2 : 3;
	if (clause)
		return of_clause[clause];
	if (!wanted)
		return BGP_EVPN_TYPE5_NOT_ASKED_FOR;
	/* a receiver reads a gateway IP of zero as none (RFC 9136 3.1) */
	if (hop == HOP_NONE || hop == HOP_ZERO_IPV4 || hop == HOP_ZERO_IPV6)
		return BGP_EVPN_TYPE5_NO_NEXT_HOP;
	if (hop == HOP_LINK_LOCAL) {
		if (!global)
			return BGP_EVPN_TYPE5_ON_A_LINK;
		*owner = 4;
	}
	if (hop != HOP_IPV4 && family == AF_INET)
		return BGP_EVPN_TYPE5_OTHER_FAMILY;
	return BGP_EVPN_TYPE5_HAS_GATEWAY;
}

/* The number of combinations where the answer is wrong without line. */
static unsigned int gateway_errors(enum gateway_line line)
{
	static const uint8_t families[] = { AF_INET, AF_INET6 };
	/* the clauses, gateway-ip, the map's next hop, never a link-local one, the source's, the global one */
	const unsigned int all = CLAUSE_COUNT * 2 * HOP_LINK_LOCAL * HOP_COUNT * 2;
	unsigned int errors = 0;

	for (unsigned int i = 0; i < all * array_size(families); i++) {
		const uint8_t family = families[i / all];
		unsigned int rest = i % all;
		const enum clause clause = rest % CLAUSE_COUNT;
		const bool wanted = (rest /= CLAUSE_COUNT) % 2;
		const enum hop map = (rest /= 2) % HOP_LINK_LOCAL;
		const enum hop way = (rest /= HOP_LINK_LOCAL) % HOP_COUNT;
		const bool global = rest / HOP_COUNT;
		struct bgp_evpn_type5_hops hops = {
			.family = family,
			.has_clause = clause != CLAUSE_NONE,
			.clause = clause_address(clause, family),
			.next_hop_wanted = wanted,
			.map = hop_address(map, 2),
			.way = hop_address(way, 3),
			.global = hop_address(global ? HOP_IPV6 : HOP_NONE, 4),
		};
		struct ipaddr untouched = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = ~0U };
		struct ipaddr got = untouched, want = untouched;
		enum bgp_evpn_type5_gateway due;
		uint8_t owner;

		if (clause == CLAUSE_LINK_LOCAL && family == AF_INET)
			continue;
		if (line == GATEWAY_CLAUSE || (line == GATEWAY_CLAUSE_WITHOUT_THE_MODE && !wanted))
			hops.has_clause = false;
		if (line == GATEWAY_MODE)
			hops.next_hop_wanted = true;
		if (line == GATEWAY_MAP)
			hops.map = (struct prefix){};
		if (line == GATEWAY_WAY)
			hops.way = (struct prefix){};
		if (line == GATEWAY_GLOBAL)
			hops.global = (struct prefix){};

		due = gateway_due(family, clause, wanted, map, way, global, &owner);
		if (due == BGP_EVPN_TYPE5_HAS_GATEWAY) {
			const struct prefix from =
				hop_address(owner == 1	 ? family == AF_INET ? HOP_IPV4 : HOP_IPV6
					    : owner == 2 ? map
					    : owner == 3 ? way
							 : HOP_IPV6,
					    owner);

			if (family == AF_INET) {
				ipaddr_set_v4(&want, from.u.prefix4);
			} else if (from.family == AF_INET6) {
				ipaddr_set_v6(&want, &from.u.prefix6);
			} else {
				/* ::ffff:192.0.2.N */
				want = (struct ipaddr){ .ipa_type = IPADDR_V6 };
				memset(&want.ipaddr_v6.s6_addr[10], 0xff, 2);
				memcpy(&want.ipaddr_v6.s6_addr[12], &from.u.prefix4, 4);
			}
		}
		if (bgp_evpn_type5_gateway_ip(&hops, &got) != due || ipaddr_cmp(&got, &want))
			errors++;
	}
	return errors;
}

/* The model */

#define DEPTH 6
/* at the start one, and at most two more with each event */
#define ROUTES 16

struct route {
	bool there;
	bool live;
	bool from_path;
	uint8_t rd;
	uint8_t instance;
	/* what its attribute was made of */
	uint8_t attr;
};

struct world {
	/* the tenant: one of its settings goes into each attribute, its map reads the metric */
	uint8_t rd;
	uint8_t instance;
	bool l3vni;
	bool setting;
	bool map;
	/* default-originate or a subnet of zebra */
	bool unsourced;
	/* the source: its facts let it pass, its value and the mark of a change, its links */
	bool source;
	bool passes;
	bool value;
	bool marked;
	bool metric;
	uint16_t links;
	/* a selection of the prefix waits; the source is its selected path, a walk leaves it */
	bool waits;
	bool walk_leaves;
	struct route routes[ROUTES];
};

/* A rule of the model that is left out */
enum fault {
	FAULT_NONE,
	FAULT_NO_PASS,
	FAULT_SAME_WITHOUT_VALUE,
	FAULT_RESTORE_WITHOUT_WRITE,
	FAULT_REMOVED_BEFORE_LIVE,
	FAULT_MAKE_BESIDE_ELSEWHERE,
	FAULT_SOURCE_ENDS_ALONE,
	FAULT_SOURCE_TAKES_ONE_LINK,
	FAULT_ROUTE_LEAVES_LINK,
	FAULT_RD_LEAVES_WAITING,
	FAULT_ROLE_WITHOUT_WALK,
	FAULT_L3VNI_LEAVES_WAITING,
	FAULT_L3VNI_LEAVES_UNSOURCED,
	FAULT_UNSOURCED_TAKES_SOURCED,
	FAULT_SETTING_UNSEEN,
	FAULT_MAP_UNSEEN,
	FAULT_MARK_UNSEEN,
	FAULT_TAKEN_UNSEEN,
	FAULT_LEFT_UNMARKED,
	FAULT_MAX,
};

enum invariant {
	HOLDS,
	ONE_LIVE,
	HAS_SOURCE,
	UNDER_THE_RD,
	WITH_L3VNI,
	AS_WISHED,
	WITHOUT_SOURCE,
};

static const struct {
	const char *name;
	enum invariant breaks;
	/* seen only where no walk leaves the prefix, or only with an export map */
	bool never_left;
	bool map;
} faults[FAULT_MAX] = {
	[FAULT_NO_PASS] = { "a selection without the pass", AS_WISHED },
	[FAULT_SAME_WITHOUT_VALUE] = { "\"same\" without the value", AS_WISHED },
	[FAULT_RESTORE_WITHOUT_WRITE] = { "a route restored and not written", AS_WISHED },
	[FAULT_REMOVED_BEFORE_LIVE] = { "the removed route found before the live one", ONE_LIVE },
	[FAULT_MAKE_BESIDE_ELSEWHERE] = { "a route made beside one elsewhere", ONE_LIVE },
	[FAULT_SOURCE_ENDS_ALONE] = { "the end of a source leaves its route", HAS_SOURCE },
	[FAULT_SOURCE_TAKES_ONE_LINK] = { "the end of a source takes one link of two", HAS_SOURCE },
	[FAULT_ROUTE_LEAVES_LINK] = { "the end of a route leaves its link", HAS_SOURCE },
	[FAULT_RD_LEAVES_WAITING] = { "a new RD leaves a source that waits", UNDER_THE_RD },
	[FAULT_ROLE_WITHOUT_WALK] = { "another EVPN instance without the walk", AS_WISHED },
	[FAULT_L3VNI_LEAVES_WAITING] = { "the end of the L3VNI leaves a source that waits",
					 WITH_L3VNI },
	[FAULT_L3VNI_LEAVES_UNSOURCED] = { "the end of the L3VNI leaves the route without a source",
					   WITHOUT_SOURCE },
	[FAULT_UNSOURCED_TAKES_SOURCED] = { "a route with a source taken for one without",
					    WITHOUT_SOURCE },
	[FAULT_SETTING_UNSEEN] = { "a setting that no walk names", AS_WISHED },
	[FAULT_MAP_UNSEEN] = { "a map asked for a change of the value alone", AS_WISHED,
			       .map = true },
	[FAULT_MARK_UNSEEN] = { "the mark of the source not looked at", AS_WISHED,
				.never_left = true },
	[FAULT_TAKEN_UNSEEN] = { "the mark that the selection has taken forgotten", AS_WISHED },
	[FAULT_LEFT_UNMARKED] = { "a walk that leaves a source and no mark", AS_WISHED },
};

static enum fault fault;

/* What an attribute is made of now. */
static uint8_t attr_now(const struct world *w)
{
	return w->value | w->setting << 1 | (w->map && w->metric) << 2;
}

static bool in_place(const struct world *w, const struct route *r)
{
	return r->rd == w->rd && r->instance == w->instance;
}

static struct route *route_make(struct world *w, bool from_path)
{
	for (unsigned int i = 0; i < ROUTES; i++) {
		if (w->routes[i].there || CHECK_FLAG(w->links, 1U << i))
			continue;
		w->routes[i] = (struct route){
			.there = true,
			.live = true,
			.from_path = from_path,
			.rd = w->rd,
			.instance = w->instance,
			.attr = from_path ? attr_now(w) : 0,
		};
		if (from_path)
			SET_FLAG(w->links, 1U << i);
		return &w->routes[i];
	}
	assert(!"more routes than a sequence can make");
	return NULL;
}

/* The live route of the source, else the removed one in the wanted place. */
static struct route *source_route(struct world *w)
{
	struct route *live = NULL, *removed = NULL;

	for (unsigned int i = 0; i < ROUTES; i++) {
		struct route *r = &w->routes[i];

		if (!CHECK_FLAG(w->links, 1U << i))
			continue;
		if (r->live)
			live = r;
		else if (in_place(w, r))
			removed = r;
	}
	if (fault == FAULT_REMOVED_BEFORE_LIVE && removed)
		return removed;
	return live ? live : removed;
}

static enum bgp_evpn_type5_found found_state(const struct world *w, const struct route *r,
					     bool attr_stands)
{
	if (!r)
		return BGP_EVPN_TYPE5_NONE;
	if (!r->live)
		return BGP_EVPN_TYPE5_REMOVED;
	if (!in_place(w, r))
		return BGP_EVPN_TYPE5_ELSEWHERE;
	if (attr_stands || r->attr == attr_now(w) || fault == FAULT_SAME_WITHOUT_VALUE)
		return BGP_EVPN_TYPE5_SAME;
	return BGP_EVPN_TYPE5_DIFFERENT;
}

static bool source_wanted(const struct world *w)
{
	struct bgp_evpn_type5_facts f = {
		.mode = BGP_EVPN_TYPE5_GATEWAY,
		.suppressed = !w->passes,
		.l3vni = w->l3vni,
	};

	return bgp_evpn_type5_wanted(&f, NULL, NULL);
}

/* Who asks: a walk for a setting, a selection, one that took the mark of the source. */
enum asker { A_WALK, A_SELECTION, A_SELECTION_TOOK_MARK };

/* The pass over the prefix. Returns the number of changes. */
static unsigned int pass(struct world *w, enum asker asker)
{
	const struct bgp_evpn_type5_changes since = {
		.setting = asker == A_WALK && fault != FAULT_SETTING_UNSEEN,
		.map = w->map && fault != FAULT_MAP_UNSEEN,
		.marked = w->marked && fault != FAULT_MARK_UNSEEN,
		.mark_taken = asker == A_SELECTION_TOOK_MARK && fault != FAULT_TAKEN_UNSEEN,
	};
	unsigned int changes = 0;
	enum bgp_evpn_type5_action action;
	struct route *r;

	if (!w->source)
		return 0;
	do {
		r = source_route(w);
		action = bgp_evpn_type5_step(source_wanted(w),
					     found_state(w, r, bgp_evpn_type5_attr_stands(&since)));
		changes += action != BGP_EVPN_TYPE5_KEEP;
		switch (action) {
		case BGP_EVPN_TYPE5_KEEP:
			break;
		case BGP_EVPN_TYPE5_MAKE:
			route_make(w, true);
			break;
		case BGP_EVPN_TYPE5_WRITE:
			r->attr = attr_now(w);
			break;
		case BGP_EVPN_TYPE5_RESTORE:
			r->live = true;
			if (fault != FAULT_RESTORE_WITHOUT_WRITE)
				r->attr = attr_now(w);
			break;
		case BGP_EVPN_TYPE5_REMOVE_AND_LOOK:
			if (fault == FAULT_MAKE_BESIDE_ELSEWHERE) {
				route_make(w, true);
				return changes;
			}
			r->live = false;
			break;
		case BGP_EVPN_TYPE5_REMOVE:
			r->live = false;
			break;
		}
	} while (action == BGP_EVPN_TYPE5_REMOVE_AND_LOOK);
	return changes;
}

static struct route *unsourced_route(struct world *w)
{
	for (unsigned int i = 0; i < ROUTES; i++) {
		struct route *r = &w->routes[i];

		if (r->there && r->live && in_place(w, r) &&
		    (!r->from_path || fault == FAULT_UNSOURCED_TAKES_SOURCED))
			return r;
	}
	return NULL;
}

/* The route without a source, as it is wanted now. */
static void unsourced_ask(struct world *w)
{
	struct route *r = unsourced_route(w);
	bool wanted = w->unsourced && w->l3vni;

	if (wanted && !r)
		route_make(w, false);
	else if (!wanted && r)
		r->live = false;
}

static void unsourced_withdraw(struct world *w)
{
	struct route *r = unsourced_route(w);

	if (r)
		r->live = false;
}

/* The walk over the tenant. */
static void walk(struct world *w)
{
	if (!w->waits || !w->walk_leaves)
		pass(w, A_WALK);
	else if (fault != FAULT_LEFT_UNMARKED)
		w->marked = w->source;
	unsourced_ask(w);
}

/* The walk after which nothing is left: before the RD changes or the L3VNI ends. */
static void removal_walk(struct world *w, bool leaves_waiting)
{
	for (unsigned int i = 0; i < ROUTES; i++) {
		if (w->waits && leaves_waiting)
			break;
		if (CHECK_FLAG(w->links, 1U << i))
			w->routes[i].live = false;
	}
	if (fault != FAULT_L3VNI_LEAVES_UNSOURCED)
		unsourced_withdraw(w);
}

/* The source is reaped: its live route goes and it lets go of every link. */
static void source_ends(struct world *w)
{
	for (unsigned int i = 0; i < ROUTES; i++) {
		if (!CHECK_FLAG(w->links, 1U << i))
			continue;
		if (fault != FAULT_SOURCE_ENDS_ALONE)
			w->routes[i].live = false;
		UNSET_FLAG(w->links, 1U << i);
		if (fault == FAULT_SOURCE_TAKES_ONE_LINK)
			break;
	}
	w->source = false;
	w->marked = false;
	w->waits = false;
}

/* The selection of the prefix. It takes the mark of the path it selects, then those of all. */
static void selection(struct world *w)
{
	enum asker asker = w->walk_leaves && w->marked ? A_SELECTION_TOOK_MARK : A_SELECTION;

	w->waits = false;
	if (asker == A_SELECTION_TOOK_MARK)
		w->marked = false;
	if (fault != FAULT_NO_PASS)
		pass(w, asker);
	w->marked = false;
}

/* The selection of the EVPN table: the removed routes are reaped. */
static void evpn_selects(struct world *w)
{
	for (unsigned int i = 0; i < ROUTES; i++) {
		if (!w->routes[i].there || w->routes[i].live)
			continue;
		w->routes[i].there = false;
		if (fault != FAULT_ROUTE_LEAVES_LINK)
			UNSET_FLAG(w->links, 1U << i);
	}
}

enum event {
	EV_FACT,	 /* a fact of the source changes, it passes or not */
	EV_VALUE,	 /* its value changes, or changes back */
	EV_METRIC,	 /* the metric of its next hop changes, or changes back */
	EV_DEFERRED,	 /* the selection is deferred, the prefix is asked without it */
	EV_SELECTION,	 /* the prefix is selected */
	EV_SOURCE_ENDS,	 /* the source is reaped */
	EV_SOURCE_COMES, /* a new one */
	EV_EVPN_SELECTS, /* the EVPN table selects */
	EV_RD_NEXT,	 /* another RD of three */
	EV_RD_BACK,	 /* the one before */
	EV_ROLE,	 /* another EVPN instance of two */
	EV_L3VNI,	 /* the L3VNI goes or comes */
	EV_SETTING,	 /* a setting that goes into each attribute changes */
	EV_UNSOURCED,	 /* default-originate or a subnet comes or goes */
	EV_MAX,
};

static const char *const event_names[EV_MAX] = {
	"fact",		"value",
	"metric",	"asked while deferred",
	"selection",	"source ends",
	"source comes", "evpn selects",
	"next rd",	"rd back",
	"role",		"l3vni",
	"setting",	"without a source",
};

/* False where the event cannot happen. */
static bool run_event(struct world *w, enum event ev)
{
	switch (ev) {
	case EV_FACT:
		if (!w->source)
			return false;
		w->passes = !w->passes;
		w->waits = true;
		return true;
	case EV_VALUE:
		if (!w->source)
			return false;
		w->value = !w->value;
		w->marked = true;
		w->waits = true;
		return true;
	case EV_METRIC:
		if (!w->source)
			return false;
		w->metric = !w->metric;
		w->waits = true;
		return true;
	case EV_DEFERRED:
		if (!w->waits || w->walk_leaves)
			return false;
		pass(w, A_SELECTION);
		return true;
	case EV_SELECTION:
		if (!w->waits)
			return false;
		selection(w);
		return true;
	case EV_SOURCE_ENDS:
		if (!w->source)
			return false;
		source_ends(w);
		return true;
	case EV_SOURCE_COMES:
		if (w->source)
			return false;
		w->source = true;
		w->passes = true;
		w->waits = true;
		return true;
	case EV_EVPN_SELECTS:
		evpn_selects(w);
		return true;
	case EV_RD_NEXT:
	case EV_RD_BACK:
		removal_walk(w, fault == FAULT_RD_LEAVES_WAITING);
		w->rd = (w->rd + (ev == EV_RD_NEXT ? 1 : 2)) % 3;
		walk(w);
		return true;
	case EV_ROLE:
		/* the L3VNI ends in the old instance first */
		unsourced_withdraw(w);
		w->instance = !w->instance;
		if (fault == FAULT_ROLE_WITHOUT_WALK)
			unsourced_ask(w);
		else
			walk(w);
		return true;
	case EV_L3VNI:
		if (w->l3vni)
			removal_walk(w, fault == FAULT_L3VNI_LEAVES_WAITING);
		w->l3vni = !w->l3vni;
		if (w->l3vni)
			walk(w);
		return true;
	case EV_SETTING:
		w->setting = !w->setting;
		walk(w);
		return true;
	case EV_UNSOURCED:
		w->unsourced = !w->unsourced;
		unsourced_ask(w);
		return true;
	case EV_MAX:
		break;
	}
	return false;
}

static enum invariant broken(const struct world *w)
{
	unsigned int live = 0, unsourced = 0;
	const struct route *route = NULL;
	bool due = w->source && w->passes && w->l3vni;

	for (unsigned int i = 0; i < ROUTES; i++) {
		const struct route *r = &w->routes[i];
		bool linked = CHECK_FLAG(w->links, 1U << i);

		if (linked && (!w->source || !r->there || !r->from_path))
			return HAS_SOURCE;
		if (!r->there || !r->live)
			continue;
		if (!r->from_path) {
			unsourced += in_place(w, r) ? 1 : 2;
			continue;
		}
		if (!linked)
			return HAS_SOURCE;
		live++;
		route = r;
	}
	if (live > 1)
		return ONE_LIVE;
	if (route && route->rd != w->rd)
		return UNDER_THE_RD;
	if (route && !w->l3vni)
		return WITH_L3VNI;
	if (unsourced != (w->unsourced && w->l3vni))
		return WITHOUT_SOURCE;
	if (w->waits)
		return HOLDS;
	if (live != due)
		return AS_WISHED;
	if (route && (!in_place(w, route) || route->attr != attr_now(w)))
		return AS_WISHED;
	return HOLDS;
}

static unsigned long sequences;
static enum event trail[DEPTH];

/*
 * Every sequence of events from w on. Returns the first invariant that fails,
 * trail then ends with the event it failed at.
 */
static enum invariant run_from(const struct world *w, unsigned int depth, unsigned int *length)
{
	for (int ev = 0; ev < EV_MAX; ev++) {
		struct world next = *w;
		enum invariant found;

		if (!run_event(&next, ev))
			continue;
		sequences++;
		trail[depth] = ev;
		*length = depth + 1;
		found = broken(&next);
		if (found != HOLDS)
			return found;
		/* what has been asked is not asked twice */
		if (!fault && !next.waits) {
			struct world again = next;

			if (pass(&again, A_WALK))
				return AS_WISHED;
		}
		if (depth + 1 == DEPTH)
			continue;
		found = run_from(&next, depth + 1, length);
		if (found != HOLDS)
			return found;
	}
	return HOLDS;
}

static enum invariant run_all(enum fault left_out, bool walk_leaves, bool map, unsigned int *length)
{
	struct world w = {
		.walk_leaves = walk_leaves,
		.map = map,
		.l3vni = true,
		.source = true,
		.passes = true,
	};

	fault = left_out;
	sequences = 0;
	*length = 0;
	pass(&w, A_WALK);
	return run_from(&w, 0, length);
}

static int failed;

static void result(bool ok, const char *what, const char *name)
{
	printf("%s%s: %s\n", what, name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void print_trail(enum invariant found, unsigned int length)
{
	printf("invariant %d fails after:", found);
	for (unsigned int i = 0; i < length; i++)
		printf(" %s%s", event_names[trail[i]], i + 1 < length ? "," : "\n");
}

/* An attribute stands where nothing of what it is made of can have changed. */
static bool stands_table(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 1U << 4; bits++) {
		struct bgp_evpn_type5_changes changes = {
			.setting = bits & 1,
			.map = bits & 2,
			.marked = bits & 4,
			.mark_taken = bits & 8,
		};

		ok = bgp_evpn_type5_attr_stands(&changes) == !bits && ok;
	}
	return ok;
}

/* Every answer with every found route, written by hand. */
static bool step_table(void)
{
	static const enum bgp_evpn_type5_action table[BGP_EVPN_TYPE5_FOUNDS][2] = {
		[BGP_EVPN_TYPE5_NONE] = { BGP_EVPN_TYPE5_KEEP, BGP_EVPN_TYPE5_MAKE },
		[BGP_EVPN_TYPE5_SAME] = { BGP_EVPN_TYPE5_REMOVE, BGP_EVPN_TYPE5_KEEP },
		[BGP_EVPN_TYPE5_DIFFERENT] = { BGP_EVPN_TYPE5_REMOVE, BGP_EVPN_TYPE5_WRITE },
		[BGP_EVPN_TYPE5_ELSEWHERE] = { BGP_EVPN_TYPE5_REMOVE,
					       BGP_EVPN_TYPE5_REMOVE_AND_LOOK },
		[BGP_EVPN_TYPE5_REMOVED] = { BGP_EVPN_TYPE5_KEEP, BGP_EVPN_TYPE5_RESTORE },
	};
	bool ok = true;

	for (int found = 0; found < BGP_EVPN_TYPE5_FOUNDS; found++)
		for (int wanted = 0; wanted <= 1; wanted++)
			ok = bgp_evpn_type5_step(wanted, found) == table[found][wanted] && ok;
	return ok;
}

int main(int argc, char **argv)
{
	enum invariant found;
	unsigned int length;

	result(question_errors(LINE_ALL_THERE) == 0,
	       "the question, every combination of its facts", "");
	for (int line = LINE_ENDING; line < LINE_COUNT; line++)
		result(question_errors(line) != 0,
		       "the question without the line: ", line_names[line]);

	result(gateway_errors(GATEWAY_ALL_THERE) == 0,
	       "the gateway IP, every combination of what decides over it", "");
	for (int line = GATEWAY_CLAUSE; line < GATEWAY_COUNT; line++)
		result(gateway_errors(line) != 0,
		       "the gateway IP without the line: ", gateway_line_names[line]);

	result(step_table(), "the step, every wish and every route", "");
	result(stands_table(), "an attribute stands, every combination of changes", "");
	for (int map = 0; map <= 1; map++) {
		const char *with = map ? ", with an export map" : "";

		found = run_all(FAULT_NONE, false, map, &length);
		if (found != HOLDS)
			print_trail(found, length);
		printf("%lu sequences of up to %d events\n", sequences, DEPTH);
		result(found == HOLDS, "every sequence of events", with);
		found = run_all(FAULT_NONE, true, map, &length);
		if (found != HOLDS)
			print_trail(found, length);
		result(found == HOLDS, "every sequence, walks leave a prefix that waits", with);
	}
	for (int f = FAULT_NONE + 1; f < FAULT_MAX; f++) {
		found = run_all(f, !faults[f].never_left, faults[f].map, &length);
		if (found != faults[f].breaks)
			print_trail(found, length);
		result(found == faults[f].breaks, "found: ", faults[f].name);
	}
	return failed;
}
