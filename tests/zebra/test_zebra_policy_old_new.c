// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The route-maps of zebra against the policies that the converter makes of them
 * (tests/lib/policy_old_new.h): the verdict, and the source address that a next
 * hop gets, asked as each place of zebra asks.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "nexthop.h"
#include "privs.h"

#include "zebra/rib.h"
#include "zebra/zebra_policy_bind.h"
#include "zebra/zebra_policy_clauses.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_routemap.h"
#include "zebra/zebra_vrf.h"

#include "tests/lib/policy_old_new.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

enum field {
	PREFIX,
	NEXT_HOP,
	INTERFACE,
	PROTOCOL,
	INSTANCE,
	TAG,
	FIELDS,
};

static uint32_t *numbers;
static struct prefix *prefixes[2];
/* IPADDR_NONE: an interface, then a route to nowhere */
static struct ipaddr *next_hops;
static struct interface **interfaces;
/* the bindings to route-maps, and those to policies */
static struct zebra_vrf zvrf, zvrf_policies;

static const uint8_t protocols[] = { ZEBRA_ROUTE_BGP,	 ZEBRA_ROUTE_STATIC, ZEBRA_ROUTE_CONNECT,
				     ZEBRA_ROUTE_KERNEL, ZEBRA_ROUTE_OSPF,   ZEBRA_ROUTE_OSPF6,
				     ZEBRA_ROUTE_ISIS };

static void values_drop(void)
{
	darr_free(numbers);
	darr_free(prefixes[0]);
	darr_free(prefixes[1]);
	darr_free(next_hops);
	darr_free(interfaces);
}

static void values_next(const struct old_new_values *values)
{
	static const char *const hops[] = { "192.0.2.1", "2001:db8:1::1", "fe80::1",
					    "::ffff:192.0.2.1" };
	const struct ipaddr *address;
	const struct prefix *prefix;
	struct ipaddr hop;
	char **word;

	values_drop();
	numbers = values_edges(values, 90);
	assert(str2prefix("203.0.113.0/24", darr_append(prefixes[0])));
	assert(str2prefix("2001:db8:c::/48", darr_append(prefixes[1])));
	darr_foreach_p (values->prefixes, prefix)
		*darr_append(prefixes[prefix->family == AF_INET6]) = *prefix;
	for (size_t i = 0; i < array_size(hops); i++) {
		assert(!str2ipaddr(hops[i], &hop));
		*darr_append(next_hops) = hop;
	}
	*darr_append(next_hops) = (struct ipaddr){};
	*darr_append(next_hops) = (struct ipaddr){};
	darr_foreach_p (values->addresses, address) {
		*darr_append(next_hops) = *address;
		if (!IS_IPADDR_V4(address))
			continue;
		hop = (struct ipaddr){ .ipa_type = IPADDR_V6 };
		ipv4_to_ipv4_mapped_ipv6(&hop.ipaddr_v6, address->ipaddr_v4);
		*darr_append(next_hops) = hop;
	}
	darr_foreach_p (values->words, word)
		if (value_interface(*word))
			*darr_append(interfaces) = value_interface(*word);
}

static bool is_place(enum policy_place place)
{
	return place == POLICY_PLACE_INSTALL_FILTER || place == POLICY_PLACE_NEXT_HOP_FILTER ||
	       place == POLICY_PLACE_KERNEL_IMPORT;
}

static unsigned int field_count(const struct old_new_ask *ask, unsigned int field)
{
	switch ((enum field)field) {
	case PREFIX:
		return darr_len(prefixes[ask->family == POLICY_FAMILY_IPV6_UNICAST]);
	case NEXT_HOP:
		return darr_len(next_hops);
	case INTERFACE:
		return 1 + darr_len(interfaces);
	case PROTOCOL:
		return array_size(protocols);
	case INSTANCE:
	case TAG:
		return 1 + darr_len(numbers);
	case FIELDS:
		break;
	}
	return 1;
}

static void next_hop_be(struct nexthop *nexthop, const unsigned int *choice)
{
	const struct ipaddr *hop = &next_hops[choice[NEXT_HOP]];
	const bool link = choice[INTERFACE] > 0;

	memset(nexthop, 0, sizeof(*nexthop));
	nexthop->vrf_id = VRF_DEFAULT;
	if (link)
		nexthop->ifindex = interfaces[choice[INTERFACE] - 1]->ifindex;
	if (IS_IPADDR_V4(hop)) {
		nexthop->type = link ? NEXTHOP_TYPE_IPV4_IFINDEX : NEXTHOP_TYPE_IPV4;
		nexthop->gate.ipv4 = hop->ipaddr_v4;
	} else if (IS_IPADDR_V6(hop)) {
		nexthop->type = link ? NEXTHOP_TYPE_IPV6_IFINDEX : NEXTHOP_TYPE_IPV6;
		nexthop->gate.ipv6 = hop->ipaddr_v6;
	} else {
		nexthop->type = link ? NEXTHOP_TYPE_IFINDEX : NEXTHOP_TYPE_BLACKHOLE;
	}
}

/* The answer of the function that the place calls. */
static bool old_ask(const struct old_new_ask *ask, const struct route_entry *re,
		    const struct prefix *prefix, const struct nexthop *nexthop, union g_addr *src)
{
	const afi_t afi = family2afi(prefix->family);
	const char *name = ask->map;

	if (ask->place == POLICY_PLACE_KERNEL_IMPORT)
		return zebra_import_table_route_map_check(prefix->family, re, prefix, nexthop,
							  ask->map) == RMAP_PERMITMATCH;
	if (ask->place == POLICY_PLACE_NEXT_HOP_FILTER) {
		route_map_chain_bind(&zvrf.nht_rm[afi][ZEBRA_ROUTE_MAX].chain, &name, 1);
		return zebra_nht_route_map_check(afi, ZEBRA_ROUTE_BGP, prefix, &zvrf, re,
						 nexthop) == RMAP_PERMITMATCH;
	}
	route_map_chain_bind(&zvrf.proto_rm[afi][ZEBRA_ROUTE_ALL].chain, &name, 1);
	return zebra_route_map_check(afi, re, prefix, nexthop, &zvrf, src) == RMAP_PERMITMATCH;
}

/*
 * The same for the policy of the name. A source that nobody gave is to be
 * cleared after an accept and to stay after a reject.
 */
static bool new_ask(const struct old_new_ask *ask, const struct route_entry *re,
		    const struct prefix *prefix, const struct nexthop *nexthop, union g_addr *src)
{
	const afi_t afi = family2afi(prefix->family);
	const char *name = ask->map;
	const bool install = ask->place == POLICY_PLACE_INSTALL_FILTER;
	struct policy_chain **chain = install ? &zvrf_policies.proto_rm[afi][ZEBRA_ROUTE_ALL].chain
					      : &zvrf_policies.nht_rm[afi][ZEBRA_ROUTE_MAX].chain;
	bool accept;

	if (ask->place == POLICY_PLACE_KERNEL_IMPORT) {
		zebra_policy_import_bind(afi, SAFI_UNICAST, 10, name);
		accept = zebra_policy_import_ask(afi, SAFI_UNICAST, 10, re, prefix, nexthop);
		zebra_policy_import_bind(afi, SAFI_UNICAST, 10, NULL);
		return accept;
	}
	*chain = policy_chain_hold_names(POLICY_STATEMENT, &name, 1);
	accept = install ? zebra_policy_install_ask(&zvrf_policies, afi, re, prefix, nexthop, src)
			 : zebra_policy_next_hop_ask(&zvrf_policies, afi, ZEBRA_ROUTE_BGP, re,
						     prefix, nexthop);
	policy_chain_release(*chain);
	*chain = NULL;
	return accept;
}

/* The route-map saw no next hop there. */
static struct old_new_meant mapped_next_hop = {
	"a condition on the next hop, for a route that has it in the mapped form"
};

static struct old_new_meant *const all_meant[] = { &mapped_next_hop };

static bool route_ask(const struct old_new_ask *ask, const unsigned int *choice, bool tell,
		      struct old_new_answer *old, struct old_new_answer *new)
{
	struct prefix *prefix =
		&prefixes[ask->family == POLICY_FAMILY_IPV6_UNICAST][choice[PREFIX]];
	union g_addr src = {}, given;
	struct route_entry re = {};
	struct nexthop nexthop;

	re.type = protocols[choice[PROTOCOL]];
	re.instance = choice[INSTANCE] ? numbers[choice[INSTANCE] - 1] : 0;
	re.tag = choice[TAG] ? numbers[choice[TAG] - 1] : 0;
	next_hop_be(&nexthop, choice);

	old->accept = old_ask(ask, &re, prefix, &nexthop, &src);
	memset(&given, 0xff, sizeof(given));
	new->accept = new_ask(ask, &re, prefix, &nexthop, &given);
	if (tell)
		printfrr("      route %pFX by %pIA (type %u) on %u, protocol %u instance %u tag %u, source %pI6 and %pI6\n",
			 prefix, &next_hops[choice[NEXT_HOP]], nexthop.type, nexthop.ifindex,
			 re.type, re.instance, re.tag, &src.ipv6, &given.ipv6);
	else if (old->accept != new->accept && prefix->family == AF_INET &&
		 (nexthop.type == NEXTHOP_TYPE_IPV6 || nexthop.type == NEXTHOP_TYPE_IPV6_IFINDEX) &&
		 IS_MAPPED_IPV6(&nexthop.gate.ipv6)) {
		mapped_next_hop.routes++;
		old->accept = new->accept = false;
	}
	if (!old->accept || !new->accept || ask->place != POLICY_PLACE_INSTALL_FILTER)
		return true;
	return !memcmp(&src, &given, sizeof(src));
}

/* the defaults that zebra registers name leaves of it */
OLD_NEW_SCHEMA(router_schema, "frr-router");
OLD_NEW_SCHEMA(bgp_clauses, "frr-bgp-route-map");
OLD_NEW_SCHEMA(ospf_clauses, "frr-ospf-route-map");
OLD_NEW_SCHEMA(ospf6_clauses, "frr-ospf6-route-map");
OLD_NEW_SCHEMA(pim_clauses, "frr-pim-route-map");

static const struct frr_yang_module_info *const modules[] = {
	&frr_vrf_info,	&frr_filter_info,    &frr_route_map_info, &frr_zebra_route_map_info,
	&bgp_clauses,	&ospf_clauses,	     &ospf6_clauses,	  &pim_clauses,
	&router_schema, &render_policy_info,
};

static const struct old_new_daemon daemon_zebra = {
	.policy = &zebra_policy_daemon,
	.modules = modules,
	.module_count = array_size(modules),
	.meant = all_meant,
	.meant_count = array_size(all_meant),
	.fields = FIELDS,
	.has = is_place,
	.begin = values_next,
	.count = field_count,
	.route = route_ask,
};

int main(void)
{
	zrouter.master = event_master_create("test zebra policy old new");
	old_new_begin(zrouter.master, &daemon_zebra);
	zebra_route_map_init();
	check("every route is decided and changed alike", old_new_run(&daemon_zebra));
	values_drop();
	old_new_end();
	return rows_failed;
}
