// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The inventory of the route-map clauses, see routemap_clauses.h. Each row
 * follows the source:
 * - the rule of a clause of frr-route-map: the name its callback in
 *   lib/routemap_northbound.c hands to the hook;
 * - the rule of a clause of an augment: the name its callback hands to
 *   route_map_add_match()/route_map_add_set() (bgpd/bgp_routemap_nb_config.c,
 *   ospfd/ospf_routemap_nb_config.c, ospf6d/ospf6_routemap_nb_config.c,
 *   pimd/pim_routemap.c, zebra/zebra_routemap_nb_config.c);
 * - the daemons: those whose route-map init installs the rule and, for a
 *   clause of frr-route-map, registers the hook (bgp_route_map_init(),
 *   zebra_route_map_init(), ospf_route_map_init(), ospf6_routemap_init(),
 *   isis_route_map_init(), pim_route_map_init()). pimd registers no hook of `match interface` (it has no rule
 *   "interface") and does not apply that clause.
 * - the operands, the leaves of the row's case in the schema; the rank and
 *   attribute of a set (the order in which the sets of one entry run, the
 *   merging extended-community sets read in route_set_ecommunity()); the flag
 *   RIB_SET from bgp_zebra_announce()'s table_map branch.
 */

#include <zebra.h>

#include "northbound.h"
#include "printfrr.h"
#include "routemap.h"
#include "routemap_clauses.h"
#include "yang.h"

#define MOD_RM	  "frr-route-map"
#define MOD_BGP	  "frr-bgp-route-map"
#define MOD_OSPF  "frr-ospf-route-map"
#define MOD_OSPF6 "frr-ospf6-route-map"
#define MOD_PIM	  "frr-pim-route-map"
#define MOD_ZEBRA "frr-zebra-route-map"

#define CL_MATCH ROUTEMAP_CLAUSE_MATCH
#define CL_SET	 ROUTEMAP_CLAUSE_SET

#define D_BGP	ROUTEMAP_DAEMON_BGPD
#define D_ZEBRA ROUTEMAP_DAEMON_ZEBRA
#define D_OSPF	ROUTEMAP_DAEMON_OSPFD
#define D_OSPF6 ROUTEMAP_DAEMON_OSPF6D
#define D_ISIS	(ROUTEMAP_DAEMON_ISISD | ROUTEMAP_DAEMON_FABRICD)
#define D_PIM	(ROUTEMAP_DAEMON_PIMD | ROUTEMAP_DAEMON_PIM6D)

#define L_ACCESS(t) .list = ROUTEMAP_LIST_ACCESS, .list_type = ROUTEMAP_LIST_TYPE_##t
#define L_PREFIX(t) .list = ROUTEMAP_LIST_PREFIX, .list_type = ROUTEMAP_LIST_TYPE_##t
#define L_BGP(k)    .list = ROUTEMAP_LIST_##k
#define HOOK(h)	    .hook = ROUTEMAP_HOOK_##h
#define OPS(o)	    .operands = o
#define RANK(r, a)  .rank = ROUTEMAP_RANK_##r, .attribute = a
#define F_RIB	    ROUTEMAP_CLAUSE_F_RIB_SET
/* the label fields of EVPN a set clause writes */
#define RT2_LABEL1 ROUTEMAP_FIELD_EVPN_RT2_LABEL1
#define RT2_LABEL2 ROUTEMAP_FIELD_EVPN_RT2_LABEL2
#define RT5_LABEL  ROUTEMAP_FIELD_EVPN_RT5_LABEL
/* the operands of the three community-list matches */
#define COMM_LIST_MATCH                                                                           \
	"comm-list/comm-list-name ?comm-list/comm-list-name-exact-match "                         \
	"?comm-list/comm-list-name-any"

/* clang-format off */
const struct routemap_clause routemap_clauses[] = {
	/* frr-route-map: handed to the daemon by the hooks of lib/routemap_northbound.c */
	{ MOD_RM, "interface", CL_MATCH, "interface",
	  D_BGP | D_ZEBRA | D_OSPF | D_OSPF6, HOOK(MATCH_INTERFACE),
	  OPS("interface") },
	{ MOD_RM, "ipv4-address-list", CL_MATCH, "ip address",
	  D_BGP | D_ZEBRA | D_OSPF | D_ISIS, L_ACCESS(IPV4), HOOK(MATCH_IP_ADDRESS),
	  OPS("list-name") },
	{ MOD_RM, "ipv4-prefix-list", CL_MATCH, "ip address prefix-list",
	  D_BGP | D_ZEBRA | D_OSPF | D_ISIS, L_PREFIX(IPV4),
	  HOOK(MATCH_IP_ADDRESS_PREFIX_LIST), OPS("list-name") },
	{ MOD_RM, "ipv4-next-hop-list", CL_MATCH, "ip next-hop",
	  D_BGP | D_ZEBRA | D_OSPF, L_ACCESS(IPV4), HOOK(MATCH_IP_NEXT_HOP),
	  OPS("list-name") },
	{ MOD_RM, "ipv4-next-hop-prefix-list", CL_MATCH, "ip next-hop prefix-list",
	  D_BGP | D_ZEBRA | D_OSPF, L_PREFIX(IPV4), HOOK(MATCH_IP_NEXT_HOP_PREFIX_LIST),
	  OPS("list-name") },
	{ MOD_RM, "ipv4-next-hop-type", CL_MATCH, "ip next-hop type",
	  D_BGP | D_ZEBRA | D_OSPF, HOOK(MATCH_IP_NEXT_HOP_TYPE),
	  OPS("ipv4-next-hop-type") },
	{ MOD_RM, "ipv6-address-list", CL_MATCH, "ipv6 address",
	  D_BGP | D_ZEBRA | D_ISIS, L_ACCESS(IPV6), HOOK(MATCH_IPV6_ADDRESS),
	  OPS("list-name") },
	{ MOD_RM, "ipv6-prefix-list", CL_MATCH, "ipv6 address prefix-list",
	  D_BGP | D_ZEBRA | D_OSPF6 | D_ISIS, L_PREFIX(IPV6),
	  HOOK(MATCH_IPV6_ADDRESS_PREFIX_LIST), OPS("list-name") },
	{ MOD_RM, "ipv6-next-hop-list", CL_MATCH, "ipv6 next-hop",
	  D_BGP, L_ACCESS(IPV6), HOOK(MATCH_IPV6_NEXT_HOP), OPS("list-name") },
	{ MOD_RM, "ipv6-next-hop-prefix-list", CL_MATCH, "ipv6 next-hop prefix-list",
	  D_BGP, L_PREFIX(IPV6), HOOK(MATCH_IPV6_NEXT_HOP_PREFIX_LIST), OPS("list-name") },
	{ MOD_RM, "ipv6-next-hop-type", CL_MATCH, "ipv6 next-hop type",
	  D_BGP | D_ZEBRA, HOOK(MATCH_IPV6_NEXT_HOP_TYPE), OPS("ipv6-next-hop-type") },
	{ MOD_RM, "match-metric", CL_MATCH, "metric",
	  D_BGP, HOOK(MATCH_METRIC), OPS("metric") },
	{ MOD_RM, "match-tag", CL_MATCH, "tag",
	  D_BGP | D_ZEBRA | D_OSPF | D_OSPF6 | D_ISIS, HOOK(MATCH_TAG),
	  OPS("tag") },
	{ MOD_RM, "ipv4-next-hop", CL_SET, "ip next-hop",
	  D_BGP, HOOK(SET_IP_NEXTHOP), OPS("ipv4-address"), RANK(REPLACE, "next-hop"),
	  .flags = F_RIB },
	{ MOD_RM, "ipv6-next-hop", CL_SET, "ipv6 next-hop local",
	  D_BGP, HOOK(SET_IPV6_NEXTHOP_LOCAL), OPS("ipv6-address"),
	  RANK(REPLACE, "ipv6-next-hop-local"), .flags = F_RIB },
	{ MOD_RM, "set-metric", CL_SET, "metric",
	  D_BGP | D_OSPF | D_OSPF6 | D_ISIS, HOOK(SET_METRIC),
	  OPS("value|add-metric|subtract-metric|use-round-trip-time|add-round-trip-time|"
	      "subtract-round-trip-time|use-igp|use-aigp"),
	  RANK(REPLACE, "metric"), .flags = F_RIB },
	/* set-metric cuts its value to the bounds: they are set before it */
	{ MOD_RM, "set-min-metric", CL_SET, "min-metric", D_OSPF, HOOK(SET_MIN_METRIC),
	  OPS("min-metric"), RANK(BOUND, "metric") },
	{ MOD_RM, "set-max-metric", CL_SET, "max-metric", D_OSPF, HOOK(SET_MAX_METRIC),
	  OPS("max-metric"), RANK(BOUND, "metric") },
	{ MOD_RM, "set-tag", CL_SET, "tag",
	  D_BGP | D_OSPF | D_OSPF6, HOOK(SET_TAG), OPS("tag"),
	  RANK(REPLACE, "tag"), .flags = F_RIB },
	{ MOD_RM, "set-sr-te-color", CL_SET, "sr-te color", D_BGP, HOOK(SET_SRTE_COLOR),
	  OPS("policy"), RANK(REPLACE, "sr-te-color") },

	/* frr-bgp-route-map: bgpd/bgp_routemap_nb_config.c */
	{ MOD_BGP, "match-alias", CL_MATCH, "alias", D_BGP, L_BGP(COMMUNITY_ALIAS),
	  OPS("alias") },
	{ MOD_BGP, "match-vpn-dataplane", CL_MATCH, "vpn dataplane", D_BGP,
	  OPS("vpn-dataplane") },
	{ MOD_BGP, "match-local-preference", CL_MATCH, "local-preference", D_BGP,
	  OPS("local-preference") },
	{ MOD_BGP, "match-script", CL_MATCH, "script", D_BGP,
	  .flags = ROUTEMAP_CLAUSE_F_SCRIPTING, OPS("script") },
	{ MOD_BGP, "match-origin", CL_MATCH, "origin", D_BGP, OPS("origin") },
	{ MOD_BGP, "rpki", CL_MATCH, "rpki", D_BGP, .flags = ROUTEMAP_CLAUSE_F_MODULE,
	  OPS("rpki") },
	{ MOD_BGP, "rpki-extcommunity", CL_MATCH, "rpki-extcommunity", D_BGP,
	  OPS("rpki-extcommunity") },
	{ MOD_BGP, "aspa", CL_MATCH, "aspa", D_BGP, .flags = ROUTEMAP_CLAUSE_F_MODULE,
	  OPS("aspa-direction aspa-state") },
	{ MOD_BGP, "probability", CL_MATCH, "probability", D_BGP, OPS("probability") },
	{ MOD_BGP, "source-vrf", CL_MATCH, "source-vrf", D_BGP, OPS("source-vrf") },
	{ MOD_BGP, "peer", CL_MATCH, "peer", D_BGP,
	  OPS("peer-ipv4-address|peer-interface|peer-ipv6-address|peer-local") },
	{ MOD_BGP, "src-peer", CL_MATCH, "src-peer", D_BGP,
	  OPS("src-peer-ipv4-address|src-peer-interface|src-peer-ipv6-address") },
	{ MOD_BGP, "mac-address-list", CL_MATCH, "mac address", D_BGP, L_ACCESS(MAC),
	  OPS("list-name") },
	{ MOD_BGP, "ip-route-source", CL_MATCH, "ip route-source", D_BGP, L_ACCESS(IPV4),
	  OPS("list-name") },
	{ MOD_BGP, "ip-route-source-prefix-list", CL_MATCH, "ip route-source prefix-list", D_BGP,
	  L_PREFIX(IPV4), OPS("list-name") },
	{ MOD_BGP, "evpn-route-type", CL_MATCH, "evpn route-type", D_BGP,
	  OPS("evpn-route-type") },
	{ MOD_BGP, "evpn-default-route", CL_MATCH, "evpn default-route", D_BGP,
	  OPS("evpn-default-route") },
	{ MOD_BGP, "evpn-vni", CL_MATCH, "evpn vni", D_BGP, OPS("evpn-vni") },
	/* one label field of the route, the rules of bgpd's route_match_evpn_label() */
	{ MOD_BGP, "evpn-l2vni", CL_MATCH, "evpn l2vni", D_BGP, OPS("evpn-l2vni") },
	{ MOD_BGP, "evpn-l3vni", CL_MATCH, "evpn l3vni", D_BGP, OPS("evpn-l3vni") },
	{ MOD_BGP, "evpn-rt2-mpls-label1", CL_MATCH, "evpn rt2-mpls-label1", D_BGP,
	  OPS("evpn-rt2-mpls-label1") },
	{ MOD_BGP, "evpn-rt2-mpls-label2", CL_MATCH, "evpn rt2-mpls-label2", D_BGP,
	  OPS("evpn-rt2-mpls-label2") },
	{ MOD_BGP, "evpn-rt5-mpls-label", CL_MATCH, "evpn rt5-mpls-label", D_BGP,
	  OPS("evpn-rt5-mpls-label") },
	{ MOD_BGP, "evpn-rd", CL_MATCH, "evpn rd", D_BGP, OPS("route-distinguisher") },
	{ MOD_BGP, "match-community", CL_MATCH, "community", D_BGP, L_BGP(COMMUNITY),
	  OPS(COMM_LIST_MATCH) },
	{ MOD_BGP, "match-community-limit", CL_MATCH, "community-limit", D_BGP,
	  OPS("community-limit") },
	{ MOD_BGP, "match-large-community", CL_MATCH, "large-community", D_BGP,
	  L_BGP(LARGE_COMMUNITY), OPS(COMM_LIST_MATCH) },
	{ MOD_BGP, "match-extcommunity", CL_MATCH, "extcommunity", D_BGP, L_BGP(EXTCOMMUNITY),
	  OPS(COMM_LIST_MATCH) },
	{ MOD_BGP, "match-extcommunity-limit", CL_MATCH, "extcommunity-limit", D_BGP,
	  OPS("extcommunity-limit") },
	{ MOD_BGP, "as-path-list", CL_MATCH, "as-path", D_BGP, L_BGP(AS_PATH),
	  OPS("list-name") },
	{ MOD_BGP, "match-as-path-count", CL_MATCH, "as-path-count", D_BGP,
	  OPS("as-path-count") },
	{ MOD_BGP, "ipv4-nexthop", CL_MATCH, "ip next-hop address", D_BGP,
	  OPS("ipv4-address") },
	{ MOD_BGP, "ipv6-nexthop", CL_MATCH, "ipv6 next-hop address", D_BGP,
	  OPS("ipv6-address") },
	{ MOD_BGP, "source-protocol", CL_MATCH, "source-protocol", D_BGP,
	  OPS("source-protocol") },
	{ MOD_BGP, "distance", CL_SET, "distance", D_BGP, OPS("distance"),
	  RANK(REPLACE, "distance") },
	{ MOD_BGP, "set-extcommunity-none", CL_SET, "extcommunity", D_BGP,
	  OPS("extcommunity-none"), RANK(CLEAR, "extcommunity") },
	/* route_set_ecommunity() merges the value into the attribute */
	{ MOD_BGP, "set-extcommunity-rt", CL_SET, "extcommunity rt", D_BGP,
	  OPS("extcommunity-rt"), RANK(ADD, "extcommunity") },
	{ MOD_BGP, "set-extcommunity-nt", CL_SET, "extcommunity nt", D_BGP,
	  OPS("extcommunity-nt"), RANK(ADD, "extcommunity") },
	{ MOD_BGP, "set-extcommunity-soo", CL_SET, "extcommunity soo", D_BGP,
	  OPS("extcommunity-soo"), RANK(ADD, "extcommunity") },
	{ MOD_BGP, "set-extcommunity-lb", CL_SET, "extcommunity bandwidth", D_BGP,
	  OPS("extcommunity-lb/lb-type ?extcommunity-lb/bandwidth "
	      "?extcommunity-lb/two-octet-as-specific"),
	  RANK(ADD, "extcommunity") },
	{ MOD_BGP, "set-extcommunity-color", CL_SET, "extcommunity color", D_BGP,
	  OPS("extcommunity-color"), RANK(ADD, "extcommunity") },
	/* the rule of frr-route-map:ipv4-next-hop: one replaces the other in an entry */
	{ MOD_BGP, "set-ipv4-nexthop", CL_SET, "ip next-hop", D_BGP, OPS("ipv4-nexthop"),
	  RANK(REPLACE, "next-hop"), .flags = F_RIB },
	{ MOD_BGP, "ipv4-vpn-address", CL_SET, "ipv4 vpn next-hop", D_BGP, OPS("ipv4-address"),
	  RANK(REPLACE, "vpn-next-hop") },
	{ MOD_BGP, "ipv6-nexthop-global", CL_SET, "ipv6 next-hop global", D_BGP,
	  OPS("ipv6-address"), RANK(REPLACE, "ipv6-next-hop-global"), .flags = F_RIB },
	{ MOD_BGP, "ipv6-prefer-global", CL_SET, "ipv6 next-hop prefer-global", D_BGP,
	  OPS("preference"), RANK(REPLACE, "ipv6-next-hop-prefer-global"), .flags = F_RIB },
	{ MOD_BGP, "ipv6-peer-address", CL_SET, "ipv6 next-hop peer-address", D_BGP,
	  OPS("preference"), RANK(REPLACE, "ipv6-next-hop-global"), .flags = F_RIB },
	{ MOD_BGP, "ipv6-vpn-address", CL_SET, "ipv6 vpn next-hop", D_BGP, OPS("ipv6-address"),
	  RANK(REPLACE, "vpn-next-hop") },
	{ MOD_BGP, "label-index", CL_SET, "label-index", D_BGP, OPS("label-index"),
	  RANK(REPLACE, "label-index") },
	{ MOD_BGP, "set-local-preference", CL_SET, "local-preference", D_BGP, OPS("local-pref"),
	  RANK(REPLACE, "local-preference") },
	{ MOD_BGP, "set-origin", CL_SET, "origin", D_BGP, OPS("origin"),
	  RANK(REPLACE, "origin") },
	{ MOD_BGP, "weight", CL_SET, "weight", D_BGP, OPS("weight"), RANK(REPLACE, "weight") },
	{ MOD_BGP, "originator-id", CL_SET, "originator-id", D_BGP, OPS("originator-id"),
	  RANK(REPLACE, "originator-id") },
	{ MOD_BGP, "table", CL_SET, "table", D_BGP, OPS("table"), RANK(REPLACE, "table") },
	{ MOD_BGP, "atomic-aggregate", CL_SET, "atomic-aggregate", D_BGP,
	  OPS("atomic-aggregate"), RANK(REPLACE, "atomic-aggregate") },
	{ MOD_BGP, "aigp-metric", CL_SET, "aigp-metric", D_BGP, OPS("aigp-metric"),
	  RANK(REPLACE, "aigp-metric") },
	{ MOD_BGP, "as-path-prepend", CL_SET, "as-path prepend", D_BGP,
	  OPS("prepend-as-path|last-as"), RANK(ADD, "as-path") },
	{ MOD_BGP, "as-path-exclude", CL_SET, "as-path exclude", D_BGP, L_BGP(AS_PATH),
	  .flags = ROUTEMAP_CLAUSE_F_LIST_FORM, OPS("exclude-as-path"),
	  RANK(CLEAR, "as-path") },
	{ MOD_BGP, "as-path-replace", CL_SET, "as-path replace", D_BGP, L_BGP(AS_PATH),
	  .flags = ROUTEMAP_CLAUSE_F_LIST_FORM, OPS("replace-as-path"),
	  RANK(REPLACE, "as-path") },
	/*
	 * One rule for none, a value and additive: ranked by the value. Its
	 * name puts it after comm-list-replace, which additive adds to.
	 */
	{ MOD_BGP, "set-community", CL_SET, "community", D_BGP,
	  OPS("community-none|community-string"), RANK(REPLACE, "community") },
	{ MOD_BGP, "set-large-community", CL_SET, "large-community", D_BGP,
	  OPS("large-community-none|large-community-string"),
	  RANK(REPLACE, "large-community") },
	{ MOD_BGP, "aggregator", CL_SET, "aggregator as", D_BGP,
	  OPS("aggregator/aggregator-asn aggregator/aggregator-address"),
	  RANK(REPLACE, "aggregator") },
	{ MOD_BGP, "comm-list-add", CL_SET, "comm-list-add", D_BGP, L_BGP(COMMUNITY),
	  OPS("comm-list-name-add"), RANK(ADD, "community") },
	{ MOD_BGP, "comm-list-delete", CL_SET, "comm-list-delete", D_BGP, L_BGP(COMMUNITY),
	  OPS("comm-list-name-delete"), RANK(CLEAR, "community") },
	{ MOD_BGP, "comm-list-replace", CL_SET, "comm-list-replace", D_BGP, L_BGP(COMMUNITY),
	  OPS("comm-list-name-replace"), RANK(REPLACE, "community") },
	{ MOD_BGP, "large-comm-list-delete", CL_SET, "large-comm-list", D_BGP,
	  L_BGP(LARGE_COMMUNITY), OPS("comm-list-name"), RANK(CLEAR, "large-community") },
	{ MOD_BGP, "extended-comm-list-delete", CL_SET, "extended-comm-list", D_BGP,
	  L_BGP(EXTCOMMUNITY), OPS("comm-list-name"), RANK(CLEAR, "extcommunity") },
	{ MOD_BGP, "set-evpn-gateway-ip-ipv4", CL_SET, "evpn gateway-ip ipv4", D_BGP,
	  OPS("evpn-gateway-ip-ipv4"), RANK(REPLACE, "evpn-gateway-ip") },
	{ MOD_BGP, "set-evpn-gateway-ip-ipv6", CL_SET, "evpn gateway-ip ipv6", D_BGP,
	  OPS("evpn-gateway-ip-ipv6"), RANK(REPLACE, "evpn-gateway-ip") },
	/*
	 * Attributes by the field of the route: l2vni is the Label1 of type 2,
	 * l3vni its Label2 and the label of type 5.
	 */
	{ MOD_BGP, "set-evpn-l2vni", CL_SET, "evpn l2vni", D_BGP, OPS("evpn-l2vni"),
	  RANK(REPLACE, "evpn-label1"), .fields = RT2_LABEL1 },
	{ MOD_BGP, "set-evpn-l3vni", CL_SET, "evpn l3vni", D_BGP, OPS("evpn-l3vni"),
	  RANK(REPLACE, "evpn-l3-label"), .fields = RT2_LABEL2 | RT5_LABEL },
	{ MOD_BGP, "set-evpn-rt2-mpls-label1", CL_SET, "evpn rt2-mpls-label1", D_BGP,
	  OPS("evpn-rt2-mpls-label1"), RANK(REPLACE, "evpn-label1"), .fields = RT2_LABEL1 },
	{ MOD_BGP, "set-evpn-rt2-mpls-label2", CL_SET, "evpn rt2-mpls-label2", D_BGP,
	  OPS("evpn-rt2-mpls-label2"), RANK(REPLACE, "evpn-l3-label"), .fields = RT2_LABEL2 },
	{ MOD_BGP, "set-evpn-rt5-mpls-label", CL_SET, "evpn rt5-mpls-label", D_BGP,
	  OPS("evpn-rt5-mpls-label"), RANK(REPLACE, "evpn-l3-label"), .fields = RT5_LABEL },
	{ MOD_BGP, "set-extcommunity-evpn-rmac", CL_SET, "extcommunity evpn rmac", D_BGP,
	  OPS("extcommunity-evpn-rmac"), RANK(ADD, "extcommunity") },
	{ MOD_BGP, "set-l3vpn-nexthop-encapsulation", CL_SET, "l3vpn next-hop encapsulation",
	  D_BGP, OPS("l3vpn-nexthop-encapsulation"), RANK(REPLACE, "l3vpn-encapsulation") },

	/* frr-ospf-route-map: ospfd and ospf6d load it, both register its leaf */
	{ MOD_OSPF, "metric-type", CL_SET, "metric-type", D_OSPF | D_OSPF6, OPS("metric-type"),
	  RANK(REPLACE, "metric-type") },

	/* frr-ospf6-route-map: ospf6d/ospf6_routemap_nb_config.c */
	{ MOD_OSPF6, "forwarding-address", CL_SET, "forwarding-address", D_OSPF6,
	  OPS("ipv6-address"), RANK(REPLACE, "forwarding-address") },
	{ MOD_OSPF6, "metric-type", CL_SET, "metric-type", D_OSPF6, OPS("metric-type"),
	  RANK(REPLACE, "metric-type") },

	/* frr-pim-route-map: pimd/pim_routemap.c, built into pimd and pim6d */
	{ MOD_PIM, "ipv4-multicast-source", CL_MATCH, "multicast-source", D_PIM,
	  OPS("ipv4-multicast-source-address") },
	{ MOD_PIM, "ipv6-multicast-source", CL_MATCH, "multicast-source-v6", D_PIM,
	  OPS("ipv6-multicast-source-address") },
	{ MOD_PIM, "ipv4-multicast-source-prefix-list", CL_MATCH, "multicast-source prefix-list",
	  D_PIM, L_PREFIX(IPV4), OPS("list-name") },
	{ MOD_PIM, "ipv6-multicast-source-prefix-list", CL_MATCH,
	  "multicast-source-v6 prefix-list", D_PIM, L_PREFIX(IPV6), OPS("list-name") },
	{ MOD_PIM, "ipv4-multicast-group", CL_MATCH, "multicast-group", D_PIM,
	  OPS("ipv4-multicast-group-address") },
	{ MOD_PIM, "ipv6-multicast-group", CL_MATCH, "multicast-group-v6", D_PIM,
	  OPS("ipv6-multicast-group-address") },
	{ MOD_PIM, "ipv4-multicast-group-prefix-list", CL_MATCH, "multicast-group prefix-list",
	  D_PIM, L_PREFIX(IPV4), OPS("list-name") },
	{ MOD_PIM, "ipv6-multicast-group-prefix-list", CL_MATCH, "multicast-group-v6 prefix-list",
	  D_PIM, L_PREFIX(IPV6), OPS("list-name") },
	{ MOD_PIM, "multicast-interface", CL_MATCH, "multicast-interface", D_PIM,
	  OPS("multicast-interface") },
	{ MOD_PIM, "multicast-source-interface", CL_MATCH, "multicast-source-interface", D_PIM,
	  OPS("multicast-source-interface") },

	/* frr-zebra-route-map: zebra/zebra_routemap_nb_config.c */
	{ MOD_ZEBRA, "ipv4-prefix-length", CL_MATCH, "ip address prefix-len", D_ZEBRA,
	  OPS("ipv4-prefix-length") },
	{ MOD_ZEBRA, "ipv4-next-hop-prefix-length", CL_MATCH, "ip next-hop prefix-len", D_ZEBRA,
	  OPS("ipv4-prefix-length") },
	{ MOD_ZEBRA, "ipv6-prefix-length", CL_MATCH, "ipv6 address prefix-len", D_ZEBRA,
	  OPS("ipv6-prefix-length") },
	{ MOD_ZEBRA, "source-instance", CL_MATCH, "source-instance", D_ZEBRA,
	  OPS("source-instance") },
	{ MOD_ZEBRA, "source-protocol", CL_MATCH, "source-protocol", D_ZEBRA,
	  OPS("source-protocol") },
	{ MOD_ZEBRA, "src-address", CL_SET, "src", D_ZEBRA,
	  OPS("ipv4-src-address|ipv6-src-address"), RANK(REPLACE, "src") },
};
/* clang-format on */

const size_t routemap_clauses_count = array_size(routemap_clauses);

const struct routemap_clause *routemap_clause_find(const char *module, const char *identity)
{
	size_t i;

	if (!module || !identity)
		return NULL;
	for (i = 0; i < routemap_clauses_count; i++)
		if (!strcmp(routemap_clauses[i].module, module) &&
		    !strcmp(routemap_clauses[i].identity, identity))
			return &routemap_clauses[i];
	return NULL;
}

const struct routemap_clause *routemap_clause_by_value(const char *value)
{
	const char *colon;
	size_t i, len;

	if (!value)
		return NULL;
	colon = strchr(value, ':');
	if (!colon)
		return NULL;
	len = colon - value;
	for (i = 0; i < routemap_clauses_count; i++)
		if (strlen(routemap_clauses[i].module) == len &&
		    !strncmp(routemap_clauses[i].module, value, len) &&
		    !strcmp(routemap_clauses[i].identity, colon + 1))
			return &routemap_clauses[i];
	return NULL;
}

route_map_event_t routemap_list_event(enum routemap_list_kind kind)
{
	switch (kind) {
	case ROUTEMAP_LIST_ACCESS:
		return RMAP_EVENT_FILTER_ADDED;
	case ROUTEMAP_LIST_PREFIX:
		return RMAP_EVENT_PLIST_ADDED;
	case ROUTEMAP_LIST_AS_PATH:
		return RMAP_EVENT_ASLIST_ADDED;
	case ROUTEMAP_LIST_COMMUNITY:
		return RMAP_EVENT_CLIST_ADDED;
	case ROUTEMAP_LIST_LARGE_COMMUNITY:
		return RMAP_EVENT_LLIST_ADDED;
	case ROUTEMAP_LIST_EXTCOMMUNITY:
		return RMAP_EVENT_ECLIST_ADDED;
	case ROUTEMAP_LIST_COMMUNITY_ALIAS:
		return RMAP_EVENT_ALIAS_ADDED;
	case ROUTEMAP_LIST_NONE:
		break;
	}
	return RMAP_EVENT_MATCH_ADDED;
}

const char *routemap_daemon_name(unsigned int daemon)
{
	switch (daemon) {
	case ROUTEMAP_DAEMON_BGPD:
		return "bgpd";
	case ROUTEMAP_DAEMON_ZEBRA:
		return "zebra";
	case ROUTEMAP_DAEMON_OSPFD:
		return "ospfd";
	case ROUTEMAP_DAEMON_OSPF6D:
		return "ospf6d";
	case ROUTEMAP_DAEMON_ISISD:
		return "isisd";
	case ROUTEMAP_DAEMON_FABRICD:
		return "fabricd";
	case ROUTEMAP_DAEMON_PIMD:
		return "pimd";
	case ROUTEMAP_DAEMON_PIM6D:
		return "pim6d";
	}
	return NULL;
}

/*
 * The next group of operands at *cursor: its text in group (without the
 * '?'), whether it is optional; false at the end.
 */
static bool operand_group_next(const char **cursor, char *group, size_t group_len, bool *optional)
{
	const char *start = *cursor, *end;
	size_t len;

	while (*start == ' ')
		start++;
	if (!*start)
		return false;
	end = strchr(start, ' ');
	if (!end)
		end = start + strlen(start);
	*cursor = end;
	*optional = *start == '?';
	if (*optional)
		start++;
	len = end - start;
	if (len >= group_len)
		len = group_len - 1;
	memcpy(group, start, len);
	group[len] = '\0';
	return true;
}

/* The next alternative of a group at *cursor, in alt; false at the end. */
static bool operand_alt_next(const char **cursor, char *alt, size_t alt_len)
{
	const char *start = *cursor, *end;
	size_t len;

	if (!*start)
		return false;
	end = strchr(start, '|');
	if (!end)
		end = start + strlen(start);
	*cursor = *end ? end + 1 : end;
	len = end - start;
	if (len >= alt_len)
		len = alt_len - 1;
	memcpy(alt, start, len);
	alt[len] = '\0';
	return true;
}

bool routemap_clause_operands_present(const struct routemap_clause *row,
				      bool (*has)(const char *path, void *arg), void *arg,
				      char *missing, size_t missing_len)
{
	const char *groups, *alts;
	char group[256], alt[128];
	bool optional, found, any_required = false;

	groups = row->operands ? row->operands : "";
	while (operand_group_next(&groups, group, sizeof(group), &optional)) {
		if (optional)
			continue;
		any_required = true;
		found = false;
		alts = group;
		while (!found && operand_alt_next(&alts, alt, sizeof(alt)))
			found = has(alt, arg);
		if (!found) {
			if (missing)
				strlcpy(missing, group, missing_len);
			return false;
		}
	}
	if (!any_required && missing)
		strlcpy(missing, "", missing_len);
	return any_required;
}

bool routemap_clause_operand_known(const struct routemap_clause *row, const char *path)
{
	const char *groups, *alts;
	char group[256], alt[128];
	bool optional;

	if (!path)
		return false;
	groups = row->operands ? row->operands : "";
	while (operand_group_next(&groups, group, sizeof(group), &optional)) {
		alts = group;
		while (operand_alt_next(&alts, alt, sizeof(alt)))
			if (!strcmp(alt, path))
				return true;
	}
	return false;
}

/* The child of parent whose schema name is the len bytes at name, NULL for none. */
static const struct lyd_node *clause_child(const struct lyd_node *parent, const char *name,
					   size_t len)
{
	const struct lyd_node *child;

	LY_LIST_FOR (lyd_child(parent), child)
		if (child->schema && strlen(child->schema->name) == len &&
		    !strncmp(child->schema->name, name, len))
			return child;
	return NULL;
}

const struct lyd_node *routemap_clause_dnode_find(const struct lyd_node *node, const char *path)
{
	const struct lyd_node *at = node, *box;
	const char *seg = path, *slash;
	size_t len;

	if (!at || !path || !*path)
		return NULL;
	box = clause_child(at, "rmap-match-condition", strlen("rmap-match-condition"));
	if (!box)
		box = clause_child(at, "rmap-set-action", strlen("rmap-set-action"));
	if (box)
		at = box;
	while (at && *seg) {
		slash = strchr(seg, '/');
		len = slash ? (size_t)(slash - seg) : strlen(seg);
		at = clause_child(at, seg, len);
		seg += len;
		if (*seg == '/')
			seg++;
	}
	return at;
}

bool routemap_clause_dnode_false(const char *path, void *node)
{
	const struct lyd_node *leaf = routemap_clause_dnode_find(node, path);
	const struct lysc_node_leaf *sleaf;

	if (!leaf || leaf->schema->nodetype != LYS_LEAF)
		return false;
	sleaf = (const struct lysc_node_leaf *)leaf->schema;
	return sleaf->type->basetype == LY_TYPE_BOOL && !yang_dnode_get_bool(leaf, NULL);
}

bool routemap_clause_dnode_has(const char *path, void *node)
{
	return routemap_clause_dnode_find(node, path) != NULL &&
	       !routemap_clause_dnode_false(path, node);
}

const struct routemap_clause *routemap_clause_by_set_rule(const char *rule)
{
	size_t i;

	for (i = 0; i < routemap_clauses_count; i++)
		if (routemap_clauses[i].kind == ROUTEMAP_CLAUSE_SET &&
		    !strcmp(routemap_clauses[i].rule, rule))
			return &routemap_clauses[i];
	return NULL;
}

int routemap_clause_set_cmp(const struct routemap_clause *a, const struct routemap_clause *b)
{
	int cmp;

	if (!a || !b)
		return (a == NULL) - (b == NULL);
	if (a->rank != b->rank)
		return a->rank < b->rank ? -1 : 1;
	cmp = strcmp(a->identity, b->identity);
	return cmp ? cmp : strcmp(a->module, b->module);
}

bool routemap_clauses_share_rule(const struct routemap_clause *a, const struct routemap_clause *b)
{
	return a && b && a != b && a->kind == b->kind && !strcmp(a->rule, b->rule) &&
	       (a->daemons & b->daemons);
}

const char *routemap_clauses_shared_field(const struct routemap_clause *a,
					  const struct routemap_clause *b)
{
	unsigned int shared = a && b && a != b ? a->fields & b->fields : 0;

	if (CHECK_FLAG(shared, ROUTEMAP_FIELD_EVPN_RT2_LABEL1))
		return "the MPLS Label1 of EVPN type-2 routes";
	if (CHECK_FLAG(shared, ROUTEMAP_FIELD_EVPN_RT2_LABEL2))
		return "the MPLS Label2 of EVPN type-2 routes";
	if (CHECK_FLAG(shared, ROUTEMAP_FIELD_EVPN_RT5_LABEL))
		return "the MPLS Label of EVPN type-5 routes";
	return NULL;
}

/* clang-format off */
const struct routemap_context_info routemap_contexts[ROUTEMAP_CTX_END] = {
	[ROUTEMAP_CTX_BGP_IMPORT] = { "bgp-import", D_BGP, ROUTEMAP_SETS_ALL,
				      "bgpd/bgp_route.c bgp_input_modifier" },
	[ROUTEMAP_CTX_BGP_EXPORT] = { "bgp-export", D_BGP, ROUTEMAP_SETS_ALL,
				      "bgpd/bgp_route.c subgroup_announce_check" },
	/* the unsuppress map takes the export map's place, with its sets */
	[ROUTEMAP_CTX_BGP_UNSUPPRESS] = { "bgp-unsuppress", D_BGP, ROUTEMAP_SETS_ALL,
					  "bgpd/bgp_route.c subgroup_announce_check" },
	[ROUTEMAP_CTX_BGP_ALLOW_OWN_AS] = { "bgp-allow-own-as", D_BGP, ROUTEMAP_SETS_NONE,
					    "bgpd/bgp_route.c bgp_update" },
	/* while its condition is met, the advertise map takes the export map's place */
	[ROUTEMAP_CTX_BGP_ADVERTISE] = { "bgp-advertise", D_BGP, ROUTEMAP_SETS_ALL,
					 "bgpd/bgp_route.c subgroup_announce_check" },
	[ROUTEMAP_CTX_BGP_CONDITION] = { "bgp-condition", D_BGP, ROUTEMAP_SETS_NONE,
					 "bgpd/bgp_conditional_adv.c bgp_check_rmap_prefixes_in_bgp_table" },
	[ROUTEMAP_CTX_BGP_DEFAULT_ORIGINATE] = { "bgp-default-originate", D_BGP, ROUTEMAP_SETS_ALL,
						 "bgpd/bgp_updgrp_adv.c subgroup_default_originate" },
	[ROUTEMAP_CTX_BGP_NETWORK] = { "bgp-network", D_BGP, ROUTEMAP_SETS_ALL,
				       "bgpd/bgp_route.c bgp_static_update" },
	[ROUTEMAP_CTX_BGP_AGGREGATE] = { "bgp-aggregate", D_BGP, ROUTEMAP_SETS_ALL,
					 "bgpd/bgp_attr.c bgp_attr_aggregate_intern" },
	[ROUTEMAP_CTX_BGP_SUPPRESS] = { "bgp-suppress", D_BGP, ROUTEMAP_SETS_NONE,
					"bgpd/bgp_route.c aggr_suppress_map_test" },
	[ROUTEMAP_CTX_BGP_REDISTRIBUTE] = { "bgp-redistribute", D_BGP, ROUTEMAP_SETS_ALL,
					    "bgpd/bgp_route.c bgp_redistribute_add" },
	[ROUTEMAP_CTX_BGP_RIB] = { "bgp-rib", D_BGP, ROUTEMAP_SETS_RIB,
				   "bgpd/bgp_zebra.c bgp_table_map_apply" },
	[ROUTEMAP_CTX_BGP_LEAK] = { "bgp-leak", D_BGP, ROUTEMAP_SETS_ALL,
				    "bgpd/bgp_mplsvpn.c vpn_leak_from_vrf_update" },
	[ROUTEMAP_CTX_BGP_EVPN_EXPORT] = { "bgp-evpn-export", D_BGP, ROUTEMAP_SETS_ALL,
					   "bgpd/bgp_evpn.c bgp_evpn_export_type5_route" },
	[ROUTEMAP_CTX_ZEBRA_PROTOCOL] = { "zebra-protocol", D_ZEBRA, ROUTEMAP_SETS_ALL,
					  "zebra/zebra_routemap.c zebra_route_map_check" },
	[ROUTEMAP_CTX_ZEBRA_IMPORT_TABLE] = { "zebra-import-table", D_ZEBRA, ROUTEMAP_SETS_ALL,
					      "zebra/zebra_routemap.c zebra_import_table_route_map_check" },
	[ROUTEMAP_CTX_ZEBRA_NHT] = { "zebra-nht", D_ZEBRA, ROUTEMAP_SETS_NONE,
				     "zebra/zebra_routemap.c zebra_nht_route_map_check" },
};
/* clang-format on */

bool routemap_clause_honoured(const struct routemap_clause *row, enum routemap_context context)
{
	const struct routemap_context_info *ctx;

	if (!row || context >= ROUTEMAP_CTX_END)
		return false;
	ctx = &routemap_contexts[context];
	if (!CHECK_FLAG(row->daemons, ctx->daemon))
		return false;
	if (row->kind == ROUTEMAP_CLAUSE_MATCH)
		return true;
	switch (ctx->sets) {
	case ROUTEMAP_SETS_ALL:
		return true;
	case ROUTEMAP_SETS_NONE:
		return false;
	case ROUTEMAP_SETS_RIB:
		return CHECK_FLAG(row->flags, ROUTEMAP_CLAUSE_F_RIB_SET);
	}
	return false;
}

unsigned int routemap_clause_contexts(const struct routemap_clause *row)
{
	unsigned int mask = 0;
	int ctx;

	for (ctx = 0; ctx < ROUTEMAP_CTX_END; ctx++)
		if (routemap_clause_honoured(row, ctx))
			mask |= 1U << ctx;
	return mask;
}

#define R_ACL	ROUTEMAP_OBJECT_ACCESS_LIST
#define R_PLIST ROUTEMAP_OBJECT_PREFIX_LIST
#define R_MAP	ROUTEMAP_OBJECT_ROUTE_MAP
#define M_DENY	ROUTEMAP_MISSING_DENY
#define M_NONE	ROUTEMAP_MISSING_NO_POLICY
#define M_ALL	ROUTEMAP_MISSING_PERMIT

/*
 * The place is the function that decides with the object. "No policy"
 * readers act as if nothing were named; a named object that is missing
 * only lasts until the policy snapshot arrives (the policy client starts
 * before the first snapshot).
 */
/* clang-format off */
const struct routemap_reader routemap_readers[] = {
	/* the library: what every consumer that does not check first gets */
	{ "every process", R_ACL, "access_list_apply() on a missing list",
	  "lib/filter.c", "access_list_apply", M_DENY },
	{ "every process", R_PLIST, "prefix_list_apply() on a missing list (an empty one permits)",
	  "lib/plist.c", "prefix_list_apply_ext", M_DENY },
	{ "every process", R_MAP, "route_map_apply() on a missing map",
	  "lib/routemap.c", "route_map_apply_ext", M_DENY },
	{ "every process with a vty", R_ACL, "access-class of the TCP vty",
	  "lib/vty.c", "vty_accept", M_NONE },

	/* bgpd */
	{ "bgpd", R_ACL, "neighbor distribute-list in", "bgpd/bgp_route.c", "bgp_input_filter",
	  M_DENY },
	{ "bgpd", R_PLIST, "neighbor prefix-list in", "bgpd/bgp_route.c", "bgp_input_filter",
	  M_DENY },
	{ "bgpd", R_ACL, "neighbor distribute-list out", "bgpd/bgp_route.c",
	  "bgp_output_filter", M_DENY },
	{ "bgpd", R_MAP, "neighbor route-map in", "bgpd/bgp_route.c", "bgp_input_modifier",
	  M_DENY },
	{ "bgpd", R_MAP, "neighbor advertise-map", "bgpd/bgp_conditional_adv.c",
	  "bgp_conditional_adv_timer", M_NONE },
	{ "bgpd", R_MAP, "neighbor default-originate route-map", "bgpd/bgp_updgrp_adv.c",
	  "subgroup_default_originate", M_DENY },
	{ "bgpd", R_MAP, "aggregate-address suppress-map", "bgpd/bgp_route.c",
	  "aggr_suppress_map_test", M_NONE },
	{ "bgpd", R_MAP, "redistribute route-map", "bgpd/bgp_route.c", "bgp_redistribute_add",
	  M_DENY },
	{ "bgpd", R_MAP, "advertise ipv4|ipv6 unicast route-map to EVPN", "bgpd/bgp_evpn.c",
	  "bgp_evpn_export_type5_route", M_NONE },
	{ "bgpd", R_MAP, "advertise ipv4|ipv6 unicast route-map to EVPN, on a best path change",
	  "bgpd/bgp_route.c", "bgp_process_evpn_route_injection", M_NONE },
	{ "bgpd", R_ACL, "distance by source access-list", "bgpd/bgp_route.c",
	  "bgp_distance_apply", M_NONE },

	/* zebra */
	{ "zebra", R_MAP, "l3vpn router install-filter", "zebra/zebra_routemap.c",
	  "zebra_route_map_check", M_DENY },
	{ "zebra", R_MAP, "router rib kernel-table-import route-map", "zebra/zebra_routemap.c",
	  "zebra_import_table_route_map_check", M_DENY },
	{ "zebra", R_MAP, "l3vpn router next-hop-tracking filter", "zebra/zebra_routemap.c",
	  "zebra_nht_route_map_check", M_ALL },

	/* ospfd, ospf6d */
	{ "ospfd", R_ACL, "area import-list, export-list", "ospfd/ospf_abr.c",
	  "ospf_abr_should_accept", M_NONE },
	{ "ospfd", R_ACL, "distribute-list out", "ospfd/ospf_zebra.c", "ospf_redistribute_check",
	  M_NONE },
	{ "ospfd", R_MAP, "redistribute route-map", "ospfd/ospf_zebra.c",
	  "ospf_redistribute_check", M_DENY },
	{ "ospfd", R_PLIST, "ip ospf neighbor-filter", "ospfd/ospf_interface.c",
	  "ospf_intf_neighbor_filter_apply", M_NONE },
	{ "ospf6d", R_MAP, "redistribute route-map", "ospf6d/ospf6_asbr.c",
	  "ospf6_asbr_redistribute_add", M_DENY },
	{ "ospf6d", R_ACL, "area import-list, export-list", "ospf6d/ospf6_abr.c",
	  "ospf6_abr_originate_summary_to_area", M_NONE },
	{ "ospf6d", R_PLIST, "ipv6 ospf6 advertise prefix-list", "ospf6d/ospf6_interface.c",
	  "ospf6_interface_connected_route_update", M_DENY },

	/* isisd, fabricd */
	{ "isisd fabricd", R_MAP, "redistribute route-map", "isisd/isis_redist.c",
	  "isis_redist_update_ext_reach", M_DENY },
	{ "isisd fabricd", R_ACL, "spf-prefix-priority access-list: no prefix of the class",
	  "isisd/isis_spf.c", "spf_prefix_priority", M_DENY },
	{ "isisd", R_PLIST, "fast-reroute remote-lfa prefix-list", "isisd/isis_lfa.c",
	  "rlfa_pq_node_rtr_id", M_NONE },

	/* ldpd: the parent process answers its children's checks */
	{ "ldpd", R_ACL, "the ACLs of ldpd (parent process)", "ldpd/ldpd.c", "ldp_acl_reply",
	  M_DENY },

	/* pimd, pim6d */
	{ "pimd pim6d", R_PLIST, "ssm prefix-list: no group is SSM", "pimd/pim_ssm.c",
	  "pim_is_grp_ssm", M_DENY },
	{ "pimd pim6d", R_PLIST, "dense-mode prefix-list", "pimd/pim_dm.c",
	  "pim_is_dm_prefix_filter", M_NONE },
	{ "pimd pim6d", R_PLIST, "register-accept-list: register-stop", "pimd/pim_register.c",
	  "pim_register_recv", M_DENY },
	{ "pimd pim6d", R_PLIST, "rp ... prefix-list: the RP serves no group", "pimd/pim_rp.c",
	  "pim_rp_find_match_group", M_DENY },
	{ "pim6d", R_PLIST, "embedded-rp group-list", "pimd/pim_rp.c",
	  "pim_embedded_rp_filter_match", M_NONE },
	{ "pimd pim6d", R_PLIST, "spt-switchover infinity-and-beyond prefix-list",
	  "pimd/pim_ifchannel.c", "pim_ifchannel_local_membership_add", M_DENY },
	{ "pimd pim6d", R_PLIST, "neighbor-filter of hellos", "pimd/pim_pim.c", "pim_pim_packet",
	  M_DENY },
	{ "pimd pim6d", R_PLIST, "allow-rp rp-list", "pimd/pim_util.c", "pim_is_rp_allowed",
	  M_DENY },
	{ "pimd pim6d", R_PLIST, "multicast boundary oil (prefix-list and access-list)",
	  "pimd/pim_util.c", "pim_is_group_filtered", M_NONE },
	{ "pimd", R_ACL, "msdp peer sa-filter out", "pimd/pim_msdp_packet.c",
	  "msdp_peer_sa_filter", M_DENY },
	{ "pimd", R_ACL, "msdp peer sa-filter in", "pimd/pim_msdp_packet.c",
	  "pim_msdp_pkt_sa_rx_one", M_DENY },
	{ "pimd pim6d", R_PLIST, "rpf-lookup-mode group-list, source-list: the mode is skipped",
	  "pimd/pim_nht.c", "pim_get_lookup_mode", M_DENY },
	/*
	 * The readers of a map with the prefix-list clauses of
	 * frr-pim-route-map: join-filter route-map, ip igmp|ipv6 mld
	 * route-map and access-list, ip igmp proxy route-map
	 */
	{ "pimd pim6d", R_MAP, "join-filter, igmp/mld and proxy route-map and access-list",
	  "pimd/pim_routemap.c", "pim_filter_match", M_DENY },
};
/* clang-format on */

const size_t routemap_readers_count = array_size(routemap_readers);

#define P_FILTER ROUTEMAP_PROC_FILTER_BACKEND
#define P_RMAP	 ROUTEMAP_PROC_RMAP_BACKEND
#define P_LISTS	 ROUTEMAP_PROC_LISTS_TODAY
#define P_FINFO	 ROUTEMAP_PROC_FILTER_INFO_TODAY
#define P_RINFO	 ROUTEMAP_PROC_RMAP_INFO_TODAY

/*
 * Every process with a vty is a backend of frr-filter
 * (its access-class reads lists), the readers of maps are backends of
 * frr-route-map. watchfrr gets no vty command of lib from vtysh and
 * stays out. The "today" flags are checked against the sources
 * (tests/lib/test_routemap_clauses.py).
 */
/* clang-format off */
const struct routemap_process routemap_processes[] = {
	{ "zebra", D_ZEBRA, P_FILTER | P_RMAP | P_LISTS | P_FINFO | P_RINFO, "zebra/main.c zebra/zebra_backend.h" },
	{ "bgpd", D_BGP, P_FILTER | P_RMAP | P_LISTS | P_FINFO | P_RINFO,
	  "bgpd/bgp_main.c bgpd/bgpd.c bgpd/bgp_model.h" },
	{ "ospfd", D_OSPF, P_FILTER | P_RMAP | P_LISTS | P_FINFO | P_RINFO |
	  ROUTEMAP_PROC_INSTANCES, "ospfd/ospf_main.c" },
	{ "ospf6d", D_OSPF6, P_FILTER | P_RMAP | P_LISTS | P_FINFO | P_RINFO,
	  "ospf6d/ospf6_main.c" },
	/* one binary source, built twice (FABRICD) */
	{ "isisd", ROUTEMAP_DAEMON_ISISD, P_FILTER | P_RMAP | P_LISTS | P_FINFO | P_RINFO,
	  "isisd/isis_main.c" },
	{ "fabricd", ROUTEMAP_DAEMON_FABRICD, P_FILTER | P_RMAP | P_LISTS | P_FINFO | P_RINFO,
	  "isisd/isis_main.c" },
	/* one source, built twice (PIM_IPV) */
	{ "pimd", ROUTEMAP_DAEMON_PIMD, P_FILTER | P_RMAP | P_LISTS | P_FINFO | P_RINFO,
	  "pimd/pim_main.c" },
	{ "pim6d", ROUTEMAP_DAEMON_PIM6D, P_FILTER | P_RMAP | P_LISTS | P_FINFO | P_RINFO,
	  "pimd/pim6_main.c" },
	/* the parent reads and tells lde and ldpe the name (ldp_zebra.c) */
	{ "ldpd", 0, P_FILTER | P_LISTS | P_FINFO, "ldpd/ldpd.c", "the parent process only" },
	{ "sharpd", 0, P_FILTER | P_LISTS | P_FINFO, "sharpd/sharp_main.c" },
	{ "pbrd", 0, P_FILTER | P_LISTS | P_FINFO, "pbrd/pbr_main.c" },
	{ "staticd", 0, P_FILTER | P_LISTS | P_FINFO, "staticd/static_main.c staticd/static_model.h" },
	{ "bfdd", 0, P_FILTER | P_LISTS | P_FINFO, "bfdd/bfdd.c bfdd/bfd_model.h" },
	{ "vrrpd", 0, P_FILTER | P_LISTS | P_FINFO, "vrrpd/vrrp_main.c vrrpd/vrrp_backend.h" },
	{ "pathd", 0, P_FILTER | P_LISTS | P_FINFO, "pathd/path_main.c" },
	/* its own access-class, applied by its local transaction */
	{ "mgmtd", 0, P_FILTER, "mgmtd/mgmt_main.c" },
};
/* clang-format on */

const size_t routemap_processes_count = array_size(routemap_processes);

const struct routemap_process *routemap_process_find(const char *name)
{
	size_t i;

	if (!name)
		return NULL;
	for (i = 0; i < routemap_processes_count; i++)
		if (!strcmp(routemap_processes[i].name, name))
			return &routemap_processes[i];
	return NULL;
}

/* Whether the process registered hook with the library. */
static bool clause_hook_registered(enum routemap_clause_hook hook)
{
	const struct route_map_match_set_hooks *h = &rmap_match_set_hook;

	switch (hook) {
	case ROUTEMAP_HOOK_MATCH_INTERFACE:
		return h->match_interface != NULL;
	case ROUTEMAP_HOOK_MATCH_IP_ADDRESS:
		return h->match_ip_address != NULL;
	case ROUTEMAP_HOOK_MATCH_IP_ADDRESS_PREFIX_LIST:
		return h->match_ip_address_prefix_list != NULL;
	case ROUTEMAP_HOOK_MATCH_IP_NEXT_HOP:
		return h->match_ip_next_hop != NULL;
	case ROUTEMAP_HOOK_MATCH_IP_NEXT_HOP_PREFIX_LIST:
		return h->match_ip_next_hop_prefix_list != NULL;
	case ROUTEMAP_HOOK_MATCH_IP_NEXT_HOP_TYPE:
		return h->match_ip_next_hop_type != NULL;
	case ROUTEMAP_HOOK_MATCH_IPV6_ADDRESS:
		return h->match_ipv6_address != NULL;
	case ROUTEMAP_HOOK_MATCH_IPV6_ADDRESS_PREFIX_LIST:
		return h->match_ipv6_address_prefix_list != NULL;
	case ROUTEMAP_HOOK_MATCH_IPV6_NEXT_HOP:
		return h->match_ipv6_next_hop != NULL;
	case ROUTEMAP_HOOK_MATCH_IPV6_NEXT_HOP_PREFIX_LIST:
		return h->match_ipv6_next_hop_prefix_list != NULL;
	case ROUTEMAP_HOOK_MATCH_IPV6_NEXT_HOP_TYPE:
		return h->match_ipv6_next_hop_type != NULL;
	case ROUTEMAP_HOOK_MATCH_METRIC:
		return h->match_metric != NULL;
	case ROUTEMAP_HOOK_MATCH_TAG:
		return h->match_tag != NULL;
	case ROUTEMAP_HOOK_SET_IP_NEXTHOP:
		return h->set_ip_nexthop != NULL;
	case ROUTEMAP_HOOK_SET_IPV6_NEXTHOP_LOCAL:
		return h->set_ipv6_nexthop_local != NULL;
	case ROUTEMAP_HOOK_SET_METRIC:
		return h->set_metric != NULL;
	case ROUTEMAP_HOOK_SET_MIN_METRIC:
		return h->set_min_metric != NULL;
	case ROUTEMAP_HOOK_SET_MAX_METRIC:
		return h->set_max_metric != NULL;
	case ROUTEMAP_HOOK_SET_TAG:
		return h->set_tag != NULL;
	case ROUTEMAP_HOOK_SET_SRTE_COLOR:
		return h->set_srte_color != NULL;
	case ROUTEMAP_HOOK_NONE:
	case ROUTEMAP_HOOK_END:
		break;
	}
	return false;
}

/* One finding: the text made from fmt, handed to report. */
PRINTFRR(4, 5)
static void clause_finding(routemap_clause_report_fn report, void *arg,
			   const struct routemap_clause *row, const char *fmt, ...)
{
	char text[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintfrr(text, sizeof(text), fmt, ap);
	va_end(ap);
	report(row, text, arg);
}

unsigned int routemap_clauses_check_rows(unsigned int daemon, routemap_clause_report_fn report,
					 void *arg)
{
	const struct routemap_clause *row;
	unsigned int findings = 0;
	bool mine, registered;
	size_t i;

	for (i = 0; i < routemap_clauses_count; i++) {
		row = &routemap_clauses[i];
		mine = CHECK_FLAG(row->daemons, daemon);
		if (row->hook != ROUTEMAP_HOOK_NONE) {
			registered = clause_hook_registered(row->hook);
			if (mine && !registered) {
				clause_finding(report, arg, row, "%s registers no hook for it",
					       routemap_daemon_name(daemon));
				findings++;
			} else if (!mine && registered) {
				clause_finding(report, arg, row,
					       "%s registers its hook, the row is not of %s",
					       routemap_daemon_name(daemon),
					       routemap_daemon_name(daemon));
				findings++;
			}
		}
		if (!mine ||
		    CHECK_FLAG(row->flags, ROUTEMAP_CLAUSE_F_MODULE | ROUTEMAP_CLAUSE_F_SCRIPTING))
			continue;
		if (!route_map_rule_cmd_find(row->kind == ROUTEMAP_CLAUSE_SET, row->rule)) {
			clause_finding(report, arg, row, "%s installs no %s rule \"%s\"",
				       routemap_daemon_name(daemon),
				       row->kind == ROUTEMAP_CLAUSE_SET ? "set" : "match",
				       row->rule);
			findings++;
		}
	}
	return findings;
}

/* What a walk over the installed rule commands compares and counts. */
struct clause_rules_walk {
	unsigned int daemon;
	enum routemap_clause_kind kind;
	routemap_clause_report_fn report;
	void *arg;
	unsigned int findings;
};

static void clause_rule_of_daemon(const struct route_map_rule_cmd *cmd, void *arg)
{
	struct clause_rules_walk *walk = arg;
	const struct routemap_clause *row;
	size_t i;

	for (i = 0; i < routemap_clauses_count; i++) {
		row = &routemap_clauses[i];
		if (row->kind == walk->kind && CHECK_FLAG(row->daemons, walk->daemon) &&
		    !strcmp(row->rule, cmd->str))
			return;
	}
	clause_finding(walk->report, walk->arg, NULL, "%s installs the %s rule \"%s\" of no row",
		       routemap_daemon_name(walk->daemon),
		       walk->kind == ROUTEMAP_CLAUSE_SET ? "set" : "match", cmd->str);
	walk->findings++;
}

unsigned int routemap_clauses_check_rules(unsigned int daemon, routemap_clause_report_fn report,
					  void *arg)
{
	struct clause_rules_walk walk = {
		.daemon = daemon,
		.report = report,
		.arg = arg,
	};

	walk.kind = ROUTEMAP_CLAUSE_MATCH;
	route_map_rule_cmd_walk(false, clause_rule_of_daemon, &walk);
	walk.kind = ROUTEMAP_CLAUSE_SET;
	route_map_rule_cmd_walk(true, clause_rule_of_daemon, &walk);
	return walk.findings;
}

unsigned int routemap_clauses_check_dependencies(unsigned int daemon,
						 routemap_clause_report_fn report, void *arg)
{
	const struct route_map_rule_cmd *cmd;
	const struct routemap_clause *row;
	unsigned int findings = 0;
	size_t i;

	for (i = 0; i < routemap_clauses_count; i++) {
		row = &routemap_clauses[i];
		if (row->kind != ROUTEMAP_CLAUSE_SET || row->list == ROUTEMAP_LIST_NONE ||
		    !CHECK_FLAG(row->daemons, daemon))
			continue;
		cmd = route_map_rule_cmd_find(true, row->rule);
		if (cmd && cmd->func_get_dependency)
			continue;
		clause_finding(report, arg, row, "the set rule \"%s\" of %s declares no dependency",
			       row->rule, routemap_daemon_name(daemon));
		findings++;
	}
	return findings;
}

/*
 * Whether the operand at path (an alternative of row's operands) has a
 * configuration callback in this process: its schema node is loaded,
 * its module is not loaded without callbacks, and it has its own modify or
 * create callback.
 */
static bool clause_operand_has_cb(const struct routemap_clause *row, const char *path)
{
	char xpath[XPATH_MAXLEN];
	struct nb_node *nb_node;

	snprintfrr(xpath, sizeof(xpath), "/frr-route-map:lib/route-map/entry/%s/%s:%s",
		   row->kind == ROUTEMAP_CLAUSE_SET ? "set-action/rmap-set-action"
						    : "match-condition/rmap-match-condition",
		   row->module, path);
	nb_node = nb_node_find(xpath);
	return nb_node && !CHECK_FLAG(nb_node->flags, F_NB_NODE_IGNORE_CFG_CBS) &&
	       (nb_node->cbs.modify || nb_node->cbs.create);
}

bool routemap_clause_applied_here(const struct routemap_clause *row)
{
	const char *groups, *alts;
	char group[256], alt[128];
	bool optional;

	if (!row)
		return false;
	/* the library's callback of a clause of frr-route-map hands it on by the hook */
	if (row->hook != ROUTEMAP_HOOK_NONE && !clause_hook_registered(row->hook))
		return false;
	/* the identity itself: one of its operands has a callback here */
	groups = row->operands ? row->operands : "";
	while (operand_group_next(&groups, group, sizeof(group), &optional)) {
		if (optional)
			continue;
		alts = group;
		while (operand_alt_next(&alts, alt, sizeof(alt)))
			if (clause_operand_has_cb(row, alt))
				return true;
	}
	return false;
}

bool routemap_clause_runtime_ok(const struct routemap_clause *row, char *errmsg, size_t errmsg_len)
{
	const char *why = "";

	if (!routemap_clause_applied_here(row) ||
	    route_map_rule_cmd_find(row->kind == ROUTEMAP_CLAUSE_SET, row->rule))
		return true;
	if (CHECK_FLAG(row->flags, ROUTEMAP_CLAUSE_F_MODULE))
		why = " (its module is not loaded: bgpd -M rpki)";
	else if (CHECK_FLAG(row->flags, ROUTEMAP_CLAUSE_F_SCRIPTING))
		why = " (built without scripting)";
	snprintfrr(errmsg, errmsg_len, "%s:%s: this daemon has no %s rule \"%s\"%s", row->module,
		   row->identity, row->kind == ROUTEMAP_CLAUSE_SET ? "set" : "match", row->rule,
		   why);
	return false;
}
