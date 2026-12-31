// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a place that names a policy cannot apply.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "ipaddr.h"
#include "policy_check.h"
#include "printfrr.h"

static const char *const place_names[POLICY_PLACE_END] = {
	[POLICY_PLACE_IMPORT] = "import-policy",
	[POLICY_PLACE_EXPORT] = "export-policy",
	[POLICY_PLACE_UNSUPPRESS] = "unsuppress-policy",
	[POLICY_PLACE_ALLOW_OWN_AS] = "allow-own-as-policy",
	[POLICY_PLACE_ADVERTISE] = "advertise-policy",
	[POLICY_PLACE_CONDITION] = "condition-policy",
	[POLICY_PLACE_DEFAULT_ORIGINATE] = "default-originate",
	[POLICY_PLACE_RIB] = "rib-policy",
	[POLICY_PLACE_NETWORK] = "network",
	[POLICY_PLACE_VPN_STATIC] = "static-route",
	[POLICY_PLACE_AGGREGATE] = "aggregate",
	[POLICY_PLACE_SUPPRESS] = "suppress-policy",
	[POLICY_PLACE_REDISTRIBUTE] = "redistribute",
	[POLICY_PLACE_LEAK_IMPORT] = "vpn-leaking-import",
	[POLICY_PLACE_LEAK_EXPORT] = "vpn-leaking-export",
	[POLICY_PLACE_SRV6_SID] = "srv6-sid-export",
	[POLICY_PLACE_TENANT_EXPORT] = "ip-prefix-routes",
	[POLICY_PLACE_INSTALL_FILTER] = "install-filter",
	[POLICY_PLACE_NEXT_HOP_FILTER] = "next-hop-filter",
	[POLICY_PLACE_KERNEL_IMPORT] = "kernel-table-import",
	[POLICY_PLACE_OSPF_REDISTRIBUTE] = "ospf-redistribute",
	[POLICY_PLACE_OSPF_DEFAULT] = "ospf-default-originate",
	[POLICY_PLACE_OSPF6_REDISTRIBUTE] = "ospf6-redistribute",
	[POLICY_PLACE_ISIS_REDISTRIBUTE] = "isis-redistribute",
	[POLICY_PLACE_MULTICAST_FILTER] = "multicast-filter",
};

static const char *const family_names[POLICY_FAMILY_END] = {
	[POLICY_FAMILY_IPV4_UNICAST] = "ipv4-unicast",
	[POLICY_FAMILY_IPV6_UNICAST] = "ipv6-unicast",
	[POLICY_FAMILY_IPV4_MULTICAST] = "ipv4-multicast",
	[POLICY_FAMILY_IPV6_MULTICAST] = "ipv6-multicast",
	[POLICY_FAMILY_IPV4_LABELED] = "ipv4-labeled-unicast",
	[POLICY_FAMILY_IPV6_LABELED] = "ipv6-labeled-unicast",
	[POLICY_FAMILY_IPV4_VPN] = "ipv4-vpn",
	[POLICY_FAMILY_IPV6_VPN] = "ipv6-vpn",
	[POLICY_FAMILY_EVPN] = "l2vpn-evpn",
	[POLICY_FAMILY_IPV4_FLOWSPEC] = "ipv4-flowspec",
	[POLICY_FAMILY_IPV6_FLOWSPEC] = "ipv6-flowspec",
	[POLICY_FAMILY_IPV4_UNREACHABILITY] = "ipv4-unreachability",
	[POLICY_FAMILY_IPV6_UNREACHABILITY] = "ipv6-unreachability",
};

/* the policies that may ask each other below one of a chain */
#define POLICY_CHECK_DEPTH 10

/* the highest metric of an external OSPF route (24 bits) and of IS-IS (RFC 3787) */
#define OSPF_METRIC_MAX 16777215
#define ISIS_METRIC_MAX 4261412864

#define P(place)  (1U << POLICY_PLACE_##place)
#define F(family) (1U << POLICY_FAMILY_##family)

#define EVERY_PLACE ((1U << POLICY_PLACE_END) - 1)
#define ANY	    ((1U << POLICY_FAMILY_END) - 1)

/* the places in zebra: the route is one of the routing table */
#define ZEBRA (P(INSTALL_FILTER) | P(NEXT_HOP_FILTER) | P(KERNEL_IMPORT))
/* the places outside of zebra and bgpd: the route is one of the routing table, or a group */
#define OSPF (P(OSPF_REDISTRIBUTE) | P(OSPF_DEFAULT))
#define IGP  (OSPF | P(OSPF6_REDISTRIBUTE) | P(ISIS_REDISTRIBUTE))
#define BGP  (EVERY_PLACE & ~(ZEBRA | IGP | P(MULTICAST_FILTER)))
/* the route goes to a neighbor, the route came from one */
#define SENT	 (P(EXPORT) | P(UNSUPPRESS) | P(ADVERTISE))
#define RECEIVED (P(IMPORT) | P(ALLOW_OWN_AS))
#define NEIGHBOR (SENT | P(IMPORT))
/* this router makes the route */
#define MADE (P(NETWORK) | P(VPN_STATIC) | P(AGGREGATE) | P(REDISTRIBUTE))
/* and it has no source but the configuration of bgpd */
#define OWN (P(NETWORK) | P(VPN_STATIC) | P(AGGREGATE))
/* the verdict alone counts */
#define ONLY_DECIDES                                                                              \
	(P(CONDITION) | P(SUPPRESS) | P(SRV6_SID) | P(NEXT_HOP_FILTER) | P(KERNEL_IMPORT) |       \
	 P(OSPF_DEFAULT) | P(MULTICAST_FILTER))

#define UNICAST	 (F(IPV4_UNICAST) | F(IPV6_UNICAST))
#define PLAIN	 (UNICAST | F(IPV4_MULTICAST) | F(IPV6_MULTICAST))
#define MULTICAST (F(IPV4_MULTICAST) | F(IPV6_MULTICAST))
#define LABELED	 (F(IPV4_LABELED) | F(IPV6_LABELED))
#define VPN	 (F(IPV4_VPN) | F(IPV6_VPN))
#define NOT_EVPN (ANY & ~F(EVPN))
/* what is announced here is no route to a prefix: a neighbor imports and exports it, no more */
#define FLOWSPEC (F(IPV4_FLOWSPEC) | F(IPV6_FLOWSPEC))
#define UNREACH	 (F(IPV4_UNREACHABILITY) | F(IPV6_UNREACHABILITY))
#define ROUTES	 (ANY & ~(FLOWSPEC | UNREACH))
#define IPV4                                                                                      \
	(F(IPV4_UNICAST) | F(IPV4_MULTICAST) | F(IPV4_LABELED) | F(IPV4_VPN) | F(IPV4_FLOWSPEC) | \
	 F(IPV4_UNREACHABILITY))
#define IPV6                                                                                      \
	(F(IPV6_UNICAST) | F(IPV6_MULTICAST) | F(IPV6_LABELED) | F(IPV6_VPN) | F(IPV6_FLOWSPEC) | \
	 F(IPV6_UNREACHABILITY))

/* The families that a place has routes of. */
static const uint16_t place_families[POLICY_PLACE_END] = {
	[POLICY_PLACE_IMPORT] = ANY,
	[POLICY_PLACE_EXPORT] = ANY,
	[POLICY_PLACE_UNSUPPRESS] = ROUTES,
	[POLICY_PLACE_ALLOW_OWN_AS] = ROUTES | UNREACH,
	[POLICY_PLACE_ADVERTISE] = ROUTES,
	[POLICY_PLACE_CONDITION] = ROUTES,
	[POLICY_PLACE_DEFAULT_ORIGINATE] = PLAIN | LABELED,
	[POLICY_PLACE_RIB] = UNICAST | F(IPV4_MULTICAST),
	[POLICY_PLACE_NETWORK] = PLAIN | LABELED,
	[POLICY_PLACE_VPN_STATIC] = VPN,
	/* bgpd builds no aggregate in IPv6 multicast */
	[POLICY_PLACE_AGGREGATE] = (PLAIN | LABELED) & ~F(IPV6_MULTICAST),
	[POLICY_PLACE_SUPPRESS] = (PLAIN | LABELED) & ~F(IPV6_MULTICAST),
	[POLICY_PLACE_REDISTRIBUTE] = UNICAST,
	[POLICY_PLACE_LEAK_IMPORT] = UNICAST,
	[POLICY_PLACE_LEAK_EXPORT] = UNICAST,
	[POLICY_PLACE_SRV6_SID] = UNICAST,
	[POLICY_PLACE_TENANT_EXPORT] = UNICAST,
	[POLICY_PLACE_INSTALL_FILTER] = UNICAST,
	[POLICY_PLACE_NEXT_HOP_FILTER] = UNICAST,
	[POLICY_PLACE_KERNEL_IMPORT] = UNICAST,
	[POLICY_PLACE_OSPF_REDISTRIBUTE] = F(IPV4_UNICAST),
	[POLICY_PLACE_OSPF_DEFAULT] = F(IPV4_UNICAST),
	[POLICY_PLACE_OSPF6_REDISTRIBUTE] = F(IPV6_UNICAST),
	[POLICY_PLACE_ISIS_REDISTRIBUTE] = UNICAST,
	[POLICY_PLACE_MULTICAST_FILTER] = F(IPV4_MULTICAST) | F(IPV6_MULTICAST),
};

struct rule {
	uint32_t places;
	uint16_t families;
	/*
	 * The nodes that are refused, each with all below it, one space between
	 * two. Behind "but " the nodes that are not: every other one below the
	 * first is refused, a leaf that the schema gets later too.
	 */
	const char *nodes;
	const char *reason;
	/* towards a neighbor of another AS alone */
	bool external;
};

#define EVPN_CONDITIONS "from/mac-list from/evpn"
#define EVPN_LABELS                                                                               \
	"action/evpn/l2vni action/evpn/l3vni action/evpn/rt2-mpls-label1 "                        \
	"action/evpn/rt2-mpls-label2 action/evpn/rt5-mpls-label"
#define ROUTER_LOCAL                                                                              \
	"action/weight action/distance action/table action/tag action/color "                     \
	"action/l3vpn-encapsulation"
#define NEXT_HOP_ADDRESS                                                                          \
	"action/next-hop/ipv4-address action/next-hop/ipv6-global action/next-hop/ipv6-link-local"

/* clang-format off */

/* The first rule that refuses a leaf gives the reason. */
static const struct rule rules[] = {
	/* conditions */
	{ OSPF, ANY, "from but from/family from/prefix-list from/next-hop from/tag from/policy",
	  "ospfd asks a route for prefix-list, next-hop, tag and policy and nothing else." },
	{ P(OSPF6_REDISTRIBUTE), ANY,
	  "from but from/family from/prefix-list from/next-hop/interface from/tag from/policy",
	  "ospf6d asks a route for prefix-list, next-hop interface, tag and policy and nothing else." },
	{ P(ISIS_REDISTRIBUTE), ANY, "from but from/family from/prefix-list from/tag from/policy",
	  "isisd asks a route for prefix-list, tag and policy and nothing else." },
	{ P(MULTICAST_FILTER), ANY, "from but from/family from/multicast from/policy",
	  "A filter of multicast groups asks for multicast and policy and nothing else." },
	{ P(TENANT_EXPORT), ANY, EVPN_CONDITIONS,
	  "The policy is asked before the route is an EVPN route. The type is always ip-prefix." },
	{ EVERY_PLACE, NOT_EVPN, EVPN_CONDITIONS,
	  "The routes of this family are no EVPN routes. Bind the entry to l2vpn-evpn or give it from family." },
	{ EVERY_PLACE, IPV4, "from/ipv6-prefix-length",
	  "The routes of this binding are IPv4 routes, ipv6-prefix-length is never true." },
	{ EVERY_PLACE, IPV6, "from/ipv4-prefix-length",
	  "The routes of this binding are IPv6 routes, ipv4-prefix-length is never true." },
	{ ZEBRA, ANY,
	  "from but from/family from/prefix-list from/ipv4-prefix-length from/ipv6-prefix-length from/protocol from/protocol-instance from/next-hop from/tag from/policy",
	  "The place sees a route of the routing table, not of BGP." },
	{ BGP, ANY, "from/protocol-instance from/multicast", "BGP has no such condition." },
	{ RECEIVED, ANY, "from/sent-to",
	  "The route is not sent to anyone yet. Use received-from." },
	{ RECEIVED, ANY, "from/protocol", "Every received route is from BGP." },
	{ RECEIVED, ANY, "from/source-vrf", "A received route is not leaked yet." },
	{ RECEIVED, ANY, "from/next-hop/type", "A received route is no blackhole." },
	{ BGP, F(EVPN) | FLOWSPEC, "from/next-hop/type", "No route of this family is a blackhole." },
	{ RECEIVED | SENT, ANY, "from/next-hop/interface",
	  "BGP knows the interface of a link-local next hop alone. Use received-from interface." },
	{ SENT | P(DEFAULT_ORIGINATE) | P(RIB), ANY & ~UNICAST, "from/source-vrf", "No route of this family is leaked from a VRF." },
	{ P(CONDITION) | P(SUPPRESS), MULTICAST | F(EVPN), "from/source-vrf", "No route of this family is leaked from a VRF." },
	{ P(LEAK_EXPORT), ANY, "from/source-vrf", "A leaked route is not exported again." },
	{ MADE, ANY, "from/source-vrf", "This router makes the route: it is not leaked from a VRF." },
	{ OWN, ANY, "from/protocol", "This router makes the route: it is from no other protocol." },
	{ OWN, ANY, "from/next-hop/type from/next-hop/interface",
	  "This router makes the route: it is no blackhole, and its next hop has no interface." },
	{ MADE, ANY, "from/received-from from/sent-to",
	  "This router makes the route: no neighbor sent it, and it is not sent yet." },
	{ P(NETWORK) | P(VPN_STATIC), ANY, "from/rpki from/aspa",
	  "A route that this router makes is not validated." },
	{ BGP & ~SENT, ANY, "from/sent-to", "No neighbor is asked about here." },
	{ P(SUPPRESS), ANY,
	  "from/metric from/tag from/local-preference from/origin from/as-path from/community from/large-community from/extended-community from/community-alias from/large-community-alias from/rpki from/rpki-extended-community from/aspa",
	  "suppress-policy sees the prefix, the protocol, the next hop and the source of a route and not its attributes." },
	{ P(VPN_STATIC), ANY, "from/vpn-dataplane",
	  "This router makes the route: it has no label and no SID yet." },
	{ BGP & ~P(LEAK_IMPORT), ANY & ~(VPN | F(EVPN)), "from/vpn-dataplane",
	  "The routes of this family are no VPN routes." },
	{ BGP, F(EVPN), "from/rpki", "EVPN routes have no RPKI state." },
	{ BGP, FLOWSPEC, "from/rpki", "A flowspec rule has no RPKI state." },
	{ BGP, UNREACH, "from/next-hop", "An unreachable prefix has no next hop." },

	/* actions */
	{ EVERY_PLACE & ~P(ALLOW_OWN_AS), ANY, "action/allow-own-as",
	  "This is decided before the import policies run. Bind the policy to allow-own-as-policy." },
	{ P(ALLOW_OWN_AS), ANY, "action but action/type action/allow-own-as",
	  "This policy decides and gives allow-own-as. It changes no route." },
	{ ONLY_DECIDES, ANY, "action but action/type",
	  "This policy only decides. It changes no route." },
	{ P(OSPF_REDISTRIBUTE), ANY,
	  "action but action/type action/metric action/metric-type action/tag",
	  "ospfd changes the metric, its type and the tag and nothing else." },
	{ P(OSPF6_REDISTRIBUTE), ANY,
	  "action but action/type action/metric/set action/metric/add action/metric/subtract action/metric-type action/tag action/forwarding-address",
	  "ospf6d changes the metric (set, add or subtract), its type, the tag and the forwarding address and nothing else." },
	{ P(ISIS_REDISTRIBUTE), ANY, "action but action/type action/metric/set",
	  "isisd sets the metric and changes nothing else." },
	{ P(INSTALL_FILTER), ANY, "action but action/type action/source-address",
	  "The install filter applies source-address and no other action." },
	{ P(RIB), ANY,
	  "action but action/type action/metric/set action/metric/add action/metric/subtract action/tag " NEXT_HOP_ADDRESS " action/next-hop/ipv6-prefer-global",
	  "rib-policy changes the metric, the tag and the next hop (an address or ipv6-prefer-global) of the route in the routing table and nothing else." },
	{ BGP, UNREACH, "action/next-hop", "An unreachable prefix has no next hop." },
	{ SENT, FLOWSPEC, "action/next-hop", "A flowspec rule is sent without a next hop." },
	{ P(IMPORT), FLOWSPEC,
	  "action/next-hop/ipv6-link-local action/next-hop/ipv6-prefer-global action/next-hop/override-keep-label",
	  "The next hop of a flowspec rule is where it redirects packets to: ipv4-address, ipv6-global or peer-address." },
	{ P(IMPORT), FLOWSPEC | UNREACH, "action/distance action/table action/color",
	  "Nothing of this family goes into the routing table." },
	{ BGP, ANY,
	  "action/source-address action/forwarding-address action/metric-type action/metric/minimum action/metric/maximum",
	  "BGP does not apply this action." },
	{ P(LEAK_IMPORT), ANY, "action/next-hop action/vpn-export-next-hop",
	  "A next hop set here does not steer packets. Set what a neighbor is told in its export-policy." },
	{ P(LEAK_EXPORT), ANY, "action/next-hop",
	  "Packets go where the exported route goes. For the next hop that neighbors are told use vpn-export-next-hop." },
	{ P(TENANT_EXPORT), ANY, "action/next-hop action/vpn-export-next-hop",
	  "The next hop of a tenant's prefix route is this VTEP. Use evpn gateway-ip for the gateway of the route." },
	{ P(TENANT_EXPORT), ANY, "action/evpn/router-mac " EVPN_LABELS,
	  "The router MAC and the VNI of a tenant's prefix route are those of this VTEP." },
	{ P(TENANT_EXPORT), ANY,
	  "action/distance action/table action/label-index action/color action/l3vpn-encapsulation",
	  "This action has no effect on an exported prefix route." },
	{ P(DEFAULT_ORIGINATE), ANY, "action/next-hop action/vpn-export-next-hop",
	  "The next hop of the default route is this router." },
	{ P(DEFAULT_ORIGINATE), ANY, ROUTER_LOCAL,
	  "This value stays in this router, the default route is only sent." },
	{ P(DEFAULT_ORIGINATE), ANY, "action/evpn action/label-index",
	  "The default route has no such field." },
	{ BGP & ~P(LEAK_EXPORT), ANY, "action/vpn-export-next-hop",
	  "vpn-export-next-hop belongs to vpn-leaking export-policy." },
	{ P(NETWORK) | P(VPN_STATIC) | P(REDISTRIBUTE), ANY, "action/distance action/table",
	  "distance and table have no effect on a route that is already in the routing table." },
	{ P(LEAK_EXPORT), ANY, "action/distance action/table",
	  "distance and table have no effect on an exported route." },
	{ MADE, ANY,
	  "action/next-hop/self action/next-hop/unchanged action/next-hop/peer-address action/next-hop/ipv6-prefer-global",
	  "There is no neighbor here. Set an address, or nothing: the next hop is this router then." },
	{ P(IMPORT), ANY, "action/next-hop/self",
	  "self on an import policy: this router would send the packets to itself." },
	{ P(IMPORT), ANY, "action/next-hop/unchanged",
	  "unchanged on an import policy: the next hop stays as it is when none is set." },
	{ SENT, ANY, "action/next-hop/peer-address",
	  "peer-address on an export policy. This router is self." },
	{ SENT, ANY, "action/next-hop/ipv6-prefer-global",
	  "ipv6-prefer-global on an export policy: it chooses between two received addresses." },
	{ SENT, VPN, "action/next-hop/self",
	  "The label of a VPN route belongs to another router, and the label swap that self needs is not built." },
	{ NEIGHBOR | MADE, PLAIN, "action/next-hop/override-keep-label",
	  "The routes of this family have no label. Use an address leaf of next-hop." },
	{ SENT, VPN, NEXT_HOP_ADDRESS,
	  "This route keeps its label and gets a next hop that may not know it. Use unchanged. To do it anyway: next-hop override-keep-label." },
	{ SENT, LABELED | F(EVPN), NEXT_HOP_ADDRESS,
	  "This route keeps its label and gets a next hop that may not know it. Use self or unchanged. To do it anyway: next-hop override-keep-label." },
	{ P(IMPORT), LABELED | VPN | F(EVPN), NEXT_HOP_ADDRESS " action/next-hop/peer-address",
	  "This route keeps its label and gets a next hop that may not know it. To do it anyway: next-hop override-keep-label." },
	{ SENT, ANY, ROUTER_LOCAL,
	  "This value stays in this router. An export policy has no use for it." },
	{ BGP & ~P(TENANT_EXPORT), NOT_EVPN, "action/evpn",
	  "The routes of this family are no EVPN routes." },
	{ NEIGHBOR, ANY & ~LABELED, "action/label-index", "label-index belongs to labeled unicast." },
	{ NEIGHBOR, ANY & ~VPN, "action/l3vpn-encapsulation",
	  "l3vpn-encapsulation belongs to VPN routes." },
	{ SENT, ANY, "action/local-preference",
	  "The local preference is not sent to a neighbor of another AS.", .external = true },
};

/* clang-format on */

const char *policy_place_name(enum policy_place place)
{
	return place < POLICY_PLACE_END ? place_names[place] : NULL;
}

const char *policy_family_name(enum policy_family family)
{
	return family < POLICY_FAMILY_END ? family_names[family] : NULL;
}

bool policy_place_has_family(enum policy_place place, enum policy_family family)
{
	return place < POLICY_PLACE_END && family < POLICY_FAMILY_END &&
	       CHECK_FLAG(place_families[place], 1U << family);
}

/* Whether path is one of nodes or below one of them. */
static bool path_below(const char *nodes, const char *path)
{
	size_t len;

	for (; *nodes; nodes += len + strspn(nodes + len, " ")) {
		len = strcspn(nodes, " ");
		if (!strncmp(nodes, path, len) && (path[len] == '\0' || path[len] == '/'))
			return true;
	}
	return false;
}

static bool rule_names(const struct rule *rule, const char *path)
{
	static const char but[] = " but ";
	const char *rest = strstr(rule->nodes, but);
	size_t len;

	if (!rest)
		return path_below(rule->nodes, path);
	len = rest - rule->nodes;
	return !strncmp(rule->nodes, path, len) && path[len] == '/' &&
	       !path_below(rest + strlen(but), path);
}

const char *policy_check_leaf(const struct policy_binding *binding, const char *path)
{
	const struct rule *rule;

	for (rule = rules; rule < rules + array_size(rules); rule++)
		if (CHECK_FLAG(rule->places, 1U << binding->place) &&
		    CHECK_FLAG(rule->families, 1U << binding->family) &&
		    (!rule->external || binding->external) && rule_names(rule, path))
			return rule->reason;
	return NULL;
}

/* A statement without a finding, and the calls on the longest way down from it. */
struct right {
	const char *name;
	unsigned int below;
};

/* A check of one chain: the statements that asked for the present one. */
struct check {
	const struct lyd_node *policy;
	const struct policy_binding *binding;
	/* the binding, then a statement and an entry for each that is asked (lib/darr.h) */
	char *where;
	const char *asked[POLICY_CHECK_DEPTH + 1];
	unsigned int depth;
	/* what was walked already for this binding (lib/darr.h) */
	struct right *right;
	char *errmsg;
	size_t errmsg_len;
};

static bool refuse(struct check *check, const char *entry, const char *reason)
{
	if (entry)
		snprintfrr(check->errmsg, check->errmsg_len, "%s, entry \"%s\": %s", check->where,
			   entry, reason);
	else
		snprintfrr(check->errmsg, check->errmsg_len, "%s: %s", check->where, reason);
	return false;
}

static const struct lyd_node *node_at(const struct lyd_node *node, const char *path)
{
	struct lyd_node *found = NULL;

	return lyd_find_path(node, path, 0, &found) == LY_SUCCESS ? found : NULL;
}

static const char *value_at(const struct lyd_node *node, const char *path)
{
	const struct lyd_node *found = node_at(node, path);

	return found ? lyd_get_value(found) : NULL;
}

/* The first leaf below node that the binding refuses. path is that of node. */
static const char *leaves_refused(const struct check *check, const struct lyd_node *node,
				  const char *path)
{
	const struct lyd_node *child;
	const char *reason;
	char below[256];

	LY_LIST_FOR (lyd_child_no_keys(node), child) {
		if (CHECK_FLAG(child->flags, LYD_DEFAULT))
			continue;
		snprintfrr(below, sizeof(below), "%s/%s", path, LYD_NAME(child));
		if (CHECK_FLAG(child->schema->nodetype, LYS_CONTAINER))
			reason = leaves_refused(check, child, below);
		else
			reason = policy_check_leaf(check->binding, below);
		if (reason)
			return reason;
	}
	return NULL;
}

/* Whether the type is one that the entry takes routes of. */
static bool takes_type(const struct lyd_node *entry, const char *type)
{
	char path[128];

	snprintfrr(path, sizeof(path), "from/evpn/route-type[.=%pSX]", type);
	return node_at(entry, path);
}

/* Whether the entry takes prefixes of one family alone, IPv6 or IPv4. */
static bool takes_one_family(const struct check *check, const struct lyd_node *entry, bool ipv6)
{
	const char *family = value_at(entry, "from/evpn/ip-family");
	const char *name = value_at(entry, "from/prefix-list");
	const struct lyd_node *list, *prefix;
	bool any = false;

	if (family && strmatch(family, ipv6 ? "ipv6" : "ipv4"))
		return true;
	if (node_at(entry, ipv6 ? "from/ipv6-prefix-length" : "from/ipv4-prefix-length"))
		return true;
	if (!name)
		return false;
	list = yang_dnode_getf(check->policy, "/frr-policy:policy/prefix-list[name=%pSX]", name);
	if (!list)
		return false;
	LY_LIST_FOR (lyd_child_no_keys(list), prefix) {
		if (!strmatch(LYD_NAME(prefix), "prefix"))
			continue;
		if (!strchr(lyd_get_value(lyd_child(prefix)), ':') == ipv6)
			return false;
		any = true;
	}
	return any;
}

/* What an EVPN route needs that one leaf alone does not show. */
static const char *evpn_refused(const struct check *check, const struct lyd_node *entry)
{
	const char *gateway = value_at(entry, "action/evpn/gateway-ip");
	bool ipv6;

	if ((gateway || node_at(entry, "action/evpn/rt5-mpls-label")) &&
	    !takes_type(entry, "ip-prefix"))
		return "The entry changes a field of ip-prefix routes. Say from evpn route-type ip-prefix.";
	if ((node_at(entry, "action/evpn/l2vni") || node_at(entry, "action/evpn/rt2-mpls-label1") ||
	     node_at(entry, "action/evpn/rt2-mpls-label2")) &&
	    !takes_type(entry, "mac-ip"))
		return "The entry changes a field of mac-ip routes. Say from evpn route-type mac-ip.";
	if ((node_at(entry, "action/evpn/l3vni") || node_at(entry, "action/evpn/router-mac")) &&
	    !takes_type(entry, "mac-ip") && !takes_type(entry, "ip-prefix"))
		return "The entry changes a field of mac-ip and ip-prefix routes. Say from evpn route-type.";
	if (!gateway)
		return NULL;
	ipv6 = strchr(gateway, ':');
	if (takes_one_family(check, entry, ipv6))
		return NULL;
	if (ipv6)
		return "The gateway IP is an IPv6 address and the entry can take prefixes of the other family. Add from evpn ip-family ipv6, ipv6-prefix-length or a prefix-list with IPv6 prefixes alone.";
	return "The gateway IP is an IPv4 address and the entry can take prefixes of the other family. Add from evpn ip-family ipv4, ipv4-prefix-length or a prefix-list with IPv4 prefixes alone.";
}

/*
 * No router sends a packet from the address, however it is configured. Whether
 * 127.0.0.0/8 and 224.0.0.0/4 are reserved is a setting of the daemon, which
 * this file does not know.
 */
static bool is_no_source(const char *text)
{
	struct ipaddr address;

	if (str2ipaddr(text, &address))
		return true;
	if (IS_IPADDR_V4(&address))
		return address.ipaddr_v4.s_addr == INADDR_ANY ||
		       IPV4_LINKLOCAL(ntohl(address.ipaddr_v4.s_addr));
	return IN6_IS_ADDR_UNSPECIFIED(&address.ipaddr_v6) ||
	       IN6_IS_ADDR_LOOPBACK(&address.ipaddr_v6) ||
	       IN6_IS_ADDR_LINKLOCAL(&address.ipaddr_v6) ||
	       IN6_IS_ADDR_MULTICAST(&address.ipaddr_v6);
}

/* An address in action that no route of the binding can have. */
static const char *family_refused(const struct check *check, const struct lyd_node *action)
{
	const bool ipv6 = CHECK_FLAG(IPV6, 1U << check->binding->family);
	const char *address;

	if (check->binding->place == POLICY_PLACE_TENANT_EXPORT) {
		address = value_at(action, "evpn/gateway-ip");
		if (address && !strchr(address, ':') == ipv6)
			return ipv6 ? "The gateway IP is of the other family than the IPv6 prefixes of this binding."
				    : "The gateway IP is of the other family than the IPv4 prefixes of this binding.";
	}
	if (check->binding->place == POLICY_PLACE_INSTALL_FILTER) {
		address = value_at(action, "source-address");
		if (address && !strchr(address, ':') == ipv6)
			return ipv6 ? "The source address is of the other family than the IPv6 routes of this binding."
				    : "The source address is of the other family than the IPv4 routes of this binding.";
		if (address && is_no_source(address))
			return "No packet can have this source address. Give a unicast address of this router that is not link-local, not a loopback address of the host and not 0.";
	}
	if (ipv6 && node_at(action, "next-hop/ipv4-address") &&
	    !node_at(action, "next-hop/ipv6-global"))
		return "An IPv6 route cannot have the next hop that is set here. Add ipv6-global.";
	return NULL;
}

/* An address in from that no group of the filter has, for its family. */
static const char *condition_refused(const struct check *check, const struct lyd_node *from)
{
	static const char *const leaves[] = { "multicast/source-address",
					      "multicast/group-address" };
	const bool ipv6 = CHECK_FLAG(IPV6, 1U << check->binding->family);
	const char *address;
	size_t i;

	if (check->binding->place != POLICY_PLACE_MULTICAST_FILTER)
		return NULL;
	for (i = 0; i < array_size(leaves); i++) {
		address = value_at(from, leaves[i]);
		if (address && !strchr(address, ':') == ipv6)
			return ipv6 ? "The groups of this filter are IPv6 groups, an IPv4 address is never one of them."
				    : "The groups of this filter are IPv4 groups, an IPv6 address is never one of them.";
	}
	return NULL;
}

/* A metric in action that an IGP cannot advertise. */
static const char *metric_refused(const struct check *check, const struct lyd_node *action)
{
	static const char *const leaves[] = { "metric/set", "metric/add", "metric/subtract",
					      "metric/minimum", "metric/maximum" };
	const bool isis = check->binding->place == POLICY_PLACE_ISIS_REDISTRIBUTE;
	const char *value;
	size_t i;

	if (!CHECK_FLAG(IGP, 1U << check->binding->place))
		return NULL;
	for (i = 0; i < array_size(leaves); i++) {
		value = value_at(action, leaves[i]);
		if (!value)
			continue;
		if (!isdigit((unsigned char)value[0]))
			return "igp, aigp and round-trip-time are metrics of BGP. Give a number.";
		if (strtoul(value, NULL, 10) > (isis ? ISIS_METRIC_MAX : OSPF_METRIC_MAX))
			return isis ? "The metric of an IS-IS route ends at 4261412864."
				    : "The metric of an external OSPF route ends at 16777215.";
	}
	return NULL;
}

static bool statement_check(struct check *check, const char *name, unsigned int *below);

/*
 * The policy that an entry asks, with the way to it in the refusal. One that was
 * right on another way is right here too, unless this way is so long that the
 * calls below are too many: it is walked again then, for the refusal.
 */
static bool asked_check(struct check *check, const char *entry, const char *name,
			unsigned int *below)
{
	size_t len = darr_strlen(check->where);
	const struct right *right;
	unsigned int i;
	bool ok;

	for (i = 0; i < check->depth; i++)
		if (strmatch(check->asked[i], name))
			return refuse(check, entry,
				      "The policy that is asked here asks this one: a circle.");
	if (check->depth > POLICY_CHECK_DEPTH)
		return refuse(check, entry, "More than 10 policies ask each other.");
	darr_foreach_p (check->right, right)
		if (strmatch(right->name, name) &&
		    check->depth + right->below <= POLICY_CHECK_DEPTH) {
			*below = right->below;
			return true;
		}
	darr_in_strcatf(check->where, ", entry \"%s\", policy \"%s\"", entry, name);
	ok = statement_check(check, name, below);
	check->where[len] = '\0';
	darr_strlen_fixup(check->where);
	return ok;
}

/* Whether the entry is for the family of the binding. */
static bool entry_applies(const struct check *check, const struct lyd_node *entry)
{
	const struct lyd_node *from = node_at(entry, "from"), *child;
	bool named = false;

	if (!from)
		return true;
	LY_LIST_FOR (lyd_child(from), child) {
		if (!strmatch(LYD_NAME(child), "family"))
			continue;
		if (strmatch(lyd_get_value(child), family_names[check->binding->family]))
			return true;
		named = true;
	}
	return !named;
}

/* below becomes the calls on the way that the entry begins, 0 for one that asks nobody. */
static bool entry_check(struct check *check, const struct lyd_node *entry, unsigned int *below)
{
	const struct lyd_node *from = node_at(entry, "from"), *action = node_at(entry, "action");
	const char *name = value_at(entry, "name"), *asked = value_at(entry, "from/policy");
	const char *reason = NULL;

	*below = 0;
	if (!entry_applies(check, entry))
		return true;
	if (from)
		reason = leaves_refused(check, from, "from");
	if (!reason && action)
		reason = leaves_refused(check, action, "action");
	if (!reason && check->binding->family == POLICY_FAMILY_EVPN)
		reason = evpn_refused(check, entry);
	if (!reason && action)
		reason = family_refused(check, action);
	if (!reason && from)
		reason = condition_refused(check, from);
	if (!reason && action)
		reason = metric_refused(check, action);
	if (reason)
		return refuse(check, name, reason);
	if (!asked)
		return true;
	if (!asked_check(check, name, asked, below))
		return false;
	(*below)++;
	return true;
}

static bool default_check(struct check *check, const struct lyd_node *action)
{
	const char *reason = leaves_refused(check, action, "action");
	const struct lyd_node *evpn = node_at(action, "evpn");

	if (!reason && check->binding->family == POLICY_FAMILY_EVPN && evpn && lyd_child(evpn))
		reason = "A default-action takes routes of every type. Change an EVPN field in an entry with from evpn route-type.";
	if (!reason)
		reason = family_refused(check, action);
	if (!reason)
		reason = metric_refused(check, action);
	return !reason || refuse(check, NULL, reason);
}

/* name is the last of check->where. */
static bool statement_check(struct check *check, const char *name, unsigned int *below)
{
	const struct lyd_node *statement, *child;
	unsigned int calls;
	bool ok = true;

	statement = yang_dnode_getf(check->policy,
				    "/frr-policy:policy/policy-statement[name=%pSX]", name);
	if (!statement)
		return refuse(check, NULL, "The policy does not exist.");
	*below = 0;
	check->asked[check->depth++] = name;
	LY_LIST_FOR (lyd_child_no_keys(statement), child) {
		if (strmatch(LYD_NAME(child), "entry")) {
			ok = entry_check(check, child, &calls);
			*below = MAX(*below, calls);
		} else if (strmatch(LYD_NAME(child), "default-action")) {
			ok = default_check(check, child);
		}
		if (!ok)
			break;
	}
	check->depth--;
	if (ok)
		*darr_append(check->right) = (struct right){ name, *below };
	return ok;
}

/* Whether node, the container from or one below it, asks a route for anything but its family. */
static bool has_condition(const struct lyd_node *node)
{
	const struct lyd_node *child;

	LY_LIST_FOR (lyd_child(node), child) {
		if (CHECK_FLAG(child->flags, LYD_DEFAULT) || strmatch(LYD_NAME(child), "family"))
			continue;
		if (!CHECK_FLAG(child->schema->nodetype, LYS_CONTAINER) || has_condition(child))
			return true;
	}
	return false;
}

/* Whether an action of the type ends the chain for a route that comes to it. */
static bool type_decides(const char *type)
{
	return type && (strmatch(type, "accept") || strmatch(type, "reject"));
}

/*
 * Whether a route can leave the statement without a decision: an entry sends it
 * to the next policy, or none decides it and default-action does not either.
 */
static bool statement_open(const struct check *check, const char *name)
{
	const struct lyd_node *statement, *child;
	const char *type;

	statement = yang_dnode_getf(check->policy,
				    "/frr-policy:policy/policy-statement[name=%pSX]", name);
	LY_LIST_FOR (lyd_child_no_keys(statement), child) {
		if (!strmatch(LYD_NAME(child), "entry") || !entry_applies(check, child))
			continue;
		type = value_at(child, "action/type");
		if (type_decides(type) && !has_condition(node_at(child, "from")))
			return false;
		if (type && strmatch(type, "next-policy"))
			return true;
	}
	return !type_decides(value_at(statement, "default-action/type"));
}

/* The places where a reject takes routes out of the kernel. */
static bool place_needs_end(enum policy_place place)
{
	return place == POLICY_PLACE_RIB || place == POLICY_PLACE_INSTALL_FILTER ||
	       place == POLICY_PLACE_NEXT_HOP_FILTER;
}

static bool chain_check(struct check *check, const char *const *chain, size_t count)
{
	unsigned int below;
	size_t i;

	for (i = 0; i < count; i++) {
		darr_in_sprintf(check->where, "%s \"%s\"", check->binding->name, chain[i]);
		if (!statement_check(check, chain[i], &below))
			return false;
	}
	if (!count || !place_needs_end(check->binding->place))
		return true;
	for (i = 0; i < count; i++)
		if (!statement_open(check, chain[i]))
			return true;
	return refuse(check, NULL,
		      "The chain has an open end: a route that nothing decides is rejected and leaves the kernel. Give the last policy a default-action that accepts or rejects.");
}

bool policy_check_chain(const struct lyd_node *policy, const struct policy_binding *binding,
			const char *const *chain, size_t count, char *errmsg, size_t errmsg_len)
{
	struct check check = {
		.policy = policy,
		.binding = binding,
		.errmsg = errmsg,
		.errmsg_len = errmsg_len,
	};
	bool ok = chain_check(&check, chain, count);

	darr_free(check.where);
	darr_free(check.right);
	return ok;
}

/* Add name once: names grows while the caller goes through it. */
static void statement_add(const char ***names, const char *name)
{
	const char **known;

	darr_foreach_p (*names, known)
		if (strmatch(*known, name))
			return;
	*darr_append(*names) = name;
}

struct policy_own_as_list *policy_check_own_as_lists(const struct lyd_node *policy,
						     const struct policy_binding *binding,
						     const char *const *chain, size_t count)
{
	const struct check check = { .policy = policy, .binding = binding };
	const struct lyd_node *statement, *child;
	struct policy_own_as_list *lists = NULL;
	const char **names = NULL;
	const char *list, *asked;

	for (size_t i = 0; i < count; i++)
		statement_add(&names, chain[i]);
	for (size_t i = 0; i < darr_len(names); i++) {
		statement = yang_dnode_getf(policy,
					    "/frr-policy:policy/policy-statement[name=%pSX]",
					    names[i]);
		LY_LIST_FOR (statement ? lyd_child_no_keys(statement) : NULL, child) {
			list = NULL;
			if (strmatch(LYD_NAME(child), "default-action")) {
				list = value_at(child, "allow-own-as/as-number-list");
			} else if (strmatch(LYD_NAME(child), "entry") &&
				   entry_applies(&check, child)) {
				list = value_at(child, "action/allow-own-as/as-number-list");
				asked = value_at(child, "from/policy");
				if (asked)
					statement_add(&names, asked);
			}
			if (list)
				*darr_append(lists) = (struct policy_own_as_list){ names[i], list };
		}
	}
	darr_free(names);
	return lists;
}
