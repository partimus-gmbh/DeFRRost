// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The route-maps of bgpd against the policies that the converter makes of them
 * (tests/lib/policy_old_new.h): the verdict, the entry that gave it, and the
 * whole attribute of each route. Of the policy each place is asked by its own
 * function (bgpd/bgp_policy_ask.h), of the route-map as that place asks today.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_dpath_wire.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_next_hop_sent.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_policy_ask.h"
#include "bgpd/bgp_policy_object.h"
#include "bgpd/bgp_policy_render.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_routemap_nb.h"
#include "bgpd/bgp_rpki.h"
#include "bgpd/bgp_table.h"

#include "tests/lib/policy_old_new.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

/* What a route is made of. The first value of each is the plain one. */
enum field {
	PREFIX,
	NEXT_HOP,
	AS_PATH,
	COMMUNITY,
	LARGE_COMMUNITY,
	EXT_COMMUNITY,
	MED,
	LOCAL_PREF,
	ORIGIN,
	WEIGHT,
	TAG,
	AIGP,
	LABEL,
	SECOND_LABEL,
	LABEL_INDEX,
	ENCAPSULATION,
	GATEWAY,
	ROUTER_MAC,
	INTERFACE,
	SENDER,
	RECEIVER,
	PROTOCOL,
	SOURCE_VRF,
	DISTINGUISHER,
	VALIDATION,
	PATH_VALIDATION,
	ROUND_TRIP,
	IGP_METRIC,
	AGGREGATOR,
	REFLECTED,
	DISTANCE,
	/* the domains of the route (RFC 10039), which no clause reads or writes */
	D_PATH,
	/* a default route: of a route of the table, or made alone */
	WAY,
	FIELDS,
};

struct next_hop {
	struct in_addr ipv4;
	/* 0: the attribute NEXT_HOP alone */
	uint8_t length;
	struct in6_addr global;
	struct in6_addr local;
};

/* a neighbor by the name of its interface or of its group, or by its address */
struct neighbor {
	const char *interface;
	const char *group;
	struct ipaddr address;
	/* this router */
	bool self;
	bool other_sort;
};

/* The values of the case, dynamic arrays. The parts of an attribute are interned. */
static struct prefix *prefixes[POLICY_FAMILY_END];
static struct next_hop *next_hops4, *next_hops6;
static struct aspath **as_paths;
static struct community **communities;
static struct lcommunity **large_communities;
static struct ecommunity **ext_communities;
static uint32_t *numbers;
static struct ethaddr *macs;
static struct prefix_rd *distinguishers;
static struct neighbor *neighbors;
static struct ipaddr *gateways;
static struct interface **interfaces;
static struct bgp **instances;

static struct bgp bgp;
static struct peer self, sender, receiver;
static struct peer_connection connections[3];
static union sockunion remotes[3], locals[3];
static struct peer_group groups[2];
static struct bgp_table *tables[AFI_MAX][SAFI_MAX];
static struct bgp_nexthop_cache next_hop_entry;
static int validation, path_validation;

/* The route that is asked about. */
static struct {
	struct bgp_dest *dest;
	struct prefix prefix;
	struct attr attr;
	struct bgp_path_info path;
	struct bgp_path_info_extra extra;
	struct bgp_path_info_extra_evpn evpn;
	struct bgp_path_info_extra_vrfleak leak;
	struct bgp_labels labels;
	struct bgp_path_info_extra_type5 type5;
} route;

/* The family of the place, as bgpd names it. */
static const struct {
	afi_t afi;
	safi_t safi;
} bound_in[] = {
	[POLICY_FAMILY_IPV4_UNICAST] = { AFI_IP, SAFI_UNICAST },
	[POLICY_FAMILY_IPV6_UNICAST] = { AFI_IP6, SAFI_UNICAST },
	[POLICY_FAMILY_IPV4_MULTICAST] = { AFI_IP, SAFI_MULTICAST },
	[POLICY_FAMILY_IPV6_MULTICAST] = { AFI_IP6, SAFI_MULTICAST },
	[POLICY_FAMILY_IPV4_LABELED] = { AFI_IP, SAFI_LABELED_UNICAST },
	[POLICY_FAMILY_IPV6_LABELED] = { AFI_IP6, SAFI_LABELED_UNICAST },
	[POLICY_FAMILY_IPV4_VPN] = { AFI_IP, SAFI_MPLS_VPN },
	[POLICY_FAMILY_IPV6_VPN] = { AFI_IP6, SAFI_MPLS_VPN },
	[POLICY_FAMILY_EVPN] = { AFI_L2VPN, SAFI_EVPN },
	[POLICY_FAMILY_IPV4_FLOWSPEC] = { AFI_IP, SAFI_FLOWSPEC },
	[POLICY_FAMILY_IPV6_FLOWSPEC] = { AFI_IP6, SAFI_FLOWSPEC },
	[POLICY_FAMILY_IPV4_UNREACHABILITY] = { AFI_IP, SAFI_UNREACH },
	[POLICY_FAMILY_IPV6_UNREACHABILITY] = { AFI_IP6, SAFI_UNREACH },
};

static bool is_ipv6(enum policy_family family)
{
	return bound_in[family].afi == AFI_IP6;
}

static bool is_flowspec(enum policy_family family)
{
	return bound_in[family].safi == SAFI_FLOWSPEC;
}

/* What is announced as unreachable has no next hop. */
static bool is_unreachable(enum policy_family family)
{
	return bound_in[family].safi == SAFI_UNREACH;
}

/* ---- the values ---- */

/* The rule for all packets to destination, whose octets stay with the program. */
static struct prefix flowspec_rule(const struct prefix *destination)
{
	const uint8_t size = PSIZE(destination->prefixlen);
	struct prefix rule = { .family = AF_FLOWSPEC };
	struct stream *s = stream_new(3 + size);
	uint8_t *octets;

	stream_putc(s, 1);
	stream_putc(s, destination->prefixlen);
	/* the offset of a prefix of IPv6 (RFC 8956, 3.1) */
	if (destination->family == AF_INET6)
		stream_putc(s, 0);
	stream_put(s, &destination->u, size);
	rule.u.prefix_flowspec.family = destination->family;
	rule.u.prefix_flowspec.prefixlen = stream_get_endp(s);
	octets = XMALLOC(MTYPE_TMP, stream_get_endp(s));
	memcpy(octets, STREAM_DATA(s), stream_get_endp(s));
	rule.u.prefix_flowspec.ptr = (uintptr_t)octets;
	stream_free(s);
	return rule;
}

static struct prefix evpn_prefix(uint8_t type, const struct ethaddr *mac, const struct ipaddr *ip,
				 int length)
{
	struct prefix_evpn evpn = { .family = AF_EVPN, .prefixlen = EVPN_ROUTE_PREFIXLEN };
	struct prefix prefix;

	evpn.prefix.route_type = type;
	if (type == BGP_EVPN_MAC_IP_ROUTE) {
		evpn.prefix.macip_addr.mac = *mac;
		if (ip)
			evpn.prefix.macip_addr.ip = *ip;
	} else if (type == BGP_EVPN_IP_PREFIX_ROUTE) {
		evpn.prefix.prefix_addr.ip = *ip;
		evpn.prefix.prefix_addr.ip_prefix_length = length;
	}
	prefix_copy(&prefix, (struct prefix *)&evpn);
	return prefix;
}

static void begin_prefixes(const struct old_new_values *values)
{
	const struct ethaddr plain = { { 0x02, 0, 0, 0, 0, 0x05 } };
	struct ipaddr ip4, ip6, ip, *address;
	struct prefix prefix4, prefix6, *one, **evpn = &prefixes[POLICY_FAMILY_EVPN];
	const struct prefix *plains[] = { &prefix4, &prefix6 };
	struct ethaddr *mac;

	assert(!str2ipaddr("10.0.0.5", &ip4) && !str2ipaddr("2001:db8:a::5", &ip6));
	assert(str2prefix("203.0.113.0/24", &prefix4) && str2prefix("2001:db8:c::/48", &prefix6));
	for (enum policy_family family = 0; family < POLICY_FAMILY_END; family++) {
		const struct prefix *plain_one = plains[is_ipv6(family)];
		const bool rule = is_flowspec(family);

		if (family == POLICY_FAMILY_EVPN)
			continue;
		*darr_append(prefixes[family]) = rule ? flowspec_rule(plain_one) : *plain_one;
		darr_foreach_p (values->prefixes, one)
			if (one->family == plain_one->family)
				*darr_append(prefixes[family]) = rule ? flowspec_rule(one) : *one;
	}
	*darr_append(*evpn) = evpn_prefix(BGP_EVPN_MAC_IP_ROUTE, &plain, NULL, 0);
	*darr_append(*evpn) = evpn_prefix(BGP_EVPN_MAC_IP_ROUTE, &plain, &ip4, 0);
	*darr_append(*evpn) = evpn_prefix(BGP_EVPN_MAC_IP_ROUTE, &plain, &ip6, 0);
	*darr_append(*evpn) = evpn_prefix(BGP_EVPN_AD_ROUTE, NULL, NULL, 0);
	*darr_append(*evpn) = evpn_prefix(BGP_EVPN_IMET_ROUTE, NULL, NULL, 0);
	*darr_append(*evpn) = evpn_prefix(BGP_EVPN_ES_ROUTE, NULL, NULL, 0);
	*darr_append(*evpn) = evpn_prefix(BGP_EVPN_IP_PREFIX_ROUTE, NULL, &ip4, 32);
	*darr_append(*evpn) = evpn_prefix(BGP_EVPN_IP_PREFIX_ROUTE, NULL, &ip6, 128);
	assert(!str2ipaddr("0.0.0.0", &ip));
	*darr_append(*evpn) = evpn_prefix(BGP_EVPN_IP_PREFIX_ROUTE, NULL, &ip, 0);
	assert(!str2ipaddr("::", &ip));
	*darr_append(*evpn) = evpn_prefix(BGP_EVPN_IP_PREFIX_ROUTE, NULL, &ip, 0);
	darr_foreach_p (macs, mac) {
		*darr_append(*evpn) = evpn_prefix(BGP_EVPN_MAC_IP_ROUTE, mac, NULL, 0);
		*darr_append(*evpn) = evpn_prefix(BGP_EVPN_MAC_IP_ROUTE, mac, &ip4, 0);
	}
	darr_foreach_p (values->addresses, address)
		*darr_append(*evpn) = evpn_prefix(BGP_EVPN_MAC_IP_ROUTE, &plain, address, 0);
	darr_foreach_p (values->prefixes, one) {
		ip = (struct ipaddr){ .ipa_type = one->family == AF_INET ? IPADDR_V4 : IPADDR_V6 };
		memcpy(&ip.ip, &one->u, prefix_blen(one));
		*darr_append(*evpn) = evpn_prefix(BGP_EVPN_IP_PREFIX_ROUTE, NULL, &ip,
						  one->prefixlen);
	}
}

static void next_hop_put(const struct ipaddr *address)
{
	struct next_hop hop = {}, mapped = {};
	struct in6_addr local;

	assert(inet_pton(AF_INET6, "fe80::1", &local) == 1);
	if (IS_IPADDR_V4(address)) {
		/* as the attribute NEXT_HOP, and as of MP_REACH_NLRI */
		hop.ipv4 = address->ipaddr_v4;
		*darr_append(next_hops4) = hop;
		hop.length = BGP_ATTR_NHLEN_IPV4;
		*darr_append(next_hops4) = hop;
		mapped.length = BGP_ATTR_NHLEN_IPV6_GLOBAL;
		ipv4_to_ipv4_mapped_ipv6(&mapped.global, address->ipaddr_v4);
		*darr_append(next_hops4) = mapped;
		*darr_append(next_hops6) = mapped;
		return;
	}
	hop.length = BGP_ATTR_NHLEN_IPV6_GLOBAL;
	hop.global = address->ipaddr_v6;
	*darr_append(next_hops4) = hop;
	*darr_append(next_hops6) = hop;
	hop.length = BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
	hop.local = local;
	*darr_append(next_hops4) = hop;
	*darr_append(next_hops6) = hop;
}

static void begin_next_hops(const struct old_new_values *values)
{
	static const char *const plains[] = { "192.0.2.1", "2001:db8:1::1", "0.0.0.0",
					      "::", "fe80::1" };
	struct ipaddr address, *one;

	for (size_t i = 0; i < array_size(plains); i++) {
		assert(!str2ipaddr(plains[i], &address));
		next_hop_put(&address);
	}
	/* the plain one of an IPv6 route is no mapped address */
	next_hops6[0] = next_hops6[1];
	darr_foreach_p (values->addresses, one)
		next_hop_put(one);
}

static void as_path_put(const char *text)
{
	struct aspath *made = aspath_str2aspath(text, ASNOTATION_PLAIN);
	struct aspath *counted = aspath_empty_get();

	assert(made);
	/* the text alone has no count of its hops */
	counted = aspath_prepend(made, counted);
	aspath_free(made);
	*darr_append(as_paths) = aspath_intern(counted);
}

/* The form with the number in the place of each #. */
static void number_in(char *text, size_t size, const char *form, uint32_t number)
{
	size_t at = strlen(text);

	for (; *form && at + 12 < size; form++)
		if (*form == '#')
			at += snprintfrr(text + at, size - at, "%u", number);
		else
			text[at++] = *form;
	text[at] = '\0';
}

static void begin_as_paths(const struct old_new_values *values)
{
	static const char *const forms[] = { "#",   "64999 #",	 "# 64999",   "64999 # 64998",
					     "# #", "{#,64999}", "(#) 64999", "# 64999 #" };
	char text[4096] = "";
	uint32_t *one, hops;
	unsigned int count = 0;

	as_path_put("64999 64998");
	as_path_put("");
	as_path_put("64999");
	darr_foreach_p (values->numbers, one) {
		if (!*one || count++ > 12)
			continue;
		for (size_t i = 0; i < array_size(forms); i++) {
			text[0] = '\0';
			number_in(text, sizeof(text), forms[i], *one);
			as_path_put(text);
		}
	}
	/* two of the case beside each other */
	for (int i = 0; i + 1 < (int)MIN(darr_len(values->numbers), 8u); i++) {
		if (!values->numbers[i] || !values->numbers[i + 1])
			continue;
		snprintfrr(text, sizeof(text), "%u %u", values->numbers[i], values->numbers[i + 1]);
		as_path_put(text);
	}
	/* as many hops as a number says, one less and one more */
	darr_foreach_p (values->numbers, one)
		for (hops = *one ? *one - 1 : 0; hops <= *one + 1 && *one <= 64; hops++) {
			text[0] = '\0';
			for (uint32_t i = 0; i < hops; i++)
				strlcat(text, i ? " 64999" : "64999", sizeof(text));
			as_path_put(text);
		}
}

/* Each alone, each beside one that is in no list, beside the next, and all. */
#define SETS_OF(texts, put)                                                                        \
	do {                                                                                       \
		char sets_text[8192] = "";                                                         \
		for (unsigned int i = 0; i < darr_len(texts); i++) {                               \
			put((texts)[i]);                                                           \
			snprintfrr(sets_text, sizeof(sets_text), "%s %s", (texts)[i], (texts)[0]); \
			put(sets_text);                                                            \
			if (i + 1 < darr_len(texts)) {                                             \
				snprintfrr(sets_text, sizeof(sets_text), "%s %s", (texts)[i],      \
					   (texts)[i + 1]);                                        \
				put(sets_text);                                                    \
			}                                                                          \
		}                                                                                  \
		sets_text[0] = '\0';                                                               \
		for (unsigned int i = 1; i < darr_len(texts) && i < 60; i++) {                     \
			strlcat(sets_text, (texts)[i], sizeof(sets_text));                         \
			strlcat(sets_text, " ", sizeof(sets_text));                                \
		}                                                                                  \
		if (sets_text[0])                                                                  \
			put(sets_text);                                                            \
	} while (0)

static void community_put(const char *text)
{
	struct community *made = community_str2com(text);

	if (made)
		*darr_append(communities) = community_intern(made);
}

static void large_community_put(const char *text)
{
	struct lcommunity *made = lcommunity_str2com(text);

	if (made)
		*darr_append(large_communities) = lcommunity_intern(made);
}

static void ext_community_put(const char *text)
{
	struct ecommunity *made = ecommunity_str2com(text, 0, 1);

	if (made) {
		*darr_append(ext_communities) = ecommunity_intern(ecommunity_uniq_sort(made));
		ecommunity_free(&made);
	}
}

/* As many values as a number of the case says, one less and one more. */
static void counts_put(const struct old_new_values *values, const char *form,
		       void (*put)(const char *text))
{
	char text[8192];
	uint32_t *one;

	darr_foreach_p (values->numbers, one)
		for (uint32_t many = *one ? *one - 1 : 0; many <= *one + 1 && *one <= 40; many++) {
			text[0] = '\0';
			for (uint32_t i = 1; i <= many; i++)
				number_in(text, sizeof(text), form, i);
			if (many)
				put(text);
		}
}

static void begin_communities(const struct old_new_values *values)
{
	char **plain = NULL, **large = NULL, **ext = NULL, **one, *text;
	struct ecommunity_val octets;
	struct ethaddr *mac;
	uint32_t *number;
	int colors = 0;

	*darr_append(communities) = NULL;
	*darr_append(large_communities) = NULL;
	*darr_append(ext_communities) = NULL;
	*darr_append(plain) = XSTRDUP(MTYPE_TMP, "64999:99");
	*darr_append(plain) = XSTRDUP(MTYPE_TMP, "no-export");
	*darr_append(large) = XSTRDUP(MTYPE_TMP, "64999:9:9");
	*darr_append(ext) = XSTRDUP(MTYPE_TMP, "rt 64999:99");
	*darr_append(ext) = XSTRDUP(MTYPE_TMP, "soo 64999:99");
	darr_foreach_p (values->texts, one) {
		struct community *is = strpbrk(*one, " _") ? NULL : community_str2com(*one);
		struct lcommunity *is_large = strchr(*one, ':') && !strpbrk(*one, " _")
						      ? lcommunity_str2com(*one)
						      : NULL;
		struct ecommunity *is_ext =
			strchr(*one, ':') ? ecommunity_str2com(*one, ECOMMUNITY_ROUTE_TARGET, 0)
					  : NULL;

		if (is && is->size == 1 && !isdigit((unsigned char)(*one)[strlen(*one) - 1] == 0))
			value_text(&plain, *one);
		if (is)
			community_free(&is);
		if (is_large) {
			value_text(&large, *one);
			lcommunity_free(&is_large);
		}
		if (is_ext && !strchr(*one, ' ')) {
			text = asprintfrr(MTYPE_TMP, "rt %s", *one);
			value_text(&ext, text);
			text[0] = 's';
			XFREE(MTYPE_TMP, text);
			text = asprintfrr(MTYPE_TMP, "soo %s", *one);
			value_text(&ext, text);
			XFREE(MTYPE_TMP, text);
		}
		if (is_ext)
			ecommunity_free(&is_ext);
	}
	SETS_OF(plain, community_put);
	SETS_OF(large, large_community_put);
	SETS_OF(ext, ext_community_put);
	counts_put(values, "64998:# ", community_put);
	counts_put(values, "rt 64998:# ", ext_community_put);

	/* a color, a node target, a bandwidth, an answer of origin validation */
	darr_foreach_p (values->numbers, number) {
		if (colors++ > 6)
			break;
		struct ecommunity *made = ecommunity_new();

		encode_color(*number, 0, &octets);
		ecommunity_add_val(made, &octets, false, false);
		*darr_append(ext_communities) = ecommunity_intern(made);
	}
	for (uint8_t state = 0; state < 3; state++) {
		struct ecommunity *made = ecommunity_new();

		octets = (struct ecommunity_val){ { 0x43, 0x00, 0, 0, 0, 0, 0, state } };
		ecommunity_add_val(made, &octets, false, false);
		*darr_append(ext_communities) = ecommunity_intern(made);
		darr_foreach_p (ext, one) {
			made = ecommunity_str2com(*one, 0, 1);
			if (!made)
				continue;
			ecommunity_add_val(made, &octets, false, false);
			*darr_append(ext_communities) = ecommunity_intern(made);
		}
	}
	static const uint8_t others[][ECOMMUNITY_SIZE] = {
		/* bandwidth: transitive or not, as a float */
		{ 0x40, 0x04, 0xfd, 0xe9, 0x4a, 0x98, 0x96, 0x80 },
		{ 0x00, 0x04, 0xfd, 0xe9, 0x4a, 0x98, 0x96, 0x80 },
		/* a node target */
		{ 0x01, 0x09, 192, 0, 2, 1, 0, 0 },
		/* VXLAN, MAC mobility, default gateway */
		{ 0x03, 0x0c, 0, 0, 0, 0, 0, 8 },
		{ 0x06, 0x00, 1, 0, 0, 0, 0, 3 },
		{ 0x03, 0x0d, 0, 0, 0, 0, 0, 0 },
	};
	for (size_t i = 0; i < array_size(others); i++) {
		struct ecommunity *made = ecommunity_str2com("rt 64999:99", 0, 1);

		memcpy(octets.val, others[i], sizeof(octets.val));
		ecommunity_add_val(made, &octets, false, false);
		*darr_append(ext_communities) = ecommunity_intern(made);
	}
	darr_foreach_p (macs, mac) {
		struct ecommunity *made = ecommunity_new();

		encode_rmac_extcomm(&octets, mac);
		ecommunity_add_val(made, &octets, false, false);
		*darr_append(ext_communities) = ecommunity_intern(made);
	}
	darr_foreach_p (plain, one)
		XFREE(MTYPE_TMP, *one);
	darr_foreach_p (large, one)
		XFREE(MTYPE_TMP, *one);
	darr_foreach_p (ext, one)
		XFREE(MTYPE_TMP, *one);
	darr_free(plain);
	darr_free(large);
	darr_free(ext);
}

/* The names that the policies have for a neighbor in the leaf, with a space around each. */
static void policy_names(const char *policy, const char *leaf, char *names, size_t size)
{
	static const char *const words[] = { "received-from", "sent-to" };
	char form[64];
	const char *at;

	strlcpy(names, " ", size);
	for (size_t i = 0; i < array_size(words); i++) {
		snprintfrr(form, sizeof(form), "\"%s\":{\"%s\":\"", words[i], leaf);
		for (at = policy; (at = strstr(at, form));) {
			at += strlen(form);
			snprintfrr(names + strlen(names), size - strlen(names), "%.*s ",
				   (int)strcspn(at, "\""), at);
		}
	}
}

static void begin_neighbors(const struct old_new_values *values)
{
	struct ipaddr plain4, plain6, *address;
	static vrf_id_t vrf_id = 100;
	struct vrf *vrf;
	struct bgp *instance;
	char interface_names[1024], group_names[1024], name[64];
	char **word;

	assert(!str2ipaddr("192.0.2.1", &plain4) && !str2ipaddr("2001:db8:1::1", &plain6));
	*darr_append(neighbors) = (struct neighbor){ .address = plain4 };
	*darr_append(neighbors) = (struct neighbor){ .address = plain6 };
	*darr_append(neighbors) = (struct neighbor){ .address = plain4, .self = true };
	*darr_append(neighbors) = (struct neighbor){ .address = plain4, .other_sort = true };
	*darr_append(gateways) = plain4;
	*darr_append(gateways) = plain6;
	/* the file says of a name whether it is an interface or a group */
	policy_names(values->policy, "interface", interface_names, sizeof(interface_names));
	policy_names(values->policy, "group", group_names, sizeof(group_names));
	darr_foreach_p (values->addresses, address) {
		*darr_append(neighbors) = (struct neighbor){ .address = *address };
		*darr_append(gateways) = *address;
	}
	darr_foreach_p (values->words, word) {
		if (strlen(*word) >= IFNAMSIZ || darr_len(interfaces) > 40)
			continue;
		snprintfrr(name, sizeof(name), " %s ", *word);
		if (!strstr(group_names, name))
			*darr_append(neighbors) = (struct neighbor){ .address = plain6,
								     .interface = *word };
		if (!strstr(interface_names, name))
			*darr_append(neighbors) = (struct neighbor){ .address = plain4,
								     .group = *word };
		*darr_append(interfaces) = value_interface(*word);
		vrf = vrf_lookup_by_name(*word);
		if (!vrf)
			vrf = vrf_get(vrf_id++, *word);
		instance = XCALLOC(MTYPE_TMP, sizeof(*instance));
		instance->inst_type = BGP_INSTANCE_TYPE_VRF;
		instance->vrf_id = vrf->vrf_id;
		instance->name = *word;
		*darr_append(instances) = instance;
	}
	instance = XCALLOC(MTYPE_TMP, sizeof(*instance));
	instance->vrf_id = VRF_DEFAULT;
	*darr_append(instances) = instance;
}

static void values_begin(const struct old_new_values *values)
{
	struct prefix_rd rd;
	struct ethaddr mac;
	char **one;

	memset(&mac, 0, sizeof(mac));
	mac.octet[0] = 0x02;
	*darr_append(macs) = mac;
	assert(str2prefix_rd("64999:99", &rd));
	*darr_append(distinguishers) = rd;
	darr_foreach_p (values->texts, one) {
		if (strlen(*one) == 17 && prefix_str2mac(*one, &mac))
			*darr_append(macs) = mac;
		if (strchr(*one, ':') && !strchr(*one, ' ') && str2prefix_rd(*one, &rd))
			*darr_append(distinguishers) = rd;
	}
	numbers = values_edges(values, 90);
	/* a value that is asked for behind one that was added or subtracted */
	for (int i = 0; i < (int)MIN(darr_len(values->numbers), 4u); i++)
		for (int j = 0; j < i; j++) {
			const uint32_t a = values->numbers[i], b = values->numbers[j];

			*darr_append(numbers) = a + b;
			*darr_append(numbers) = MAX(a, b) - MIN(a, b);
		}
	begin_prefixes(values);
	begin_next_hops(values);
	begin_as_paths(values);
	begin_communities(values);
	begin_neighbors(values);
}

static void values_drop(void)
{
	struct aspath **path;
	struct community **community;
	struct lcommunity **large;
	struct ecommunity **ext;
	struct bgp **instance;
	struct prefix *rule;

	for (afi_t afi = 0; afi < AFI_MAX; afi++)
		for (safi_t safi = 0; safi < SAFI_MAX; safi++)
			bgp_rmap_bind(&receiver.filter[afi][safi].map[RMAP_OUT], NULL);

	darr_foreach_p (as_paths, path)
		aspath_unintern(path);
	darr_foreach_p (communities, community)
		if (*community)
			community_unintern(community);
	darr_foreach_p (large_communities, large)
		if (*large)
			lcommunity_unintern(large);
	darr_foreach_p (ext_communities, ext)
		if (*ext)
			ecommunity_unintern(ext);
	darr_foreach_p (instances, instance)
		XFREE(MTYPE_TMP, *instance);
	for (enum policy_family family = 0; family < POLICY_FAMILY_END; family++) {
		if (is_flowspec(family))
			darr_foreach_p (prefixes[family], rule)
				XFREE(MTYPE_TMP, *(void **)&rule->u.prefix_flowspec.ptr);
		darr_free(prefixes[family]);
	}
	darr_free(next_hops4);
	darr_free(next_hops6);
	darr_free(as_paths);
	darr_free(communities);
	darr_free(large_communities);
	darr_free(ext_communities);
	darr_free(numbers);
	darr_free(macs);
	darr_free(distinguishers);
	darr_free(neighbors);
	darr_free(gateways);
	darr_free(interfaces);
	darr_free(instances);
}

/* ---- the places ---- */

static bool is_vpn(enum policy_family family)
{
	return family == POLICY_FAMILY_IPV4_VPN || family == POLICY_FAMILY_IPV6_VPN;
}

/* The place asks about a route that a neighbor sent, before it is a path. */
static bool is_receipt(enum policy_place place)
{
	return place == POLICY_PLACE_IMPORT || place == POLICY_PLACE_ALLOW_OWN_AS;
}

static bool is_sending(enum policy_place place)
{
	return place == POLICY_PLACE_EXPORT || place == POLICY_PLACE_UNSUPPRESS ||
	       place == POLICY_PLACE_ADVERTISE;
}

static bool is_leak(enum policy_place place)
{
	return place == POLICY_PLACE_LEAK_IMPORT || place == POLICY_PLACE_LEAK_EXPORT;
}

/* The route is made for the question and is no path of a table. */
static bool is_made(enum policy_place place)
{
	return place == POLICY_PLACE_NETWORK || place == POLICY_PLACE_VPN_STATIC ||
	       place == POLICY_PLACE_AGGREGATE || place == POLICY_PLACE_REDISTRIBUTE;
}

/* The attribute goes with the question. */
static bool only_decides(enum policy_place place)
{
	return place == POLICY_PLACE_ALLOW_OWN_AS || place == POLICY_PLACE_CONDITION ||
	       place == POLICY_PLACE_SUPPRESS || place == POLICY_PLACE_SRV6_SID;
}

static bool is_place(enum policy_place place)
{
	return place < POLICY_PLACE_INSTALL_FILTER;
}

/* The family of the table that has the path: a VRF takes in those of the VPN table. */
static enum policy_family path_family(const struct old_new_ask *ask)
{
	if (ask->place != POLICY_PLACE_LEAK_IMPORT)
		return ask->family;
	return ask->family == POLICY_FAMILY_IPV4_UNICAST ? POLICY_FAMILY_IPV4_VPN
							 : POLICY_FAMILY_IPV6_VPN;
}

static unsigned int field_count(const struct old_new_ask *ask, unsigned int field)
{
	const bool evpn = ask->family == POLICY_FAMILY_EVPN;
	const bool labels = evpn || is_vpn(path_family(ask)) ||
			    ask->family == POLICY_FAMILY_IPV4_LABELED ||
			    ask->family == POLICY_FAMILY_IPV6_LABELED;

	switch ((enum field)field) {
	case PREFIX:
		return darr_len(prefixes[ask->family]);
	case NEXT_HOP:
		return is_unreachable(ask->family) ? 1
		       : is_ipv6(ask->family)	   ? darr_len(next_hops6)
						   : darr_len(next_hops4);
	case AS_PATH:
		return darr_len(as_paths);
	case COMMUNITY:
		return darr_len(communities);
	case LARGE_COMMUNITY:
		return darr_len(large_communities);
	case EXT_COMMUNITY:
		return darr_len(ext_communities);
	case MED:
	case LOCAL_PREF:
	case WEIGHT:
	case TAG:
	case AIGP:
	case LABEL_INDEX:
	case ROUND_TRIP:
	case IGP_METRIC:
		return 1 + darr_len(numbers);
	case LABEL:
	case SECOND_LABEL:
		return labels ? 1 + darr_len(numbers) : 1;
	case ORIGIN:
		return 3;
	case ENCAPSULATION:
		return labels ? 5 : 1;
	case GATEWAY:
		return evpn ? 2 + darr_len(gateways) : 1;
	case ROUTER_MAC:
		return evpn ? 1 + darr_len(macs) : 1;
	case INTERFACE:
		return 2 + darr_len(interfaces);
	case SENDER:
		return is_made(ask->place) ? 1 : darr_len(neighbors);
	case RECEIVER:
		return is_sending(ask->place) ? darr_len(neighbors) : 1;
	case PROTOCOL:
		return is_receipt(ask->place) ? 1 : 8;
	case SOURCE_VRF:
		return is_made(ask->place) || is_receipt(ask->place) ? 1 : 1 + darr_len(instances);
	case DISTINGUISHER:
		return evpn || is_vpn(path_family(ask)) ? darr_len(distinguishers) : 1;
	case VALIDATION:
	case PATH_VALIDATION:
		return 4;
	case AGGREGATOR:
		return 3;
	case REFLECTED:
	case DISTANCE:
	case D_PATH:
		return 2;
	case WAY:
		/* a map with a condition is asked about the routes of the table alone */
		return ask->place == POLICY_PLACE_DEFAULT_ORIGINATE && !has_condition(ask->old)
			       ? 2
			       : 1;
	case FIELDS:
		break;
	}
	return 1;
}

/* ---- a route ---- */

static const struct bgp_dpath_domain domain = {
	.id = { .global_admin = 65001, .local_admin = 1 },
	.isf = BGP_DPATH_ISF_EVPN,
};

static void neighbor_be(struct peer *peer, unsigned int at, const struct neighbor *neighbor,
			const struct old_new_ask *ask)
{
	bool internal = neighbor->other_sort;
	struct ipaddr address = neighbor->address;

	if (ask)
		internal = ask->internal || (internal && !ask->external);
	/* a session over the addresses that the file has */
	if (ask && ask->session && IS_IPADDR_V4(&address) != (ask->session == AF_INET))
		str2ipaddr(ask->session == AF_INET ? "198.18.0.2" : "2001:db8:18::2", &address);
	peer->bgp = &bgp;
	peer->connection = &connections[at];
	connections[at].peer = peer;
	peer->host = (char *)(at == 1 ? "sender" : "receiver");
	peer->local_as = bgp.as;
	peer->as = internal ? bgp.as : 65001 + at;
	peer->sort = internal ? BGP_PEER_IBGP : BGP_PEER_EBGP;
	peer->conf_if = (char *)neighbor->interface;
	groups[at - 1].name = (char *)neighbor->group;
	peer->group = neighbor->group ? &groups[at - 1] : NULL;
	memset(&remotes[at], 0, sizeof(remotes[at]));
	memset(&locals[at], 0, sizeof(locals[at]));
	if (IS_IPADDR_V4(&address)) {
		remotes[at].sin.sin_family = AF_INET;
		remotes[at].sin.sin_addr = address.ipaddr_v4;
		str2sockunion("192.0.2.254", &locals[at]);
	} else {
		remotes[at].sin6.sin6_family = AF_INET6;
		remotes[at].sin6.sin6_addr = address.ipaddr_v6;
		str2sockunion("2001:db8:1::fe", &locals[at]);
	}
	connections[at].su = remotes[at];
	connections[at].su_remote = &remotes[at];
	connections[at].su_local = &locals[at];
	peer->nexthop.v4.s_addr = htonl(0xc00002fe);
	inet_pton(AF_INET6, "2001:db8:1::fe", &peer->nexthop.v6_global);
	inet_pton(AF_INET6, "fe80::fe", &peer->nexthop.v6_local);
}

static void next_hop_be(const struct next_hop *hop, enum policy_family family)
{
	struct attr *attr = &route.attr;
	const bool evpn = family == POLICY_FAMILY_EVPN;

	if (is_unreachable(family))
		return;
	attr->nexthop = hop->ipv4;
	attr->mp_nexthop_len = hop->length;
	attr->mp_nexthop_global = hop->global;
	attr->mp_nexthop_local = hop->local;
	if (hop->length != BGP_ATTR_NHLEN_IPV6_GLOBAL &&
	    hop->length != BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL) {
		bgp_attr_set(attr, BGP_ATTR_NEXT_HOP);
		if (hop->length || evpn || is_vpn(family)) {
			attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
			attr->mp_nexthop_global_in = hop->ipv4;
		}
	}
	if (!is_vpn(family))
		return;
	if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4)
		attr->mp_nexthop_len = BGP_ATTR_NHLEN_VPNV4;
	else if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL)
		attr->mp_nexthop_len = BGP_ATTR_NHLEN_VPNV6_GLOBAL;
	else
		attr->mp_nexthop_len = BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL;
}

static void labels_be(const unsigned int *choice, enum policy_family family)
{
	const uint32_t first = choice[LABEL] ? numbers[choice[LABEL] - 1] : 100;
	struct bgp_labels *labels = &route.labels;
	const bool vni = family == POLICY_FAMILY_EVPN && choice[ENCAPSULATION] < 2;
	uint32_t both[2] = { first, choice[SECOND_LABEL] ? numbers[choice[SECOND_LABEL] - 1] : 0 };

	if (family < POLICY_FAMILY_IPV4_LABELED || family > POLICY_FAMILY_EVPN)
		return;
	labels->num_labels = choice[SECOND_LABEL] ? 2 : 1;
	for (unsigned int i = 0; i < labels->num_labels; i++)
		if (vni)
			vni2label(both[i] & 0xffffff, &labels->label[i]);
		else
			encode_label(both[i] & 0xfffff, &labels->label[i]);
	/* a label that came from a neighbor has the bit of a valid one */
	if (!vni && !choice[SECOND_LABEL])
		bgp_set_valid_label(&labels->label[0]);
	route.extra.labels = labels;
}

/* What the route has beside the attributes that every one has. */
static void evpn_be(const unsigned int *choice)
{
	/* as extended communities say it, the third has a SID and no such community */
	static const uint8_t types[] = { 0, BGP_ENCAP_TYPE_VXLAN, BGP_ENCAP_TYPE_MPLS, 0,
					 BGP_ENCAP_TYPE_SRV6 };
	const uint8_t type = types[choice[ENCAPSULATION]];
	struct bgp_attr_srv6_service *sid;
	struct ecommunity_val octets = {};
	struct ecommunity *ext;
	struct bgp_route_evpn *overlay;
	struct attr *attr = &route.attr;

	if (type || choice[ROUTER_MAC]) {
		ext = bgp_attr_get_ecommunity(attr) ? ecommunity_dup(bgp_attr_get_ecommunity(attr))
						    : ecommunity_new();
		if (type) {
			octets.val[0] = ECOMMUNITY_ENCODE_OPAQUE;
			octets.val[1] = ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP;
			octets.val[7] = type;
			ecommunity_add_val(ext, &octets, false, false);
		}
		if (choice[ROUTER_MAC]) {
			encode_rmac_extcomm(&octets, &macs[choice[ROUTER_MAC] - 1]);
			ecommunity_add_val(ext, &octets, true, true);
		}
		if (bgp_attr_get_ecommunity(attr)) {
			struct ecommunity *was = bgp_attr_get_ecommunity(attr);

			ecommunity_free(&was);
		}
		bgp_attr_set_ecommunity(attr, ext);
	}
	/* the fields that the receipt reads out of them */
	if (bgp_attr_get_ecommunity(attr))
		bgp_attr_ecommunity_changed(attr, NULL);
	if (choice[ENCAPSULATION] == 3) {
		sid = XCALLOC(MTYPE_BGP_SRV6_SERVICE, sizeof(*sid));
		bgp_attr_set_srv6_l3service(attr, sid);
	}
	if (choice[GATEWAY]) {
		overlay = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*overlay));
		overlay->type = choice[GATEWAY] == 1 ? OVERLAY_INDEX_ESI : OVERLAY_INDEX_GATEWAY_IP;
		if (choice[GATEWAY] == 1)
			overlay->eth_s_id.val[0] = 1;
		else
			overlay->gw_ip = gateways[choice[GATEWAY] - 2];
		bgp_attr_set_evpn_overlay(attr, overlay);
	}
}

static void attr_be(const struct old_new_ask *ask, const unsigned int *choice)
{
	struct attr *attr = &route.attr;

	memset(attr, 0, sizeof(*attr));
	attr->origin = choice[ORIGIN];
	bgp_attr_set(attr, BGP_ATTR_ORIGIN);
	attr->aspath = aspath_intern(aspath_dup(as_paths[choice[AS_PATH]]));
	bgp_attr_set(attr, BGP_ATTR_AS_PATH);
	next_hop_be(is_ipv6(ask->family) ? &next_hops6[choice[NEXT_HOP]]
					 : &next_hops4[choice[NEXT_HOP]],
		    path_family(ask));
	if (communities[choice[COMMUNITY]])
		bgp_attr_set_community(attr, community_dup(communities[choice[COMMUNITY]]));
	if (large_communities[choice[LARGE_COMMUNITY]])
		bgp_attr_set_lcommunity(attr,
					lcommunity_dup(large_communities[choice[LARGE_COMMUNITY]]));
	if (ext_communities[choice[EXT_COMMUNITY]])
		bgp_attr_set_ecommunity(attr,
					ecommunity_dup(ext_communities[choice[EXT_COMMUNITY]]));
	if (choice[MED])
		bgp_attr_set_med(attr, numbers[choice[MED] - 1]);
	attr->local_pref = choice[LOCAL_PREF] ? numbers[choice[LOCAL_PREF] - 1] : 0;
	if (choice[LOCAL_PREF])
		bgp_attr_set(attr, BGP_ATTR_LOCAL_PREF);
	attr->weight = choice[WEIGHT] ? numbers[choice[WEIGHT] - 1] : 0;
	attr->tag = choice[TAG] ? numbers[choice[TAG] - 1] : 0;
	if (choice[AIGP])
		bgp_attr_set_aigp_metric(attr, numbers[choice[AIGP] - 1]);
	attr->label = MPLS_INVALID_LABEL;
	attr->label_index = BGP_INVALID_LABEL_INDEX;
	if (choice[LABEL_INDEX]) {
		attr->label_index = numbers[choice[LABEL_INDEX] - 1];
		bgp_attr_set(attr, BGP_ATTR_PREFIX_SID);
	}
	if (choice[INTERFACE] > 1)
		attr->nh_ifindex = interfaces[choice[INTERFACE] - 2]->ifindex;
	else
		attr->nh_ifindex = choice[INTERFACE] ? 9999 : 0;
	if (choice[AGGREGATOR]) {
		bgp_attr_set(attr, BGP_ATTR_AGGREGATOR);
		attr->aggregator_as = 64990;
		attr->aggregator_addr.s_addr = htonl(0xc6336401);
		if (choice[AGGREGATOR] == 2)
			bgp_attr_set(attr, BGP_ATTR_ATOMIC_AGGREGATE);
	}
	if (choice[REFLECTED])
		bgp_attr_set_originator_id(attr, (struct in_addr){ htonl(0xc6336402) });
	attr->distance = choice[DISTANCE] ? 77 : 0;
	if (choice[D_PATH])
		bgp_attr_set_dpath(attr, bgp_dpath_wire_prepend(NULL, &domain));
	/* a route to redistribute that has neither an address nor an interface is one to nowhere */
	if (ask->place == POLICY_PLACE_REDISTRIBUTE && !attr->nh_ifindex &&
	    !attr->nexthop.s_addr && IN6_IS_ADDR_UNSPECIFIED(&attr->mp_nexthop_global))
		attr->nh_type = NEXTHOP_TYPE_BLACKHOLE;
	evpn_be(choice);
}

static void route_be(const struct old_new_ask *ask, const unsigned int *choice)
{
	static const uint8_t protocols[] = { ZEBRA_ROUTE_BGP,	  ZEBRA_ROUTE_STATIC,
					     ZEBRA_ROUTE_CONNECT, ZEBRA_ROUTE_KERNEL,
					     ZEBRA_ROUTE_OSPF,	  ZEBRA_ROUTE_OSPF6,
					     ZEBRA_ROUTE_ISIS,	  ZEBRA_ROUTE_PIM };
	const afi_t afi = bound_in[ask->family].afi;
	/* a labeled route stands in the table of the others */
	const safi_t safi = bound_in[ask->family].safi == SAFI_LABELED_UNICAST
				    ? SAFI_UNICAST
				    : bound_in[path_family(ask)].safi;
	const struct neighbor *from = &neighbors[choice[SENDER]];

	memset(&route, 0, sizeof(route));
	route.prefix = prefixes[ask->family][choice[PREFIX]];
	if (!tables[afi][safi])
		tables[afi][safi] = is_vpn(path_family(ask)) || ask->family == POLICY_FAMILY_EVPN
					    ? bgp_rd_root_init(&bgp, afi, safi)
					    : bgp_table_init(&bgp, afi, safi);
	route.dest = bgp_afi_node_get(tables[afi][safi], afi, safi, &route.prefix,
				      &distinguishers[choice[DISTINGUISHER]]);
	attr_be(ask, choice);
	labels_be(choice, path_family(ask));

	neighbor_be(&sender, 1, from, is_receipt(ask->place) ? ask : NULL);
	neighbor_be(&receiver, 2, &neighbors[choice[RECEIVER]],
		    is_sending(ask->place) ? ask : NULL);
	sender.rtt = choice[ROUND_TRIP] ? numbers[choice[ROUND_TRIP] - 1] : 0;
	receiver.rtt = sender.rtt;
	validation = choice[VALIDATION];
	path_validation = choice[PATH_VALIDATION];

	route.path.net = route.dest;
	route.path.peer = from->self && !is_receipt(ask->place) ? &self : &sender;
	route.path.extra = &route.extra;
	route.path.type = protocols[choice[PROTOCOL]];
	route.path.sub_type = from->self ? BGP_ROUTE_STATIC : BGP_ROUTE_NORMAL;
	if (choice[SOURCE_VRF]) {
		route.leak.bgp_orig = instances[choice[SOURCE_VRF] - 1];
		route.extra.vrfleak = &route.leak;
		route.path.sub_type = BGP_ROUTE_IMPORTED;
	}
	if (ask->family == POLICY_FAMILY_EVPN)
		route.extra.evpn = &route.evpn;
	if (choice[IGP_METRIC]) {
		next_hop_entry.metric = numbers[choice[IGP_METRIC] - 1];
		SET_FLAG(next_hop_entry.flags, BGP_NEXTHOP_VALID);
		route.path.nexthop = &next_hop_entry;
	}
	bgp_path_info_attr_init(&route.path, &route.attr);
}

static void route_drop(void)
{
	/* the path is interned, all other parts are the route's own */
	aspath_unintern(&route.attr.aspath);
	bgp_attr_flush(&route.attr);
	bgp_dest_unlock_node(route.dest);
}

/* ---- the question ---- */

/* What one side is given: the object it reads and the one it writes. */
struct side {
	struct bgp_policy_object match;
	struct bgp_policy_object set;
	bool two;
	/* the next hop that a leak gives others */
	struct prefix hop;
	/* what set became, in the table of all attributes */
	struct attr *interned;
	/* what set is a copy of, whose parts it names */
	struct attr *mapped;
};

/* As the place asks today. The peer whose rmap_type is set, NULL for none. */
static struct peer *side_be(struct side *side, const struct old_new_ask *ask,
			    const unsigned int *choice, uint8_t *type)
{
	struct bgp_policy_object *set = &side->set;
	struct bgp_path_info *path = &route.path;

	memset(side, 0, sizeof(*side));
	switch (ask->place) {
	case POLICY_PLACE_IMPORT:
	case POLICY_PLACE_ALLOW_OWN_AS:
		bgp_policy_object_make(set, route.dest, NULL, &sender, NULL, &route.attr);
		set->extra.labels = route.extra.labels;
		*type = ask->place == POLICY_PLACE_IMPORT ? PEER_RMAP_TYPE_IN
							  : PEER_RMAP_TYPE_ALLOWAS_IN;
		return &sender;
	case POLICY_PLACE_EXPORT:
	case POLICY_PLACE_UNSUPPRESS:
		bgp_policy_object_make(set, route.dest, path, &receiver, path->peer, &route.attr);
		*type = PEER_RMAP_TYPE_OUT;
		return &receiver;
	case POLICY_PLACE_ADVERTISE:
		side->two = true;
		bgp_policy_object_make(&side->match, route.dest, path, path->peer, NULL,
				       path->attr);
		bgp_policy_object_make(set, route.dest, path, &receiver, path->peer, &route.attr);
		*type = PEER_RMAP_TYPE_OUT;
		return &receiver;
	case POLICY_PLACE_CONDITION:
	case POLICY_PLACE_RIB:
		bgp_policy_object_make(set, route.dest, path, path->peer, NULL, path->attr);
		return NULL;
	case POLICY_PLACE_DEFAULT_ORIGINATE:
		*type = PEER_RMAP_TYPE_DEFAULT;
		bgp_policy_object_make(set, NULL, NULL, &self, NULL, &route.attr);
		if (choice[WAY] == 0) {
			side->two = true;
			bgp_policy_object_make(&side->match, route.dest, path, path->peer, NULL,
					       path->attr);
		}
		return &self;
	case POLICY_PLACE_NETWORK:
	case POLICY_PLACE_VPN_STATIC:
	case POLICY_PLACE_AGGREGATE:
	case POLICY_PLACE_REDISTRIBUTE:
		bgp_policy_object_make(set, NULL, NULL, &self, NULL, &route.attr);
		*type = ask->place == POLICY_PLACE_AGGREGATE	  ? PEER_RMAP_TYPE_AGGREGATE
			: ask->place == POLICY_PLACE_REDISTRIBUTE ? PEER_RMAP_TYPE_REDISTRIBUTE
								  : PEER_RMAP_TYPE_NETWORK;
		if (ask->place == POLICY_PLACE_REDISTRIBUTE)
			set->path.type = path->type;
		return &self;
	case POLICY_PLACE_SUPPRESS:
	case POLICY_PLACE_SRV6_SID: {
		struct attr empty = { .aspath = route.attr.aspath };

		bgp_policy_object_make(set, route.dest, path, &self, NULL,
				       ask->place == POLICY_PLACE_SUPPRESS ? &empty : path->attr);
		if (ask->place == POLICY_PLACE_SRV6_SID)
			return NULL;
		*type = PEER_RMAP_TYPE_AGGREGATE;
		return &self;
	}
	case POLICY_PLACE_LEAK_IMPORT:
	case POLICY_PLACE_LEAK_EXPORT:
		bgp_policy_object_make(set, route.dest, path, path->peer, NULL, &route.attr);
		return NULL;
	case POLICY_PLACE_TENANT_EXPORT:
		bgp_policy_object_make(set, route.dest, path, path->peer, NULL, path->attr);
		route.type5.from_path = true;
		set->evpn.type5 = &route.type5;
		set->extra.evpn = &set->evpn;
		return NULL;
	case POLICY_PLACE_INSTALL_FILTER:
	case POLICY_PLACE_NEXT_HOP_FILTER:
	case POLICY_PLACE_KERNEL_IMPORT:
	case POLICY_PLACE_OSPF_REDISTRIBUTE:
	case POLICY_PLACE_OSPF_DEFAULT:
	case POLICY_PLACE_OSPF6_REDISTRIBUTE:
	case POLICY_PLACE_ISIS_REDISTRIBUTE:
	case POLICY_PLACE_MULTICAST_FILTER:
	case POLICY_PLACE_END:
		assert(!"no place of bgpd");
	}
	return NULL;
}

/*
 * The function of the place. What it gives back is in set.attr and in the color,
 * as in the object that a route-map set.
 */
static bool place_ask(struct side *side, const struct old_new_ask *ask, const unsigned int *choice,
		      const struct policy_chain *chain, struct policy_result *result)
{
	const afi_t afi = bound_in[ask->family].afi;
	const safi_t safi = bound_in[ask->family].safi;
	struct attr *attr = &side->set.attr, told;
	uint32_t *color = &side->set.extra.srte_color;
	const struct bgp_path_info *path = &route.path;
	bool accept;

	memset(side, 0, sizeof(*side));
	bgp_attr_working_copy(attr, &route.attr);
	bgp_path_info_attr_init(&side->set.path, attr);
	switch (ask->place) {
	case POLICY_PLACE_IMPORT:
		return bgp_policy_ask_import(chain, afi, safi, &sender, route.dest,
					     route.extra.labels, attr, color);
	case POLICY_PLACE_ALLOW_OWN_AS:
		return bgp_policy_ask_own_as(chain, afi, safi, &sender, route.dest,
					     route.extra.labels, &route.attr);
	case POLICY_PLACE_EXPORT:
	case POLICY_PLACE_UNSUPPRESS:
		return bgp_policy_ask_export(chain, afi, safi, &receiver, path->peer, route.dest,
					     path, false, attr);
	case POLICY_PLACE_ADVERTISE:
		return bgp_policy_ask_advertise(chain, afi, safi, &receiver, path->peer,
						route.dest, path, attr);
	case POLICY_PLACE_CONDITION:
		return bgp_policy_ask_path(chain, afi, safi, route.dest, path);
	case POLICY_PLACE_RIB:
		accept = bgp_policy_ask_rib(chain, afi, safi, path, &told);
		bgp_attr_working_copy_drop(attr);
		bgp_attr_working_copy(attr, &told);
		return accept;
	case POLICY_PLACE_DEFAULT_ORIGINATE:
		if (choice[WAY])
			return bgp_policy_ask_made(chain, afi, safi, &bgp, &route.prefix, 0, attr,
						   NULL);
		bgp_attr_working_copy_drop(attr);
		return bgp_policy_ask_default(chain, afi, safi, &bgp, route.dest, path,
					      &route.attr, attr, result);
	case POLICY_PLACE_NETWORK:
	case POLICY_PLACE_VPN_STATIC:
		return bgp_policy_ask_made(chain, afi, safi, &bgp, &route.prefix, 0, attr, color);
	case POLICY_PLACE_AGGREGATE:
		return bgp_policy_ask_made(chain, afi, safi, &bgp, &route.prefix, 0, attr, NULL);
	case POLICY_PLACE_REDISTRIBUTE:
		return bgp_policy_ask_made(chain, afi, safi, &bgp, &route.prefix, path->type, attr,
					   color);
	case POLICY_PLACE_SUPPRESS:
		return bgp_policy_ask_suppress(chain, afi, safi, &bgp, path);
	case POLICY_PLACE_SRV6_SID:
		return bgp_policy_ask_srv6_sid(chain, afi, safi, &bgp, route.dest, path);
	case POLICY_PLACE_LEAK_IMPORT:
	case POLICY_PLACE_LEAK_EXPORT:
		return bgp_policy_ask_leak(chain, afi, safi, path->peer, path, attr, &side->hop,
					   color);
	case POLICY_PLACE_TENANT_EXPORT:
		accept = bgp_policy_ask_tenant_export(chain, afi, safi, &bgp, &route.prefix,
						      route.dest, path, &route.attr, &side->mapped);
		if (side->mapped) {
			bgp_attr_working_copy_drop(attr);
			bgp_attr_working_copy(attr, side->mapped);
		}
		return accept;
	case POLICY_PLACE_INSTALL_FILTER:
	case POLICY_PLACE_NEXT_HOP_FILTER:
	case POLICY_PLACE_KERNEL_IMPORT:
	case POLICY_PLACE_OSPF_REDISTRIBUTE:
	case POLICY_PLACE_OSPF_DEFAULT:
	case POLICY_PLACE_OSPF6_REDISTRIBUTE:
	case POLICY_PLACE_ISIS_REDISTRIBUTE:
	case POLICY_PLACE_MULTICAST_FILTER:
	case POLICY_PLACE_END:
		assert(!"no place of bgpd");
	}
	return false;
}

/* What the place makes of the route-map's answer, which the functions above have in them. */
static void place_take(struct side *side, const struct old_new_ask *ask)
{
	struct attr *attr = &side->set.attr;
	struct attr told;

	if (ask->place == POLICY_PLACE_RIB) {
		told = *route.path.attr;
		bgp_attr_next_hop_copy(&told, attr);
		if (bgp_attr_exists(attr, BGP_ATTR_MULTI_EXIT_DISC))
			bgp_attr_set_med(&told, attr->med);
		told.tag = attr->tag;
		bgp_attr_working_copy_drop(attr);
		bgp_attr_working_copy(attr, &told);
	}
	if (is_leak(ask->place)) {
		bgp_attr_next_hop_given(attr, route.prefix.family, &side->hop);
		if (side->hop.family == AF_UNSPEC)
			bgp_attr_next_hop_copy(attr, &route.attr);
		else
			bgp_attr_next_hop_set(attr, &side->hop, route.prefix.family);
	}
	/* an aggregate, a sent route and one for zebra have no color of a policy */
	if (ask->place != POLICY_PLACE_IMPORT && ask->place != POLICY_PLACE_NETWORK &&
	    ask->place != POLICY_PLACE_VPN_STATIC && ask->place != POLICY_PLACE_REDISTRIBUTE &&
	    !is_leak(ask->place))
		side->set.extra.srte_color = 0;
}

static void side_drop(struct side *side)
{
	/* an interned attribute has its parts, the drop leaves those */
	bgp_policy_object_drop(&side->set);
	if (side->interned)
		bgp_attr_unintern(&side->interned);
	if (side->mapped)
		bgp_attr_unintern(&side->mapped);
	if (side->two)
		bgp_policy_object_drop(&side->match);
}

static void side_lines(struct lines *lines, const struct side *side)
{
	const struct attr *attr = &side->set.attr;
	const struct bgp_route_evpn *overlay = bgp_attr_get_evpn_overlay(attr);
	struct community *community = bgp_attr_get_community(attr);
	struct lcommunity *large = bgp_attr_get_lcommunity(attr);
	struct ecommunity *ext = bgp_attr_get_ecommunity(attr);
	char *text;

	line_add(lines, "flags %#" PRIx64 " changed %#x", attr->flag, attr->rmap_change_flags);
	line_add(lines, "as-path '%s'", aspath_print(attr->aspath));
	line_add(lines, "community '%s'", community ? community_str(community, false) : "-");
	line_add(lines, "large '%s'", large ? lcommunity_str(large, false) : "-");
	text = ext ? ecommunity_ecom2str(ext, ECOMMUNITY_FORMAT_ROUTE_MAP, 0) : NULL;
	line_add(lines, "extended '%s'", text ?: "-");
	if (text)
		ecommunity_strfree(&text);
	line_add(lines, "origin %u med %u local-pref %u weight %u tag %u", attr->origin, attr->med,
		 attr->local_pref, attr->weight, attr->tag);
	line_add(lines, "next hop %pI4 length %u global %pI6 local %pI6 vpn %pI4 flags %#x type %u",
		 &attr->nexthop, attr->mp_nexthop_len, &attr->mp_nexthop_global,
		 &attr->mp_nexthop_local, &attr->mp_nexthop_global_in, attr->nh_flags,
		 attr->nh_type);
	line_add(lines, "interface %u aigp %" PRIu64 " distance %u table %u label-index %u",
		 attr->nh_ifindex, bgp_attr_get_aigp_metric(attr), attr->distance,
		 attr->rmap_table_id, attr->label_index);
	line_add(lines, "aggregator %u %pI4 originator %pI4", attr->aggregator_as,
		 &attr->aggregator_addr, &attr->originator_id);
	line_add(lines, "gateway %pIA rmac %pEA evpn %#x mobility %u",
		 overlay ? &overlay->gw_ip : &(struct ipaddr){}, bgp_attr_get_rmac(attr),
		 bgp_attr_get_evpn_flags(attr), bgp_attr_get_mm_seqnum(attr));
	line_add(lines, "color %u", side->set.extra.srte_color);
}

static void lines_drop(struct lines *lines)
{
	char *text = lines_end(lines);

	darr_free(text);
}

static void sides_tell(const struct old_new_ask *ask, const struct side *old,
		       const struct side *new)
{
	struct lines route_lines = {}, one = {}, two = {};
	struct side plain = {};

	printfrr("      route %pFX from %s %pSU%s%s sort %u to %pSU sort %u type %u vrf %s rpki %d labels %u %u\n",
		 &route.prefix, route.path.peer->host, route.path.peer->connection->su_remote,
		 route.path.peer->conf_if ? " on " : "", route.path.peer->conf_if ?: "",
		 route.path.peer->sort, receiver.connection->su_remote, receiver.sort,
		 route.path.type,
		 route.extra.vrfleak ? route.leak.bgp_orig->name ?: "default" : "-", validation,
		 route.labels.num_labels, route.labels.label[0]);
	plain.set.attr = route.attr;
	side_lines(&route_lines, &plain);
	side_lines(&one, old);
	side_lines(&two, new);
	for (unsigned int i = 0; i < darr_len(route_lines.text); i++)
		if (!strmatch(one.text[i], two.text[i]))
			printfrr("      %s\n        old %s\n        new %s\n", route_lines.text[i],
				 one.text[i], two.text[i]);
	lines_drop(&route_lines);
	lines_drop(&one);
	lines_drop(&two);
}

/* Where the packets of a neighbor go, as it is told, and as this router sends them itself. */
struct told {
	struct bgp_next_hop_sent sent;
	afi_t afi;
	uint8_t length;
	struct in_addr ipv4;
	struct in6_addr global;
	struct in6_addr local;
};

/*
 * What becomes of the next hop of attr: an address that the field has and that
 * is not sent, because that of the session is, says nothing.
 */
static struct told told_of(const struct old_new_ask *ask, const struct attr *attr, struct peer *to)
{
	const afi_t afi = bound_in[ask->family].afi;
	const safi_t safi = bound_in[ask->family].safi;
	struct bgp_rmap *out = &to->filter[afi][safi].map[RMAP_OUT];
	struct bgp_next_hop_field field;
	struct told told;

	/* the policy of an eBGP neighbor has a word about its next hop */
	if (is_sending(ask->place) && (!out->name || !strmatch(out->name, ask->map)))
		bgp_rmap_bind(out, ask->map);
	field = bgp_next_hop_field_of(attr, to, afi, safi);
	memset(&told, 0, sizeof(told));
	told.sent = bgp_next_hop_sent(to, afi, safi, &field);
	told.afi = field.afi;
	told.length = field.length;
	if (!told.sent.session) {
		told.ipv4 = field.ipv4;
		told.global = field.global;
	}
	if (!told.sent.session_local)
		told.local = field.local;
	return told;
}

/*
 * The next hop of a route that this router has, or gives to zebra. The link is
 * read for a link-local address alone (bgp_path_way()).
 */
static void next_hop_used(const struct attr *attr, struct ipaddr used[2], ifindex_t links[2])
{
	memset(used, 0, 2 * sizeof(*used));
	memset(links, 0, 2 * sizeof(*links));
	if (BGP_ATTR_NEXTHOP_AFI_IP6(attr)) {
		SET_IPADDR_V6(&used[0]);
		used[0].ipaddr_v6 = attr->mp_nexthop_global;
		if (IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_global))
			links[0] = attr->nh_ifindex;
		if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL ||
		    attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) {
			SET_IPADDR_V6(&used[1]);
			used[1].ipaddr_v6 = attr->mp_nexthop_local;
			links[1] = attr->nh_lla_ifindex;
		}
		return;
	}
	SET_IPADDR_V4(&used[0]);
	used[0].ipaddr_v4 = attr->nexthop;
}

/* True when both next hops are the same for whoever reads them, and none is left of either then. */
static bool next_hops_same(const struct old_new_ask *ask, struct attr *old, struct attr *new)
{
	struct attr *both[] = { old, new };
	struct ipaddr used[2][2];
	ifindex_t links[2][2];
	struct told one, two;

	next_hop_used(old, used[0], links[0]);
	next_hop_used(new, used[1], links[1]);
	if (!is_sending(ask->place) && (memcmp(used[0], used[1], sizeof(used[0])) ||
					memcmp(links[0], links[1], sizeof(links[0]))))
		return false;
	one = told_of(ask, old, &receiver);
	two = told_of(ask, new, &receiver);
	if (memcmp(&one, &two, sizeof(one)))
		return false;
	for (size_t i = 0; i < array_size(both); i++) {
		both[i]->nexthop.s_addr = INADDR_ANY;
		both[i]->mp_nexthop_global_in.s_addr = INADDR_ANY;
		both[i]->mp_nexthop_len = 0;
		both[i]->nh_ifindex = both[i]->nh_lla_ifindex = 0;
		memset(&both[i]->mp_nexthop_global, 0, sizeof(both[i]->mp_nexthop_global));
		memset(&both[i]->mp_nexthop_local, 0, sizeof(both[i]->mp_nexthop_local));
	}
	return true;
}

/* Extended communities are a set, and the order in which they were added says nothing. */
static void ext_communities_order(struct attr *attr)
{
	struct ecommunity *was = bgp_attr_get_ecommunity(attr);

	if (!was || was->refcnt)
		return;
	bgp_attr_set_ecommunity(attr, ecommunity_uniq_sort(was));
	ecommunity_free(&was);
}

/* ---- the differences that are meant ---- */

/* The rule counted 0 as none and began at the default of the instance. */
static struct old_new_meant local_preference_0 = { "a sum from the local preference 0 of a route" };

/* The route-map saw no next hop there. */
static struct old_new_meant mapped_next_hop = {
	"a condition on the next hop, for a route that has it in the mapped form"
};
/* The rule took a route to an IPv6 next hop without an interface for one to nowhere. */
static struct old_new_meant no_blackhole = {
	"a route to redistribute by an IPv6 next hop, which is not to nowhere"
};
/* The rule left the fields that the receipt read out of them. */
static struct old_new_meant communities_read = {
	"what is read out of extended communities that changed"
};

/*
 * The length 4 went with the address, and by it bgp_pbr.c left a redirect that
 * stands behind one to an IPv4 address without its own address.
 */
static struct old_new_meant ipv4_hop_of_an_ipv6_rule = {
	"an IPv4 next hop on an IPv6 flowspec rule, which sent a redirect to nowhere"
};
/* The announcement clears the flag, and nothing reads it before. */
static struct old_new_meant unchanged_rule = {
	"the word unchanged at the import of a flowspec rule, which nobody reads"
};

static struct old_new_meant *const all_meant[] = {
	&local_preference_0, &mapped_next_hop,		&no_blackhole,
	&communities_read,   &ipv4_hop_of_an_ipv6_rule, &unchanged_rule
};

static bool has_encapsulation(const struct attr *attr)
{
	const struct ecommunity *values = bgp_attr_get_ecommunity(attr);

	for (uint32_t i = 0; values && i < values->size; i++)
		if (values->val[i * ECOMMUNITY_SIZE] == ECOMMUNITY_ENCODE_OPAQUE &&
		    values->val[i * ECOMMUNITY_SIZE + 1] == ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP)
			return true;
	return false;
}

/*
 * Whether an entry read what one before it left in another way: the local
 * preference that began at 0, or the encapsulation of communities that are gone.
 */
static bool verdict_meant(const struct attr *old, const struct attr *new)
{
	if (!route.attr.local_pref && bgp_attr_exists(&route.attr, BGP_ATTR_LOCAL_PREF) &&
	    old->local_pref != new->local_pref) {
		local_preference_0.routes++;
		return true;
	}
	if (has_encapsulation(&route.attr) && old->encap_tunneltype != new->encap_tunneltype) {
		communities_read.routes++;
		return true;
	}
	return false;
}

/* They are taken away from the two attributes, any other one stays. */
static void meant_take(struct attr *old, struct attr *new)
{
	if (old->local_pref != new->local_pref && !route.attr.local_pref &&
	    bgp_attr_exists(&route.attr, BGP_ATTR_LOCAL_PREF)) {
		local_preference_0.routes++;
		old->local_pref = new->local_pref;
	}
	if (memcmp(bgp_attr_get_rmac(old), bgp_attr_get_rmac(new), sizeof(struct ethaddr)) ||
	    bgp_attr_get_evpn_flags(old) != bgp_attr_get_evpn_flags(new) ||
	    bgp_attr_get_mm_seqnum(old) != bgp_attr_get_mm_seqnum(new) ||
	    old->encap_tunneltype != new->encap_tunneltype) {
		communities_read.routes++;
		bgp_attr_ecommunity_changed(old, bgp_attr_get_ecommunity(&route.attr));
		/* without the community it depends on what else was there in between */
		if (has_encapsulation(&route.attr) && !has_encapsulation(new))
			old->encap_tunneltype = new->encap_tunneltype;
	}
}

/* The two of a flowspec rule, each by the one mark that the route-map left. */
static void rules_meant_take(const struct old_new_ask *ask, struct attr *old, struct attr *new)
{
	const uint32_t unchanged = BATTR_RMAP_NEXTHOP_UNCHANGED;

	if (!is_flowspec(ask->family) || !is_receipt(ask->place))
		return;
	if (CHECK_FLAG(old->rmap_change_flags, unchanged) &&
	    !CHECK_FLAG(new->rmap_change_flags, unchanged)) {
		unchanged_rule.routes++;
		UNSET_FLAG(old->rmap_change_flags, unchanged);
	}
	if (is_ipv6(ask->family) && old->nexthop.s_addr != route.attr.nexthop.s_addr &&
	    new->nexthop.s_addr == route.attr.nexthop.s_addr) {
		ipv4_hop_of_an_ipv6_rule.routes++;
		old->nexthop = new->nexthop;
		old->mp_nexthop_global_in = new->mp_nexthop_global_in;
		COND_FLAG(old->flag, ATTR_FLAG_BIT(BGP_ATTR_NEXT_HOP),
			  bgp_attr_exists(new, BGP_ATTR_NEXT_HOP));
		UNSET_FLAG(old->rmap_change_flags, BATTR_RMAP_IPV4_NHOP_CHANGED);
		if (old->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4)
			old->mp_nexthop_len = new->mp_nexthop_len;
	}
}

/* The attribute of each is as good as the other one: they are one in the table of all. */
static bool sides_same(const struct old_new_ask *ask, struct side *old, struct side *new)
{
	struct side *const both[] = { old, new };

	if (old->set.extra.srte_color != new->set.extra.srte_color ||
	    old->set.attr.label != new->set.attr.label || prefix_cmp(&old->hop, &new->hop))
		return false;
	/* the label of the route goes out in place of the one of this router */
	if (CHECK_FLAG(new->set.attr.rmap_change_flags, BATTR_RMAP_LABEL_RECEIVED) &&
	    is_vpn(ask->family) && is_sending(ask->place))
		return false;
	UNSET_FLAG(new->set.attr.rmap_change_flags, BATTR_RMAP_LABEL_RECEIVED);
	rules_meant_take(ask, &old->set.attr, &new->set.attr);
	if (!next_hops_same(ask, &old->set.attr, &new->set.attr))
		return false;
	ext_communities_order(&old->set.attr);
	ext_communities_order(&new->set.attr);
	meant_take(&old->set.attr, &new->set.attr);
	for (size_t i = 0; i < array_size(both); i++) {
		/* the next hop of a policy is read where it goes to a neighbor or another table */
		if (!is_sending(ask->place) && !is_leak(ask->place) &&
		    ask->place != POLICY_PLACE_DEFAULT_ORIGINATE)
			UNSET_FLAG(both[i]->set.attr.rmap_change_flags, BATTR_RMAP_OF_A_NEXT_HOP);
		/* an external neighbor is not told the local preference */
		if (is_sending(ask->place) && receiver.sort == BGP_PEER_EBGP) {
			both[i]->set.attr.local_pref = 0;
			bgp_attr_unset(&both[i]->set.attr, BGP_ATTR_LOCAL_PREF);
		}
	}
	old->interned = bgp_attr_intern(&old->set.attr);
	new->interned = bgp_attr_intern(&new->set.attr);
	return old->interned == new->interned;
}

/*
 * Two verdicts that differ: whether an entry read what one before it left, in
 * the object as the place shows it, which its function does not give back.
 */
static bool verdicts_meant(const struct old_new_ask *ask, const unsigned int *choice,
			   const struct side *old)
{
	struct policy_statement *chain[] = { ask->new };
	struct policy_route asked;
	struct side side;
	uint8_t type;
	bool meant;

	side_be(&side, ask, choice, &type);
	asked = (struct policy_route){ .family = ask->family,
				       .prefix = &route.prefix,
				       .match = side.two ? &side.match : &side.set,
				       .set = &side.set,
				       .ops = &bgp_policy_route_ops };
	policy_apply(chain, 1, &asked, NULL);
	meant = verdict_meant(&old->set.attr, &side.set.attr);
	side_drop(&side);
	return meant;
}

static bool route_ask(const struct old_new_ask *ask, const unsigned int *choice, bool tell,
		      struct old_new_answer *old, struct old_new_answer *new)
{
	const char *const name = ask->map;
	struct policy_chain *chain = policy_chain_hold_names(POLICY_STATEMENT, &name, 1);
	/* the entry counts where a default route takes the first of those that accept */
	const bool has_entry = ask->place == POLICY_PLACE_DEFAULT_ORIGINATE && !choice[WAY];
	struct policy_result result = {};
	struct side one, two;
	struct peer *peer;
	uint8_t type = 0;
	bool same = true;
	struct in6_addr hop;
	int entry;

	route_be(ask, choice);
	peer = side_be(&one, ask, choice, &type);
	if (peer)
		peer->rmap_type = type;
	old->accept = route_map_apply_ext(ask->old, &route.prefix,
					  one.two ? &one.match.path : &one.set.path, &one.set.path,
					  &entry) == RMAP_PERMITMATCH;
	/* 65536: the end of the map accepts behind an entry that goes on */
	old->entry = has_entry && old->accept && entry < 65536 ? entry : 0;
	if (peer)
		peer->rmap_type = 0;

	hop = route.attr.mp_nexthop_global;
	new->accept = place_ask(&two, ask, choice, chain, &result);
	new->entry = 0;
	if (has_entry && new->accept && result.decider == POLICY_DECIDER_ENTRY)
		new->entry = strtoul(policy_statement_entry_name(ask->new, result.entry), NULL, 10);
	if (old->accept != new->accept && IS_MAPPED_IPV6(&route.attr.mp_nexthop_global) &&
	    route.prefix.family != AF_INET6 && !tell) {
		mapped_next_hop.routes++;
		*old = *new;
		old->accept = new->accept = false;
	}

	if (old->accept != new->accept && !tell && verdicts_meant(ask, choice, &one))
		*old = *new = (struct old_new_answer){};
	if (old->accept)
		place_take(&one, ask);
	if (tell)
		sides_tell(ask, &one, &two);
	else if (old->accept && new->accept && !only_decides(ask->place))
		same = sides_same(ask, &one, &two);
	side_drop(&one);
	side_drop(&two);
	route_drop();
	policy_chain_release(chain);
	/* the entry behind it decides, or none */
	if (!tell && old->accept && !new->accept && ask->place == POLICY_PLACE_REDISTRIBUTE &&
	    (route.prefix.family == AF_INET) && !IN6_IS_ADDR_UNSPECIFIED(&hop) &&
	    choice[INTERFACE] == 0) {
		no_blackhole.routes++;
		old->accept = false;
		old->entry = 0;
	}
	return same;
}

/* ---- the questions without a route ---- */

static bool questions_ask(const struct old_new_ask *ask)
{
	struct policy_statement *chain[] = { ask->new };
	bool ok = true;

	if (ask->place == POLICY_PLACE_LEAK_EXPORT)
		ok &= bgp_route_map_has_extcommunity_rt(ask->old) ==
			      policy_chain_answer(chain, 1, POLICY_ASK_ROUTE_TARGET, ask->family) ||
		      fault("a route target");
	if (ask->place == POLICY_PLACE_DEFAULT_ORIGINATE)
		ok &= has_condition(ask->old) ==
			      policy_chain_answer(chain, 1, POLICY_ASK_CONDITION, ask->family) ||
		      fault("a condition");
	return ok;
}

/* ---- the module rpki, which is not there ---- */

static int rpki_status(struct peer *peer, struct attr *attr, const struct prefix *prefix)
{
	return validation;
}

static int aspa_status(struct peer *peer, struct attr *attr, int direction)
{
	return path_validation;
}

static enum route_map_cmd_result_t match_rpki(void *rule, const struct prefix *prefix, void *object)
{
	return validation == *(int *)rule ? RMAP_MATCH : RMAP_NOMATCH;
}

static void *match_rpki_compile(const char *arg)
{
	int *status = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(*status));

	*status = strmatch(arg, "valid")     ? RPKI_VALID
		  : strmatch(arg, "invalid") ? RPKI_INVALID
					     : RPKI_NOTFOUND;
	return status;
}

static void match_rpki_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd match_rpki_cmd = { "rpki", match_rpki, match_rpki_compile,
							  match_rpki_free };

/* "upstream valid" and the like: the state alone, the stand-in has one for both directions */
static enum route_map_cmd_result_t match_aspa(void *rule, const struct prefix *prefix, void *object)
{
	return path_validation == *(int *)rule ? RMAP_MATCH : RMAP_NOMATCH;
}

static void *match_aspa_compile(const char *arg)
{
	int *status = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(*status));

	*status = strstr(arg, "invalid") ? ASPA_INVALID
		  : strstr(arg, "valid") ? ASPA_VALID
					 : ASPA_UNKNOWN;
	return status;
}

static const struct route_map_rule_cmd match_aspa_cmd = { "aspa", match_aspa, match_aspa_compile,
							  match_rpki_free };

/* ---- */

static void values_next(const struct old_new_values *values)
{
	values_drop();
	values_begin(values);
}

/* The defaults that bgpd registers name leaves of it. */
OLD_NEW_SCHEMA(bgp_schema, "frr-bgp");
OLD_NEW_SCHEMA(zebra_clauses, "frr-zebra-route-map");
OLD_NEW_SCHEMA(ospf_clauses, "frr-ospf-route-map");
OLD_NEW_SCHEMA(ospf6_clauses, "frr-ospf6-route-map");
OLD_NEW_SCHEMA(pim_clauses, "frr-pim-route-map");

static const struct frr_yang_module_info *const modules[] = {
	&frr_vrf_info,	      &frr_filter_info, &frr_route_map_info, &frr_bgp_route_map_info,
	&frr_bgp_policy_info, &bgp_schema,	&zebra_clauses,	     &ospf_clauses,
	&ospf6_clauses,	      &pim_clauses,	&render_policy_info,
};

static const struct old_new_daemon daemon_bgp = {
	.policy = &bgp_policy_daemon,
	.modules = modules,
	.module_count = array_size(modules),
	.all_containers = true,
	.meant = all_meant,
	.meant_count = array_size(all_meant),
	.fields = FIELDS,
	.has = is_place,
	.begin = values_next,
	.count = field_count,
	.route = route_ask,
	.questions = questions_ask,
};

int main(void)
{
	master = event_master_create("test bgp policy old new");
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	/* cmd_init() begins the table of the objects anew */
	QOBJ_UNREG(bm);
	old_new_begin(master, &daemon_bgp);
	bgp_attr_init();
	bgp_labels_init();
	bgp_route_map_init();
	route_map_install_match(&match_rpki_cmd);
	route_map_install_match(&match_aspa_cmd);
	hook_register(bgp_rpki_prefix_status, rpki_status);
	hook_register(bgp_aspa_path_status, aspa_status);

	bgp.as = 65000;
	bgp.default_local_pref = 100;
	bgp.lb_ref_bw = 100;
	bgp.peer_self = &self;
	bgp_emptied_rd_tables_init(&bgp.emptied_rd_tables);
	bgp_scan_init(&bgp);
	self.bgp = &bgp;
	self.host = (char *)"self";
	self.connection = &connections[0];
	connections[0].peer = &self;
	connections[0].su_remote = &remotes[0];
	self.as = self.local_as = 65000;
	self.sort = BGP_PEER_IBGP;

	check("every route is decided and changed alike", old_new_run(&daemon_bgp));
	values_drop();
	bgp_rd_tables_release_fini(&bgp);
	old_new_end();
	return rows_failed;
}
