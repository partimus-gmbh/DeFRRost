// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The actions of a policy that write one field of a route: its numbers, the
 * labels of an EVPN route, the addresses of its next hop, its communities, the
 * front of its AS path and its link bandwidth.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "if.h"
#include "policy_community_set.h"
#include "policy_value_set.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_nexthop.h"

#include "tests/bgpd/test_bgp_policy_clauses.h"

#define DEFAULT_PREFERENCE 100
#define RTT		   7
#define IGP		   33
#define AIGP		   5000

/* The metric and the local preference: every operation, source and start. */
static bool counted(void)
{
	static const struct {
		const struct policy_action_type *type;
		bool preference;
		int sign;
	} actions[] = {
		{ &bgp_policy_set_metric, false, 0 },
		{ &bgp_policy_add_metric, false, 1 },
		{ &bgp_policy_subtract_metric, false, -1 },
		{ &bgp_policy_set_local_preference, true, 0 },
		{ &bgp_policy_add_local_preference, true, 1 },
		{ &bgp_policy_subtract_local_preference, true, -1 },
	};
	static const uint32_t fixed[] = { 0, 1, 50, UINT32_MAX };
	static const uint32_t sources[] = { RTT, IGP, AIGP };
	/* -1: the route has no such attribute */
	static struct bgp_nexthop_cache next_hop = { .flags = BGP_NEXTHOP_VALID, .metric = IGP };
	static const int64_t starts[] = { -1, 0, 50, UINT32_MAX };
	bool ok = true;

	for (size_t n = 0; n < array_size(actions) * array_size(starts) * 7; n++) {
		const size_t a = n % array_size(actions), rest = n / array_size(actions);
		const int64_t has = starts[rest % array_size(starts)];
		const unsigned int number = rest / array_size(starts);
		const uint32_t by = number < 4 ? fixed[number] : sources[number - 4];
		struct bgp_policy_number value = {
			.source = number < 4 ? BGP_POLICY_NUMBER_FIXED
					     : BGP_POLICY_NUMBER_ROUND_TRIP_TIME + number - 4,
			.number = number < 4 ? by : 0,
		};
		const bool preference = actions[a].preference;
		int64_t due = has >= 0 ? has : preference ? DEFAULT_PREFERENCE : 0;
		uint32_t got;
		bool there;

		route_new(KIND_IPV4, SAFI_UNICAST);
		route.stored.local_pref = 0;
		bgp_attr_unset(&route.stored, BGP_ATTR_LOCAL_PREF);
		if (has >= 0 && preference) {
			bgp_attr_set(&route.stored, BGP_ATTR_LOCAL_PREF);
			route.stored.local_pref = has;
		} else if (has >= 0) {
			bgp_attr_set_med(&route.stored, has);
		}
		bgp_attr_set_aigp_metric(&route.stored, AIGP);
		ask_receipt();
		route.obj.path.nexthop = &next_hop;
		change(actions[a].type, &value);
		due = actions[a].sign ? due + actions[a].sign * (int64_t)by : (int64_t)by;
		due = MAX(0, MIN(due, (int64_t)UINT32_MAX));
		got = preference ? route.working.local_pref : route.working.med;
		there = preference ? bgp_attr_exists(&route.working, BGP_ATTR_LOCAL_PREF)
				   : bgp_attr_exists(&route.working, BGP_ATTR_MULTI_EXIT_DISC);
		ok &= (got == due && there) ||
		      fault("%s, had %" PRId64 ", number %u of source %u: %u, not %" PRId64,
			    actions[a].type->name, has, by, value.source, got, due);
		ask_end();
		route_end();
	}
	return ok;
}

static bool fields(void)
{
	const uint32_t number = 201, incomplete = BGP_ORIGIN_INCOMPLETE;
	const struct in_addr router = { .s_addr = htonl(0xc0000263) };
	const struct bgp_policy_aggregator aggregator = { .as_number = 65099, .address = router };
	const uint32_t gre = ZEBRA_IF_GRE, gretap = ZEBRA_IF_GRETAP;
	bool ok = true;

	for (enum kind kind = 0; kind < KINDS; kind++) {
		const struct attr *attr = &route.working;

		route_new(kind, SAFI_UNICAST);
		ask_receipt();
		change(&bgp_policy_set_tag, &number);
		ok &= attr->tag == number || fault("tag %u", attr->tag);
		change(&bgp_policy_set_color, &number);
		ok &= route.obj.extra.srte_color == number || fault("color");
		change(&bgp_policy_set_weight, &number);
		ok &= attr->weight == number || fault("weight %u", attr->weight);
		change(&bgp_policy_set_distance, &number);
		ok &= attr->distance == number || fault("distance %u", attr->distance);
		change(&bgp_policy_set_table, &number);
		ok &= attr->rmap_table_id == number || fault("table %u", attr->rmap_table_id);
		change(&bgp_policy_set_origin, &incomplete);
		ok &= attr->origin == incomplete || fault("origin %u", attr->origin);
		change(&bgp_policy_set_originator_id, &router);
		ok &= (bgp_attr_exists(attr, BGP_ATTR_ORIGINATOR_ID) &&
		       IPV4_ADDR_SAME(&attr->originator_id, &router)) ||
		      fault("originator ID");
		change(&bgp_policy_set_label_index, &number);
		ok &= (bgp_attr_exists(attr, BGP_ATTR_PREFIX_SID) && attr->label_index == number) ||
		      fault("label index");
		ok &= !bgp_attr_exists(attr, BGP_ATTR_ATOMIC_AGGREGATE);
		change(&bgp_policy_set_atomic_aggregate, NULL);
		ok &= bgp_attr_exists(attr, BGP_ATTR_ATOMIC_AGGREGATE) || fault("atomic aggregate");
		change(&bgp_policy_set_aggregator, &aggregator);
		ok &= (bgp_attr_exists(attr, BGP_ATTR_AGGREGATOR) &&
		       attr->aggregator_as == aggregator.as_number &&
		       IPV4_ADDR_SAME(&attr->aggregator_addr, &router)) ||
		      fault("aggregator");
		/* the last one alone */
		for (unsigned int i = 0; i < 3; i++) {
			change(&bgp_policy_set_l3vpn_encapsulation, i == 1 ? &gretap : &gre);
			ok &= (attr->rmap_change_flags &
			       (BATTR_RMAP_L3VPN_ACCEPT_GRE | BATTR_RMAP_L3VPN_ACCEPT_GRETAP)) ==
				      (i == 1 ? BATTR_RMAP_L3VPN_ACCEPT_GRETAP
					      : BATTR_RMAP_L3VPN_ACCEPT_GRE) ||
			      fault("encapsulation %u: %#x", i, attr->rmap_change_flags);
		}
		ask_end();
		route_end();
	}
	return ok;
}

/* What is written is what the condition of the same name reads, and no other field changes. */
static bool evpn_labels(void)
{
	static const struct {
		const struct policy_action_type *write;
		const struct policy_condition_type *read;
	} rows[] = {
		{ &bgp_policy_set_l2vni, &bgp_policy_l2vni },
		{ &bgp_policy_set_l3vni, &bgp_policy_l3vni },
		{ &bgp_policy_set_rt2_label1, &bgp_policy_rt2_label1 },
		{ &bgp_policy_set_rt2_label2, &bgp_policy_rt2_label2 },
		{ &bgp_policy_set_rt5_label, &bgp_policy_rt5_label },
	};
	bool ok = true;

	for (enum kind kind = 0; kind < KINDS; kind++)
		for (size_t n = 0; n < 2 * 2 * array_size(rows); n++) {
			const bool vxlan = n % 2;
			/* above the largest MPLS label, which is one of a VNI alone */
			const bool large = n / 2 % 2;
			const size_t r = n / 4;
			const bool rt2 = kind == KIND_MAC || kind == KIND_MAC_IPV4 ||
					 kind == KIND_MAC_IPV6;
			const bool rt5 = kind == KIND_PREFIX_IPV4 || kind == KIND_PREFIX_IPV6;
			const bool of_vxlan = r < 2;
			/* the field of the row: the first or the second label */
			const int place = r == 0   ? (rt2 ? 0 : -1)
					  : r == 1 ? (rt2   ? 1
						      : rt5 ? 0
							    : -1)
					  : r < 4  ? (rt2 ? (int)r - 2 : -1)
						   : (rt5 ? 0 : -1);
			const bool due = place >= 0 && (vxlan || (!of_vxlan && !large));
			struct bgp_labels labels = { .num_labels = rt2 ? 2 : 1 };
			struct bgp_policy_evpn_label value = {
				.value = large ? MPLS_LABEL_MAX + 5 : 777,
			};
			mpls_label_t got[BGP_MAX_LABELS];
			uint8_t count = labels.num_labels;

			route_new(kind, SAFI_EVPN);
			route.stored.encap_tunneltype = vxlan ? BGP_ENCAP_TYPE_VXLAN
							      : BGP_ENCAP_TYPE_MPLS;
			for (unsigned int i = 0; i < count; i++) {
				if (vxlan)
					vni2label(100 + i, &labels.label[i]);
				else
					encode_label(100 + i, &labels.label[i]);
			}
			route.extra.labels = &labels;
			ask_export();
			change(rows[r].write, &value);
			ok &= holds(rows[r].read, &value) == due ||
			      fault("%s, %s, %s %u", kind_names[kind], vxlan ? "VXLAN" : "MPLS",
				    rows[r].write->name, value.value);
			memcpy(got, labels.label, sizeof(got));
			bgp_attr_evpn_labels_apply(&route.working, got, &count);
			for (int i = 0; i < labels.num_labels; i++)
				ok &= (vxlan ? label2vni(&got[i]) : decode_label(&got[i])) ==
					      (due && i == place ? value.value : 100U + i) ||
				      fault("%s, %s changes label %d", kind_names[kind],
					    rows[r].write->name, i);
			/* no second label */
			value = (struct bgp_policy_evpn_label){ .none = true };
			change(&bgp_policy_set_rt2_label2, &value);
			ok &= holds(&bgp_policy_rt2_label2, &value) == rt2 ||
			      fault("%s: the second label is there", kind_names[kind]);
			ask_end();
			route.extra.labels = NULL;
			route_end();
		}
	return ok;
}

#define V4     "192.0.2.77"
#define GLOBAL "2001:db8:77::1"
#define LOCAL  "fe80::77"

/* The next hop as text: the IPv4 one, the global one, the link-local one, "-" for none. */
static const char *next_hop_text(void)
{
	static char text[128];
	const struct attr *attr = &route.working;
	const bool v6 = attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL ||
			attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
	char v4[INET_ADDRSTRLEN] = "-", global[INET6_ADDRSTRLEN] = "-",
	     local[INET6_ADDRSTRLEN] = "-";

	if (attr->nexthop.s_addr != INADDR_ANY)
		inet_ntop(AF_INET, &attr->nexthop, v4, sizeof(v4));
	if (v6)
		inet_ntop(AF_INET6, &attr->mp_nexthop_global, global, sizeof(global));
	if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL)
		inet_ntop(AF_INET6, &attr->mp_nexthop_local, local, sizeof(local));
	snprintfrr(text, sizeof(text), "%s %s %s", v4, global, local);
	return text;
}

/* Entries one behind the other. Each has a word of the next hop. */
static bool addresses(void)
{
	enum entry {
		END,
		IPV4_ADDRESS,
		GLOBAL_ADDRESS,
		LOCAL_ADDRESS,
		BOTH,
		SELF,
		UNCHANGED,
		KEEP
	};
	static const struct {
		enum kind kind;
		/* the next hop that the route came with */
		const char *came;
		enum entry entries[3];
		const char *due;
	} rows[] = {
		{ KIND_IPV4, "192.0.2.7", { IPV4_ADDRESS }, V4 " - -" },
		{ KIND_IPV4, "192.0.2.7", { GLOBAL_ADDRESS }, "- " GLOBAL " -" },
		{ KIND_IPV4, "192.0.2.7", { BOTH }, "- " GLOBAL " " LOCAL },
		{ KIND_IPV4, "192.0.2.7", { GLOBAL_ADDRESS, LOCAL_ADDRESS }, "- " GLOBAL " " LOCAL },
		{ KIND_IPV4, "192.0.2.7", { LOCAL_ADDRESS, GLOBAL_ADDRESS }, "- " GLOBAL " " LOCAL },
		{ KIND_IPV4, "192.0.2.7", { GLOBAL_ADDRESS, IPV4_ADDRESS }, V4 " - -" },
		{ KIND_IPV6, "2001:db8::7", { IPV4_ADDRESS }, "- 2001:db8::7 -" },
		{ KIND_IPV6, "2001:db8::7", { GLOBAL_ADDRESS }, "- " GLOBAL " -" },
		{ KIND_IPV6, "2001:db8::7", { LOCAL_ADDRESS }, "- 2001:db8::7 " LOCAL },
		{ KIND_IPV6, "2001:db8::7", { SELF, LOCAL_ADDRESS }, "- 2001:db8::7 " LOCAL },
		{ KIND_IPV6, "2001:db8::7", { KEEP, LOCAL_ADDRESS }, "- 2001:db8::7 " LOCAL },
		{ KIND_IPV6, "2001:db8::7", { GLOBAL_ADDRESS, UNCHANGED }, "- 2001:db8::7 -" },
		{ KIND_IPV6,
		  "2001:db8::7",
		  { LOCAL_ADDRESS, SELF, GLOBAL_ADDRESS },
		  "- " GLOBAL " -" },
	};
	struct ipaddr keep = address("2001:db8:88::1"), hop;
	struct prefix came;
	bool ok = true;

	for (size_t i = 0; i < array_size(rows); i++) {
		route_new(rows[i].kind, SAFI_UNICAST);
		assert(str2prefix(rows[i].came, &came));
		bgp_attr_next_hop_set(&route.stored, &came, came.family);
		ask_export();
		for (size_t e = 0; e < array_size(rows[i].entries); e++) {
			struct bgp_policy_next_hop_value value = {};
			const enum entry entry = rows[i].entries[e];

			value.has_ipv4 = entry == IPV4_ADDRESS;
			value.has_ipv6_global = entry == GLOBAL_ADDRESS || entry == BOTH;
			value.has_ipv6_link_local = entry == LOCAL_ADDRESS || entry == BOTH;
			hop = address(V4);
			value.ipv4 = hop.ipaddr_v4;
			hop = address(GLOBAL);
			value.ipv6_global = hop.ipaddr_v6;
			hop = address(LOCAL);
			value.ipv6_link_local = hop.ipaddr_v6;
			if (entry == SELF)
				change(&bgp_policy_set_next_hop_self, NULL);
			else if (entry == UNCHANGED)
				change(&bgp_policy_set_next_hop_unchanged, NULL);
			else if (entry == KEEP)
				change(&bgp_policy_set_next_hop_keep_label, &keep);
			else if (entry != END)
				change(&bgp_policy_set_next_hop, &value);
		}
		ok &= strmatch(next_hop_text(), rows[i].due) ||
		      fault("row %zu: '%s', not '%s'", i, next_hop_text(), rows[i].due);
		ask_end();
		route_end();
	}

	/* the choice between two received addresses */
	route_new(KIND_IPV6, SAFI_UNICAST);
	ask_receipt();
	change(&bgp_policy_set_next_hop,
	       &(struct bgp_policy_next_hop_value){ .ipv6_prefer_global = true });
	ok &= (CHECK_FLAG(route.working.nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL) &&
	       CHECK_FLAG(route.working.rmap_change_flags, BATTR_RMAP_IPV6_PREFER_GLOBAL_CHANGED)) ||
	      fault("the global address is not preferred");
	ask_end();
	route_end();
	return ok;
}

static bool sessions(void)
{
	static const struct {
		enum kind kind;
		const char *remote;
		const char *due;
	} rows[] = {
		{ KIND_IPV4, "192.0.2.1", "192.0.2.1 - -" },
		{ KIND_IPV4, "2001:db8::1", "- 2001:db8::1 -" },
		{ KIND_IPV6, "2001:db8::1", "- 2001:db8::1 -" },
		{ KIND_IPV6, "fe80::1", "- 2001:db8::7 fe80::1" },
		/* no address for an IPv6 route */
		{ KIND_IPV6, "192.0.2.1", "- 2001:db8::7 -" },
	};
	union sockunion *kept = sender.connection->su_remote, remote;
	struct ipaddr export_hop;
	struct prefix came;
	bool ok = true;

	for (size_t i = 0; i < array_size(rows); i++) {
		assert(!str2sockunion(rows[i].remote, &remote));
		sender.connection->su_remote = &remote;
		route_new(rows[i].kind, SAFI_UNICAST);
		assert(str2prefix(rows[i].kind == KIND_IPV6 ? "2001:db8::7" : "192.0.2.7", &came));
		bgp_attr_next_hop_set(&route.stored, &came, came.family);
		ask_receipt();
		change(&bgp_policy_set_next_hop_peer_address, NULL);
		ok &= strmatch(next_hop_text(), rows[i].due) ||
		      fault("from %s: '%s', not '%s'", rows[i].remote, next_hop_text(),
			    rows[i].due);
		ask_end();
		route_end();
	}
	sender.connection->su_remote = kept;

	/* the next hop of the exported route: that of the route itself stays */
	for (unsigned int n = 0; n < 4; n++) {
		const bool first_v6 = n % 2, then_v6 = n / 2;

		route_new(KIND_IPV4, SAFI_UNICAST);
		assert(str2prefix("192.0.2.7", &came));
		bgp_attr_next_hop_set(&route.stored, &came, came.family);
		ask_receipt();
		export_hop = address(first_v6 ? GLOBAL : V4);
		change(&bgp_policy_set_vpn_export_next_hop, &export_hop);
		export_hop = address(then_v6 ? GLOBAL : V4);
		change(&bgp_policy_set_vpn_export_next_hop, &export_hop);
		ok &= (route.working.nexthop.s_addr == htonl(0xc0000207) &&
		       (route.working.rmap_change_flags &
			(BATTR_RMAP_VPNV4_NHOP_CHANGED | BATTR_RMAP_VPNV6_GLOBAL_NHOP_CHANGED)) ==
			       (then_v6 ? BATTR_RMAP_VPNV6_GLOBAL_NHOP_CHANGED
					: BATTR_RMAP_VPNV4_NHOP_CHANGED) &&
		       route.working.mp_nexthop_len ==
			       (then_v6 ? BGP_ATTR_NHLEN_VPNV6_GLOBAL : BGP_ATTR_NHLEN_IPV4) &&
		       (then_v6 ? !memcmp(&route.working.mp_nexthop_global, &export_hop.ipaddr_v6,
					  16)
				: route.working.mp_nexthop_global_in.s_addr ==
					  export_hop.ipaddr_v4.s_addr)) ||
		      fault("export next hop, %u", n);
		ask_end();
		route_end();
	}
	return ok;
}

/* The members i of a mask, in both kinds: 64500:i and 64500:0:i. */
static struct policy_value_set *members(bool large, unsigned int mask)
{
	struct policy_value_builder *builder = large ? policy_large_community_builder_new()
						     : policy_community_builder_new();

	for (unsigned int i = 0; i < 4; i++) {
		if (!(mask & 1U << i))
			continue;
		if (large)
			policy_large_community_add(builder, 64500, 0, i);
		else
			policy_community_add(builder, 64500, i);
	}
	return policy_value_builder_finish(builder);
}

static void communities_put(bool large, unsigned int mask)
{
	char text[128] = "";
	size_t len = 0;

	for (unsigned int i = 0; i < 4; i++)
		if (mask & 1U << i)
			len += snprintfrr(text + len, sizeof(text) - len, "%s64500:%s%u",
					  len ? " " : "", large ? "0:" : "", i);
	if (mask && large)
		bgp_attr_set_lcommunity(&route.stored, lcommunity_str2com(text));
	else if (mask)
		bgp_attr_set_community(&route.stored, community_str2com(text));
}

/* The route has exactly these, each once and in order, and no attribute without a value. */
static bool communities_are(bool large, unsigned int mask)
{
	const struct community *com = bgp_attr_get_community(&route.working);
	const struct lcommunity *lcom = bgp_attr_get_lcommunity(&route.working);
	unsigned int n = 0;

	if (large ? !!com : !!lcom)
		return false;
	if (!mask)
		return !com && !lcom;
	if (large ? !lcom : !com)
		return false;
	for (unsigned int i = 0; i < 4; i++) {
		const uint32_t whole[] = { htonl(64500), 0, htonl(i) };
		const uint32_t half = htonl(64500U << 16 | i);

		if (!(mask & 1U << i))
			continue;
		if (n >= (unsigned int)(large ? lcom->size : com->size))
			return false;
		if (large ? memcmp(lcom->val + n * sizeof(whole), whole, sizeof(whole))
			  : com->val[n] != half)
			return false;
		n++;
	}
	return n == (unsigned int)(large ? lcom->size : com->size);
}

/* Every set of four values against the values, the list and the patterns of a change. */
static bool communities(void)
{
	static const struct policy_action_type *const types[2][3] = {
		{ &bgp_policy_set_community, &bgp_policy_add_community,
		  &bgp_policy_remove_community },
		{ &bgp_policy_set_large_community, &bgp_policy_add_large_community,
		  &bgp_policy_remove_large_community },
	};
	static const char *const text[] = { "^64500:(0:)?[01]$" };
	struct policy_value_list patterns = {};
	size_t bad;
	bool ok = true;

	patterns.patterns = policy_pattern_set_new(text, 1, &bad);
	assert(patterns.patterns);
	for (unsigned int n = 0; n < 2 * 16 * 16 * 4; n++) {
		const bool large = n % 2;
		const unsigned int has = n / 2 % 16, named = n / 32 % 16;
		/* the values in the entry, a list, half in each, or a pattern beside them */
		const unsigned int where = n / 512;
		struct policy_value_list list = {
			.values = members(large, where == 1   ? named
						 : where == 2 ? named & 5
							      : 0),
		};
		struct bgp_policy_community_change value = {
			.values = members(large, where == 1   ? 0
						 : where == 2 ? named & 10
							      : named),
			.list = where == 1 || where == 2 ? &list : NULL,
		};

		for (unsigned int word = 0; word < 3; word++) {
			unsigned int due = word == 0   ? named
					   : word == 1 ? has | named
						       : has & ~named;

			value.regex_list = where == 3 && word == 2 ? &patterns : NULL;
			if (value.regex_list)
				due &= ~3U;
			route_new(KIND_IPV4, SAFI_UNICAST);
			communities_put(large, has);
			ask_receipt();
			change(types[large][word], &value);
			ok &= communities_are(large, due) ||
			      fault("%s: %#x with %#x (%u) is not %#x", types[large][word]->name,
				    has, named, where, due);
			ask_end();
			route_end();
		}
		value.all = true;
		value.regex_list = NULL;
		route_new(KIND_IPV4, SAFI_UNICAST);
		communities_put(large, has);
		ask_receipt();
		change(types[large][2], &value);
		ok &= communities_are(large, 0) || fault("remove all of %#x", has);
		ask_end();
		route_end();
		policy_value_set_free(value.values);
		policy_value_set_free(list.values);
	}
	policy_pattern_set_free(patterns.patterns);
	return ok;
}

static bool prepends(void)
{
	static const struct {
		const char *path;
		const char *numbers;
		unsigned int last_as;
		const char *due;
	} rows[] = {
		{ "65001 65002", "65009 65009", 0, "65009 65009 65001 65002" },
		{ "", "4200000001", 0, "4200000001" },
		{ "65001 65002", NULL, 2, "65001 65001 65001 65002" },
		{ "", NULL, 3, "" },
		{ "{65001,65002} 65003", "65009", 0, "65009 {65001,65002} 65003" },
	};
	bool ok = true;

	for (size_t n = 0; n < 2 * array_size(rows); n++) {
		const size_t i = n / 2;
		struct bgp_policy_as_path_prepend value = { .last_as = rows[i].last_as };

		if (rows[i].numbers)
			value.as_numbers = as_path(rows[i].numbers, false);
		route_new(KIND_IPV4, SAFI_UNICAST);
		aspath_unintern(&route.stored.aspath);
		route.stored.aspath = as_path(rows[i].path, n % 2);
		ask_export();
		change(&bgp_policy_prepend_as_path, &value);
		ok &= strmatch(aspath_print(route.working.aspath), rows[i].due) ||
		      fault("'%s' becomes '%s', not '%s'", rows[i].path,
			    aspath_print(route.working.aspath), rows[i].due);
		ok &= strmatch(aspath_print(route.stored.aspath), rows[i].path) ||
		      fault("the table changed");
		ask_end();
		route_end();
		aspath_free(value.as_numbers);
	}
	return ok;
}

static bool bandwidths(void)
{
	static const uint64_t flags[] = { 0, PEER_FLAG_DISABLE_LINK_BW_ENCODING_IEEE,
					  PEER_FLAG_EXTENDED_LINK_BANDWIDTH };
	static const uint32_t mbps[] = { 1, 100000, UINT32_MAX };
	uint64_t many = 0;
	bool ok = true;

	for (unsigned int n = 0; n < 3 * 3 * 2 * 2; n++) {
		const unsigned int form = n % 3, size = n / 3 % 3;
		const bool had = n / 9 % 2, non_transitive = n / 18;
		struct bgp_policy_link_bandwidth value = { .bandwidth = mbps[size],
							   .non_transitive = non_transitive };
		uint64_t due = mbps[size] * 125000ULL, got = 0;
		const struct ecommunity *com;

		if (form == 1)
			due = MIN(due, UINT32_MAX);
		else if (form == 0)
			due = (uint64_t)(float)due;
		sender.flags = flags[form];
		route_new(KIND_IPV4, SAFI_UNICAST);
		if (had)
			bgp_attr_set_ecommunity(&route.stored,
						ecommunity_str2com("rt 64500:1", 0, 1));
		ask_receipt();
		change(&bgp_policy_set_link_bandwidth, &value);
		/* once more: one is left */
		change(&bgp_policy_set_link_bandwidth, &value);
		com = form == 2 ? bgp_attr_get_ipv6_ecommunity(&route.working)
				: bgp_attr_get_ecommunity(&route.working);
		ok &= (com && com->size == (had && form != 2 ? 2 : 1) &&
		       ecommunity_linkbw_present((struct ecommunity *)com, &got) && got == due &&
		       CHECK_FLAG(route.working.rmap_change_flags, BATTR_RMAP_LINK_BW_SET)) ||
		      fault("form %u, %u Mbps: %" PRIu64 " octets a second, not %" PRIu64, form,
			    mbps[size], got, due);
		if (com && !had)
			ok &= !!CHECK_FLAG(com->val[0], ECOMMUNITY_FLAG_NON_TRANSITIVE) ==
				      non_transitive ||
			      fault("form %u: transitive", form);
		ask_end();
		route_end();
	}
	sender.flags = 0;

	/* of the multipaths: the best path alone says it */
	bgp.lb_ref_bw = 10;
	route_new(KIND_IPV4, SAFI_UNICAST);
	ask_receipt();
	change(&bgp_policy_set_link_bandwidth,
	       &(struct bgp_policy_link_bandwidth){ .type = BGP_POLICY_BANDWIDTH_CUMULATIVE });
	change(&bgp_policy_set_link_bandwidth,
	       &(struct bgp_policy_link_bandwidth){ .type = BGP_POLICY_BANDWIDTH_MULTIPATHS });
	ok &= !bgp_attr_get_ecommunity(&route.working) || fault("a path that is not the best one");
	route.dest->selected = &route.obj.path;
	change(&bgp_policy_set_link_bandwidth,
	       &(struct bgp_policy_link_bandwidth){ .type = BGP_POLICY_BANDWIDTH_MULTIPATHS });
	ok &= (bgp_attr_get_ecommunity(&route.working) &&
	       ecommunity_linkbw_present(bgp_attr_get_ecommunity(&route.working), &many) &&
	       many == 10 * 125000ULL * bgp_path_info_mpath_count(route.dest)) ||
	      fault("one path at 10 Mbps: %" PRIu64, many);
	route.dest->selected = NULL;
	ask_end();
	route_end();
	return ok;
}

int main(void)
{
	setup("test bgp clause writes");
	bgp.default_local_pref = DEFAULT_PREFERENCE;
	sender.rtt = RTT;
	check("the metric and the local preference", counted());
	check("the other fields", fields());
	check("the labels of an EVPN route", evpn_labels());
	check("the addresses of the next hop", addresses());
	check("the address of the session, and the next hop of an export", sessions());
	check("communities and large communities", communities());
	check("the front of the AS path", prepends());
	check("the link bandwidth", bandwidths());
	return finish();
}
