// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions of a policy that compare one field of a route: its numbers,
 * where it is from, its lists and aliases, and what an EVPN or VPN route has.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "if.h"
#include "mpls.h"
#include "policy_community_set.h"
#include "policy_value_set.h"
#include "vrf.h"
#include "vxlan.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_regex.h"
#include "bgpd/bgp_rpki.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_policy_clauses.h"

static const uint32_t samples[] = { 0, 1, 5, 200, UINT32_MAX };

enum { METRIC, TAG, LOCAL_PREFERENCE, ORIGIN, PROTOCOL, NUMBERS };

static const struct policy_condition_type *const number_types[NUMBERS] = {
	&bgp_policy_metric, &bgp_policy_tag,	  &bgp_policy_local_preference,
	&bgp_policy_origin, &bgp_policy_protocol,
};

static void number_put(unsigned int which, uint32_t number)
{
	switch (which) {
	case METRIC:
		route.working.med = number;
		break;
	case TAG:
		route.working.tag = number;
		break;
	case LOCAL_PREFERENCE:
		route.working.local_pref = number;
		break;
	case ORIGIN:
		route.working.origin = number;
		break;
	case PROTOCOL:
		route.obj.path.type = number;
		break;
	}
}

/* Each number alone: no other field of the route answers for it. */
static bool numbers(void)
{
	bool ok = true;

	for (enum kind kind = 0; kind < KINDS; kind++)
		for (unsigned int n = 0; n < NUMBERS * array_size(samples); n++) {
			const unsigned int which = n % NUMBERS;
			/* the origin and the protocol have one octet */
			const uint32_t has = which >= ORIGIN ? samples[n / NUMBERS] & 0xff
							     : samples[n / NUMBERS];

			route_new(kind, SAFI_UNICAST);
			ask_receipt();
			for (unsigned int other = 0; other < NUMBERS; other++)
				number_put(other, 77);
			number_put(which, has);
			for (size_t i = 0; i < array_size(samples); i++)
				ok &= holds(number_types[which], &samples[i]) ==
					      (samples[i] == has) ||
				      fault("%s: %s %u asked for %u", kind_names[kind],
					    number_types[which]->name, has, samples[i]);
			ask_end();
			route_end();
		}
	return ok;
}

static bool origins(void)
{
	struct bgp_path_info_extra_vrfleak leak = {};
	struct policy_vrf asked[] = { { XSTRDUP(MTYPE_TMP, "vrf-a") },
				      { XSTRDUP(MTYPE_TMP, VRF_DEFAULT_NAME) },
				      { NULL } };
	struct bgp from = {};
	struct interface *ports[2];
	bool ok = true;

	/* where a route was leaked from: nowhere, an instance of a VRF, the default one */
	for (unsigned int leaked = 0; leaked <= 2; leaked++) {
		route_new(KIND_IPV4, SAFI_UNICAST);
		ask_receipt();
		if (leaked) {
			/* the default instance has no name */
			from.name = leaked == 1 ? asked[0].linux_name : NULL;
			leak.bgp_orig = &from;
			route.obj.extra.vrfleak = &leak;
		}
		for (unsigned int i = 0; i < array_size(asked); i++)
			ok &= holds(&bgp_policy_source_vrf, &asked[i]) == (leaked == i + 1) ||
			      fault("leaked %u, asked %u", leaked, i);
		route.obj.extra.vrfleak = NULL;
		ask_end();
		route_end();
	}

	XFREE(MTYPE_TMP, asked[0].linux_name);
	XFREE(MTYPE_TMP, asked[1].linux_name);

	/* the interface of the next hop */
	ports[0] = if_get_by_name("eth1", VRF_DEFAULT, VRF_DEFAULT_NAME);
	ports[1] = if_get_by_name("eth2", VRF_DEFAULT, VRF_DEFAULT_NAME);
	if_set_index(ports[0], 11);
	if_set_index(ports[1], 12);
	for (ifindex_t has = 0; has <= 13; has++) {
		route_new(KIND_IPV6, SAFI_UNICAST);
		route.stored.nh_ifindex = has;
		ask_receipt();
		ok &= holds(&bgp_policy_next_hop_interface, "eth1") == (has == 11) ||
		      fault("next hop on %d", has);
		ok &= holds(&bgp_policy_next_hop_interface, "eth2") == (has == 12) ||
		      fault("next hop on %d", has);
		ok &= !holds(&bgp_policy_next_hop_interface, "eth3") || fault("no such interface");
		ask_end();
		route_end();
	}
	return ok;
}

static bool lists(void)
{
	struct policy_value_builder *macs = policy_mac_builder_new();
	const struct ethaddr mac = { { 2, 0, 0, 0, 0, 5 } };
	struct policy_value_builder *builder;
	struct policy_value_list list = {}, alias = {}, large_alias = {};
	struct prefix_evpn *evpn = (struct prefix_evpn *)&route.prefix;
	struct as_filter filter = { .type = AS_FILTER_PERMIT,
				    .reg_str = (char *)"^65001 ",
				    .reg = bgp_regcomp("^65001 ") };
	struct as_list paths = { .obj.present = true, .name = (char *)"LIST", .head = &filter };
	bool ok = true;

	/* the MAC address of a type 2 route */
	policy_value_builder_add(macs, mac.octet);
	list.values = policy_value_builder_finish(macs);
	for (enum kind kind = 0; kind < KINDS; kind++)
		for (unsigned int last = 4; last <= 5; last++) {
			const bool mac_ip = kind == KIND_MAC || kind == KIND_MAC_IPV4 ||
					    kind == KIND_MAC_IPV6;

			route_new(kind, SAFI_EVPN);
			if (mac_ip)
				evpn->prefix.macip_addr.mac =
					(struct ethaddr){ { 2, 0, 0, 0, 0, last } };
			ask_receipt();
			ok &= holds(&bgp_policy_mac_list, &list) == (mac_ip && last == 5) ||
			      fault("%s, MAC address with %u", kind_names[kind], last);
			ask_end();
			route_end();
		}
	policy_value_set_free(list.values);

	/* an alias is one value */
	builder = policy_community_builder_new();
	policy_community_add(builder, 64500, 2);
	alias.values = policy_value_builder_finish(builder);
	builder = policy_large_community_builder_new();
	policy_large_community_add(builder, 64500, 0, 2);
	large_alias.values = policy_value_builder_finish(builder);
	for (unsigned int has = 0; has < 4; has++) {
		route_new(KIND_IPV4, SAFI_UNICAST);
		if (has & 1)
			bgp_attr_set_community(&route.stored, community_str2com("64500:1 64500:2"));
		if (has & 2)
			bgp_attr_set_lcommunity(&route.stored, lcommunity_str2com("64500:0:2"));
		ask_receipt();
		ok &= holds(&bgp_policy_community_alias, &alias) == !!(has & 1) ||
		      fault("alias, %u", has);
		ok &= holds(&bgp_policy_large_community_alias, &large_alias) == !!(has & 2) ||
		      fault("alias of a large community, %u", has);
		ask_end();
		route_end();
	}
	policy_value_set_free(alias.values);
	policy_value_set_free(large_alias.values);

	for (unsigned int i = 0; i < 2; i++) {
		route_new(KIND_IPV4, SAFI_UNICAST);
		aspath_unintern(&route.stored.aspath);
		route.stored.aspath = as_path(i ? "65001 65002" : "65003", false);
		ask_receipt();
		ok &= holds(&bgp_policy_as_path_list, &paths) == !!i ||
		      fault("AS path list, %u", i);
		ask_end();
		route_end();
	}
	bgp_regex_free(filter.reg);
	return ok;
}

/* The label fields of an EVPN route of each type, with 0 to 2 labels, as VXLAN and as MPLS. */
static bool evpn_labels(void)
{
	static const struct policy_condition_type *const types[] = {
		&bgp_policy_l2vni,	&bgp_policy_l3vni,     &bgp_policy_rt2_label1,
		&bgp_policy_rt2_label2, &bgp_policy_rt5_label,
	};
	enum { L2VNI, L3VNI, LABEL1, LABEL2, RT5 };
	struct bgp_policy_evpn_label none = { .none = true }, value = {};
	struct prefix_evpn *evpn = (struct prefix_evpn *)&route.prefix;
	bool ok = true;

	for (enum kind kind = 0; kind < KINDS; kind++)
		for (unsigned int n = 0; n < 2 * 3 * 2; n++) {
			const bool vxlan = n % 2;
			const unsigned int count = n / 2 % 3;
			/* a type 1 route of a whole segment has no VNI */
			const bool whole = kind == KIND_AD && n / 6;
			const bool rt2 = kind == KIND_MAC || kind == KIND_MAC_IPV4 ||
					 kind == KIND_MAC_IPV6;
			const bool rt5 = kind == KIND_PREFIX_IPV4 || kind == KIND_PREFIX_IPV6;
			struct bgp_labels labels = { .num_labels = count };
			/* the number due for each field, 0 for none */
			uint32_t due[array_size(types)] = {};

			route_new(kind, SAFI_EVPN);
			if (whole)
				evpn->prefix.ead_addr.eth_tag = MAX_ET;
			route.stored.encap_tunneltype = vxlan ? BGP_ENCAP_TYPE_VXLAN
							      : BGP_ENCAP_TYPE_MPLS;
			for (unsigned int i = 0; i < count; i++) {
				if (vxlan)
					vni2label(100 + i, &labels.label[i]);
				else
					encode_label(100 + i, &labels.label[i]);
			}
			route.extra.labels = count ? &labels : NULL;
			if (kind == KIND_IMET) {
				bgp_attr_set(&route.stored, BGP_ATTR_PMSI_TUNNEL);
				vni2label(100, &route.stored.label);
			}
			ask_export();
			if (rt2 && count)
				due[LABEL1] = due[vxlan ? L2VNI : LABEL1] = 100;
			if (rt2 && count == 2)
				due[LABEL2] = due[vxlan ? L3VNI : LABEL2] = 101;
			if (rt5 && count)
				due[RT5] = due[vxlan ? L3VNI : RT5] = 100;
			if (vxlan && ((kind == KIND_AD && count && !whole) || kind == KIND_IMET))
				due[L2VNI] = 100;
			for (unsigned int i = 0; i < array_size(types); i++)
				for (value.value = 99; value.value <= 102; value.value++)
					ok &= holds(types[i], &value) == (due[i] == value.value) ||
					      fault("%s, %s, %u labels: %s is %u",
						    kind_names[kind], vxlan ? "VXLAN" : "MPLS",
						    count, types[i]->name, value.value);
			ok &= holds(types[LABEL2], &none) == (rt2 && count < 2) ||
			      fault("%s, %u labels: no label 2", kind_names[kind], count);
			ok &= holds(types[L3VNI], &none) ==
				      (vxlan && ((rt2 && count < 2) || (rt5 && !count))) ||
			      fault("%s, %u labels: no L3VNI", kind_names[kind], count);
			ask_end();
			route.extra.labels = NULL;
			route_end();
		}
	return ok;
}

static bool evpn_types(void)
{
	static const uint8_t types[KINDS] = {
		[KIND_AD] = BGP_EVPN_AD_ROUTE,
		[KIND_MAC] = BGP_EVPN_MAC_IP_ROUTE,
		[KIND_MAC_IPV4] = BGP_EVPN_MAC_IP_ROUTE,
		[KIND_MAC_IPV6] = BGP_EVPN_MAC_IP_ROUTE,
		[KIND_IMET] = BGP_EVPN_IMET_ROUTE,
		[KIND_ES] = BGP_EVPN_ES_ROUTE,
		[KIND_PREFIX_IPV4] = BGP_EVPN_IP_PREFIX_ROUTE,
		[KIND_PREFIX_IPV6] = BGP_EVPN_IP_PREFIX_ROUTE,
	};
	struct prefix_rd rd[2];
	struct bgp_table *table;
	bool ok = true;

	assert(str2prefix_rd("192.0.2.1:100", &rd[0]) == 1);
	assert(str2prefix_rd("65000:100", &rd[1]) == 1);
	for (enum kind kind = 0; kind < KINDS; kind++) {
		route_new(kind, SAFI_EVPN);
		table = bgp_dest_table(route.dest);
		table->role = BGP_TABLE_RD_CHILD;
		table->rd = rd[0];
		ask_receipt();
		route.obj.path.net = route.dest;
		for (uint32_t mask = 0; mask < 1U << 6; mask++)
			ok &= holds(&bgp_policy_route_type, &mask) ==
				      (types[kind] && mask & 1U << types[kind]) ||
			      fault("%s, types %#x", kind_names[kind], mask);
		ok &= holds(&bgp_policy_route_distinguisher, &rd[0]) == !!types[kind] ||
		      fault("%s, its route distinguisher", kind_names[kind]);
		ok &= !holds(&bgp_policy_route_distinguisher, &rd[1]) ||
		      fault("%s, another route distinguisher", kind_names[kind]);
		ask_end();
		table->role = BGP_TABLE_PLAIN;
		route_end();
	}
	return ok;
}

static bool dataplanes(void)
{
	static const uint32_t types[] = { BGP_ENCAP_TYPE_MPLS, BGP_ENCAP_TYPE_VXLAN,
					  BGP_ENCAP_TYPE_SRV6 };
	static const safi_t tables[] = { SAFI_UNICAST, SAFI_MPLS_VPN, SAFI_EVPN };
	struct bgp_labels labels = { .num_labels = 1 };
	bool ok = true, due;

	encode_label(1000, &labels.label[0]);
	bgp_set_valid_label(&labels.label[0]);
	for (size_t t = 0; t < array_size(tables); t++)
		for (size_t has = 0; has < array_size(types); has++) {
			/* an EVPN route says it, a VPN route shows it: its label, or its SID */
			static struct bgp_attr_srv6_service sid = { .refcnt = 1 };

			route_new(tables[t] == SAFI_EVPN ? KIND_MAC : KIND_IPV4, tables[t]);
			if (tables[t] == SAFI_EVPN)
				route.stored.encap_tunneltype = types[has];
			else if (types[has] == BGP_ENCAP_TYPE_MPLS)
				route.extra.labels = &labels;
			else if (types[has] == BGP_ENCAP_TYPE_SRV6)
				bgp_attr_set_srv6_l3service(&route.stored, &sid);
			ask_export();
			for (size_t asked = 0; asked < array_size(types); asked++) {
				due = asked == has && (tables[t] == SAFI_EVPN ||
						       (tables[t] == SAFI_MPLS_VPN &&
							types[has] != BGP_ENCAP_TYPE_VXLAN));
				ok &= holds(&bgp_policy_vpn_dataplane, &types[asked]) == due ||
				      fault("%s, %u asked for %u", safi2str(tables[t]), types[has],
					    types[asked]);
			}
			bgp_attr_set_srv6_l3service(&route.working, NULL);
			bgp_attr_set_srv6_l3service(&route.stored, NULL);
			ask_end();
			route.extra.labels = NULL;
			route_end();
		}
	return ok;
}

static int prefix_state, path_state[2];

static int prefix_status(struct peer *peer, struct attr *attr, const struct prefix *prefix)
{
	assert(peer == route.obj.path.peer && attr == &route.working &&
	       prefix_same(prefix, &route.prefix));
	return prefix_state;
}

static int path_status(struct peer *peer, struct attr *attr, int direction)
{
	assert(peer == route.obj.path.peer && attr == &route.working);
	return path_state[direction];
}

static bool rpki(void)
{
	/* the state in the community (RFC 8097) */
	static const uint32_t states[] = { RPKI_VALID, RPKI_NOTFOUND, RPKI_INVALID };
	struct bgp_policy_aspa_value asked;
	struct ecommunity *com;
	bool ok = true;

	route_new(KIND_IPV4, SAFI_UNICAST);
	ask_receipt();
	for (size_t i = 0; i < array_size(states); i++)
		ok &= !holds(&bgp_policy_rpki, &states[i]) || fault("a state without the module");
	asked = (struct bgp_policy_aspa_value){ .state = ASPA_VALID };
	ok &= !holds(&bgp_policy_aspa, &asked) || fault("a path state without the module");

	hook_register(bgp_rpki_prefix_status, prefix_status);
	hook_register(bgp_aspa_path_status, path_status);
	for (prefix_state = RPKI_NOT_BEING_USED; prefix_state <= RPKI_INVALID; prefix_state++)
		for (size_t i = 0; i < array_size(states); i++)
			ok &= holds(&bgp_policy_rpki, &states[i]) ==
				      (prefix_state == (int)states[i]) ||
			      fault("state %d asked for %u", prefix_state, states[i]);
	for (unsigned int n = 0; n < 4 * 4; n++) {
		path_state[BGP_ASPA_UPSTREAM] = n % 4;
		path_state[BGP_ASPA_DOWNSTREAM] = n / 4;
		for (asked.direction = 0; asked.direction < 2; asked.direction++)
			for (asked.state = ASPA_VALID; asked.state <= ASPA_UNKNOWN; asked.state++)
				ok &= holds(&bgp_policy_aspa, &asked) ==
					      (path_state[asked.direction] == (int)asked.state) ||
				      fault("paths %u, direction %d, state %d", n, asked.direction,
					    asked.state);
	}
	hook_unregister(bgp_rpki_prefix_status, prefix_status);
	hook_unregister(bgp_aspa_path_status, path_status);
	ask_end();
	route_end();
	ok &= (bgp_policy_rpki.answers & bgp_policy_aspa.answers & 1U << POLICY_ASK_RPKI) ||
	      fault("a change of the validator is not told");

	for (uint8_t octet = 0; octet <= 4; octet++) {
		route_new(KIND_IPV4, SAFI_UNICAST);
		com = ecommunity_new();
		if (octet < 4)
			ecommunity_add_val(com,
					   &(struct ecommunity_val){
						   { ECOMMUNITY_ENCODE_OPAQUE_NON_TRANS,
						     ECOMMUNITY_ORIGIN_VALIDATION_STATE, 0, 0, 0,
						     0, 0, octet } },
					   false, false);
		bgp_attr_set_ecommunity(&route.stored, com);
		ask_receipt();
		for (size_t i = 0; i < array_size(states); i++)
			ok &= holds(&bgp_policy_rpki_extended_community, &states[i]) ==
				      (octet == i) ||
			      fault("octet %u asked for %u", octet, states[i]);
		ask_end();
		route_end();
	}
	return ok;
}

int main(void)
{
	setup("test bgp clause fields");
	vrf_init(NULL, NULL, NULL, NULL);
	check("the numbers of a route", numbers());
	check("the VRF and the interface that a route is from", origins());
	check("lists and aliases", lists());
	check("the labels of an EVPN route", evpn_labels());
	check("the type and the route distinguisher of an EVPN route", evpn_types());
	check("the dataplane of a VPN route", dataplanes());
	check("the origin validation", rpki());
	return finish();
}
