// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * from evpn { gateway-ip, ip-family } and action evpn { gateway-ip, router-mac },
 * for each kind of route.
 *
 * A gateway IP takes the router MAC off, but for an entry that sets one itself.
 * That is asked of whole policies, where the order of the two is the engine's.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_memory.h"

#include "tests/bgpd/test_bgp_policy_clauses.h"

static int family_of(enum kind kind)
{
	if (kind == KIND_MAC_IPV4 || kind == KIND_PREFIX_IPV4)
		return AF_INET;
	if (kind == KIND_MAC_IPV6 || kind == KIND_PREFIX_IPV6)
		return AF_INET6;
	return AF_UNSPEC;
}

static bool is_type_5(enum kind kind)
{
	return kind == KIND_PREFIX_IPV4 || kind == KIND_PREFIX_IPV6;
}

static bool ip_family(void)
{
	const uint32_t families[] = { AF_INET, AF_INET6 };
	bool ok = true;

	for (enum kind kind = 0; kind < KINDS; kind++) {
		route_new(kind, SAFI_UNICAST);
		ask_receipt();
		for (size_t i = 0; i < array_size(families); i++)
			ok &= holds(&bgp_policy_ip_family, &families[i]) ==
				      (family_of(kind) == (int)families[i]) ||
			      fault("%s: %s", kind_names[kind], family2str(families[i]));
		ask_end();
		route_end();
	}
	return ok;
}

/* The overlay index of a route: nothing, an Ethernet segment, a gateway of 0, two gateways. */
static bool gateway_asked(void)
{
	static const char *const gateways[] = { NULL, NULL, "0.0.0.0", "10.0.100.1",
						"2001:db8:100::1" };
	static const char *const addresses[] = { "10.0.100.1", "10.0.100.2", "2001:db8:100::1",
						 "2001:db8:100::2", "0.0.0.0" };
	struct policy_prefix_list v4 = list_of("10.0.100.0/24"), none = {};
	struct policy_prefix_list both = list_of("10.0.100.1/32 2001:db8:100::/64");
	struct bgp_route_evpn *overlay;
	struct ipaddr ip;
	bool has, ok = true;

	for (enum kind kind = 0; kind < KINDS; kind++)
		for (size_t i = 0; i < array_size(gateways); i++) {
			route_new(kind, SAFI_UNICAST);
			if (i) {
				overlay = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*overlay));
				overlay->type = i == 1 ? OVERLAY_INDEX_ESI
						       : OVERLAY_INDEX_GATEWAY_IP;
				if (gateways[i])
					overlay->gw_ip = address(gateways[i]);
				else
					overlay->eth_s_id.val[0] = 1;
				bgp_attr_set_evpn_overlay(&route.stored, overlay);
			}
			has = is_type_5(kind) && i >= 3;
			ask_receipt();
			for (size_t j = 0; j < array_size(addresses); j++) {
				ip = address(addresses[j]);
				ok &= holds(&bgp_policy_gateway_ip_address, &ip) ==
					      (has && strmatch(gateways[i], addresses[j])) ||
				      fault("%s, gateway %zu: %s", kind_names[kind], i,
					    addresses[j]);
			}
			ok &= holds(&bgp_policy_gateway_ip_prefix_list, &v4) == (has && i == 3) ||
			      fault("%s, gateway %zu: the IPv4 list", kind_names[kind], i);
			ok &= holds(&bgp_policy_gateway_ip_prefix_list, &both) == has ||
			      fault("%s, gateway %zu: the list of both", kind_names[kind], i);
			ok &= !holds(&bgp_policy_gateway_ip_prefix_list, &none);
			ok &= holds(&bgp_policy_gateway_ip_none, NULL) ==
				      (is_type_5(kind) && !has) ||
			      fault("%s, gateway %zu: none", kind_names[kind], i);
			ask_end();
			route_end();
		}
	list_free(&v4);
	list_free(&both);
	return ok;
}

static void router_mac_put(struct attr *attr, const char *text)
{
	struct ecommunity_val octets;
	struct ecommunity *made = ecommunity_str2com("rt 65001:1", 0, 1);
	struct ethaddr mac;

	if (text) {
		assert(prefix_str2mac(text, &mac));
		encode_rmac_extcomm(&octets, &mac);
		ecommunity_add_val(made, &octets, false, false);
		bgp_attr_set_rmac(attr, &mac);
	}
	bgp_attr_set_ecommunity(attr, made);
}

/* The router MAC of the attribute, in the field and in the octets that are sent. */
static bool router_mac_due(const char *where, const char *text)
{
	const struct ethaddr *field = bgp_attr_get_rmac(&route.working);
	struct ethaddr mac = {}, octets = {};

	if (text)
		assert(prefix_str2mac(text, &mac));
	bgp_attr_rmac(&route.working, &octets);
	if (memcmp(&octets, &mac, sizeof(mac)))
		return fault("%s, %s: the router MAC that is sent", kind_names[route.kind], where);
	if (!field || memcmp(field, &mac, sizeof(mac)))
		return fault("%s, %s: the router MAC of the field", kind_names[route.kind], where);
	if (!ecommunity_lookup(bgp_attr_get_ecommunity(&route.working), ECOMMUNITY_ENCODE_AS,
			       ECOMMUNITY_ROUTE_TARGET))
		return fault("%s, %s: the route target is gone", kind_names[route.kind], where);
	return true;
}

#define HAD "02:00:00:00:00:aa"
#define NEW "02:00:00:00:00:bb"

/* The entries of a policy: which of the two actions each has. */
static const struct shape {
	const char *name;
	struct {
		bool gateway;
		bool mac;
	} entries[2];
	/* the router MAC behind it, for a route that has HAD */
	const char *with_gateway;
	/* where the gateway is of the other family, or the route has none */
	const char *without;
} shapes[] = {
	{ "nothing", {}, HAD, HAD },
	{ "gateway-ip", { { true, false } }, NULL, HAD },
	{ "router-mac", { { false, true } }, NEW, NEW },
	{ "both in one entry", { { true, true } }, NEW, NEW },
	{ "router-mac, then gateway-ip", { { false, true }, { true, false } }, NULL, NEW },
	{ "gateway-ip, then router-mac", { { true, false }, { false, true } }, NEW, NEW },
};

static struct policy_statement *statement_of(const struct shape *shape, const char *gateway,
					     bool mac_first)
{
	struct policy_statement *statement = policy_statement_new("TEST");
	struct policy_builder *builder = policy_builder_new();

	for (size_t i = 0; i < array_size(shape->entries); i++) {
		policy_builder_entry(builder, i ? "2" : "1", i ? POLICY_ACCEPT : POLICY_NEXT_ENTRY);
		for (unsigned int j = 0; j < 2; j++) {
			if ((j == 0) == mac_first) {
				struct ethaddr *mac = bgp_policy_value_new(sizeof(*mac));

				assert(prefix_str2mac(NEW, mac));
				if (shape->entries[i].mac)
					policy_builder_action(builder, &bgp_policy_set_router_mac,
							      mac);
				else
					bgp_policy_set_router_mac.value_free(mac);
			} else {
				struct ipaddr *ip = bgp_policy_value_new(sizeof(*ip));

				*ip = address(gateway);
				if (shape->entries[i].gateway)
					policy_builder_action(builder, &bgp_policy_set_gateway_ip,
							      ip);
				else
					bgp_policy_set_gateway_ip.value_free(ip);
			}
		}
	}
	policy_statement_exchange(statement, policy_builder_finish(builder));
	policy_statements_answer(&statement, 1);
	return statement;
}

static bool actions(void)
{
	static const char *const gateways[] = { "10.0.100.1", "2001:db8:100::1" };
	struct policy_route question = { .ops = &bgp_policy_route_ops };
	struct policy_statement *statement;
	const struct bgp_route_evpn *overlay;
	struct ipaddr ip;
	bool set, given, mac_kind, ok = true;
	const char *due;

	for (enum kind kind = 0; kind < KINDS; kind++)
		for (size_t n = 0; n < array_size(shapes) * array_size(gateways) * 2; n++) {
			const struct shape *shape = &shapes[n / 4];
			const char *gateway = gateways[n & 1];

			statement = statement_of(shape, gateway, n & 2);
			route_new(kind, SAFI_UNICAST);
			router_mac_put(&route.stored, HAD);
			ask_export();
			question.prefix = &route.prefix;
			question.match = &route.obj;
			question.set = &route.obj;
			ok &= policy_apply(&statement, 1, &question, NULL);

			ip = address(gateway);
			given = shape->entries[0].gateway || shape->entries[1].gateway;
			set = given && is_type_5(kind) && family_of(kind) == ipaddr_family(&ip);
			overlay = bgp_attr_get_evpn_overlay(&route.working);
			ok &= (set ? overlay && ipaddr_is_same(&overlay->gw_ip, &ip) : !overlay) ||
			      fault("%s, %s %s: the gateway IP", kind_names[kind], shape->name,
				    gateway);
			mac_kind = is_type_5(kind) || kind == KIND_MAC || kind == KIND_MAC_IPV4 ||
				   kind == KIND_MAC_IPV6;
			due = !mac_kind ? HAD : set ? shape->with_gateway : shape->without;
			ok &= router_mac_due(shape->name, due);
			ask_end();
			route_end();
			policy_statement_free(statement);
		}
	return ok;
}

/* A route can have several router MACs, as raw values. One is left. */
static bool one_router_mac(void)
{
	struct ecommunity_val octets;
	const struct ecommunity *got;
	struct ethaddr mac;
	unsigned int count = 0;

	route_new(KIND_MAC_IPV4, SAFI_UNICAST);
	router_mac_put(&route.stored, HAD);
	assert(prefix_str2mac("02:00:00:00:00:ab", &mac));
	encode_rmac_extcomm(&octets, &mac);
	ecommunity_add_val(bgp_attr_get_ecommunity(&route.stored), &octets, false, false);
	ask_export();
	assert(prefix_str2mac(NEW, &mac));
	change(&bgp_policy_set_router_mac, &mac);
	got = bgp_attr_get_ecommunity(&route.working);
	for (uint32_t i = 0; i < got->size; i++)
		count += got->val[i * ECOMMUNITY_SIZE] == ECOMMUNITY_ENCODE_EVPN;
	ask_end();
	route_end();
	return count == 1 || fault("%u router MACs", count);
}

/* The export of a tenant asks about its own prefix, of which a type 5 route is made. */
static bool tenant(void)
{
	struct bgp_path_info_extra_type5 type5 = {};
	struct bgp_path_info_extra_evpn evpn = {};
	struct ipaddr gateway = address("10.0.100.1");
	bool ok = true;

	for (unsigned int i = 0; i < 4; i++) {
		route_new(i & 1 ? KIND_IPV6 : KIND_IPV4, SAFI_UNICAST);
		evpn.type5 = i & 2 ? &type5 : NULL;
		route.extra.evpn = &evpn;
		ask_export();
		change(&bgp_policy_set_gateway_ip, &gateway);
		ok &= !!bgp_attr_get_evpn_overlay(&route.working) == (i == 2) ||
		      fault("%s, %stype 5", kind_names[route.kind], i & 2 ? "" : "not a ");
		ask_end();
		route.extra.evpn = NULL;
		route_end();
	}
	return ok;
}

int main(void)
{
	setup("test bgp clause evpn");
	check("ip-family for each kind of route", ip_family());
	check("each overlay index against an address, a list and none", gateway_asked());
	check("gateway-ip and router-mac in one entry and in two", actions());
	check("router-mac over several", one_router_mac());
	check("gateway-ip at the export of a tenant", tenant());
	return finish();
}
