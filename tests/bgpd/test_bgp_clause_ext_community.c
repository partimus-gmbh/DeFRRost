// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * action extended-community { set, remove, add }, with typed and raw values, and
 * the fields of the attribute that bgpd reads from the values.
 *
 * A route has any of ten values. The outcome is compared octet by octet with a
 * plain list, and the fields with what the receipt reads from these values.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_community_set.h"
#include "policy_value_set.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_encap_types.h"

#include "tests/bgpd/test_bgp_policy_clauses.h"

/* In the order of the octets. The text is the one of a pattern. */
static const struct value {
	uint8_t octets[ECOMMUNITY_SIZE];
	const char *pattern;
} values[] = {
	{ { 0x00, 0x02, 0xfb, 0xf4, 0, 0, 0, 1 }, "^RT:64500:1$" },
	{ { 0x00, 0x03, 0xfb, 0xf4, 0, 0, 0, 1 }, "^SoO:64500:1$" },
	{ { 0x01, 0x02, 192, 0, 2, 1, 0, 1 }, "^RT:192.0.2.1:1$" },
	{ { 0x03, 0x0c, 0, 0, 0, 0, 0, BGP_ENCAP_TYPE_MPLS }, "^ET:10$" },
	{ { 0x03, 0x0d, 0, 0, 0, 0, 0, 0 }, "^Default Gateway$" },
	/* MAC Mobility, sticky, number 5 */
	{ { 0x06, 0x00, 1, 0, 0, 0, 0, 5 }, "^MM:5" },
	{ { 0x06, 0x03, 0x02, 0, 0, 0, 0, 0xaa }, "^Rmac:02:00:00:00:00:aa$" },
	/* ARP/ND, router and proxy */
	{ { 0x06, 0x08, 0x05, 0, 0, 0, 0, 0 }, NULL },
	{ { 0x40, 0x04, 0xfb, 0xf4, 0x4a, 0, 0, 0 }, "^LB:64500:" },
	{ { 0x80, 0x99, 1, 2, 3, 4, 5, 6 }, "^UNK:" },
};

#define ALL	 ((1U << array_size(values)) - 1)
#define BIT_RT	 (1U << 0)
#define BIT_RTIP (1U << 2)
#define BIT_ENC	 (1U << 3)
#define BIT_GW	 (1U << 4)
#define BIT_MM	 (1U << 5)
#define BIT_MAC	 (1U << 6)
#define BIT_ND	 (1U << 7)

static struct ecommunity *made_of(unsigned int mask)
{
	struct ecommunity *made = ecommunity_new();

	for (size_t i = 0; i < array_size(values); i++)
		if (mask & 1U << i)
			ecommunity_add_val(made, (struct ecommunity_val *)values[i].octets, false,
					   false);
	return made;
}

/* What the receipt reads from these values. */
static void fields_put(struct attr *attr, unsigned int mask)
{
	struct ethaddr mac = { { 0x02, 0, 0, 0, 0, 0xaa } };
	uint8_t flags = 0;

	if (mask & BIT_GW)
		flags |= ATTR_EVPN_FLAG_DEFAULT_GW;
	if (mask & BIT_MM)
		flags |= ATTR_EVPN_FLAG_STICKY;
	if (mask & BIT_ND)
		flags |= ATTR_EVPN_FLAG_ARP_ND | ATTR_EVPN_FLAG_ROUTER;
	bgp_attr_set_evpn_flags(attr, flags);
	bgp_attr_set_mm_seqnum(attr, mask & BIT_MM ? 5 : 0);
	bgp_attr_set_rmac(attr, mask & BIT_MAC ? &mac : NULL);
	bgp_attr_set_es_flags(attr, mask & BIT_ND ? ATTR_ES_PROXY_ADVERT : 0);
	attr->encap_tunneltype = mask & BIT_ENC ? BGP_ENCAP_TYPE_MPLS
				 : mask		? BGP_ENCAP_TYPE_VXLAN
						: BGP_ENCAP_TYPE_RESERVED;
}

static bool mac_same(const struct ethaddr *a, const struct ethaddr *b)
{
	static const struct ethaddr zero;

	return !memcmp(a ? a : &zero, b ? b : &zero, sizeof(zero));
}

/* The values, and the fields of a route that has them, but for the encapsulation. */
static bool outcome(const char *what, unsigned int had, unsigned int asked, unsigned int due)
{
	const struct attr *attr = &route.working;
	const struct ecommunity *got = bgp_attr_get_ecommunity(attr);
	struct ecommunity *want = made_of(due);
	struct attr fields = {};
	bool same, ok = true;

	same = got ? got->size == want->size &&
			       !memcmp(got->val, want->val, want->size * ECOMMUNITY_SIZE)
		   : !want->size;
	ok &= same || fault("%s: had %#x, asked %#x: not %#x", what, had, asked, due);
	ok &= !!bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES) == !!due ||
	      fault("%s: had %#x, asked %#x: the flag", what, had, asked);
	ecommunity_free(&want);

	fields_put(&fields, due);
	ok &= bgp_attr_get_evpn_flags(attr) == bgp_attr_get_evpn_flags(&fields) ||
	      fault("%s: had %#x, asked %#x: flags %#x", what, had, asked,
		    bgp_attr_get_evpn_flags(attr));
	ok &= bgp_attr_get_mm_seqnum(attr) == bgp_attr_get_mm_seqnum(&fields) ||
	      fault("%s: had %#x, asked %#x: the MAC mobility", what, had, asked);
	ok &= mac_same(bgp_attr_get_rmac(attr), bgp_attr_get_rmac(&fields)) ||
	      fault("%s: had %#x, asked %#x: the router MAC", what, had, asked);
	ok &= bgp_attr_get_es_flags(attr) == bgp_attr_get_es_flags(&fields) ||
	      fault("%s: had %#x, asked %#x: the proxy flag", what, had, asked);
	/* read anew where the community was added or taken, else as it was */
	if ((had ^ due) & BIT_ENC)
		ok &= attr->encap_tunneltype == fields.encap_tunneltype ||
		      fault("%s: had %#x, asked %#x: encapsulation %u", what, had, asked,
			    attr->encap_tunneltype);
	else
		ok &= attr->encap_tunneltype == route.stored.encap_tunneltype;
	bgp_attr_extra_discard(&fields);
	return ok;
}

/* A set of the values. With open every value of their types and sub-types. */
static struct policy_value_set *set_of(unsigned int mask, bool open)
{
	struct policy_value_builder *builder = policy_ext_community_builder_new();

	for (size_t i = 0; i < array_size(values); i++)
		if (mask & 1U << i)
			policy_ext_community_add_raw(builder, values[i].octets[0],
						     values[i].octets[1],
						     open ? NULL : values[i].octets + 2);
	return policy_value_builder_finish(builder);
}

/* The route in the table, with its values interned as those of a neighbor are, or not. */
static struct ecommunity *had_new(enum kind kind, unsigned int had, bool interned)
{
	struct ecommunity *ecom = had ? made_of(had) : NULL;

	route_new(kind, SAFI_UNICAST);
	if (ecom && interned)
		ecom = ecommunity_intern(ecom);
	bgp_attr_set_ecommunity(&route.stored, ecom);
	fields_put(&route.stored, had);
	return interned ? ecom : NULL;
}

static void had_end(struct ecommunity *interned)
{
	if (interned) {
		assert(interned->refcnt == 1);
		bgp_attr_set_ecommunity(&route.stored, NULL);
		ecommunity_unintern(&interned);
	}
	route_end();
}

enum { SET, REMOVE, ADD, WORDS };

static const struct policy_action_type *const types[WORDS] = {
	&bgp_policy_set_extended_community,
	&bgp_policy_remove_extended_community,
	&bgp_policy_add_extended_community,
};
static const char *const names[WORDS] = { "set", "remove", "add" };

/*
 * Every set of values that a route can have, with one or two values asked for:
 * written in the entry, in a list, or one here and one there.
 */
static bool every_value(unsigned int word)
{
	struct policy_value_list list = {};
	struct bgp_policy_community_change *asked;
	struct policy_value_set *in_list;
	struct ecommunity *interned;
	unsigned int due, had, both;
	bool ok = true;

	for (had = 0; had <= ALL; had++)
		for (size_t a = 0; a < array_size(values); a++)
			for (size_t b = a; b < array_size(values); b++) {
				unsigned int form = (had + a + b) % 3;

				both = 1U << a | 1U << b;
				asked = bgp_policy_value_new(sizeof(*asked));
				in_list = NULL;
				if (form == 0) {
					asked->values = set_of(both, word == REMOVE && (had & 1));
				} else {
					in_list = set_of(form == 1 ? both : 1U << b, false);
					list.values = in_list;
					asked->list = &list;
					if (form == 2)
						asked->values = set_of(1U << a, false);
				}
				interned = had_new(had & 2 ? KIND_MAC_IPV4 : KIND_IPV4, had, a & 1);
				ask_receipt();
				change(types[word], asked);
				due = word == SET ? both : word == ADD ? had | both : had & ~both;
				ok &= outcome(names[word], had, both, due);
				ask_end();
				had_end(interned);
				types[word]->value_free(asked);
				policy_value_set_free(in_list);
			}
	return ok;
}

static bool set_values(void)
{
	return every_value(SET);
}

static bool remove_values(void)
{
	return every_value(REMOVE);
}

static bool add_values(void)
{
	return every_value(ADD);
}

/* all, an open member with other values of its type, patterns, a list without a content */
static bool remove_others(void)
{
	static const uint8_t other[] = { 0xfb, 0xf4, 0, 0, 0, 9 };
	struct bgp_policy_community_change asked = { .all = true };
	struct policy_value_list list = {};
	struct policy_value_builder *builder;
	struct policy_value_set *open;
	size_t bad;
	bool ok = true;

	for (unsigned int had = 0; had <= ALL; had++) {
		had_new(KIND_PREFIX_IPV6, had, false);
		ask_receipt();
		change(&bgp_policy_remove_extended_community, &asked);
		ok &= outcome("remove all", had, ALL, 0);
		ask_end();
		had_end(NULL);
	}

	asked.all = false;
	asked.regex_list = &list;
	for (size_t i = 0; i < array_size(values); i++) {
		struct policy_pattern_set *patterns;

		if (!values[i].pattern)
			continue;
		patterns = policy_pattern_set_new(&values[i].pattern, 1, &bad);
		assert(patterns);
		list.patterns = patterns;
		had_new(KIND_IPV6, ALL, false);
		ask_receipt();
		change(&bgp_policy_remove_extended_community, &asked);
		ok &= outcome(values[i].pattern, ALL, 1U << i, ALL & ~(1U << i));
		ask_end();
		had_end(NULL);
		policy_pattern_set_free(patterns);
	}
	list.patterns = NULL;
	asked.list = &list;
	had_new(KIND_IPV6, ALL, false);
	ask_receipt();
	change(&bgp_policy_remove_extended_community, &asked);
	ok &= outcome("a list without a content", ALL, 0, ALL);
	ask_end();
	had_end(NULL);

	/* every route target of a two-octet AS, not those of an address */
	open = set_of(BIT_RT, true);
	asked = (struct bgp_policy_community_change){ .values = open };
	builder = policy_ext_community_builder_new();
	policy_ext_community_add_raw(builder, 0x00, 0x02, other);
	list.values = policy_value_builder_finish(builder);
	had_new(KIND_IPV4, BIT_RT | BIT_RTIP, false);
	ask_receipt();
	change(&bgp_policy_add_extended_community,
	       &(struct bgp_policy_community_change){ .list = &list });
	ok &= bgp_attr_get_ecommunity(&route.working)->size == 3 ||
	      fault("not three route targets");
	change(&bgp_policy_remove_extended_community, &asked);
	ok &= outcome("open", BIT_RT | BIT_RTIP, BIT_RT, BIT_RTIP);
	/* an open member is nothing that can be written */
	change(&bgp_policy_set_extended_community, &asked);
	ok &= !bgp_attr_get_ecommunity(&route.working) || fault("an open member is written");
	ask_end();
	had_end(NULL);
	policy_value_set_free(open);
	policy_value_set_free((struct policy_value_set *)list.values);
	return ok;
}

/* A local route has a router MAC that no community says yet: another change leaves it. */
static bool local_fields(void)
{
	struct policy_value_set *set = set_of(BIT_RT, false);
	struct bgp_policy_community_change asked = { .values = set };
	struct ethaddr mac = { { 0x02, 0, 0, 0, 0, 0xcc } };
	bool ok = true;

	for (unsigned int word = 0; word < WORDS; word++) {
		route_new(KIND_MAC, SAFI_UNICAST);
		bgp_attr_set_rmac(&route.stored, &mac);
		bgp_attr_set_mm_seqnum(&route.stored, 9);
		bgp_attr_set_evpn_flags(&route.stored,
					ATTR_EVPN_FLAG_ARP_ND | ATTR_EVPN_FLAG_ROUTER);
		route.stored.encap_tunneltype = BGP_ENCAP_TYPE_MPLS;
		bgp_attr_set_ecommunity(&route.stored, made_of(BIT_RT | BIT_RTIP));
		ask_receipt();
		change(types[word], &asked);
		ok &= (mac_same(bgp_attr_get_rmac(&route.working), &mac) &&
		       bgp_attr_get_mm_seqnum(&route.working) == 9 &&
		       bgp_attr_get_evpn_flags(&route.working) ==
			       (ATTR_EVPN_FLAG_ARP_ND | ATTR_EVPN_FLAG_ROUTER) &&
		       route.working.encap_tunneltype == BGP_ENCAP_TYPE_MPLS) ||
		      fault("%s takes a field that no community said", names[word]);
		ask_end();
		route_end();
	}
	policy_value_set_free(set);
	return ok;
}

/* set, and remove beside add in one entry: another number, another router MAC. */
static bool another_value(void)
{
	static const uint8_t mobility[] = { 0, 0, 0, 0, 0, 6 };
	static const uint8_t other_mac[] = { 0x02, 0, 0, 0, 0, 0xbb };
	struct policy_value_builder *builder = policy_ext_community_builder_new();
	struct policy_value_set *old = set_of(BIT_MM | BIT_MAC, true), *new;
	struct bgp_policy_community_change taken = { .values = old }, given;
	bool ok = true;

	policy_ext_community_add_raw(builder, 0x06, 0x00, mobility);
	policy_ext_community_add_raw(builder, 0x06, 0x03, other_mac);
	new = policy_value_builder_finish(builder);
	given = (struct bgp_policy_community_change){ .values = new };
	for (unsigned int both = 0; both < 2; both++) {
		had_new(KIND_MAC_IPV6, BIT_MM | BIT_MAC, false);
		ask_receipt();
		if (both)
			change(&bgp_policy_remove_extended_community, &taken);
		change(both ? &bgp_policy_add_extended_community
			    : &bgp_policy_set_extended_community,
		       &given);
		ok &= (bgp_attr_get_mm_seqnum(&route.working) == 6 &&
		       !bgp_attr_get_evpn_flags(&route.working) &&
		       mac_same(bgp_attr_get_rmac(&route.working),
				(const struct ethaddr *)other_mac)) ||
		      fault("the fields say the values before");
		ask_end();
		had_end(NULL);
	}
	policy_value_set_free(old);
	policy_value_set_free(new);
	return ok;
}

/* What the export of a VRF asks before it has a route. */
static bool route_target(void)
{
	struct policy_value_list list = {}, patterns = {};
	bool due, ok = true;

	/* values, a list, all, patterns, then an open member as a value and in a list */
	for (unsigned int n = 0; n < WORDS * 6 * array_size(values); n++) {
		unsigned int word = n % WORDS, form = n / WORDS % 6, bit = 1U << (n / WORDS / 6);
		struct bgp_policy_community_change *asked = bgp_policy_value_new(sizeof(*asked));
		struct policy_statement *statement = policy_statement_new("TEST");
		struct policy_builder *builder = policy_builder_new();
		struct policy_value_set *in_list = set_of(bit, form == 5);
		const bool is_target = bit & (BIT_RT | BIT_RTIP);

		if (form == 0 || form == 4)
			asked->values = set_of(bit, form == 4);
		else if (form == 1 || form == 5)
			asked->list = &list;
		else if (form == 2)
			asked->all = true;
		else
			asked->regex_list = &patterns;
		list.values = in_list;
		policy_builder_entry(builder, "1", POLICY_ACCEPT);
		policy_builder_action(builder, types[word], asked);
		policy_statement_exchange(statement, policy_builder_finish(builder));
		policy_statements_answer(&statement, 1);
		/*
		 * set takes off whatever the route has. What a list or a pattern
		 * takes off is not looked at, an open member writes nothing.
		 */
		due = word == SET || (word == REMOVE ? is_target || (form != 0 && form != 4)
						     : form < 2 && is_target);
		ok &= policy_chain_answer(&statement, 1, POLICY_ASK_ROUTE_TARGET, 0) == due ||
		      fault("%s, form %u, value %#x: %s", names[word], form, bit,
			    due ? "no" : "yes");
		ok &= policy_chain_answer(&statement, 1, POLICY_ASK_CHANGES, 0);
		policy_statement_free(statement);
		policy_value_set_free(in_list);
	}
	return ok;
}

/* The other rows that write an extended community leave the route targets. */
static bool targets_stay(void)
{
	struct bgp_policy_link_bandwidth bandwidth = { .bandwidth = 1000 };
	struct ethaddr mac = { .octet = { 2, 0, 0, 0, 0, 1 } };
	struct ipaddr gateway = address("192.0.2.1");
	uint32_t color = 100;
	const struct {
		const struct policy_action_type *type;
		const void *value;
	} rows[] = {
		{ &bgp_policy_set_link_bandwidth, &bandwidth },
		{ &bgp_policy_set_router_mac, &mac },
		{ &bgp_policy_set_gateway_ip, &gateway },
		{ &bgp_policy_set_color, &color },
	};
	const unsigned int had = BIT_RT | BIT_RTIP | BIT_MAC;
	const struct ecommunity *made;
	struct ecommunity *interned;
	bool ok = true;

	for (size_t i = 0; i < array_size(rows); i++) {
		interned = had_new(KIND_PREFIX_IPV4, had, true);
		ask_export();
		change(rows[i].type, rows[i].value);
		made = bgp_attr_get_ecommunity(&route.working);
		for (size_t v = 0; v < array_size(values); v++)
			ok &= !(1U << v & (BIT_RT | BIT_RTIP)) ||
			      (made && ecommunity_include_one((struct ecommunity *)made,
							      (uint8_t *)values[v].octets)) ||
			      fault("%s takes a route target off", rows[i].type->name);
		ask_end();
		had_end(interned);
	}
	return ok;
}

int main(void)
{
	setup("test bgp clause ext community");
	check("set", set_values());
	check("remove", remove_values());
	check("add", add_values());
	check("remove all, open members and patterns", remove_others());
	check("a value becomes another one of its type", another_value());
	check("fields that no community says", local_fields());
	check("whether a policy sets a route target", route_target());
	check("the route targets behind every other row", targets_stay());
	return finish();
}
