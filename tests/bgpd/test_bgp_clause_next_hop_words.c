// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Every word of the next hop that an action has, in each order of two and of
 * three of them, on a route that came with an IPv4 or an IPv6 next hop.
 *
 * The last word counts, as if it stood alone. The leaves with an address add up
 * with those before them, up to a word that is none: one entry with all of them
 * says the same. An address of the other family ends those before it, too, and
 * an IPv4 address the preference among the IPv6 ones. A word that says nothing
 * about the route is as if it was not there.
 *
 * Compared: the fields of the attribute with what is said of them, and the next
 * hop that a packet gets from it. Told by the words themselves: the preference,
 * and the address that a reader behind the policy finds as the given one.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_next_hop_sent.h"
#include "bgpd/bgp_updgrp.h"

#include "tests/bgpd/test_bgp_policy_clauses.h"

/* The leaves with an address, as bits: an entry can have several. */
#define IPV4   (1U << 0)
#define GLOBAL (1U << 1)
#define LOCAL  (1U << 2)
#define PREFER (1U << 3)

static const struct word {
	const char *name;
	/* the leaves with an address */
	unsigned int leaves;
	/* else a type of its own, with an address or without */
	const struct policy_action_type *type;
	const char *address;
	/* the other end of the session that the route came over */
	const char *remote;
} words[] = {
	{ "self", 0, &bgp_policy_set_next_hop_self, NULL },
	{ "unchanged", 0, &bgp_policy_set_next_hop_unchanged, NULL },
	{ "peer-address ipv4", 0, &bgp_policy_set_next_hop_peer_address, NULL, "192.0.2.1" },
	{ "peer-address ipv6", 0, &bgp_policy_set_next_hop_peer_address, NULL, "2001:db8::1" },
	{ "peer-address link-local", 0, &bgp_policy_set_next_hop_peer_address, NULL, "fe80::1" },
	{ "override-keep-label ipv4", 0, &bgp_policy_set_next_hop_keep_label, "192.0.2.40" },
	{ "override-keep-label ipv6", 0, &bgp_policy_set_next_hop_keep_label, "2001:db8::40" },
	{ "vpn-export-next-hop ipv4", 0, &bgp_policy_set_vpn_export_next_hop, "192.0.2.50" },
	{ "vpn-export-next-hop ipv6", 0, &bgp_policy_set_vpn_export_next_hop, "2001:db8::50" },
	{ "ipv4-address", IPV4 },
	{ "ipv6-global", GLOBAL },
	{ "ipv6-link-local", LOCAL },
	{ "ipv6-prefer-global", PREFER },
	{ "ipv4-address ipv6-global", IPV4 | GLOBAL },
	{ "ipv6-global ipv6-link-local", GLOBAL | LOCAL },
	{ "ipv6-global ipv6-prefer-global", GLOBAL | PREFER },
	{ "ipv4-address ipv6-prefer-global", IPV4 | PREFER },
	{ "ipv4-address ipv6-global ipv6-prefer-global", IPV4 | GLOBAL | PREFER },
};
#define WORDS array_size(words)

static const struct came {
	const char *name;
	enum kind kind;
	bool ipv6;
} cames[] = {
	{ "an IPv4 route", KIND_IPV4, false },
	{ "an IPv4 route with an IPv6 next hop", KIND_IPV4, true },
	{ "an IPv6 route", KIND_IPV6, true },
};

/* What is left of the words before the last one: one word, or leaves that add up. */
struct due {
	const struct word *word;
	unsigned int leaves;
};

static void leaves_run(unsigned int leaves)
{
	struct ipaddr v4 = address("192.0.2.77"), v6 = address("2001:db8:77::1");
	struct ipaddr local = address("fe80::77");
	struct bgp_policy_next_hop_value value = {
		.has_ipv4 = leaves & IPV4,
		.has_ipv6_global = leaves & GLOBAL,
		.has_ipv6_link_local = leaves & LOCAL,
		.ipv6_prefer_global = leaves & PREFER,
		.ipv4 = v4.ipaddr_v4,
		.ipv6_global = v6.ipaddr_v6,
		.ipv6_link_local = local.ipaddr_v6,
	};

	change(&bgp_policy_set_next_hop, &value);
}

static void word_run(const struct word *word)
{
	union sockunion remote;
	struct ipaddr hop;

	if (word->remote) {
		assert(!str2sockunion(word->remote, &remote));
		sender.connection->su_remote = &remote;
		change(word->type, NULL);
		sender.connection->su_remote = NULL;
	} else if (!word->type) {
		leaves_run(word->leaves);
	} else if (word->address) {
		hop = address(word->address);
		change(word->type, &hop);
	} else {
		change(word->type, NULL);
	}
}

/* The words that count after one more. */
static void due_add(struct due *due, const struct word *word, enum kind kind)
{
	unsigned int leaves = word->leaves;

	/* no IPv6 route is reached over an IPv4 address */
	if (kind == KIND_IPV6 && word->remote && !strchr(word->remote, ':'))
		return;
	if (word->type) {
		*due = (struct due){ .word = word };
		return;
	}
	/* the route has one family, and an IPv4 address goes before all of IPv6 */
	if (kind == KIND_IPV6)
		leaves &= ~IPV4;
	else if (leaves & IPV4)
		leaves = IPV4;
	if (!leaves)
		return;
	due->word = NULL;
	if (leaves & IPV4)
		due->leaves = 0;
	if (leaves & (GLOBAL | LOCAL))
		due->leaves &= ~IPV4;
	due->leaves |= leaves;
}

/* What is left of the words, run without the others. */
static void due_run(const struct due *due)
{
	if (due->word) {
		word_run(due->word);
		return;
	}
	/* a preference that is left beside an IPv4 address was said behind it */
	if (due->leaves & IPV4)
		leaves_run(IPV4);
	if (due->leaves & ~IPV4)
		leaves_run(due->leaves & ~IPV4);
}

/* The address that a word gives, NULL for a word without one and for a link-local one. */
static const char *due_given(const struct due *due, enum kind kind)
{
	const char *text;

	if (!due->word)
		return due->leaves & IPV4     ? "192.0.2.77"
		       : due->leaves & GLOBAL ? "2001:db8:77::1"
					      : NULL;
	text = due->word->address ?: due->word->remote;
	if (!text || !strncmp(text, "fe80:", 5))
		return NULL;
	/* in the packet of an IPv6 route, and the label is that of the received one */
	if (kind == KIND_IPV6 && due->word->type == &bgp_policy_set_next_hop_keep_label &&
	    !strchr(text, ':'))
		return "::ffff:192.0.2.40";
	return text;
}

/* The attribute says what the words said: the preference, and the address they gave. */
static bool says_so(const struct due *due, enum kind kind)
{
	const struct attr *attr = &route.working;
	const bool prefer = !due->word && due->leaves & PREFER;
	const bool local = due->word ? due->word->remote && !strncmp(due->word->remote, "fe80:", 5)
				     : due->leaves & LOCAL;
	const char *text = due_given(due, kind);
	struct prefix given, want = {};

	bgp_attr_next_hop_given(attr, kind == KIND_IPV6 ? AF_INET6 : AF_INET, &given);
	assert(!text || str2prefix(text, &want));
	return !CHECK_FLAG(attr->nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL) == !prefer &&
	       !CHECK_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV6_PREFER_GLOBAL_CHANGED) ==
		       !prefer &&
	       !CHECK_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV6_LL_NHOP_CHANGED) == !local &&
	       given.family == want.family && (!text || prefix_same(&given, &want));
}

static void came_new(const struct came *came)
{
	struct ipaddr v4 = address("192.0.2.9"), v6 = address("2001:db8::9");
	struct ipaddr local = address("fe80::9");
	struct prefix hop = { .family = AF_INET, .prefixlen = IPV4_MAX_BITLEN };

	route_new(came->kind, SAFI_UNICAST);
	hop.u.prefix4 = v4.ipaddr_v4;
	if (came->ipv6) {
		hop.family = AF_INET6;
		hop.u.prefix6 = v6.ipaddr_v6;
	}
	bgp_attr_next_hop_set(&route.stored, &hop, hop.family);
	if (came->ipv6) {
		route.stored.mp_nexthop_local = local.ipaddr_v6;
		route.stored.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
	}
}

/* The next hop of the attribute, what is said of it, and the two forms a packet has it in. */
static const char *next_hop_text(char *text, size_t len)
{
	const struct attr *attr = &route.working;
	const afi_t afi = route.kind == KIND_IPV6 ? AFI_IP6 : AFI_IP;
	struct bgp_next_hop_field field;

	snprintfrr(text, len, "%pI4 %pI4 %pI6 %pI6 length %u%s%s read %d said %#x", &attr->nexthop,
		   &attr->mp_nexthop_global_in, &attr->mp_nexthop_global, &attr->mp_nexthop_local,
		   attr->mp_nexthop_len,
		   bgp_attr_exists(attr, BGP_ATTR_NEXT_HOP) ? " NEXT_HOP" : "",
		   CHECK_FLAG(attr->nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL) ? " prefer" : "",
		   route.obj.next_hop_set, attr->rmap_change_flags);
	for (unsigned int extended = 0; extended < 2; extended++) {
		COND_FLAG(receiver.af_cap[AFI_IP][SAFI_UNICAST], PEER_CAP_ENHE_AF_NEGO, extended);
		field = bgp_next_hop_field_of(attr, &receiver, afi, SAFI_UNICAST);
		csnprintfrr(text, len, ", field %u %u %pI4 %pI6 %pI6 %#x", field.afi, field.length,
			    &field.ipv4, &field.global, &field.local, field.flags);
	}
	UNSET_FLAG(receiver.af_cap[AFI_IP][SAFI_UNICAST], PEER_CAP_ENHE_AF_NEGO);
	return text;
}

/* An IPv6 address that a policy names is there. */
static bool named_is_there(void)
{
	struct bgp_next_hop_field field;

	SET_FLAG(receiver.af_cap[AFI_IP][SAFI_UNICAST], PEER_CAP_ENHE_AF_NEGO);
	field = bgp_next_hop_field_of(&route.working, &receiver,
				      route.kind == KIND_IPV6 ? AFI_IP6 : AFI_IP, SAFI_UNICAST);
	UNSET_FLAG(receiver.af_cap[AFI_IP][SAFI_UNICAST], PEER_CAP_ENHE_AF_NEGO);
	return !CHECK_FLAG(field.flags, BPKT_ATTRVEC_FLAGS_RMAP_IPV6_GNH_CHANGED |
						BPKT_ATTRVEC_FLAGS_RMAP_VPNV6_GNH_CHANGED) ||
	       !IN6_IS_ADDR_UNSPECIFIED(&field.global);
}

/* The words one behind the other against what is left of them. */
static bool order(const struct came *came, const size_t *at, unsigned int count, bool say)
{
	char made[512], alone[512];
	struct due due = {};
	bool ok;

	came_new(came);
	ask_export();
	for (unsigned int i = 0; i < count; i++) {
		word_run(&words[at[i]]);
		due_add(&due, &words[at[i]], came->kind);
	}
	next_hop_text(made, sizeof(made));
	ok = named_is_there() && says_so(&due, came->kind);
	ask_end();
	ask_export();
	due_run(&due);
	next_hop_text(alone, sizeof(alone));
	ask_end();
	route_end();
	if (ok && strmatch(made, alone))
		return true;
	return say &&
	       fault("%s: %s, %s, %s: '%s', %s '%s'", came->name, words[at[0]].name,
		     count > 1 ? words[at[1]].name : "-", count > 2 ? words[at[2]].name : "-",
		     made, ok ? "not" : "which says it wrong, against", alone);
}

static bool every_order(unsigned int count)
{
	unsigned int asked = 0, wrong = 0;
	size_t at[3] = {};

	for (size_t c = 0; c < array_size(cames); c++)
		for (at[0] = 0; at[0] < WORDS; at[0]++)
			for (at[1] = 0; at[1] < (count > 1 ? WORDS : 1); at[1]++)
				for (at[2] = 0; at[2] < (count > 2 ? WORDS : 1); at[2]++) {
					asked++;
					/* the first ones say enough */
					wrong += !order(&cames[c], at, count, wrong < 10);
				}
	printf("%u orders of %u words, %u wrong\n", asked, count, wrong);
	return !wrong;
}

int main(void)
{
	const size_t global = 10, ipv4 = 9, both = 14, prefer = 15;

	setup("test bgp clause next hop words");
	assert(words[global].leaves == GLOBAL && words[ipv4].leaves == IPV4);
	assert(words[both].leaves == (GLOBAL | LOCAL) && words[prefer].leaves == (GLOBAL | PREFER));
	check("an IPv4 address behind an IPv6 one",
	      order(&cames[0], (const size_t[]){ global, ipv4 }, 2, true));
	check("an IPv4 address ends the preference among IPv6 ones",
	      order(&cames[0], (const size_t[]){ prefer, ipv4, both }, 3, true));
	check("one word says what it gives", every_order(1));
	check("two words", every_order(2));
	check("three words", every_order(3));
	return finish();
}
