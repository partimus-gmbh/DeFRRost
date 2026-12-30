// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * action next-hop { self, unchanged, override-keep-label }: what is in the
 * attribute behind them, for each kind of route and any two of them behind each
 * other, and the label that a labeled route goes out with then.
 *
 * The label has to belong to the next hop: with the address of this router the
 * one that this router gave out, else the one the route came with.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_label.h"

#include "tests/bgpd/test_bgp_policy_clauses.h"

enum word { NONE, SELF, UNCHANGED, KEEP_IPV4, KEEP_IPV6, WORDS };

static const char *const word_names[WORDS] = {
	"nothing", "self", "unchanged", "override 192.0.2.40", "override 2001:db8::40",
};

static void word_run(enum word word)
{
	struct ipaddr v4 = address("192.0.2.40"), v6 = address("2001:db8::40");

	switch (word) {
	case SELF:
		change(&bgp_policy_set_next_hop_self, NULL);
		break;
	case UNCHANGED:
		change(&bgp_policy_set_next_hop_unchanged, NULL);
		break;
	case KEEP_IPV4:
		change(&bgp_policy_set_next_hop_keep_label, &v4);
		break;
	case KEEP_IPV6:
		change(&bgp_policy_set_next_hop_keep_label, &v6);
		break;
	case NONE:
	case WORDS:
		break;
	}
}

/* A route with a next hop of the family of its kind: IPv4 for EVPN. */
static void hop_new(enum kind kind, safi_t safi)
{
	struct ipaddr v4 = address("192.0.2.9"), v6 = address("2001:db8::9");
	struct ipaddr local = address("fe80::9");

	route_new(kind, safi);
	if (kind == KIND_IPV6) {
		route.stored.mp_nexthop_global = v6.ipaddr_v6;
		route.stored.mp_nexthop_local = local.ipaddr_v6;
		route.stored.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
		return;
	}
	route.stored.nexthop = v4.ipaddr_v4;
	bgp_attr_set(&route.stored, BGP_ATTR_NEXT_HOP);
	if (kind != KIND_IPV4 || safi == SAFI_MPLS_VPN) {
		route.stored.mp_nexthop_global_in = v4.ipaddr_v4;
		route.stored.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	}
}

/* On the way out, to a session that is not told the link-local address. */
static void ask_session(void)
{
	ask_export();
	if (route.kind != KIND_IPV6)
		return;
	memset(&route.working.mp_nexthop_local, 0, sizeof(route.working.mp_nexthop_local));
	route.working.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
}

/* What a condition behind the word finds, and what the sender of the packet reads. */
static bool word_due(enum word word, const char *before)
{
	const struct attr *attr = &route.working;
	uint16_t flags = attr->rmap_change_flags;
	bool mapped = word == KEEP_IPV4 && route.kind == KIND_IPV6;
	const char *hops[WORDS] = {
		[NONE] = route.kind == KIND_IPV6 ? "2001:db8::9" : "192.0.2.9",
		[SELF] = route.kind == KIND_IPV6 ? "::" : "0.0.0.0",
		[UNCHANGED] = route.kind == KIND_IPV6 ? "2001:db8::9" : "192.0.2.9",
		[KEEP_IPV4] = "192.0.2.40",
		[KEEP_IPV6] = "2001:db8::40",
	};
	const uint16_t kept = BATTR_RMAP_LABEL_RECEIVED;
	const uint16_t due[WORDS] = {
		[SELF] = BATTR_RMAP_NEXTHOP_PEER_ADDRESS | BATTR_RMAP_LABEL_OWN,
		[UNCHANGED] = BATTR_RMAP_NEXTHOP_UNCHANGED | kept,
		[KEEP_IPV4] = (mapped ? BATTR_RMAP_IPV6_GLOBAL_NHOP_CHANGED
				      : BATTR_RMAP_IPV4_NHOP_CHANGED) |
			      kept,
		[KEEP_IPV6] = BATTR_RMAP_IPV6_GLOBAL_NHOP_CHANGED | kept,
	};
	struct ipaddr hop = address(hops[word]), local = address("fe80::9");
	bool ok = true;

	/* the link-local address of the route, not one of the packet */
	ok &= holds(&bgp_policy_next_hop_address, &local) ==
		      (route.kind == KIND_IPV6 && word == UNCHANGED) ||
	      fault("%s, %s behind %s: the link-local address", kind_names[route.kind],
		    word_names[word], before);

	ok &= holds(&bgp_policy_next_hop_address, &hop) ||
	      fault("%s, %s behind %s: the next hop is not %s", kind_names[route.kind],
		    word_names[word], before, hops[word]);
	ok &= flags == due[word] ||
	      fault("%s, %s behind %s: flags %#x, not %#x", kind_names[route.kind],
		    word_names[word], before, flags, due[word]);
	/* the family that is sent: an IPv4 address of an IPv6 route goes in its mapped form */
	if (word == KEEP_IPV6 || mapped)
		ok &= attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL &&
		      !bgp_attr_exists(attr, BGP_ATTR_NEXT_HOP) &&
		      attr->nexthop.s_addr == INADDR_ANY;
	else if (word == KEEP_IPV4)
		ok &= attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4 &&
		      attr->nexthop.s_addr == attr->mp_nexthop_global_in.s_addr &&
		      IN6_IS_ADDR_UNSPECIFIED(&attr->mp_nexthop_global);
	if (word == SELF)
		ok &= attr->nexthop.s_addr == INADDR_ANY &&
		      attr->mp_nexthop_global_in.s_addr == INADDR_ANY &&
		      IN6_IS_ADDR_UNSPECIFIED(&attr->mp_nexthop_global) &&
		      IN6_IS_ADDR_UNSPECIFIED(&attr->mp_nexthop_local);
	return ok || fault("%s, %s behind %s", kind_names[route.kind], word_names[word], before);
}

/* The last word counts, and nothing of the one before it is left. */
static bool two_words(void)
{
	struct attr alone;
	bool ok = true;

	for (enum kind kind = 0; kind < KINDS; kind++)
		for (enum word second = SELF; second < WORDS; second++) {
			hop_new(kind, SAFI_UNICAST);
			ask_session();
			word_run(second);
			ok &= word_due(second, "nothing");
			alone = route.working;
			ask_end();
			for (enum word first = SELF; first < WORDS; first++) {
				ask_session();
				word_run(first);
				word_run(second);
				ok &= word_due(second, word_names[first]);
				ok &= (route.working.nexthop.s_addr == alone.nexthop.s_addr &&
				       route.working.mp_nexthop_len == alone.mp_nexthop_len &&
				       route.working.flag == alone.flag &&
				       IPV6_ADDR_SAME(&route.working.mp_nexthop_global,
						      &alone.mp_nexthop_global) &&
				       route.working.mp_nexthop_global_in.s_addr ==
					       alone.mp_nexthop_global_in.s_addr) ||
				      fault("%s: %s leaves a part of itself to %s",
					    kind_names[kind], word_names[first],
					    word_names[second]);
				ask_end();
			}
			route_end();
		}
	return ok;
}

/* An EVPN route has a next hop of the family of the session, any other the length it has. */
static bool self_family(void)
{
	bool ok = true;

	for (unsigned int i = 0; i < 2; i++) {
		receiver.nexthop.afi = i ? AFI_IP6 : AFI_IP;
		hop_new(KIND_PREFIX_IPV4, SAFI_EVPN);
		ask_export();
		word_run(SELF);
		ok &= route.working.mp_nexthop_len ==
			      (i ? BGP_ATTR_NHLEN_IPV6_GLOBAL : BGP_ATTR_NHLEN_IPV4) ||
		      fault("the length is %u", route.working.mp_nexthop_len);
		ask_end();
		route_end();
	}
	receiver.nexthop.afi = AFI_UNSPEC;

	/* a session that is told both addresses of an IPv6 route */
	hop_new(KIND_IPV6, SAFI_UNICAST);
	ask_export();
	word_run(SELF);
	ok &= (IN6_IS_ADDR_UNSPECIFIED(&route.working.mp_nexthop_global) &&
	       IN6_IS_ADDR_UNSPECIFIED(&route.working.mp_nexthop_local) &&
	       route.working.mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL) ||
	      fault("an address of the route is left");
	ask_end();
	route_end();
	return ok;
}

#define RECEIVED_LABEL 100

static uint32_t vpn_label(void)
{
	mpls_label_t labels[BGP_MAX_LABELS] = { MPLS_INVALID_LABEL };
	uint8_t count = 0;

	bgp_path_adv_labels(route.dest, &route.path, &receiver,
			    route.kind == KIND_IPV6 ? AFI_IP6 : AFI_IP, SAFI_MPLS_VPN,
			    &route.working, labels, &count);
	return count && bgp_is_valid_label(&labels[0]) ? decode_label(&labels[0]) : 0;
}

/* A VPN route keeps the label it came with, whatever the word. */
static bool vpn_labels(enum kind kind)
{
	struct bgp_labels coded = { .num_labels = 1 };
	bool ok = true;

	encode_label(RECEIVED_LABEL, &coded.label[0]);
	bgp_set_valid_label(&coded.label[0]);
	for (enum word word = NONE; word < WORDS; word++) {
		if (word == SELF)
			continue;
		hop_new(kind, SAFI_MPLS_VPN);
		route.extra.labels = &coded;
		ask_export();
		word_run(word);
		ok &= vpn_label() == RECEIVED_LABEL ||
		      fault("%s: label %u", word_names[word], vpn_label());
		ask_end();
		route.extra.labels = NULL;
		route_end();
	}
	return ok;
}

int main(void)
{
	setup("test bgp clause next hop set");
	check("each word, alone and behind each other one", two_words());
	check("self in the family and the length of the session", self_family());
	check("the label of a VPN route stays", vpn_labels(KIND_IPV4) & vpn_labels(KIND_IPV6));
	return finish();
}
