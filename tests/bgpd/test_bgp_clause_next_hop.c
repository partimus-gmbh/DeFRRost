// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * from next-hop: every form in which bgpd holds a next hop, against addresses and
 * lists of both families, for each kind of route.
 *
 * The table says for each form which addresses the route has. Its own family
 * counts, never that of the prefix.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "nexthop.h"

#include "tests/bgpd/test_bgp_policy_clauses.h"

struct form {
	const char *name;
	uint8_t length;
	const char *v4;
	const char *v4_mp;
	const char *v6;
	const char *v6_local;
	/* what the route has, two at most */
	const char *has[2];
};

static const struct form forms[] = {
	{ "NEXT_HOP", 0, "192.0.2.9", NULL, NULL, NULL, { "192.0.2.9" } },
	{ "IPv4", 4, NULL, "192.0.2.9", NULL, NULL, { "192.0.2.9" } },
	{ "IPv4 beside NEXT_HOP", 4, "192.0.2.9", "192.0.2.9", NULL, NULL, { "192.0.2.9" } },
	{ "NEXT_HOP with a length", 4, "192.0.2.9", NULL, NULL, NULL, { "192.0.2.9" } },
	{ "VPN IPv4", 12, NULL, "192.0.2.9", NULL, NULL, { "192.0.2.9" } },
	{ "IPv6", 16, NULL, NULL, "2001:db8::9", NULL, { "2001:db8::9" } },
	{ "IPv6, old NEXT_HOP", 16, "192.0.2.9", NULL, "2001:db8::9", NULL, { "2001:db8::9" } },
	{ "IPv6 and link-local",
	  32,
	  NULL,
	  NULL,
	  "2001:db8::9",
	  "fe80::9",
	  { "2001:db8::9", "fe80::9" } },
	{ "one IPv6, a link-local not sent",
	  16,
	  NULL,
	  NULL,
	  "2001:db8::9",
	  "fe80::9",
	  { "2001:db8::9" } },
	{ "link-local alone", 16, NULL, NULL, "fe80::9", NULL, { "fe80::9" } },
	{ "VPN IPv6", 24, NULL, NULL, "2001:db8::9", NULL, { "2001:db8::9" } },
	{ "VPN IPv6 and link-local",
	  48,
	  NULL,
	  NULL,
	  "2001:db8::9",
	  "fe80::9",
	  { "2001:db8::9", "fe80::9" } },
	{ "IPv4 in the IPv6 form", 16, NULL, NULL, "::ffff:192.0.2.9", NULL, { "192.0.2.9" } },
	{ "IPv6 without a length", 0, NULL, NULL, "2001:db8::9", NULL, { "2001:db8::9" } },
	/* this router makes each attribute with the length of an IPv6 next hop */
	{ "IPv4, of this router", 16, "192.0.2.9", NULL, NULL, NULL, { "192.0.2.9" } },
	{ "none, of this router", 16, NULL, NULL, NULL, NULL, { NULL } },
	{ "none", 0, NULL, NULL, NULL, NULL, { NULL } },
};

static const char *const addresses[] = {
	"192.0.2.9", "192.0.2.8", "0.0.0.0", "2001:db8::9", "2001:db8::8", "fe80::9", "::",
};

/* the addresses above that each list has */
static const struct {
	const char *prefixes;
	const char *members;
} lists[] = {
	{ "192.0.2.0/24", "192.0.2.9 192.0.2.8" },
	{ "192.0.2.9/32", "192.0.2.9" },
	{ "2001:db8::/32", "2001:db8::9 2001:db8::8" },
	{ "fe80::/10", "fe80::9" },
	{ "192.0.2.8/32 2001:db8::9/128", "192.0.2.8 2001:db8::9" },
	{ "0.0.0.0/0", "192.0.2.9 192.0.2.8 0.0.0.0" },
	{ "::/0", "2001:db8::9 2001:db8::8 fe80::9 ::" },
	{ "", "" },
};

static bool is_member(const char *members, const char *one)
{
	char text[256];
	char *rest = text;
	const char *member;

	strlcpy(text, members, sizeof(text));
	while ((member = strsep(&rest, " ")))
		if (*member && strmatch(member, one))
			return true;
	return false;
}

static void form_set(struct attr *attr, const struct form *form)
{
	struct ipaddr ip;

	attr->mp_nexthop_len = form->length;
	if (form->v4) {
		ip = address(form->v4);
		attr->nexthop = ip.ipaddr_v4;
	}
	if (form->v4_mp) {
		ip = address(form->v4_mp);
		attr->mp_nexthop_global_in = ip.ipaddr_v4;
	}
	if (form->v6)
		assert(inet_pton(AF_INET6, form->v6, &attr->mp_nexthop_global) == 1);
	if (form->v6_local)
		assert(inet_pton(AF_INET6, form->v6_local, &attr->mp_nexthop_local) == 1);
}

/* What the route of the kind has as its i-th next hop, one that has none has 0. */
static const char *hop_of(const struct form *form, enum kind kind, unsigned int i)
{
	if (i == 0 && !form->has[0])
		return kind == KIND_IPV6 ? "::" : "0.0.0.0";
	return form->has[i];
}

static bool asked(const struct form *form, const char *where)
{
	const char *first = hop_of(form, route.kind, 0), *second = hop_of(form, route.kind, 1);
	struct policy_prefix_list list;
	struct ipaddr ip;
	bool due, ok = true;

	for (size_t i = 0; i < array_size(addresses); i++) {
		ip = address(addresses[i]);
		due = strmatch(addresses[i], first) || (second && strmatch(addresses[i], second));
		ok &= holds(&bgp_policy_next_hop_address, &ip) == due ||
		      fault("%s, %s, %s: %s is %s", kind_names[route.kind], form->name, where,
			    addresses[i], due ? "not found" : "found");
	}
	for (size_t i = 0; i < array_size(lists); i++) {
		list = list_of(lists[i].prefixes);
		due = is_member(lists[i].members, first) ||
		      (second && is_member(lists[i].members, second));
		ok &= holds(&bgp_policy_next_hop_prefix_list, &list) == due ||
		      fault("%s, %s, %s: the list '%s' %s", kind_names[route.kind], form->name,
			    where, lists[i].prefixes, due ? "does not match" : "matches");
		list_free(&list);
	}
	list.set = NULL;
	ok &= !holds(&bgp_policy_next_hop_prefix_list, &list) || fault("no list matches");
	return ok;
}

static bool every_form(void)
{
	bool ok = true;

	for (enum kind kind = 0; kind < KINDS; kind++)
		for (size_t i = 0; i < array_size(forms); i++) {
			/* without a length the family of the prefix says which field */
			if (!forms[i].length &&
			    (forms[i].v6 ? kind != KIND_IPV6 : forms[i].v4 && kind == KIND_IPV6))
				continue;
			route_new(kind, SAFI_UNICAST);
			form_set(&route.stored, &forms[i]);
			ask_receipt();
			ok &= asked(&forms[i], "received");
			ask_end();

			/* a session with IPv6 next hops makes room for one before the policy */
			ask_export();
			route.working.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
			ok &= asked(&forms[i], "sent");
			ask_end();

			/* an entry before set another one */
			ask_export();
			route.obj.next_hop_set = true;
			form_set(&route.working, &forms[1]);
			ok &= asked(&forms[1], "set by the policy");
			ask_end();
			route_end();
		}
	return ok;
}

static bool blackhole(void)
{
	static const struct {
		enum nexthop_types_t type;
		bool due;
	} types[] = {
		{ 0, false },
		{ NEXTHOP_TYPE_IPV4, false },
		{ NEXTHOP_TYPE_IPV6_IFINDEX, false },
		{ NEXTHOP_TYPE_IFINDEX, false },
		{ NEXTHOP_TYPE_BLACKHOLE, true },
	};
	bool ok = true;

	for (enum kind kind = 0; kind < KINDS; kind++)
		for (size_t i = 0; i < array_size(types); i++) {
			/* also an IPv4 route whose next hop is IPv6: its NEXT_HOP is 0.0.0.0 */
			route_new(kind, SAFI_UNICAST);
			form_set(&route.stored, &forms[5]);
			route.stored.nh_type = types[i].type;
			ask_export();
			ok &= holds(&bgp_policy_next_hop_blackhole, NULL) == types[i].due ||
			      fault("%s: type %u", kind_names[kind], types[i].type);
			ask_end();
			route_end();
		}
	return ok;
}

int main(void)
{
	setup("test bgp clause next hop");
	check("each form of a next hop against addresses and lists", every_form());
	check("a next hop that drops", blackhole());
	return finish();
}
