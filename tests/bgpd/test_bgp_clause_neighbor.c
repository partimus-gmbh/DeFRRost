// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * from received-from and sent-to: each form against each neighbor at each place
 * that asks a policy, and the question whether a policy reads the receiver.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_membership.h"
#include "bgpd/bgp_policy_render.h"

#include "tests/bgpd/test_bgp_policy_clauses.h"

enum place { RECEIPT, EXPORT, OWN_EXPORT, LEAKED_EXPORT, IN_TABLE, PLACES };

static const char *const place_names[PLACES] = {
	"receipt",
	"export",
	"export of an own route",
	"export of a leaked route",
	"a path in the table",
};

static enum place at;
static struct bgp_path_info_extra_vrfleak leak;
static struct bgp_path_info parent = { .peer = &sender };

static void place_new(enum place place, enum kind kind)
{
	at = place;
	route_new(kind, SAFI_UNICAST);
	if (place == OWN_EXPORT || place == LEAKED_EXPORT)
		route.path.peer = &self;
	if (place == LEAKED_EXPORT) {
		route.path.sub_type = BGP_ROUTE_IMPORTED;
		leak.parent = &parent;
		route.extra.vrfleak = &leak;
	}
	if (place == RECEIPT) {
		ask_receipt();
	} else if (place == IN_TABLE) {
		bgp_attr_working_copy(&route.working, &route.stored);
		bgp_policy_object_over(&route.obj, route.dest, &route.path, &sender, NULL,
				       &route.working);
	} else {
		ask_export();
	}
}

static void place_end(void)
{
	ask_end();
	route.extra.vrfleak = NULL;
	route_end();
}

/* Whether it names the sender and the receiver. */
static const struct {
	const char *text;
	bool from;
	bool to;
} addresses[] = {
	{ "192.0.2.1", true, false }, { "2001:db8::2", false, true }, { "192.0.2.2", false, false },
	{ "0.0.0.0", false, false },  { "::", false, false },	      { "::ffff:192.0.2.1", true, false },
}, interfaces[] = {
	{ "eth1", true, false }, { "eth2", false, true }, { "eth", false, false },
	{ "UPSTREAM", false, false },
}, groups[] = {
	{ "UPSTREAM", true, false }, { "PEERS", false, true }, { "UP", false, false },
	{ "eth1", false, false },
}, prefixes[] = {
	{ "192.0.2.0/24", true, false }, { "2001:db8::/32", false, true },
	{ "192.0.2.0/24 2001:db8::/32", true, true }, { "0.0.0.0/0 ::/0", true, true },
	{ "198.51.100.0/24", false, false },
};

static bool asked(const struct policy_condition_type *type, const void *value, bool due,
		  const char *what)
{
	return holds(type, value) == due ||
	       fault("%s, %s: %s %s is %s", place_names[at], kind_names[route.kind], type->name,
		     what, due ? "false" : "true");
}

static bool every_place(void)
{
	struct policy_prefix_list list, none = {};
	struct ipaddr ip;
	bool from, to, ok = true;

	for (enum place place = 0; place < PLACES; place++)
		for (enum kind kind = 0; kind < KINDS; kind++) {
			place_new(place, kind);
			/* an own route has no sender, a receiver is there on the way out */
			from = place != OWN_EXPORT;
			to = place == EXPORT || place == OWN_EXPORT || place == LEAKED_EXPORT;
			for (size_t i = 0; i < array_size(addresses); i++) {
				ip = address(addresses[i].text);
				ok &= asked(&bgp_policy_received_from_address, &ip,
					    from && addresses[i].from, addresses[i].text);
				ok &= asked(&bgp_policy_sent_to_address, &ip,
					    to && addresses[i].to, addresses[i].text);
			}
			for (size_t i = 0; i < array_size(interfaces); i++) {
				ok &= asked(&bgp_policy_received_from_interface, interfaces[i].text,
					    from && interfaces[i].from, interfaces[i].text);
				ok &= asked(&bgp_policy_sent_to_interface, interfaces[i].text,
					    to && interfaces[i].to, interfaces[i].text);
			}
			for (size_t i = 0; i < array_size(groups); i++) {
				ok &= asked(&bgp_policy_received_from_group, groups[i].text,
					    from && groups[i].from, groups[i].text);
				ok &= asked(&bgp_policy_sent_to_group, groups[i].text,
					    to && groups[i].to, groups[i].text);
			}
			for (size_t i = 0; i < array_size(prefixes); i++) {
				list = list_of(prefixes[i].text);
				ok &= asked(&bgp_policy_received_from_prefix_list, &list,
					    from && prefixes[i].from, prefixes[i].text);
				list_free(&list);
			}
			ok &= asked(&bgp_policy_received_from_prefix_list, &none, false, "no list");
			ok &= asked(&bgp_policy_received_from_this_router, NULL, !from, "");
			place_end();
		}
	return ok;
}

/* A neighbor without an interface and without a group. */
static bool plain_neighbors(void)
{
	bool ok = true;

	sender.conf_if = receiver.conf_if = NULL;
	sender.membership = receiver.membership = NULL;
	place_new(EXPORT, KIND_IPV4);
	ok &= asked(&bgp_policy_received_from_interface, "eth1", false, "eth1");
	ok &= asked(&bgp_policy_sent_to_interface, "eth2", false, "eth2");
	ok &= asked(&bgp_policy_received_from_group, "UPSTREAM", false, "UPSTREAM");
	ok &= asked(&bgp_policy_sent_to_group, "PEERS", false, "PEERS");
	place_end();
	return ok;
}

static const struct policy_condition_type *type_of(const char *name)
{
	const struct policy_render_row *row = policy_render_row_of(bgp_policy_daemon.rows, true,
								   name);

	return row ? row->condition : NULL;
}

/* Alone, and in a statement that is called. Every condition of bgpd is asked. */
static bool receiver_question(void)
{
	bool due, ok = true;

	ok &= type_of("sent-to/address") && type_of("sent-to/interface") &&
	      type_of("sent-to/group");
	for (const struct policy_render_row *row = bgp_policy_daemon.rows; row->condition; row++) {
		const struct policy_condition_type *type = row->condition;
		/* the value is not read here */
		const struct policy_condition_type asks = { .name = type->name,
							    .holds = type->holds,
							    .answers = type->answers };
		struct policy_statement *inner = policy_statement_new("CALLED");
		struct policy_statement *outer = policy_statement_new("OUTER");
		struct policy_statement *all[] = { outer, inner };
		struct policy_builder *builder = policy_builder_new();

		policy_builder_entry(builder, "1", POLICY_ACCEPT);
		policy_builder_condition(builder, &asks, NULL);
		policy_statement_exchange(inner, policy_builder_finish(builder));
		builder = policy_builder_new();
		policy_builder_entry(builder, "1", POLICY_ACCEPT);
		policy_builder_call(builder, inner);
		policy_statement_exchange(outer, policy_builder_finish(builder));
		policy_statements_answer(all, array_size(all));
		due = !strncmp(type->name, "sent-to/", 8);
		ok &= (policy_chain_answer(&inner, 1, POLICY_ASK_RECEIVER, 0) == due &&
		       policy_chain_answer(&outer, 1, POLICY_ASK_RECEIVER, 0) == due) ||
		      fault("%s: %s", type->name, due ? "no" : "yes");
		ok &= policy_chain_answer(&inner, 1, POLICY_ASK_CONDITION, 0);
		policy_statement_free(outer);
		policy_statement_free(inner);
	}
	return ok;
}

int main(void)
{
	static struct bgp_membership upstream = { .name = (char *)"UPSTREAM" };
	static struct bgp_membership peers = { .name = (char *)"PEERS" };

	setup("test bgp clause neighbor");
	sender.membership = &upstream;
	receiver.membership = &peers;
	check("each form at each place", every_place());
	check("neighbors without an interface and a group", plain_neighbors());
	check("which conditions read the receiver", receiver_question());
	return finish();
}
