// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What each place of bgpd shows to a chain of policies, and what it makes of
 * the answer (bgpd/bgp_policy_ask.h).
 *
 * Every place asks a chain of two names. The first changes the route and goes
 * on, the second has one condition: it accepts when the condition holds, so its
 * answer is what the place shows.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_chain.h"
#include "policy_check.h"
#include "policy_config.h"
#include "policy_release.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_dpath_wire.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_own_as_grant.h"
#include "bgpd/bgp_policy_ask.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_policy_clauses.h"

/* what the path in the table has, and what the two policies make of it */
#define PATH_TAG      3
#define PATH_METRIC   50
#define FIRST_TAG     7
#define FIRST_COLOR   9
#define SECOND_METRIC 5
/* of a color that nobody wrote */
#define NO_COLOR 1234

static const struct bgp_dpath_domain domain = {
	.id = { .global_admin = 65001, .local_admin = 1 },
	.isf = BGP_DPATH_ISF_EVPN,
};

/* ---- the policies ---- */

static void *number(uint32_t value)
{
	uint32_t *new = bgp_policy_value_new(sizeof(*new));

	*new = value;
	return new;
}

static void *metric(uint32_t value)
{
	struct bgp_policy_number *new = bgp_policy_value_new(sizeof(*new));

	new->number = value;
	return new;
}

static void *address_value(const char *text)
{
	struct ipaddr *new = bgp_policy_value_new(sizeof(*new));

	*new = address(text);
	return new;
}

static void policy_is(const char *name, struct policy_builder *builder)
{
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, name),
				    policy_builder_finish(builder), NULL);
	policy_config_settle();
}

/* The first name of every chain: it says something of each route and goes on. */
static void first_be(void)
{
	struct policy_builder *builder = policy_builder_new();

	policy_builder_entry(builder, "10", POLICY_NEXT_POLICY);
	policy_builder_action(builder, &bgp_policy_set_tag, number(FIRST_TAG));
	policy_builder_action(builder, &bgp_policy_set_color, number(FIRST_COLOR));
	policy_is("first", builder);
}

/* The second: it accepts what the condition holds for, NULL for every route of the families. */
static void second_be(const struct policy_condition_type *type, void *value, uint32_t families)
{
	struct policy_builder *builder = policy_builder_new();

	policy_builder_entry(builder, "10", POLICY_ACCEPT);
	policy_builder_families(builder, families);
	if (type)
		policy_builder_condition(builder, type, value);
	policy_builder_action(builder, &bgp_policy_set_metric, metric(SECOND_METRIC));
	policy_builder_default(builder, POLICY_REJECT);
	policy_is("second", builder);
}

/* ---- the places ---- */

/* What came back from a place. */
struct answer {
	bool accept;
	/* the attribute as the caller has it then, and whether the place gives one at all */
	struct attr attr;
	bool has_attr;
	uint32_t color;
	bool has_color;
	struct policy_result result;
	struct prefix hop;
	/* an attribute whose parts attr names, NULL for none */
	struct attr *interned;
};

struct place {
	const char *name;
	void (*ask)(const struct policy_chain *chain, struct answer *answer);
	enum policy_family family;
	/* what the conditions see */
	bool from_sender;
	bool from_this_router;
	bool to_receiver;
	bool protocol;
	bool path_tag;
	bool first_tag;
	/* a reject leaves the attribute as it was */
	bool kept;
};

static void ask_import(const struct policy_chain *chain, struct answer *answer)
{
	bgp_attr_working_copy(&answer->attr, &route.stored);
	answer->has_attr = answer->has_color = true;
	answer->accept = bgp_policy_ask_import(chain, AFI_IP, SAFI_UNICAST, &sender, route.dest,
					       NULL, &answer->attr, &answer->color);
}

static void ask_own_as(const struct policy_chain *chain, struct answer *answer)
{
	answer->accept = bgp_policy_ask_own_as(chain, AFI_IP, SAFI_LABELED_UNICAST, &sender,
					       route.dest, NULL, NULL, &route.stored)
				 .kind != OWN_AS_ANSWER_DENIED;
}

static void ask_to_receiver(const struct policy_chain *chain, struct answer *answer)
{
	bgp_attr_working_copy(&answer->attr, &route.stored);
	answer->has_attr = true;
	answer->accept = bgp_policy_ask_export(chain, AFI_IP, SAFI_MULTICAST, &receiver, &sender,
					       route.dest, &route.path, false, &answer->attr);
}

/* A reflected route: the attribute that goes out is never changed. */
static void ask_reflected(const struct policy_chain *chain, struct answer *answer)
{
	struct attr attr;

	bgp_attr_working_copy(&attr, &route.stored);
	answer->accept = bgp_policy_ask_export(chain, AFI_IP, SAFI_UNICAST, &receiver, &sender,
					       route.dest, &route.path, true, &attr);
	if (attr.tag != PATH_TAG || attr.med != PATH_METRIC)
		answer->accept = fault("a reflected route has tag %u and metric %u", attr.tag,
				       attr.med);
	bgp_attr_working_copy_drop(&attr);
}

static void ask_advertise(const struct policy_chain *chain, struct answer *answer)
{
	bgp_attr_working_copy(&answer->attr, &route.stored);
	answer->has_attr = true;
	answer->accept = bgp_policy_ask_advertise(chain, AFI_IP, SAFI_UNICAST, &receiver, &sender,
						  route.dest, &route.path, &answer->attr);
}

static void ask_shown(const struct policy_chain *chain, struct answer *answer)
{
	bgp_attr_working_copy(&answer->attr, &route.stored);
	answer->has_attr = true;
	/* the show of what the neighbor has got, who is the sender here */
	answer->accept = bgp_policy_ask_shown(chain, AFI_IP, SAFI_UNICAST, &sender, &route.prefix,
					      &answer->attr);
}

static void ask_path(const struct policy_chain *chain, struct answer *answer)
{
	answer->accept = bgp_policy_ask_path(chain, AFI_IP, SAFI_UNICAST, route.dest, &route.path);
}

static void ask_rib(const struct policy_chain *chain, struct answer *answer)
{
	struct attr told;

	answer->accept = bgp_policy_ask_rib(chain, AFI_IP, SAFI_UNICAST, &route.path, &told);
	bgp_attr_working_copy(&answer->attr, &told);
	answer->has_attr = true;
}

static void ask_made(const struct policy_chain *chain, struct answer *answer)
{
	bgp_attr_working_copy(&answer->attr, &route.stored);
	answer->has_attr = answer->has_color = true;
	answer->accept = bgp_policy_ask_made(chain, AFI_IP, SAFI_UNICAST, &bgp, &route.prefix,
					     route.path.type, &answer->attr, &answer->color);
}

static void ask_default(const struct policy_chain *chain, struct answer *answer)
{
	struct attr attr;

	bgp_attr_default_set(&attr, &bgp, BGP_ORIGIN_IGP);
	/* the default route goes out with what the other places keep of the path */
	bgp_attr_set_dpath(&attr, bgp_attr_get_dpath(&route.stored));
	answer->accept = bgp_policy_ask_default(chain, AFI_IP, SAFI_UNICAST, &bgp, route.dest,
						&route.path, &attr, &answer->attr, &answer->result);
	answer->has_attr = answer->accept;
	aspath_unintern(&attr.aspath);
	bgp_attr_set_dpath(&attr, NULL);
	bgp_attr_flush(&attr);
}

static void ask_suppress(const struct policy_chain *chain, struct answer *answer)
{
	answer->accept = bgp_policy_ask_suppress(chain, AFI_IP, SAFI_UNICAST, &bgp, &route.path);
}

static void ask_srv6_sid(const struct policy_chain *chain, struct answer *answer)
{
	answer->accept = bgp_policy_ask_srv6_sid(chain, AFI_IP, SAFI_UNICAST, &bgp, route.dest,
						 &route.path);
}

static void ask_leak(const struct policy_chain *chain, struct answer *answer)
{
	bgp_attr_working_copy(&answer->attr, &route.stored);
	answer->has_attr = answer->has_color = true;
	answer->accept = bgp_policy_ask_leak(chain, AFI_IP, SAFI_UNICAST, &sender, &route.path,
					     &answer->attr, &answer->hop, &answer->color);
}

/* The source is a route that came with a gateway IP, which is not the tenant's to tell. */
static void ask_tenant_export(const struct policy_chain *chain, struct answer *answer)
{
	struct bgp_route_evpn *overlay = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*overlay));
	struct attr attr, *source, *mapped = NULL;

	bgp_attr_working_copy(&attr, &route.stored);
	overlay->type = OVERLAY_INDEX_GATEWAY_IP;
	overlay->gw_ip = address("192.0.2.77");
	bgp_attr_set_evpn_overlay(&attr, overlay);
	source = bgp_attr_intern(&attr);

	answer->accept = bgp_policy_ask_tenant_export(chain, AFI_IP, SAFI_UNICAST, &bgp,
						      &route.prefix, route.dest, &route.path,
						      source, &mapped);
	if (answer->accept != !!mapped)
		answer->accept =
			fault("a route into EVPN: the attribute does not go with the answer");
	if (mapped) {
		if (bgp_attr_get_evpn_overlay(mapped))
			answer->accept = fault("a route into EVPN has the gateway of its source");
		bgp_attr_working_copy(&answer->attr, mapped);
		answer->has_attr = true;
		answer->interned = mapped;
	}
	bgp_attr_unintern(&source);
}

static const struct place places[] = {
	{ .name = "import",
	  .ask = ask_import,
	  .family = POLICY_FAMILY_IPV4_UNICAST,
	  .from_sender = true,
	  .first_tag = true },
	{ .name = "allow-own-as",
	  .ask = ask_own_as,
	  .family = POLICY_FAMILY_IPV4_LABELED,
	  .from_sender = true,
	  .first_tag = true },
	{ .name = "export",
	  .ask = ask_to_receiver,
	  .family = POLICY_FAMILY_IPV4_MULTICAST,
	  .from_sender = true,
	  .to_receiver = true,
	  .protocol = true,
	  .first_tag = true },
	{ .name = "export of a reflected route",
	  .ask = ask_reflected,
	  .family = POLICY_FAMILY_IPV4_UNICAST,
	  .from_sender = true,
	  .to_receiver = true,
	  .protocol = true,
	  .first_tag = true },
	{ .name = "conditional advertisement",
	  .ask = ask_advertise,
	  .family = POLICY_FAMILY_IPV4_UNICAST,
	  .from_sender = true,
	  .to_receiver = true,
	  .protocol = true,
	  .path_tag = true },
	{ .name = "show of advertised routes",
	  .ask = ask_shown,
	  .family = POLICY_FAMILY_IPV4_UNICAST,
	  .from_sender = true,
	  .first_tag = true },
	{ .name = "path of the table",
	  .ask = ask_path,
	  .family = POLICY_FAMILY_IPV4_UNICAST,
	  .from_sender = true,
	  .protocol = true,
	  .first_tag = true },
	{ .name = "to zebra",
	  .ask = ask_rib,
	  .family = POLICY_FAMILY_IPV4_UNICAST,
	  .from_sender = true,
	  .protocol = true,
	  .first_tag = true },
	{ .name = "route of this router",
	  .ask = ask_made,
	  .family = POLICY_FAMILY_IPV4_UNICAST,
	  .from_this_router = true,
	  .protocol = true,
	  .first_tag = true,
	  .kept = true },
	{ .name = "default route",
	  .ask = ask_default,
	  .family = POLICY_FAMILY_IPV4_UNICAST,
	  .from_sender = true,
	  .protocol = true,
	  .path_tag = true },
	{ .name = "suppressed by an aggregate",
	  .ask = ask_suppress,
	  .family = POLICY_FAMILY_IPV4_UNICAST,
	  .from_sender = true,
	  .protocol = true,
	  .first_tag = true },
	{ .name = "SRv6 SID",
	  .ask = ask_srv6_sid,
	  .family = POLICY_FAMILY_IPV4_UNICAST,
	  .from_sender = true,
	  .protocol = true,
	  .first_tag = true },
	{ .name = "leak",
	  .ask = ask_leak,
	  .family = POLICY_FAMILY_IPV4_UNICAST,
	  .from_sender = true,
	  .protocol = true,
	  .first_tag = true },
	{ .name = "tenant into EVPN",
	  .ask = ask_tenant_export,
	  .family = POLICY_FAMILY_IPV4_UNICAST,
	  .from_sender = true,
	  .protocol = true,
	  .first_tag = true },
};

/* ---- the cases ---- */

/* An IPv4 route of the sender, that ospfd told, with a D-PATH. */
static void path_be(void)
{
	route_new(KIND_IPV4, SAFI_UNICAST);
	route.stored.tag = PATH_TAG;
	bgp_attr_set_med(&route.stored, PATH_METRIC);
	bgp_attr_set_dpath(&route.stored, bgp_dpath_wire_prepend(NULL, &domain));
	route.path.type = ZEBRA_ROUTE_OSPF;
}

static bool has_dpath(const struct attr *attr)
{
	const struct bgp_dpath *path = bgp_dpath_of(bgp_attr_get_dpath(attr));

	return path && path->length == 1 && path->domain[0].id.global_admin == 65001;
}

static void answer_end(struct answer *answer)
{
	bgp_attr_working_copy_drop(&answer->attr);
	if (answer->interned)
		bgp_attr_unintern(&answer->interned);
}

static void ask(const struct place *place, const char *const *names, struct answer *answer)
{
	struct policy_chain *chain = policy_chain_hold_names(POLICY_STATEMENT, names, 2);

	memset(answer, 0, sizeof(*answer));
	answer->color = NO_COLOR;
	place->ask(chain, answer);
	policy_chain_release(chain);
}

/* The second policy has the condition: whether it holds at the place. */
static bool shows(const struct place *place, const char *what,
		  const struct policy_condition_type *type, void *value, bool want)
{
	static const char *const names[] = { "first", "second" };
	struct answer answer;
	bool ok = true;

	second_be(type, value, 1U << place->family);
	path_be();
	ask(place, names, &answer);
	if (answer.accept != want)
		ok = fault("%s: %s, the answer is %s", place->name, what,
			   answer.accept ? "accept" : "reject");
	if (route.stored.tag != PATH_TAG || route.stored.med != PATH_METRIC)
		ok = fault("%s: %s, the path in the table is changed", place->name, what);
	if (answer.has_attr && want &&
	    (answer.attr.tag != FIRST_TAG || answer.attr.med != SECOND_METRIC))
		ok = fault("%s: %s, tag %u and metric %u", place->name, what, answer.attr.tag,
			   answer.attr.med);
	if (answer.has_attr && !want && place->kept &&
	    (answer.attr.tag != PATH_TAG || answer.attr.med != PATH_METRIC))
		ok = fault("%s: %s, a reject changes the attribute", place->name, what);
	if (answer.has_attr && !has_dpath(&answer.attr))
		ok = fault("%s: %s, the D-PATH is gone", place->name, what);
	/* a leak writes the color whatever the answer is */
	if (answer.has_color && want && answer.color != FIRST_COLOR)
		ok = fault("%s: %s, color %u", place->name, what, answer.color);
	answer_end(&answer);
	route_end();
	return ok;
}

/* Every place, with what it shows. */
static bool place_shows(const struct place *place)
{
	bool ok = true;

	ok &= shows(place, "every route", NULL, NULL, true);
	ok &= shows(place, "from the sender", &bgp_policy_received_from_address,
		    address_value("192.0.2.1"), place->from_sender);
	ok &= shows(place, "from this router", &bgp_policy_received_from_this_router, NULL,
		    place->from_this_router);
	ok &= shows(place, "to the receiver", &bgp_policy_sent_to_address,
		    address_value("2001:db8::2"), place->to_receiver);
	ok &= shows(place, "a route of OSPF", &bgp_policy_protocol, number(ZEBRA_ROUTE_OSPF),
		    place->protocol);
	ok &= shows(place, "the tag of the path", &bgp_policy_tag, number(PATH_TAG),
		    place->path_tag);
	ok &= shows(place, "the tag of the first policy", &bgp_policy_tag, number(FIRST_TAG),
		    place->first_tag);
	return ok;
}

/* The second policy is for all families but the one of the place. */
static bool families(void)
{
	static const char *const names[] = { "first", "second" };
	struct answer answer;
	bool ok = true;

	for (size_t i = 0; i < array_size(places); i++) {
		second_be(NULL, NULL, ~(1U << places[i].family));
		path_be();
		ask(&places[i], names, &answer);
		if (answer.accept)
			ok = fault("%s: accepted by an entry for other families", places[i].name);
		answer_end(&answer);
		route_end();
	}
	return ok;
}

/*
 * The tables of bgpd and the names that an entry has for them. A neighbor binds
 * a policy in each, for its own AS in all but those of flowspec.
 */
static const struct {
	const char *name;
	enum policy_family family;
	afi_t afi;
	safi_t safi;
	enum kind kind;
} families_of[] = {
	{ "routes of ipv4-unicast", POLICY_FAMILY_IPV4_UNICAST, AFI_IP, SAFI_UNICAST, KIND_IPV4 },
	{ "routes of ipv6-unicast", POLICY_FAMILY_IPV6_UNICAST, AFI_IP6, SAFI_UNICAST, KIND_IPV6 },
	{ "routes of ipv4-multicast", POLICY_FAMILY_IPV4_MULTICAST, AFI_IP, SAFI_MULTICAST,
	  KIND_IPV4 },
	{ "routes of ipv6-multicast", POLICY_FAMILY_IPV6_MULTICAST, AFI_IP6, SAFI_MULTICAST,
	  KIND_IPV6 },
	{ "routes of ipv4-labeled-unicast", POLICY_FAMILY_IPV4_LABELED, AFI_IP,
	  SAFI_LABELED_UNICAST, KIND_IPV4 },
	{ "routes of ipv6-labeled-unicast", POLICY_FAMILY_IPV6_LABELED, AFI_IP6,
	  SAFI_LABELED_UNICAST, KIND_IPV6 },
	{ "routes of ipv4-vpn", POLICY_FAMILY_IPV4_VPN, AFI_IP, SAFI_MPLS_VPN, KIND_IPV4 },
	{ "routes of ipv6-vpn", POLICY_FAMILY_IPV6_VPN, AFI_IP6, SAFI_MPLS_VPN, KIND_IPV6 },
	{ "routes of l2vpn-evpn", POLICY_FAMILY_EVPN, AFI_L2VPN, SAFI_EVPN, KIND_IPV4 },
	{ "rules of ipv4-flowspec", POLICY_FAMILY_IPV4_FLOWSPEC, AFI_IP, SAFI_FLOWSPEC,
	  KIND_FLOWSPEC },
	{ "rules of ipv6-flowspec", POLICY_FAMILY_IPV6_FLOWSPEC, AFI_IP6, SAFI_FLOWSPEC,
	  KIND_FLOWSPEC },
	{ "prefixes of ipv4-unreachability", POLICY_FAMILY_IPV4_UNREACHABILITY, AFI_IP,
	  SAFI_UNREACH, KIND_IPV4 },
	{ "prefixes of ipv6-unreachability", POLICY_FAMILY_IPV6_UNREACHABILITY, AFI_IP6,
	  SAFI_UNREACH, KIND_IPV6 },
};

/* The route of the fixture is in a table of prefixes, a rule is in its own one. */
static void rule_be(afi_t afi)
{
	static struct bgp_table *tables[AFI_MAX];
	struct prefix rule = route.prefix;

	if (!tables[afi])
		tables[afi] = bgp_table_init(&bgp, afi, SAFI_FLOWSPEC);
	rule.u.prefix_flowspec.family = afi2family(afi);
	bgp_dest_unlock_node(route.dest);
	route.dest = bgp_node_get(tables[afi], &rule);
	route.path.net = route.dest;
}

/* An entry for the family takes the route at each place of a neighbor, one for all others not. */
static bool family_asked(size_t at)
{
	static const char *const names[] = { "first", "second" };
	const afi_t afi = families_of[at].afi;
	const safi_t safi = families_of[at].safi;
	struct policy_chain *chain = policy_chain_hold_names(POLICY_STATEMENT, names, 2);
	bool ok = true;

	for (unsigned int own = 0; own < 2; own++) {
		const bool want = own;
		struct attr attr;

		second_be(NULL, NULL,
			  own ? 1U << families_of[at].family : ~(1U << families_of[at].family));
		route_new(families_of[at].kind, SAFI_UNICAST);
		if (safi == SAFI_FLOWSPEC)
			rule_be(afi);
		bgp_attr_working_copy(&attr, &route.stored);
		if (bgp_policy_ask_import(chain, afi, safi, &sender, route.dest, NULL, &attr,
					  NULL) != want)
			ok = fault("import: an entry for %s", own ? "it" : "all others");
		if ((bgp_policy_ask_own_as(chain, afi, safi, &sender, route.dest, NULL, NULL,
					   &route.stored)
			     .kind != OWN_AS_ANSWER_DENIED) != want)
			ok = fault("allow-own-as: an entry for %s", own ? "it" : "all others");
		if (bgp_policy_ask_export(chain, afi, safi, &receiver, &sender, route.dest,
					  &route.path, false, &attr) != want)
			ok = fault("export: an entry for %s", own ? "it" : "all others");
		bgp_attr_working_copy_drop(&attr);
		route_end();
	}
	policy_chain_release(chain);
	return ok;
}

/* A name that names nothing rejects, behind a policy that goes on. */
static bool absent(void)
{
	static const char *const names[] = { "first", "nowhere" };
	struct answer answer;
	bool ok = true;

	for (size_t i = 0; i < array_size(places); i++) {
		path_be();
		ask(&places[i], names, &answer);
		if (answer.accept)
			ok = fault("%s: accepted by a name that names nothing", places[i].name);
		if (places[i].kept && answer.color != NO_COLOR)
			ok = fault("%s: a reject writes the color", places[i].name);
		answer_end(&answer);
		route_end();
	}
	return ok;
}

/* What the second policy says of a next hop, and what a leak makes of it. */
static bool leak_hop(const char *what, const struct policy_action_type *type, void *value,
		     const char *given, const char *next_hop)
{
	static const char *const names[] = { "first", "second" };
	struct policy_chain *chain = policy_chain_hold_names(POLICY_STATEMENT, names, 2);
	struct policy_builder *builder = policy_builder_new();
	struct answer answer = { .color = NO_COLOR };
	struct in_addr want;
	bool ok = true;

	policy_builder_entry(builder, "10", POLICY_ACCEPT);
	policy_builder_action(builder, type, value);
	policy_is("second", builder);

	path_be();
	inet_pton(AF_INET, "198.51.100.1", &route.stored.nexthop);
	bgp_attr_set(&route.stored, BGP_ATTR_NEXT_HOP);
	/* a policy that ran before this one gave a next hop, this one starts anew */
	SET_FLAG(route.stored.rmap_change_flags, BATTR_RMAP_IPV4_NHOP_CHANGED);
	ask_leak(chain, &answer);
	if (!answer.accept)
		ok = fault("%s: rejected", what);
	if (answer.hop.family != (given ? AF_INET : AF_UNSPEC))
		ok = fault("%s: a next hop of family %u is given", what, answer.hop.family);
	inet_pton(AF_INET, next_hop, &want);
	if (answer.attr.nexthop.s_addr != want.s_addr)
		ok = fault("%s: the next hop is not %s", what, next_hop);
	answer_end(&answer);
	route_end();
	policy_chain_release(chain);
	return ok;
}

static bool leak_hops(void)
{
	struct bgp_policy_next_hop_value *fixed = bgp_policy_value_new(sizeof(*fixed));
	bool ok = true;

	fixed->has_ipv4 = true;
	inet_pton(AF_INET, "203.0.113.9", &fixed->ipv4);
	ok &= leak_hop("an address", &bgp_policy_set_next_hop, fixed, "203.0.113.9", "203.0.113.9");
	ok &= leak_hop("this router", &bgp_policy_set_next_hop_self, NULL, NULL, "198.51.100.1");
	ok &= leak_hop("nothing", &bgp_policy_set_tag, number(1), NULL, "198.51.100.1");
	return ok;
}

/*
 * The next hop of a rule is where its packets are redirected to
 * (draft-ietf-idr-flowspec-redirect). bgp_pbr.c reads the address of the family
 * of the rule, and of an IPv6 rule the length too: with 4 a redirect behind one
 * to an IPv4 address goes to no address at all. So an IPv4 next hop leaves an
 * IPv6 rule as it is.
 */
struct rule_fields {
	const char *ipv4;
	const char *global;
	uint8_t length;
};

static const struct {
	const char *what;
	afi_t afi;
	struct rule_fields received;
	/* what the policy says, NULL for nothing. peer: the address of the session */
	const char *ipv4;
	const char *global;
	const char *peer;
	struct rule_fields made;
} rule_cases[] = {
	{ .what = "IPv4 rule, IPv4 address",
	  .afi = AFI_IP,
	  .received = { "192.0.2.1" },
	  .ipv4 = "198.51.100.9",
	  .made = { "198.51.100.9", NULL, 4 } },
	{ .what = "IPv4 rule, IPv6 address",
	  .afi = AFI_IP,
	  .received = { "192.0.2.1" },
	  .global = "2001:db8:9::9",
	  .made = { "192.0.2.1", "2001:db8:9::9", 16 } },
	{ .what = "IPv4 rule, both",
	  .afi = AFI_IP,
	  .received = { "192.0.2.1" },
	  .ipv4 = "198.51.100.9",
	  .global = "2001:db8:9::9",
	  .made = { "198.51.100.9", "2001:db8:9::9", 4 } },
	{ .what = "IPv4 rule, an IPv4 session",
	  .afi = AFI_IP,
	  .received = { "192.0.2.1" },
	  .peer = "192.0.2.77",
	  .made = { "192.0.2.77" } },
	{ .what = "IPv4 rule, an IPv6 session",
	  .afi = AFI_IP,
	  .received = { "192.0.2.1" },
	  .peer = "2001:db8:9::77",
	  .made = { "192.0.2.1", "2001:db8:9::77", 16 } },
	{ .what = "IPv6 rule, IPv6 address",
	  .afi = AFI_IP6,
	  .received = { NULL, "2001:db8:1::1", 16 },
	  .global = "2001:db8:9::9",
	  .made = { NULL, "2001:db8:9::9", 16 } },
	{ .what = "IPv6 rule, IPv4 address",
	  .afi = AFI_IP6,
	  .received = { NULL, "2001:db8:1::1", 16 },
	  .ipv4 = "198.51.100.9",
	  .made = { NULL, "2001:db8:1::1", 16 } },
	{ .what = "IPv6 rule, both",
	  .afi = AFI_IP6,
	  .received = { NULL, "2001:db8:1::1", 16 },
	  .ipv4 = "198.51.100.9",
	  .global = "2001:db8:9::9",
	  .made = { NULL, "2001:db8:9::9", 16 } },
	{ .what = "IPv6 rule, an IPv6 session",
	  .afi = AFI_IP6,
	  .received = { NULL, "2001:db8:1::1", 32 },
	  .peer = "2001:db8:9::77",
	  .made = { NULL, "2001:db8:9::77", 32 } },
	{ .what = "IPv6 rule, an IPv4 session",
	  .afi = AFI_IP6,
	  .received = { NULL, "2001:db8:1::1", 16 },
	  .peer = "192.0.2.77",
	  .made = { NULL, "2001:db8:1::1", 16 } },
};

static void rule_fields_put(struct attr *attr, const struct rule_fields *fields)
{
	inet_pton(AF_INET, fields->ipv4 ?: "0.0.0.0", &attr->nexthop);
	inet_pton(AF_INET6, fields->global ?: "::", &attr->mp_nexthop_global);
	attr->mp_nexthop_len = fields->length;
	if (fields->ipv4)
		bgp_attr_set(attr, BGP_ATTR_NEXT_HOP);
}

static bool rule_hop(size_t at)
{
	static const char *const names[] = { "first", "second" };
	struct policy_chain *chain = policy_chain_hold_names(POLICY_STATEMENT, names, 2);
	struct policy_builder *builder = policy_builder_new();
	struct bgp_policy_next_hop_value *value;
	union sockunion remote;
	struct attr attr, made = {};
	char text[128];
	bool ok = true;

	policy_builder_entry(builder, "10", POLICY_ACCEPT);
	if (rule_cases[at].peer) {
		assert(!str2sockunion(rule_cases[at].peer, &remote));
		sender.connection->su_remote = &remote;
		policy_builder_action(builder, &bgp_policy_set_next_hop_peer_address, NULL);
	} else {
		value = bgp_policy_value_new(sizeof(*value));
		value->has_ipv4 = rule_cases[at].ipv4;
		value->has_ipv6_global = rule_cases[at].global;
		inet_pton(AF_INET, rule_cases[at].ipv4 ?: "0.0.0.0", &value->ipv4);
		inet_pton(AF_INET6, rule_cases[at].global ?: "::", &value->ipv6_global);
		policy_builder_action(builder, &bgp_policy_set_next_hop, value);
	}
	policy_is("second", builder);

	route_new(KIND_FLOWSPEC, SAFI_UNICAST);
	rule_be(rule_cases[at].afi);
	rule_fields_put(&route.stored, &rule_cases[at].received);
	rule_fields_put(&made, &rule_cases[at].made);
	bgp_attr_working_copy(&attr, &route.stored);
	if (!bgp_policy_ask_import(chain, rule_cases[at].afi, SAFI_FLOWSPEC, &sender, route.dest,
				   NULL, &attr, NULL))
		ok = fault("%s: rejected", rule_cases[at].what);
	if (attr.nexthop.s_addr != made.nexthop.s_addr ||
	    !IPV6_ADDR_SAME(&attr.mp_nexthop_global, &made.mp_nexthop_global) ||
	    attr.mp_nexthop_len != made.mp_nexthop_len) {
		snprintfrr(text, sizeof(text), "%pI4 and %pI6 of length %u", &attr.nexthop,
			   &attr.mp_nexthop_global, attr.mp_nexthop_len);
		ok = fault("%s: redirected to %s", rule_cases[at].what, text);
	}
	sender.connection->su_remote = NULL;
	bgp_attr_working_copy_drop(&attr);
	route_end();
	policy_chain_release(chain);
	return ok;
}

static bool rule_hops(void)
{
	bool ok = true;

	for (size_t i = 0; i < array_size(rule_cases); i++)
		ok &= rule_hop(i);
	return ok;
}

/* Of the paths in the table the one counts whose entry is furthest to the front. */
static bool default_order(void)
{
	static const char *const names[] = { "first", "second" };
	struct policy_chain *chain = policy_chain_hold_names(POLICY_STATEMENT, names, 2);
	struct policy_builder *builder = policy_builder_new();
	struct policy_result results[2] = {};
	struct answer answer;
	bool ok = true;

	policy_builder_entry(builder, "10", POLICY_ACCEPT);
	policy_builder_condition(builder, &bgp_policy_tag, number(PATH_TAG));
	policy_builder_entry(builder, "20", POLICY_ACCEPT);
	policy_is("second", builder);
	for (unsigned int i = 0; i < 2; i++) {
		path_be();
		/* the path that only the entry behind takes comes first */
		route.stored.tag = i == 0 ? PATH_TAG + 1 : PATH_TAG;
		memset(&answer, 0, sizeof(answer));
		ask_default(chain, &answer);
		if (!answer.accept)
			ok = fault("path %u is rejected", i);
		results[i] = answer.result;
		answer_end(&answer);
		route_end();
	}
	if (policy_decider_cmp(&results[1], &results[0]) >= 0)
		ok = fault("the entry in front does not count");
	policy_chain_release(chain);
	return ok;
}

/* The second name of the chain says yes, for the families of its entry. */
static bool answers(void)
{
	static const char *const names[] = { "first", "second" };
	static const char *const nowhere[] = { "first", "nowhere" };
	struct policy_chain *chain = policy_chain_hold_names(POLICY_STATEMENT, names, 2);
	struct policy_chain *empty = policy_chain_hold_names(POLICY_STATEMENT, nowhere, 2);
	bool ok = true;

	second_be(&bgp_policy_sent_to_address, address_value("2001:db8::2"),
		  1U << POLICY_FAMILY_IPV6_LABELED);
	if (!bgp_policy_answers(chain, POLICY_ASK_RECEIVER, AFI_IP6, SAFI_LABELED_UNICAST))
		ok = fault("the family of the entry: no answer");
	if (bgp_policy_answers(chain, POLICY_ASK_RECEIVER, AFI_IP6, SAFI_UNICAST))
		ok = fault("another family has the answer");
	if (bgp_policy_answers(chain, POLICY_ASK_RPKI, AFI_IP6, SAFI_LABELED_UNICAST))
		ok = fault("another question has the answer");
	if (!bgp_policy_answers(empty, POLICY_ASK_CHANGES, AFI_IP, SAFI_UNICAST))
		ok = fault("the name in front of one that names nothing: no answer");
	if (bgp_policy_answers(empty, POLICY_ASK_CONDITION, AFI_IP, SAFI_UNICAST))
		ok = fault("a name that names nothing has a condition");
	policy_chain_release(chain);
	policy_chain_release(empty);
	return ok;
}

/* ---- how often an AS of this router may stand in the path ---- */

static struct bgp_policy_own_as *own_as_value(enum own_as_kind kind, uint8_t number,
					      const char *entry)
{
	const struct own_as_allowance allowance = { .kind = kind, .number = number };
	const struct bgp_own_as_giver by = { .policy = "second", .entry = entry };
	struct bgp_policy_own_as *new = bgp_policy_value_new(sizeof(*new));

	new->grant = bgp_own_as_grant_new(&allowance, &by, NULL);
	return new;
}

/* The entries of the policy "second", which is asked behind "first". */
enum own_as_way {
	WAY_ACCEPTS,
	WAY_ALLOWS,
	/* an entry allows and goes on, and another one rejects */
	WAY_ALLOWS_AND_REJECTS,
	/* the same, and nothing decides */
	WAY_ALLOWS_ALONE,
	/* two of them allow something */
	WAY_ALLOWS_TWICE,
	/* the first allows, and the one that accepts does not */
	WAY_ALLOWS_BEFORE,
	WAYS,
};

static const struct {
	const char *name;
	enum own_as_answer_kind kind;
	const char *entry;
} ways[WAYS] = {
	[WAY_ACCEPTS] = { "accepted without a word", OWN_AS_ANSWER_SETTING },
	[WAY_ALLOWS] = { "accepted and allowed", OWN_AS_ANSWER_GRANT, "20" },
	[WAY_ALLOWS_AND_REJECTS] = { "allowed and rejected", OWN_AS_ANSWER_DENIED },
	[WAY_ALLOWS_ALONE] = { "allowed and not decided", OWN_AS_ANSWER_DENIED },
	[WAY_ALLOWS_TWICE] = { "allowed twice", OWN_AS_ANSWER_GRANT, "20" },
	[WAY_ALLOWS_BEFORE] = { "allowed before it is accepted", OWN_AS_ANSWER_GRANT, "10" },
};

static void way_be(enum own_as_way way)
{
	struct policy_builder *builder = policy_builder_new();

	if (way != WAY_ACCEPTS && way != WAY_ALLOWS) {
		policy_builder_entry(builder, "10", POLICY_NEXT_ENTRY);
		policy_builder_action(builder, &bgp_policy_allow_own_as,
				      own_as_value(OWN_AS_COUNT, 2, "10"));
	}
	if (way != WAY_ALLOWS_ALONE) {
		policy_builder_entry(builder, "20",
				     way == WAY_ALLOWS_AND_REJECTS ? POLICY_REJECT : POLICY_ACCEPT);
		if (way == WAY_ALLOWS || way == WAY_ALLOWS_TWICE)
			policy_builder_action(builder, &bgp_policy_allow_own_as,
					      own_as_value(OWN_AS_UNLIMITED, 0, "20"));
	}
	policy_is("second", builder);
}

static bool own_as_answers(void)
{
	static const char *const names[] = { "first", "second" };
	struct policy_chain *chain = policy_chain_hold_names(POLICY_STATEMENT, names, 2);
	const struct bgp_own_as_grant *grant;
	struct own_as_answer answer;
	bool ok = true;

	for (size_t i = 0; i < WAYS; i++) {
		way_be(i);
		path_be();
		answer = bgp_policy_ask_own_as(chain, AFI_IP, SAFI_UNICAST, &sender, route.dest,
					       NULL, NULL, &route.stored);
		grant = bgp_own_as_grant_of(answer.grant);
		if (answer.kind != ways[i].kind || !grant != !ways[i].entry)
			ok = fault("%s: the answer is %d%s", ways[i].name, answer.kind,
				   grant ? " with a grant" : "");
		else if (grant && (!strmatch(grant->by.entry, ways[i].entry) ||
				   bgp_own_as_grant_find(grant->number) != grant))
			ok = fault("%s: by entry %s", ways[i].name, grant->by.entry);
		if (route.stored.tag != PATH_TAG)
			ok = fault("%s: the route is changed", ways[i].name);
		route_end();
	}
	policy_chain_release(chain);
	return ok;
}

/* The gateway IP of a route comes beside the attributes of its UPDATE. */
static bool own_as_overlay(void)
{
	static const char *const names[] = { "first", "second" };
	struct policy_chain *chain = policy_chain_hold_names(POLICY_STATEMENT, names, 2);
	struct bgp_table *table = bgp_table_init(&bgp, AFI_L2VPN, SAFI_EVPN);
	const struct bgp_route_evpn overlay = { .type = OVERLAY_INDEX_GATEWAY_IP,
						.gw_ip = address("192.0.2.77") };
	struct bgp_dest *dest;
	struct own_as_answer with, without, stored;
	struct attr attr;
	bool ok = true;

	second_be(&bgp_policy_gateway_ip_address, address_value("192.0.2.77"),
		  1U << POLICY_FAMILY_EVPN);
	route_new(KIND_PREFIX_IPV4, SAFI_UNICAST);
	dest = bgp_node_get(table, &route.prefix);
	with = bgp_policy_ask_own_as(chain, AFI_L2VPN, SAFI_EVPN, &sender, dest, NULL, &overlay,
				     &route.stored);
	without = bgp_policy_ask_own_as(chain, AFI_L2VPN, SAFI_EVPN, &sender, dest, NULL, NULL,
					&route.stored);
	if (with.kind != OWN_AS_ANSWER_SETTING)
		ok = fault("the gateway IP of the route is not seen");
	if (without.kind != OWN_AS_ANSWER_DENIED)
		ok = fault("a route without a gateway IP has one");
	if (bgp_attr_get_evpn_overlay(&route.stored) || overlay.refcnt)
		ok = fault("the question changes the route");

	/* the stored input has it as a part */
	bgp_attr_working_copy(&attr, &route.stored);
	bgp_attr_set_evpn_overlay(&attr, XMALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(overlay)));
	*bgp_attr_get_evpn_overlay(&attr) = overlay;
	stored = bgp_policy_ask_own_as(chain, AFI_L2VPN, SAFI_EVPN, &sender, dest, NULL, NULL,
				       &attr);
	if (stored.kind != with.kind)
		ok = fault("a replay has another answer");
	bgp_attr_working_copy_drop(&attr);
	bgp_dest_unlock_node(dest);
	bgp_table_finish(&table);
	route_end();
	policy_chain_release(chain);
	return ok;
}

/* Whether a chain can allow any number, in the families of the entry that does. */
static bool own_as_unlimited(void)
{
	static const char *const names[] = { "first", "second" };
	struct policy_chain *chain = policy_chain_hold_names(POLICY_STATEMENT, names, 2);
	struct policy_builder *builder;
	bool ok = true;

	way_be(WAY_ALLOWS_BEFORE);
	if (bgp_policy_answers(chain, POLICY_ASK_OWN_AS_UNLIMITED, AFI_IP, SAFI_UNICAST))
		ok = fault("a number is any number");
	builder = policy_builder_new();
	policy_builder_entry(builder, "20", POLICY_ACCEPT);
	policy_builder_families(builder, 1U << POLICY_FAMILY_IPV4_LABELED);
	policy_builder_action(builder, &bgp_policy_allow_own_as,
			      own_as_value(OWN_AS_UNLIMITED, 0, "20"));
	policy_is("second", builder);
	if (!bgp_policy_answers(chain, POLICY_ASK_OWN_AS_UNLIMITED, AFI_IP, SAFI_LABELED_UNICAST))
		ok = fault("the family of the entry: no answer");
	if (bgp_policy_answers(chain, POLICY_ASK_OWN_AS_UNLIMITED, AFI_IP, SAFI_UNICAST))
		ok = fault("another family has the answer");
	policy_chain_release(chain);
	return ok;
}

int main(void)
{
	setup("test bgp policy ask");
	first_be();
	for (size_t i = 0; i < array_size(places); i++)
		check(places[i].name, place_shows(&places[i]));
	check("an entry for other families", families());
	for (size_t i = 0; i < array_size(families_of); i++)
		check(families_of[i].name, family_asked(i));
	check("a name that names nothing", absent());
	check("the next hop of a leak", leak_hops());
	check("the next hop of a flowspec rule", rule_hops());
	check("which path a default route is made of", default_order());
	check("the questions without a route", answers());
	check("what is said of the own AS", own_as_answers());
	check("the gateway IP of a route with the own AS", own_as_overlay());
	check("a chain that can allow the own AS in any number", own_as_unlimited());
	policy_config_end();
	bgp_own_as_grants_end();
	check("nothing is held of what was allowed", !bgp_own_as_grants_count());
	return finish();
}
