// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A local-as that this router puts in front of a received path: behind the
 * import policy, for each route by itself, and not into what the neighbor sent.
 *
 * The fixture is a model bgpd with BGP 65000 in vrf default and two neighbors of
 * AS 65200 with the local-as 65100: 192.0.2.2 of IPv4 unicast, and 192.0.2.3 of
 * IPv4 VPN, whose stored input is replayed in the call that asks for it. They have
 * no session.
 */

#include <zebra.h>

#include "memory.h"
#include "prefix.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_policies.h"
#include "tests/bgpd/test_bgp_model_process.h"

#define SENT "65200 65300"

static int failed, bad;
static struct bgp *def;

enum { UNICAST, VPN, NEIGHBORS };
static struct peer *peers[NEIGHBORS];
static const safi_t safis[NEIGHBORS] = { SAFI_UNICAST, SAFI_MPLS_VPN };

static void check(bool ok, const char *what)
{
	if (ok)
		return;
	printf("  %s\n", what);
	bad = 1;
}

static void end_case(const char *name)
{
	printf("%s: %s\n", name, bad ? "failed" : "OK");
	failed |= bad;
	bad = 0;
}

/* The tree with these leaves of the local-as container, NULL: without one. */
static void tree_apply(const char *local_as)
{
	static const char *const families[NEIGHBORS] = { "ipv4-unicast", "ipv4-vpn" };
	char buf[4096];
	struct fbuf text = { .buf = buf, .pos = buf, .len = sizeof(buf) - 1 };
	union sockunion su;
	char address[20];
	int n;

	bprintfrr(&text, "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",");
	bprintfrr(&text, "\"frr-bgp:bgp\":{\"autonomous-system\":65000,");
	bprintfrr(&text, "\"router-id\":\"192.0.2.1\",\"ebgp-requires-policy\":false,");
	bprintfrr(&text, "\"neighbor\":[");
	for (n = 0; n < NEIGHBORS; n++) {
		bprintfrr(&text, "%s{\"address\":\"192.0.2.%d\",", n ? "," : "", n + 2);
		if (local_as)
			bprintfrr(&text, "\"local-as\":{%s},", local_as);
		bprintfrr(&text, "\"remote-as\":65200,\"address-family\":{\"%s\":{", families[n]);
		bprintfrr(&text, "\"keep-pre-policy-routes\":true,");
		bprintfrr(&text, "\"admin-state\":\"enable\"}}}");
	}
	bprintfrr(&text, "]}}]}");
	*text.pos = '\0';
	if (!model_committed(buf)) {
		printf("the tree is refused: %s\n", model_refusal());
		exit(2);
	}
	def = bgp_get_default();
	for (n = 0; n < NEIGHBORS; n++) {
		snprintfrr(address, sizeof(address), "192.0.2.%d", n + 2);
		assert(str2sockunion(address, &su) == 0);
		peers[n] = peer_lookup(def, &su);
		assert(peers[n]);
	}
}

static struct prefix_rd route_distinguisher(void)
{
	struct prefix_rd rd;

	assert(str2prefix_rd("65200:1", &rd));
	return rd;
}

static struct prefix prefix_of(unsigned int number)
{
	char text[PREFIX_STRLEN];
	struct prefix p;

	snprintfrr(text, sizeof(text), "10.%u.0.0/24", number);
	assert(str2prefix(text, &p));
	return p;
}

static void withdraw_all(int n)
{
	struct prefix_rd rd = route_distinguisher();
	mpls_label_t label = 0;
	unsigned int number;
	struct prefix p;

	for (number = 1; number <= 2; number++) {
		p = prefix_of(number);
		bgp_withdraw(peers[n], &p, 0, AFI_IP, safis[n], ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
			     n == VPN ? &rd : NULL, n == VPN ? &label : NULL, n == VPN);
	}
}

/* One UPDATE with the path and the routes 1 and 2. */
static void send_two(int n, const char *path)
{
	struct prefix_rd rd = route_distinguisher();
	struct bgp_attr_section section;
	mpls_label_t label = 0;
	const struct aspath *sent;
	unsigned int number;
	struct attr attr;
	struct prefix p;

	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	bgp_attr_unset(&attr, BGP_ATTR_LOCAL_PREF);
	attr.local_pref = 0;
	aspath_unintern(&attr.aspath);
	attr.aspath = aspath_intern(aspath_str2aspath(path, ASNOTATION_PLAIN));
	sent = attr.aspath;
	attr.nexthop = peers[n]->connection->su.sin.sin_addr;
	if (n == VPN) {
		attr.mp_nexthop_global_in = attr.nexthop;
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_VPNV4;
		bgp_attr_set_ecommunity(&attr,
					ecommunity_intern(
						ecommunity_str2com("65200:1",
								   ECOMMUNITY_ROUTE_TARGET, 0)));
		encode_label(100, &label);
		bgp_set_valid_label(&label);
	} else {
		bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
		attr.mp_nexthop_len = 0;
	}
	bgp_attr_section_begin(&section, &attr);
	for (number = 1; number <= 2; number++) {
		p = prefix_of(number);
		bgp_update(peers[n], &p, 0, &attr, AFI_IP, safis[n], ZEBRA_ROUTE_BGP,
			   BGP_ROUTE_NORMAL, n == VPN ? &rd : NULL, n == VPN ? &label : NULL,
			   n == VPN, 0, NULL, NULL);
	}
	bgp_attr_section_end(&section, &attr);
	check(attr.aspath == sent && strmatch(aspath_print(attr.aspath), path),
	      "the path of the UPDATE stays as it is");
	bgp_attr_unintern_sub(&attr);
}

static struct bgp_dest *dest_of(int n, unsigned int number)
{
	struct prefix_rd rd = route_distinguisher();
	struct prefix p = prefix_of(number);

	return bgp_safi_node_lookup(def->rib[AFI_IP][safis[n]], safis[n], &p,
				    n == VPN ? &rd : NULL);
}

static const struct bgp_path_info *stored(int n, unsigned int number)
{
	struct bgp_dest *dest = dest_of(n, number);
	const struct bgp_path_info *pi;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == peers[n] && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi;
}

static void path_is(int n, unsigned int number, const char *want, const char *when)
{
	const struct bgp_path_info *pi = stored(n, number);
	const char *have = pi ? aspath_print(pi->attr->aspath) : "no route";

	if (strmatch(have, want))
		return;
	printf("  route %u of 192.0.2.%d %s: \"%s\", not \"%s\"\n", number, n + 2, when, have,
	       want);
	bad = 1;
}

static void input_is(int n, const char *want)
{
	struct bgp_dest *dest;
	unsigned int number;

	for (number = 1; number <= 2; number++) {
		dest = dest_of(n, number);
		check(dest && dest->adj_in && !dest->adj_in->next &&
			      strmatch(aspath_print(dest->adj_in->attr->aspath), want),
		      "the stored input is what the neighbor sent");
		if (dest)
			bgp_dest_unlock_node(dest);
	}
}

/*
 * the import policies: they change route 1 alone
 */

static bool first_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return prefix->u.prefix4.s_addr == htonl(0x0a010000);
}

static void first_free(void *value)
{
}

static const struct policy_condition_type first_type = {
	.name = "first",
	.holds = first_holds,
	.value_free = first_free,
};

static void policy_of_first(const char *name, const char *as)
{
	struct policy_builder *builder = policy_builder_new();
	static int nothing;

	policy_builder_entry(builder, "10", POLICY_ACCEPT);
	policy_builder_condition(builder, &first_type, &nothing);
	policy_builder_action(builder, &bgp_policy_prepend_as_path, policy_word_prepend(as));
	policy_builder_entry(builder, "20", POLICY_ACCEPT);
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, name),
				    policy_builder_finish(builder), NULL);
	policy_config_settle();
}

static void import_policy(int n, const char *name)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	if (name)
		assert(bgp_neighbor_af_route_map_set(peers[n], AFI_IP, safis[n], RMAP_IN, name,
						     &out) == BGP_CFG_OK);
	else
		assert(bgp_neighbor_af_route_map_unset(peers[n], AFI_IP, safis[n], RMAP_IN,
						       &out) == BGP_CFG_OK);
}

/*
 * the cases
 */

static void no_policy_case(void)
{
	int n;

	for (n = 0; n < NEIGHBORS; n++) {
		send_two(n, SENT);
		path_is(n, 1, "65100 " SENT, "without a policy");
		path_is(n, 2, "65100 " SENT, "without a policy");
		input_is(n, SENT);
		send_two(n, SENT);
		path_is(n, 1, "65100 " SENT, "sent again");
		withdraw_all(n);
	}
	end_case("the local-as in front of what was sent");
}

/* A private path of the policy for one route, the path of the UPDATE for the other */
static void two_routes_case(void)
{
	int n;

	policy_of_first("FIRST", "65400");
	for (n = 0; n < NEIGHBORS; n++) {
		import_policy(n, "FIRST");
		send_two(n, SENT);
		path_is(n, 1, "65100 65400 " SENT, "which the policy changes");
		path_is(n, 2, "65100 " SENT, "beside one that the policy changes");
		input_is(n, SENT);
		withdraw_all(n);
		import_policy(n, NULL);
	}
	end_case("two routes of one UPDATE");
}

static void replay_case(void)
{
	int times;

	send_two(VPN, SENT);
	for (times = 0; times < 3; times++) {
		bgp_soft_reconfig_in(peers[VPN], AFI_IP, SAFI_MPLS_VPN);
		path_is(VPN, 1, "65100 " SENT, "replayed");
	}
	policy_of_first("REPLAYED", "65500");
	import_policy(VPN, "REPLAYED");
	bgp_soft_reconfig_in(peers[VPN], AFI_IP, SAFI_MPLS_VPN);
	path_is(VPN, 1, "65100 65500 " SENT, "replayed through a policy");
	path_is(VPN, 2, "65100 " SENT, "replayed through a policy");
	input_is(VPN, SENT);
	import_policy(VPN, NULL);
	bgp_soft_reconfig_in(peers[VPN], AFI_IP, SAFI_MPLS_VPN);
	path_is(VPN, 1, "65100 " SENT, "replayed without the policy");
	withdraw_all(VPN);
	end_case("a replay of the stored input");
}

/* The stored input outlives a change of the local-as: it is none of what it holds. */
static void replay_of_another_case(void)
{
	send_two(VPN, SENT);
	tree_apply("\"as-number\":65110");
	bgp_soft_reconfig_in(peers[VPN], AFI_IP, SAFI_MPLS_VPN);
	path_is(VPN, 1, "65110 " SENT, "replayed under another local-as");
	tree_apply("\"as-number\":65110,\"prepend-on-receive\":false");
	bgp_soft_reconfig_in(peers[VPN], AFI_IP, SAFI_MPLS_VPN);
	path_is(VPN, 1, SENT, "replayed without the prepend");
	tree_apply(NULL);
	bgp_soft_reconfig_in(peers[VPN], AFI_IP, SAFI_MPLS_VPN);
	path_is(VPN, 1, SENT, "replayed without a local-as");
	withdraw_all(VPN);
	tree_apply("\"as-number\":65100");
	end_case("a replay under another local-as");
}

/* the neighbor refuses the AS of the OPEN that is sent next */
static void next_open_refused(struct peer *peer)
{
	struct peer_connection *connection = peer->connection;
	const enum bgp_fsm_status status = connection->status;

	connection->status = OpenSent;
	connection->open_local_as = peer->change_local_as;
	peer_local_as_refused(connection);
	connection->status = status;
}

static void dual_as_case(void)
{
	int n;

	tree_apply("\"as-number\":65100,\"dual-as\":true");
	for (n = 0; n < NEIGHBORS; n++) {
		send_two(n, SENT);
		path_is(n, 1, "65100 " SENT, "with the local-as in use");
		next_open_refused(peers[n]);
		send_two(n, SENT);
		path_is(n, 1, SENT, "with the AS of the instance in use");
		next_open_refused(peers[n]);
		send_two(n, SENT);
		path_is(n, 1, "65100 " SENT, "with the local-as in use again");
		withdraw_all(n);
	}
	tree_apply("\"as-number\":65100");
	end_case("a neighbor that takes the AS of the instance");
}

static bool says_own_as(int n)
{
	const struct bgp_path_info *pi = stored(n, 1);

	return pi && CHECK_FLAG(pi->flags, BGP_PATH_OWN_AS_IN_FRONT);
}

/*
 * The neighbor sends the AS itself that stood in front, or no more: the path is
 * stored as it was, and says another thing.
 */
static void same_path_case(void)
{
	const struct bgp_path_info *pi;
	struct bgp_path_info copy;
	int n;

	for (n = 0; n < NEIGHBORS; n++) {
		send_two(n, SENT);
		pi = stored(n, 1);
		check(says_own_as(n), "the path says that an own AS is in front");
		bgp_path_info_copy_for_eval(&copy, pi, pi->attr);
		check(!CHECK_FLAG(copy.flags, BGP_PATH_OWN_AS_IN_FRONT), "a copy does not");
		tree_apply(NULL);
		check(says_own_as(n), "it says so without a local-as");
		send_two(n, "65100 " SENT);
		path_is(n, 1, "65100 " SENT, "sent with the AS");
		check(stored(n, 1) == pi && !says_own_as(n), "the same path says it no more");
		tree_apply("\"as-number\":65100");
		check(!says_own_as(n), "nor with a local-as again");
		send_two(n, SENT);
		check(stored(n, 1) == pi && says_own_as(n), "it says so when receipt did it");
		withdraw_all(n);
	}
	end_case("a path that is stored as it was");
}

int main(void)
{
	model_process_startup();
	tree_apply("\"as-number\":65100");

	no_policy_case();
	two_routes_case();
	replay_case();
	replay_of_another_case();
	dual_as_case();
	same_path_case();

	model_process_shutdown();
	return failed ? 1 : 0;
}
