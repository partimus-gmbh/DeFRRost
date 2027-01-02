// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra does about the policies of its bindings (zebra_policy_bind.h): the
 * routes of a protocol and the tracked next hops of a VRF go through them again
 * once, when the delay is over, however many policies a commit changed.
 * rib_update_table() and zebra_evaluate_rnh() are counted and not done. A table
 * with two routes is imported, and what the import takes and gives up is
 * written down (rib_add_multipath(), rib_delete()). Then what a list of policies
 * says about a route.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "command.h"
#include "policy_config.h"
#include "policy_hold.h"
#include "privs.h"
#include "qobj.h"

#include "zebra/redistribute.h"
#include "zebra/rib.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_policy_bind.h"
#include "zebra/zebra_policy_clauses.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"

#include "tests/zebra/test_zebra_policy_step.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

static struct zebra_vrf zvrfs[2];
static unsigned int rib_updates[ZEBRA_ROUTE_MAX + 1], evaluated[2];
/* those of multicast routing, always as many as those of unicast routing */
static unsigned int evaluated_multicast[2];
/*
 * What the table imports took (+) and gave up (-), a route of the unicast (u)
 * or the multicast (m) table each, and "red" behind one of the second VRF.
 */
static char imported[256];
/* of the last route that came in */
static uint8_t given_distance;
static int failed;

void __wrap_rib_update_table(struct route_table *table, enum rib_update_event event, int rtype)
{
	rib_updates[rtype]++;
}

void __wrap_zebra_evaluate_rnh(struct zebra_vrf *zvrf, afi_t afi, int force,
			       const struct prefix *p, safi_t safi)
{
	if (safi == SAFI_MULTICAST)
		evaluated_multicast[zvrf - zvrfs]++;
	else
		evaluated[zvrf - zvrfs]++;
}

static void import_note(char sign, safi_t safi, vrf_id_t vrf_id, const struct prefix *p)
{
	size_t used = strlen(imported);

	snprintfrr(imported + used, sizeof(imported) - used, "%s%c%pFX %c%s", used ? ", " : "",
		   sign, p, safi == SAFI_MULTICAST ? 'm' : 'u',
		   vrf_id == VRF_DEFAULT ? "" : " red");
}

int __wrap_rib_add_multipath(afi_t afi, safi_t safi, struct prefix *p, struct prefix_ipv6 *src_p,
			     struct route_entry *re, struct nexthop_group *ng, bool startup,
			     bool deref)
{
	import_note('+', safi, re->vrf_id, p);
	given_distance = re->distance;
	zebra_rib_route_entry_free(re);
	return 0;
}

void __wrap_rib_delete(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type, unsigned short instance,
		       uint32_t flags, const struct prefix *p, const struct prefix_ipv6 *src_p,
		       const struct nexthop *nh, uint32_t nhe_id, uint32_t table_id,
		       uint32_t metric, uint8_t distance, bool fromkernel)
{
	import_note('-', safi, vrf_id, p);
}

static void counts_reset(void)
{
	imported[0] = '\0';
	memset(rib_updates, 0, sizeof(rib_updates));
	memset(evaluated, 0, sizeof(evaluated));
	memset(evaluated_multicast, 0, sizeof(evaluated_multicast));
}

/* The passes over the routes of static, of BGP and of all, and the evaluations of each VRF. */
static bool counts(unsigned int statics, unsigned int bgps, unsigned int all, unsigned int first,
		   unsigned int second)
{
	return rib_updates[ZEBRA_ROUTE_STATIC] == statics &&
	       rib_updates[ZEBRA_ROUTE_BGP] == bgps && rib_updates[ZEBRA_ROUTE_ALL] == all &&
	       evaluated[0] == first && evaluated[1] == second &&
	       !memcmp(evaluated, evaluated_multicast, sizeof(evaluated));
}

static bool all_routes(unsigned int passes, unsigned int first, unsigned int second)
{
	return counts(0, 0, passes, first, second);
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (ok)
		return;
	printf("   routes of static %u, of BGP %u, of all %u, next hops %u and %u, of multicast %u and %u\n",
	       rib_updates[ZEBRA_ROUTE_STATIC], rib_updates[ZEBRA_ROUTE_BGP],
	       rib_updates[ZEBRA_ROUTE_ALL], evaluated[0], evaluated[1], evaluated_multicast[0],
	       evaluated_multicast[1]);
	printf("   the import: %s\n", imported);
	failed = 1;
}

static bool drained;

static void drain_end(struct event *event)
{
	drained = true;
}

/* What is due within the milliseconds runs. */
static void drain_for(long msec)
{
	struct event event;

	drained = false;
	event_add_timer_msec(zrouter.master, drain_end, NULL, msec, NULL);
	while (!drained && event_fetch(zrouter.master, &event))
		event_call(&event);
}

/* Everything that is due now runs. */
static void drain(void)
{
	drain_for(50);
}

/*
 * The policy takes the type for a route with the tag (0: every route) and gives
 * it the source, NULL for none. It leaves another route to the next policy.
 */
static void policy_define(const char *name, uint32_t tag, enum policy_type type, const char *source)
{
	struct policy_config *config = policy_config_define(POLICY_STATEMENT, name);
	struct policy_builder *builder = policy_builder_new();
	struct ipaddr *address;
	uint32_t *value;

	policy_builder_entry(builder, "one", type);
	if (tag) {
		value = zebra_policy_value_new(sizeof(*value));
		*value = tag;
		policy_builder_condition(builder, &zebra_policy_tag, value);
	}
	if (source) {
		address = zebra_policy_value_new(sizeof(*address));
		if (str2ipaddr(source, address))
			failed = 1;
		policy_builder_action(builder, &zebra_policy_set_source_address, address);
	}
	policy_config_statement_set(config, policy_builder_finish(builder), NULL);
}

/* A commit that writes the policies of the names anew. */
static void policies_change(const char *one, const char *other)
{
	policy_hold_begin();
	policy_define(one, 1, POLICY_ACCEPT, NULL);
	if (other)
		policy_define(other, 1, POLICY_ACCEPT, NULL);
	policy_config_settle();
	policy_hold_end(NULL);
}

/* A commit after which the policy takes the routes with the tag. */
static void policy_takes(const char *name, uint32_t tag)
{
	policy_hold_begin();
	policy_define(name, tag, POLICY_ACCEPT, NULL);
	policy_config_settle();
	policy_hold_end(NULL);
}

/* The bindings of several protocols, VRFs and families at once. */
static void protocol_cases(void)
{
	struct zebra_vrf *zvrf = &zvrfs[0], *red = &zvrfs[1];

	zebra_policy_install_bind(zvrf, AFI_IP, ZEBRA_ROUTE_STATIC, "STATIC");
	zebra_policy_install_bind(zvrf, AFI_IP, ZEBRA_ROUTE_BGP, "BGP");
	zebra_policy_next_hop_bind(zvrf, AFI_IP, ZEBRA_ROUTE_STATIC, "TRACK-STATIC");
	zebra_policy_next_hop_bind(zvrf, AFI_IP, ZEBRA_ROUTE_BGP, "TRACK-BGP");
	zebra_policy_next_hop_bind(red, AFI_IP, ZEBRA_ROUTE_BGP, "TRACK-BGP");
	zebra_policy_install_bind(red, AFI_IP6, ZEBRA_ROUTE_STATIC, "STATIC-6");
	zebra_policy_next_hop_bind(red, AFI_IP6, ZEBRA_ROUTE_BGP, "TRACK-6");

	counts_reset();
	policies_change("STATIC", NULL);
	drain();
	check("the policy of a protocol is one pass of its routes", counts(1, 0, 0, 0, 0));

	counts_reset();
	policies_change("STATIC", "BGP");
	drain();
	check("the policies of two protocols are one pass for each", counts(1, 1, 0, 0, 0));

	counts_reset();
	policies_change("TRACK-BGP", NULL);
	drain();
	check("a policy of two VRFs is one evaluation in each", counts(0, 0, 0, 1, 1));

	counts_reset();
	policies_change("TRACK-STATIC", "TRACK-BGP");
	drain();
	check("two policies of a VRF are one evaluation", counts(0, 0, 0, 1, 1));

	counts_reset();
	policies_change("STATIC-6", "TRACK-6");
	drain();
	check("the policies of IPv6 are asked for IPv6", counts(1, 0, 0, 0, 1));

	for (unsigned int i = 0; i < array_size(zvrfs); i++)
		zebra_policy_bind_vrf_delete(&zvrfs[i]);
}

/* What follows from a change of a policy or of a binding. */
static void policy_step_cases(void)
{
	struct zebra_vrf *zvrf = &zvrfs[0], *red = &zvrfs[1];

	zebra_policy_install_bind(zvrf, AFI_IP, ZEBRA_ROUTE_ALL, "FIRST SECOND");
	counts_reset();
	policies_change("SECOND", NULL);
	drain();
	check("the second policy of all protocols is one pass of all routes", all_routes(1, 0, 0));

	counts_reset();
	policies_change("FIRST", "SECOND");
	drain();
	check("both policies of all protocols are one pass", all_routes(1, 0, 0));
	drain();
	check("and none behind it", all_routes(1, 0, 0));

	counts_reset();
	policies_change("THIRD", NULL);
	drain();
	check("a policy that nothing names is no pass", all_routes(0, 0, 0));

	counts_reset();
	zebra_policy_install_bind(zvrf, AFI_IP, ZEBRA_ROUTE_ALL, "FIRST SECOND");
	check("the list that a binding has is no pass", all_routes(0, 0, 0));
	zebra_policy_install_bind(zvrf, AFI_IP, ZEBRA_ROUTE_ALL, "SECOND FIRST");
	check("the same names in another order are one", all_routes(1, 0, 0));

	counts_reset();
	zebra_policy_install_bind(zvrf, AFI_IP, ZEBRA_ROUTE_ALL, NULL);
	check("the end of the binding is one", all_routes(1, 0, 0));
	zebra_policy_install_bind(zvrf, AFI_IP, ZEBRA_ROUTE_ALL, NULL);
	policies_change("FIRST", "SECOND");
	drain();
	check("and nothing follows behind its end", all_routes(1, 0, 0));

	counts_reset();
	zebra_policy_next_hop_bind(zvrf, AFI_IP, ZEBRA_ROUTE_MAX, "FIRST SECOND");
	zebra_policy_next_hop_bind(red, AFI_IP, ZEBRA_ROUTE_BGP, "SECOND");
	check("a filter of next hops evaluates them", all_routes(0, 1, 1));
	policies_change("SECOND", NULL);
	drain();
	check("its second policy evaluates them in each VRF that names it", all_routes(0, 2, 2));
	policies_change("FIRST", "SECOND");
	drain();
	check("both policies evaluate them once", all_routes(0, 3, 3));

	/* as a commit that takes away the filter and its policy before the binding ends */
	counts_reset();
	policies_change("SECOND", NULL);
	zebra_policy_next_hop_bind(zvrf, AFI_IP, ZEBRA_ROUTE_MAX, NULL);
	zebra_policy_next_hop_bind(red, AFI_IP, ZEBRA_ROUTE_BGP, NULL);
	drain();
	check("a policy without a binding in the end is not evaluated again", all_routes(0, 1, 1));
}

/* An installed route of the table with a tag that is its number. */
static struct route_node *table_route(struct route_table *table, const char *text, uint32_t tag)
{
	static struct nhg_hash_entry nhe;
	static struct route_entry entries[3];
	static rib_dest_t dests[3];
	struct route_entry *re = &entries[tag];
	rib_dest_t *dest = &dests[tag];
	struct route_node *rn;
	struct prefix p;

	*re = (struct route_entry){ .type = ZEBRA_ROUTE_KERNEL,
				    .table = 10,
				    .tag = tag,
				    .status = ROUTE_ENTRY_INSTALLED,
				    .nhe = &nhe };
	re_list_init(&dest->routes);
	re_list_add_head(&dest->routes, re);
	dest->selected_fib = re;
	str2prefix(text, &p);
	rn = route_node_get(table, &p);
	rn->info = dest;
	return rn;
}

/* Table 10 has two routes, and a policy that takes one of them. */
static void policy_import_cases(void)
{
	struct route_table *table = zebra_vrf_get_table_with_table_id(AFI_IP, SAFI_UNICAST,
								      VRF_DEFAULT, 10);
	struct route_node *first = table_route(table, "10.1.0.0/16", 1);
	struct route_node *second = table_route(table, "10.2.0.0/16", 2);

	policy_takes("IMPORT", 1);
	policy_takes("NOTHING", 7);
	drain();
	counts_reset();
	zebra_import_table(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, 10, 15, "IMPORT", true);
	check("a table import takes the route that its policy accepts",
	      strmatch(imported, "-10.1.0.0/16 u, +10.1.0.0/16 u, -10.2.0.0/16 u"));

	counts_reset();
	policy_takes("IMPORT", 2);
	check("a change of its policy waits for the delay", strmatch(imported, ""));
	drain();
	check("then one route comes in and one goes",
	      all_routes(0, 0, 0) &&
		      strmatch(imported, "-10.1.0.0/16 u, -10.2.0.0/16 u, +10.2.0.0/16 u"));

	/* the second name of the list, and the multicast routes */
	zebra_import_table(AFI_IP, SAFI_MULTICAST, VRF_DEFAULT, 10, 15, "NOTHING OTHER", true);
	counts_reset();
	policy_takes("OTHER", 1);
	drain();
	check("a change of the second policy of the multicast import too",
	      strmatch(imported, "-10.1.0.0/16 m, +10.1.0.0/16 m, -10.2.0.0/16 m"));

	counts_reset();
	policies_change("THIRD", NULL);
	drain();
	check("another policy asks no import again", all_routes(0, 0, 0) && strmatch(imported, ""));

	/* what a new route of the table gets, which comes in between */
	counts_reset();
	policy_hold_begin();
	policy_define("IMPORT", 1, POLICY_ACCEPT, NULL);
	policy_config_settle();
	zebra_add_import_table_entry(&zvrfs[0], SAFI_UNICAST, first,
				     rib_dest_from_rnode(first)->selected_fib);
	policy_hold_end(NULL);
	check("a route is asked of the policy that the commit made",
	      strmatch(imported, "-10.1.0.0/16 u, +10.1.0.0/16 u"));
	drain();

	counts_reset();
	zebra_import_table(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, 10, 15, NULL, true);
	check("without a policy a table import takes every route",
	      strmatch(imported, "-10.1.0.0/16 u, +10.1.0.0/16 u, -10.2.0.0/16 u, +10.2.0.0/16 u"));

	zebra_import_table(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, 10, 15, "IMPORT", true);
	zebra_import_table(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, 10, 15, NULL, false);
	zebra_import_table(AFI_IP, SAFI_MULTICAST, VRF_DEFAULT, 10, 15, NULL, false);
	counts_reset();
	policies_change("IMPORT", "OTHER");
	drain();
	check("the policies of an import that is over ask nothing",
	      all_routes(0, 0, 0) && strmatch(imported, ""));
	first->info = NULL;
	second->info = NULL;
	route_unlock_node(first);
	route_unlock_node(second);
}

static bool red_imports(void)
{
	return zebra_vrf_imports_table(&zvrfs[1], AFI_IP, SAFI_UNICAST, 10);
}

/*
 * The kernel's table 10 has a route of each of two VRFs, and both import it: each takes
 * its own route, by its own policy and with its own distance
 */
static void import_vrf_cases(void)
{
	const vrf_id_t vrf_id = zvrfs[1].vrf->vrf_id;
	struct route_table *table = zebra_vrf_get_table_with_table_id(AFI_IP, SAFI_UNICAST,
								      VRF_DEFAULT, 10);
	struct route_node *first = table_route(table, "10.1.0.0/16", 1);
	struct route_node *second = table_route(table, "10.2.0.0/16", 2);

	rib_dest_from_rnode(second)->selected_fib->vrf_id = vrf_id;
	check("both VRFs have the table",
	      zebra_vrf_get_table_with_table_id(AFI_IP, SAFI_UNICAST, vrf_id, 10) == table);
	SET_FLAG(zvrfs[1].vrf->status, VRF_ACTIVE);
	policy_takes("IMPORT", 1);
	policy_takes("RED", 2);
	drain();
	counts_reset();
	zebra_import_table(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, 10, 15, "IMPORT", true);
	check("a VRF imports its own route of the table",
	      strmatch(imported, "-10.1.0.0/16 u, +10.1.0.0/16 u"));
	check("and no other VRF imports it with that", !red_imports());

	counts_reset();
	zebra_import_table(AFI_IP, SAFI_UNICAST, vrf_id, 10, 25, "RED", true);
	check("the other VRF imports its own one, with its own distance",
	      red_imports() && given_distance == 25 &&
		      strmatch(imported, "-10.2.0.0/16 u red, +10.2.0.0/16 u red"));

	counts_reset();
	policy_takes("RED", 2);
	drain();
	check("a policy of its import asks that one alone",
	      given_distance == 25 && strmatch(imported, "-10.2.0.0/16 u red, +10.2.0.0/16 u red"));
	counts_reset();
	policy_takes("IMPORT", 1);
	drain();
	check("and that of the first import the first one",
	      given_distance == 15 && strmatch(imported, "-10.1.0.0/16 u, +10.1.0.0/16 u"));

	counts_reset();
	zebra_import_table(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, 10, 15, NULL, false);
	check("the end of one import leaves the other",
	      red_imports() && strmatch(imported, "-10.1.0.0/16 u"));
	counts_reset();
	policy_takes("RED", 1);
	drain();
	check("and its policy", strmatch(imported, "-10.2.0.0/16 u red"));

	zebra_import_table(AFI_IP, SAFI_UNICAST, vrf_id, 10, 25, NULL, false);
	check("the end of both leaves none", !red_imports());
	UNSET_FLAG(zvrfs[1].vrf->status, VRF_ACTIVE);
	first->info = NULL;
	second->info = NULL;
	route_unlock_node(first);
	route_unlock_node(second);
}

/* A copy of a route that has left the table already */
static struct route_node *copy_alone(struct zebra_vrf *zvrf, const char *text)
{
	static struct nhg_hash_entry nhe;
	static struct route_entry re;
	static rib_dest_t dest;
	struct route_node *rn;
	struct prefix p;

	re = (struct route_entry){ .type = ZEBRA_ROUTE_TABLE, .instance = 10, .nhe = &nhe };
	re_list_init(&dest.routes);
	re_list_add_head(&dest.routes, &re);
	str2prefix(text, &p);
	rn = route_node_get(zvrf->table[AFI_IP][SAFI_UNICAST], &p);
	rn->info = &dest;
	return rn;
}

/*
 * The default VRF imports table 10. It becomes the own table of another VRF, with the
 * routes in it, and is one of none again
 */
static void import_owner_cases(void)
{
	const vrf_id_t vrf_id = zvrfs[1].vrf->vrf_id;
	struct route_table *table = zebra_vrf_get_table_with_table_id(AFI_IP, SAFI_UNICAST,
								      VRF_DEFAULT, 10);
	struct rib_table_info *info = route_table_get_info(table);
	struct route_node *first = table_route(table, "10.1.0.0/16", 1);
	struct route_node *second = table_route(table, "10.2.0.0/16", 2);
	struct route_entry *moves = rib_dest_from_rnode(first)->selected_fib;
	struct route_entry *waits = rib_dest_from_rnode(second)->selected_fib;
	struct route_node *copy;

	counts_reset();
	zebra_import_table(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, 10, 15, NULL, true);
	/* the route is on its way to the kernel again, its copy is that of before */
	UNSET_FLAG(waits->status, ROUTE_ENTRY_INSTALLED);

	counts_reset();
	zebra_redistribute_table_withdraw(table);
	check("a table that gets an owner takes the copies of its routes back",
	      strmatch(imported, "-10.1.0.0/16 u, -10.2.0.0/16 u"));
	counts_reset();
	info->zvrf = &zvrfs[1];
	moves->vrf_id = waits->vrf_id = vrf_id;
	zebra_redistribute_table_announce(table);
	check("and the import of before takes none of the owner's", strmatch(imported, ""));

	zebra_redistribute_table_withdraw(table);
	info->zvrf = &zvrfs[0];
	moves->vrf_id = waits->vrf_id = VRF_DEFAULT;
	counts_reset();
	zebra_redistribute_table_announce(table);
	check("a table of none again gives its routes to the import",
	      strmatch(imported, "-10.1.0.0/16 u, +10.1.0.0/16 u"));

	copy = copy_alone(&zvrfs[0], "10.3.0.0/16");
	counts_reset();
	zebra_import_table(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, 10, 15, NULL, false);
	check("the end of the import leaves no copy, also of a route that has gone",
	      strmatch(imported, "-10.1.0.0/16 u, -10.2.0.0/16 u, -10.3.0.0/16 u"));
	copy->info = NULL;
	route_unlock_node(copy);
	first->info = NULL;
	second->info = NULL;
	route_unlock_node(first);
	route_unlock_node(second);
}

static void policy_delay_cases(void)
{
	struct zebra_vrf *zvrf = &zvrfs[0];

	zebra_policy_install_bind(zvrf, AFI_IP, ZEBRA_ROUTE_ALL, "FIRST SECOND");
	zebra_policy_next_hop_bind(zvrf, AFI_IP, ZEBRA_ROUTE_BGP, "THIRD");
	zebra_policy_bind_delay_set(1);
	counts_reset();
	policies_change("SECOND", NULL);
	drain_for(600);
	policies_change("THIRD", NULL);
	drain_for(700);
	check("each change of a policy starts the delay again", all_routes(0, 0, 0));
	drain_for(600);
	check("then what both changes are about is evaluated", all_routes(1, 1, 0));

	counts_reset();
	policies_change("SECOND", NULL);
	drain_for(600);
	policies_change("FOURTH", NULL);
	drain_for(700);
	check("a policy that nothing names does not start the delay again", all_routes(1, 0, 0));

	zebra_policy_bind_delay_set(100);
	counts_reset();
	policies_change("SECOND", NULL);
	drain();
	check("a policy waits for the delay", all_routes(0, 0, 0));
	policy_hold_begin();
	zebra_policy_bind_delay_set(0);
	check("no delay evaluates nothing inside of its commit", all_routes(0, 0, 0));
	policy_hold_end(NULL);
	drain();
	check("behind that commit what waits is evaluated", all_routes(1, 0, 0));
	zebra_policy_install_bind(zvrf, AFI_IP, ZEBRA_ROUTE_ALL, NULL);
	zebra_policy_next_hop_bind(zvrf, AFI_IP, ZEBRA_ROUTE_BGP, NULL);
}

/*
 * What a list says about a route of the protocol with the tag: 1 accepted by the
 * first policy, 2 by the second, which gives a source, 3 rejected by the second
 * behind a source of the first, 4 by nobody.
 */
static void policy_ask_cases(void)
{
	struct nexthop nexthop = { .type = NEXTHOP_TYPE_IPV4, .vrf_id = VRF_DEFAULT };
	struct route_entry re = { .type = ZEBRA_ROUTE_STATIC };
	struct zebra_table_import import = { .afi = AFI_IP, .safi = SAFI_UNICAST, .table_id = 20 };
	struct zebra_table_import other = { .afi = AFI_IP, .safi = SAFI_MULTICAST, .table_id = 20 };
	struct zebra_vrf *zvrf = &zvrfs[0];
	const struct ipaddr source = { .ipa_type = IPADDR_V4,
				       .ipaddr_v4.s_addr = htonl(0xc0000202) };
	const union g_addr none = {};
	union g_addr src, kept;
	struct nexthop before;
	struct prefix p;
	bool ok;

	str2prefix("203.0.113.0/24", &p);
	nexthop.gate.ipv4.s_addr = htonl(0xc0000201);
	memcpy(&before, &nexthop, sizeof(before));
	policy_hold_begin();
	policy_define("FIRST", 1, POLICY_ACCEPT, NULL);
	policy_define("SOURCE", 3, POLICY_NEXT_POLICY, "192.0.2.3");
	policy_define("SECOND", 2, POLICY_ACCEPT, "192.0.2.2");
	policy_define("THIRD", 3, POLICY_REJECT, NULL);
	policy_config_settle();
	policy_hold_end(NULL);
	memset(&kept, 0xff, sizeof(kept));

	src = kept;
	re.tag = 4;
	ok = zebra_policy_install_ask(zvrf, AFI_IP, &re, &p, &nexthop, &src);
	check("without a binding a route is installed, with no source",
	      ok && !memcmp(&src, &none, sizeof(src)));

	zebra_policy_install_bind(zvrf, AFI_IP, ZEBRA_ROUTE_ALL, "FIRST SOURCE SECOND THIRD");
	src = kept;
	re.tag = 1;
	ok = zebra_policy_install_ask(zvrf, AFI_IP, &re, &p, &nexthop, &src);
	check("the first policy of all protocols accepts", ok && !memcmp(&src, &none, sizeof(src)));
	src = kept;
	re.tag = 2;
	ok = zebra_policy_install_ask(zvrf, AFI_IP, &re, &p, &nexthop, &src);
	check("a route that it leaves open gets the source of a later one",
	      ok && src.ipv4.s_addr == source.ipaddr_v4.s_addr);
	src = kept;
	re.tag = 3;
	ok = !zebra_policy_install_ask(zvrf, AFI_IP, &re, &p, &nexthop, &src);
	check("a reject behind a source gives none", ok && !memcmp(&src, &kept, sizeof(src)));
	re.tag = 4;
	check("a route that no policy decides is rejected",
	      !zebra_policy_install_ask(zvrf, AFI_IP, &re, &p, &nexthop, &src));

	re.tag = 1;
	zebra_policy_install_bind(zvrf, AFI_IP, ZEBRA_ROUTE_STATIC, "SECOND THIRD");
	ok = !zebra_policy_install_ask(zvrf, AFI_IP, &re, &p, &nexthop, &src);
	re.type = ZEBRA_ROUTE_BGP;
	check("a protocol with a list of its own is not asked that of all protocols",
	      ok && zebra_policy_install_ask(zvrf, AFI_IP, &re, &p, &nexthop, &src));

	zebra_policy_next_hop_bind(zvrf, AFI_IP, ZEBRA_ROUTE_MAX, "FIRST SECOND");
	zebra_policy_next_hop_bind(zvrf, AFI_IP, ZEBRA_ROUTE_OSPF, "SECOND THIRD");
	re.tag = 2;
	ok = zebra_policy_next_hop_ask(zvrf, AFI_IP, ZEBRA_ROUTE_BGP, &re, &p, &nexthop);
	re.tag = 3;
	check("the second policy of all protocols decides about a next hop",
	      ok && !zebra_policy_next_hop_ask(zvrf, AFI_IP, ZEBRA_ROUTE_BGP, &re, &p, &nexthop));
	re.tag = 1;
	check("the own list of a client decides alone",
	      !zebra_policy_next_hop_ask(zvrf, AFI_IP, ZEBRA_ROUTE_OSPF, &re, &p, &nexthop));

	zebra_policy_import_bind(&import, "FIRST SECOND");
	ok = zebra_policy_import_ask(&import, &re, &p, &nexthop) &&
	     zebra_policy_import_ask(&other, &re, &p, &nexthop);
	re.tag = 3;
	check("a table import asks its own list",
	      ok && !zebra_policy_import_ask(&import, &re, &p, &nexthop) &&
		      zebra_policy_import_ask(&other, &re, &p, &nexthop));
	zebra_policy_import_bind(&import, NULL);

	/* a commit takes the policies away, its bindings are still there */
	policy_hold_begin();
	policy_config_undefine(policy_config_find(POLICY_STATEMENT, "SECOND"));
	policy_config_settle();
	re.tag = 1;
	ok = !zebra_policy_install_ask(zvrf, AFI_IP,
				       &(struct route_entry){ .type = ZEBRA_ROUTE_STATIC,
							      .tag = 2 },
				       &p, &nexthop, &src);
	check("without its policy no route of a protocol is installed", ok);
	re.tag = 3;
	check("a filter of next hops without its policy is none",
	      zebra_policy_next_hop_ask(zvrf, AFI_IP, ZEBRA_ROUTE_BGP, &re, &p, &nexthop));
	zebra_policy_next_hop_bind(zvrf, AFI_IP, ZEBRA_ROUTE_MAX, "THIRD");
	check("then that of all protocols is asked",
	      !zebra_policy_next_hop_ask(zvrf, AFI_IP, ZEBRA_ROUTE_OSPF, &re, &p, &nexthop));
	check("no filter and no import changed the next hop",
	      !memcmp(&nexthop, &before, sizeof(before)));
	policy_hold_end(NULL);
}

int main(int argc, char **argv)
{
	static const char *const vrf_names[] = { VRF_DEFAULT_NAME, "red" };
	struct vrf *vrfs[2];
	unsigned int i;

	qobj_init();
	cmd_init(0);
	zrouter.master = event_master_create("test zebra policy step");
	policy_hold_step_set(zebra_policy_bind_step);
	zebra_policy_bind_delay_set(0);

	for (i = 0; i < 2; i++) {
		vrfs[i] = vrf_get(i ? 10 : VRF_DEFAULT, vrf_names[i]);
		vrfs[i]->info = &zvrfs[i];
		zvrfs[i].vrf = vrfs[i];
		zvrfs[i].table[AFI_IP][SAFI_UNICAST] = route_table_init();
		zvrfs[i].table[AFI_IP6][SAFI_UNICAST] = route_table_init();
	}
	SET_FLAG(vrfs[0]->status, VRF_ACTIVE);

	protocol_cases();
	policy_step_cases();
	policy_import_cases();
	import_vrf_cases();
	import_owner_cases();
	policy_delay_cases();
	policy_ask_cases();
	drain();

	for (i = 0; i < 2; i++)
		zebra_policy_bind_vrf_delete(&zvrfs[i]);
	zebra_policy_bind_finish();
	policy_config_end();
	for (i = 0; i < 2; i++) {
		route_table_finish(zvrfs[i].table[AFI_IP][SAFI_UNICAST]);
		route_table_finish(zvrfs[i].table[AFI_IP6][SAFI_UNICAST]);
		vrfs[i]->info = NULL;
	}
	event_master_free(zrouter.master);
	printf("end.\n");
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed;
}
