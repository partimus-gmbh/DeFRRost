// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The filters of a vrf entry's router whose settings are lists of policies, read
 * from trees of the form that frr-router has for /policy: each list is one
 * setting, with its names in the order of the operator.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "frrevent.h"

#include "zebra/zebra_router_model.h"
#include "zebra/zebra_vrf_settings.h"

#include "tests/lib/policy_render_test.h"

static struct event_loop *master;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

#define NAMED(name) "{\"name\": \"" name "\", \"default-action\": {\"type\": \"accept\"}}"
#define POLICIES                                                                                  \
	"\"frr-policy:policy\": {\"policy-statement\": [" NAMED("A") ", " NAMED("B") ", " NAMED(  \
		"C") "]}"
#define ROUTER(name, more, part)                                                                  \
	"{" POLICIES ", \"frr-vrf:vrf\": [{\"name\": \"" name "\"" more                           \
	", \"frr-router:router\": {" part "}}]}"

static struct lyd_node *tree_of(const char *json)
{
	struct lyd_node *tree = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &tree)) {
		printf("   %s\n", ly_last_errmsg());
		failed = 1;
	}
	return tree;
}

/*
 * The settings of the tree, a line for each in the order of the reader, and
 * that nothing of them is left behind their end.
 */
static void wanted(const char *name, const char *json, const char *want)
{
	static const char *const kinds[] = {
		[ZVS_ROUTER_ID] = "router-id",	      [ZVS_RESOLVE_VIA_DEFAULT] = "default",
		[ZVS_NHT_FILTER] = "next-hop",	      [ZVS_INSTALL_FILTER] = "install",
		[ZVS_FEC_NEXTHOP_RESOLUTION] = "fec",
	};
	struct lyd_node *tree = tree_of(json);
	struct zvs_setting *list = NULL, *s;
	char **texts = NULL, *made = darr_strdup("");

	zebra_router_policies_wanted(tree, &list, &texts);
	darr_foreach_p (list, s)
		darr_in_strcatf(made, "%s %s %s '%s' %s\n", s->vrf, kinds[s->kind],
				s->ipv6 ? "ipv6" : "ipv4", s->protocol, s->value);
	if (!strmatch(made, want))
		printf("   made:\n%s   due:\n%s", made, want);
	zebra_router_policies_free(&list, &texts);
	check(name, strmatch(made, want) && !list && !texts);
	darr_free(made);
	lyd_free_all(tree);
}

#define IMPORT(table)                                                                             \
	"/frr-router:router/rib/kernel-table-import[afi-safi='ipv4-unicast'][table-id='" table "']"

static void import_policies(void)
{
	struct lyd_node *tree = tree_of(
		"{" POLICIES ", \"frr-router:router\": {\"rib\": {\"kernel-table-import\": ["
		"{\"afi-safi\": \"ipv4-unicast\", \"table-id\": 10, \"policy\": [\"C\", \"A\"]},"
		"{\"afi-safi\": \"ipv4-unicast\", \"table-id\": 11}]}}}");
	char *two = zebra_router_policies(yang_dnode_get(tree, IMPORT("10")), "policy");
	char *none = zebra_router_policies(yang_dnode_get(tree, IMPORT("11")), "policy");

	check("the policies of a table import are one text", two && strmatch(two, "C A"));
	check("a table import without a policy has none", !none);
	darr_free(two);
	darr_free(none);
	lyd_free_all(tree);
}

int main(void)
{
	master = event_master_create("test zebra router policies");
	render_begin(master, NULL, &frr_router_cli_info);

	wanted("a list for all protocols is one setting in its order",
	       ROUTER("default", "",
		      "\"install-filter\": {\"ipv4\": {\"all-protocols\": [\"B\", \"A\"]}}"),
	       "default install ipv4 'any' B A\n");
	wanted("beside it the list of a protocol, for each family and filter",
	       ROUTER("red", ", \"linux-vrf\": \"vrf-red\"",
		      "\"router-id\": \"1.1.1.1\", \"next-hop-tracking\": {"
		      "\"ipv4-filter\": {\"all-protocols\": [\"A\", \"B\", \"C\"], \"protocol\": ["
		      "{\"name\": \"bgp\", \"policy\": [\"C\", \"B\"]}]},"
		      "\"ipv6-filter\": {\"all-protocols\": [\"C\"]}},"
		      "\"install-filter\": {\"ipv6\": {\"protocol\": ["
		      "{\"name\": \"static\", \"policy\": [\"A\", \"C\"]},"
		      "{\"name\": \"bgp\", \"policy\": [\"B\"]}]}}"),
	       "vrf-red router-id ipv4 '' 1.1.1.1\n"
	       "vrf-red next-hop ipv4 'any' A B C\n"
	       "vrf-red next-hop ipv4 'bgp' C B\n"
	       "vrf-red next-hop ipv6 'any' C\n"
	       "vrf-red install ipv6 'static' A C\n"
	       "vrf-red install ipv6 'bgp' B\n");
	wanted("a router without a filter has no list",
	       ROUTER("default", "", "\"router-id\": \"1.1.1.1\""),
	       "default router-id ipv4 '' 1.1.1.1\n");
	import_policies();

	render_end();
	event_master_free(master);
	return failed;
}
