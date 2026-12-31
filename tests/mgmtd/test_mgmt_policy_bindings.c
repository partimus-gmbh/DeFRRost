// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies that a configuration binds (mgmtd/mgmt_policy_bindings.c):
 *
 * - every leaf of the modules that names a policy statement is a binding, and
 *   no other leaf is. Each that bgpd's model builds has a place with its family,
 *   and mgmtd checks the policies when it changes;
 * - each binding gives its place and its family, and its chain is checked for
 *   the two: the second name of a chain and a name that is missing too;
 * - what a neighbor of another AS takes is checked as such, from the
 *   neighbor or its group;
 * - the AS of a VRF that a list of allow-own-as names for l2vpn-evpn, whichever
 *   part of the configuration comes last.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "printfrr.h"
#include "yang.h"

#include "bgpd/bgp_model.h"
#include "mgmtd/mgmt_policy.h"
#include "mgmtd/mgmt_policy_bindings.h"

static struct ly_ctx *ctx;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static const char *const modules[] = { "frr-policy",   "frr-vrf",   "frr-router",
				       "frr-services", "frr-isisd", "frr-bgp" };

static bool schema_load(void)
{
	const char *yang = getenv("POLICY_YANG_DIR") ?: "yang";
	char dirs[MAXPATHLEN];

	snprintfrr(dirs, sizeof(dirs), "%s:%s/ietf:%s", yang, yang, ly_yang_module_dir());
	if (ly_ctx_new(dirs, LY_CTX_NO_YANGLIBRARY | LY_CTX_DISABLE_SEARCHDIR_CWD, &ctx) !=
	    LY_SUCCESS) {
		printf("  no context on %s\n", dirs);
		return false;
	}
	for (size_t i = 0; i < array_size(modules); i++)
		if (!ly_ctx_load_module(ctx, modules[i], NULL, NULL)) {
			printf("  %s: %s\n", modules[i], ly_errmsg(ctx) ?: "not found");
			return false;
		}
	return true;
}

/* Whether snode is a leaf with the name of a policy statement as its value. */
static bool names_statement(const struct lysc_node *snode)
{
	const struct lysc_node *target;
	const struct lysc_type *type;

	if (snode->nodetype == LYS_LEAF)
		type = ((const struct lysc_node_leaf *)snode)->type;
	else if (snode->nodetype == LYS_LEAFLIST)
		type = ((const struct lysc_node_leaflist *)snode)->type;
	else
		return false;
	if (type->basetype != LY_TYPE_LEAFREF)
		return false;
	target = lysc_node_lref_target(snode);
	return target && strmatch(target->name, "name") && target->parent &&
	       strmatch(target->parent->name, "policy-statement") &&
	       strmatch(target->module->name, "frr-policy");
}

static bool is_built_in(const char *family, const char *leaf)
{
	static const unsigned int kinds[] = { BGP_MODEL_AF_IN_BASE, BGP_MODEL_AF_IN_TENANT,
					      BGP_MODEL_AF_IN_VIEW };
	const struct bgp_model_af_row *row;
	enum bgp_model_af af;

	for (af = 0; af < BGP_MODEL_AF_COUNT; af++)
		if (strmatch(bgp_model_af_name(af), family))
			break;
	if (af == BGP_MODEL_AF_COUNT)
		return false;
	for (row = bgp_model_af_built; row->path; row++)
		for (size_t i = 0; i < array_size(kinds); i++)
			if (bgp_model_af_row_has(row, leaf, af, kinds[i]))
				return true;
	return false;
}

/*
 * Whether bgpd's model builds the binding at the data path. What stands in no
 * address family of BGP is in none of its tables and counts as built.
 */
static bool is_built(const char *path)
{
	static const char *const neighbors[] = { "/neighbor/", "/interface-neighbor/", "/group/",
						 "/neighbor-defaults/" };
	const char *families = strstr(path, "/address-family/");
	char row[XPATH_MAXLEN], family[64], *leaf;

	if (!families)
		return true;
	strlcpy(row, families + 1, sizeof(row));
	for (size_t i = 0; i < array_size(neighbors); i++)
		if (strstr(path, neighbors[i]) && strstr(path, neighbors[i]) < families)
			return bgp_model_neighbor_leaf(row) != NULL;
	strlcpy(family, row + strlen("address-family/"), sizeof(family));
	leaf = strchr(family, '/');
	assert(leaf);
	*leaf = '\0';
	return is_built_in(family, row + strlen("address-family/") + strlen(family) + 1);
}

struct sweep {
	unsigned int bindings, wrong, built, without, unchecked;
};

/* Whether a commit that changes node alone has its policies checked. */
static bool runs_check(const struct lysc_node *node)
{
	const char *const *path = frr_policy_cli_info.validate_on;
	const struct lysc_node *root;

	for (; path && *path; path++) {
		root = lys_find_path(ctx, NULL, *path, 0);
		for (const struct lysc_node *up = node; root && up; up = up->parent)
			if (up == root)
				return true;
	}
	return false;
}

static LY_ERR leaf_sweep(struct lysc_node *node, void *arg, ly_bool *dfs_continue)
{
	struct sweep *sweep = arg;
	struct policy_binding binding;
	char path[XPATH_MAXLEN];
	bool binds = names_statement(node) && !strmatch(node->module->name, "frr-policy");

	sweep->bindings += binds;
	if (binds != mgmt_policy_is_binding(node)) {
		lysc_path(node, LYSC_PATH_LOG, path, sizeof(path));
		printf("  %s: %s\n", path, binds ? "is not known" : "binds no policy");
		sweep->wrong++;
	}
	if (binds) {
		lysc_path(node, LYSC_PATH_DATA, path, sizeof(path));
		if (!runs_check(node)) {
			if (!sweep->unchecked++)
				printf("  %s: its change runs no check\n", path);
		}
		if (is_built(path)) {
			sweep->built++;
			if (!mgmt_policy_site_of(node, &binding)) {
				printf("  %s: has no place with its family\n", path);
				sweep->without++;
			}
		}
	}
	return LY_SUCCESS;
}

static void schema_cases(void)
{
	struct sweep sweep = {};
	const struct lys_module *module;

	for (size_t i = 0; i < array_size(modules); i++) {
		module = ly_ctx_get_module_implemented(ctx, modules[i]);
		lysc_module_dfs_full(module, leaf_sweep, &sweep);
	}
	/* frr-vrf has what the others augment */
	printf("%u leaves bind, %u are built, %u wrong, %u without a place\n", sweep.bindings,
	       sweep.built, sweep.wrong, sweep.without);
	check("every leaf that names a policy is a binding, and no other",
	      sweep.bindings > 100 && !sweep.wrong);
	check("every binding that bgpd builds has a place with its family",
	      sweep.built > 100 && !sweep.without);
	check("a commit that changes a binding alone runs the check", !sweep.unchecked);
}

/* The policies of every case. */
static const char policies[] =
	"\"frr-policy:policy\":{"
	"\"prefix-list\":[{\"name\":\"V4\",\"prefix\":[{\"ip-prefix\":\"198.51.100.0/24\","
	"\"type\":\"orlonger\"}]}],"
	"\"policy-statement\":["
	/* takes every route, and is right at every place */
	"{\"name\":\"ALL\",\"default-action\":{\"type\":\"accept\"}},"
	/* says nothing about some routes */
	"{\"name\":\"OPEN\",\"entry\":[{\"name\":\"a\",\"from\":{\"prefix-list\":\"V4\"},"
	"\"action\":{\"type\":\"accept\"}}]},"
	"{\"name\":\"PREFERENCE\",\"entry\":[{\"name\":\"e\",\"action\":{\"type\":\"accept\","
	"\"local-preference\":{\"set\":200}}}]}]}";

static struct lyd_node *tree_of(const char *policy, const char *rest)
{
	struct lyd_node *tree = NULL;
	char *data = NULL;

	darr_in_sprintf(data, "{%s,%s}", policy, rest);
	if (lyd_parse_data_mem(ctx, data, LYD_JSON, LYD_PARSE_STRICT | LYD_PARSE_ONLY, 0, &tree) !=
	    LY_SUCCESS)
		printf("  no tree: %s\n  %s\n", ly_errmsg(ctx), rest);
	darr_free(data);
	return tree;
}

/* Whether what binds policy in rest is taken (want NULL) or refused with want in the text. */
static bool policy_gives(const char *policy, const char *rest, const char *want)
{
	struct lyd_node *tree = tree_of(policy, rest);
	char errmsg[4096] = "";
	bool taken, ok;

	if (!tree)
		return false;
	taken = mgmt_policy_bindings_check(tree, errmsg, sizeof(errmsg));
	ok = want ? !taken && strstr(errmsg, want) : taken;
	if (!ok)
		printf("  %s\n  %s\n", rest, taken ? "taken" : errmsg);
	lyd_free_all(tree);
	return ok;
}

/* The same with the policies of every case. */
static bool gives(const char *rest, const char *want)
{
	return policy_gives(policies, rest, want);
}

#define VRF(inside)    "\"frr-vrf:vrf\":[{\"name\":\"default\"," inside "}]"
#define BGP(inside)    VRF("\"frr-bgp:bgp\":{\"autonomous-system\":65000," inside "}")
#define AF(af, inside) "\"address-family\":{\"" af "\":{" inside "}}"
#define PEER(remote, inside)                                                                      \
	"\"neighbor\":[{\"address\":\"192.0.2.1\",\"remote-as\":" remote "," inside "}]"
#define ROUTER(inside) "\"frr-router:router\":{" inside "}"
#define ISIS(inside)                                                                              \
	"\"frr-isisd:isis\":{\"instance\":[{\"area-tag\":\"1\",\"vrf\":\"default\"," inside "}]}"

/* A leaf that binds, with ALL as the one name: where it is, what it has to be. */
static const struct {
	const char *data;
	const char *leaf;
	enum policy_place place;
	enum policy_family family;
} sites[] = {
	{ BGP(PEER("65001", AF("ipv4-unicast", "\"import-policy\":[\"ALL\"]"))), "import-policy",
	  POLICY_PLACE_IMPORT, POLICY_FAMILY_IPV4_UNICAST },
	{ BGP(PEER("65001", AF("l2vpn-evpn", "\"export-policy\":[\"ALL\"]"))), "export-policy",
	  POLICY_PLACE_EXPORT, POLICY_FAMILY_EVPN },
	{ BGP(PEER("65001", AF("ipv6-vpn", "\"unsuppress-policy\":[\"ALL\"]"))),
	  "unsuppress-policy", POLICY_PLACE_UNSUPPRESS, POLICY_FAMILY_IPV6_VPN },
	{ BGP(PEER("65001", AF("ipv4-vpn", "\"allow-own-as-policy\":[\"ALL\"]"))),
	  "allow-own-as-policy", POLICY_PLACE_ALLOW_OWN_AS, POLICY_FAMILY_IPV4_VPN },
	{ BGP(PEER("65001", AF("ipv6-labeled-unicast",
			       "\"conditional-advertisement\":{\"advertise-policy\":[\"ALL\"]}"))),
	  "advertise-policy", POLICY_PLACE_ADVERTISE, POLICY_FAMILY_IPV6_LABELED },
	{ BGP(PEER("65001", AF("ipv4-labeled-unicast",
			       "\"conditional-advertisement\":{\"condition-policy\":[\"ALL\"]}"))),
	  "condition-policy", POLICY_PLACE_CONDITION, POLICY_FAMILY_IPV4_LABELED },
	{ BGP(PEER("65001", AF("ipv6-unicast", "\"default-originate\":{\"policy\":[\"ALL\"]}"))),
	  "policy", POLICY_PLACE_DEFAULT_ORIGINATE, POLICY_FAMILY_IPV6_UNICAST },
	{ BGP(PEER("65001", AF("ipv6-flowspec", "\"import-policy\":[\"ALL\"]"))), "import-policy",
	  POLICY_PLACE_IMPORT, POLICY_FAMILY_IPV6_FLOWSPEC },
	{ BGP(PEER("65001", AF("ipv4-unreachability", "\"allow-own-as-policy\":[\"ALL\"]"))),
	  "allow-own-as-policy", POLICY_PLACE_ALLOW_OWN_AS, POLICY_FAMILY_IPV4_UNREACHABILITY },
	{ BGP(AF("ipv4-unicast", "\"rib-policy\":[\"ALL\"]")), "rib-policy", POLICY_PLACE_RIB,
	  POLICY_FAMILY_IPV4_UNICAST },
	{ BGP(AF("ipv6-unicast",
		 "\"network\":[{\"prefix\":\"2001:db8::/32\",\"policy\":[\"ALL\"]}]")),
	  "policy", POLICY_PLACE_NETWORK, POLICY_FAMILY_IPV6_UNICAST },
	{ BGP(AF("ipv4-vpn",
		 "\"network\":{\"rd-ipv4\":[{\"administrator\":\"192.0.2.9\","
		 "\"assigned-number\":1,\"prefix\":\"10.0.0.0/8\",\"policy\":[\"ALL\"]}]}")),
	  "policy", POLICY_PLACE_VPN_STATIC, POLICY_FAMILY_IPV4_VPN },
	{ BGP(AF("ipv4-unicast",
		 "\"aggregate\":[{\"prefix\":\"10.0.0.0/8\",\"policy\":[\"ALL\"]}]")),
	  "policy", POLICY_PLACE_AGGREGATE, POLICY_FAMILY_IPV4_UNICAST },
	{ BGP(AF("ipv6-unicast",
		 "\"aggregate\":[{\"prefix\":\"2001:db8::/32\",\"suppress-policy\":[\"ALL\"]}]")),
	  "suppress-policy", POLICY_PLACE_SUPPRESS, POLICY_FAMILY_IPV6_UNICAST },
	{ BGP(AF("ipv4-unicast",
		 "\"redistribute\":[{\"protocol\":\"static\",\"policy\":[\"ALL\"]}]")),
	  "policy", POLICY_PLACE_REDISTRIBUTE, POLICY_FAMILY_IPV4_UNICAST },
	{ BGP(AF("ipv6-unicast", "\"vpn-leaking\":{\"import-policy\":[\"ALL\"]}")),
	  "import-policy", POLICY_PLACE_LEAK_IMPORT, POLICY_FAMILY_IPV6_UNICAST },
	{ BGP(AF("ipv4-unicast", "\"vpn-leaking\":{\"export-policy\":[\"ALL\"]}")),
	  "export-policy", POLICY_PLACE_LEAK_EXPORT, POLICY_FAMILY_IPV4_UNICAST },
	{ BGP(AF("ipv6-unicast", "\"srv6-sid-export\":{\"policy\":[\"ALL\"]}")), "policy",
	  POLICY_PLACE_SRV6_SID, POLICY_FAMILY_IPV6_UNICAST },
	{ ROUTER("\"rib\":{\"kernel-table-import\":[{\"afi-safi\":\"ipv6-multicast\",\"table-id\":5,"
		 "\"policy\":[\"ALL\"]}]}"),
	  "policy", POLICY_PLACE_KERNEL_IMPORT, POLICY_FAMILY_IPV6_UNICAST },
	{ VRF("\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"D\",\"evpn\":{\"ip-prefix-routes\":{"
	      "\"ipv6\":{\"export-policy\":[\"ALL\"]}}}}]}"),
	  "export-policy", POLICY_PLACE_TENANT_EXPORT, POLICY_FAMILY_IPV6_UNICAST },
	{ VRF("\"frr-router:router\":{\"install-filter\":{\"ipv4\":{\"all-protocols\":[\"ALL\"]}}}"),
	  "all-protocols", POLICY_PLACE_INSTALL_FILTER, POLICY_FAMILY_IPV4_UNICAST },
	{ VRF("\"frr-router:router\":{\"install-filter\":{\"ipv6\":{\"protocol\":[{\"name\":\"bgp\","
	      "\"policy\":[\"ALL\"]}]}}}"),
	  "policy", POLICY_PLACE_INSTALL_FILTER, POLICY_FAMILY_IPV6_UNICAST },
	{ VRF("\"frr-router:router\":{\"next-hop-tracking\":{\"ipv6-filter\":{"
	      "\"all-protocols\":[\"ALL\"]}}}"),
	  "all-protocols", POLICY_PLACE_NEXT_HOP_FILTER, POLICY_FAMILY_IPV6_UNICAST },
	{ VRF("\"frr-router:router\":{\"next-hop-tracking\":{\"ipv4-filter\":{\"protocol\":["
	      "{\"name\":\"bgp\",\"policy\":[\"ALL\"]}]}}}"),
	  "policy", POLICY_PLACE_NEXT_HOP_FILTER, POLICY_FAMILY_IPV4_UNICAST },
	{ ISIS("\"redistribute\":{\"ipv6\":[{\"protocol\":\"static\",\"level\":\"level-1\","
	       "\"policy\":\"ALL\"}]}"),
	  "policy", POLICY_PLACE_ISIS_REDISTRIBUTE, POLICY_FAMILY_IPV6_UNICAST },
	{ ISIS("\"default-information-originate\":{\"ipv4\":[{\"level\":\"level-1\","
	       "\"policy\":\"ALL\"}]}"),
	  "policy", POLICY_PLACE_ISIS_REDISTRIBUTE, POLICY_FAMILY_IPV4_UNICAST },
};

/* The one node of tree that binds. */
static const struct lyd_node *bound(const struct lyd_node *tree)
{
	const struct lyd_node *root, *node;

	LY_LIST_FOR (tree, root) {
		LYD_TREE_DFS_BEGIN (root, node) {
			if (mgmt_policy_is_binding(node->schema))
				return node;
			LYD_TREE_DFS_END(root, node);
		}
	}
	return NULL;
}

static void site_cases(void)
{
	struct policy_binding binding;
	const struct lyd_node *node;
	struct lyd_node *tree;
	unsigned int wrong = 0;
	bool places[POLICY_PLACE_END] = {};
	const char *why;

	for (size_t i = 0; i < array_size(sites); i++) {
		tree = tree_of(policies, sites[i].data);
		node = bound(tree);
		if (!node || !strmatch(LYD_NAME(node), sites[i].leaf) ||
		    !mgmt_policy_binding_of(node, &binding, &why) ||
		    binding.place != sites[i].place || binding.family != sites[i].family ||
		    !gives(sites[i].data, NULL)) {
			printf("  %s, %s\n", policy_place_name(sites[i].place), sites[i].data);
			wrong++;
		}
		places[sites[i].place] = true;
		lyd_free_all(tree);
	}
	/* the lines of ospfd, ospf6d, pimd and pim6d are none of these modules */
	for (enum policy_place place = 0; place < POLICY_PLACE_END; place++)
		if (!places[place] && place != POLICY_PLACE_OSPF_REDISTRIBUTE &&
		    place != POLICY_PLACE_OSPF_DEFAULT &&
		    place != POLICY_PLACE_OSPF6_REDISTRIBUTE &&
		    place != POLICY_PLACE_MULTICAST_FILTER) {
			printf("  no case for %s\n", policy_place_name(place));
			wrong++;
		}
	check("each binding has its place and its family", !wrong);
}

static void chain_cases(void)
{
	check("a binding that is not built is refused",
	      gives(BGP(PEER("65001", AF("link-state", "\"import-policy\":[\"ALL\"]"))),
		    "link-state/import-policy: A policy is not asked about the routes"));
	check("a chain is refused with the path of its leaf and the policy",
	      gives(VRF("\"frr-router:router\":{\"install-filter\":{\"ipv4\":{"
			"\"all-protocols\":[\"OPEN\"]}}}"),
		    "install-filter/ipv4/all-protocols \"OPEN\": The chain has an open end"));
	check("the second name of a chain can end it",
	      gives(VRF("\"frr-router:router\":{\"install-filter\":{\"ipv4\":{"
			"\"all-protocols\":[\"OPEN\",\"ALL\"]}}}"),
		    NULL));
	check("the second name of a chain is checked",
	      gives(BGP(AF("ipv4-unicast",
			   "\"srv6-sid-export\":{\"policy\":[\"ALL\",\"PREFERENCE\"]}")),
		    "srv6-sid-export/policy \"PREFERENCE\""));
	check("a chain that is right at one place is checked at the next one",
	      gives(BGP(AF("ipv4-unicast",
			   "\"network\":[{\"prefix\":\"10.0.0.0/8\",\"policy\":[\"PREFERENCE\"]}],"
			   "\"srv6-sid-export\":{\"policy\":[\"PREFERENCE\"]}")),
		    "srv6-sid-export/policy \"PREFERENCE\""));
	check("a policy that a module with a strict name has not is refused",
	      gives(BGP(AF("ipv4-unicast", "\"rib-policy\":[\"GONE\"]")),
		    "rib-policy \"GONE\": The policy does not exist."));
	check("a policy that a module with a loose name has not is no error",
	      gives(ISIS("\"redistribute\":{\"ipv4\":[{\"protocol\":\"static\","
			 "\"level\":\"level-1\",\"policy\":\"GONE\"}]}"),
		    NULL));
	check("a policy that IS-IS cannot apply is refused there",
	      gives(ISIS("\"redistribute\":{\"ipv4\":[{\"protocol\":\"static\","
			 "\"level\":\"level-1\",\"policy\":\"PREFERENCE\"}]}"),
		    "policy \"PREFERENCE\", entry \"e\""));
}

#define SENDS	      AF("ipv4-unicast", "\"export-policy\":[\"PREFERENCE\"]")
#define NOT_SENT      "The local preference is not sent to a neighbor of another AS."
#define GROUP(inside) "\"group\":[{\"name\":\"G\"," inside "}]"

static void external_cases(void)
{
	check("external: a neighbor of the same AS takes the preference",
	      gives(BGP(PEER("65000", SENDS)), NULL));
	check("external: one of another AS does not", gives(BGP(PEER("65001", SENDS)), NOT_SENT));
	check("external: by the word", gives(BGP(PEER("\"external\"", SENDS)), NOT_SENT));
	check("external: a neighbor whose AS its OPEN says is not known to be one",
	      gives(BGP(PEER("\"auto\"", SENDS)), NULL));
	check("external: a route that comes in has a preference",
	      gives(BGP(PEER("65001", AF("ipv4-unicast", "\"import-policy\":[\"PREFERENCE\"]"))),
		    NULL));
	check("external: the group alone is nobody's session",
	      gives(BGP(GROUP(SENDS) "," PEER("65000", "\"group\":\"G\"")), NULL));
	check("external: a chain from the group",
	      gives(BGP(GROUP(SENDS) "," PEER("65001", "\"group\":\"G\"")), NOT_SENT));
	check("external: the AS from the group",
	      gives(BGP(GROUP("\"remote-as\":65001") ",\"neighbor\":[{\"address\":\"192.0.2.1\","
						     "\"group\":\"G\"," SENDS "}]"),
		    NOT_SENT));
	check("external: a chain of its own in front of the one of the group",
	      gives(BGP(GROUP(SENDS) "," PEER("65001",
					      "\"group\":\"G\"," AF("ipv4-unicast",
								    "\"export-policy\":[\"ALL\"]"))),
		    NULL));
	check("external: an interface neighbor",
	      gives(BGP("\"interface-neighbor\":[{\"interface\":\"eth0\",\"remote-as\":\"external\"," SENDS
			"}]"),
		    NOT_SENT));
}

/* This router is AS 64500, VRF RED is AS 65001. */
#define NUMBERS(inside) "\"as-number-list\":[{\"name\":\"PRIVATE\"," inside "}]"
#define OF_RED		NUMBERS("\"as-number\":[64500,65001]")
#define OF_THE_FABRIC	NUMBERS("\"as-number\":[64500]")
#define POLICIES(numbers, statements)                                                             \
	"\"frr-policy:policy\":{" numbers ",\"policy-statement\":[" statements "]}"
#define NAMED	"\"allow-own-as\":{\"occurrences\":1,\"as-number-list\":\"PRIVATE\"}"
#define UNNAMED "\"allow-own-as\":{\"occurrences\":1}"
#define ENTRY(from, action)                                                                       \
	"\"entry\":[{\"name\":\"sites\"," from "\"action\":{\"type\":\"accept\"" action "}}]"
#define LOOPS(inside) "{\"name\":\"LOOPS\"," inside "}"
#define NAMES_RED     POLICIES(OF_RED, LOOPS(ENTRY("", "," NAMED)))

#define VRFS(default_vrf, more)                                                                            \
	"\"frr-vrf:vrf\":[{\"name\":\"default\",\"frr-bgp:bgp\":{\"autonomous-system\":64500," default_vrf \
	"}}" more "]"
#define RED(inside) ",{\"name\":\"RED\"" inside "}"
#define AS(number)  ",\"frr-bgp:bgp\":{\"autonomous-system\":" number "}"
#define LEAKS                                                                                     \
	",\"frr-bgp:bgp\":{\"address-family\":{\"ipv4-unicast\":{\"maximum-paths\":{\"ebgp\":2}}}}"
#define ASKS(family) PEER("64501", AF(family, "\"allow-own-as-policy\":[\"LOOPS\"]"))
#define EVPN	     ASKS("l2vpn-evpn")

#define TENANT                                                                                    \
	"AS 65001 is the AS of vrf \"RED\", and as-number-list \"PRIVATE\" of policy \"LOOPS\" names it for l2vpn-evpn. Name the AS of the fabric alone, or leave out as-number-list: the action then holds for the AS of the fabric."

static const struct {
	const char *name;
	const char *policy;
	const char *vrfs;
	const char *want;
} tenants[] = {
	{ "tenant: a number", NAMES_RED, VRFS(EVPN, RED(AS("65001"))), TENANT },
	{ "tenant: a range",
	  POLICIES(NUMBERS("\"range\":[{\"first\":65000,\"last\":65010}]"),
		   LOOPS(ENTRY("", "," NAMED))),
	  VRFS(EVPN, RED(AS("65001"))), TENANT },
	{ "tenant: a word",
	  POLICIES(NUMBERS("\"well-known\":[\"private\"]"), LOOPS(ENTRY("", "," NAMED))),
	  VRFS(EVPN, RED(AS("65001"))), TENANT },
	{ "tenant: a policy that is called",
	  POLICIES(OF_RED, "{\"name\":\"TOP\"," ENTRY("\"from\":{\"policy\":\"LOOPS\"},",
						      "") "}," LOOPS(ENTRY("", "," NAMED))),
	  VRFS(PEER("64501", AF("l2vpn-evpn", "\"allow-own-as-policy\":[\"TOP\"]")),
	       RED(AS("65001"))),
	  TENANT },
	{ "tenant: the second policy of a chain",
	  POLICIES(OF_RED,
		   "{\"name\":\"TOP\"," ENTRY("", "," UNNAMED) "}," LOOPS(ENTRY("", "," NAMED))),
	  VRFS(PEER("64501", AF("l2vpn-evpn", "\"allow-own-as-policy\":[\"TOP\",\"LOOPS\"]")),
	       RED(AS("65001"))),
	  TENANT },
	{ "tenant: a default action",
	  POLICIES(OF_RED, LOOPS("\"default-action\":{\"type\":\"accept\"," NAMED "}")),
	  VRFS(EVPN, RED(AS("65001"))), TENANT },
	{ "tenant: a group", NAMES_RED,
	  VRFS(GROUP(AF("l2vpn-evpn", "\"allow-own-as-policy\":[\"LOOPS\"]")), RED(AS("65001"))),
	  TENANT },
	{ "tenant: unlimited",
	  POLICIES(OF_RED, LOOPS(ENTRY("", ",\"allow-own-as\":{\"occurrences\":\"unlimited\","
					   "\"as-number-list\":\"PRIVATE\"}"))),
	  VRFS(EVPN, RED(AS("65001"))), TENANT },
	{ "tenant: an entry for the family",
	  POLICIES(OF_RED,
		   LOOPS(ENTRY("\"from\":{\"family\":[\"ipv4-vpn\",\"l2vpn-evpn\"]},", "," NAMED))),
	  VRFS(EVPN, RED(AS("65001"))), TENANT },
	{ "tenant: before there is the VRF", NAMES_RED, VRFS(EVPN, ""), NULL },
	{ "tenant: before the VRF has BGP", NAMES_RED, VRFS(EVPN, RED("")), NULL },
	{ "tenant: before the VRF has an AS of its own", NAMES_RED, VRFS(EVPN, RED(LEAKS)), NULL },
	{ "tenant: before the list has its AS",
	  POLICIES(OF_THE_FABRIC, LOOPS(ENTRY("", "," NAMED))), VRFS(EVPN, RED(AS("65001"))),
	  NULL },
	/* what holds in l2vpn-evpn without a list is the AS of the fabric */
	{ "tenant: no list", POLICIES(OF_RED, LOOPS(ENTRY("", "," UNNAMED))),
	  VRFS(EVPN, RED(AS("65001"))), NULL },
	{ "tenant: a VRF with the AS of the fabric", NAMES_RED, VRFS(EVPN, RED(AS("64500"))),
	  NULL },
	{ "tenant: the same policy in ipv4-vpn", NAMES_RED,
	  VRFS(ASKS("ipv4-vpn"), RED(AS("65001"))), NULL },
	{ "tenant: an entry for another family",
	  POLICIES(OF_RED, LOOPS(ENTRY("\"from\":{\"family\":[\"ipv4-vpn\"]},",
				       "," NAMED) ",\"default-action\":"
						  "{\"type\":\"accept\"}")),
	  VRFS(EVPN, RED(AS("65001"))), NULL },
	{ "tenant: the AS of vrf default beside an underlay with another one",
	  POLICIES(OF_THE_FABRIC, LOOPS(ENTRY("", "," NAMED))),
	  VRFS("\"router-id\":\"192.0.2.9\"",
	       ",{\"name\":\"UNDER\",\"frr-bgp:bgp\":{\"autonomous-system\":65001," EVPN "}}"),
	  "AS 64500 is the AS of vrf \"default\"" },
};

static void tenant_cases(void)
{
	for (size_t i = 0; i < array_size(tenants); i++)
		check(tenants[i].name,
		      policy_gives(tenants[i].policy, tenants[i].vrfs, tenants[i].want));
	/* a chain that is right for one instance, the first by name, is asked again for the next */
	check("tenant: the same chain in two instances",
	      policy_gives(NAMES_RED,
			   VRFS(EVPN, ",{\"name\":\"under\",\"frr-bgp:bgp\":{\"autonomous-system\":"
				      "64999," EVPN "}}"),
			   "AS 64500 is the AS of vrf \"default\""));
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	ly_log_options(LY_LOSTORE);
	if (schema_load()) {
		schema_cases();
		site_cases();
		chain_cases();
		external_cases();
		tenant_cases();
	} else
		check("the modules load", false);
	if (ctx) {
		if (ly_err_last(ctx))
			printf("last of libyang: %s\n", ly_err_last(ctx)->msg);
		ly_ctx_destroy(ctx);
	}
	return failed;
}
