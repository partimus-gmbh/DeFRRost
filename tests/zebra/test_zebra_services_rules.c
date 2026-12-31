// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of frr-services as mgmtd and zebra check them
 * (zebra/zebra_services_model.c), on trees of the real schema:
 * - the table of the EVPN service leaves against the schema: every node of
 *   configuration below the parts the table covers is in exactly one row,
 *   every row names such a node, auto-discovery is gone;
 * - a tree that writes every built row is accepted, an implicit default is
 *   not a written leaf;
 * - every row that is not built: a tree that writes it is refused by the
 *   path of the leaf (or of the entry, for an entry that writes only its
 *   keys);
 * - one domain;
 * - a VNI once per domain over bridge domains and L3VNIs, checked
 *   before the refusal of what is not built;
 * - whether the renamed rows are built; the
 *   auto-index of an RD refused by its path until the RD's row is built;
 *   a refusal of three users of one value names the first two by name,
 *   whatever the order of the tree.
 * - the L3VNIs frr-services declares, the order of their realization (removals before adds).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
/* darrs of L3VNIs */
#include "darr.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "zebra/zebra_services.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_services_cli_info,
};

static int failed;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* A validated tree of json with implicit defaults, NULL where libyang refuses it. */
static struct lyd_node *parsed(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		lyd_free_all(dnode);
		return NULL;
	}
	return dnode;
}

/* The rules on the tree of json: the result, the text in errmsg. */
static int rules_on(const char *json, char *errmsg, size_t size)
{
	struct lyd_node *dnode = parsed(json);
	struct nb_config *config;
	int ret;

	/*
	 * A tree libyang refuses fails its own case, not the cases behind it.
	 * libyang's text comes first: the tree may not fit into errmsg.
	 */
	if (!dnode) {
		const char *why = ly_errmsg(ly_native_ctx);

		snprintfrr(errmsg, size, "cannot parse, libyang: %s, tree: %s",
			   why && *why ? why : ly_last_errmsg(), json);
		return NB_ERR;
	}
	config = nb_config_new(dnode);
	errmsg[0] = '\0';
	ret = zebra_services_validate_candidate(config, NULL, errmsg, size);
	nb_config_free(config);
	return ret;
}

/* The rules accept the tree of json. */
static void accepted(const char *name, const char *json)
{
	char errmsg[1024];
	bool ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_OK;

	if (!ok)
		printf("refused: %s\n", errmsg);
	check(name, ok);
}

/* The rules refuse the tree of json with exactly want. */
static void refused(const char *name, const char *json, const char *want)
{
	char errmsg[1024];
	bool ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION &&
		  !strcmp(errmsg, want);

	if (!ok)
		printf("got '%s' where '%s' was due\n", errmsg, want);
	check(name, ok);
}

/* The rules refuse the tree of json with a text that holds each of parts. */
static void refused_with(const char *name, const char *json, const char *const *parts)
{
	char errmsg[1024];
	int ret = rules_on(json, errmsg, sizeof(errmsg));
	bool ok = ret == NB_ERR_VALIDATION;

	if (!ok)
		printf("got %d '%s' where a refusal was due\n", ret, errmsg);
	for (; ok && *parts; parts++)
		if (!strstr(errmsg, *parts)) {
			printf("got '%s' without '%s'\n", errmsg, *parts);
			ok = false;
		}
	check(name, ok);
}

/* The rules refuse the tree of json as not built, by the path xpath. */
static void not_built(const char *name, const char *json, const char *xpath)
{
	char want[1024];

	snprintfrr(want, sizeof(want), "%s: " ZSVC_NOT_BUILT, xpath);
	refused(name, json, want);
}

/*
 * Trees.
 */

/* a tree: the entries of /frr-vrf:vrf (members of a JSON array), the body of services */
#define TREE(vrfs, body) "{\"frr-vrf:vrf\":[" vrfs "],\"frr-services:services\":{" body "}}"
/* the same with the policy rm1, which export-policy names */
#define TREE_RM1(vrfs, body)                                                                      \
	"{\"frr-policy:policy\":{\"policy-statement\":[{\"name\":\"rm1\"}]},"                     \
	"\"frr-vrf:vrf\":[" vrfs "],\"frr-services:services\":{" body "}}"
/* the default VRF, the underlay of the domains */
#define VRF_DFLT_ENTRY "{\"name\":\"default\",\"type\":\"shared\"}"
/* the tenant name, with its l3vpn block l3vpn */
#define TENANT(name, l3vpn)                                                                       \
	"{\"name\":\"" name "\",\"type\":\"tenant\",\"frr-services:l3vpn\":{" l3vpn "}}"
#define TENANT_BARE(name) "{\"name\":\"" name "\",\"type\":\"tenant\"}"
#define SVC(body)	  TREE(VRF_DFLT_ENTRY, body)
#define SVC_RM1(body)	  TREE_RM1(VRF_DFLT_ENTRY, body)
#define DOMAIN_DC	  "{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}"
#define DOM_ONLY	  "\"domain\":[" DOMAIN_DC "]"
#define DOM_EVPN(body)                                                                            \
	"\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}," \
	"\"evpn\":{" body "}}]"
/* a tree with the tenant t1 in the domain dc, its IP-VRF with body */
#define IPVRF_VRFS(body)                                                                          \
	VRF_DFLT_ENTRY "," TENANT("t1", "\"domain\":[{\"name\":\"dc\",\"evpn\":{" body "}}]")
#define IPVRF(body)	TREE(IPVRF_VRFS(body), DOM_ONLY)
#define IPVRF_RM1(body) TREE_RM1(IPVRF_VRFS(body), DOM_ONLY)
/* a tree with the bridge domain bd100 of t1 with VNI 100 in the domain dc, with body */
#define BD(body)                                                                                  \
	TREE(VRF_DFLT_ENTRY "," TENANT_BARE("t1"),                                                \
	     DOM_ONLY ",\"vpls\":[{\"name\":\"bd100\",\"vrf\":\"t1\",\"domain\":[{"               \
		      "\"name\":\"dc\",\"evpn\":{\"vni\":100," body "}}]}]")

#define X_SVC	"/frr-services:services"
#define X_DOM	X_SVC "/domain[name='dc']"
#define X_IPVRF "/frr-vrf:vrf[name='t1']/frr-services:l3vpn/domain[name='dc']"
#define X_BD	X_SVC "/vpls[name='bd100']/domain[name='dc']"

/* The settings of the extended communities at one level, each with a value. */
#define COMMUNITIES                                                                               \
	"\"default-gateway-community\":{\"receive\":\"as-static\"},"                              \
	"\"arp-nd-community\":{\"send\":\"gateway-only\",\"default-router-flag\":\"router\","     \
	"\"receive-immutable-flag\":\"ignore\",\"anycast-override-flag\":\"disable\"}"

/* The built rows of the domain and of a bridge domain, each with a value. */
#define BUILT_DOMAIN                                                                              \
	"\"flooding\":\"disable\",\"auto-route-target-format\":\"rfc8365\","                      \
	"\"mac-vrf-site-of-origin\":{\"as2\":{\"global-admin\":65000,\"local-admin\":1}},"        \
	"\"duplicate-address-detection\":{\"max-moves\":10},"                                     \
	"\"multihoming\":{\"ead-evi-send\":\"disable\"}"
#define BUILT_BD                                                                                  \
	"\"rd\":{\"as2\":{\"administrator\":65000,\"assigned-number\":100}},"                     \
	"\"route-target\":{\"export\":{\"as2\":[{\"global-admin\":65000,\"local-admin\":100}]}}," \
	"\"flooding\":\"disable\""

/* The IP-VRF of t1 with every leaf it has. */
#define BUILT_IPVRF                                                                                  \
	"\"evpn\":{\"rt2-irb-model\":{\"send\":\"asymmetric-only\","                                 \
	"\"receive\":\"strip-symmetric\"}},"                                                         \
	"\"domain\":[{\"name\":\"dc\",\"endpoint\":\"a\","                                           \
	"\"domain-path-id\":{\"global-admin\":65000,\"local-admin\":4001},\"evpn\":{\"l3vni\":4001," \
	"\"rd\":{\"as2\":{\"administrator\":65000,\"assigned-number\":4001}},"                       \
	"\"route-target\":{\"export\":{\"as2\":[{\"global-admin\":65000,\"local-admin\":4001}]}},"   \
	"\"ip-prefix-routes\":{"                                                                     \
	"\"ipv4\":{\"advertise\":\"enable\",\"export-policy\":[\"rm1\"],\"gateway-ip\":\"enable\","  \
	"\"readvertise-evpn-routes\":\"disable\",\"originate-default-route\":\"enable\"},"           \
	"\"ipv6\":{\"advertise\":\"enable\",\"export-policy\":[\"rm1\"],\"gateway-ip\":\"disable\"," \
	"\"readvertise-evpn-routes\":\"enable\",\"originate-default-route\":\"disable\"},"           \
	"\"gateway-ip-resolution\":{\"mode\":\"extended\"}},"                                        \
	"\"advertise-primary-ip\":{\"advertise\":\"enable\",\"address\":\"192.0.2.1\","              \
	"\"mac\":\"02:00:00:00:00:01\"},"                                                            \
	"\"rt2-irb-model\":{\"send\":\"prefer-symmetric\",\"receive\":\"accept-symmetric\"}}}]"

/* non-revertive and a range do not go together on one segment */
#define BUILT_SEGMENTS                                                                            \
	SEG("s1", "01",                                                                           \
	    SEG_AT("bond1") ",\"mode\":\"single-active\",\"admin-state\":\"disable\","            \
			    "\"link-hold\":\"admin-down\","                                       \
			    "\"df-election\":{\"preference\":5,\"algorithm\":\"preference\","     \
			    "\"ac-influenced\":false,\"evi-range\":[{\"start\":1,\"end\":2}]}")   \
	"," SEG("s2", "02",                                                                       \
		",\"mode\":\"port-active\","                                                      \
		"\"df-election\":{\"non-revertive\":true,\"port-mode-capability\":false}")

/*
 * The built rows, each with a value: the node's evpn with node, the
 * domain's underlay-vrf with under, the domain's evpn with dom, the l3vpn
 * block of the tenant t1 with tenant, the bridge domain's evpn with bd, each
 * after the communities.
 */
#define BUILT_TREE_WITH(node, under, dom, tenant, bd)                                                                                        \
	TREE_RM1(VRF_DFLT_ENTRY                                                                                                              \
		 ",{\"name\":\"underlay\",\"type\":\"underlay\"},"                                                                           \
		 "{\"name\":\"t1\",\"type\":\"tenant\",\"frr-services:l3vpn\":{" tenant "}}",                                                \
		 "\"evpn\":{" COMMUNITIES node "},"                                                                                          \
		 "\"domain\":[{\"name\":\"dc\"," under                                                                                       \
		 "\"transport\":{\"vxlan\":{\"admin-state\":\"enable\",\"endpoint\":[{\"name\":\"a\","                                       \
		 "\"source-address\":\"192.0.2.1\",\"udp-port\":8472,\"router-mac\":\"02:00:00:00:00:01\"}]}},\"evpn\":{" COMMUNITIES dom    \
		 "}}],"                                                                                                                      \
		 "\"vpls\":[{\"name\":\"bd100\",\"vrf\":\"t1\",\"domain\":[{"                                                                \
		 "\"name\":\"dc\",\"endpoint\":\"a\",\"evpn\":{\"vni\":100,\"evi\":7,\"mac-ip\":{\"advertise\":\"disable\"}," COMMUNITIES bd \
		 "}}]}],"                                                                                                                    \
		 "\"ethernet-segment\":[" BUILT_SEGMENTS "]")
/* Every row that is built, written with a value. */
#define BUILT_TREE                                                                                \
	BUILT_TREE_WITH(",\"rt2-irb-model\":{\"send\":\"asymmetric-only\","                       \
			"\"receive\":\"strip-symmetric\"},"                                       \
			"\"multihoming\":{\"link-hold\":\"none\"}",                               \
			"\"underlay-vrf\":\"underlay\","                                          \
			"\"auto-domain-path-id\":{\"from-l3vni\":{\"local-admin\":1}},",          \
			"," BUILT_DOMAIN ",\"rt2-irb-model\":{\"send\":\"prefer-symmetric\","     \
			"\"receive\":\"accept-symmetric\"},"                                      \
			"\"gateway-ip-resolution\":{\"mode\":\"strict\"}",                        \
			BUILT_IPVRF, "," BUILT_BD ",\"advertise-subnet-prefix-route\":\"enable\"")

/* the entry name of the segments, with an ESI that ends in the octet last, and body */
#define SEG(name, last, body)                                                                     \
	"{\"name\":\"" name "\",\"esi\":\"00:11:22:33:44:55:66:77:88:" last "\"" body "}"
#define SEG_AT(port)	  ",\"interface\":\"" port "\""
#define SEGMENTS(entries) SVC("\"ethernet-segment\":[" entries "]")

/*
 * Of each row that is not built: a tree that writes it, the path of the
 * refusal.
 */
static const struct {
	const char *row;
	const char *json;
	const char *xpath;
} not_built_cases[] = {
	{ NULL },
};

/*
 * The table against the schema.
 */

static const struct lysc_node *schema_at(const char *path)
{
	uint32_t quiet = 0;
	const struct lysc_node *found;

	/* a path the schema lacks is an answer here, not an error to log */
	ly_temp_log_options(&quiet);
	found = lys_find_path(ly_native_ctx, NULL, path, 0);
	ly_temp_log_options(NULL);
	return found;
}

/*
 * The schema node of path below /frr-services:services, or of an "l3vpn/"
 * path below /frr-vrf:vrf, NULL if none.
 */
static const struct lysc_node *schema_below(const char *path)
{
	char full[XPATH_MAXLEN];

	if (!strncmp(path, "l3vpn/", 6))
		snprintfrr(full, sizeof(full), "/frr-vrf:vrf/frr-services:%s", path);
	else
		snprintfrr(full, sizeof(full), X_SVC "/%s", path);
	return schema_at(full);
}

/*
 * The data path of node below its top-level node (services or the vrf
 * list), without choice and case: "domain/evpn/flooding".
 */
static void schema_path(const struct lysc_node *node, char *path, size_t size)
{
	char below[XPATH_MAXLEN];

	path[0] = '\0';
	for (; node && node->parent; node = node->parent) {
		if (CHECK_FLAG(node->nodetype, LYS_CHOICE | LYS_CASE))
			continue;
		strlcpy(below, path, sizeof(below));
		snprintfrr(path, size, "%s%s%s", node->name, below[0] ? "/" : "", below);
	}
}

/* A node of configuration that has a row: a list, or a leaf or leaf-list that is no key. */
static bool has_row(const struct lysc_node *node)
{
	if (!node || CHECK_FLAG(node->flags, LYS_CONFIG_R))
		return false;
	if (node->nodetype == LYS_LIST)
		return true;
	return CHECK_FLAG(node->nodetype, LYS_LEAF | LYS_LEAFLIST) && !lysc_is_key(node);
}

static unsigned int rows_of(const char *path)
{
	const struct zsvc_evpn_row *row;
	unsigned int count = 0;

	for (row = zsvc_evpn_rows; row->path; row++)
		if (zsvc_evpn_row_has(row, path))
			count++;
	return count;
}

static void table_cases(void)
{
	const struct lysc_node *services = schema_at(X_SVC), *top, *node;
	const struct zsvc_evpn_row *row;
	const char *const *root;
	bool each_once = true, rows_named = true, cases_had = true;
	char path[XPATH_MAXLEN];
	unsigned int count;
	size_t nodes = 0, c;

	assert(services);

	/* every node of configuration below a part the table covers is in exactly one row */
	for (root = zsvc_evpn_roots; *root; root++) {
		top = schema_below(*root);
		if (!top) {
			printf("no schema node %s\n", *root);
			each_once = false;
			continue;
		}
		LYSC_TREE_DFS_BEGIN(top, node)
		{
			if (has_row(node)) {
				nodes++;
				schema_path(node, path, sizeof(path));
				count = rows_of(path);
				if (count != 1 || !zsvc_evpn_in_scope(path)) {
					printf("%s: %u rows\n", path, count);
					each_once = false;
				}
			}
			LYSC_TREE_DFS_END(top, node);
		}
	}
	printf("%zu nodes below the EVPN parts\n", nodes);
	check("table: every node of configuration below the EVPN parts is in exactly one row",
	      each_once && nodes > 0);

	/* every row names such a node: a container for a row of what is below it */
	for (row = zsvc_evpn_rows; row->path; row++) {
		node = schema_below(row->path);
		if (!zsvc_evpn_in_scope(row->path) || !node ||
		    (row->below ? node->nodetype != LYS_CONTAINER : !has_row(node))) {
			printf("row %s: no such node of the schema\n", row->path);
			rows_named = false;
		}
	}
	check("table: every row names a node of the schema in the EVPN parts", rows_named);

	check("yang: auto-discovery is gone from the domain",
	      schema_below("domain/evpn/flooding") && !schema_below("domain/evpn/auto-discovery"));

	/* every row that is not built has its refusal below */
	for (row = zsvc_evpn_rows; row->path; row++) {
		if (!row->not_built)
			continue;
		for (c = 0; not_built_cases[c].row; c++)
			if (!strcmp(not_built_cases[c].row, row->path))
				break;
		if (!not_built_cases[c].row) {
			printf("row %s: no case\n", row->path);
			cases_had = false;
		}
	}
	check("table: every row that is not built has its case", cases_had);
}

/*
 * The built rows.
 */

/* The data path of node below its top-level node, without keys. */
static void data_path(const struct lyd_node *node, char *path, size_t size)
{
	char below[XPATH_MAXLEN];

	path[0] = '\0';
	for (; node && lyd_parent(node); node = lyd_parent(node)) {
		strlcpy(below, path, sizeof(below));
		snprintfrr(path, size, "%s%s%s", node->schema->name, below[0] ? "/" : "", below);
	}
}

static void built_cases(void)
{
	struct lyd_node *tree = parsed(BUILT_TREE), *at;
	const struct lyd_node *top;
	const struct zsvc_evpn_row *row;
	char path[XPATH_MAXLEN];
	bool all = true, found;

	accepted("built: a tree that writes every built row", BUILT_TREE);

	/* the tree above writes each built row, so each is shown taken */
	for (row = zsvc_evpn_rows; tree && row->path; row++) {
		if (row->not_built)
			continue;
		found = false;
		for (top = lyd_first_sibling(tree); top; top = top->next) {
			LYD_TREE_DFS_BEGIN (top, at) {
				if (!CHECK_FLAG(at->flags, LYD_DEFAULT) &&
				    (at->schema->nodetype == LYS_LIST ||
				     CHECK_FLAG(at->schema->nodetype, LYS_LEAF | LYS_LEAFLIST))) {
					data_path(at, path, sizeof(path));
					if (zsvc_evpn_row_has(row, path))
						found = true;
				}
				LYD_TREE_DFS_END(top, at);
			}
		}
		if (!found) {
			printf("row %s: not in the tree\n", row->path);
			all = false;
		}
	}
	check("built: the tree writes every built row", tree && all);
	lyd_free_all(tree);

	accepted("built: the node's EVPN settings unset, with the default of rt2-irb-model",
		 SVC("\"evpn\":{}," DOM_ONLY));
	accepted("built: a domain alone", SVC(DOM_ONLY));
	accepted("built: a bridge domain with only its VNI", BD("\"mac-ip\":{}"));
}

/*
 * The rows that are not built.
 */

static void not_built_rows(void)
{
	char name[256];
	size_t c;

	for (c = 0; not_built_cases[c].row; c++) {
		snprintfrr(name, sizeof(name), "not built: %s", not_built_cases[c].row);
		not_built(name, not_built_cases[c].json, not_built_cases[c].xpath);
	}

	accepted("built: the defaults of the node's rt2-irb-model written themselves",
		 SVC("\"evpn\":{\"rt2-irb-model\":{"
		     "\"send\":\"prefer-symmetric\",\"receive\":\"accept-symmetric\"}}"));
	accepted("built: the export policy of each family beside the other leaves",
		 IPVRF_RM1("\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv4\":{"
			   "\"advertise\":\"enable\",\"export-policy\":[\"rm1\"]},"
			   "\"ipv6\":{\"advertise\":\"enable\",\"export-policy\":[\"rm1\"]}}"));
	check("yang: an export policy that names no policy is refused",
	      !parsed(IPVRF("\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv4\":{"
			    "\"advertise\":\"enable\",\"export-policy\":[\"rm1\"]}}")));
}

/*
 * The transport of a domain: one container with exactly one kind.
 */

/* The tree of json does not parse: libyang refuses it before any rule. */
static void unparsed(const char *name, const char *json)
{
	struct lyd_node *tree = parsed(json);

	check(name, tree == NULL);
	lyd_free_all(tree);
}

static void transport_cases(void)
{
	struct lyd_node *tree;
	const char *state;

	unparsed("transport: a domain without a transport",
		 SVC("\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\"}]"));
	unparsed("transport: a transport without a kind",
		 SVC("\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{}}]"));
	unparsed("transport: the transport as a list of names",
		 SVC("\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":[\"vxlan\"]}]"));
	unparsed("transport: the VXLAN settings beside the transport",
		 SVC("\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\","
		     "\"transport\":{\"vxlan\":{}},\"vxlan\":{\"admin-state\":\"disable\"}}]"));

	tree = parsed(SVC(DOM_ONLY));
	state = tree && yang_dnode_exists(tree, X_DOM "/transport/vxlan/admin-state")
			? yang_dnode_get_string(tree, X_DOM "/transport/vxlan/admin-state")
			: NULL;
	check("transport: an empty vxlan is the transport, its admin-state enable",
	      state && strmatch(state, "enable"));
	lyd_free_all(tree);

	tree = parsed(SVC("\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\","
			  "\"transport\":{\"vxlan\":{\"admin-state\":\"disable\"}}}]"));
	state = tree && yang_dnode_exists(tree, X_DOM "/transport/vxlan/admin-state")
			? yang_dnode_get_string(tree, X_DOM "/transport/vxlan/admin-state")
			: NULL;
	check("transport: the admin-state below the vxlan transport",
	      state && strmatch(state, "disable"));
	lyd_free_all(tree);

	/* the VNIs exist where the domain's transport is VXLAN */
	accepted("transport: a tenant's L3VNI and a bridge domain's VNI in a VXLAN domain",
		 TREE(VRF_DFLT_ENTRY "," TENANT("t1", "\"domain\":[{\"name\":\"dc\","
						      "\"evpn\":{\"l3vni\":4001}}]"),
		      DOM_ONLY ",\"vpls\":[{\"name\":\"bd100\",\"vrf\":\"t1\","
			       "\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]"));
}

/*
 * The endpoints of a VXLAN transport, and who names one.
 */

#define DOM_ENDPOINTS(list)                                                                       \
	"\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\","                              \
	"\"transport\":{\"vxlan\":{\"endpoint\":[" list "]}}}]"
#define ENDPOINT(name, body) "{\"name\":\"" name "\"," body "}"
#define SOURCE(address)	     "\"source-address\":\"" address "\""
#define X_ENDPOINT(name)     X_DOM "/transport/vxlan/endpoint[name='" name "']"
#define X_PORT_A	     X_ENDPOINT("a") "/udp-port"
#define X_SOURCE_B	     X_ENDPOINT("b") "/source-address"
/* the tenant t1 with the L3VNI l3vni and the bridge domain bd100 of it, each with its leaf */
#define ENDPOINT_USERS(list, l3vni, l3, l2)                                                       \
	TREE(VRF_DFLT_ENTRY "," TENANT("t1", "\"domain\":[{\"name\":\"dc\"" l3 l3vni "}]"),       \
	     DOM_ENDPOINTS(list) ",\"vpls\":[{\"name\":\"bd100\",\"vrf\":\"t1\",\"domain\":[{"    \
				 "\"name\":\"dc\"" l2 ",\"evpn\":{\"vni\":100}}]}]")
#define L3VNI_4001  ",\"evpn\":{\"l3vni\":4001}"
#define NAMES(name) ",\"endpoint\":\"" name "\""

static void endpoint_address(const char *address, bool usable)
{
	char json[1024], name[128], want[512];

	snprintfrr(name, sizeof(name), "endpoint: %s, %s", address, usable ? "taken" : "refused");
	/* nobody names the second one: it is asked all the same */
	snprintfrr(json, sizeof(json),
		   SVC(DOM_ENDPOINTS(
			   ENDPOINT("default", SOURCE("192.0.2.11")) "," ENDPOINT("b",
										  SOURCE("%s")))),
		   address);
	snprintfrr(want, sizeof(want), "%s: %s cannot be the address of a VTEP", X_SOURCE_B,
		   address);
	if (usable)
		accepted(name, json);
	else
		refused(name, json, want);
}

#define ROUTER_MAC(mac)	    ",\"router-mac\":\"" mac "\""
#define MAC_1		    ROUTER_MAC("02:00:00:00:00:01")
#define MAC_2		    ROUTER_MAC("02:00:00:00:00:02")
#define TWO_ENDPOINTS(a, b) SVC(DOM_ENDPOINTS(ENDPOINT("a", a) "," ENDPOINT("b", b)))
#define ONE_ADDRESS	    SOURCE("192.0.2.11")
#define OTHER_ADDRESS	    SOURCE("192.0.2.12")

/* A router MAC belongs to one address, and an address has one: as far as they are written */
static void router_mac_cases(void)
{
	static const char *const no_station[] = { "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff",
						  "01:00:5e:00:00:01", "none" };
	char json[1024], name[128];

	accepted("router MAC: one for each address",
		 TWO_ENDPOINTS(ONE_ADDRESS MAC_1, OTHER_ADDRESS MAC_2));
	accepted("router MAC: an address with two ports has one",
		 TWO_ENDPOINTS(ONE_ADDRESS MAC_1, ONE_ADDRESS ",\"udp-port\":8472" MAC_1));
	accepted("router MAC: auto beside a written one, at one address and at two",
		 SVC(DOM_ENDPOINTS(ENDPOINT("a", ONE_ADDRESS MAC_1) "," ENDPOINT(
			 "b", ONE_ADDRESS ROUTER_MAC("auto")) "," ENDPOINT("c", OTHER_ADDRESS))));
	accepted("router MAC: auto at two addresses",
		 TWO_ENDPOINTS(ONE_ADDRESS ROUTER_MAC("auto"), OTHER_ADDRESS ROUTER_MAC("auto")));
	refused("router MAC: one at two addresses",
		TWO_ENDPOINTS(ONE_ADDRESS MAC_1, OTHER_ADDRESS MAC_1),
		"the endpoints a and b have the router MAC 02:00:00:00:00:01 at two addresses, 192.0.2.11 and 192.0.2.12: peers send to one of them alone");
	refused("router MAC: two at one address",
		TWO_ENDPOINTS(ONE_ADDRESS MAC_1, ONE_ADDRESS ",\"udp-port\":8472" MAC_2),
		"the endpoints a and b have the address 192.0.2.11 with two router MACs, 02:00:00:00:00:01 and 02:00:00:00:00:02");
	refused("router MAC: the third endpoint has that of the first",
		SVC(DOM_ENDPOINTS(ENDPOINT("a", ONE_ADDRESS MAC_1) "," ENDPOINT(
			"b", OTHER_ADDRESS) "," ENDPOINT("c", SOURCE("2001:db8::1") MAC_1))),
		"the endpoints a and c have the router MAC 02:00:00:00:00:01 at two addresses, 192.0.2.11 and 2001:db8::1: peers send to one of them alone");
	for (size_t i = 0; i < array_size(no_station); i++) {
		snprintfrr(name, sizeof(name), "router MAC: %s, refused", no_station[i]);
		snprintfrr(json, sizeof(json),
			   SVC(DOM_ENDPOINTS(ENDPOINT("a", ONE_ADDRESS ROUTER_MAC("%s")))),
			   no_station[i]);
		unparsed(name, json);
	}
}

static void endpoint_cases(void)
{
	static const char *const usable[] = { "192.0.2.1", "240.0.0.1", "2001:db8::1", "fd00::1" };
	static const char *const others[] = {
		"0.0.0.0", "255.255.255.255", "127.0.0.1", "169.254.1.1",    "224.0.0.5", "::",
		"::1",	   "fe80::1",	      "ff02::5",   "::ffff:10.0.0.1"
	};
	struct lyd_node *tree;
	const char *port;

	accepted("endpoint: a domain with two, of both families",
		 SVC(DOM_ENDPOINTS(ENDPOINT("default", SOURCE("192.0.2.11")) "," ENDPOINT(
			 "b", SOURCE("2001:db8::1") ",\"udp-port\":8472"))));
	accepted("endpoint: two with one address",
		 SVC(DOM_ENDPOINTS(
			 ENDPOINT("a", SOURCE("192.0.2.11")) "," ENDPOINT("b",
									  SOURCE("192.0.2.11")))));
	accepted("endpoint: a bridge domain and its tenant name one each",
		 ENDPOINT_USERS(ENDPOINT("a",
					 SOURCE("192.0.2.11")) "," ENDPOINT("b",
									    SOURCE("192.0.2.12")),
				L3VNI_4001, NAMES("a"), NAMES("b")));
	unparsed("endpoint: a bridge domain names one that is not there",
		 ENDPOINT_USERS(ENDPOINT("a", SOURCE("192.0.2.11")), L3VNI_4001, NAMES("a"),
				NAMES("b")));
	unparsed("endpoint: a tenant names one that is not there",
		 ENDPOINT_USERS(ENDPOINT("a", SOURCE("192.0.2.11")), L3VNI_4001, NAMES("b"),
				NAMES("a")));
	accepted("endpoint: a tenant without an L3VNI names one",
		 ENDPOINT_USERS(ENDPOINT("a", SOURCE("192.0.2.11")), "", NAMES("a"), NAMES("a")));
	unparsed("endpoint: one without an address",
		 SVC(DOM_ENDPOINTS(ENDPOINT("a", "\"udp-port\":4789"))));
	unparsed("endpoint: the port zero",
		 SVC(DOM_ENDPOINTS(ENDPOINT("a", SOURCE("192.0.2.11") ",\"udp-port\":0"))));

	router_mac_cases();

	tree = parsed(SVC(DOM_ENDPOINTS(ENDPOINT("a", SOURCE("192.0.2.11")))));
	port = tree && yang_dnode_exists(tree, X_PORT_A) ? yang_dnode_get_string(tree, X_PORT_A)
							 : NULL;
	check("endpoint: the port of one that writes none is 4789", port && strmatch(port, "4789"));
	lyd_free_all(tree);

	for (size_t i = 0; i < array_size(usable); i++)
		endpoint_address(usable[i], true);
	for (size_t i = 0; i < array_size(others); i++)
		endpoint_address(others[i], false);
}

/*
 * One domain; a VNI once per domain.
 */

static void rule_cases(void)
{
	static const char *const two_domains[] = { ZSVC_ONE_DOMAIN ": domain ", "east", "west",
						   NULL };

	refused_with("one domain: two domains",
		     SVC("\"domain\":[{\"name\":\"east\",\"underlay-vrf\":\"default\","
			 "\"transport\":{\"vxlan\":{}}},"
			 "{\"name\":\"west\",\"underlay-vrf\":\"default\","
			 "\"transport\":{\"vxlan\":{}}}]"),
		     two_domains);
	refused_with("one domain: two domains, each with a bridge domain of its own VNI",
		     TREE(VRF_DFLT_ENTRY "," TENANT_BARE("t1"),
			  "\"domain\":[{\"name\":\"east\",\"underlay-vrf\":\"default\","
			  "\"transport\":{\"vxlan\":{}}},"
			  "{\"name\":\"west\",\"underlay-vrf\":\"default\","
			  "\"transport\":{\"vxlan\":{}}}],"
			  "\"vpls\":["
			  "{\"name\":\"a\",\"vrf\":\"t1\","
			  "\"domain\":[{\"name\":\"east\",\"evpn\":{\"vni\":100}}]},"
			  "{\"name\":\"b\",\"vrf\":\"t1\","
			  "\"domain\":[{\"name\":\"west\",\"evpn\":{\"vni\":200}}]}]"),
		     two_domains);

	refused("one VNI: VNI 100 as a bridge domain and as an L3VNI",
		TREE(VRF_DFLT_ENTRY "," TENANT("t1", "\"domain\":[{\"name\":\"dc\","
						     "\"evpn\":{\"l3vni\":100}}]"),
		     DOM_ONLY ",\"vpls\":[{\"name\":\"bd100\",\"vrf\":\"t1\","
			      "\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]"),
		"VNI 100 is used twice in domain dc: the L3VNI of vrf t1 and vpls bd100");
	refused("one VNI: VNI 100 as a bridge domain of t2 and as the L3VNI of t1",
		TREE(VRF_DFLT_ENTRY
		     "," TENANT("t1", "\"domain\":[{\"name\":\"dc\","
				      "\"evpn\":{\"l3vni\":100}}]") "," TENANT_BARE("t2"),
		     DOM_ONLY ",\"vpls\":[{\"name\":\"bd100\",\"vrf\":\"t2\","
			      "\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]"),
		"VNI 100 is used twice in domain dc: the L3VNI of vrf t1 and vpls bd100");
	refused("one VNI: VNI 4001 as the L3VNI of two tenants",
		TREE(VRF_DFLT_ENTRY
		     "," TENANT("t1", "\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4001}}]") "," TENANT(
			     "t2", "\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4001}}]"),
		     DOM_ONLY),
		"VNI 4001 is used twice in domain dc: the L3VNI of vrf t1 and the L3VNI of vrf t2");
	refused("one VNI: VNI 100 as two bridge domains",
		SVC(DOM_ONLY
		    ",\"vpls\":["
		    "{\"name\":\"a\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]},"
		    "{\"name\":\"b\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]"),
		"VNI 100 is used twice in domain dc: vpls a and vpls b");
	accepted("VNIs: an L3VNI other than the VNIs of the bridge domains passes",
		 TREE(VRF_DFLT_ENTRY "," TENANT("t1", "\"domain\":[{\"name\":\"dc\","
						      "\"evpn\":{\"l3vni\":4001}}]"),
		      DOM_ONLY ",\"vpls\":[{\"name\":\"bd100\",\"vrf\":\"t1\","
			       "\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]"));
}

/*
 * The Ethernet segments
 */
static void segment_esi(const char *name, const char *esi)
{
	char json[1024];

	snprintfrr(json, sizeof(json), SEGMENTS("{\"name\":\"s1\",\"esi\":\"%s\"}"), esi);
	unparsed(name, json);
}

static void segment_cases(void)
{
	accepted("segment: an interface that is not named as the entry",
		 SEGMENTS(SEG("s1", "01", SEG_AT("bond1"))));
	accepted("segment: a name of 15 characters, no device of it has to be there",
		 SEGMENTS(SEG("s1", "01", SEG_AT("bond56789012345"))));
	accepted("segment: a device can have a name that no entry can",
		 SEGMENTS(SEG("s1", "01", SEG_AT("_bond@1+"))));
	accepted("segment: two entries without an interface",
		 SEGMENTS(SEG("s1", "01", "") "," SEG("s2", "02", "")));
	accepted("segment: two entries, each named as the interface of the other",
		 SEGMENTS(SEG("s1", "01", SEG_AT("s2")) "," SEG("s2", "02", SEG_AT("s1"))));

	unparsed("segment: one without its ESI", SEGMENTS("{\"name\":\"s1\"}"));
	segment_esi("segment: the ESI of zeros", "00:00:00:00:00:00:00:00:00:00");
	segment_esi("segment: the ESI of all ones", "ff:ff:ff:ff:ff:ff:ff:ff:ff:ff");
	segment_esi("segment: the ESI of all ones in capitals", "FF:FF:FF:FF:FF:FF:FF:FF:FF:FF");
	segment_esi("segment: an ESI of nine octets", "00:11:22:33:44:55:66:77:88");
	segment_esi("segment: an ESI of eleven octets", "00:11:22:33:44:55:66:77:88:99:aa");
	unparsed("segment: an interface name of 16 characters",
		 SEGMENTS(SEG("s1", "01", SEG_AT("bond567890123456"))));
	unparsed("segment: an interface name with a slash",
		 SEGMENTS(SEG("s1", "01", SEG_AT("a/b"))));
	unparsed("segment: an interface name of two dots", SEGMENTS(SEG("s1", "01", SEG_AT(".."))));

	refused("segment: one ESI at two entries, in the order of their names",
		SEGMENTS(SEG("s2", "01", SEG_AT("bond1")) "," SEG("s1", "01", "")),
		"Ethernet segments s1 and s2 have the same ESI 00:11:22:33:44:55:66:77:88:01");
	refused("segment: one ESI in both cases of letters",
		SEGMENTS(SEG("s1", "ab", "") "," SEG("s2", "AB", "")),
		"Ethernet segments s1 and s2 have the same ESI 00:11:22:33:44:55:66:77:88:ab");
	refused("segment: one interface at two entries",
		SEGMENTS(SEG("s1", "01",
			     SEG_AT("bond1")) "," SEG("s2", "02",
						      SEG_AT("bond2")) "," SEG("s3", "03",
									       SEG_AT("bond1"))),
		"Ethernet segments s1 and s3 have the same interface bond1");
}

/* The state of the row of path: "built", "not built", or "none" without a row. */
static const char *row_state(const char *path)
{
	const struct zsvc_evpn_row *row = zsvc_evpn_row_of(path);

	return !row ? "none" : row->not_built ? "not built" : "built";
}

static void row_state_is(const char *path, const char *want)
{
	char name[256];

	snprintfrr(name, sizeof(name), "row: %s is %s", path, want);
	if (strcmp(row_state(path), want))
		printf("%s is %s\n", path, row_state(path));
	check(name, !strcmp(row_state(path), want));
}

/* An IRB of bd100 on the SVI with the anycast sets body. */
#define IRB(sets)                                                                                 \
	TREE(VRF_DFLT_ENTRY "," TENANT_BARE("t1"),                                                \
	     DOM_ONLY ",\"vpls\":[{\"name\":\"bd100\",\"vrf\":\"t1\",\"irb\":{"                   \
		      "\"dataplane\":{\"linux\":{\"unique-on-interface\":\"svi\"}},"              \
		      "\"unique\":{\"ipv4\":{\"address\":[\"10.0.0.2/24\"]}},"                    \
		      "\"anycast\":[" sets "]}}]")
/* The same with a unique IPv6 address, for IPv6 anycast sets. */
#define IRB46(sets)                                                                               \
	TREE(VRF_DFLT_ENTRY "," TENANT_BARE("t1"),                                                \
	     DOM_ONLY ",\"vpls\":[{\"name\":\"bd100\",\"vrf\":\"t1\",\"irb\":{"                   \
		      "\"dataplane\":{\"linux\":{\"unique-on-interface\":\"svi\"}},"              \
		      "\"unique\":{\"ipv4\":{\"address\":[\"10.0.0.2/24\"]},"                     \
		      "\"ipv6\":{\"address\":[\"2001:db8::2/64\"]}},"                             \
		      "\"anycast\":[" sets "]}}]")
/* anycast/ipv4 holds addresses without prefix length (inet:ipv4-address-no-zone) */
#define SET(name, mac, addr) "{\"name\":\"" name "\",\"mac\":\"" mac "\",\"ipv4\":[\"" addr "\"]}"

/* three anycast sets, against the order of their names */
static const char *const one_mac[] = {
	SET("gw-c", "02:00:00:00:00:01", "10.0.0.13"),
	SET("gw-b", "02:00:00:00:00:01", "10.0.0.12"),
	SET("gw-a", "02:00:00:00:00:01", "10.0.0.11"),
};
/* vrrp sets: the MACs of the group-id */
#define VSET(name, gid, addrs)                                                                    \
	"{\"name\":\"" name "\",\"redundancy-mode\":\"vrrp\",\"vrrp\":{\"group-id\":" gid         \
	"}," addrs "}"
static const char *const one_group_id[] = {
	VSET("gw-c", "2", "\"ipv4\":[\"10.0.0.13\"]"),
	VSET("gw-b", "2", "\"ipv4\":[\"10.0.0.12\"]"),
	VSET("gw-a", "2", "\"ipv4\":[\"10.0.0.11\"]"),
};
/* one group-id over the families: the MACs differ, the virtual router is one */
static const char *const one_group_id_families[] = {
	VSET("gw-c", "3", "\"ipv4\":[\"10.0.0.13\"]"),
	VSET("gw-b", "2", "\"ipv6\":{\"link-local\":\"fe80::2\"}"),
	VSET("gw-a", "2", "\"ipv4\":[\"10.0.0.11\"]"),
};
static const char *const group_ids[] = {
	VSET("gw-c", "4", "\"ipv4\":[\"10.0.0.13\"]"),
	VSET("gw-b", "3", "\"ipv6\":{\"link-local\":\"fe80::2\"}"),
	VSET("gw-a", "2", "\"ipv4\":[\"10.0.0.11\"]"),
};
static const char *const one_address[] = {
	SET("gw-c", "02:00:00:00:00:03", "10.0.0.9"),
	SET("gw-b", "02:00:00:00:00:02", "10.0.0.9"),
	SET("gw-a", "02:00:00:00:00:01", "10.0.0.9"),
};

/* The rules refuse the IRB with the three anycast sets with exactly want. */
static void irb_refused(const char *name, const char *const sets[3], const char *want)
{
	char json[2048];

	snprintfrr(json, sizeof(json), IRB("%s,%s,%s"), sets[0], sets[1], sets[2]);
	refused(name, json, want);
}

/*
 * The virtual MACs of a set, vrrp/ipv4/mac, vrrp/ipv6/mac and mac, in every
 * combination of the leaves unset and at each kind of value.
 */

#define MAC_M	    "02:00:00:00:00:0a"
#define MAC_N	    "02:00:00:00:00:0b"
#define MAC_AUTO4   "00:00:5e:00:01:02"
#define MAC_AUTO6   "00:00:5e:00:02:02"
#define MAC_UNIQUE  "02:00:00:00:00:0c"
#define VRRP_MODE   "\"redundancy-mode\":\"vrrp\","
#define ADDR4	    "\"ipv4\":[\"10.0.0.1\"]"
#define ADDR6	    "\"ipv6\":{\"link-local\":\"fe80::1\",\"address\":[\"2001:db8::1\"]}"
#define OVER6	    "\"advertisement-family\":\"ipv6\""
#define VRRP(more)  "\"vrrp\":{\"group-id\":2" more "},"
#define MAC4(more)  ",\"ipv4\":{\"mac\":\"" more "\"}"
#define MAC4O(more) ",\"ipv4\":{" OVER6 ",\"mac\":\"" more "\"}"
#define MAC6(more)  ",\"ipv6\":{\"mac\":\"" more "\"}"
#define MSET(body)  "{\"name\":\"gw\"," body "}"
/* a second vrrp set, gx, with mac as its IPv4 MAC */
#define ADDR4_GX	 "\"ipv4\":[\"10.0.0.3\"]"
#define VRRP_GX(more)	 "\"vrrp\":{\"group-id\":3" more "},"
#define GX(mac)		 "{\"name\":\"gx\"," VRRP_MODE VRRP_GX(MAC4(mac)) ADDR4_GX "}"
#define PRIMARY_IP(more) "\"advertise-primary-ip\":{\"advertise\":\"enable\"," more "}"
/* the unique set with its own MAC, both families, and the anycast sets */
#define IRB_UMAC(umac, sets)                                                                      \
	TREE(VRF_DFLT_ENTRY "," TENANT_BARE("t1"), DOM_ONLY                                       \
	     ",\"vpls\":[{\"name\":\"bd100\",\"vrf\":\"t1\",\"irb\":{"                            \
	     "\"dataplane\":{\"linux\":{\"unique-on-interface\":\"svi\"}},"                       \
	     "\"unique\":{\"mac\":\"" umac "\",\"ipv4\":{\"address\":[\"10.0.0.2/24\"]},"         \
	     "\"ipv6\":{\"address\":[\"2001:db8::2/64\"]}},"                                      \
	     "\"anycast\":[" sets "]}}]")

#define SAY_BOTH_FORMS                                                                            \
	"mac is the MAC of every address family of the set: leave vrrp/ipv4/mac and vrrp/ipv6/mac at auto."
#define SAY_IPV6_VALUE "ipv4 mac ipv6 needs ipv4 advertisement-family ipv6."
#define SAY_NO_IPV4    "ipv4 mac needs IPv4 addresses."
#define SAY_NO_IPV6    "ipv6 mac needs IPv6 addresses or ipv4 advertisement-family ipv6."
#define SAY_OVER6_IPV4 "ipv4 advertisement-family ipv6 needs IPv4 addresses"
#define SAY_ONE_DEVICE                                                                            \
	"has one MAC for both address families: with ipv4 advertisement-family ipv4 each family elects its own master"

/* the values of the enumeration, NULL for the leaf unset */
static const char *const mac_values[] = { NULL, "auto", MAC_M };
static const char *const mac4_values[] = { NULL, "auto", "ipv6", MAC_M, MAC_N };
static const char *const mac6_values[] = { NULL, "auto", MAC_M, MAC_N };
static const char *const af_values[] = { NULL, "ipv4", "ipv6" };

struct mac_case {
	bool vrrp, external;
	bool has4, has6;
	const char *af, *mac, *mac4, *mac6;
};

static const char *custom(const char *value)
{
	return value && strcmp(value, "auto") ? value : NULL;
}

static void mac_leaf(char *buf, size_t size, const char *name, const char *value)
{
	size_t len = strlen(buf);

	if (value)
		snprintfrr(buf + len, size - len, ",\"%s\":\"%s\"", name, value);
}

static void mac_case_json(const struct mac_case *c, char *json, size_t size)
{
	char set[512], in4[128] = "", in6[128] = "";
	size_t len;

	mac_leaf(in4, sizeof(in4), "advertisement-family", c->af);
	mac_leaf(in4, sizeof(in4), "mac", c->mac4);
	mac_leaf(in6, sizeof(in6), "mac", c->mac6);
	snprintfrr(set, sizeof(set), "{\"name\":\"gw\"");
	mac_leaf(set, sizeof(set), "mac", c->mac);
	mac_leaf(set, sizeof(set), "redundancy-mode",
		 c->vrrp       ? "vrrp"
		 : c->external ? "external-vrrp"
			       : "all-active");
	len = strlen(set);
	if (c->vrrp)
		snprintfrr(set + len, sizeof(set) - len, ",\"vrrp\":{\"group-id\":2%s%s%s%s%s%s}",
			   *in4 ? ",\"ipv4\":{" : "", *in4 ? in4 + 1 : "", *in4 ? "}" : "",
			   *in6 ? ",\"ipv6\":{" : "", *in6 ? in6 + 1 : "", *in6 ? "}" : "");
	else
		snprintfrr(set + len, sizeof(set) - len, ",\"auto-mac-id\":2");
	len = strlen(set);
	snprintfrr(set + len, sizeof(set) - len, "%s%s}", c->has4 ? "," ADDR4 : "",
		   c->has6 ? "," ADDR6 : "");
	snprintfrr(json, size, IRB46("%s"), set);
}

/* What the table of the settings says of c: a refusal's text in say, or the MACs. */
static unsigned int mac_case_want(const struct mac_case *c, const char *say[6], const char **mac4,
				  const char **mac6, bool *configured)
{
	bool over6 = c->af && !strcmp(c->af, "ipv6"), follows = c->mac4 && !strcmp(c->mac4, "ipv6");
	const char *m = custom(c->mac), *m4 = custom(c->mac4), *m6 = custom(c->mac6);
	unsigned int n = 0;

	*mac6 = m6 ? m6 : m ? m : MAC_AUTO6;
	*mac4 = follows ? *mac6 : m4 ? m4 : m ? m : MAC_AUTO4;
	*configured = m || m4 || m6;
	if (m && (m4 || m6))
		say[n++] = SAY_BOTH_FORMS;
	if (follows && !over6)
		say[n++] = SAY_IPV6_VALUE;
	if (m4 && !c->has4)
		say[n++] = SAY_NO_IPV4;
	if (m6 && !c->has6 && !over6)
		say[n++] = SAY_NO_IPV6;
	if (over6 && !c->has4)
		say[n++] = SAY_OVER6_IPV4;
	if (c->vrrp && c->has4 && c->has6 && !over6 && !strcmp(*mac4, *mac6))
		say[n++] = SAY_ONE_DEVICE;
	return n;
}

static bool mac_case_ok(const struct mac_case *c)
{
	const char *say[6], *want4, *want6;
	char json[2048], errmsg[4096], got4[ETHER_ADDR_STRLEN], got6[ETHER_ADDR_STRLEN];
	const struct lyd_node *set;
	struct ethaddr mac4, mac6;
	struct lyd_node *tree;
	bool configured, got, ok;
	unsigned int n;
	int ret;

	mac_case_json(c, json, sizeof(json));
	n = mac_case_want(c, say, &want4, &want6, &configured);
	ret = rules_on(json, errmsg, sizeof(errmsg));
	if (n) {
		for (unsigned int i = 0; ret != NB_OK && i < n; i++)
			if (strstr(errmsg, say[i]))
				return true;
		printf("%d '%s' where '%s' was due: %s\n", ret, errmsg, say[0], json);
		return false;
	}
	if (ret != NB_OK) {
		printf("refused: %s\n", errmsg);
		return false;
	}
	tree = parsed(json);
	set = yang_dnode_get(tree, X_SVC "/vpls[name='bd100']/irb/anycast[name='gw']");
	got = zsvc_anycast_mac(set, false, &mac4);
	got = zsvc_anycast_mac(set, true, &mac6) || got;
	lyd_free_all(tree);
	prefix_mac2str(&mac4, got4, sizeof(got4));
	prefix_mac2str(&mac6, got6, sizeof(got6));
	ok = (!c->has4 || !strcmp(got4, want4)) && !strcmp(got6, want6) && got == configured;
	if (!ok)
		printf("%s %s %d where %s %s %d were due: %s\n", got4, got6, got, want4, want6,
		       configured, json);
	return ok;
}

static void mac_table(void)
{
	unsigned int runs = 0, bad = 0;
	struct mac_case c = { .vrrp = true };

	for (int fam = 1; fam < 4; fam++) {
		c.has4 = fam & 1;
		c.has6 = fam & 2;
		for (size_t a = 0; a < array_size(af_values); a++)
			for (size_t i = 0; i < array_size(mac_values); i++)
				for (size_t j = 0; j < array_size(mac4_values); j++)
					for (size_t k = 0; k < array_size(mac6_values); k++) {
						c.af = af_values[a];
						c.mac = mac_values[i];
						c.mac4 = mac4_values[j];
						c.mac6 = mac6_values[k];
						runs++;
						bad += !mac_case_ok(&c);
					}
	}
	printf("%u combinations, %u failed\n", runs, bad);
	check("vmac: every combination of the leaves of a vrrp set", !bad);

	runs = bad = 0;
	for (int fam = 1; fam < 4; fam++)
		for (int external = 0; external < 2; external++)
			for (size_t i = 0; i < array_size(mac_values); i++) {
				struct mac_case o = {
					.external = external,
					.has4 = fam & 1,
					.has6 = fam & 2,
					.mac = mac_values[i],
				};

				runs++;
				bad += !mac_case_ok(&o);
			}
	printf("%u combinations, %u failed\n", runs, bad);
	check("vmac: mac of an all-active and of an external-vrrp set", !bad);
}

/* The tree of json is refused with a text that holds want, whichever rule finds it. */
static void refused_text(const char *name, const char *json, const char *want)
{
	char errmsg[4096];
	int ret = rules_on(json, errmsg, sizeof(errmsg));
	bool ok = ret != NB_OK && strstr(errmsg, want);

	if (!ok)
		printf("got %d '%s' where '%s' was due\n", ret, errmsg, want);
	check(name, ok);
}

/* tree with mac in the place of its @ */
static void with_mac(char *json, size_t size, const char *tree, const char *mac)
{
	const char *at = strchr(tree, '@');

	snprintfrr(json, size, "%.*s%s%s", (int)(at - tree), tree, mac, at + 1);
}

static void mac_cases(void)
{
	/* no station has these MACs, whichever leaf names them */
	static const char *const no_station[] = {
		"00:00:00:00:00:00",
		"ff:ff:ff:ff:ff:ff",
		"01:00:5e:00:00:01",
		"03:00:00:00:00:01",
	};
	static const struct {
		const char *name;
		const char *tree; /* with @ for the MAC */
	} leaves[] = {
		{ "vmac: no group, broadcast or zero MAC as unique/mac",
		  IRB_UMAC("@", MSET(ADDR4)) },
		{ "vmac: none as mac of an all-active set", IRB46(MSET("\"mac\":\"@\"," ADDR4)) },
		{ "vmac: none as mac of an external-vrrp set",
		  IRB46(MSET("\"redundancy-mode\":\"external-vrrp\",\"mac\":\"@\"," ADDR4)) },
		{ "vmac: none as mac of a vrrp set",
		  IRB46(MSET("\"mac\":\"@\"," VRRP_MODE VRRP("") ADDR4)) },
		{ "vmac: none as vrrp/ipv4/mac", IRB46(MSET(VRRP_MODE VRRP(MAC4("@")) ADDR4)) },
		{ "vmac: none as vrrp/ipv6/mac", IRB46(MSET(VRRP_MODE VRRP(MAC6("@")) ADDR6)) },
		{ "vmac: none as the own router MAC",
		  IPVRF("\"l3vni\":4001," PRIMARY_IP("\"mac\":\"@\",\"address\":\"192.0.2.1\"")) },
	};

	mac_table();

	for (size_t i = 0; i < array_size(leaves); i++) {
		char json[2048], errmsg[4096];
		bool ok;

		/* the leaf takes a MAC, an upper case one too */
		with_mac(json, sizeof(json), leaves[i].tree, "0A:00:00:00:00:01");
		ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_OK;
		if (!ok)
			printf("refused: %s\n", errmsg);
		for (size_t j = 0; j < array_size(no_station); j++) {
			struct lyd_node *tree;

			with_mac(json, sizeof(json), leaves[i].tree, no_station[j]);
			tree = parsed(json);
			if (tree) {
				printf("%s taken: %s\n", no_station[j], json);
				ok = false;
			}
			lyd_free_all(tree);
		}
		check(leaves[i].name, ok);
	}

	refused_text("vmac: one family's MAC is the other's automatic one, a master per family",
		     IRB46(MSET(VRRP_MODE VRRP(MAC4(MAC_AUTO6)) ADDR4 "," ADDR6)), SAY_ONE_DEVICE);
	accepted("vmac: the same with one master for both",
		 IRB46(MSET(VRRP_MODE VRRP(MAC4O(MAC_AUTO6)) ADDR4 "," ADDR6)));
	accepted("vmac: a MAC of the VRRP range with another group-id",
		 IRB46(MSET(VRRP_MODE VRRP(MAC4("00:00:5e:00:01:63")) ADDR4)));

	/* the unique MAC */
	refused("vmac: vrrp/ipv4/mac is the unique MAC",
		IRB_UMAC(MAC_UNIQUE, MSET(VRRP_MODE VRRP(MAC4(MAC_UNIQUE)) ADDR4 "," ADDR6)),
		"Anycast set gw of vpls bd100 uses the unique MAC " MAC_UNIQUE);
	refused("vmac: vrrp/ipv6/mac is the unique MAC",
		IRB_UMAC(MAC_UNIQUE, MSET(VRRP_MODE VRRP(MAC6(MAC_UNIQUE)) ADDR4 "," ADDR6)),
		"Anycast set gw of vpls bd100 uses the unique MAC " MAC_UNIQUE);
	refused("vmac: mac of a vrrp set is the unique MAC",
		IRB_UMAC(MAC_UNIQUE, MSET("\"mac\":\"" MAC_UNIQUE "\"," VRRP_MODE VRRP("") ADDR4)),
		"Anycast set gw of vpls bd100 uses the unique MAC " MAC_UNIQUE);
	refused("vmac: the address-less carrier has the unique MAC",
		IRB_UMAC(MAC_UNIQUE,
			 MSET(VRRP_MODE VRRP(",\"ipv4\":{" OVER6 "}" MAC6(MAC_UNIQUE)) ADDR4)),
		"Anycast set gw of vpls bd100 uses the unique MAC " MAC_UNIQUE);
	refused("vmac: the carrier's automatic MAC is the unique MAC",
		IRB_UMAC(MAC_AUTO6, MSET(VRRP_MODE VRRP(",\"ipv4\":{" OVER6 "}") ADDR4)),
		"Anycast set gw of vpls bd100 uses the unique MAC " MAC_AUTO6);
	accepted("vmac: other MACs than the unique one",
		 IRB_UMAC(MAC_UNIQUE,
			  MSET(VRRP_MODE VRRP(MAC4(MAC_M) MAC6(MAC_N)) ADDR4 "," ADDR6)));

	/* the other sets of the irb */
	refused("vmac: vrrp/ipv4/mac is an all-active set's MAC",
		IRB46(SET("aa", MAC_M,
			  "10.0.0.3") "," MSET(VRRP_MODE VRRP(MAC4(MAC_M)) ADDR4 "," ADDR6)),
		"Anycast sets aa and gw of vpls bd100 both use MAC " MAC_M);
	refused("vmac: vrrp/ipv6/mac is an external-vrrp set's MAC",
		IRB46("{\"name\":\"ex\",\"redundancy-mode\":\"external-vrrp\",\"mac\":\"" MAC_M
		      "\",\"ipv4\":[\"10.0.0.3\"]}," MSET(VRRP_MODE VRRP(MAC6(MAC_M)) ADDR6)),
		"Anycast sets ex and gw of vpls bd100 both use MAC " MAC_M);
	refused("vmac: two vrrp sets with one MAC",
		IRB46(MSET("\"mac\":\"" MAC_M "\"," VRRP_MODE VRRP("") ADDR4) "," GX(MAC_M)),
		"Anycast sets gw and gx of vpls bd100 both use MAC " MAC_M);
	refused("vmac: the address-less carrier has another set's MAC",
		IRB46(SET("aa", MAC_M, "10.0.0.3") "," MSET(
			VRRP_MODE VRRP(",\"ipv4\":{" OVER6 "}" MAC6(MAC_M)) ADDR4)),
		"Anycast sets aa and gw of vpls bd100 both use MAC " MAC_M);
	accepted("vmac: a vrrp set whose MACs no other set has",
		 IRB46(SET("aa", MAC_M,
			   "10.0.0.3") "," MSET(VRRP_MODE VRRP(MAC4(MAC_N)) ADDR4 "," ADDR6)));
}

/* The schema itself refuses the tree of json, with a text that has want in it */
static void schema_refuses(const char *name, const char *json, const char *want)
{
	char errmsg[4096];
	bool ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_ERR && strstr(errmsg, want);

	if (!ok)
		printf("got '%.300s' where '%s' was due\n", errmsg, want);
	check(name, ok);
}

#define EVERY(interval, more) VRRP(",\"advertisement-interval\":" interval more)
#define V2		      ",\"version\":\"2\""
#define V3		      ",\"version\":\"3\""
#define V4_IS(version)	      ",\"ipv4\":{\"version\":\"" version "\"}"
#define TOO_SLOW	      "VRRP version 3 carries at most 4095 centiseconds"

/* Version 2 has one octet of seconds, version 3 has 12 bits of centiseconds */
static void interval_cases(void)
{
	accepted("interval: 4095 of both families",
		 IRB46(MSET(VRRP_MODE EVERY("4095", "") ADDR4 "," ADDR6)));
	accepted("interval: 25500 of version 2", IRB46(MSET(VRRP_MODE EVERY("25500", V2) ADDR4)));
	accepted("interval: 25500 of version 2 for IPv4",
		 IRB46(MSET(VRRP_MODE EVERY("25500", V3 V4_IS("2")) ADDR4)));
	accepted("interval: 4000 of version 2 beside IPv6",
		 IRB46(MSET(VRRP_MODE EVERY("4000", V2) ADDR4 "," ADDR6)));
	accepted("interval: 25500 of version 2, no IPv6 instance",
		 IRB46(MSET(VRRP_MODE EVERY("25500", V2) ADDR4
			    ",\"ipv6\":{\"link-local\":\"none\"}")));
	schema_refuses("interval: 4096 of version 3",
		       IRB46(MSET(VRRP_MODE EVERY("4096", "") ADDR4)), TOO_SLOW);
	schema_refuses("interval: 4100 of version 3 for IPv4",
		       IRB46(MSET(VRRP_MODE EVERY("4100", V2 V4_IS("3")) ADDR4)), TOO_SLOW);
	schema_refuses("interval: 4096 of IPv6", IRB46(MSET(VRRP_MODE EVERY("4096", "") ADDR6)),
		       TOO_SLOW);
	schema_refuses("interval: 4100 of version 2 beside IPv6",
		       IRB46(MSET(VRRP_MODE EVERY("4100", V2) ADDR4 "," ADDR6)), TOO_SLOW);
	schema_refuses("interval: 4100 of version 2 beside a link-local",
		       IRB46(MSET(VRRP_MODE EVERY("4100", V2) ADDR4
				  ",\"ipv6\":{\"link-local\":\"fe80::1\"}")),
		       TOO_SLOW);
	schema_refuses("interval: 25600", IRB46(MSET(VRRP_MODE EVERY("25600", V2) ADDR4)),
		       "Unsatisfied range");
	schema_refuses("interval: 25450 of version 2",
		       IRB46(MSET(VRRP_MODE EVERY("25450", V2) ADDR4)),
		       "VRRP version 2 carries the interval in seconds.");
}

static void row_and_order_cases(void)
{
	/* built */
	row_state_is("domain/evpn/duplicate-address-detection/detect", "built");
	row_state_is("domain/evpn/gateway-ip-resolution/mode", "built");
	row_state_is("l3vpn/domain/evpn/ip-prefix-routes/gateway-ip-resolution/mode", "built");
	row_state_is("vpls/domain/evpn/advertise-subnet-prefix-route", "built");
	row_state_is("vpls/domain/evpn/rd/auto-index", "built");
	row_state_is("l3vpn/domain/evpn/rd/auto-index", "built");

	accepted("auto-index: of a bridge domain's RD, built", BD("\"rd\":{\"auto-index\":7}"));
	accepted("auto-index: of an IP-VRF's RD",
		 IPVRF("\"l3vni\":4001,\"rd\":{\"auto-index\":7}"));

	/* three users of one value, written against the order of their names */
	irb_refused("order: three anycast sets with one MAC name the first two", one_mac,
		    "Anycast sets gw-a and gw-b of vpls bd100 both use MAC 02:00:00:00:00:01");
	irb_refused("order: three anycast sets with one address name the first two", one_address,
		    "Address 10.0.0.9 is in anycast set gw-a and anycast set gw-b of vpls bd100");
	irb_refused("order: three vrrp sets with one group-id name the first two", one_group_id,
		    "Anycast sets gw-a and gw-b of vpls bd100 both use VRRP group-id 2");
	{
		char json[2048];

		snprintfrr(json, sizeof(json), IRB46("%s,%s,%s"), one_group_id_families[0],
			   one_group_id_families[1], one_group_id_families[2]);
		refused("vrrp: one group-id for an IPv4 and an IPv6 set", json,
			"Anycast sets gw-a and gw-b of vpls bd100 both use VRRP group-id 2");
		snprintfrr(json, sizeof(json), IRB46("%s,%s,%s"), group_ids[0], group_ids[1],
			   group_ids[2]);
		accepted("vrrp: three sets with their own group-ids", json);
	}
	refused("order: three bridge domains with one VNI name the first two",
		SVC(DOM_ONLY
		    ",\"vpls\":["
		    "{\"name\":\"c\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]},"
		    "{\"name\":\"b\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]},"
		    "{\"name\":\"a\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]"),
		"VNI 100 is used twice in domain dc: vpls a and vpls b");

	/*
	 * The trees above reach the comparator sorted by name (libyang keeps
	 * a list ordered by system sorted), so a comparator by value alone
	 * passes them too. Here it gets the users against their order.
	 */
	{
		const char *const keys[] = { "v", "v", "v" };
		const char *const whats[] = { "gw-c", "gw-b", "gw-a" };
		char first[32] = "", second[32] = "";
		bool ok = zsvc_duplicate_pair(keys, whats, 3, first, second, sizeof(first));

		ok = ok && strmatch(first, "gw-a") && strmatch(second, "gw-b");
		if (!ok)
			printf("got '%s' and '%s' where gw-a and gw-b were due\n", first, second);
		check("order: three users of one value against their order name the first two", ok);
	}
}

/*
 * The underlay's VRF.
 */

/* The domain dc's underlay VRF in the tree of json (no domain: NULL), "unparsed" without a tree. */
static void underlay_case(const char *name, const char *json, const char *want)
{
	struct lyd_node *tree = parsed(json);
	char vrf[VRF_NAMSIZ] = "unparsed";

	if (tree)
		zsvc_underlay_vrf(yang_dnode_get(tree, X_DOM), vrf, sizeof(vrf));
	if (strcmp(vrf, want))
		printf("got '%s' where '%s' was due\n", vrf, want);
	check(name, !strcmp(vrf, want));
	lyd_free_all(tree);
}

#define UNDERLAY_DOM(under) "\"domain\":[{\"name\":\"dc\"," under "\"transport\":{\"vxlan\":{}}}]"
#define UNDERLAY_U	    "{\"name\":\"u\",\"type\":\"underlay\"}"

static void underlay_cases(void)
{
	underlay_case("underlay: no domain, the default VRF",
		      TREE(VRF_DFLT_ENTRY "," UNDERLAY_U, ""), VRF_DEFAULT_NAME);
	underlay_case("underlay: unset is refused, the leaf is mandatory",
		      TREE(VRF_DFLT_ENTRY, UNDERLAY_DOM("")), "unparsed");
	underlay_case("underlay: the entry default named, the default VRF",
		      TREE(VRF_DFLT_ENTRY, UNDERLAY_DOM("\"underlay-vrf\":\"default\",")),
		      VRF_DEFAULT_NAME);
	underlay_case("underlay: an entry without linux-vrf, the VRF of its name",
		      TREE(VRF_DFLT_ENTRY "," UNDERLAY_U, UNDERLAY_DOM("\"underlay-vrf\":\"u\",")),
		      "u");
	underlay_case("underlay: an entry with linux-vrf, that VRF",
		      TREE(VRF_DFLT_ENTRY
			   ",{\"name\":\"u\",\"type\":\"underlay\",\"linux-vrf\":\"red\"}",
			   UNDERLAY_DOM("\"underlay-vrf\":\"u\",")),
		      "red");
	underlay_case("underlay: a missing entry is refused",
		      TREE(VRF_DFLT_ENTRY, UNDERLAY_DOM("\"underlay-vrf\":\"u\",")), "unparsed");
	underlay_case("underlay: an entry of type tenant is refused",
		      TREE(VRF_DFLT_ENTRY "," TENANT_BARE("u"),
			   UNDERLAY_DOM("\"underlay-vrf\":\"u\",")),
		      "unparsed");
}

/*
 * The inventory of the declared EVPN instances.
 */

/* A tree of json parsed without validation, for what only a defect gives. */
static struct lyd_node *parsed_unvalidated(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0,
			       &dnode)) {
		lyd_free_all(dnode);
		return NULL;
	}
	return dnode;
}

/* The inventory as text: "L2 dc/bd100 100 RED vrf-red; L3 ...", "-" for no tenant or VRF. */
static void inventory_text(const struct zevpn_inst_entry *inv, char *buf, size_t size)
{
	const struct zevpn_inst_entry *e;
	size_t len;

	buf[0] = '\0';
	darr_foreach_p (inv, e) {
		len = strlen(buf);
		snprintfrr(buf + len, size - len, "%s%s %s/%s %u %s %s", len ? "; " : "",
			   e->key.kind == ZEVPN_INST_L2 ? "L2" : "L3", e->key.domain, e->key.entry,
			   e->vni, e->tenant[0] ? e->tenant : "-",
			   e->linux_vrf[0] ? e->linux_vrf : "-");
	}
}

/* The inventory of the tree (validated, or not) against want. */
static void inventory_of(const char *name, struct lyd_node *tree, const char *want)
{
	struct zevpn_inst_entry *inv = tree ? zsvc_inventory_build(tree) : NULL;
	const struct zevpn_inst_entry *e;
	char got[1024] = "unparsed";
	bool ok;

	if (tree)
		inventory_text(inv, got, sizeof(got));
	ok = tree && !strcmp(got, want);
	darr_foreach_p (inv, e)
		ok = ok && !e->incarnation;
	if (!ok)
		printf("got '%s' where '%s' was due\n", got, want);
	check(name, ok);
	darr_free(inv);
	lyd_free_all(tree);
}

#define TENANT_RED "{\"name\":\"RED\",\"type\":\"tenant\"}"
#define VPLS_BD100(vrf)                                                                           \
	"\"vpls\":[{\"name\":\"bd100\"," vrf                                                      \
	"\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]"
/* the vpls RED of the tenant RED, VNI 100 */
#define VPLS_RED                                                                                  \
	"\"vpls\":[{\"name\":\"RED\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]"
/* the vpls bd100 in the domain dc without its VNI */
#define VPLS_NO_VNI "\"vpls\":[{\"name\":\"bd100\",\"domain\":[{\"name\":\"dc\"}]}]"
#define RED_L3(linux, l3)                                                                         \
	"{\"name\":\"RED\",\"type\":\"tenant\"," linux                                            \
	"\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"dc\"" l3 "}]}}"

static void inventory_cases(void)
{
	struct zevpn_inst_entry *inv = zsvc_inventory_build(NULL);

	check("inventory: no tree, no instance", !darr_len(inv));
	darr_free(inv);
	inventory_of("inventory: no domain, no instance",
		     parsed(TREE(VRF_DFLT_ENTRY "," TENANT_RED, "")), "");
	inventory_of("inventory: a vpls without a tenant is in no Linux VRF",
		     parsed(TREE(VRF_DFLT_ENTRY, DOM_ONLY "," VPLS_BD100(""))),
		     "L2 dc/bd100 100 - -");
	inventory_of("inventory: a vpls of the vrf entry default, the underlay, is not one without a tenant",
		     parsed(TREE(VRF_DFLT_ENTRY, DOM_ONLY "," VPLS_BD100("\"vrf\":\"default\","))),
		     "L2 dc/bd100 100 default default");
	inventory_of("inventory: a vpls of the tenant RED",
		     parsed(TREE(VRF_DFLT_ENTRY "," TENANT_RED,
				 DOM_ONLY "," VPLS_BD100("\"vrf\":\"RED\","))),
		     "L2 dc/bd100 100 RED RED");
	inventory_of("inventory: the L3VNI of the vrf entry RED",
		     parsed(TREE(VRF_DFLT_ENTRY "," RED_L3("", ",\"evpn\":{\"l3vni\":4001}"),
				 DOM_ONLY)),
		     "L3 dc/RED 4001 - RED");
	inventory_of("inventory: an l3vpn domain entry without l3vni has none of its own",
		     parsed(TREE(VRF_DFLT_ENTRY "," RED_L3("", ""), DOM_ONLY)),
		     "L3 dc/RED 0 - RED");
	inventory_of("inventory: a vpls and a vrf entry of one name are two keys",
		     parsed(TREE(VRF_DFLT_ENTRY "," RED_L3("", ",\"evpn\":{\"l3vni\":4001}"),
				 DOM_ONLY "," VPLS_RED)),
		     "L2 dc/RED 100 RED RED; L3 dc/RED 4001 - RED");
	inventory_of("inventory: RED's Linux VRF set to BLUE, the vpls and the vrf entry follow",
		     parsed(TREE(VRF_DFLT_ENTRY "," RED_L3("\"linux-vrf\":\"BLUE\",",
							   ",\"evpn\":{\"l3vni\":4001}"),
				 DOM_ONLY "," VPLS_BD100("\"vrf\":\"RED\","))),
		     "L2 dc/bd100 100 RED BLUE; L3 dc/RED 4001 - BLUE");
	/* refused by validation, so only a defect gives them */
	inventory_of("inventory: unvalidated, a vpls whose tenant has no vrf entry is skipped",
		     parsed_unvalidated(
			     TREE(VRF_DFLT_ENTRY, DOM_ONLY "," VPLS_BD100("\"vrf\":\"RED\","))),
		     "");
	inventory_of("inventory: unvalidated, a vpls domain entry without its VNI is skipped",
		     parsed_unvalidated(TREE(VRF_DFLT_ENTRY, DOM_ONLY "," VPLS_NO_VNI)), "");
}

/* "name address port", with a router MAC " MAC" behind it, "none" */
static void endpoint_text(const struct zevpn_inst_endpoint *ep, char *buf, size_t size)
{
	if (IS_IPADDR_NONE(&ep->source))
		snprintfrr(buf, size, "none");
	else if (is_zero_mac(&ep->router_mac))
		snprintfrr(buf, size, "%s %pIA %u", ep->name, &ep->source, ep->udp_port);
	else
		snprintfrr(buf, size, "%s %pIA %u %pEA", ep->name, &ep->source, ep->udp_port,
			   &ep->router_mac);
}

#define ENDPOINT_D ENDPOINT("default", SOURCE("192.0.2.11"))
#define ENDPOINT_B ENDPOINT("b", SOURCE("2001:db8::1") ",\"udp-port\":8472" MAC_1)

/*
 * The endpoint of a bridge domain and of its tenant: with one named default
 * or without, with one named b or without, each names b or none.
 */
static void inventory_endpoints(void)
{
	static const char *const lists[] = { "", ENDPOINT_D, ENDPOINT_B,
					     ENDPOINT_D "," ENDPOINT_B };
	unsigned int wrong = 0, n = 0;

	for (unsigned int form = 0; form < 16; form++) {
		const bool has_default = form & 1, has_b = form & 2;
		const bool names[] = { form & 4, form & 8 };
		struct zevpn_inst_entry *inv, *e;
		struct lyd_node *tree;
		char json[1024];

		snprintfrr(json, sizeof(json), ENDPOINT_USERS("%s", L3VNI_4001, "%s", "%s"),
			   names[1] ? NAMES("b") : "", lists[form % 4], names[0] ? NAMES("b") : "");
		tree = parsed(json);
		n++;
		if ((names[0] || names[1]) && !has_b) {
			wrong += tree != NULL;
			lyd_free_all(tree);
			continue;
		}
		inv = tree ? zsvc_inventory_build(tree) : NULL;
		wrong += darr_len(inv) != 2;
		darr_foreach_p (inv, e) {
			const char *want = names[e->key.kind == ZEVPN_INST_L3]
						   ? "b 2001:db8::1 8472 02:00:00:00:00:01"
					   : has_default ? "default 192.0.2.11 4789"
							 : "none";
			char got[128];

			endpoint_text(&e->endpoint, got, sizeof(got));
			if (strmatch(got, want))
				continue;
			printf("form %u, VNI %u: got '%s' where '%s' was due\n", form, e->vni, got,
			       want);
			wrong++;
		}
		darr_free(inv);
		lyd_free_all(tree);
	}
	printf("%u of %u forms wrong\n", wrong, n);
	check("inventory: the endpoint of a bridge domain and of its tenant, every form", !wrong);
}

/*
 * zebra loads a bridge domain's IRB when the tree has the irb node (the
 * vpls finish): a tree with the defaults libyang adds has it only where
 * it is configured.
 */
static void irb_presence_cases(void)
{
	struct lyd_node *tree;

	tree = parsed(BD("\"mac-ip\":{}"));
	check("irb: a bridge domain without irb has no irb node, defaults added",
	      tree && !yang_dnode_exists(tree, X_SVC "/vpls[name='bd100']/irb"));
	lyd_free_all(tree);

	tree = parsed(IRB("{\"name\":\"gw\",\"ipv4\":[\"10.0.0.1\"]}"));
	check("irb: a bridge domain with irb has it",
	      tree && yang_dnode_exists(tree, X_SVC "/vpls[name='bd100']/irb"));
	lyd_free_all(tree);
}

/*
 * A backup that routes for the set's MACs, beside what keeps them out of the
 * routes of EVPN
 */
#define STANDBY(domain, standby)                                                                  \
	TREE(VRF_DFLT_ENTRY "," TENANT_BARE("t1"),                                                \
	     DOM_ONLY ",\"vpls\":[{\"name\":\"bd100\",\"vrf\":\"t1\"," domain                     \
		      "\"irb\":{\"dataplane\":{\"linux\":{\"unique-on-interface\":\"svi\"}},"     \
		      "\"unique\":{\"ipv4\":{\"address\":[\"10.0.0.2/24\"]}},"                    \
		      "\"anycast\":[{\"name\":\"gw\"," VRRP_MODE VRRP(standby) ADDR4 "}]}}]")
#define IN_DC(evpn)  "\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100" evpn "}}],"
#define SWITCH(word) ",\"mac-ip\":{\"advertise\":\"" word "\"}"
#define FORWARDS     ",\"standby-forwarding\":true"

static void standby_cases(void)
{
	accepted("standby-forwarding: the bridge domain's MACs are advertised by default",
		 STANDBY(IN_DC(""), FORWARDS));
	accepted("standby-forwarding: mac-ip advertise enable",
		 STANDBY(IN_DC(SWITCH("enable")), FORWARDS));
	accepted("standby-forwarding: a bridge domain in no domain", STANDBY("", FORWARDS));
	accepted("standby-forwarding unset: mac-ip advertise disable",
		 STANDBY(IN_DC(SWITCH("disable")), ""));
	accepted("standby-forwarding false: mac-ip advertise disable",
		 STANDBY(IN_DC(SWITCH("disable")), ",\"standby-forwarding\":false"));
	refused("standby-forwarding: mac-ip advertise disable",
		STANDBY(IN_DC(SWITCH("disable")), FORWARDS),
		"Anycast set gw of vpls bd100: standby-forwarding needs the set's MACs advertised: domain evpn mac-ip advertise must not be disable.");
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	table_cases();
	built_cases();
	transport_cases();
	not_built_rows();
	endpoint_cases();
	rule_cases();
	segment_cases();
	interval_cases();
	row_and_order_cases();
	mac_cases();
	underlay_cases();
	inventory_cases();
	inventory_endpoints();
	irb_presence_cases();
	standby_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
