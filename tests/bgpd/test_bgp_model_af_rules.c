// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The address families of the instances of the BGP model as mgmtd and bgpd
 * check them (bgpd/bgp_model_af_rules.c, called by bgpd/bgp_model_rules.c),
 * on trees of the real schema (frr-bgp):
 * - the tables against the schema: every node below a family of an
 *   instance of each kind (vrf default, a view, the BGP of a tenant)
 *   is in exactly one of the tables built, not built and not of the
 *   family, and every row names such a node, so that a node the schema
 *   gets cannot be taken and ignored; a family the kind has not (labeled
 *   unicast of a view or a tenant, the families of vrf default only in a
 *   tenant) is in no table;
 * - the walk on trees: an empty family is accepted, an entry of a list
 *   bgpd does not build is refused by its existence, a leaf the tree writes
 *   itself by its path, as not built or as not of its family, in vrf entry
 *   default, a view and the BGP of a tenant;
 * - what libyang makes of a prefix key with host bits;
 * - the leaves and lists bgpd builds: each taken in
 *   every family of its row, in vrf default, a view and
 *   the BGP of a tenant;
 * - the dampening rule: suppress-threshold not below reuse-threshold;
 * - the rules on the entries of the lists: the prefix of the family, no
 *   link-local network, no aggregate of a host route, no table-direct of
 *   the main or local table, no label-index 0;
 * - labeled unicast not of the family in a view and a tenant,
 *   every node bgpd builds there in vrf default included; a vrf
 *   without BGP taken;
 * - the instance leaves of a tenant taken (and its neighbors and
 *   groups too), its AS its own or the one of vrf default, its
 *   instance rules with the values of all-instances, the default VRF
 *   vrf default's alone;
 * - the families of a tenant taken with the rules of the families of
 *   vrf default;
 * - the vpn-leaking of vrf default and of a tenant taken
 *   (but its SID and flowspec redirect), not of the family
 *   in a view, and retain-all-vpn-routes taken; the rules of the
 *   leaking are test_bgp_model_vpn_rules.c's;
 * - import-from-instance taken in vrf default and a
 *   tenant, each naming the other as a source with its RD; its rules
 *   and its refusal in a view are test_bgp_model_vpn_rules.c's;
 * - vrf default: its AS needed, its families refused in a tenant, every
 *   walk over the vrfs from default on, then the tenants by name,
 *   whatever order the input writes them in;
 * - the kind of an instance node and the xpath of an instance
 *   (bgp_model_instance_xpath()) round-trip.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
/* the name of the default VRF */
#include "vrf.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgp_model.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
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

/* A validated tree of json, as mgmtd holds a candidate (implicit defaults included). */
static struct lyd_node *tree_of(const char *json)
{
	struct lyd_node *dnode = parsed(json);

	if (!dnode) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	return dnode;
}

/* The rules on the tree of json: the result, the text in errmsg. */
static int rules_on(const char *json, char *errmsg, size_t size)
{
	struct lyd_node *dnode = parsed(json);
	struct nb_config *config;
	int ret;

	/* a tree libyang refuses fails its own case, not the cases behind it */
	if (!dnode) {
		snprintfrr(errmsg, size, "cannot parse %s: %s", json, ly_last_errmsg());
		return NB_ERR;
	}
	config = nb_config_new(dnode);
	errmsg[0] = '\0';
	ret = bgp_model_instance_rules(config, NULL, errmsg, size);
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

/* libyang refuses the tree of json with a message that holds text, before any rule. */
static void yang_refused(const char *name, const char *json, const char *text)
{
	struct lyd_node *dnode = parsed(json);
	const char *got = dnode ? "" : ly_last_errmsg();
	bool ok = !dnode && got && strstr(got, text);

	if (!ok)
		printf("got '%s' where '%s' was due\n", got ? got : "", text);
	lyd_free_all(dnode);
	check(name, ok);
}

/* The rules refuse the tree of json with text, by a path that holds node. */
static void refused_as(const char *name, const char *json, const char *node, const char *text)
{
	char errmsg[1024];
	bool ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION &&
		  strstr(errmsg, node) && strstr(errmsg, text);

	if (!ok)
		printf("got '%s' where '%s: %s' was due\n", errmsg, node, text);
	check(name, ok);
}

static void not_built(const char *name, const char *json, const char *node)
{
	refused_as(name, json, node, BGP_MODEL_NOT_BUILT);
}

static void not_of_family(const char *name, const char *json, const char *node)
{
	refused_as(name, json, node, BGP_MODEL_NOT_OF_FAMILY);
}

/* The BGP of vrf default with its AS and body. */
/* the policy RM, which accepts every route */
#define POLICY_RM                                                                                 \
	"\"frr-policy:policy\":{\"policy-statement\":[{\"name\":\"RM\",\"entry\":["               \
	"{\"name\":\"1\",\"action\":{\"type\":\"accept\"}}]}]}"

#define BGP(body)                                                                                 \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"           \
	"\"autonomous-system\":65001," body "}}]}"
#define AF(body) "\"address-family\":{" body "}"
/* /frr-bgp:bgp with body: the views and all-instances. */
#define TOP(body) "{\"frr-bgp:bgp\":{" body "}}"
/* The view v1 with body. */
#define VIEW(body) "\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010," body "}]"
/* The BGP of the tenant t1 with body. */
#define TENANT(body)                                                                              \
	"{\"frr-vrf:vrf\":[{\"name\":\"t1\",\"type\":\"tenant\",\"frr-bgp:bgp\":{" body "}}]}"
/*
 * The BGP of the tenant t1 with an AS of its own and body: an instance that
 * runs, so that what is taken is taken whole, beside vrf default with
 * its AS, which a tenant's leaking needs.
 */
#define TENANT_RUNS(body)                                                                           \
	"{\"frr-vrf:vrf\":["                                                                        \
	"{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{\"autonomous-system\":65001}}," \
	"{\"name\":\"t1\",\"type\":\"tenant\",\"frr-bgp:bgp\":{\"autonomous-system\":65001," body   \
	"}}]}"

#define BASE_AF "/frr-vrf:vrf[name='default']/frr-bgp:bgp/address-family/"
/* the families of the BGP of every vrf in the schema */
#define VRF_AF	  "/frr-vrf:vrf/frr-bgp:bgp/address-family/"
#define VIEW_AF	  "/frr-bgp:bgp/view[name='v1']/address-family/"
#define TENANT_AF "/frr-vrf:vrf[name='t1']/frr-bgp:bgp/address-family/"

/*
 * The tables against the schema.
 */

static const struct lysc_node *schema_at(const struct lysc_node *from, const char *path)
{
	uint32_t quiet = 0;
	const struct lysc_node *found;

	/* a path the schema lacks is an answer here, not an error to log */
	ly_temp_log_options(&quiet);
	found = lys_find_path(from ? NULL : ly_native_ctx, from, path, 0);
	ly_temp_log_options(NULL);
	return found;
}

/* The data path of node below family, without choice and case: "aggregate/origin". */
static void schema_path(const struct lysc_node *family, const struct lysc_node *node, char *path,
			size_t size)
{
	char below[XPATH_MAXLEN];

	path[0] = '\0';
	for (; node && node != family; node = node->parent) {
		if (CHECK_FLAG(node->nodetype, LYS_CHOICE | LYS_CASE))
			continue;
		strlcpy(below, path, sizeof(below));
		snprintfrr(path, size, "%s%s%s", node->name, below[0] ? "/" : "", below);
	}
}

/* A node that has a row: a list, or a leaf or leaf-list that is no key. */
static bool has_row(const struct lysc_node *node)
{
	if (!node)
		return false;
	if (node->nodetype == LYS_LIST)
		return true;
	return CHECK_FLAG(node->nodetype, LYS_LEAF | LYS_LEAFLIST) && !lysc_is_key(node);
}

/* The kinds of instance and where their families are. */
static const struct {
	const char *name;
	const char *families;
	unsigned int kind;
} kinds[] = {
	{ "default", "/frr-vrf:vrf/frr-bgp:bgp/address-family", BGP_MODEL_AF_IN_BASE },
	{ "view", "/frr-bgp:bgp/view/address-family", BGP_MODEL_AF_IN_VIEW },
	{ "tenant", "/frr-vrf:vrf/frr-bgp:bgp/address-family", BGP_MODEL_AF_IN_TENANT },
};

static const struct bgp_model_af_row *const tables[] = {
	bgp_model_af_built,
	bgp_model_af_not_built,
	bgp_model_af_not_of_family,
};

/* The family af of the instances of kinds[k], NULL where they have none. */
static const struct lysc_node *family_of(size_t k, enum bgp_model_af af)
{
	const struct lysc_node *families = schema_at(NULL, kinds[k].families);

	assert(families);
	return schema_at(families, bgp_model_af_name(af));
}

/* How many rows of all tables are the one of path in af of the instances of kinds[k]. */
static unsigned int rows_of(const char *path, enum bgp_model_af af, size_t k)
{
	const struct bgp_model_af_row *row;
	unsigned int count = 0;
	size_t t;

	for (t = 0; t < array_size(tables); t++)
		for (row = tables[t]; row->path; row++)
			if (bgp_model_af_row_has(row, path, af, kinds[k].kind))
				count++;
	return count;
}

static void table_cases(void)
{
	const struct lysc_node *families, *child, *family, *node;
	const struct bgp_model_af_row *row;
	bool known = true, each_once = true, rows_named = true;
	enum bgp_model_af af;
	char path[XPATH_MAXLEN];
	unsigned int count;
	size_t k, t, nodes = 0;

	/* the families of the schema are the ones of the enum: a vrf's all, a view's six */
	for (k = 0; k < array_size(kinds); k++) {
		families = schema_at(NULL, kinds[k].families);
		assert(families);
		count = 0;
		for (child = lysc_node_child(families); child; child = child->next) {
			for (af = 0; af < BGP_MODEL_AF_COUNT; af++)
				if (!strcmp(bgp_model_af_name(af), child->name))
					break;
			if (af == BGP_MODEL_AF_COUNT || child->nodetype != LYS_CONTAINER) {
				printf("%s: no family of the enum: %s\n", kinds[k].name,
				       child->name);
				known = false;
			}
			count++;
		}
		if (count != (unsigned int)(kinds[k].kind != BGP_MODEL_AF_IN_VIEW
						    ? BGP_MODEL_AF_COUNT
						    : BGP_MODEL_AF_IPV4_VPN)) {
			printf("%s: %u families\n", kinds[k].name, count);
			known = false;
		}
	}
	check("table: the families of each kind of instance are the ones of the enum", known);

	/* every node below a family is in exactly one table */
	for (k = 0; k < array_size(kinds); k++)
		for (af = 0; af < BGP_MODEL_AF_COUNT; af++) {
			family = family_of(k, af);
			if (!family)
				continue;
			LYSC_TREE_DFS_BEGIN(family, node)
			{
				if (node != family && has_row(node)) {
					nodes++;
					schema_path(family, node, path, sizeof(path));
					count = rows_of(path, af, k);
					/* none in a family the kind has not */
					if (count !=
					    (bgp_model_af_of_kind(af, kinds[k].kind) ? 1u : 0u)) {
						printf("%s %s %s: %u rows\n", kinds[k].name,
						       bgp_model_af_name(af), path, count);
						each_once = false;
					}
				}
				LYSC_TREE_DFS_END(family, node);
			}
		}
	printf("%zu nodes below the families\n", nodes);
	check("table: every node below a family of each kind of instance is in exactly one table",
	      each_once && nodes > 0);

	/* every row names such a node, in each family and kind it is for */
	for (t = 0; t < array_size(tables); t++)
		for (row = tables[t]; row->path; row++)
			for (k = 0; k < array_size(kinds); k++) {
				if (!CHECK_FLAG(row->instances, kinds[k].kind))
					continue;
				for (af = 0; af < BGP_MODEL_AF_COUNT; af++) {
					/* a kind without the family has no node of it */
					family = family_of(k, af);
					if (!CHECK_FLAG(row->families, 1u << af) || !family)
						continue;
					if (!has_row(schema_at(family, row->path))) {
						printf("row %s: no node in %s of %s\n", row->path,
						       bgp_model_af_name(af), kinds[k].name);
						rows_named = false;
					}
				}
			}
	check("table: every row names a list or a leaf in each family and kind it is for",
	      rows_named);

	check("yang: prefer-global-next-hop in IPv6 unicast and multicast only",
	      schema_at(NULL, VRF_AF "ipv6-unicast/prefer-global-next-hop") &&
		      schema_at(NULL, VRF_AF "ipv6-multicast/prefer-global-next-hop") &&
		      !schema_at(NULL, VRF_AF "ipv6-labeled-unicast/prefer-global-next-hop") &&
		      !schema_at(NULL, VRF_AF "ipv6-vpn/prefer-global-next-hop") &&
		      !schema_at(NULL, "/frr-bgp:bgp/view/address-family/ipv6-labeled-unicast"
				       "/prefer-global-next-hop"));
}

/*
 * The walk on trees.
 */

/* Every family of the BGP of a vrf, empty. */
#define EMPTY_BASE                                                                                \
	AF("\"ipv4-unicast\":{},\"ipv4-multicast\":{},\"ipv4-labeled-unicast\":{},"               \
	   "\"ipv6-unicast\":{},\"ipv6-multicast\":{},\"ipv6-labeled-unicast\":{},"               \
	   "\"ipv4-vpn\":{},\"ipv6-vpn\":{},\"ipv4-flowspec\":{},\"ipv6-flowspec\":{},"           \
	   "\"link-state\":{},\"l2vpn-evpn\":{}")

/* Every family of a view, empty. */
#define EMPTY_OTHER                                                                               \
	AF("\"ipv4-unicast\":{},\"ipv4-multicast\":{},\"ipv4-labeled-unicast\":{},"               \
	   "\"ipv6-unicast\":{},\"ipv6-multicast\":{},\"ipv6-labeled-unicast\":{}")

#define P4 "\"prefix\":\"192.0.2.0/24\""
#define P6 "\"prefix\":\"2001:db8::/64\""

/*
 * the leaves of an entry of an rd list of EVPN after its RD and prefix,
 * with the gateway gw as its overlay index
 */
#define EVPN_LEAVES_TAG(tag, gw)                                                                  \
	",\"ethernet-tag\":" tag ",\"label\":10,\"gateway-ip\":\"" gw "\","                       \
	"\"router-mac\":\"00:11:22:33:44:55\""
#define EVPN_LEAVES(gw) EVPN_LEAVES_TAG("0", gw)
#define ESI		"\"esi\":\"00:11:22:33:44:55:66:77:88:99\""
/* an entry of the rd list name of EVPN with the ESI as its overlay index */
#define EVPN_ENTRY_ESI(name, admin, p)                                                            \
	"\"network\":{\"" name "\":[{\"administrator\":" admin ",\"assigned-number\":7," p        \
	",\"ethernet-tag\":0,\"label\":10," ESI ",\"router-mac\":\"00:11:22:33:44:55\"}]}"
/* the head of the entry of the rd-as2 list of EVPN of 65000:7 and the prefix p */
#define EVPN_AS2(p)                                                                                \
	"\"l2vpn-evpn\":{\"network\":{\"rd-as2\":[{\"administrator\":65000,\"assigned-number\":7," \
	"\"ethernet-tag\":0," p
#define GW4 "192.0.2.1"
#define GW6 "2001:db8::1"
/* an entry of the rd list name of EVPN */
#define EVPN_ENTRY(name, admin, p, gw)                                                            \
	"\"network\":{\"" name "\":[{\"administrator\":" admin ",\"assigned-number\":7," p        \
	EVPN_LEAVES(gw) "}]}"

/*
 * One bare entry of each list, below ipv4-unicast unless named, with the
 * leaf it must have, and whether bgpd builds the list: then the
 * entry is taken, a redistribution in a view is not of its family.
 */
static const struct {
	const char *name;
	const char *data;
	const char *node;
	bool built;
} entries[] = {
	{ "network", "\"ipv4-unicast\":{\"network\":[{" P4 "}]}",
	  "ipv4-unicast/network[prefix='192.0.2.0/24']", true },
	{ "aggregate", "\"ipv4-unicast\":{\"aggregate\":[{" P4 "}]}",
	  "ipv4-unicast/aggregate[prefix='192.0.2.0/24']", true },
	{ "redistribute", "\"ipv4-unicast\":{\"redistribute\":[{\"protocol\":\"static\"}]}",
	  "ipv4-unicast/redistribute[protocol='static']", true },
	{ "redistribute-ospf-instance",
	  "\"ipv4-unicast\":{\"redistribute-ospf-instance\":[{\"instance\":2}]}",
	  "ipv4-unicast/redistribute-ospf-instance[instance='2']", true },
	{ "redistribute-table", "\"ipv4-unicast\":{\"redistribute-table\":[{\"table-id\":10}]}",
	  "ipv4-unicast/redistribute-table[table-id='10']", true },
	{ "redistribute-table-direct",
	  "\"ipv6-unicast\":{\"redistribute-table-direct\":[{\"table-id\":10}]}",
	  "ipv6-unicast/redistribute-table-direct[table-id='10']", true },
	{ "distance-by-source",
	  "\"ipv4-multicast\":{\"distance-by-source\":[{" P4 ",\"distance\":100}]}",
	  "ipv4-multicast/distance-by-source[prefix='192.0.2.0/24']", true },
	/*
	 * import-from-instance is built: a bare entry names an instance that
	 * must be a source, see import_from_instance_taken()
	 */
};

/* The lists of vrf default only; the rd lists bgpd builds. */
static const struct {
	const char *name;
	const char *data;
	const char *node;
	bool built;
} base_entries[] = {
	{ "rd-as2",
	  "\"ipv4-vpn\":{\"network\":{\"rd-as2\":[{\"administrator\":65000,"
	  "\"assigned-number\":7," P4 ",\"label\":100}]}}",
	  "ipv4-vpn/network/rd-as2[", true },
	{ "rd-ipv4",
	  "\"ipv6-vpn\":{\"network\":{\"rd-ipv4\":[{\"administrator\":\"192.0.2.1\","
	  "\"assigned-number\":7," P6 ",\"label\":100}]}}",
	  "ipv6-vpn/network/rd-ipv4[", true },
	{ "rd-as4",
	  "\"ipv4-vpn\":{\"network\":{\"rd-as4\":[{\"administrator\":65000,"
	  "\"assigned-number\":7," P4 ",\"label\":100}]}}",
	  "ipv4-vpn/network/rd-as4[", true },
	{ "rd-as2 of EVPN", "\"l2vpn-evpn\":{" EVPN_ENTRY("rd-as2", "65000", P4, GW4) "}",
	  "l2vpn-evpn/network/rd-as2[", true },
	{ "rd-ipv4 of EVPN", "\"l2vpn-evpn\":{" EVPN_ENTRY("rd-ipv4", "\"192.0.2.1\"", P6, GW6) "}",
	  "l2vpn-evpn/network/rd-ipv4[", true },
	{ "rd-as4 of EVPN", "\"l2vpn-evpn\":{" EVPN_ENTRY("rd-as4", "65000", P4, GW4) "}",
	  "l2vpn-evpn/network/rd-as4[", true },
	{ "install-interface", "\"ipv4-flowspec\":{\"install-interface\":[\"eth0\"]}",
	  "ipv4-flowspec/install-interface", true },
};

/* One leaf of each family that bgpd does not build, written itself. */
static const struct {
	const char *data;
	const char *node;
} scalars[] = {
	/* the leaking and retain-all-vpn-routes are built */
	{ "\"ipv4-unicast\":{\"srv6-sid-export\":{\"behavior-dt46\":true}}",
	  "ipv4-unicast/srv6-sid-export/behavior-dt46" },
	{ "\"ipv6-unicast\":{\"vpn-leaking\":{\"export-srv6-sid\":\"auto\"}}",
	  "ipv6-unicast/vpn-leaking/export-srv6-sid" },
	{ "\"ipv6-unicast\":{\"srv6-sid-export\":{\"sid\":\"auto\"}}",
	  "ipv6-unicast/srv6-sid-export/sid" },
};

static void walk_cases(void)
{
	char json[1024], node[512], name[128];
	size_t i;

	accepted("walk: every family of vrf default empty, with its defaults", BGP(EMPTY_BASE));
	accepted("walk: every family of a view empty", TOP(VIEW(EMPTY_OTHER)));
	accepted("walk: every family of the BGP of a tenant empty", TENANT(EMPTY_BASE));
	accepted("walk: every family of the BGP of a tenant that runs empty",
		 TENANT_RUNS(EMPTY_BASE));

	for (i = 0; i < array_size(entries); i++) {
		snprintfrr(name, sizeof(name), "walk: a bare %s entry of vrf default",
			   entries[i].name);
		snprintfrr(json, sizeof(json), BGP(AF("%s")), entries[i].data);
		snprintfrr(node, sizeof(node), BASE_AF "%s", entries[i].node);
		if (entries[i].built)
			accepted(name, json);
		else
			not_built(name, json, node);

		snprintfrr(name, sizeof(name), "walk: a bare %s entry of a view", entries[i].name);
		snprintfrr(json, sizeof(json), TOP(VIEW(AF("%s"))), entries[i].data);
		snprintfrr(node, sizeof(node), "view v1: " VIEW_AF "%s", entries[i].node);
		/* a view has no redistribution: not of the family */
		if (!strncmp(entries[i].name, "redistribute", strlen("redistribute")))
			not_of_family(name, json, node);
		else if (entries[i].built)
			accepted(name, json);
		else
			not_built(name, json, node);

		/* a tenant has the lists of vrf default */
		snprintfrr(name, sizeof(name), "walk: a bare %s entry of a tenant",
			   entries[i].name);
		snprintfrr(json, sizeof(json), TENANT_RUNS(AF("%s")), entries[i].data);
		snprintfrr(node, sizeof(node), TENANT_AF "%s", entries[i].node);
		if (entries[i].built)
			accepted(name, json);
		else
			not_built(name, json, node);
	}
	for (i = 0; i < array_size(base_entries); i++) {
		snprintfrr(name, sizeof(name), "walk: a bare %s entry of vrf default",
			   base_entries[i].name);
		snprintfrr(json, sizeof(json), BGP(AF("%s")), base_entries[i].data);
		snprintfrr(node, sizeof(node), BASE_AF "%s", base_entries[i].node);
		if (base_entries[i].built)
			accepted(name, json);
		else
			not_built(name, json, node);

		/* the schema has it in every vrf entry, the rules in default only */
		snprintfrr(name, sizeof(name), "walk: a bare %s entry of a tenant",
			   base_entries[i].name);
		snprintfrr(json, sizeof(json), TENANT_RUNS(AF("%s")), base_entries[i].data);
		snprintfrr(node, sizeof(node), TENANT_AF "%s", base_entries[i].node);
		not_of_family(name, json, node);
	}
	for (i = 0; i < array_size(scalars); i++) {
		snprintfrr(name, sizeof(name), "walk: a leaf of %s", scalars[i].node);
		snprintfrr(json, sizeof(json), BGP(AF("%s")), scalars[i].data);
		/* an item of a leaf-list is named with its value behind the path */
		snprintfrr(node, sizeof(node), BASE_AF "%s", scalars[i].node);
		not_built(name, json, node);
	}

	refused("walk: the default value written itself",
		BGP(AF("\"ipv4-unicast\":{\"srv6-sid-export\":{\"behavior-dt46\":false}}")),
		BASE_AF "ipv4-unicast/srv6-sid-export/behavior-dt46: " BGP_MODEL_NOT_BUILT);
	refused("walk: the policy of the SRv6 SID of the global table",
		"{" POLICY_RM ","
		"\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001," AF(
			"\"ipv4-unicast\":{\"srv6-sid-export\":{\"policy\":[\"RM\"]}}") "}}]}",
		BASE_AF "ipv4-unicast/srv6-sid-export/policy[.='RM']: " BGP_MODEL_NOT_BUILT);
	accepted("walk: a network of vrf default with backdoor",
		 BGP(AF("\"ipv4-unicast\":{\"network\":[{" P4 ",\"backdoor\":true}]}")));
	refused("walk: a leaf of a view",
		TOP(VIEW(AF("\"ipv6-unicast\":{\"vpn-leaking\":{\"export-to-vpn\":true}}"))),
		/* a view leaks nothing */
		"view v1: " VIEW_AF
		"ipv6-unicast/vpn-leaking/export-to-vpn: " BGP_MODEL_NOT_OF_FAMILY);
	/* a tenant's families are built */
	accepted("walk: a network of the BGP of a tenant",
		 TENANT_RUNS(AF("\"ipv6-unicast\":{\"network\":[{" P6 "}]}")));
	accepted("walk: a redistribution of the BGP of a tenant",
		 TENANT_RUNS(AF(
			 "\"ipv4-unicast\":{\"redistribute\":[{\"protocol\":\"connected\"}]}")));
	/* the SID of the leaking is not built */
	refused("walk: a leaf of vpn-leaking of the BGP of a tenant",
		TENANT_RUNS(AF("\"ipv6-unicast\":{\"vpn-leaking\":{\"export-srv6-sid\":\"auto\"}}")),
		TENANT_AF "ipv6-unicast/vpn-leaking/export-srv6-sid: " BGP_MODEL_NOT_BUILT);

	refused("walk: maximum-paths in IPv4 multicast is not of the family",
		BGP(AF("\"ipv4-multicast\":{\"maximum-paths\":{\"ebgp\":2}}")),
		BASE_AF "ipv4-multicast/maximum-paths/ebgp: " BGP_MODEL_NOT_OF_FAMILY);
	refused("walk: dampening in IPv4 labeled unicast is not of the family",
		BGP(AF("\"ipv4-labeled-unicast\":{\"dampening\":{\"enabled\":true}}")),
		BASE_AF "ipv4-labeled-unicast/dampening/enabled: " BGP_MODEL_NOT_OF_FAMILY);
	/*
	 * labeled unicast selects and installs its received routes in the
	 * unicast RIB, with unicast's maximum-paths and backdoor (bgp_rib_safi())
	 */
	not_of_family("walk: maximum-paths in IPv4 labeled unicast is not of the family",
		      BGP(AF("\"ipv4-labeled-unicast\":{\"maximum-paths\":{\"ebgp\":1}}")),
		      BASE_AF "ipv4-labeled-unicast/maximum-paths/ebgp");
	not_of_family("walk: maximum-paths ibgp in IPv6 labeled unicast is not of the family",
		      BGP(AF("\"ipv6-labeled-unicast\":{\"maximum-paths\":{\"ibgp\":1}}")),
		      BASE_AF "ipv6-labeled-unicast/maximum-paths/ibgp");
	not_of_family("walk: a backdoor network in IPv4 labeled unicast is not of the family",
		      BGP(AF("\"ipv4-labeled-unicast\":{\"network\":[{" P4 ",\"backdoor\":true}]}")),
		      BASE_AF "ipv4-labeled-unicast/network[prefix='192.0.2.0/24']/backdoor");
	accepted("walk: a network of IPv4 labeled unicast without backdoor",
		 BGP(AF("\"ipv4-labeled-unicast\":{\"network\":[{" P4 "}]}")));
	refused("walk: distance in IPv6 VPN is not of the family",
		BGP(AF("\"ipv6-vpn\":{\"distance\":{\"local\":100}}")),
		BASE_AF "ipv6-vpn/distance/local: " BGP_MODEL_NOT_OF_FAMILY);
	refused("walk: an aggregate in IPv6 multicast is not of the family",
		BGP(AF("\"ipv6-multicast\":{\"aggregate\":[{" P6 "}]}")),
		BASE_AF
		"ipv6-multicast/aggregate[prefix='2001:db8::/64']: " BGP_MODEL_NOT_OF_FAMILY);
	refused("walk: redistribute-table in IPv6 is not of the family",
		BGP(AF("\"ipv6-unicast\":{\"redistribute-table\":[{\"table-id\":10}]}")),
		BASE_AF "ipv6-unicast/redistribute-table[table-id='10']: " BGP_MODEL_NOT_OF_FAMILY);
	refused("walk: the first family of the tree is the one refused",
		BGP(AF("\"ipv4-unicast\":{\"srv6-sid-export\":{\"behavior-dt46\":true}},"
		       "\"ipv4-multicast\":{\"maximum-paths\":{\"ebgp\":2}}")),
		BASE_AF "ipv4-unicast/srv6-sid-export/behavior-dt46: " BGP_MODEL_NOT_BUILT);
}

/*
 * A prefix key with host bits: libyang stores ietf-inet-types ip-prefix
 * with the host bits zeroed (its ipv4-prefix and ipv6-prefix plugins), so
 * no rule can see the spelling with host bits, and two spellings of one
 * prefix are one key.
 */
static void host_bit_cases(void)
{
	struct lyd_node *tree;
	struct lyd_node *two;

	tree = tree_of(BGP(AF("\"ipv4-unicast\":{\"network\":[{\"prefix\":\"192.0.2.99/24\"}]},"
			      "\"ipv6-unicast\":{\"network\":[{\"prefix\":\"2001:db8::1/64\"}]}")));
	check("libyang: a prefix key is stored with its host bits zeroed",
	      !strcmp(yang_dnode_get_string(tree, BASE_AF "ipv4-unicast/network/prefix"),
		      "192.0.2.0/24") &&
		      !strcmp(yang_dnode_get_string(tree, BASE_AF "ipv6-unicast/network/prefix"),
			      "2001:db8::/64"));
	yang_dnode_free(tree);

	two = parsed(BGP(AF("\"ipv4-unicast\":{\"network\":[{\"prefix\":\"192.0.2.0/24\"},"
			    "{\"prefix\":\"192.0.2.99/24\"}]}")));
	check("libyang: two spellings of one prefix are one key, the tree is refused", !two);
	lyd_free_all(two);

	/*
	 * a tenant, which has no labeled unicast (its networks of unicast are
	 * built)
	 */
	not_of_family("walk: a network with host bits is refused by the zeroed prefix",
		      TENANT_RUNS(AF(
			      "\"ipv4-labeled-unicast\":{\"network\":[{\"prefix\":\"192.0.2.99/24\"}]}")),
		      TENANT_AF "ipv4-labeled-unicast/network[prefix='192.0.2.0/24']");
}

/*
 * The leaves and lists bgpd builds: each with data that
 * writes it, taken in every family of its row of vrf default, of a
 * view and of the BGP of a tenant. data6: the data
 * in the IPv6 families, where it holds a prefix (NULL: data). list: the
 * list whose entry the data writes, which a refusal names (NULL: none).
 */
#define DAMP_ALL                                                                                  \
	"\"dampening\":{\"half-life\":5,\"reuse-threshold\":500,\"suppress-threshold\":1500,"     \
	"\"max-suppress-time\":20}"

/* An entry of the list name with the prefix of P4 or P6 and the leaves body. */
#define ENTRY4(name, body) "\"" name "\":[{" P4 body "}]"
#define ENTRY6(name, body) "\"" name "\":[{" P6 body "}]"
#define AGGR_UPA(leaf)	   ",\"unreachable-prefix-announcement\":{\"enabled\":true" leaf "}"
#define REDIST(name, key)  "\"" name "\":[{" key ",\"metric\":5}]"
#define RD_ENTRY(name, admin, p)                                                                  \
	"\"network\":{\"" name "\":[{\"administrator\":" admin ",\"assigned-number\":7," p        \
	",\"label\":100}]}"

/* the leaf-list of a binding naming the policy RM, which with_policies() puts into the tree */
#define NAMES_RM ",\"policy\":[\"RM\"]"
#define RD_ENTRY_RM(name, admin, p)                                                               \
	"\"network\":{\"" name "\":[{\"administrator\":" admin ",\"assigned-number\":7," p        \
	",\"label\":100" NAMES_RM "}]}"

#define VPN_RD(kind, admin)                                                                       \
	"\"vpn-leaking\":{\"export-route-distinguisher\":{\"" kind "\":{\"administrator\":" admin \
	",\"assigned-number\":1}}}"
#define VPN_RT(dir, kind, admin)                                                                  \
	"\"vpn-leaking\":{\"" dir "-route-target\":{\"" kind "\":[{\"global-admin\":" admin       \
	",\"local-admin\":1}]}}"
#define VPN_EXPORT                                                                                \
	"\"vpn-leaking\":{\"export-to-vpn\":true,\"export-route-distinguisher\":{\"as2\":"        \
	"{\"administrator\":65001,\"assigned-number\":1}},\"export-route-target\":{\"as2\":"      \
	"[{\"global-admin\":65001,\"local-admin\":1}]},\"export-label\":100}"
#define VPN_IMPORT                                                                                \
	"\"vpn-leaking\":{\"import-from-vpn\":true,\"import-route-target\":{\"as2\":"             \
	"[{\"global-admin\":65001,\"local-admin\":1}]}}"

/*
 * A case of each built row: the data in the families of its row (data6 in
 * the IPv6 ones where set, evpn in l2vpn-evpn), the list its node is in.
 */
static const struct {
	const char *path;
	const char *data;
	const char *data6;
	const char *list;
	const char *evpn;
} built_leaves[] = {
	{ "maximum-paths/ebgp", "\"maximum-paths\":{\"ebgp\":2}" },
	{ "maximum-paths/ibgp", "\"maximum-paths\":{\"ibgp\":2}" },
	{ "maximum-paths/ibgp-equal-cluster-length",
	  "\"maximum-paths\":{\"ibgp-equal-cluster-length\":true}" },
	{ "dampening/enabled", "\"dampening\":{\"enabled\":true}" },
	{ "dampening/half-life", "\"dampening\":{\"half-life\":5}" },
	/* the YANG takes the other three only with all four */
	{ "dampening/reuse-threshold", DAMP_ALL },
	{ "dampening/suppress-threshold", DAMP_ALL },
	{ "dampening/max-suppress-time", DAMP_ALL },
	{ "distance/external", "\"distance\":{\"external\":30}" },
	{ "distance/internal", "\"distance\":{\"internal\":150}" },
	{ "distance/local", "\"distance\":{\"local\":150}" },
	{ "unreachable-prefix-announcement/originate-for-all-prefixes",
	  "\"unreachable-prefix-announcement\":{\"originate-for-all-prefixes\":true}" },
	{ "unreachable-prefix-announcement/maximum-routes",
	  "\"unreachable-prefix-announcement\":{\"maximum-routes\":5}" },
	{ "unreachable-prefix-announcement/drop",
	  "\"unreachable-prefix-announcement\":{\"drop\":true}" },
	{ "prefer-global-next-hop", "\"prefer-global-next-hop\":true" },
	{ "rib-policy", "\"rib-policy\":[\"RM\"]" },
	{ "network", ENTRY4("network", ""), ENTRY6("network", ""), "network" },
	{ "network/label-index", ENTRY4("network", ",\"label-index\":5"),
	  ENTRY6("network", ",\"label-index\":5"), "network" },
	{ "network/backdoor", ENTRY4("network", ",\"backdoor\":true"), NULL, "network" },
	{ "network/policy", ENTRY4("network", NAMES_RM), ENTRY6("network", NAMES_RM), "network" },
	{ "aggregate", ENTRY4("aggregate", ""), ENTRY6("aggregate", ""), "aggregate" },
	{ "aggregate/as-set", ENTRY4("aggregate", ",\"as-set\":true"),
	  ENTRY6("aggregate", ",\"as-set\":true"), "aggregate" },
	{ "aggregate/summary-only", ENTRY4("aggregate", ",\"summary-only\":true"),
	  ENTRY6("aggregate", ",\"summary-only\":true"), "aggregate" },
	{ "aggregate/origin", ENTRY4("aggregate", ",\"origin\":\"igp\""),
	  ENTRY6("aggregate", ",\"origin\":\"igp\""), "aggregate" },
	{ "aggregate/matching-med-only", ENTRY4("aggregate", ",\"matching-med-only\":true"),
	  ENTRY6("aggregate", ",\"matching-med-only\":true"), "aggregate" },
	{ "aggregate/policy", ENTRY4("aggregate", NAMES_RM), ENTRY6("aggregate", NAMES_RM),
	  "aggregate" },
	{ "aggregate/suppress-policy", ENTRY4("aggregate", ",\"suppress-policy\":[\"RM\"]"),
	  ENTRY6("aggregate", ",\"suppress-policy\":[\"RM\"]"), "aggregate" },
	{ "aggregate/unreachable-prefix-announcement/enabled", ENTRY4("aggregate", AGGR_UPA("")),
	  ENTRY6("aggregate", AGGR_UPA("")), "aggregate" },
	{ "aggregate/unreachable-prefix-announcement/drop",
	  ENTRY4("aggregate", AGGR_UPA(",\"drop\":true")),
	  ENTRY6("aggregate", AGGR_UPA(",\"drop\":true")), "aggregate" },
	{ "aggregate/unreachable-prefix-announcement/maximum-routes",
	  ENTRY4("aggregate", AGGR_UPA(",\"maximum-routes\":3")),
	  ENTRY6("aggregate", AGGR_UPA(",\"maximum-routes\":3")), "aggregate" },
	{ "redistribute", "\"redistribute\":[{\"protocol\":\"static\"}]", NULL, "redistribute" },
	{ "redistribute/metric", REDIST("redistribute", "\"protocol\":\"static\""), NULL,
	  "redistribute" },
	{ "redistribute-ospf-instance", "\"redistribute-ospf-instance\":[{\"instance\":2}]", NULL,
	  "redistribute-ospf-instance" },
	{ "redistribute-ospf-instance/metric",
	  REDIST("redistribute-ospf-instance", "\"instance\":2"), NULL,
	  "redistribute-ospf-instance" },
	{ "redistribute-table", "\"redistribute-table\":[{\"table-id\":10}]", NULL,
	  "redistribute-table" },
	{ "redistribute-table/metric", REDIST("redistribute-table", "\"table-id\":10"), NULL,
	  "redistribute-table" },
	{ "redistribute-table-direct", "\"redistribute-table-direct\":[{\"table-id\":10}]", NULL,
	  "redistribute-table-direct" },
	{ "redistribute-table-direct/metric",
	  REDIST("redistribute-table-direct", "\"table-id\":10"), NULL,
	  "redistribute-table-direct" },
	{ "redistribute/policy", REDIST("redistribute", "\"protocol\":\"static\"" NAMES_RM), NULL,
	  "redistribute" },
	{ "redistribute-ospf-instance/policy",
	  REDIST("redistribute-ospf-instance", "\"instance\":2" NAMES_RM), NULL,
	  "redistribute-ospf-instance" },
	{ "redistribute-table/policy", REDIST("redistribute-table", "\"table-id\":10" NAMES_RM),
	  NULL, "redistribute-table" },
	{ "redistribute-table-direct/policy",
	  REDIST("redistribute-table-direct", "\"table-id\":10" NAMES_RM), NULL,
	  "redistribute-table-direct" },
	{ "distance-by-source", ENTRY4("distance-by-source", ",\"distance\":100"),
	  ENTRY6("distance-by-source", ",\"distance\":100"), "distance-by-source" },
	{ "distance-by-source/distance", ENTRY4("distance-by-source", ",\"distance\":100"),
	  ENTRY6("distance-by-source", ",\"distance\":100"), "distance-by-source" },
	{ "network/rd-as2", RD_ENTRY("rd-as2", "65000", P4), RD_ENTRY("rd-as2", "65000", P6), NULL,
	  EVPN_ENTRY("rd-as2", "65000", P4, GW4) },
	{ "network/rd-as2/label", RD_ENTRY("rd-as2", "65000", P4), RD_ENTRY("rd-as2", "65000", P6),
	  NULL, EVPN_ENTRY("rd-as2", "65000", P4, GW4) },
	{ "network/rd-ipv4", RD_ENTRY("rd-ipv4", "\"192.0.2.1\"", P4),
	  RD_ENTRY("rd-ipv4", "\"192.0.2.1\"", P6), NULL,
	  EVPN_ENTRY("rd-ipv4", "\"192.0.2.1\"", P4, GW4) },
	{ "network/rd-ipv4/label", RD_ENTRY("rd-ipv4", "\"192.0.2.1\"", P4),
	  RD_ENTRY("rd-ipv4", "\"192.0.2.1\"", P6), NULL,
	  EVPN_ENTRY("rd-ipv4", "\"192.0.2.1\"", P4, GW4) },
	{ "network/rd-as4", RD_ENTRY("rd-as4", "65000", P4), RD_ENTRY("rd-as4", "65000", P6), NULL,
	  EVPN_ENTRY("rd-as4", "65000", P4, GW4) },
	{ "network/rd-as4/label", RD_ENTRY("rd-as4", "65000", P4), RD_ENTRY("rd-as4", "65000", P6),
	  NULL, EVPN_ENTRY("rd-as4", "65000", P4, GW4) },
	{ "network/rd-as2/esi", NULL, NULL, NULL, EVPN_ENTRY_ESI("rd-as2", "65000", P6) },
	{ "network/rd-as2/gateway-ip", NULL, NULL, NULL, EVPN_ENTRY("rd-as2", "65000", P6, GW6) },
	{ "network/rd-as2/router-mac", NULL, NULL, NULL, EVPN_ENTRY("rd-as2", "65000", P6, GW6) },
	{ "network/rd-ipv4/esi", NULL, NULL, NULL, EVPN_ENTRY_ESI("rd-ipv4", "\"192.0.2.1\"", P6) },
	{ "network/rd-ipv4/gateway-ip", NULL, NULL, NULL,
	  EVPN_ENTRY("rd-ipv4", "\"192.0.2.1\"", P6, GW6) },
	{ "network/rd-ipv4/router-mac", NULL, NULL, NULL,
	  EVPN_ENTRY("rd-ipv4", "\"192.0.2.1\"", P6, GW6) },
	{ "network/rd-as4/esi", NULL, NULL, NULL, EVPN_ENTRY_ESI("rd-as4", "65000", P6) },
	{ "network/rd-as4/gateway-ip", NULL, NULL, NULL, EVPN_ENTRY("rd-as4", "65000", P6, GW6) },
	{ "network/rd-as4/router-mac", NULL, NULL, NULL, EVPN_ENTRY("rd-as4", "65000", P6, GW6) },
	{ "network/rd-as2/policy", RD_ENTRY_RM("rd-as2", "65000", P4),
	  RD_ENTRY_RM("rd-as2", "65000", P6), NULL },
	{ "network/rd-ipv4/policy", RD_ENTRY_RM("rd-ipv4", "\"192.0.2.1\"", P4),
	  RD_ENTRY_RM("rd-ipv4", "\"192.0.2.1\"", P6), NULL },
	{ "network/rd-as4/policy", RD_ENTRY_RM("rd-as4", "65000", P4),
	  RD_ENTRY_RM("rd-as4", "65000", P6), NULL },
	/* with what the rules ask beside each */
	{ "vpn-leaking/export-to-vpn", VPN_EXPORT },
	{ "vpn-leaking/import-from-vpn", VPN_IMPORT },
	{ "vpn-leaking/export-route-distinguisher/as2/administrator", VPN_RD("as2", "65001") },
	{ "vpn-leaking/export-route-distinguisher/as2/assigned-number", VPN_RD("as2", "65001") },
	{ "vpn-leaking/export-route-distinguisher/ipv4/administrator",
	  VPN_RD("ipv4", "\"192.0.2.1\"") },
	{ "vpn-leaking/export-route-distinguisher/ipv4/assigned-number",
	  VPN_RD("ipv4", "\"192.0.2.1\"") },
	{ "vpn-leaking/export-route-distinguisher/as4/administrator", VPN_RD("as4", "65001") },
	{ "vpn-leaking/export-route-distinguisher/as4/assigned-number", VPN_RD("as4", "65001") },
	{ "vpn-leaking/export-route-target/as2", VPN_RT("export", "as2", "65001") },
	{ "vpn-leaking/export-route-target/ipv4", VPN_RT("export", "ipv4", "\"192.0.2.1\"") },
	{ "vpn-leaking/export-route-target/as4", VPN_RT("export", "as4", "65001") },
	{ "vpn-leaking/import-route-target/as2", VPN_RT("import", "as2", "65001") },
	{ "vpn-leaking/import-route-target/ipv4", VPN_RT("import", "ipv4", "\"192.0.2.1\"") },
	{ "vpn-leaking/import-route-target/as4", VPN_RT("import", "as4", "65001") },
	{ "vpn-leaking/export-next-hop", "\"vpn-leaking\":{\"export-next-hop\":\"192.0.2.1\"}" },
	{ "vpn-leaking/export-label", "\"vpn-leaking\":{\"export-label\":100}" },
	{ "vpn-leaking/export-label-allocation",
	  "\"vpn-leaking\":{\"export-label-allocation\":\"per-vrf\"}" },
	{ "vpn-leaking/export-policy", "\"vpn-leaking\":{\"export-policy\":[\"RM\"]}" },
	{ "vpn-leaking/import-policy", "\"vpn-leaking\":{\"import-policy\":[\"RM\"]}" },
	{ "vpn-leaking/evpn-route-next-hop",
	  "\"vpn-leaking\":{\"evpn-route-next-hop\":\"direct\"}" },
	{ "retain-all-vpn-routes", "\"retain-all-vpn-routes\":false" },
	{ "install-interface", "\"install-interface\":[\"eth0\",\"eth1\"]" },
	{ "distribute-fabric-topology/enabled",
	  "\"distribute-fabric-topology\":{\"enabled\":true}" },
	{ "distribute-fabric-topology/instance-id",
	  "\"distribute-fabric-topology\":{\"enabled\":true,\"instance-id\":\"100\"}" },
	/* no data, import_from_instance_taken() */
	{ "vpn-leaking/import-from-instance", NULL },
	{ "vpn-leaking/import-from-instance/evpn-route-next-hop", NULL },
};

/* An entry of the instance key, with the leaves of entry (",..." or ""). */
#define IMPORT_OF(key) "\"vpn-leaking\":{\"import-from-instance\":[{\"instance\":\"" key "\"%s}]}"
#define SOURCE_RD                                                                                 \
	"\"vpn-leaking\":{\"export-route-distinguisher\":{\"as2\":{\"administrator\":65001,"      \
	"\"assigned-number\":1}}}"
/* vrf default with a family (name, body), the tenant t1 with one (name, body). */
#define BASE_AND_T1                                                                               \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"           \
	"\"autonomous-system\":65001,\"address-family\":{\"%s\":{%s}}}},"                         \
	"{\"name\":\"t1\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"                                  \
	"\"autonomous-system\":65001,\"address-family\":{\"%s\":{%s}}}}]}"

/*
 * import-from-instance taken in fam (ipv4-unicast or ipv6-unicast): vrf entry
 * default imports t1, then t1 imports default, the source with its RD
 * each time; the entry with the leaves entry (",..." or "").
 */
static bool import_from_instance_taken(const char *fam, const char *entry)
{
	char json[1024], errmsg[1024], import[256];
	bool ok;

	snprintfrr(import, sizeof(import), IMPORT_OF("t1"), entry);
	snprintfrr(json, sizeof(json), BASE_AND_T1, fam, import, fam, SOURCE_RD);
	ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_OK;
	if (!ok)
		printf("vrf default imports t1 in %s: %s\n", fam, errmsg);
	snprintfrr(import, sizeof(import), IMPORT_OF("default"), entry);
	snprintfrr(json, sizeof(json), BASE_AND_T1, fam, SOURCE_RD, fam, import);
	if (rules_on(json, errmsg, sizeof(errmsg)) != NB_OK) {
		printf("t1 imports vrf default in %s: %s\n", fam, errmsg);
		ok = false;
	}
	return ok;
}

/* Whether table has the row of path in af of an instance of kind. */
static bool has_row_in(const struct bgp_model_af_row *table, const char *path,
		       enum bgp_model_af af, unsigned int kind)
{
	for (; table->path; table++)
		if (bgp_model_af_row_has(table, path, af, kind))
			return true;
	return false;
}

/* The node a refusal of data names below a family: the container of path, or path. */
static void first_node(const char *path, char *node, size_t size)
{
	const char *slash = strrchr(path, '/');

	if (slash)
		snprintfrr(node, size, "%.*s", (int)(slash - path + 1), path);
	else
		strlcpy(node, path, size);
}

/*
 * json (a tree of one module, from its first brace on) with the policy
 * RM beside it where it names RM, into buf.
 */
static const char *with_policies(const char *json, char *buf, size_t size)
{
	if (!strstr(json, "\"RM\""))
		return json;
	snprintfrr(buf, size, "{" POLICY_RM ",%s", json + 1);
	return buf;
}

static void built_cases(void)
{
	char json[1024], name[256], errmsg[1024], whole[1280];
	const struct bgp_model_af_row *row;
	bool listed, ok, all_listed = true;
	enum bgp_model_af af;
	unsigned int places;
	const char *entry;
	size_t i;

	/* every built row has its case here */
	for (row = bgp_model_af_built; row->path; row++) {
		listed = false;
		for (i = 0; i < array_size(built_leaves); i++)
			if (!strcmp(row->path, built_leaves[i].path))
				listed = true;
		if (!listed) {
			printf("built row %s has no case\n", row->path);
			all_listed = false;
		}
	}
	check("built: every row of the built table has its case", all_listed);

	for (i = 0; i < array_size(built_leaves); i++) {
		/* a case of its own, in both families of its row */
		if (!built_leaves[i].data && !built_leaves[i].evpn) {
			snprintfrr(name, sizeof(name),
				   "built: %s taken in each kind of instance of its row",
				   built_leaves[i].path);
			entry = strstr(built_leaves[i].path, "/evpn-route-next-hop")
					? ",\"evpn-route-next-hop\":\"direct\""
					: "";
			ok = import_from_instance_taken("ipv4-unicast", entry);
			ok = import_from_instance_taken("ipv6-unicast", entry) && ok;
			check(name, ok);
			continue;
		}
		ok = true;
		places = 0;
		for (af = 0; af < BGP_MODEL_AF_COUNT; af++) {
			const char *fam = bgp_model_af_name(af);
			const char *data = built_leaves[i].data;

			if (!strncmp(fam, "ipv6", 4) && built_leaves[i].data6)
				data = built_leaves[i].data6;
			if (af == BGP_MODEL_AF_L2VPN_EVPN)
				data = built_leaves[i].evpn;

			if (has_row_in(bgp_model_af_built, built_leaves[i].path, af,
				       BGP_MODEL_AF_IN_BASE)) {
				snprintfrr(json, sizeof(json), BGP(AF("\"%s\":{%s}")), fam, data);
				ok = rules_on(with_policies(json, whole, sizeof(whole)), errmsg,
					      sizeof(errmsg)) == NB_OK &&
				     ok;
				places++;
			}
			if (has_row_in(bgp_model_af_built, built_leaves[i].path, af,
				       BGP_MODEL_AF_IN_VIEW)) {
				snprintfrr(json, sizeof(json), TOP(VIEW(AF("\"%s\":{%s}"))), fam,
					   data);
				ok = rules_on(with_policies(json, whole, sizeof(whole)), errmsg,
					      sizeof(errmsg)) == NB_OK &&
				     ok;
				places++;
			}
			/* taken in the BGP of a tenant */
			if (has_row_in(bgp_model_af_built, built_leaves[i].path, af,
				       BGP_MODEL_AF_IN_TENANT)) {
				snprintfrr(json, sizeof(json), TENANT_RUNS(AF("\"%s\":{%s}")), fam,
					   data);
				ok = rules_on(with_policies(json, whole, sizeof(whole)), errmsg,
					      sizeof(errmsg)) == NB_OK &&
				     ok;
				places++;
			}
			if (!ok) {
				printf("%s in %s: %s\n", built_leaves[i].path, fam, errmsg);
				break;
			}
		}
		snprintfrr(name, sizeof(name),
			   "built: %s taken in each kind of instance of its row",
			   built_leaves[i].path);
		check(name, ok && places > 0);
	}
}

/* dampening: suppress-threshold not below reuse-threshold, on the resolved values. */
static void damp_rule_cases(void)
{
	refused("rule: dampening suppress-threshold below reuse-threshold",
		BGP(AF("\"ipv4-unicast\":{\"dampening\":{\"enabled\":true,\"half-life\":5,\"reuse-threshold\":800,\"suppress-threshold\":700,\"max-suppress-time\":20}}")),
		BASE_AF
		"ipv4-unicast/dampening: suppress-threshold 700 is below reuse-threshold 800");
	refused("rule: dampening suppress below reuse also while not enabled",
		BGP(AF("\"ipv6-multicast\":{\"dampening\":{\"half-life\":5,\"reuse-threshold\":800,\"suppress-threshold\":700,\"max-suppress-time\":20}}")),
		BASE_AF
		"ipv6-multicast/dampening: suppress-threshold 700 is below reuse-threshold 800");
	refused("rule: dampening suppress below reuse in a view",
		TOP(VIEW(AF(
			"\"ipv4-multicast\":{\"dampening\":{\"enabled\":true,\"half-life\":5,\"reuse-threshold\":800,\"suppress-threshold\":700,\"max-suppress-time\":20}}"))),
		"view v1: " VIEW_AF
		"ipv4-multicast/dampening: suppress-threshold 700 is below reuse-threshold 800");
	accepted("rule: dampening suppress-threshold equal to reuse-threshold",
		 BGP(AF("\"ipv4-unicast\":{\"dampening\":{\"enabled\":true,\"half-life\":5,\"reuse-threshold\":800,\"suppress-threshold\":800,\"max-suppress-time\":20}}")));
	accepted("rule: dampening with the thresholds unset",
		 BGP(AF("\"ipv6-unicast\":{\"dampening\":{\"enabled\":true,\"half-life\":30}}")));
}

/*
 * The label of each next hop and the label swap of an interface are not
 * built: the per-next-hop allocation and l3vpn-multi-domain-switching true
 * are refused by the path of the leaf, the per-VRF label and the switch
 * false are taken, written or not.
 */
#define LABEL_ALLOCATION(mode) "\"vpn-leaking\":{\"export-label-allocation\":\"" mode "\"}"
#define SWITCHING(on)                                                                             \
	TOP("\"all-instances\":{\"interface\":[{\"name\":\"eth0\","                               \
	    "\"l3vpn-multi-domain-switching\":" on "}]}}")
#define INTERFACE_AT "/frr-bgp:bgp/all-instances/interface[name='eth0']/"

static void label_mode_cases(void)
{
	refused("label: per-next-hop in IPv4 unicast of vrf default",
		BGP(AF("\"ipv4-unicast\":{" LABEL_ALLOCATION("per-next-hop") "}")),
		BASE_AF "ipv4-unicast/vpn-leaking/export-label-allocation: " BGP_MODEL_NOT_BUILT);
	refused("label: per-next-hop in IPv6 unicast of vrf default",
		BGP(AF("\"ipv6-unicast\":{" LABEL_ALLOCATION("per-next-hop") "}")),
		BASE_AF "ipv6-unicast/vpn-leaking/export-label-allocation: " BGP_MODEL_NOT_BUILT);
	refused("label: per-next-hop in a tenant",
		TENANT_RUNS(AF("\"ipv4-unicast\":{" LABEL_ALLOCATION("per-next-hop") "}")),
		TENANT_AF "ipv4-unicast/vpn-leaking/export-label-allocation: " BGP_MODEL_NOT_BUILT);
	refused("label: per-next-hop beside an export that is taken",
		TENANT_RUNS(AF("\"ipv6-unicast\":{\"vpn-leaking\":{\"export-label\":100,"
			       "\"export-label-allocation\":\"per-next-hop\"}}")),
		TENANT_AF "ipv6-unicast/vpn-leaking/export-label-allocation: " BGP_MODEL_NOT_BUILT);
	not_of_family("label: per-next-hop in a view",
		      TOP(VIEW(AF("\"ipv4-unicast\":{" LABEL_ALLOCATION("per-next-hop") "}"))),
		      VIEW_AF "ipv4-unicast/vpn-leaking/export-label-allocation");
	accepted("label: per-vrf written in vrf default",
		 BGP(AF("\"ipv4-unicast\":{" LABEL_ALLOCATION("per-vrf") "}")));
	accepted("label: per-vrf written in a tenant",
		 TENANT_RUNS(AF("\"ipv6-unicast\":{" LABEL_ALLOCATION("per-vrf") "}")));
	accepted("label: the allocation unset",
		 TENANT_RUNS(AF("\"ipv4-unicast\":{\"vpn-leaking\":{\"export-label\":100}}")));

	refused("label: l3vpn-multi-domain-switching true", SWITCHING("true"),
		INTERFACE_AT "l3vpn-multi-domain-switching: " BGP_MODEL_NOT_BUILT);
	refused("label: l3vpn-multi-domain-switching true beside mpls-forwarding",
		TOP("\"all-instances\":{\"interface\":[{\"name\":\"eth0\","
		    "\"mpls-forwarding\":true,\"l3vpn-multi-domain-switching\":true}]}}"),
		INTERFACE_AT "l3vpn-multi-domain-switching: " BGP_MODEL_NOT_BUILT);
	accepted("label: l3vpn-multi-domain-switching false", SWITCHING("false"));
	accepted("label: an interface with mpls-forwarding alone",
		 TOP("\"all-instances\":{\"interface\":[{\"name\":\"eth0\","
		     "\"mpls-forwarding\":true}]}}"));
}

/* The rules on the entries of the lists, with bgpd away as in mgmtd. */
static void list_rule_cases(void)
{
	refused("rule: an IPv6 network in IPv4 unicast",
		BGP(AF("\"ipv4-unicast\":{\"network\":[{" P6 "}]}")),
		BASE_AF
		"ipv4-unicast/network[prefix='2001:db8::/64']: " BGP_MODEL_PREFIX_NOT_OF_FAMILY);
	refused("rule: an IPv4 aggregate in IPv6 labeled unicast",
		BGP(AF("\"ipv6-labeled-unicast\":{\"aggregate\":[{" P4 "}]}")),
		BASE_AF
		"ipv6-labeled-unicast/aggregate[prefix='192.0.2.0/24']: " BGP_MODEL_PREFIX_NOT_OF_FAMILY);
	refused("rule: an IPv6 distance-by-source in IPv4 multicast",
		BGP(AF("\"ipv4-multicast\":{\"distance-by-source\":[{" P6 ",\"distance\":9}]}")),
		BASE_AF
		"ipv4-multicast/distance-by-source[prefix='2001:db8::/64']: " BGP_MODEL_PREFIX_NOT_OF_FAMILY);
	refused_as("rule: an IPv6 prefix in an rd list of IPv4 VPN",
		   BGP(AF("\"ipv4-vpn\":{" RD_ENTRY("rd-as2", "65000", P6) "}")),
		   BASE_AF "ipv4-vpn/network/rd-as2[", BGP_MODEL_PREFIX_NOT_OF_FAMILY);
	refused("rule: an IPv6 link-local network",
		BGP(AF("\"ipv6-unicast\":{\"network\":[{\"prefix\":\"fe80::/64\"}]}")),
		BASE_AF "ipv6-unicast/network[prefix='fe80::/64']: " BGP_MODEL_PREFIX_LINK_LOCAL);
	refused_as("rule: an IPv6 link-local network of IPv6 VPN",
		   BGP(AF("\"ipv6-vpn\":{" RD_ENTRY("rd-as2", "65000",
						    "\"prefix\":\"fe80::/64\"") "}")),
		   BASE_AF "ipv6-vpn/network/rd-as2[", BGP_MODEL_PREFIX_LINK_LOCAL);
	accepted("rule: an IPv4 and an IPv6 prefix in the rd lists of EVPN, each with a gateway of its family",
		 BGP(AF("\"l2vpn-evpn\":{\"network\":{\"rd-as2\":["
			"{\"administrator\":65000,\"assigned-number\":7," P4 EVPN_LEAVES(
				GW4) "},"
				     "{\"administrator\":65000,\"assigned-number\":7," P6
					     EVPN_LEAVES(GW6) "}]}}")));
	accepted("rule: one prefix under one RD in two Ethernet tags of EVPN",
		 BGP(AF("\"l2vpn-evpn\":{\"network\":{\"rd-as2\":["
			"{\"administrator\":65000,\"assigned-number\":7," P4 EVPN_LEAVES(
				GW4) "},"
				     "{\"administrator\":65000,\"assigned-number\":7," P4
					     EVPN_LEAVES_TAG("5", GW4) "}]}}")));
	refused_as("rule: an IPv4 gateway of an IPv6 prefix of EVPN",
		   BGP(AF("\"l2vpn-evpn\":{" EVPN_ENTRY("rd-as2", "65000", P6, GW4) "}")),
		   BASE_AF "l2vpn-evpn/network/rd-as2[", BGP_MODEL_GATEWAY_NOT_OF_PREFIX);
	refused_as("rule: an IPv6 gateway of an IPv4 prefix of EVPN",
		   BGP(AF("\"l2vpn-evpn\":{" EVPN_ENTRY("rd-as4", "65000", P4, GW6) "}")),
		   BASE_AF "l2vpn-evpn/network/rd-as4[", BGP_MODEL_GATEWAY_NOT_OF_PREFIX);
	refused_as("rule: an IPv6 link-local prefix of EVPN",
		   BGP(AF("\"l2vpn-evpn\":{" EVPN_ENTRY("rd-ipv4", "\"192.0.2.1\"",
							"\"prefix\":\"fe80::/64\"", GW6) "}")),
		   BASE_AF "l2vpn-evpn/network/rd-ipv4[", BGP_MODEL_PREFIX_LINK_LOCAL);
	yang_refused("rule: an ESI and a gateway-ip of one entry of EVPN",
		     BGP(AF(EVPN_AS2(P4) ",\"label\":10,\"gateway-ip\":\"" GW4 "\"," ESI "}]}}")),
		     "both cases");
	yang_refused("rule: an ESI of EVPN that is not 10 octets",
		     BGP(AF(EVPN_AS2(
			     P4) ",\"label\":10,\"esi\":\"00:11:22:33:44:55:66:77:88\"}]}}")),
		     "length");
	accepted("rule: an entry of EVPN with a label alone",
		 BGP(AF(EVPN_AS2(P4) ",\"label\":10}]}}")));
	accepted("rule: an entry of EVPN with label 0 and a router-mac alone",
		 BGP(AF(EVPN_AS2(P4) ",\"label\":0,\"router-mac\":\"00:11:22:33:44:55\"}]}}")));
	accepted("rule: an entry of EVPN with label 0 and an ESI alone",
		 BGP(AF(EVPN_AS2(P4) ",\"label\":0," ESI "}]}}")));
	accepted("rule: an entry of EVPN with label 0 and a gateway-ip alone",
		 BGP(AF(EVPN_AS2(P6) ",\"label\":0,\"gateway-ip\":\"" GW6 "\"}]}}")));
	refused_as("rule: an entry of EVPN with label 0 alone",
		   BGP(AF(EVPN_AS2(P4) ",\"label\":0}]}}")), BASE_AF "l2vpn-evpn/network/rd-as2[",
		   BGP_MODEL_EVPN_ROUTE_EMPTY);
	refused_as("rule: an entry of EVPN with label 0 and zero values",
		   BGP(AF(EVPN_AS2(P4) ",\"label\":0,\"gateway-ip\":\"0.0.0.0\","
				       "\"router-mac\":\"00:00:00:00:00:00\"}]}}")),
		   BASE_AF "l2vpn-evpn/network/rd-as2[", BGP_MODEL_EVPN_ROUTE_EMPTY);
	refused_as("rule: a multicast router-mac of EVPN",
		   BGP(AF(EVPN_AS2(P4) ",\"label\":10,\"router-mac\":\"01:00:5e:00:00:01\"}]}}")),
		   BASE_AF "l2vpn-evpn/network/rd-as2[", BGP_MODEL_EVPN_ROUTER_MAC_GROUP);
	refused_as("rule: the broadcast router-mac of EVPN",
		   BGP(AF(EVPN_AS2(P4) ",\"label\":10,\"router-mac\":\"ff:ff:ff:ff:ff:ff\"}]}}")),
		   BASE_AF "l2vpn-evpn/network/rd-as2[", BGP_MODEL_EVPN_ROUTER_MAC_GROUP);
	accepted("rule: an aggregate of a link-local prefix, as classic",
		 BGP(AF("\"ipv6-unicast\":{\"aggregate\":[{\"prefix\":\"fe80::/64\"}]}")));
	refused("rule: an aggregate of an IPv4 host route",
		BGP(AF("\"ipv4-unicast\":{\"aggregate\":[{\"prefix\":\"192.0.2.1/32\"}]}")),
		BASE_AF "ipv4-unicast/aggregate[prefix='192.0.2.1/32']: " BGP_MODEL_AGGREGATE_HOST);
	refused("rule: an aggregate of an IPv6 host route in a view",
		TOP(VIEW(AF("\"ipv6-unicast\":{\"aggregate\":[{\"prefix\":\"2001:db8::1/128\"}]}"))),
		"view v1: " VIEW_AF
		"ipv6-unicast/aggregate[prefix='2001:db8::1/128']: " BGP_MODEL_AGGREGATE_HOST);
	accepted("rule: an aggregate one bit shorter than a host route",
		 BGP(AF("\"ipv4-unicast\":{\"aggregate\":[{\"prefix\":\"192.0.2.0/31\"}]}")));
	/* the length of the address in bytes is no host route (prefix_blen() is bytes) */
	accepted("rule: an IPv4 aggregate of length 4",
		 BGP(AF("\"ipv4-unicast\":{\"aggregate\":[{\"prefix\":\"16.0.0.0/4\"}]}")));
	accepted("rule: an IPv6 aggregate of length 16 in a view",
		 TOP(VIEW(AF("\"ipv6-unicast\":{\"aggregate\":[{\"prefix\":\"2001::/16\"}]}"))));
	refused("rule: table-direct of the main table",
		BGP(AF("\"ipv4-unicast\":{\"redistribute-table-direct\":[{\"table-id\":254}]}")),
		BASE_AF
		"ipv4-unicast/redistribute-table-direct[table-id='254']: table-direct cannot take routing table 254");
	refused("rule: table-direct of the local table in IPv6",
		BGP(AF("\"ipv6-unicast\":{\"redistribute-table-direct\":[{\"table-id\":255}]}")),
		BASE_AF
		"ipv6-unicast/redistribute-table-direct[table-id='255']: table-direct cannot take routing table 255");
	accepted("rule: table-direct of table 253",
		 BGP(AF("\"ipv4-unicast\":{\"redistribute-table-direct\":[{\"table-id\":253}]}")));
	refused("rule: label-index 0",
		BGP(AF("\"ipv4-labeled-unicast\":{\"network\":[{" P4 ",\"label-index\":0}]}")),
		BASE_AF
		"ipv4-labeled-unicast/network[prefix='192.0.2.0/24']: " BGP_MODEL_LABEL_INDEX_ZERO);
	accepted("rule: label-index 1",
		 BGP(AF("\"ipv4-labeled-unicast\":{\"network\":[{" P4 ",\"label-index\":1}]}")));
	/* bgpd keeps an install-interface in IFNAMSIZ bytes, the kernel names no longer one */
	refused("rule: an install-interface of 16 characters",
		BGP(AF("\"ipv4-flowspec\":{\"install-interface\":[\"eth1\",\"abcdefghijklmno_x\"]}")),
		BASE_AF "ipv4-flowspec/install-interface[.='abcdefghijklmno_x']: "
			"an interface name has 1 to 15 characters");
	refused("rule: an empty install-interface",
		BGP(AF("\"ipv6-flowspec\":{\"install-interface\":[\"\"]}")),
		BASE_AF "ipv6-flowspec/install-interface[.='']: "
			"an interface name has 1 to 15 characters");
	accepted("rule: an install-interface of 15 characters",
		 BGP(AF("\"ipv4-flowspec\":{\"install-interface\":[\"abcdefghijklmno\"]}")));
}

#define TENANT_BGP "/frr-vrf:vrf[name='t1']/frr-bgp:bgp/"

/* Whether af is one of the labeled unicast families. */
static bool is_labeled(enum bgp_model_af af)
{
	return af == BGP_MODEL_AF_IPV4_LABELED_UNICAST || af == BGP_MODEL_AF_IPV6_LABELED_UNICAST;
}

/* Whether af is one of the families a view has and a tenant takes: af-unicast-common less labeled unicast. */
static bool is_of_every_kind(enum bgp_model_af af)
{
	return af < BGP_MODEL_AF_IPV4_VPN && !is_labeled(af);
}

/*
 * Labeled unicast is of vrf default alone:
 * every node bgpd builds there in vrf default is refused in a view
 * and in a tenant as not of the family, by the node the refusal names.
 */
static void labeled_cases(void)
{
	char json[1024], node[512], below[256], errmsg[1024], whole[1280];
	bool ok = true, of_kind = true;
	enum bgp_model_af af;
	size_t i, places = 0;

	for (af = 0; af < BGP_MODEL_AF_COUNT; af++)
		if (bgp_model_af_of_kind(af, BGP_MODEL_AF_IN_VIEW) != is_of_every_kind(af) ||
		    bgp_model_af_of_kind(af, BGP_MODEL_AF_IN_TENANT) != is_of_every_kind(af) ||
		    !bgp_model_af_of_kind(af, BGP_MODEL_AF_IN_BASE)) {
			printf("%s: of the wrong kinds\n", bgp_model_af_name(af));
			of_kind = false;
		}
	check("labeled unicast: labeled unicast and the families of vrf default only are not of a view and a tenant, every family of default",
	      of_kind && bgp_model_af_of_kind(BGP_MODEL_AF_COUNT, BGP_MODEL_AF_IN_VIEW));

	for (i = 0; i < array_size(built_leaves); i++) {
		if (built_leaves[i].list)
			snprintfrr(below, sizeof(below), "%s[", built_leaves[i].list);
		else
			first_node(built_leaves[i].path, below, sizeof(below));
		for (af = 0; af < BGP_MODEL_AF_COUNT; af++) {
			const char *fam = bgp_model_af_name(af);
			const char *data = built_leaves[i].data;

			if (!is_labeled(af) || !has_row_in(bgp_model_af_built, built_leaves[i].path,
							   af, BGP_MODEL_AF_IN_BASE))
				continue;
			if (!strncmp(fam, "ipv6", 4) && built_leaves[i].data6)
				data = built_leaves[i].data6;
			places++;
			snprintfrr(json, sizeof(json), TOP(VIEW(AF("\"%s\":{%s}"))), fam, data);
			snprintfrr(node, sizeof(node), "view v1: " VIEW_AF "%s/%s", fam, below);
			if (rules_on(with_policies(json, whole, sizeof(whole)), errmsg,
				     sizeof(errmsg)) != NB_ERR_VALIDATION ||
			    !strstr(errmsg, node) || !strstr(errmsg, BGP_MODEL_NOT_OF_FAMILY)) {
				printf("%s in %s of a view: %s\n", built_leaves[i].path, fam,
				       errmsg);
				ok = false;
			}
			snprintfrr(json, sizeof(json), TENANT(AF("\"%s\":{%s}")), fam, data);
			snprintfrr(node, sizeof(node), TENANT_AF "%s/%s", fam, below);
			if (rules_on(with_policies(json, whole, sizeof(whole)), errmsg,
				     sizeof(errmsg)) != NB_ERR_VALIDATION ||
			    !strstr(errmsg, node) || !strstr(errmsg, BGP_MODEL_NOT_OF_FAMILY)) {
				printf("%s in %s of a tenant: %s\n", built_leaves[i].path, fam,
				       errmsg);
				ok = false;
			}
		}
	}
	check("labeled unicast: every node built in labeled unicast of default is not of the family in a view and a tenant",
	      ok && places > 0);

	refused("labeled unicast: a network of IPv4 labeled unicast in a view",
		TOP(VIEW(AF("\"ipv4-labeled-unicast\":{\"network\":[{" P4 "}]}"))),
		"view v1: " VIEW_AF
		"ipv4-labeled-unicast/network[prefix='192.0.2.0/24']: " BGP_MODEL_NOT_OF_FAMILY);
	refused("labeled unicast: maximum-paths of IPv6 labeled unicast in a view",
		TOP(VIEW(AF("\"ipv6-labeled-unicast\":{\"maximum-paths\":{\"ebgp\":2}}"))),
		"view v1: " VIEW_AF
		"ipv6-labeled-unicast/maximum-paths/ebgp: " BGP_MODEL_NOT_OF_FAMILY);
	refused("labeled unicast: an aggregate of IPv6 labeled unicast in a tenant",
		TENANT(AF("\"ipv6-labeled-unicast\":{\"aggregate\":[{" P6 "}]}")),
		TENANT_AF
		"ipv6-labeled-unicast/aggregate[prefix='2001:db8::/64']: " BGP_MODEL_NOT_OF_FAMILY);
	accepted("labeled unicast: a network of IPv4 labeled unicast in vrf default",
		 BGP(AF("\"ipv4-labeled-unicast\":{\"network\":[{" P4 "}]}")));
	accepted("labeled unicast: a network of IPv4 multicast in a view",
		 TOP(VIEW(AF("\"ipv4-multicast\":{\"network\":[{" P4 "}]}"))));
}

/*
 * The BGP of a tenant: a vrf without BGP, or with
 * the node empty, is taken; its families are refused by their tables.
 * Its instance leaves are built (tenant_instance_cases()).
 */
static void tenant_cases(void)
{
	accepted("tenant: a vrf without BGP", "{\"frr-vrf:vrf\":[{\"name\":\"t1\"}]}");
	accepted("tenant: a vrf with an empty BGP", TENANT(""));
	accepted("tenant: vrf default beside a vrf without BGP",
		 "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"
		 "\"autonomous-system\":65001}},{\"name\":\"t1\"}]}");
	/*
	 * the families keep the texts of their tables, refused before the
	 * other leaves (vpn-leaking stays not built)
	 */
	refused("tenant: a tenant's family is refused by its table before its other leaves",
		TENANT_RUNS(AF("\"ipv4-unicast\":{\"vpn-leaking\":{\"export-srv6-sid\":\"auto\"}}")),
		TENANT_AF "ipv4-unicast/vpn-leaking/export-srv6-sid: " BGP_MODEL_NOT_BUILT);
}

/* The vrf t1 with its vrf leaf and body as its BGP. */
#define TENANT_IN(vrf, body)                                                                      \
	"{\"frr-vrf:vrf\":[{\"name\":\"t1\",\"type\":\"tenant\",\"linux-vrf\":\"" vrf "\","       \
	"\"frr-bgp:bgp\":{" body "}}]}"
/* vrf default with base as its BGP and the vrf t1 with body as its BGP. */
#define WITH_BASE(base, body)                                                                     \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{" base      \
	"}},{\"name\":\"t1\",\"type\":\"tenant\",\"frr-bgp:bgp\":{" body "}}]}"
/* WITH_BASE() with all-instances. */
#define WITH_BASE_ALL(all, base, body)                                                            \
	"{\"frr-bgp:bgp\":{\"all-instances\":{" all "}},\"frr-vrf:vrf\":["                        \
	"{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{" base                        \
	"}},{\"name\":\"t1\",\"type\":\"tenant\",\"frr-bgp:bgp\":{" body "}}]}"
#define TENANT_AS "\"autonomous-system\":65001"

/*
 * The instance leaves of a tenant are built. What stays refused
 * of the BGP of a tenant, and the rules of its identity and of its AS.
 */
static void tenant_instance_cases(void)
{
	accepted("tenant instance: a tenant with only autonomous-system", TENANT(TENANT_AS));
	accepted("tenant instance: a tenant leaf written itself with its default value",
		 TENANT(TENANT_AS ",\"neighbor-defaults\":{\"admin-state\":\"enable\"}"));
	accepted("tenant instance: a tenant without an AS takes the one of vrf default",
		 WITH_BASE("\"autonomous-system\":65001", "\"router-id\":\"192.0.2.1\""));
	refused("tenant instance: a tenant without an AS and no vrf default",
		TENANT("\"router-id\":\"192.0.2.1\""), "vrf t1: " BGP_MODEL_TENANT_NO_AS);
	refused("tenant instance: a tenant without an AS beside vrf default without one",
		WITH_BASE("\"router-id\":\"192.0.2.2\"", "\"router-id\":\"192.0.2.1\""),
		"vrf default: " BGP_MODEL_DEFAULT_NO_AS);
	refused("tenant instance: a tenant without an AS beside vrf default without BGP",
		"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"},{\"name\":\"t1\",\"type\":\"tenant\",\"frr-bgp:bgp\":{\"router-id\":\"192.0.2.1\"}}]}",
		"vrf t1: " BGP_MODEL_TENANT_NO_AS);
	/* a tenant's neighbors and groups are built */
	accepted("tenant neighbor: a neighbor of a tenant is built",
		 TENANT(TENANT_AS
			",\"neighbor\":[{\"address\":\"192.0.2.9\",\"remote-as\":65009}]"));
	accepted("tenant neighbor: a group of a tenant is built",
		 TENANT(TENANT_AS ",\"group\":[{\"name\":\"PG\"}]"));
	refused("tenant instance: router-id 0.0.0.0 of a tenant",
		TENANT(TENANT_AS ",\"router-id\":\"0.0.0.0\""),
		"vrf t1: router-id 0.0.0.0 is no BGP identifier: remove router-id to let zebra choose one");
	refused("tenant instance: a wait of a tenant above the delay it takes from all instances",
		WITH_BASE_ALL("\"update-delay\":{\"maximum-delay\":10}",
			      "\"autonomous-system\":65001",
			      "\"update-delay\":{\"establish-wait\":20}"),
		"vrf t1: %Failed: update-delay less than the establish-wait!");
	accepted("tenant instance: a wait of a tenant below the delay it takes from all instances",
		 WITH_BASE_ALL("\"update-delay\":{\"maximum-delay\":30}",
			       "\"autonomous-system\":65001",
			       "\"update-delay\":{\"establish-wait\":20}"));
	accepted("tenant instance: a vrf named base, with BGP",
		 "{\"frr-vrf:vrf\":[{\"name\":\"base\",\"type\":\"tenant\",\"frr-bgp:bgp\":{" TENANT_AS
		 "}}]}");
	accepted("tenant instance: a VRF named base", TENANT_IN("base", TENANT_AS));

	/* the default VRF is vrf default's alone: the YANG refuses it, no rule reads zebra */
	yang_refused("tenant instance: the VRF of a tenant is the default VRF by its vrf leaf",
		     TENANT_IN("default", TENANT_AS),
		     "The default VRF is the vrf named 'default'.");
	yang_refused("tenant instance: vrf default with a vrf leaf",
		     "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"linux-vrf\":\"d1\"}]}",
		     "The vrf named 'default' is the default VRF and takes no linux-vrf.");
	accepted("tenant instance: vrf default by its name",
		 "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{" TENANT_AS
		 "}}]}");
	accepted("tenant instance: a VRF named core", TENANT_IN("core", TENANT_AS));
}

/*
 * The families of a tenant are taken with the rules of the families of
 * vrf default, by the path of the tenant's node; its vpn-leaking
 * is not built. Refused before the rule of its AS:
 * the tenant below has none and no vrf default gives one. The families
 * of vrf default only are refused in a tenant as not of the family.
 */
static void tenant_family_cases(void)
{
	refused("tenant family: dampening suppress below reuse in a tenant",
		TENANT(AF(
			"\"ipv4-multicast\":{\"dampening\":{\"enabled\":true,\"half-life\":5,\"reuse-threshold\":800,\"suppress-threshold\":700,\"max-suppress-time\":20}}")),
		TENANT_AF
		"ipv4-multicast/dampening: suppress-threshold 700 is below reuse-threshold 800");
	refused("tenant family: an aggregate of an IPv4 host route in a tenant",
		TENANT(AF("\"ipv4-unicast\":{\"aggregate\":[{\"prefix\":\"192.0.2.1/32\"}]}")),
		TENANT_AF
		"ipv4-unicast/aggregate[prefix='192.0.2.1/32']: " BGP_MODEL_AGGREGATE_HOST);
	refused("tenant family: an IPv6 link-local network in a tenant",
		TENANT(AF("\"ipv6-unicast\":{\"network\":[{\"prefix\":\"fe80::/64\"}]}")),
		TENANT_AF "ipv6-unicast/network[prefix='fe80::/64']: " BGP_MODEL_PREFIX_LINK_LOCAL);
	refused("tenant family: table-direct of the main table in a tenant",
		TENANT(AF("\"ipv4-unicast\":{\"redistribute-table-direct\":[{\"table-id\":254}]}")),
		TENANT_AF
		"ipv4-unicast/redistribute-table-direct[table-id='254']: table-direct cannot take routing table 254");
	refused("tenant family: export-srv6-sid of a tenant is not built",
		TENANT(AF("\"ipv6-unicast\":{\"vpn-leaking\":{\"export-srv6-sid\":\"auto\"}}")),
		TENANT_AF "ipv6-unicast/vpn-leaking/export-srv6-sid: " BGP_MODEL_NOT_BUILT);
	refused("tenant family: a family of a tenant without an AS, taken by its table, then the rule of its AS",
		TENANT(AF("\"ipv4-unicast\":{\"network\":[{" P4 "}]}")),
		"vrf t1: " BGP_MODEL_TENANT_NO_AS);
	accepted("tenant family: a tenant without an AS of its own redistributes with the AS of vrf default",
		 WITH_BASE("\"autonomous-system\":65001",
			   AF("\"ipv4-unicast\":{\"redistribute-table-direct\":[{\"table-id\":2000}]}")));
}

/*
 * The vrfs BLUE (VRF b1), default and zz, written in the order the
 * strings give them. The vrf list is not ordered-by user: libyang keeps
 * it sorted by name, so every tree of them has BLUE, default, zz.
 */
#define VRF_BLUE(body)                                                                            \
	"{\"name\":\"BLUE\",\"type\":\"tenant\",\"linux-vrf\":\"b1\",\"frr-bgp:bgp\":{" body "}}"
#define VRF_DEFAULT_ENTRY(body)                                                                   \
	"{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{" body "}}"
#define VRF_ZZ(body)  "{\"name\":\"zz\",\"type\":\"tenant\",\"frr-bgp:bgp\":{" body "}}"
#define VRFS(a, b, c) "{\"frr-vrf:vrf\":[" a "," b "," c "]}"
#define EXPORT_RD                                                                                 \
	"\"address-family\":{\"ipv4-unicast\":{\"vpn-leaking\":{\"export-route-distinguisher\":"  \
	"{\"as2\":{\"administrator\":65001,\"assigned-number\":9}}}}}"

/* The names of the vrfs the walk of json gives, one after the other, in names. */
static void walk_names(const char *json, char *names, size_t size)
{
	struct lyd_node *tree = tree_of(json);
	const struct lyd_node *vrf;

	names[0] = '\0';
	for (vrf = bgp_model_tenant_next_bgp(tree, NULL); vrf;
	     vrf = bgp_model_tenant_next_bgp(tree, vrf)) {
		strlcat(names, yang_dnode_get_string(vrf, "name"), size);
		strlcat(names, " ", size);
	}
	lyd_free_all(tree);
}

/*
 * The BGP of vrf default: it runs with an AS of its own, the families
 * of default only are refused in every other vrf entry, and every walk over
 * the vrfs takes default first, although the tree has BLUE before it,
 * then the others by name, whatever order the input writes them in.
 */
static void l3vpn_default_cases(void)
{
	char names[256];

	refused("default: vrf default with BGP and no AS",
		"{\"frr-vrf:vrf\":[" VRF_DEFAULT_ENTRY("\"router-id\":\"192.0.2.1\"") "]}",
		"vrf default: " BGP_MODEL_DEFAULT_NO_AS);
	accepted("default: vrf default without BGP, a tenant with its own AS",
		 "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"}," VRF_ZZ(
			 TENANT_AS) "]}");
	not_of_family("default: a VPN family in a tenant",
		      TENANT_RUNS(AF("\"ipv4-vpn\":{\"retain-all-vpn-routes\":false}")),
		      TENANT_AF "ipv4-vpn/retain-all-vpn-routes");
	not_of_family("default: a flowspec family in a tenant",
		      TENANT_RUNS(AF("\"ipv6-flowspec\":{\"install-interface\":[\"eth0\"]}")),
		      TENANT_AF "ipv6-flowspec/install-interface");
	not_of_family("default: the link-state family in a tenant",
		      TENANT_RUNS(AF(
			      "\"link-state\":{\"distribute-fabric-topology\":{\"enabled\":true}}")),
		      TENANT_AF "link-state/distribute-fabric-topology/enabled");
	not_of_family("default: the SRv6 SID of the global table in a tenant",
		      TENANT_RUNS(AF(
			      "\"ipv4-unicast\":{\"srv6-sid-export\":{\"behavior-dt46\":true}}")),
		      TENANT_AF "ipv4-unicast/srv6-sid-export/behavior-dt46");
	not_of_family(
		"default: a VPN family of a neighbor of a tenant",
		TENANT_RUNS(
			"\"neighbor\":[{\"address\":\"192.0.2.9\",\"remote-as\":65009,\"address-family\":{\"ipv4-vpn\":{\"admin-state\":\"enable\"}}}]"),
		"vrf[name='t1']/frr-bgp:bgp/neighbor[address='192.0.2.9']/address-family/ipv4-vpn/admin-state");
	not_of_family(
		"default: the EVPN family of neighbor-defaults of a tenant",
		TENANT_RUNS(
			"\"neighbor-defaults\":{\"address-family\":{\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}"),
		"vrf[name='t1']/frr-bgp:bgp/neighbor-defaults/address-family/l2vpn-evpn/admin-state");
	accepted("default: a VPN family of a neighbor of vrf default",
		 BGP("\"neighbor\":[{\"address\":\"192.0.2.9\",\"remote-as\":65009,\"address-family\":{\"ipv4-vpn\":{\"admin-state\":\"enable\"}}}]"));

	walk_names(VRFS(VRF_BLUE(TENANT_AS), VRF_DEFAULT_ENTRY(TENANT_AS), VRF_ZZ(TENANT_AS)),
		   names, sizeof(names));
	printf("walk of BLUE, default, zz: %s\n", names);
	check("default: the walk takes default first before BLUE and zz",
	      !strcmp(names, "default BLUE zz "));
	walk_names(VRFS(VRF_ZZ(TENANT_AS), VRF_BLUE(TENANT_AS), VRF_DEFAULT_ENTRY(TENANT_AS)),
		   names, sizeof(names));
	printf("walk of zz, BLUE, default: %s\n", names);
	check("default: the walk takes default first and the tenants by name, zz and BLUE written first",
	      !strcmp(names, "default BLUE zz "));
	walk_names(VRFS(VRF_ZZ(TENANT_AS), VRF_BLUE(TENANT_AS),
			"{\"name\":\"default\",\"type\":\"shared\"}"),
		   names, sizeof(names));
	check("default: the walk has no default without its BGP", !strcmp(names, "BLUE zz "));

	/* a refusal across instances names default first, BLUE before it in the tree or not */
	refused("default: one export RD in BLUE and default, BLUE before default in the tree",
		VRFS(VRF_BLUE(TENANT_AS "," EXPORT_RD), VRF_DEFAULT_ENTRY(TENANT_AS "," EXPORT_RD),
		     VRF_ZZ(TENANT_AS)),
		"export-route-distinguisher as2 65001:9 is in vrf default and in vrf BLUE: " BGP_MODEL_VPN_SHARED_RD);
	refused("default: one export RD in zz and default, default written last",
		VRFS(VRF_ZZ(TENANT_AS "," EXPORT_RD), VRF_BLUE(TENANT_AS),
		     VRF_DEFAULT_ENTRY(TENANT_AS "," EXPORT_RD)),
		"export-route-distinguisher as2 65001:9 is in vrf default and in vrf zz: " BGP_MODEL_VPN_SHARED_RD);
	/* a tenant's leaking needs default's AS, read although default is behind it in the tree */
	accepted("default: a tenant leaks with vrf default behind it in the tree",
		 VRFS(VRF_ZZ(TENANT_AS), VRF_BLUE(EXPORT_RD), VRF_DEFAULT_ENTRY(TENANT_AS)));
}

/* Whether the xpath of kind and name in tree is the one of node, and node's kind is kind. */
static bool round_trip(const struct lyd_node *tree, const struct lyd_node *node, unsigned int kind,
		       const char *name)
{
	char xpath[XPATH_MAXLEN];

	if (bgp_model_instance_kind(node) != kind) {
		printf("%s: kind %u, not %u\n", name ? name : "(none)",
		       bgp_model_instance_kind(node), kind);
		return false;
	}
	if (bgp_model_instance_xpath(kind, name, tree, xpath, sizeof(xpath)) ||
	    yang_dnode_get(tree, xpath) != node) {
		printf("%s: xpath %s is not the node\n", name ? name : "(none)", xpath);
		return false;
	}
	return true;
}

/* Whether the xpath of kind and name in tree is want (NULL: none, -1). */
static bool xpath_is(const struct lyd_node *tree, unsigned int kind, const char *name,
		     const char *want)
{
	char xpath[XPATH_MAXLEN];
	int ret = bgp_model_instance_xpath(kind, name, tree, xpath, sizeof(xpath));

	if (!want ? ret == -1 : ret == 0 && !strcmp(xpath, want))
		return true;
	printf("%u %s: %d %s where %s was due\n", kind, name, ret, ret ? "" : xpath,
	       want ? want : "none");
	return false;
}

/*
 * The kind of an instance node and the xpath of a kind and a name are each
 * other's inverse: of every instance of a tree, the xpath of its kind and
 * name (the VRF of a tenant, the name of a view) is its node.
 */
static void instance_xpath_cases(void)
{
	struct lyd_node *tree = tree_of(
		"{\"frr-bgp:bgp\":{\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010},{\"name\":\"west'1\",\"autonomous-system\":65011}]},\"frr-vrf:vrf\":[" VRF_ZZ(
			TENANT_AS) "," VRF_BLUE(TENANT_AS) "," VRF_DEFAULT_ENTRY(TENANT_AS) "]}");
	const char *list = "/frr-vrf:vrf";
	const struct lyd_node *node;
	bool ok = true;

	node = yang_dnode_getf(tree, "%s[name='default']/frr-bgp:bgp", list);
	ok = node && round_trip(tree, node, BGP_MODEL_AF_IN_BASE, NULL) && ok;
	node = yang_dnode_getf(tree, "%s[name='BLUE']/frr-bgp:bgp", list);
	ok = node && round_trip(tree, node, BGP_MODEL_AF_IN_TENANT, "b1") && ok;
	node = yang_dnode_getf(tree, "%s[name='zz']/frr-bgp:bgp", list);
	ok = node && round_trip(tree, node, BGP_MODEL_AF_IN_TENANT, "zz") && ok;
	node = yang_dnode_get(tree, "/frr-bgp:bgp/view[name='v1']");
	ok = node && round_trip(tree, node, BGP_MODEL_AF_IN_VIEW, "v1") && ok;
	check("xpath: the kind and the xpath of every instance are each other's inverse", ok);

	ok = xpath_is(tree, BGP_MODEL_AF_IN_TENANT, "default", BGP_MODEL_BASE);
	ok = xpath_is(NULL, BGP_MODEL_AF_IN_TENANT, "default", BGP_MODEL_BASE) && ok;
	ok = xpath_is(NULL, BGP_MODEL_AF_IN_BASE, NULL, BGP_MODEL_BASE) && ok;
	check("xpath: the VRF default is vrf default, also in an empty tree", ok);
	ok = xpath_is(tree, BGP_MODEL_AF_IN_TENANT, "c1", "/frr-vrf:vrf[name='c1']/frr-bgp:bgp");
	ok = xpath_is(tree, BGP_MODEL_AF_IN_VIEW, "v2", "/frr-bgp:bgp/view[name='v2']") && ok;
	check("xpath: an instance the tree has not is a vrf of its VRF's name or a view", ok);
	check("xpath: the name of a vrf of another VRF is taken",
	      xpath_is(tree, BGP_MODEL_AF_IN_TENANT, "BLUE", NULL));
	check("xpath: no kind of none of the three",
	      xpath_is(tree, BGP_MODEL_AF_IN_ALL, "v1", NULL));

	node = yang_dnode_get(tree, "/frr-bgp:bgp/view[name=\"west'1\"]");
	ok = node && round_trip(tree, node, BGP_MODEL_AF_IN_VIEW, "west'1");
	ok = xpath_is(tree, BGP_MODEL_AF_IN_VIEW, "west'1", "/frr-bgp:bgp/view[name=\"west'1\"]") &&
	     ok;
	check("xpath: a view name with a quote is written in the other quote", ok);
	check("xpath: a name with both quotes cannot be written",
	      xpath_is(tree, BGP_MODEL_AF_IN_VIEW, "a'b\"c", NULL));
	ok = xpath_is(tree, BGP_MODEL_AF_IN_TENANT, "_blue", NULL);
	ok = xpath_is(NULL, BGP_MODEL_AF_IN_TENANT, "_blue", NULL) && ok;
	ok = xpath_is(tree, BGP_MODEL_AF_IN_VIEW, "a b", NULL) && ok;
	check("xpath: a name the type of its key refuses has no xpath", ok);
	lyd_free_all(tree);
}

/* vrf default of the given type, with its AS and body */
#define BGP_TYPED(type, body)                                                                     \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"" type "\",\"frr-bgp:bgp\":{"         \
	"\"autonomous-system\":65001," body "}}]}"
#define VPN4_WRITTEN AF("\"ipv4-vpn\":{\"retain-all-vpn-routes\":false}")
#define VPN6_WRITTEN AF("\"ipv6-vpn\":{\"retain-all-vpn-routes\":false}")
#define EVPN_WRITTEN                                                                              \
	AF("\"l2vpn-evpn\":{\"network\":{\"rd-as2\":[{\"administrator\":65000,"                   \
	   "\"assigned-number\":7,\"ethernet-tag\":0,\"prefix\":\"192.0.2.0/24\",\"label\":10}]}}")

/*
 * The VPN families and EVPN, written in the instance, are of a vrf of type
 * underlay or shared; the families free in every type of vrf default
 * (labeled unicast, flowspec, link state) have no type rule.
 */
static void type_cases(void)
{
	refused_as("type: ipv4-vpn of a plain vrf default", BGP_TYPED("plain", VPN4_WRITTEN),
		   BASE_AF "ipv4-vpn/retain-all-vpn-routes", BGP_MODEL_TYPE_UNDERLAY);
	refused_as("type: ipv6-vpn of a tenant vrf default", BGP_TYPED("tenant", VPN6_WRITTEN),
		   BASE_AF "ipv6-vpn/retain-all-vpn-routes", BGP_MODEL_TYPE_UNDERLAY);
	accepted("type: ipv4-vpn of an underlay vrf default", BGP_TYPED("underlay", VPN4_WRITTEN));
	accepted("type: ipv6-vpn of a shared vrf default", BGP_TYPED("shared", VPN6_WRITTEN));
	refused_as("type: EVPN of a plain vrf default without a domain",
		   BGP_TYPED("plain", EVPN_WRITTEN), BASE_AF "l2vpn-evpn/network/rd-as2",
		   BGP_MODEL_TYPE_UNDERLAY);
	accepted("type: EVPN of an underlay vrf default without a domain",
		 BGP_TYPED("underlay", EVPN_WRITTEN));
	accepted("type: an empty VPN family is no family written",
		 BGP_TYPED("plain", AF("\"ipv4-vpn\":{}")));
	accepted("type: labeled unicast, flowspec and link state of a plain vrf default",
		 BGP_TYPED("plain", AF("\"ipv4-labeled-unicast\":{\"network\":[{" P4
				       "}]},\"ipv4-flowspec\":{"
				       "\"install-interface\":[\"eth0\"]},\"link-state\":{"
				       "\"distribute-fabric-topology\":{\"enabled\":true}}")));
	not_of_family("type: the rule of the families comes first, ipv4-vpn of a plain tenant",
		      "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"
		      "\"autonomous-system\":65001}},{\"name\":\"t1\",\"frr-bgp:bgp\":{"
		      "\"autonomous-system\":65001," VPN4_WRITTEN "}}]}",
		      TENANT_AF "ipv4-vpn/retain-all-vpn-routes");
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
	walk_cases();
	host_bit_cases();
	built_cases();
	damp_rule_cases();
	label_mode_cases();
	list_rule_cases();
	labeled_cases();
	tenant_cases();
	tenant_instance_cases();
	tenant_family_cases();
	l3vpn_default_cases();
	instance_xpath_cases();
	type_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
