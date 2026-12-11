// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of the VPN leaking of the BGP model as mgmtd and bgpd check
 * them (bgpd/bgp_model_rules.c), on trees of the real schema:
 * - the helpers that read the tree: an RD by its case (as2 65000:7 and as4
 *   65000:7 are two RDs), export-label a number or auto, a route target set;
 * - export-to-vpn needs an RD, a route
 *   target and a label, in that order; import-from-vpn needs a route
 *   target; what is written without the switch is taken;
 * - the leaking of a tenant needs the BGP of l3vpn default with its AS;
 *   l3vpn default runs only with its AS;
 * - a view has no leaking (not of the family);
 * - an RD is used by one instance at most, its two families may share
 *   it, the cases are compared as typed;
 * - a manual label is used by one instance at most, its two families
 *   may share it, auto is no label of its own;
 * - the import between instances (import-from-instance): the
 *   helpers (the VRF an entry names, by the service; the key of an
 *   instance; whether an instance is imported); another instance, with
 *   BGP; no leaking with the VPN table in a family that imports or is
 *   imported, a pure importer writes no RD or export route target either;
 *   a source writes its RD; an RD used once, over a source's RD; the AS
 *   rule of the leaking and the rule that a view has none, for an entry;
 * - evpn-route-next-hop of an entry, its own over the family's
 *   over the default, every cell of the two layers; the family's alone, as
 *   an import by route target reads it; written in an importer, in a
 *   family that imports by route target and in a family that imports
 *   nothing, not in a view.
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
#include "vrf.h"
#include "vty.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgp_model.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

static int failed;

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

static int rules_on(const char *json, char *errmsg, size_t size)
{
	struct lyd_node *dnode = parsed(json);
	struct nb_config *config;
	int ret;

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

static void accepted(const char *name, const char *json)
{
	char errmsg[1024];
	bool ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_OK;

	if (!ok)
		printf("refused: %s\n", errmsg);
	check(name, ok);
}

static void refused(const char *name, const char *json, const char *want)
{
	char errmsg[1024];
	bool ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION &&
		  !strcmp(errmsg, want);

	if (!ok)
		printf("got '%s' where '%s' was due\n", errmsg, want);
	check(name, ok);
}

/* /frr-bgp:bgp with body: the views and all-instances. */
#define TOP(body) "\"frr-bgp:bgp\":{" body "}"
/* The l3vpn name with an AS of its own and body as its BGP. */
#define T(name, body)                                                                             \
	"{\"name\":\"" name "\",\"frr-bgp:bgp\":{\"autonomous-system\":65001" body "}}"
#define TENANTS(list) "\"frr-services:services\":{\"l3vpn\":[" list "]}"
#define TREE(a)	      "{" a "}"
#define TREE2(a, b)   "{" a "," b "}"
/* The entry of l3vpn default with its AS and body, an element of TENANTS(). */
#define BASE(body) T("default", body)
/* ,"address-family":{"ipv4-unicast":{"vpn-leaking":{body}}} */
#define V4(body) ",\"address-family\":{\"ipv4-unicast\":{\"vpn-leaking\":{" body "}}}"
#define V6(body) ",\"address-family\":{\"ipv6-unicast\":{\"vpn-leaking\":{" body "}}}"
#define V46(b4, b6)                                                                               \
	",\"address-family\":{\"ipv4-unicast\":{\"vpn-leaking\":{" b4 "}},"                       \
	"\"ipv6-unicast\":{\"vpn-leaking\":{" b6 "}}}"

#define RD(kind, admin, number)                                                                   \
	"\"export-route-distinguisher\":{\"" kind "\":{\"administrator\":" admin                  \
	",\"assigned-number\":" number "}}"
#define RT(dir)	     "\"" dir "-route-target\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":1}]}"
#define LABEL(value) "\"export-label\":" value
#define EXPORT	     "\"export-to-vpn\":true"
#define IMPORT	     "\"import-from-vpn\":true"
/* everything an export needs, with the RD as2 65001:number and label */
#define EXPORT_ALL(number, label)                                                                 \
	EXPORT "," RD("as2", "65001", number) "," RT("export") "," LABEL(label)

#define BASE_V4                                                                                   \
	"/frr-services:services/l3vpn[name='default']/frr-bgp:bgp/address-family/ipv4-unicast/vpn-leaking: "
#define T1_V4                                                                                     \
	"/frr-services:services/l3vpn[name='t1']/frr-bgp:bgp/address-family/ipv4-unicast/vpn-leaking: "
#define T1_V6                                                                                     \
	"/frr-services:services/l3vpn[name='t1']/frr-bgp:bgp/address-family/ipv6-unicast/vpn-leaking: "

/* The helpers on the vpn-leaking container of the IPv4 unicast of l3vpn default of json. */
static const struct lyd_node *vpn_of(struct lyd_node *tree)
{
	return yang_dnode_get(
		tree,
		"/frr-services:services/l3vpn[name='default']/frr-bgp:bgp/address-family/ipv4-unicast/vpn-leaking");
}

static void helper_cases(void)
{
	struct lyd_node *one, *other;
	struct bgp_model_rd rd1 = {}, rd2 = {};
	bool label_auto = false;
	uint32_t label = 0;
	bool ok;

	one = parsed(TREE(TENANTS(BASE(V4(RD("as2", "65000", "7"))))));
	other = parsed(TREE(TENANTS(BASE(V4(RD("as4", "65000", "7"))))));
	ok = one && other && bgp_model_vpn_rd(vpn_of(one), &rd1) &&
	     bgp_model_vpn_rd(vpn_of(other), &rd2) && rd1.type == BGP_MODEL_RD_AS2 &&
	     rd2.type == BGP_MODEL_RD_AS4 && rd1.admin == 65000 && rd2.admin == 65000 &&
	     rd1.number == 7 && rd2.number == 7;
	check("helper: as2 65000:7 and as4 65000:7 are read as their own types", ok);
	lyd_free_all(one);
	lyd_free_all(other);

	one = parsed(TREE(TENANTS(BASE(V4(RD("ipv4", "\"192.0.2.1\"", "7"))))));
	ok = one && bgp_model_vpn_rd(vpn_of(one), &rd1) && rd1.type == BGP_MODEL_RD_IPV4 &&
	     rd1.admin == htonl(0xc0000201) && rd1.number == 7;
	check("helper: an ipv4 RD keeps its address in network byte order", ok);
	lyd_free_all(one);

	one = parsed(TREE(TENANTS(BASE(V4(EXPORT)))));
	check("helper: no RD written is none",
	      one && vpn_of(one) && !bgp_model_vpn_rd(vpn_of(one), &rd1) &&
		      !bgp_model_vpn_label(vpn_of(one), &label_auto, &label) &&
		      !bgp_model_vpn_has_rt(vpn_of(one), "export-route-target"));
	lyd_free_all(one);

	one = parsed(TREE(TENANTS(BASE(V4(LABEL("\"auto\""))))));
	other = parsed(TREE(TENANTS(BASE(V4(LABEL("200") "," RT("import"))))));
	ok = one && other && bgp_model_vpn_label(vpn_of(one), &label_auto, &label) && label_auto;
	label_auto = true;
	ok = ok && bgp_model_vpn_label(vpn_of(other), &label_auto, &label) && !label_auto &&
	     label == 200 && bgp_model_vpn_has_rt(vpn_of(other), "import-route-target") &&
	     !bgp_model_vpn_has_rt(vpn_of(other), "export-route-target");
	check("helper: export-label auto, a number, and the route target sets", ok);
	lyd_free_all(one);
	lyd_free_all(other);
}

/* export-to-vpn needs an RD, a route target and a label, in that order */
static void export_import_cases(void)
{
	refused("export and import: export without an RD",
		TREE(TENANTS(BASE(V4(EXPORT "," RT("export") "," LABEL("100"))))),
		BASE_V4 BGP_MODEL_VPN_EXPORT_NO_RD);
	refused("export and import: export with an RD only",
		TREE(TENANTS(BASE(V4(EXPORT "," RD("as2", "65001", "1"))))),
		BASE_V4 BGP_MODEL_VPN_EXPORT_NO_RT);
	refused("export and import: export with an RD and a route target, no label",
		TREE(TENANTS(BASE(V4(EXPORT "," RD("as2", "65001", "1") "," RT("export"))))),
		BASE_V4 BGP_MODEL_VPN_EXPORT_NO_LABEL);
	accepted("export and import: export with all three",
		 TREE(TENANTS(BASE(V4(EXPORT_ALL("1", "100"))))));
	accepted("export and import: export with label auto",
		 TREE(TENANTS(BASE(V4(EXPORT "," RD("ipv4", "\"192.0.2.1\"", "1") "," RT(
			 "export") "," LABEL("\"auto\""))))));
	refused("export and import: import without a route target",
		TREE(TENANTS(BASE(V4(IMPORT)))), BASE_V4 BGP_MODEL_VPN_IMPORT_NO_RT);
	refused("export and import: import with the export route target only",
		TREE(TENANTS(BASE(V4(IMPORT "," RT("export"))))),
		BASE_V4 BGP_MODEL_VPN_IMPORT_NO_RT);
	accepted("export and import: import with a route target",
		 TREE(TENANTS(BASE(V4(IMPORT "," RT("import"))))));
	accepted("export and import: an RD, route targets and a label without the switches",
		 TREE(TENANTS(BASE(V4(RD("as4", "65001", "1") "," RT("export") "," RT(
			 "import") "," LABEL("100") ",\"export-next-hop\":\"192.0.2.1\"")))));
	accepted("export and import: the switches written false",
		 TREE(TENANTS(BASE(V4("\"export-to-vpn\":false,"
				      "\"import-from-vpn\":false")))));
	refused("export and import: export without an RD in a tenant",
		TREE(TENANTS(BASE("") "," T("t1", V6(EXPORT "," RT("export") "," LABEL("100"))))),
		T1_V6 BGP_MODEL_VPN_EXPORT_NO_RD);
}

/* The AS of the leaking of a tenant; a view has no leaking */
static void base_as_view_cases(void)
{
	refused("base AS: a tenant leaks without l3vpn default",
		TREE(TENANTS(T("t1", V4(IMPORT "," RT("import"))))), T1_V4 BGP_MODEL_VPN_NO_BASE);
	refused("base AS: a tenant leaks beside l3vpn default without an AS, refused for that AS",
		TREE(TENANTS(
			"{\"name\":\"default\",\"frr-bgp:bgp\":{\"router-id\":\"192.0.2.9\"}}," T(
				"t1", V4(RD("as2", "65001", "1"))))),
		"l3vpn default: " BGP_MODEL_DEFAULT_NO_AS);
	refused("base AS: a tenant leaks beside l3vpn default without BGP",
		TREE(TENANTS("{\"name\":\"default\"}," T("t1", V4(RD("as2", "65001", "1"))))),
		T1_V4 BGP_MODEL_VPN_NO_BASE);
	refused("base AS: refused before the rule of export", TREE(TENANTS(T("t1", V4(EXPORT)))),
		T1_V4 BGP_MODEL_VPN_NO_BASE);
	accepted("base AS: a tenant without leaking needs no l3vpn default",
		 TREE(TENANTS(T("t1", ""))));
	accepted("base AS: a tenant leaks beside l3vpn default",
		 TREE(TENANTS(BASE("") "," T("t1", V4(EXPORT_ALL("1", "100"))))));
	refused("base AS: the own leaking of l3vpn default needs its AS",
		TREE(TENANTS("{\"name\":\"default\",\"frr-bgp:bgp\":{\"router-id\":\"192.0.2.9\"" V4(
			EXPORT_ALL("1", "100")) "}}")),
		"l3vpn default: " BGP_MODEL_DEFAULT_NO_AS);
	refused("view: export-to-vpn in a view",
		TREE(TOP("\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010" V4(EXPORT) "}]")),
		"view v1: /frr-bgp:bgp/view[name='v1']/address-family/ipv4-unicast/vpn-leaking/export-to-vpn: " BGP_MODEL_NOT_OF_FAMILY);
}

/* An RD or a manual label is used by one instance at most */
static void unique_rd_label_cases(void)
{
	refused("RD: l3vpn default and a tenant with one RD",
		TREE(TENANTS(
			BASE(V4(EXPORT_ALL("1", "100"))) "," T("t1", V6(EXPORT_ALL("1", "200"))))),
		"export-route-distinguisher as2 65001:1 is in l3vpn default and in l3vpn t1: " BGP_MODEL_VPN_SHARED_RD);
	refused("RD: two tenants with one RD, also without export",
		TREE(TENANTS(BASE(
			"") "," T("t1", V4(RD("ipv4", "\"192.0.2.1\"",
					      "5"))) "," T("t2",
							   V4(RD("ipv4", "\"192.0.2.1\"", "5"))))),
		"export-route-distinguisher ipv4 192.0.2.1:5 is in l3vpn t1 and in l3vpn t2: " BGP_MODEL_VPN_SHARED_RD);
	accepted("RD: the two families of one instance share an RD",
		 TREE(TENANTS(BASE(
			 "") "," T("t1", V46(EXPORT_ALL("1", "100"), EXPORT_ALL("1", "100"))))));
	accepted("RD: as2 and as4 of the same numbers are two RDs",
		 TREE(TENANTS(BASE(
			 "") "," T("t1", V4(RD("as2", "65000",
					       "7"))) "," T("t2", V4(RD("as4", "65000", "7"))))));
	refused("RD: of two shared RDs the lowest is named",
		TREE(TENANTS(BASE(
			"") "," T("t1", V46(RD("as2", "65000", "9"),
					    RD("as2", "65000",
					       "3"))) "," T("t2", V46(RD("as2", "65000", "3"),
								      RD("as2", "65000", "9"))))),
		"export-route-distinguisher as2 65000:3 is in l3vpn t1 and in l3vpn t2: " BGP_MODEL_VPN_SHARED_RD);
	refused("label: two tenants with one manual label",
		TREE(TENANTS(BASE(
			"") "," T("t1",
				  V4(EXPORT_ALL("1", "100"))) "," T("t2",
								    V6(EXPORT_ALL("2", "100"))))),
		"export-label 100 is in l3vpn t1 and in l3vpn t2: " BGP_MODEL_VPN_SHARED_LABEL);
	accepted("label: the two families of one instance share a label",
		 TREE(TENANTS(BASE(
			 "") "," T("t1", V46(EXPORT_ALL("1", "100"), EXPORT_ALL("1", "100"))))));
	accepted("label: label auto in two instances",
		 TREE(TENANTS(BASE(V4(
			 EXPORT_ALL("1", "\"auto\""))) "," T("t1",
							     V4(EXPORT_ALL("2", "\"auto\""))))));
	accepted("label: two instances with their own labels",
		 TREE(TENANTS(BASE(
			 V4(EXPORT_ALL("1", "100"))) "," T("t1", V4(EXPORT_ALL("2", "200"))))));
}

#define IMP(key)   "\"import-from-instance\":[{\"instance\":\"" key "\"}]"
#define BASE_V4_AT                                                                                \
	"/frr-services:services/l3vpn[name='default']/frr-bgp:bgp/address-family/ipv4-unicast/vpn-leaking/"
#define T1_V4_AT                                                                                  \
	"/frr-services:services/l3vpn[name='t1']/frr-bgp:bgp/address-family/ipv4-unicast/"        \
	"vpn-leaking/"

static void import_helper_cases(void)
{
	struct lyd_node *tree;
	const struct lyd_node *entry, *t1;
	bool ok;

	tree = parsed(TREE(TENANTS(
		BASE(V4(IMP("t1"))) ","
				    "{\"name\":\"t1\",\"vrf\":\"red\",\"frr-bgp:bgp\":{"
				    "\"autonomous-system\":65001" V4(IMP("default")) "}}")));
	entry = tree ? yang_dnode_get(tree, BASE_V4_AT "import-from-instance[instance='t1']")
		     : NULL;
	ok = entry && bgp_model_vpn_import_vrf(entry) &&
	     !strcmp(bgp_model_vpn_import_vrf(entry), "red");
	check("import helper: an entry names the VRF of the service it names", ok);

	t1 = tree ? yang_dnode_get(tree, "/frr-services:services/l3vpn[name='t1']/frr-bgp:bgp")
		  : NULL;
	entry = t1 ? yang_dnode_get(t1,
				    "address-family/ipv4-unicast/vpn-leaking/import-from-instance[instance='default']")
		   : NULL;
	ok = entry && bgp_model_vpn_import_vrf(entry) &&
	     !strcmp(bgp_model_vpn_import_vrf(entry), VRF_DEFAULT_NAME);
	check("import helper: default names the default VRF", ok);

	ok = t1 && !strcmp(bgp_model_instance_key(t1), "t1") &&
	     !strcmp(bgp_model_instance_key(
			     yang_dnode_get(tree,
					    "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp")),
		     "default");
	check("import helper: the key of an instance is its service's name, default too", ok);

	ok = tree && bgp_model_vpn_imported(tree, "ipv4-unicast", "t1") &&
	     bgp_model_vpn_imported(tree, "ipv4-unicast", "default") &&
	     !bgp_model_vpn_imported(tree, "ipv6-unicast", "t1");
	check("import helper: an instance is imported in the family that names it", ok);
	lyd_free_all(tree);

	tree = parsed(TREE(TENANTS(BASE("") "," T("t1", V4(IMP("t2"))) ",{\"name\":\"t2\"}")));
	entry = tree ? yang_dnode_get(tree, "/frr-services:services/l3vpn[name='t1']/frr-bgp:bgp/"
					    "address-family/ipv4-unicast/vpn-leaking/"
					    "import-from-instance[instance='t2']")
		     : NULL;
	check("import helper: an l3vpn without BGP names no VRF",
	      entry && !bgp_model_vpn_import_vrf(entry));
	lyd_free_all(tree);
}

/* The rules of the leaking for the import between instances */
static void import_rule_cases(void)
{
	refused("instance import: l3vpn default imports from itself",
		TREE(TENANTS(BASE(V4(IMP("default"))))),
		BASE_V4_AT "import-from-instance[instance='default']: " BGP_MODEL_VPN_IMPORT_SELF);
	refused("instance import: a tenant imports from itself",
		TREE(TENANTS(BASE("") "," T("t1", V4(IMP("t1"))))),
		T1_V4_AT "import-from-instance[instance='t1']: " BGP_MODEL_VPN_IMPORT_SELF);
	refused("instance import: an l3vpn without BGP",
		TREE(TENANTS(BASE("") "," T("t1", V4(IMP("t2"))) ",{\"name\":\"t2\"}")),
		T1_V4_AT "import-from-instance[instance='t2']: " BGP_MODEL_VPN_IMPORT_NO_BGP);
	accepted("instance import: a tenant imports l3vpn default",
		 TREE(TENANTS(BASE(V4(RD("as2", "65001", "1"))) "," T("t1", V4(IMP("default"))))));
	accepted("instance import: l3vpn default imports a tenant",
		 TREE(TENANTS(BASE(V4(IMP("t1"))) "," T("t1", V4(RD("as2", "65001", "1"))))));
	accepted("instance import: two instances import each other",
		 TREE(TENANTS(BASE(V4(IMP(
			 "t1") "," RD("as2", "65001",
				      "1"))) "," T("t1",
						   V4(IMP("default") "," RD("as2", "65001",
									    "2") "," RT("export"))))));
	refused("importer: the importer exports to the VPN table",
		TREE(TENANTS(BASE(
			V4(RD("as2", "65001",
			      "1"))) "," T("t1", V4(IMP("default") "," EXPORT_ALL("2", "100"))))),
		T1_V4_AT "export-to-vpn: " BGP_MODEL_VPN_IMPORTER_LEAKS);
	refused("importer: the importer imports from the VPN table",
		TREE(TENANTS(BASE(
			V4(RD("as2", "65001",
			      "1"))) "," T("t1", V4(IMP("default") "," IMPORT "," RT("import"))))),
		T1_V4_AT "import-from-vpn: " BGP_MODEL_VPN_IMPORTER_LEAKS);
	refused("importer: an importer that is no source writes an RD",
		TREE(TENANTS(BASE(
			V4(RD("as2", "65001",
			      "1"))) "," T("t1", V4(IMP("default") "," RD("as2", "65001", "2"))))),
		T1_V4_AT "export-route-distinguisher: " BGP_MODEL_VPN_IMPORTER_LEAKS);
	refused("importer: an importer that is no source writes an export route target",
		TREE(TENANTS(BASE(V4(RD("as2", "65001",
					"1"))) "," T("t1", V4(IMP("default") "," RT("export"))))),
		T1_V4_AT "export-route-target: " BGP_MODEL_VPN_IMPORTER_LEAKS);
	refused("importer: the source has a label",
		TREE(TENANTS(BASE(V4(RD("as2", "65001",
					"1") "," LABEL("100"))) "," T("t1", V4(IMP("default"))))),
		BASE_V4_AT "export-label: " BGP_MODEL_VPN_SOURCE_LEAKS);
	refused("importer: the source writes its label allocation",
		TREE(TENANTS(BASE(V4(
			RD("as2", "65001",
			   "1") ",\"export-label-allocation\":\"per-vrf\"")) "," T("t1",
										   V4(IMP("default"))))),
		BASE_V4_AT "export-label-allocation: " BGP_MODEL_VPN_SOURCE_LEAKS);
	refused("importer: the source has an export next hop",
		TREE(TENANTS(BASE(V4(
			RD("as2", "65001",
			   "1") ",\"export-next-hop\":\"192.0.2.1\"")) "," T("t1",
									     V4(IMP("default"))))),
		BASE_V4_AT "export-next-hop: " BGP_MODEL_VPN_SOURCE_LEAKS);
	refused("importer: the source imports from the VPN table",
		TREE(TENANTS(BASE(V4(RD("as2", "65001", "1") "," IMPORT "," RT(
			"import"))) "," T("t1", V4(IMP("default"))))),
		BASE_V4_AT "import-from-vpn: " BGP_MODEL_VPN_SOURCE_LEAKS);
	refused("source RD: a source without an RD",
		TREE(TENANTS(BASE("") "," T("t1", V4(IMP("default"))))),
		BASE_V4 BGP_MODEL_VPN_SOURCE_NO_RD);
	accepted("source RD: a source with its RD and export route target",
		 TREE(TENANTS(BASE(V4(RD("ipv4", "\"192.0.2.1\"", "1") "," RT(
			 "export"))) "," T("t1", V4(IMP("default"))))));
	accepted("importer: the families are apart",
		 TREE(TENANTS(BASE(V46(IMP("t1"), "")) "," T("t1", V46(RD("as2", "65001", "2"),
								       EXPORT_ALL("3", "100"))))));
	accepted("importer: the switches written false in an importer",
		 TREE(TENANTS(BASE(V4(
			 RD("as2", "65001",
			    "1"))) "," T("t1", V4(IMP("default") ",\"export-to-vpn\":false,"
								 "\"import-from-vpn\":false")))));
	refused("RD: a source's RD is an exporter's",
		TREE(TENANTS(BASE(V4(IMP(
			"t1"))) "," T("t1", V4(RD("as2", "65001",
						  "1"))) "," T("t2", V4(EXPORT_ALL("1", "100"))))),
		"export-route-distinguisher as2 65001:1 is in l3vpn t1 and in l3vpn t2: " BGP_MODEL_VPN_SHARED_RD);
	refused("base AS: a tenant imports without l3vpn default",
		TREE(TENANTS(T("t1", V4(IMP("t2"))) "," T("t2", V4(RD("as2", "65001", "1"))))),
		T1_V4 BGP_MODEL_VPN_NO_BASE);
	refused("view: import-from-instance in a view",
		TREE2(TOP("\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010" V4(
			      IMP("default")) "}]"),
		      TENANTS(BASE(""))),
		"view v1: /frr-bgp:bgp/view[name='v1']/address-family/ipv4-unicast/vpn-leaking/import-from-instance[instance='default']: " BGP_MODEL_NOT_OF_FAMILY);
}

/* ,"evpn-route-next-hop":"value" */
#define EVPN_NH(value) "\"evpn-route-next-hop\":\"" value "\""
/* the entry of l3vpn default that imports t1, with body after its key */
#define IMP_WITH(body) "\"import-from-instance\":[{\"instance\":\"t1\"" body "}]"

/* The value of the entry of l3vpn default for t1 in the tree of family and entry. */
static bool evpn_nh_is(const char *family, const char *entry_body, enum bgp_model_evpn_nh want)
{
	char json[1024];
	struct lyd_node *tree;
	const struct lyd_node *entry;
	bool ok;

	snprintfrr(json, sizeof(json),
		   TREE(TENANTS(BASE(V4("%s" IMP_WITH("%s"))) "," T("t1",
								    V4(RD("as2", "65001", "1"))))),
		   family, entry_body);
	tree = parsed(json);
	entry = tree ? yang_dnode_get(tree, BASE_V4_AT "import-from-instance[instance='t1']")
		     : NULL;
	ok = entry && bgp_model_vpn_evpn_nh(entry) == want;
	if (!tree)
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
	lyd_free_all(tree);
	return ok;
}

/* The family's value in the tree whose IPv4 vpn-leaking of l3vpn default is body. */
static bool family_evpn_nh_is(const char *body, enum bgp_model_evpn_nh want)
{
	char json[1024];
	struct lyd_node *tree;
	bool ok;

	snprintfrr(json, sizeof(json), TREE(TENANTS(BASE(V4("%s")))), body);
	tree = parsed(json);
	ok = tree && vpn_of(tree) && bgp_model_vpn_family_evpn_nh(vpn_of(tree)) == want;
	if (!tree)
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
	lyd_free_all(tree);
	return ok;
}

/*
 * evpn-route-next-hop of an entry: its own, else the family's,
 * else source-instance; every cell of the two layers. The family's
 * alone, as an import by route target reads it.
 */
static void evpn_next_hop_cases(void)
{
	check("EVPN route next hop: both unset is source-instance",
	      evpn_nh_is("", "", BGP_MODEL_EVPN_NH_SOURCE_INSTANCE));
	check("EVPN route next hop: the entry unset takes the family's direct",
	      evpn_nh_is(EVPN_NH("direct") ",", "", BGP_MODEL_EVPN_NH_DIRECT));
	check("EVPN route next hop: the entry unset takes the family's source-instance",
	      evpn_nh_is(EVPN_NH("source-instance") ",", "", BGP_MODEL_EVPN_NH_SOURCE_INSTANCE));
	check("EVPN route next hop: the entry's direct over the family unset",
	      evpn_nh_is("", "," EVPN_NH("direct"), BGP_MODEL_EVPN_NH_DIRECT));
	check("EVPN route next hop: the entry's source-instance over the family unset",
	      evpn_nh_is("", "," EVPN_NH("source-instance"), BGP_MODEL_EVPN_NH_SOURCE_INSTANCE));
	check("EVPN route next hop: the entry's source-instance over the family's direct",
	      evpn_nh_is(EVPN_NH("direct") ",", "," EVPN_NH("source-instance"),
			 BGP_MODEL_EVPN_NH_SOURCE_INSTANCE));
	check("EVPN route next hop: the entry's direct over the family's source-instance",
	      evpn_nh_is(EVPN_NH("source-instance") ",", "," EVPN_NH("direct"),
			 BGP_MODEL_EVPN_NH_DIRECT));

	check("EVPN route next hop: the family unset with an import by route target is source-instance",
	      family_evpn_nh_is(IMPORT "," RT("import"), BGP_MODEL_EVPN_NH_SOURCE_INSTANCE));
	check("EVPN route next hop: the family's direct with an import by route target",
	      family_evpn_nh_is(IMPORT "," RT("import") "," EVPN_NH("direct"),
				BGP_MODEL_EVPN_NH_DIRECT));
	check("EVPN route next hop: the family's source-instance with an import by route target",
	      family_evpn_nh_is(IMPORT "," RT("import") "," EVPN_NH("source-instance"),
				BGP_MODEL_EVPN_NH_SOURCE_INSTANCE));

	accepted("EVPN route next hop: written in a family that imports by route target",
		 TREE(TENANTS(BASE(V4(IMPORT "," RT("import") "," EVPN_NH("direct"))))));
	accepted("EVPN route next hop: written in an importer",
		 TREE(TENANTS(BASE(V4(EVPN_NH("direct") "," IMP_WITH("," EVPN_NH(
			 "source-instance")))) "," T("t1", V4(RD("as2", "65001", "1"))))));
	accepted("EVPN route next hop: written in a family that imports nothing",
		 TREE(TENANTS(BASE(V4(EVPN_NH("direct"))))));
	refused("view: evpn-route-next-hop in a view",
		TREE2(TOP("\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010" V4(
			      EVPN_NH("direct")) "}]"),
		      TENANTS(BASE(""))),
		"view v1: /frr-bgp:bgp/view[name='v1']/address-family/ipv4-unicast/vpn-leaking/evpn-route-next-hop: " BGP_MODEL_NOT_OF_FAMILY);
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

	helper_cases();
	export_import_cases();
	base_as_view_cases();
	unique_rd_label_cases();
	import_helper_cases();
	import_rule_cases();
	evpn_next_hop_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
