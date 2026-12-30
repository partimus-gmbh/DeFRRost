// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of the EVPN settings of frr-services that bgpd applies
 * (bgpd/bgp_model_rules.c), as mgmtd and bgpd check them, on trees of the
 * real schema:
 * - a tenant has BGP where its frr-bgp:bgp writes a leaf or one of
 *   its domain entries declares an l3vni; the iterator of the tenants with
 *   BGP and the walk of every service;
 * - a leaf only bgpd applies is taken without the BGP it needs, as rows
 *   zebra owns too and defaults are;
 * - the settings of an IP-VRF need the l3vni of the entry,
 *   the evpn/rt2-irb-model of a vrf's l3vpn block an l3vni in some entry,
 *   a bridge domain's subnet routes the l3vni of its tenant in its domain;
 *   the tenant of a bridge domain is the entry its vrf names, none without;
 * - gateway-ip and readvertise-evpn-routes written need advertise
 *   enable;
 * - an automatic RD needs an index, configured RDs and automatic
 *   indexes are unique, with vrf default's router-id an automatic
 *   RD is no configured one; only where vrf default has its AS;
 * - a tenant with BGP (an l3vni included) needs an AS.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "darr.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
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

/* vrf default as the domain's underlay, without BGP */
#define UL "{\"name\":\"default\",\"type\":\"underlay\"}"
/* The entry of vrf default, the domain's underlay, with its AS and body. */
#define BASE(body)                                                                                      \
	"{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{\"autonomous-system\":65001" body \
	"}}"
#define BASE_RID(rid) BASE(",\"router-id\":\"" rid "\"")
/* the domain dc (VXLAN) over vrf default, open for more */
#define DC "{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}"
/* frr-services with the domain dc and body after it (",\"vpls\":[...]") */
#define SVC(body) "\"frr-services:services\":{\"domain\":[" DC "}]" body "}"
/* the vrf entries list */
#define VRFS(list) ",\"frr-vrf:vrf\":[" list "]"
/* frr-services with the domain's evpn body, with the vrf entries vrfs, and with vrf default */
#define SVC_DOM_L3(evpn, vrfs)                                                                    \
	"\"frr-services:services\":{\"domain\":[" DC ",\"evpn\":{" evpn "}}]}" VRFS(vrfs)
#define SVC_DOM(evpn)	   SVC_DOM_L3(evpn, UL)
#define SVC_DOM_BASE(evpn) SVC_DOM_L3(evpn, BASE(""))
#define TREE(a)		   "{" a "}"
/* the policies rm1 and rm2, which accept every route */
#define ACCEPTS(name)                                                                             \
	"{\"name\":\"" name "\",\"entry\":["                                                      \
	"{\"name\":\"1\",\"action\":{\"type\":\"accept\"}}]}"
#define RM1 "\"frr-policy:policy\":{\"policy-statement\":[" ACCEPTS("rm1") "," ACCEPTS("rm2") "]}"
/* the tenant t1, open for more */
#define TENANT1 "{\"name\":\"t1\",\"type\":\"tenant\""
/* the vrf t1 with body, beside vrf default as the underlay */
#define T1(body) VRFS(UL "," TENANT1 body "}")
/* the same with block as the body of its l3vpn block */
#define T1L(block) VRFS(UL "," TENANT1 ",\"frr-services:l3vpn\":{" block "}}")
/* the entry base of vrf default and the vrf t1, and with block as t1's l3vpn block */
#define BT1(base)	  VRFS(base "," TENANT1 "}")
#define BT1L(base, block) VRFS(base "," TENANT1 ",\"frr-services:l3vpn\":{" block "}}")
/* the IP-VRF of t1 in dc with its evpn body, first in the block and after another member */
#define IPVRF_(evpn) "\"domain\":[{\"name\":\"dc\",\"evpn\":{" evpn "}}]"
/* advertise and gateway-ip enabled, open for more members */
#define ADV_GW_ON   "\"advertise\":\"enable\",\"gateway-ip\":\"enable\","
#define IPVRF(evpn) "," IPVRF_(evpn)
/* the bridge domain name of t1 in dc with its VNI and evpn body */
#define BD(name, vni, evpn)                                                                       \
	"{\"name\":\"" name                                                                       \
	"\",\"vrf\":\"t1\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":" vni evpn "}}]}"
#define VPLS(list) ",\"vpls\":[" list "]"
/* the IP-VRF of t1 with the policy rm1 for IPv4, other leaves of it and the family IPv6 */
#define MAP_IPVRF(leaves, ipv6)                                                                   \
	IPVRF_("\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv4\":{" leaves                           \
	       "\"export-policy\":[\"rm1\"]}" ipv6 "}")
/* the text of the refusal of an export map that has nothing to judge */
#define MAP_NO_ROUTE                                                                              \
	"the policy has no IP prefix route to judge: write enable for advertise or "              \
	"originate-default-route in the family, or for advertise-subnet-prefix-route in a "       \
	"bridge domain of the vrf"

#define RD_AS2(admin, number)                                                                     \
	",\"rd\":{\"as2\":{\"administrator\":" admin ",\"assigned-number\":" number "}}"
#define RD_AS4(admin, number)                                                                     \
	",\"rd\":{\"as4\":{\"administrator\":" admin ",\"assigned-number\":" number "}}"
#define RT2_STRIP "\"rt2-irb-model\":{\"receive\":\"strip-symmetric\"}"
#define RD_IPV4(admin, number)                                                                    \
	",\"rd\":{\"ipv4\":{\"administrator\":\"" admin "\",\"assigned-number\":" number "}}"
#define RD_INDEX(index) ",\"rd\":{\"auto-index\":" index "}"

#define X_SVC	"/frr-services:services"
#define X_DOM	X_SVC "/domain[name='dc']"
#define X_T1	"/frr-vrf:vrf[name='t1']/frr-services:l3vpn"
#define X_IPVRF X_T1 "/domain[name='dc']"
#define X_BD100 X_SVC "/vpls[name='bd100']/domain[name='dc']"

/* The predicate, the iterator of the tenants with BGP, the walk of every service */
static void tenant_bgp_cases(void)
{
	struct lyd_node *tree = parsed(TREE(SVC() VRFS(
		BASE("") ",{\"name\":\"a\",\"type\":\"tenant\",\"frr-services:l3vpn\":{"
			 "\"domain\":[{\"name\":\"dc\"}]}},"
			 "{\"name\":\"b\",\"type\":\"tenant\",\"frr-services:l3vpn\":{"
			 "\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4001}}]}},"
			 "{\"name\":\"c\",\"frr-bgp:bgp\":{\"autonomous-system\":65002}},"
			 "{\"name\":\"d\"}")));
	const struct lyd_node *at, *a = NULL, *b = NULL, *c = NULL;
	char names[64] = "";

	for (at = bgp_model_tenant_next(tree, NULL); at; at = bgp_model_tenant_next(tree, at)) {
		if (!strcmp(yang_dnode_get_string(at, "name"), "a"))
			a = at;
		else if (!strcmp(yang_dnode_get_string(at, "name"), "b"))
			b = at;
		else if (!strcmp(yang_dnode_get_string(at, "name"), "c"))
			c = at;
	}
	check("tenant BGP: an IP-VRF entry without an l3vni gives no BGP",
	      a && !bgp_model_tenant_bgp(a));
	check("tenant BGP: an l3vni gives BGP, the node with its defaults",
	      b && bgp_model_tenant_bgp(b) &&
		      !yang_dnode_exists(bgp_model_tenant_bgp(b), "autonomous-system"));
	check("tenant BGP: a leaf of frr-bgp:bgp gives BGP", c && bgp_model_tenant_bgp(c));
	for (at = bgp_model_tenant_next_bgp(tree, NULL); at;
	     at = bgp_model_tenant_next_bgp(tree, at))
		strlcat(names, yang_dnode_get_string(at, "name"), sizeof(names));
	check("tenant BGP: the iterator yields vrf default, then the tenants with BGP in the order of the tree",
	      !strcmp(names, "defaultbc"));
	check("tenant BGP: the tenant of a VRF finds an l3vni-only tenant",
	      bgp_model_tenant_of_vrf(tree, "b") == b && !bgp_model_tenant_of_vrf(tree, "a"));
	lyd_free_all(tree);

	accepted("tenant BGP: an l3vni-only tenant beside vrf default",
		 TREE(SVC() BT1L(BASE(""), IPVRF_("\"l3vni\":4001"))));
	refused("tenant AS: an l3vni-only tenant without an AS",
		TREE(SVC() T1L(IPVRF_("\"l3vni\":4001"))), "vrf t1: " BGP_MODEL_TENANT_NO_AS);
	refused("tenant AS: an l3vni-only tenant beside vrf default without an AS",
		TREE(SVC() BT1L("{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{\"router-id\":\"192.0.2.9\"}}",
				IPVRF_("\"l3vni\":4001"))),
		"vrf default: " BGP_MODEL_DEFAULT_NO_AS);
	accepted("tenant BGP: an l3vni-only tenant named base is a tenant like any other",
		 TREE(SVC() VRFS(
			 BASE("") ",{\"name\":\"base\",\"linux-vrf\":\"v1\",\"type\":\"tenant\","
				  "\"frr-services:l3vpn\":{" IPVRF_("\"l3vni\":4001") "}}")));
}

/* A leaf only bgpd applies is taken without the BGP it needs, whose AS is needed where it is there */
static void base_instance_cases(void)
{
	accepted("base instance: a domain setting only bgpd applies, no vrf default",
		 TREE(SVC_DOM("\"auto-route-target-format\":\"rfc8365\"")));
	refused("base instance: the same beside vrf default without an AS, refused for that AS",
		TREE(SVC_DOM_L3("\"auto-route-target-format\":\"rfc8365\"",
				"{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
				"\"router-id\":\"192.0.2.9\"}}")),
		"vrf default: " BGP_MODEL_DEFAULT_NO_AS);
	accepted("base instance: the same beside vrf default without BGP",
		 TREE(SVC_DOM_L3("\"auto-route-target-format\":\"rfc8365\"", UL)));
	accepted("base instance: the same with vrf default's AS",
		 TREE(SVC_DOM_BASE("\"auto-route-target-format\":\"rfc8365\"")));
	accepted("base instance: the node's rt2-irb-model send written with its default value",
		 TREE(SVC(",\"evpn\":{\"rt2-irb-model\":{\"send\":\"prefer-symmetric\"}}")
			      VRFS(UL)));
	accepted("base instance: the default of the node's rt2-irb-model send needs nothing",
		 TREE(SVC("") VRFS(UL)));
	accepted("base instance: the node's rt2-irb-model receive",
		 TREE(SVC(",\"evpn\":{\"rt2-irb-model\":{\"receive\":\"strip-symmetric\"}}")
			      VRFS(UL)));
	accepted("base instance: a domain's rt2-irb-model receive", TREE(SVC_DOM(RT2_STRIP)));
	accepted("base instance: rt2-irb-model receive of the domain with vrf default's AS",
		 TREE(SVC_DOM_BASE(RT2_STRIP)));
	accepted("base instance: a domain and a bridge domain's VNI, owned by zebra too",
		 TREE(SVC(VPLS(BD("bd100", "100", ""))) T1()));
	accepted("base instance: flooding of the domain and of a bridge domain, owned by zebra too",
		 TREE(SVC_DOM("\"flooding\":\"disable\"")));
	accepted("base instance: a bridge domain's flooding",
		 TREE(SVC(VPLS(BD("bd100", "100", ",\"flooding\":\"disable\""))) T1()));
	accepted("base instance: a bridge domain's route target entry, named by its keys",
		 TREE(SVC(VPLS(BD("bd100", "100",
				  ",\"route-target\":{\"export\":{\"as2\":[{\"global-admin\":"
				  "65000,\"local-admin\":100}]}}"))) T1()));
	accepted("base instance: a bridge domain's rd auto-index",
		 TREE(SVC(VPLS(BD("bd100", "100", RD_INDEX("7")))) T1()));
	accepted("base instance: a multihoming knob",
		 TREE(SVC_DOM("\"multihoming\":{\"ead-evi-send\":\"disable\"}")));
	refused("base instance: an IP-VRF's setting without an l3vni, refused for the tenant's AS",
		TREE(SVC() T1L(IPVRF_("\"rt2-irb-model\":{\"send\":\"asymmetric-only\"}"))),
		"vrf t1: " BGP_MODEL_TENANT_NO_AS);
}

/* The settings of an IP-VRF are taken with and without the l3vni of the entry */
static void l3vni_cases(void)
{
	accepted("l3vni: an IP-VRF's rd without the l3vni",
		 TREE(SVC() BT1L(BASE(""), IPVRF_("\"rd\":{\"ipv4\":{\"administrator\":\"192.0.2.1\","
						  "\"assigned-number\":7}}"))));
	accepted("l3vni: the same with the l3vni",
		 TREE(SVC() BT1L(BASE(""), IPVRF_("\"l3vni\":4001" RD_IPV4("192.0.2.1", "7")))));
	accepted("l3vni: an IP-VRF's route target setting without the l3vni",
		 TREE(SVC() BT1L(
			 BASE(""),
			 IPVRF_("\"route-target\":{\"import\":{\"auto-route-target\":\"never\"}}"))));
	accepted("l3vni: advertise of IP prefix routes without the l3vni",
		 TREE(SVC() BT1L(BASE(""),
				 IPVRF_("\"ip-prefix-routes\":{\"ipv6\":{\"advertise\":\"enable\"}}"))));
	accepted("l3vni: advertise-primary-ip without the l3vni",
		 TREE(SVC() BT1L(BASE(""),
				 IPVRF_("\"advertise-primary-ip\":{\"address\":\"192.0.2.1\"}"))));
	accepted("l3vni: a bare IP-VRF entry",
		 TREE(SVC() BT1L(BASE(""), "\"domain\":[{\"name\":\"dc\"}]")));
	refused("l3vni: the tenant's rt2-irb-model without an entry in a domain",
		TREE(SVC() BT1L(BASE(""),
				"\"evpn\":{\"rt2-irb-model\":{\"send\":\"asymmetric-only\"}}")),
		X_T1 "/evpn/rt2-irb-model/send: " BGP_MODEL_EVPN_RT2_NO_DOMAIN);
	accepted("l3vni: the tenant's rt2-irb-model with an l3vni",
		 TREE(SVC() BT1L(BASE(""),
				 "\"evpn\":{\"rt2-irb-model\":{\"send\":\"asymmetric-only\"}}" IPVRF(
					 "\"l3vni\":4001"))));
	refused("l3vni: the tenant's rt2-irb-model receive without an entry in a domain",
		TREE(SVC() BT1L(BASE(""),
				"\"evpn\":{\"rt2-irb-model\":{\"receive\":\"strip-symmetric\"}}")),
		X_T1 "/evpn/rt2-irb-model/receive: " BGP_MODEL_EVPN_RT2_NO_DOMAIN);
	accepted("l3vni: the tenant's rt2-irb-model receive with an l3vni",
		 TREE(SVC() BT1L(BASE(""),
				 "\"evpn\":{\"rt2-irb-model\":{\"receive\":\"strip-symmetric\"}}" IPVRF(
					 "\"l3vni\":4001"))));
	accepted("l3vni: an IP-VRF's rt2-irb-model receive without the l3vni",
		 TREE(SVC() BT1L(BASE(""),
				 IPVRF_("\"rt2-irb-model\":{\"receive\":\"accept-symmetric\"}"))));
	accepted("l3vni: an IP-VRF's rt2-irb-model receive with the l3vni",
		 TREE(SVC() BT1L(BASE(""), IPVRF_("\"l3vni\":4001," RT2_STRIP))));
	refused("l3vni: subnet routes of a bridge domain without an IP-VRF",
		TREE(SVC(VPLS(BD("bd100", "100", ",\"advertise-subnet-prefix-route\":\"enable\"")))
			     BT1(BASE(""))),
		X_BD100 "/evpn/advertise-subnet-prefix-route: " BGP_MODEL_EVPN_SUBNET_NO_DOMAIN);
	accepted("l3vni: subnet routes of a bridge domain, the IP-VRF without the l3vni",
		 TREE(SVC(VPLS(BD("bd100", "100", ",\"advertise-subnet-prefix-route\":\"enable\"")))
			      BT1L(BASE(""), "\"domain\":[{\"name\":\"dc\"}]")));
	refused("l3vni: subnet routes without vrf default (no other rule before)",
		TREE(SVC(VPLS(BD("bd100", "100", ",\"advertise-subnet-prefix-route\":\"enable\"")))
			     T1()),
		X_BD100 "/evpn/advertise-subnet-prefix-route: " BGP_MODEL_EVPN_SUBNET_NO_DOMAIN);
	accepted("l3vni: subnet routes of a bridge domain with the tenant's l3vni",
		 TREE(SVC(VPLS(BD("bd100", "100", ",\"advertise-subnet-prefix-route\":\"enable\"")))
			      BT1L(BASE(""), IPVRF_("\"l3vni\":4001"))));
	accepted("l3vni: subnet routes disable without an IP-VRF",
		 TREE(SVC(VPLS(BD("bd100", "100", ",\"advertise-subnet-prefix-route\":\"disable\"")))
			      BT1(BASE(""))));
}

/* vrf default as a tenant too, with block as its l3vpn block, beside the tenant t1 */
#define SHARED(block)                                                                             \
	VRFS("{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"                        \
	     "\"autonomous-system\":65001},\"frr-services:l3vpn\":{" block "}}," TENANT1 "}")
#define SUBNETS_ON ",\"advertise-subnet-prefix-route\":\"enable\""
/* bd100 of vrf default, and without a vrf, with its evpn body */
#define BD100_DEFAULT(evpn)                                                                       \
	"{\"name\":\"bd100\",\"vrf\":\"default\",\"domain\":[{"                                   \
	"\"name\":\"dc\",\"evpn\":{\"vni\":100" evpn "}}]}"
#define BD100_NO_VRF(evpn)                                                                        \
	"{\"name\":\"bd100\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100" evpn "}}]}"

/* The name of the vrf entry that is the tenant of the first bridge domain of json, "" for none. */
static bool tenant_is(const char *json, const char *want)
{
	struct lyd_node *dnode = parsed(json);
	const struct lyd_node *vrf;
	bool ok;

	if (!dnode) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		return false;
	}
	vrf = bgp_model_bd_tenant(yang_dnode_get(dnode, "/frr-services:services/vpls[1]"));
	ok = !strcmp(vrf ? yang_dnode_get_string(vrf, "name") : "", want);
	if (!ok)
		printf("got '%s' where '%s' was due\n",
		       vrf ? yang_dnode_get_string(vrf, "name") : "", want);
	lyd_free_all(dnode);
	return ok;
}

/*
 * bgpd's rules alone on json without the vrf of its bridge domain bd100: the
 * schema refuses the subnet routes of such a tree before them, so the leaf
 * goes after the tree was parsed.
 */
static bool rules_refuse_without_vrf(const char *json, const char *want)
{
	struct lyd_node *dnode = parsed(json);
	struct nb_config *config;
	char errmsg[1024] = "";
	bool ok;

	if (!dnode) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		return false;
	}
	lyd_free_tree(yang_dnode_get(dnode, "/frr-services:services/vpls[1]/vrf"));
	config = nb_config_new(dnode);
	ok = bgp_model_instance_rules(config, NULL, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION &&
	     !strcmp(errmsg, want);
	if (!ok)
		printf("got '%s' where '%s' was due\n", errmsg, want);
	nb_config_free(config);
	return ok;
}

/* Which vrf entry a bridge domain is of: the one it names, the default VRF's too, else none. */
static void bd_tenant_cases(void)
{
	struct lyd_node *dnode;

	check("tenant: a bridge domain of t1",
	      tenant_is(TREE(SVC(VPLS(BD("bd100", "100", ""))) SHARED(IPVRF_("\"l3vni\":4000"))),
			"t1"));
	check("tenant: a bridge domain of vrf default",
	      tenant_is(TREE(SVC(VPLS(BD100_DEFAULT(""))) SHARED(IPVRF_("\"l3vni\":4000"))),
			"default"));
	check("tenant: a bridge domain without a vrf has none",
	      tenant_is(TREE(SVC(VPLS(BD100_NO_VRF(""))) SHARED(IPVRF_("\"l3vni\":4000"))), ""));

	accepted("tenant: a bridge domain without a vrf beside the l3vni of default",
		 TREE(SVC(VPLS(BD100_NO_VRF(""))) SHARED(IPVRF_("\"l3vni\":4000"))));
	accepted("tenant: subnet routes with vrf default and its l3vni",
		 TREE(SVC(VPLS(BD100_DEFAULT(SUBNETS_ON))) SHARED(IPVRF_("\"l3vni\":4000"))));
	accepted("tenant: subnet routes with vrf default without the l3vni",
		 TREE(SVC(VPLS(BD100_DEFAULT(SUBNETS_ON)))
			      SHARED("\"domain\":[{\"name\":\"dc\"}]")));
	refused("tenant: subnet routes of t1's, the l3vni that of default",
		TREE(SVC(VPLS(BD("bd100", "100", SUBNETS_ON))) SHARED(IPVRF_("\"l3vni\":4000"))),
		X_BD100 "/evpn/advertise-subnet-prefix-route: " BGP_MODEL_EVPN_SUBNET_NO_DOMAIN);
	dnode = parsed(TREE(SVC(VPLS(BD100_NO_VRF(SUBNETS_ON))) SHARED(IPVRF_("\"l3vni\":4000"))));
	check("tenant: the schema refuses subnet routes without a vrf", !dnode);
	lyd_free_all(dnode);
	check("tenant: bgpd's rules refuse subnet routes without a vrf beside the l3vni of default",
	      rules_refuse_without_vrf(
		      TREE(SVC(VPLS(BD100_DEFAULT(SUBNETS_ON))) SHARED(IPVRF_("\"l3vni\":4000"))),
		      X_BD100
		      "/evpn/advertise-subnet-prefix-route: " BGP_MODEL_EVPN_SUBNET_NO_DOMAIN));
}

/* gateway-ip and readvertise-evpn-routes need advertise enable */
static void advertise_cases(void)
{
	refused("advertise: gateway-ip enable without advertise",
		TREE(SVC() BT1L(BASE(""), IPVRF_("\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv4\":{"
						 "\"gateway-ip\":\"enable\"}}"))),
		X_IPVRF "/evpn/ip-prefix-routes/ipv4/gateway-ip: " BGP_MODEL_EVPN_NO_ADVERTISE);
	refused("advertise: gateway-ip disable written without advertise",
		TREE(SVC() BT1L(BASE(""), IPVRF_("\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv4\":{"
						 "\"gateway-ip\":\"disable\"}}"))),
		X_IPVRF "/evpn/ip-prefix-routes/ipv4/gateway-ip: " BGP_MODEL_EVPN_NO_ADVERTISE);
	refused("advertise: readvertise-evpn-routes with advertise disable",
		TREE(SVC() BT1L(BASE(""), IPVRF_("\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv6\":{"
						 "\"advertise\":\"disable\","
						 "\"readvertise-evpn-routes\":\"disable\"}}"))),
		X_IPVRF
		"/evpn/ip-prefix-routes/ipv6/readvertise-evpn-routes: " BGP_MODEL_EVPN_NO_ADVERTISE);
	accepted("advertise: gateway-ip and readvertise with advertise enable",
		 TREE(SVC() BT1L(BASE(""),
				 IPVRF_("\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv4\":{" ADV_GW_ON
					"\"readvertise-evpn-routes\":\"disable\"}}"))));
	accepted("advertise: originate-default-route without advertise",
		 TREE(SVC() BT1L(BASE(""), IPVRF_("\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv4\":{"
						  "\"originate-default-route\":\"enable\"}}"))));
	refused("advertise: the family without advertise is named, the other has it",
		TREE(SVC() BT1L(BASE(""),
				IPVRF_("\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv4\":{\"advertise\":"
				       "\"enable\",\"gateway-ip\":\"enable\"},\"ipv6\":{\"gateway-ip\":"
				       "\"enable\"}}"))),
		X_IPVRF "/evpn/ip-prefix-routes/ipv6/gateway-ip: " BGP_MODEL_EVPN_NO_ADVERTISE);
	refused("advertise: export-policy without advertise",
		TREE(RM1 "," SVC() BT1L(BASE(""),
					IPVRF_("\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv4\":{"
					       "\"export-policy\":[\"rm1\"]}}"))),
		X_IPVRF "/evpn/ip-prefix-routes/ipv4/export-policy[.='rm1']: " MAP_NO_ROUTE);
	refused("advertise: export-policy of two names without advertise",
		TREE(RM1 "," SVC() BT1L(BASE(""),
					IPVRF_("\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv4\":{"
					       "\"export-policy\":[\"rm1\",\"rm2\"]}}"))),
		X_IPVRF "/evpn/ip-prefix-routes/ipv4/export-policy[.='rm1']: " MAP_NO_ROUTE);
	refused("advertise: export-policy with advertise disable",
		TREE(RM1 "," SVC() BT1L(BASE(""),
					IPVRF_("\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv6\":{"
					       "\"advertise\":\"disable\","
					       "\"export-policy\":[\"rm1\"]}}"))),
		X_IPVRF "/evpn/ip-prefix-routes/ipv6/export-policy[.='rm1']: " MAP_NO_ROUTE);
	accepted("advertise: export-policy with advertise enable, with and without gateway-ip",
		 TREE(RM1 "," SVC()
			      BT1L(BASE(""),
				   IPVRF_("\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv4\":{"
					  "\"advertise\":\"enable\",\"export-policy\":[\"rm1\"]},"
					  "\"ipv6\":{\"advertise\":\"enable\",\"gateway-ip\":\"enable\","
					  "\"export-policy\":[\"rm1\"]}}"))));
	accepted("advertise: export-policy with originate-default-route alone",
		 TREE(RM1 "," SVC() BT1L(BASE(""), MAP_IPVRF("\"originate-default-route\":"
							     "\"enable\",",
							     ""))));
	refused("advertise: export-policy, the default route is of the other family",
		TREE(RM1 "," SVC() BT1L(BASE(""), MAP_IPVRF("", ",\"ipv6\":{\"originate-default-"
								"route\":\"enable\"}"))),
		X_IPVRF "/evpn/ip-prefix-routes/ipv4/export-policy[.='rm1']: " MAP_NO_ROUTE);
	accepted("advertise: export-policy with the subnet of a bridge domain alone",
		 TREE(RM1 "," SVC(VPLS(BD("bd100", "100",
					  ",\"advertise-subnet-prefix-route\":"
					  "\"enable\"")))
			      BT1L(BASE(""), MAP_IPVRF("", ",\"ipv6\":{\"export-policy\":"
							   "[\"rm1\"]}"))));
	refused("advertise: export-policy with a bridge domain that keeps its subnet",
		TREE(RM1 "," SVC(VPLS(BD("bd100", "100",
					 ",\"advertise-subnet-prefix-route\":"
					 "\"disable\""))) BT1L(BASE(""), MAP_IPVRF("", ""))),
		X_IPVRF "/evpn/ip-prefix-routes/ipv4/export-policy[.='rm1']: " MAP_NO_ROUTE);
	refused("advertise: export-policy with the subnet of another tenant",
		TREE(RM1 "," SVC(VPLS("{\"name\":\"bd100\",\"vrf\":\"default\",\"domain\":[{"
				      "\"name\":\"dc\",\"evpn\":{\"vni\":100,"
				      "\"advertise-subnet-prefix-route\":\"enable\"}}]}"))
			     VRFS("{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"
				  "\"autonomous-system\":65001},\"frr-services:l3vpn\":{" IPVRF_(
					  "\"l3vni\":4000") "}}," TENANT1
							    ",\"frr-services:l3vpn\":{" MAP_IPVRF(
								    "", "") "}}")),
		X_IPVRF "/evpn/ip-prefix-routes/ipv4/export-policy[.='rm1']: " MAP_NO_ROUTE);
	refused("advertise: gateway-ip with originate-default-route and an export-policy",
		TREE(RM1 "," SVC() BT1L(BASE(""), MAP_IPVRF("\"originate-default-route\":\"enable\","
							    "\"gateway-ip\":\"enable\",",
							    ""))),
		X_IPVRF "/evpn/ip-prefix-routes/ipv4/gateway-ip: " BGP_MODEL_EVPN_NO_ADVERTISE);
}

/* a bridge domain of t1 with the ipv4 RD admin:7 */
#define BD_V4_7(name, vni, admin) BD(name, vni, RD_IPV4(admin, "7"))
/* two pairs of bridge domains, each pair with one ipv4 RD */
#define SHARED_V4_PAIRS                                                                           \
	BD_V4_7("bd100", "100", "192.0.0.1")                                                      \
	"," BD_V4_7("bd200", "200",                                                               \
		    "10.0.0.2") "," BD_V4_7("bd300", "300",                                       \
					    "192.0.0.1") "," BD_V4_7("bd400", "400", "10.0.0.2")

/* An automatic RD needs an index; RDs and indexes are unique */
static void rd_cases(void)
{
	refused("RD: an automatic RD of a VNI above 65535 without an index",
		TREE(SVC(VPLS(BD("bd100", "100000", ""))) BT1(BASE(""))),
		X_BD100 "/evpn/vni: " BGP_MODEL_EVPN_NO_INDEX);
	refused("RD: the same of an L3VNI", TREE(SVC() BT1L(BASE(""), IPVRF_("\"l3vni\":104001"))),
		X_IPVRF "/evpn/l3vni: " BGP_MODEL_EVPN_NO_INDEX);
	accepted("RD: a VNI above 65535 with rd auto-index",
		 TREE(SVC(VPLS(BD("bd100", "100000", RD_INDEX("7")))) BT1(BASE(""))));
	accepted("RD: a VNI above 65535 with an RD",
		 TREE(SVC(VPLS(BD("bd100", "100000", RD_AS2("65000", "1")))) BT1(BASE(""))));
	accepted("RD: a VNI above 65535 without vrf default's AS (no EVPN of bgpd)",
		 TREE(SVC(VPLS(BD("bd100", "100000", ""))) T1()));
	refused("RD: two bridge domains with one RD",
		TREE(SVC(VPLS(
			BD("bd100", "100", RD_AS2("65000", "100")) "," BD("bd200", "200",
									  RD_AS2("65000", "100"))))
			     BT1(BASE(""))),
		"rd as2 65000:100 is in vpls bd100 and in vpls bd200: " BGP_MODEL_EVPN_SHARED_RD);
	refused("RD: an IP-VRF and a bridge domain with one RD",
		TREE(SVC(VPLS(BD("bd100", "100", RD_IPV4("192.0.2.1", "7"))))
			     BT1L(BASE(""), IPVRF_("\"l3vni\":4001" RD_IPV4("192.0.2.1", "7")))),
		"rd ipv4 192.0.2.1:7 is in the IP-VRF of vrf t1 and in vpls bd100: " BGP_MODEL_EVPN_SHARED_RD);
	accepted("RD: as2 65000:7 and as4 65000:7 are two RDs",
		 TREE(SVC(VPLS(
			 BD("bd100", "100", RD_AS2("65000", "7")) "," BD("bd200", "200",
									 RD_AS4("65000", "7"))))
			      BT1(BASE(""))));
	refused("RD: an auto-index equal to another bridge domain's VNI",
		TREE(SVC(VPLS(BD("bd100", "100", RD_INDEX("200")) "," BD("bd200", "200", "")))
			     BT1(BASE(""))),
		"automatic RD index 200 is in vpls bd100 and in vpls bd200: " BGP_MODEL_EVPN_SHARED_INDEX);
	refused("RD: two equal auto-indexes",
		TREE(SVC(VPLS(
			BD("bd100", "100", RD_INDEX("9")) "," BD("bd200", "200", RD_INDEX("9"))))
			     BT1(BASE(""))),
		"automatic RD index 9 is in vpls bd100 and in vpls bd200: " BGP_MODEL_EVPN_SHARED_INDEX);
	refused("RD: an L3VNI equal to a bridge domain's auto-index",
		TREE(SVC(VPLS(BD("bd100", "100", RD_INDEX("4001"))))
			     BT1L(BASE(""), IPVRF_("\"l3vni\":4001"))),
		"automatic RD index 4001 is in the IP-VRF of vrf t1 and in vpls bd100: " BGP_MODEL_EVPN_SHARED_INDEX);
	accepted("RD: two bridge domains with their indexes swapped",
		 TREE(SVC(VPLS(BD("bd100", "100", RD_INDEX("200")) "," BD("bd200", "200",
									  RD_INDEX("100"))))
			      BT1(BASE(""))));
	accepted("RD: an RD as2 equal in number to an index is another RD",
		 TREE(SVC(VPLS(
			 BD("bd100", "100", RD_AS2("65000", "200")) "," BD("bd200", "200", "")))
			      BT1(BASE(""))));
	refused("RD: with vrf default's router-id, a configured RD equal to an automatic one",
		TREE(SVC(VPLS(BD("bd100", "100", RD_IPV4("192.0.2.1", "200")) "," BD("bd200",
										     "200", "")))
			     BT1(BASE_RID("192.0.2.1"))),
		"rd ipv4 192.0.2.1:200 of vpls bd100 is the automatic RD of vpls bd200: " BGP_MODEL_EVPN_AUTO_RD_TAKEN);
	accepted("RD: the same without a router-id written (bgpd's at runtime)",
		 TREE(SVC(VPLS(BD("bd100", "100", RD_IPV4("192.0.2.1", "200")) "," BD("bd200",
										      "200", "")))
			      BT1(BASE(""))));
	accepted("RD: the same with another router-id",
		 TREE(SVC(VPLS(BD("bd100", "100", RD_IPV4("192.0.2.1", "200")) "," BD("bd200",
										      "200", "")))
			      BT1(BASE_RID("192.0.2.9"))));
	refused("RD: with the router-id, an RD equal to an auto-index",
		TREE(SVC(VPLS(BD("bd100", "100", RD_INDEX("300"))))
			     BT1L(BASE_RID("192.0.2.1"),
				  IPVRF_("\"l3vni\":4001" RD_IPV4("192.0.2.1", "300")))),
		"rd ipv4 192.0.2.1:300 of the IP-VRF of vrf t1 is the automatic RD of vpls bd100: " BGP_MODEL_EVPN_AUTO_RD_TAKEN);
	accepted("RD: an IP-VRF entry without an l3vni has no RD to compare",
		 TREE(SVC(VPLS(BD("bd100", "100", "")))
			      BT1L(BASE(""), "\"domain\":[{\"name\":\"dc\"}]")));
	/* 10.0.0.2 is below 192.0.0.1 as a number, not in the bytes a little-endian host reads */
	refused("RD: of two shared ipv4 RDs the lowest administrator by its value is named",
		TREE(SVC(VPLS(SHARED_V4_PAIRS)) BT1(BASE(""))),
		"rd ipv4 10.0.0.2:7 is in vpls bd200 and in vpls bd400: " BGP_MODEL_EVPN_SHARED_RD);
}

/* vrf default's body with one static EVPN route of the RD list (rd-as2, rd-ipv4, rd-as4) */
#define NET(list, admin, number)                                                                  \
	",\"address-family\":{\"l2vpn-evpn\":{\"network\":{\"" list                               \
	"\":[{\"administrator\":" admin ",\"assigned-number\":" number                            \
	",\"ethernet-tag\":0,\"prefix\":\"10.71.1.0/24\",\"label\":10}]}}}"
#define X_NET(list, admin, number)                                                                \
	"/frr-vrf:vrf[name='default']/frr-bgp:bgp/address-family/l2vpn-evpn/network/" list        \
	"[administrator='" admin "'][assigned-number='" number                                    \
	"'][ethernet-tag='0'][prefix='10.71.1.0/24']"

/* A static EVPN route is of no EVPN instance: never under the RD of one */
static void network_rd_cases(void)
{
	refused("network RD: the configured RD of an IP-VRF",
		TREE(SVC() BT1L(BASE(NET("rd-ipv4", "\"192.0.2.1\"", "7")),
				IPVRF_("\"l3vni\":4001" RD_IPV4("192.0.2.1", "7")))),
		X_NET("rd-ipv4", "192.0.2.1",
		      "7") ": rd ipv4 192.0.2.1:7 is the RD of the IP-VRF of vrf t1: " BGP_MODEL_EVPN_NETWORK_RD);
	refused("network RD: the configured RD of a bridge domain",
		TREE(SVC(VPLS(BD("bd100", "100", RD_AS2("65000", "100"))))
			     BT1(BASE(NET("rd-as2", "65000", "100")))),
		X_NET("rd-as2", "65000",
		      "100") ": rd as2 65000:100 is the RD of vpls bd100: " BGP_MODEL_EVPN_NETWORK_RD);
	accepted("network RD: as4 of the numbers of a bridge domain's as2 RD is another RD",
		 TREE(SVC(VPLS(BD("bd100", "100", RD_AS2("65000", "100"))))
			      BT1(BASE(NET("rd-as4", "65000", "100")))));
	accepted("network RD: another RD than the IP-VRF's",
		 TREE(SVC() BT1L(BASE(NET("rd-ipv4", "\"192.0.2.1\"", "8")),
				 IPVRF_("\"l3vni\":4001" RD_IPV4("192.0.2.1", "7")))));
	refused("network RD: with the router-id, the automatic RD of an IP-VRF",
		TREE(SVC() BT1L(BASE(",\"router-id\":\"192.0.2.1\"" NET("rd-ipv4", "\"192.0.2.1\"",
									"4001")),
				IPVRF_("\"l3vni\":4001"))),
		X_NET("rd-ipv4", "192.0.2.1",
		      "4001") ": rd ipv4 192.0.2.1:4001 is the RD of the IP-VRF of vrf t1: " BGP_MODEL_EVPN_NETWORK_RD);
	accepted("network RD: the same without a router-id written (bgpd's at runtime)",
		 TREE(SVC() BT1L(BASE(NET("rd-ipv4", "\"192.0.2.1\"", "4001")),
				 IPVRF_("\"l3vni\":4001"))));
	accepted("network RD: the same with another router-id",
		 TREE(SVC() BT1L(BASE(",\"router-id\":\"192.0.2.9\"" NET("rd-ipv4",
									 "\"192.0.2.1\"", "4001")),
				 IPVRF_("\"l3vni\":4001"))));
}

/*
 * A tree of WALK_COUNT bridge domains with configured RDs ipv4
 * 192.0.2.1:1 to :WALK_COUNT (VNIs from 2 * WALK_COUNT + 1 on) and
 * WALK_COUNT with the automatic indexes WALK_COUNT + 1 to 2 * WALK_COUNT
 * (their VNIs), vrf default's router-id 192.0.2.1. taken, where not
 * 0, is the number of one more configured RD, equal to an index.
 */
#define WALK_COUNT 10000u
#define WALK_HEAD  "{\"frr-services:services\":{\"domain\":[" DC "}],\"vpls\":["
/* the end of the tree: vrf default, the underlay, with its router-id */
#define WALK_TAIL "]}" VRFS(BASE_RID("192.0.2.1")) "}"

/* Appends the bridge domain name with vni and, where not 0, the RD 192.0.2.1:rd. */
static void walk_bd(char **json, const char *sep, const char *name, uint32_t vni, uint32_t rd)
{
	darr_in_strcatf(*json, "%s{\"name\":\"%s\",\"domain\":[{\"name\":\"dc\",", sep, name);
	darr_in_strcatf(*json, "\"evpn\":{\"vni\":%u", vni);
	if (rd) {
		darr_in_strcat(*json, ",\"rd\":{\"ipv4\":{\"administrator\":\"192.0.2.1\",");
		darr_in_strcatf(*json, "\"assigned-number\":%u}}", rd);
	}
	darr_in_strcat(*json, "}}]}");
}

static char *walk_tree(uint32_t taken)
{
	char *json = NULL;
	char name[32];
	uint32_t i;

	darr_in_strcat(json, WALK_HEAD);
	for (i = 1; i <= WALK_COUNT; i++) {
		snprintfrr(name, sizeof(name), "rd%u", i);
		walk_bd(&json, i == 1 ? "" : ",", name, 2 * WALK_COUNT + i, i);
	}
	for (i = WALK_COUNT + 1; i <= 2 * WALK_COUNT; i++) {
		snprintfrr(name, sizeof(name), "auto%u", i);
		walk_bd(&json, ",", name, i, 0);
	}
	if (taken)
		walk_bd(&json, ",", "taken", 3 * WALK_COUNT + 1, taken);
	darr_in_strcat(json, WALK_TAIL);
	return json;
}

/*
 * The configured RDs of the router-id against the automatic indexes: one
 * walk over the two sorted lists, its steps at most one per entry of each,
 * on a valid tree and on one with a single collision at the end.
 */
static void rd_walk_cases(void)
{
	char *json = walk_tree(0);
	size_t steps;

	accepted("RD walk: 10000 configured RDs of the router-id and 10000 indexes", json);
	steps = bgp_model_evpn_rd_walk_steps();
	if (steps > 2 * WALK_COUNT)
		printf("the walk took %zu steps\n", steps);
	check("RD walk: at most one step per configured RD and per index",
	      steps > 0 && steps <= 2 * WALK_COUNT);
	darr_free(json);

	json = walk_tree(2 * WALK_COUNT);
	refused("RD walk: the last index taken by one more configured RD", json,
		"rd ipv4 192.0.2.1:20000 of vpls taken is the automatic RD of vpls auto20000: " BGP_MODEL_EVPN_AUTO_RD_TAKEN);
	steps = bgp_model_evpn_rd_walk_steps();
	if (steps > 2 * WALK_COUNT + 1)
		printf("the walk took %zu steps\n", steps);
	check("RD walk: the same bound where the walk finds the collision",
	      steps > 0 && steps <= 2 * WALK_COUNT + 1);
	darr_free(json);
}

/* advertise-primary-ip of the IP-VRF of t1 with the address addr and the rest body */
#define PIP_(addr, body)                                                                          \
	IPVRF_("\"l3vni\":4001,\"advertise-primary-ip\":{\"address\":\"" addr "\"" body "}")

/* The primary address takes either family, an address remote VTEPs can encapsulate towards */
static void primary_ip_cases(void)
{
	static const char *const unusable[] = {
		"0.0.0.0", "255.255.255.255", "127.0.0.1", "224.0.0.5", "169.254.1.1", "::",
		"::1",	   "ff02::5",	      "fe80::1",
	};
	char name[128], json[512];
	size_t at;

	accepted("primary IP: an IPv4 address", TREE(SVC() BT1L(BASE(""), PIP_("192.0.2.1", ""))));
	accepted("primary IP: an IPv6 address",
		 TREE(SVC() BT1L(BASE(""), PIP_("2001:db8::1", ""))));
	/* class E is no broadcast: lib's ipv4_unicast_valid() takes it too */
	accepted("primary IP: a class E address",
		 TREE(SVC() BT1L(BASE(""), PIP_("240.0.0.1", ""))));
	accepted("primary IP: an IPv6 address with a MAC",
		 TREE(SVC() BT1L(BASE(""), PIP_("2001:db8::1", ",\"mac\":\"02:00:00:00:00:01\""))));
	for (at = 0; at < array_size(unusable); at++) {
		snprintfrr(name, sizeof(name), "primary IP: %s is refused", unusable[at]);
		snprintfrr(json, sizeof(json), TREE(SVC() BT1L(BASE(""), PIP_("%s", ""))),
			   unusable[at]);
		refused(name, json,
			X_IPVRF "/evpn/advertise-primary-ip/address: " BGP_MODEL_EVPN_PIP_ADDRESS);
	}
	refused("primary IP: an address nobody can use is refused without the l3vni too",
		TREE(SVC() BT1L(BASE(""), IPVRF_("\"advertise-primary-ip\":{\"address\":\"::1\"}"))),
		X_IPVRF "/evpn/advertise-primary-ip/address: " BGP_MODEL_EVPN_PIP_ADDRESS);
}

/* frr-services with the domain dc whose underlay is the vrf u, and the vrf entries vrfs */
#define SVC_U(u, vrfs)                                                                            \
	"\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"" u           \
	"\",\"transport\":{\"vxlan\":{}}}]}" VRFS(vrfs)
/* the same with a setting only bgpd applies in the domain's evpn */
#define SVC_UE(u, vrfs)                                                                                \
	"\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"" u                \
	"\",\"transport\":{\"vxlan\":{}},\"evpn\":{\"auto-route-target-format\":\"rfc8365\"}}]}" VRFS( \
		vrfs)
/* the same without an underlay-vrf */
#define SVC_NOU(vrfs)                                                                                   \
	"\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"transport\":{\"vxlan\":{}}}]}" VRFS( \
		vrfs)
/* a neighbor of an instance with the EVPN family enabled, and with the session's domain */
#define NB_EVPN                                                                                   \
	",\"neighbor\":[{\"address\":\"10.0.0.2\",\"remote-as\":\"internal\","                    \
	"\"address-family\":{\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}]"
#define NB_DOMAIN                                                                                 \
	",\"neighbor\":[{\"address\":\"10.0.0.2\",\"remote-as\":\"internal\",\"domain\":[\"dc\"]}]"
/* the neighbor with both */
#define NB_EVPN_DOMAIN                                                                             \
	",\"neighbor\":[{\"address\":\"10.0.0.2\",\"remote-as\":\"internal\",\"domain\":[\"dc\"]," \
	"\"address-family\":{\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}]"
#define ND_EVPN                                                                                   \
	",\"neighbor-defaults\":{\"address-family\":{\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}"
/* the vrf u in the VRF underlay with its BGP body (no AS: vrf default's) */
#define U(body)                                                                                   \
	"{\"name\":\"u\",\"linux-vrf\":\"underlay\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"      \
	"\"router-id\":\"10.0.0.1\"" body "}}"
#define U_AS(body) U(",\"autonomous-system\":65002" body)
/* the entry of vrf default with an AS and the l3vpn body */
#define DEFAULT_WITH(l3vpn)                                                                       \
	"{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{\"autonomous-system\":65001}" \
	",\"frr-services:l3vpn\":{" l3vpn "}},"
#define X_DEF_BGP  "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
#define X_U_BGP	   "/frr-vrf:vrf[name='u']/frr-bgp:bgp"
#define X_NB	   "/neighbor[address='10.0.0.2']"
#define X_NB_EVPN  X_NB "/address-family/l2vpn-evpn/admin-state"
#define X_ND_EVPN  "/neighbor-defaults/address-family/l2vpn-evpn/admin-state"
/* a static EVPN IP prefix route of an instance, and its path below the instance */
#define AF_EVPN_ROUTE                                                                             \
	",\"address-family\":{\"l2vpn-evpn\":{\"network\":{\"rd-as2\":[{\"administrator\":65000," \
	"\"assigned-number\":7,\"ethernet-tag\":0,\"prefix\":\"192.0.2.0/24\",\"label\":10}]}}}"
#define X_EVPN_ROUTE                                                                              \
	"/address-family/l2vpn-evpn/network/rd-as2[administrator='65000'][assigned-number='7']"   \
	"[ethernet-tag='0'][prefix='192.0.2.0/24']"

/* The vrf name of bgp_model_underlay() and of bgp_model_underlay_bgp()'s parent on json. */
static void underlay_is(const char *name, const char *json, const char *want, bool with_bgp)
{
	struct lyd_node *dnode = parsed(json);
	const struct lyd_node *l3vpn = dnode ? bgp_model_underlay(dnode) : NULL;
	const struct lyd_node *bgp = dnode ? bgp_model_underlay_bgp(dnode) : NULL;
	bool ok;

	ok = want ? l3vpn && !strcmp(yang_dnode_get_string(l3vpn, "name"), want) : !l3vpn;
	ok = ok &&
	     (with_bgp ? bgp && lyd_parent(bgp) == l3vpn && bgp_model_is_underlay(bgp) : !bgp);
	check(name, ok);
	lyd_free_all(dnode);
}

static void underlay_cases(void)
{
	/* the underlay the rules and bgpd read */
	check("underlay: a domain without underlay-vrf is refused by the schema",
	      !parsed(TREE(SVC_NOU(BASE("") "," U("")))));
	underlay_is("underlay: no domain is vrf default", TREE("\"frr-vrf:vrf\":[" BASE("") "]"),
		    "default", true);
	underlay_is("underlay: default named", TREE(SVC_U("default", BASE("") "," U(""))),
		    "default", true);
	underlay_is("underlay: a non-default vrf named", TREE(SVC_U("u", BASE("") "," U(""))), "u",
		    true);
	underlay_is("underlay: a non-default vrf without BGP",
		    TREE(SVC_U("u", BASE("") ",{\"name\":\"u\",\"type\":\"underlay\"}")), "u",
		    false);
	check("underlay: a missing vrf is refused by its reference",
	      !parsed(TREE(SVC_U("v", BASE("") "," U("")))));

	/* the EVPN family and the session's domain follow the underlay */
	accepted("underlay: default named, EVPN neighbor in vrf default",
		 TREE(SVC_U("default", BASE(NB_EVPN_DOMAIN) "," U(""))));
	refused("underlay: default named, EVPN neighbor in a tenant",
		TREE(SVC_U("default", BASE("") "," U(NB_EVPN))),
		X_U_BGP X_NB_EVPN ": " BGP_MODEL_NOT_OF_FAMILY);
	accepted("underlay: u named, EVPN neighbor, its defaults and its domain in u",
		 TREE(SVC_U("u", BASE("") "," U(NB_EVPN ND_EVPN))));
	accepted("underlay: u named, the session's domain in u",
		 TREE(SVC_U("u", BASE("") "," U(NB_DOMAIN))));
	refused("underlay: u named, EVPN neighbor in vrf default",
		TREE(SVC_U("u", BASE(NB_EVPN) "," U(""))),
		X_DEF_BGP X_NB_EVPN ": " BGP_MODEL_NOT_OF_FAMILY);
	refused("underlay: u named, EVPN neighbor-defaults in vrf default",
		TREE(SVC_U("u", BASE(ND_EVPN) "," U(""))),
		X_DEF_BGP X_ND_EVPN ": " BGP_MODEL_NOT_OF_FAMILY);
	refused("underlay: u named, the session's domain in vrf default",
		TREE(SVC_U("u", BASE(NB_DOMAIN) "," U(""))),
		X_DEF_BGP X_NB "/domain[.='dc']: " BGP_MODEL_DOMAIN_BASE_ONLY);

	/* the static EVPN IP prefix routes follow the underlay as its sessions do */
	refused("underlay: default named, a static EVPN route in another vrf",
		TREE(SVC_U("default", BASE("") "," U(AF_EVPN_ROUTE))),
		X_U_BGP X_EVPN_ROUTE ": " BGP_MODEL_NOT_OF_FAMILY);
	accepted("underlay: default named, a static EVPN route in vrf default",
		 TREE(SVC_U("default", BASE(AF_EVPN_ROUTE) "," U(""))));
	accepted("underlay: u named, a static EVPN route in u",
		 TREE(SVC_U("u", BASE("") "," U(NB_EVPN AF_EVPN_ROUTE))));
	accepted("underlay: u named, a static EVPN route in u with an AS of its own",
		 TREE(SVC_U("u", U_AS(AF_EVPN_ROUTE))));
	refused("underlay: u named, a static EVPN route in vrf default",
		TREE(SVC_U("u", BASE(AF_EVPN_ROUTE) "," U(""))),
		X_DEF_BGP X_EVPN_ROUTE ": " BGP_MODEL_NOT_OF_FAMILY);
	refused("underlay: u named, a static EVPN route in another tenant",
		TREE(SVC_U("u",
			   BASE("") "," U("") ",{\"name\":\"t1\",\"frr-bgp:bgp\":{"
					      "\"autonomous-system\":65001" AF_EVPN_ROUTE "}}")),
		"/frr-vrf:vrf[name='t1']/frr-bgp:bgp" X_EVPN_ROUTE ": " BGP_MODEL_NOT_OF_FAMILY);

	/* the EVPN instance of the settings only bgpd applies */
	accepted("underlay: u named, a setting only bgpd applies with u's AS of its own",
		 TREE(SVC_UE("u", U_AS(""))));
	accepted("underlay: u named, the same with vrf default's AS",
		 TREE(SVC_UE("u", BASE("") "," U(""))));
	accepted("underlay: u named without BGP, a setting only bgpd applies",
		 TREE(SVC_UE("u", BASE("") ",{\"name\":\"u\",\"type\":\"underlay\"}")));

	/* no IP-VRF beside a non-default underlay */
	refused("underlay: u named, an l3vni of u",
		TREE(SVC_U("u",
			   BASE("") ",{\"name\":\"u\",\"linux-vrf\":\"underlay\",\"type\":\"shared\","
				    "\"frr-services:l3vpn\":{" IPVRF_("\"l3vni\":500") "}}")),
		"/frr-vrf:vrf[name='u']/frr-services:l3vpn/domain[name='dc']/evpn/l3vni: " BGP_MODEL_EVPN_UNDERLAY_L3VNI);
	refused("underlay: u named, an l3vni of vrf default",
		TREE(SVC_U("u",
			   "{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{\"autonomous-system\":65001},"
			   "\"frr-services:l3vpn\":{" IPVRF_("\"l3vni\":500") "}}," U(""))),
		"/frr-vrf:vrf[name='default']/frr-services:l3vpn/domain[name='dc']/evpn/l3vni: " BGP_MODEL_EVPN_UNDERLAY_L3VNI);
	refused("underlay: u named, an IP-VRF of vrf default that takes routes without an l3vni",
		TREE(SVC_U("u", DEFAULT_WITH(IPVRF_(RT2_STRIP)) U(""))),
		"/frr-vrf:vrf[name='default']/frr-services:l3vpn/domain[name='dc']/evpn/rt2-irb-model/receive: " BGP_MODEL_EVPN_UNDERLAY_L3VNI);
	accepted("underlay: u named, an entry of vrf default that asks for nothing",
		 TREE(SVC_U("u", DEFAULT_WITH("\"domain\":[{\"name\":\"dc\"}]") U(""))));
	accepted("underlay: u named, an l3vni of a tenant",
		 TREE(SVC_U("u", BASE("") "," U("") "," TENANT1 ",\"frr-services:l3vpn\":{" IPVRF_(
					 "\"l3vni\":500") "}}")));
	accepted("underlay: default named, an l3vni of vrf default",
		 TREE(SVC_U("default",
			    "{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{\"autonomous-system\":"
			    "65001},\"frr-services:l3vpn\":{" IPVRF_("\"l3vni\":500") "}}")));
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

	tenant_bgp_cases();
	base_instance_cases();
	l3vni_cases();
	bd_tenant_cases();
	advertise_cases();
	rd_cases();
	network_rd_cases();
	rd_walk_cases();
	primary_ip_cases();
	underlay_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
