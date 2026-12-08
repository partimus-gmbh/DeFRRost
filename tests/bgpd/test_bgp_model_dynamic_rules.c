// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The ranges of dynamic neighbors of the BGP model as mgmtd and bgpd check
 * them (bgpd/bgp_model_rules.c), on trees of the real schema (frr-bgp):
 * the peer-group a range names is checked as the neighbor its dynamic
 * neighbors are, a member that sets nothing itself.
 *
 * bgpd does not apply the ranges yet: the rules refuse every range as not
 * built after all other rules. A range the rules take is therefore one the
 * tree is refused for as not built, and nothing else.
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
#include "privs.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgp_model.h"

/* bgp_model_neighbor_af_family() comes with bgpd's objects, which need it */
struct zebra_privs_t bgpd_privs = {};

#define NOT_BUILT "this setting is not built yet in bgpd, remove it from the configuration"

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

/* A validated tree of json, as mgmtd holds a candidate (implicit defaults included). */
static struct lyd_node *tree_of(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	return dnode;
}

/* The rules on the tree of json: the result, the text in errmsg. */
static int rules_on(const char *json, char *errmsg, size_t size)
{
	struct nb_config *config = nb_config_new(tree_of(json));
	int ret;

	errmsg[0] = '\0';
	ret = bgp_model_instance_rules(config, NULL, errmsg, size);
	nb_config_free(config);
	return ret;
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

/*
 * Every rule takes the tree of json: the one refusal is the last check,
 * the ranges not built, by a path that starts with start.
 */
static void taken(const char *name, const char *json, const char *start)
{
	char errmsg[1024];
	const char *tail = ": " NOT_BUILT;
	size_t len;
	bool ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION;

	len = strlen(errmsg);
	ok = ok && !strncmp(errmsg, start, strlen(start)) && len > strlen(tail) &&
	     !strcmp(errmsg + len - strlen(tail), tail);
	if (!ok)
		printf("got '%s' where '%s...%s' was due\n", errmsg, start, tail);
	check(name, ok);
}

/* The BGP of l3vpn default with its AS and body. */
#define BGP(body)                                                                                 \
	"{\"frr-services:services\":{\"l3vpn\":[{\"name\":\"default\",\"frr-bgp:bgp\":{"          \
	"\"autonomous-system\":65001," body "}}]}}"
/* /frr-bgp:bgp with body: the views and all-instances. */
#define TOP(body) "{\"frr-bgp:bgp\":{" body "}}"
/* BGP(base) beside TOP(top). */
#define BASE_TOP(base, top)                                                                       \
	"{\"frr-bgp:bgp\":{" top "},\"frr-services:services\":{\"l3vpn\":[{\"name\":\"default\"," \
	"\"frr-bgp:bgp\":{\"autonomous-system\":65001," base "}}]}}"
/* l3vpn default (AS 65001) with base, beside the l3vpn entries l3vpns. */
#define TENANTS(base, l3vpns)                                                                     \
	"{\"frr-services:services\":{\"l3vpn\":[{\"name\":\"default\",\"frr-bgp:bgp\":{"          \
	"\"autonomous-system\":65001" base "}}," l3vpns "]}}"
/* The l3vpn name with body in its BGP. */
#define L3VPN(name, body) "{\"name\":\"" name "\",\"frr-bgp:bgp\":{" body "}}"

#define BASE	     "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
#define VIEW(name)   "/frr-bgp:bgp/view[name='" name "']"
#define TENANT(name) "/frr-services:services/l3vpn[name='" name "']/frr-bgp:bgp"

/* The list of ranges, each entry "PREFIX","GROUP" in JSON. */
#define RANGES(entries)	     "\"dynamic-neighbors\":{\"range\":[" entries "]}"
#define RANGE(prefix, group) "{\"prefix\":\"" prefix "\",\"peer-group\":\"" group "\"}"
/* The peer-group G with remote-as and leaves (each leaf after a comma). */
#define GROUP(remote, leaves) "\"peer-group\":[{\"name\":\"G\",\"remote-as\":" remote leaves "}]"
/* A range of G of 192.0.2.0/24. */
#define RANGE_G RANGES(RANGE("192.0.2.0/24", "G"))

/* The start of a refusal of the range of G in l3vpn default. */
#define AT_RANGE_G "l3vpn default: dynamic-neighbors/range[prefix='192.0.2.0/24']: "

/* 41 characters of 2 bytes each in UTF-8. */
#define E2  "\xc3\xa9\xc3\xa9"
#define E8  E2 E2 E2 E2
#define E41 E8 E8 E8 E8 E8 "\xc3\xa9"

#define PASSWORD_82 "tcp-md5-password has 82 bytes: a TCP MD5 key holds at most 80 bytes of UTF-8"
#define BOTH_IPV6                                                                                 \
	"address-family/ipv6-unicast and address-family/ipv6-labeled-unicast are both enabled: "  \
	"a neighbor is in unicast or in labeled unicast of IPv6, not in both"

/*
 * The peer-group of a range, checked as a neighbor that is its member and
 * sets nothing itself: its own leaves over neighbor-defaults, the rules of
 * a neighbor on them.
 */
static void group_as_neighbor_cases(void)
{
	taken("group: a range of a group that a neighbor with only it would be",
	      BGP(GROUP("\"external\"", "") "," RANGE_G), BASE "/dynamic-neighbors/range[");
	refused("group: a password of 82 bytes at the group",
		BGP(GROUP("\"external\"", ",\"tcp-md5-password\":\"" E41 "\"") "," RANGE_G),
		AT_RANGE_G "peer-group G: " PASSWORD_82);
	/* a member's own password is the member's, the dynamic neighbors have the group's */
	refused("group: a member's own password does not count for the range",
		BGP(GROUP("\"external\"",
			  ",\"tcp-md5-password\":\"" E41
			  "\"") ","
				"\"neighbor\":[{\"address\":\"198.51.100.1\",\"peer-group\":\"G\","
				"\"tcp-md5-password\":\"short\"}]," RANGE_G),
		AT_RANGE_G "peer-group G: " PASSWORD_82);
	refused("group: local-as of the group is the instance's AS",
		BGP(GROUP("\"external\"", ",\"local-as\":{\"as-number\":65001}") "," RANGE_G),
		AT_RANGE_G
		"peer-group G: local-as/as-number 65001 is the instance's autonomous-system");
	refused("group: a role of the group on an internal session",
		BGP(GROUP("\"internal\"", ",\"local-role\":\"provider\"") "," RANGE_G),
		AT_RANGE_G
		"peer-group G: local-role needs an external session, this one is internal");
	refused("group: route-reflector-client of the group on an external session",
		BGP(GROUP("65002",
			  ",\"address-family\":{\"ipv4-unicast\":{\"route-reflector-client\":true}}") "," RANGE_G),
		AT_RANGE_G "peer-group G: address-family/ipv4-unicast/route-reflector-client needs "
			   "an internal session, this one is external");
	/* neighbor-defaults is a layer of the dynamic neighbors */
	refused("group: labeled unicast of the group beside unicast of neighbor-defaults",
		BGP("\"neighbor-defaults\":{\"address-family\":{\"ipv6-unicast\":"
		    "{\"admin-state\":\"enable\"}}}," GROUP("\"external\"",
							    ",\"address-family\":{\"ipv6-labeled-unicast\":"
							    "{\"admin-state\":\"enable\"}}") "," RANGE_G),
		AT_RANGE_G "peer-group G: " BOTH_IPV6);
	refused("group: ip-transparent of the group without a source",
		BGP(GROUP("\"external\"", ",\"transport\":{\"ip-transparent\":true}") "," RANGE_G),
		AT_RANGE_G "peer-group G: transport/ip-transparent needs transport/source-address "
			   "or transport/source-interface");
	/* a group alone is checked for its name only */
	taken("group: a group no range names is not checked as a neighbor",
	      BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"external\","
		  "\"tcp-md5-password\":\"" E41
		  "\"},{\"name\":\"H\",\"remote-as\":\"external\"}]," RANGES(
			  RANGE("192.0.2.0/24", "H"))),
	      BASE "/dynamic-neighbors/range[");
	refused("group: the group of a view's range on the view's AS",
		TOP("\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010," GROUP(
			"\"external\"", ",\"local-as\":{\"as-number\":65010}") "," RANGE_G "}]"),
		"view v1: dynamic-neighbors/range[prefix='192.0.2.0/24']: peer-group G: "
		"local-as/as-number 65010 is the instance's autonomous-system");
	refused("group: the group of a tenant's range on the AS of l3vpn default",
		TENANTS("", L3VPN("t1", GROUP("\"external\"",
					      ",\"local-as\":{\"as-number\":65001}") "," RANGE_G)),
		"l3vpn t1: dynamic-neighbors/range[prefix='192.0.2.0/24']: peer-group G: "
		"local-as/as-number 65001 is the instance's autonomous-system");
}

/* The ranges stay refused as not built, after every rule. */
static void not_built_cases(void)
{
	taken("not built: the maximum alone", BGP("\"dynamic-neighbors\":{\"maximum\":10}"),
	      BASE "/dynamic-neighbors/maximum");
	taken("not built: a range of a view",
	      TOP("\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010," GROUP("\"external\"",
										  "") "," RANGE_G
										      "}]"),
	      "view v1: " VIEW("v1") "/dynamic-neighbors/range[");
	taken("not built: a range of a tenant",
	      TENANTS("", L3VPN("t1", GROUP("\"external\"", "") "," RANGE_G)),
	      TENANT("t1") "/dynamic-neighbors/range[");
	/* a neighbor's rule refuses before the ranges are reached */
	refused("not built: a neighbor's refusal comes first",
		BGP(GROUP("\"external\"",
			  "") ","
			      "\"neighbor\":[{\"address\":\"198.51.100.1\",\"local-as\":{\"as-number\":65001},"
			      "\"remote-as\":65002}]," RANGE_G),
		"l3vpn default: neighbor 198.51.100.1: local-as/as-number 65001 is the instance's "
		"autonomous-system");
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

	group_as_neighbor_cases();
	not_built_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
