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

/* The texts of the rules of a range, after its label. */
#define NO_REMOTE_AS                                                                              \
	"peer-group G sets no remote-as: a dynamic neighbor takes its remote-as from the "        \
	"peer-group of its range"
#define NO_FAMILY                                                                                 \
	"peer-group G enables no address family: bgpd accepts no dynamic neighbor without one"
#define BOUND                                                                                     \
	"peer-group G resolves transport/bind-interface: a dynamic neighbor's connection comes "  \
	"in on any interface of the instance, so it is bound to none"
#define LINK_LOCAL                                                                                \
	"lies in fe80::/10: a range takes no link-local addresses, a session on a link is an "    \
	"interface-neighbor"
#define MAPPED                                                                                    \
	"lies in ::ffff:0:0/96, IPv4 addresses in IPv6 spelling, which no IPv4 connection "       \
	"finds: write the range as IPv4"
#define NESTED(outer)                                                                             \
	"lies in the range " outer ": the ranges of an instance do not overlap, so that an "      \
	"address has one peer-group"
#define SHARED                                                                                    \
	"l3vpn default and the views share the listening socket and the TCP MD5 keys of the "     \
	"default VRF, so a range of one of them overlaps no range of another"

/* A view v1 with AS 65010 and body. */
#define VIEW_V1(body) "\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010," body "}]"

/* remote-as of the group: a dynamic neighbor has no layer of its own to set it. */
static void remote_as_cases(void)
{
	refused("remote-as: a range of a group without remote-as",
		BGP("\"peer-group\":[{\"name\":\"G\"}]," RANGE_G), AT_RANGE_G NO_REMOTE_AS);
	/* the candidate of a commit that removes remote-as from G */
	refused("remote-as: removing remote-as from a group a range names",
		BGP("\"peer-group\":[{\"name\":\"G\",\"timers\":{\"keepalive\":10}}],"
		    "\"neighbor\":[{\"address\":\"198.51.100.1\",\"peer-group\":\"G\","
		    "\"remote-as\":65002}]," RANGE_G),
		AT_RANGE_G NO_REMOTE_AS);
	taken("remote-as: a number", BGP(GROUP("65002", "") "," RANGE_G),
	      BASE "/dynamic-neighbors/range[");
	taken("remote-as: internal", BGP(GROUP("\"internal\"", "") "," RANGE_G),
	      BASE "/dynamic-neighbors/range[");
	taken("remote-as: external", BGP(GROUP("\"external\"", "") "," RANGE_G),
	      BASE "/dynamic-neighbors/range[");
	taken("remote-as: auto", BGP(GROUP("\"auto\"", "") "," RANGE_G),
	      BASE "/dynamic-neighbors/range[");
}

/* At least one family resolves enabled for the group. */
static void family_cases(void)
{
	refused("family: the group disables IPv4 unicast, the one family enabled by default",
		BGP(GROUP("\"external\"", ",\"address-family\":{\"ipv4-unicast\":"
					  "{\"admin-state\":\"disable\"}}") "," RANGE_G),
		AT_RANGE_G NO_FAMILY);
	refused("family: neighbor-defaults disables IPv4 unicast",
		BGP("\"neighbor-defaults\":{\"address-family\":{\"ipv4-unicast\":"
		    "{\"admin-state\":\"disable\"}}}," GROUP("\"external\"", "") "," RANGE_G),
		AT_RANGE_G NO_FAMILY);
	taken("family: the group enables IPv6 unicast beside IPv4 unicast disabled",
	      BGP(GROUP("\"external\"", ",\"address-family\":{\"ipv4-unicast\":"
					"{\"admin-state\":\"disable\"},\"ipv6-unicast\":"
					"{\"admin-state\":\"enable\"}}") "," RANGE_G),
	      BASE "/dynamic-neighbors/range[");
	taken("family: the group enables a family neighbor-defaults disables",
	      BGP("\"neighbor-defaults\":{\"address-family\":{\"ipv4-unicast\":"
		  "{\"admin-state\":\"disable\"}}}," GROUP("\"external\"",
							   ",\"address-family\":{\"l2vpn-evpn\":"
							   "{\"admin-state\":\"enable\"}}") "," RANGE_G),
	      BASE "/dynamic-neighbors/range[");
	refused("family: a view's group without a family",
		TOP(VIEW_V1(GROUP("\"external\"", ",\"address-family\":{\"ipv4-unicast\":"
						  "{\"admin-state\":\"disable\"}}") "," RANGE_G)),
		"view v1: dynamic-neighbors/range[prefix='192.0.2.0/24']: " NO_FAMILY);
}

/* bind-interface of the group. */
static void bind_interface_cases(void)
{
	refused("bind-interface: of the group a range names",
		BGP(GROUP("\"external\"",
			  ",\"transport\":{\"bind-interface\":\"eth0\"}") "," RANGE_G),
		AT_RANGE_G BOUND);
	/* a member's own is the member's */
	taken("bind-interface: of a member of the group",
	      BGP(GROUP("\"external\"",
			"") ","
			    "\"neighbor\":[{\"address\":\"198.51.100.1\",\"peer-group\":\"G\","
			    "\"transport\":{\"bind-interface\":\"eth0\"}}]," RANGE_G),
	      BASE "/dynamic-neighbors/range[");
}

/* The prefix of a range. */
static void prefix_cases(void)
{
	refused("prefix: link-local",
		BGP(GROUP("\"external\"", "") "," RANGES(RANGE("fe80::/64", "G"))),
		"l3vpn default: dynamic-neighbors/range[prefix='fe80::/64']: " LINK_LOCAL);
	refused("prefix: fe80::/10 itself",
		BGP(GROUP("\"external\"", "") "," RANGES(RANGE("fe80::/10", "G"))),
		"l3vpn default: dynamic-neighbors/range[prefix='fe80::/10']: " LINK_LOCAL);
	refused("prefix: IPv4-mapped",
		BGP(GROUP("\"external\"", "") "," RANGES(RANGE("::ffff:0:0/96", "G"))),
		"l3vpn default: dynamic-neighbors/range[prefix='::ffff:0.0.0.0/96']: " MAPPED);
	taken("prefix: a range that contains link-local addresses",
	      BGP(GROUP("\"external\"", "") "," RANGES(RANGE("fe00::/7", "G"))),
	      BASE "/dynamic-neighbors/range[");
	/* the bytes of fe80::/10 in IPv4 */
	taken("prefix: IPv4 with the first bytes of fe80::/10",
	      BGP(GROUP("\"external\"", "") "," RANGES(RANGE("254.128.0.0/16", "G"))),
	      BASE "/dynamic-neighbors/range[");
	taken("prefix: ::/0", BGP(GROUP("\"external\"", "") "," RANGES(RANGE("::/0", "G"))),
	      BASE "/dynamic-neighbors/range[");
	taken("prefix: 0.0.0.0/0 without a password",
	      BGP(GROUP("\"external\"", "") "," RANGES(RANGE("0.0.0.0/0", "G"))),
	      BASE "/dynamic-neighbors/range[");
	/* a configured neighbor wins over the range at the accept */
	taken("prefix: a range that covers a configured neighbor",
	      BGP(GROUP("\"external\"",
			"") ","
			    "\"neighbor\":[{\"address\":\"192.0.2.1\",\"remote-as\":65002}]," RANGE_G),
	      BASE "/dynamic-neighbors/range[");
	taken("prefix: a range of a view that covers a neighbor of l3vpn default",
	      BASE_TOP("\"neighbor\":[{\"address\":\"192.0.2.1\",\"remote-as\":65002}]",
		       VIEW_V1(GROUP("\"external\"", "") "," RANGE_G)),
	      "view v1: " VIEW("v1") "/dynamic-neighbors/range[");
}

/* Overlap inside an instance. */
static void overlap_cases(void)
{
	refused("overlap: a range in a range of another group",
		BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"external\"},"
		    "{\"name\":\"H\",\"remote-as\":\"internal\"}]," RANGES(
			    RANGE("10.0.0.0/8", "G") "," RANGE("10.1.0.0/16", "H"))),
		"l3vpn default: dynamic-neighbors/range[prefix='10.1.0.0/16']: " NESTED(
			"10.0.0.0/8"));
	refused("overlap: a range in a range of the same group, written first",
		BGP(GROUP("\"external\"",
			  "") "," RANGES(RANGE("10.1.0.0/16", "G") "," RANGE("10.0.0.0/8", "G"))),
		"l3vpn default: dynamic-neighbors/range[prefix='10.1.0.0/16']: " NESTED(
			"10.0.0.0/8"));
	refused("overlap: of several nested ranges, the first in address order",
		BGP(GROUP("\"external\"", "") "," RANGES(
			RANGE("10.0.0.0/16",
			      "G") "," RANGE("10.2.0.0/16",
					     "G") "," RANGE("10.0.0.0/8",
							    "G") "," RANGE("10.2.3.0/24", "G"))),
		"l3vpn default: dynamic-neighbors/range[prefix='10.0.0.0/16']: " NESTED(
			"10.0.0.0/8"));
	refused("overlap: IPv6",
		BGP(GROUP("\"external\"", "") "," RANGES(
			RANGE("2001:db8::/32", "G") "," RANGE("2001:db8:1::/48", "G"))),
		"l3vpn default: dynamic-neighbors/range[prefix='2001:db8:1::/48']: " NESTED(
			"2001:db8::/32"));
	refused("overlap: in a tenant",
		TENANTS("", L3VPN("t1",
				  GROUP("\"external\"", "") "," RANGES(
					  RANGE("10.0.0.0/8", "G") "," RANGE("10.1.0.0/16", "G")))),
		"l3vpn t1: dynamic-neighbors/range[prefix='10.1.0.0/16']: " NESTED("10.0.0.0/8"));
	taken("overlap: ranges side by side",
	      BGP(GROUP("\"external\"", "") "," RANGES(
		      RANGE("10.0.0.0/16", "G") "," RANGE("10.1.0.0/16",
							  "G") "," RANGE("10.2.0.0/16", "G"))),
	      BASE "/dynamic-neighbors/range[");
	taken("overlap: 0.0.0.0/0 beside ::/0",
	      BGP(GROUP("\"external\"",
			"") "," RANGES(RANGE("0.0.0.0/0", "G") "," RANGE("::/0", "G"))),
	      BASE "/dynamic-neighbors/range[");
}

/* Overlap across l3vpn default and the views, which share the default VRF's listener. */
static void shared_cases(void)
{
	refused("shared: a range of a view in one of l3vpn default",
		BASE_TOP(GROUP("\"external\"", "") "," RANGES(RANGE("10.0.0.0/8", "G")),
			 VIEW_V1(GROUP("\"external\"", "") "," RANGES(RANGE("10.1.0.0/16", "G")))),
		"view v1: dynamic-neighbors/range[prefix='10.1.0.0/16']: lies in the range "
		"10.0.0.0/8 of l3vpn default: " SHARED);
	refused("shared: a range of l3vpn default in one of a view",
		BASE_TOP(GROUP("\"external\"", "") "," RANGES(RANGE("10.1.0.0/16", "G")),
			 VIEW_V1(GROUP("\"external\"", "") "," RANGES(RANGE("10.0.0.0/8", "G")))),
		"l3vpn default: dynamic-neighbors/range[prefix='10.1.0.0/16']: lies in the range "
		"10.0.0.0/8 of view v1: " SHARED);
	refused("shared: the same range in l3vpn default and a view",
		BASE_TOP(GROUP("\"external\"", "") "," RANGE_G,
			 VIEW_V1(GROUP("\"external\"", "") "," RANGE_G)),
		"view v1: dynamic-neighbors/range[prefix='192.0.2.0/24']: is a range of "
		"l3vpn default too: " SHARED);
	refused("shared: two views",
		TOP("\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010," GROUP("\"external\"", "") "," RANGES(
			RANGE("10.0.0.0/8",
			      "G")) "},"
				    "{\"name\":\"v2\",\"autonomous-system\":65020," GROUP(
					    "\"external\"",
					    "") "," RANGES(RANGE("10.1.0.0/16", "G")) "}]"),
		"view v2: dynamic-neighbors/range[prefix='10.1.0.0/16']: lies in the range "
		"10.0.0.0/8 of view v1: " SHARED);
	taken("shared: l3vpn default and a view side by side",
	      BASE_TOP(GROUP("\"external\"", "") "," RANGES(RANGE("10.0.0.0/8", "G")),
		       VIEW_V1(GROUP("\"external\"", "") "," RANGES(RANGE("11.0.0.0/8", "G")))),
	      "view v1: " VIEW("v1") "/dynamic-neighbors/range[");
	/* a tenant has its own VRF, its own socket and keys */
	taken("shared: tenants overlap each other and l3vpn default",
	      TENANTS("," GROUP("\"external\"", "") "," RANGES(RANGE("10.0.0.0/8", "G")),
		      L3VPN("t1",
			    GROUP("\"external\"", "") "," RANGES(
				    RANGE("10.0.0.0/8",
					  "G"))) "," L3VPN("t2",
							   GROUP("\"external\"", "") "," RANGES(
								   RANGE("10.1.0.0/16", "G")))),
	      BASE "/dynamic-neighbors/range[");
	/* the listener and keys come with the VRF */
	taken("shared: a tenant whose VRF does not exist",
	      TENANTS("",
		      "{\"name\":\"t1\",\"vrf\":\"nonexistent\",\"frr-bgp:bgp\":{" GROUP("\"external\"",
											 "") "," RANGE_G
											     "}}"),
	      TENANT("t1") "/dynamic-neighbors/range[");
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
	remote_as_cases();
	family_cases();
	bind_interface_cases();
	prefix_cases();
	overlap_cases();
	shared_cases();
	not_built_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
