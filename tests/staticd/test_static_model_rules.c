// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-static's schema and its rules as mgmtd checks them, on trees of the
 * real modules:
 * - a tree with every kind of route and next hop is accepted, and each
 *   refusal of the schema comes with libyang's text;
 * - a prefix with bits set past its length is stored masked, in every
 *   list of routes, so beside its masked prefix it is a duplicate;
 * - the outer source of SRv6 is a unicast address other than ::1;
 * - a blackhole is an ECMP set of its own: a next hop that forwards with
 *   its distance and metric is refused, in every list of routes;
 * - one model at a time: routes of frr-static and of frr-staticd in one
 *   VRF are refused naming both, whichever side the commit changes, the
 *   VRF of an l3vpn included. The static SIDs of frr-staticd and an
 *   instance of frr-staticd without routes do not count.
 * - the BFD monitoring of a gateway: on gateways only, its profile one
 *   that exists, its source of the gateway's family, multi-hop only where
 *   the gateway can be more than one hop away.
 * The rules run as a commit runs them: on the changes from running to the
 * candidate, through the modules' validation and the nodes of other
 * modules that run it.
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
#include "yang.h"

#include "staticd/static_model_rules.h"

static struct event_loop *master;

/* the modules beside frr-static, without rules of their own */
static const struct frr_yang_module_info frr_services_plain = {
	.name = "frr-services",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info frr_routing_plain = {
	.name = "frr-routing",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info frr_staticd_plain = {
	.name = "frr-staticd",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_services_plain,
	&frr_routing_plain,
	&frr_staticd_plain,
	&frr_static_cli_info,
};

static int failed;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/*
 * json as a validated tree with implicit defaults into dnode. False where
 * libyang refuses it, its text in errmsg.
 */
static bool parsed(const char *json, struct lyd_node **dnode, char *errmsg, size_t size)
{
	*dnode = NULL;
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, dnode)) {
		const char *why = ly_errmsg(ly_native_ctx);

		snprintfrr(errmsg, size, "%s", why && *why ? why : ly_last_errmsg());
		lyd_free_all(*dnode);
		*dnode = NULL;
		return false;
	}
	return true;
}

/* libyang takes the tree of json. */
static void schema_ok(const char *name, const char *json)
{
	char errmsg[1024];
	struct lyd_node *dnode;
	bool ok = parsed(json, &dnode, errmsg, sizeof(errmsg));

	if (!ok)
		printf("libyang: %s\n", errmsg);
	lyd_free_all(dnode);
	check(name, ok);
}

/* libyang refuses the tree of json with a text that holds want. */
static void schema_refused(const char *name, const char *json, const char *want)
{
	char errmsg[1024];
	struct lyd_node *dnode;
	bool taken = parsed(json, &dnode, errmsg, sizeof(errmsg));
	bool ok = !taken && strstr(errmsg, want);

	if (taken)
		printf("taken where '%s' was due\n", want);
	else if (!ok)
		printf("got '%s' without '%s'\n", errmsg, want);
	lyd_free_all(dnode);
	check(name, ok);
}

/*
 * The rules on a commit from the tree running to the tree candidate (both
 * JSON): the result, the text in errmsg. A tree libyang refuses fails its
 * case with libyang's text.
 */
static int commit_rules(const char *running, const char *candidate, char *errmsg, size_t size)
{
	struct lyd_node *rnode, *cnode;
	struct nb_config *rconf, *cconf;
	struct nb_config_cbs changes;
	int ret;

	if (!parsed(running, &rnode, errmsg, size))
		return NB_ERR;
	if (!parsed(candidate, &cnode, errmsg, size)) {
		lyd_free_all(rnode);
		return NB_ERR;
	}
	rconf = nb_config_new(rnode);
	cconf = nb_config_new(cnode);
	RB_INIT(nb_config_cbs, &changes);
	nb_config_diff(rconf, cconf, &changes);
	errmsg[0] = '\0';
	ret = nb_candidate_validate_modules(NULL, cconf, &changes, errmsg, size);
	nb_config_diff_del_changes(&changes);
	nb_config_free(rconf);
	nb_config_free(cconf);
	return ret;
}

/* A commit from running to candidate is taken. */
static void taken(const char *name, const char *running, const char *candidate)
{
	char errmsg[1024];
	bool ok = commit_rules(running, candidate, errmsg, sizeof(errmsg)) == NB_OK;

	if (!ok)
		printf("refused: %s\n", errmsg);
	check(name, ok);
}

/* A commit from running to candidate is refused with a text that holds each of parts. */
static void refused(const char *name, const char *running, const char *candidate,
		    const char *const *parts)
{
	char errmsg[1024];
	int ret = commit_rules(running, candidate, errmsg, sizeof(errmsg));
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

/* clang-format off */
/* the trees, by their parts */
#define TREE(x) "{" x "}"
#define SERVICES(x) "\"frr-services:services\": {\"l3vpn\": [" x "]}"
/* an l3vpn with its static routes (the members of static-routes); extra is ", \"vrf\": ..." or "" */
#define L3VPN(name, extra, routes) \
	"{\"name\": \"" name "\"" extra ", \"frr-static:static-routes\": {" routes "}}"
#define PLAIN_L3VPN(name, extra) "{\"name\": \"" name "\"" extra "}"
#define ROUTING(x) \
	"\"frr-routing:routing\": {\"control-plane-protocols\": {\"control-plane-protocol\": [" \
	x "]}}"
/* the instance of frr-staticd of a VRF with body, the members of its container staticd */
#define CLASSIC(vrf, body) \
	"{\"type\": \"frr-staticd:staticd\", \"name\": \"staticd\", \"vrf\": \"" vrf \
	"\", \"frr-staticd:staticd\": {" body "}}"
#define CLASSIC_ROUTE \
	"\"route-list\": [{\"prefix\": \"10.1.0.0/16\", \"src-prefix\": \"::/0\", \"afi-safi\": \"frr-routing:ipv4-unicast\", \"path-list\": [{\"table-id\": 0, \"nh-type\": \"blackhole\", \"vrf\": \"default\", \"gateway\": \"\", \"interface\": \"(null)\"}]}]"
#define CLASSIC_SIDS \
	"\"segment-routing\": {\"srv6\": {\"static-sids\": {\"sid\": [{\"sid\": \"fcbb:bbbb:1:fe01::/64\", \"locator-name\": \"MAIN\"}]}}}"
#define ROUTE(prefix, nh) "\"route\": [{\"prefix\": \"" prefix "\", " nh "}]"
#define BLACKHOLE "\"blackhole\": {}"
#define GATEWAY(addr) "\"gateway\": [{\"address\": \"" addr "\"}]"
/* the l3vpn default with routes, beside the l3vpn T1 (VRF t1) */
#define DFLT(routes) TREE(SERVICES(L3VPN("default", "", routes) ", " PLAIN_L3VPN("T1", ", \"vrf\": \"t1\"")))
#define EMPTY "{}"

/* Every kind of route and next hop, in two l3vpns with one prefix. */
static const char every_kind[] = TREE(SERVICES(L3VPN("default", "",
	      "\"route\": [" "{\"prefix\": \"10.0.0.0/8\", \"gateway\": [{\"address\": \"192.0.2.1\"}, " " {\"address\": \"192.0.2.2\", \"weight\": 2, \"tag\": 7}], " " \"blackhole\": {\"action\": \"reject\", \"distance\": 250}}, " "{\"prefix\": \"2001:db8:1::/48\", \"gateway-on-interface\": [" " {\"address\": \"fe80::1\", \"interface\": \"eth0\"}, " " {\"address\": \"fe80::1\", \"interface\": \"eth1\", \"onlink\": true}]}, " "{\"prefix\": \"198.51.100.0/24\", \"gateway\": [{\"address\": \"2001:db8::1\", \"label\": [16001, 16002]}]}, " "{\"prefix\": \"203.0.113.0/24\", \"interface\": [{\"name\": \"eth2\", \"distance\": 10, \"metric\": 5}]}, " "{\"prefix\": \"10.9.0.0/16\", \"gateway\": [{\"address\": \"10.200.0.1\", \"l3vpn\": \"T1\", \"color\": 3}]}, " "{\"prefix\": \"192.0.2.0/24\", \"interface\": [{\"name\": \"sr0\", \"srv6\": {" " \"segment\": [\"fcbb:bbbb:1:2:3:4:5:6\", \"fcbb:bbbb:7:8:fe00::\"], " " \"encap-behavior\": \"h-encaps-red\", \"encap-source\": \"2001:db8:dead:4::1\"}}]}, " "{\"prefix\": \"2001:db8:5::/48\", \"gateway\": [{\"address\": \"2001:db8::5\", " " \"srv6\": {\"segment\": [\"2001:db8:aa::1\"]}}]}], \"table\": [{\"id\": 100, " ROUTE("0.0.0.0/0", GATEWAY("192.0.2.9")) "}], \"source-specific-route\": [{\"prefix\": \"2001:db8:6::/48\", " " \"source-prefix\": \"2001:db8:7::/48\", " GATEWAY("2001:db8::6") "}], \"multicast-route\": [{\"prefix\": \"192.0.2.0/24\", " GATEWAY("192.0.2.254") "}, " " {\"prefix\": \"2001:db8:8::/48\", \"interface\": [{\"name\": \"eth3\"}]}]") ", " L3VPN("T1", ", \"vrf\": \"t1\"",
	      "\"route\": [{\"prefix\": \"10.0.0.0/8\", " BLACKHOLE "}, " "{\"prefix\": \"0.0.0.0/0\", \"gateway\": [{\"address\": \"192.0.2.1\", \"l3vpn\": \"default\"}]}]")));

static const struct {
	const char *name;
	const char *json;
	const char *want;
} schema_refusals[] = {
	{ "schema: a route without next hop",
	  DFLT("\"route\": [{\"prefix\": \"10.1.0.0/16\"}]"),
	  "A route needs a next hop or a blackhole." },
	{ "schema: a multicast route without next hop",
	  DFLT("\"multicast-route\": [{\"prefix\": \"10.1.0.0/16\"}]"),
	  "A route needs a next hop or a blackhole." },
	{ "schema: a source-specific route without next hop",
	  DFLT("\"source-specific-route\": [{\"prefix\": \"2001:db8:a::/48\", \"source-prefix\": \"2001:db8:b::/48\"}]"),
	  "A route needs a next hop or a blackhole." },
	{ "schema: a route of a table without next hop",
	  DFLT("\"table\": [{\"id\": 5, \"route\": [{\"prefix\": \"10.1.0.0/16\"}]}]"),
	  "A route needs a next hop or a blackhole." },
	{ "schema: a link-local gateway without its interface",
	  DFLT(ROUTE("2001:db8:9::/48", GATEWAY("fe80::1"))),
	  "A link-local gateway needs its interface: gateway-on-interface." },
	{ "schema: an upper case link-local gateway without its interface",
	  DFLT(ROUTE("2001:db8:9::/48", GATEWAY("FEBF::1"))),
	  "A link-local gateway needs its interface: gateway-on-interface." },
	{ "schema: an IPv6 route over an IPv4 gateway",
	  DFLT(ROUTE("2001:db8:9::/48", GATEWAY("192.0.2.1"))),
	  "An IPv6 route takes IPv6 gateways only." },
	{ "schema: an IPv6 route over an IPv4 gateway on an interface",
	  DFLT(ROUTE("2001:db8:9::/48", "\"gateway-on-interface\": [{\"address\": \"192.0.2.1\", \"interface\": \"eth0\"}]")),
	  "An IPv6 route takes IPv6 gateways only." },
	{ "schema: a source-specific route over an IPv4 gateway",
	  DFLT("\"source-specific-route\": [{\"prefix\": \"2001:db8:a::/48\", \"source-prefix\": \"2001:db8:b::/48\", " GATEWAY("192.0.2.1") "}]"),
	  "An IPv6 route takes IPv6 gateways only." },
	{ "schema: an IPv6 multicast route over an IPv4 gateway",
	  DFLT("\"multicast-route\": [{\"prefix\": \"2001:db8:c::/48\", " GATEWAY("192.0.2.1") "}]"),
	  "An IPv6 route takes IPv6 gateways only." },
	{ "schema: an IPv4 source-specific route",
	  DFLT("\"source-specific-route\": [{\"prefix\": \"10.0.0.0/8\", \"source-prefix\": \"2001:db8:b::/48\", " BLACKHOLE "}]"),
	  "\"10.0.0.0/8\" does not match" },
	{ "schema: a leak into an l3vpn that does not exist",
	  DFLT(ROUTE("10.2.0.0/16", "\"gateway\": [{\"address\": \"192.0.2.1\", \"l3vpn\": \"T9\"}]")),
	  "Invalid leafref value \"T9\"" },
	{ "schema: a zoned gateway",
	  DFLT(ROUTE("2001:db8:9::/48", GATEWAY("2001:db8::1%eth0"))),
	  "2001:db8::1%eth0" },
	{ "schema: 17 labels",
	  DFLT(ROUTE("10.3.0.0/16", "\"gateway\": [{\"address\": \"192.0.2.1\", \"label\": [100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116]}]")),
	  "Too many \"label\" instances." },
	{ "schema: a reserved label",
	  DFLT(ROUTE("10.3.0.0/16", "\"gateway\": [{\"address\": \"192.0.2.1\", \"label\": [15]}]")),
	  "Unsatisfied range - value \"15\" is out of the allowed range." },
	{ "schema: one label twice in the stack",
	  DFLT(ROUTE("10.3.0.0/16", "\"gateway\": [{\"address\": \"192.0.2.1\", \"label\": [100, 100]}]")),
	  "Duplicate instance of \"label\"." },
	{ "schema: distance 0",
	  DFLT(ROUTE("10.4.0.0/16", "\"gateway\": [{\"address\": \"192.0.2.1\", \"distance\": 0}]")),
	  "Unsatisfied range - value \"0\" is out of the allowed range." },
	{ "schema: tag 0",
	  DFLT(ROUTE("10.4.0.0/16", "\"gateway\": [{\"address\": \"192.0.2.1\", \"tag\": 0}]")),
	  "Unsatisfied range - value \"0\" is out of the allowed range." },
	{ "schema: weight 0",
	  DFLT(ROUTE("10.4.0.0/16", "\"interface\": [{\"name\": \"eth0\", \"weight\": 0}]")),
	  "Unsatisfied range - value \"0\" is out of the allowed range." },
	{ "schema: color 0",
	  DFLT(ROUTE("10.4.0.0/16", "\"gateway\": [{\"address\": \"192.0.2.1\", \"color\": 0}]")),
	  "Unsatisfied range - value \"0\" is out of the allowed range." },
	{ "schema: a color on an interface",
	  DFLT(ROUTE("10.4.0.0/16", "\"interface\": [{\"name\": \"eth0\", \"color\": 1}]")),
	  "Node \"color\" not found as a child of \"interface\" node." },
	{ "schema: onlink on a gateway without interface",
	  DFLT(ROUTE("10.4.0.0/16", "\"gateway\": [{\"address\": \"192.0.2.1\", \"onlink\": true}]")),
	  "Node \"onlink\" not found as a child of \"gateway\" node." },
	{ "schema: SRv6 without segment",
	  DFLT(ROUTE("10.5.0.0/16", "\"interface\": [{\"name\": \"sr0\", \"srv6\": {}}]")),
	  "Too few \"segment\" instances." },
	{ "schema: 17 SRv6 segments",
	  DFLT(ROUTE("10.5.0.0/16", "\"interface\": [{\"name\": \"sr0\", \"srv6\": {\"segment\": [\"2001:db8:0::1\", \"2001:db8:1::1\", \"2001:db8:2::1\", \"2001:db8:3::1\", \"2001:db8:4::1\", \"2001:db8:5::1\", \"2001:db8:6::1\", \"2001:db8:7::1\", \"2001:db8:8::1\", \"2001:db8:9::1\", \"2001:db8:a::1\", \"2001:db8:b::1\", \"2001:db8:c::1\", \"2001:db8:d::1\", \"2001:db8:e::1\", \"2001:db8:f::1\", \"2001:db8:10::1\"]}}]")),
	  "Too many \"segment\" instances." },
	{ "schema: a kernel table in an l3vpn other than default",
	  TREE(SERVICES(L3VPN("T1", ", \"vrf\": \"t1\"", "\"table\": [{\"id\": 5, " ROUTE("10.0.0.0/8", BLACKHOLE) "}]"))),
	  "Routes of a kernel table belong to the l3vpn named 'default'." },
	{ "schema: kernel table 0",
	  DFLT("\"table\": [{\"id\": 0, " ROUTE("10.0.0.0/8", BLACKHOLE) "}]"),
	  "Unsatisfied range - value \"0\" is out of the allowed range." },
	{ "schema: an interface name of 16 characters",
	  DFLT(ROUTE("10.6.0.0/16", "\"interface\": [{\"name\": \"aaaaaaaaaaaaaaaa\"}]")),
	  "Unsatisfied length" },
	{ "schema: an interface name with a slash",
	  DFLT(ROUTE("10.6.0.0/16", "\"interface\": [{\"name\": \"a/b\"}]")),
	  "Unsatisfied pattern - \"a/b\"" },
	{ "schema: an empty interface name",
	  DFLT(ROUTE("10.6.0.0/16", "\"interface\": [{\"name\": \"\"}]")),
	  "Unsatisfied length" },
	{ "schema: a blackhole action null",
	  DFLT(ROUTE("10.6.0.0/16", "\"blackhole\": {\"action\": \"null\"}")),
	  "Invalid enumeration value \"null\"." },
	{ "schema: a blackhole that leaks",
	  DFLT(ROUTE("10.6.0.0/16", "\"blackhole\": {\"l3vpn\": \"T1\"}")),
	  "Node \"l3vpn\" not found as a child of \"blackhole\" node." },
};

/* the default l3vpn with one route of prefix through a blackhole */
#define DFLT_ROUTE(prefix) DFLT(ROUTE(prefix, BLACKHOLE))
/* the default l3vpn with an SRv6 interface route whose outer source is src */
#define ENCAP(src) \
	DFLT(ROUTE("10.5.0.0/16", "\"interface\": [{\"name\": \"sr0\", \"srv6\": {\"segment\": [\"2001:db8::1\"], \"encap-source\": \"" src "\"}}]"))

/* the trees of the rule of one model: frr-static's side, frr-staticd's side, both */
#define STATIC_DFLT SERVICES(L3VPN("default", "", ROUTE("10.0.0.0/8", BLACKHOLE)))
#define CLASSIC_DFLT ROUTING(CLASSIC("default", CLASSIC_ROUTE))
#define CLASSIC_RED ROUTING(CLASSIC("red", CLASSIC_ROUTE))
#define STATIC_T1(vrf) SERVICES(L3VPN("T1", vrf, ROUTE("10.0.0.0/8", BLACKHOLE)))
/* clang-format on */

static const char *const both_dflt[] = {
	"VRF default has static routes in frr-static and in frr-staticd",
	"/frr-services:services/l3vpn[name='default']/frr-static:static-routes/route[prefix='10.0.0.0/8']",
	"/frr-routing:routing/control-plane-protocols/control-plane-protocol[type='frr-staticd:staticd'][name='staticd'][vrf='default']/frr-staticd:staticd/route-list[prefix='10.1.0.0/16']",
	"configure them in one model",
	NULL,
};

static const char *const both_red[] = {
	"VRF red has static routes in frr-static and in frr-staticd",
	"/frr-services:services/l3vpn[name='T1']/frr-static:static-routes/route[prefix='10.0.0.0/8']",
	"[vrf='red']/frr-staticd:staticd/route-list[prefix='10.1.0.0/16']",
	NULL,
};

static void schema_cases(void)
{
	schema_ok("schema: every kind of route and next hop", every_kind);
	schema_ok("schema: a gateway on an interface by an upper case link-local address",
		  DFLT(ROUTE("2001:db8:9::/48",
			     "\"gateway-on-interface\": [{\"address\": \"FE80::2\", \"interface\": \"eth0\"}]")));
	for (size_t i = 0; i < array_size(schema_refusals); i++)
		schema_refused(schema_refusals[i].name, schema_refusals[i].json,
			       schema_refusals[i].want);
}

/*
 * json is taken, and the entry at xpath holds leaf with the value want:
 * how libyang stores a key it takes.
 */
static void stored(const char *name, const char *json, const char *xpath, const char *leaf,
		   const char *want)
{
	char errmsg[1024];
	struct lyd_node *dnode;
	const struct lyd_node *entry;
	bool ok = parsed(json, &dnode, errmsg, sizeof(errmsg));

	if (!ok)
		printf("libyang: %s\n", errmsg);
	entry = ok ? yang_dnode_get(dnode, xpath) : NULL;
	if (ok && !entry)
		printf("no %s\n", xpath);
	ok = entry && !strcmp(yang_dnode_get_string(entry, "%s", leaf), want);
	if (entry && !ok)
		printf("%s is %s, not %s\n", leaf, yang_dnode_get_string(entry, "%s", leaf), want);
	lyd_free_all(dnode);
	check(name, ok);
}

/* the routes of the l3vpn default */
#define DFLT_ROUTES "/frr-services:services/l3vpn[name='default']/frr-static:static-routes"

/*
 * A prefix with bits set past its length is the route of its masked
 * prefix: libyang stores the key masked, so it is one entry with the
 * masked prefix and a duplicate beside it.
 */
static void prefix_cases(void)
{
	stored("prefix: 10.0.0.1/8 is the route of 10.0.0.0/8", DFLT_ROUTE("10.0.0.1/8"),
	       DFLT_ROUTES "/route[prefix='10.0.0.0/8']", "prefix", "10.0.0.0/8");
	stored("prefix: 2001:db8::1/32 is the route of 2001:db8::/32", DFLT_ROUTE("2001:db8::1/32"),
	       DFLT_ROUTES "/route[prefix='2001:db8::/32']", "prefix", "2001:db8::/32");
	stored("prefix: 0.0.0.1/0 is the route of 0.0.0.0/0", DFLT_ROUTE("0.0.0.1/0"),
	       DFLT_ROUTES "/route[prefix='0.0.0.0/0']", "prefix", "0.0.0.0/0");
	stored("prefix: a route of a table",
	       DFLT("\"table\": [{\"id\": 7, " ROUTE("192.0.2.1/24", BLACKHOLE) "}]"),
	       DFLT_ROUTES "/table[id='7']/route[prefix='192.0.2.0/24']", "prefix", "192.0.2.0/24");
	stored("prefix: a multicast route",
	       DFLT("\"multicast-route\": [{\"prefix\": \"192.0.2.1/24\", " BLACKHOLE "}]"),
	       DFLT_ROUTES "/multicast-route[prefix='192.0.2.0/24']", "prefix", "192.0.2.0/24");
	stored("prefix: both prefixes of a source-specific route",
	       DFLT("\"source-specific-route\": [{\"prefix\": \"2001:db8::1/48\", \"source-prefix\": \"2001:db8:b::1/48\", " BLACKHOLE
		    "}]"),
	       DFLT_ROUTES
	       "/source-specific-route[prefix='2001:db8::/48'][source-prefix='2001:db8:b::/48']",
	       "source-prefix", "2001:db8:b::/48");
	stored("prefix: 192.0.2.1/32 stays", DFLT_ROUTE("192.0.2.1/32"),
	       DFLT_ROUTES "/route[prefix='192.0.2.1/32']", "prefix", "192.0.2.1/32");
	schema_refused("prefix: 10.0.0.1/8 beside 10.0.0.0/8",
		       DFLT("\"route\": [{\"prefix\": \"10.0.0.0/8\", " BLACKHOLE
			    "}, {\"prefix\": \"10.0.0.1/8\", " BLACKHOLE "}]"),
		       "Duplicate instance of \"route\"");
}

static void encap_source_cases(void)
{
	taken("encap-source: 2001:db8:dead::1", EMPTY, ENCAP("2001:db8:dead::1"));
	taken("encap-source: fe80::1", EMPTY, ENCAP("fe80::1"));
	refused("encap-source: ::", EMPTY, ENCAP("::"),
		(const char *const[]){
			"srv6/encap-source: the outer source of SRv6 is a unicast address other than ::1, not ::",
			NULL });
	refused("encap-source: ::1", EMPTY, ENCAP("::1"),
		(const char *const[]){ "other than ::1, not ::1", NULL });
	refused("encap-source: 0:0::1", EMPTY, ENCAP("0:0::1"),
		(const char *const[]){ "other than ::1, not ::1", NULL });
	refused("encap-source: ff02::1", EMPTY, ENCAP("ff02::1"),
		(const char *const[]){ "other than ::1, not ff02::1", NULL });
	refused("encap-source: FF05::2", EMPTY, ENCAP("FF05::2"),
		(const char *const[]){ "not ff05::2", NULL });
}

/* a route of prefix 10.0.0.0/8 with a blackhole of bh and a gateway of gw (their members) */
#define BH_GW(bh, gw)                                                                             \
	DFLT(ROUTE("10.0.0.0/8",                                                                  \
		   "\"blackhole\": {" bh "}, \"gateway\": [{\"address\": \"192.0.2.1\"" gw "}]"))

static void blackhole_cases(void)
{
	static const char *const shared[] = {
		"route[prefix='10.0.0.0/8']: the blackhole and a next hop that forwards share distance 1 and metric 0",
		NULL,
	};

	refused("blackhole: beside a gateway, both unset", EMPTY, BH_GW("", ""), shared);
	refused("blackhole: at distance 1 beside a gateway of none", EMPTY,
		BH_GW("\"distance\": 1", ""), shared);
	refused("blackhole: beside a gateway, both at distance 7 and metric 3", EMPTY,
		BH_GW("\"distance\": 7, \"metric\": 3", ", \"distance\": 7, \"metric\": 3"),
		(const char *const[]){ "share distance 7 and metric 3", NULL });
	refused("blackhole: of a kernel table's route beside an interface", EMPTY,
		DFLT("\"table\": [{\"id\": 7, " ROUTE(
			"10.0.0.0/8",
			"\"blackhole\": {}, \"interface\": [{\"name\": \"eth0\"}]") "}]"),
		(const char *const[]){ "table[id='7']/route[prefix='10.0.0.0/8']",
				       "share distance 1 and metric 0", NULL });
	refused("blackhole: of a multicast route beside a gateway on an interface", EMPTY,
		DFLT("\"multicast-route\": [{\"prefix\": \"10.0.0.0/8\", \"blackhole\": {}, \"gateway-on-interface\": [{\"address\": \"192.0.2.1\", \"interface\": \"eth0\"}]}]"),
		(const char *const[]){ "multicast-route[prefix='10.0.0.0/8']", NULL });
	refused("blackhole: moved to the gateway's distance", BH_GW("\"distance\": 250", ""),
		BH_GW("", ""), shared);
	taken("blackhole: at distance 250 behind a gateway", EMPTY, BH_GW("\"distance\": 250", ""));
	taken("blackhole: at metric 5 beside a gateway", EMPTY, BH_GW("\"metric\": 5", ""));
	taken("blackhole: alone", EMPTY, DFLT(ROUTE("10.0.0.0/8", BLACKHOLE)));
}

static void one_model_cases(void)
{
	/* each alone, and in VRFs of their own */
	taken("one model: frr-static alone", EMPTY, TREE(STATIC_DFLT));
	taken("one model: frr-staticd alone", EMPTY, TREE(CLASSIC_DFLT));
	taken("one model: frr-static in default, frr-staticd in red", EMPTY,
	      TREE(STATIC_DFLT ", " CLASSIC_RED));
	taken("one model: frr-static in l3vpn T1 of VRF blue, frr-staticd in red", EMPTY,
	      TREE(STATIC_T1(", \"vrf\": \"blue\"") ", " CLASSIC_RED));

	/* both in one VRF, in one commit and from each side */
	refused("one model: both in one commit", EMPTY, TREE(STATIC_DFLT ", " CLASSIC_DFLT),
		both_dflt);
	refused("one model: frr-static beside frr-staticd", TREE(CLASSIC_DFLT),
		TREE(STATIC_DFLT ", " CLASSIC_DFLT), both_dflt);
	refused("one model: frr-staticd beside frr-static", TREE(STATIC_DFLT),
		TREE(STATIC_DFLT ", " CLASSIC_DFLT), both_dflt);
	refused("one model: an l3vpn named as the VRF of frr-staticd", TREE(CLASSIC_RED),
		TREE(SERVICES(L3VPN("red", "", ROUTE("10.0.0.0/8", BLACKHOLE))) ", " CLASSIC_RED),
		(const char *const[]){
			"VRF red has static routes in frr-static and in frr-staticd", NULL });
	refused("one model: frr-static of l3vpn T1 in VRF red beside frr-staticd",
		TREE(CLASSIC_RED), TREE(STATIC_T1(", \"vrf\": \"red\"") ", " CLASSIC_RED),
		both_red);
	refused("one model: frr-staticd beside frr-static of l3vpn T1 in VRF red",
		TREE(STATIC_T1(", \"vrf\": \"red\"")),
		TREE(STATIC_T1(", \"vrf\": \"red\"") ", " CLASSIC_RED), both_red);

	/* a change of the VRF of an l3vpn alone */
	refused("one model: the vrf of an l3vpn set to the VRF of frr-staticd",
		TREE(STATIC_T1(", \"vrf\": \"blue\"") ", " CLASSIC_RED),
		TREE(STATIC_T1(", \"vrf\": \"red\"") ", " CLASSIC_RED), both_red);
	refused("one model: the vrf of an l3vpn removed, its name the VRF of frr-staticd",
		TREE(SERVICES(L3VPN("red", ", \"vrf\": \"blue\"",
				    ROUTE("10.0.0.0/8", BLACKHOLE))) ", " CLASSIC_RED),
		TREE(SERVICES(L3VPN("red", "", ROUTE("10.0.0.0/8", BLACKHOLE))) ", " CLASSIC_RED),
		(const char *const[]){
			"VRF red has static routes in frr-static and in frr-staticd", NULL });
	taken("one model: the vrf of an l3vpn moved away from frr-staticd's VRF",
	      TREE(STATIC_T1(", \"vrf\": \"blue\"") ", " CLASSIC_RED),
	      TREE(STATIC_T1(", \"vrf\": \"green\"") ", " CLASSIC_RED));

	/* what does not count */
	taken("one model: frr-static beside the static SIDs of frr-staticd",
	      TREE(ROUTING(CLASSIC("default", CLASSIC_SIDS))),
	      TREE(STATIC_DFLT ", " ROUTING(CLASSIC("default", CLASSIC_SIDS))));
	taken("one model: frr-staticd's SIDs added beside frr-static", TREE(STATIC_DFLT),
	      TREE(STATIC_DFLT ", " ROUTING(CLASSIC("default", CLASSIC_SIDS))));
	taken("one model: frr-static beside an instance of frr-staticd without routes",
	      TREE(ROUTING(CLASSIC("default", ""))),
	      TREE(STATIC_DFLT ", " ROUTING(CLASSIC("default", ""))));
	taken("one model: an l3vpn without routes in frr-staticd's VRF", TREE(CLASSIC_RED),
	      TREE(SERVICES(PLAIN_L3VPN("T1", ", \"vrf\": \"red\"")) ", " CLASSIC_RED));
	taken("one model: frr-static's routes replaced by frr-staticd's in one commit",
	      TREE(STATIC_DFLT), TREE(SERVICES(PLAIN_L3VPN("default", "")) ", " CLASSIC_DFLT));
	refused("one model: a kernel table's route beside frr-staticd", TREE(CLASSIC_DFLT),
		TREE(SERVICES(
			L3VPN("default", "",
			      "\"table\": [{\"id\": 7, " ROUTE("10.0.0.0/8",
							       BLACKHOLE) "}]")) ", " CLASSIC_DFLT),
		(const char *const[]){ "table[id='7']/route[prefix='10.0.0.0/8']", NULL });
	refused("one model: a multicast route beside frr-staticd", TREE(CLASSIC_DFLT),
		TREE(SERVICES(L3VPN("default", "",
				    "\"multicast-route\": [{\"prefix\": \"10.0.0.0/8\", " BLACKHOLE
				    "}]")) ", " CLASSIC_DFLT),
		(const char *const[]){ "multicast-route[prefix='10.0.0.0/8']", NULL });
	refused("one model: a source-specific route beside frr-staticd", TREE(CLASSIC_DFLT),
		TREE(SERVICES(
			L3VPN("default", "",
			      "\"source-specific-route\": [{\"prefix\": \"2001:db8::/48\", \"source-prefix\": \"2001:db8:b::/48\", " BLACKHOLE
			      "}]")) ", " CLASSIC_DFLT),
		(const char *const[]){ "source-specific-route[prefix='2001:db8::/48']", NULL });
}

/* clang-format off */
/* the BFD profile P of frr-bfd */
#define PROFILE_P "\"frr-bfd:bfd\": {\"profile\": [{\"name\": \"P\"}]}"
/* the default l3vpn with routes beside the profile P */
#define DFLT_P(routes) TREE(SERVICES(L3VPN("default", "", routes)) ", " PROFILE_P)
/* a gateway, and a gateway on eth0 with the members extra, monitored with the members bfd */
#define GW_BFD(addr, bfd) "\"gateway\": [{\"address\": \"" addr "\", \"bfd\": {" bfd "}}]"
#define GWIF_BFD(addr, extra, bfd) \
	"\"gateway-on-interface\": [{\"address\": \"" addr "\", \"interface\": \"eth0\"" extra \
	", \"bfd\": {" bfd "}}]"
#define LINK_LOCAL_SINGLE "A link-local gateway takes a single-hop BFD session."
/* frr-staticd's route 10.1.0.0/16 of VRF vrf over 10.0.1.2, monitored */
#define CLASSIC_BFD(vrf) \
	ROUTING(CLASSIC(vrf, "\"route-list\": [{\"prefix\": \"10.1.0.0/16\", \"src-prefix\": \"::/0\", \"afi-safi\": \"frr-routing:ipv4-unicast\", \"path-list\": [{\"table-id\": 0, \"nh-type\": \"ip4\", \"vrf\": \"" vrf "\", \"gateway\": \"10.0.1.2\", \"interface\": \"(null)\", \"bfd-monitoring\": {\"profile\": \"P\"}}]}]"))
#define STATIC_BFD SERVICES(L3VPN("default", "", ROUTE("10.0.0.0/8", GW_BFD("10.0.1.2", "\"profile\": \"P\""))))

static const struct {
	const char *name;
	const char *json;
} bfd_taken[] = {
	{ "bfd: a gateway with every leaf",
	  DFLT_P(ROUTE("10.7.0.0/16", GW_BFD("192.0.2.1", "\"profile\": \"P\", \"multi-hop\": true, \"source-address\": \"192.0.2.100\""))) },
	{ "bfd: a gateway without a leaf",
	  DFLT(ROUTE("10.7.0.0/16", GW_BFD("192.0.2.1", ""))) },
	{ "bfd: multi-hop false, an IPv6 source on an IPv6 gateway",
	  DFLT(ROUTE("2001:db8:7::/48", GW_BFD("2001:db8::1", "\"multi-hop\": false, \"source-address\": \"2001:db8::100\""))) },
	{ "bfd: an IPv4 route over an IPv6 gateway with an IPv6 source",
	  DFLT(ROUTE("10.7.0.0/16", GW_BFD("2001:db8::1", "\"source-address\": \"2001:db8::100\""))) },
	{ "bfd: a gateway on an interface with every leaf",
	  DFLT_P(ROUTE("10.7.0.0/16", GWIF_BFD("192.0.2.1", "", "\"profile\": \"P\", \"multi-hop\": true, \"source-address\": \"192.0.2.100\""))) },
	{ "bfd: a link-local gateway, single hop",
	  DFLT(ROUTE("2001:db8:7::/48", GWIF_BFD("fe80::1", "", "\"multi-hop\": false"))) },
	{ "bfd: an onlink gateway, single hop",
	  DFLT(ROUTE("10.7.0.0/16", GWIF_BFD("192.0.2.1", ", \"onlink\": true", ""))) },
	{ "bfd: an onlink gateway, multi-hop false",
	  DFLT(ROUTE("10.7.0.0/16", GWIF_BFD("192.0.2.1", ", \"onlink\": true", "\"multi-hop\": false"))) },
	{ "bfd: multi-hop to a gateway on an interface that is not onlink",
	  DFLT(ROUTE("10.7.0.0/16", GWIF_BFD("192.0.2.1", ", \"onlink\": false", "\"multi-hop\": true"))) },
};

static const struct {
	const char *name;
	const char *json;
	const char *want;
} bfd_refusals[] = {
	{ "bfd: on an interface",
	  DFLT(ROUTE("10.7.0.0/16", "\"interface\": [{\"name\": \"eth0\", \"bfd\": {}}]")),
	  "Node \"bfd\" not found as a child of \"interface\" node." },
	{ "bfd: on a blackhole",
	  DFLT(ROUTE("10.7.0.0/16", "\"blackhole\": {\"bfd\": {}}")),
	  "Node \"bfd\" not found as a child of \"blackhole\" node." },
	{ "bfd: a profile that does not exist",
	  DFLT(ROUTE("10.7.0.0/16", GW_BFD("192.0.2.1", "\"profile\": \"P\""))),
	  "Invalid leafref value \"P\"" },
	{ "bfd: a profile other than the one that exists",
	  DFLT_P(ROUTE("10.7.0.0/16", GW_BFD("192.0.2.1", "\"profile\": \"Q\""))),
	  "Invalid leafref value \"Q\"" },
	{ "bfd: an IPv6 source on an IPv4 gateway",
	  DFLT(ROUTE("10.7.0.0/16", GW_BFD("192.0.2.1", "\"source-address\": \"2001:db8::100\""))),
	  "The source address of a BFD session is of the gateway's address family." },
	{ "bfd: an IPv4 source on an IPv6 gateway on an interface",
	  DFLT(ROUTE("2001:db8:7::/48", GWIF_BFD("2001:db8::1", "", "\"source-address\": \"192.0.2.100\""))),
	  "The source address of a BFD session is of the gateway's address family." },
	{ "bfd: a zoned source",
	  DFLT(ROUTE("2001:db8:7::/48", GW_BFD("2001:db8::1", "\"source-address\": \"2001:db8::100%eth0\""))),
	  "2001:db8::100%eth0" },
	{ "bfd: multi-hop to an onlink gateway",
	  DFLT(ROUTE("10.7.0.0/16", GWIF_BFD("192.0.2.1", ", \"onlink\": true", "\"multi-hop\": true"))),
	  "An onlink gateway takes a single-hop BFD session." },
	{ "bfd: multi-hop to a link-local gateway",
	  DFLT(ROUTE("2001:db8:7::/48", GWIF_BFD("fe80::1", "", "\"multi-hop\": true"))),
	  LINK_LOCAL_SINGLE },
	{ "bfd: multi-hop to an upper case link-local gateway",
	  DFLT(ROUTE("2001:db8:7::/48", GWIF_BFD("FEBF::1", "", "\"multi-hop\": true"))),
	  LINK_LOCAL_SINGLE },
};
/* clang-format on */

/*
 * The BFD monitoring of a gateway: on gateways only, its profile one that
 * exists, its source of the gateway's family, multi-hop only where the
 * gateway can be more than one hop away. One model per VRF holds with it:
 * frr-static's and frr-staticd's monitored routes never share a VRF.
 */
static void bfd_cases(void)
{
	for (size_t i = 0; i < array_size(bfd_taken); i++)
		schema_ok(bfd_taken[i].name, bfd_taken[i].json);
	for (size_t i = 0; i < array_size(bfd_refusals); i++)
		schema_refused(bfd_refusals[i].name, bfd_refusals[i].json, bfd_refusals[i].want);

	taken("bfd: the profile and its route in one commit", EMPTY,
	      TREE(STATIC_BFD ", " PROFILE_P));
	taken("bfd: frr-static's monitored route in default, frr-staticd's in red", EMPTY,
	      TREE(STATIC_BFD ", " CLASSIC_BFD("red") ", " PROFILE_P));
	refused("bfd: frr-static's monitored route beside frr-staticd's",
		TREE(CLASSIC_BFD("default") ", " PROFILE_P),
		TREE(STATIC_BFD ", " CLASSIC_BFD("default") ", " PROFILE_P), both_dflt);
	refused("bfd: frr-staticd's monitored route beside frr-static's",
		TREE(STATIC_BFD ", " PROFILE_P),
		TREE(STATIC_BFD ", " CLASSIC_BFD("default") ", " PROFILE_P), both_dflt);
}

/* clang-format off */
/* the BFD profiles P and Q of frr-bfd */
#define PROFILES_PQ "\"frr-bfd:bfd\": {\"profile\": [{\"name\": \"P\"}, {\"name\": \"Q\"}]}"
/* the default l3vpn with routes, the l3vpn T1 (VRF t1) with routes t1, the profiles P and Q */
#define DFLT_T1_PQ(routes, t1) \
	TREE(SERVICES(L3VPN("default", "", routes) ", " L3VPN("T1", ", \"vrf\": \"t1\"", t1)) ", " PROFILES_PQ)
#define DFLT_PQ(routes) TREE(SERVICES(L3VPN("default", "", routes)) ", " PROFILES_PQ)
/* a route of prefix over 10.0.1.2, monitored with profile prof, with the members extra */
#define MON(prefix, extra, prof) \
	"{\"prefix\": \"" prefix "\", \"gateway\": [{\"address\": \"10.0.1.2\"" extra ", \"bfd\": {\"profile\": \"" prof "\"}}]}"
/* a route of prefix over 10.0.1.2 on ifname, monitored with profile prof */
#define MON_IF(prefix, ifname, prof) \
	"{\"prefix\": \"" prefix "\", \"gateway-on-interface\": [{\"address\": \"10.0.1.2\", \"interface\": \"" ifname "\", \"bfd\": {\"profile\": \"" prof "\"}}]}"
/* the routes 10.7.0.0/16 and 10.8.0.0/16 over 10.0.1.2, monitored with the profiles a and b */
#define TWO(a, b) DFLT_PQ("\"route\": [" MON("10.7.0.0/16", "", a) ", " MON("10.8.0.0/16", "", b) "]")
#define ONE_P DFLT_PQ("\"route\": [" MON("10.7.0.0/16", "", "P") "]")
#define WITH_TABLE DFLT_PQ("\"route\": [" MON("10.7.0.0/16", "", "P") "], \"table\": [{\"id\": 100, \"route\": [" MON("10.8.0.0/16", "", "Q") "]}]")
#define WITH_MULTICAST DFLT_PQ("\"route\": [" MON("10.7.0.0/16", "", "P") "], \"multicast-route\": [" MON("10.8.0.0/16", "", "Q") "]")
#define T1_EMPTY DFLT_T1_PQ("\"route\": [" MON("10.7.0.0/16", "", "P") "]", "")
#define T1_LEAK DFLT_T1_PQ("\"route\": [" MON("10.7.0.0/16", "", "P") "]", "\"route\": [" MON("10.8.0.0/16", ", \"l3vpn\": \"default\"", "Q") "]")
#define T1_OWN DFLT_T1_PQ("\"route\": [" MON("10.7.0.0/16", "", "P") "]", "\"route\": [" MON("10.8.0.0/16", "", "Q") "]")
#define TWO_IF DFLT_PQ("\"route\": [" MON_IF("10.7.0.0/16", "eth0", "P") ", " MON_IF("10.8.0.0/16", "eth1", "Q") "]")
#define TWO_IF_AND_NONE DFLT_PQ("\"route\": [" MON_IF("10.7.0.0/16", "eth0", "P") ", " MON_IF("10.8.0.0/16", "eth1", "Q") ", " MON("10.9.0.0/16", "", "P") "]")
/* clang-format on */

static const char *const session_p_q[] = { "one BFD session", "10.7.0.0/16", "10.8.0.0/16", NULL };
static const char *const session_if_none[] = { "one BFD session", "10.8.0.0/16", "10.9.0.0/16",
					       NULL };

/*
 * The routes whose monitored gateways are one BFD session agree on its
 * settings, whichever routes, prefixes, lists of routes and l3vpns they
 * are in and whichever side the commit changes. The refusal names both.
 */
static void bfd_session_cases(void)
{
	refused("bfd session: two routes with two profiles in one commit", EMPTY, TWO("P", "Q"),
		session_p_q);
	refused("bfd session: the second route with another profile in a later commit", ONE_P,
		TWO("P", "Q"), session_p_q);
	refused("bfd session: one route's profile changed away from the other's", TWO("P", "P"),
		TWO("P", "Q"), session_p_q);
	taken("bfd session: both routes' profile changed in one commit", TWO("P", "P"),
	      TWO("Q", "Q"));
	refused("bfd session: a route and a route of a kernel table", EMPTY, WITH_TABLE,
		session_p_q);
	refused("bfd session: a route and a multicast route", EMPTY, WITH_MULTICAST, session_p_q);
	refused("bfd session: a route of another l3vpn leaking into the VRF", T1_EMPTY, T1_LEAK,
		session_p_q);
	taken("bfd session: a route of another l3vpn in its own VRF", EMPTY, T1_OWN);
	taken("bfd session: one gateway on two interfaces with two profiles", EMPTY, TWO_IF);
	refused("bfd session: one gateway on two interfaces and without interface", TWO_IF,
		TWO_IF_AND_NONE, session_if_none);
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

	schema_cases();
	prefix_cases();
	encap_source_cases();
	blackhole_cases();
	one_model_cases();
	bfd_cases();
	bfd_session_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
