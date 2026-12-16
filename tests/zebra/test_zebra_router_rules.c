// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-router's schema as mgmtd and zebra check it, on trees of the real
 * modules: a tree that sets every node is accepted, the router of an
 * l3vpn included, and each refusal of the schema comes with libyang's text.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "if.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "routemap.h"
#include "routing_nb.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "zebra/zebra_router_model.h"
#include "zebra/zebra_services.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_interface_cli_info, &frr_vrf_cli_info,	&frr_filter_cli_info,
	&frr_route_map_cli_info, &frr_routing_cli_info, &frr_router_cli_info,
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

#define RM "\"frr-route-map:lib\": {\"route-map\": [{\"name\": \"RM\"}]}"

/* clang-format off */
static const char every_node[] = "{" RM ", \"frr-router:router\": {\"forwarding\": {\"ipv4\": true, \"ipv6\": false},\"rib\": {\"work-queue-hold-time\": 20, \"zapi-packets\": 100, \"dataplane-queue-limit\": 300, \"route-map-delay\": 7, \"allow-external-route-update\": true, \"resolve-via-backup\": false, \"pbr-nexthop-resolve\": true, \"kernel-table-import\": [  {\"afi-safi\": \"ipv4-unicast\", \"table-id\": 10, \"distance\": 20, \"route-map\": \"RM\"},  {\"afi-safi\": \"ipv6-multicast\", \"table-id\": 10}]},\"nexthop-group\": {\"kernel-install\": false, \"protocol-only\": true, \"keep-time\": 30, \"resilience\": {\"buckets\": 64, \"idle-timer\": 120, \"unbalanced-timer\": 300}},\"kernel\": {\"netlink-batch\": {\"size\": 4096, \"send-threshold\": 2048}, \"protodown-reason-bit\": 3},\"table-manager\": {\"range\": {\"start\": 5000, \"end\": 6000}},\"mpls\": {\"global-label-block\": {\"start\": 16000, \"end\": 23999}, \"dynamic-label-block\": {\"start\": 50000, \"end\": 60000}, \"static-lsp\": [{\"in-label\": 100, \"next-hop\": [  {\"address\": \"10.0.0.2\", \"out-label\": \"implicit-null\"},  {\"address\": \"2001:db8::2\", \"out-label\": 200}]}], \"fec-binding\": [{\"prefix\": \"10.1.0.0/24\", \"label\": \"explicit-null\"},  {\"prefix\": \"10.2.0.0/24\", \"label\": 400}], \"pseudowire\": [{\"interface\": \"pw0\", \"neighbor\": \"10.0.0.9\",  \"local-label\": 300, \"remote-label\": 301, \"control-word\": false}]},\"fpm\": {\"server\": {\"address\": \"127.0.0.1\", \"port\": 2621}, \"use-next-hop-groups\": false, \"use-route-replace\": false}}}";

/* A tree of frr-router with only part, a member of /frr-router:router. */
#define ROUTER(part) "{" RM ", \"frr-router:router\": {" part "}}"
/* the l3vpn name with its router holding part, alone in the tree */
#define L3VPN_ROUTER(name, part)                                                                   \
	"{" RM ", \"frr-services:services\": {\"l3vpn\": [{\"name\": \"" name                        \
	"\", \"frr-router:router\": {" part "}}]}}"

/* An l3vpn's router that sets every node, in the default l3vpn and another. */
static const char l3vpn_every_node[] = "{" RM ", \"frr-services:services\": {\"l3vpn\": [{\"name\": \"default\", \"frr-router:router\": {\"router-id\": \"1.1.1.1\", \"ipv6-router-id\": \"2001:db8::1\", \"next-hop-tracking\": {\"ipv4-resolve-via-default\": true, \"ipv6-resolve-via-default\": false, \"ipv4-filter\": {\"all-protocols\": \"RM\", \"protocol\": [{\"name\": \"bgp\", \"route-map\": \"RM\"}]}, \"ipv6-filter\": {\"protocol\": [{\"name\": \"ospf6\", \"route-map\": \"RM\"}]}}, \"install-filter\": {\"ipv4\": {\"all-protocols\": \"RM\", \"protocol\": [{\"name\": \"static\", \"route-map\": \"RM\"}]}, \"ipv6\": {\"protocol\": [{\"name\": \"isis\", \"route-map\": \"RM\"}]}}, \"mpls-fec-nexthop-resolution\": true}}, {\"name\": \"a-tenant-with-a-long-name\", \"vrf\": \"red\", \"frr-router:router\": {\"router-id\": \"3.3.3.3\"}}]}}";

static const struct {
	const char *name;
	const char *json;
	const char *want;
} schema_refusals[] = {
	{ "schema: an FPM server without address",
	  ROUTER("\"fpm\": {\"server\": {\"port\": 2620}}"),
	  "Mandatory node \"address\" instance does not exist." },
	{ "schema: a kernel table import of table 253",
	  ROUTER("\"rib\": {\"kernel-table-import\": [{\"afi-safi\": \"ipv4-unicast\", \"table-id\": 253}]}"),
	  "Unsatisfied range - value \"253\" is out of the allowed range." },
	{ "schema: a kernel table import of table 252",
	  ROUTER("\"rib\": {\"kernel-table-import\": [{\"afi-safi\": \"ipv4-unicast\", \"table-id\": 252}]}"),
	  "Unsatisfied range - value \"252\" is out of the allowed range." },
	{ "schema: a label block that ends below its start",
	  ROUTER("\"mpls\": {\"dynamic-label-block\": {\"start\": 60000, \"end\": 50000}}"),
	  "The end of the label block is below its start." },
	{ "schema: a static LSP without nexthop",
	  ROUTER("\"mpls\": {\"static-lsp\": [{\"in-label\": 100}]}"),
	  "Too few \"next-hop\" instances." },
	{ "schema: a pseudowire with one label",
	  ROUTER("\"mpls\": {\"pseudowire\": [{\"interface\": \"pw0\", \"local-label\": 300}]}"),
	  "local-label needs remote-label." },
	{ "schema: a pseudowire with the other label alone",
	  ROUTER("\"mpls\": {\"pseudowire\": [{\"interface\": \"pw0\", \"remote-label\": 300}]}"),
	  "remote-label needs local-label." },
	{ "schema: a pseudowire device name of 16 characters",
	  ROUTER("\"mpls\": {\"pseudowire\": [{\"interface\": \"pw0123456789abcd\"}]}"),
	  "pw0123456789abcd" },
	{ "schema: a pseudowire device name with a colon",
	  ROUTER("\"mpls\": {\"pseudowire\": [{\"interface\": \"pw:1\"}]}"),
	  "\"pw:1\"" },
	{ "schema: a pseudowire device name of one dot",
	  ROUTER("\"mpls\": {\"pseudowire\": [{\"interface\": \".\"}]}"),
	  "\".\"" },
	{ "schema: a pseudowire device name of two dots",
	  ROUTER("\"mpls\": {\"pseudowire\": [{\"interface\": \"..\"}]}"),
	  "\"..\"" },
	{ "schema: resilience without its timers",
	  ROUTER("\"nexthop-group\": {\"resilience\": {\"buckets\": 64}}"),
	  "Mandatory node \"idle-timer\" instance does not exist." },
	{ "schema: a table import that names no route-map",
	  ROUTER("\"rib\": {\"kernel-table-import\": [{\"afi-safi\": \"ipv4-unicast\", \"table-id\": 10, \"route-map\": \"NOPE\"}]}"),
	  "Invalid leafref value \"NOPE\"" },
	{ "schema: a table range that ends below its start",
	  ROUTER("\"table-manager\": {\"range\": {\"start\": 6000, \"end\": 5000}}"),
	  "The end of the table range is below its start." },
	{ "schema: a table range over the reserved tables",
	  ROUTER("\"table-manager\": {\"range\": {\"start\": 200, \"end\": 300}}"),
	  "The range holds one of the reserved tables 252 to 255." },
	{ "schema: a table range that ends in the reserved tables",
	  ROUTER("\"table-manager\": {\"range\": {\"start\": 100, \"end\": 253}}"),
	  "The range holds one of the reserved tables 252 to 255." },
	{ "schema: a table range that starts in the reserved tables",
	  ROUTER("\"table-manager\": {\"range\": {\"start\": 255, \"end\": 300}}"),
	  "The range holds one of the reserved tables 252 to 255." },
	{ "schema: a zoned LSP nexthop",
	  ROUTER("\"mpls\": {\"static-lsp\": [{\"in-label\": 100, \"next-hop\": [{\"address\": \"fe80::1%eth0\", \"out-label\": 200}]}]}"),
	  "fe80::1%eth0" },
	{ "schema: a label bound to two prefixes",
	  ROUTER("\"mpls\": {\"fec-binding\": [{\"prefix\": \"10.1.0.0/24\", \"label\": 400}, {\"prefix\": \"10.2.0.0/24\", \"label\": 400}]}"),
	  "The label is bound to another prefix already." },
	{ "schema: a protodown reason bit of 32",
	  ROUTER("\"kernel\": {\"protodown-reason-bit\": 32}"),
	  "Unsatisfied range - value \"32\" is out of the allowed range." },
	{ "schema: an l3vpn's router ID 0.0.0.0",
	  L3VPN_ROUTER("red", "\"router-id\": \"0.0.0.0\""),
	  "A router ID is not 0.0.0.0." },
	{ "schema: an l3vpn's IPv6 router ID ::",
	  L3VPN_ROUTER("red", "\"ipv6-router-id\": \"::\""),
	  "An IPv6 router ID is not '::'." },
	{ "schema: kernel routes in an install filter",
	  L3VPN_ROUTER("red", "\"install-filter\": {\"ipv4\": {\"protocol\": [{\"name\": \"kernel\", \"route-map\": \"RM\"}]}}"),
	  "Invalid enumeration value \"kernel\"." },
	{ "schema: ospf6 in an IPv4 install filter",
	  L3VPN_ROUTER("red", "\"install-filter\": {\"ipv4\": {\"protocol\": [{\"name\": \"ospf6\", \"route-map\": \"RM\"}]}}"),
	  "Invalid enumeration value \"ospf6\"." },
	{ "schema: ospf in an IPv6 nexthop filter",
	  L3VPN_ROUTER("red", "\"next-hop-tracking\": {\"ipv6-filter\": {\"protocol\": [{\"name\": \"ospf\", \"route-map\": \"RM\"}]}}"),
	  "Invalid enumeration value \"ospf\"." },
	{ "schema: a filter of all protocols that names no route-map",
	  L3VPN_ROUTER("red", "\"install-filter\": {\"ipv4\": {\"all-protocols\": \"NOPE\"}}"),
	  "Invalid leafref value \"NOPE\"" },
	{ "schema: a protocol's filter without route-map",
	  L3VPN_ROUTER("red", "\"next-hop-tracking\": {\"ipv4-filter\": {\"protocol\": [{\"name\": \"bgp\"}]}}"),
	  "Mandatory node \"route-map\" instance does not exist." },
};

/* clang-format on */

static void schema_cases(void)
{
	schema_ok("schema: a tree that sets every node", every_node);
	schema_ok("schema: an l3vpn's router that sets every node", l3vpn_every_node);
	for (size_t i = 0; i < array_size(schema_refusals); i++)
		schema_refused(schema_refusals[i].name, schema_refusals[i].json,
			       schema_refusals[i].want);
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

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
