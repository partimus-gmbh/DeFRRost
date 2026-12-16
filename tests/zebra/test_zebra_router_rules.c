// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-router's schema and its rules as mgmtd and zebra check them, on trees
 * of the real modules:
 * - a tree that sets every node is accepted, each refusal of the schema
 *   comes with libyang's text;
 * - one model at a time: a tree where frr-router and the container zebra of
 *   frr-zebra both hold a setting is refused, naming both, for every node
 *   of frr-zebra that counts and from either side of a change. Debugs,
 *   frr-zebra's settings of a VRF and leaves at their implicit default do
 *   not count.
 *
 * The rules run as a commit runs them (nb_candidate_validate_modules() on
 * the changes from running to the candidate), so a case also shows that a
 * change of only one side runs them.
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

static struct event_loop *master;

/* frr-zebra with every feature, so every node of it can be set */
static const char *const zebra_features[] = { "ptm-bfd", "scripting", NULL };

static const struct frr_yang_module_info frr_zebra_plain = {
	.name = "frr-zebra",
	.ignore_cfg_cbs = true,
	.features = (const char **)zebra_features,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info frr_zebra_fpm_plain = {
	.name = "frr-zebra-fpm",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_interface_cli_info, &frr_vrf_cli_info,    &frr_filter_cli_info,
	&frr_route_map_cli_info, &frr_zebra_plain,     &frr_zebra_fpm_plain,
	&frr_routing_cli_info,	 &frr_router_cli_info,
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

/*
 * The rules of the modules as a commit from running to candidate runs
 * them: the result, the text in errmsg. A tree libyang refuses fails its
 * own case.
 */
static int rules_on(const char *running, const char *candidate, char *errmsg, size_t size)
{
	struct lyd_node *rdnode, *cdnode;
	struct nb_config *rconfig, *cconfig;
	struct nb_config_cbs changes;
	int ret;

	errmsg[0] = '\0';
	if (!parsed(running, &rdnode, errmsg, size))
		return NB_ERR;
	if (!parsed(candidate, &cdnode, errmsg, size)) {
		lyd_free_all(rdnode);
		return NB_ERR;
	}
	rconfig = nb_config_new(rdnode);
	cconfig = nb_config_new(cdnode);
	RB_INIT(nb_config_cbs, &changes);
	nb_config_diff(rconfig, cconfig, &changes);
	ret = nb_candidate_validate_modules(cconfig, &changes, errmsg, size);
	nb_config_diff_del_changes(&changes);
	nb_config_free(rconfig);
	nb_config_free(cconfig);
	return ret;
}

/* The rules take the change from running to candidate. */
static void accepted(const char *name, const char *running, const char *candidate)
{
	char errmsg[1024];
	int ret = rules_on(running, candidate, errmsg, sizeof(errmsg));

	if (ret != NB_OK)
		printf("got %d '%s' where the change was to pass\n", ret, errmsg);
	check(name, ret == NB_OK);
}

/* The rules refuse the change with a text that holds each of parts. */
static void refused(const char *name, const char *running, const char *candidate,
		    const char *const *parts)
{
	char errmsg[1024];
	int ret = rules_on(running, candidate, errmsg, sizeof(errmsg));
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
};

/* What frr-router holds in the cases of one model at a time */
#define ROUTER_SET "\"frr-router:router\": {\"forwarding\": {\"ipv4\": true}}"
#define ROUTER_PATH "/frr-router:router/forwarding/ipv4"

/*
 * Every node of frr-zebra that counts: a member of /frr-zebra:zebra (or
 * of /frr-vrf:lib), and the path the refusal names.
 */
static const struct {
	const char *name;
	const char *zebra;
	const char *vrf;
	const char *path;
} zebra_nodes[] = {
	{ "ip-forwarding", "\"ip-forwarding\": true", NULL, "/frr-zebra:zebra/ip-forwarding" },
	{ "ipv6-forwarding", "\"ipv6-forwarding\": false", NULL,
	  "/frr-zebra:zebra/ipv6-forwarding" },
	{ "workqueue-hold-timer", "\"workqueue-hold-timer\": 20", NULL,
	  "/frr-zebra:zebra/workqueue-hold-timer" },
	{ "zapi-packets", "\"zapi-packets\": 100", NULL, "/frr-zebra:zebra/zapi-packets" },
	{ "import-kernel-table",
	  "\"import-kernel-table\": [{\"afi-safi\": \"frr-routing:ipv4-unicast\", \"table-id\": 10}]",
	  NULL, "/frr-zebra:zebra/import-kernel-table[" },
	{ "allow-external-route-update", "\"allow-external-route-update\": [null]", NULL,
	  "/frr-zebra:zebra/allow-external-route-update" },
	{ "dplane-queue-limit", "\"dplane-queue-limit\": 300", NULL,
	  "/frr-zebra:zebra/dplane-queue-limit" },
	{ "nexthop-group resilience",
	  "\"nexthop-group\": {\"resilience\": {\"buckets\": 64, \"idle-timer\": 1, \"unbalanced-timer\": 1}}",
	  NULL, "/frr-zebra:zebra/nexthop-group/resilience" },
	{ "nexthop-group kernel-install", "\"nexthop-group\": {\"kernel-install\": false}", NULL,
	  "/frr-zebra:zebra/nexthop-group/kernel-install" },
	{ "nexthop-group kernel-install-protocol-only",
	  "\"nexthop-group\": {\"kernel-install-protocol-only\": true}", NULL,
	  "/frr-zebra:zebra/nexthop-group/kernel-install-protocol-only" },
	{ "nexthop-group keep-time", "\"nexthop-group\": {\"keep-time\": 30}", NULL,
	  "/frr-zebra:zebra/nexthop-group/keep-time" },
	{ "resolve-via-backup", "\"resolve-via-backup\": false", NULL,
	  "/frr-zebra:zebra/resolve-via-backup" },
	{ "pbr-nexthop-resolve", "\"pbr-nexthop-resolve\": true", NULL,
	  "/frr-zebra:zebra/pbr-nexthop-resolve" },
	{ "netlink-batch-tx-buffer",
	  "\"netlink-batch-tx-buffer\": {\"size\": 4096, \"send-threshold\": 2048}", NULL,
	  "/frr-zebra:zebra/netlink-batch-tx-buffer" },
	{ "protodown-reason-bit", "\"protodown-reason-bit\": 3", NULL,
	  "/frr-zebra:zebra/protodown-reason-bit" },
	{ "on-rib-process-script", "\"on-rib-process-script\": \"s\"", NULL,
	  "/frr-zebra:zebra/on-rib-process-script" },
	{ "mpls static-lsp",
	  "\"mpls\": {\"static-lsp\": [{\"in-label\": 100, \"nexthop\": [{\"address\": \"10.0.0.2\", \"out-label\": 200}]}]}",
	  NULL, "/frr-zebra:zebra/mpls/static-lsp[in-label='100']" },
	{ "mpls fec-binding", "\"mpls\": {\"fec-binding\": [{\"prefix\": \"10.1.0.0/24\", \"label\": 300}]}",
	  NULL, "/frr-zebra:zebra/mpls/fec-binding[prefix='10.1.0.0/24']" },
	{ "mpls global-label-block", "\"mpls\": {\"global-label-block\": {\"start\": 16000, \"end\": 17000}}",
	  NULL, "/frr-zebra:zebra/mpls/global-label-block" },
	{ "mpls dynamic-label-block",
	  "\"mpls\": {\"dynamic-label-block\": {\"start\": 50000, \"end\": 60000}}", NULL,
	  "/frr-zebra:zebra/mpls/dynamic-label-block" },
	{ "mpls pseudowire", "\"mpls\": {\"pseudowire\": [{\"name\": \"pw0\"}]}", NULL,
	  "/frr-zebra:zebra/mpls/pseudowire[name='pw0']" },
	{ "ptm-enable", "\"ptm-enable\": true", NULL, "/frr-zebra:zebra/ptm-enable" },
	{ "route-map-delay", "\"route-map-delay\": 7", NULL, "/frr-zebra:zebra/route-map-delay" },
	{ "fpm", "\"frr-zebra-fpm:fpm\": {\"use-route-replace\": false}", NULL,
	  "/frr-zebra:zebra/frr-zebra-fpm:fpm/use-route-replace" },
	{ "fpm server", "\"frr-zebra-fpm:fpm\": {\"server\": {\"address\": \"127.0.0.1\"}}", NULL,
	  "/frr-zebra:zebra/frr-zebra-fpm:fpm/server" },
	{ "a leaf set to its default", "\"workqueue-hold-timer\": 10", NULL,
	  "/frr-zebra:zebra/workqueue-hold-timer" },
	{ "table-range of the default VRF", NULL,
	  "{\"name\": \"default\", \"frr-zebra:zebra\": {\"table-range\": {\"start\": 1000, \"end\": 2000}}}",
	  "/frr-vrf:lib/vrf[name='default']/frr-zebra:zebra/table-range" },
};
/* clang-format on */

/* The tree of entry i of zebra_nodes, and frr-router's setting with it. */
static void zebra_tree(size_t i, bool with_router, char *buf, size_t size)
{
	const char *zebra = zebra_nodes[i].zebra;
	const char *vrf = zebra_nodes[i].vrf;

	snprintfrr(buf, size, "{" RM "%s%s%s%s%s%s%s}", zebra ? ", \"frr-zebra:zebra\": {" : "",
		   zebra ? zebra : "", zebra ? "}" : "",
		   vrf ? ", \"frr-vrf:lib\": {\"vrf\": [" : "", vrf ? vrf : "", vrf ? "]}" : "",
		   with_router ? ", " ROUTER_SET : "");
}

static void schema_cases(void)
{
	schema_ok("schema: a tree that sets every node", every_node);
	for (size_t i = 0; i < array_size(schema_refusals); i++)
		schema_refused(schema_refusals[i].name, schema_refusals[i].json,
			       schema_refusals[i].want);
}

static void one_model_cases(void)
{
	static const char router_only[] = "{" RM ", " ROUTER_SET "}";
	char name[256], zebra_only[1024], both[1024];

	accepted("one model: frr-router alone", "{}", every_node);
	accepted("one model: frr-router with a leaf at its default", "{}",
		 ROUTER("\"rib\": {\"work-queue-hold-time\": 10}"));

	for (size_t i = 0; i < array_size(zebra_nodes); i++) {
		const char *const parts[] = { "frr-router and frr-zebra both hold", ROUTER_PATH,
					      zebra_nodes[i].path, NULL };

		zebra_tree(i, false, zebra_only, sizeof(zebra_only));
		zebra_tree(i, true, both, sizeof(both));

		snprintfrr(name, sizeof(name), "one model: frr-zebra's %s alone",
			   zebra_nodes[i].name);
		accepted(name, "{}", zebra_only);
		snprintfrr(name, sizeof(name), "one model: frr-zebra's %s in one change",
			   zebra_nodes[i].name);
		refused(name, "{}", both, parts);
		snprintfrr(name, sizeof(name), "one model: frr-zebra's %s, then frr-router",
			   zebra_nodes[i].name);
		refused(name, zebra_only, both, parts);
		snprintfrr(name, sizeof(name), "one model: frr-router, then frr-zebra's %s",
			   zebra_nodes[i].name);
		refused(name, router_only, both, parts);
	}
}

static void not_counted_cases(void)
{
	static const char *const parts[] = { "frr-router and frr-zebra both hold",
					     "/frr-router:router/rib/work-queue-hold-time",
					     "/frr-zebra:zebra/ip-forwarding", NULL };

	accepted("not counted: frr-zebra's debugs beside frr-router", "{}",
		 "{" RM ", " ROUTER_SET
		 ", \"frr-zebra:zebra\": {\"debugs\": {\"debug-rib\": true}}}");
	accepted("not counted: frr-zebra's router-id of the default VRF beside frr-router", "{}",
		 "{" RM ", " ROUTER_SET
		 ", \"frr-vrf:lib\": {\"vrf\": [{\"name\": \"default\", \"frr-zebra:zebra\": {\"router-id\": \"1.1.1.1\"}}]}}");
	accepted("not counted: frr-router's containers written empty beside frr-zebra", "{}",
		 "{" RM
		 ", \"frr-router:router\": {\"rib\": {}, \"mpls\": {}, \"fpm\": {}}, \"frr-zebra:zebra\": {\"ip-forwarding\": true}}");
	refused("counted: frr-router's leaf set to its default beside frr-zebra", "{}",
		"{" RM
		", \"frr-router:router\": {\"rib\": {\"work-queue-hold-time\": 10}}, \"frr-zebra:zebra\": {\"ip-forwarding\": true}}",
		parts);
	accepted("not counted: the removal of frr-zebra's last setting beside frr-router",
		 "{" RM ", " ROUTER_SET
		 ", \"frr-zebra:zebra\": {\"debugs\": {\"debug-rib\": true}}}",
		 "{" RM ", " ROUTER_SET "}");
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
	one_model_cases();
	not_counted_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
