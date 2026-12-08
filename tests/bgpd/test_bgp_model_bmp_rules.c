// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The BMP model (frr-bgp-bmp) as mgmtd and bgpd check it, on trees of the
 * real schema:
 * - the leaf table against the schema: every leaf and list below bmp, of
 *   the BGP of an l3vpn and of a view, is a row that bgpd applies, so a
 *   leaf the schema gains cannot be taken and ignored;
 * - a node written below bmp without a row is refused by its path;
 * - monitor-instance names an l3vpn, not a view, and not the l3vpn that
 *   holds the station-group;
 * - the name of the instance a monitor-instance names.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "vty.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_bmp.h"

/* bgp_model_neighbor_af_family() comes with bgpd's objects, which need it */
struct zebra_privs_t bgpd_privs = {};

#define NOT_BUILT "this setting is not built yet in bgpd, remove it from the configuration"
#define SELF	  "monitor-instance names the l3vpn that holds the station-group."

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_cli_info,
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
	&frr_bgp_bmp_cli_info,
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The tree of json as mgmtd validates a candidate, NULL with the error in errmsg. */
static struct lyd_node *parsed(const char *json, char *errmsg, size_t size)
{
	struct lyd_node *dnode = NULL;
	/* not printed, the last one kept for the text */
	uint32_t quiet = LY_LOSTORE_LAST;
	const struct ly_err_item *last;
	LY_ERR err;

	errmsg[0] = '\0';
	ly_err_clean(ly_native_ctx, NULL);
	ly_temp_log_options(&quiet);
	err = lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
				 LYD_VALIDATE_NO_STATE, &dnode);
	ly_temp_log_options(NULL);
	if (err) {
		last = ly_err_last(ly_native_ctx);
		strlcpy(errmsg, last && last->msg ? last->msg : "", size);
		return NULL;
	}
	return dnode;
}

/* The rules on the tree of json: the result, the text (of libyang or the rules) in errmsg. */
static int rules_on(const char *json, char *errmsg, size_t size)
{
	struct lyd_node *dnode = parsed(json, errmsg, size);
	struct nb_config *config;
	int ret;

	if (!dnode)
		return NB_ERR_VALIDATION;
	config = nb_config_new(dnode);
	ret = bgp_model_bmp_rules(config, NULL, errmsg, size);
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

/* Refused, with a text that holds want. */
static void refused(const char *name, const char *json, const char *want)
{
	char errmsg[1024];
	bool ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION &&
		  strstr(errmsg, want);

	if (!ok)
		printf("got '%s' where '%s' was due\n", errmsg, want);
	check(name, ok);
}

#define ACLS                                                                                      \
	"\"frr-filter:lib\":{\"access-list\":[{\"type\":\"ipv4\",\"name\":\"A4\"},"               \
	"{\"type\":\"ipv6\",\"name\":\"A6\"}]}"

/* l3vpn default with AS 65001 and bmp, beside l3vpn red (VRF vrf-red) and the access-lists. */
#define TREE(bmp, red_bmp)                                                                        \
	"{" ACLS ",\"frr-services:services\":{\"l3vpn\":["                                        \
	"{\"name\":\"default\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,"                     \
	"\"frr-bgp-bmp:bmp\":{" bmp "}}},"                                                        \
	"{\"name\":\"red\",\"vrf\":\"vrf-red\",\"frr-bgp:bgp\":{\"frr-bgp-bmp:bmp\":{" red_bmp    \
	"}}},{\"name\":\"blue\"}]}}"

/* TREE() with the view v1 and its bmp. */
#define VIEW_TREE(bmp, view_bmp)                                                                  \
	"{" ACLS ",\"frr-bgp:bgp\":{\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010,"      \
	"\"frr-bgp-bmp:bmp\":{" view_bmp "}}]},"                                                  \
	"\"frr-services:services\":{\"l3vpn\":["                                                  \
	"{\"name\":\"default\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,"                     \
	"\"frr-bgp-bmp:bmp\":{" bmp "}}}]}}"

#define GROUP_PATH BGP_MODEL_BASE "/frr-bgp-bmp:bmp/station-group[name='G']"

/* A station-group G with body. */
#define GROUP(body) "\"station-group\":[{\"name\":\"G\"" body "}]"

/* Every leaf and list of a station-group, monitor-instance aside. */
#define EVERY                                                                                     \
	",\"ipv4-access-list\":\"A4\",\"ipv6-access-list\":\"A6\","                               \
	"\"initiation\":{\"system-description\":\"d\",\"system-name\":\"n\"},"                    \
	"\"statistics\":{\"interval\":1000,\"send-experimental\":false},"                         \
	"\"route-mirroring\":true,"                                                               \
	"\"monitor\":[{\"address-family\":\"ipv4-unicast\",\"adj-rib-in-pre-policy\":true,"       \
	"\"adj-rib-in-post-policy\":true,\"loc-rib\":true},"                                      \
	"{\"address-family\":\"l2vpn-evpn\",\"loc-rib\":true}],"                                  \
	"\"listener\":[{\"address\":\"192.0.2.1\",\"port\":1790}],"                               \
	"\"connect\":[{\"host\":\"192.0.2.9\",\"port\":1791,\"min-retry\":100,"                   \
	"\"max-retry\":1000,\"source-interface\":\"eth0\"}]"

/* A text of n characters of one byte of UTF-8 each, or of two bytes with two_bytes. */
static void text_of(char *buf, size_t size, size_t n, bool two_bytes)
{
	size_t i;

	buf[0] = '\0';
	for (i = 0; i < n; i++)
		strlcat(buf, two_bytes ? "\u00e9" : "e", size);
}

static void initiation_cases(void)
{
	char text[2048], json[4096], want[512];

	text_of(text, sizeof(text), 255, false);
	snprintfrr(json, sizeof(json),
		   TREE(GROUP(",\"initiation\":{\"system-description\":\"%s\"}"), ""), text);
	accepted("initiation: 255 characters of one byte", json);
	text_of(text, sizeof(text), 128, true);
	snprintfrr(json, sizeof(json), TREE(GROUP(",\"initiation\":{\"system-name\":\"%s\"}"), ""),
		   text);
	snprintfrr(want, sizeof(want), "%s/initiation/system-name has 256 bytes: %s", GROUP_PATH,
		   BGP_MODEL_BMP_INITIATION_TOO_LONG);
	refused("initiation: 128 characters of two bytes", json, want);
	text_of(text, sizeof(text), 127, true);
	snprintfrr(json, sizeof(json),
		   VIEW_TREE("", GROUP(",\"initiation\":{\"system-description\":\"%s\"}")), text);
	accepted("initiation: 127 characters of two bytes in a view", json);
}

static void tree_cases(void)
{
	accepted("tree: every leaf of a station-group of l3vpn default",
		 TREE("\"mirror-buffer-limit\":4096," GROUP(EVERY), ""));
	accepted("tree: every leaf of a station-group of a view",
		 VIEW_TREE("", "\"mirror-buffer-limit\":4096," GROUP(EVERY)));
	accepted("tree: a station-group of a tenant",
		 TREE("", GROUP(",\"connect\":[{\"host\":\"collector\",\"port\":1790}]")));
	accepted("tree: no BMP", TREE("", ""));
	accepted("monitor-instance: l3vpn default names a tenant",
		 TREE(GROUP(",\"monitor-instance\":[\"red\",\"blue\"]"), ""));
	accepted("monitor-instance: a tenant names l3vpn default",
		 TREE("", GROUP(",\"monitor-instance\":[\"default\"]")));
	accepted("monitor-instance: a view names l3vpn default and a tenant",
		 VIEW_TREE("", GROUP(",\"monitor-instance\":[\"default\"]")));
	refused("listener: port 0",
		TREE(GROUP(",\"listener\":[{\"address\":\"192.0.2.1\",\"port\":0}]"), ""),
		"value \"0\" is out of the allowed range");
	refused("connect: port 0",
		TREE(GROUP(",\"connect\":[{\"host\":\"192.0.2.9\",\"port\":0}]"), ""),
		"value \"0\" is out of the allowed range");
	initiation_cases();
	refused("monitor-instance: l3vpn default names itself",
		TREE(GROUP(",\"monitor-instance\":[\"red\",\"default\"]"), ""), SELF);
	refused("monitor-instance: a tenant names itself",
		TREE("", GROUP(",\"monitor-instance\":[\"red\"]")), SELF);
	refused("monitor-instance: a view is no l3vpn",
		VIEW_TREE(GROUP(",\"monitor-instance\":[\"v1\"]"), ""), "leafref value \"v1\"");
	refused("monitor-instance: an l3vpn the tree has not",
		TREE(GROUP(",\"monitor-instance\":[\"green\"]"), ""), "leafref value \"green\"");
}

/* The rows less the one at without. */
static size_t rows_without(const char *without, const char **rows)
{
	size_t i, count = 0;

	for (i = 0; i < bgp_model_bmp_leaves_count; i++)
		if (strcmp(bgp_model_bmp_leaves[i], without))
			rows[count++] = bgp_model_bmp_leaves[i];
	return count;
}

/* A node without its row is refused by its path: the first one of a tree. */
static void unbuilt_case(const char *name, const char *without, const char *want)
{
	const char *rows[64];
	size_t count = rows_without(without, rows);
	struct lyd_node *tree;
	const struct lyd_node *node = NULL;
	char errmsg[1024], xpath[XPATH_MAXLEN] = "";

	tree = parsed(TREE("\"mirror-buffer-limit\":4096," GROUP(EVERY), ""), errmsg,
		      sizeof(errmsg));
	assert(tree);
	node = bgp_model_bmp_unbuilt(bgp_model_bmp_of(yang_dnode_get(tree, BGP_MODEL_BASE)), rows,
				     count);
	if (node)
		yang_dnode_get_path(node, xpath, sizeof(xpath));
	if (strcmp(xpath, want))
		printf("got '%s' where '%s' was due\n", xpath, want);
	check(name, !strcmp(xpath, want));
	yang_dnode_free(tree);
}

static void unbuilt_cases(void)
{
	unbuilt_case("unbuilt: a leaf without its row", "station-group/statistics/interval",
		     GROUP_PATH "/statistics/interval");
	unbuilt_case("unbuilt: a list entry without its row", "station-group/listener",
		     GROUP_PATH "/listener[address='192.0.2.1'][port='1790']");
	unbuilt_case("unbuilt: a leaf of the bmp container without its row", "mirror-buffer-limit",
		     BGP_MODEL_BASE "/frr-bgp-bmp:bmp/mirror-buffer-limit");
	unbuilt_case("unbuilt: none with every row", "", "");
}

static const struct lysc_node *schema_at(const char *path)
{
	uint32_t quiet = 0;
	const struct lysc_node *found;

	ly_temp_log_options(&quiet);
	found = lys_find_path(ly_native_ctx, NULL, path, 0);
	ly_temp_log_options(NULL);
	return found;
}

/* The path below bmp of a schema node. */
static void schema_path(const struct lysc_node *bmp, const struct lysc_node *node, char *path,
			size_t size)
{
	char below[XPATH_MAXLEN];

	path[0] = '\0';
	for (; node && node != bmp; node = node->parent) {
		if (CHECK_FLAG(node->nodetype, LYS_CHOICE | LYS_CASE))
			continue;
		strlcpy(below, path, sizeof(below));
		snprintfrr(path, size, "%s%s%s", node->name, below[0] ? "/" : "", below);
	}
}

static bool is_row(const char *path)
{
	size_t i;

	for (i = 0; i < bgp_model_bmp_leaves_count; i++)
		if (!strcmp(bgp_model_bmp_leaves[i], path))
			return true;
	return false;
}

/*
 * Every leaf that is no key and every list below bmp is a row, and every
 * row is a leaf or a list of the schema there.
 */
static void schema_case(const char *name, const char *bmp_path)
{
	const struct lysc_node *bmp = schema_at(bmp_path), *node;
	char path[XPATH_MAXLEN], row[XPATH_MAXLEN];
	size_t nodes = 0, i;
	bool ok = bmp != NULL;

	if (bmp) {
		LYSC_TREE_DFS_BEGIN(bmp, node)
		{
			if (node != bmp && (node->nodetype == LYS_LIST ||
					    (CHECK_FLAG(node->nodetype, LYS_LEAF | LYS_LEAFLIST) &&
					     !lysc_is_key(node)))) {
				nodes++;
				schema_path(bmp, node, path, sizeof(path));
				if (!is_row(path)) {
					printf("%s: no row\n", path);
					ok = false;
				}
			}
			LYSC_TREE_DFS_END(bmp, node);
		}
	}
	for (i = 0; bmp && i < bgp_model_bmp_leaves_count; i++) {
		snprintfrr(row, sizeof(row), "%s/%s", bmp_path, bgp_model_bmp_leaves[i]);
		node = schema_at(row);
		if (!node || !(node->nodetype == LYS_LIST ||
			       CHECK_FLAG(node->nodetype, LYS_LEAF | LYS_LEAFLIST))) {
			printf("%s: no leaf or list of the schema\n", row);
			ok = false;
		}
	}
	if (nodes != bgp_model_bmp_leaves_count) {
		printf("%zu nodes, %zu rows\n", nodes, bgp_model_bmp_leaves_count);
		ok = false;
	}
	check(name, ok);
}

static void first_case(const char *name, const char *json, const char *want)
{
	char errmsg[1024], xpath[XPATH_MAXLEN] = "";
	struct lyd_node *tree = parsed(json, errmsg, sizeof(errmsg));
	const struct lyd_node *node;

	assert(tree);
	node = bgp_model_bmp_first(tree);
	if (node)
		yang_dnode_get_path(node, xpath, sizeof(xpath));
	if (strcmp(xpath, want))
		printf("got '%s' where '%s' was due\n", xpath, want);
	check(name, !strcmp(xpath, want));
	yang_dnode_free(tree);
}

static void name_case(const char *name, const char *l3vpn, const char *want)
{
	char errmsg[1024];
	struct lyd_node *tree = parsed(TREE("", ""), errmsg, sizeof(errmsg));
	const char *got;

	assert(tree);
	got = bgp_model_bmp_instance_name(tree, l3vpn);
	if (want ? !got || strcmp(got, want) : got != NULL)
		printf("got '%s' where '%s' was due\n", got ? got : "(none)",
		       want ? want : "(none)");
	check(name, want ? got && !strcmp(got, want) : got == NULL);
	yang_dnode_free(tree);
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

	schema_case("schema: every node below the bmp of an l3vpn is a row bgpd applies",
		    "/frr-services:services/l3vpn/frr-bgp:bgp/frr-bgp-bmp:bmp");
	schema_case("schema: every node below the bmp of a view is a row bgpd applies",
		    "/frr-bgp:bgp/view/frr-bgp-bmp:bmp");
	tree_cases();
	unbuilt_cases();
	first_case("first: none in a tree without BMP", TREE("", ""), "");
	first_case("first: a station-group of a tenant", TREE("", GROUP("")),
		   "/frr-services:services/l3vpn[name='red']/frr-bgp:bgp/frr-bgp-bmp:bmp/station-group[name='G']");
	first_case("first: the limit of a view", VIEW_TREE("", "\"mirror-buffer-limit\":0"),
		   "/frr-bgp:bgp/view[name='v1']/frr-bgp-bmp:bmp/mirror-buffer-limit");
	name_case("instance: l3vpn default is the default instance", "default", NULL);
	name_case("instance: a tenant is its VRF", "red", "vrf-red");
	name_case("instance: a tenant without vrf is its name", "blue", "blue");

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
