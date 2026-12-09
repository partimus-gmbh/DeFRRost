// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The RPKI model (frr-bgp-rpki) as mgmtd and bgpd check it, on trees of the
 * real schema:
 * - the leaf table against the schema: every leaf and list below rpki is a
 *   row that bgpd applies, so a leaf the schema gains cannot be taken and
 *   ignored;
 * - an ssh cache is refused where rtrlib has no SSH, and where its host is
 *   no IP address;
 * - a source-address of another family than the host's address is refused;
 * - the rpki of an instance and the first node of a tree that writes RPKI.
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
#include "bgpd/bgp_model_rpki.h"

/* bgp_model_neighbor_af_family() comes with bgpd's objects, which need it */
struct zebra_privs_t bgpd_privs = {};

#define EXPIRE "expire-interval must not be shorter than polling-period."

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_cli_info,
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
	&frr_bgp_rpki_cli_info,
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
	ret = bgp_model_rpki_rules(config, NULL, errmsg, size);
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

/* l3vpn default with AS 65001 and rpki, beside l3vpn red (VRF vrf-red) with rpki. */
#define TREE(rpki, red_rpki)                                                                      \
	"{\"frr-services:services\":{\"l3vpn\":["                                                 \
	"{\"name\":\"default\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,"                     \
	"\"frr-bgp-rpki:rpki\":{" rpki "}}},"                                                     \
	"{\"name\":\"red\",\"vrf\":\"vrf-red\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,"     \
	"\"frr-bgp-rpki:rpki\":{" red_rpki "}}},{\"name\":\"blue\"}]}}"

#define DEFAULT_RPKI "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp/frr-bgp-rpki:rpki"
#define RED_RPKI     "/frr-services:services/l3vpn[name='red']/frr-bgp:bgp/frr-bgp-rpki:rpki"

/* The refusals of a value the socket cannot use. */
#define ZONE "an IPv4 address takes no zone, host must be an address without one or a name"
#define PORT "port 0 cannot be connected to, the port must be 1 to 65535"

/* A cache of preference 1 at host with body. */
#define CACHE(host, body) "\"cache\":[{\"preference\":1,\"host\":\"" host "\"" body "}]"
#define TCP		  ",\"tcp\":{\"port\":3323}"
#define SSH                                                                                       \
	",\"ssh\":{\"port\":22,\"user\":\"rpki\",\"private-key-file\":\"/etc/frr/id\","           \
	"\"known-hosts-file\":\"/etc/frr/known\"}"

/* Every leaf of the container: the timers, a tcp cache with a source, one by name. */
#define EVERY_LEAF                                                                                \
	"\"polling-period\":300,\"retry-interval\":30,\"expire-interval\":600,"                   \
	"\"cache\":[{\"preference\":1,\"host\":\"192.0.2.1\","                                    \
	"\"source-address\":\"192.0.2.2\",\"tcp\":{\"port\":3323}},"                              \
	"{\"preference\":2,\"host\":\"cache.example\",\"tcp\":{\"port\":3323}}]"

static void tree_cases(void)
{
	accepted("tree: every leaf of l3vpn default with a tcp cache", TREE(EVERY_LEAF, ""));
	accepted("tree: no RPKI", TREE("", ""));
	accepted("tree: a tcp cache of a tenant by name, an IPv4 source",
		 TREE("", CACHE("cache.example", ",\"source-address\":\"192.0.2.2\"" TCP)));
	accepted("tree: an IPv6 cache and source",
		 TREE(CACHE("2001:db8::1", ",\"source-address\":\"2001:db8::2\"" TCP), ""));
	refused("source: IPv6 from an IPv4 host",
		TREE(CACHE("192.0.2.1", ",\"source-address\":\"2001:db8::2\"" TCP), ""),
		DEFAULT_RPKI "/cache[preference='1']: " BGP_MODEL_RPKI_SOURCE_FAMILY);
	refused("source: IPv4 from an IPv6 host of a tenant",
		TREE("", CACHE("2001:db8::1", ",\"source-address\":\"192.0.2.2\"" TCP)),
		RED_RPKI "/cache[preference='1']: " BGP_MODEL_RPKI_SOURCE_FAMILY);
	refused("schema: expire shorter than polling",
		TREE("\"polling-period\":900,\"expire-interval\":600", ""), EXPIRE);
	refused("schema: polling past the default expire", TREE("\"polling-period\":7201", ""),
		EXPIRE);
	accepted("schema: polling past the default expire with its expire",
		 TREE("\"polling-period\":7201,\"expire-interval\":7201", ""));
	refused("schema: a cache without transport", TREE(CACHE("192.0.2.1", ""), ""),
		"Mandatory choice \"transport\" data do not exist.");
}

/* The rules of the cache entry of json, rtrlib with SSH or without. */
static void cache_case(const char *name, const char *json, bool ssh_built, const char *want)
{
	char errmsg[1024];
	struct lyd_node *tree = parsed(json, errmsg, sizeof(errmsg));
	const struct lyd_node *cache;
	bool ok;
	int ret;

	assert(tree);
	cache = yang_dnode_get(tree, DEFAULT_RPKI "/cache[preference='1']");
	assert(cache);
	errmsg[0] = '\0';
	ret = bgp_model_rpki_cache_rules(cache, ssh_built, errmsg, sizeof(errmsg));
	ok = want ? ret == NB_ERR_VALIDATION && strstr(errmsg, want) : ret == NB_OK;
	if (!ok)
		printf("got '%s' where '%s' was due\n", errmsg, want ? want : "(accepted)");
	check(name, ok);
	yang_dnode_free(tree);
}

static void cache_cases(void)
{
	cache_case("ssh: every leaf, rtrlib with SSH", TREE(CACHE("192.0.2.1", SSH), ""), true,
		   NULL);
	cache_case("ssh: an IPv6 host, rtrlib with SSH", TREE(CACHE("2001:db8::1", SSH), ""), true,
		   NULL);
	cache_case("ssh: rtrlib without SSH", TREE(CACHE("192.0.2.1", SSH), ""), false,
		   DEFAULT_RPKI "/cache[preference='1']: " BGP_MODEL_RPKI_NO_SSH);
	cache_case("tcp: rtrlib without SSH", TREE(CACHE("192.0.2.1", TCP), ""), false, NULL);
	cache_case("tcp: rtrlib with SSH", TREE(CACHE("192.0.2.1", TCP), ""), true, NULL);
	cache_case("ssh: a host name", TREE(CACHE("cache.example", SSH), ""), true,
		   DEFAULT_RPKI "/cache[preference='1']: " BGP_MODEL_RPKI_SSH_NAME);
	cache_case("ssh: an IPv4 source from an IPv4 host",
		   TREE(CACHE("192.0.2.1", ",\"source-address\":\"192.0.2.2\"" SSH), ""), true,
		   NULL);
	cache_case("ssh: an IPv4 source from an IPv6 host",
		   TREE(CACHE("2001:db8::1", ",\"source-address\":\"192.0.2.2\"" SSH), ""), true,
		   BGP_MODEL_RPKI_SOURCE_FAMILY);

	/* the socket resolves a host with getaddrinfo(), which takes a zone on IPv6 only */
	cache_case("zone: an IPv4 host with a zone, tcp", TREE(CACHE("192.0.2.1%1", TCP), ""),
		   true, DEFAULT_RPKI "/cache[preference='1']: " ZONE);
	cache_case("zone: an IPv4 host with a zone, ssh", TREE(CACHE("192.0.2.1%1", SSH), ""),
		   true, DEFAULT_RPKI "/cache[preference='1']: " ZONE);
	cache_case("zone: an IPv6 host with a zone, tcp", TREE(CACHE("fe80::1%eth0", TCP), ""),
		   true, NULL);
	cache_case("zone: an IPv6 host with a zone, ssh", TREE(CACHE("fe80::1%eth0", SSH), ""),
		   true, NULL);
	cache_case("port: tcp port 0", TREE(CACHE("192.0.2.1", ",\"tcp\":{\"port\":0}"), ""), true,
		   DEFAULT_RPKI "/cache[preference='1']: " PORT);
	cache_case("port: ssh port 0",
		   TREE(CACHE("192.0.2.1", ",\"ssh\":{\"port\":0,\"user\":\"rpki\","
					   "\"private-key-file\":\"/etc/frr/id\"}"),
			""),
		   true, DEFAULT_RPKI "/cache[preference='1']: " PORT);
	refused("port: tcp port 0 of a tenant",
		TREE("", CACHE("192.0.2.1", ",\"tcp\":{\"port\":0}")),
		RED_RPKI "/cache[preference='1']: " PORT);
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

/* The path below rpki of a schema node, cases left out. */
static void schema_path(const struct lysc_node *rpki, const struct lysc_node *node, char *path,
			size_t size)
{
	char below[XPATH_MAXLEN];

	path[0] = '\0';
	for (; node && node != rpki; node = node->parent) {
		if (CHECK_FLAG(node->nodetype, LYS_CHOICE | LYS_CASE))
			continue;
		strlcpy(below, path, sizeof(below));
		snprintfrr(path, size, "%s%s%s", node->name, below[0] ? "/" : "", below);
	}
}

static bool is_row(const char *path)
{
	size_t i;

	for (i = 0; i < bgp_model_rpki_leaves_count; i++)
		if (!strcmp(bgp_model_rpki_leaves[i], path))
			return true;
	return false;
}

/* Every leaf that is no key and every list below rpki is a row, and every row is one. */
static void schema_case(const char *name, const char *rpki_path)
{
	const struct lysc_node *rpki = schema_at(rpki_path), *node;
	char path[XPATH_MAXLEN];
	size_t nodes = 0;
	bool ok = rpki != NULL;

	if (rpki) {
		LYSC_TREE_DFS_BEGIN(rpki, node)
		{
			if (node != rpki && (node->nodetype == LYS_LIST ||
					     (CHECK_FLAG(node->nodetype, LYS_LEAF | LYS_LEAFLIST) &&
					      !lysc_is_key(node)))) {
				nodes++;
				schema_path(rpki, node, path, sizeof(path));
				if (!is_row(path)) {
					printf("%s: no row\n", path);
					ok = false;
				}
			}
			LYSC_TREE_DFS_END(rpki, node);
		}
	}
	if (nodes != bgp_model_rpki_leaves_count) {
		printf("%zu nodes, %zu rows\n", nodes, bgp_model_rpki_leaves_count);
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
	node = bgp_model_rpki_first(tree);
	if (node)
		yang_dnode_get_path(node, xpath, sizeof(xpath));
	if (strcmp(xpath, want))
		printf("got '%s' where '%s' was due\n", xpath, want);
	check(name, !strcmp(xpath, want));
	yang_dnode_free(tree);
}

/* bgp_model_rpki_of() of l3vpn default: written or not. */
static void of_case(const char *name, const char *json, bool want)
{
	char errmsg[1024];
	struct lyd_node *tree = parsed(json, errmsg, sizeof(errmsg));
	const struct lyd_node *bgp;
	bool got;

	assert(tree);
	bgp = yang_dnode_get(tree, "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp");
	got = bgp_model_rpki_of(bgp) != NULL;
	if (got != want)
		printf("got %d where %d was due\n", got, want);
	check(name, got == want);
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

	schema_case("schema: every node below rpki is a row bgpd applies",
		    "/frr-services:services/l3vpn/frr-bgp:bgp/frr-bgp-rpki:rpki");
	tree_cases();
	cache_cases();
	first_case("first: none in a tree without RPKI", TREE("", ""), "");
	first_case("first: a timer of a tenant", TREE("", "\"retry-interval\":30"),
		   RED_RPKI "/retry-interval");
	first_case("first: a cache of l3vpn default", TREE(CACHE("192.0.2.1", TCP), ""),
		   DEFAULT_RPKI "/cache[preference='1']");
	of_case("of: defaults only write nothing", TREE("", ""), false);
	of_case("of: a timer at its default value writes it", TREE("\"polling-period\":3600", ""),
		true);
	of_case("of: a cache", TREE(CACHE("192.0.2.1", TCP), ""), true);

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
