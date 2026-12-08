// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The apply of the ranges of dynamic neighbors in a model bgpd, on trees
 * of the real schema committed through bgpd's finish of /frr-bgp:bgp as
 * the backend runs it (the running tree is the old one during the apply,
 * the committed one after it):
 * - the ranges and the limit of the tree in the instance's table
 *   (bgpd/bgp_listen_range.h): a range added, removed, moved to another
 *   peer-group, the password of its group, the container removed, the
 *   instance ended; a cold start ends equal to a live change.
 *
 * The fixture: no listener (BGP_OPT_NO_LISTEN), no zebra. The default
 * instance is made and ended by the trees.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frr_pthread.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "linklist.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "sockunion.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_listen_range.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_network.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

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

/* The BGP of l3vpn default with AS 65001 and body. */
#define BGP(body)                                                                                 \
	"{\"frr-services:services\":{\"l3vpn\":[{\"name\":\"default\",\"frr-bgp:bgp\":{"          \
	"\"autonomous-system\":65001" body "}}]}}"
/* The peer-groups, each entry after a comma. */
#define GROUPS(entries) ",\"peer-group\":[" entries "]"
/* A peer-group name with remote-as and leaves (each after a comma). */
#define GROUP(name, remote, leaves) "{\"name\":\"" name "\",\"remote-as\":" remote leaves "}"
/* dynamic-neighbors with body. */
#define DYNAMIC(body)	     ",\"dynamic-neighbors\":{" body "}"
#define RANGES(entries)	     "\"range\":[" entries "]"
#define RANGE(prefix, group) "{\"prefix\":\"" prefix "\",\"peer-group\":\"" group "\"}"

/* The tree of json with implicit defaults, NULL where libyang refuses it. */
static struct lyd_node *parsed(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		lyd_free_all(dnode);
		return NULL;
	}
	return dnode;
}

/*
 * Commit json (NULL: the empty tree) as the backend does: bgpd's rules on
 * the candidate, then the finish with the running tree as the old one,
 * then the committed tree replaces the running one. false where the rules
 * refuse it (nothing applied) or it does not parse.
 */
static bool committed(const char *json)
{
	struct lyd_node *new = json ? parsed(json) : NULL;
	struct nb_cb_apply_finish_args args = {};
	struct nb_config *candidate;
	char errmsg[1024] = "";

	if (json && !new)
		return false;
	candidate = nb_config_new(new);
	if (frr_bgp_info.validate_candidate(candidate, NULL, errmsg, sizeof(errmsg)) != NB_OK) {
		printf("refused: %s\n", errmsg);
		nb_config_free(candidate);
		return false;
	}
	args.tree = candidate->dnode;
	args.dnode = candidate->dnode ? candidate->dnode : running_config->dnode;
	args.deleted = !candidate->dnode;
	args.errmsg = errmsg;
	args.errmsg_len = sizeof(errmsg);
	if (args.dnode)
		frr_bgp_info.nodes[0].cbs.apply_finish(&args);
	nb_config_replace(running_config, candidate, false);
	return true;
}

/* The table of bgp as text: "PREFIX GROUP PASSWORD;" per entry, in its order. */
static const char *table_of(const struct bgp *bgp)
{
	static char buf[1024];
	const struct bgp_listen_range *range;
	struct listnode *node;
	size_t len = 0;

	buf[0] = '\0';
	if (!bgp)
		return "(no instance)";
	for (BGP_LISTEN_RANGES(bgp, node, range))
		len += snprintfrr(buf + len, sizeof(buf) - len, "%pFX %s %s;", &range->prefix,
				  range->group, range->password ? range->password : "-");
	return buf;
}

/* Due: the table of the default instance is want. */
static void table_due(const char *name, const char *want)
{
	const char *got = table_of(bgp_get_default());
	bool ok = !strcmp(got, want);

	if (!ok)
		printf("table '%s' where '%s' was due\n", got, want);
	check(name, ok);
}

#define GROUP_G GROUP("G", "\"external\"", "")
#define GROUP_H GROUP("H", "\"internal\"", "")

static void ranges_cases(void)
{
	struct bgp *bgp;

	check("ranges: a tree with a range is taken",
	      committed(BGP(GROUPS(GROUP_G "," GROUP_H)
				    DYNAMIC(RANGES(RANGE("192.0.2.0/24", "G"))))));
	table_due("ranges: the range is in the instance's table", "192.0.2.0/24 G -;");
	bgp = bgp_get_default();
	check("ranges: the limit is the default", bgp && bgp->dynamic_neighbors_limit == 100);

	committed(BGP(GROUPS(GROUP_G "," GROUP_H) DYNAMIC("\"maximum\":7," RANGES(
		RANGE("192.0.2.0/24", "G") "," RANGE("2001:db8::/32",
						     "H") "," RANGE("198.51.100.0/24", "G")))));
	table_due("ranges: two more ranges, in the order of the table",
		  "192.0.2.0/24 G -;198.51.100.0/24 G -;2001:db8::/32 H -;");
	bgp = bgp_get_default();
	check("ranges: the limit is the tree's", bgp && bgp->dynamic_neighbors_limit == 7);

	committed(BGP(GROUPS(GROUP_G "," GROUP_H) DYNAMIC("\"maximum\":7," RANGES(
		RANGE("192.0.2.0/24", "H") "," RANGE("2001:db8::/32", "H")))));
	table_due("ranges: a range removed and one moved to another group",
		  "192.0.2.0/24 H -;2001:db8::/32 H -;");

	committed(
		BGP(GROUPS(GROUP_G "," GROUP("H", "\"internal\"", ",\"tcp-md5-password\":\"one\""))
			    DYNAMIC("\"maximum\":7," RANGES(
				    RANGE("192.0.2.0/24", "H") "," RANGE("2001:db8::/32", "H")))));
	table_due("ranges: the password of the group is the ranges'",
		  "192.0.2.0/24 H one;2001:db8::/32 H one;");

	committed(
		BGP(GROUPS(GROUP_G "," GROUP("H", "\"internal\"", ",\"tcp-md5-password\":\"two\""))
			    DYNAMIC("\"maximum\":7," RANGES(
				    RANGE("192.0.2.0/24", "H") "," RANGE("2001:db8::/32", "H")))));
	table_due("ranges: a changed password of the group",
		  "192.0.2.0/24 H two;2001:db8::/32 H two;");

	committed(BGP(GROUPS(GROUP_G "," GROUP_H) DYNAMIC("\"maximum\":7," RANGES(
		RANGE("192.0.2.0/24", "H") "," RANGE("2001:db8::/32", "H")))));
	table_due("ranges: the password of the group removed",
		  "192.0.2.0/24 H -;2001:db8::/32 H -;");

	committed(BGP(GROUPS(GROUP_G "," GROUP_H)));
	table_due("ranges: the container removed", "");
	bgp = bgp_get_default();
	check("ranges: the limit is the default again", bgp && bgp->dynamic_neighbors_limit == 100);
}

/* The same tree reached from the empty one and from another: the same table and limit. */
#define COLD                                                                                      \
	BGP(GROUPS(GROUP_G "," GROUP("H", "\"internal\"", ",\"tcp-md5-password\":\"pw\""))        \
		    DYNAMIC("\"maximum\":3," RANGES(                                              \
			    RANGE("10.0.0.0/8", "H") "," RANGE("2001:db8:1::/48", "G"))))

static void cold_start_cases(void)
{
	char live[1024];
	struct bgp *bgp;
	int limit;

	committed(BGP(GROUPS(GROUP_G "," GROUP_H) DYNAMIC("\"maximum\":9," RANGES(
		RANGE("10.0.0.0/8", "G") "," RANGE("192.0.2.0/24", "H")))));
	committed(COLD);
	bgp = bgp_get_default();
	strlcpy(live, table_of(bgp), sizeof(live));
	limit = bgp ? bgp->dynamic_neighbors_limit : 0;

	committed(NULL);
	check("cold start: the instance ends with the tree", bgp_get_default() == NULL);
	committed(COLD);
	bgp = bgp_get_default();
	table_due("cold start: the table equals the live change's", live);
	check("cold start: the limit equals the live change's",
	      bgp && bgp->dynamic_neighbors_limit == limit && limit == 3);
	committed(NULL);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	zprivs_preinit(&bgpd_privs);
	zprivs_init(&bgpd_privs);
	master = event_master_create(NULL);
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	bgp_model_mode_set();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_option_set(BGP_OPT_NO_ZEBRA);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init(0);
	bgp_pthreads_run();

	ranges_cases();
	cold_start_cases();

	printf("end.\n");
	bgp_model_evpn_terminate();
	bgp_pthreads_finish();
	zprivs_terminate(&bgpd_privs);
	return failed;
}
