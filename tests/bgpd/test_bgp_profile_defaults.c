// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The profile defaults of frr-bgp (the frr-def:profile blocks, see
 * frr-defaults.yang) as the reader gives them (lib/defaults_yang.h):
 * - the reader loads the blocks of every loaded module and bgpd's keys
 *   without a fault;
 * - every leaf with a profile block below an instance, under the views and
 *   under the l3vpns, has a row here;
 * - each row's leaf has the row's value in each profile, written here as
 *   text, under the views and under the l3vpns: a changed block fails;
 * - a new instance holds the values of the profile it is made under, and
 *   the settings without a profile block hold one value in every profile.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <libyang/libyang.h>

#include "command.h"
#include "debug.h"
#include "defaults.h"
#include "defaults_yang.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_global_cfg.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_network.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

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

enum profile {
	TRADITIONAL,
	DATACENTER,
	PROFILE_MAX,
};

static const char *const profiles[PROFILE_MAX] = {
	[TRADITIONAL] = "traditional",
	[DATACENTER] = "datacenter",
};

/* the two places of an instance's leaves */
static const char *const tops[] = {
	"/frr-bgp:bgp/view/",
	"/frr-services:services/l3vpn/frr-bgp:bgp/",
};

enum held {
	HELD_FLAG = 0,
	HELD_KEEPALIVE,
	HELD_HOLDTIME,
	HELD_CONNECT_RETRY,
};

/*
 * The leaves with a profile block, by their path below an instance, their
 * value in each profile, and what a new instance holds of it (an instance
 * flag, 0 for none, or a timer).
 */
static const struct {
	const char *path;
	const char *value[PROFILE_MAX];
	enum held held;
	uint64_t flag;
} rows[] = {
	{ "neighbor-defaults/enforce-first-as",
	  { "true", "true" },
	  .flag = BGP_FLAG_ENFORCE_FIRST_AS },
	{ "neighbor-defaults/timers/keepalive", { "60", "3" }, HELD_KEEPALIVE },
	{ "neighbor-defaults/timers/holdtime", { "180", "9" }, HELD_HOLDTIME },
	{ "neighbor-defaults/timers/connect-retry", { "30", "10" }, HELD_CONNECT_RETRY },
	{ "neighbor-defaults/timers/connect-retry-backoff",
	  { "true", "false" },
	  .flag = BGP_FLAG_CONNECT_RETRY_BACKOFF },
	{ "neighbor-defaults/capability/dynamic",
	  { "false", "true" },
	  .flag = BGP_FLAG_DYNAMIC_CAPABILITY },
	{ "neighbor-defaults/capability/software-version",
	  { "false", "true" },
	  .flag = BGP_FLAG_SOFT_VERSION_CAPABILITY_OLD },
	{ "ebgp-requires-policy", { "true", "false" }, .flag = BGP_FLAG_EBGP_REQUIRES_POLICY },
	{ "log-neighbor-state-changes", { "false", "true" }, .flag = BGP_FLAG_LOG_NEIGHBOR_CHANGES },
	{ "display/peer-hostname", { "false", "true" }, .flag = BGP_FLAG_SHOW_HOSTNAME },
	{ "display/next-hop-hostname", { "false", "true" }, .flag = BGP_FLAG_SHOW_NEXTHOP_HOSTNAME },
	{ "network-requires-rib-route", { "true", "true" }, .flag = BGP_FLAG_IMPORT_CHECK },
	{ "suppress-duplicate-updates", { "true", "true" }, .flag = BGP_FLAG_SUPPRESS_DUPLICATES },
	{ "send-hard-reset-on-administrative-reset",
	  { "true", "true" },
	  .flag = BGP_FLAG_HARD_ADMIN_RESET },
	{ "best-path/med/deterministic", { "false", "true" }, .flag = BGP_FLAG_DETERMINISTIC_MED },
	{ "graceful-restart/notification",
	  { "true", "true" },
	  .flag = BGP_FLAG_GRACEFUL_NOTIFICATION },
};

/* The flags of a new instance without a profile block: off in every profile. */
static const struct {
	const char *name;
	uint64_t flag;
} plain_flags[] = {
	{ "neighbor-defaults/capability/software-version-latest-encoding",
	  BGP_FLAG_SOFT_VERSION_CAPABILITY_NEW },
	{ "neighbor-defaults/capability/link-local-next-hop", BGP_FLAG_LINK_LOCAL_CAPABILITY },
	{ "route-reflection/apply-outbound-set-actions", BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY },
	{ "best-path/compare-aigp", BGP_FLAG_COMPARE_AIGP },
	{ "default-originate/set-only-route-map unconditional",
	  BGP_FLAG_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL },
};

static unsigned int reader_faults;

static void reader_fault(const char *msg, void *arg)
{
	printf("  %s\n", msg);
	reader_faults++;
}

static int row_of(const char *path)
{
	for (unsigned int r = 0; r < array_size(rows); r++)
		if (!strcmp(rows[r].path, path))
			return r;
	return -1;
}

static bool every_leaf_ok;

/* A leaf with a profile block below one of the tops must have a row. */
static int leaf_walk(const struct lysc_node *snode, void *arg)
{
	char path[XPATH_MAXLEN];
	const char *below = NULL;

	if (!frr_profile_leaf_of(snode))
		return YANG_ITER_CONTINUE;
	lysc_path(snode, LYSC_PATH_DATA, path, sizeof(path));
	for (unsigned int t = 0; t < array_size(tops); t++)
		if (!strncmp(path, tops[t], strlen(tops[t])))
			below = path + strlen(tops[t]);
	if (below && row_of(below) < 0) {
		printf("  %s: no row\n", path);
		every_leaf_ok = false;
	}
	return YANG_ITER_CONTINUE;
}

static void reader_cases(void)
{
	reader_faults = 0;
	frr_profile_load(reader_fault, NULL);
	check("reader: the profile blocks of every loaded module and bgpd's keys are sound",
	      !reader_faults);

	every_leaf_ok = true;
	yang_snodes_iterate(NULL, leaf_walk, 0, NULL);
	check("reader: every leaf with a profile block below an instance has a row", every_leaf_ok);
}

static const struct frr_profile_leaf *leaf_at(const char *top, const char *path)
{
	char xpath[XPATH_MAXLEN];
	const struct lysc_node *snode;

	snprintfrr(xpath, sizeof(xpath), "%s%s", top, path);
	snode = lys_find_path(ly_native_ctx, NULL, xpath, 0);
	return snode ? frr_profile_leaf_of(snode) : NULL;
}

static void value_cases(void)
{
	char name[320];

	for (unsigned int r = 0; r < array_size(rows); r++) {
		bool ok = true;

		for (unsigned int p = 0; p < PROFILE_MAX; p++) {
			frr_defaults_profile_set(profiles[p]);
			for (unsigned int t = 0; t < array_size(tops); t++) {
				const struct frr_profile_leaf *leaf = leaf_at(tops[t],
									      rows[r].path);
				const char *got = leaf ? frr_profile_leaf_string(leaf) : "(none)";

				if (!strcmp(got, rows[r].value[p]))
					continue;
				printf("  %s%s, %s: %s\n", tops[t], rows[r].path, profiles[p], got);
				ok = false;
			}
		}
		snprintfrr(name, sizeof(name),
			   "profile defaults: %s is %s in traditional, %s in datacenter",
			   rows[r].path, rows[r].value[TRADITIONAL], rows[r].value[DATACENTER]);
		check(name, ok);
	}
	frr_defaults_profile_set("traditional");
}

/* A new instance made under the profile that is active now. */
static struct bgp *instance_new(void)
{
	static unsigned int count;
	struct bgp *bgp = NULL;
	as_t as = 65000;
	char name[32];

	snprintfrr(name, sizeof(name), "v%u", count++);
	if (bgp_get_vty(&bgp, &as, name, BGP_INSTANCE_TYPE_VIEW, NULL, ASNOTATION_PLAIN) < 0)
		return NULL;
	return bgp;
}

/* What a new instance holds of a row, as text of the leaf's type. */
static void held_value(const struct bgp *bgp, unsigned int r, char *buf, size_t size)
{
	switch (rows[r].held) {
	case HELD_FLAG:
		strlcpy(buf, CHECK_FLAG(bgp->flags, rows[r].flag) ? "true" : "false", size);
		return;
	case HELD_KEEPALIVE:
		snprintfrr(buf, size, "%u", bgp->default_keepalive);
		return;
	case HELD_HOLDTIME:
		snprintfrr(buf, size, "%u", bgp->default_holdtime);
		return;
	case HELD_CONNECT_RETRY:
		snprintfrr(buf, size, "%u", bgp->default_connect_retry);
		return;
	}
}

static void instance_cases(void)
{
	char got[32];
	bool ok = true, plain_ok = true;

	for (unsigned int p = 0; p < PROFILE_MAX; p++) {
		struct bgp *bgp;

		frr_defaults_profile_set(profiles[p]);
		bgp = instance_new();
		if (!bgp) {
			printf("  %s: no instance\n", profiles[p]);
			ok = plain_ok = false;
			continue;
		}
		for (unsigned int r = 0; r < array_size(rows); r++) {
			if (rows[r].held == HELD_FLAG && !rows[r].flag)
				continue;
			held_value(bgp, r, got, sizeof(got));
			if (!strcmp(got, rows[r].value[p]))
				continue;
			printf("  %s, %s: the instance holds %s\n", rows[r].path, profiles[p], got);
			ok = false;
		}
		for (unsigned int f = 0; f < array_size(plain_flags); f++)
			if (CHECK_FLAG(bgp->flags, plain_flags[f].flag)) {
				printf("  %s, %s: on\n", plain_flags[f].name, profiles[p]);
				plain_ok = false;
			}
		if (bgp->nexthop_prefer_global[AFI_IP6][SAFI_UNICAST]) {
			printf("  prefer-global-next-hop, %s: on\n", profiles[p]);
			plain_ok = false;
		}
	}
	frr_defaults_profile_set("traditional");
	check("new instance: holds the values of the profile it is made under", ok);
	check("new instance: the settings without a profile block are off in every profile",
	      plain_ok);
}

int main(int argc, char **argv)
{
	qobj_init();
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);

	reader_cases();
	value_cases();
	instance_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
