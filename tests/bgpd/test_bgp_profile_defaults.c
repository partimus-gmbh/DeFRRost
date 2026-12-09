// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The profile defaults of frr-bgp (the frr-def:profile blocks, see
 * frr-defaults.yang) against the FRR_CFG_DEFAULT macros a bgpd reads where
 * a leaf is unset:
 * - every leaf of frr-bgp with a profile block has a row here, and every
 *   row's leaf has a block;
 * - for each row, in the traditional and the datacenter profile, at this
 *   release and at the releases the blocks' 'before' statements name and
 *   the ones just older, the value of the blocks is the macro's: the
 *   booleans as bgp_profile_bool() gives them, the timers as a new
 *   instance holds them;
 * - every macro without a block has one value in every profile and
 *   release, as its leaf's plain YANG default (or its lack of a leaf)
 *   assumes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <libyang/libyang.h>
#include <libyang/plugins_exts.h>

#include "command.h"
#include "debug.h"
#include "defaults.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"
#include "version.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_global_cfg.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_vty.h"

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

static const char *const profiles[] = { "traditional", "datacenter" };

enum timer {
	TIMER_NONE = 0,
	TIMER_KEEPALIVE,
	TIMER_HOLDTIME,
	TIMER_CONNECT_RETRY,
};

/*
 * The leaves with a profile block, by their path below an instance, and
 * the macro a bgpd reads where the leaf is unset.
 */
static const struct {
	const char *path;
	const char *macro;
	enum bgp_profile_bool which;
	enum timer timer;
} rows[] = {
	{ "neighbor-defaults/enforce-first-as", "BGP_ENFORCE_FIRST_AS",
	  BGP_PROFILE_BOOL_ENFORCE_FIRST_AS },
	{ "neighbor-defaults/timers/keepalive", "BGP_KEEPALIVE", .timer = TIMER_KEEPALIVE },
	{ "neighbor-defaults/timers/holdtime", "BGP_HOLDTIME", .timer = TIMER_HOLDTIME },
	{ "neighbor-defaults/timers/connect-retry", "BGP_CONNECT_RETRY",
	  .timer = TIMER_CONNECT_RETRY },
	{ "neighbor-defaults/capability/dynamic", "BGP_DYNAMIC_CAPABILITY",
	  BGP_PROFILE_BOOL_DYNAMIC_CAPABILITY },
	{ "neighbor-defaults/capability/software-version", "BGP_SOFT_VERSION_CAPABILITY_OLD",
	  BGP_PROFILE_BOOL_SOFT_VERSION },
	{ "ebgp-requires-policy", "BGP_EBGP_REQUIRES_POLICY",
	  BGP_PROFILE_BOOL_EBGP_REQUIRES_POLICY },
	{ "log-neighbor-state-changes", "BGP_LOG_NEIGHBOR_CHANGES",
	  BGP_PROFILE_BOOL_LOG_NEIGHBOR_CHANGES },
	{ "display/peer-hostname", "BGP_SHOW_HOSTNAME", BGP_PROFILE_BOOL_SHOW_HOSTNAME },
	{ "display/next-hop-hostname", "BGP_SHOW_NEXTHOP_HOSTNAME",
	  BGP_PROFILE_BOOL_SHOW_NEXTHOP_HOSTNAME },
	{ "network-requires-rib-route", "BGP_IMPORT_CHECK", BGP_PROFILE_BOOL_IMPORT_CHECK },
	{ "suppress-duplicate-updates", "BGP_SUPPRESS_DUPLICATES",
	  BGP_PROFILE_BOOL_SUPPRESS_DUPLICATES },
	{ "send-hard-reset-on-administrative-reset", "BGP_HARD_ADMIN_RESET",
	  BGP_PROFILE_BOOL_HARD_ADMIN_RESET },
	{ "best-path/med/deterministic", "BGP_DETERMINISTIC_MED",
	  BGP_PROFILE_BOOL_DETERMINISTIC_MED },
	{ "graceful-restart/notification", "BGP_GRACEFUL_NOTIFICATION",
	  BGP_PROFILE_BOOL_GRACEFUL_NOTIFICATION },
};

/*
 * The macros without a block: each has one value in every profile and
 * release, so its leaf carries a plain YANG default where it has one.
 */
enum unblocked {
	SOFT_VERSION_CAPABILITY_NEW,
	LINK_LOCAL_CAPABILITY,
	RR_ALLOW_OUTBOUND_POLICY,
	COMPARE_AIGP,
	DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL,
	IPV6_NEXTHOP_PREFER_GLOBAL,
	EVPN_ADVERTISE_PIP,
	UNBLOCKED_MAX,
};

static const char *const unblocked_names[UNBLOCKED_MAX] = {
	/* software-version-latest-encoding, default false */
	[SOFT_VERSION_CAPABILITY_NEW] = "BGP_SOFT_VERSION_CAPABILITY_NEW",
	/* capability/link-local-next-hop, default false */
	[LINK_LOCAL_CAPABILITY] = "BGP_LINK_LOCAL_CAPABILITY",
	/* no leaf: a route reflector applies no outbound policy to clients */
	[RR_ALLOW_OUTBOUND_POLICY] = "BGP_RR_ALLOW_OUTBOUND_POLICY",
	/* best-path/compare-aigp, default false */
	[COMPARE_AIGP] = "BGP_COMPARE_AIGP",
	/* set-only-route-map of default-originate, an enumeration with a default */
	[DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL] = "BGP_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL",
	/* prefer-global-next-hop, default false */
	[IPV6_NEXTHOP_PREFER_GLOBAL] = "BGP_IPV6_NEXTHOP_PREFER_GLOBAL",
	/* the advertise-pip default of an IP-VRF */
	[EVPN_ADVERTISE_PIP] = "BGP_EVPN_ADVERTISE_PIP",
};

/* What a new instance holds of a macro without a block. */
static bool unblocked_value(const struct bgp *bgp, enum unblocked which)
{
	switch (which) {
	case SOFT_VERSION_CAPABILITY_NEW:
		return CHECK_FLAG(bgp->flags, BGP_FLAG_SOFT_VERSION_CAPABILITY_NEW);
	case LINK_LOCAL_CAPABILITY:
		return CHECK_FLAG(bgp->flags, BGP_FLAG_LINK_LOCAL_CAPABILITY);
	case RR_ALLOW_OUTBOUND_POLICY:
		return CHECK_FLAG(bgp->flags, BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY);
	case COMPARE_AIGP:
		return CHECK_FLAG(bgp->flags, BGP_FLAG_COMPARE_AIGP);
	case DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL:
		return CHECK_FLAG(bgp->flags, BGP_FLAG_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL);
	case IPV6_NEXTHOP_PREFER_GLOBAL:
		return bgp->nexthop_prefer_global[AFI_IP6][SAFI_UNICAST];
	case EVPN_ADVERTISE_PIP:
		return DFLT_BGP_EVPN_ADVERTISE_PIP;
	case UNBLOCKED_MAX:
		break;
	}
	return false;
}

/* A leaf of frr-bgp with profile blocks, as parsed. */
struct marked {
	char path[256];
	const struct lysp_ext_instance *exts;
	bool seen;
};

static struct marked marked[64];
static unsigned int marked_count;

/* The statement's name without its prefix. */
static const char *bare(const char *name)
{
	const char *colon = strchr(name, ':');

	return colon ? colon + 1 : name;
}

static bool is_profile(const struct lysp_ext_instance *ext)
{
	return !strcmp(ext->name, "frr-def:profile");
}

/* The path of a parsed data node below the groupings and augments. */
static void parsed_path(const struct lysp_node *node, char *buf, size_t size)
{
	char rest[256];

	buf[0] = '\0';
	for (; node; node = node->parent) {
		if (node->nodetype & (LYS_GROUPING | LYS_AUGMENT | LYS_USES))
			continue;
		if (buf[0])
			snprintfrr(rest, sizeof(rest), "%s/%s", node->name, buf);
		else
			snprintfrr(rest, sizeof(rest), "%s", node->name);
		strlcpy(buf, rest, size);
	}
}

static void walk(const struct lysp_node *node)
{
	const struct lysp_node_grp *grp;
	LYA_COUNT_T i;

	for (; node; node = node->next) {
		for (i = 0; i < LYA_COUNT(node->exts); i++) {
			if (!is_profile(&node->exts[i]))
				continue;
			assert(marked_count < array_size(marked));
			parsed_path(node, marked[marked_count].path,
				    sizeof(marked[marked_count].path));
			marked[marked_count].exts = node->exts;
			marked_count++;
			break;
		}
		grp = lysp_node_groupings(node);
		if (grp)
			walk(&grp->node);
		walk(lysp_node_child(node));
	}
}

static struct marked *marked_find(const char *path)
{
	unsigned int i;

	for (i = 0; i < marked_count; i++)
		if (!strcmp(marked[i].path, path))
			return &marked[i];
	return NULL;
}

/*
 * The statements inside a block are extension instances of frr-defaults
 * themselves: the first of name in exts.
 */
static const struct lysp_ext_instance *sub_find(const struct lysp_ext_instance *exts,
						const char *name)
{
	LYA_COUNT_T i;

	for (i = 0; i < LYA_COUNT(exts); i++)
		if (!strcmp(bare(exts[i].name), name))
			return &exts[i];
	return NULL;
}

/* The profile block of a leaf, or that of its base profile. */
static const struct lysp_ext_instance *block_of(const struct marked *leaf, const char *profile)
{
	LYA_COUNT_T i;

	for (i = 0; i < LYA_COUNT(leaf->exts); i++)
		if (is_profile(&leaf->exts[i]) && !strcmp(bare(leaf->exts[i].argument), profile))
			return &leaf->exts[i];
	if (strcmp(profile, "traditional"))
		return block_of(leaf, "traditional");
	return NULL;
}

/*
 * The value the blocks give a configuration of the release: that of the
 * nearest 'before' it is older than, else the block's own.
 */
static const char *yang_value(const struct marked *leaf, const char *profile, const char *release)
{
	const struct lysp_ext_instance *block = block_of(leaf, profile);
	const struct lysp_ext_instance *sub, *value, *nearest = NULL;
	LYA_COUNT_T i;

	if (!block)
		return NULL;
	for (i = 0; i < LYA_COUNT(block->exts); i++) {
		sub = &block->exts[i];
		if (strcmp(bare(sub->name), "before") ||
		    frr_version_cmp(release, sub->argument) >= 0)
			continue;
		if (!nearest || frr_version_cmp(sub->argument, nearest->argument) < 0)
			nearest = sub;
	}
	value = sub_find(nearest ? nearest->exts : block->exts, "value");
	return value ? value->argument : NULL;
}

/* The release just older than a release "major.minor". */
static void older(const char *release, char *buf, size_t size)
{
	unsigned int major = 0, minor = 0;

	if (sscanf(release, "%u.%u", &major, &minor) < 1)
		major = 1;
	if (minor)
		snprintfrr(buf, size, "%u.%u", major, minor - 1);
	else
		snprintfrr(buf, size, "%u.99", major ? major - 1 : 0);
}

/* The releases a row is checked at: this one, each 'before' and the one older. */
static unsigned int releases_of(const struct marked *leaf, char (*out)[32], unsigned int max)
{
	const struct lysp_ext_instance *sub;
	LYA_COUNT_T i, j;
	unsigned int n = 0;

	strlcpy(out[n++], FRR_VER_SHORT, sizeof(out[0]));
	for (i = 0; i < LYA_COUNT(leaf->exts); i++) {
		if (!is_profile(&leaf->exts[i]))
			continue;
		for (j = 0; j < LYA_COUNT(leaf->exts[i].exts); j++) {
			sub = &leaf->exts[i].exts[j];
			if (strcmp(bare(sub->name), "before") || n + 2 > max)
				continue;
			strlcpy(out[n++], sub->argument, sizeof(out[0]));
			older(sub->argument, out[n], sizeof(out[0]));
			n++;
		}
	}
	return n;
}

static void defaults_set(const char *profile, const char *release)
{
	frr_defaults_profile_set(profile);
	frr_defaults_version_set(release);
}

/* A new instance made under the profile and release the defaults have now. */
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

/* What a bgpd reads of a row's macro, as text of the leaf's type. */
static void macro_value(unsigned int row, char *buf, size_t size)
{
	struct bgp *bgp;
	unsigned long value = 0;

	if (rows[row].timer == TIMER_NONE) {
		strlcpy(buf, bgp_profile_bool(rows[row].which) ? "true" : "false", size);
		return;
	}
	bgp = instance_new();
	if (!bgp) {
		strlcpy(buf, "(no instance)", size);
		return;
	}
	switch (rows[row].timer) {
	case TIMER_KEEPALIVE:
		value = bgp->default_keepalive;
		break;
	case TIMER_HOLDTIME:
		value = bgp->default_holdtime;
		break;
	case TIMER_CONNECT_RETRY:
		value = bgp->default_connect_retry;
		break;
	case TIMER_NONE:
		break;
	}
	snprintfrr(buf, size, "%lu", value);
}

static void schema_cases(const struct lys_module *module)
{
	const struct lysp_module *pmod = module ? module->parsed : NULL;
	LYA_COUNT_T i;
	bool ok = false;
	bool all_rows = true, all_marked = true;
	unsigned int r, m;

	if (pmod)
		for (i = 0; i < LYA_COUNT(pmod->imports); i++)
			if (!strcmp(pmod->imports[i].name, "frr-defaults") &&
			    !strcmp(pmod->imports[i].prefix, "frr-def"))
				ok = true;
	check("profile blocks: frr-bgp imports frr-defaults as frr-def", ok);
	if (!pmod)
		return;

	walk(pmod->data);
	if (pmod->groupings)
		walk(&pmod->groupings->node);
	for (const struct lysp_node_augment *aug = pmod->augments; aug;
	     aug = (const void *)aug->node.next)
		walk(lysp_node_child(&aug->node));

	for (r = 0; r < array_size(rows); r++) {
		struct marked *leaf = marked_find(rows[r].path);

		if (!leaf) {
			printf("  no profile block on %s\n", rows[r].path);
			all_rows = false;
			continue;
		}
		leaf->seen = true;
	}
	for (m = 0; m < marked_count; m++)
		if (!marked[m].seen) {
			printf("  no macro for the profile blocks of %s\n", marked[m].path);
			all_marked = false;
		}
	check("profile blocks: every row's leaf has a profile block", all_rows);
	check("profile blocks: every leaf with a profile block has a row", all_marked);

	ok = marked_count > 0;
	for (m = 0; m < marked_count; m++) {
		const struct lysp_ext_instance *trad = block_of(&marked[m], "traditional");

		for (i = 0; i < LYA_COUNT(marked[m].exts); i++) {
			const struct lysp_ext_instance *ext = &marked[m].exts[i];
			LYA_COUNT_T j;
			unsigned int values = 0;

			if (!is_profile(ext))
				continue;
			if (strcmp(bare(ext->argument), "traditional") &&
			    strcmp(bare(ext->argument), "datacenter"))
				ok = false;
			for (j = 0; j < LYA_COUNT(ext->exts); j++) {
				if (!strcmp(bare(ext->exts[j].name), "value"))
					values++;
				else if (strcmp(bare(ext->exts[j].name), "before") ||
					 !sub_find(ext->exts[j].exts, "value"))
					ok = false;
			}
			if (values != 1)
				ok = false;
		}
		if (!trad) {
			printf("  no traditional block on %s\n", marked[m].path);
			ok = false;
		}
	}
	check("profile blocks: each of a known profile with one value, traditional's there", ok);
}

static void row_cases(void)
{
	char releases[8][32];
	char name[320], got[32];
	unsigned int r, p, v, n;

	for (r = 0; r < array_size(rows); r++) {
		const struct marked *leaf = marked_find(rows[r].path);
		bool ok = leaf != NULL;

		n = leaf ? releases_of(leaf, releases, array_size(releases)) : 0;
		for (p = 0; p < array_size(profiles); p++)
			for (v = 0; v < n; v++) {
				const char *want;

				defaults_set(profiles[p], releases[v]);
				want = yang_value(leaf, profiles[p], releases[v]);
				macro_value(r, got, sizeof(got));
				if (want && !strcmp(want, got))
					continue;
				printf("  %s, %s, release %s: profile block %s, %s %s\n",
				       rows[r].path, profiles[p], releases[v], want ?: "(none)",
				       rows[r].macro, got);
				ok = false;
			}
		snprintfrr(name, sizeof(name),
			   "profile defaults: %s is %s in every profile and release", rows[r].path,
			   rows[r].macro);
		check(name, ok);
	}
	defaults_set(DFLT_NAME, FRR_VER_SHORT);
}

static void unblocked_cases(void)
{
	static const char *const releases[] = { FRR_VER_SHORT, "7.0" };
	bool first[UNBLOCKED_MAX], ok[UNBLOCKED_MAX];
	char name[320];
	unsigned int p, v, u;
	bool seen = false;

	for (u = 0; u < UNBLOCKED_MAX; u++)
		ok[u] = true;
	for (p = 0; p < array_size(profiles); p++)
		for (v = 0; v < array_size(releases); v++) {
			struct bgp *bgp;

			defaults_set(profiles[p], releases[v]);
			bgp = instance_new();
			for (u = 0; u < UNBLOCKED_MAX; u++) {
				bool value = bgp && unblocked_value(bgp, u);

				if (!bgp)
					ok[u] = false;
				else if (!seen)
					first[u] = value;
				else if (value != first[u]) {
					printf("  %s is %s in %s at release %s\n",
					       unblocked_names[u], value ? "true" : "false",
					       profiles[p], releases[v]);
					ok[u] = false;
				}
			}
			seen = seen || bgp != NULL;
		}
	defaults_set(DFLT_NAME, FRR_VER_SHORT);

	for (u = 0; u < UNBLOCKED_MAX; u++) {
		snprintfrr(name, sizeof(name),
			   "macros without a block: %s is one value in every profile and release",
			   unblocked_names[u]);
		check(name, ok[u]);
	}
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

	schema_cases(ly_ctx_get_module_implemented(ly_native_ctx, "frr-bgp"));
	row_cases();
	unblocked_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
