// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The BMP model (frr-bgp-bmp) in bgpd's bmp module: the bmp container of
 * each instance that runs (the BGP of a vrf entry, or a view) is applied onto
 * BMP's state through the setters the classic commands use (bgp_bmp.h).
 *
 * The apply compares the tree with what BMP holds and calls a setter where
 * they differ, so a commit that leaves BMP alone touches nothing, and a
 * bgpd started with the tree gets what the same tree committed live gives.
 * What the tree no longer has ends: a station-group with its sessions, a
 * listener, a station, an import with the Peer Downs of its instance.
 * Every node below bmp is applied here (bgp_model_bmp_leaves).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "northbound.h"
#include "sockunion.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_bmp.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_bmp.h"

/* The families of monitor, by their name in the schema. */
static const struct {
	const char *name;
	afi_t afi;
	safi_t safi;
} families[] = {
	{ "ipv4-unicast", AFI_IP, SAFI_UNICAST },
	{ "ipv4-multicast", AFI_IP, SAFI_MULTICAST },
	{ "ipv4-vpn", AFI_IP, SAFI_MPLS_VPN },
	{ "ipv6-unicast", AFI_IP6, SAFI_UNICAST },
	{ "ipv6-multicast", AFI_IP6, SAFI_MULTICAST },
	{ "ipv6-vpn", AFI_IP6, SAFI_MPLS_VPN },
	{ "l2vpn-evpn", AFI_L2VPN, SAFI_EVPN },
};

/* The monitorings of a monitor entry, by leaf. */
static const struct {
	const char *leaf;
	uint8_t flag;
} monitorings[] = {
	{ "adj-rib-in-pre-policy", BMP_MON_PREPOLICY },
	{ "adj-rib-in-post-policy", BMP_MON_POSTPOLICY },
	{ "loc-rib", BMP_MON_LOC_RIB },
};

/* A string leaf below node, NULL where the tree does not write it. */
static const char *text(const struct lyd_node *node, const char *path)
{
	return yang_dnode_exists(node, path) ? yang_dnode_get_string(node, "%s", path) : NULL;
}

static bool same_text(const char *a, const char *b)
{
	return a == b || (a && b && !strcmp(a, b));
}

/* The entries of list below node, one after the other: the first with at NULL. */
static const struct lyd_node *next_entry(const struct lyd_node *node, const char *list,
					 const struct lyd_node *at)
{
	for (at = at ? at->next : lyd_child(node); at; at = at->next)
		if (!strcmp(at->schema->name, list))
			return at;
	return NULL;
}

/* keep of a sweep: the names of the station-groups of the bmp container (arg). */
static bool group_kept(const char *name, void *arg)
{
	const struct lyd_node *group;

	for (group = next_entry(arg, "station-group", NULL); group;
	     group = next_entry(arg, "station-group", group))
		if (!strcmp(yang_dnode_get_string(group, "name"), name))
			return true;
	return false;
}

static bool none_kept(const char *name, void *arg)
{
	return false;
}

/* The instances a station-group monitors besides its own: their names, NULL for the default. */
struct imports {
	const struct lyd_node *group;
	const struct lyd_node *tree;
};

static bool import_kept(const char *name, void *arg)
{
	const struct imports *imports = arg;
	const struct lyd_node *entry;

	for (entry = next_entry(imports->group, "monitor-instance", NULL); entry;
	     entry = next_entry(imports->group, "monitor-instance", entry))
		if (same_text(bgp_model_bmp_instance_name(imports->tree, lyd_get_value(entry)),
			      name))
			return true;
	return false;
}

static bool listener_kept(const union sockunion *su, int port, void *arg)
{
	const struct lyd_node *entry;
	union sockunion address;

	for (entry = next_entry(arg, "listener", NULL); entry;
	     entry = next_entry(arg, "listener", entry)) {
		if (yang_dnode_get_uint16(entry, "port") != port)
			continue;
		if (str2sockunion(yang_dnode_get_string(entry, "address"), &address) == 0 &&
		    sockunion_same(&address, su))
			return true;
	}
	return false;
}

static bool active_kept(const char *hostname, int port, void *arg)
{
	const struct lyd_node *entry;

	for (entry = next_entry(arg, "connect", NULL); entry;
	     entry = next_entry(arg, "connect", entry))
		if (yang_dnode_get_uint16(entry, "port") == port &&
		    !strcmp(yang_dnode_get_string(entry, "host"), hostname))
			return true;
	return false;
}

static void monitors_apply(struct bmp_targets *bt, const struct lyd_node *group)
{
	const struct lyd_node *entry;
	uint8_t want;
	size_t i, k;

	for (i = 0; i < array_size(families); i++) {
		entry = yang_dnode_getf(group, "monitor[address-family=%pSX]", families[i].name);
		for (k = 0; k < array_size(monitorings); k++) {
			want = entry && yang_dnode_get_bool(entry, "%s", monitorings[k].leaf)
				       ? monitorings[k].flag
				       : 0;
			if (CHECK_FLAG(bt->afimon[families[i].afi][families[i].safi],
				       monitorings[k].flag) != want)
				bmp_targets_monitor_set(bt, families[i].afi, families[i].safi,
							monitorings[k].flag, want != 0);
		}
	}
}

static void imports_apply(struct bmp_targets *bt, const struct lyd_node *group,
			  const struct lyd_node *tree)
{
	struct imports imports = { .group = group, .tree = tree };
	const struct lyd_node *entry;

	bmp_targets_imports_sweep(bt, import_kept, &imports);
	for (entry = next_entry(group, "monitor-instance", NULL); entry;
	     entry = next_entry(group, "monitor-instance", entry))
		bmp_targets_import_set(bt, bgp_model_bmp_instance_name(tree, lyd_get_value(entry)));
}

static void listeners_apply(struct bmp_targets *bt, const struct lyd_node *group)
{
	const struct lyd_node *entry;
	union sockunion address;

	bmp_targets_listeners_sweep(bt, listener_kept, (void *)group);
	for (entry = next_entry(group, "listener", NULL); entry;
	     entry = next_entry(group, "listener", entry)) {
		/* the type of the leaf holds: a defect of the tree otherwise */
		if (str2sockunion(yang_dnode_get_string(entry, "address"), &address) != 0)
			continue;
		bmp_targets_listener_set(bt, &address, yang_dnode_get_uint16(entry, "port"));
	}
}

static void actives_apply(struct bmp_targets *bt, const struct lyd_node *group)
{
	const struct lyd_node *entry;
	struct bmp_active *ba;
	const char *host, *ifsrc;
	unsigned int minretry, maxretry;
	int port;

	bmp_targets_actives_sweep(bt, active_kept, (void *)group);
	for (entry = next_entry(group, "connect", NULL); entry;
	     entry = next_entry(group, "connect", entry)) {
		host = yang_dnode_get_string(entry, "host");
		port = yang_dnode_get_uint16(entry, "port");
		minretry = yang_dnode_get_uint32(entry, "min-retry");
		maxretry = yang_dnode_get_uint32(entry, "max-retry");
		ifsrc = text(entry, "source-interface");
		ba = bmp_active_find(bt, host, port);
		/* a station that stays as it is keeps its connection and its retry */
		if (ba && ba->minretry == minretry && ba->maxretry == maxretry &&
		    same_text(ba->ifsrc, ifsrc))
			continue;
		if (!ba)
			ba = bmp_active_get(bt, host, port);
		bmp_active_config_set(ba, minretry, maxretry, ifsrc);
	}
}

static void group_apply(struct bgp *bgp, const struct lyd_node *group, const struct lyd_node *tree)
{
	struct bmp_targets *bt = bmp_targets_get(bgp, yang_dnode_get_string(group, "name"));
	const char *value;
	uint32_t msec;
	bool on;

	value = text(group, "ipv4-access-list");
	if (!same_text(bt->acl_name, value))
		bmp_targets_acl_set(bt, false, value);
	value = text(group, "ipv6-access-list");
	if (!same_text(bt->acl6_name, value))
		bmp_targets_acl_set(bt, true, value);
	/* the rules refuse a text longer than the message takes */
	value = text(group, "initiation/system-description");
	if (!same_text(bt->sysdescr, value))
		bmp_targets_initiation_set(bt, false, value);
	value = text(group, "initiation/system-name");
	if (!same_text(bt->sysname, value))
		bmp_targets_initiation_set(bt, true, value);
	msec = yang_dnode_exists(group, "statistics/interval")
		       ? yang_dnode_get_uint32(group, "statistics/interval")
		       : 0;
	/* an interval that stays keeps the timer running */
	if ((uint32_t)bt->stat_msec != msec)
		bmp_targets_stats_set(bt, msec);
	on = yang_dnode_get_bool(group, "statistics/send-experimental");
	if (bt->stats_send_experimental != on)
		bmp_targets_stats_experimental_set(bt, on);
	bmp_targets_mirror_set(bt, yang_dnode_get_bool(group, "route-mirroring"));
	/* the families before the imports, whose Adj-RIB-In they keep */
	monitors_apply(bt, group);
	imports_apply(bt, group, tree);
	listeners_apply(bt, group);
	actives_apply(bt, group);
}

/* The BMP of bgp (bgp_model_bmp_apply): inst is its node in tree. */
static int bmp_model_apply(struct bgp *bgp, const struct lyd_node *inst,
			   const struct lyd_node *tree)
{
	const struct lyd_node *bmp = bgp_model_bmp_of(inst);
	const struct lyd_node *group;
	size_t limit = BMP_MIRROR_UNLIMITED;

	if (bmp && yang_dnode_exists(bmp, "mirror-buffer-limit"))
		limit = yang_dnode_get_uint32(bmp, "mirror-buffer-limit");
	if (bmp_mirror_limit(bgp) != limit)
		bmp_mirror_limit_set(bgp, limit);
	if (!bmp) {
		bmp_targets_sweep(bgp, none_kept, NULL);
		return 0;
	}
	bmp_targets_sweep(bgp, group_kept, (void *)bmp);
	for (group = next_entry(bmp, "station-group", NULL); group;
	     group = next_entry(bmp, "station-group", group))
		group_apply(bgp, group, tree);
	return 0;
}

void bmp_model_init(void)
{
	hook_register(bgp_model_bmp_apply, bmp_model_apply);
}
