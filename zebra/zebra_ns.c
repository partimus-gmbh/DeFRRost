// SPDX-License-Identifier: GPL-2.0-or-later
/* zebra NS Routines
 * Copyright (C) 2016 Cumulus Networks, Inc.
 *                    Donald Sharp
 * Copyright (C) 2017/2018 6WIND
 */
#include "zebra.h"

#include "lib/vrf.h"
#include "lib/prefix.h"
#include "lib/memory.h"

#include "zebra_ns.h"
#include "zebra_vrf.h"
#include "rt.h"
#include "zebra_vxlan.h"
#include "debug.h"
#include "zebra/interface.h"
#include "zebra_pbr.h"
#include "zebra_tc.h"
#include "rib.h"
#include "table_manager.h"
#include "zebra_errors.h"
#include "zebra_dplane.h"


DEFINE_MTYPE_STATIC(ZEBRA, ZNS_IFP, "Zebra NS Ifp");

static int ifp_tree_cmp(const struct ifp_tree_link *a, const struct ifp_tree_link *b);

DECLARE_RBTREE_UNIQ(ifp_tree, struct ifp_tree_link, link, ifp_tree_cmp);

static int ifp_names_cmp(const struct ifp_tree_link *a, const struct ifp_tree_link *b);

DECLARE_RBTREE_UNIQ(ifp_names, struct ifp_tree_link, name_link, ifp_names_cmp);

/* no socket before kernel_init() opens them */
static struct zebra_ns zns_default = {
	.netlink_cmd.sock = -1,
	.netlink_dplane_out.sock = -1,
	.netlink_dplane_in.sock = -1,
	.netlink_dplane_read.sock = -1,
	.ge_netlink_cmd.sock = -1,
};

static int ifp_tree_cmp(const struct ifp_tree_link *a, const struct ifp_tree_link *b)
{
	return (a->ifindex - b->ifindex);
}

/* Two can have one name while the kernel's messages about them are on their way */
static int ifp_names_cmp(const struct ifp_tree_link *a, const struct ifp_tree_link *b)
{
	int r = strcmp(a->ifp->name, b->ifp->name);

	return r ? r : numcmp(a->ifindex, b->ifindex);
}

/*
 * Link an ifp into its parent NS
 */
void zebra_ns_link_ifp(struct zebra_ns *zns, struct interface *ifp)
{
	struct zebra_if *zif;
	struct ifp_tree_link *link, tlink = {};

	if (ifp->ifindex == IFINDEX_INTERNAL) {
		if (IS_ZEBRA_DEBUG_EVENT)
			zlog_debug("%s: interface %s not ready, ignoring", __func__, ifp->name);
		return;
	}

	zif = ifp->info;
	assert(zif != NULL);

	if (zif->ns_tree_link) {
		assert(zif->ns_tree_link->ifp == ifp);
		return;
	}

	/* Lookup first - already linked? */
	tlink.ifindex = ifp->ifindex;
	link = ifp_tree_find(&zns->ifp_tree, &tlink);
	if (link) {
		assert(link->ifp == ifp);
		return;
	}

	/* Allocate new linkage struct and add */
	link = XCALLOC(MTYPE_ZNS_IFP, sizeof(struct ifp_tree_link));
	link->ifp = ifp;
	link->ifindex = ifp->ifindex;

	ifp_tree_add(&zns->ifp_tree, link);
	ifp_names_add(&zns->ifp_names, link);

	zif->ns_tree_link = link;
}

/*
 * Unlink an ifp from its parent NS (probably because the ifp is being deleted)
 */
void zebra_ns_unlink_ifp(struct interface *ifp)
{
	struct zebra_if *zif;
	struct ifp_tree_link *link;

	zif = ifp->info;
	if (zif && zif->ns_tree_link) {
		link = zif->ns_tree_link;

		ifp_tree_del(&zns_default.ifp_tree, link);
		ifp_names_del(&zns_default.ifp_names, link);

		zif->ns_tree_link = NULL;

		XFREE(MTYPE_ZNS_IFP, link);
	}
}

/*
 * ifp lookup apis
 */
struct interface *zebra_ns_lookup_ifp(struct zebra_ns *zns, uint32_t ifindex)
{
	struct interface *ifp = NULL;
	struct ifp_tree_link *link, tlink = {};

	/* Init temp struct for lookup */
	tlink.ifindex = ifindex;

	link = ifp_tree_find(&zns->ifp_tree, &tlink);
	if (link)
		ifp = link->ifp;

	return ifp;
}

struct interface *zebra_ns_lookup_ifp_name(struct zebra_ns *zns, const char *ifname)
{
	struct interface named = {};
	struct ifp_tree_link key = { .ifp = &named };
	const struct ifp_tree_link *link;

	/* no interface has a longer one */
	if (strlcpy(named.name, ifname, sizeof(named.name)) >= sizeof(named.name))
		return NULL;
	/* of two with the name the one with the lower index */
	link = ifp_names_find_gteq(&zns->ifp_names, &key);
	return link && strmatch(link->ifp->name, ifname) ? link->ifp : NULL;
}

/* Iterate collection of ifps, calling application's callback. Callback uses
 * return ZNS_WALK_STOP to stop the iteration.
 * Caller's 'arg' is included in each callback.
 */
int zebra_ns_ifp_walk(struct zebra_ns *zns,
		      int (*func)(struct interface *ifp, void *arg), void *arg)
{
	struct ifp_tree_link *link;
	int ret = ZNS_WALK_CONTINUE;

	frr_each (ifp_tree, &zns->ifp_tree, link) {
		ret = (func)(link->ifp, arg);
		if (ret == ZNS_WALK_STOP)
			break;
	}

	if (ret == ZNS_WALK_STOP)
		return ZNS_WALK_STOP;
	else
		return ZNS_WALK_CONTINUE;
}

/*
 * Walk all NSes, and all ifps for each NS.
 */
void zebra_ns_ifp_walk_all(int (*func)(struct interface *ifp, void *arg), void *arg)
{
	zebra_ns_ifp_walk(&zns_default, func, arg);
}

struct zebra_ns *zebra_ns_get(void)
{
	return &zns_default;
}

void zebra_ns_startup_continue(struct zebra_dplane_ctx *ctx)
{
	struct zebra_ns *zns = &zns_default;
	enum zebra_dplane_startup_notifications spot;

	spot = dplane_ctx_get_startup_spot(ctx);

	switch (spot) {
	case ZEBRA_DPLANE_INTERFACES_READ:
		interface_list_tunneldump(zns);
		break;
	case ZEBRA_DPLANE_TUNNELS_READ:
		interface_list_second(zns);
		break;
	case ZEBRA_DPLANE_ADDRESSES_READ:
		dplane_neigh_read(zns, false);
		nexthop_read(zns);
		break;

	case ZEBRA_DPLANE_NEXTHOPS_READ:
		route_read(zns);

		vlan_read(zns);
		kernel_read_pbr_rules(zns);
		zebra_tc_qdisc_read(zns);
		break;
		/*
		 * IF we add additional dplane reads here make sure
		 * that the ZEBRA_DPLANE_FINISHED_READING signal
		 * is moved as well.
		 */
	case ZEBRA_DPLANE_FINISHED_READING:
		/*
		 * At this point FRR has requested and read a bunch
		 * of data from the dplane about initial state of
		 * the system.  Zebra now needs to initialize
		 * the gr subsystem ( or the route sweeping
		 * subsystem ) to allow that to properly work.
		 * This must be done after all previously queued
		 * route/nhg/etc. items from the dataplane have
		 * been processed by the metaQ.
		 */
		rib_add_finished_startup();
		break;
	}
}

void zebra_ns_init(void)
{
	ifp_tree_init(&zns_default.ifp_tree);
	ifp_names_init(&zns_default.ifp_names);

	/* Register zebra VRF callbacks, create and activate default VRF. */
	zebra_vrf_init();

	/* Open the kernel sockets and read the kernel's state */
	kernel_init(&zns_default);
	zebra_dplane_ns_enable(&zns_default, true);
	interface_list(&zns_default);
}

/*
 * During zebra shutdown, do partial cleanup while the async dataplane is
 * still running.
 */
void zebra_ns_early_shutdown(void)
{
	zebra_dplane_ns_enable(&zns_default, false);
	kernel_terminate(&zns_default, false);
}

/* After the dataplane has stopped, close the remaining kernel sockets */
void zebra_ns_kernel_shutdown(void)
{
	kernel_terminate(&zns_default, true);
}

/* Final cleanup: drop the interface tree */
void zebra_ns_final_shutdown(void)
{
	struct ifp_tree_link *link;
	struct zebra_if *zif;

	while (ifp_names_pop(&zns_default.ifp_names))
		;
	while ((link = ifp_tree_pop(&zns_default.ifp_tree)) != NULL) {
		zif = link->ifp->info;
		zif->ns_tree_link = NULL;
		XFREE(MTYPE_ZNS_IFP, link);
	}
	ifp_tree_fini(&zns_default.ifp_tree);
	ifp_names_fini(&zns_default.ifp_names);
}
