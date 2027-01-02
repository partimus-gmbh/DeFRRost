// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2016 CumulusNetworks
 *                    Donald Sharp
 *
 * This file is part of Quagga
 */
#include <zebra.h>

/* for basename */
#include <libgen.h>

#include "log.h"
#include "linklist.h"
#include "command.h"
#include "memory.h"
#include "srcdest_table.h"
#include "typesafe.h"
#include "vrf.h"
#include "vty.h"

#include "zebra/zebra_router.h"
#include "zebra/rtadv.h"
#include "zebra/debug.h"
#include "zebra/zapi_msg.h"
#include "zebra/rib.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_router_model.h"
#include "zebra/zebra_rnh.h"
#include "zebra/router-id.h"
#include "zebra/interface.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_routemap.h"
#include "zebra/zebra_vrf_clippy.c"
#include "zebra/table_manager.h"
#include "zebra/redistribute.h"
#include "zebra/connected.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_evpn_way.h"
#include "lib_errors.h"

static void zebra_vrf_table_create(struct zebra_vrf *zvrf, afi_t afi,
				   safi_t safi);
static void zebra_rnhtable_node_cleanup(struct route_table *table,
					struct route_node *node);

DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_VRF, "ZEBRA VRF");
DEFINE_MTYPE_STATIC(ZEBRA, OTHER_TABLE, "Other Table");
DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_VRF_TOLD, "Zebra VRF number told");

/* VRF information update. */
static void zebra_vrf_add_update(struct zebra_vrf *zvrf)
{
	struct zserv *client;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("MESSAGE: ZEBRA_VRF_ADD %s", zvrf_name(zvrf));

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		/* Do not send unsolicited messages to synchronous clients. */
		if (client->synchronous)
			continue;

		zsend_vrf_add(client, zvrf);
	}
}

static void zebra_vrf_delete_update(struct zebra_vrf *zvrf)
{
	struct zserv *client;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("MESSAGE: ZEBRA_VRF_DELETE %s", zvrf_name(zvrf));

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		/* Do not send unsolicited messages to synchronous clients. */
		if (client->synchronous)
			continue;

		zsend_vrf_delete(client, zvrf);
	}
}

/*
 * The numbers the clients were told and the VRF each was told for, by the add
 * when a VRF came up or by the VRFs that follow a hello, which name a VRF held
 * down too: zebra owes the clients the end of each. A number is here only
 * while it leads to its VRF (vrf_lookup_by_id()), its end is told before
 * another VRF can have it. The default VRF's number never ends and is not
 * here.
 */
PREDECL_RBTREE_UNIQ(numbers_told);

struct number_told {
	struct numbers_told_item item;
	vrf_id_t vrf_id;
	const struct vrf *vrf;
};

static int number_told_cmp(const struct number_told *a, const struct number_told *b)
{
	return numcmp(a->vrf_id, b->vrf_id);
}

DECLARE_RBTREE_UNIQ(numbers_told, struct number_told, item, number_told_cmp);

static struct numbers_told_head numbers_told = INIT_RBTREE_UNIQ(numbers_told);

/* The clients are told vrf by its number, which leads to it. */
static void zebra_vrf_number_told(const struct vrf *vrf)
{
	struct number_told *told;

	if (vrf->vrf_id == VRF_DEFAULT)
		return;

	told = XCALLOC(MTYPE_ZEBRA_VRF_TOLD, sizeof(*told));
	told->vrf_id = vrf->vrf_id;
	told->vrf = vrf;
	if (numbers_told_add(&numbers_told, told))
		XFREE(MTYPE_ZEBRA_VRF_TOLD, told);
}

/*
 * The number of vrf ends for the clients, with what they registered for it. A
 * client that never heard of it ignores the end. Nothing where no client was
 * told the number, or it was told for another VRF.
 */
static int zebra_vrf_number_over(struct vrf *vrf)
{
	struct number_told key = { .vrf_id = vrf->vrf_id };
	struct number_told *told = numbers_told_find(&numbers_told, &key);

	/* a next hop can name a VRF without an L3VNI, whose end is no event of EVPN */
	zebra_rib_queue_evpn_look(vrf->vrf_id, EVPN_LOOK_TENANT);

	if (!told || told->vrf != vrf)
		return 0;

	numbers_told_del(&numbers_told, told);
	XFREE(MTYPE_ZEBRA_VRF_TOLD, told);
	zebra_vrf_delete_update(vrf->info);
	zebra_redistribute_vrf_forget(vrf->vrf_id);
	return 0;
}

void zebra_vrf_update_all(struct zserv *client)
{
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		if (vrf->vrf_id == VRF_UNKNOWN)
			continue;
		zebra_vrf_number_told(vrf);
		zsend_vrf_add(client, vrf->info);
	}
}

static void zebra_vrf_table_released(uint32_t table_id);

/* Callback upon creating a new VRF. */
static int zebra_vrf_new(struct vrf *vrf)
{
	struct zebra_vrf *zvrf;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("VRF %s created, id %u", vrf->name, vrf->vrf_id);

	zvrf = zebra_vrf_alloc(vrf);

	otable_init(&zvrf->other_tables);

	router_id_init(zvrf);

	/* Initiate Table Manager per ZNS */
	table_manager_enable(zvrf);

	/* the settings of an l3vpn's router that wait for the VRF */
	zebra_router_vrf_changed();

	return 0;
}

/* Callback upon enabling a VRF. */
static int zebra_vrf_enable(struct vrf *vrf)
{
	struct zebra_vrf *zvrf = vrf->info;
	struct route_table *table;
	afi_t afi;
	safi_t safi;

	assert(zvrf);
	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("VRF %s id %u is now active", zvrf_name(zvrf),
			   zvrf_id(zvrf));

	rtadv_vrf_init(zvrf);

	/*
	 * Inform clients that the VRF is now active. This is an add for the
	 * clients, unless its number leads to another VRF: they know that one
	 * by it.
	 */
	if (vrf_lookup_by_id(vrf->vrf_id) == vrf) {
		zebra_vrf_number_told(vrf);
		zebra_vrf_add_update(zvrf);
	}

	/* Allocate tables */
	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		for (safi = SAFI_UNICAST; safi <= SAFI_MULTICAST; safi++)
			zebra_vrf_table_create(zvrf, afi, safi);

		table = route_table_init();
		table->cleanup = zebra_rnhtable_node_cleanup;
		zvrf->rnh_table[afi] = table;

		table = route_table_init();
		table->cleanup = zebra_rnhtable_node_cleanup;
		zvrf->rnh_table_multicast[afi] = table;
	}

	/* EVPN's VRF, an L3VNI that frr-services declares for the VRF's name */
	zebra_evpn_vrf_changed(vrf);
	zebra_rib_queue_evpn_look(vrf->vrf_id, EVPN_LOOK_TENANT);

	return 0;
}

static struct other_route_table *other_table_find(struct zebra_vrf *zvrf, afi_t afi, safi_t safi,
						  uint32_t table_id)
{
	struct other_route_table key = { .afi = afi, .safi = safi, .table_id = table_id };

	return otable_find(&zvrf->other_tables, &key);
}

/* zvrf has the table by its number from now on, and gives it back at its end. */
static void other_table_add(struct zebra_vrf *zvrf, afi_t afi, safi_t safi, uint32_t table_id,
			    struct route_table *table)
{
	struct other_route_table *otable = XCALLOC(MTYPE_OTHER_TABLE, sizeof(*otable));

	otable->afi = afi;
	otable->safi = safi;
	otable->table_id = table_id;
	otable->table = table;
	otable_add(&zvrf->other_tables, otable);
}

/*
 * The VRF goes down: its number is good for nothing any more, so the routes it
 * has in tables by their number leave them, and the kernel. A table can be
 * another VRF's own.
 */
static void other_tables_routes_end(struct zebra_vrf *zvrf)
{
	struct other_route_table *otable;
	struct route_entry *re, *next;
	struct rib_table_info *info;
	struct route_node *rn;
	rib_dest_t *dest;

	frr_each (otable, &zvrf->other_tables, otable) {
		/* one that is no VRF's own and that this VRF made */
		info = route_table_get_info(otable->table);
		if (info->zvrf == zvrf)
			info->zvrf = vrf_info_lookup(VRF_DEFAULT);

		for (rn = route_top(otable->table); rn; rn = srcdest_route_next(rn)) {
			bool gone = false;

			dest = rib_dest_from_rnode(rn);
			if (!dest)
				continue;
			RNODE_FOREACH_RE_SAFE (rn, re, next) {
				if (re->vrf_id != zvrf_id(zvrf))
					continue;
				if (dest->selected_fib == re && !RIB_SYSTEM_ROUTE(re))
					rib_uninstall_kernel(rn, re);
				rib_unlink(rn, re);
				gone = true;
			}
			/*
			 * Another VRF's route takes the place, or the node goes:
			 * now, or by the queue where it waits there. That of the
			 * default prefix stays, with next hops on it.
			 */
			if (!gone || rib_gc_dest(rn))
				continue;
			if (re_list_first(&dest->routes))
				rib_queue_add(rn);
			else
				zebra_rib_evaluate_rn_nexthops(rn, zebra_router_get_next_sequence(),
							       true);
		}
	}
}

/* update the VRF ID of a routing table and their routing entries */
static void zebra_vrf_disable_update_vrfid(struct zebra_vrf *zvrf, afi_t afi, safi_t safi)
{
	struct zebra_vrf *zvrf_default = vrf_info_lookup(VRF_DEFAULT);
	struct route_table *table = zvrf->table[afi][safi];
	struct rib_table_info *info;
	struct route_entry *re, *nre;
	struct route_node *rn, *nrn;
	bool empty_table = true;
	bool rn_delete;

	/* the table stops being the VRF's own below */
	zebra_redistribute_table_withdraw(table);

	/* Assign the table to the default VRF.
	 * Although the table is not technically owned by the default VRF,
	 * the code assumes that unassigned routing tables are
	 * associated with the default VRF.
	 */
	info = route_table_get_info(table);
	info->zvrf = zvrf_default;

	/* every route, the source-specific ones under their destination too */
	rn = route_top(table);
	while (rn) {
		if (!rn->info) {
			rn = srcdest_route_next(rn);
			continue;
		}

		/* Assign the kernel route entries to the default VRF,
		 * even though they are not actually owned by it.
		 *
		 * Remove route nodes that were created by FRR daemons,
		 * unless they are associated with the table rather than the VRF.
		 * Routes associated with the VRF are not needed once the VRF is
		 * disabled.
		 */
		rn_delete = true;
		RNODE_FOREACH_RE_SAFE (rn, re, nre) {
			if (!zebra_router_in_shutdown() &&
			    (re->type == ZEBRA_ROUTE_KERNEL ||
			     CHECK_FLAG(re->flags, ZEBRA_FLAG_TABLEID))) {
				nexthop_vrf_update(rn, re, VRF_DEFAULT);
				/* reinstall routes, now or once they are decided again */
				if (!rib_evpn_way_moved(rn, re) &&
				    CHECK_FLAG(re->flags, ZEBRA_FLAG_TABLEID))
					rib_install_kernel(rn, re, NULL);
				rn_delete = false;
			} else
				rib_unlink(rn, re);
		}
		if (rn_delete) {
			nrn = srcdest_route_next(rn);
			zebra_node_info_cleanup(rn);
			rn->info = NULL;
			route_unlock_node(rn);
			rn = nrn;
		} else {
			empty_table = false;
			rn = srcdest_route_next(rn);
		}
	}

	zvrf->table[afi][safi] = NULL;
	if (empty_table) {
		zebra_router_release_table(zvrf, zvrf->table_id, afi, safi);
		return;
	}

	/* the routes it keeps are those of a table of none now, the default VRF has it */
	if (other_table_find(zvrf_default, afi, safi, zvrf->table_id))
		zebra_router_release_table(zvrf, zvrf->table_id, afi, safi);
	else
		other_table_add(zvrf_default, afi, safi, zvrf->table_id, table);
	zebra_redistribute_table_announce(table);
}

/* Callback upon disabling a VRF. */
static int zebra_vrf_disable(struct vrf *vrf)
{
	struct zebra_vrf *zvrf = vrf->info;
	struct interface *ifp;
	afi_t afi;
	safi_t safi;

	assert(zvrf);
	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("VRF %s id %u is now inactive", zvrf_name(zvrf),
			   zvrf_id(zvrf));

	/* what EVPN has in the VRF goes, before the clients hear of its end */
	zebra_evpn_vrf_changed(vrf);

	rtadv_vrf_terminate(zvrf);

	/* Inform clients that the VRF is now inactive. This is a
	 * delete for the clients.
	 */
	zebra_vrf_number_over(vrf);

	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		route_table_finish(zvrf->rnh_table[afi]);
		zvrf->rnh_table[afi] = NULL;
		route_table_finish(zvrf->rnh_table_multicast[afi]);
		zvrf->rnh_table_multicast[afi] = NULL;
	}

	if (CHECK_FLAG(zvrf->flags, ZEBRA_VRF_RETAIN))
		return 0;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		for (safi = SAFI_UNICAST; safi <= SAFI_MULTICAST; safi++)
			rib_close_table(zvrf->table[afi][safi]);
	}

	/* Cleanup Vxlan, MPLS and PW tables. */
	zebra_vxlan_cleanup_tables(zvrf);
	zebra_mpls_cleanup_tables(zvrf);
	zebra_pw_exit_vrf(zvrf);

	/* Remove link-local IPv4 addresses created for BGP unnumbered peering.
	 */
	FOR_ALL_INTERFACES (vrf, ifp)
		if_nbr_ipv6ll_to_ipv4ll_neigh_del_all(ifp);

	/* clean-up work queues */
	meta_queue_free(zrouter.mq, zvrf);

	if (vrf->vrf_id != VRF_DEFAULT && !zebra_router_in_shutdown())
		other_tables_routes_end(zvrf);

	/* Cleanup (free) routing tables and NHT tables. */
	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		/*
		 * The zebra_router structure owns these tables, the
		 * VRF gives each one back that it took when it was
		 * enabled. Once we've cleaned up the table, see
		 * rib_close_table above, we no-longer need this
		 * pointer.
		 */
		for (safi = SAFI_UNICAST; safi <= SAFI_MULTICAST; safi++) {
			if (!zvrf->table[afi][safi])
				continue;
			if (vrf->vrf_id == VRF_DEFAULT) {
				zebra_router_release_table(zvrf, zvrf->table_id, afi, safi);
				zvrf->table[afi][safi] = NULL;
				continue;
			}

			zebra_vrf_disable_update_vrfid(zvrf, afi, safi);
		}
	}

	if (vrf->vrf_id != VRF_DEFAULT && !zebra_router_in_shutdown())
		zebra_vrf_table_released(zvrf->table_id);

	return 0;
}

static int zebra_vrf_delete(struct vrf *vrf)
{
	struct zebra_vrf *zvrf = vrf->info;
	struct other_route_table *otable;

	assert(zvrf);
	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("VRF %s id %u deleted", zvrf_name(zvrf),
			   zvrf_id(zvrf));

	table_manager_disable(zvrf);

	/* clean-up work queues */
	meta_queue_free(zrouter.mq, zvrf);

	/* Free Vxlan and MPLS. */
	zebra_vxlan_close_tables(zvrf);
	zebra_mpls_close_tables(zvrf);

	otable = otable_pop(&zvrf->other_tables);
	while (otable) {
		zebra_router_release_table(zvrf, otable->table_id, otable->afi, otable->safi);
		XFREE(MTYPE_OTHER_TABLE, otable);

		otable = otable_pop(&zvrf->other_tables);
	}

	zebra_routemap_vrf_delete(zvrf);

	list_delete_all_node(zvrf->rid_all_sorted_list);
	list_delete_all_node(zvrf->rid_lo_sorted_list);

	list_delete_all_node(zvrf->rid6_all_sorted_list);
	list_delete_all_node(zvrf->rid6_lo_sorted_list);

	otable_fini(&zvrf->other_tables);
	XFREE(MTYPE_ZEBRA_VRF, zvrf);

	vrf->info = NULL;

	/* the settings of an l3vpn's router went with it */
	zebra_router_vrf_changed();

	return 0;
}

/* Lookup the routing table in a VRF based on both VRF-Id and table-id.
 * NOTE: Table-id is relevant on the default VRF only.
 */
struct route_table *zebra_vrf_lookup_table_with_table_id(afi_t afi, safi_t safi,
							 vrf_id_t vrf_id,
							 uint32_t table_id)
{
	struct zebra_vrf *zvrf = vrf_info_lookup(vrf_id);
	struct other_route_table *otable;

	if (!zvrf)
		return NULL;

	if (afi >= AFI_MAX || safi >= SAFI_MAX)
		return NULL;

	if (table_id == zvrf->table_id)
		return zebra_vrf_table(afi, safi, vrf_id);

	otable = other_table_find(zvrf, afi, safi, table_id);
	if (otable)
		return otable->table;

	return NULL;
}

struct route_table *zebra_vrf_get_table_with_table_id(afi_t afi, safi_t safi,
						      vrf_id_t vrf_id,
						      uint32_t table_id)
{
	struct zebra_vrf *zvrf = vrf_info_lookup(vrf_id);
	struct route_table *table;

	if (!zvrf)
		return NULL;

	table = zebra_vrf_lookup_table_with_table_id(afi, safi, vrf_id,
						     table_id);

	if (table)
		goto done;

	/* a VRF has its own table only while it is up */
	if (table_id == zvrf->table_id)
		return NULL;

	/* Create it as an `other` table */
	table = zebra_router_get_table(zvrf, table_id, afi, safi);

	other_table_add(zvrf, afi, safi, table_id, table);

done:
	return table;
}

static void zebra_rnhtable_node_cleanup(struct route_table *table,
					struct route_node *node)
{
	if (node->info)
		zebra_rnh_node_cleanup(node);
}

/*
 * Create a routing table for the specific AFI/SAFI in the given VRF.
 */
static void zebra_vrf_table_create(struct zebra_vrf *zvrf, afi_t afi,
				   safi_t safi)
{
	vrf_id_t vrf_id = zvrf->vrf->vrf_id;
	struct route_table *table;
	struct rib_table_info *info;
	struct route_entry *re;
	struct route_node *rn;
	struct prefix p;

	assert(!zvrf->table[afi][safi]);

	/* Attempt to retrieve the Linux routing table using zvrf->table_id.
	 * If the table was created before the VRF, it will already exist.
	 * Otherwise, create a new table.
	 */
	table = zebra_router_get_table(zvrf, zvrf->table_id, afi, safi);

	/* the routes of a table of none, if it had any, become the VRF's */
	zebra_redistribute_table_withdraw(table);
	zvrf->table[afi][safi] = table;

	/* If the table existed before the VRF was created, info->zvrf was
	 * referring to the default VRF.
	 * Assign the table to the new VRF.
	 * Note: FRR does not allow multiple VRF interfaces to be created with the
	 * same table ID.
	 */
	info = route_table_get_info(table);
	info->zvrf = zvrf;

	/* If the table existed before the VRF was created, their routing entries
	 * was owned by the default VRF.
	 * Re-assign all the routing entries to the new VRF.
	 */
	for (rn = route_top(zvrf->table[afi][safi]); rn; rn = srcdest_route_next(rn)) {
		if (!rn->info)
			continue;

		RNODE_FOREACH_RE (rn, re)
			nexthop_vrf_update(rn, re, vrf_id);
	}

	memset(&p, 0, sizeof(p));
	p.family = afi2family(afi);

	/* create a fake default route or get the existing one */
	rn = srcdest_rnode_get(zvrf->table[afi][safi], &p, NULL);
	if (!rn->info)
		/* do not override the existing default route */
		zebra_rib_create_dest(rn);

	zebra_redistribute_table_announce(table);
}

/* Allocate new zebra VRF. */
struct zebra_vrf *zebra_vrf_alloc(struct vrf *vrf)
{
	struct zebra_vrf *zvrf;

	static uint64_t generations;

	zvrf = XCALLOC(MTYPE_ZEBRA_VRF, sizeof(struct zebra_vrf));

	zvrf->vrf = vrf;
	zvrf->generation = ++generations;
	vrf->info = zvrf;

	zebra_vxlan_init_tables(zvrf);
	zebra_mpls_init_tables(zvrf);
	zebra_pw_init_vrf(zvrf);
	zvrf->table_id = rt_table_main_id;
	/* by default table ID is default one */
	rnh_resolve_via_default_init(zvrf);

	return zvrf;
}

/*
 * Pending: create an efficient table_id (in a tree/hash) based lookup)
 */
vrf_id_t zebra_vrf_lookup_by_table(uint32_t table_id)
{
	struct vrf *vrf;
	struct zebra_vrf *zvrf;

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		zvrf = vrf->info;

		if (zvrf == NULL || zvrf->table_id != table_id)
			continue;

		return zvrf_id(zvrf);
	}

	return VRF_DEFAULT;
}

/*
 * The VRF other than except whose own table is table_id: the default VRF
 * for its main table, a VRF that came up on the table for any other. NULL
 * where the table is no VRF's own (a table of none).
 */
static struct zebra_vrf *zebra_vrf_table_owner(uint32_t table_id, const struct zebra_vrf *except)
{
	struct vrf *vrf;
	struct zebra_vrf *zvrf;

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		zvrf = vrf->info;
		if (zvrf == NULL || zvrf == except || zvrf->table_id != table_id)
			continue;
		if (zvrf->table[AFI_IP][SAFI_UNICAST])
			return zvrf;
	}

	return NULL;
}

/*
 * Why zvrf stays down, in buf: the table its device names and that table's
 * owner. NULL where zebra took the device's table.
 */
const char *zebra_vrf_table_refusal(struct zebra_vrf *zvrf, char *buf, size_t size)
{
	struct zebra_vrf *owner;

	if (!zvrf->refused_table_id)
		return NULL;

	owner = zebra_vrf_table_owner(zvrf->refused_table_id, zvrf);
	if (owner && zvrf_id(owner) == VRF_DEFAULT)
		snprintfrr(buf, size, "table %u is the main table of the default VRF",
			   zvrf->refused_table_id);
	else if (owner)
		snprintfrr(buf, size, "table %u is the table of VRF %s", zvrf->refused_table_id,
			   zvrf_name(owner));
	else
		snprintfrr(buf, size, "table %u is taken", zvrf->refused_table_id);
	return buf;
}

/*
 * The kernel's VRF device of vrf names table_id. zebra takes the table and
 * brings the VRF up, unless the table is the own table of another VRF (the
 * default VRF's main table included): adopting it would hand that VRF's
 * routes and their redistribution to this one. Then the VRF stays down, so
 * that its clients never see it, until the table is free.
 */
void zebra_vrf_device_table(struct vrf *vrf, uint32_t table_id)
{
	struct zebra_vrf *zvrf = vrf->info;
	struct interface *ifp;
	struct connected *ifc;
	bool was_refused;
	char reason[64 + VRF_NAMSIZ];

	/* a VRF that is up keeps the table it took */
	if (vrf_is_enabled(vrf))
		return;

	if (zebra_vrf_table_owner(table_id, zvrf)) {
		bool known = zvrf->refused_table_id == table_id;

		zvrf->refused_table_id = table_id;
		/* the table a VRF names before zebra saw its device */
		zvrf->table_id = rt_table_main_id;
		if (!known)
			flog_warn(EC_ZEBRA_VRF_MISCONFIGURED, "VRF %s(%u) stays down: %s",
				  vrf->name, vrf->vrf_id,
				  zebra_vrf_table_refusal(zvrf, reason, sizeof(reason)));
		return;
	}

	was_refused = zvrf->refused_table_id != 0;
	zvrf->refused_table_id = 0;
	/*
	 * The table id is set before the VRF is enabled because (at the very
	 * least) static routes wait for the enable callbacks to install.
	 */
	zvrf->table_id = table_id;
	if (!vrf_enable(vrf)) {
		flog_err(EC_LIB_INTERFACE, "Failed to enable VRF %s id %u", vrf->name, vrf->vrf_id);
		return;
	}

	if (!was_refused)
		return;

	/* the connected routes of the interfaces it got while it was down */
	FOR_ALL_INTERFACES (vrf, ifp) {
		if (!if_is_operative(ifp))
			continue;
		frr_each (if_connected, ifp->connected, ifc)
			connected_up(ifp, ifc);
	}
}

/* The kernel's VRF device of vrf is gone: it names no table any more. */
void zebra_vrf_device_gone(struct vrf *vrf)
{
	struct zebra_vrf *zvrf = vrf->info;

	if (zvrf)
		zvrf->refused_table_id = 0;
}

/*
 * The kernel renamed the VRF device of vrf, and vrf took the new name with
 * all it holds (vrf_update()): no new or delete callback runs for it.
 */
void zebra_vrf_renamed(struct vrf *vrf)
{
	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("VRF %s renamed, id %u", vrf->name, vrf->vrf_id);

	/* its clients know one held down by the old name, the add comes when it is up */
	if (!vrf_is_enabled(vrf))
		zebra_vrf_number_over(vrf);

	/* the settings of an l3vpn's router follow the name, not the VRF */
	zebra_router_vrf_changed();

	zebra_evpn_vrf_renamed();
}

/* table_id is no VRF's own any more: the first VRF that waits for it takes it. */
static void zebra_vrf_table_released(uint32_t table_id)
{
	struct vrf *vrf;
	struct zebra_vrf *zvrf;

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		zvrf = vrf->info;
		if (zvrf && zvrf->refused_table_id == table_id) {
			zebra_vrf_device_table(vrf, table_id);
			return;
		}
	}
}

/*
 * Lookup tableid by vrfid
 */
int zebra_vrf_lookup_tableid(vrf_id_t vrf_id)
{
	struct zebra_vrf *zvrf = vrf_info_lookup(vrf_id);

	if (zvrf)
		return zvrf->table_id;
	else
		return ZEBRA_ROUTE_TABLE_UNKNOWN;
}

/* Lookup VRF by identifier.  */
struct zebra_vrf *zebra_vrf_lookup_by_id(vrf_id_t vrf_id)
{
	return vrf_info_lookup(vrf_id);
}

/* Lookup VRF by name.  */
struct zebra_vrf *zebra_vrf_lookup_by_name(const char *name)
{
	struct vrf *vrf;

	if (!name)
		name = VRF_DEFAULT_NAME;

	vrf = vrf_lookup_by_name(name);
	if (vrf)
		return ((struct zebra_vrf *)vrf->info);

	return NULL;
}

/* Lookup the routing table in an enabled VRF. */
struct route_table *zebra_vrf_table(afi_t afi, safi_t safi, vrf_id_t vrf_id)
{
	struct zebra_vrf *zvrf = vrf_info_lookup(vrf_id);

	if (!zvrf)
		return NULL;

	if (afi >= AFI_MAX || safi >= SAFI_MAX)
		return NULL;

	return zvrf->table[afi][safi];
}

/* Zebra VRF initialization. */
void zebra_vrf_init(void)
{
	vrf_init(zebra_vrf_new, zebra_vrf_enable, zebra_vrf_disable,
		 zebra_vrf_delete);

	hook_register(zserv_client_close, release_daemon_table_chunks);
	hook_register(vrf_number_ended, zebra_vrf_number_over);
	zebra_router_vrf_init();
}
