// SPDX-License-Identifier: GPL-2.0-or-later
/* Redistribution Handler
 * Copyright (C) 1998 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "vector.h"
#include "vty.h"
#include "command.h"
#include "prefix.h"
#include "table.h"
#include "stream.h"
#include "zclient.h"
#include "linklist.h"
#include "log.h"
#include "vrf.h"
#include "srcdest_table.h"
#include "frrdistance.h"

#include "zebra/rib.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_ns.h"
#include "zebra/interface.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_policy_bind.h"
#include "zebra/redistribute.h"
#include "zebra/debug.h"
#include "zebra/router-id.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_nhg.h"

#define ZEBRA_PTM_SUPPORT

DEFINE_MTYPE_STATIC(ZEBRA, TABLE_IMPORT, "Kernel table import");

/* of all VRFs */
static unsigned int n_table_imports;

static void table_imports_owner_changes(struct route_table *table, bool changed);

/* The import of the table into the RIB of the afi and safi. NULL: there is none */
static struct zebra_table_import *table_import_find(const struct zebra_vrf *zvrf, afi_t afi,
						    safi_t safi, uint32_t table_id)
{
	const struct zebra_table_import ref = {
		.afi = afi,
		.safi = safi,
		.table_id = table_id,
	};

	return zebra_table_imports_find((struct zebra_table_imports_head *)&zvrf->table_imports,
					&ref);
}

bool zebra_vrf_imports_table(const struct zebra_vrf *zvrf, afi_t afi, safi_t safi,
			     uint32_t table_id)
{
	return table_import_find(zvrf, afi, safi, table_id) != NULL;
}

static void table_import_ends(struct zebra_vrf *zvrf, struct zebra_table_import *import)
{
	zebra_policy_import_bind(import, NULL);
	zebra_table_imports_del(&zvrf->table_imports, import);
	XFREE(MTYPE_TABLE_IMPORT, import);
	n_table_imports--;
}

void zebra_import_table_vrf_delete(struct zebra_vrf *zvrf)
{
	struct zebra_table_import *import;

	while ((import = zebra_table_imports_first(&zvrf->table_imports)))
		table_import_ends(zvrf, import);
}

/*
 * Whether rn is in the own table of zvrf: the table the VRF took over when
 * it came (zebra_vrf.c), the default VRF's main table included. Where a
 * table gets or loses an owner, zebra_redistribute_table_withdraw() and
 * zebra_redistribute_table_announce() bracket the change, so that every
 * registration follows its routes.
 */
static bool zebra_redistribute_table_is_own(const struct route_node *rn,
					    const struct zebra_vrf *zvrf)
{
	struct route_table *table = srcdest_rnode_table(rn);
	struct rib_table_info *info = route_table_get_info(table);

	return zvrf && zvrf->table[info->afi][info->safi] == table;
}

/*
 * A route of a table that is no VRF's own is a `table-direct` source,
 * whichever VRF put it there. A VRF's own table is none, also for a route
 * another VRF put there (`ip route ... table N` of the default VRF, N the
 * table of a VRF). A table is the own table of one VRF at most (zebra keeps
 * a VRF down whose device names a table that is not free): the table's info
 * names it.
 */
static bool zebra_redistribute_is_table_direct(const struct route_node *rn)
{
	struct rib_table_info *info = srcdest_rnode_table_info(rn);

	return !zebra_redistribute_table_is_own(rn, info->zvrf);
}

/* What the clients are told of re */
static struct zebra_redist_told redist_told_by(const struct route_node *rn,
					       const struct route_entry *re)
{
	const struct rib_table_info *info = srcdest_rnode_table_info(rn);

	return (struct zebra_redist_told){
		.type = re->type,
		.foreign = re->vrf_id != zvrf_id(info->zvrf),
		.instance = re->instance,
	};
}

bool zebra_redistribute_is_as_told(const struct route_node *rn, int type, uint16_t instance,
				   vrf_id_t vrf_id)
{
	const struct zebra_redist_told *told = &rib_dest_from_rnode(rn)->redist_told;
	const struct rib_table_info *info = srcdest_rnode_table_info(rn);

	return told->type == type && told->instance == instance &&
	       told->foreign == (vrf_id != zvrf_id(info->zvrf));
}

static bool redist_told_any(const struct zebra_redist_told *told)
{
	return told->type != ZEBRA_ROUTE_SYSTEM;
}

/* The entry of rn that the kernel took last, NULL: that is not known, or it is gone */
static const struct route_entry *redist_kernel_last(const struct route_node *rn)
{
	const struct route_entry *re;

	RNODE_FOREACH_RE (rn, re)
		if (re->kernel_last && !CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
			return re;
	return NULL;
}

/*
 * Whether the kernel has a route of the kind that the clients were told of, whose
 * entry is gone, while fib is a newer one of that kind.
 */
static bool redist_told_renewed(const struct route_node *rn, const struct route_entry *fib)
{
	return fib && rib_dest_from_rnode(rn)->kernel_as_told && !redist_kernel_last(rn) &&
	       zebra_redistribute_is_as_told(rn, fib->type, fib->instance, fib->vrf_id);
}

/*
 * What a client is given that asks now for what the others were told of, NULL: they
 * have none. Where the entry of that is gone it is the one that renewed it: a client
 * knows a route by its type, instance and VRF.
 */
static const struct route_entry *redist_told_entry(const struct route_node *rn)
{
	const rib_dest_t *dest = rib_dest_from_rnode(rn);
	const struct route_entry *re;

	RNODE_FOREACH_RE (rn, re)
		if (re->redist_told && !CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
			return re;
	return dest && redist_told_renewed(rn, dest->selected_fib) ? dest->selected_fib : NULL;
}

static bool zebra_redistribute_check(const struct route_node *rn,
				     const struct zebra_redist_told *told, struct zserv *client);

static void zebra_redistribute_default(struct zserv *client, vrf_id_t vrf_id)
{
	int afi;
	struct prefix p;
	struct route_table *table;
	struct route_node *rn;
	const struct route_entry *re;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {

		if (!vrf_bitmap_check(&client->redist_default[afi], vrf_id))
			continue;

		/* Lookup table.  */
		table = zebra_vrf_table(afi, SAFI_UNICAST, vrf_id);
		if (!table)
			continue;

		/* Lookup default route. */
		memset(&p, 0, sizeof(p));
		p.family = afi2family(afi);
		rn = route_node_lookup(table, &p);
		if (!rn)
			continue;

		re = redist_told_entry(rn);
		if (re &&
		    zebra_redistribute_check(rn, &rib_dest_from_rnode(rn)->redist_told, client))
			zsend_redistribute_route(client, rn, re, NULL);

		route_unlock_node(rn);
	}
}

/*
 * client is told of re, or of the end of what it was told of (re is NULL): each
 * table-direct registration of the route's table, or the one of its VRF. It
 * takes the route (zebra_redistribute_check()).
 */
static void zebra_redistribute_route_send(struct zserv *client, const struct route_node *rn,
					  const struct route_entry *re,
					  const struct zebra_redist_told *told)
{
	const struct rib_table_info *info = srcdest_rnode_table_info(rn);
	struct redist_table_direct *table;
	struct redist_proto *red;
	struct listnode *node;

	if (!zebra_redistribute_is_table_direct(rn)) {
		if (re)
			zsend_redistribute_route(client, rn, re, NULL);
		else
			zsend_redistribute_withdraw(client, rn, told->type, told->instance,
						    zvrf_id(info->zvrf));
		return;
	}

	red = &client->mi_redist[family2afi(rn->p.family)][ZEBRA_ROUTE_TABLE_DIRECT];
	for (ALL_LIST_ELEMENTS_RO(red->instances, node, table)) {
		if (table->table_id != (int)info->table_id)
			continue;
		if (re)
			zsend_redistribute_route(client, rn, re, &table->vrf_id);
		else
			zsend_redistribute_withdraw(client, rn, ZEBRA_ROUTE_TABLE_DIRECT,
						    info->table_id, table->vrf_id);
	}
}

static void zebra_redistribute(struct zserv *client, int type,
			       unsigned short instance, struct zebra_vrf *zvrf,
			       int afi)
{
	const struct zebra_redist_told *told;
	const struct route_entry *re;
	struct route_table *table;
	struct route_node *rn;
	bool is_table_direct = false;
	vrf_id_t vrf_id = zvrf_id(zvrf);

	if (type == ZEBRA_ROUTE_TABLE_DIRECT) {
		table = zebra_router_find_table(zvrf, instance, afi, SAFI_UNICAST);
		type = ZEBRA_ROUTE_ALL;
		is_table_direct = true;
	} else
		table = zebra_vrf_table(afi, SAFI_UNICAST, vrf_id);

	if (!table)
		return;

	for (rn = route_top(table); rn; rn = srcdest_route_next(rn)) {
		re = redist_told_entry(rn);
		if (!re)
			continue;
		told = &rib_dest_from_rnode(rn)->redist_told;
		if (IS_ZEBRA_DEBUG_RIB)
			zlog_debug("%s: client %s (%s:%u:%u)%pRN checking: type=%s, instance=%u, distance=%d, metric=%d",
				   __func__, zebra_route_string(client->proto), zvrf_name(zvrf),
				   vrf_id, re->table, rn, zebra_route_string(re->type),
				   re->instance, re->distance, re->metric);

		if (type != ZEBRA_ROUTE_ALL && (told->type != type || told->instance != instance))
			continue;
		/*
		 * a route of the kind of the registration, which the
		 * registration made just now takes
		 */
		if (is_table_direct != zebra_redistribute_is_table_direct(rn) ||
		    !zebra_redistribute_check(rn, told, client))
			continue;

		/*
		 * The snapshot of a registration goes to the VRF that
		 * registers only: the VRFs registered before have the
		 * routes of the table
		 */
		zsend_redistribute_route(client, rn, re, is_table_direct ? &vrf_id : NULL);
	}
}

/*
 * Function to check if prefix is candidate for
 * redistribute.
 */
static bool zebra_redistribute_check(const struct route_node *rn,
				     const struct zebra_redist_told *told, struct zserv *client)
{
	const struct rib_table_info *info = srcdest_rnode_table_info(rn);
	const vrf_id_t vrf_id = zvrf_id(info->zvrf);
	afi_t afi;

	/* Process only if there is a route */
	if (!redist_told_any(told))
		return false;

	/*
	 * redistribution carries unicast routes (zsend_redistribute_route()):
	 * a route of the multicast RIB is none to give, at a registration, at
	 * a change of the route or of its table's owner
	 */
	if (info->safi != SAFI_UNICAST)
		return false;

	afi = family2afi(rn->p.family);
	if (zebra_redistribute_is_table_direct(rn))
		return info->table_id &&
		       redist_table_direct_has_id(&client->mi_redist[afi][ZEBRA_ROUTE_TABLE_DIRECT],
						  info->table_id);
	/* a route that another VRF put into the table is redistributed by none */
	if (told->foreign)
		return false;

	/* If default route and redistributed */
	if (is_default_prefix(&rn->p) && vrf_bitmap_check(&client->redist_default[afi], vrf_id))
		return true;

	/* If redistribute in enabled for zebra route all */
	if (vrf_bitmap_check(&client->redist[afi][ZEBRA_ROUTE_ALL], vrf_id))
		return true;

	/*
	 * If multi-instance then check for route
	 * redistribution for given instance.
	 */
	/* a numbered instance is registered per VRF */
	if (told->instance)
		return redist_check_instance(&client->mi_redist[afi][told->type], vrf_id,
					     told->instance);

	/* If redistribution is enabled for give route type. */
	return vrf_bitmap_check(&client->redist[afi][told->type], vrf_id);
}

/* The clients that take re are told of it, the others lose what they have been told of */
static void redist_send(const struct route_node *rn, const struct zebra_redist_told *told,
			const struct route_entry *re)
{
	const struct zebra_redist_told now = re ? redist_told_by(rn, re)
						: (struct zebra_redist_told){};
	struct zserv *client;

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		/* Do not send unsolicited messages to synchronous clients. */
		if (client->synchronous)
			continue;
		if (zebra_redistribute_check(rn, &now, client))
			zebra_redistribute_route_send(client, rn, re, &now);
		else if (zebra_redistribute_check(rn, told, client))
			zebra_redistribute_route_send(client, rn, NULL, told);
	}
}

/* The same, and it is what they have been told of from now on */
static void redist_tell(const struct route_node *rn, const struct route_entry *re)
{
	rib_dest_t *dest = rib_dest_from_rnode(rn);
	struct route_entry *each;

	redist_send(rn, &dest->redist_told, re);
	dest->redist_told = re ? redist_told_by(rn, re) : (struct zebra_redist_told){};
	RNODE_FOREACH_RE (rn, each)
		each->redist_told = each == re;
}

static bool redist_entry_usable(const struct route_entry *re)
{
	return re && nexthop_group_active_nexthop_num(&re->nhe->nhg);
}

/* The entry that the kernel has, NULL for none, or none that zebra wants there */
static const struct route_entry *redist_kernel_entry(const struct route_node *rn,
						     const struct route_entry *fib)
{
	const struct route_entry *re;

	if (!fib)
		return NULL;
	/* a connected one is there without a request */
	re = CHECK_FLAG(fib->status, ROUTE_ENTRY_INSTALLED) ? fib : redist_kernel_last(rn);
	return redist_entry_usable(re) ? re : NULL;
}

void zebra_redistribute_route(const struct route_node *rn, enum zebra_redist_event event,
			      const struct route_entry *fib)
{
	const struct zebra_redist_told *told = &rib_dest_from_rnode(rn)->redist_told;
	const struct route_entry *re = event == ZEBRA_REDIST_TAKEN ? fib
								   : redist_kernel_entry(rn, fib);
	const struct zebra_redist_facts facts = {
		.told = redist_told_any(told),
		.asked = fib && CHECK_FLAG(fib->status, ROUTE_ENTRY_QUEUED),
		.kernel = !re		    ? ZEBRA_REDIST_KERNEL_NONE
			  : re->redist_told ? ZEBRA_REDIST_KERNEL_TOLD
					    : ZEBRA_REDIST_KERNEL_OTHER,
		.renewed = redist_told_renewed(rn, fib),
	};
	enum zebra_redist_does does;

	/* Skip invalid (e.g. linklocal) prefix */
	if (!zebra_check_addr(&rn->p))
		return;

	does = zebra_redist_step(event, &facts);

	if (IS_ZEBRA_DEBUG_RIB && does != ZEBRA_REDIST_NOTHING) {
		const struct rib_table_info *info = srcdest_rnode_table_info(rn);

		zlog_debug("%s: (%s:%u:%u)%pRN: clients had %s, now %s", __func__,
			   zvrf_name(info->zvrf), zvrf_id(info->zvrf), info->table_id, rn,
			   facts.told ? zebra_route_string(told->type) : "none",
			   does == ZEBRA_REDIST_GIVE ? zebra_route_string(re->type) : "none");
	}
	if (does != ZEBRA_REDIST_NOTHING) {
		redist_tell(rn, does == ZEBRA_REDIST_GIVE ? re : NULL);
		/* what is given is what the kernel has */
		rib_dest_from_rnode(rn)->kernel_as_told = does == ZEBRA_REDIST_GIVE;
	}
}

/*
 * The table's owner changes next (a VRF takes it over or lets it go): every
 * registration that has its routes now gives them back. Afterwards
 * zebra_redistribute_table_announce() gives them to those that take them
 * then. The registrations of the two sides never meet: a table's routes go
 * to its table-direct registrations while it is no VRF's own, to its
 * owner's registrations of their types while it is.
 *
 * The imports of the table follow in the same way: the copies of its routes
 * go before the change, and come behind it where the routes are the
 * importing VRF's own then.
 */
void zebra_redistribute_table_withdraw(struct route_table *table)
{
	const rib_dest_t *dest;
	struct route_node *rn;

	for (rn = route_top(table); rn; rn = srcdest_route_next(rn)) {
		dest = rib_dest_from_rnode(rn);
		if (!dest || !redist_told_any(&dest->redist_told))
			continue;
		/* what it was is kept, for zebra_redistribute_table_announce() */
		redist_send(rn, &dest->redist_told, NULL);
	}
	table_imports_owner_changes(table, false);
}

/* The table's owner changed: every registration that takes its routes gets them. */
void zebra_redistribute_table_announce(struct route_table *table)
{
	const struct route_entry *re;
	struct route_node *rn;

	for (rn = route_top(table); rn; rn = srcdest_route_next(rn)) {
		rib_dest_t *dest = rib_dest_from_rnode(rn);

		if (!dest || !redist_told_any(&dest->redist_told))
			continue;
		re = redist_told_entry(rn);
		/* it was taken back, so re is what all of them are told of now */
		dest->redist_told = (struct zebra_redist_told){};
		redist_tell(rn, re);
	}
	table_imports_owner_changes(table, true);
}


void zebra_redistribute_add(ZAPI_HANDLER_ARGS)
{
	afi_t afi = 0;
	int type = 0;
	unsigned short instance;

	STREAM_GETC(msg, afi);
	STREAM_GETC(msg, type);
	STREAM_GETW(msg, instance);

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug(
			"%s: client proto %s afi=%d, wants %s, vrf %s(%u), instance=%d",
			__func__, zebra_route_string(client->proto), afi,
			zebra_route_string(type), VRF_LOGNAME(zvrf->vrf),
			zvrf_id(zvrf), instance);

	if (afi == 0 || afi >= AFI_MAX) {
		flog_warn(EC_ZEBRA_REDISTRIBUTE_UNKNOWN_AF,
			  "%s: Specified afi %d does not exist", __func__, afi);
		return;
	}

	if (type == 0 || !zebra_route_type_valid(type)) {
		zlog_debug("%s: Specified Route Type %d does not exist",
			   __func__, type);
		return;
	}

	if (instance) {
		if (type == ZEBRA_ROUTE_TABLE_DIRECT) {
			struct redist_table_direct table = {
				.vrf_id = zvrf->vrf->vrf_id,
				.table_id = instance,
			};
			if (!redist_lookup_table_direct(&client->mi_redist[afi][type], &table)) {
				redist_add_table_direct(&client->mi_redist[afi][type], &table);
				zebra_redistribute(client, type, instance, zvrf, afi);
			}
		} else if (!redist_check_instance(&client->mi_redist[afi][type], zvrf_id(zvrf),
						  instance)) {
			/* per VRF, each VRF gets its own walk */
			redist_add_instance(&client->mi_redist[afi][type], zvrf_id(zvrf), instance);
			zebra_redistribute(client, type, instance, zvrf, afi);
		}
	} else {
		if (!vrf_bitmap_check(&client->redist[afi][type],
				      zvrf_id(zvrf))) {
			if (IS_ZEBRA_DEBUG_EVENT)
				zlog_debug(
					"%s: setting vrf %s(%u) redist bitmap",
					__func__, VRF_LOGNAME(zvrf->vrf),
					zvrf_id(zvrf));
			vrf_bitmap_set(&client->redist[afi][type],
				       zvrf_id(zvrf));
			zebra_redistribute(client, type, 0, zvrf, afi);
		}
	}

	/*
	 * every route of the registration went out above, or with the
	 * registration this one repeats: the client takes back what it held
	 * of it and did not get again. A zebra that starts holds that back
	 */
	zsend_redistribute_snapshot_done(client, zvrf_id(zvrf), afi, type, instance);

stream_failure:
	return;
}

void zebra_redistribute_delete(ZAPI_HANDLER_ARGS)
{
	afi_t afi = 0;
	int type = 0;
	unsigned short instance;

	STREAM_GETC(msg, afi);
	STREAM_GETC(msg, type);
	STREAM_GETW(msg, instance);

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug(
			"%s: client proto %s afi=%d, no longer wants %s, vrf %s(%u), instance=%d",
			__func__, zebra_route_string(client->proto), afi,
			zebra_route_string(type), VRF_LOGNAME(zvrf->vrf),
			zvrf_id(zvrf), instance);


	if (afi == 0 || afi >= AFI_MAX) {
		flog_warn(EC_ZEBRA_REDISTRIBUTE_UNKNOWN_AF,
			  "%s: Specified afi %d does not exist", __func__, afi);
		return;
	}

	if (type == 0 || !zebra_route_type_valid(type)) {
		zlog_debug("%s: Specified Route Type %d does not exist",
			   __func__, type);
		return;
	}

	/*
	 * NOTE: no need to withdraw the previously advertised routes. The
	 * clients
	 * themselves should keep track of the received routes from zebra and
	 * withdraw them when necessary.
	 */
	if (type == ZEBRA_ROUTE_TABLE_DIRECT) {
		struct redist_table_direct table = {
			.vrf_id = zvrf->vrf->vrf_id,
			.table_id = instance,
		};
		redist_del_table_direct(&client->mi_redist[afi][type], &table);
	} else if (instance)
		/* the registration of this VRF only */
		redist_del_instance(&client->mi_redist[afi][type], zvrf_id(zvrf), instance);
	else
		vrf_bitmap_unset(&client->redist[afi][type], zvrf_id(zvrf));

stream_failure:
	return;
}

void zebra_redistribute_vrf_forget(vrf_id_t vrf_id)
{
	struct zserv *client;
	afi_t afi;
	int i;

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		for (afi = AFI_IP; afi < AFI_MAX; afi++) {
			for (i = 0; i < ZEBRA_ROUTE_MAX; i++) {
				vrf_bitmap_unset(&client->redist[afi][i], vrf_id);
				redist_del_vrf(&client->mi_redist[afi][i], vrf_id);
			}
			vrf_bitmap_unset(&client->redist_default[afi], vrf_id);
		}
	}
}

void zebra_redistribute_default_add(ZAPI_HANDLER_ARGS)
{
	afi_t afi = 0;

	STREAM_GETC(msg, afi);

	if (afi == 0 || afi >= AFI_MAX) {
		flog_warn(EC_ZEBRA_REDISTRIBUTE_UNKNOWN_AF,
			  "%s: Specified afi %u does not exist", __func__, afi);
		return;
	}

	vrf_bitmap_set(&client->redist_default[afi], zvrf_id(zvrf));
	zebra_redistribute_default(client, zvrf_id(zvrf));
	/* also where there is none */
	zsend_redistribute_snapshot_done(client, zvrf_id(zvrf), afi, ZAPI_REDIST_DEFAULT, 0);

stream_failure:
	return;
}

void zebra_redistribute_default_delete(ZAPI_HANDLER_ARGS)
{
	afi_t afi = 0;

	STREAM_GETC(msg, afi);

	if (afi == 0 || afi >= AFI_MAX) {
		flog_warn(EC_ZEBRA_REDISTRIBUTE_UNKNOWN_AF,
			  "%s: Specified afi %u does not exist", __func__, afi);
		return;
	}

	vrf_bitmap_unset(&client->redist_default[afi], zvrf_id(zvrf));

stream_failure:
	return;
}

/* Down for the clients, if they have the interface. */
static void interface_down_tell(struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	struct zserv *client;

	if (!zif->told)
		return;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("MESSAGE: ZEBRA_INTERFACE_DOWN %s vrf %s(%u)", ifp->name,
			   ifp->vrf->name, ifp->vrf->vrf_id);

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		/* Do not send unsolicited messages to synchronous clients. */
		if (client->synchronous)
			continue;

		zsend_interface_update(ZEBRA_INTERFACE_DOWN, client, ifp);
	}
}

/*
 * What the clients hear of an interface that they have, with all that zebra has of it:
 * up when it can be used, else down. This is the only place that says up.
 */
void zebra_interface_state_update(struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	struct zserv *client;

	if (!zebra_if_is_usable(ifp)) {
		interface_down_tell(ifp);
		return;
	}
	if (!zif->told)
		return;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("MESSAGE: ZEBRA_INTERFACE_UP %s vrf %s(%u)", ifp->name, ifp->vrf->name,
			   ifp->vrf->vrf_id);

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		/* Do not send unsolicited messages to synchronous clients. */
		if (client->synchronous)
			continue;

		zsend_interface_update(ZEBRA_INTERFACE_UP, client, ifp);
		zsend_interface_link_params(client, ifp);
	}
}

/* Interface down information. */
void zebra_interface_down_update(struct interface *ifp)
{
	interface_down_tell(ifp);
	zebra_neigh_del_all(ifp);
}

/* The clients have the interface from now on. */
void zebra_interface_add_update(struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;
	struct zserv *client;

	zif->told = true;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("MESSAGE: ZEBRA_INTERFACE_ADD %s vrf %s(%u)",
			   ifp->name, ifp->vrf->name, ifp->vrf->vrf_id);

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		/* Do not send unsolicited messages to synchronous clients. */
		if (client->synchronous)
			continue;

		client->ifadd_cnt++;
		zsend_interface_add(client, ifp);
		zsend_interface_link_params(client, ifp);
	}
}

/* The interface goes down and is gone for the clients, if they have it. */
void zebra_interface_delete_update(struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;
	struct zserv *client;

	if (!zif->told)
		return;
	/* one that is down is down for them too */
	if (zebra_if_is_usable(ifp))
		interface_down_tell(ifp);
	zif->told = false;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("MESSAGE: ZEBRA_INTERFACE_DELETE %s vrf %s(%u)",
			   ifp->name, ifp->vrf->name, ifp->vrf->vrf_id);

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		/* Do not send unsolicited messages to synchronous clients. */
		if (client->synchronous)
			continue;

		client->ifdel_cnt++;
		zsend_interface_delete(client, ifp);
	}
}

/* Interface address addition. */
void zebra_interface_address_add_update(struct interface *ifp,
					struct connected *ifc)
{
	const struct zebra_if *zif = ifp->info;
	struct zserv *client;

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct zebra_vrf *zvrf = ifp->vrf->info;

		zlog_debug("MESSAGE: ZEBRA_INTERFACE_ADDRESS_ADD (%s:%u:%u)%pFX on %s",
			   ifp->vrf->name, ifp->vrf->vrf_id, zvrf ? zvrf->table_id : 0,
			   ifc->address, ifp->name);
	}

	if (!CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL))
		flog_warn(
			EC_ZEBRA_ADVERTISING_UNUSABLE_ADDR,
			"advertising address to clients that is not yet usable.");

	router_id_add_address(ifc);

	/* IRB sets advertise the addresses their device has. */
	zebra_evpn_adv_schedule_if(ifp);

	/* an address goes with its interface, and once: the clients count them */
	if (!zif->told || !CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL) ||
	    CHECK_FLAG(ifc->conf, ZEBRA_IFC_TOLD))
		return;
	SET_FLAG(ifc->conf, ZEBRA_IFC_TOLD);

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		/* Do not send unsolicited messages to synchronous clients. */
		if (client->synchronous)
			continue;

		client->connected_rt_add_cnt++;
		zsend_interface_address(ZEBRA_INTERFACE_ADDRESS_ADD, client, ifp, ifc);
	}
}

/* Interface address deletion. */
void zebra_interface_address_delete_update(struct interface *ifp,
					   struct connected *ifc)
{
	struct zserv *client;

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct zebra_vrf *zvrf = ifp->vrf->info;

		zlog_debug("MESSAGE: ZEBRA_INTERFACE_ADDRESS_DELETE (%s:%u:%u)%pFX on %s",
			   ifp->vrf->name, ifp->vrf->vrf_id, zvrf ? zvrf->table_id : 0,
			   ifc->address, ifp->name);
	}

	router_id_del_address(ifc);

	/*
	 * The reconcile runs after this event, when the address is no longer
	 * marked ZEBRA_IFC_REAL, so it sees the delete completed.
	 */
	zebra_evpn_adv_schedule_if(ifp);

	if (!CHECK_FLAG(ifc->conf, ZEBRA_IFC_TOLD))
		return;
	UNSET_FLAG(ifc->conf, ZEBRA_IFC_TOLD);

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		/* Do not send unsolicited messages to synchronous clients. */
		if (client->synchronous)
			continue;

		if (CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL)) {
			client->connected_rt_del_cnt++;
			zsend_interface_address(ZEBRA_INTERFACE_ADDRESS_DELETE,
						client, ifp, ifc);
		}
	}
}

static struct route_entry *zebra_import_table_selected_route(struct route_node *rn)
{
	rib_dest_t *dest;
	struct route_entry *re;

	dest = rib_dest_from_rnode(rn);
	if (!dest)
		return NULL;

	re = dest->selected_fib;
	if (!re)
		return NULL;

	if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED) ||
	    !CHECK_FLAG(re->status, ROUTE_ENTRY_INSTALLED))
		return NULL;

	return re;
}

int zebra_add_import_table_entry(struct zebra_vrf *zvrf, safi_t safi, struct route_node *rn,
				 struct route_entry *re)
{
	const struct zebra_table_import *import;
	struct route_entry *newre;
	struct route_entry *same;
	struct prefix p;
	struct nexthop_group *ng;
	afi_t afi;
	uint32_t import_flags;

	afi = family2afi(rn->p.family);
	import = table_import_find(zvrf, afi, safi, re->table);
	if (!import)
		return 0;
	if (!zebra_policy_import_ask(import, re, &rn->p, re->nhe->nhg.nexthop)) {
		zebra_del_import_table_entry(zvrf, safi, rn, re);
		return 0;
	}

	prefix_copy(&p, &rn->p);

	RNODE_FOREACH_RE (rn, same) {
		if (CHECK_FLAG(same->status, ROUTE_ENTRY_REMOVED))
			continue;

		if (same->type == re->type && same->instance == re->instance &&
		    same->table == re->table &&
		    (same->type != ZEBRA_ROUTE_CONNECT &&
		     same->type != ZEBRA_ROUTE_LOCAL))
			break;
	}

	if (same)
		zebra_del_import_table_entry(zvrf, safi, rn, same);

	import_flags = re->flags;
	UNSET_FLAG(import_flags, ZEBRA_FLAG_SELECTED);
	UNSET_FLAG(import_flags, ZEBRA_FLAG_RR_USE_DISTANCE);
	/* the owner said it of the route in its own VRF */
	UNSET_FLAG(import_flags, ZEBRA_FLAG_GATEWAY_SOURCE);

	newre = zebra_rib_route_entry_new(zvrf_id(zvrf), ZEBRA_ROUTE_TABLE, re->table,
					  import_flags, re->nhe_id, zvrf->table_id, re->metric,
					  re->mtu, import->distance, re->tag);

	ng = nexthop_group_new();
	copy_nexthops(&ng->nexthop, re->nhe->nhg.nexthop, NULL);

	rib_add_multipath(afi, safi, &p, NULL, newre, ng, false, true);
	nexthop_group_delete(&ng);

	return 0;
}

int zebra_del_import_table_entry(struct zebra_vrf *zvrf, safi_t safi, struct route_node *rn,
				 struct route_entry *re)
{
	struct prefix p;
	afi_t afi;

	afi = family2afi(rn->p.family);
	prefix_copy(&p, &rn->p);

	rib_delete(afi, safi, zvrf->vrf->vrf_id, ZEBRA_ROUTE_TABLE, re->table, re->flags, &p, NULL,
		   re->nhe->nhg.nexthop, re->nhe_id, zvrf->table_id, re->metric, re->distance,
		   false);

	return 0;
}

/* The import takes the selected routes that the VRF has in the table */
static void table_import_take(struct zebra_vrf *zvrf, const struct zebra_table_import *import,
			      struct route_table *table)
{
	struct route_entry *re;
	struct route_node *rn;

	for (rn = route_top(table); rn; rn = route_next(rn)) {
		re = zebra_import_table_selected_route(rn);
		/* the table of a number is one for all VRFs, and has the routes of each */
		if (re && re->vrf_id == zvrf_id(zvrf))
			zebra_add_import_table_entry(zvrf, import->safi, rn, re);
	}
}

/*
 * No copy of the table's routes stays in the VRF, nor comes of what waits. First those of
 * the routes that the VRF has in the table, whatever the kernel has of them: a copy can be
 * in the queue still, and goes behind that. Then those whose route has left the table
 */
static void table_import_give_up(struct zebra_vrf *zvrf, afi_t afi, safi_t safi,
				 struct route_table *table, uint32_t table_id)
{
	struct route_entry *re;
	struct route_node *rn;

	for (rn = route_top(table); rn; rn = route_next(rn)) {
		RNODE_FOREACH_RE (rn, re)
			if (re->vrf_id == zvrf_id(zvrf))
				break;
		if (re)
			zebra_del_import_table_entry(zvrf, safi, rn, re);
	}

	if (!zvrf->table[afi][safi])
		return;
	for (rn = route_top(zvrf->table[afi][safi]); rn; rn = route_next(rn)) {
		RNODE_FOREACH_RE (rn, re)
			if (re->type == ZEBRA_ROUTE_TABLE && re->instance == table_id &&
			    !CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
				break;
		if (re)
			rib_delete(afi, safi, zvrf_id(zvrf), re->type, re->instance, re->flags,
				   &rn->p, NULL, re->nhe->nhg.nexthop, re->nhe_id, re->table,
				   re->metric, re->distance, false);
	}
}

/* The import takes nothing of a table that is another VRF's own: that is said */
static void table_import_told(struct zebra_vrf *zvrf, const struct zebra_table_import *import,
			      struct route_table *table)
{
	const struct rib_table_info *info = route_table_get_info(table);
	struct zebra_vrf *owner = info->zvrf;

	if (!owner || owner == zvrf || owner->table[info->afi][info->safi] != table)
		return;
	flog_warn(EC_ZEBRA_VRF_MISCONFIGURED,
		  "VRF %s imports kernel table %u, which is the own table of VRF %s: the routes of that VRF are not imported (%s)",
		  zvrf_name(zvrf), import->table_id, zvrf_name(owner), afi2str(import->afi));
}

/* An owner of the table comes or goes next, or did (changed) */
static void table_imports_owner_changes(struct route_table *table, bool changed)
{
	const struct rib_table_info *info = route_table_get_info(table);
	struct zebra_table_import *import;
	struct zebra_vrf *zvrf;
	struct route_node *rn;
	struct vrf *vrf;

	/* an import takes the unicast routes of a table. At the end of zebra all goes anyway */
	if (!n_table_imports || info->safi != SAFI_UNICAST || zebra_router_in_shutdown())
		return;
	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		zvrf = vrf->info;
		if (!zvrf)
			continue;
		frr_each (zebra_table_imports, &zvrf->table_imports, import) {
			if (import->table_id != info->table_id || import->afi != info->afi)
				continue;
			if (!changed) {
				table_import_give_up(zvrf, import->afi, import->safi, table,
						     import->table_id);
				continue;
			}
			table_import_told(zvrf, import, table);
			table_import_take(zvrf, import, table);
			/* the end of a VRF leaves the routes it does not own unselected */
			for (rn = route_top(table); rn; rn = route_next(rn))
				if (rn->info && !rib_dest_from_rnode(rn)->selected_fib &&
				    rnode_to_ribs(rn))
					rib_queue_add(rn);
		}
	}
}

/* Assuming no one calls this with the main routing table */
int zebra_import_table(afi_t afi, safi_t safi, vrf_id_t vrf_id, uint32_t table_id,
		       uint32_t distance, const char *policies, bool add)
{
	struct route_table *table;
	struct zebra_table_import *import;
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(vrf_id);

	if (!is_zebra_valid_kernel_table(table_id)
	    || (table_id == rt_table_main_id))
		return -1;

	if (afi >= AFI_MAX)
		return -1;

	if (safi >= SAFI_MAX)
		return -1;

	/* Always import from the URIB sub-table */
	table = zebra_vrf_get_table_with_table_id(afi, SAFI_UNICAST, vrf_id,
						  table_id);
	if (table == NULL) {
		return 0;
	} else if (IS_ZEBRA_DEBUG_RIB) {
		zlog_debug("%s routes from table %d into %s", add ? "Importing" : "Unimporting",
			   table_id, safi2str(safi));
	}

	import = table_import_find(zvrf, afi, safi, table_id);
	if (add) {
		if (!import) {
			import = XCALLOC(MTYPE_TABLE_IMPORT, sizeof(*import));
			import->afi = afi;
			import->safi = safi;
			import->table_id = table_id;
			zebra_table_imports_add(&zvrf->table_imports, import);
			n_table_imports++;
		}
		import->distance = distance;
		zebra_policy_import_bind(import, policies);
		table_import_told(zvrf, import, table);
		table_import_take(zvrf, import, table);
		return 0;
	}
	if (import)
		table_import_ends(zvrf, import);
	table_import_give_up(zvrf, afi, safi, table, table_id);
	return 0;
}

void zebra_import_table_policies_update(struct zebra_vrf *zvrf)
{
	struct zebra_table_import *import;
	struct route_table *table;

	frr_each (zebra_table_imports, &zvrf->table_imports, import) {
		if (!zebra_policy_import_waits(import))
			continue;
		/* the table that zebra_import_table() took, also for the multicast routes */
		table = zebra_vrf_get_table_with_table_id(import->afi, SAFI_UNICAST, zvrf_id(zvrf),
							  import->table_id);
		if (table)
			table_import_take(zvrf, import, table);
		else if (IS_ZEBRA_DEBUG_RIB_DETAILED)
			zlog_debug("%s: Table id=%u not found for VRF %s(%u)", __func__,
				   import->table_id, zvrf_name(zvrf), zvrf_id(zvrf));
	}
}

/* Interface parameters update */
void zebra_interface_parameters_update(struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	struct zserv *client;

	if (!zif->told)
		return;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("MESSAGE: ZEBRA_INTERFACE_LINK_PARAMS %s vrf %s(%u)",
			   ifp->name, ifp->vrf->name, ifp->vrf->vrf_id);

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		/* Do not send unsolicited messages to synchronous clients. */
		if (client->synchronous)
			continue;

		zsend_interface_link_params(client, ifp);
	}
}
