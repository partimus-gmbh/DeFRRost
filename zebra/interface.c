// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Interface function.
 * Copyright (C) 1997, 1999 Kunihiro Ishiguro
 */

#include <zebra.h>
#include <linux/if.h>

#include "darr.h"
#include "if.h"
#include "lib_errors.h"
#include "vty.h"
#include "sockunion.h"
#include "prefix.h"
#include "command.h"
#include "memory.h"
#include "ioctl.h"
#include "connected.h"
#include "log.h"
#include "zclient.h"
#include "vrf.h"

#include "zebra/rtadv.h"
#include "zebra_ns.h"
#include "zebra_vrf.h"
#include "zebra/interface.h"
#include "zebra/zebra_admin_if.h"
#include "zebra/rib.h"
#include "zebra/rt.h"
#include "zebra/zebra_router.h"
#include "zebra/redistribute.h"
#include "zebra/debug.h"
#include "zebra/zebra_ptm.h"
#include "zebra/rt_netlink.h"
#include "zebra/if_netlink.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_es_conf.h"
#include "zebra/zebra_evpn_fdb_read_wire.h"
#include "zebra/zebra_evpn_own_wire.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_neigh_wire.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_undeclared_wire.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vown_wire.h"
#include "zebra/zebra_trace.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_if_addr.h"
#include "zebra/zebra_if_told.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZINFO, "Zebra Interface Information");

#define ZEBRA_PTM_SUPPORT

DEFINE_HOOK(zebra_if_extra_info, (struct vty * vty, json_object *json_if, struct interface *ifp),
	    (vty, json_if, ifp));

DEFINE_MTYPE_STATIC(ZEBRA, ZIF_DESC, "Intf desc");

static void if_down_del_nbr_connected(struct interface *ifp);
static void if_pd_gone(struct interface *ifp);
static void if_pd_move(struct interface *from, struct interface *to);
static void if_tell(struct interface *ifp, enum zif_tell_event event, bool settled);
static void if_leave_vrf(struct interface *ifp);

static const char *if_zebra_data_state(uint8_t state)
{
	switch (state) {
	case IF_ZEBRA_DATA_UNSPEC:
		return "Not specified by CLI";
	case IF_ZEBRA_DATA_ON:
		return "Enabled by CLI";
	case IF_ZEBRA_DATA_OFF:
		return "Disabled by CLI";
	}

	return "STATE IS WRONG DEV ESCAPE";
}

static void if_zebra_speed_update(struct event *event)
{
	struct interface *ifp = EVENT_ARG(event);

	dplane_intf_speed_get(ifp);
}

static void zebra_if_schedule_speed_update(struct zebra_if *zif, int timeout)
{
	event_add_timer(zrouter.master, if_zebra_speed_update, zif->ifp, timeout,
			&zif->speed_update);
	event_ignore_late_timer(zif->speed_update);
}

static void zebra_if_speed_update_ctx(struct zebra_dplane_ctx *ctx, struct interface *ifp)
{
	enum zebra_dplane_result dp_res;
	bool speed_set, changed = false;
	struct zebra_if *zif;
	uint32_t new_speed;

	if (!ifp)
		return;

	zif = ifp->info;
	zif->speed_checked++;

	dp_res = dplane_ctx_get_status(ctx);
	/* error may indicate vrf not available or
	 * interfaces not available.
	 * note that loopback & virtual interfaces can return 0 as speed
	 */
	if (dp_res == ZEBRA_DPLANE_REQUEST_FAILURE)
		return;

	speed_set = dplane_ctx_get_ifp_speed_set(ctx);
	new_speed = speed_set ? dplane_ctx_get_ifp_speed(ctx) : 0;
	if (new_speed != ifp->speed) {
		zlog_info("%s: %s old speed: %u new speed: %u", __func__,
			  ifp->name, ifp->speed, new_speed);
		if_update_state_speed(ifp, new_speed);
		if_add_update(ifp);
		changed = true;
	}

	if (changed || !speed_set) {
#define SPEED_UPDATE_SLEEP_TIME 5
#define SPEED_UPDATE_COUNT_MAX (4 * 60 / SPEED_UPDATE_SLEEP_TIME)
		/*
		 * Some interfaces never actually have an associated speed
		 * with them ( I am looking at you bridges ).
		 * So instead of iterating forever, let's give the
		 * system 4 minutes to try to figure out the speed
		 * if after that it it's probably never going to become
		 * useful.
		 * Since I don't know all the wonderful types of interfaces
		 * that may come into existence in the future I am going
		 * to not update the system to keep track of that.  This
		 * is far simpler to just stop trying after 4 minutes
		 */
		if (!speed_set && zif->speed_update_count == SPEED_UPDATE_COUNT_MAX)
			return;

		zif->speed_update_count++;
		zebra_if_schedule_speed_update(zif, SPEED_UPDATE_SLEEP_TIME);
	}
}

static void zebra_if_node_destroy(route_table_delegate_t *delegate,
				  struct route_table *table,
				  struct route_node *node)
{
	if (node->info)
		list_delete((struct list **)&node->info);
	route_node_destroy(delegate, table, node);
}

route_table_delegate_t zebra_if_table_delegate = {
	.create_node = route_node_create,
	.destroy_node = zebra_if_node_destroy};

DECLARE_DLIST(zif_link_users, struct zebra_if, link_item);

/* Called when new interface is added. */
static int if_zebra_new_hook(struct interface *ifp)
{
	struct zebra_if *zebra_if;

	zebra_if = XCALLOC(MTYPE_ZINFO, sizeof(struct zebra_if));
	zebra_if->ifp = ifp;

	zebra_if->multicast = IF_ZEBRA_DATA_UNSPEC;
	zebra_if->mpls_config = IF_ZEBRA_DATA_UNSPEC;
	zebra_if->shutdown = IF_ZEBRA_DATA_UNSPEC;

	nhg_connected_tree_init(&zebra_if->nhg_dependents);
	zif_link_users_init(&zebra_if->link_users);

	zebra_ptm_if_init(zebra_if);

	ifp->ptm_enable = zebra_ptm_get_enable_state();

	rtadv_if_init(zebra_if);

	memset(&zebra_if->neigh_mac[0], 0, 6);

	/* Initialize installed address chains tree. */
	zebra_if->ipv4_subnets =
		route_table_init_with_delegate(&zebra_if_table_delegate);

	ifp->info = zebra_if;

	return 0;
}

static void if_down_nhg_dependents(const struct interface *ifp)
{
	struct nhg_connected *rb_node_dep = NULL;
	struct zebra_if *zif = (struct zebra_if *)ifp->info;

	zebra_nhg_kept_lose_device(ifp);
	frr_each (nhg_connected_tree, &zif->nhg_dependents, rb_node_dep) {
		frrtrace(2, frr_zebra, if_down_nhg_dependents, ifp, rb_node_dep->nhe);
		zebra_nhg_check_valid(rb_node_dep->nhe);
	}
	zebra_nhg_kept_gone();
}

static void if_nhg_dependents_release(const struct interface *ifp)
{
	struct nhg_connected *rb_node_dep = NULL;
	struct zebra_if *zif = (struct zebra_if *)ifp->info;

	zebra_nhg_kept_lose_device(ifp);
	frr_each(nhg_connected_tree, &zif->nhg_dependents, rb_node_dep) {
		rb_node_dep->nhe->ifp = NULL; /* Null it out */
		zebra_nhg_check_valid(rb_node_dep->nhe);
		if (CHECK_FLAG(rb_node_dep->nhe->flags,
			       NEXTHOP_GROUP_KEEP_AROUND) &&
		    rb_node_dep->nhe->refcnt == 1)
			zebra_nhg_decrement_ref(rb_node_dep->nhe);
	}
	zebra_nhg_kept_gone();
}

/*
 * zif->l2info is a union: zif_type says whose part of it holds, and what
 * hangs off that part belongs to the kind. This is the one place that gives
 * it back: before the kind changes, at a reset and at the interface's end.
 * It leaves the union zeroed, so every kind starts from a zeroed part and
 * reads nothing of the kind before it. A bridge owns its VLAN table, a
 * single VXLAN device its VNI table, the parts of the other kinds are values.
 */
static void zebra_if_kind_release(struct zebra_if *zif)
{
	switch (zif->zif_type) {
	case ZEBRA_IF_BRIDGE:
		zebra_l2_bridge_if_vlan_table_free(zif);
		break;
	case ZEBRA_IF_VXLAN:
		/* a traditional device's one VNI is a value in the table's place */
		if (IS_ZEBRA_VXLAN_IF_SVD(zif))
			zebra_vxlan_if_vni_table_destroy(zif);
		else
			zebra_vxlan_if_own_vni_end(zif);
		break;
	case ZEBRA_IF_OTHER:
	case ZEBRA_IF_VRF:
	case ZEBRA_IF_VLAN:
	case ZEBRA_IF_MACVLAN:
	case ZEBRA_IF_VETH:
	case ZEBRA_IF_BOND:
	case ZEBRA_IF_GRE:
	case ZEBRA_IF_IP6GRE:
	case ZEBRA_IF_GRETAP:
	case ZEBRA_IF_IP6GRETAP:
	case ZEBRA_IF_DUMMY:
		break;
	}
	memset(&zif->l2info, 0, sizeof(zif->l2info));
	zebra_l2_upper_drop(zif);
}

void zebra_if_link_set(struct zebra_if *zif, struct interface *link)
{
	struct zebra_if *link_zif;

	if (zif->link == link)
		return;
	if (zif->link) {
		link_zif = zif->link->info;
		zif_link_users_del(&link_zif->link_users, zif);
	}
	zif->link = link;
	if (link) {
		link_zif = link->info;
		zif_link_users_add_tail(&link_zif->link_users, zif);
	}
	/* a subnet on a MAC-VLAN is of the bridge domain below it */
	if (zif->zif_type == ZEBRA_IF_MACVLAN)
		zebra_rib_queue_nht_look();
}

/*
 * The interface has no device any more. What the others know of theirs is an
 * index, the pointer to its interface is a cache: the index stays, and with it
 * the link is there again as soon as the index has an interface.
 */
static void if_links_forget(struct zebra_if *zif)
{
	struct zebra_if *other;

	while ((other = zif_link_users_first(&zif->link_users)))
		zebra_if_link_set(other, NULL);
}

/* The same for a bond and its members */
static void if_bond_members_forget(struct zebra_if *zif)
{
	struct zebra_if *member;
	struct listnode *node;

	if (!zif->bond_info.mbr_zifs)
		return;
	for (ALL_LIST_ELEMENTS_RO(zif->bond_info.mbr_zifs, node, member))
		member->bondslave_info.bond_if = NULL;
	list_delete(&zif->bond_info.mbr_zifs);
}

/* Called when interface is deleted. */
static int if_zebra_delete_hook(struct interface *ifp)
{
	struct zebra_if *zebra_if;

	if (ifp->info) {
		zebra_if = ifp->info;
		/* at shutdown no delete came before */
		zevpn_interface_ends(ifp, true);

		/*
		 * A device's protodown stays as it is, FRR's reason with its
		 * flag: a gateway's device is not let go while zebra is away.
		 */

		/* Free installed address chains tree. */
		if (zebra_if->ipv4_subnets)
			route_table_finish(zebra_if->ipv4_subnets);

		rtadv_if_fini(zebra_if);

		if_bond_members_forget(zebra_if);

		zebra_l2_bridge_if_cleanup(ifp);
		/*
		 * The L2 instances still bound to it end first, asking the kernel
		 * for nothing: at shutdown no delete came before, and a retained
		 * state stays in the kernel. A single VXLAN device's VNIs end
		 * after them, with none left to take down.
		 */
		zevpn_device_end(ifp, 0, true);
		/* at shutdown no delete came before to end the kind */
		zebra_if_kind_release(zebra_if);
		zebra_evpn_if_cleanup(zebra_if);
		zebra_evpn_mac_ifp_del(ifp);

		zebra_l2_unmap_slave_from_bond(zebra_if);
		zebra_l2_port_bridge_set(zebra_if, NULL);
		zebra_l2_port_names_bridge(zebra_if, IFINDEX_INTERNAL);
		zebra_l2_bridge_ports_release(zebra_if);

		if_nhg_dependents_release(ifp);
		nhg_connected_tree_free(&zebra_if->nhg_dependents);

		zebra_ns_unlink_ifp(ifp);
		/* its MAC with it, where no delete came before */
		zevpn_own_look(ifp->ifindex);

		XFREE(MTYPE_ZIF_DESC, zebra_if->desc);

		event_cancel(&zebra_if->speed_update);
		event_cancel(&zebra_if->pd_timer);
		zebra_if_admin_fini(ifp);

		if_links_forget(zebra_if);
		zebra_if_link_set(zebra_if, NULL);
		XFREE(MTYPE_ZINFO, zebra_if);
	}

	zebra_vxlan_if_ref_cleanup(ifp);
	return 0;
}

/* Look up an interface by identifier within a NS */
struct interface *if_lookup_by_index_per_ns(struct zebra_ns *ns,
					    uint32_t ifindex)
{
	struct interface *ifp = NULL;

	ifp = zebra_ns_lookup_ifp(ns, ifindex);

	return ifp;
}

/* Look up an interface by name within a NS */
struct interface *if_lookup_by_name_per_ns(struct zebra_ns *ns,
					   const char *ifname)
{
	struct interface *ifp;

	ifp = zebra_ns_lookup_ifp_name(ns, ifname);

	return ifp;
}

const char *ifindex2ifname_per_ns(struct zebra_ns *zns, unsigned int ifindex)
{
	struct interface *ifp;

	return ((ifp = if_lookup_by_index_per_ns(zns, ifindex)) != NULL)
		       ? ifp->name
		       : "unknown";
}

/* Tie an interface address to its derived subnet list of addresses. */
int if_subnet_add(struct interface *ifp, struct connected *ifc)
{
	struct route_node *rn;
	struct zebra_if *zebra_if;
	struct prefix cp;
	struct list *addr_list;

	assert(ifp && ifp->info && ifc);
	zebra_if = ifp->info;

	/* Get address derived subnet node and associated address list, while
	   marking
	   address secondary attribute appropriately. */
	cp = *CONNECTED_PREFIX(ifc);
	apply_mask(&cp);
	rn = route_node_get(zebra_if->ipv4_subnets, &cp);

	if ((addr_list = rn->info))
		SET_FLAG(ifc->flags, ZEBRA_IFA_SECONDARY);
	else {
		UNSET_FLAG(ifc->flags, ZEBRA_IFA_SECONDARY);
		rn->info = addr_list = list_new();
		route_lock_node(rn);
	}

	/* Tie address at the tail of address list. */
	listnode_add(addr_list, ifc);

	/* Return list element count. */
	return (addr_list->count);
}

/* Untie an interface address from its derived subnet list of addresses. */
int if_subnet_delete(struct interface *ifp, struct connected *ifc)
{
	struct route_node *rn;
	struct zebra_if *zebra_if;
	struct list *addr_list;
	struct prefix cp;

	assert(ifp && ifp->info && ifc);
	zebra_if = ifp->info;

	cp = *CONNECTED_PREFIX(ifc);
	apply_mask(&cp);

	/* Get address derived subnet node. */
	rn = route_node_lookup(zebra_if->ipv4_subnets, &cp);
	if (!(rn && rn->info)) {
		flog_warn(EC_ZEBRA_REMOVE_ADDR_UNKNOWN_SUBNET,
			  "Trying to remove an address from an unknown subnet. (please report this bug)");
		return -1;
	}
	route_unlock_node(rn);

	/* Untie address from subnet's address list. */
	addr_list = rn->info;

	/* Deleting an address that is not registered is a bug.
	 * In any case, we shouldn't decrement the lock counter if the address
	 * is unknown. */
	if (!listnode_lookup(addr_list, ifc)) {
		flog_warn(
			EC_ZEBRA_REMOVE_UNREGISTERED_ADDR,
			"Trying to remove an address from a subnet where it is not currently registered. (please report this bug)");
		return -1;
	}

	listnode_delete(addr_list, ifc);
	route_unlock_node(rn);

	/* Return list element count, if not empty. */
	if (addr_list->count) {
		/* If deleted address is primary, mark subsequent one as such
		 * and distribute. */
		if (!CHECK_FLAG(ifc->flags, ZEBRA_IFA_SECONDARY)) {
			ifc = listgetdata(
				(struct listnode *)listhead(addr_list));
			zebra_interface_address_delete_update(ifp, ifc);
			UNSET_FLAG(ifc->flags, ZEBRA_IFA_SECONDARY);
			/* XXX: Linux kernel removes all the secondary addresses
			 * when the primary
			 * address is removed. We could try to work around that,
			 * though this is
			 * non-trivial. */
			zebra_interface_address_add_update(ifp, ifc);
		}

		return addr_list->count;
	}

	/* Otherwise, free list and route node. */
	list_delete(&addr_list);
	rn->info = NULL;
	route_unlock_node(rn);

	return 0;
}

static struct zif_addr_if if_addr_facts(const struct interface *ifp, const struct connected *ifc)
{
	const struct zebra_if *zif = ifp->info;

	return (struct zif_addr_if){
		.device = CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE),
		.shutdown = zif && zif->shutdown == IF_ZEBRA_DATA_ON,
		.of_set = zvown_has_addr(ifp->ifindex, ifc->address),
	};
}

/* The number of the next request for a configured address or its delete, 0 is none */
static uint32_t if_addr_next_request(void)
{
	static uint32_t last_request;

	if (!++last_request)
		last_request++;
	return last_request;
}

/*
 * Ask the kernel for a configured address. Its clients hear of it, and an IPv4 one joins
 * its subnet, when the kernel says that it is there. A request that the dataplane does not
 * take leaves the address as it is, and one that the kernel refuses makes it wait again:
 * the next one for the interface asks.
 */
static void if_addr_ask(struct interface *ifp, struct connected *ifc)
{
	const uint32_t request = if_addr_next_request();
	enum zebra_dplane_result dplane_res = dplane_intf_addr_set(ifp, ifc, request);

	if (dplane_res == ZEBRA_DPLANE_REQUEST_FAILURE) {
		flog_err_sys(EC_ZEBRA_IFACE_ADDR_ADD_FAILED,
			     "Can't set address %pFX of interface %s: %s", ifc->address, ifp->name,
			     dplane_res2str(dplane_res));
		return;
	}
	zif_addr_asked(ifc, request);
}

/* False: there is nothing to do. Behind true ifc can be gone. */
static bool if_addr_do(struct interface *ifp, struct connected *ifc, enum zif_addr_next next)
{
	uint32_t request;

	switch (next) {
	case ZIF_ADDR_STAYS:
		return false;
	case ZIF_ADDR_ASK:
		if_addr_ask(ifp, ifc);
		return true;
	case ZIF_ADDR_DELETE:
		request = if_addr_next_request();
		if (dplane_intf_addr_unset(ifp, ifc, request) == ZEBRA_DPLANE_REQUEST_FAILURE)
			request = 0;
		zif_addr_delete_asked(ifc, request);
		return true;
	case ZIF_ADDR_ENDS:
		if_connected_del(ifp->connected, ifc);
		connected_free(&ifc);
		return true;
	}
	return false;
}

void zebra_if_addr_result(const struct zebra_dplane_ctx *ctx)
{
	const uint32_t request = dplane_ctx_get_intf_conf_request(ctx);
	const bool install = dplane_ctx_get_op(ctx) == DPLANE_OP_ADDR_INSTALL;
	const bool done = dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS;
	/* a delete fails for want of the address or of IP on the device, or it is still there */
	const uint32_t error = done ? 0 : dplane_ctx_get_errno(ctx);
	const bool gone = done || error == EADDRNOTAVAIL || error == ENODEV || error == ENXIO;
	const bool present = install ? done : !gone;
	struct zif_addr_if facts;
	struct interface *ifp;
	struct connected *ifc;

	ifp = request ? if_lookup_by_index_per_ns(zebra_ns_get(), dplane_ctx_get_ifindex(ctx))
		      : NULL;
	if (!ifp)
		return;
	frr_each (if_connected, ifp->connected, ifc)
		if (ifc->request == request)
			break;
	if (!ifc)
		return;

	facts = if_addr_facts(ifp, ifc);
	if (if_addr_do(ifp, ifc, zif_addr_answered(ifc, request, present, &facts)))
		return;
	if (install && !present && !CHECK_FLAG(ifc->conf, ZEBRA_IFC_QUEUED))
		flog_err(EC_ZEBRA_IFACE_ADDR_ADD_FAILED,
			 "The kernel refuses address %pFX of interface %s: %s. zebra asks again when the interface comes up or changes",
			 ifc->address, ifp->name, safe_strerror(error));
	else if (ifc->request_delete)
		flog_err(EC_ZEBRA_IFACE_ADDR_ADD_FAILED,
			 "The kernel does not delete address %pFX of interface %s: %s. zebra asks again when the interface comes up or changes",
			 ifc->address, ifp->name, safe_strerror(error));
}

/* Something came that may help the addresses that wait: ask for them, or for their delete */
static void if_addr_install(struct interface *ifp)
{
	struct connected *ifc;

	frr_each_safe (if_connected, ifp->connected, ifc) {
		const struct zif_addr_if facts = if_addr_facts(ifp, ifc);

		(void)if_addr_do(ifp, ifc, zif_addr_chance(ifc, &facts));
	}
}

/*
 * A configured address needs its link up: a gre0 with one goes up as soon as zebra
 * knows of the device, at the start or later. Asked once for all of them.
 *
 * It is called for each message about a device that is up, too. The kernel takes the
 * addresses of a family off a device whose MTU gets too small for it, and does not put them
 * back when it grows.
 */
void if_addr_wakeup(struct interface *ifp)
{
	struct connected *ifc;

	if (!if_is_up(ifp)) {
		frr_each (if_connected, ifp->connected, ifc) {
			const struct zif_addr_if facts = if_addr_facts(ifp, ifc);

			if (zif_addr_waits(ifc, &facts)) {
				zebra_if_admin_raise(ifp);
				break;
			}
		}
	}
	if_addr_install(ifp);
}

/* Handle interface addition */
void if_add_update(struct interface *ifp)
{
	struct zebra_if *if_data;

	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	if_data = ifp->info;
	assert(if_data);

	zebra_ptm_if_set_ptm_state(ifp, if_data);

	/* what the clients have of it already is other now */
	if (if_data->told)
		zebra_interface_add_update(ifp);
	else
		if_tell(ifp, ZIF_TELL_JOINS, false);

	if (IS_ZEBRA_IF_DUMMY(ifp))
		SET_FLAG(ifp->status, ZEBRA_INTERFACE_DUMMY);

	if (!CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE)) {
		SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);

		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"interface %s vrf %s(%u) index %d becomes active.",
				ifp->name, ifp->vrf->name, ifp->vrf->vrf_id,
				ifp->ifindex);

	} else {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("interface %s vrf %s(%u) index %d is added.",
				   ifp->name, ifp->vrf->name, ifp->vrf->vrf_id,
				   ifp->ifindex);
	}

	frrtrace(2, frr_zebra, if_add_del_update, ifp, 1);
}

/*
 * What is configured for a device that is new to zebra is written to it. All that
 * the message says of the device is known before, also whose port it is.
 */
static void if_apply_config(struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;

	if (zif->multicast == IF_ZEBRA_DATA_ON)
		if_set_flags(ifp, IFF_MULTICAST);
	else if (zif->multicast == IF_ZEBRA_DATA_OFF)
		if_unset_flags(ifp, IFF_MULTICAST);

	zebra_evpn_es_conf_closes(ifp);
	zebra_if_admin_event(ifp, ZEBRA_ADMIN_EV_FOUND);

	if (zif->shutdown == IF_ZEBRA_DATA_ON) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("interface %s vrf %s(%u) index %d is shutdown. Won't wake it up.",
				   ifp->name, ifp->vrf->name, ifp->vrf->vrf_id, ifp->ifindex);
		frrtrace(2, frr_zebra, if_add_del_update, ifp, 2);
		return;
	}

	if_addr_wakeup(ifp);

	if (zif->mpls_config == IF_ZEBRA_DATA_ON)
		dplane_intf_mpls_modify_state(ifp, true);
	else if (zif->mpls_config == IF_ZEBRA_DATA_OFF)
		dplane_intf_mpls_modify_state(ifp, false);
}

/* Install connected routes corresponding to an interface. */
static void if_install_connected(struct interface *ifp)
{
	struct connected *ifc;

	frr_each (if_connected, ifp->connected, ifc) {
		if (CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL))
			zebra_interface_address_add_update(ifp, ifc);

		connected_up(ifp, ifc);
	}
}

/* Uninstall connected routes corresponding to an interface. */
static void if_uninstall_connected(struct interface *ifp)
{
	struct connected *ifc;

	frr_each_safe (if_connected, ifp->connected, ifc) {
		zebra_interface_address_delete_update(ifp, ifc);
		connected_down(ifp, ifc);
	}
}

/* Uninstall and delete connected routes corresponding to an interface. */
/* TODO - Check why IPv4 handling here is different from install or if_down */
static void if_delete_connected(struct interface *ifp)
{
	struct connected *ifc, *ifc_next;
	struct prefix cp;
	struct route_node *rn;
	struct zebra_if *zebra_if;

	zebra_if = ifp->info;

	for (ifc = if_connected_first(ifp->connected); ifc; ifc = ifc_next) {
		ifc_next = if_connected_next(ifp->connected, ifc);

		cp = *CONNECTED_PREFIX(ifc);
		apply_mask(&cp);

		if (cp.family == AF_INET
		    && (rn = route_node_lookup(zebra_if->ipv4_subnets, &cp))) {
			struct listnode *anode;
			struct listnode *next;
			struct listnode *first;
			struct list *addr_list;

			route_unlock_node(rn);
			addr_list = (struct list *)rn->info;

			/* Remove addresses, secondaries first. */
			first = listhead(addr_list);
			if (first)
				for (anode = first->next; anode || first;
				     anode = next) {
					if (!anode) {
						anode = first;
						first = NULL;
					}
					next = anode->next;

					ifc = listgetdata(anode);
					connected_down(ifp, ifc);

					/* XXX: We have to send notifications
					 * here explicitly, because we destroy
					 * the ifc before receiving the
					 * notification about the address being
					 * deleted.
					 */
					zebra_interface_address_delete_update(
						ifp, ifc);

					UNSET_FLAG(ifc->conf, ZEBRA_IFC_REAL);
					UNSET_FLAG(ifc->conf, ZEBRA_IFC_QUEUED);

					/* Remove from subnet chain. */
					list_delete_node(addr_list, anode);
					route_unlock_node(rn);

					/* Remove from interface address list
					 * (unconditionally). */
					if (!CHECK_FLAG(ifc->conf,
							ZEBRA_IFC_CONFIGURED)) {
						if (ifc == ifc_next)
							ifc_next = if_connected_next(
								ifp->connected,
								ifc);

						if_connected_del(ifp->connected,
								 ifc);
						connected_free(&ifc);
					}
				}

			/* Free chain list and respective route node. */
			list_delete(&addr_list);
			rn->info = NULL;
			route_unlock_node(rn);
		} else if (cp.family == AF_INET6) {
			connected_down(ifp, ifc);

			zebra_interface_address_delete_update(ifp, ifc);

			UNSET_FLAG(ifc->conf, ZEBRA_IFC_REAL);
			UNSET_FLAG(ifc->conf, ZEBRA_IFC_QUEUED);

			if (!CHECK_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED)) {
				if_connected_del(ifp->connected, ifc);
				connected_free(&ifc);
			}
		}
	}

	/* an address that the kernel does not have, or not yet, is in no subnet */
	frr_each_safe (if_connected, ifp->connected, ifc)
		(void)if_addr_do(ifp, ifc, zif_addr_device_gone(ifc));
}

/* The device left the kernel, and what the kernel had on it went with it. */
static void if_device_ended(struct interface *ifp)
{
	/* what a sender of router advertisements knew of its hosts */
	rtadv_if_gone(ifp);
	/* what zebra delivered on it for the sets of frr-services */
	zebra_services_if_gone(ifp);
	if (ifp->info)
		if_pd_gone(ifp);
}

/*
 * ifp has no device any more: it left the kernel, or goes on as that of renamed.
 * What zebra asked of the kernel for the device, and what it still has to do
 * there, is the device's and ends with it alone. Where it is kept by the index
 * it needs nothing here.
 */
static void if_loses_device(struct interface **pifp, struct interface *renamed)
{
	struct zebra_if *zif;
	struct interface *ifp = *pifp;

	if (!CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE))
		return;

	/* Mark interface as inactive */
	UNSET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	/* it has no MAC any more, configured or not */
	zevpn_own_look(ifp->ifindex);
	if (renamed) {
		zsvc_irb_devices_schedule();
		if_pd_move(ifp, renamed);
	} else
		if_device_ended(ifp);

	/* An IRB set may have lost the device carrying it. */
	zebra_evpn_adv_schedule_if(ifp);

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("interface %s vrf %s(%u) index %d is now inactive.",
			   ifp->name, ifp->vrf->name, ifp->vrf->vrf_id,
			   ifp->ifindex);

	frrtrace(2, frr_zebra, if_add_del_update, ifp, 0);

	/* Delete connected routes from the kernel. */
	if_delete_connected(ifp);

	/* if the ifp is in a vrf, move it to default so vrf can be deleted if
	 * desired.
	 */
	if (ifp->vrf->vrf_id)
		if_handle_vrf_change(ifp, VRF_DEFAULT, false);

	/* the clients hear of its end, whatever VRF it was in */
	if_leave_vrf(ifp);

	zebra_ns_unlink_ifp(ifp);

	/* Update ifindex after distributing the delete message.  This is in
	   case any client needs to have the old value of ifindex available
	   while processing the deletion.  Each client daemon is responsible
	   for setting ifindex to IFINDEX_INTERNAL after processing the
	   interface deletion message. */
	if_set_index(ifp, IFINDEX_INTERNAL);

	UNSET_FLAG(ifp->status, ZEBRA_INTERFACE_VRF_LOOPBACK);

	/* Reset some zebra interface params to default values. */
	zif = ifp->info;
	if (zif) {
		zebra_evpn_if_cleanup(zif);
		zebra_if_kind_release(zif);
		zif->zif_type = ZEBRA_IF_OTHER;
		zif->zif_slave_type = ZEBRA_IF_SLAVE_NONE;
		zebra_l2_port_bridge_set(zif, NULL);
		zebra_l2_port_names_bridge(zif, IFINDEX_INTERNAL);
		zebra_evpn_mac_ifp_del(ifp);
	}

	if (!ifp->configured) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("interface %s is being deleted from the system",
				   ifp->name);
		if_delete(pifp);
	} else {
		if_bond_members_forget(ifp->info);
		if_links_forget(ifp->info);
	}
}

/* Handle an interface delete event */
void if_delete_update(struct interface **pifp)
{
	if_loses_device(pifp, NULL);
}

/*
 * The clients hear of an interface in its VRF, and of its end there, from here alone:
 * the decision is zif_tell_steps(). settled: see struct zif_tell_facts.
 */
static void if_tell(struct interface *ifp, enum zif_tell_event event, bool settled)
{
	struct zebra_if *zif = ifp->info;
	struct zif_tell_facts facts = {
		.told = zif->told,
		.vrf_up = vrf_is_enabled(ifp->vrf) &&
			  vrf_lookup_by_id(ifp->vrf->vrf_id) == ifp->vrf,
		.settled = settled,
		.link_up = if_is_operative(ifp),
		.protodown = ZEBRA_IF_IS_PROTODOWN(zif),
	};
	unsigned int steps = zif_tell_steps(event, &facts);
	struct connected *ifc;

	if (steps & ZIF_TAKE_ADDRESSES) {
		if_uninstall_connected(ifp);
		/* the IPv4 neighbors created to implement RFC 5549 */
		if_nbr_ipv6ll_to_ipv4ll_neigh_del_all(ifp);
		/* all neighbor addresses learnt through IPv6 RA */
		if_down_del_nbr_connected(ifp);
	}
	if (steps & ZIF_SAY_GONE)
		zebra_interface_delete_update(ifp);
	if (steps & ZIF_SAY_ADD)
		zebra_interface_add_update(ifp);
	if (steps & (ZIF_SAY_UP | ZIF_SAY_DOWN))
		zebra_interface_state_update(ifp);
	if (steps & ZIF_GIVE_ADDRESSES) {
		frr_each (if_connected, ifp->connected, ifc)
			if (CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL))
				zebra_interface_address_add_update(ifp, ifc);
	}
	if (steps & ZIF_GIVE_ROUTES) {
		frr_each (if_connected, ifp->connected, ifc)
			connected_up(ifp, ifc);
	}
}

/* The interface leaves its VRF: what zebra has on it in the VRF, and its clients. */
static void if_leave_vrf(struct interface *ifp)
{
	if_tell(ifp, ZIF_TELL_LEAVES, true);
}

/* The other half: the interface is in the VRF of the number now. */
static void if_join_vrf(struct interface *ifp, vrf_id_t vrf_id, bool settled)
{
	if_update_to_new_vrf(ifp, vrf_id);
	if_tell(ifp, ZIF_TELL_JOINS, settled);

	zebra_vxlan_svi_vrf_changed(ifp);
	/* an SVI serves its L3VNI only in the L3VNI's VRF, a MAC-VLAN only in the SVI's */
	zevpn_touched(ifp->ifindex);

	/* An SVI in another VRF no longer binds its bridge domain. */
	zebra_evpn_adv_schedule_if(ifp);
}

void if_handle_vrf_change(struct interface *ifp, vrf_id_t vrf_id, bool settled)
{
	if_leave_vrf(ifp);
	if (!if_is_vrf(ifp))
		if_join_vrf(ifp, vrf_id, settled);
}

void zebra_if_vrf_came(struct vrf *vrf)
{
	struct interface *ifp;

	FOR_ALL_INTERFACES (vrf, ifp) {
		if (!CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE))
			continue;
		if_tell(ifp, ZIF_TELL_VRF_COMES, true);
		zebra_if_usable_from_now(ifp);
	}
}

void zebra_if_vrf_goes(struct vrf *vrf)
{
	struct interface *ifp;

	FOR_ALL_INTERFACES (vrf, ifp) {
		const struct zebra_if *zif = ifp->info;

		if (zif && zif->told)
			if_leave_vrf(ifp);
	}
}

static void ipv6_ll_address_to_mac(struct in6_addr *address, uint8_t *mac)
{
	mac[0] = address->s6_addr[8] ^ 0x02;
	mac[1] = address->s6_addr[9];
	mac[2] = address->s6_addr[10];
	mac[3] = address->s6_addr[13];
	mac[4] = address->s6_addr[14];
	mac[5] = address->s6_addr[15];
}

void if_nbr_mac_to_ipv4ll_neigh_update(struct interface *ifp,
				       char mac[6],
				       struct in6_addr *address,
				       int add)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };
	struct zebra_vrf *zvrf = ifp->vrf->info;
	struct zebra_if *zif = ifp->info;
	char buf[16] = "169.254.0.1";
	struct in_addr ipv4_ll;
	struct ethaddr ethaddr;

	inet_pton(AF_INET, buf, &ipv4_ll);
	ip.ipaddr_v4 = ipv4_ll;
	memcpy(&ethaddr, mac, ETH_ALEN);

	/*
	 * Remove and re-add any existing neighbor entry for this address,
	 * since Netlink doesn't currently offer update message types.
	 */
	dplane_rem_neigh_delete(ifp, &ip);

	/* Add new neighbor entry.
	 *
	 * We force installation even if current neighbor entry is the same.
	 * Since this function is used to refresh our MAC entries after an
	 * interface flap, if we don't force in our custom entries with their
	 * state set to PERMANENT or REACHABLE then the kernel will attempt to
	 * resolve our leftover entries, fail, mark them unreachable and then
	 * they'll be useless to us.
	 */
	if (add)
		dplane_local_neigh_add(ifp, &ip, &ethaddr, false, true, false);

	memcpy(&zif->neigh_mac[0], &mac[0], 6);

	/*
	 * We need to note whether or not we originated a v6
	 * neighbor entry for this interface.  So that when
	 * someone unwisely accidentally deletes this entry
	 * we can shove it back in.
	 */
	zif->v6_2_v4_ll_neigh_entry = !!add;
	memcpy(&zif->v6_2_v4_ll_addr6, address, sizeof(*address));

	zvrf->neigh_updates++;
}

void if_nbr_ipv6ll_to_ipv4ll_neigh_update(struct interface *ifp,
					  struct in6_addr *address, int add)
{

	char mac[6];

	ipv6_ll_address_to_mac(address, (uint8_t *)mac);
	if_nbr_mac_to_ipv4ll_neigh_update(ifp, mac, address, add);
}

static void if_nbr_ipv6ll_to_ipv4ll_neigh_add_all(struct interface *ifp)
{
	if (listhead(ifp->nbr_connected)) {
		struct nbr_connected *nbr_connected;
		struct listnode *node;

		for (ALL_LIST_ELEMENTS_RO(ifp->nbr_connected, node,
					  nbr_connected))
			if_nbr_ipv6ll_to_ipv4ll_neigh_update(
				ifp, &nbr_connected->address->u.prefix6, 1);
	}
}

void if_nbr_ipv6ll_to_ipv4ll_neigh_del_all(struct interface *ifp)
{
	if (listhead(ifp->nbr_connected)) {
		struct nbr_connected *nbr_connected;
		struct listnode *node;

		for (ALL_LIST_ELEMENTS_RO(ifp->nbr_connected, node,
					  nbr_connected))
			if_nbr_ipv6ll_to_ipv4ll_neigh_update(
				ifp, &nbr_connected->address->u.prefix6, 0);
	}
}

static void if_down_del_nbr_connected(struct interface *ifp)
{
	struct nbr_connected *nbr_connected;
	struct listnode *node, *nnode;

	for (ALL_LIST_ELEMENTS(ifp->nbr_connected, node, nnode,
			       nbr_connected)) {
		listnode_delete(ifp->nbr_connected, nbr_connected);
		nbr_connected_free(nbr_connected);
	}
}

static void if_handle_bond_speed_change(struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_l2info_bondslave *part_of_bond;

	if (!IS_ZEBRA_IF_BOND_SLAVE(ifp))
		return;

	part_of_bond = &zif->bondslave_info;

	if (part_of_bond->bond_if) {
		zif = part_of_bond->bond_if->info;

		zebra_if_schedule_speed_update(zif, 1);
	}
}

bool zebra_if_is_usable(const struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;

	return if_is_operative(ifp) && !ZEBRA_IF_IS_PROTODOWN(zif);
}

/*
 * A next hop can go over ifp from now on. Whatever makes that so says it here: its
 * link comes up, it is new and up already, it is up and moves to another VRF, it
 * gets one more subnet. Its groups that went on without it get it back, and the
 * routes that wait for it are asked for. A device that is not operative or is held
 * protodown says it when it comes up and when that ends: if_up().
 */
void zebra_if_usable_from_now(struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;

	if (!zebra_if_is_usable(ifp))
		return;

	zebra_interface_nhg_reinstall(ifp);
	zif->came_at = zebra_router_get_next_sequence();
	rib_update(RIB_UPDATE_KERNEL, ZEBRA_ROUTE_KERNEL);
}

/*
 * The interface is up for everyone who uses it. Each message of a device that is
 * up comes here, whether it says something new or not.
 */
static void if_up_users(struct interface *ifp, bool install_connected)
{
	struct zebra_if *zif;

	zif = ifp->info;
	zif->up_count++;
	frr_timestamp(2, zif->up_last, sizeof(zif->up_last));
	connected_ipv4_alive(ifp, true);

	/* Notify the protocol daemons. */
	if (ifp->ptm_enable && (ifp->ptm_status == ZEBRA_PTM_STATUS_DOWN)) {
		flog_warn(EC_ZEBRA_PTM_NOT_READY,
			  "%s: interface %s hasn't passed ptm check",
			  __func__, ifp->name);
		return;
	}
	zebra_interface_state_update(ifp);

	if_nbr_ipv6ll_to_ipv4ll_neigh_add_all(ifp);

	/*
	 * The interface is about to advertise for itself. Whether it may is
	 * for the IRBs to say, which have to see it up first: their look at
	 * the interfaces is otherwise an event after this one.
	 */
	if (zif->rtadv.AdvSendAdvertisements)
		zsvc_irb_devices_sync();
	rtadv_if_up(zif);

	/* Install connected routes to the kernel. */
	if (install_connected)
		if_install_connected(ifp);

	zebra_if_usable_from_now(ifp);

	/* Handle interface up for specific types for EVPN. Non-VxLAN interfaces
	 * are checked to see if (remote) neighbor entries need to be installed
	 * on them for ARP suppression.
	 */
	if (IS_ZEBRA_IF_VXLAN(ifp))
		zebra_vxlan_if_up(ifp);
	else if (IS_ZEBRA_IF_BRIDGE(ifp) || (IS_ZEBRA_IF_VLAN(ifp) && zif->link))
		zebra_vxlan_svi_up(ifp);
	zebra_evpn_macs_of_port_changed(ifp);
	zebra_evpn_adv_schedule_if(ifp);

	if (zif->es_info.es)
		zebra_evpn_es_if_oper_state_change(zif, true /*up*/);

	if (zif->flags & ZIF_FLAG_EVPN_MH_UPLINK)
		zebra_evpn_mh_uplink_oper_update(zif);

	event_cancel(&zif->speed_update);
	dplane_intf_speed_get(ifp);

	if_addr_wakeup(ifp);

	if_handle_bond_speed_change(ifp);
}

/* Interface comes up. */
void if_up(struct interface *ifp, bool install_connected)
{
	if_up_users(ifp, install_connected);
	zevpn_touched(ifp->ifindex);
}

/*
 * The interface is down for everyone who uses it. What the kernel drops with the
 * link of a device is if_down()'s.
 */
static void if_down_users(struct interface *ifp)
{
	struct zebra_if *zif;

	zif = ifp->info;
	zif->down_count++;
	frr_timestamp(2, zif->down_last, sizeof(zif->down_last));

	rtadv_stop_ra(ifp, true);

	zevpn_touched(ifp->ifindex);
	zebra_evpn_macs_of_port_changed(ifp);
	zebra_evpn_adv_schedule_if(ifp);

	if (zif->es_info.es)
		zebra_evpn_es_if_oper_state_change(zif, false /*up*/);

	if (zif->flags & ZIF_FLAG_EVPN_MH_UPLINK)
		zebra_evpn_mh_uplink_oper_update(zif);

	/* Notify to the protocol daemons. */
	zebra_interface_down_update(ifp);

	/* Uninstall connected routes from the kernel. */
	if_uninstall_connected(ifp);

	if_nbr_ipv6ll_to_ipv4ll_neigh_del_all(ifp);

	/* Delete all neighbor addresses learnt through IPv6 RA */
	if_down_del_nbr_connected(ifp);

	if_handle_bond_speed_change(ifp);
}

/* Interface goes down.  We have to manage different behavior of based
   OS. */
void if_down(struct interface *ifp)
{
	if_down_nhg_dependents(ifp);
	if_down_users(ifp);

	if (!if_is_up(ifp))
		connected_ipv4_dead(ifp, true);

	rib_look_for_lost(ifp, RIB_UPDATE_INTERFACE_DOWN);
}

void if_refresh(struct interface *ifp)
{
}

void zebra_if_update_link(struct interface *ifp, ifindex_t link_ifindex)
{
	struct zebra_if *zif;

	zif = (struct zebra_if *)ifp->info;
	zif->link_ifindex = link_ifindex;
	zebra_if_link_set(zif, if_lookup_by_index_per_ns(zebra_ns_get(), link_ifindex));
	zebra_l2_upper_set(zif);
}

/*
 * Callback for per-ns link fixup iteration
 */
static int zif_link_fixup_cb(struct interface *ifp, void *arg)
{
	struct zebra_if *zif;

	zif = ifp->info;
	/* update SVI linkages */
	if ((zif->link_ifindex != IFINDEX_INTERNAL) && !zif->link) {
		zebra_if_link_set(zif,
				  if_lookup_by_index_per_ns(zebra_ns_get(), zif->link_ifindex));
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("interface %s/%d's lower fixup to %s/%d",
				   ifp->name, ifp->ifindex,
				   zif->link ? zif->link->name : "unk",
				   zif->link_ifindex);
	}

	return ZNS_WALK_CONTINUE;
}

/*
 * during initial link dump kernel does not order lower devices before
 * upper devices so we need to fixup link dependencies at the end of dump
 */
void zebra_if_update_all_links(struct zebra_ns *zns)
{
	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("fixup link dependencies");

	zebra_ns_ifp_walk(zns, zif_link_fixup_cb, NULL);
}

/*
 * Send the kernel a protodown request: the flag down, and FRR's reason bit
 * on or off. It becomes the interface's last request, whose result alone is
 * evidence of the flag.
 */
static bool if_protodown_send_bits(struct interface *ifp, bool down, bool frr_reason,
				   uint32_t mask, uint32_t value)
{
	static uint32_t seq_last;
	struct zebra_if *zif = ifp->info;

	zif->pd_req.seq = ++seq_last ?: ++seq_last;
	zif->pd_req.down = down;
	zif->pd_req.contradicted = false;
	zif->pd_req.outstanding =
		(mask ? dplane_intf_protodown_bits(ifp, down, mask, value, zif->pd_req.seq)
		      : dplane_intf_protodown(ifp, down, frr_reason, zif->pd_req.seq)) ==
		ZEBRA_DPLANE_REQUEST_QUEUED;
	return zif->pd_req.outstanding;
}

static bool if_protodown_send(struct interface *ifp, bool down, bool frr_reason)
{
	return if_protodown_send_bits(ifp, down, frr_reason, 0, 0);
}

bool zebra_if_pd_write(struct interface *ifp, bool down, uint32_t mask, uint32_t value)
{
	return if_protodown_send_bits(ifp, down, !!value, mask, value);
}

static uint32_t pd_look_last;

uint32_t zebra_if_pd_look_next(void)
{
	/* 0 is no number: past the last one it starts anew */
	return ++pd_look_last ?: ++pd_look_last;
}

/* What the sets and the clients want of a device's protodown, in the shown reasons. */
#define PD_ASKED_REASONS (ZEBRA_PROTODOWN_SHARP | ZEBRA_PROTODOWN_SERVICES)

/* zebra's start: the kernel's links are read, mgmtd's configuration is applied */
static bool pd_links_known, pd_config_known;

static void if_pd_event(struct interface *ifp, const struct zebra_pd_event *ev);

static int64_t if_pd_now(void)
{
	struct timeval tv;

	monotime(&tv);
	return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static void if_pd_timer(struct event *event)
{
	const struct zebra_pd_event ev = { .type = ZEBRA_PD_EV_TIMER };

	if_pd_event(EVENT_ARG(event), &ev);
}

/*
 * One event of ifp's record of who wants its device protodown: what follows
 * from it (zebra_pd_step()) is carried out. The one place that writes the
 * protodown of a device for them.
 */
static void if_pd_event(struct interface *ifp, const struct zebra_pd_event *ev)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_pd_env env = {
		.open = pd_links_known && pd_config_known && !zebra_router_in_shutdown(),
		.macvlan = IS_ZEBRA_IF_MACVLAN(ifp),
		.port = !!zebra_evpn_link_es(ifp),
		.pass_due = zebra_services_pass_due(),
		.next_look = pd_look_last + 1 ?: 1,
	};
	enum zebra_pd_want before = zif->pd.dir;
	int64_t now = if_pd_now();
	struct zebra_pd_action act;
	bool in;

	act = zebra_pd_step(&zif->pd, ev, &env, now);
	in = act.write == ZEBRA_PD_IN;

	if (act.write != ZEBRA_PD_NOBODY) {
		if (before != act.write)
			zlog_info("Setting protodown %s - interface %s (%u)", in ? "on" : "off",
				  ifp->name, ifp->ifindex);
		else if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("Setting protodown %s again - interface %s (%u)",
				   in ? "on" : "off", ifp->name, ifp->ifindex);
		(void)if_protodown_send(ifp, in, in);
	}

	event_cancel(&zif->pd_timer);
	if (zif->pd.timer_at)
		event_add_timer_msec(zrouter.master, if_pd_timer, ifp,
				     zif->pd.timer_at > now ? zif->pd.timer_at - now : 0,
				     &zif->pd_timer);

	if (act.look) {
		pd_look_last = env.next_look;
		if (dplane_intf_protodown_read(ifp, env.next_look) != ZEBRA_DPLANE_REQUEST_QUEUED) {
			const struct zebra_pd_event none = { .type = ZEBRA_PD_EV_READING,
							     .look = env.next_look };

			/* it ends here: the wait of the write paces the next one */
			if_pd_event(ifp, &none);
		}
	}
}

/* Somebody else than the loop writes the device's protodown. */
static void if_protodown_send_other(struct interface *ifp, bool down, uint32_t reasons)
{
	const struct zebra_pd_event ev = { .type = ZEBRA_PD_EV_WRITTEN };

	(void)if_protodown_send(ifp, down, !!(reasons & ~ZEBRA_PROTODOWN_EXTERNAL));
	if_pd_event(ifp, &ev);
}

/*
 * Whether a request changes nothing: the reasons are the same and the
 * flag is what the kernel holds once the last request is done.
 */
static bool if_ignore_set_protodown(const struct interface *ifp, bool new_down,
				    uint32_t new_protodown_rc)
{
	struct zebra_if *zif = ifp->info;
	bool held;

	/*
	 * FRR does not have enough data to make this request
	 */
	if (ifp->ifindex == IFINDEX_INTERNAL)
		return true;

	if (new_protodown_rc != zif->protodown_rc)
		return false;
	held = zif->pd_req.outstanding ? zif->pd_req.down : !!ZEBRA_IF_IS_PROTODOWN(zif);
	if (new_down != held)
		return false;

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("Ignoring request to set protodown %s for interface %s (%u): protodown %s is already %s (reason bitfield: old 0x%x new 0x%x)",
			   new_down ? "on" : "off", ifp->name, ifp->ifindex,
			   new_down ? "on" : "off",
			   zif->pd_req.outstanding ? "queued to dplane" : "set", zif->protodown_rc,
			   new_protodown_rc);

	frrtrace(5, frr_zebra, if_protodown, ifp, new_down, zif->protodown_rc, new_protodown_rc,
		 zif->pd_req.outstanding ? 3 : 2);

	return true;
}

int zebra_if_update_protodown_rc(struct interface *ifp, bool new_down,
				 uint32_t new_protodown_rc)
{
	struct zebra_if *zif;

	zif = ifp->info;

	/* Check if we already have this state or it's queued */
	if (if_ignore_set_protodown(ifp, new_down, new_protodown_rc))
		return 1;

	zlog_info(
		"Setting protodown %s - interface %s (%u): reason bitfield change from 0x%x --> 0x%x",
		new_down ? "on" : "off", ifp->name, ifp->ifindex,
		zif->protodown_rc, new_protodown_rc);

	frrtrace(5, frr_zebra, if_protodown, ifp, new_down, zif->protodown_rc, new_protodown_rc, 1);

	zif->protodown_rc = new_protodown_rc;
	if_protodown_send_other(ifp, new_down, new_protodown_rc);
	return 0;
}

/*
 * A wish about the device came or went. The reasons shown are those of who
 * decides. The protodown of a segment's port follows all reasons there are:
 * the segment's code writes it, and this change goes its way.
 */
static void if_pd_wish(struct interface *ifp, const struct zebra_pd_event *ev)
{
	struct zebra_if *zif = ifp->info;
	const struct zebra_pd *pd = &zif->pd;
	uint32_t rc = zif->protodown_rc & ~PD_ASKED_REASONS;

	if (ifp->ifindex == IFINDEX_INTERNAL)
		return;
	if_pd_event(ifp, ev);
	if (pd->set == ZEBRA_PD_SET_HOLD)
		rc |= ZEBRA_PROTODOWN_SERVICES;
	else if (pd->set == ZEBRA_PD_SET_NONE &&
		 pd->client[ZEBRA_PD_SHARP].ask == ZEBRA_PD_ASK_DOWN)
		rc |= ZEBRA_PROTODOWN_SHARP;
	if (zebra_evpn_link_es(ifp))
		(void)zebra_if_update_protodown_rc(ifp, rc != 0, rc);
	else
		zif->protodown_rc = rc;
}

void zebra_if_pd_set(struct interface *ifp, enum zebra_pd_set set)
{
	const struct zebra_pd_event ev = { .type = ZEBRA_PD_EV_SET, .set = set };

	if_pd_wish(ifp, &ev);
}

void zebra_if_pd_client(struct interface *ifp, enum zebra_pd_client client,
			enum zebra_pd_event_type says, uint32_t session)
{
	const struct zebra_pd_event ev = {
		.type = says,
		.client = client,
		.session = session,
	};

	if_pd_wish(ifp, &ev);
}

/* The answer of a look at a device's protodown. */
void zebra_if_pd_look_result(struct zebra_dplane_ctx *ctx)
{
	struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(),
							  dplane_ctx_get_ifindex(ctx));
	uint32_t frr = 1u << if_netlink_get_frr_protodown_r_bit();
	struct zebra_pd_event ev = {
		.type = ZEBRA_PD_EV_READING,
		.look = dplane_ctx_get_intf_pd_seq(ctx),
	};

	if (!ifp || !ifp->info)
		return;
	ev.reading.ok = dplane_ctx_get_ifp_protodown_set(ctx);
	if (ev.reading.ok) {
		uint32_t reasons = dplane_ctx_get_ifp_rc_bitfield(ctx);

		ev.reading.flag = dplane_ctx_get_ifp_protodown(ctx);
		ev.reading.frr = !!(reasons & frr);
		ev.reading.other = !!(reasons & ~frr);
		ev.reading.carrier = !!(dplane_ctx_get_ifp_flags(ctx) & IFF_LOWER_UP);
	}
	if_pd_event(ifp, &ev);
}

bool zebra_if_pd_trouble(const struct interface *ifp, char *buf, size_t len)
{
	const struct zebra_if *zif = ifp->info;
	const struct zebra_pd *pd = &zif->pd;
	enum zebra_pd_want want = zebra_pd_want(pd, false);
	const char *dir = want == ZEBRA_PD_IN ? "on" : "off";

	if ((want != ZEBRA_PD_IN && want != ZEBRA_PD_OUT) || !pd->write_at ||
	    pd->read_at < pd->write_at ||
	    zebra_pd_as_wanted(want, &pd->reading, IS_ZEBRA_IF_MACVLAN(ifp)))
		return false;
	if (zif->pd_error)
		snprintfrr(buf, len, "the kernel refused protodown %s of %s (%s), retrying", dir,
			   ifp->name, safe_strerror(zif->pd_error));
	else if (!pd->reading.ok)
		snprintfrr(buf, len, "the kernel does not tell the protodown of %s, retrying",
			   ifp->name);
	else
		snprintfrr(buf, len, "protodown %s of %s has no effect, retrying", dir, ifp->name);
	return true;
}

struct pd_session_end {
	enum zebra_pd_client who;
	uint32_t session;
};

static int if_pd_session_end(struct interface *ifp, void *arg)
{
	const struct pd_session_end *end = arg;
	const struct zebra_if *zif = ifp->info;

	if (zif && zif->pd.client[end->who].ask != ZEBRA_PD_ASK_NONE &&
	    zif->pd.client[end->who].session == end->session)
		zebra_if_pd_client(ifp, end->who, ZEBRA_PD_EV_SESSION_END, end->session);
	return ZNS_WALK_CONTINUE;
}

/*
 * A client's session closed: what it asked for ends, also when a new session
 * of the daemon is there. That one says for itself what it wants. The end of
 * zebra is no end of a client, the kernel keeps what it holds.
 */
static int if_pd_client_close(struct zserv *client)
{
	struct pd_session_end end = { .who = ZEBRA_PD_SHARP, .session = client->number };

	if (zebra_router_in_shutdown() || client->proto != ZEBRA_ROUTE_SHARP)
		return 0;
	zebra_ns_ifp_walk_all(if_pd_session_end, &end);
	return 0;
}

static void if_protodown_external(struct zebra_if *zif, bool protodown)
{
	uint32_t frr = 1u << if_netlink_get_frr_protodown_r_bit();

	/* a reason that is not FRR's own bit alone: it wasn't us */
	COND_FLAG(zif->protodown_rc, ZEBRA_PROTODOWN_EXTERNAL,
		  protodown && zif->pd_seen_reasons && zif->pd_seen_reasons != frr);
}

static int if_pd_start(struct interface *ifp, void *arg)
{
	uint32_t frr = 1u << if_netlink_get_frr_protodown_r_bit();
	struct zebra_pd_event ev = { .type = ZEBRA_PD_EV_START };
	struct zebra_if *zif = ifp->info;

	if (!zif || ifp->ifindex == IFINDEX_INTERNAL)
		return ZNS_WALK_CONTINUE;
	/* which bit is FRR's is only known now */
	if_protodown_external(zif, CHECK_FLAG(zif->flags, ZIF_FLAG_KERNEL_PROTODOWN_SET));
	ev.old_reason = !!(zif->pd_seen_reasons & frr);
	if_pd_event(ifp, &ev);
	return ZNS_WALK_CONTINUE;
}

/*
 * Before both are in, who asks for a device is only kept: a link that is not
 * read yet can be anything, and without the configuration nobody knows which
 * of the kernel's reasons is FRR's.
 */
void zebra_if_pd_start(bool links, bool config)
{
	bool before = pd_links_known && pd_config_known;

	pd_links_known = pd_links_known || links;
	pd_config_known = pd_config_known || config;
	if (!before && pd_links_known && pd_config_known) {
		zebra_ns_ifp_walk_all(if_pd_start, NULL);
		zebra_if_admin_start();
	}
}

/* What zebra knows of the protodown of a device beside the reasons of a segment */
#define PD_DEVICE_REASONS (PD_ASKED_REASONS | ZEBRA_PROTODOWN_EXTERNAL)
#define PD_DEVICE_FLAGS	  (ZIF_FLAG_PROTODOWN | ZIF_FLAG_KERNEL_PROTODOWN_SET)

/* ifp has no device: nothing of the protodown of one is left. */
static void if_pd_gone(struct interface *ifp)
{
	const struct zebra_pd_event ev = { .type = ZEBRA_PD_EV_GONE };
	struct zebra_if *zif = ifp->info;

	if_pd_event(ifp, &ev);
	zebra_if_admin_event(ifp, ZEBRA_ADMIN_EV_GONE);
	memset(&zif->pd_req, 0, sizeof(zif->pd_req));
	zif->pd_seen_reasons = 0;
	zif->pd_error = 0;
	/* also what its segment asked for: that is asked again of the next device */
	zif->protodown_rc = 0;
	UNSET_FLAG(zif->flags, PD_DEVICE_FLAGS);
}

/*
 * The device of from is that of to now: who holds it, what the kernel was asked
 * and has not answered, and what is still to be done go with it. The message
 * with the new name is an event of the record too and sets its timer. Why the
 * link itself is down stays: a shutdown is of the name, and a hold has its mark
 * on the device, where to finds it.
 */
static void if_pd_move(struct interface *from, struct interface *to)
{
	struct zebra_if *from_zif = from->info, *to_zif = to->info;

	to_zif->pd = from_zif->pd;
	to_zif->pd_req = from_zif->pd_req;
	to_zif->pd_seen_reasons = from_zif->pd_seen_reasons;
	to_zif->pd_error = from_zif->pd_error;
	SET_FLAG(to_zif->protodown_rc, from_zif->protodown_rc & PD_DEVICE_REASONS);
	SET_FLAG(to_zif->flags, from_zif->flags & PD_DEVICE_FLAGS);
	if_pd_gone(from);
}

/*
 * Handle an interface events based on info in a dplane context object.
 * This runs in the main pthread, using the info in the context object to
 * modify an interface.
 */
static void zebra_if_addr_update_ctx(struct zebra_dplane_ctx *ctx,
				     struct interface *ifp)
{
	uint8_t flags = 0;
	const char *label = NULL;
	uint32_t metric = METRIC_MAX;
	const struct prefix *addr, *dest = NULL;
	enum dplane_op_e op;

	if (!ifp)
		return;

	op = dplane_ctx_get_op(ctx);
	addr = dplane_ctx_get_intf_addr(ctx);

	if (IS_ZEBRA_DEBUG_KERNEL) {
		struct zebra_vrf *zvrf = ifp->vrf ? ifp->vrf->info : NULL;

		zlog_debug("%s: %s: ifindex %s(%u), (%s:%u:%u)%pFX", __func__,
			   dplane_op2str(dplane_ctx_get_op(ctx)), ifp->name, ifp->ifindex,
			   VRF_LOGNAME(ifp->vrf), ifp->vrf ? ifp->vrf->vrf_id : VRF_UNKNOWN,
			   zvrf ? zvrf->table_id : 0, addr);
	}

	if (dplane_ctx_intf_is_tentative(ctx))
		SET_FLAG(flags, ZEBRA_IFA_TENTATIVE);
	else
		UNSET_FLAG(flags, ZEBRA_IFA_TENTATIVE);

	if (dplane_ctx_intf_is_dadfailed(ctx))
		SET_FLAG(flags, ZEBRA_IFA_DADFAILED);
	else
		UNSET_FLAG(flags, ZEBRA_IFA_DADFAILED);

	/* added without duplicate address detection, which a link up repeats otherwise */
	if (dplane_ctx_intf_is_nodad(ctx))
		SET_FLAG(flags, ZEBRA_IFA_NODAD);

	/* Is there a peer or broadcast address? */
	dest = dplane_ctx_get_intf_dest(ctx);
	if (dest->prefixlen == 0)
		dest = NULL;

	if (dplane_ctx_intf_is_connected(ctx))
		SET_FLAG(flags, ZEBRA_IFA_PEER);

	/* Flags. */
	if (dplane_ctx_intf_is_secondary(ctx))
		SET_FLAG(flags, ZEBRA_IFA_SECONDARY);

	if (dplane_ctx_intf_is_noprefixroute(ctx))
		SET_FLAG(flags, ZEBRA_IFA_NOPREFIXROUTE);

	/* Label? */
	if (dplane_ctx_intf_has_label(ctx))
		label = dplane_ctx_get_intf_label(ctx);

	if (label && strcmp(ifp->name, label) == 0)
		label = NULL;

	metric = dplane_ctx_get_intf_metric(ctx);

	/* Register interface address to the interface. */
	if (addr->family == AF_INET) {
		if (op == DPLANE_OP_INTF_ADDR_ADD)
			connected_add_ipv4(
				ifp, flags, &addr->u.prefix4, addr->prefixlen,
				dest ? &dest->u.prefix4 : NULL, label, metric);
		else if (CHECK_FLAG(flags, ZEBRA_IFA_PEER)) {
			/* Delete with a peer address */
			connected_delete_ipv4(ifp, flags, &addr->u.prefix4,
					      addr->prefixlen,
					      &dest->u.prefix4);
		} else
			connected_delete_ipv4(ifp, flags, &addr->u.prefix4,
					      addr->prefixlen, NULL);
	}

	if (addr->family == AF_INET6) {
		if (op == DPLANE_OP_INTF_ADDR_ADD) {
			connected_add_ipv6(ifp, flags, &addr->u.prefix6,
					   dest ? &dest->u.prefix6 : NULL,
					   addr->prefixlen, label, metric);
		} else
			connected_delete_ipv6(ifp, &addr->u.prefix6, NULL,
					      addr->prefixlen);
	}

	zsvc_irb_devices_schedule();
	zvown_addr_told(ifp->ifindex, addr, op == DPLANE_OP_INTF_ADDR_ADD, flags);
}

static void zebra_if_update_ctx(struct zebra_dplane_ctx *ctx,
				struct interface *ifp)
{
	enum zebra_dplane_result dp_res;
	struct zebra_if *zif;
	bool pd_reason_val;
	bool down;

	if (!ifp) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: Can't find ifp", __func__);

		return;
	}

	dp_res = dplane_ctx_get_status(ctx);
	pd_reason_val = dplane_ctx_get_intf_pd_reason_val(ctx);
	down = dplane_ctx_intf_is_protodown(ctx);

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s: %s: if %s(%u) ctx-protodown %s ctx-reason %d",
			   __func__, dplane_op2str(dplane_ctx_get_op(ctx)),
			   ifp->name, ifp->ifindex, down ? "on" : "off",
			   pd_reason_val);

	zif = ifp->info;
	if (!zif) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: if %s(%u) zebra info pointer is NULL",
				   __func__, ifp->name, ifp->ifindex);

		frrtrace(5, frr_zebra, if_upd_ctx_dplane_result, ifp, down, pd_reason_val,
			 dplane_ctx_get_op(ctx), 1);

		return;
	}

	if (dp_res != ZEBRA_DPLANE_REQUEST_SUCCESS) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: if %s(%u) dplane update failed",
				   __func__, ifp->name, ifp->ifindex);

		frrtrace(5, frr_zebra, if_upd_ctx_dplane_result, ifp, down, pd_reason_val,
			 dplane_ctx_get_op(ctx), 2);
	} else
		frrtrace(5, frr_zebra, if_upd_ctx_dplane_result, ifp, down, pd_reason_val,
			 dplane_ctx_get_op(ctx), 0);

	/*
	 * Only the result of the last request is evidence of the flag, and
	 * only if no kernel event said otherwise while it was outstanding:
	 * an earlier request's result tells what the kernel held before.
	 */
	if (zif->pd_req.outstanding && dplane_ctx_get_intf_pd_seq(ctx) == zif->pd_req.seq) {
		zif->pd_req.outstanding = false;
		zif->pd_error = 0;
		if (dp_res != ZEBRA_DPLANE_REQUEST_SUCCESS)
			zif->pd_error = dplane_ctx_get_errno(ctx) ?: EIO;
		else if (!zif->pd_req.contradicted)
			COND_FLAG(zif->flags, ZIF_FLAG_PROTODOWN, down);
	}
}

/*
 * Handle netconf change from a dplane context object; runs in the main
 * pthread so it can update zebra data structs.
 */
static void zebra_if_netconf_update_ctx(struct zebra_dplane_ctx *ctx,
					struct interface *ifp,
					ifindex_t ifindex)
{
	struct zebra_if *zif = NULL;
	afi_t afi;
	enum dplane_netconf_status_e mpls, mcast_on, linkdown;
	bool *mcast_set, *linkdown_set;

	if (!ifp && ifindex != -1 && ifindex != -2) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: Can't find ifp(%u)", __func__, ifindex);

		return;
	}

	if (dplane_ctx_get_netconf_rp_filter(ctx))
		zebra_services_rp_filter_told(ifindex);

	afi = dplane_ctx_get_afi(ctx);
	mpls = dplane_ctx_get_netconf_mpls(ctx);
	linkdown = dplane_ctx_get_netconf_linkdown(ctx);
	mcast_on = dplane_ctx_get_netconf_mcast(ctx);

	if (ifindex == DPLANE_NETCONF_IFINDEX_ALL) {
		if (afi == AFI_IP) {
			mcast_set = &zrouter.all_mc_forwardingv4;
			linkdown_set = &zrouter.all_linkdownv4;
		} else {
			mcast_set = &zrouter.all_mc_forwardingv6;
			linkdown_set = &zrouter.all_linkdownv6;
		}
	} else if (ifindex == DPLANE_NETCONF_IFINDEX_DEFAULT) {
		if (afi == AFI_IP) {
			mcast_set = &zrouter.default_mc_forwardingv4;
			linkdown_set = &zrouter.default_linkdownv4;
		} else {
			mcast_set = &zrouter.default_mc_forwardingv6;
			linkdown_set = &zrouter.default_linkdownv6;
		}
	} else {
		zif = ifp->info;
		if (!zif) {
			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug(
					"%s: if %s(%u) zebra info pointer is NULL",
					__func__, ifp ? ifp->name : "(null)",
					ifp ? ifp->ifindex : ifindex);
			return;
		}
		if (afi == AFI_IP) {
			mcast_set = &zif->v4mcast_on;
			linkdown_set = &zif->linkdown;
		} else {
			mcast_set = &zif->v6mcast_on;
			linkdown_set = &zif->linkdownv6;
		}

		/*
		 * mpls netconf data is neither v4 or v6 it's AF_MPLS!
		 */
		if (mpls == DPLANE_NETCONF_STATUS_ENABLED) {
			zif->mpls = true;
			zebra_mpls_turned_on();
		} else if (mpls == DPLANE_NETCONF_STATUS_DISABLED)
			zif->mpls = false;
	}

	if (linkdown == DPLANE_NETCONF_STATUS_ENABLED)
		*linkdown_set = true;
	else if (linkdown == DPLANE_NETCONF_STATUS_DISABLED)
		*linkdown_set = false;

	if (mcast_on == DPLANE_NETCONF_STATUS_ENABLED)
		*mcast_set = true;
	else if (mcast_on == DPLANE_NETCONF_STATUS_DISABLED)
		*mcast_set = false;

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug(
			"%s: afi: %d if %s, ifindex %d, mpls %s mc_forwarding: %s linkdown %s",
			__func__, afi, ifp ? ifp->name : "Global",
			ifp ? ifp->ifindex : ifindex,
			(zif ? (zif->mpls ? "ON" : "OFF") : "OFF"),
			(*mcast_set ? "ON" : "OFF"),
			(*linkdown_set ? "ON" : "OFF"));
}

/*
 * The VRF device of vrf, which has another name or none, has the name now. What a
 * VRF is, here, in every client and in the configuration, is what its name says:
 * this is the end of the VRF of the old name and the start of the one of the new
 * name, as with a deleted and a new device. The new one has the number and the table of the device, and its
 * ports, of which the kernel says nothing more: they leave and join here. NULL if
 * no VRF can have the name.
 */
static struct vrf *zebra_vrf_device_renamed(struct vrf *vrf, const char *name, uint32_t tableid)
{
	vrf_id_t vrf_id = vrf->vrf_id;
	struct interface *ifp, **ports = NULL, **port;
	struct vrf *old;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("VRF %s(%u) ends, its device is %s now", vrf->name, vrf_id, name);

	/* lib keeps it without the number while it has an interface */
	old = RB_EMPTY(if_name_head, &vrf->ifaces_by_name) ? NULL : vrf;
	FOR_ALL_INTERFACES (vrf, ifp) {
		/* one that is configured alone stays with the old name, unless it is the device's */
		if (!CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE) && !strmatch(ifp->name, name))
			continue;
		*darr_append(ports) = ifp;
	}

	darr_foreach_p (ports, port)
		if (CHECK_FLAG((*port)->status, ZEBRA_INTERFACE_ACTIVE))
			if_leave_vrf(*port);
	zebra_vrf_device_gone(vrf);
	vrf_delete(vrf);

	vrf = vrf_update(vrf_id, name);
	if (vrf)
		zebra_vrf_device_table(vrf, tableid);

	darr_foreach_p (ports, port) {
		ifp = *port;
		if (!CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE)) {
			if_update_to_new_vrf(ifp, vrf_id);
			continue;
		}
		if_join_vrf(ifp, vrf_id, true);
		zebra_if_usable_from_now(ifp);
	}
	darr_free(ports);

	/* it has no port any more: gone, unless it is configured */
	if (old)
		vrf_delete(old);

	return vrf;
}

struct vrf *zebra_vrf_device_told(vrf_id_t vrf_id, const char *name, uint32_t tableid)
{
	struct vrf *had = vrf_lookup_by_id(vrf_id), *named = vrf_lookup_by_name(name), *vrf;
	/* a port of it came before the device */
	bool unnamed = had && !had->name[0];

	/* also where the ports wait in a VRF without a name, and the one of the name is configured */
	if (had && had != named && (!unnamed || named))
		return zebra_vrf_device_renamed(had, name, tableid);

	vrf = vrf_update(vrf_id, name);
	if (!vrf)
		return NULL;
	if (unnamed && vrf == had)
		zebra_vrf_named(vrf);

	/*
	 * This is the only place that we get the actual kernel table_id
	 * being used: zebra takes it, or keeps the VRF down where the
	 * table is another VRF's.
	 */
	zebra_vrf_device_table(vrf, tableid);
	return vrf;
}

static void interface_vrf_change(enum dplane_op_e op, struct vrf *vrf, vrf_id_t vrf_id,
				 const char *name, uint32_t tableid)
{
	if (op == DPLANE_OP_INTF_DELETE) {
		if (IS_ZEBRA_DEBUG_DPLANE)
			zlog_debug("DPLANE_OP_INTF_DELETE for VRF %s(%u)", vrf->name, vrf->vrf_id);

		zebra_vrf_device_gone(vrf);
		vrf_delete(vrf);
	} else {
		if (IS_ZEBRA_DEBUG_DPLANE)
			zlog_debug("DPLANE_OP_INTF_UPDATE for VRF %s(%u) table %u", name, vrf_id,
				   tableid);

		if (!zebra_vrf_device_told(vrf_id, name, tableid))
			flog_err(EC_LIB_INTERFACE, "VRF %s id %u not created", name, vrf_id);
	}
}

static inline void zebra_if_set_ziftype(struct interface *ifp,
					enum zebra_iftype zif_type,
					enum zebra_slave_iftype zif_slave_type)
{
	struct zebra_if *zif;

	zif = (struct zebra_if *)ifp->info;
	zif->zif_slave_type = zif_slave_type;

	if (zif->zif_type != zif_type) {
		/*
		 * the kind ends as with a delete of its device: the EVPN instances
		 * on it, a VXLAN device's VNIs, a bridge's access BDs and the links
		 * of its ports
		 */
		if (zif->zif_type == ZEBRA_IF_VXLAN || zif->zif_type == ZEBRA_IF_BRIDGE ||
		    zif->zif_type == ZEBRA_IF_VLAN || zif->zif_type == ZEBRA_IF_MACVLAN)
			zevpn_interface_ends(ifp, false);
		if (zif->zif_type == ZEBRA_IF_VXLAN)
			zebra_l2_vxlanif_del(ifp);
		else if (zif->zif_type == ZEBRA_IF_BRIDGE)
			zebra_l2_bridge_del(ifp);
		/* a VXLAN device carries no VNI until its add */
		zebra_if_kind_release(zif);
		zif->zif_type = zif_type;
		zebra_l2_upper_set(zif);
		/* If the if_type has been set to bond initialize ES info
		 * against it. XXX - note that we don't handle the case where
		 * a zif changes from bond to non-bond; it is really
		 * an unexpected/error condition.
		 */
		zebra_evpn_if_init(zif);
	}
}

static void interface_update_hw_addr(struct zebra_dplane_ctx *ctx,
				     struct interface *ifp)
{
	uint8_t hw_addr[INTERFACE_HWADDR_MAX];
	uint i, hw_addr_len;

	hw_addr_len = dplane_ctx_get_ifp_hw_addr_len(ctx);
	memcpy(hw_addr, dplane_ctx_get_ifp_hw_addr(ctx), hw_addr_len);

	for (i = 0; i < hw_addr_len; i++)
		if (hw_addr[i] != 0)
			break;

	if (i == hw_addr_len)
		hw_addr_len = 0;

	if_update_state_hw_addr(ifp, hw_addr, hw_addr_len);
}

static void interface_update_l2info(struct zebra_dplane_ctx *ctx, struct interface *ifp,
				    enum zebra_iftype zif_type, int add)
{
	const struct zebra_l2info_vxlan *vxlan_info;
	const struct zebra_l2info_gre *gre_info;

	switch (zif_type) {
	case ZEBRA_IF_BRIDGE:
		zebra_l2_bridge_add_update(ifp,
					   dplane_ctx_get_ifp_bridge_info(ctx));
		break;
	case ZEBRA_IF_VLAN:
		zebra_l2_vlanif_update(ifp, dplane_ctx_get_ifp_vlan_info(ctx));
		break;
	case ZEBRA_IF_VXLAN:
		vxlan_info = dplane_ctx_get_ifp_vxlan_info(ctx);
		zebra_l2_vxlanif_add_update(ifp, vxlan_info, add);
		if (vxlan_info->ifindex_link)
			zebra_if_update_link(ifp, vxlan_info->ifindex_link);
		break;
	case ZEBRA_IF_GRE:
	case ZEBRA_IF_IP6GRE:
	case ZEBRA_IF_GRETAP:
	case ZEBRA_IF_IP6GRETAP:
		gre_info = dplane_ctx_get_ifp_gre_info(ctx);
		zebra_l2_greif_add_update(ifp, gre_info, add);
		if (gre_info->ifindex_link)
			zebra_if_update_link(ifp, gre_info->ifindex_link);
		break;
	case ZEBRA_IF_MACVLAN:
		((struct zebra_if *)ifp->info)->l2info.mvl = *dplane_ctx_get_ifp_macvlan_info(ctx);
		break;
	case ZEBRA_IF_OTHER:
	case ZEBRA_IF_VRF:
	case ZEBRA_IF_VETH:
	case ZEBRA_IF_BOND:
	case ZEBRA_IF_DUMMY:
		break;
	}
}

static void interface_if_protodown(struct interface *ifp, bool protodown,
				   uint32_t rc_bitfield)
{
	struct zebra_if *zif = ifp->info;
	bool old_protodown, reason_extern;

	reason_extern = !!CHECK_FLAG(zif->protodown_rc,
				     ZEBRA_PROTODOWN_EXTERNAL);
	zif->pd_seen_reasons = rc_bitfield;
	if_protodown_external(zif, protodown);
	/* the kernel holds another flag than the request still to answer asks */
	if (zif->pd_req.outstanding && protodown != zif->pd_req.down)
		zif->pd_req.contradicted = true;

	old_protodown = !!ZEBRA_IF_IS_PROTODOWN(zif);
	if (protodown == old_protodown)
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES || IS_ZEBRA_DEBUG_DPLANE)
		zlog_debug("interface %s dplane change, protodown %s curr reason_extern %u",
			   ifp->name, protodown ? "on" : "off", reason_extern);

	/* Set protodown, respectively */
	COND_FLAG(zif->flags, ZIF_FLAG_PROTODOWN, protodown);

	if (zebra_evpn_link_es(ifp)) {
		/* the kernel did what zebra's last request asks for */
		if (zif->pd_req.outstanding && protodown == zif->pd_req.down) {
			if (IS_ZEBRA_DEBUG_EVPN_MH_ES || IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug("link %s protodown %s recv'd but already sent protodown %s to the dplane",
					   ifp->name, protodown ? "on" : "off",
					   protodown ? "on" : "off");

			frrtrace(5, frr_zebra, if_protodown, ifp, old_protodown, 0, 0,
				 protodown ? 6 : 7);

			return;
		}

		if (!protodown && reason_extern) {
			if (IS_ZEBRA_DEBUG_EVPN_MH_ES || IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug("link %s has protodown reason external and clear the reason, skip reinstall.",
					   ifp->name);

			frrtrace(5, frr_zebra, if_protodown, ifp, old_protodown, zif->protodown_rc,
				 0, 10);

			return;
		}

		if (IS_ZEBRA_DEBUG_EVPN_MH_ES || IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("link %s reinstate protodown %s in the dplane", ifp->name,
				   old_protodown ? "on" : "off");

		frrtrace(5, frr_zebra, if_protodown, ifp, old_protodown, 0, 0, 8);

		if_protodown_send_other(ifp, old_protodown, zif->protodown_rc);
	}

	frrtrace(5, frr_zebra, if_protodown, ifp, old_protodown, 0, 0, 5);
}

static void
interface_bridge_vxlan_vlan_vni_map_update(struct zebra_dplane_ctx *ctx,
					   struct interface *ifp)
{
	const struct zebra_vxlan_vni_array *vniarray =
		dplane_ctx_get_ifp_vxlan_vni_array(ctx);
	struct zebra_vxlan_vni vni_start, vni_end;
	struct hash *vni_table = NULL;
	struct zebra_vxlan_vni vni;
	vni_t vni_id;
	vlanid_t vid;
	int i;

	if (vniarray == NULL) {
		vni_table = zebra_vxlan_vni_table_create();
		zebra_vxlan_if_vni_table_add_update(ifp, vni_table);
		return;
	}

	memset(&vni_start, 0, sizeof(vni_start));
	memset(&vni_end, 0, sizeof(vni_end));

	for (i = 0; i < vniarray->count; i++) {
		uint16_t flags = vniarray->vnis[i].flags;

		if (flags & DPLANE_BRIDGE_VLAN_INFO_RANGE_BEGIN) {
			vni_start = vniarray->vnis[i];
			continue;
		}

		if (flags & DPLANE_BRIDGE_VLAN_INFO_RANGE_END)
			vni_end = vniarray->vnis[i];

		if (!(flags & DPLANE_BRIDGE_VLAN_INFO_RANGE_END)) {
			vni_start = vniarray->vnis[i];
			vni_end = vniarray->vnis[i];
		}

		if (IS_ZEBRA_DEBUG_DPLANE)
			zlog_debug(
				"Vlan-Vni(%d:%d-%d:%d) update for VxLAN IF %s(%u)",
				vni_start.access_vlan, vni_end.access_vlan,
				vni_start.vni, vni_end.vni, ifp->name,
				ifp->ifindex);

		if (!vni_table)
			vni_table = zebra_vxlan_vni_table_create();

		for (vid = vni_start.access_vlan, vni_id = vni_start.vni;
		     vid <= vni_end.access_vlan; vid++, vni_id++) {

			memset(&vni, 0, sizeof(vni));
			vni.vni = vni_id;
			vni.access_vlan = vid;
			(void)hash_get(vni_table, &vni, zebra_vxlan_vni_alloc);
		}

		memset(&vni_start, 0, sizeof(vni_start));
		memset(&vni_end, 0, sizeof(vni_end));
	}

	if (vni_table)
		zebra_vxlan_if_vni_table_add_update(ifp, vni_table);
}

/*
 * An AF_BRIDGE link message either carries the port's complete VLAN state
 * or no VLAN information at all: the kernel leaves out IFLA_AF_SPEC both for
 * a port without VLANs and for notifications built without the VLAN filter
 * (e.g. after "bridge link set"). So a message without VLANs changes
 * nothing, and VLANs that leave a port are applied from RTM_DELVLAN
 * (zebra_if_bridge_vlans_del()).
 */
static vlanid_t interface_bridge_pvid(struct zebra_dplane_ctx *ctx)
{
	const struct zebra_dplane_bridge_vlan_info_array *bvarray;

	bvarray = dplane_ctx_get_ifp_bridge_vlan_info_array(ctx);
	for (int i = 0; bvarray && i < bvarray->count; i++)
		if (bvarray->array[i].flags & DPLANE_BRIDGE_VLAN_INFO_PVID)
			return bvarray->array[i].vid;
	return 0;
}

static void interface_bridge_vxlan_update(struct zebra_dplane_ctx *ctx,
					  struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;
	vlanid_t access_vlan;

	/* A single VXLAN device: the VLAN-to-VNI map of the VLANs it has */
	if (IS_ZEBRA_VXLAN_IF_SVD(zif)) {
		interface_bridge_vxlan_vlan_vni_map_update(ctx, ifp);
		return;
	}

	/* A VXLAN device per VNI: its access VLAN is the port's PVID, if any */
	access_vlan = interface_bridge_pvid(ctx);
	if (IS_ZEBRA_DEBUG_DPLANE)
		zlog_debug("Access VLAN %u for VxLAN IF %s(%u)", access_vlan, ifp->name,
			   ifp->ifindex);

	frrtrace(2, frr_zebra, if_br_vxlan_upd, ifp, access_vlan);
	zebra_l2_vxlanif_update_access_vlan(ifp, access_vlan);
}

static void interface_bridge_vlan_update(struct zebra_dplane_ctx *ctx,
					 struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;
	const struct zebra_dplane_bridge_vlan_info_array *bvarray;
	struct zebra_dplane_bridge_vlan_info bvinfo;
	bitfield_t old_vlan_bitmap;
	uint16_t vid_range_start = 0;

	bvarray = dplane_ctx_get_ifp_bridge_vlan_info_array(ctx);

	/* cache the old bitmap addrs */
	old_vlan_bitmap = zif->vlan_bitmap;
	/* create a new bitmap space for re-eval */
	bf_init(zif->vlan_bitmap, IF_VLAN_BITMAP_MAX);

	for (int32_t i = 0; i < bvarray->count; i++) {
		bvinfo = bvarray->array[i];

		if (bvinfo.flags & DPLANE_BRIDGE_VLAN_INFO_RANGE_BEGIN) {
			vid_range_start = bvinfo.vid;
			continue;
		}

		if (!(bvinfo.flags & DPLANE_BRIDGE_VLAN_INFO_RANGE_END))
			vid_range_start = bvinfo.vid;

		zebra_vlan_bitmap_compute(ifp, vid_range_start, bvinfo.vid);
	}

	zebra_vlan_mbr_re_eval(ifp, old_vlan_bitmap);
	bf_free(old_vlan_bitmap);
}

static void interface_bridge_handling(struct zebra_dplane_ctx *ctx,
				      struct interface *ifp,
				      enum zebra_iftype zif_type)
{
	struct zebra_if *zif;

	if (!ifp) {
		zlog_warn("Cannot find bridge if %s(%u)",
			  dplane_ctx_get_ifname(ctx),
			  dplane_ctx_get_ifindex(ctx));
		return;
	}

	/* No VLAN information in this message, see interface_bridge_pvid() */
	if (!dplane_ctx_get_ifp_bridge_vlan_info_array(ctx))
		return;

	if (IS_ZEBRA_IF_VXLAN(ifp))
		return interface_bridge_vxlan_update(ctx, ifp);

	/*
	 * build vlan bitmap associated with this interface if that
	 * device type is interested in the vlans
	 */
	zif = ifp->info;
	zebra_evpn_if_init(zif);
	if (bf_is_inited(zif->vlan_bitmap))
		interface_bridge_vlan_update(ctx, ifp);
}

struct vni_map_del_ctx {
	struct hash *vni_table;
	vlanid_t start, end;
};

static int interface_vni_map_keep(struct hash_bucket *bucket, void *arg)
{
	struct zebra_vxlan_vni *vni = bucket->data;
	struct vni_map_del_ctx *del = arg;

	if (vni->access_vlan < del->start || vni->access_vlan > del->end)
		(void)hash_get(del->vni_table, vni, zebra_vxlan_vni_alloc);
	return HASHWALK_CONTINUE;
}

/*
 * VLANs left a bridge port (RTM_DELVLAN): apply that to every consumer of
 * the port's VLANs, as a snapshot with these VLANs gone would.
 */
void zebra_if_bridge_vlans_del(struct zebra_dplane_ctx *ctx)
{
	const struct zebra_vxlan_vlan_array *vlan_array = dplane_ctx_get_vxlan_vlan_array(ctx);
	ifindex_t ifindex = dplane_ctx_get_vlan_ifindex(ctx);
	struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex);
	struct zebra_if *zif;

	if (!ifp || !ifp->info || !vlan_array)
		return;
	zif = ifp->info;

	for (uint32_t i = 0; i < vlan_array->count; i++) {
		vlanid_t start = vlan_array->vlans[i].vid;
		vlanid_t end = vlan_array->vlans[i].vrange ? vlan_array->vlans[i].vrange : start;

		if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("VLAN %u-%u left bridge port %s(%u)", start, end, ifp->name,
				   ifp->ifindex);

		if (IS_ZEBRA_VXLAN_IF_SVD(zif)) {
			struct zebra_vxlan_vni_info *vni_info = VNI_INFO_FROM_ZEBRA_IF(zif);
			struct vni_map_del_ctx del = {
				.vni_table = zebra_vxlan_vni_table_create(),
				.start = start,
				.end = end,
			};

			if (vni_info->vni_table)
				hash_walk(vni_info->vni_table, interface_vni_map_keep, &del);
			zebra_vxlan_if_vni_table_add_update(ifp, del.vni_table);
		} else if (IS_ZEBRA_VXLAN_IF_VNI(zif)) {
			vlanid_t access_vlan = zif->l2info.vxl.vni_info.vni.access_vlan;

			if (access_vlan >= start && access_vlan <= end)
				zebra_l2_vxlanif_update_access_vlan(ifp, 0);
		}

		if (bf_is_inited(zif->vlan_bitmap)) {
			bitfield_t old_vlan_bitmap = bf_copy(zif->vlan_bitmap);

			for (uint32_t vid = start; vid <= end; vid++)
				bf_release_index(zif->vlan_bitmap, vid);
			zebra_vlan_mbr_re_eval(ifp, old_vlan_bitmap);
			bf_free(old_vlan_bitmap);
		}
	}
}

#define LINK_IS_UP_FLAGS (IFF_UP | IFF_RUNNING | IFF_LOWER_UP)

/*
 * The device of ifp is gone, or is that of renamed now: the interface has none
 * any more and is deleted, or stays without an index for its configuration.
 */
static void zebra_if_device_gone(struct interface *ifp, struct interface *renamed)
{
	/* it can end by the message of another device, which took its name */
	zevpn_touched(ifp->ifindex);
	/* the EVPN instances on it, while everything of it is still there */
	zevpn_interface_ends(ifp, false);

	if (if_is_up(ifp)) {
		UNSET_FLAG(ifp->flags, LINK_IS_UP_FLAGS);
		if_down(ifp);
	}

	if (IS_ZEBRA_IF_BOND(ifp))
		zebra_l2if_update_bond(ifp, false);
	if (IS_ZEBRA_IF_BOND_SLAVE(ifp))
		zebra_l2if_update_bond_slave(ifp, IFINDEX_INTERNAL, false);
	/* Special handling for bridge or VxLAN interfaces. */
	if (IS_ZEBRA_IF_BRIDGE(ifp))
		zebra_l2_bridge_del(ifp);
	else if (IS_ZEBRA_IF_VXLAN(ifp))
		zebra_l2_vxlanif_del(ifp);

	if_loses_device(&ifp, renamed);
}

/* The device is gone from the kernel: a VRF goes with its own. */
static void zebra_if_device_deleted(struct interface *ifp)
{
	struct vrf *vrf = IS_ZEBRA_IF_VRF(ifp) ? ifp->vrf : NULL;

	zebra_if_device_gone(ifp, NULL);
	if (vrf)
		interface_vrf_change(DPLANE_OP_INTF_DELETE, vrf, 0, NULL, 0);
}

/*
 * The kernel has deleted the device. Its rows are gone too, and with them the
 * hosts on it. The messages about the rows can be behind this one: they wait
 * while a table is read, those about devices do not, and none of them finds the
 * device any more. ifp is NULL if zebra has none: another device got the name
 * before the end of this one was told, then the hosts are known by its index.
 */
static void zebra_if_device_rows_end(struct interface *ifp, ifindex_t ifindex)
{
	if (!ifp) {
		zebra_evpn_index_deleted(ifindex);
	} else if (ifp->info) {
		zebra_evpn_mac_port_deleted(ifp->info);
		zneigh_svi_deleted(ifp);
	}
}

/*
 * A link message has the interface in another VRF than zebra. True: it is there now, and
 * all else the message says is still to be applied. A VRF's own device goes nowhere.
 */
static bool zebra_if_dplane_vrf_change(struct zebra_dplane_ctx *ctx, struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;
	vrf_id_t vrf_id = dplane_ctx_get_ifp_vrf_id(ctx);
	bool settled;

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("RTM_NEWLINK vrf-change for %s(%u) vrf_id %u -> %u", ifp->name,
			   ifp->ifindex, ifp->vrf->vrf_id, vrf_id);

	frrtrace(4, frr_zebra, if_dplane_ifp_handling_vrf_change, ifp->name, ifp->ifindex,
		 ifp->vrf->vrf_id, vrf_id);

	/* one that goes up or down in the message as well says so behind the move */
	settled = CHECK_FLAG(dplane_ctx_get_ifp_flags(ctx), LINK_IS_UP_FLAGS) ==
			  CHECK_FLAG(ifp->flags, LINK_IS_UP_FLAGS) &&
		  (!dplane_ctx_get_ifp_protodown_set(ctx) ||
		   dplane_ctx_get_ifp_protodown(ctx) == !!ZEBRA_IF_IS_PROTODOWN(zif));

	if_handle_vrf_change(ifp, vrf_id, settled);
	if (settled)
		zebra_if_usable_from_now(ifp);
	return ifp->vrf->vrf_id == vrf_id;
}

/*
 * A link message at the interface it names, the record of the device has it
 * already. An interface with a device has the index of the message, see
 * zebra_if_dplane_ifp_named().
 */
static void zebra_if_dplane_ifp_apply(struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op = dplane_ctx_get_op(ctx);
	const char *name = dplane_ctx_get_ifname(ctx);
	ifindex_t ifindex = dplane_ctx_get_ifindex(ctx);
	ifindex_t bond_ifindex = dplane_ctx_get_ifp_bond_ifindex(ctx);
	enum zebra_iftype zif_type = dplane_ctx_get_ifp_zif_type(ctx);
	struct interface *ifp;
	struct zebra_ns *zns = zebra_ns_get();

	if (op == DPLANE_OP_INTF_DELETE) {
		/* Delete interface notification from kernel */
		ifp = if_lookup_by_index_per_ns(zns, ifindex);
		zebra_if_device_rows_end(ifp, ifindex);
		if (ifp == NULL) {
			if (IS_ZEBRA_DEBUG_EVENT)
				zlog_debug(
					"Delete LINK received for unknown interface %s(%u)",
					name, ifindex);
			return;
		}

		frrtrace(3, frr_zebra, if_dplane_ifp_handling, name, ifindex, 0);

		if (IS_ZEBRA_IF_VRF(ifp))
			frrtrace(4, frr_zebra, if_vrf_change, ifindex, name,
				 ifp->vrf->data.l.table_id, 0);
		zebra_if_device_deleted(ifp);
	} else {
		ifindex_t master_ifindex, bridge_ifindex, link_ifindex;
		vrf_id_t vrf_id = dplane_ctx_get_ifp_vrf_id(ctx);
		enum zebra_slave_iftype zif_slave_type;
		uint8_t bypass;
		uint64_t flags;
		uint32_t mtu;
		struct zebra_if *zif;
		bool protodown, protodown_set, speed_set, moves;
		uint32_t rc_bitfield, speed;
		uint8_t old_hw_addr[INTERFACE_HWADDR_MAX];
		char *desc;
		uint8_t family;
		uint64_t change_flags;
		uint32_t cchanges;

		/* If VRF, create or update the VRF structure itself. */
		if (zif_type == ZEBRA_IF_VRF) {
			uint32_t tableid = dplane_ctx_get_ifp_table_id(ctx);

			frrtrace(4, frr_zebra, if_vrf_change, ifindex, name, tableid, 1);
			interface_vrf_change(op, NULL, vrf_id, name, tableid);
		}

		master_ifindex = dplane_ctx_get_ifp_master_ifindex(ctx);
		zif_slave_type = dplane_ctx_get_ifp_zif_slave_type(ctx);
		bridge_ifindex = dplane_ctx_get_ifp_bridge_ifindex(ctx);
		bond_ifindex = dplane_ctx_get_ifp_bond_ifindex(ctx);
		bypass = dplane_ctx_get_ifp_bypass(ctx);
		flags = dplane_ctx_get_ifp_flags(ctx);
		mtu = dplane_ctx_get_ifp_mtu(ctx);
		link_ifindex = dplane_ctx_get_ifp_link_ifindex(ctx);
		protodown_set = dplane_ctx_get_ifp_protodown_set(ctx);
		protodown = dplane_ctx_get_ifp_protodown(ctx);
		rc_bitfield = dplane_ctx_get_ifp_rc_bitfield(ctx);
		desc = dplane_ctx_get_ifp_desc(ctx);
		family = dplane_ctx_get_ifp_family(ctx);
		change_flags = dplane_ctx_get_ifp_change_flags(ctx);
		cchanges = dplane_ctx_get_intf_carrier_changes(ctx);
		speed_set = dplane_ctx_get_ifp_speed_set(ctx);
		speed = dplane_ctx_get_ifp_speed(ctx);

#ifndef AF_BRIDGE
		/*
		 * Work around to make free bsd happy at the moment
		 */
#define AF_BRIDGE 7
#endif
		if (family == AF_BRIDGE)
			return interface_bridge_handling(ctx,
							 if_lookup_by_index_per_ns(zns, ifindex),
							 zif_type);

		ifp = if_lookup_by_name_per_ns(zns, name);
		moves = ifp && ifp->vrf->vrf_id != vrf_id;
		if (ifp == NULL ||
		    !CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE)) {
			/* Add interface notification from kernel */
			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug("RTM_NEWLINK ADD for %s(%u) vrf_id %u type %d sl_type %d master %u flags 0x%llx",
					   name, ifindex, vrf_id, zif_type, zif_slave_type,
					   master_ifindex, (unsigned long long)flags);

			frrtrace(8, frr_zebra, if_dplane_ifp_handling_new, name, ifindex, vrf_id,
				 zif_type, zif_slave_type, master_ifindex, flags, 0);

			if (ifp == NULL) {
				/* unknown interface */
				ifp = if_get_by_name(name, vrf_id, NULL);
			} else {
				/* pre-configured interface, learnt now */
				if (ifp->vrf->vrf_id != vrf_id)
					if_update_to_new_vrf(ifp, vrf_id);
			}

			zif = ifp->info;

			/* Update interface information. */
			if_set_index(ifp, ifindex);
			ifp->flags = flags;
			ifp->ll_type = dplane_ctx_get_ifp_zltype(ctx);
			if_update_state_mtu(ifp, mtu);
			if_update_state_mtu6(ifp, mtu);
			if_update_state_metric(ifp, 0);
			if (!speed_set) {
				speed = 0;
				/* Query initial speed if not provided by dplane */
				dplane_intf_speed_get(ifp);

				/*
				 * Some platforms are telling us that the interface is
				 * up and ready to go.  When we check the speed we
				 * sometimes get the wrong value.  Wait a couple
				 * of seconds and ask again.  Hopefully it's all settled
				 * down upon startup.
				 */
				zif->speed_update_count = 0;
				zif->speed_checked = 0;
				zebra_if_schedule_speed_update(zif, 15);
			} else
				zif->speed_checked++;
			if_update_state_speed(ifp, speed);
			ifp->ptm_status = ZEBRA_PTM_STATUS_UNKNOWN;
			ifp->txqlen = dplane_ctx_get_intf_txqlen(ctx);

			/* Set interface type */
			zebra_if_set_ziftype(ifp, zif_type, zif_slave_type);
			if (IS_ZEBRA_IF_VRF(ifp))
				SET_FLAG(ifp->status,
					 ZEBRA_INTERFACE_VRF_LOOPBACK);

			/* Update link. */
			zebra_if_update_link(ifp, link_ifindex);

			interface_update_hw_addr(ctx, ifp);

			/* Update interface type */
			ifp->zif_type = zif_type;

			/* Inform clients. */
			if_add_update(ifp);

			/*
			 * Extract and save L2 interface information, take
			 * additional actions.
			 */
			interface_update_l2info(ctx, ifp, zif_type, 1);
			if (IS_ZEBRA_IF_BOND(ifp))
				zebra_l2if_update_bond(ifp, true);
			if (IS_ZEBRA_IF_BRIDGE_SLAVE(ifp))
				zebra_l2if_update_bridge_slave(ifp, bridge_ifindex);
			else if (IS_ZEBRA_IF_BOND_SLAVE(ifp))
				zebra_l2if_update_bond_slave(ifp, bond_ifindex,
							     !!bypass);

			if (protodown_set) {
				interface_if_protodown(ifp, protodown,
						       rc_bitfield);
				/* Track kernel protodown state */
				if (protodown)
					SET_FLAG(zif->flags, ZIF_FLAG_KERNEL_PROTODOWN_SET);
				else
					UNSET_FLAG(zif->flags, ZIF_FLAG_KERNEL_PROTODOWN_SET);
			}
			if (IS_ZEBRA_IF_BRIDGE(ifp)) {
				if (IS_ZEBRA_DEBUG_KERNEL)
					zlog_debug(
						"RTM_NEWLINK ADD for %s(%u), vlan-aware %d",
						name, ifp->ifindex,
						IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(
							zif));
			}
			if_tell(ifp, ZIF_TELL_SETTLED, true);
			/* behind that: what is written now is a state to come */
			if_apply_config(ifp);
			zebra_if_usable_from_now(ifp);
		} else if (!moves || zebra_if_dplane_vrf_change(ctx, ifp)) {
			/* a device that is in another VRF now has news besides that */
			bool was_bridge_slave, was_bond_slave;

			zif = ifp->info;

			/* Interface update. */
			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug("RTM_NEWLINK update for %s(%u) sl_type %d master %u flags 0x%llx",
					   name, ifp->ifindex, zif_slave_type, master_ifindex,
					   (unsigned long long)flags);

			frrtrace(8, frr_zebra, if_dplane_ifp_handling_new, name, ifindex, vrf_id,
				 zif_type, zif_slave_type, master_ifindex, flags, 1);

			/*
			 * Interface promiscuity changes trigger spurious routing updates on HBN
			 * uplink interfaces, causing route flushes and traffic disruption.
			 *
			 * Check if only promiscuity flag changed (from netlink change mask)
			 */
			if (change_flags == IFF_PROMISC && !moves) {
				ifp->flags = flags;
				/* Flags updated above, skip routing notifications */
				if (IS_ZEBRA_DEBUG_KERNEL)
					zlog_debug("%s: PROMISC-only update for %s(%u), no routing notification",
						   __func__, name, ifp->ifindex);
				return;
			}

			if_update_state_mtu(ifp, mtu);
			if_update_state_mtu6(ifp, mtu);
			if_update_state_metric(ifp, 0);
			if (speed_set) {
				zif->speed_checked++;
				if_update_state_speed(ifp, speed);
			}
			ifp->txqlen = dplane_ctx_get_intf_txqlen(ctx);

			/*
			 * Update interface type - NOTE: Only slave_type can
			 * change.
			 */
			was_bridge_slave = IS_ZEBRA_IF_BRIDGE_SLAVE(ifp);
			was_bond_slave = IS_ZEBRA_IF_BOND_SLAVE(ifp);
			zebra_if_set_ziftype(ifp, zif_type, zif_slave_type);

			memcpy(old_hw_addr, ifp->hw_addr, INTERFACE_HWADDR_MAX);

			/* Update link. */
			zebra_if_update_link(ifp, link_ifindex);

			ifp->ll_type = dplane_ctx_get_ifp_zltype(ctx);
			interface_update_hw_addr(ctx, ifp);

			/* Update interface type */
			ifp->zif_type = zif_type;

			/* Detect kernel protodown transition from set to cleared */
			bool kernel_pd_was_set;
			bool kernel_pd_cleared = false;

			kernel_pd_was_set = CHECK_FLAG(zif->flags, ZIF_FLAG_KERNEL_PROTODOWN_SET);

			if (protodown_set) {
				interface_if_protodown(ifp, protodown,
						       rc_bitfield);
				/* Track kernel protodown state and detect transition */
				if (protodown)
					SET_FLAG(zif->flags, ZIF_FLAG_KERNEL_PROTODOWN_SET);
				else {
					if (kernel_pd_was_set)
						kernel_pd_cleared = true;
					UNSET_FLAG(zif->flags, ZIF_FLAG_KERNEL_PROTODOWN_SET);
				}
			}

			if (if_is_no_ptm_operative(ifp)) {
				bool is_up = if_is_operative(ifp);

				ifp->flags = flags;
				if (!if_is_no_ptm_operative(ifp) ||
				    CHECK_FLAG(zif->flags,
					       ZIF_FLAG_PROTODOWN)) {
					if (IS_ZEBRA_DEBUG_KERNEL)
						zlog_debug(
							"Intf %s(%u) has gone DOWN",
							name, ifp->ifindex);
					frrtrace(3, frr_zebra, if_dplane_ifp_handling, name,
						 ifp->ifindex, 1);
					if_down(ifp);
				} else if (if_is_operative(ifp)) {
					bool mac_updated = false;

					/*
					 * Must notify client daemons of new
					 * interface status.
					 */
					if (IS_ZEBRA_DEBUG_KERNEL)
						zlog_debug("Intf %s(%u) PTM up, notifying clients is_up:%d pd_cleared:%d",
							   name, ifp->ifindex, is_up,
							   kernel_pd_cleared);
					frrtrace(3, frr_zebra, if_dplane_ifp_handling, name,
						 ifp->ifindex, 2);
					if_up_users(ifp, kernel_pd_cleared || !is_up);

					/*
					 * Update EVPN VNI when SVI MAC change
					 */
					if (memcmp(old_hw_addr, ifp->hw_addr,
						   INTERFACE_HWADDR_MAX)) {
						mac_updated = true;
						/* IRB sets find their device by MAC */
						zebra_evpn_adv_schedule_if(ifp);
					}
					if (IS_ZEBRA_IF_VLAN(ifp) &&
					    mac_updated) {
						struct interface *link_if;

						link_if = if_lookup_by_index_per_ns(zns,
										    link_ifindex);
						if (link_if)
							zebra_vxlan_svi_up(ifp);
					} else if (mac_updated &&
						   IS_ZEBRA_IF_BRIDGE(ifp)) {
						zlog_debug(
							"Intf %s(%u) bridge changed MAC address",
							name, ifp->ifindex);
						frrtrace(3, frr_zebra, if_dplane_ifp_handling,
							 name, ifp->ifindex, 3);
					}
				} else {
					/* PTM has it down: the rest of the message is news */
					zebra_interface_state_update(ifp);
				}
			} else {
				ifp->flags = flags;
				if (if_is_operative(ifp) &&
				    !CHECK_FLAG(zif->flags,
						ZIF_FLAG_PROTODOWN)) {
					if (IS_ZEBRA_DEBUG_KERNEL)
						zlog_debug(
							"Intf %s(%u) has come UP",
							name, ifp->ifindex);
					frrtrace(3, frr_zebra, if_dplane_ifp_handling, name,
						 ifp->ifindex, 4);
					if_up(ifp, true);
				} else {
					if (IS_ZEBRA_DEBUG_KERNEL)
						zlog_debug(
							"Intf %s(%u) has gone DOWN",
							name, ifp->ifindex);
					frrtrace(3, frr_zebra, if_dplane_ifp_handling, name,
						 ifp->ifindex, 5);
					if_down(ifp);
				}
			}

			/*
			 * Extract and save L2 interface information, take
			 * additional actions.
			 */
			interface_update_l2info(ctx, ifp, zif_type, 0);
			if (IS_ZEBRA_IF_BOND(ifp))
				zebra_l2if_update_bond(ifp, true);
			/* a message can say that it went from the one into the other */
			if (IS_ZEBRA_IF_BRIDGE_SLAVE(ifp) || was_bridge_slave)
				zebra_l2if_update_bridge_slave(ifp, bridge_ifindex);
			if (IS_ZEBRA_IF_BOND_SLAVE(ifp) || was_bond_slave)
				zebra_l2if_update_bond_slave(ifp, bond_ifindex,
							     !!bypass);
			if (IS_ZEBRA_IF_BRIDGE(ifp)) {
				if (IS_ZEBRA_DEBUG_KERNEL)
					zlog_debug(
						"RTM_NEWLINK update for %s(%u), vlan-aware %d",
						name, ifp->ifindex,
						IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(
							zif));
			}
		}

		zif = ifp->info;
		if (zif) {
			XFREE(MTYPE_ZIF_DESC, zif->desc);
			if (desc[0])
				zif->desc = XSTRDUP(MTYPE_ZIF_DESC, desc);

			zif->carrier_changes = cchanges;
		}
	}
}

/* What the kernel has on a device and does not say again when it is renamed */
struct if_kept {
	struct if_connected_head addresses[1];
	/* those of a port with EVPN's VLANs, the table of a single VXLAN device */
	bitfield_t vlans;
	struct hash *vnis;
	/* the VLAN of a VXLAN device with one VNI */
	vlanid_t access_vlan;
};

static void if_kept_vni(struct hash_bucket *bucket, void *arg)
{
	(void)hash_get(arg, bucket->data, zebra_vxlan_vni_alloc);
}

/* ifp still has all of it */
static void if_kept_take(struct if_kept *kept, const struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	const struct connected *ifc;
	struct connected *copy;

	memset(kept, 0, sizeof(*kept));
	if_connected_init(kept->addresses);
	frr_each (if_connected_const, ifp->connected, ifc) {
		if (!CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL))
			continue;
		copy = connected_new();
		copy->flags = ifc->flags;
		copy->metric = ifc->metric;
		copy->address = prefix_new();
		prefix_copy(copy->address, ifc->address);
		if (ifc->destination) {
			copy->destination = prefix_new();
			prefix_copy(copy->destination, ifc->destination);
		}
		if (ifc->label)
			copy->label = XSTRDUP(MTYPE_CONNECTED_LABEL, ifc->label);
		if_connected_add_tail(kept->addresses, copy);
	}

	if (bf_is_inited(zif->vlan_bitmap))
		kept->vlans = bf_copy(zif->vlan_bitmap);
	if (IS_ZEBRA_VXLAN_IF_SVD(zif) && zif->l2info.vxl.vni_info.vni_table) {
		kept->vnis = zebra_vxlan_vni_table_create();
		hash_iterate(zif->l2info.vxl.vni_info.vni_table, if_kept_vni, kept->vnis);
	} else if (IS_ZEBRA_VXLAN_IF_VNI(zif))
		kept->access_vlan = zif->l2info.vxl.vni_info.vni.access_vlan;
}

/* ifp has the device now, and its bridge */
static void if_kept_give(struct if_kept *kept, struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;
	const struct prefix *dest;
	struct connected *ifc;
	bitfield_t none;

	while ((ifc = if_connected_pop(kept->addresses))) {
		dest = ifc->destination;
		if (ifc->address->family == AF_INET)
			connected_add_ipv4(ifp, ifc->flags, &ifc->address->u.prefix4,
					   dest ? dest->prefixlen : ifc->address->prefixlen,
					   dest ? &dest->u.prefix4 : NULL, ifc->label, ifc->metric);
		else
			connected_add_ipv6(ifp, ifc->flags, &ifc->address->u.prefix6,
					   dest ? &dest->u.prefix6 : NULL, ifc->address->prefixlen,
					   ifc->label, ifc->metric);
		connected_free(&ifc);
	}
	if_connected_fini(kept->addresses);

	if (bf_is_inited(kept->vlans)) {
		zebra_evpn_if_init(zif);
		if (bf_is_inited(zif->vlan_bitmap)) {
			none = zif->vlan_bitmap;
			zif->vlan_bitmap = kept->vlans;
			zebra_vlan_mbr_re_eval(ifp, none);
			bf_free(none);
		} else
			bf_free(kept->vlans);
	}
	if (IS_ZEBRA_VXLAN_IF_SVD(zif) && kept->vnis)
		zebra_vxlan_if_vni_table_add_update(ifp, kept->vnis);
	else if (kept->vnis)
		zebra_vxlan_vni_table_destroy(kept->vnis);
	if (IS_ZEBRA_VXLAN_IF_VNI(zif))
		zebra_l2_vxlanif_update_access_vlan(ifp, kept->access_vlan);
}

/*
 * The nexthops over the device know it by its index alone, and the kernel
 * dropped none of them: they go on with the interface of the new name.
 */
static void if_nexthops_move(struct interface *from, struct interface *to)
{
	struct zebra_if *from_zif = from->info, *to_zif = to->info;
	struct nhg_connected *dep;

	while ((dep = nhg_connected_tree_pop(&from_zif->nhg_dependents))) {
		dep->nhe->ifp = to;
		nhg_connected_tree_add(&to_zif->nhg_dependents, dep);
	}
	to_zif->ipv4_dead = from_zif->ipv4_dead;
}

/*
 * The device of ifp has the name of the message now. A setting belongs to a
 * name, so this is another interface: for all who use the device it goes down
 * under the old name and is gone, comes under the new one, and goes up there
 * when it is up. In the kernel it was never away, and only the new name is
 * told: what it has besides stays with it. When the message says as well that
 * it is down, it goes down under the new name with all of that.
 */
static void zebra_if_device_renamed(struct zebra_dplane_ctx *ctx, struct interface *ifp)
{
	const char *name = dplane_ctx_get_ifname(ctx);
	uint64_t flags = dplane_ctx_get_ifp_flags(ctx);
	struct zebra_ns *zns = zebra_ns_get();
	struct zebra_if *zif = ifp->info;
	struct if_kept kept;
	struct interface *renamed;
	bool was_up = if_is_up(ifp);

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("interface index %d was renamed from %s to %s", ifp->ifindex, ifp->name,
			   name);

	renamed = if_get_by_name(name, dplane_ctx_get_ifp_vrf_id(ctx), NULL);
	if_kept_take(&kept, ifp);
	if_nexthops_move(ifp, renamed);
	if (was_up) {
		UNSET_FLAG(ifp->flags, LINK_IS_UP_FLAGS);
		if_down_users(ifp);
	}
	/* the segment on it ends while the index is known: the device is told */
	zebra_evpn_if_renamed(zif);
	zebra_if_device_gone(ifp, renamed);

	dplane_ctx_set_ifp_change_flags(ctx, 0);
	dplane_ctx_set_ifp_flags(ctx, flags & ~(uint64_t)LINK_IS_UP_FLAGS);
	zebra_if_dplane_ifp_apply(ctx);
	if_kept_give(&kept, renamed);
	/* those whose link is the device */
	zebra_if_update_all_links(zns);

	/* up, or down with what came along from the old name, as with any other message */
	dplane_ctx_set_ifp_flags(ctx, flags);
	if (was_up || CHECK_FLAG(flags, IFF_UP))
		zebra_if_dplane_ifp_apply(ctx);

	/* the hosts behind a port are the new name's */
	zif = renamed->info;
	if (zebra_evpn_on() && IS_ZEBRA_IF_BRIDGE_SLAVE(renamed) && zif->brslave_info.br_if &&
	    !IS_ZEBRA_IF_VXLAN(renamed))
		zfdb_read_hosts(zif->brslave_info.br_if, 0);
}

/*
 * Another device has the name of ifp. Whether that of ifp is deleted or has a
 * new name as well is not said yet: the hosts behind a port stay until its own
 * end is told, and are read anew, for the interface it may have then. An address
 * on an SVI goes with the interface, and the look that finds the SVI under its
 * new name reads its neighbors.
 */
static void zebra_if_name_taken(struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	struct interface *br_if = zif && !IS_ZEBRA_IF_VXLAN(ifp) ? zif->brslave_info.br_if : NULL;

	zebra_if_device_deleted(ifp);
	if (br_if && zebra_evpn_on())
		zfdb_read_hosts(br_if, 0);
}

/*
 * A link message has an index and a name, and the index is the device: it has
 * one name, and a name has one device. What zebra has otherwise ends here, in
 * front of everything that looks at the interface.
 */
static void zebra_if_dplane_ifp_named(struct zebra_dplane_ctx *ctx)
{
	struct zebra_ns *zns = zebra_ns_get();
	const char *name = dplane_ctx_get_ifname(ctx);
	struct interface *known, *named;

	if (dplane_ctx_get_op(ctx) == DPLANE_OP_INTF_DELETE ||
	    dplane_ctx_get_ifp_family(ctx) == AF_BRIDGE) {
		zebra_if_dplane_ifp_apply(ctx);
		return;
	}

	named = if_lookup_by_name_per_ns(zns, name);
	if (named && CHECK_FLAG(named->status, ZEBRA_INTERFACE_ACTIVE) &&
	    named->ifindex != dplane_ctx_get_ifindex(ctx))
		zebra_if_name_taken(named);

	known = if_lookup_by_index_per_ns(zns, dplane_ctx_get_ifindex(ctx));
	if (known && strcmp(known->name, name))
		zebra_if_device_renamed(ctx, known);
	else
		zebra_if_dplane_ifp_apply(ctx);
}

/*
 * A record that says which VNIs the kernel carries was made, changed or
 * ended: that of a VXLAN device, or of a bridge, which its ports wait for.
 */
static bool zebra_if_carries_vnis(const struct zevpn_dev_intake *dev)
{
	bool was = dev->had_record &&
		   (dev->before.kind == ZEBRA_IF_VXLAN || dev->before.kind == ZEBRA_IF_BRIDGE);
	bool is = dev->has_record &&
		  (dev->after.kind == ZEBRA_IF_VXLAN || dev->after.kind == ZEBRA_IF_BRIDGE);

	return (was || is) && (dev->changes || dev->had_record != dev->has_record);
}

/*
 * Every queued link message passes the device-record intake here first,
 * before any exit that needs the interface's name. This is the one writer
 * of the device records: code added to this function goes below the intake.
 */
static void zebra_if_dplane_ifp_handling(struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op = dplane_ctx_get_op(ctx);
	const char *name = dplane_ctx_get_ifname(ctx);
	ifindex_t ifindex = dplane_ctx_get_ifindex(ctx);
	struct zevpn_if_facts before;
	struct zevpn_dev_intake dev;

	if (IS_ZEBRA_DEBUG_DPLANE)
		zlog_debug("%s for %s(%u)", dplane_op2str(op), name, ifindex);

	/* the record of the device by its index, before anything looks up a name */
	dev = zevpn_dev_intake(ctx);
	if (IS_ZEBRA_DEBUG_DPLANE)
		zlog_debug("device record %s(%u): %s, changes 0x%x, incarnation %" PRId64
			   " to %" PRId64,
			   name, ifindex, zevpn_dev_class_name(dev.dev_class), dev.changes,
			   dev.had_record ? dev.before.incarnation : 0,
			   dev.has_record ? dev.after.incarnation : 0);

	if (zebra_if_carries_vnis(&dev))
		zevpn_undeclared_bell();

	before = zevpn_if_facts_of(ifindex);
	zebra_if_dplane_ifp_named(ctx);
	/* the kernel tells of a bridge for each of its ports, most messages change nothing */
	zevpn_message_applied(&before, &dev);

	/* whatever it says of the device, it can be about its protodown too */
	if (op != DPLANE_OP_INTF_DELETE && dplane_ctx_get_ifp_family(ctx) != AF_BRIDGE) {
		const struct zebra_pd_event ev = { .type = ZEBRA_PD_EV_LINK };
		struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex);

		if (ifp && ifp->info) {
			if_pd_event(ifp, &ev);
			zebra_evpn_es_conf_closes(ifp);
			zebra_if_admin_event(ifp, ZEBRA_ADMIN_EV_LINK);
		}
	}

	zvown_link_told(ifindex);
	if (op != DPLANE_OP_INTF_DELETE && dplane_ctx_get_ifp_family(ctx) != AF_BRIDGE)
		zvown_hold_told(ctx);

	/* whose MAC the device has, by what all of the message left */
	zevpn_own_look(ifindex);
	zevpn_look_due();
}

void zebra_if_dplane_result(struct zebra_dplane_ctx *ctx)
{
	struct interface *ifp;
	enum dplane_op_e op;
	enum zebra_dplane_result dp_res;
	ifindex_t ifindex;

	dp_res = dplane_ctx_get_status(ctx);
	op = dplane_ctx_get_op(ctx);
	ifindex = dplane_ctx_get_ifindex(ctx);

	if (IS_ZEBRA_DEBUG_DPLANE_DETAIL || IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("Intf dplane ctx %p, op %s, ifindex (%u), result %s",
			   ctx, dplane_op2str(op), ifindex,
			   dplane_res2str(dp_res));

	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex);

	frrtrace(3, frr_zebra, if_dplane_result, op, dp_res, ifp);

	if (op == DPLANE_OP_INTF_ADDR_ADD || op == DPLANE_OP_INTF_ADDR_DEL) {
		zebra_if_addr_update_ctx(ctx, ifp);
	} else if (op == DPLANE_OP_INTF_INSTALL ||
		   op == DPLANE_OP_INTF_UPDATE || op == DPLANE_OP_INTF_DELETE) {
		/*
		 * Queued from the dplane means it is something
		 * that we need to handle( create/delete the
		 * interface as needed )
		 */
		if (dp_res == ZEBRA_DPLANE_REQUEST_QUEUED) {
			zebra_if_dplane_ifp_handling(ctx);
			/* behind it the kind, the state and the bridge are known */
			zebra_evpn_es_conf_device(dplane_ctx_get_ifname(ctx));
		} else
			zebra_if_update_ctx(ctx, ifp);
	} else if (op == DPLANE_OP_INTF_NETCONFIG) {
		zebra_if_netconf_update_ctx(ctx, ifp, ifindex);
	} else if (op == DPLANE_OP_INTF_SPEED_GET) {
		zebra_if_speed_update_ctx(ctx, ifp);
	}
}

/* Dump if address information to vty. */
static void connected_dump_vty(struct vty *vty, json_object *json,
			       struct connected *connected)
{
	struct prefix *p;
	json_object *json_addr = NULL;

	/* Print interface address. */
	p = connected->address;

	if (json) {
		json_addr = json_object_new_object();
		json_object_array_add(json, json_addr);
		json_object_string_addf(json_addr, "address", "%pFX", p);
	} else {
		vty_out(vty, "  %s %pFX", prefix_family_str(p), p);
	}

	/* If there is destination address, print it. */
	if (CONNECTED_PEER(connected) && connected->destination) {
		if (json) {
			json_object_string_addf(json_addr, "peer", "%pFX",
						connected->destination);
		} else {
			vty_out(vty, " peer %pFX", connected->destination);
		}
	}

	if (json)
		json_object_boolean_add(
			json_addr, "secondary",
			CHECK_FLAG(connected->flags, ZEBRA_IFA_SECONDARY));
	else if (CHECK_FLAG(connected->flags, ZEBRA_IFA_SECONDARY))
		vty_out(vty, " secondary");

	if (json)
		json_object_boolean_add(json_addr, "noPrefixRoute",
					CHECK_FLAG(connected->flags, ZEBRA_IFA_NOPREFIXROUTE));
	else if (CHECK_FLAG(connected->flags, ZEBRA_IFA_NOPREFIXROUTE))
		vty_out(vty, " noprefixroute");

	if (json)
		json_object_boolean_add(
			json_addr, "unnumbered",
			CHECK_FLAG(connected->flags, ZEBRA_IFA_UNNUMBERED));
	else if (CHECK_FLAG(connected->flags, ZEBRA_IFA_UNNUMBERED))
		vty_out(vty, " unnumbered");

	if (json)
		json_object_boolean_add(json_addr, "tentative",
					CHECK_FLAG(connected->flags, ZEBRA_IFA_TENTATIVE));
	else if (CHECK_FLAG(connected->flags, ZEBRA_IFA_TENTATIVE))
		vty_out(vty, " tentative");

	if (json)
		json_object_boolean_add(json_addr, "dadFailed",
					CHECK_FLAG(connected->flags, ZEBRA_IFA_DADFAILED));
	else if (CHECK_FLAG(connected->flags, ZEBRA_IFA_DADFAILED))
		vty_out(vty, " DAD failed");

	if (connected->label) {
		if (json)
			json_object_string_add(json_addr, "label",
					       connected->label);
		else
			vty_out(vty, " %s", connected->label);
	}

	if (!json)
		vty_out(vty, "\n");
}

/* Dump interface neighbor address information to vty. */
static void nbr_connected_dump_vty(struct vty *vty, json_object *json,
				   struct nbr_connected *connected)
{
	struct prefix *p;
	char buf[PREFIX2STR_BUFFER];

	/* Print interface address. */
	p = connected->address;
	if (json)
		json_array_string_add(json, prefix2str(p, buf, sizeof(buf)));
	else
		vty_out(vty, "  %s %pFX\n", prefix_family_str(p), p);
}

static const char *
zebra_zifslavetype_2str(enum zebra_slave_iftype zif_slave_type)
{
	switch (zif_slave_type) {
	case ZEBRA_IF_SLAVE_BRIDGE:
		return "Bridge";
	case ZEBRA_IF_SLAVE_VRF:
		return "Vrf";
	case ZEBRA_IF_SLAVE_BOND:
		return "Bond";
	case ZEBRA_IF_SLAVE_OTHER:
		return "Other";
	case ZEBRA_IF_SLAVE_NONE:
		return "None";
	}
	return "None";
}

static const char *zebra_ziftype_2str(enum zebra_iftype zif_type)
{
	switch (zif_type) {
	case ZEBRA_IF_OTHER:
		return "Other";

	case ZEBRA_IF_BRIDGE:
		return "Bridge";

	case ZEBRA_IF_VLAN:
		return "Vlan";

	case ZEBRA_IF_VXLAN:
		return "Vxlan";

	case ZEBRA_IF_VRF:
		return "VRF";

	case ZEBRA_IF_VETH:
		return "VETH";

	case ZEBRA_IF_BOND:
		return "bond";

	case ZEBRA_IF_MACVLAN:
		return "macvlan";

	case ZEBRA_IF_GRE:
		return "GRE";

	case ZEBRA_IF_IP6GRE:
		return "IP6GRE";

	case ZEBRA_IF_GRETAP:
		return "GRETAP";

	case ZEBRA_IF_IP6GRETAP:
		return "IP6GRETAP";

	case ZEBRA_IF_DUMMY:
		return "dummy";

	default:
		return "Unknown";
	}
}

/* Interface's brief information print out to vty interface. */
static void ifs_dump_brief_vty(struct vty *vty, struct vrf *vrf)
{
	struct connected *connected;
	struct listnode *node;
	struct route_node *rn;
	struct zebra_if *zebra_if;
	struct prefix *p;
	struct interface *ifp;
	bool print_header = true;

	FOR_ALL_INTERFACES (vrf, ifp) {
		bool first_pfx_printed = false;

		if (print_header) {
			vty_out(vty, "%-16s%-8s%-16s%s\n", "Interface",
				"Status", "VRF", "Addresses");
			vty_out(vty, "%-16s%-8s%-16s%s\n", "---------",
				"------", "---", "---------");
			print_header = false; /* We have at least 1 iface */
		}
		zebra_if = ifp->info;

		vty_out(vty, "%-16s", ifp->name);

		if (if_is_up(ifp))
			vty_out(vty, "%-8s", "up");
		else
			vty_out(vty, "%-8s", "down");

		vty_out(vty, "%-16s", vrf->name);

		for (rn = route_top(zebra_if->ipv4_subnets); rn;
		     rn = route_next(rn)) {
			if (!rn->info)
				continue;
			uint32_t list_size = listcount((struct list *)rn->info);

			for (ALL_LIST_ELEMENTS_RO((struct list *)rn->info, node,
						  connected)) {
				if (!CHECK_FLAG(connected->flags,
						ZEBRA_IFA_SECONDARY)) {
					p = connected->address;
					if (first_pfx_printed) {
						/* padding to prepare row only
						 * for ip addr */
						vty_out(vty, "%-40s", "");
						if (list_size > 1)
							vty_out(vty, "+ ");
						vty_out(vty, "%pFX\n", p);
					} else {
						if (list_size > 1)
							vty_out(vty, "+ ");
						vty_out(vty, "%pFX\n", p);
					}
					first_pfx_printed = true;
					break;
				}
			}
		}

		uint32_t v6_list_size = 0;
		frr_each (if_connected, ifp->connected, connected) {
			if (CHECK_FLAG(connected->conf, ZEBRA_IFC_REAL)
				&& (connected->address->family == AF_INET6))
				v6_list_size++;
		}
		frr_each (if_connected, ifp->connected, connected) {
			if (!CHECK_FLAG(connected->flags, ZEBRA_IFA_SECONDARY) &&
			    (connected->address->family == AF_INET6)) {
				p = connected->address;
				if (first_pfx_printed) {
					vty_out(vty, "%-40s", "");
					if (v6_list_size > 1)
						vty_out(vty, "+ ");
					vty_out(vty, "%pFX\n", p);
				} else {
					if (v6_list_size > 1)
						vty_out(vty, "+ ");
					vty_out(vty, "%pFX\n", p);
				}
				first_pfx_printed = true;
				break;
			}
		}
		if (!first_pfx_printed)
			vty_out(vty, "\n");
	}
	vty_out(vty, "\n");
}

static void ifs_dump_brief_vty_json(json_object *json, struct vrf *vrf)
{
	struct connected *connected;
	struct interface *ifp;

	FOR_ALL_INTERFACES (vrf, ifp) {
		json_object *json_if;
		json_object *json_addrs;

		json_if = json_object_new_object();
		json_object_object_add(json, ifp->name, json_if);

		json_object_string_add(json_if, "status",
				       if_is_up(ifp) ? "up" : "down");
		json_object_string_add(json_if, "vrfName", vrf->name);

		json_addrs = json_object_new_array();
		json_object_object_add(json_if, "addresses", json_addrs);
		frr_each (if_connected, ifp->connected, connected) {
			if (!CHECK_FLAG(connected->flags, ZEBRA_IFA_SECONDARY)) {
				char buf[PREFIX2STR_BUFFER];

				json_array_string_add(
					json_addrs,
					prefix2str(connected->address, buf,
						   sizeof(buf)));
			}
		}
	}
}

/* The reasons that zebra has for the protodown, with that of a virtual router's device */
static uint32_t if_pd_reasons(const struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	bool down, so;

	if (zvown_hold(ifp->ifindex, &down, &so) && down)
		return zif->protodown_rc | ZEBRA_PROTODOWN_SERVICES;
	return zif->protodown_rc;
}

const char *zebra_protodown_rc_str(uint32_t protodown_rc, char *pd_buf,
				   uint32_t pd_buf_len)
{
	pd_buf[0] = '\0';
	size_t len;

	strlcat(pd_buf, "(", pd_buf_len);

	if (CHECK_FLAG(protodown_rc, ZEBRA_PROTODOWN_EXTERNAL))
		strlcat(pd_buf, "external,", pd_buf_len);

	if (CHECK_FLAG(protodown_rc, ZEBRA_PROTODOWN_SHARP))
		strlcat(pd_buf, "sharp,", pd_buf_len);

	if (CHECK_FLAG(protodown_rc, ZEBRA_PROTODOWN_SERVICES))
		strlcat(pd_buf, "services,", pd_buf_len);

	len = strnlen(pd_buf, pd_buf_len);

	/* Remove trailing comma */
	if (pd_buf[len - 1] == ',')
		pd_buf[len - 1] = '\0';

	strlcat(pd_buf, ")", pd_buf_len);

	return pd_buf;
}

/* Who wants the device down or up, whether the kernel does it, and since when zebra knows. */
static void if_pd_show(struct vty *vty, json_object *json, const struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	const struct zebra_pd *pd = &zif->pd;
	enum zebra_pd_want want = zebra_pd_want(pd, false);
	const char *dir = "down", *who = "nobody any more";
	char trouble[160] = "";
	int64_t ago = pd->read_at ? if_pd_now() - pd->read_at : 0;
	bool held, owned, down;

	owned = zvown_hold(ifp->ifindex, &down, &held);
	if (owned)
		want = down ? ZEBRA_PD_IN : ZEBRA_PD_OUT;
	if (want == ZEBRA_PD_NOBODY)
		return;
	if (want == ZEBRA_PD_OUT)
		dir = "up";
	else if (want == ZEBRA_PD_KEEP)
		dir = "as it is";
	if (owned || pd->set != ZEBRA_PD_SET_NONE)
		who = "frr-services";
	else if (pd->client[ZEBRA_PD_SHARP].ask != ZEBRA_PD_ASK_NONE)
		who = "sharpd";
	if (!owned) {
		held = pd->read_at &&
		       zebra_pd_as_wanted(want, &pd->reading, IS_ZEBRA_IF_MACVLAN(ifp));
		(void)zebra_if_pd_trouble(ifp, trouble, sizeof(trouble));
	}

	if (json) {
		json_object *o = json_object_new_object();

		json_object_string_add(o, "wanted", dir);
		json_object_string_add(o, "wantedBy", who);
		json_object_boolean_add(o, "asWanted", held);
		if (pd->read_at)
			json_object_int_add(o, "lastLookMsecs", ago);
		if (trouble[0])
			json_object_string_add(o, "trouble", trouble);
		json_object_object_add(json, "protodownWanted", o);
		return;
	}
	vty_out(vty, "  protodown wanted: %s by %s", dir, who);
	if (pd->read_at)
		vty_out(vty, ", %s %" PRId64 ".%03" PRId64 " s ago",
			held ? "seen so" : "last looked", ago / 1000, ago % 1000);
	vty_out(vty, "\n");
	if (trouble[0])
		vty_out(vty, "  protodown trouble: %s\n", trouble);
}

static inline bool if_is_protodown_applicable(struct interface *ifp)
{
	if (IS_ZEBRA_IF_BOND(ifp))
		return false;

	return true;
}

struct zebra_vxlan_vni_dump_ctx {
	struct vty *vty;
	json_object *json_if;
};

static void zebra_vxlan_if_vni_dump_vty(struct vty *vty, json_object *json_if,
					struct zebra_vxlan_vni *vni)
{
	json_object *json_vni;
	char vni_str[VNI_STR_LEN];

	if (vty) {
		vty_out(vty, "\n  VxLAN Id %u", vni->vni);
		if (vni->access_vlan)
			vty_out(vty, " Access VLAN Id %u", vni->access_vlan);

		if (vni->mcast_grp.s_addr != INADDR_ANY)
			vty_out(vty, "\n  Mcast Group %pI4", &vni->mcast_grp);
	} else if (json_if) {
		json_vni = json_object_new_object();
		snprintf(vni_str, sizeof(vni_str), "%u", vni->vni);
		if (vni->access_vlan)
			json_object_int_add(json_vni, "accessVlanId", vni->access_vlan);
		json_object_string_addf(json_vni, "mcastGroup", "%pI4", &vni->mcast_grp);
		json_object_object_add(json_if, vni_str, json_vni);
	}
}

static void zebra_vxlan_if_vni_hash_dump_vty(struct hash_bucket *bucket,
					     void *ctxt)
{
	struct zebra_vxlan_vni_dump_ctx *ctx = ctxt;
	struct zebra_vxlan_vni *vni;

	vni = (struct zebra_vxlan_vni *)bucket->data;
	zebra_vxlan_if_vni_dump_vty(ctx->vty, ctx->json_if, vni);
}

/* The name of the lower link that the record has, NULL: none, or one in another namespace */
static const char *zebra_vxlan_if_link_name(const struct zevpn_dev_record *record)
{
	const struct interface *ifp;

	if (!record || record->link_state != ZEVPN_LINK_INDEX)
		return NULL;
	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), record->link);
	return ifp ? ifp->name : "Unknown";
}

static void zebra_vxlan_if_dump_vty(struct vty *vty, struct zebra_if *zebra_if)
{
	const struct zevpn_dev_record *record = zevpn_dev_record_of(zebra_if->ifp->ifindex);
	const char *link = zebra_vxlan_if_link_name(record);
	struct zebra_vxlan_vni_info *vni_info = VNI_INFO_FROM_ZEBRA_IF(zebra_if);

	if (record && record->facts.source_fact == ZEVPN_FACT_VALUE)
		vty_out(vty, "  VTEP IP: %pIA", &record->facts.source);

	if (link)
		vty_out(vty, " Link Interface %s", link);

	if (IS_ZEBRA_VXLAN_IF_VNI(zebra_if)) {
		zebra_vxlan_if_vni_dump_vty(vty, NULL, &vni_info->vni);
	} else {
		struct zebra_vxlan_vni_dump_ctx ctx = { .vty = vty };

		hash_iterate(vni_info->vni_table, zebra_vxlan_if_vni_hash_dump_vty, &ctx);
	}

	vty_out(vty, "\n");
}

/* Interface's information print out to vty interface. */
static void if_dump_vty(struct vty *vty, struct interface *ifp)
{
	struct connected *connected;
	struct nbr_connected *nbr_connected;
	struct listnode *node;
	struct route_node *rn;
	struct zebra_if *zebra_if;
	char pd_buf[ZEBRA_PROTODOWN_RC_STR_LEN];

	zebra_if = ifp->info;

	vty_out(vty, "Interface %s is ", ifp->name);
	if (if_is_up(ifp)) {
		vty_out(vty, "up, line protocol ");

		if (CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_LINKDETECTION)) {
			if (if_is_running(ifp))
				vty_out(vty, "is up\n");
			else
				vty_out(vty, "is down\n");
		} else {
			vty_out(vty, "detection is disabled\n");
		}
	} else {
		vty_out(vty, "down\n");
	}

	vty_out(vty, "  Link ups:   %5u    last: %s\n", zebra_if->up_count,
		zebra_if->up_last[0] ? zebra_if->up_last : "(never)");
	vty_out(vty, "  Link downs: %5u    last: %s\n", zebra_if->down_count,
		zebra_if->down_last[0] ? zebra_if->down_last : "(never)");
	vty_out(vty, "  Total Carrier Changes: %u\n", zebra_if->carrier_changes);

	zebra_ptm_show_status(vty, NULL, ifp);

	vty_out(vty, "  vrf: %s\n", ifp->vrf->name);

	if (ifp->desc)
		vty_out(vty, "  Description: %s\n", ifp->desc);
	if (zebra_if->desc)
		vty_out(vty, "  OS Description: %s\n", zebra_if->desc);

	if (ifp->ifindex == IFINDEX_INTERNAL) {
		vty_out(vty, "  pseudo interface\n");
		return;
	} else if (!CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE)) {
		vty_out(vty, "  index %d inactive interface\n", ifp->ifindex);
		return;
	}

	vty_out(vty, "  index %d metric %d mtu %d speed %u txqlen %u",
		ifp->ifindex, ifp->metric, ifp->mtu, ifp->speed, ifp->txqlen);
	if (ifp->mtu6 != ifp->mtu)
		vty_out(vty, "mtu6 %d ", ifp->mtu6);
	vty_out(vty, "\n  flags: %s\n", if_flag_dump(ifp->flags));

	vty_out(vty, "  MPLS %s %s\n", zebra_if->mpls ? "enabled" : "",
		if_zebra_data_state(zebra_if->multicast));

	if (zebra_if->linkdown)
		vty_out(vty, "  Ignore all v4 routes with linkdown\n");
	if (zebra_if->linkdownv6)
		vty_out(vty, "  Ignore all v6 routes with linkdown\n");

	if (zebra_if->v4mcast_on)
		vty_out(vty, "  v4 Multicast forwarding is on\n");
	if (zebra_if->v6mcast_on)
		vty_out(vty, "  v6 Multicast forwarding is on\n");

	vty_out(vty, "  Multicast config is %s\n", if_zebra_data_state(zebra_if->multicast));

	vty_out(vty, "  Shutdown config is %s\n", if_zebra_data_state(zebra_if->shutdown));
	if (CHECK_FLAG(zebra_if->rtadv.ra_configured, BGP_RA_CONFIGURED))
		vty_out(vty, "  BGP has configured RA\n");

	/* Hardware address. */
	vty_out(vty, "  Type: %s\n", if_link_type_str(ifp->ll_type));
	if (ifp->hw_addr_len != 0) {
		int i;

		vty_out(vty, "  HWaddr: ");
		for (i = 0; i < ifp->hw_addr_len; i++)
			vty_out(vty, "%s%02x", i == 0 ? "" : ":",
				ifp->hw_addr[i]);
		vty_out(vty, "\n");
	}

	/* Bandwidth in Mbps */
	if (ifp->bandwidth != 0) {
		vty_out(vty, "  bandwidth %u Mbps", ifp->bandwidth);
		vty_out(vty, "\n");
	}

	for (rn = route_top(zebra_if->ipv4_subnets); rn; rn = route_next(rn)) {
		if (!rn->info)
			continue;

		for (ALL_LIST_ELEMENTS_RO((struct list *)rn->info, node,
					  connected))
			connected_dump_vty(vty, NULL, connected);
	}

	frr_each (if_connected, ifp->connected, connected) {
		if (connected->address->family == AF_INET6)
			connected_dump_vty(vty, NULL, connected);
	}

	vty_out(vty, "  Interface Type %s\n",
		zebra_ziftype_2str(zebra_if->zif_type));
	vty_out(vty, "  Interface Slave Type %s\n",
		zebra_zifslavetype_2str(zebra_if->zif_slave_type));

	if (IS_ZEBRA_IF_BRIDGE(ifp)) {
		vty_out(vty, "  Bridge VLAN-aware: %s\n",
			IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(zebra_if) ? "yes" : "no");
	} else if (IS_ZEBRA_IF_VLAN(ifp)) {
		struct zebra_l2info_vlan *vlan_info;

		vlan_info = &zebra_if->l2info.vl;
		vty_out(vty, "  VLAN Id %u\n", vlan_info->vid);
	} else if (IS_ZEBRA_IF_VXLAN(ifp)) {
		zebra_vxlan_if_dump_vty(vty, zebra_if);
	} else if (IS_ZEBRA_IF_GRE(ifp) || IS_ZEBRA_IF_GRETAP(ifp) || IS_ZEBRA_IF_IP6GRE(ifp) ||
		   IS_ZEBRA_IF_IP6GRETAP(ifp)) {
		struct zebra_l2info_gre *gre_info;

		gre_info = &zebra_if->l2info.gre;
		if (IS_IPADDR_V4(&gre_info->vtep_ip) &&
		    gre_info->vtep_ip.ipaddr_v4.s_addr != INADDR_ANY) {
			vty_out(vty, "  VTEP IP: %pI4", &gre_info->vtep_ip.ipaddr_v4);
			if (IS_IPADDR_V4(&gre_info->vtep_ip_remote) &&
			    gre_info->vtep_ip_remote.ipaddr_v4.s_addr != INADDR_ANY)
				vty_out(vty, " , remote %pI4", &gre_info->vtep_ip_remote.ipaddr_v4);
			vty_out(vty, "\n");
		}
		if (IS_IPADDR_V6(&gre_info->vtep_ip) &&
		    IPV6_ADDR_CMP(&gre_info->vtep_ip.ipaddr_v6, &in6addr_any)) {
			vty_out(vty, "  VTEP IP: %pI6", &gre_info->vtep_ip.ipaddr_v6);
			if (IS_IPADDR_V6(&gre_info->vtep_ip_remote) &&
			    IPV6_ADDR_CMP(&gre_info->vtep_ip_remote.ipaddr_v6, &in6addr_any))
				vty_out(vty, " , remote %pI6", &gre_info->vtep_ip_remote.ipaddr_v6);
			vty_out(vty, "\n");
		}

		if (gre_info->encap_flags) {
			vty_out(vty, "  GRE encap flags ");
			vty_out(vty, "checksum %s, ",
				gre_info->encap_flags & ZEBRA_GRE_ENCAP_FLAGS_CSUM ? "on" : "off");
			vty_out(vty, "checksum ipv6 %s\n",
				gre_info->encap_flags & ZEBRA_GRE_ENCAP_FLAGS_CSUM6 ? "on" : "off");
		}

		if (gre_info->ifindex_link) {
			struct interface *nifp;

			nifp = if_lookup_by_index_per_ns(zebra_ns_get(), gre_info->ifindex_link);
			vty_out(vty, "  Link Interface %s\n",
				nifp == NULL ? "Unknown" :
				nifp->name);
		}
	}

	if (IS_ZEBRA_IF_BRIDGE_SLAVE(ifp)) {
		struct zebra_l2info_brslave *br_slave;

		br_slave = &zebra_if->brslave_info;
		if (br_slave->bridge_ifindex != IFINDEX_INTERNAL) {
			if (br_slave->br_if)
				vty_out(vty, "  Master interface: %s\n",
					br_slave->br_if->name);
			else
				vty_out(vty, "  Master ifindex: %u\n",
					br_slave->bridge_ifindex);
		}
	}

	if (IS_ZEBRA_IF_BOND_SLAVE(ifp)) {
		struct zebra_l2info_bondslave *bond_slave;

		bond_slave = &zebra_if->bondslave_info;
		if (bond_slave->bond_ifindex != IFINDEX_INTERNAL) {
			if (bond_slave->bond_if)
				vty_out(vty, "  Master interface: %s\n",
					bond_slave->bond_if->name);
			else
				vty_out(vty, "  Master ifindex: %u\n",
					bond_slave->bond_ifindex);
		}
	}

	if (zebra_if->flags & ZIF_FLAG_LACP_BYPASS)
		vty_out(vty, "  LACP bypass: on\n");

	zebra_evpn_if_es_print(vty, NULL, zebra_if);
	vty_out(vty, "  protodown: %s %s\n",
		(ZEBRA_IF_IS_PROTODOWN(zebra_if)) ? "on" : "off",
		if_is_protodown_applicable(ifp) ? "" : "(n/a)");
	if (if_pd_reasons(ifp))
		vty_out(vty, "  protodown reasons: %s\n",
			zebra_protodown_rc_str(if_pd_reasons(ifp), pd_buf, sizeof(pd_buf)));
	if_pd_show(vty, NULL, ifp);
	zebra_if_admin_show(vty, ifp);

	if (zebra_if->link_ifindex != IFINDEX_INTERNAL) {
		if (zebra_if->link)
			vty_out(vty, "  Parent interface: %s\n", zebra_if->link->name);
		else
			vty_out(vty, "  Parent ifindex: %d\n", zebra_if->link_ifindex);
	}

	if (HAS_LINK_PARAMS(ifp)) {
		int i;
		struct if_link_params *iflp = ifp->link_params;
		vty_out(vty, "  Traffic Engineering Link Parameters:\n");
		if (IS_PARAM_SET(iflp, LP_TE_METRIC))
			vty_out(vty, "    TE metric %u\n", iflp->te_metric);
		if (IS_PARAM_SET(iflp, LP_MAX_BW))
			vty_out(vty, "    Maximum Bandwidth %g (Byte/s)\n",
				iflp->max_bw);
		if (IS_PARAM_SET(iflp, LP_MAX_RSV_BW))
			vty_out(vty,
				"    Maximum Reservable Bandwidth %g (Byte/s)\n",
				iflp->max_rsv_bw);
		if (IS_PARAM_SET(iflp, LP_UNRSV_BW)) {
			vty_out(vty,
				"    Unreserved Bandwidth per Class Type in Byte/s:\n");
			for (i = 0; i < MAX_CLASS_TYPE; i += 2)
				vty_out(vty,
					"      [%d]: %g (Bytes/sec),\t[%d]: %g (Bytes/sec)\n",
					i, iflp->unrsv_bw[i], i + 1,
					iflp->unrsv_bw[i + 1]);
		}

		if (IS_PARAM_SET(iflp, LP_ADM_GRP))
			vty_out(vty, "    Administrative Group:%u\n",
				iflp->admin_grp);
		if (IS_PARAM_SET(iflp, LP_DELAY)) {
			vty_out(vty, "    Link Delay Average: %u (micro-sec.)",
				iflp->av_delay);
			if (IS_PARAM_SET(iflp, LP_MM_DELAY)) {
				vty_out(vty, " Min:  %u (micro-sec.)",
					iflp->min_delay);
				vty_out(vty, " Max:  %u (micro-sec.)",
					iflp->max_delay);
			}
			vty_out(vty, "\n");
		}
		if (IS_PARAM_SET(iflp, LP_DELAY_VAR))
			vty_out(vty,
				"    Link Delay Variation %u (micro-sec.)\n",
				iflp->delay_var);
		if (IS_PARAM_SET(iflp, LP_PKT_LOSS))
			vty_out(vty, "    Link Packet Loss %f (in %%)\n",
				(double)iflp->pkt_loss * LOSS_PRECISION);
		if (IS_PARAM_SET(iflp, LP_AVA_BW))
			vty_out(vty, "    Available Bandwidth %g (Byte/s)\n",
				iflp->ava_bw);
		if (IS_PARAM_SET(iflp, LP_RES_BW))
			vty_out(vty, "    Residual Bandwidth %g (Byte/s)\n",
				iflp->res_bw);
		if (IS_PARAM_SET(iflp, LP_USE_BW))
			vty_out(vty, "    Utilized Bandwidth %g (Byte/s)\n",
				iflp->use_bw);
		if (IS_PARAM_SET(iflp, LP_RMT_AS))
			vty_out(vty, "    Neighbor ASBR IP: %pI4 AS: %u \n",
				&iflp->rmt_ip, iflp->rmt_as);
	}

	hook_call(zebra_if_extra_info, vty, NULL, ifp);

	if (listhead(ifp->nbr_connected))
		vty_out(vty, "  Neighbor address(s):\n");
	for (ALL_LIST_ELEMENTS_RO(ifp->nbr_connected, node, nbr_connected))
		nbr_connected_dump_vty(vty, NULL, nbr_connected);

#ifdef HAVE_PROC_NET_DEV
	/* Statistics print out using proc file system. */
	vty_out(vty,
		"    %lu input packets (%lu multicast), %lu bytes, %lu dropped\n",
		ifp->stats.rx_packets, ifp->stats.rx_multicast,
		ifp->stats.rx_bytes, ifp->stats.rx_dropped);

	vty_out(vty,
		"    %lu input errors, %lu length, %lu overrun, %lu CRC, %lu frame\n",
		ifp->stats.rx_errors, ifp->stats.rx_length_errors,
		ifp->stats.rx_over_errors, ifp->stats.rx_crc_errors,
		ifp->stats.rx_frame_errors);

	vty_out(vty, "    %lu fifo, %lu missed\n", ifp->stats.rx_fifo_errors,
		ifp->stats.rx_missed_errors);

	vty_out(vty, "    %lu output packets, %lu bytes, %lu dropped\n",
		ifp->stats.tx_packets, ifp->stats.tx_bytes,
		ifp->stats.tx_dropped);

	vty_out(vty,
		"    %lu output errors, %lu aborted, %lu carrier, %lu fifo, %lu heartbeat\n",
		ifp->stats.tx_errors, ifp->stats.tx_aborted_errors,
		ifp->stats.tx_carrier_errors, ifp->stats.tx_fifo_errors,
		ifp->stats.tx_heartbeat_errors);

	vty_out(vty, "    %lu window, %lu collisions\n",
		ifp->stats.tx_window_errors, ifp->stats.collisions);
#endif /* HAVE_PROC_NET_DEV */
}

static void zebra_vxlan_if_dump_vty_json(json_object *json_if,
					 struct zebra_if *zebra_if)
{
	const struct zevpn_dev_record *record = zevpn_dev_record_of(zebra_if->ifp->ifindex);
	const char *link = zebra_vxlan_if_link_name(record);
	struct zebra_vxlan_vni_info *vni_info = VNI_INFO_FROM_ZEBRA_IF(zebra_if);
	json_object *json_vnis = NULL;

	if (record && record->facts.source_fact == ZEVPN_FACT_VALUE)
		json_object_string_addf(json_if, "vtepIp", "%pIA", &record->facts.source);

	if (link)
		json_object_string_add(json_if, "linkInterface", link);

	json_vnis = json_object_new_object();
	if (IS_ZEBRA_VXLAN_IF_VNI(zebra_if)) {
		zebra_vxlan_if_vni_dump_vty(NULL, json_vnis, &vni_info->vni);
	} else {
		struct zebra_vxlan_vni_dump_ctx ctx = { .json_if = json_vnis };

		hash_iterate(vni_info->vni_table, zebra_vxlan_if_vni_hash_dump_vty, &ctx);
	}

	json_object_object_add(json_if, "vxlanId", json_vnis);
}

static void if_dump_vty_json(struct vty *vty, struct interface *ifp,
			     json_object *json)
{
	struct connected *connected;
	struct nbr_connected *nbr_connected;
	struct listnode *node;
	struct route_node *rn;
	struct zebra_if *zebra_if;
	char pd_buf[ZEBRA_PROTODOWN_RC_STR_LEN];
	char buf[BUFSIZ];
	json_object *json_if;
	json_object *json_addrs;

	json_if = json_object_new_object();
	json_object_object_add(json, ifp->name, json_if);

	if (if_is_up(ifp)) {
		json_object_string_add(json_if, "administrativeStatus", "up");

		if (CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_LINKDETECTION)) {
			json_object_string_add(json_if, "operationalStatus",
					       if_is_running(ifp) ? "up"
								  : "down");
			json_object_boolean_add(json_if, "linkDetection", true);
		} else {
			json_object_boolean_add(json_if, "linkDetection",
						false);
		}
	} else {
		json_object_string_add(json_if, "administrativeStatus", "down");
	}

	zebra_if = ifp->info;

	json_object_int_add(json_if, "linkUps", zebra_if->up_count);
	json_object_int_add(json_if, "linkDowns", zebra_if->down_count);
	if (zebra_if->up_last[0])
		json_object_string_add(json_if, "lastLinkUp",
				       zebra_if->up_last);
	if (zebra_if->down_last[0])
		json_object_string_add(json_if, "lastLinkDown",
				       zebra_if->down_last);

	zebra_ptm_show_status(vty, json_if, ifp);

	json_object_string_add(json_if, "vrfName", ifp->vrf->name);

	if (ifp->desc)
		json_object_string_add(json_if, "description", ifp->desc);
	if (zebra_if->desc)
		json_object_string_add(json_if, "OsDescription",
				       zebra_if->desc);

	json_object_boolean_add(json_if, "mplsEnabled", zebra_if->mpls);
	json_object_boolean_add(json_if, "linkDown", zebra_if->linkdown);
	json_object_boolean_add(json_if, "linkDownV6", zebra_if->linkdownv6);
	json_object_boolean_add(json_if, "mcForwardingV4", zebra_if->v4mcast_on);
	json_object_boolean_add(json_if, "mcForwardingV6", zebra_if->v6mcast_on);
	json_object_boolean_add(json_if, "bgpRAConfigured",
				CHECK_FLAG(zebra_if->rtadv.ra_configured, BGP_RA_CONFIGURED));

	json_object_string_add(json_if, "multicastConfig", if_zebra_data_state(zebra_if->multicast));

	json_object_string_add(json_if, "shutdownConfig", if_zebra_data_state(zebra_if->shutdown));

	json_object_string_add(json_if, "mplsConfig", if_zebra_data_state(zebra_if->mpls_config));
	json_object_int_add(json_if, "speedChecked", zebra_if->speed_checked);


	if (ifp->ifindex == IFINDEX_INTERNAL) {
		json_object_boolean_add(json_if, "pseudoInterface", true);
		return;
	} else if (!CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE)) {
		json_object_int_add(json_if, "index", ifp->ifindex);
		return;
	}

	json_object_boolean_add(json_if, "pseudoInterface", false);
	json_object_int_add(json_if, "index", ifp->ifindex);
	json_object_int_add(json_if, "metric", ifp->metric);
	json_object_int_add(json_if, "mtu", ifp->mtu);
	if (ifp->mtu6 != ifp->mtu)
		json_object_int_add(json_if, "mtu6", ifp->mtu6);
	json_object_int_add(json_if, "speed", ifp->speed);
	json_object_int_add(json_if, "txqlen", ifp->txqlen);
	json_object_string_add(json_if, "flags", if_flag_dump(ifp->flags));

	/* Hardware address. */
	json_object_string_add(json_if, "type", if_link_type_str(ifp->ll_type));
	if (ifp->hw_addr_len != 0) {
		char hwbuf[BUFSIZ];

		hwbuf[0] = '\0';
		for (int i = 0; i < ifp->hw_addr_len; i++) {
			snprintf(buf, sizeof(buf), "%s%02x", i == 0 ? "" : ":",
				 ifp->hw_addr[i]);
			strlcat(hwbuf, buf, sizeof(hwbuf));
		}
		json_object_string_add(json_if, "hardwareAddress", hwbuf);
	}

	/* Bandwidth in Mbps */
	if (ifp->bandwidth != 0)
		json_object_int_add(json_if, "bandwidth", ifp->bandwidth);


	/* IP addresses. */
	json_addrs = json_object_new_array();
	json_object_object_add(json_if, "ipAddresses", json_addrs);

	for (rn = route_top(zebra_if->ipv4_subnets); rn; rn = route_next(rn)) {
		if (!rn->info)
			continue;

		for (ALL_LIST_ELEMENTS_RO((struct list *)rn->info, node,
					  connected))
			connected_dump_vty(vty, json_addrs, connected);
	}

	frr_each (if_connected, ifp->connected, connected) {
		if (connected->address->family == AF_INET6)
			connected_dump_vty(vty, json_addrs, connected);
	}

	json_object_string_add(json_if, "interfaceType",
			       zebra_ziftype_2str(zebra_if->zif_type));
	json_object_string_add(
		json_if, "interfaceSlaveType",
		zebra_zifslavetype_2str(zebra_if->zif_slave_type));

	if (IS_ZEBRA_IF_BRIDGE(ifp)) {
		struct zebra_l2info_bridge *bridge_info;

		bridge_info = &zebra_if->l2info.br;
		json_object_boolean_add(json_if, "bridgeVlanAware",
					bridge_info->bridge.vlan_aware);
	} else if (IS_ZEBRA_IF_VLAN(ifp)) {
		struct zebra_l2info_vlan *vlan_info;

		vlan_info = &zebra_if->l2info.vl;
		json_object_int_add(json_if, "vlanId", vlan_info->vid);
	} else if (IS_ZEBRA_IF_VXLAN(ifp)) {
		zebra_vxlan_if_dump_vty_json(json_if, zebra_if);
	} else if (IS_ZEBRA_IF_GRE(ifp) || IS_ZEBRA_IF_GRETAP(ifp) || IS_ZEBRA_IF_IP6GRE(ifp) ||
		   IS_ZEBRA_IF_IP6GRETAP(ifp)) {
		struct zebra_l2info_gre *gre_info;

		gre_info = &zebra_if->l2info.gre;
		if (IS_IPADDR_V4(&gre_info->vtep_ip) &&
		    gre_info->vtep_ip.ipaddr_v4.s_addr != INADDR_ANY) {
			json_object_string_addf(json_if, "vtepIp", "%pI4",
						&gre_info->vtep_ip.ipaddr_v4);
			if (IS_IPADDR_V4(&gre_info->vtep_ip_remote) &&
			    gre_info->vtep_ip_remote.ipaddr_v4.s_addr != INADDR_ANY)
				json_object_string_addf(json_if, "vtepRemoteIp", "%pI4",
							&gre_info->vtep_ip_remote.ipaddr_v4);
		}
		if (IS_IPADDR_V6(&gre_info->vtep_ip) &&
		    IPV6_ADDR_CMP(&gre_info->vtep_ip.ipaddr_v6, &in6addr_any)) {
			json_object_string_addf(json_if, "vtepIp", "%pI6",
						&gre_info->vtep_ip.ipaddr_v6);
			if (IS_IPADDR_V6(&gre_info->vtep_ip_remote) &&
			    IPV6_ADDR_CMP(&gre_info->vtep_ip_remote.ipaddr_v6, &in6addr_any))
				json_object_string_addf(json_if, "vtepRemoteIp", "%pI6",
							&gre_info->vtep_ip_remote.ipaddr_v6);
		}
		json_object_boolean_add(json_if, "greEncapChecksum",
					gre_info->encap_flags & ZEBRA_GRE_ENCAP_FLAGS_CSUM);
		json_object_boolean_add(json_if, "greEncapIpv6Checksum",
					gre_info->encap_flags & ZEBRA_GRE_ENCAP_FLAGS_CSUM6);


		if (gre_info->ifindex_link) {
			struct interface *nifp;

			nifp = if_lookup_by_index_per_ns(zebra_ns_get(), gre_info->ifindex_link);
			json_object_string_add(json_if, "linkInterface",
					       nifp == NULL ? "Unknown" : nifp->name);
		}
	}

	if (IS_ZEBRA_IF_BRIDGE_SLAVE(ifp)) {
		struct zebra_l2info_brslave *br_slave;

		br_slave = &zebra_if->brslave_info;
		if (br_slave->bridge_ifindex != IFINDEX_INTERNAL) {
			if (br_slave->br_if)
				json_object_string_add(json_if,
						       "masterInterface",
						       br_slave->br_if->name);
			else
				json_object_int_add(json_if, "masterIfindex",
						    br_slave->bridge_ifindex);
		}
	}

	if (IS_ZEBRA_IF_BOND_SLAVE(ifp)) {
		struct zebra_l2info_bondslave *bond_slave;

		bond_slave = &zebra_if->bondslave_info;
		if (bond_slave->bond_ifindex != IFINDEX_INTERNAL) {
			if (bond_slave->bond_if)
				json_object_string_add(
					json_if, "masterInterface",
					bond_slave->bond_if->name);
			else
				json_object_int_add(json_if, "masterIfindex",
						    bond_slave->bond_ifindex);
		}
	}

	json_object_boolean_add(
		json_if, "lacpBypass",
		CHECK_FLAG(zebra_if->flags, ZIF_FLAG_LACP_BYPASS));

	zebra_evpn_if_es_print(vty, json_if, zebra_if);

	if (if_is_protodown_applicable(ifp)) {
		json_object_string_add(
			json_if, "protodown",
			(ZEBRA_IF_IS_PROTODOWN(zebra_if)) ? "on" : "off");
		if (if_pd_reasons(ifp))
			json_object_string_add(json_if, "protodownReason",
					       zebra_protodown_rc_str(if_pd_reasons(ifp), pd_buf,
								      sizeof(pd_buf)));
		if_pd_show(NULL, json_if, ifp);
	}
	zebra_if_admin_show_json(json_if, ifp);

	if (zebra_if->link_ifindex != IFINDEX_INTERNAL) {
		if (zebra_if->link)
			json_object_string_add(json_if, "parentInterface",
					       zebra_if->link->name);
		else
			json_object_int_add(json_if, "parentIfindex",
					    zebra_if->link_ifindex);
	}

	if (HAS_LINK_PARAMS(ifp)) {
		struct if_link_params *iflp = ifp->link_params;
		json_object *json_te;

		json_te = json_object_new_object();
		json_object_object_add(
			json_if, "trafficEngineeringLinkParameters", json_te);

		if (IS_PARAM_SET(iflp, LP_TE_METRIC))
			json_object_int_add(json_te, "teMetric",
					    iflp->te_metric);
		if (IS_PARAM_SET(iflp, LP_MAX_BW))
			json_object_double_add(json_te, "maximumBandwidth",
					       iflp->max_bw);
		if (IS_PARAM_SET(iflp, LP_MAX_RSV_BW))
			json_object_double_add(json_te,
					       "maximumReservableBandwidth",
					       iflp->max_rsv_bw);
		if (IS_PARAM_SET(iflp, LP_UNRSV_BW)) {
			json_object *json_bws;

			json_bws = json_object_new_object();
			json_object_object_add(json_te, "unreservedBandwidth",
					       json_bws);
			for (unsigned int i = 0; i < MAX_CLASS_TYPE; ++i) {
				char buf_ct[64];

				snprintf(buf_ct, sizeof(buf_ct), "classType%u",
					 i);
				json_object_double_add(json_bws, buf_ct,
						       iflp->unrsv_bw[i]);
			}
		}

		if (IS_PARAM_SET(iflp, LP_ADM_GRP))
			json_object_int_add(json_te, "administrativeGroup",
					    iflp->admin_grp);
		if (IS_PARAM_SET(iflp, LP_DELAY)) {
			json_object_int_add(json_te, "linkDelayAverage",
					    iflp->av_delay);
			if (IS_PARAM_SET(iflp, LP_MM_DELAY)) {
				json_object_int_add(json_te, "linkDelayMinimum",
						    iflp->min_delay);
				json_object_int_add(json_te, "linkDelayMaximum",
						    iflp->max_delay);
			}
		}
		if (IS_PARAM_SET(iflp, LP_DELAY_VAR))
			json_object_int_add(json_te, "linkDelayVariation",
					    iflp->delay_var);
		if (IS_PARAM_SET(iflp, LP_PKT_LOSS))
			json_object_double_add(json_te, "linkPacketLoss",
					       (double)iflp->pkt_loss *
						       LOSS_PRECISION);
		if (IS_PARAM_SET(iflp, LP_AVA_BW))
			json_object_double_add(json_te, "availableBandwidth",
					       iflp->ava_bw);
		if (IS_PARAM_SET(iflp, LP_RES_BW))
			json_object_double_add(json_te, "residualBandwidth",
					       iflp->res_bw);
		if (IS_PARAM_SET(iflp, LP_USE_BW))
			json_object_double_add(json_te, "utilizedBandwidth",
					       iflp->use_bw);
		if (IS_PARAM_SET(iflp, LP_RMT_AS))
			json_object_string_addf(json_te, "neighborAsbrIp",
						"%pI4", &iflp->rmt_ip);
		json_object_int_add(json_te, "neighborAsbrAs", iflp->rmt_as);
	}

	hook_call(zebra_if_extra_info, vty, json_if, ifp);

	if (listhead(ifp->nbr_connected)) {
		json_object *json_nbr_addrs;

		json_nbr_addrs = json_object_new_array();
		json_object_object_add(json_if, "neighborIpAddresses",
				       json_nbr_addrs);

		for (ALL_LIST_ELEMENTS_RO(ifp->nbr_connected, node,
					  nbr_connected))
			nbr_connected_dump_vty(vty, json_nbr_addrs,
					       nbr_connected);
	}

#ifdef HAVE_PROC_NET_DEV
	json_object_int_add(json_if, "inputPackets", stats.rx_packets);
	json_object_int_add(json_if, "inputBytes", ifp->stats.rx_bytes);
	json_object_int_add(json_if, "inputDropped", ifp->stats.rx_dropped);
	json_object_int_add(json_if, "inputMulticastPackets",
			    ifp->stats.rx_multicast);
	json_object_int_add(json_if, "inputErrors", ifp->stats.rx_errors);
	json_object_int_add(json_if, "inputLengthErrors",
			    ifp->stats.rx_length_errors);
	json_object_int_add(json_if, "inputOverrunErrors",
			    ifp->stats.rx_over_errors);
	json_object_int_add(json_if, "inputCrcErrors",
			    ifp->stats.rx_crc_errors);
	json_object_int_add(json_if, "inputFrameErrors",
			    ifp->stats.rx_frame_errors);
	json_object_int_add(json_if, "inputFifoErrors",
			    ifp->stats.rx_fifo_errors);
	json_object_int_add(json_if, "inputMissedErrors",
			    ifp->stats.rx_missed_errors);
	json_object_int_add(json_if, "outputPackets", ifp->stats.tx_packets);
	json_object_int_add(json_if, "outputBytes", ifp->stats.tx_bytes);
	json_object_int_add(json_if, "outputDroppedPackets",
			    ifp->stats.tx_dropped);
	json_object_int_add(json_if, "outputErrors", ifp->stats.tx_errors);
	json_object_int_add(json_if, "outputAbortedErrors",
			    ifp->stats.tx_aborted_errors);
	json_object_int_add(json_if, "outputCarrierErrors",
			    ifp->stats.tx_carrier_errors);
	json_object_int_add(json_if, "outputFifoErrors",
			    ifp->stats.tx_fifo_errors);
	json_object_int_add(json_if, "outputHeartbeatErrors",
			    ifp->stats.tx_heartbeat_errors);
	json_object_int_add(json_if, "outputWindowErrors",
			    ifp->stats.tx_window_errors);
	json_object_int_add(json_if, "collisions", ifp->stats.collisions);
#endif /* HAVE_PROC_NET_DEV */

	json_object_int_add(json_if, "carrierChanges", zebra_if->carrier_changes);
}

static void interface_update_stats(void)
{
#ifdef HAVE_PROC_NET_DEV
	/* If system has interface statistics via proc file system, update
	   statistics. */
	ifstat_update_proc();
#endif /* HAVE_PROC_NET_DEV */
}

#include "zebra/interface_clippy.c"
/* Show all interfaces to vty. */
DEFPY(show_interface, show_interface_cmd,
      "show interface vrf NAME$vrf_name [brief$brief] [json$uj]",
      SHOW_STR
      "Interface status and configuration\n"
      VRF_CMD_HELP_STR
      "Interface status and configuration summary\n"
      JSON_STR)
{
	struct vrf *vrf;
	struct interface *ifp;
	json_object *json = NULL;

	interface_update_stats();

	vrf = vrf_lookup_by_name(vrf_name);
	if (!vrf) {
		if (uj)
			vty_out(vty, "{}\n");
		else
			vty_out(vty, "%% VRF %s not found\n", vrf_name);
		return CMD_WARNING;
	}

	if (uj)
		json = json_object_new_object();

	if (brief) {
		if (json)
			ifs_dump_brief_vty_json(json, vrf);
		else
			ifs_dump_brief_vty(vty, vrf);
	} else {
		FOR_ALL_INTERFACES (vrf, ifp) {
			if (json)
				if_dump_vty_json(vty, ifp, json);
			else
				if_dump_vty(vty, ifp);
		}
	}

	if (json)
		vty_json(vty, json);

	return CMD_SUCCESS;
}


/* Show all interfaces to vty. */
DEFPY (show_interface_vrf_all,
       show_interface_vrf_all_cmd,
       "show interface [vrf all] [brief$brief] [json$uj]",
       SHOW_STR
       "Interface status and configuration\n"
       VRF_ALL_CMD_HELP_STR
       "Interface status and configuration summary\n"
       JSON_STR)
{
	struct vrf *vrf;
	struct interface *ifp;
	json_object *json = NULL;

	interface_update_stats();

	if (uj)
		json = json_object_new_object();

	/* All interface print. */
	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		if (brief) {
			if (json)
				ifs_dump_brief_vty_json(json, vrf);
			else
				ifs_dump_brief_vty(vty, vrf);
		} else {
			FOR_ALL_INTERFACES (vrf, ifp) {
				if (json)
					if_dump_vty_json(vty, ifp, json);
				else
					if_dump_vty(vty, ifp);
			}
		}
	}

	if (json)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/* Show specified interface to vty. */

DEFPY (show_interface_name_vrf,
       show_interface_name_vrf_cmd,
       "show interface IFNAME$ifname vrf NAME$vrf_name [json$uj]",
       SHOW_STR
       "Interface status and configuration\n"
       "Interface name\n"
       VRF_CMD_HELP_STR
       JSON_STR)
{
	struct interface *ifp;
	struct vrf *vrf;
	json_object *json = NULL;

	interface_update_stats();

	vrf = vrf_lookup_by_name(vrf_name);
	if (!vrf) {
		if (uj)
			vty_out(vty, "{}\n");
		else
			vty_out(vty, "%% VRF %s not found\n", vrf_name);
		return CMD_WARNING;
	}

	ifp = if_lookup_by_name_vrf(ifname, vrf);
	if (ifp == NULL) {
		if (uj)
			vty_out(vty, "{}\n");
		else
			vty_out(vty, "%% Can't find interface %s\n", ifname);
		return CMD_WARNING;
	}

	if (uj)
		json = json_object_new_object();

	if (json)
		if_dump_vty_json(vty, ifp, json);
	else
		if_dump_vty(vty, ifp);

	if (json)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/* Show specified interface to vty. */
DEFPY (show_interface_name_vrf_all,
       show_interface_name_vrf_all_cmd,
       "show interface IFNAME$ifname [vrf all] [json$uj]",
       SHOW_STR
       "Interface status and configuration\n"
       "Interface name\n"
       VRF_ALL_CMD_HELP_STR
       JSON_STR)
{
	struct interface *ifp;
	json_object *json = NULL;

	interface_update_stats();

	ifp = if_lookup_by_name_all_vrf(ifname);
	if (ifp == NULL) {
		if (uj)
			vty_out(vty, "{}\n");
		else
			vty_out(vty, "%% Can't find interface %s\n", ifname);
		return CMD_WARNING;
	}

	if (uj)
		json = json_object_new_object();

	if (json)
		if_dump_vty_json(vty, ifp, json);
	else
		if_dump_vty(vty, ifp);

	if (json)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

static void if_show_description(struct vty *vty, struct vrf *vrf)
{
	struct interface *ifp;

	vty_out(vty, "Interface       Status  Protocol  Description\n");
	FOR_ALL_INTERFACES (vrf, ifp) {
		int len;
		struct zebra_if *zif;
		bool intf_desc;

		intf_desc = false;

		len = vty_out(vty, "%s", ifp->name);
		vty_out(vty, "%*s", (16 - len), " ");

		if (if_is_up(ifp)) {
			vty_out(vty, "up      ");
			if (CHECK_FLAG(ifp->status,
				       ZEBRA_INTERFACE_LINKDETECTION)) {
				if (if_is_running(ifp))
					vty_out(vty, "up        ");
				else
					vty_out(vty, "down      ");
			} else {
				vty_out(vty, "unknown   ");
			}
		} else {
			vty_out(vty, "down    down      ");
		}

		if (ifp->desc) {
			intf_desc = true;
			vty_out(vty, "%s", ifp->desc);
		}
		zif = ifp->info;
		if (zif && zif->desc) {
			vty_out(vty, "%s%s",
				intf_desc
					? "\n                                  "
					: "",
				zif->desc);
		}

		vty_out(vty, "\n");
	}
}

DEFUN (show_interface_desc,
       show_interface_desc_cmd,
       "show interface description vrf NAME",
       SHOW_STR
       "Interface status and configuration\n"
       "Interface description\n"
       VRF_CMD_HELP_STR)
{
	struct vrf *vrf;

	vrf = vrf_lookup_by_name(argv[4]->arg);
	if (!vrf) {
		vty_out(vty, "%% VRF %s not found\n", argv[4]->arg);
		return CMD_WARNING;
	}

	if_show_description(vty, vrf);

	return CMD_SUCCESS;
}


DEFUN (show_interface_desc_vrf_all,
       show_interface_desc_vrf_all_cmd,
       "show interface description [vrf all]",
       SHOW_STR
       "Interface status and configuration\n"
       "Interface description\n"
       VRF_ALL_CMD_HELP_STR)
{
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name)
		if (!RB_EMPTY(if_name_head, &vrf->ifaces_by_name)) {
			vty_out(vty, "\n\tVRF %s(%u)\n\n", VRF_LOGNAME(vrf),
				vrf->vrf_id);
			if_show_description(vty, vrf);
		}

	return CMD_SUCCESS;
}

void if_arp(struct interface *ifp, bool enable)
{
	int ret;

	if (!CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE))
		return;

	if (enable)
		ret = if_unset_flags(ifp, IFF_NOARP);
	else
		ret = if_set_flags(ifp, IFF_NOARP);

	if (ret < 0) {
		zlog_debug("Can't %sset noarp flag on interface %s",
			   enable ? "" : "un", ifp->name);
		return;
	}

	if_refresh(ifp);
}

int if_multicast_set(struct interface *ifp)
{
	struct zebra_if *if_data;

	if (CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE)) {
		if (if_set_flags(ifp, IFF_MULTICAST) < 0) {
			zlog_debug("Can't set multicast flag on interface %s",
				   ifp->name);
			return -1;
		}
		if_refresh(ifp);
	}
	if_data = ifp->info;
	if_data->multicast = IF_ZEBRA_DATA_ON;

	return 0;
}

int if_multicast_unset(struct interface *ifp)
{
	struct zebra_if *if_data;

	if (CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE)) {
		if (if_unset_flags(ifp, IFF_MULTICAST) < 0) {
			zlog_debug("Can't unset multicast flag on interface %s",
				   ifp->name);
			return -1;
		}
		if_refresh(ifp);
	}
	if_data = ifp->info;
	if_data->multicast = IF_ZEBRA_DATA_OFF;

	return 0;
}

void if_linkdetect(struct interface *ifp, bool detect)
{
	int if_was_operative;

	if_was_operative = if_is_no_ptm_operative(ifp);
	if (detect) {
		SET_FLAG(ifp->status, ZEBRA_INTERFACE_LINKDETECTION);

		/* When linkdetection is enabled, if might come down */
		if (!if_is_no_ptm_operative(ifp) && if_was_operative)
			if_down(ifp);
	} else {
		UNSET_FLAG(ifp->status, ZEBRA_INTERFACE_LINKDETECTION);

		/* Interface may come up after disabling link detection */
		if (if_is_operative(ifp) && !if_was_operative)
			if_up(ifp, true);
	}
	/* FIXME: Will defer status change forwarding if interface
	   does not come down! */
}

void if_shutdown(struct interface *ifp)
{
	struct zebra_if *if_data = ifp->info;

	if (ifp->ifindex != IFINDEX_INTERNAL) {
		/* send RA lifetime of 0 before stopping. rfc4861/6.2.5 */
		rtadv_stop_ra(ifp, false);
	}
	if_data->shutdown = IF_ZEBRA_DATA_ON;
	zebra_if_admin_want(ifp, ZEBRA_ADMIN_OPERATOR, true);
}

void if_no_shutdown(struct interface *ifp)
{
	struct zebra_if *if_data = ifp->info;

	if_data->shutdown = IF_ZEBRA_DATA_OFF;
	zebra_if_admin_want(ifp, ZEBRA_ADMIN_OPERATOR, false);
	if (ifp->ifindex != IFINDEX_INTERNAL) {
		/* Some addresses (in particular, IPv6 addresses on Linux) get
		 * removed when the interface goes down. They need to be
		 * readded. The link was just asked to go up.
		 */
		if_addr_install(ifp);
	}
}

void link_param_cmd_set_uint32(struct interface *ifp, uint32_t *field,
			       uint32_t type, uint32_t value)
{
	/* Update field as needed */
	if (IS_PARAM_UNSET(ifp->link_params, type) || *field != value) {
		*field = value;
		SET_PARAM(ifp->link_params, type);
	}
}

void link_param_cmd_set_float(struct interface *ifp, float *field,
			      uint32_t type, float value)
{
	/* Update field as needed */
	if (IS_PARAM_UNSET(ifp->link_params, type) || *field != value) {
		*field = value;
		SET_PARAM(ifp->link_params, type);
	}
}

void link_param_cmd_unset(struct interface *ifp, uint32_t type)
{
	if (ifp->link_params == NULL)
		return;

	/* Unset field */
	UNSET_PARAM(ifp->link_params, type);
}

void if_ip_address_install(struct interface *ifp, struct prefix *prefix,
			   const char *label, struct prefix *pp)
{
	struct zif_addr_if facts;
	struct connected *ifc;

	ifc = connected_check_ptp(ifp, prefix, pp);
	if (!ifc) {
		ifc = connected_new();
		ifc->ifp = ifp;

		/* Address. */
		ifc->address = prefix_new();
		prefix_copy(ifc->address, prefix);

		if (pp) {
			SET_FLAG(ifc->flags, ZEBRA_IFA_PEER);
			ifc->destination = prefix_new();
			prefix_copy(ifc->destination, pp);
		}

		/* Label. */
		if (label)
			ifc->label = XSTRDUP(MTYPE_CONNECTED_LABEL, label);

		/* Add to linked list. */
		if_connected_add_tail(ifp->connected, ifc);
	}

	/* This address is configured from zebra. */
	if (!CHECK_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED))
		SET_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED);

	facts = if_addr_facts(ifp, ifc);
	if (zif_addr_waits(ifc, &facts)) {
		/* Some system need to up the interface to set IP address. */
		if (!if_is_up(ifp))
			zebra_if_admin_raise(ifp);

		if_addr_ask(ifp, ifc);
	}
}

/*
 * A configured address ifc of ifp is no longer configured. One that is in the
 * kernel (REAL) is in the subnet list and its clients know it: it goes with
 * the kernel's word only (connected_withdraw()), also when its delete is on
 * its way already. One that is neither there nor on its way is freed here.
 */
static void if_address_uninstall(struct interface *ifp, struct connected *ifc)
{
	const struct zif_addr_if facts = if_addr_facts(ifp, ifc);

	(void)if_addr_do(ifp, ifc, zif_addr_unconfigured(ifc, &facts));
}

void if_ip_address_uninstall(struct interface *ifp, struct prefix *prefix, struct prefix *pp)
{
	struct connected *ifc;

	ifc = connected_check_ptp(ifp, prefix, pp);
	assert(ifc);
	if_address_uninstall(ifp, ifc);
}

/*
 * The other configured IPv4 addresses of ifp in the subnet whose primary
 * address may be ifc, in the kernel or on their way there, in a new list
 * (empty when ifc is a secondary or neither in the kernel nor on its way).
 * Linux takes them out with their primary unless promote_secondaries is set.
 * They are taken from what is configured: the subnet list holds an address
 * only once the kernel announced it.
 */
static struct list *if_subnet_secondaries(struct interface *ifp, struct connected *ifc)
{
	struct list *secondaries = list_new();
	struct connected *other;
	struct prefix cp, op;

	if (CHECK_FLAG(ifc->flags, ZEBRA_IFA_SECONDARY) ||
	    !CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL | ZEBRA_IFC_QUEUED))
		return secondaries;

	cp = *CONNECTED_PREFIX(ifc);
	apply_mask(&cp);
	frr_each (if_connected, ifp->connected, other) {
		if (other == ifc || other->address->family != AF_INET ||
		    !CHECK_FLAG(other->conf, ZEBRA_IFC_CONFIGURED) ||
		    !CHECK_FLAG(other->conf, ZEBRA_IFC_QUEUED))
			continue;
		op = *CONNECTED_PREFIX(other);
		apply_mask(&op);
		if (prefix_same(&op, &cp))
			listnode_add(secondaries, other);
	}
	return secondaries;
}

/*
 * A configured IPv4 address gets label (NULL: none). The kernel keeps the
 * label of an address for its life: the address goes out and comes in again
 * with the new one. Nothing to do when it has that label already.
 *
 * On a primary address the configured secondaries of its subnet go out before
 * it and come in again after it, so that they are back whether the kernel
 * takes them out with their primary or promotes one of them.
 */
void if_ip_address_relabel(struct interface *ifp, struct prefix *prefix, const char *label,
			   struct prefix *pp)
{
	struct list *secondaries = NULL;
	struct connected *ifc, *other;
	struct listnode *node;

	ifc = connected_check_ptp(ifp, prefix, pp);
	if (ifc && !strcmp(ifc->label ?: "", label ?: ""))
		return;
	if (ifc && CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE))
		secondaries = if_subnet_secondaries(ifp, ifc);

	/* queued and active: the uninstall keeps them, only the kernel's word frees them */
	if (secondaries)
		for (ALL_LIST_ELEMENTS_RO(secondaries, node, other))
			if_ip_address_uninstall(ifp, other->address,
						CONNECTED_PEER(other) ? other->destination : NULL);
	if (ifc)
		if_ip_address_uninstall(ifp, prefix, pp);

	/* still there while the kernel has not taken it out */
	ifc = connected_check_ptp(ifp, prefix, pp);
	if (ifc) {
		XFREE(MTYPE_CONNECTED_LABEL, ifc->label);
		if (label)
			ifc->label = XSTRDUP(MTYPE_CONNECTED_LABEL, label);
	}
	if_ip_address_install(ifp, prefix, label, pp);

	if (secondaries) {
		for (ALL_LIST_ELEMENTS_RO(secondaries, node, other))
			if_ip_address_install(ifp, other->address, other->label,
					      CONNECTED_PEER(other) ? other->destination : NULL);
		list_delete(&secondaries);
	}
}

void if_ipv6_address_install(struct interface *ifp, struct prefix *prefix)
{
	struct zif_addr_if facts;
	struct connected *ifc;

	ifc = connected_check(ifp, prefix);
	if (!ifc) {
		ifc = connected_new();
		ifc->ifp = ifp;

		/* Address. */
		ifc->address = prefix_new();
		prefix_copy(ifc->address, prefix);

		/* Add to linked list. */
		if_connected_add_tail(ifp->connected, ifc);
	}

	/* This address is configured from zebra. */
	if (!CHECK_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED))
		SET_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED);

	facts = if_addr_facts(ifp, ifc);
	if (zif_addr_waits(ifc, &facts)) {
		/* Some system need to up the interface to set IP address. */
		if (!if_is_up(ifp))
			zebra_if_admin_raise(ifp);

		if_addr_ask(ifp, ifc);
	}
}

void if_ipv6_address_uninstall(struct interface *ifp, struct prefix *prefix)
{
	struct connected *ifc;

	ifc = connected_check(ifp, prefix);
	assert(ifc);
	if_address_uninstall(ifp, ifc);
}

/* Allocate and initialize interface vector. */
void zebra_if_init(void)
{
	/* Initialize interface and new hook. */
	hook_register_prio(if_add, 0, if_zebra_new_hook);
	hook_register_prio(if_del, 0, if_zebra_delete_hook);
	hook_register(zserv_client_close, if_pd_client_close);

	install_element(VIEW_NODE, &show_interface_cmd);
	install_element(VIEW_NODE, &show_interface_vrf_all_cmd);
	install_element(VIEW_NODE, &show_interface_name_vrf_cmd);
	install_element(VIEW_NODE, &show_interface_name_vrf_all_cmd);

	install_element(ENABLE_NODE, &show_interface_desc_cmd);
	install_element(ENABLE_NODE, &show_interface_desc_vrf_all_cmd);
}
