// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * VRRP Zebra interfacing.
 * Copyright (C) 2018-2019 Cumulus Networks, Inc.
 * Quentin Young
 */
#include <zebra.h>

#include "lib/darr.h"
#include "lib/if.h"
#include "lib/linklist.h"
#include "lib/log.h"
#include "lib/prefix.h"
#include "lib/vty.h"
#include "lib/zclient.h"

#include "vrrp.h"
#include "vrrp_debug.h"
#include "vrrp_services.h"
#include "vrrp_zebra.h"

#define VRRP_LOGPFX "[ZEBRA] "

static struct zclient *vrrp_zclient;

DEFINE_MTYPE_STATIC(VRRPD, VRRP_IF, "VRRP interface");

/* The zebra sessions vrrpd had, the current one included: 0 before the first */
static uint32_t vrrp_zebra_session;

/* What vrrpd keeps of an interface, in its info */
struct vrrp_if {
	/* the zebra session that reported the device and did not delete it, 0: none */
	uint32_t session;
};

static void vrrp_zebra_debug_if_state(struct interface *ifp, const char *func)
{
	DEBUGD(&vrrp_dbg_zebra,
	       "%s: %s index %d vrf %s(%u) parent %d mac %02x:%02x:%02x:%02x:%02x:%02x flags %ld metric %d mtu %d operative %d",
	       func, ifp->name, ifp->ifindex, ifp->vrf->name, ifp->vrf->vrf_id,
	       ifp->link_ifindex, ifp->hw_addr[0], ifp->hw_addr[1],
	       ifp->hw_addr[2], ifp->hw_addr[3], ifp->hw_addr[4],
	       ifp->hw_addr[5], (long)ifp->flags, ifp->metric, ifp->mtu,
	       if_is_operative(ifp));
}

static void vrrp_zebra_debug_if_dump_address(struct interface *ifp,
					     const char *func)
{
	struct connected *ifc;

	DEBUGD(&vrrp_dbg_zebra, "%s: interface %s addresses:", func, ifp->name);

	frr_each (if_connected, ifp->connected, ifc) {
		struct prefix *p = ifc->address;

		DEBUGD(&vrrp_dbg_zebra, "%s: interface %s address %pFX %s",
		       func, ifp->name, p,
		       CHECK_FLAG(ifc->flags, ZEBRA_IFA_SECONDARY) ? "secondary"
								   : "primary");
	}
}


/*
 * The devices whose protodown this session asked zebra for, by ifindex: zebra
 * keeps what was asked until it hears that no router has the device any more.
 */
static ifindex_t *vrrp_protodown_asked; /* darr */

static void vrrp_zebra_connected(struct zclient *zclient)
{
	/* what the earlier zebra reported is no longer known */
	vrrp_zebra_session++;
	darr_reset(vrrp_protodown_asked);
	zclient_send_reg_requests(zclient, VRF_DEFAULT);
	vrrp_services_zebra_connected();
}

void vrrp_zebra_svc_subscribe(void)
{
	zapi_svc_vrrp_subscribe_send(vrrp_zclient);
}

int vrrp_zebra_svc_state_send(const struct zapi_svc_vrrp_state *st)
{
	if (!vrrp_zclient || vrrp_zclient->sock < 0)
		return -1;
	return zapi_svc_vrrp_state_send(vrrp_zclient, st) == ZCLIENT_SEND_FAILURE ? -1 : 0;
}

static int vrrp_zebra_svc_binding(ZAPI_CALLBACK_ARGS)
{
	struct zapi_svc_vrrp_binding b;

	if (zapi_svc_vrrp_binding_decode(zclient->ibuf, &b) < 0) {
		zlog_warn(VRRP_LOGPFX "malformed VRRP binding from zebra");
		return -1;
	}
	vrrp_services_binding(&b);
	return 0;
}

/* Router-id update message from zebra. */
static int vrrp_router_id_update_zebra(int command, struct zclient *zclient,
				       zebra_size_t length, vrf_id_t vrf_id)
{
	struct prefix router_id;

	zebra_router_id_update_read(zclient->ibuf, &router_id);

	return 0;
}

bool vrrp_if_known(const struct interface *ifp)
{
	const struct vrrp_if *vif = ifp ? ifp->info : NULL;

	return vif && vif->session && vif->session == vrrp_zebra_session &&
	       ifp->ifindex != IFINDEX_INTERNAL;
}

/* zebra reported ifp's device in this session (known), or deleted it */
static void vrrp_if_report(struct interface *ifp, bool known)
{
	struct vrrp_if *vif = ifp->info;

	if (!vif && !known)
		return;
	if (!vif)
		ifp->info = vif = XCALLOC(MTYPE_VRRP_IF, sizeof(*vif));
	vif->session = known ? vrrp_zebra_session : 0;
}

/* lib frees ifp for good: a configured object without a device included */
static int vrrp_ifp_freed(struct interface *ifp)
{
	vrrp_if_freed(ifp);
	XFREE(MTYPE_VRRP_IF, ifp->info);

	return 0;
}

int vrrp_ifp_create(struct interface *ifp)
{
	vrrp_zebra_debug_if_state(ifp, __func__);

	vrrp_if_report(ifp, true);
	vrrp_if_add(ifp);

	return 0;
}

int vrrp_ifp_destroy(struct interface *ifp)
{
	vrrp_zebra_debug_if_state(ifp, __func__);

	vrrp_if_report(ifp, false);
	vrrp_if_del(ifp);

	return 0;
}

int vrrp_ifp_up(struct interface *ifp)
{
	vrrp_zebra_debug_if_state(ifp, __func__);

	vrrp_if_up(ifp);

	return 0;
}

int vrrp_ifp_down(struct interface *ifp)
{
	vrrp_zebra_debug_if_state(ifp, __func__);

	vrrp_if_down(ifp);

	return 0;
}

static int vrrp_zebra_if_address_add(int command, struct zclient *zclient,
				     zebra_size_t length, vrf_id_t vrf_id)
{
	struct connected *c;

	/*
	 * zebra api notifies address adds/dels events by using the same call
	 * interface_add_read below, see comments in lib/zclient.c
	 *
	 * zebra_interface_address_read(ZEBRA_INTERFACE_ADDRESS_ADD, ...)
	 * will add address to interface list by calling
	 * connected_add_by_prefix()
	 */
	c = zebra_interface_address_read(command, zclient->ibuf, vrf_id);

	if (!c)
		return 0;

	vrrp_zebra_debug_if_state(c->ifp, __func__);
	vrrp_zebra_debug_if_dump_address(c->ifp, __func__);

	vrrp_if_address_add(c->ifp);

	return 0;
}

static int vrrp_zebra_if_address_del(int command, struct zclient *client,
				     zebra_size_t length, vrf_id_t vrf_id)
{
	struct connected *c;

	/*
	 * zebra api notifies address adds/dels events by using the same call
	 * interface_add_read below, see comments in lib/zclient.c
	 *
	 * zebra_interface_address_read(ZEBRA_INTERFACE_ADDRESS_DELETE, ...)
	 * will remove address from interface list by calling
	 * connected_delete_by_prefix()
	 */
	c = zebra_interface_address_read(command, client->ibuf, vrf_id);

	if (!c)
		return 0;

	vrrp_zebra_debug_if_state(c->ifp, __func__);
	vrrp_zebra_debug_if_dump_address(c->ifp, __func__);

	vrrp_if_address_del(c->ifp);
	connected_free(&c);

	return 0;
}

void vrrp_zebra_radv_set(struct vrrp_router *r, bool enable)
{
	if (!vrrp_if_known(r->mvl_ifp)) {
		DEBUGD(&vrrp_dbg_zebra,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID
		       "Not asking zebra for router advertisements %s on %s: zebra has not reported it since it connected",
		       r->vr->vrid, enable ? "on" : "off", r->mvl_ifp ? r->mvl_ifp->name : "-");
		return;
	}

	DEBUGD(&vrrp_dbg_zebra,
	       VRRP_LOGPFX VRRP_LOGPFX_VRID
	       "Requesting Zebra to turn router advertisements %s for %s",
	       r->vr->vrid, enable ? "on" : "off", r->mvl_ifp->name);

	zclient_send_interface_radv_req(vrrp_zclient, r->mvl_ifp->vrf->vrf_id,
					r->mvl_ifp, enable, VRRP_RADV_INT);
}

void vrrp_zclient_send_interface_protodown(struct interface *ifp, bool down)
{
	ifindex_t *asked;
	bool known = false;

	if (!vrrp_if_known(ifp)) {
		DEBUGD(&vrrp_dbg_zebra,
		       VRRP_LOGPFX
		       "Not asking zebra for protodown %s of %s: zebra has not reported it since it connected",
		       down ? "on" : "off", ifp->name);
		return;
	}

	DEBUGD(&vrrp_dbg_zebra,
	       VRRP_LOGPFX "Requesting Zebra to set %s protodown %s", ifp->name,
	       down ? "on" : "off");

	darr_foreach_p (vrrp_protodown_asked, asked)
		known = known || *asked == ifp->ifindex;
	if (!known)
		*darr_append(vrrp_protodown_asked) = ifp->ifindex;
	/* zebra goes by the ifindex: a message of a VRF that is gone is dropped */
	zclient_send_interface_protodown(vrrp_zclient, VRF_DEFAULT, ifp, down);
}

void vrrp_zebra_protodown_leave(void)
{
	for (uint i = 0; i < darr_len(vrrp_protodown_asked);) {
		ifindex_t ifindex = vrrp_protodown_asked[i];

		if (vrrp_device_has_classic(ifindex)) {
			i++;
			continue;
		}
		darr_remove(vrrp_protodown_asked, i);
		DEBUGD(&vrrp_dbg_zebra,
		       VRRP_LOGPFX "Telling Zebra that no group has the device %u any more",
		       ifindex);
		zclient_send_interface_protodown_leave(vrrp_zclient, ifindex);
	}
}

static zclient_handler *const vrrp_handlers[] = {
	[ZEBRA_ROUTER_ID_UPDATE] = vrrp_router_id_update_zebra,
	[ZEBRA_INTERFACE_ADDRESS_ADD] = vrrp_zebra_if_address_add,
	[ZEBRA_INTERFACE_ADDRESS_DELETE] = vrrp_zebra_if_address_del,
	[ZEBRA_SVC_VRRP_BINDING] = vrrp_zebra_svc_binding,
};

void vrrp_zebra_init(void)
{
	hook_register_prio(if_real, 0, vrrp_ifp_create);
	hook_register_prio(if_up, 0, vrrp_ifp_up);
	hook_register_prio(if_down, 0, vrrp_ifp_down);
	hook_register_prio(if_unreal, 0, vrrp_ifp_destroy);
	hook_register_prio(if_del, 0, vrrp_ifp_freed);

	/* Socket for receiving updates from Zebra daemon */
	vrrp_zclient = zclient_new(master, &zclient_options_vrf_state, vrrp_handlers,
				   array_size(vrrp_handlers));

	vrrp_zclient->zebra_connected = vrrp_zebra_connected;

	zclient_init(vrrp_zclient, ZEBRA_ROUTE_VRRP, 0, &vrrp_privs);

	zlog_notice("%s: zclient socket initialized", __func__);
}

void vrrp_zebra_terminate(void)
{
	if (!vrrp_zclient)
		return;
	zclient_stop(vrrp_zclient);
	zclient_free(vrrp_zclient);
	darr_free(vrrp_protodown_asked);
	vrrp_zclient = NULL;
}
