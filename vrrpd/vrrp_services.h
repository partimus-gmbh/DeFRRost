// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vrrpd as a backend of frr-services: the redundancy-mode vrrp sets.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef __VRRP_SERVICES_H__
#define __VRRP_SERVICES_H__

#include "northbound.h"

/* frr-services as vrrpd implements it */
extern const struct frr_yang_module_info frr_services_vrrpd_info;

#define VRRP_SERVICES_L3VPN "/frr-services:services/l3vpn"

/*
 * What vrrpd takes from mgmtd's frr-services: the IRBs, which hold the
 * sets, and the vrf leaf of an l3vpn entry, which the entry's rule reads.
 * The rest of the module is zebra's and bgpd's.
 */
#define VRRP_SERVICES_CONFIG_XPATHS VRRP_SERVICES_L3VPN "/vrf", VRRP_SERVICES_L3VPN "/vpls/irb"

struct interface;
struct vrrp_router;
struct vrrp_vrouter;
struct zapi_svc_vrrp_binding;
struct zapi_svc_vrrp_key;

/* An instance changed its state: a services instance reports it to zebra. */
extern void vrrp_services_state_changed(struct vrrp_router *r);
/* ZEBRA_SVC_VRRP_BINDING from zebra */
extern void vrrp_services_binding(const struct zapi_svc_vrrp_binding *b);
/* The connection to zebra is up: subscribe, every state is sent again. */
extern void vrrp_services_zebra_connected(void);
/* An interface came or changed: a binding may name it. */
extern void vrrp_services_if_change(void);
/* ifp is deleted: the sets' virtual routers on it go. */
extern void vrrp_services_if_deleted(struct interface *ifp);
/*
 * A virtual router went, a set's or a classic one: the sets that wait try
 * again from the event loop.
 */
extern void vrrp_services_vrid_released(void);
/* Free the sets and their virtual routers (vrrp_fini()). */
extern void vrrp_services_fini(void);
/* The set vr runs for (key.family unused), NULL for a classic router. */
extern const struct zapi_svc_vrrp_key *vrrp_services_key(const struct vrrp_vrouter *vr);

#endif /* __VRRP_SERVICES_H__ */
