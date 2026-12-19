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

#define VRRP_SERVICES_VPLS "/frr-services:services/vpls"

/*
 * What vrrpd takes from mgmtd: the IRBs, which hold the sets, and what
 * their validation reads: the tenant a bridge domain names, with the type
 * its must reads, and the Linux VRF of each vrf entry, which the entry's
 * own must reads. The rest is zebra's and bgpd's.
 */
#define VRRP_SERVICES_CONFIG_XPATHS                                                               \
	"/frr-vrf:vrf/type", "/frr-vrf:vrf/linux-vrf", VRRP_SERVICES_VPLS "/vrf",                 \
		VRRP_SERVICES_VPLS "/irb"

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
struct lyd_node;
struct vrrp_svc_set;
/*
 * The sets of the bridge domain vpls from its entry in the running
 * configuration (old, NULL if new) to the one of the commit (new, NULL if
 * deleted), the changed ones appended to *changed (darr). The finish of the
 * entry releases and applies them; exposed for the unit program.
 */
extern void vrrp_services_vpls_sets(const char *vpls, const struct lyd_node *old,
				    const struct lyd_node *cur, struct vrrp_svc_set ***changed);
/* A set's key (family unused) and whether it is configured, for the unit program. */
extern const struct zapi_svc_vrrp_key *vrrp_svc_set_key(const struct vrrp_svc_set *s);
extern bool vrrp_svc_set_configured(const struct vrrp_svc_set *s);
/* Free the sets and their virtual routers (vrrp_fini()). */
extern void vrrp_services_fini(void);
/* The set vr runs for (key.family unused), NULL for a classic router. */
extern const struct zapi_svc_vrrp_key *vrrp_services_key(const struct vrrp_vrouter *vr);

#endif /* __VRRP_SERVICES_H__ */
