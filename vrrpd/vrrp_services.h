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
/*
 * zebra holds ifp for a vrrp set, bound or not: no classic router's device.
 * From zebra's bindings alone, so between a connect and the first bindings
 * of the new session vrrpd knows of no such device.
 */
extern bool vrrp_services_holds(const struct interface *ifp);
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
 * The sets of the bridge domain vpls from the entry of a commit (cur, NULL
 * if deleted), the changed ones appended to *changed (darr). Exposed for
 * the unit program, as the next ones.
 */
extern void vrrp_services_vpls_sets(const char *vpls, const struct lyd_node *cur,
				    struct vrrp_svc_set ***changed);
/* The finish of a bridge domain entry: its sets released, then applied. */
extern void vrrp_services_vpls_apply(const char *vpls, const struct lyd_node *cur);
/* The set of a bridge domain, its tenant ("" for none) and its name, NULL if none. */
extern struct vrrp_svc_set *vrrp_services_set_find(const char *vpls, const char *tenant,
						   const char *set);
/*
 * The binding the set s runs its instance of family index idx (0 IPv4,
 * 1 IPv6) on: the one zebra sent for this very set, bridge domain, tenant
 * and set, while s is configured, the binding is bound and the bindings
 * agree with the configuration. NULL: the instance does not run.
 */
extern const struct zapi_svc_vrrp_binding *vrrp_services_runs_on(const struct vrrp_svc_set *s,
								 int idx);
/* A set's key (family unused) and whether it is configured, for the unit program. */
extern const struct zapi_svc_vrrp_key *vrrp_svc_set_key(const struct vrrp_svc_set *s);
extern bool vrrp_svc_set_configured(const struct vrrp_svc_set *s);
/* Free the sets and their virtual routers (vrrp_fini()). */
extern void vrrp_services_fini(void);
/* The set vr runs for (key.family unused), NULL for a classic router. */
extern const struct zapi_svc_vrrp_key *vrrp_services_key(const struct vrrp_vrouter *vr);

#endif /* __VRRP_SERVICES_H__ */
