// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The virtual routers on interfaces, /frr-vrrp:vrrp/group: what zebra has configured of
 * them, what it knows of their interfaces, and their state
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_VRRP_SERVE_H
#define _ZEBRA_VRRP_SERVE_H

#include "lib/if.h"
#include "lib/northbound.h"
#include "lib/vlan.h"

#include "zebra/zebra_vown_wire.h"
#include "zebra/zebra_vrrp_group.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * An interface is known by its name: it can come later than its groups, and another one can
 * get the name. So nothing of it is kept, each pass over the gateways' devices looks again.
 */

extern const struct frr_yang_module_info frr_vrrp_info;

/* The groups of the configuration instead of those before. tree: any node of it, or NULL */
extern void zvgrps_config(const struct lyd_node *tree);
extern void zvgrps_fini(void);
extern size_t zvgrps_count(void);
/* The names of the interfaces with groups: NULL: the first one, and behind the last one */
extern const char *zvgrps_interface_next(const char *name);
extern bool zvgrps_on(const char *interface);

/* An election that can not run and does not, for the show of vrrpd */
typedef void (*zvgrps_waits)(const struct zvown_want *w, ifindex_t parent, const char *why);

/*
 * What the groups of an interface want of the owner of its devices, behind those that are
 * there: a darr. ifp: NULL: there is none. on: its macvlans and what the sets use there,
 * the rest is filled in.
 */
extern void zvgrps_wants(const char *interface, struct interface *ifp, struct zvgrp_if *on,
			 struct zvown_want **wants, zvgrps_waits waits);
/* The bridge and the VLAN whose frames arrive on the interface, 0: it is not one of a bridge */
extern void zvgrps_place(const struct interface *ifp, ifindex_t *bridge, vlanid_t *vlan);

/* This node is the master of the group's IPv6 election. group: one of zvgrps_config() */
extern bool zvgrps_ipv6_master(const struct zvgrp *group, ifindex_t *parent);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_VRRP_SERVE_H */
