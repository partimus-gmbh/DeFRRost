// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra connect library for staticd
 * Copyright (C) 2018 Cumulus Networks, Inc.
 *               Donald Sharp
 */
#ifndef __STATIC_ZEBRA_H__
#define __STATIC_ZEBRA_H__

#include "lib/zclient.h"
#include "static_srv6.h"

#ifdef __cplusplus
extern "C" {
#endif

extern struct event_loop *master;

extern void static_zebra_nht_register(struct static_nexthop *nh, bool reg);
/* The registration of nh's gateway in unicast tracking, beside that of its route's SAFI. */
extern void static_zebra_nht_source_register(struct static_nexthop *nh, bool reg);
/* zebra answers the resolution of nh's gateway again */
extern void static_zebra_nht_ask_again(struct static_nexthop *nh);

/* A route to zebra, an add or a delete: the result of the send. */
extern enum zclient_send_status static_zebra_route_send(bool add, struct zapi_route *api);
extern void static_zebra_init(void);
extern void static_zebra_stop(void);
extern void static_zebra_vrf_register(struct vrf *vrf);
extern void static_zebra_vrf_unregister(struct vrf *vrf);

extern int static_zebra_srv6_manager_get_locator(const char *name);

extern void static_zebra_request_srv6_sid(struct static_srv6_sid *sid);
extern void static_zebra_release_srv6_sid(struct static_srv6_sid *sid);

extern void static_zebra_srv6_sid_install(struct static_srv6_sid *sid);
extern void static_zebra_srv6_sid_uninstall(struct static_srv6_sid *sid);

extern void static_zebra_send_neigh_discovery_req(struct interface *ifp, struct ipaddr *addr);
extern void static_zebra_neigh_get(struct interface *ifp, afi_t afi);
extern void static_zebra_neigh_register(afi_t afi, bool reg);

#ifdef __cplusplus
}
#endif

#endif
