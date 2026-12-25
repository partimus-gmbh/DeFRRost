// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * VRRP Zebra interfacing.
 * Copyright (C) 2018-2019 Cumulus Networks, Inc.
 * Quentin Young
 */
#ifndef __VRRP_ZEBRA_H__
#define __VRRP_ZEBRA_H__

#include <zebra.h>

#include "lib/if.h"

extern void vrrp_zebra_init(void);
extern void vrrp_zebra_terminate(void);
extern void vrrp_zebra_radv_set(struct vrrp_router *r, bool enable);
extern void vrrp_zclient_send_interface_protodown(struct interface *ifp,
						  bool down);
/*
 * Tell zebra which of the devices whose protodown was asked for no classic
 * router has any more. Whatever takes a device from a router ends with it.
 */
extern void vrrp_zebra_protodown_leave(void);

/*
 * Whether vrrpd may use ifp's device and name it to zebra: the zebra of
 * the current session reported the device and did not delete it. An
 * interface object that only the configuration keeps has no device, one
 * an earlier zebra reported may name a device that is gone.
 */
extern bool vrrp_if_known(const struct interface *ifp);

extern int vrrp_ifp_create(struct interface *ifp);
extern int vrrp_ifp_up(struct interface *ifp);
extern int vrrp_ifp_down(struct interface *ifp);
extern int vrrp_ifp_destroy(struct interface *ifp);

struct zapi_svc_vrrp_state;
/* ask zebra for the bindings of the vrrp sets */
extern void vrrp_zebra_svc_subscribe(void);
/* report the state of a services instance, -1 if it could not be sent */
extern int vrrp_zebra_svc_state_send(const struct zapi_svc_vrrp_state *st);

#endif /* __VRRP_ZEBRA_H__ */
