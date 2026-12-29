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

/*
 * Whether vrrpd may use ifp's device: the zebra of the current session
 * reported the device and did not delete it. An interface object an
 * earlier zebra reported may name a device that is gone.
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
