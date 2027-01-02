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

struct zapi_vrrp_report;
/* vrrpd has said all that it runs, zebra gives its words from now on */
extern void vrrp_zebra_subscribe(void);
extern void vrrp_zebra_report(const struct zapi_vrrp_report *report);
/* There is a session */
extern bool vrrp_zebra_is_there(void);

#endif /* __VRRP_ZEBRA_H__ */
