// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * VRRP ARP handling.
 * Copyright (C) 2018-2019 Cumulus Networks, Inc.
 * Quentin Young
 */
#ifndef __VRRP_ARP_H__
#define __VRRP_ARP_H__

#include <zebra.h>

#include "vrrp.h"

/* FIXME: Use the kernel define for this */
#define HWTYPE_ETHER 1

extern void vrrp_garp_init(void);
extern void vrrp_garp_fini(void);
extern bool vrrp_garp_is_init(void);
/*
 * Gratuitous ARP for v4, or for each IPv4 address of addrs, from ifp: the
 * macvlan that holds them, which is r's own unless r is an IPv6 router
 * that elects for IPv4 addresses too. r counts what was sent.
 */
extern void vrrp_garp_send(struct vrrp_router *r, struct interface *ifp, const struct in_addr *v4);
extern void vrrp_garp_send_all(struct vrrp_router *r, struct interface *ifp, struct list *addrs);

#endif /* __VRRP_ARP_H__ */
