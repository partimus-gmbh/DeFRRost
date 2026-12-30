// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The IPv6 router advertisements of the virtual routers on interfaces,
 * /frr-vrrp:vrrp/group/ipv6/router-advertisement
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_VRRP_RA_H
#define _ZEBRA_VRRP_RA_H

#include "zebra/zebra_vrrp_group.h"

#ifdef __cplusplus
extern "C" {
#endif

/* What is known at the moment of a group that is enabled and has the container enabled, too */
struct zvgrp_ra_now {
	bool master; /* this node, by the present configuration */
	bool open;   /* its IPv6 device: shown to be held no more, and it can send */
	bool whole;  /* the device has all addresses, and what is sent to its MAC arrives */
	bool source; /* the link-local address is on the device, and not tentative */
};

enum zvgrp_ra_state {
	ZVGRP_RA_SENDING,
	ZVGRP_RA_STANDBY,
	ZVGRP_RA_CLOSED,
	ZVGRP_RA_NOT_WHOLE,
	ZVGRP_RA_NO_SOURCE,
};

/*
 * Whether the group advertises its router from this node, else the first reason why not.
 * The interface's own "ipv6 nd" has no part in it: that is another router, at the address of
 * the interface itself.
 */
extern enum zvgrp_ra_state zvgrp_ra_decide(const struct zvgrp_ra_now *now);

/*
 * The groups of the configuration instead of those before, by interface and number. They
 * have to stay until the next call. NULL: none. A group that was there keeps its sender, one
 * that is disabled has none from then on.
 */
extern void zvgrps_ra_config(const struct zvgrp *groups);
/* Brings each sender in line with the devices, in each pass behind their owner */
extern void zvgrps_ra_pass(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_VRRP_RA_H */
