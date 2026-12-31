// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vrrpd as a process of the northbound and a backend of mgmtd: the YANG
 * modules with the callback tables it loads, and the paths it takes from
 * mgmtd besides the policy roots (lib/mgmt_be_daemon.h). Initializers, for
 * vrrpd's main() and the unit programs that check them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef __VRRP_BACKEND_H__
#define __VRRP_BACKEND_H__

#include "lib/filter.h"
#include "lib/if.h"
#include "lib/vrf.h"

#include "vrrp.h"

/* The state of the groups. Their configuration is zebra's */
extern const struct frr_yang_module_info frr_vrrp_state_info;

#define VRRP_YANG_MODULES                                                                         \
	&frr_filter_info, &frr_vrf_info, &frr_interface_info, &frr_vrrp_state_info

#endif /* __VRRP_BACKEND_H__ */
