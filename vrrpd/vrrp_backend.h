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
#include "vrrp_services.h"

#define VRRP_YANG_MODULES                                                                         \
	&frr_filter_info, &frr_vrf_info, &frr_interface_info, &frr_vrrpd_info,                    \
		&frr_services_vrrpd_info

/*
 * The classic groups of frr-vrrpd with the interface entries they live
 * under, and the sets of redundancy-mode vrrp.
 */
#define VRRP_CONFIG_XPATHS "/frr-interface:lib", VRRP_SERVICES_CONFIG_XPATHS

/* the state of the classic groups */
#define VRRP_OPER_XPATHS "/frr-interface:lib/interface/frr-vrrpd:vrrp"

#endif /* __VRRP_BACKEND_H__ */
