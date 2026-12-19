// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * staticd as a backend of mgmtd for frr-static (static_model.c).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _STATIC_MODEL_H_
#define _STATIC_MODEL_H_

#include "lib/filter.h"
#include "lib/if.h"
#include "lib/keychain.h"
#include "lib/mgmt_be_client.h"
#include "lib/routing_nb.h"
#include "lib/srv6.h"
#include "lib/vrf.h"

#include "staticd/static_nb.h"

#ifdef __cplusplus
extern "C" {
#endif

/* the routes of frr-static, each an object that staticd applies whole */
extern const struct frr_yang_module_info frr_static_info;

struct static_nexthop;
struct static_plan_nh;
/* The hooks of a transaction's apply. */
extern void static_model_init(void);

/* A next hop staticd holds, as the plan and the publisher see it. */
extern void static_nexthop_plan(const struct static_nexthop *nh, struct static_plan_nh *out);
/* the l3vpn entries of frr-services, whose VRF holds their routes */
extern const struct frr_yang_module_info frr_services_staticd_info;
/* frr-bfd in staticd: the profiles, held for the validation of the leafref of a gateway's */
extern const struct frr_yang_module_info frr_bfd_staticd_info;

/*
 * staticd's YANG modules with their callback tables, an initializer: the
 * daemon and the unit programs that check its tables load this one list.
 */
#define STATICD_YANG_MODULES                                                                      \
	&frr_backend_info, &frr_filter_info, &frr_interface_info, &frr_vrf_info,                  \
		&frr_routing_info, &frr_staticd_info, &ietf_srv6_types_info,                      \
		&frr_services_staticd_info, &frr_static_info, &frr_bfd_staticd_info,              \
		&frr_key_chain_validate_info

/* staticd as a backend of mgmtd, besides the policy roots (lib/mgmt_be_daemon.h) */
extern const struct mgmt_be_client_cbs staticd_mgmt_backend;

#ifdef __cplusplus
}
#endif

#endif /* _STATIC_MODEL_H_ */
