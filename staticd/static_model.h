// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * staticd as a backend of mgmtd for frr-static (static_model.c).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _STATIC_MODEL_H_
#define _STATIC_MODEL_H_

#ifdef __cplusplus
extern "C" {
#endif

/* the routes of frr-static, each an object that staticd applies whole */
extern const struct frr_yang_module_info frr_static_info;
/* the l3vpn entries of frr-services, whose VRF holds their routes */
extern const struct frr_yang_module_info frr_services_staticd_info;
/* frr-bfd in staticd: the profiles, held for the validation of the leafref of a gateway's */
extern const struct frr_yang_module_info frr_bfd_staticd_info;

#ifdef __cplusplus
}
#endif

#endif /* _STATIC_MODEL_H_ */
