// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Static routes in the MD-CLI (frr-static): the module as mgmtd loads it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _STATIC_MODEL_RULES_H_
#define _STATIC_MODEL_RULES_H_

#ifdef __cplusplus
extern "C" {
#endif

/* the static routes of an l3vpn */
#define STATIC_MODEL_L3VPN  "/frr-services:services/l3vpn"
#define STATIC_MODEL_ROUTES STATIC_MODEL_L3VPN "/frr-static:static-routes"

/* frr-static in mgmtd: the module without callbacks. */
extern const struct frr_yang_module_info frr_static_cli_info;

#ifdef __cplusplus
}
#endif

#endif /* _STATIC_MODEL_RULES_H_ */
