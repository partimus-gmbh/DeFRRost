// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The router wide settings of zebra in the MD-CLI (frr-router): the module
 * as mgmtd loads it, and its rules that read the configuration alone.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_ROUTER_MODEL_H_
#define _ZEBRA_ROUTER_MODEL_H_

#ifdef __cplusplus
extern "C" {
#endif

#define ROUTER_MODEL_TOP "/frr-router:router"

/* frr-router in mgmtd: the module without callbacks. */
extern const struct frr_yang_module_info frr_router_cli_info;

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ROUTER_MODEL_H_ */
