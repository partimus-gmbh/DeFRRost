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
/* the container of frr-zebra that holds the classic router wide settings */
#define ROUTER_MODEL_ZEBRA "/frr-zebra:zebra"

struct nb_config;
struct nb_config_cbs;

/* frr-router in mgmtd: the module without callbacks, with the rules below. */
extern const struct frr_yang_module_info frr_router_cli_info;
/* frr-router in zebra, which applies it (zebra_router_nb.c) */
extern const struct frr_yang_module_info frr_router_info;
/* the features of frr-router this build has */
extern const char *const router_model_features[];

/*
 * The rules of frr-router that read the configuration alone
 * (zebra_router_model.c), and the nodes of other modules whose changes run
 * them.
 */
extern int zebra_router_validate_candidate(const struct nb_config *candidate,
					   const struct nb_config_cbs *changes, char *errmsg,
					   size_t errmsg_len);
extern const char *const zebra_router_validate_on[];

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ROUTER_MODEL_H_ */
