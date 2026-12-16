// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-system, this router as a whole in the MD-CLI: its name, its domain,
 * whether it takes reserved address ranges, and the logging of all its
 * daemons. Every daemon applies it (nb_init() loads it).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_SYSTEM_MODEL_H
#define _FRR_SYSTEM_MODEL_H

#include "northbound.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SYSTEM_MODEL_TOP "/frr-system:system"

extern const struct frr_yang_module_info frr_system_nb_info;

/*
 * Whether frr-system holds this router's host settings (name, domain,
 * reserved ranges) in the configuration root, NULL for none. Its tree
 * then prints them, the values the process runs with are not printed
 * again as commands of the other model.
 */
extern bool system_model_holds_host(const struct lyd_node *root);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_SYSTEM_MODEL_H */
