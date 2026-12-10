// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The northbound of frr-defaults: the leaf /frr-defaults:defaults/profile
 * is the active profile of defaults.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_DEFAULTS_NB_H
#define _FRR_DEFAULTS_NB_H

#include "northbound.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FRR_DEFAULTS_XPATH "/frr-defaults:defaults"

/* every daemon loads it (nb_init()), every backend of mgmtd subscribes */
extern const struct frr_yang_module_info frr_defaults_nb_info;

/* nb_init(): a change of a transaction is announced at its end */
extern void frr_defaults_nb_init(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_DEFAULTS_NB_H */
