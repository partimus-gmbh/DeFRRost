// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The commands of zebra's FPM (frr-zebra-fpm), which mgmtd serves.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_DPLANE_FPM_NL_CLI_H
#define _ZEBRA_DPLANE_FPM_NL_CLI_H

#ifdef __cplusplus
extern "C" {
#endif

extern const struct frr_yang_module_info frr_zebra_fpm_cli_info;

extern void zebra_fpm_cli_init(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_DPLANE_FPM_NL_CLI_H */
