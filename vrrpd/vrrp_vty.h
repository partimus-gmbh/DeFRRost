// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * VRRP CLI commands.
 * Copyright (C) 2018-2019 Cumulus Networks, Inc.
 * Quentin Young
 */
#ifndef __VRRP_VTY_H__
#define __VRRP_VTY_H__

#include "lib/northbound.h"

void vrrp_vty_init(void);

/* vrrp_cli.c, in mgmtd: the configuration commands and their text */
extern const struct frr_yang_module_info frr_vrrpd_cli_info;
void vrrp_cli_init(void);

#endif /* __VRRP_VTY_H__ */
