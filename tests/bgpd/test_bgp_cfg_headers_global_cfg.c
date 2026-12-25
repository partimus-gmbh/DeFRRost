// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* This header as the first and only include of a file: see test_bgp_cfg_headers.c. */
#include "bgpd/bgp_global_cfg.h"

/* The program prints this, so it does not link without this file. */
char test_bgp_cfg_headers_global_cfg[] = "bgpd/bgp_global_cfg.h";
