// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-static in mgmtd: the module that the MD-CLI configures, without
 * callbacks.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/northbound.h"

#include "staticd/static_model_rules.h"

const struct frr_yang_module_info frr_static_cli_info = {
	.name = "frr-static",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
