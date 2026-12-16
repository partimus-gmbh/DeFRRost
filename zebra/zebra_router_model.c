// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-router in mgmtd: the module that the MD-CLI configures, without
 * callbacks.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/northbound.h"

#include "zebra/zebra_router_model.h"

static const char *const router_model_features[] = {
#ifdef HAVE_SCRIPTING
	"scripting",
#endif
	NULL,
};

const struct frr_yang_module_info frr_router_cli_info = {
	.name = "frr-router",
	.ignore_cfg_cbs = true,
	.features = (const char **)router_model_features,
	.nodes = { { .xpath = NULL } },
};
