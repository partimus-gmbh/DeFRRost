// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-system, see system_model.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "northbound.h"
#include "system_model.h"

const struct frr_yang_module_info frr_system_nb_info = {
	.name = "frr-system",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
