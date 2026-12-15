// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of frr-bfd that read the configuration alone. mgmtd runs them
 * on every commit that changes frr-bfd, before any backend sees it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/northbound.h"

#include "bfd_model.h"

const struct frr_yang_module_info frr_bfd_cli_info = {
	.name = "frr-bfd",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
