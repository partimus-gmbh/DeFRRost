// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The module frr-policy in mgmtd, see mgmt_policy.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "mgmtd/mgmt_policy.h"

const struct frr_yang_module_info frr_policy_cli_info = {
	.name = "frr-policy",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
