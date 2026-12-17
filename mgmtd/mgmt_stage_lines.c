// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The staging of a load's classic lines into its private target
 * (mgmtd/mgmt_stage_lines.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "mgmtd/mgmt_stage_lines.h"

void mgmt_stage_lines(struct nb_config *target, const struct mgmt_stage_input *lines, size_t n,
		      struct mgmt_stage_outcome *outcome)
{
	memset(outcome, 0, sizeof(*outcome));
}

void mgmt_stage_outcome_fini(struct mgmt_stage_outcome *outcome)
{
	memset(outcome, 0, sizeof(*outcome));
}
