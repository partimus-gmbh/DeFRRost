// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The staging of a load's classic lines, one line at a time, without I/O
 * (mgmtd/mgmt_stage.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <string.h>

#include "mgmtd/mgmt_stage.h"

void mgmt_stage_line_step(const struct mgmt_stage_line *line, struct mgmt_stage_step *step)
{
	memset(step, 0, sizeof(*step));
}

void mgmt_stage_end(bool in_direct, bool sticky, struct mgmt_stage_step *step)
{
	memset(step, 0, sizeof(*step));
}

enum mgmt_load_staging mgmt_stage_report(enum mgmt_stage_reason reason)
{
	return MGMT_LOAD_STAGE_OK;
}
