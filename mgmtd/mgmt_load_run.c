// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The run of one configuration load request in mgmtd, without I/O
 * (mgmtd/mgmt_load_run.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <string.h>

#include "mgmtd/mgmt_load_run.h"

void mgmt_load_run_init(struct mgmt_load_run *run, enum mgmt_load_mode mode, bool run_direct)
{
	memset(run, 0, sizeof(*run));
}

void mgmt_load_run_step(struct mgmt_load_run *run, enum mgmt_load_run_event event,
			struct mgmt_load_run_actions *actions)
{
	memset(actions, 0, sizeof(*actions));
}

bool mgmt_load_answer(const struct mgmt_load_outcome *out, const struct mgmt_load_facts *facts,
		      struct config_load_answer *a)
{
	memset(a, 0, sizeof(*a));
	return false;
}

bool mgmt_load_line_reserved(const char *text)
{
	return false;
}
