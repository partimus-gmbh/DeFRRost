// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The decisions of a configuration load in mgmtd, without I/O
 * (mgmtd/mgmt_load.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <string.h>

#include "mgmtd/mgmt_load.h"

void mgmt_load_decide(const struct mgmt_load_input *in, struct mgmt_load_outcome *out)
{
	memset(out, 0, sizeof(*out));
}

void mgmt_gate_init(struct mgmt_gate *gate, enum mgmt_gate_conf conf,
		    struct mgmt_gate_actions *actions)
{
	memset(gate, 0, sizeof(*gate));
	memset(actions, 0, sizeof(*actions));
}

void mgmt_gate_step(struct mgmt_gate *gate, enum mgmt_gate_event event,
		    struct mgmt_gate_actions *actions)
{
	memset(actions, 0, sizeof(*actions));
}
