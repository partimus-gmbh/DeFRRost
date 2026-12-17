// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The staging class of mgmtd's installed commands (mgmtd/mgmt_stage_class.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "mgmtd/mgmt_stage_class.h"

const struct mgmt_stage_class_entry *mgmt_stage_class_lookup(enum node_type node,
							     const struct cmd_element *el)
{
	return NULL;
}

size_t mgmt_stage_class_count(enum node_type node, const char *string)
{
	return 0;
}
