// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The staging class of every command mgmtd installs in a configuration
 * node (mgmtd/mgmt_stage_class.h).
 *
 * The array is the output of tests/mgmtd/test_mgmt_stage_table: it writes
 * mgmt_stage_class_table.generated when the table does not match mgmtd's
 * installed commands. Re-make the array from that file and clang-format,
 * never by hand.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "mgmtd/mgmt_stage_class.h"

#define ENTRY(n, s, c, e, to)                                                                     \
	{ .node = (n), .string = (s), .cls = (c), .effect = (e), .enters = (to) }
#define MODEL(n, s)	 ENTRY(n, s, MGMT_STAGE_MODEL, MGMT_STAGE_NODE_NONE, 0)
#define SPLIT(n, s)	 ENTRY(n, s, MGMT_STAGE_SPLIT, MGMT_STAGE_NODE_NONE, 0)
#define STRUCTURAL(n, s) ENTRY(n, s, MGMT_STAGE_STRUCTURAL, MGMT_STAGE_NODE_NONE, 0)
#define EXIT(n, s)	 ENTRY(n, s, MGMT_STAGE_STRUCTURAL, MGMT_STAGE_NODE_EXIT, 0)
#define DEFERRED(n, s)	 ENTRY(n, s, MGMT_STAGE_DEFERRED, MGMT_STAGE_NODE_NONE, 0)
#define OPENS(n, s, to)	 ENTRY(n, s, MGMT_STAGE_DEFERRED, MGMT_STAGE_NODE_ENTER, to)
#define REFUSED(n, s)	 ENTRY(n, s, MGMT_STAGE_REFUSED, MGMT_STAGE_NODE_NONE, 0)

const struct mgmt_stage_class_entry mgmt_stage_class_table[] = {};

const size_t mgmt_stage_class_table_len = array_size(mgmt_stage_class_table);
