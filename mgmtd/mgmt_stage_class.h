// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The staging class of every command mgmtd installs in a configuration
 * node, as data: one entry per node and command string (whitespace runs
 * count as one space). mgmtd/mgmt_stage_class_table.c holds the entries,
 * tests/mgmtd/test_mgmt_stage_table.c checks them against mgmtd's real
 * command tables: every installed element has exactly one entry, no entry
 * is stale, a model or split entry is attributed (CMD_ATTR_YANG).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMT_STAGE_CLASS_H_
#define _FRR_MGMT_STAGE_CLASS_H_

#include <stddef.h>

#include "lib/command.h"
#include "mgmtd/mgmt_stage.h"

#ifdef __cplusplus
extern "C" {
#endif

struct mgmt_stage_class_entry {
	enum node_type node;
	const char *string;
	enum mgmt_stage_class cls;
	/*
	 * For a line staging records instead of running: the node change it
	 * makes. ENTER: a deferred line that opens a block of direct lines in
	 * `enters`. EXIT: an exit, which leaves such a block.
	 */
	enum mgmt_stage_node effect;
	enum node_type enters;
};

extern const struct mgmt_stage_class_entry mgmt_stage_class_table[];
extern const size_t mgmt_stage_class_table_len;

/* The entry of an element installed in node, NULL when it has none */
extern const struct mgmt_stage_class_entry *mgmt_stage_class_lookup(enum node_type node,
								    const struct cmd_element *el);

/* The entries of node and string, in the table's order (for the check) */
extern size_t mgmt_stage_class_count(enum node_type node, const char *string);

/*
 * Release what the lookups built from the table. A later lookup builds it
 * again. mgmtd calls it at its end.
 */
extern void mgmt_stage_class_fini(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMT_STAGE_CLASS_H_ */
