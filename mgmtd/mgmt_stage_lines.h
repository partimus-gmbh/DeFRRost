// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The staging of a load's classic lines into its private target.
 *
 * mgmt_stage_lines() takes mgmtd's share of a configuration file, decoded,
 * in file order, and the target the load owns. It parses each line in the
 * node it is in and never walks up (the stream carries every exit), looks
 * up the line's class (mgmtd/mgmt_stage_class.h) and does what the pure
 * decisions of mgmtd/mgmt_stage.h return: a line it runs edits the target
 * on a staging vty (VTY_STAGE: no frontend session, no commit, no flush,
 * every failed edit primitive sets a sticky flag), a direct line is
 * recorded and never run here, any other line refuses the load. It never
 * commits: the load commits its target once. mgmt_stage_report() turns a
 * refusal into what the load's outcome hears (mgmt_load_decide()).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMT_STAGE_LINES_H_
#define _FRR_MGMT_STAGE_LINES_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lib/command.h"
#include "lib/northbound.h"
#include "mgmtd/mgmt_load.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A line of mgmtd's share of the file, decoded */
struct mgmt_stage_input {
	uint32_t number; /* its line in the file */
	const char *text;
	/*
	 * An `exit` vtysh wrote to bring mgmtd back to the node of the next
	 * line, numbered as the last line of the block it closes (at the end
	 * of the file: the file's last line).
	 */
	bool written_exit;
};

/* A direct line: run after an accepted load, in this order, on a vty of its own */
struct mgmt_stage_direct {
	uint32_t number;
	enum node_type node;	     /* the node it runs in */
	enum mgmt_stage_node effect; /* it opens a block of direct lines, leaves one, or neither */
	char *text;
};

/* What a line staging accepted wrote: a warning, or why it changed nothing */
struct mgmt_stage_note {
	uint32_t number;
	char *text;
};

struct mgmt_stage_outcome {
	enum mgmt_load_staging staging;
	/* the line that refused the load (an open direct block: the last line), else 0 */
	uint32_t refused_line;
	bool refused_written_exit; /* that line is an exit vtysh wrote */
	/* why: what the line's handler said, or what staging found */
	char *refused_text;
	/* the direct lines (darr), balanced: every block they open they close */
	struct mgmt_stage_direct *direct;
	/* what the accepted lines wrote (darr), in their order */
	struct mgmt_stage_note *notes;
};

/*
 * Stage lines[0..n-1] into target. The outcome is filled on every path;
 * free it with mgmt_stage_outcome_fini(). On a refusal the target holds
 * what the lines before the refused one edited: the load frees it.
 */
extern void mgmt_stage_lines(struct nb_config *target, const struct mgmt_stage_input *lines,
			     size_t n, struct mgmt_stage_outcome *outcome);
extern void mgmt_stage_outcome_fini(struct mgmt_stage_outcome *outcome);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMT_STAGE_LINES_H_ */
