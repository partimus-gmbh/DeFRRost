// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The imports of one VPN path in the VRFs, as a pure step: what a pass over
 * them is run for and the state of the path give a gate, the gate with the
 * answer of one target and the imports that target has gives the ops. No
 * table, lock, log or I/O: the pass in bgp_mplsvpn.c asks the targets, reads
 * the have list from the path's record and applies the ops in their order.
 *
 * An import is keyed by its target alone. How it forwards is no part of the
 * key: a path that changes from an MPLS label to an SRv6 service keeps its
 * import, which is rewritten.
 */

#ifndef _FRR_BGP_VRF_IMPORT_H
#define _FRR_BGP_VRF_IMPORT_H

/* What a pass is run for. */
enum vrf_import_op {
	/* the path or a target changed: the imports become what is wanted now */
	VRF_IMPORT_UPDATE = 1,
	/* the path is no route any more: its imports go, whatever is wanted */
	VRF_IMPORT_OUT,
	/* the path leaves its table: as OUT */
	VRF_IMPORT_REAP,
	/* one target takes back all it imported: its import goes, held or not */
	VRF_IMPORT_DRAIN,
};

/* The path, by its own flags. */
enum vrf_import_source {
	VRF_IMPORT_SOURCE_LIVE = 1,
	/* flagged removed */
	VRF_IMPORT_SOURCE_REMOVED,
	/* kept as history by dampening */
	VRF_IMPORT_SOURCE_HISTORY,
};

enum vrf_import_gate {
	/* every live import goes at once, in scope or not */
	VRF_IMPORT_GATE_REMOVE_EVERYWHERE = 1,
	/* every live import of the targets in scope goes at once */
	VRF_IMPORT_GATE_REMOVE_IN_SCOPE,
	/* a leak hold is taken: its release decides, nothing changes now */
	VRF_IMPORT_GATE_NOTE,
	/* each target in scope is asked */
	VRF_IMPORT_GATE_ASK,
};

/* What a target says of the path. */
enum vrf_import_answer {
	VRF_IMPORT_WANTED = 1,
	VRF_IMPORT_REFUSED,
	/* the target imports nothing, or the path came from it */
	VRF_IMPORT_INACTIVE,
};

/* An import of the target that the path's record lists. */
struct vrf_import_have {
	/* the import is flagged removed */
	bool removed;
};

enum vrf_import_plan_op_kind {
	/* withdraw the import have[] */
	VRF_IMPORT_PLAN_REMOVE = 1,
	/* rewrite the import have[] */
	VRF_IMPORT_PLAN_WRITE,
	/* rewrite the removed import have[] and take it back */
	VRF_IMPORT_PLAN_RESTORE,
	/* make an import */
	VRF_IMPORT_PLAN_ADD,
};

struct vrf_import_plan_op {
	uint8_t kind;
	/* REMOVE: the path is wanted and an earlier import is kept */
	bool duplicate;
	/* REMOVE, WRITE, RESTORE: the index into the have list */
	unsigned int have;
};

/* The most ops a plan of n imports returns. */
#define VRF_IMPORT_PLAN_MAX(n) ((n) + 1)

/*
 * The gate, before any policy is read. held: a leak hold is taken. An OUT
 * and a REAP win over the hold, the scope and the import policies, a DRAIN
 * over the hold and the policy of its target. A path that is no route any
 * more needs no answer, held or not.
 */
extern enum vrf_import_gate vrf_import_gate(enum vrf_import_op op, enum vrf_import_source source,
					    bool held);

/*
 * The plan of one target. have lists its imports of the path in the order
 * of the record. answer is read for the gate ASK and a target in scope only.
 * A wanted path keeps the first live import (WRITE) and the others go
 * first, else its first removed one comes back (RESTORE), else one is made
 * (ADD). In every other case that decides the target each live import goes.
 * A removed import that is not restored is left to its reap. ops holds
 * VRF_IMPORT_PLAN_MAX(n). Returns the number of ops.
 */
extern unsigned int vrf_import_plan(enum vrf_import_gate gate, bool in_scope,
				    enum vrf_import_answer answer,
				    const struct vrf_import_have *have, unsigned int n,
				    struct vrf_import_plan_op *ops);

/*
 * What a running pass over the imports of one path does, run by run. An
 * import made or removed changes the aggregates of its VRF, and what those
 * publish can come back to the same path: with a second pass over it while an
 * import is in hand. That inner request goes to the running pass
 * (vrf_import_run_take()), which goes on or, after the write in hand, starts
 * again from the gate (vrf_import_run_again()). So a path has one pass at a
 * time, and an import is flagged or written by one hand.
 *
 * It ends:
 * - A run that only removes (OUT, REAP, DRAIN, a path that is no route) makes
 *   no import. It starts again only after it removed one, so such runs in a
 *   row are at most one more than the live imports.
 * - A run that asks the targets can make imports. The pass has a number of
 *   them. When they are used up it turns into an OUT, which no later request
 *   changes, and the point above ends it.
 */
struct vrf_import_run {
	/* what the caller of the pass asked for, OUT once the runs are used up */
	enum vrf_import_op asked;
	/* what the run in hand does, or the next one where again is set */
	enum vrf_import_op op;
	/* every target, else the one the pass was started for */
	bool all;
	/* an inner request is recorded */
	bool again;
	/* the runs left that may ask the targets */
	unsigned int asks;
	/* the runs were used up: the path has no import, wanted or not */
	bool gave_up;
};

/* A pass for op on every target or on one, with asks runs of UPDATE, at least one. */
extern void vrf_import_run_start(struct vrf_import_run *run, enum vrf_import_op op, bool all,
				 unsigned int asks);

/*
 * The request op for the path of the running pass. same: it is for the one
 * target the pass was started for. An OUT or a REAP under one is covered: the
 * run in hand removes every import. All else is recorded:
 * - Where the pass was started for an OUT or a REAP it stays that: its caller
 *   takes the path away after it, whatever happened in between.
 * - Else the last request wins. An aggregate that replaces its summary can
 *   take a path away and bring it back in one write, and the last request is
 *   of the path as it is now. A DRAIN beside other targets becomes an UPDATE
 *   of all: the target that drains wants nothing. In a hold its release
 *   decides them.
 * Returns whether it was recorded.
 */
extern bool vrf_import_run_take(struct vrf_import_run *run, enum vrf_import_op op, bool same);

/* After a run: whether another one follows, which op and all then describe. */
extern bool vrf_import_run_again(struct vrf_import_run *run);

#endif /* _FRR_BGP_VRF_IMPORT_H */
