// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_vrf_import.h"

enum vrf_import_gate vrf_import_gate(enum vrf_import_op op, enum vrf_import_source source,
				     bool held)
{
	if (op == VRF_IMPORT_OUT || op == VRF_IMPORT_REAP)
		return VRF_IMPORT_GATE_REMOVE_EVERYWHERE;
	if (op == VRF_IMPORT_DRAIN || source != VRF_IMPORT_SOURCE_LIVE)
		return VRF_IMPORT_GATE_REMOVE_IN_SCOPE;
	return held ? VRF_IMPORT_GATE_NOTE : VRF_IMPORT_GATE_ASK;
}

/* The first import whose removed flag is removed, n if there is none. */
static unsigned int first(const struct vrf_import_have *have, unsigned int n, bool removed)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		if (have[i].removed == removed)
			break;
	return i;
}

unsigned int vrf_import_plan(enum vrf_import_gate gate, bool in_scope,
			     enum vrf_import_answer answer, const struct vrf_import_have *have,
			     unsigned int n, struct vrf_import_plan_op *ops)
{
	bool wanted = gate == VRF_IMPORT_GATE_ASK && answer == VRF_IMPORT_WANTED;
	unsigned int keep = wanted ? first(have, n, false) : n;
	unsigned int count = 0;

	if (gate == VRF_IMPORT_GATE_NOTE ||
	    (gate != VRF_IMPORT_GATE_REMOVE_EVERYWHERE && !in_scope))
		return 0;

	for (unsigned int i = 0; i < n; i++)
		if (!have[i].removed && i != keep)
			ops[count++] = (struct vrf_import_plan_op){
				.kind = VRF_IMPORT_PLAN_REMOVE,
				.duplicate = wanted,
				.have = i,
			};
	if (!wanted)
		return count;

	if (keep < n) {
		ops[count++] = (struct vrf_import_plan_op){
			.kind = VRF_IMPORT_PLAN_WRITE,
			.have = keep,
		};
		return count;
	}
	keep = first(have, n, true);
	ops[count++] = (struct vrf_import_plan_op){
		.kind = keep < n ? VRF_IMPORT_PLAN_RESTORE : VRF_IMPORT_PLAN_ADD,
		.have = keep < n ? keep : 0,
	};
	return count;
}

/* The path is no route any more, for every target. */
static bool is_out(enum vrf_import_op op)
{
	return op == VRF_IMPORT_OUT || op == VRF_IMPORT_REAP;
}

void vrf_import_run_start(struct vrf_import_run *run, enum vrf_import_op op, bool all,
			  unsigned int asks)
{
	*run = (struct vrf_import_run){
		.asked = op,
		.op = op,
		.all = all,
		.asks = op == VRF_IMPORT_UPDATE ? asks - 1 : asks,
	};
}

bool vrf_import_run_take(struct vrf_import_run *run, enum vrf_import_op op, bool same)
{
	if (is_out(run->op) && is_out(op))
		return false;

	run->again = true;
	run->all |= !same;
	/* no import is left for a DRAIN after an OUT */
	if (is_out(run->asked) || (op == VRF_IMPORT_DRAIN && is_out(run->op)))
		return true;
	if (op == VRF_IMPORT_DRAIN && (run->op != VRF_IMPORT_DRAIN || run->all))
		op = VRF_IMPORT_UPDATE;
	run->op = op;
	return true;
}

bool vrf_import_run_again(struct vrf_import_run *run)
{
	if (!run->again)
		return false;
	run->again = false;
	if (run->op != VRF_IMPORT_UPDATE)
		return true;
	if (run->asks) {
		run->asks--;
		return true;
	}
	run->asked = run->op = VRF_IMPORT_OUT;
	run->gave_up = true;
	return true;
}
