// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_vrf_import.h"

enum vrf_import_gate vrf_import_gate(enum vrf_import_op op, enum vrf_import_source source,
				     bool held)
{
	if (op != VRF_IMPORT_UPDATE)
		return VRF_IMPORT_GATE_REMOVE_EVERYWHERE;
	if (source != VRF_IMPORT_SOURCE_LIVE)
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
