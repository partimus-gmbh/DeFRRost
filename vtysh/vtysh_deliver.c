// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Where vtysh sends a configuration line, and the node context of the
 * recipient that takes it, without I/O (vtysh/vtysh_deliver.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "vtysh/vtysh_deliver.h"

void vtysh_deliver_decide(const struct vtysh_deliver_in *in, struct vtysh_deliver_out *out)
{
	unsigned int eligible = in->mask & ~in->excluded;
	unsigned int connect = eligible & ~in->capture;

	memset(out, 0, sizeof(*out));
	out->match_mask = in->mask;
	out->skip_excluded = in->mask & in->excluded;
	out->capture = eligible & in->capture;
	/* not running at the stage's start, as an absent daemon today */
	out->skip_absent = connect & ~in->at_start;
	out->fail = connect & in->at_start & ~in->now;
	out->deliver = connect & in->at_start & in->now;
	/* a line no eligible recipient takes succeeds, vtysh's node follows it */
	out->ok = !out->fail;
	out->local_handler = out->ok;
}

unsigned int vtysh_deliver_stage_recipients(unsigned int at_start, unsigned int excluded)
{
	return at_start & ~excluded;
}

static bool entry_allowed(enum node_type node)
{
	return node > CONFIG_NODE && node < NODE_TYPE_MAX;
}

bool vtysh_deliver_context(const struct vtysh_node_path *path, enum node_type match,
			   enum vtysh_node_effect effect, enum node_type entered,
			   unsigned int *exits, struct vtysh_node_path *after)
{
	unsigned int target = 0;

	/* the innermost entry of match: the recipient leaves what lies inside it */
	if (match != CONFIG_NODE) {
		unsigned int i = path->depth;

		while (i && path->node[i - 1] != match)
			i--;
		if (!i)
			return false;
		target = i;
	}

	switch (effect) {
	case VTYSH_NODE_LEAVES:
		if (!target)
			return false;
		break;
	case VTYSH_NODE_ENTERS:
		if (!entry_allowed(entered) || target >= VTYSH_NODE_PATH_MAX)
			return false;
		break;
	case VTYSH_NODE_STAYS:
	case VTYSH_NODE_EFFECT_COUNT:
		break;
	}

	*exits = path->depth - target;
	*after = *path;
	after->depth = target;
	if (effect == VTYSH_NODE_LEAVES)
		after->depth--;
	else if (effect == VTYSH_NODE_ENTERS)
		after->node[after->depth++] = entered;
	return true;
}

unsigned int vtysh_deliver_context_end(const struct vtysh_node_path *path)
{
	return path->depth;
}
