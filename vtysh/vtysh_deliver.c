// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Where vtysh sends a configuration line, and the node context of the
 * recipient that takes it, without I/O (vtysh/vtysh_deliver.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "vtysh/vtysh_deliver.h"

unsigned int vtysh_deliver_targets(const struct vtysh_deliver_in *in)
{
	return in->mask & ~in->excluded & ~in->capture & in->at_start & ~in->replaced;
}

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
	/* a reconnected recipient is a new vty, in another node */
	out->fail = connect & in->at_start & (~in->now | in->replaced);
	out->deliver = connect & in->at_start & in->now & ~in->replaced;
	/*
	 * A line only excluded recipients take succeeds, vtysh's node follows
	 * it. One whose recipients are all not running has nobody: it fails.
	 */
	out->no_recipient = eligible && !(eligible & ~out->skip_absent);
	out->ok = !out->fail && !out->no_recipient;
	out->local_handler = out->ok;
}

unsigned int vtysh_deliver_stage_recipients(unsigned int at_start, unsigned int excluded)
{
	return at_start & ~excluded;
}

bool vtysh_deliver_conn_target(const struct vtysh_deliver_conn *conn)
{
	return conn->gen_start && conn->gen_now == conn->gen_start;
}

void vtysh_deliver_connections(const struct vtysh_deliver_conn *conn, unsigned int n,
			       unsigned int bit, struct vtysh_deliver_in *in)
{
	bool any = false, all = true;

	for (unsigned int i = 0; i < n; i++) {
		if (!conn[i].gen_start)
			continue;
		any = true;
		if (conn[i].gen_now && conn[i].gen_now != conn[i].gen_start)
			in->replaced |= bit;
		if (!vtysh_deliver_conn_target(&conn[i]) || !conn[i].written)
			all = false;
	}
	if (any)
		in->at_start |= bit;
	if (any && all)
		in->now |= bit;
}

static bool config_node(enum node_type node)
{
	return node > CONFIG_NODE && node < NODE_TYPE_MAX;
}

/*
 * The exits from at up to match, following the registered parents: -1 when
 * match is not at or above at, or the parents of at do not end in
 * CONFIG_NODE.
 */
static int exits_to(const enum node_type *parent, enum node_type at, enum node_type match)
{
	int exits = 0;

	while (at != match) {
		if (!config_node(at) || exits >= NODE_TYPE_MAX)
			return -1;
		at = parent[at];
		exits++;
	}
	return exits;
}

bool vtysh_deliver_context(const enum node_type *parent, enum node_type at, enum node_type match,
			   enum vtysh_node_effect effect, enum node_type entered,
			   unsigned int *exits, enum node_type *after)
{
	int n = exits_to(parent, at, match);

	/* a match below CONFIG_NODE never comes, a broken chain above at refuses too */
	if (n < 0 || exits_to(parent, at, CONFIG_NODE) < 0)
		return false;

	switch (effect) {
	case VTYSH_NODE_LEAVES:
		if (match == CONFIG_NODE)
			return false;
		*after = parent[match];
		break;
	case VTYSH_NODE_ENTERS:
		/* where the node was entered from does not count: its parents do */
		if (!config_node(entered) || exits_to(parent, entered, CONFIG_NODE) < 0)
			return false;
		*after = entered;
		break;
	case VTYSH_NODE_STAYS:
	case VTYSH_NODE_EFFECT_COUNT:
		*after = match;
		break;
	}
	*exits = n;
	return true;
}

bool vtysh_deliver_context_end(const enum node_type *parent, enum node_type at, unsigned int *exits)
{
	int n = exits_to(parent, at, CONFIG_NODE);

	if (n < 0)
		return false;
	*exits = n;
	return true;
}
