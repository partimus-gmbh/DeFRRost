// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What vtysh writes to each connection of a daemon, what follows from the
 * answer, and how a load or a configuration stops, without I/O
 * (vtysh/vtysh_deliver.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "vtysh/vtysh_deliver.h"
#include "vtysh/vtysh_load.h"

bool vtysh_conn_member(const struct vtysh_scope *scope, const struct vtysh_conn *c)
{
	return false;
}

void vtysh_send_plan(const struct vtysh_scope *scope, const struct vtysh_conn *c,
		     enum vtysh_send_kind kind, struct vtysh_send_plan *plan)
{
	memset(plan, 0, sizeof(*plan));
}

void vtysh_send_done(const struct vtysh_scope *scope, const struct vtysh_conn *c,
		     enum vtysh_send_kind kind, const struct vtysh_send_plan *plan, bool retried,
		     enum vtysh_send_result result, struct vtysh_send_done *done)
{
	memset(done, 0, sizeof(*done));
}

bool vtysh_send_next(enum vtysh_deliver_executor executor, enum vtysh_send_kind kind,
		     enum vtysh_send_outcome outcome, enum vtysh_send_result result)
{
	return true;
}

void vtysh_line_add(struct vtysh_line_in *in, unsigned int bit, const struct vtysh_send_plan *plan,
		    enum vtysh_send_outcome outcome, enum vtysh_send_result result)
{
}

void vtysh_line_decide(const struct vtysh_line_in *in, struct vtysh_line_out *out)
{
	memset(out, 0, sizeof(*out));
}

enum vtysh_stop_action vtysh_stop_conn(const struct vtysh_conn *c, bool load_ends)
{
	return VTYSH_STOP_KEEP;
}

enum vtysh_stop_action vtysh_stop_end_done(enum vtysh_send_result result)
{
	return VTYSH_STOP_KEEP;
}

int vtysh_command_stopped(int status, bool stopped, int *node)
{
	return status;
}

bool vtysh_configure_again(int status, bool stopped, unsigned int tries)
{
	return false;
}

bool vtysh_save_whole(unsigned int excluded, unsigned int unreachable)
{
	return true;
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
