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
	return in->mask & ~in->excluded & ~in->capture & in->at_start;
}

void vtysh_deliver_decide(const struct vtysh_deliver_in *in, struct vtysh_deliver_out *out)
{
	unsigned int eligible = in->mask & ~in->excluded;
	unsigned int connect = eligible & ~in->capture;

	memset(out, 0, sizeof(*out));
	out->match_mask = in->mask;
	out->skip_excluded = in->mask & in->excluded;
	out->capture = eligible & in->capture;
	out->skip_absent = connect & ~in->at_start;
	out->fail = connect & in->at_start & ~in->now;
	out->deliver = connect & in->at_start & in->now;
	out->ok = !out->fail;
	out->local_handler = out->ok;
}

unsigned int vtysh_deliver_stage_recipients(unsigned int at_start, unsigned int excluded)
{
	return at_start & ~excluded;
}

bool vtysh_deliver_context(const enum node_type *parent, enum node_type at, enum node_type match,
			   enum vtysh_node_effect effect, enum node_type entered,
			   unsigned int *exits, enum node_type *after)
{
	return false;
}

bool vtysh_deliver_context_end(const enum node_type *parent, enum node_type at, unsigned int *exits)
{
	return false;
}

bool vtysh_deliver_conn_target(const struct vtysh_deliver_conn *conn)
{
	return conn->gen_now > 0;
}

void vtysh_deliver_connections(const struct vtysh_deliver_conn *conn, unsigned int n,
			       unsigned int bit, struct vtysh_deliver_in *in)
{
	for (unsigned int i = 0; i < n; i++) {
		if (conn[i].gen_now)
			in->at_start |= bit;
		if (conn[i].gen_now && conn[i].written)
			in->now |= bit;
	}
}
