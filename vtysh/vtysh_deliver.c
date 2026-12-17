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
	memset(out, 0, sizeof(*out));
}

unsigned int vtysh_deliver_stage_recipients(unsigned int at_start, unsigned int excluded)
{
	return 0;
}

bool vtysh_deliver_context(const struct vtysh_node_path *path, enum node_type match,
			   enum vtysh_node_effect effect, enum node_type entered,
			   unsigned int *exits, struct vtysh_node_path *after)
{
	*exits = 0;
	memset(after, 0, sizeof(*after));
	return false;
}

unsigned int vtysh_deliver_context_end(const struct vtysh_node_path *path)
{
	return 0;
}
