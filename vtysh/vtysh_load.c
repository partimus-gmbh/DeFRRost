// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vtysh's side of a configuration load, without I/O (vtysh/vtysh_load.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "config_load.h"
#include "memory.h"
#include "vtysh/vtysh_load.h"

void vtysh_load_capture_init(struct vtysh_load_capture *c)
{
	memset(c, 0, sizeof(*c));
	c->at = CONFIG_NODE;
}

void vtysh_load_capture_free(struct vtysh_load_capture *c)
{
	XFREE(MTYPE_TMP, c->buf);
	vtysh_load_capture_init(c);
}

void vtysh_load_capture_read(struct vtysh_load_capture *c, unsigned long number)
{
}

bool vtysh_load_capture_line(struct vtysh_load_capture *c, const enum node_type *parent,
			     unsigned long number, const char *text, enum node_type match,
			     enum vtysh_node_effect effect, enum node_type entered)
{
	return false;
}

bool vtysh_load_capture_end(struct vtysh_load_capture *c, const enum node_type *parent)
{
	return false;
}

bool vtysh_load_capture_section(struct vtysh_load_capture *c, unsigned long number,
				const char *divider, const char *section, size_t len)
{
	return false;
}

enum vtysh_load_result vtysh_load_result(bool submitted, const char *answer)
{
	return VTYSH_LOAD_UNKNOWN;
}

struct vtysh_load_next vtysh_load_exit(enum vtysh_load_result result, unsigned int retries)
{
	return (struct vtysh_load_next){ .retry = result == VTYSH_LOAD_BUSY, .exit = 1 };
}
