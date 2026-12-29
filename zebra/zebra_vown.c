// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one owner of the devices with a virtual router's MAC
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <string.h>

#include "zebra/zebra_vown.h"

/* It takes what it is told and asks for nothing yet */
unsigned int vown_step(struct vown *u, const struct vown_ev *ev, struct vown_act *acts)
{
	u->config = u->config || ev->type == VOWN_EV_WANT;
	u->session = u->session || ev->type == VOWN_EV_SESSION;
	if (ev->type != VOWN_EV_ENDS)
		return 0;
	acts[0] = (struct vown_act){ .type = VOWN_ACT_END, .ok = true };
	return 1;
}

enum vown_obj vown_refused(const struct vown_dev *dev)
{
	return VOWN_OBJS;
}

bool vown_waits(const struct vown *u)
{
	return false;
}
