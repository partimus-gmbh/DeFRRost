// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds the virtual router of one VRID on one interface, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include "vrrp_vrid.h"

struct vrrp_vrid_actions vrrp_vrid_step(struct vrrp_vrid_holders *h, enum vrrp_vrid_event ev)
{
	struct vrrp_vrid_actions a = {};
	bool ran = vrrp_vrid_classic_runs(h);

	switch (ev) {
	case VRRP_VRID_CLASSIC_ADD:
		if (h->classic)
			return a;
		h->classic = true;
		break;
	case VRRP_VRID_CLASSIC_DEL:
		if (!h->classic)
			return a;
		/* the caller destroys the router, running or waiting */
		h->classic = false;
		return a;
	case VRRP_VRID_SET_TAKE:
		/* a set that runs there keeps the VRID, a second one waits */
		if (h->set)
			return a;
		h->set = true;
		a.set_make = true;
		break;
	case VRRP_VRID_SET_FAIL:
	case VRRP_VRID_SET_GO:
		if (!h->set)
			return a;
		h->set = false;
		break;
	case VRRP_VRID_CLASSIC_APPLY:
		return a;
	}

	a.classic_stop = ran && !vrrp_vrid_classic_runs(h);
	a.classic_start = !ran && vrrp_vrid_classic_runs(h);
	return a;
}
