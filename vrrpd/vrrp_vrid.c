// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds the virtual router of one VRID on one interface, and who has a
 * macvlan device there, without I/O.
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
		/* configured where a set holds the VRID: taken from the start */
		h->taken = h->set;
		break;
	case VRRP_VRID_CLASSIC_DEL:
		if (!h->classic)
			return a;
		/* the caller destroys the router, running, waiting or inactive */
		h->classic = false;
		h->taken = false;
		return a;
	case VRRP_VRID_SET_TAKE:
		/* a set that runs there keeps the VRID, a second one waits */
		if (h->set)
			return a;
		h->set = true;
		h->taken = h->classic;
		a.set_make = true;
		break;
	case VRRP_VRID_SET_FAIL:
	case VRRP_VRID_SET_GO:
		/* the classic group a set took stays inactive */
		if (!h->set)
			return a;
		h->set = false;
		break;
	case VRRP_VRID_CLASSIC_APPLY:
		/* a commit while a set holds the VRID changes nothing of who holds it */
		if (!h->classic || h->set)
			return a;
		h->taken = false;
		break;
	}

	a.classic_stop = ran && !vrrp_vrid_classic_runs(h);
	a.classic_start = !ran && vrrp_vrid_classic_runs(h);
	return a;
}

struct vrrp_dev_actions vrrp_dev_step(const struct vrrp_dev_use *use)
{
	bool may = use->known && !use->held && use->runs;

	return (struct vrrp_dev_actions){
		.classic_stop = use->has && !may,
		.withdraw = use->known && use->held && use->taken,
		.classic_take = !use->has && may,
	};
}
