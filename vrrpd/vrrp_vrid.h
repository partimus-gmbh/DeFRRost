// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds the virtual router of one VRID on one interface: a classic
 * group of frr-vrrpd or a redundancy-mode vrrp set of frr-services. And
 * who has a macvlan device there (struct vrrp_dev_use, below): the MAC of a
 * set's device can be the one a classic router looks for, whatever the
 * VRIDs of the two.
 *
 * The set that zebra bound to the interface holds it, a classic group with
 * the same VRID there waits. A classic group that a set took (it ran and
 * was stopped, or it was configured while a set held the VRID) does not
 * start by itself when the set goes: it stays inactive until a commit
 * changes the group. A classic group no set took runs. The rule is the
 * same in every order of the events below.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef __VRRP_VRID_H__
#define __VRRP_VRID_H__

#include <stdbool.h>

/* What is on the VRID of the interface */
struct vrrp_vrid_holders {
	/* a classic group is configured there, running or waiting */
	bool classic;
	/* a set's virtual router runs there */
	bool set;
	/*
	 * a set held the VRID while the classic group was configured, and no
	 * commit changed the group since at a moment no set held it
	 */
	bool taken;
};

enum vrrp_vrid_event {
	/* a classic group is configured, there was none */
	VRRP_VRID_CLASSIC_ADD,
	/* the classic group's configuration went */
	VRRP_VRID_CLASSIC_DEL,
	/* a set bound to the interface wants the VRID */
	VRRP_VRID_SET_TAKE,
	/* the virtual router VRRP_VRID_SET_TAKE let the set make could not be made */
	VRRP_VRID_SET_FAIL,
	/* the set's virtual router goes */
	VRRP_VRID_SET_GO,
	/* a commit changed the classic group's configuration */
	VRRP_VRID_CLASSIC_APPLY,
};

/*
 * What the caller does after an event, in this order: classic_stop,
 * set_make, classic_start. A classic group's router made at
 * VRRP_VRID_CLASSIC_ADD without classic_start waits from its creation on.
 */
struct vrrp_vrid_actions {
	/* the classic router stops and lets go of its devices: it waits */
	bool classic_stop;
	/* the set makes its virtual router, else it waits for the VRID */
	bool set_make;
	/*
	 * the classic router takes its devices and may start: only at its
	 * group's creation or at a commit of it
	 */
	bool classic_start;
};

/*
 * Apply ev to h and return what the caller does. An event that does not
 * fit h (a second classic group, a set that goes where none runs) changes
 * nothing and asks for nothing.
 */
extern struct vrrp_vrid_actions vrrp_vrid_step(struct vrrp_vrid_holders *h,
					       enum vrrp_vrid_event ev);

/* The classic group runs: configured, and no set took it. */
static inline bool vrrp_vrid_classic_runs(const struct vrrp_vrid_holders *h)
{
	return h->classic && !h->taken;
}

/* The classic group is inactive: a set took it and went, no commit since. */
static inline bool vrrp_vrid_classic_inactive(const struct vrrp_vrid_holders *h)
{
	return h->classic && h->taken && !h->set;
}

/* A device, and the instance of a classic router that looks for its MAC on its SVI. */
struct vrrp_dev_use {
	/* zebra reported the device in this session, it is there */
	bool known;
	/* the device is a vrrp set's */
	bool held;
	/* it became the set's just now */
	bool taken;
	/* the classic router holds its VRID (vrrp_vrid_classic_runs()) */
	bool runs;
	/* its instance has the device */
	bool has;
};

/* What the caller does, in this order. */
struct vrrp_dev_actions {
	/* the instance stops and lets go of the device */
	bool classic_stop;
	/* vrrpd no longer asks zebra for the device's protodown */
	bool withdraw;
	/* the instance takes the device and may start on it */
	bool classic_take;
};

extern struct vrrp_dev_actions vrrp_dev_step(const struct vrrp_dev_use *use);

#endif /* __VRRP_VRID_H__ */
