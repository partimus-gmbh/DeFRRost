// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a run of an election does, without I/O
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef __VRRP_RUN_H__
#define __VRRP_RUN_H__

#include <stdbool.h>

/*
 * zebra has the devices of a virtual router and gives vrrpd its word (enum
 * zapi_vrrp_word_kind), vrrpd has the election and tells zebra each change of its role.
 *
 * The one rule: this node is on the air, which is to advertise and to announce the addresses,
 * from zebra's OPEN on and as long as it is master. It says goodbye, the advertisement with
 * priority 0 at which another node takes over at once, only at zebra's HELD: before that its
 * devices can still answer.
 */
enum vrrp_run_role {
	VRRP_RUN_IDLE, /* a device, an address or a socket is missing */
	VRRP_RUN_BACKUP,
	VRRP_RUN_MASTER,
};

struct vrrp_run_state {
	enum vrrp_run_role role;
	bool on_air;
	bool over; /* the last word came: nothing happens any more */
};

enum vrrp_run_event {
	VRRP_RUN_EV_CAN,    /* what it needs is there */
	VRRP_RUN_EV_CANNOT, /* and is no longer */
	VRRP_RUN_EV_ALONE,  /* no master was heard for long enough, or it has priority 255 */
	VRRP_RUN_EV_BETTER, /* a better master was heard */
	VRRP_RUN_EV_OPEN,
	VRRP_RUN_EV_HELD, /* the devices are held: another node takes the role */
	VRRP_RUN_EV_SHUT, /* they do not serve and are not held */
	VRRP_RUN_EV_HELD_ENDS,
	VRRP_RUN_EV_SHUT_ENDS,
	VRRP_RUN_EVENTS,
};

/* To be done in this order */
struct vrrp_run_act {
	bool goodbye;
	bool announce; /* the first advertisement and the addresses */
	bool tell;     /* zebra: the role */
	bool end;      /* zebra: the run is over */
};

extern struct vrrp_run_act vrrp_run_step(struct vrrp_run_state *run, enum vrrp_run_event ev);

#endif /* __VRRP_RUN_H__ */
