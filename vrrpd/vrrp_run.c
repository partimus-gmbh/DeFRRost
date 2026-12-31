// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a run of an election does, without I/O
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#include <zebra.h>

#include "vrrp_run.h"

static void role_is(struct vrrp_run_state *run, enum vrrp_run_role role, struct vrrp_run_act *act)
{
	act->tell = act->tell || run->role != role;
	run->role = role;
	if (role != VRRP_RUN_MASTER)
		run->on_air = false;
}

struct vrrp_run_act vrrp_run_step(struct vrrp_run_state *run, enum vrrp_run_event ev)
{
	struct vrrp_run_act act = {};

	if (run->over)
		return act;
	switch (ev) {
	case VRRP_RUN_EV_CAN:
		if (run->role == VRRP_RUN_IDLE)
			role_is(run, VRRP_RUN_BACKUP, &act);
		break;
	case VRRP_RUN_EV_CANNOT:
		/* the devices are not held yet: no goodbye */
		role_is(run, VRRP_RUN_IDLE, &act);
		break;
	case VRRP_RUN_EV_ALONE:
		if (run->role == VRRP_RUN_BACKUP)
			role_is(run, VRRP_RUN_MASTER, &act);
		break;
	case VRRP_RUN_EV_BETTER:
		if (run->role == VRRP_RUN_MASTER)
			role_is(run, VRRP_RUN_BACKUP, &act);
		break;
	case VRRP_RUN_EV_OPEN:
		act.announce = run->role == VRRP_RUN_MASTER && !run->on_air;
		run->on_air = run->role == VRRP_RUN_MASTER;
		break;
	case VRRP_RUN_EV_HELD:
	case VRRP_RUN_EV_SHUT:
		act.goodbye = ev == VRRP_RUN_EV_HELD && run->on_air;
		/* zebra waits for an answer, also when the role was given up already */
		act.tell = true;
		if (run->role == VRRP_RUN_MASTER)
			role_is(run, VRRP_RUN_BACKUP, &act);
		break;
	case VRRP_RUN_EV_HELD_ENDS:
	case VRRP_RUN_EV_SHUT_ENDS:
		act.goodbye = ev == VRRP_RUN_EV_HELD_ENDS && run->on_air;
		act.end = true;
		run->over = true;
		run->on_air = false;
		run->role = VRRP_RUN_IDLE;
		break;
	case VRRP_RUN_EVENTS:
		break;
	}
	return act;
}
