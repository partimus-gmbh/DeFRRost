// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a run of an election does: each state with each event, and each order of six events
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#include <zebra.h>

#include "vrrpd/vrrp_run.h"

#define DEPTH 6

enum rule {
	GOODBYE,
	ON_AIR,
	ANNOUNCE,
	TELL,
	ANSWER,
	END,
	BEHIND,
	RULES,
};

static const char *const rules[RULES] = {
	[GOODBYE] = "a goodbye goes only at HELD, and only from a router that was on the air",
	[ON_AIR] = "on the air is a master alone, and from OPEN on",
	[ANNOUNCE] = "the announcements go once for each OPEN",
	[TELL] = "zebra hears each change of the role",
	[ANSWER] = "zebra hears an answer to each word that takes the role",
	[END] = "the last word ends the run, and nothing else does",
	[BEHIND] = "behind the last word nothing happens",
};

static bool broken[RULES];
static bool reached[VRRP_RUN_MASTER + 1][2][2];

static void step_check(struct vrrp_run_state *run, enum vrrp_run_event ev)
{
	const struct vrrp_run_state was = *run;
	const struct vrrp_run_act act = vrrp_run_step(run, ev);
	bool held = ev == VRRP_RUN_EV_HELD || ev == VRRP_RUN_EV_HELD_ENDS;
	bool ends = ev == VRRP_RUN_EV_HELD_ENDS || ev == VRRP_RUN_EV_SHUT_ENDS;
	bool takes = ev == VRRP_RUN_EV_HELD || ev == VRRP_RUN_EV_SHUT;

	reached[run->role][run->on_air][run->over] = true;
	if (was.over) {
		if (act.goodbye || act.announce || act.tell || act.end ||
		    memcmp(&was, run, sizeof(was)))
			broken[BEHIND] = true;
		return;
	}
	if (act.goodbye != (held && was.on_air))
		broken[GOODBYE] = true;
	if ((run->on_air && run->role != VRRP_RUN_MASTER) ||
	    (run->on_air && !was.on_air && ev != VRRP_RUN_EV_OPEN) ||
	    (ev == VRRP_RUN_EV_OPEN && was.role == VRRP_RUN_MASTER && !run->on_air))
		broken[ON_AIR] = true;
	if (act.announce != (run->on_air && !was.on_air))
		broken[ANNOUNCE] = true;
	if (!ends && run->role != was.role && !act.tell)
		broken[TELL] = true;
	if (takes && (!act.tell || run->role == VRRP_RUN_MASTER))
		broken[ANSWER] = true;
	if (act.end != ends || run->over != ends)
		broken[END] = true;
}

static void walk(struct vrrp_run_state run, unsigned int depth)
{
	for (unsigned int ev = 0; depth && ev < VRRP_RUN_EVENTS; ev++) {
		struct vrrp_run_state next = run;

		step_check(&next, ev);
		walk(next, depth - 1);
	}
}

int main(int argc, char **argv)
{
	bool all, failed = false;

	walk((struct vrrp_run_state){}, DEPTH);
	for (unsigned int i = 0; i < RULES; i++) {
		printf("%s: %s\n", rules[i], broken[i] ? "failed" : "OK");
		failed = failed || broken[i];
	}
	all = reached[VRRP_RUN_IDLE][0][0] && reached[VRRP_RUN_BACKUP][0][0] &&
	      reached[VRRP_RUN_MASTER][0][0] && reached[VRRP_RUN_MASTER][1][0] &&
	      reached[VRRP_RUN_IDLE][0][1];
	printf("every state was reached: %s\n", all ? "OK" : "failed");
	return failed || !all;
}
