// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What resolving a BFD session does, in its order (bfd_plan.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <string.h>

#include "bfdd/bfd_plan.h"

static const char *const effect_names[BFD_EFFECT_COUNT] = {
	[BFD_EFFECT_KEYS] = "keys",
	[BFD_EFFECT_SETTINGS] = "settings",
	[BFD_EFFECT_START] = "start",
	[BFD_EFFECT_PUBLISH] = "publish",
	[BFD_EFFECT_POLL] = "poll",
	[BFD_EFFECT_ECHO_OFF] = "echo-off",
	[BFD_EFFECT_ECHO_ON] = "echo-on",
	[BFD_EFFECT_DETECT] = "detect",
	[BFD_EFFECT_PASSIVE_ON] = "passive-on",
	[BFD_EFFECT_PASSIVE_OFF] = "passive-off",
	[BFD_EFFECT_ADMIN_UP] = "admin-up",
	[BFD_EFFECT_ADMIN_DOWN] = "admin-down",
};

const char *bfd_effect_name(enum bfd_effect effect)
{
	if (effect >= BFD_EFFECT_COUNT)
		return NULL;
	return effect_names[effect];
}

static void add(struct bfd_plan *plan, enum bfd_effect effect)
{
	if (plan->count < sizeof(plan->effects) / sizeof(plan->effects[0]))
		plan->effects[plan->count++] = effect;
}

static bool name_differs(const char *a, const char *b)
{
	return strcmp(a ? a : "", b ? b : "") != 0;
}

/*
 * The fixed order of a resolve:
 * - the key chain first, then every other setting: the session holds its
 *   final settings, administrative down included, before anything goes
 *   out;
 * - a new session starts with them, its start is the data plane's first
 *   message; a running one tells the data plane once, where what it runs
 *   changed or the data plane did not take its last message;
 * - the end of administrative down, then what runs in bfdd itself and
 *   needs the session out of it: the Poll Sequence, echo, detection, the
 *   timers of a Down session, unless the session ends administratively
 *   down;
 * - administrative down last, so AdminDown goes out with the final key
 *   chain and is the last thing sent and notified.
 * Each effect is where the session as it is differs from what is wanted,
 * also where the settings it holds did not change: nothing where it
 * already is what is wanted.
 */
void bfd_plan_make(const struct bfd_plan_facts *f, struct bfd_plan *plan)
{
	const struct bfd_settings *o = &f->old, *n = &f->now;
	bool running = !f->is_new, shut = n->admin_down;
	bool up = running && f->state == BFD_PLAN_UP;
	bool down = running && f->state == BFD_PLAN_DOWN;
	bool admin = running && f->state == BFD_PLAN_ADMIN_DOWN;
	bool intervals = n->min_tx != o->min_tx || n->min_rx != o->min_rx;
	bool echo_intervals = n->echo_tx != o->echo_tx || n->echo_rx != o->echo_rx;
	bool keys = f->keys || name_differs(o->key_chain, n->key_chain) ||
		    n->meticulous != o->meticulous;
	bool sent = intervals || echo_intervals || n->detect_mult != o->detect_mult ||
		    n->min_ttl != o->min_ttl || n->echo != o->echo || n->demand != o->demand ||
		    n->passive != o->passive || n->admin_down != o->admin_down ||
		    f->cbit != f->old_cbit;
	bool settings = sent || n->log_changes != o->log_changes;
	/* echo runs in bfdd where it is wanted, the session Up and the peer takes it */
	bool echo_runs = running && f->in_bfdd && !shut && n->echo && up && f->peer_echo;
	bool echo_any = f->echo_active || f->echo_timers;
	bool timed = down && f->in_bfdd && !shut;
	/*
	 * RFC 5880 section 6.6: while demand mode is active on either system, a
	 * change of what the next Control packet carries goes in a Poll Sequence
	 */
	bool packet = n->detect_mult != o->detect_mult || n->echo_rx != o->echo_rx ||
		      f->cbit != f->old_cbit;
	bool demand_active = f->remote_up && (o->demand || f->remote_demand);

	plan->count = 0;
	if (f->is_new) {
		if (n->key_chain && n->key_chain[0])
			add(plan, BFD_EFFECT_KEYS);
		add(plan, BFD_EFFECT_SETTINGS);
		add(plan, BFD_EFFECT_START);
		if (shut)
			add(plan, BFD_EFFECT_ADMIN_DOWN);
		return;
	}

	if (keys)
		add(plan, BFD_EFFECT_KEYS);
	if (settings)
		add(plan, BFD_EFFECT_SETTINGS);
	if (keys || sent || f->dplane_behind)
		add(plan, BFD_EFFECT_PUBLISH);
	if (admin && !shut)
		add(plan, BFD_EFFECT_ADMIN_UP);
	if (!shut && up &&
	    (intervals || (n->demand && !o->demand && f->remote_up) || (!n->demand && o->demand) ||
	     (packet && demand_active)))
		add(plan, BFD_EFFECT_POLL);
	if (echo_any && (!echo_runs || f->echo_active != f->echo_timers))
		add(plan, BFD_EFFECT_ECHO_OFF);
	if (echo_runs && (!f->echo_active || !f->echo_timers || echo_intervals))
		add(plan, BFD_EFFECT_ECHO_ON);
	if (!shut && up && o->demand && !n->demand)
		add(plan, BFD_EFFECT_DETECT);
	if (timed && n->passive && f->tx_timer)
		add(plan, BFD_EFFECT_PASSIVE_ON);
	if (timed && !n->passive && !f->tx_timer)
		add(plan, BFD_EFFECT_PASSIVE_OFF);
	if (shut && (!admin || !f->diag_admin_down))
		add(plan, BFD_EFFECT_ADMIN_DOWN);
}
