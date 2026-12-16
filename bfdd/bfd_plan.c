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

/*
 * The order a resolve runs in: the session starts first, every setting
 * takes its effect where it is set, administrative state before the key
 * chain, the data plane told at the end.
 */
void bfd_plan_make(const struct bfd_plan_facts *f, struct bfd_plan *plan)
{
	const struct bfd_settings *o = &f->old, *n = &f->now;
	bool up = f->state == BFD_PLAN_UP;

	plan->count = 0;
	if (f->is_new)
		add(plan, BFD_EFFECT_START);
	add(plan, BFD_EFFECT_SETTINGS);
	if (!f->is_new && n->echo != o->echo)
		add(plan, n->echo ? BFD_EFFECT_ECHO_ON : BFD_EFFECT_ECHO_OFF);
	if (!f->is_new && n->demand && !o->demand && up && f->remote_up)
		add(plan, BFD_EFFECT_POLL);
	if (!f->is_new && !n->demand && o->demand && up) {
		add(plan, BFD_EFFECT_POLL);
		add(plan, BFD_EFFECT_DETECT);
	}
	if (f->state == BFD_PLAN_DOWN)
		add(plan, n->passive ? BFD_EFFECT_PASSIVE_ON : BFD_EFFECT_PASSIVE_OFF);
	if (n->admin_down && (f->is_new || up || !o->admin_down)) {
		add(plan, BFD_EFFECT_PUBLISH);
		add(plan, BFD_EFFECT_ADMIN_DOWN);
	} else if (!n->admin_down && !f->is_new && !up && o->admin_down) {
		add(plan, BFD_EFFECT_PUBLISH);
		add(plan, BFD_EFFECT_ADMIN_UP);
	}
	add(plan, BFD_EFFECT_KEYS);
	if (!f->is_new && up && (n->min_tx != o->min_tx || n->min_rx != o->min_rx))
		add(plan, BFD_EFFECT_POLL);
	add(plan, BFD_EFFECT_PUBLISH);
}
