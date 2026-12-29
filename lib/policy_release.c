// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The release step of a commit, see policy_release.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "policy_release.h"

/* the set that is open, what is added for the next step, what a later reader asks for */
static struct policy_object **touched, **waiting, **kept;
static bool stepping;

void policy_release_add(struct policy_object *obj)
{
	if (obj->waiting)
		return;
	obj->waiting = true;
	*darr_append(waiting) = policy_object_hold(obj);
}

bool policy_release_touched(const struct policy_object *obj)
{
	return obj && obj->touched;
}

void policy_release_keep(void)
{
	struct policy_object **obj;

	darr_foreach_p (touched, obj) {
		if ((*obj)->kept)
			continue;
		(*obj)->kept = true;
		*darr_append(kept) = policy_object_hold(*obj);
	}
}

bool policy_release_kept(const struct policy_object *obj)
{
	return obj && obj->kept;
}

void policy_release_kept_over(void)
{
	struct policy_object **obj;

	darr_foreach_p (kept, obj) {
		(*obj)->kept = false;
		policy_object_release(*obj);
	}
	darr_free(kept);
}

void policy_release_over(void)
{
	struct policy_object **obj;

	if (stepping)
		return;
	darr_foreach_p (touched, obj) {
		(*obj)->touched = false;
		policy_object_release(*obj);
	}
	darr_free(touched);
}

void policy_release_run(void (*step)(void))
{
	struct policy_object **obj;

	/* a commit inside the step: the step that runs goes on with it */
	if (stepping)
		return;
	while (darr_len(waiting)) {
		policy_release_over();
		touched = waiting;
		waiting = NULL;
		darr_foreach_p (touched, obj) {
			(*obj)->waiting = false;
			(*obj)->touched = true;
		}
		stepping = true;
		step();
		stepping = false;
	}
}
