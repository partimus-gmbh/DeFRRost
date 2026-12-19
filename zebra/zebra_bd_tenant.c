// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The link of a bridge domain to its tenant, see zebra_bd_tenant.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <string.h>

#include "zebra/zebra_bd_tenant.h"

static bool same_tenant(const char *a, const char *b)
{
	return a && b && !strcmp(a, b);
}

/* The bridge domain ends: its create path is undone, its tenant let go. */
static void bd_end(struct zsvc_bd_step *r, struct zsvc_bd_state state)
{
	if (state.kind == ZSVC_BD_ABSENT)
		return;
	r->actions |= ZSVC_BD_RETIRE;
	if (state.kind == ZSVC_BD_TENANT) {
		r->actions |= ZSVC_BD_RELEASE;
		r->release = state.tenant;
	}
	r->state = (struct zsvc_bd_state){ .kind = ZSVC_BD_ABSENT };
}

static void bd_apply(struct zsvc_bd_step *r, struct zsvc_bd_state state, const char *tenant)
{
	bool same = state.kind == ZSVC_BD_TENANT ? same_tenant(state.tenant, tenant)
						 : state.kind == ZSVC_BD_L2 && !tenant;

	if (same) {
		r->actions |= ZSVC_BD_REBUILD;
		return;
	}
	/* a new tenant is a new bridge domain */
	bd_end(r, state);
	if (tenant) {
		r->actions |= ZSVC_BD_HOLD;
		r->hold = tenant;
		r->state = (struct zsvc_bd_state){ .kind = ZSVC_BD_TENANT, .tenant = tenant };
	} else {
		r->state = (struct zsvc_bd_state){ .kind = ZSVC_BD_L2 };
	}
	r->actions |= ZSVC_BD_MAKE;
}

struct zsvc_bd_step zsvc_bd_tenant_step(struct zsvc_bd_state state, struct zsvc_bd_event event)
{
	struct zsvc_bd_step r = { .state = state };
	bool mine = state.kind == ZSVC_BD_TENANT && same_tenant(state.tenant, event.tenant);

	switch (event.kind) {
	case ZSVC_BD_EV_APPLY:
		bd_apply(&r, state, event.tenant);
		break;
	case ZSVC_BD_EV_DELETE:
		bd_end(&r, state);
		break;
	case ZSVC_BD_EV_TENANT_END:
		/* the hold keeps the object, the bridge domain stays as it is */
		break;
	case ZSVC_BD_EV_TENANT_DECLARED:
		/*
		 * The devices of a tenant's bridge domain are looked at in the
		 * tenant's VRF, those of a bridge domain without a tenant in
		 * the default VRF, which an entry may name.
		 */
		if (mine || state.kind == ZSVC_BD_L2)
			r.actions |= ZSVC_BD_REBIND;
		break;
	case ZSVC_BD_EV_TENANT_LINUX:
		if (mine)
			r.actions |= ZSVC_BD_REBIND;
		break;
	case ZSVC_BD_EV_TENANT_MISSING:
		if (mine)
			r.actions |= ZSVC_BD_FAIL;
		break;
	}
	return r;
}
