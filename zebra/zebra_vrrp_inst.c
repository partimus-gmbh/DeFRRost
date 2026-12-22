// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's record of a VRRP instance of a vrrp set, its pure decisions.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_vrrp_inst.h"

static bool zsvc_vrrp_bind_same(const struct zapi_svc_vrrp_binding *a,
				const struct zapi_svc_vrrp_binding *b)
{
	return zapi_svc_vrrp_key_same(&a->key, &b->key) && a->bound == b->bound &&
	       a->parent == b->parent && a->device == b->device && a->device4 == b->device4 &&
	       a->vrid == b->vrid && !memcmp(&a->mac, &b->mac, sizeof(a->mac)) &&
	       !memcmp(&a->mac4, &b->mac4, sizeof(a->mac4)) && !strcmp(a->reason, b->reason);
}

static bool zsvc_vrrp_held_same(const struct zapi_svc_vrrp_binding *a,
				const struct zapi_svc_vrrp_binding *b)
{
	return a->n_held == b->n_held && !memcmp(a->held, b->held, a->n_held * sizeof(a->held[0]));
}

bool zsvc_vrrp_inst_bind(struct zsvc_vrrp_inst *inst, const struct zapi_svc_vrrp_binding *b,
			 uint32_t *generation)
{
	inst->seen = true;
	if (inst->sent && !inst->stale && zapi_svc_vrrp_key_same(&inst->key, &b->key) &&
	    zsvc_vrrp_bind_same(&inst->bind, b)) {
		if (zsvc_vrrp_held_same(&inst->bind, b))
			return false;
		/* the instance runs on as it does, vrrpd's report stays good */
		inst->bind.n_held = b->n_held;
		memcpy(inst->bind.held, b->held, sizeof(b->held));
		return true;
	}
	/* a new binding: what vrrpd reported was of the old one */
	inst->key = b->key;
	inst->bind = *b;
	inst->bind.generation = ++*generation;
	inst->reported = false;
	inst->stale = false;
	return true;
}

bool zsvc_vrrp_inst_report(struct zsvc_vrrp_inst *inst, const struct zapi_svc_vrrp_state *st)
{
	/* a report counts only for the binding zebra sent last, of the same instance */
	if (!inst || !inst->sent || inst->stale || !inst->bind.bound ||
	    !zapi_svc_vrrp_key_same(&inst->key, &st->key) ||
	    !zapi_svc_vrrp_key_same(&inst->bind.key, &st->key) ||
	    st->generation != inst->bind.generation)
		return false;
	inst->reported = true;
	inst->state = *st;
	return true;
}

const struct zapi_svc_vrrp_state *zsvc_vrrp_inst_state(const struct zsvc_vrrp_inst *inst,
						       const struct zapi_svc_vrrp_binding *now)
{
	if (!inst || !inst->reported || inst->stale || !now->bound ||
	    !zsvc_vrrp_bind_same(&inst->bind, now))
		return NULL;
	return &inst->state;
}

enum zsvc_vrrp_sweep zsvc_vrrp_inst_sweep(struct zsvc_vrrp_inst *inst, uint32_t *generation)
{
	if (inst->seen) {
		inst->seen = false;
		return ZSVC_VRRP_KEEP;
	}
	if (!inst->sent || (!inst->bind.bound && !inst->bind.n_held))
		return ZSVC_VRRP_GO;
	inst->bind.generation = ++*generation;
	inst->bind.bound = false;
	inst->bind.parent = inst->bind.device = inst->bind.device4 = 0;
	inst->bind.n_held = 0;
	strlcpy(inst->bind.reason, "the set is not configured", sizeof(inst->bind.reason));
	inst->reported = false;
	return ZSVC_VRRP_UNBIND;
}
