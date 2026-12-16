// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra must change to make a VRF hold the settings of its l3vpn's
 * router: see zebra_vrf_settings.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "memory.h"

#include "zebra/zebra_vrf_settings.h"

bool zvs_same(const struct zvs_setting *a, const struct zvs_setting *b)
{
	return a->kind == b->kind && a->ipv6 == b->ipv6 && !strcmp(a->vrf, b->vrf) &&
	       !strcmp(a->protocol, b->protocol);
}

const struct zvs_setting *zvs_find(const struct zvs_setting *list, const struct zvs_setting *s)
{
	const struct zvs_setting *at;

	darr_foreach_p (list, at)
		if (zvs_same(at, s))
			return at;
	return NULL;
}

/* The VRF of vrfs named name, NULL if zebra has none. */
static const struct zvs_vrf *zvs_vrf_find(const struct zvs_vrf *vrfs, const char *name)
{
	const struct zvs_vrf *at;

	darr_foreach_p (vrfs, at)
		if (!strcmp(at->name, name))
			return at;
	return NULL;
}

static void zvs_op_add(struct zvs_op **ops, enum zvs_op_kind kind, unsigned int index)
{
	struct zvs_op *op = darr_append(*ops);

	op->kind = kind;
	op->index = index;
}

/* Whether the VRF that applied went to still is the one zebra has. */
static bool zvs_applied_lives(const struct zvs_setting *applied, const struct zvs_vrf *vrfs)
{
	const struct zvs_vrf *vrf = zvs_vrf_find(vrfs, applied->vrf);

	return vrf && vrf->generation == applied->generation;
}

void zvs_plan(const struct zvs_setting *wanted, const struct zvs_vrf *vrfs,
	      const struct zvs_setting *applied, struct zvs_op **ops)
{
	const struct zvs_setting *at, *want, *have;

	darr_foreach_p (applied, at) {
		unsigned int index = at - applied;

		if (!zvs_applied_lives(at, vrfs)) {
			/* its VRF went, and the value with it */
			zvs_op_add(ops, ZVS_OP_FORGET, index);
			continue;
		}
		want = zvs_find(wanted, at);
		if (!want)
			zvs_op_add(ops, ZVS_OP_UNSET, index);
		else if (strcmp(want->value, at->value))
			/* a new value replaces the old one in one step */
			zvs_op_add(ops, ZVS_OP_FORGET, index);
	}

	darr_foreach_p (wanted, want) {
		if (!zvs_vrf_find(vrfs, want->vrf))
			continue;
		have = zvs_find(applied, want);
		if (have && zvs_applied_lives(have, vrfs) && !strcmp(have->value, want->value))
			continue;
		zvs_op_add(ops, ZVS_OP_SET, want - wanted);
	}
}

/* The value of an entry of applied, its own copy. */
static void zvs_value_free(struct zvs_setting *s)
{
	char *value = (char *)s->value;

	darr_free(value);
	s->value = NULL;
}

void zvs_applied_update(struct zvs_setting **applied, const struct zvs_setting *wanted,
			const struct zvs_vrf *vrfs, const struct zvs_op *ops)
{
	const struct zvs_op *op;
	struct zvs_setting *at;
	unsigned int len = darr_len(*applied);
	bool *gone = len ? XCALLOC(MTYPE_TMP, len * sizeof(*gone)) : NULL;

	darr_foreach_p (ops, op)
		if (op->kind != ZVS_OP_SET)
			gone[op->index] = true;

	/* from the end, so the indexes of the entries before stay */
	for (unsigned int i = len; i-- > 0;) {
		if (!gone[i])
			continue;
		zvs_value_free(&(*applied)[i]);
		darr_remove(*applied, i);
	}
	XFREE(MTYPE_TMP, gone);

	darr_foreach_p (ops, op) {
		const struct zvs_setting *want = &wanted[op->index];

		if (op->kind != ZVS_OP_SET)
			continue;
		at = darr_append(*applied);
		*at = *want;
		at->value = darr_strdup(want->value);
		at->generation = zvs_vrf_find(vrfs, want->vrf)->generation;
	}
}

void zvs_applied_free(struct zvs_setting **applied)
{
	struct zvs_setting *at;

	darr_foreach_p (*applied, at)
		zvs_value_free(at);
	darr_free(*applied);
}
