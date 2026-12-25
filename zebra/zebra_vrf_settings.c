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

/* The VRF of vrfs named name, NULL if zebra has none. */
static const struct zvs_vrf *zvs_vrf_find(const struct zvs_vrf *vrfs, const char *name)
{
	const struct zvs_vrf *at;

	darr_foreach_p (vrfs, at)
		if (!strcmp(at->name, name))
			return at;
	return NULL;
}

static void zvs_op_add(struct zvs_op **ops, enum zvs_op_kind kind, unsigned int index,
		       const char *vrf)
{
	struct zvs_op *op = darr_append(*ops);

	op->kind = kind;
	op->index = index;
	op->vrf = vrf;
}

/* The VRF that applied went to, whatever its name is now, NULL if it went. */
static const struct zvs_vrf *zvs_applied_vrf(const struct zvs_setting *applied,
					     const struct zvs_vrf *vrfs)
{
	const struct zvs_vrf *at;

	darr_foreach_p (vrfs, at)
		if (at->generation == applied->generation)
			return at;
	return NULL;
}

/* Whether a and b are the same setting, VRFs and values aside. */
static bool zvs_same_key(const struct zvs_setting *a, const struct zvs_setting *b)
{
	return a->kind == b->kind && a->ipv6 == b->ipv6 && !strcmp(a->protocol, b->protocol);
}

/* The setting of wanted that is s on the VRF named vrf, NULL if none is. */
static const struct zvs_setting *zvs_wanted_on(const struct zvs_setting *wanted,
					       const struct zvs_setting *s, const char *vrf)
{
	const struct zvs_setting *at;

	darr_foreach_p (wanted, at)
		if (zvs_same_key(at, s) && !strcmp(at->vrf, vrf))
			return at;
	return NULL;
}

/* The setting of applied that is want on the VRF zebra has under want's VRF name. */
static const struct zvs_setting *zvs_applied_on(const struct zvs_setting *applied,
						const struct zvs_vrf *vrfs,
						const struct zvs_setting *want)
{
	const struct zvs_setting *at;
	const struct zvs_vrf *vrf;

	darr_foreach_p (applied, at) {
		if (!zvs_same_key(at, want))
			continue;
		vrf = zvs_applied_vrf(at, vrfs);
		if (vrf && !strcmp(vrf->name, want->vrf))
			return at;
	}
	return NULL;
}

void zvs_plan(const struct zvs_setting *wanted, const struct zvs_vrf *vrfs,
	      const struct zvs_setting *applied, struct zvs_op **ops)
{
	const struct zvs_setting *at, *want, *have;
	const struct zvs_vrf *vrf;

	darr_foreach_p (applied, at) {
		unsigned int index = at - applied;

		vrf = zvs_applied_vrf(at, vrfs);
		if (!vrf) {
			/* its VRF went, and the value with it */
			zvs_op_add(ops, ZVS_OP_FORGET, index, NULL);
			continue;
		}
		/* a renamed VRF answers to the l3vpn of the name it has now */
		want = zvs_wanted_on(wanted, at, vrf->name);
		if (!want)
			zvs_op_add(ops, ZVS_OP_UNSET, index, vrf->name);
		else if (strcmp(want->value, at->value))
			/* a new value replaces the old one in one step */
			zvs_op_add(ops, ZVS_OP_FORGET, index, NULL);
	}

	darr_foreach_p (wanted, want) {
		vrf = zvs_vrf_find(vrfs, want->vrf);
		if (!vrf)
			continue;
		have = zvs_applied_on(applied, vrfs, want);
		if (have && !strcmp(have->value, want->value))
			continue;
		zvs_op_add(ops, ZVS_OP_SET, want - wanted, vrf->name);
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

	/* what stays is on a VRF zebra has, under the name it has now */
	darr_foreach_p (*applied, at)
		strlcpy(at->vrf, zvs_applied_vrf(at, vrfs)->name, sizeof(at->vrf));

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
