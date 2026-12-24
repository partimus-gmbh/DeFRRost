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

/*
 * A list sorted by what it is searched for, its items by pointer. A plan looks
 * up each setting in the others: with one setting per VRF, a walk for each
 * would cost the cube of the VRFs.
 */
struct zvs_sorted {
	const void **items;
	unsigned int count;
	int (*cmp)(const void *a, const void *b);
};

static struct zvs_sorted zvs_sort(const void *list, unsigned int count, size_t size,
				  int (*cmp)(const void *a, const void *b))
{
	struct zvs_sorted sorted = { .count = count, .cmp = cmp };

	if (!count)
		return sorted;
	sorted.items = XCALLOC(MTYPE_TMP, count * sizeof(*sorted.items));
	for (unsigned int i = 0; i < count; i++)
		sorted.items[i] = (const char *)list + i * size;
	qsort(sorted.items, count, sizeof(*sorted.items), cmp);
	return sorted;
}

/* The item that compares equal to key, NULL if none does. */
static const void *zvs_find(const struct zvs_sorted *sorted, const void *key)
{
	const void **found = NULL;

	if (sorted->count)
		found = bsearch(&key, sorted->items, sorted->count, sizeof(*sorted->items),
				sorted->cmp);
	return found ? *found : NULL;
}

static int zvs_vrf_name_cmp(const void *a, const void *b)
{
	const struct zvs_vrf *const *va = a, *const *vb = b;

	return strcmp((*va)->name, (*vb)->name);
}

static int zvs_vrf_generation_cmp(const void *a, const void *b)
{
	const struct zvs_vrf *const *va = a, *const *vb = b;

	return numcmp((*va)->generation, (*vb)->generation);
}

/* The order of two settings, VRFs and values aside. */
static int zvs_key_cmp(const struct zvs_setting *a, const struct zvs_setting *b)
{
	return numcmp(a->kind, b->kind) ?: numcmp(a->ipv6, b->ipv6)
						   ?: strcmp(a->protocol, b->protocol);
}

/* The settings of the l3vpns: by the name of the VRF. */
static int zvs_wanted_cmp(const void *a, const void *b)
{
	const struct zvs_setting *const *sa = a, *const *sb = b;

	return strcmp((*sa)->vrf, (*sb)->vrf) ?: zvs_key_cmp(*sa, *sb);
}

/* The settings zebra applied: by the VRF itself. */
static int zvs_applied_cmp(const void *a, const void *b)
{
	const struct zvs_setting *const *sa = a, *const *sb = b;

	return numcmp((*sa)->generation, (*sb)->generation) ?: zvs_key_cmp(*sa, *sb);
}

/* The VRF of vrfs (by name) named name, NULL if zebra has none. */
static const struct zvs_vrf *zvs_vrf_find(const struct zvs_sorted *vrfs, const char *name)
{
	struct zvs_vrf key = { .name = name };

	return zvs_find(vrfs, &key);
}

/*
 * The VRF of vrfs (by generation) that applied went to, whatever its name is
 * now, NULL if it went.
 */
static const struct zvs_vrf *zvs_applied_vrf(const struct zvs_sorted *vrfs,
					     const struct zvs_setting *applied)
{
	struct zvs_vrf key = { .generation = applied->generation };

	return zvs_find(vrfs, &key);
}

static void zvs_op_add(struct zvs_op **ops, enum zvs_op_kind kind, unsigned int index,
		       const char *vrf)
{
	struct zvs_op *op = darr_append(*ops);

	op->kind = kind;
	op->index = index;
	op->vrf = vrf;
}

void zvs_plan(const struct zvs_setting *wanted, const struct zvs_vrf *vrfs,
	      const struct zvs_setting *applied, struct zvs_op **ops)
{
	struct zvs_sorted by_name = zvs_sort(vrfs, darr_len(vrfs), sizeof(*vrfs), zvs_vrf_name_cmp);
	struct zvs_sorted by_generation = zvs_sort(vrfs, darr_len(vrfs), sizeof(*vrfs),
						   zvs_vrf_generation_cmp);
	struct zvs_sorted wants = zvs_sort(wanted, darr_len(wanted), sizeof(*wanted),
					   zvs_wanted_cmp);
	struct zvs_sorted holds = zvs_sort(applied, darr_len(applied), sizeof(*applied),
					   zvs_applied_cmp);
	const struct zvs_setting *at, *want, *have;
	const struct zvs_vrf *vrf;
	struct zvs_setting key;

	darr_foreach_p (applied, at) {
		unsigned int index = at - applied;

		vrf = zvs_applied_vrf(&by_generation, at);
		if (!vrf) {
			/* its VRF went, and the value with it */
			zvs_op_add(ops, ZVS_OP_FORGET, index, NULL);
			continue;
		}
		/* a renamed VRF answers to the l3vpn of the name it has now */
		key = *at;
		strlcpy(key.vrf, vrf->name, sizeof(key.vrf));
		want = zvs_find(&wants, &key);
		if (!want)
			zvs_op_add(ops, ZVS_OP_UNSET, index, vrf->name);
		else if (strcmp(want->value, at->value))
			/* a new value replaces the old one in one step */
			zvs_op_add(ops, ZVS_OP_FORGET, index, NULL);
	}

	darr_foreach_p (wanted, want) {
		vrf = zvs_vrf_find(&by_name, want->vrf);
		if (!vrf)
			continue;
		key = *want;
		key.generation = vrf->generation;
		have = zvs_find(&holds, &key);
		if (have && !strcmp(have->value, want->value))
			continue;
		zvs_op_add(ops, ZVS_OP_SET, want - wanted, vrf->name);
	}

	XFREE(MTYPE_TMP, by_name.items);
	XFREE(MTYPE_TMP, by_generation.items);
	XFREE(MTYPE_TMP, wants.items);
	XFREE(MTYPE_TMP, holds.items);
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
	struct zvs_sorted by_name = zvs_sort(vrfs, darr_len(vrfs), sizeof(*vrfs), zvs_vrf_name_cmp);
	struct zvs_sorted by_generation = zvs_sort(vrfs, darr_len(vrfs), sizeof(*vrfs),
						   zvs_vrf_generation_cmp);
	const struct zvs_op *op;
	struct zvs_setting *at;
	unsigned int len = darr_len(*applied), kept = 0;
	bool *gone = len ? XCALLOC(MTYPE_TMP, len * sizeof(*gone)) : NULL;

	darr_foreach_p (ops, op)
		if (op->kind != ZVS_OP_SET)
			gone[op->index] = true;

	for (unsigned int i = 0; i < len; i++) {
		at = &(*applied)[i];
		if (gone[i]) {
			zvs_value_free(at);
			continue;
		}
		/* what stays is on a VRF zebra has, under the name it has now */
		strlcpy(at->vrf, zvs_applied_vrf(&by_generation, at)->name, sizeof(at->vrf));
		(*applied)[kept++] = *at;
	}
	if (len)
		darr_setlen(*applied, kept);
	XFREE(MTYPE_TMP, gone);

	darr_foreach_p (ops, op) {
		const struct zvs_setting *want = &wanted[op->index];

		if (op->kind != ZVS_OP_SET)
			continue;
		at = darr_append(*applied);
		*at = *want;
		at->value = darr_strdup(want->value);
		at->generation = zvs_vrf_find(&by_name, want->vrf)->generation;
	}

	XFREE(MTYPE_TMP, by_name.items);
	XFREE(MTYPE_TMP, by_generation.items);
}

void zvs_applied_free(struct zvs_setting **applied)
{
	struct zvs_setting *at;

	darr_foreach_p (*applied, at)
		zvs_value_free(at);
	darr_free(*applied);
}
