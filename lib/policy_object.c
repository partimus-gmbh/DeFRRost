// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * One object per name for route-maps and lists (policy_object.h).
 */

#include <zebra.h>

#include "darr.h"
#include "memory.h"
#include "policy_object.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_REMARK, "policy remark");

/* One step of the commit that is open. It holds its object. */
struct policy_edit {
	struct policy_object *obj;
	/* the parts, both NULL for a step that changed `present` or the remark */
	void *out;
	void *in;
	/* `present` before the step */
	bool was_present;
	/* the step changed the remark, this is the one before it */
	bool remark_changed;
	char *remark;
};

static int policy_object_cmp(const struct policy_object *a, const struct policy_object *b)
{
	if (a->kind != b->kind)
		return numcmp(a->kind, b->kind);
	if (a->afi != b->afi)
		return numcmp(a->afi, b->afi);
	if (a->space != b->space)
		return numcmp(a->space, b->space);
	return strcmp(a->name, b->name);
}

DECLARE_RBTREE_UNIQ(policy_objects, struct policy_object, item, policy_object_cmp);

static struct policy_objects_head objects = INIT_RBTREE_UNIQ(objects);
static const struct policy_object_ops *kind_ops[POLICY_KIND_END];

/* the steps of the commit that is open, in their order */
static struct policy_edit *edits;
static bool commit_open;

void policy_object_ops_set(enum policy_kind kind, const struct policy_object_ops *ops)
{
	kind_ops[kind] = ops;
}

struct policy_object *policy_object_find(enum policy_kind kind, int afi, unsigned int space,
					 const char *name)
{
	struct policy_object key = {
		.kind = kind,
		.afi = afi,
		.space = space,
		.name = (char *)name,
	};

	return policy_objects_find(&objects, &key);
}

struct policy_object *policy_object_next(enum policy_kind kind, int afi, unsigned int space,
					 const struct policy_object *obj)
{
	struct policy_object key = {
		.kind = kind,
		.afi = afi,
		.space = space,
		.name = (char *)"",
	};
	struct policy_object *next;

	if (obj)
		next = policy_objects_next(&objects, (struct policy_object *)obj);
	else
		next = policy_objects_find_gteq(&objects, &key);
	if (!next || next->kind != kind || next->afi != afi || next->space != space)
		return NULL;
	return next;
}

static struct policy_object *object_get(enum policy_kind kind, int afi, unsigned int space,
					const char *name)
{
	struct policy_object *obj = policy_object_find(kind, afi, space, name);

	if (obj)
		return obj;
	obj = kind_ops[kind]->object_new(name);
	obj->kind = kind;
	obj->afi = afi;
	obj->space = space;
	policy_objects_add(&objects, obj);
	return obj;
}

static void object_check(struct policy_object *obj)
{
	if (obj->present || obj->holds)
		return;
	policy_objects_del(&objects, obj);
	XFREE(MTYPE_POLICY_REMARK, obj->remark);
	kind_ops[obj->kind]->object_free(obj);
}

struct policy_object *policy_object_hold(struct policy_object *obj)
{
	obj->holds++;
	return obj;
}

struct policy_object *policy_object_hold_name(enum policy_kind kind, int afi, unsigned int space,
					      const char *name)
{
	return policy_object_hold(object_get(kind, afi, space, name));
}

void policy_object_release(struct policy_object *obj)
{
	if (!obj)
		return;
	assert(obj->holds > 0);
	obj->holds--;
	object_check(obj);
}

static struct policy_edit *edit_add(struct policy_object *obj, void *out, void *in)
{
	struct policy_edit *step = darr_append(edits);

	step->obj = policy_object_hold(obj);
	step->out = out;
	step->in = in;
	step->was_present = obj->present;
	step->remark_changed = false;
	step->remark = NULL;
	return step;
}

static void present_set(struct policy_object *obj, bool present)
{
	if (obj->present == present)
		return;
	if (commit_open)
		edit_add(obj, NULL, NULL);
	obj->present = present;
}

struct policy_object *policy_object_define(enum policy_kind kind, int afi, unsigned int space,
					   const char *name)
{
	struct policy_object *obj = object_get(kind, afi, space, name);

	present_set(obj, true);
	return obj;
}

void policy_object_remark_set(struct policy_object *obj, const char *remark)
{
	struct policy_edit *step;

	if (obj->remark == remark || (obj->remark && remark && !strcmp(obj->remark, remark)))
		return;
	if (commit_open) {
		step = edit_add(obj, NULL, NULL);
		step->remark_changed = true;
		step->remark = obj->remark;
	} else
		XFREE(MTYPE_POLICY_REMARK, obj->remark);
	obj->remark = remark ? XSTRDUP(MTYPE_POLICY_REMARK, remark) : NULL;
}

void policy_object_undefine(struct policy_object *obj)
{
	policy_object_remark_set(obj, NULL);
	present_set(obj, false);
	object_check(obj);
}

void policy_object_edit(struct policy_object *obj, void *out, void *in)
{
	if (!out && !in)
		return;
	kind_ops[obj->kind]->exchange(obj, out, in);
	if (commit_open)
		edit_add(obj, out, in);
	else if (out)
		kind_ops[obj->kind]->part_free(obj, out);
}

void policy_commit_begin(void)
{
	assert(!commit_open);
	commit_open = true;
}

bool policy_commit_open(void)
{
	return commit_open;
}

/* The steps are done with. The commit is closed before an object goes. */
static void commit_close(void)
{
	struct policy_edit *step;

	commit_open = false;
	darr_foreach_p (edits, step)
		policy_object_release(step->obj);
	darr_free(edits);
}

void policy_commit_end(void)
{
	struct policy_edit *step;

	assert(commit_open);
	darr_foreach_p (edits, step) {
		if (step->out)
			kind_ops[step->obj->kind]->part_free(step->obj, step->out);
		XFREE(MTYPE_POLICY_REMARK, step->remark);
	}
	commit_close();
}

void policy_commit_undo(void)
{
	struct policy_edit *step;
	unsigned int i;

	assert(commit_open);
	for (i = darr_len(edits); i > 0; i--) {
		step = &edits[i - 1];
		step->obj->present = step->was_present;
		if (step->remark_changed) {
			XFREE(MTYPE_POLICY_REMARK, step->obj->remark);
			step->obj->remark = step->remark;
			step->remark = NULL;
		}
		if (!step->out && !step->in)
			continue;
		kind_ops[step->obj->kind]->exchange(step->obj, step->in, step->out);
		if (step->in)
			kind_ops[step->obj->kind]->part_free(step->obj, step->in);
	}
	commit_close();
}
