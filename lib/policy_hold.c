// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policy hold of a configuration transaction, see policy_hold.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "memory.h"
#include "northbound.h"
#include "policy_hold.h"
#include "policy_hold_engines.h"
#include "policy_release.h"
#include "printfrr.h"
#include "yang.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_HOLD, "policy hold record");

struct policy_hold_rec {
	enum policy_kind kind;
	int afi;
	char *name;
};

/* the begins not ended yet */
static unsigned int hold_depth;
/* the same, also while the hooks run (hold_depth is 0 then): the commit of the objects */
static unsigned int commit_depth;
/* the daemon released the hold from its own applied point: the end calls nothing again */
static bool dispatched;
/* what changed under the hold, one record per (kind, afi, name) */
static struct policy_hold_rec *records;
/* the engines that run in this process, by enum policy_kind */
static bool engine_runs[POLICY_KIND_END];
/* the daemon's one step for what no hook is told, NULL for a daemon with hooks alone */
static void (*daemon_step)(void);

void policy_hold_engine_set(enum policy_kind kind, bool on)
{
	engine_runs[kind] = on;
}

void policy_hold_step_set(void (*step)(void))
{
	assert(!step || (!route_map_hooked() && !prefix_list_hooked()));
	daemon_step = step;
}

void policy_hold_hook_check(bool set)
{
	assert(!set || !daemon_step);
}

bool policy_hold_has_step(void)
{
	return daemon_step != NULL;
}

bool policy_hold_active(void)
{
	return hold_depth > 0;
}

void policy_hold_begin(void)
{
	hold_depth++;
	if (commit_depth++ == 0)
		policy_commit_begin();
}

static void record_add(struct policy_hold_rec **to, enum policy_kind kind, int afi,
		       const char *name)
{
	struct policy_hold_rec *rec;

	if (!name)
		return;
	darr_foreach_p (*to, rec)
		if (rec->kind == kind && rec->afi == afi && !strcmp(rec->name, name))
			return;
	rec = darr_append(*to);
	rec->kind = kind;
	rec->afi = afi;
	rec->name = XSTRDUP(MTYPE_POLICY_HOLD, name);
}

/*
 * An engine holds back a hook of an object it has: it runs, whatever its
 * init call was, and the object is released at the end.
 */
void policy_hold_record(enum policy_kind kind, int afi, const char *name)
{
	record_add(&records, kind, afi, name);
}

bool policy_hold_tell(enum policy_kind kind, int afi, const char *name)
{
	if (policy_hold_active()) {
		policy_hold_record(kind, afi, name);
		return true;
	}
	if (!daemon_step)
		return false;
	/* a change outside of a commit is a commit of its own */
	policy_hold_begin();
	policy_hold_record(kind, afi, name);
	policy_hold_end(NULL, NULL);
	return true;
}

/* A change of the transaction names an object of an engine that may not run. */
static void record_changed(enum policy_kind kind, int afi, const char *name)
{
	if (engine_runs[kind])
		record_add(&records, kind, afi, name);
}

/* The afi_t of the key type of an access- or prefix-list. */
static int list_type_afi(const char *type)
{
	if (!strcmp(type, "ipv4"))
		return AFI_IP;
	if (!strcmp(type, "ipv6"))
		return AFI_IP6;
	return AFI_L2VPN;
}

/* The policy object a change is part of, if any. */
static void record_change(const struct lyd_node *dnode)
{
	const struct lyd_node *object = NULL;
	const char *module;

	while (lyd_parent(dnode)) {
		object = dnode;
		dnode = lyd_parent(dnode);
	}
	if (!object)
		return;
	module = lyd_owner_module(dnode)->name;
	if (!strcmp(module, "frr-route-map") && !strcmp(object->schema->name, "route-map"))
		record_changed(POLICY_ROUTE_MAP, 0, yang_dnode_get_string(object, "name"));
	else if (!strcmp(module, "frr-filter") && !strcmp(object->schema->name, "access-list"))
		record_changed(POLICY_ACCESS_LIST,
			       list_type_afi(yang_dnode_get_string(object, "type")),
			       yang_dnode_get_string(object, "name"));
	else if (!strcmp(module, "frr-filter") && !strcmp(object->schema->name, "prefix-list"))
		record_changed(POLICY_PREFIX_LIST,
			       list_type_afi(yang_dnode_get_string(object, "type")),
			       yang_dnode_get_string(object, "name"));
}

static void record_map(const char *name, void *arg)
{
	record_add(arg, POLICY_ROUTE_MAP, 0, name);
}

static bool map_in_tree(const struct lyd_node *tree, const char *name)
{
	char xpath[XPATH_MAXLEN];

	if (!tree)
		return false;
	snprintfrr(xpath, sizeof(xpath), "/frr-route-map:lib/route-map[name=%pSX]", name);
	return yang_dnode_exists(tree, xpath);
}

/*
 * The change is told to a hook, else it is the step's. A daemon with a step
 * has hooks for its IPv4 and IPv6 access lists or none: they are no part of a
 * policy, but a list of MAC addresses is.
 */
static bool has_hook(const struct policy_hold_rec *rec)
{
	if (!daemon_step)
		return true;
	return rec->kind == POLICY_ACCESS_LIST && rec->afi != AFI_L2VPN && access_list_hooked();
}

/* What the hooks are told: once per name, the lists first. */
static void release_hooks(const struct policy_hold_rec *taken, const struct lyd_node *old_tree)
{
	const struct policy_hold_rec *rec;

	darr_foreach_p (taken, rec) {
		if (!has_hook(rec))
			continue;
		if (rec->kind == POLICY_ACCESS_LIST)
			access_list_hold_release(rec->afi, rec->name);
		else if (rec->kind == POLICY_PREFIX_LIST)
			prefix_list_hold_release(rec->afi, rec->name);
	}
	darr_foreach_p (taken, rec)
		if (rec->kind == POLICY_ROUTE_MAP && has_hook(rec))
			route_map_hold_release(rec->name, map_in_tree(old_tree, rec->name));
}

/* The one step of a daemon that has it, over the objects no hook is told. */
static void release_step(const struct policy_hold_rec *taken)
{
	const struct policy_hold_rec *rec;
	struct policy_object *obj;

	darr_foreach_p (taken, rec) {
		if (has_hook(rec))
			continue;
		/* what went in the commit is there until its end */
		obj = policy_object_find(rec->kind, rec->afi, POLICY_SPACE_CONFIG, rec->name);
		if (obj)
			policy_release_add(obj);
	}
	policy_release_run(daemon_step);
}

/*
 * The release of what the hold recorded and what changes names: the
 * daemon's hooks, then its step. The hold is not active while they run: what
 * they do acts at once. The records are taken out first, so a hold that
 * begins and ends inside has records of its own.
 */
static void hold_release(const struct nb_config_cbs *changes, const struct lyd_node *old_tree)
{
	struct policy_hold_rec *taken, *rec;
	struct nb_config_cb *cb;
	uint i;

	/* a value that stays is no change of its object */
	if (changes)
		RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes)
			if (!cb->same_value)
				record_change(cb->dnode);
	taken = records;
	records = NULL;

	/*
	 * A map that names a changed list changed with it, and one that calls a
	 * changed map, to any depth. The array grows while it is walked, so it
	 * is walked by index.
	 */
	if (engine_runs[POLICY_ROUTE_MAP])
		for (i = 0; i < darr_len(taken); i++) {
			if (taken[i].kind == POLICY_ROUTE_MAP)
				route_map_hold_callers(taken[i].name, record_map, &taken);
			else
				route_map_hold_dependents(taken[i].kind, taken[i].name, record_map,
							  &taken);
		}

	release_hooks(taken, old_tree);
	if (daemon_step)
		release_step(taken);

	darr_foreach_p (taken, rec)
		XFREE(MTYPE_POLICY_HOLD, rec->name);
	darr_free(taken);
}

void policy_hold_dispatch(const struct nb_config_cbs *changes, const struct lyd_node *old_tree)
{
	unsigned int depth = hold_depth;

	assert(hold_depth > 0 && !dispatched);
	hold_depth = 0;
	hold_release(changes, old_tree);
	hold_depth = depth;
	dispatched = true;
}

void policy_hold_end(const struct nb_config_cbs *changes, const struct lyd_node *old_tree)
{
	bool changes_done = dispatched;

	assert(hold_depth > 0);
	if (--hold_depth == 0) {
		/* after a dispatch only what was recorded since, the transaction's changes are done */
		dispatched = false;
		hold_release(changes_done ? NULL : changes, old_tree);
		policy_release_over();
	}
	if (--commit_depth == 0)
		policy_commit_end();
}
