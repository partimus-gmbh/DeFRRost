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
#include "yang.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_HOLD, "policy hold record");

struct policy_hold_rec {
	int afi;
	char *name;
	/* a hook had it, whatever that hook did to the hooks: it is not the step's */
	bool told;
};

/* the begins not ended yet */
static unsigned int hold_depth;
/* the same, also while the hooks run (hold_depth is 0 then): the commit of the objects */
static unsigned int commit_depth;
/* the daemon released the hold from its own applied point: the end calls nothing again */
static bool dispatched;
/* the access lists that changed under the hold, one record per (afi, name) */
static struct policy_hold_rec *records;
/* this process has access lists */
static bool engine_runs;
/* the daemon's one step for what no hook is told, NULL for a daemon with hooks alone */
static void (*daemon_step)(void);

void policy_hold_engine_set(void)
{
	engine_runs = true;
}

void policy_hold_step_set(void (*step)(void))
{
	daemon_step = step;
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

static void record_add(int afi, const char *name)
{
	struct policy_hold_rec *rec;

	darr_foreach_p (records, rec)
		if (rec->afi == afi && strmatch(rec->name, name))
			return;
	rec = darr_append(records);
	rec->afi = afi;
	rec->name = XSTRDUP(MTYPE_POLICY_HOLD, name);
	rec->told = false;
}

bool policy_hold_tell(int afi, const char *name)
{
	if (policy_hold_active()) {
		record_add(afi, name);
		return true;
	}
	if (!daemon_step)
		return false;
	/* a change outside of a commit is a commit of its own */
	policy_hold_begin();
	record_add(afi, name);
	policy_hold_end(NULL);
	return true;
}

/* The access list a change is part of, if any. The render records what it changed itself. */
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
	if (strmatch(module, "frr-filter") && strmatch(object->schema->name, "access-list"))
		record_add(strmatch(yang_dnode_get_string(object, "type"), "ipv4") ? AFI_IP
										   : AFI_IP6,
			   yang_dnode_get_string(object, "name"));
}

/*
 * The change is told to a hook, else it is the step's. A daemon with a step has
 * hooks for its access lists or none: they are no part of a policy.
 */
static void release_hooks(struct policy_hold_rec *taken)
{
	struct policy_hold_rec *rec;

	darr_foreach_p (taken, rec) {
		rec->told = !daemon_step || access_list_hooked();
		if (rec->told)
			access_list_hold_release(rec->afi, rec->name);
	}
}

/* The one step of a daemon that has it, over the objects no hook was told. */
static void release_step(const struct policy_hold_rec *taken)
{
	const struct policy_hold_rec *rec;
	struct policy_object *obj;

	darr_foreach_p (taken, rec) {
		if (rec->told)
			continue;
		/* what went in the commit is there until its end */
		obj = policy_object_find(POLICY_ACCESS_LIST, rec->afi, POLICY_SPACE_CONFIG,
					 rec->name);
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
static void hold_release(const struct nb_config_cbs *changes)
{
	struct policy_hold_rec *taken, *rec;
	struct nb_config_cb *cb;

	/* a value that stays is no change of its object */
	if (changes && engine_runs)
		RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes)
			if (!cb->same_value)
				record_change(cb->dnode);
	taken = records;
	records = NULL;

	release_hooks(taken);
	if (daemon_step)
		release_step(taken);

	darr_foreach_p (taken, rec)
		XFREE(MTYPE_POLICY_HOLD, rec->name);
	darr_free(taken);
}

void policy_hold_dispatch(const struct nb_config_cbs *changes)
{
	unsigned int depth = hold_depth;

	assert(hold_depth > 0 && !dispatched);
	hold_depth = 0;
	hold_release(changes);
	hold_depth = depth;
	dispatched = true;
}

void policy_hold_end(const struct nb_config_cbs *changes)
{
	bool changes_done = dispatched;

	assert(hold_depth > 0);
	if (--hold_depth == 0) {
		/* after a dispatch only what was recorded since, the transaction's changes are done */
		dispatched = false;
		hold_release(changes_done ? NULL : changes);
		policy_release_over();
	}
	if (--commit_depth == 0)
		policy_commit_end();
}
