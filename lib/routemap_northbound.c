// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Route map northbound implementation.
 *
 * Copyright (C) 2019 Network Device Education Foundation, Inc. ("NetDEF")
 *                    Rafael Zalamena
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/hash.h"
#include "lib/libfrr.h"
#include "lib/log.h"
#include "lib/northbound.h"
#include "lib/policy_change.h"
#include "lib/printfrr.h"
#include "lib/routemap.h"
#include "lib/routemap_clauses.h"
#include "lib/system_model.h"

/*
 * The maps are built from the new tree before any callback of the commit
 * runs. An entry with a change is built whole and takes the place of the one
 * with its sequence, the others stay as they are.
 */

/*
 * The clause node goes into entry. It makes the entry inactive, never
 * matching, the next entry evaluated, when the process does not apply it or
 * cannot:
 * - foreign: no row knows its identity, or the row is not of this daemon
 *   (lib/routemap_clauses.h, routemap_clause_applied_here());
 * - without a rule: the process applies the identity, but the clause's rule
 *   is not installed in this run (a module not loaded, a build without the
 *   feature);
 * - with a value that the rule does not take.
 * A commit gets here with a value that is for another daemon alone, in a map
 * that this one does not use (route_map_values_check()). With one of the last
 * two otherwise only a snapshot of mgmtd does, other commits refuse it
 * (rmap_clause_check()). Without this the entry would hold the
 * clauses the process applies only, and a permit entry whose only clause is
 * another daemon's would permit everything.
 */
static void rmap_clause_build(struct route_map_index *entry, const struct lyd_node *node, bool set)
{
	const char *value = yang_dnode_get_string(node, set ? "action" : "condition");
	const struct routemap_clause *row = routemap_clause_by_value(value);
	char reason[256] = "", *text = NULL;
	bool takes;

	if (!routemap_clause_applied_here(row)) {
		zlog_warn("route-map %s sequence %d: %s is not applied by %s, the entry never matches here",
			  entry->map->name, entry->pref, value, frr_protonameinst);
		route_map_index_inactive(entry, value, ROUTE_MAP_INACTIVE_FOREIGN);
		return;
	}
	if (!route_map_rule_cmd_find(set, row->rule)) {
		zlog_warn("route-map %s sequence %d: %s is applied by %s, but its %s rule \"%s\" is not available in this run, the entry never matches here",
			  entry->map->name, entry->pref, value, frr_protonameinst,
			  set ? "set" : "match", row->rule);
		route_map_index_inactive(entry, value, ROUTE_MAP_INACTIVE_NO_RULE);
		return;
	}
	takes = routemap_clause_text(row, node, &text) &&
		route_map_rule_takes(set, row->rule, text, reason, sizeof(reason)) &&
		(set ? route_map_add_set(entry, row->rule, text)
		     : route_map_add_match(entry, row->rule, text,
					   routemap_list_event(row->list))) == RMAP_COMPILE_SUCCESS;
	if (!takes) {
		zlog_warn("route-map %s sequence %d: %s does not take the value \"%s\"%s%s, the entry never matches here",
			  entry->map->name, entry->pref, value, text ? text : "",
			  reason[0] ? ": " : "", reason);
		route_map_index_inactive(entry, value, ROUTE_MAP_INACTIVE_VALUE);
	}
	routemap_clause_text_free(&text);
}

static route_map_end_t rmap_exit_policy(const struct lyd_node *node)
{
	switch (yang_dnode_get_enum(node, NULL)) {
	case 1: /* next */
		return RMAP_NEXT;
	case 2: /* goto */
		return RMAP_GOTO;
	}
	return RMAP_EXIT;
}

/* The entry of map as node says it. What was counted for old goes on. */
static struct route_map_index *rmap_entry_build(struct route_map *map, const struct lyd_node *node,
						const struct route_map_index *old)
{
	struct route_map_index *entry;
	const struct lyd_node *child;
	const char *name;

	entry = route_map_index_make(map, yang_dnode_get_uint16(node, "sequence"));
	LY_LIST_FOR (lyd_child(node), child) {
		name = child->schema->name;
		if (!strcmp(name, "action"))
			entry->type = yang_dnode_get_enum(child, NULL) == 0 ? RMAP_PERMIT
									    : RMAP_DENY;
		else if (!strcmp(name, "description"))
			entry->description = XSTRDUP(MTYPE_TMP, yang_dnode_get_string(child, NULL));
		else if (!strcmp(name, "call"))
			entry->nextrm = XSTRDUP(MTYPE_ROUTE_MAP_NAME,
						yang_dnode_get_string(child, NULL));
		else if (!strcmp(name, "exit-policy"))
			entry->exitpolicy = rmap_exit_policy(child);
		else if (!strcmp(name, "goto-value"))
			entry->nextpref = yang_dnode_get_uint16(child, NULL);
		else if (!strcmp(name, "match-condition"))
			rmap_clause_build(entry, child, false);
		else if (!strcmp(name, "set-action"))
			rmap_clause_build(entry, child, true);
	}
	if (old) {
		entry->applied = old->applied;
		entry->applied_clear = old->applied_clear;
		entry->time_ns = old->time_ns;
	}
	return entry;
}

/* count changes of one map, in the order of the sequences. */
static void rmap_build(const struct policy_change *changes, size_t count)
{
	const struct lyd_node *node = changes->policy;
	const char *name = yang_dnode_get_string(node, "name");
	struct route_map_index *at, *out, *in;
	struct route_map *map;
	size_t i;

	if (changes->gone) {
		map = route_map_lookup_by_name(name);
		if (map)
			route_map_delete(map);
		return;
	}
	map = route_map_get(name);
	map->optimization_disabled = yang_dnode_exists(node, "optimization-disabled") &&
				     yang_dnode_get_bool(node, "optimization-disabled");
	at = map->head;
	for (i = 0; i < count; i++) {
		if (changes[i].sequence < 0)
			continue;
		while (at && at->pref < changes[i].sequence)
			at = at->next;
		out = at && at->pref == changes[i].sequence ? at : NULL;
		in = changes[i].entry ? rmap_entry_build(map, changes[i].entry, out) : NULL;
		if (out)
			at = out->next;
		policy_object_edit(&map->obj, out, in);
	}
	route_map_notify_event(map->name);
}

static void rmap_apply_ahead(const struct nb_config_cbs *changes, const struct lyd_node *tree)
{
	struct policy_change *all = policy_changes_gather(changes, tree, "frr-route-map");
	size_t from, to;

	for (from = 0; from < darr_len(all); from = to) {
		to = policy_changes_end(all, from);
		rmap_build(&all[from], to - from);
	}
	darr_free(all);
}

/* What a leaf of frr-route-map cannot have, whoever applies its clause. */
static bool rmap_clause_leaves_check(const struct routemap_clause *row,
				     const struct lyd_node *clause, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *leaf;
	struct in_addr ip4;
	struct in6_addr ip6;

	if (strcmp(row->module, "frr-route-map"))
		return true;
	leaf = routemap_clause_dnode_find(clause, "add-metric");
	if (leaf && yang_dnode_get_uint32(leaf, NULL) == 0) {
		snprintfrr(errmsg, errmsg_len, "Can't add zero to metric");
		return false;
	}
	leaf = routemap_clause_dnode_find(clause, "subtract-metric");
	if (leaf && yang_dnode_get_uint32(leaf, NULL) == 0) {
		snprintfrr(errmsg, errmsg_len, "Can't subtract zero from metric");
		return false;
	}
	leaf = routemap_clause_dnode_find(clause, "ipv4-address");
	if (leaf) {
		yang_dnode_get_ipv4(&ip4, leaf, NULL);
		if (ip4.s_addr == INADDR_ANY ||
		    !ipv4_unicast_valid(&ip4, system_allow_reserved_ranges(leaf))) {
			snprintfrr(errmsg, errmsg_len, "%pI4 is no address of a next hop", &ip4);
			return false;
		}
	}
	leaf = routemap_clause_dnode_find(clause, "ipv6-address");
	if (leaf) {
		yang_dnode_get_ipv6(&ip6, leaf, NULL);
		if (!IN6_IS_ADDR_LINKLOCAL(&ip6)) {
			snprintfrr(errmsg, errmsg_len, "%pI6 is no link-local address", &ip6);
			return false;
		}
	}
	return true;
}

/*
 * The checks of a clause that the commit writes, which would else fail it
 * when it applies: the process applies the clause and has not installed its
 * rule (rpki and aspa without bgpd -M rpki, script without scripting);
 * another clause of the entry installs the same rule, so that the engine
 * would keep one of the two the tree holds (the rule table is
 * lib/routemap_clauses.c); the rule does not take the value. A value that
 * the rule of another daemon takes is not refused here, but by
 * route_map_values_check() where the process uses the map.
 */
static bool rmap_clause_check(const struct lyd_node *node, bool set, char *errmsg,
			      size_t errmsg_len)
{
	const struct nb_context *context = nb_validate_candidate_context();
	const char *key = set ? "action" : "condition";
	const struct routemap_clause *row, *other;
	const struct lyd_node *sibling;
	char *text;
	bool ok;

	row = routemap_clause_by_value(yang_dnode_get_string(node, "%s", key));
	if (!row)
		return true;

	LY_LIST_FOR (lyd_child(lyd_parent(node)), sibling) {
		if (sibling == node || sibling->schema != node->schema)
			continue;
		other = routemap_clause_by_value(yang_dnode_get_string(sibling, "%s", key));
		if (!routemap_clauses_share_rule(row, other))
			continue;
		snprintfrr(errmsg, errmsg_len,
			   "%s:%s and %s:%s install the same %s rule \"%s\": an entry holds one of them",
			   row->module, row->identity, other->module, other->identity,
			   set ? "set" : "match", row->rule);
		return false;
	}
	if (!rmap_clause_leaves_check(row, node, errmsg, errmsg_len))
		return false;

	ok = routemap_clause_runtime_ok(row, errmsg, errmsg_len);
	if (ok && routemap_clause_applied_here(row) && routemap_clause_text(row, node, &text)) {
		ok = routemap_clause_narrow_here(row) ||
		     route_map_rule_takes(set, row->rule, text, errmsg, errmsg_len);
		if (!ok && !errmsg[0])
			snprintfrr(errmsg, errmsg_len, "%s %s: the value \"%s\" is not valid here",
				   set ? "set" : "match", row->rule, text ? text : "");
		routemap_clause_text_free(&text);
	}
	if (nb_runtime_check(context, ok) == NB_RUNTIME_REFUSE)
		return false;
	/* its entry holds it inactive (rmap_clause_build()) */
	errmsg[0] = '\0';
	return true;
}

/* The match-condition or set-action of a map that cb writes, NULL for none. */
static const struct lyd_node *rmap_written_clause(const struct nb_config_cb *cb)
{
	const struct lyd_node *node = cb->dnode;

	if (cb->same_value || cb->operation == NB_CB_DESTROY || cb->deleted)
		return NULL;
	for (; node && lyd_parent(node); node = lyd_parent(node))
		if (!strcmp(node->schema->module->name, "frr-route-map") &&
		    (!strcmp(node->schema->name, "match-condition") ||
		     !strcmp(node->schema->name, "set-action")))
			return node;
	return NULL;
}

/*
 * Each clause that the commit writes, once. A clause that it does not change
 * is not asked again: one that a snapshot left inactive does not refuse a
 * change beside it.
 */
static bool rmap_clauses_check(const struct nb_config_cbs *changes, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *clause, *last = NULL;
	struct nb_config_cb *cb;

	RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes) {
		clause = rmap_written_clause(cb);
		/* the leaves of a clause follow each other */
		if (!clause || clause == last)
			continue;
		last = clause;
		if (!rmap_clause_check(clause, !strcmp(clause->schema->name, "set-action"), errmsg,
				       errmsg_len))
			return false;
	}
	return true;
}

/* node is the call of an entry, which names a map by a plain string */
static bool rmap_is_call(const struct lyd_node *node)
{
	return node->schema && !strcmp(node->schema->name, "call") &&
	       !strcmp(node->schema->module->name, "frr-route-map");
}

/* node is a place: a leaf of another module that refers to the name of a map */
static bool rmap_is_place(const struct lyd_node *node)
{
	const struct lysc_node *target;

	if (!node->schema || node->schema->nodetype != LYS_LEAF ||
	    ((const struct lysc_node_leaf *)node->schema)->type->basetype != LY_TYPE_LEAFREF)
		return false;
	target = lysc_node_lref_target(node->schema);
	return target && target->parent && !strcmp(target->name, "name") &&
	       !strcmp(target->parent->name, "route-map") &&
	       !strcmp(target->module->name, "frr-route-map");
}

/* The map that a place or a call names, NULL when it is not there. */
static const struct lyd_node *rmap_named(const struct lyd_node *node)
{
	return yang_dnode_getf(node, "/frr-route-map:lib/route-map[name='%s']",
			       lyd_get_value(node));
}

static void rmap_set_add(struct ly_set *maps, const struct lyd_node *map)
{
	/* the set takes a map once */
	if (map)
		ly_set_add(maps, (void *)map, false, NULL);
}

/* The maps that those of the set call go into it, at any depth. */
static void rmap_set_add_called(struct ly_set *maps)
{
	const struct lyd_node *entry, *call;
	uint32_t i;

	/* the set grows behind i */
	for (i = 0; i < maps->count; i++)
		LY_LIST_FOR (lyd_child(maps->dnodes[i]), entry) {
			if (strcmp(entry->schema->name, "entry"))
				continue;
			call = yang_dnode_get(entry, "call");
			if (call)
				rmap_set_add(maps, rmap_named(call));
		}
}

/* The maps that a place of the tree names, and those that they call. */
static void rmap_set_add_used(struct ly_set *maps, const struct lyd_node *tree)
{
	const struct lyd_node *top;
	struct lyd_node *node;

	LY_LIST_FOR (tree, top) {
		if (!top->schema || !strcmp(top->schema->module->name, "frr-route-map"))
			continue;
		LYD_TREE_DFS_BEGIN ((struct lyd_node *)top, node) {
			if (rmap_is_place(node))
				rmap_set_add(maps, rmap_named(node));
			LYD_TREE_DFS_END(top, node);
		}
	}
	rmap_set_add_called(maps);
}

/* A clause of a map that the process uses: whether its rule takes the value. */
static bool rmap_used_clause_check(const struct lyd_node *clause, char *errmsg, size_t errmsg_len)
{
	bool set = !strcmp(clause->schema->name, "set-action"), ok;
	const struct routemap_clause *row = routemap_clause_by_value(
		yang_dnode_get_string(clause, set ? "action" : "condition"));
	char reason[128] = "", *text;

	if (!routemap_clause_narrow_here(row) || !routemap_clause_text(row, clause, &text))
		return true;
	ok = route_map_rule_takes(set, row->rule, text, reason, sizeof(reason));
	if (!ok)
		snprintfrr(errmsg, errmsg_len,
			   "%s %s: the value \"%s\" is not valid here, where route-map %s is used%s%s",
			   set ? "set" : "match", row->rule, text ? text : "",
			   yang_dnode_get_string(clause, "../../name"), reason[0] ? ": " : "",
			   reason);
	routemap_clause_text_free(&text);
	return ok;
}

/* The clauses of the maps of the set, up to the first that the process does not take. */
static bool rmap_set_check(const struct ly_set *maps, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *entry, *clause;
	uint32_t i;

	for (i = 0; i < maps->count; i++)
		LY_LIST_FOR (lyd_child(maps->dnodes[i]), entry) {
			if (strcmp(entry->schema->name, "entry"))
				continue;
			LY_LIST_FOR (lyd_child(entry), clause)
				if ((!strcmp(clause->schema->name, "set-action") ||
				     !strcmp(clause->schema->name, "match-condition")) &&
				    !rmap_used_clause_check(clause, errmsg, errmsg_len))
					return false;
		}
	return true;
}

/*
 * What the commit writes: a clause of a map in use is asked alone, a place or
 * a call that names a map asks for all of that map and of those it calls.
 */
static bool rmap_changes_check(const struct nb_config_cbs *changes, const struct ly_set *used,
			       struct ly_set *named, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *clause;
	struct nb_config_cb *cb;

	RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes) {
		if (cb->same_value || cb->operation == NB_CB_DESTROY || cb->deleted || !cb->dnode)
			continue;
		clause = rmap_written_clause(cb);
		if (clause) {
			if (ly_set_contains(used, lyd_parent(lyd_parent(clause)), NULL) &&
			    !rmap_used_clause_check(clause, errmsg, errmsg_len))
				return false;
			continue;
		}
		if (rmap_is_call(cb->dnode)
			    ? ly_set_contains(used, lyd_parent(lyd_parent(cb->dnode)), NULL)
			    : rmap_is_place(cb->dnode))
			rmap_set_add(named, rmap_named(cb->dnode));
	}
	rmap_set_add_called(named);
	return rmap_set_check(named, errmsg, errmsg_len);
}

bool route_map_values_check(const struct nb_config *candidate, const struct nb_config_cbs *changes,
			    char *errmsg, size_t errmsg_len)
{
	struct ly_set *used = NULL, *named = NULL;
	bool ok = true;

	if (!routemap_clauses_narrow_here() ||
	    nb_runtime_check(nb_validate_candidate_context(), false) != NB_RUNTIME_REFUSE)
		return true;
	if (ly_set_new(&used) == LY_SUCCESS && ly_set_new(&named) == LY_SUCCESS) {
		rmap_set_add_used(used, candidate->dnode);
		ok = rmap_changes_check(changes, used, named, errmsg, errmsg_len);
	}
	ly_set_free(used, NULL);
	ly_set_free(named, NULL);
	return ok;
}

/* The first entry or clause of the walk that breaks a rule. */
struct rmap_operands_walk {
	bool set;
	char *errmsg;
	size_t errmsg_len;
	bool found;
};

static int rmap_operands_clause(const struct lyd_node *clause, void *arg)
{
	struct rmap_operands_walk *walk = arg;
	const char *value = yang_dnode_get_string(clause, "%s", walk->set ? "action" : "condition");
	const struct routemap_clause *row = routemap_clause_by_value(value);
	char missing[256], alts[256], *alt, *rest;

	if (!row || routemap_clause_operands_present(row, routemap_clause_dnode_has,
						     (void *)clause, missing, sizeof(missing)))
		return YANG_ITER_CONTINUE;
	/* a group none of whose operands is present or true */
	strlcpy(alts, missing, sizeof(alts));
	for (rest = alts; (alt = strsep(&rest, "|"));)
		if (routemap_clause_dnode_false(alt, (void *)clause))
			break;
	if (alt)
		snprintfrr(walk->errmsg, walk->errmsg_len,
			   "route-map %s sequence %u: %s with %s false has no meaning, delete the clause or the leaf instead",
			   yang_dnode_get_string(clause, "../../name"),
			   yang_dnode_get_uint16(clause, "../sequence"), value, alt);
	else
		snprintfrr(walk->errmsg, walk->errmsg_len,
			   "route-map %s sequence %u: %s has no value, it needs %s",
			   yang_dnode_get_string(clause, "../../name"),
			   yang_dnode_get_uint16(clause, "../sequence"), value, missing);
	walk->found = true;
	return YANG_ITER_STOP;
}

/*
 * Two set clauses of an entry that write one field of one route: the first
 * value would be lost (the fields are in lib/routemap_clauses.c).
 */
static int rmap_fields_clause(const struct lyd_node *clause, void *arg)
{
	struct rmap_operands_walk *walk = arg;
	const char *value = yang_dnode_get_string(clause, "action"), *other, *field;
	const struct routemap_clause *row = routemap_clause_by_value(value);
	const struct lyd_node *sibling;

	if (!row || !row->fields)
		return YANG_ITER_CONTINUE;
	LY_LIST_FOR (clause->next, sibling) {
		if (sibling->schema != clause->schema)
			continue;
		other = yang_dnode_get_string(sibling, "action");
		field = routemap_clauses_shared_field(row, routemap_clause_by_value(other));
		if (!field)
			continue;
		snprintfrr(walk->errmsg, walk->errmsg_len,
			   "route-map %s sequence %u: %s and %s both set %s, an entry holds one of them",
			   yang_dnode_get_string(clause, "../../name"),
			   yang_dnode_get_uint16(clause, "../sequence"), value, other, field);
		walk->found = true;
		return YANG_ITER_STOP;
	}
	return YANG_ITER_CONTINUE;
}

/*
 * The rules of an entry that read other leaves of it or of its map: a deny
 * entry goes on to no other entry (exit-policy next or goto), the map
 * does not call itself, a goto jumps forward. rmap_calls_search() finds a
 * map that calls itself through others.
 */
static int rmap_entry_rules(const struct lyd_node *entry, void *arg)
{
	struct rmap_operands_walk *walk = arg;
	const char *name = yang_dnode_get_string(entry, "../name");
	uint16_t seq = yang_dnode_get_uint16(entry, "sequence");
	int policy = 0;

	if (yang_dnode_exists(entry, "exit-policy"))
		policy = yang_dnode_get_enum(entry, "exit-policy");
	if (policy != 0 /* permit-or-deny */ &&
	    yang_dnode_get_enum(entry, "action") == 1 /* deny */)
		snprintfrr(walk->errmsg, walk->errmsg_len,
			   "route-map %s sequence %u: a deny entry ends the map, it cannot have exit-policy %s",
			   name, seq, yang_dnode_get_string(entry, "exit-policy"));
	else if (yang_dnode_exists(entry, "call") &&
		 !strcmp(yang_dnode_get_string(entry, "call"), name))
		snprintfrr(walk->errmsg, walk->errmsg_len,
			   "route-map %s sequence %u: the map cannot call itself", name, seq);
	else if (policy == 2 /* goto */ && yang_dnode_exists(entry, "goto-value") &&
		 yang_dnode_get_uint16(entry, "goto-value") <= seq)
		snprintfrr(walk->errmsg, walk->errmsg_len,
			   "route-map %s sequence %u: goto %u does not jump forward", name, seq,
			   yang_dnode_get_uint16(entry, "goto-value"));
	else
		return YANG_ITER_CONTINUE;
	walk->found = true;
	return YANG_ITER_STOP;
}

/*
 * The maps of a candidate by name, in the search for a chain of calls that
 * the walk of a route does not follow to its end: it denies the route at
 * the call number RMAP_RECURSION_LIMIT + 1. A circle is such a chain.
 */
PREDECL_HASH(rmap_called);

struct rmap_called_map {
	struct rmap_called_item item;

	const char *name;
	const struct lyd_node *map;
	/* the calls of the longest chain from here, once the map was searched */
	unsigned int calls;
	bool searched;
	/* the search is at this map or at one that it calls */
	bool on_path;
};

static int rmap_called_cmp(const struct rmap_called_map *a, const struct rmap_called_map *b)
{
	return strcmp(a->name, b->name);
}

static uint32_t rmap_called_hash(const struct rmap_called_map *map)
{
	return string_hash_make(map->name);
}

DECLARE_HASH(rmap_called, struct rmap_called_map, item, rmap_called_cmp, rmap_called_hash);

static int rmap_called_take(const struct lyd_node *map, void *arg)
{
	struct rmap_called_head *maps = arg;
	struct rmap_called_map *called = XCALLOC(MTYPE_TMP, sizeof(*called));

	called->name = yang_dnode_get_string(map, "name");
	called->map = map;
	rmap_called_add(maps, called);
	return YANG_ITER_CONTINUE;
}

/*
 * Search the maps that map calls, itself reached by a chain of depth
 * calls. It goes no deeper than the walk of a route does. False: walk has
 * the text of the refusal.
 */
static bool rmap_calls_search(struct rmap_called_head *maps, struct rmap_called_map *map,
			      unsigned int depth, struct rmap_operands_walk *walk)
{
	struct rmap_called_map *called, ref;
	const struct lyd_node *entry;

	map->on_path = true;
	LY_LIST_FOR (lyd_child(map->map), entry) {
		if (strcmp(entry->schema->name, "entry") || !yang_dnode_exists(entry, "call"))
			continue;
		ref.name = yang_dnode_get_string(entry, "call");
		called = rmap_called_find(maps, &ref);
		if (!called)
			continue;
		if (called->on_path) {
			snprintfrr(walk->errmsg, walk->errmsg_len,
				   "route-map %s sequence %u: the call of %s closes a circle of maps",
				   map->name, yang_dnode_get_uint16(entry, "sequence"),
				   called->name);
			walk->found = true;
			return false;
		}
		if (!called->searched && depth < RMAP_RECURSION_LIMIT &&
		    !rmap_calls_search(maps, called, depth + 1, walk))
			return false;
		if (depth + 1 + called->calls > RMAP_RECURSION_LIMIT) {
			snprintfrr(walk->errmsg, walk->errmsg_len,
				   "route-map %s sequence %u: the call of %s makes a chain of more than %d calls",
				   map->name, yang_dnode_get_uint16(entry, "sequence"),
				   called->name, RMAP_RECURSION_LIMIT);
			walk->found = true;
			return false;
		}
		map->calls = MAX(map->calls, called->calls + 1);
	}
	map->on_path = false;
	map->searched = true;
	return true;
}

static void rmap_calls(const struct nb_config *candidate, struct rmap_operands_walk *walk)
{
	struct rmap_called_head maps;
	struct rmap_called_map *map;

	rmap_called_init(&maps);
	yang_dnode_iterate(rmap_called_take, &maps, candidate->dnode,
			   "/frr-route-map:lib/route-map");
	frr_each (rmap_called, &maps, map)
		if (!map->searched && !rmap_calls_search(&maps, map, 0, walk))
			break;
	while ((map = rmap_called_pop(&maps)))
		XFREE(MTYPE_TMP, map);
	rmap_called_fini(&maps);
}

/*
 * A clause without its operand installs nothing and would make every
 * process that applies it fail the entry, an entry that breaks
 * rmap_entry_rules() is refused by every process that applies it, and of
 * two set clauses of one field one would be lost. mgmtd holds the maps
 * without callbacks, so the rules run on the whole candidate, in mgmtd and
 * in every process, whatever leaf the commit changes: a tree is taken or
 * refused as a fresh process would take or refuse it.
 */
static int rmap_validate_candidate(const struct nb_config *candidate,
				   const struct nb_config_cbs *changes, char *errmsg,
				   size_t errmsg_len)
{
	struct rmap_operands_walk walk = {
		.errmsg = errmsg,
		.errmsg_len = errmsg_len,
	};

	yang_dnode_iterate(rmap_entry_rules, &walk, candidate->dnode,
			   "/frr-route-map:lib/route-map/entry");
	if (walk.found)
		return NB_ERR_VALIDATION;
	rmap_calls(candidate, &walk);
	if (walk.found)
		return NB_ERR_VALIDATION;
	yang_dnode_iterate(rmap_fields_clause, &walk, candidate->dnode,
			   "/frr-route-map:lib/route-map/entry/set-action");
	if (walk.found)
		return NB_ERR_VALIDATION;
	yang_dnode_iterate(rmap_operands_clause, &walk, candidate->dnode,
			   "/frr-route-map:lib/route-map/entry/match-condition");
	if (!walk.found) {
		walk.set = true;
		yang_dnode_iterate(rmap_operands_clause, &walk, candidate->dnode,
				   "/frr-route-map:lib/route-map/entry/set-action");
	}
	if (walk.found || !rmap_clauses_check(changes, errmsg, errmsg_len) ||
	    !route_map_values_check(candidate, changes, errmsg, errmsg_len))
		return NB_ERR_VALIDATION;
	return NB_OK;
}

/* The operands are leaves of the modules that augment a clause. */
static const char *const rmap_validate_on[] = {
	"/frr-route-map:lib/route-map/entry/match-condition/rmap-match-condition",
	"/frr-route-map:lib/route-map/entry/set-action/rmap-set-action",
	NULL,
};

const struct frr_yang_module_info frr_route_map_info = {
	.name = "frr-route-map",
	.ignore_cfg_cbs = true,
	.validate_candidate = rmap_validate_candidate,
	.validate_on = rmap_validate_on,
	.apply_ahead = rmap_apply_ahead,
	.nodes = {
		{
			.xpath = NULL,
		},
	},
};

const struct frr_yang_module_info frr_route_map_cli_info = {
	.name = "frr-route-map",
	.validate_candidate = rmap_validate_candidate,
	.validate_on = rmap_validate_on,
	.ignore_cfg_cbs = true,
	.nodes = {
		{
			.xpath = NULL,
		},
	},
};
