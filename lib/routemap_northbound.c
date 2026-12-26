// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Route map northbound implementation.
 *
 * Copyright (C) 2019 Network Device Education Foundation, Inc. ("NetDEF")
 *                    Rafael Zalamena
 */

#include <zebra.h>

#include "lib/command.h"
#include "lib/libfrr.h"
#include "lib/log.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/routemap.h"
#include "lib/routemap_clauses.h"
#include "lib/system_model.h"

/*
 * Auxiliary functions to avoid code duplication:
 *
 * lib_route_map_entry_set_destroy: unset `set` commands.
 * lib_route_map_entry_match_destroy: unset `match` commands.
 */
int lib_route_map_entry_match_destroy(struct nb_cb_destroy_args *args)
{
	struct routemap_hook_context *rhc;
	int rv;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	rhc = nb_running_get_entry(args->dnode, NULL, true);
	if (rhc->rhc_mhook == NULL)
		return NB_OK;

	rv = rhc->rhc_mhook(rhc->rhc_rmi, rhc->rhc_rule, NULL,
			    rhc->rhc_event,
			    args->errmsg, args->errmsg_len);
	if (rv != CMD_SUCCESS)
		return NB_ERR_INCONSISTENCY;

	return NB_OK;
}

int lib_route_map_entry_set_destroy(struct nb_cb_destroy_args *args)
{
	struct routemap_hook_context *rhc;
	int rv;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	rhc = nb_running_get_entry(args->dnode, NULL, true);
	if (rhc->rhc_shook == NULL)
		return NB_OK;

	rv = rhc->rhc_shook(rhc->rhc_rmi, rhc->rhc_rule, NULL,
			    args->errmsg, args->errmsg_len);
	if (rv != CMD_SUCCESS)
		return NB_ERR_INCONSISTENCY;

	return NB_OK;
}

/*
 * Auxiliary hook context list manipulation functions.
 */
struct routemap_hook_context *
routemap_hook_context_insert(struct route_map_index *rmi)
{
	struct routemap_hook_context *rhc;

	rhc = XCALLOC(MTYPE_TMP, sizeof(*rhc));
	rhc->rhc_rmi = rmi;
	TAILQ_INSERT_TAIL(&rmi->rhclist, rhc, rhc_entry);

	return rhc;
}

void routemap_hook_context_free(struct routemap_hook_context *rhc)
{
	struct route_map_index *rmi = rhc->rhc_rmi;

	if (rhc->rhc_inactive) {
		rmi->inactive_clauses--;
		XFREE(MTYPE_TMP, rhc->rhc_inactive);
	}

	TAILQ_REMOVE(&rmi->rhclist, rhc, rhc_entry);
	XFREE(MTYPE_TMP, rhc);
}

/*
 * XPath: /frr-route-map:lib/route-map
 */
static int lib_route_map_create(struct nb_cb_create_args *args)
{
	struct route_map *rm;
	const char *rm_name;

	switch (args->event) {
	case NB_EV_VALIDATE:
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		/* NOTHING */
		break;
	case NB_EV_APPLY:
		rm_name = yang_dnode_get_string(args->dnode, "name");
		rm = route_map_get(rm_name);
		nb_running_set_entry(args->dnode, rm);
		break;
	}

	return NB_OK;
}

static int lib_route_map_destroy(struct nb_cb_destroy_args *args)
{
	struct route_map *rm;

	switch (args->event) {
	case NB_EV_VALIDATE:
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		/* NOTHING */
		break;
	case NB_EV_APPLY:
		rm = nb_running_unset_entry(args->dnode);
		route_map_delete(rm);
		break;
	}

	return NB_OK;
}

/*
 * XPath: /frr-route-map:lib/route-map/optimization-disabled
 */
static int
lib_route_map_optimization_disabled_modify(struct nb_cb_modify_args *args)
{
	struct route_map *rm;
	bool disabled = yang_dnode_get_bool(args->dnode, NULL);

	switch (args->event) {
	case NB_EV_VALIDATE:
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		/* NOTHING */
		break;
	case NB_EV_APPLY:
		rm = nb_running_get_entry(args->dnode, NULL, true);
		rm->optimization_disabled = disabled;
		break;
	}

	return NB_OK;
}

/*
 * XPath: /frr-route-map:lib/route-map/entry
 */
static int lib_route_map_entry_create(struct nb_cb_create_args *args)
{
	struct route_map_index *rmi;
	struct route_map *rm;
	uint16_t sequence;
	int action;

	switch (args->event) {
	case NB_EV_VALIDATE:
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		/* NOTHING */
		break;
	case NB_EV_APPLY:
		sequence = yang_dnode_get_uint16(args->dnode, "sequence");
		action = yang_dnode_get_enum(args->dnode, "action") == 0
				 ? RMAP_PERMIT
				 : RMAP_DENY;
		rm = nb_running_get_entry(args->dnode, NULL, true);
		rmi = route_map_index_get(rm, action, sequence);
		nb_running_set_entry(args->dnode, rmi);
		break;
	}

	return NB_OK;
}

static int lib_route_map_entry_destroy(struct nb_cb_destroy_args *args)
{
	struct route_map_index *rmi;

	switch (args->event) {
	case NB_EV_VALIDATE:
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		/* NOTHING */
		break;
	case NB_EV_APPLY:
		rmi = nb_running_unset_entry(args->dnode);
		route_map_index_delete(rmi, 1);
		break;
	}

	return NB_OK;
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/description
 */
static int
lib_route_map_entry_description_modify(struct nb_cb_modify_args *args)
{
	struct route_map_index *rmi;
	const char *description;

	switch (args->event) {
	case NB_EV_VALIDATE:
		/* NOTHING */
		break;
	case NB_EV_PREPARE:
		description = yang_dnode_get_string(args->dnode, NULL);
		args->resource->ptr = XSTRDUP(MTYPE_TMP, description);
		if (args->resource->ptr == NULL)
			return NB_ERR_RESOURCE;
		break;
	case NB_EV_ABORT:
		XFREE(MTYPE_TMP, args->resource->ptr);
		break;
	case NB_EV_APPLY:
		rmi = nb_running_get_entry(args->dnode, NULL, true);
		XFREE(MTYPE_TMP, rmi->description);
		rmi->description = args->resource->ptr;
		break;
	}

	return NB_OK;
}

static int
lib_route_map_entry_description_destroy(struct nb_cb_destroy_args *args)
{
	struct route_map_index *rmi;

	switch (args->event) {
	case NB_EV_VALIDATE:
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		/* NOTHING */
		break;
	case NB_EV_APPLY:
		rmi = nb_running_get_entry(args->dnode, NULL, true);
		XFREE(MTYPE_TMP, rmi->description);
		break;
	}

	return NB_OK;
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/action
 */
static int lib_route_map_entry_action_modify(struct nb_cb_modify_args *args)
{
	struct route_map_index *rmi;
	struct route_map *map;

	switch (args->event) {
	case NB_EV_VALIDATE:
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		/* NOTHING */
		break;
	case NB_EV_APPLY:
		rmi = nb_running_get_entry(args->dnode, NULL, true);
		rmi->type = yang_dnode_get_enum(args->dnode, NULL);
		map = rmi->map;

		/* Execute event hook. */
		route_map_notify_event(map->name);

		break;
	}

	return NB_OK;
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/call
 */
static int lib_route_map_entry_call_modify(struct nb_cb_modify_args *args)
{
	struct route_map_index *rmi;
	const char *rmn_name;

	switch (args->event) {
	case NB_EV_VALIDATE:
		/* rmap_entry_rules() */
		break;
	case NB_EV_PREPARE:
		rmn_name = yang_dnode_get_string(args->dnode, NULL);
		args->resource->ptr = XSTRDUP(MTYPE_ROUTE_MAP_NAME, rmn_name);
		break;
	case NB_EV_ABORT:
		XFREE(MTYPE_ROUTE_MAP_NAME, args->resource->ptr);
		break;
	case NB_EV_APPLY:
		rmi = nb_running_get_entry(args->dnode, NULL, true);
		if (rmi->nextrm) {
			route_map_upd8_dependency(RMAP_EVENT_CALL_DELETED,
						  rmi->nextrm, rmi->map->name);
			XFREE(MTYPE_ROUTE_MAP_NAME, rmi->nextrm);
		}
		rmi->nextrm = args->resource->ptr;
		route_map_upd8_dependency(RMAP_EVENT_CALL_ADDED, rmi->nextrm,
					  rmi->map->name);
		break;
	}

	return NB_OK;
}

static int lib_route_map_entry_call_destroy(struct nb_cb_destroy_args *args)
{
	struct route_map_index *rmi;

	switch (args->event) {
	case NB_EV_VALIDATE:
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		/* NOTHING */
		break;
	case NB_EV_APPLY:
		rmi = nb_running_get_entry(args->dnode, NULL, true);
		route_map_upd8_dependency(RMAP_EVENT_CALL_DELETED, rmi->nextrm,
					  rmi->map->name);
		XFREE(MTYPE_ROUTE_MAP_NAME, rmi->nextrm);
		rmi->nextrm = NULL;
		break;
	}

	return NB_OK;
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/exit-policy
 */
static int
lib_route_map_entry_exit_policy_modify(struct nb_cb_modify_args *args)
{
	struct route_map_index *rmi;
	struct route_map *map;
	int policy;

	switch (args->event) {
	case NB_EV_VALIDATE:
		/* rmap_entry_rules() */
		break;
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		break;
	case NB_EV_APPLY:
		rmi = nb_running_get_entry(args->dnode, NULL, true);
		map = rmi->map;
		policy = yang_dnode_get_enum(args->dnode, NULL);

		switch (policy) {
		case 0: /* permit-or-deny */
			rmi->exitpolicy = RMAP_EXIT;
			break;
		case 1: /* next */
			rmi->exitpolicy = RMAP_NEXT;
			break;
		case 2: /* goto */
			rmi->exitpolicy = RMAP_GOTO;
			break;
		}

		/* Execute event hook. */
		route_map_notify_event(map->name);

		break;
	}

	return NB_OK;
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/goto-value
 */
static int lib_route_map_entry_goto_value_modify(struct nb_cb_modify_args *args)
{
	struct route_map_index *rmi;

	switch (args->event) {
	case NB_EV_VALIDATE:
		/* rmap_entry_rules() */
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		/* NOTHING */
		break;
	case NB_EV_APPLY:
		rmi = nb_running_get_entry(args->dnode, NULL, true);
		rmi->nextpref = yang_dnode_get_uint16(args->dnode, NULL);
		break;
	}

	return NB_OK;
}

static int
lib_route_map_entry_goto_value_destroy(struct nb_cb_destroy_args *args)
{
	struct route_map_index *rmi;

	switch (args->event) {
	case NB_EV_VALIDATE:
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		/* NOTHING */
		break;
	case NB_EV_APPLY:
		rmi = nb_running_get_entry(args->dnode, NULL, true);
		rmi->nextpref = 0;
		break;
	}

	return NB_OK;
}

/*
 * The checks of a clause that need the process, in VALIDATE so that they
 * refuse the commit instead of failing in APPLY: the process applies the clause and has not installed its
 * rule (rpki and aspa without bgpd -M rpki, script without scripting, a
 * hook registered without its rule); another clause of the entry
 * installs the same rule, so that the engine would keep one of the two
 * the tree holds (the rule table is lib/routemap_clauses.c).
 */
static int rmap_clause_validate(const struct nb_context *context, const struct lyd_node *dnode,
				bool set, char *errmsg, size_t errmsg_len)
{
	const char *key = set ? "action" : "condition";
	const struct routemap_clause *row, *other;
	const struct lyd_node *sibling;

	row = routemap_clause_by_value(yang_dnode_get_string(dnode, "%s", key));
	if (!row)
		return NB_OK;
	switch (nb_runtime_check(context, routemap_clause_runtime_ok(row, errmsg, errmsg_len))) {
	case NB_RUNTIME_REFUSE:
		return NB_ERR_VALIDATION;
	case NB_RUNTIME_INACTIVE:
		/* its entry holds it inactive, as below */
		errmsg[0] = '\0';
		break;
	case NB_RUNTIME_APPLY:
		break;
	}

	LY_LIST_FOR (lyd_child(lyd_parent(dnode)), sibling) {
		if (sibling == dnode || sibling->schema != dnode->schema)
			continue;
		other = routemap_clause_by_value(yang_dnode_get_string(sibling, "%s", key));
		if (!routemap_clauses_share_rule(row, other))
			continue;
		snprintfrr(errmsg, errmsg_len,
			   "%s:%s and %s:%s install the same %s rule \"%s\": an entry holds one of them",
			   row->module, row->identity, other->module, other->identity,
			   set ? "set" : "match", row->rule);
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

/*
 * The value of a clause the library hands to generic_match_add() or
 * generic_set_add(): the rule compiles it, as route_map_add_match() and
 * route_map_add_set() will in APPLY. A daemon's own hook may change the
 * value first; its value is not checked here.
 */
static int rmap_value_validate(struct nb_cb_modify_args *args, bool set, bool generic,
			       const char *rule)
{
	const char *value = yang_dnode_get_string(args->dnode, NULL);

	if (!generic ||
	    nb_runtime_check(args->context, route_map_rule_compiles(set, rule, value)) !=
		    NB_RUNTIME_REFUSE)
		return NB_OK;
	snprintfrr(args->errmsg, args->errmsg_len, "%s %s: the value \"%s\" is not valid here",
		   set ? "set" : "match", rule, value);
	return NB_ERR_VALIDATION;
}

/*
 * A clause makes its entry inactive here, never matching, the next entry
 * evaluated, when the process does not apply it or cannot:
 * - foreign: no row knows its identity, or the identity has no callback in
 *   this process (lib/routemap_clauses.h, routemap_clause_applied_here()):
 *   another daemon's clause, which the process takes and ignores;
 * - unavailable: the process applies the identity, but the clause's rule
 *   is not installed in this run (a module not loaded, a build without
 *   the feature). Only a snapshot of mgmtd gets here, other commits refuse
 *   it (routemap_clause_runtime_ok()).
 * Without this the entry would hold the clauses the process applies only,
 * and a permit entry whose only clause is another daemon's would permit
 * everything.
 */
static void rmap_clause_activity(struct routemap_hook_context *rhc, const struct lyd_node *dnode,
				 bool set)
{
	const char *value = yang_dnode_get_string(dnode, set ? "action" : "condition");
	const struct routemap_clause *row = routemap_clause_by_value(value);
	struct route_map_index *rmi = rhc->rhc_rmi;

	if (!row || !routemap_clause_applied_here(row))
		zlog_warn("route-map %s sequence %d: %s is not applied by %s, the entry never matches here",
			  rmi->map->name, rmi->pref, value, frr_protonameinst);
	else if (!route_map_rule_cmd_find(set, row->rule)) {
		rhc->rhc_unavailable = true;
		zlog_warn("route-map %s sequence %d: %s is applied by %s, but its %s rule \"%s\" is not available in this run, the entry never matches here",
			  rmi->map->name, rmi->pref, value, frr_protonameinst,
			  set ? "set" : "match", row->rule);
	} else
		return;
	rhc->rhc_inactive = XSTRDUP(MTYPE_TMP, value);
	rmi->inactive_clauses++;
}

static int rmap_clause_create(struct nb_cb_create_args *args, bool set)
{
	struct routemap_hook_context *rhc;
	struct route_map_index *rmi;

	switch (args->event) {
	case NB_EV_VALIDATE:
		return rmap_clause_validate(args->context, args->dnode, set, args->errmsg,
					    args->errmsg_len);
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		/* NOTHING */
		break;
	case NB_EV_APPLY:
		rmi = nb_running_get_entry(args->dnode, NULL, true);
		rhc = routemap_hook_context_insert(rmi);
		nb_running_set_entry(args->dnode, rhc);
		rmap_clause_activity(rhc, args->dnode, set);
		break;
	}

	return NB_OK;
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/match-condition
 */
static int lib_route_map_entry_match_condition_create(struct nb_cb_create_args *args)
{
	return rmap_clause_create(args, false);
}

static int
lib_route_map_entry_match_condition_destroy(struct nb_cb_destroy_args *args)
{
	struct routemap_hook_context *rhc;
	int rv;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	rv = lib_route_map_entry_match_destroy(args);
	rhc = nb_running_unset_entry(args->dnode);
	routemap_hook_context_free(rhc);

	return rv;
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/match-condition/interface
 */
static int lib_route_map_entry_match_condition_interface_modify(
	struct nb_cb_modify_args *args)
{
	struct routemap_hook_context *rhc;
	const char *ifname;
	int rv;

	if (args->event == NB_EV_VALIDATE)
		return rmap_value_validate(args, false,
					   rmap_match_set_hook.match_interface == generic_match_add,
					   "interface");
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	/* Check for hook function. */
	if (rmap_match_set_hook.match_interface == NULL)
		return NB_OK;

	/* Add configuration. */
	rhc = nb_running_get_entry(args->dnode, NULL, true);
	ifname = yang_dnode_get_string(args->dnode, NULL);

	/* Set destroy information. */
	rhc->rhc_mhook = rmap_match_set_hook.no_match_interface;
	rhc->rhc_rule = "interface";
	rhc->rhc_event = RMAP_EVENT_MATCH_DELETED;

	rv = rmap_match_set_hook.match_interface(rhc->rhc_rmi,
						 "interface", ifname,
						 RMAP_EVENT_MATCH_ADDED,
						 args->errmsg, args->errmsg_len);
	if (rv != CMD_SUCCESS) {
		rhc->rhc_mhook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int lib_route_map_entry_match_condition_interface_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_match_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/match-condition/list-name
 */
static int lib_route_map_entry_match_condition_list_name_modify(
	struct nb_cb_modify_args *args)
{
	struct routemap_hook_context *rhc;
	const char *acl;
	const char *condition;
	int rv;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	/* Check for hook installation, otherwise we can just stop. */
	acl = yang_dnode_get_string(args->dnode, NULL);
	rhc = nb_running_get_entry(args->dnode, NULL, true);
	condition = yang_dnode_get_string(args->dnode, "../../condition");

	if (IS_MATCH_IPv4_ADDRESS_LIST(condition)) {
		if (rmap_match_set_hook.match_ip_address == NULL)
			return NB_OK;
		rhc->rhc_mhook = rmap_match_set_hook.no_match_ip_address;
		rhc->rhc_rule = "ip address";
		rhc->rhc_event = RMAP_EVENT_FILTER_DELETED;
		rv = rmap_match_set_hook.match_ip_address(
			rhc->rhc_rmi, "ip address", acl,
			RMAP_EVENT_FILTER_ADDED,
			args->errmsg, args->errmsg_len);
	} else if (IS_MATCH_IPv4_PREFIX_LIST(condition)) {
		if (rmap_match_set_hook.match_ip_address_prefix_list == NULL)
			return NB_OK;
		rhc->rhc_mhook =
			rmap_match_set_hook.no_match_ip_address_prefix_list;
		rhc->rhc_rule = "ip address prefix-list";
		rhc->rhc_event = RMAP_EVENT_PLIST_DELETED;
		rv = rmap_match_set_hook.match_ip_address_prefix_list(
			rhc->rhc_rmi, "ip address prefix-list", acl,
			RMAP_EVENT_PLIST_ADDED,
			args->errmsg, args->errmsg_len);
	} else if (IS_MATCH_IPv4_NEXTHOP_LIST(condition)) {
		if (rmap_match_set_hook.match_ip_next_hop == NULL)
			return NB_OK;
		rhc->rhc_mhook = rmap_match_set_hook.no_match_ip_next_hop;
		rhc->rhc_rule = "ip next-hop";
		rhc->rhc_event = RMAP_EVENT_FILTER_DELETED;
		rv = rmap_match_set_hook.match_ip_next_hop(
			rhc->rhc_rmi, "ip next-hop", acl,
			RMAP_EVENT_FILTER_ADDED,
			args->errmsg, args->errmsg_len);
	} else if (IS_MATCH_IPv6_NEXTHOP_LIST(condition)) {
		if (rmap_match_set_hook.match_ipv6_next_hop == NULL)
			return NB_OK;
		rhc->rhc_mhook = rmap_match_set_hook.no_match_ipv6_next_hop;
		rhc->rhc_rule = "ipv6 next-hop";
		rhc->rhc_event = RMAP_EVENT_FILTER_DELETED;
		rv = rmap_match_set_hook.match_ipv6_next_hop(
			rhc->rhc_rmi, "ipv6 next-hop", acl,
			RMAP_EVENT_FILTER_ADDED, args->errmsg,
			args->errmsg_len);
	} else if (IS_MATCH_IPv4_NEXTHOP_PREFIX_LIST(condition)) {
		if (rmap_match_set_hook.match_ip_next_hop_prefix_list == NULL)
			return NB_OK;
		rhc->rhc_mhook =
			rmap_match_set_hook.no_match_ip_next_hop_prefix_list;
		rhc->rhc_rule = "ip next-hop prefix-list";
		rhc->rhc_event = RMAP_EVENT_PLIST_DELETED;
		rv = rmap_match_set_hook.match_ip_next_hop_prefix_list(
			rhc->rhc_rmi, "ip next-hop prefix-list", acl,
			RMAP_EVENT_PLIST_ADDED,
			args->errmsg, args->errmsg_len);
	} else if (IS_MATCH_IPv6_NEXTHOP_PREFIX_LIST(condition)) {
		if (rmap_match_set_hook.match_ipv6_next_hop_prefix_list == NULL)
			return NB_OK;
		rhc->rhc_mhook =
			rmap_match_set_hook.no_match_ipv6_next_hop_prefix_list;
		rhc->rhc_rule = "ipv6 next-hop prefix-list";
		rhc->rhc_event = RMAP_EVENT_PLIST_DELETED;
		rv = rmap_match_set_hook.match_ipv6_next_hop_prefix_list(
			rhc->rhc_rmi, "ipv6 next-hop prefix-list", acl,
			RMAP_EVENT_PLIST_ADDED, args->errmsg, args->errmsg_len);
	} else if (IS_MATCH_IPv6_ADDRESS_LIST(condition)) {
		if (rmap_match_set_hook.match_ipv6_address == NULL)
			return NB_OK;
		rhc->rhc_mhook = rmap_match_set_hook.no_match_ipv6_address;
		rhc->rhc_rule = "ipv6 address";
		rhc->rhc_event = RMAP_EVENT_FILTER_DELETED;
		rv = rmap_match_set_hook.match_ipv6_address(
			rhc->rhc_rmi, "ipv6 address", acl,
			RMAP_EVENT_FILTER_ADDED,
			args->errmsg, args->errmsg_len);
	} else if (IS_MATCH_IPv6_PREFIX_LIST(condition)) {
		if (rmap_match_set_hook.match_ipv6_address_prefix_list == NULL)
			return NB_OK;
		rhc->rhc_mhook =
			rmap_match_set_hook.no_match_ipv6_address_prefix_list;
		rhc->rhc_rule = "ipv6 address prefix-list";
		rhc->rhc_event = RMAP_EVENT_PLIST_DELETED;
		rv = rmap_match_set_hook.match_ipv6_address_prefix_list(
			rhc->rhc_rmi, "ipv6 address prefix-list", acl,
			RMAP_EVENT_PLIST_ADDED,
			args->errmsg, args->errmsg_len);
	} else
		rv = CMD_ERR_NO_MATCH;

	if (rv != CMD_SUCCESS) {
		rhc->rhc_mhook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int lib_route_map_entry_match_condition_list_name_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_match_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/match-condition/ipv4-next-hop-type
 */
static int lib_route_map_entry_match_condition_ipv4_next_hop_type_modify(
	struct nb_cb_modify_args *args)
{
	struct routemap_hook_context *rhc;
	const char *type;
	int rv;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	/* Check for hook function. */
	if (rmap_match_set_hook.match_ip_next_hop_type == NULL)
		return NB_OK;

	/* Add configuration. */
	rhc = nb_running_get_entry(args->dnode, NULL, true);
	type = yang_dnode_get_string(args->dnode, NULL);

	/* Set destroy information. */
	rhc->rhc_mhook = rmap_match_set_hook.no_match_ip_next_hop_type;
	rhc->rhc_rule = "ip next-hop type";
	rhc->rhc_event = RMAP_EVENT_MATCH_DELETED;

	rv = rmap_match_set_hook.match_ip_next_hop_type(
		rhc->rhc_rmi, "ip next-hop type", type,
		RMAP_EVENT_MATCH_ADDED,
		args->errmsg, args->errmsg_len);
	if (rv != CMD_SUCCESS) {
		rhc->rhc_mhook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int lib_route_map_entry_match_condition_ipv4_next_hop_type_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_match_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/match-condition/ipv6-next-hop-type
 */
static int lib_route_map_entry_match_condition_ipv6_next_hop_type_modify(
	struct nb_cb_modify_args *args)
{
	struct routemap_hook_context *rhc;
	const char *type;
	int rv;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	/* Check for hook function. */
	if (rmap_match_set_hook.match_ipv6_next_hop_type == NULL)
		return NB_OK;

	/* Add configuration. */
	rhc = nb_running_get_entry(args->dnode, NULL, true);
	type = yang_dnode_get_string(args->dnode, NULL);

	/* Set destroy information. */
	rhc->rhc_mhook = rmap_match_set_hook.no_match_ipv6_next_hop_type;
	rhc->rhc_rule = "ipv6 next-hop type";
	rhc->rhc_event = RMAP_EVENT_MATCH_DELETED;

	rv = rmap_match_set_hook.match_ipv6_next_hop_type(
		rhc->rhc_rmi, "ipv6 next-hop type", type,
		RMAP_EVENT_MATCH_ADDED,
		args->errmsg, args->errmsg_len);
	if (rv != CMD_SUCCESS) {
		rhc->rhc_mhook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int lib_route_map_entry_match_condition_ipv6_next_hop_type_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_match_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/match-condition/metric
 */
static int lib_route_map_entry_match_condition_metric_modify(
	struct nb_cb_modify_args *args)
{
	struct routemap_hook_context *rhc;
	const char *type;
	int rv;

	if (args->event == NB_EV_VALIDATE)
		return rmap_value_validate(args, false,
					   rmap_match_set_hook.match_metric == generic_match_add,
					   "metric");
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	/* Check for hook function. */
	if (rmap_match_set_hook.match_metric == NULL)
		return NB_OK;

	/* Add configuration. */
	rhc = nb_running_get_entry(args->dnode, NULL, true);
	type = yang_dnode_get_string(args->dnode, NULL);

	/* Set destroy information. */
	rhc->rhc_mhook = rmap_match_set_hook.no_match_metric;
	rhc->rhc_rule = "metric";
	rhc->rhc_event = RMAP_EVENT_MATCH_DELETED;

	rv = rmap_match_set_hook.match_metric(rhc->rhc_rmi, "metric",
					      type, RMAP_EVENT_MATCH_ADDED,
					      args->errmsg, args->errmsg_len);
	if (rv != CMD_SUCCESS) {
		rhc->rhc_mhook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int lib_route_map_entry_match_condition_metric_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_match_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/match-condition/tag
 */
static int
lib_route_map_entry_match_condition_tag_modify(struct nb_cb_modify_args *args)
{
	struct routemap_hook_context *rhc;
	const char *tag;
	int rv;

	if (args->event == NB_EV_VALIDATE)
		return rmap_value_validate(args, false,
					   rmap_match_set_hook.match_tag == generic_match_add,
					   "tag");
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	/* Check for hook function. */
	if (rmap_match_set_hook.match_tag == NULL)
		return NB_OK;

	/* Add configuration. */
	rhc = nb_running_get_entry(args->dnode, NULL, true);
	tag = yang_dnode_get_string(args->dnode, NULL);

	/* Set destroy information. */
	rhc->rhc_mhook = rmap_match_set_hook.no_match_tag;
	rhc->rhc_rule = "tag";
	rhc->rhc_event = RMAP_EVENT_MATCH_DELETED;

	rv = rmap_match_set_hook.match_tag(rhc->rhc_rmi, "tag", tag,
					   RMAP_EVENT_MATCH_ADDED,
					   args->errmsg, args->errmsg_len);
	if (rv != CMD_SUCCESS) {
		rhc->rhc_mhook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int
lib_route_map_entry_match_condition_tag_destroy(struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_match_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action
 */
static int lib_route_map_entry_set_action_create(struct nb_cb_create_args *args)
{
	return rmap_clause_create(args, true);
}

static int
lib_route_map_entry_set_action_destroy(struct nb_cb_destroy_args *args)
{
	struct routemap_hook_context *rhc;
	int rv;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	rv = lib_route_map_entry_set_destroy(args);
	rhc = nb_running_unset_entry(args->dnode);
	routemap_hook_context_free(rhc);

	return rv;
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/ipv4-address
 */
static int lib_route_map_entry_set_action_ipv4_address_modify(
	struct nb_cb_modify_args *args)
{
	struct routemap_hook_context *rhc;
	const char *address;
	struct in_addr ia;
	int rv;

	switch (args->event) {
	case NB_EV_VALIDATE:
		/*
		 * NOTE: validate if 'action' is 'ipv4-next-hop',
		 * currently it is not necessary because this is the
		 * only implemented action.
		 */
		yang_dnode_get_ipv4(&ia, args->dnode, NULL);
		if (ia.s_addr == INADDR_ANY ||
		    !ipv4_unicast_valid(&ia, system_allow_reserved_ranges(args->dnode)))
			return NB_ERR_VALIDATION;
		return NB_OK;
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		return NB_OK;
	case NB_EV_APPLY:
		break;
	}

	/* Check for hook function. */
	if (rmap_match_set_hook.set_ip_nexthop == NULL)
		return NB_OK;

	/* Add configuration. */
	rhc = nb_running_get_entry(args->dnode, NULL, true);
	address = yang_dnode_get_string(args->dnode, NULL);

	/* Set destroy information. */
	rhc->rhc_shook = rmap_match_set_hook.no_set_ip_nexthop;
	rhc->rhc_rule = "ip next-hop";

	rv = rmap_match_set_hook.set_ip_nexthop(rhc->rhc_rmi, "ip next-hop",
						address,
						args->errmsg, args->errmsg_len);
	if (rv != CMD_SUCCESS) {
		rhc->rhc_shook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int lib_route_map_entry_set_action_ipv4_address_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/ipv6-address
 */
static int lib_route_map_entry_set_action_ipv6_address_modify(
	struct nb_cb_modify_args *args)
{
	struct routemap_hook_context *rhc;
	const char *address;
	struct in6_addr i6a;
	int rv;

	switch (args->event) {
	case NB_EV_VALIDATE:
		/*
		 * NOTE: validate if 'action' is 'ipv6-next-hop',
		 * currently it is not necessary because this is the
		 * only implemented action. Other actions might have
		 * different validations.
		 */
		yang_dnode_get_ipv6(&i6a, args->dnode, NULL);
		if (!IN6_IS_ADDR_LINKLOCAL(&i6a))
			return NB_ERR_VALIDATION;
		return NB_OK;
	case NB_EV_PREPARE:
	case NB_EV_ABORT:
		return NB_OK;
	case NB_EV_APPLY:
		break;
	}

	/* Check for hook function. */
	if (rmap_match_set_hook.set_ipv6_nexthop_local == NULL)
		return NB_OK;

	/* Add configuration. */
	rhc = nb_running_get_entry(args->dnode, NULL, true);
	address = yang_dnode_get_string(args->dnode, NULL);

	/* Set destroy information. */
	rhc->rhc_shook = rmap_match_set_hook.no_set_ipv6_nexthop_local;
	rhc->rhc_rule = "ipv6 next-hop local";

	rv = rmap_match_set_hook.set_ipv6_nexthop_local(
		rhc->rhc_rmi, "ipv6 next-hop local", address,
		args->errmsg, args->errmsg_len);
	if (rv != CMD_SUCCESS) {
		rhc->rhc_shook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int lib_route_map_entry_set_action_ipv6_address_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/value
 */
static int set_action_modify(enum nb_event event, const struct lyd_node *dnode,
			     union nb_resource *resource, const char *value,
			     char *errmsg, size_t errmsg_len)
{
	struct routemap_hook_context *rhc;
	int rv;

	/*
	 * NOTE: validate if 'action' is 'metric', currently it is not
	 * necessary because this is the only implemented action. Other
	 * actions might have different validations.
	 */
	if (event != NB_EV_APPLY)
		return NB_OK;

	/* Check for hook function. */
	if (rmap_match_set_hook.set_metric == NULL)
		return NB_OK;

	/* Add configuration. */
	rhc = nb_running_get_entry(dnode, NULL, true);

	/* Set destroy information. */
	rhc->rhc_shook = rmap_match_set_hook.no_set_metric;
	rhc->rhc_rule = "metric";

	rv = rmap_match_set_hook.set_metric(rhc->rhc_rmi, "metric",
					    value,
					    errmsg, errmsg_len
					    );
	if (rv != CMD_SUCCESS) {
		rhc->rhc_shook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int
lib_route_map_entry_set_action_value_modify(struct nb_cb_modify_args *args)
{
	const char *metric = yang_dnode_get_string(args->dnode, NULL);

	return set_action_modify(args->event, args->dnode, args->resource,
				 metric, args->errmsg, args->errmsg_len);
}

static int
lib_route_map_entry_set_action_value_destroy(struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/min-metric
 */
static int set_action_min_metric_modify(enum nb_event event,
					const struct lyd_node *dnode,
					union nb_resource *resource,
					const char *value, char *errmsg,
					size_t errmsg_len)
{
	struct routemap_hook_context *rhc;
	int rv;

	if (event != NB_EV_APPLY)
		return NB_OK;

	/* Check for hook function. */
	if (rmap_match_set_hook.set_min_metric == NULL)
		return NB_OK;

	/* Add configuration. */
	rhc = nb_running_get_entry(dnode, NULL, true);

	/* Set destroy information. */
	rhc->rhc_shook = rmap_match_set_hook.no_set_min_metric;
	rhc->rhc_rule = "min-metric";

	rv = rmap_match_set_hook.set_min_metric(rhc->rhc_rmi, "min-metric",
						value, errmsg, errmsg_len);
	if (rv != CMD_SUCCESS) {
		rhc->rhc_shook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int
lib_route_map_entry_set_action_min_metric_modify(struct nb_cb_modify_args *args)
{
	const char *min_metric = yang_dnode_get_string(args->dnode, NULL);

	return set_action_min_metric_modify(args->event, args->dnode,
					    args->resource, min_metric,
					    args->errmsg, args->errmsg_len);
}

static int lib_route_map_entry_set_action_min_metric_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/max-metric
 */
static int set_action_max_metric_modify(enum nb_event event,
					const struct lyd_node *dnode,
					union nb_resource *resource,
					const char *value, char *errmsg,
					size_t errmsg_len)
{
	struct routemap_hook_context *rhc;
	int rv;

	if (event != NB_EV_APPLY)
		return NB_OK;

	/* Check for hook function. */
	if (rmap_match_set_hook.set_max_metric == NULL)
		return NB_OK;

	/* Add configuration. */
	rhc = nb_running_get_entry(dnode, NULL, true);

	/* Set destroy information. */
	rhc->rhc_shook = rmap_match_set_hook.no_set_max_metric;
	rhc->rhc_rule = "max-metric";

	rv = rmap_match_set_hook.set_max_metric(rhc->rhc_rmi, "max-metric",
						value, errmsg, errmsg_len);
	if (rv != CMD_SUCCESS) {
		rhc->rhc_shook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int
lib_route_map_entry_set_action_max_metric_modify(struct nb_cb_modify_args *args)
{
	const char *max_metric = yang_dnode_get_string(args->dnode, NULL);

	return set_action_max_metric_modify(args->event, args->dnode,
					    args->resource, max_metric,
					    args->errmsg, args->errmsg_len);
}

static int lib_route_map_entry_set_action_max_metric_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/add-metric
 */
static int
lib_route_map_entry_set_action_add_metric_modify(struct nb_cb_modify_args *args)
{
	char metric_str[16];

	if (args->event == NB_EV_VALIDATE
	    && yang_dnode_get_uint32(args->dnode, NULL) == 0) {
		snprintf(args->errmsg, args->errmsg_len,
			 "Can't add zero to metric");
		return NB_ERR_VALIDATION;
	}

	snprintf(metric_str, sizeof(metric_str), "+%s",
		 yang_dnode_get_string(args->dnode, NULL));
	return set_action_modify(args->event, args->dnode, args->resource,
				 metric_str,
				 args->errmsg, args->errmsg_len);
}

static int lib_route_map_entry_set_action_add_metric_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_action_value_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/subtract-metric
 */
static int lib_route_map_entry_set_action_subtract_metric_modify(
	struct nb_cb_modify_args *args)
{
	char metric_str[16];

	if (args->event == NB_EV_VALIDATE
	    && yang_dnode_get_uint32(args->dnode, NULL) == 0) {
		snprintf(args->errmsg, args->errmsg_len,
			 "Can't subtract zero from metric");
		return NB_ERR_VALIDATION;
	}

	snprintf(metric_str, sizeof(metric_str), "-%s",
		 yang_dnode_get_string(args->dnode, NULL));
	return set_action_modify(args->event, args->dnode, args->resource,
				 metric_str,
				 args->errmsg, args->errmsg_len);
}

static int lib_route_map_entry_set_action_subtract_metric_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_action_value_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/use-round-trip-time
 */
static int lib_route_map_entry_set_action_use_round_trip_time_modify(
	struct nb_cb_modify_args *args)
{
	return set_action_modify(args->event, args->dnode, args->resource,
				 "rtt",
				 args->errmsg, args->errmsg_len);
}

static int lib_route_map_entry_set_action_use_round_trip_time_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_action_value_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/use-igp
 */
static int lib_route_map_entry_set_action_use_igp_modify(struct nb_cb_modify_args *args)
{
	return set_action_modify(args->event, args->dnode, args->resource, "igp", args->errmsg,
				 args->errmsg_len);
}

static int lib_route_map_entry_set_action_use_igp_destroy(struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_action_value_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/use-aigp
 */
static int lib_route_map_entry_set_action_use_aigp_modify(struct nb_cb_modify_args *args)
{
	return set_action_modify(args->event, args->dnode, args->resource, "aigp", args->errmsg,
				 args->errmsg_len);
}

static int lib_route_map_entry_set_action_use_aigp_destroy(struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_action_value_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/add-round-trip-time
 */
static int lib_route_map_entry_set_action_add_round_trip_time_modify(
	struct nb_cb_modify_args *args)
{
	return set_action_modify(args->event, args->dnode, args->resource,
				 "+rtt",
				 args->errmsg, args->errmsg_len);
}

static int lib_route_map_entry_set_action_add_round_trip_time_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_action_value_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/subtract-round-trip-time
 */
static int lib_route_map_entry_set_action_subtract_round_trip_time_modify(
	struct nb_cb_modify_args *args)
{
	return set_action_modify(args->event, args->dnode, args->resource,
				 "-rtt", args->errmsg, args->errmsg_len);
}

static int lib_route_map_entry_set_action_subtract_round_trip_time_destroy(
	struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_action_value_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/tag
 */
static int
lib_route_map_entry_set_action_tag_modify(struct nb_cb_modify_args *args)
{
	struct routemap_hook_context *rhc;
	const char *tag;
	int rv;

	/*
	 * NOTE: validate if 'action' is 'tag', currently it is not
	 * necessary because this is the only implemented action. Other
	 * actions might have different validations.
	 */
	if (args->event == NB_EV_VALIDATE)
		return rmap_value_validate(args, true,
					   rmap_match_set_hook.set_tag == generic_set_add, "tag");
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	/* Check for hook function. */
	if (rmap_match_set_hook.set_tag == NULL)
		return NB_OK;

	/* Add configuration. */
	rhc = nb_running_get_entry(args->dnode, NULL, true);
	tag = yang_dnode_get_string(args->dnode, NULL);

	/* Set destroy information. */
	rhc->rhc_shook = rmap_match_set_hook.no_set_tag;
	rhc->rhc_rule = "tag";

	rv = rmap_match_set_hook.set_tag(rhc->rhc_rmi, "tag", tag,
					 args->errmsg, args->errmsg_len);
	if (rv != CMD_SUCCESS) {
		rhc->rhc_shook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int
lib_route_map_entry_set_action_tag_destroy(struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_destroy(args);
}

/*
 * XPath: /frr-route-map:lib/route-map/entry/set-action/policy
 */
static int
lib_route_map_entry_set_action_policy_modify(struct nb_cb_modify_args *args)
{
	struct routemap_hook_context *rhc;
	const char *policy;
	int rv;

	/*
	 * NOTE: validate if 'action' is 'tag', currently it is not
	 * necessary because this is the only implemented action. Other
	 * actions might have different validations.
	 */
	if (args->event == NB_EV_VALIDATE)
		return rmap_value_validate(args, true,
					   rmap_match_set_hook.set_srte_color == generic_set_add,
					   "sr-te color");
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	/* Check for hook function. */
	if (rmap_match_set_hook.set_srte_color == NULL)
		return NB_OK;

	/* Add configuration. */
	rhc = nb_running_get_entry(args->dnode, NULL, true);
	policy = yang_dnode_get_string(args->dnode, NULL);

	/* Set destroy information. */
	/* the srte hooks, not set_tag's */
	rhc->rhc_shook = rmap_match_set_hook.no_set_srte_color;
	rhc->rhc_rule = "sr-te color";

	rv = rmap_match_set_hook.set_srte_color(rhc->rhc_rmi, "sr-te color", policy, args->errmsg,
						args->errmsg_len);
	if (rv != CMD_SUCCESS) {
		rhc->rhc_shook = NULL;
		return NB_ERR_INCONSISTENCY;
	}

	return NB_OK;
}

static int
lib_route_map_entry_set_action_policy_destroy(struct nb_cb_destroy_args *args)
{
	return lib_route_map_entry_set_destroy(args);
}

/* clang-format off */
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
	return walk.found ? NB_ERR_VALIDATION : NB_OK;
}

/* The operands are leaves of the modules that augment a clause. */
static const char *const rmap_validate_on[] = {
	"/frr-route-map:lib/route-map/entry/match-condition/rmap-match-condition",
	"/frr-route-map:lib/route-map/entry/set-action/rmap-set-action",
	NULL,
};

const struct frr_yang_module_info frr_route_map_info = {
	.name = "frr-route-map",
	.validate_candidate = rmap_validate_candidate,
	.validate_on = rmap_validate_on,
	.nodes = {
		{
			.xpath = "/frr-route-map:lib/route-map",
			.cbs = {
				.create = lib_route_map_create,
				.destroy = lib_route_map_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/optimization-disabled",
			.cbs = {
				.modify = lib_route_map_optimization_disabled_modify,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry",
			.cbs = {
				.create = lib_route_map_entry_create,
				.destroy = lib_route_map_entry_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/description",
			.cbs = {
				.modify = lib_route_map_entry_description_modify,
				.destroy = lib_route_map_entry_description_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/action",
			.cbs = {
				.modify = lib_route_map_entry_action_modify,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/call",
			.cbs = {
				.modify = lib_route_map_entry_call_modify,
				.destroy = lib_route_map_entry_call_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/exit-policy",
			.cbs = {
				.modify = lib_route_map_entry_exit_policy_modify,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/goto-value",
			.cbs = {
				.modify = lib_route_map_entry_goto_value_modify,
				.destroy = lib_route_map_entry_goto_value_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/match-condition",
			.cbs = {
				.create = lib_route_map_entry_match_condition_create,
				.destroy = lib_route_map_entry_match_condition_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/match-condition/rmap-match-condition/interface",
			.cbs = {
				.modify = lib_route_map_entry_match_condition_interface_modify,
				.destroy = lib_route_map_entry_match_condition_interface_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/match-condition/rmap-match-condition/list-name",
			.cbs = {
				.modify = lib_route_map_entry_match_condition_list_name_modify,
				.destroy = lib_route_map_entry_match_condition_list_name_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/match-condition/rmap-match-condition/ipv4-next-hop-type",
			.cbs = {
				.modify = lib_route_map_entry_match_condition_ipv4_next_hop_type_modify,
				.destroy = lib_route_map_entry_match_condition_ipv4_next_hop_type_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/match-condition/rmap-match-condition/ipv6-next-hop-type",
			.cbs = {
				.modify = lib_route_map_entry_match_condition_ipv6_next_hop_type_modify,
				.destroy = lib_route_map_entry_match_condition_ipv6_next_hop_type_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/match-condition/rmap-match-condition/metric",
			.cbs = {
				.modify = lib_route_map_entry_match_condition_metric_modify,
				.destroy = lib_route_map_entry_match_condition_metric_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/match-condition/rmap-match-condition/tag",
			.cbs = {
				.modify = lib_route_map_entry_match_condition_tag_modify,
				.destroy = lib_route_map_entry_match_condition_tag_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action",
			.cbs = {
				.create = lib_route_map_entry_set_action_create,
				.destroy = lib_route_map_entry_set_action_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/ipv4-address",
			.cbs = {
				.modify = lib_route_map_entry_set_action_ipv4_address_modify,
				.destroy = lib_route_map_entry_set_action_ipv4_address_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/ipv6-address",
			.cbs = {
				.modify = lib_route_map_entry_set_action_ipv6_address_modify,
				.destroy = lib_route_map_entry_set_action_ipv6_address_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/value",
			.cbs = {
				.modify = lib_route_map_entry_set_action_value_modify,
				.destroy = lib_route_map_entry_set_action_value_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/min-metric",
			.cbs = {
				.modify = lib_route_map_entry_set_action_min_metric_modify,
				.destroy = lib_route_map_entry_set_action_min_metric_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/max-metric",
			.cbs = {
				.modify = lib_route_map_entry_set_action_max_metric_modify,
				.destroy = lib_route_map_entry_set_action_max_metric_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/add-metric",
			.cbs = {
				.modify = lib_route_map_entry_set_action_add_metric_modify,
				.destroy = lib_route_map_entry_set_action_add_metric_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/subtract-metric",
			.cbs = {
				.modify = lib_route_map_entry_set_action_subtract_metric_modify,
				.destroy = lib_route_map_entry_set_action_subtract_metric_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/use-round-trip-time",
			.cbs = {
				.modify = lib_route_map_entry_set_action_use_round_trip_time_modify,
				.destroy = lib_route_map_entry_set_action_use_round_trip_time_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/use-igp",
			.cbs = {
				.modify = lib_route_map_entry_set_action_use_igp_modify,
				.destroy = lib_route_map_entry_set_action_use_igp_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/use-aigp",
			.cbs = {
				.modify = lib_route_map_entry_set_action_use_aigp_modify,
				.destroy = lib_route_map_entry_set_action_use_aigp_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/add-round-trip-time",
			.cbs = {
				.modify = lib_route_map_entry_set_action_add_round_trip_time_modify,
				.destroy = lib_route_map_entry_set_action_add_round_trip_time_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/subtract-round-trip-time",
			.cbs = {
				.modify = lib_route_map_entry_set_action_subtract_round_trip_time_modify,
				.destroy = lib_route_map_entry_set_action_subtract_round_trip_time_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/tag",
			.cbs = {
				.modify = lib_route_map_entry_set_action_tag_modify,
				.destroy = lib_route_map_entry_set_action_tag_destroy,
			}
		},
		{
			.xpath = "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action/policy",
			.cbs = {
				.modify = lib_route_map_entry_set_action_policy_modify,
				.destroy = lib_route_map_entry_set_action_policy_destroy,
			}
		},

		{
			.xpath = NULL,
		},
	}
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
	}
};
