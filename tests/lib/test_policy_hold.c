// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policy hold of a configuration transaction (lib/policy_hold.h), in a
 * process that plays a daemon by its route-map and list hooks:
 * - an edit of a prefix-list and of a route-map that names it calls each
 *   hook once per name, after the transaction's callbacks and finishes,
 *   and a value-only edit (goto) is a change of its map;
 * - a list or a map deleted in a transaction is handed to its delete hook
 *   with its name, while a lookup by the name finds nothing;
 * - a name that goes and comes again is the object it was, also while the
 *   daemon's delayed update of a map is pending, which calls the daemon
 *   once for the name;
 * - an aborted transaction calls no hook;
 * - the applied hook runs once per applied transaction, after the
 *   finishes and before any policy hook;
 * - an entry with a clause the process does not apply never matches,
 *   and the entries after it are evaluated as before;
 * - every module that augments a policy root is loaded, the clauses and
 *   lists of other daemons are held, and a path below a root that
 *   resolves to no node is refused.
 *
 * The process here applies frr-ospf-route-map and frr-ospf6-route-map
 * (their metric-type clauses share the rule "metric-type", as in ospf6d)
 * and installs a match rule "source-protocol", but loads
 * frr-zebra-route-map without callbacks: zebra's source-protocol clause is
 * foreign although a rule of its name is installed.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/resource.h>
#include <sys/wait.h>

#include "command.h"
#include "darr.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "plist.h"
#include "policy_hold.h"
#include "policy_release.h"
#include "prefix.h"
#include "printfrr.h"
#include "routemap.h"
#include "routemap_clauses.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* The modules of the clauses, which the maps are built from. */
static const struct frr_yang_module_info test_ospf_route_map_info = {
	.name = "frr-ospf-route-map",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info test_ospf6_route_map_info = {
	.name = "frr-ospf6-route-map",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info test_zebra_route_map_info = {
	.name = "frr-zebra-route-map",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,	    &frr_route_map_info,	&test_ospf_route_map_info,
	&test_ospf6_route_map_info, &test_zebra_route_map_info,
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What the one step of a daemon saw, a bit for each object of step_object. */
static struct policy_object *step_object[4];
static unsigned int step_calls, step_set, step_set_at_applied;

static unsigned int step_touched(void)
{
	unsigned int i, set = 0;

	for (i = 0; i < array_size(step_object); i++)
		if (policy_release_touched(step_object[i]))
			set |= 1U << i;
	return set;
}

static void step(void)
{
	step_calls++;
	step_set |= step_touched();
}

/* What the hooks saw. */
static unsigned int plist_add_calls, plist_delete_calls;
/* the calls of the list hooks for the list Q, per address family */
static unsigned int q_calls_ipv4, q_calls_ipv6;
/* the event hook calls per map name of the affected-set cases */
static unsigned int ev_mq, ev_cq, ev_m6;
/*
 * A binding by name, as ospfd's redistribution: its add hook looks the map
 * up again, its event hook acts only on a binding that points to a map.
 */
static struct route_map *bound_x;
static unsigned int bound_x_events;
static unsigned int rmap_add_calls, rmap_delete_calls, rmap_event_calls;
static unsigned int applied_calls;
/* the hook calls counted when the applied hook ran */
static unsigned int calls_at_applied;
/* the delete hook of P: the name it was handed and whether a lookup found P */
static char plist_deleted_name[64];
static bool plist_deleted_found;
/* the delete hook of M: whether a lookup found M */
static char rmap_deleted_name[64];
static bool rmap_deleted_found;
/* the delete hook of M marks it for a delayed update, as bgpd does */
static bool rmap_delete_marks;
/* P permits 10.0.2.0/24 when the applied hook runs */
static bool final_list_at_applied;
/* the applied hook dispatches the hold, as a daemon that applies policy in its own commit */
static bool dispatch_at_applied;
/* the hook calls counted after the dispatch of the applied hook */
static unsigned int calls_after_dispatch;
/* the add hooks of Y and whether R was final in each */
static unsigned int y_add_calls;
static bool r_final_at_y;

static unsigned int hook_calls(void)
{
	return plist_add_calls + plist_delete_calls + rmap_add_calls + rmap_delete_calls +
	       rmap_event_calls;
}

static void reset_counts(void)
{
	plist_add_calls = plist_delete_calls = 0;
	rmap_add_calls = rmap_delete_calls = rmap_event_calls = 0;
	applied_calls = calls_at_applied = 0;
}

static void plist_q(struct prefix_list *plist)
{
	if (plist == prefix_list_lookup(AFI_IP, "Q"))
		q_calls_ipv4++;
	else if (plist == prefix_list_lookup(AFI_IP6, "Q"))
		q_calls_ipv6++;
}

/* the next call of the hook takes a hold of its own, in which the list N3 changes */
static bool hold_in_hook;

static void plist_add(struct prefix_list *plist)
{
	plist_add_calls++;
	plist_q(plist);
	if (!hold_in_hook)
		return;
	hold_in_hook = false;
	policy_hold_begin();
	policy_hold_record(POLICY_PREFIX_LIST, AFI_IP, "N3");
	policy_hold_end(NULL, running_config->dnode);
}

static void plist_delete(struct prefix_list *plist)
{
	plist_delete_calls++;
	strlcpy(plist_deleted_name, prefix_list_name(plist), sizeof(plist_deleted_name));
	plist_deleted_found = prefix_list_lookup(AFI_IP, prefix_list_name(plist)) != NULL;
}

static bool r_permits(const char *pfx)
{
	struct prefix_list *plist = prefix_list_lookup(AFI_IP, "R");
	struct prefix p;

	if (!plist)
		return false;
	str2prefix(pfx, &p);
	return prefix_list_apply(plist, &p) == PREFIX_PERMIT;
}

static void rmap_add(const char *name)
{
	rmap_add_calls++;
	if (!strcmp(name, "X"))
		bound_x = route_map_lookup_by_name(name);
	if (!strcmp(name, "Y")) {
		y_add_calls++;
		r_final_at_y = route_map_lookup_by_name(name) && r_permits("10.0.5.0/24") &&
			       r_permits("10.0.6.0/24");
	}
}

static void rmap_delete(const char *name)
{
	rmap_delete_calls++;
	strlcpy(rmap_deleted_name, name, sizeof(rmap_deleted_name));
	rmap_deleted_found = route_map_lookup_by_name(name) != NULL;
	if (rmap_delete_marks)
		route_map_mark_updated(name);
}

static void rmap_event(const char *name)
{
	rmap_event_calls++;
	if (!strcmp(name, "MQ"))
		ev_mq++;
	else if (!strcmp(name, "CQ"))
		ev_cq++;
	else if (!strcmp(name, "M6"))
		ev_m6++;
	else if (!strcmp(name, "X") && bound_x)
		bound_x_events++;
}

static bool p_permits(const char *pfx)
{
	struct prefix_list *plist = prefix_list_lookup(AFI_IP, "P");
	struct prefix p;

	if (!plist)
		return false;
	str2prefix(pfx, &p);
	return prefix_list_apply(plist, &p) == PREFIX_PERMIT;
}

static int applied(const struct nb_transaction_applied_args *args)
{
	applied_calls++;
	calls_at_applied = hook_calls();
	final_list_at_applied = p_permits("10.0.2.0/24") && !p_permits("10.0.1.0/24");
	if (dispatch_at_applied) {
		policy_hold_dispatch(args->changes, args->old_tree);
		calls_after_dispatch = hook_calls();
		step_set_at_applied = step_touched();
	}
	return 0;
}

static enum route_map_cmd_result_t stub_match(void *rule, const struct prefix *prefix, void *object)
{
	return RMAP_MATCH;
}

static void *stub_compile(const char *arg)
{
	return XSTRDUP(MTYPE_TMP, arg);
}

static void stub_free(void *rule)
{
	XFREE(MTYPE_TMP, rule);
}

static const struct route_map_rule_cmd plist_match_cmd = {
	"ip address prefix-list",
	stub_match,
	stub_compile,
	stub_free,
};

static const struct route_map_rule_cmd plist6_match_cmd = {
	"ipv6 address prefix-list",
	stub_match,
	stub_compile,
	stub_free,
};

/* named as the rule of zebra's (and bgpd's) source-protocol clause */
static const struct route_map_rule_cmd source_protocol_match_cmd = {
	"source-protocol",
	stub_match,
	stub_compile,
	stub_free,
};

/* the value of the last metric-type set that ran */
static char metric_type_set[16];

static enum route_map_cmd_result_t metric_type_apply(void *rule, const struct prefix *prefix,
						     void *object)
{
	strlcpy(metric_type_set, rule, sizeof(metric_type_set));
	return RMAP_OKAY;
}

static const struct route_map_rule_cmd metric_type_set_cmd = {
	"metric-type",
	metric_type_apply,
	stub_compile,
	stub_free,
};

#define P_ENTRY(seq)  "/frr-filter:lib/prefix-list[type='ipv4'][name='P']/entry[sequence='" seq "']"
#define M_ENTRY(seq)  "/frr-route-map:lib/route-map[name='M']/entry[sequence='" seq "']"
#define M_PLIST_MATCH "/match-condition[condition='frr-route-map:ipv4-prefix-list']"

/* a leaf of M with a schema default */
#define M_OPTIMIZATION "/frr-route-map:lib/route-map[name='M']/optimization-disabled"

static void edit(struct nb_config *candidate, enum nb_operation op, const char *xpath,
		 const char *value)
{
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) != NB_CHANGE_OK)
		printf("   failed: %s\n", xpath);
}

static int commit_ctx(struct nb_config *candidate, bool snapshot)
{
	struct nb_context context = { .client = NB_CLIENT_NONE, .snapshot = snapshot };
	char errmsg[BUFSIZ] = "";
	int ret;

	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	if (ret != NB_OK)
		printf("   refused (%d): %s\n", ret, errmsg);
	nb_config_free(candidate);
	return ret;
}

static int commit(struct nb_config *candidate)
{
	return commit_ctx(candidate, false);
}

/* P permits 10.0.1.0/24, M 10 permits by P with goto 20, 20 denies, 30 permits. */
static void base_config(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);

	edit(candidate, NB_OP_MODIFY, P_ENTRY("5") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, P_ENTRY("5") "/ipv4-prefix", "10.0.1.0/24");
	edit(candidate, NB_OP_MODIFY, M_ENTRY("10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY,
	     M_ENTRY("10") M_PLIST_MATCH "/rmap-match-condition/list-name", "P");
	edit(candidate, NB_OP_MODIFY, M_ENTRY("10") "/exit-policy", "goto");
	edit(candidate, NB_OP_MODIFY, M_ENTRY("10") "/goto-value", "20");
	edit(candidate, NB_OP_MODIFY, M_ENTRY("20") "/action", "deny");
	edit(candidate, NB_OP_MODIFY, M_ENTRY("30") "/action", "permit");
	commit(candidate);
}

/* One transaction: P's entry A replaced by B, M's goto 20 to goto 30. */
static void once_per_name_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	bool ok;

	edit(candidate, NB_OP_DESTROY, P_ENTRY("5"), NULL);
	edit(candidate, NB_OP_MODIFY, P_ENTRY("10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, P_ENTRY("10") "/ipv4-prefix", "10.0.2.0/24");
	edit(candidate, NB_OP_MODIFY, M_ENTRY("10") "/goto-value", "30");
	reset_counts();
	ok = commit(candidate) == NB_OK;
	printf("   plist add %u delete %u, rmap add %u delete %u event %u, applied %u (%u calls before)\n",
	       plist_add_calls, plist_delete_calls, rmap_add_calls, rmap_delete_calls,
	       rmap_event_calls, applied_calls, calls_at_applied);
	check("hold: a list edit in one transaction calls the list hook once",
	      ok && plist_add_calls + plist_delete_calls == 1);
	check("hold: the map naming the list and edited in the same transaction gets one event",
	      ok && rmap_event_calls == 1 && rmap_add_calls == 0 && rmap_delete_calls == 0);
	check("hold: the applied hook runs once, after the finishes, before any policy hook",
	      ok && applied_calls == 1 && calls_at_applied == 0 && final_list_at_applied);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, M_ENTRY("10") "/goto-value", "20");
	reset_counts();
	ok = commit(candidate) == NB_OK;
	check("hold: a goto value edit alone is one event of its map",
	      ok && rmap_event_calls == 1 && hook_calls() == 1);

	/* the value stays, only its default flag changes */
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, M_OPTIMIZATION, "false");
	reset_counts();
	ok = commit(candidate) == NB_OK;
	check("hold: a map leaf set explicitly to its default value calls no hook",
	      ok && hook_calls() == 0);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, M_OPTIMIZATION, NULL);
	reset_counts();
	ok = commit(candidate) == NB_OK;
	check("hold: that leaf made implicit again calls no hook", ok && hook_calls() == 0);
}

/* A filter a neighbor sent, under the name of a list that M names, is no list of M. */
static void received_list_cases(void)
{
	struct orf_prefix orfp = { .seq = 5 };
	unsigned int calls;
	bool set;

	str2prefix("10.0.9.0/24", &orfp.p);
	reset_counts();
	set = prefix_bgp_orf_set((char *)"P", AFI_IP, &orfp, 1, 1) == CMD_SUCCESS;
	calls = hook_calls();
	check("object: a received filter is a list of its own beside the configured one",
	      set && prefix_bgp_orf_lookup(AFI_IP, "P") &&
		      prefix_bgp_orf_lookup(AFI_IP, "P") != prefix_list_lookup(AFI_IP, "P"));
	prefix_bgp_orf_remove_all(AFI_IP, (char *)"P");
	printf("   hook calls when it comes %u, when it is gone %u\n", calls, hook_calls() - calls);
	check("object: a received filter changes no map that names a configured list",
	      hook_calls() == 0 && !prefix_bgp_orf_lookup(AFI_IP, "P") &&
		      prefix_list_lookup(AFI_IP, "P"));
}

#define N_LIST(n) "/frr-filter:lib/prefix-list[type='ipv4'][name='N" n "']"

/* A hook that takes a hold of its own while others wait for their call. */
static void hold_in_hook_cases(void)
{
	static const char *const lists[] = { N_LIST("1"), N_LIST("2"), N_LIST("3") };
	unsigned int calls[2], i, dispatched;
	struct nb_config *candidate;
	char xpath[XPATH_MAXLEN];

	for (dispatched = 0; dispatched < 2; dispatched++) {
		candidate = nb_config_dup(running_config);
		for (i = 0; i < array_size(lists); i++) {
			snprintfrr(xpath, sizeof(xpath), "%s/entry[sequence='5']/action", lists[i]);
			edit(candidate, NB_OP_MODIFY, xpath, "permit");
			snprintfrr(xpath, sizeof(xpath), "%s/entry[sequence='5']/any", lists[i]);
			edit(candidate, NB_OP_CREATE_EXCL, xpath, NULL);
		}
		commit(candidate);
		candidate = nb_config_dup(running_config);
		edit(candidate, NB_OP_MODIFY, N_LIST("1") "/entry[sequence='5']/action", "deny");
		edit(candidate, NB_OP_MODIFY, N_LIST("2") "/entry[sequence='5']/action", "deny");
		reset_counts();
		hold_in_hook = true;
		dispatch_at_applied = dispatched;
		commit(candidate);
		dispatch_at_applied = false;
		calls[dispatched] = plist_add_calls;
		candidate = nb_config_dup(running_config);
		for (i = 0; i < array_size(lists); i++)
			edit(candidate, NB_OP_DESTROY, lists[i], NULL);
		commit(candidate);
	}
	printf("   calls of the add hook %u, with a dispatch %u\n", calls[0], calls[1]);
	check("hold: a hold inside a hook calls what changed in it, the others are called once",
	      calls[0] == 3);
	check("hold: the same inside a hook that a dispatch calls", calls[1] == 3);
}

/* An aborted transaction calls nothing. */
static void abort_cases(void)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	struct nb_transaction *transaction = NULL;
	struct nb_config *candidate = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = "";
	int ret;

	edit(candidate, NB_OP_MODIFY, P_ENTRY("20") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, P_ENTRY("20") "/ipv4-prefix", "10.0.3.0/24");
	reset_counts();
	ret = nb_candidate_commit_prepare(context, candidate, &transaction, false, false, errmsg,
					  sizeof(errmsg));
	if (transaction)
		nb_candidate_commit_abort(transaction, errmsg, sizeof(errmsg));
	nb_config_free(candidate);
	check("hold: an aborted transaction calls no hook and no applied hook",
	      ret == NB_OK && hook_calls() == 0 && applied_calls == 0);
}

/* Deleted objects reach their hooks with their name. */
static void kept_object_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	bool ok;

	edit(candidate, NB_OP_DESTROY, "/frr-filter:lib/prefix-list[type='ipv4'][name='P']", NULL);
	edit(candidate, NB_OP_DESTROY, M_ENTRY("10") M_PLIST_MATCH, NULL);
	reset_counts();
	ok = commit(candidate) == NB_OK;
	check("hold: a deleted list reaches its delete hook with its name, not found by lookup",
	      ok && plist_delete_calls == 1 && plist_add_calls == 0 &&
		      !strcmp(plist_deleted_name, "P") && !plist_deleted_found);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, "/frr-route-map:lib/route-map[name='M']", NULL);
	reset_counts();
	ok = commit(candidate) == NB_OK;
	check("hold: a deleted map reaches its delete hook once, not found by lookup",
	      ok && rmap_delete_calls == 1 && rmap_event_calls == 0 &&
		      !strcmp(rmap_deleted_name, "M") && !rmap_deleted_found);
}

static unsigned int walk_calls;

static void walk_fn(char *name)
{
	if (!strcmp(name, "N"))
		walk_calls++;
}

#define S_PLIST	 "/frr-filter:lib/prefix-list[type='ipv4'][name='S']"
#define S_ACCESS "/frr-filter:lib/access-list[type='ipv4'][name='S']"
#define S_MAP	 "/frr-route-map:lib/route-map[name='S']"

/*
 * A name that goes and comes again, in one transaction or in several, is the
 * object it was: whoever has its address reads what the name is now.
 */
static void same_object_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	struct access_list *access;
	struct prefix_list *plist;
	struct route_map *map;

	edit(candidate, NB_OP_MODIFY, S_PLIST "/entry[sequence='5']/action", "permit");
	edit(candidate, NB_OP_MODIFY, S_PLIST "/entry[sequence='5']/ipv4-prefix", "10.0.1.0/24");
	edit(candidate, NB_OP_MODIFY, S_ACCESS "/entry[sequence='5']/action", "permit");
	edit(candidate, NB_OP_MODIFY, S_ACCESS "/entry[sequence='5']/ipv4-prefix", "10.0.1.0/24");
	edit(candidate, NB_OP_MODIFY, S_MAP "/entry[sequence='10']/action", "permit");
	commit(candidate);
	plist = prefix_list_lookup(AFI_IP, "S");
	access = access_list_lookup(AFI_IP, "S");
	map = route_map_lookup_by_name("S");
	/* the update that is pending has the map in hand between the transactions */
	route_map_mark_updated("S");

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, S_PLIST, NULL);
	edit(candidate, NB_OP_DESTROY, S_ACCESS, NULL);
	edit(candidate, NB_OP_DESTROY, S_MAP, NULL);
	edit(candidate, NB_OP_MODIFY, S_PLIST "/entry[sequence='6']/action", "permit");
	edit(candidate, NB_OP_MODIFY, S_PLIST "/entry[sequence='6']/ipv4-prefix", "10.0.2.0/24");
	edit(candidate, NB_OP_MODIFY, S_ACCESS "/entry[sequence='6']/action", "permit");
	edit(candidate, NB_OP_MODIFY, S_ACCESS "/entry[sequence='6']/ipv4-prefix", "10.0.2.0/24");
	edit(candidate, NB_OP_MODIFY, S_MAP "/entry[sequence='20']/action", "deny");
	commit(candidate);
	check("object: a prefix list whose entries are all exchanged is the same one",
	      plist && prefix_list_lookup(AFI_IP, "S") == plist);
	check("object: an access list whose entries are all exchanged is the same one",
	      access && access_list_lookup(AFI_IP, "S") == access);
	check("object: a map whose entries are all exchanged is the same one",
	      map && route_map_lookup_by_name("S") == map);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, S_MAP, NULL);
	commit(candidate);
	check("object: a map that is gone is not found while an update is pending",
	      !route_map_lookup_by_name("S"));
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, S_MAP "/entry[sequence='30']/action", "permit");
	commit(candidate);
	check("object: a map made again while an update is pending is the same one",
	      map && route_map_lookup_by_name("S") == map);
	route_map_walk_update_list(walk_fn);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, S_PLIST, NULL);
	edit(candidate, NB_OP_DESTROY, S_ACCESS, NULL);
	edit(candidate, NB_OP_DESTROY, S_MAP, NULL);
	commit(candidate);
	check("object: what nobody has in hand is gone with its definition",
	      !prefix_list_lookup(AFI_IP, "S") && !access_list_lookup(AFI_IP, "S") &&
		      !route_map_lookup_by_name("S") && route_map_mark_updated("S") != 0);
}

#define H_MAP "/frr-route-map:lib/route-map[name='H']"

/* A user that holds a map by its name, before it is there and after it is gone. */
static void holder_cases(void)
{
	struct route_map *held = route_map_hold("H");
	struct nb_config *candidate;
	struct prefix p;
	bool ok;

	str2prefix("10.0.1.0/24", &p);
	check("holder: a name that nothing defines is held, and is not found",
	      held && !route_map_live(held) && !route_map_lookup_by_name("H") &&
		      route_map_apply(held, &p, NULL) == route_map_apply(NULL, &p, NULL));
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, H_MAP "/entry[sequence='10']/action", "permit");
	commit(candidate);
	ok = route_map_live(held) == held && route_map_lookup_by_name("H") == held &&
	     route_map_apply(held, &p, NULL) == RMAP_PERMITMATCH;
	check("holder: the map that comes under the name is the one held", ok);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, H_MAP, NULL);
	commit(candidate);
	candidate = nb_config_dup(running_config);
	ok = !route_map_live(held) && held->holders == 1;
	edit(candidate, NB_OP_MODIFY, H_MAP "/entry[sequence='10']/action", "deny");
	commit(candidate);
	check("holder: a map that goes and comes again has its user still",
	      ok && route_map_live(held) == held && held->holders == 1 &&
		      route_map_apply(held, &p, NULL) == RMAP_DENYMATCH);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, H_MAP, NULL);
	commit(candidate);
	route_map_release(held);
	route_map_release(NULL);
	/* -1: there is no map of the name any more */
	check("holder: the map goes with its last user", route_map_mark_updated("H") == -1);
}

#define H_PLIST "/frr-filter:lib/prefix-list[type='ipv4'][name='H']"
#define H_ALIST "/frr-filter:lib/access-list[type='ipv4'][name='H']"

static bool h_lists_exist(void)
{
	return policy_object_find(POLICY_PREFIX_LIST, AFI_IP, POLICY_SPACE_CONFIG, "H") ||
	       policy_object_find(POLICY_ACCESS_LIST, AFI_IP, POLICY_SPACE_CONFIG, "H");
}

/* Users that hold a list by its name, before it is there and after it is gone. */
static void list_holder_cases(void)
{
	struct prefix_list *plist = prefix_list_hold(AFI_IP, "H"), *moved = NULL;
	struct access_list *access = access_list_hold(AFI_IP, "H"), *amoved = NULL;
	struct route_map *map = NULL;
	struct nb_config *candidate;
	struct prefix p;
	char name[8];
	bool ok;

	str2prefix("10.0.1.0/24", &p);
	check("holder: a list that nothing defines is held, denies and is not found",
	      !prefix_list_live(plist) && !prefix_list_lookup(AFI_IP, "H") &&
		      prefix_list_apply(plist, &p) == PREFIX_DENY && !access_list_live(access) &&
		      !access_list_lookup(AFI_IP, "H") &&
		      access_list_apply(access, &p) == FILTER_DENY);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, H_PLIST "/entry[sequence='5']/action", "permit");
	edit(candidate, NB_OP_MODIFY, H_PLIST "/entry[sequence='5']/ipv4-prefix", "10.0.1.0/24");
	edit(candidate, NB_OP_MODIFY, H_ALIST "/entry[sequence='5']/action", "permit");
	edit(candidate, NB_OP_MODIFY, H_ALIST "/entry[sequence='5']/ipv4-prefix", "10.0.1.0/24");
	commit(candidate);
	check("holder: the list that comes under the name is the one held",
	      prefix_list_live(plist) == plist && prefix_list_lookup(AFI_IP, "H") == plist &&
		      prefix_list_apply(plist, &p) == PREFIX_PERMIT &&
		      access_list_live(access) == access &&
		      access_list_lookup(AFI_IP, "H") == access &&
		      access_list_apply(access, &p) == FILTER_PERMIT);
	check("holder: the list of the other family is not there",
	      !prefix_list_lookup(AFI_IP6, "H") && !access_list_lookup(AFI_IP6, "H"));

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, H_PLIST, NULL);
	edit(candidate, NB_OP_DESTROY, H_ALIST, NULL);
	commit(candidate);
	check("holder: a list that goes denies, and has its user still",
	      !prefix_list_live(plist) && prefix_list_apply(plist, &p) == PREFIX_DENY &&
		      !access_list_live(access) && access_list_apply(access, &p) == FILTER_DENY &&
		      h_lists_exist());
	prefix_list_release(plist);
	prefix_list_release(NULL);
	access_list_release(access);
	access_list_release(NULL);
	check("holder: a list goes with its last user", !h_lists_exist());

	/* the name of the binding itself is a name to bind to as well */
	snprintfrr(name, sizeof(name), "H");
	prefix_list_bind(&moved, AFI_IP, name);
	access_list_bind(&amoved, AFI_IP, name);
	route_map_bind(&map, name);
	prefix_list_bind(&moved, AFI_IP, prefix_list_name(moved));
	access_list_bind(&amoved, AFI_IP, amoved->name);
	route_map_bind(&map, map->name);
	ok = !strcmp(prefix_list_name(moved), "H") && !strcmp(amoved->name, "H") &&
	     !strcmp(map->name, "H") && map->holders == 1;
	prefix_list_bind(&moved, AFI_IP, "H2");
	access_list_bind(&amoved, AFI_IP, "H2");
	route_map_bind(&map, "H2");
	ok = ok && !strcmp(prefix_list_name(moved), "H2") && !strcmp(amoved->name, "H2") &&
	     !strcmp(map->name, "H2") && !h_lists_exist();
	prefix_list_bind(&moved, AFI_IP, NULL);
	access_list_bind(&amoved, AFI_IP, "");
	route_map_bind(&map, NULL);
	check("holder: a binding moves to a name, to its own one and to none",
	      ok && !moved && !amoved && !map);
}

/*
 * A delayed update pending while the map is deleted, made again and
 * deleted again: it acts on the name once, then the name is gone.
 */
static void delayed_update_twice_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);

	edit(candidate, NB_OP_MODIFY,
	     "/frr-route-map:lib/route-map[name='N']/entry[sequence='30']/action", "permit");
	commit(candidate);
	route_map_walk_update_list(walk_fn);

	rmap_delete_marks = true;
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, "/frr-route-map:lib/route-map[name='N']", NULL);
	commit(candidate);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY,
	     "/frr-route-map:lib/route-map[name='N']/entry[sequence='40']/action", "deny");
	commit(candidate);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, "/frr-route-map:lib/route-map[name='N']", NULL);
	commit(candidate);
	rmap_delete_marks = false;

	check("hold: a map that is deleted, made again and deleted is not found",
	      !route_map_lookup_by_name("N"));
	walk_calls = 0;
	route_map_walk_update_list(walk_fn);
	check("hold: the update calls the daemon once and the name is gone",
	      walk_calls == 1 && route_map_mark_updated("N") != 0);
}

/* A delayed update pending across two transactions. */
static void delayed_update_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);

	edit(candidate, NB_OP_MODIFY,
	     "/frr-route-map:lib/route-map[name='N']/entry[sequence='10']/action", "permit");
	commit(candidate);
	route_map_walk_update_list(walk_fn);

	rmap_delete_marks = true;
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, "/frr-route-map:lib/route-map[name='N']", NULL);
	commit(candidate);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY,
	     "/frr-route-map:lib/route-map[name='N']/entry[sequence='20']/action", "deny");
	commit(candidate);
	rmap_delete_marks = false;

	walk_calls = 0;
	route_map_walk_update_list(walk_fn);
	check("hold: the update calls the daemon once for the name", walk_calls == 1);
	check("hold: the map made again under a pending update has its new entry alone",
	      route_map_lookup_by_name("N") && route_map_lookup_by_name("N")->head &&
		      route_map_lookup_by_name("N")->head->pref == 20 &&
		      !route_map_lookup_by_name("N")->head->next);
}

/* An entry with a clause the process does not apply. */
static void foreign_clause_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	struct route_map *map;
	struct prefix p;
	route_map_result_t sole, later;

	/* a clause of zebra, which this process is not */
	edit(candidate, NB_OP_MODIFY,
	     "/frr-route-map:lib/route-map[name='F']/entry[sequence='10']/action", "permit");
	edit(candidate, NB_OP_MODIFY,
	     "/frr-route-map:lib/route-map[name='F']/entry[sequence='10']/match-condition[condition='frr-zebra-route-map:source-instance']/rmap-match-condition/frr-zebra-route-map:source-instance",
	     "7");
	commit(candidate);
	str2prefix("10.0.9.0/24", &p);
	map = route_map_lookup_by_name("F");
	sole = route_map_apply(map, &p, NULL);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY,
	     "/frr-route-map:lib/route-map[name='F']/entry[sequence='20']/action", "permit");
	commit(candidate);
	map = route_map_lookup_by_name("F");
	later = route_map_apply(map, &p, NULL);
	printf("   sole entry: %d, with a later permit: %d\n", sole, later);
	check("foreign: an entry whose only clause the process does not apply denies",
	      sole == RMAP_DENYMATCH);
	check("foreign: a later entry without it still permits", later == RMAP_PERMITMATCH);
	check("foreign: the entry counts its inactive clause",
	      map && map->head && map->head->pref == 10 && darr_len(map->head->inactive) == 1);
}

#define Q4	      "/frr-filter:lib/prefix-list[type='ipv4'][name='Q']"
#define Q6	      "/frr-filter:lib/prefix-list[type='ipv6'][name='Q']"
#define RMAP(n)	      "/frr-route-map:lib/route-map[name='" n "']"
#define ENTRY(n, seq) RMAP(n) "/entry[sequence='" seq "']"
#define MATCH(c)      "/match-condition[condition='" c "']/rmap-match-condition"
#define SET(a)	      "/set-action[action='" a "']/rmap-set-action"
/* the clause itself, a list entry of its entry: destroying it removes the clause */
#define CLAUSE(list, key, c) "/" list "[" key "='" c "']"

/*
 * The affected set of a transaction: an IPv4 and an IPv6 list of one name
 * are two objects, and a list used directly and by a map that another map
 * calls reaches each of them once.
 */
static void affected_set_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	bool ok;

	edit(candidate, NB_OP_MODIFY, Q4 "/entry[sequence='5']/action", "permit");
	edit(candidate, NB_OP_MODIFY, Q4 "/entry[sequence='5']/ipv4-prefix", "10.0.1.0/24");
	edit(candidate, NB_OP_MODIFY, Q6 "/entry[sequence='5']/action", "permit");
	edit(candidate, NB_OP_MODIFY, Q6 "/entry[sequence='5']/ipv6-prefix", "2001:db8:1::/48");
	edit(candidate, NB_OP_MODIFY, ENTRY("MQ", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY,
	     ENTRY("MQ", "10") MATCH("frr-route-map:ipv4-prefix-list") "/list-name", "Q");
	edit(candidate, NB_OP_MODIFY, ENTRY("M6", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY,
	     ENTRY("M6", "10") MATCH("frr-route-map:ipv6-prefix-list") "/list-name", "Q");
	edit(candidate, NB_OP_MODIFY, ENTRY("CQ", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("CQ", "10") "/call", "MQ");
	commit(candidate);

	/* both lists edited in one transaction */
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, Q4 "/entry[sequence='5']/ipv4-prefix", "10.0.2.0/24");
	edit(candidate, NB_OP_MODIFY, Q6 "/entry[sequence='5']/ipv6-prefix", "2001:db8:2::/48");
	reset_counts();
	q_calls_ipv4 = q_calls_ipv6 = ev_mq = ev_cq = ev_m6 = 0;
	ok = commit(candidate) == NB_OK;
	printf("   Q ipv4 %u ipv6 %u, events MQ %u CQ %u M6 %u\n", q_calls_ipv4, q_calls_ipv6,
	       ev_mq, ev_cq, ev_m6);
	check("hold: an IPv4 and an IPv6 list of one name edited together each reach their hook once",
	      ok && q_calls_ipv4 == 1 && q_calls_ipv6 == 1);
	check("hold: the maps of either list, and the map calling one, get one event each",
	      ok && ev_mq == 1 && ev_m6 == 1 && ev_cq == 1);

	/* the IPv6 list alone */
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, Q6 "/entry[sequence='5']/ipv6-prefix", "2001:db8:3::/48");
	q_calls_ipv4 = q_calls_ipv6 = ev_mq = ev_cq = ev_m6 = 0;
	ok = commit(candidate) == NB_OK;
	check("hold: the IPv6 list edited alone reaches the hook of that list only",
	      ok && q_calls_ipv4 == 0 && q_calls_ipv6 == 1);
}

/*
 * A binding by name to a map that is absent, as ospfd's redistribution:
 * the transaction that makes the map hands its name to the add hook once,
 * so the binding finds it, and the binding's events follow.
 */
static void absent_binding_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	bool ok;

	bound_x = NULL;
	bound_x_events = 0;
	edit(candidate, NB_OP_MODIFY, ENTRY("X", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY,
	     ENTRY("X", "10") MATCH("frr-route-map:ipv4-prefix-list") "/list-name", "Q");
	edit(candidate, NB_OP_MODIFY, ENTRY("X", "20") "/action", "deny");
	reset_counts();
	ok = commit(candidate) == NB_OK;
	check("hold: a map made in one transaction reaches the add hook once and no event",
	      ok && rmap_add_calls == 1 && rmap_event_calls == 0);
	check("hold: the binding by name finds the map made",
	      bound_x == route_map_lookup_by_name("X"));

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("X", "20") "/action", "permit");
	ok = commit(candidate) == NB_OK;
	check("hold: an edit of the bound map reaches the binding", ok && bound_x_events == 1);
}

/*
 * A new list R and its first map Y in one transaction, the hold dispatched
 * from the applied hook: the hooks run there, once per name, Y's add hook
 * sees R with both entries, and the end of the hold calls none again.
 */
static void dispatch_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	bool ok;

	edit(candidate, NB_OP_MODIFY,
	     "/frr-filter:lib/prefix-list[type='ipv4'][name='R']/entry[sequence='5']/ipv4-prefix",
	     "10.0.5.0/24");
	edit(candidate, NB_OP_MODIFY,
	     "/frr-filter:lib/prefix-list[type='ipv4'][name='R']/entry[sequence='5']/action",
	     "permit");
	edit(candidate, NB_OP_MODIFY,
	     "/frr-filter:lib/prefix-list[type='ipv4'][name='R']/entry[sequence='10']/ipv4-prefix",
	     "10.0.6.0/24");
	edit(candidate, NB_OP_MODIFY,
	     "/frr-filter:lib/prefix-list[type='ipv4'][name='R']/entry[sequence='10']/action",
	     "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("Y", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY,
	     ENTRY("Y", "10") MATCH("frr-route-map:ipv4-prefix-list") "/list-name", "R");
	reset_counts();
	y_add_calls = 0;
	r_final_at_y = false;
	calls_after_dispatch = 0;
	dispatch_at_applied = true;
	ok = commit(candidate) == NB_OK;
	dispatch_at_applied = false;
	printf("   plist add %u, rmap add %u event %u, %u calls after the dispatch, %u in all\n",
	       plist_add_calls, rmap_add_calls, rmap_event_calls, calls_after_dispatch,
	       hook_calls());
	check("dispatch: the hooks run inside the applied hook, the list's and the map's once",
	      ok && plist_add_calls == 1 && y_add_calls == 1 && rmap_event_calls == 0 &&
		      calls_after_dispatch == 2);
	check("dispatch: the add hook of the new map sees the new list final", ok && r_final_at_y);
	check("dispatch: the end of the hold calls no hook again",
	      ok && hook_calls() == calls_after_dispatch);

	/* a transaction without dispatch still calls its hooks at the end of the hold */
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("Y", "20") "/action", "deny");
	reset_counts();
	ok = commit(candidate) == NB_OK;
	check("dispatch: the next transaction without a dispatch calls its hook at the end",
	      ok && rmap_event_calls == 1 && calls_at_applied == 0 && hook_calls() == 1);
}

/* The result of map for 10.0.9.0/24: the entry that decided, the metric-type set. */
static route_map_result_t apply_9(const char *name, int *pref)
{
	struct prefix p;

	metric_type_set[0] = 0;
	str2prefix("10.0.9.0/24", &p);
	return route_map_apply_ext(route_map_lookup_by_name(name), &p, NULL, NULL, pref);
}

/* The one clause that makes the entry inactive, NULL for none. */
static const struct route_map_inactive *entry_inactive(const char *map, int pref)
{
	struct route_map *m = route_map_lookup_by_name(map);
	struct route_map_index *index;

	for (index = m ? m->head : NULL; index; index = index->next)
		if (index->pref == pref)
			return darr_len(index->inactive) == 1 ? index->inactive : NULL;
	return NULL;
}

#define ZEBRA_SOURCE                                                                              \
	MATCH("frr-zebra-route-map:source-protocol") "/frr-zebra-route-map:source-protocol"
#define OSPF_METRIC_TYPE  SET("frr-ospf-route-map:metric-type") "/frr-ospf-route-map:metric-type"
#define OSPF6_METRIC_TYPE SET("frr-ospf6-route-map:metric-type") "/frr-ospf6-route-map:metric-type"

/*
 * Which clause the process applies, and the result of an entry with one
 * it does not, by every way an entry is reached.
 */
static void clause_identity_cases(void)
{
	struct nb_config *candidate;
	const struct route_map_inactive *inactive;
	route_map_result_t ret;
	int pref = 0;
	bool ok;

	/* zebra's clause, though a rule of its name is installed */
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("G", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("G", "10") ZEBRA_SOURCE, "static");
	edit(candidate, NB_OP_MODIFY, ENTRY("G", "10") OSPF_METRIC_TYPE, "type-1");
	ok = commit(candidate) == NB_OK;
	ret = apply_9("G", NULL);
	inactive = entry_inactive("G", 10);
	check("identity: a foreign clause named like an installed rule makes its entry deny",
	      ok && ret == RMAP_DENYMATCH && !metric_type_set[0]);
	check("identity: the entry counts it as not applied here",
	      inactive && inactive->reason == ROUTE_MAP_INACTIVE_FOREIGN);

	/* the own clause of the same entry alone is applied */
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY,
	     ENTRY("G", "10")
		     CLAUSE("match-condition", "condition", "frr-zebra-route-map:source-protocol"),
	     NULL);
	ok = commit(candidate) == NB_OK;
	ret = apply_9("G", NULL);
	check("identity: an own augment clause is applied",
	      ok && ret == RMAP_PERMITMATCH && !strcmp(metric_type_set, "type-1"));

	/* one identity replaced by its sibling of the same rule in one transaction */
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY,
	     ENTRY("G", "10") CLAUSE("set-action", "action", "frr-ospf-route-map:metric-type"),
	     NULL);
	edit(candidate, NB_OP_MODIFY, ENTRY("G", "10") OSPF6_METRIC_TYPE, "type-2");
	ok = commit(candidate) == NB_OK;
	ret = apply_9("G", NULL);
	printf("   sibling replaced: %d, set %s\n", ret, metric_type_set);
	check("identity: a clause replaced by its sibling of the same rule keeps the new rule",
	      ok && ret == RMAP_PERMITMATCH && !strcmp(metric_type_set, "type-2") &&
		      route_map_lookup_by_name("G")->head->set_list.head &&
		      !route_map_lookup_by_name("G")->head->set_list.head->next);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("G", "10") OSPF_METRIC_TYPE, "type-1");
	check("identity: the two siblings in one entry are refused", commit(candidate) != NB_OK);

	/* own, its rule not installed: only a snapshot takes it */
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("U", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("U", "10") MATCH("frr-route-map:match-tag") "/tag",
	     "5");
	check("identity: an own clause without its rule is refused by a commit",
	      commit(nb_config_dup(candidate)) != NB_OK);
	ok = commit_ctx(candidate, true) == NB_OK;
	ret = apply_9("U", NULL);
	inactive = entry_inactive("U", 10);
	check("identity: in a snapshot it is taken, the entry denies, unavailable, not foreign",
	      ok && ret == RMAP_DENYMATCH && inactive &&
		      inactive->reason == ROUTE_MAP_INACTIVE_NO_RULE);

	/* the prefix index: entry 10 has the foreign clause, 20 matches */
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY,
	     "/frr-filter:lib/prefix-list[type='ipv4'][name='R']/entry[sequence='5']/action",
	     "permit");
	edit(candidate, NB_OP_MODIFY,
	     "/frr-filter:lib/prefix-list[type='ipv4'][name='R']/entry[sequence='5']/ipv4-prefix",
	     "10.0.9.0/24");
	edit(candidate, NB_OP_MODIFY, ENTRY("O", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY,
	     ENTRY("O", "10") MATCH("frr-route-map:ipv4-prefix-list") "/list-name", "R");
	edit(candidate, NB_OP_MODIFY, ENTRY("O", "10") ZEBRA_SOURCE, "static");
	edit(candidate, NB_OP_MODIFY, ENTRY("O", "10") OSPF_METRIC_TYPE, "type-1");
	edit(candidate, NB_OP_MODIFY, ENTRY("O", "20") "/action", "permit");
	edit(candidate, NB_OP_MODIFY,
	     ENTRY("O", "20") MATCH("frr-route-map:ipv4-prefix-list") "/list-name", "R");
	ok = commit(candidate) == NB_OK;
	ret = apply_9("O", &pref);
	check("identity: by the prefix index the inactive entry is skipped, the next decides",
	      ok && ret == RMAP_PERMITMATCH && pref == 20 && !metric_type_set[0]);

	/* on-match goto to an inactive entry: the entry after it decides */
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("T", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("T", "10") "/exit-policy", "goto");
	edit(candidate, NB_OP_MODIFY, ENTRY("T", "10") "/goto-value", "30");
	edit(candidate, NB_OP_MODIFY, ENTRY("T", "20") "/action", "deny");
	edit(candidate, NB_OP_MODIFY, ENTRY("T", "30") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("T", "30") ZEBRA_SOURCE, "static");
	edit(candidate, NB_OP_MODIFY, ENTRY("T", "30") OSPF_METRIC_TYPE, "type-1");
	edit(candidate, NB_OP_MODIFY, ENTRY("T", "40") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("T", "40") OSPF6_METRIC_TYPE, "type-2");
	ok = commit(candidate) == NB_OK;
	ret = apply_9("T", &pref);
	check("identity: a goto to an inactive entry goes on with the entry after it",
	      ok && ret == RMAP_PERMITMATCH && pref == 40 && !strcmp(metric_type_set, "type-2"));

	/* call of a map whose only entry is inactive: the caller denies */
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("CF", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("CF", "10") "/call", "G2");
	edit(candidate, NB_OP_MODIFY, ENTRY("G2", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("G2", "10") ZEBRA_SOURCE, "static");
	ok = commit(candidate) == NB_OK;
	ret = apply_9("CF", NULL);
	check("identity: a call of a map whose only permit is inactive denies",
	      ok && ret == RMAP_DENYMATCH);
}

/* An edit as a backend makes it from what mgmtd sends. */
static enum nb_change_result edit_sent(struct nb_config *candidate, const char *xpath,
				       const char *value)
{
	return nb_candidate_edit_config_change(candidate, NB_OP_MODIFY, xpath, value, true);
}

#define BGP_COMM_LIST "/frr-filter:lib/frr-bgp-filter:community-list[name='C']"
#define BGP_MATCH_COMMUNITY                                                                       \
	MATCH("frr-bgp-route-map:match-community") "/frr-bgp-route-map:comm-list/comm-list-name"
#define BGP_NO_SUCH_LEAF                                                                          \
	ENTRY("B", "20")                                                                          \
	MATCH("frr-bgp-route-map:match-community") "/frr-bgp-route-map:no-such-leaf"

/*
 * mgmtd sends a backend the whole subtree of a policy root, the clauses
 * of every daemon among it. The process loads every module that augments
 * a root, the ones it does not apply without callbacks: a BGP clause is
 * held, and the entry with the clause never matches. The BGP lists that
 * frr-bgp-filter puts below /frr-filter:lib are built by no process and
 * refused. A path below a root that resolves to no node is refused, one
 * outside the roots is another daemon's and ignored.
 */
static void augment_cases(void)
{
	static const char *const augments[] = {
		"frr-bgp-filter",      "frr-bgp-route-map", "frr-ospf-route-map",
		"frr-ospf6-route-map", "frr-pim-route-map", "frr-zebra-route-map",
	};
	enum nb_change_result bad_rmap, bad_filter, other;
	struct nb_config *candidate;
	bool all = true, ok;
	struct prefix p;
	size_t i;

	for (i = 0; i < array_size(augments); i++)
		if (!yang_module_find(augments[i])) {
			printf("   not loaded: %s\n", augments[i]);
			all = false;
		}
	check("augment: every module that augments a policy root is loaded", all);

	candidate = nb_config_dup(running_config);
	ok = edit_sent(candidate, ENTRY("B", "10") "/action", "permit") == NB_CHANGE_OK;
	ok &= edit_sent(candidate, ENTRY("B", "10") BGP_MATCH_COMMUNITY, "C") == NB_CHANGE_OK;
	ok &= commit(candidate) == NB_OK;
	check("augment: a BGP clause sent by mgmtd is held",
	      ok && yang_dnode_exists(running_config->dnode, ENTRY("B", "10") BGP_MATCH_COMMUNITY));

	candidate = nb_config_dup(running_config);
	ok = edit_sent(candidate, BGP_COMM_LIST "/entry[sequence='10']/action", "permit") ==
	     NB_CHANGE_OK;
	ok &= edit_sent(candidate, BGP_COMM_LIST "/entry[sequence='10']/type",
			"community-list-standard") == NB_CHANGE_OK;
	ok &= commit(candidate) != NB_OK;
	check("augment: a community-list below /frr-filter:lib is refused",
	      ok && !yang_dnode_exists(running_config->dnode, BGP_COMM_LIST));
	str2prefix("10.0.9.0/24", &p);
	check("augment: the entry with the BGP clause never matches",
	      route_map_apply(route_map_lookup_by_name("B"), &p, NULL) == RMAP_DENYMATCH);

	candidate = nb_config_dup(running_config);
	bad_rmap = edit_sent(candidate, BGP_NO_SUCH_LEAF, "C");
	bad_filter = edit_sent(candidate,
			       "/frr-filter:lib/frr-bgp-filter:no-such-list[name='X']/name", "X");
	other = edit_sent(candidate, "/frr-no-such-module:lib/name", "X");
	nb_config_free(candidate);
	check("augment: a path below a policy root that resolves to no node is refused",
	      bad_rmap != NB_CHANGE_OK && bad_filter != NB_CHANGE_OK);
	check("augment: a path outside the policy roots that resolves to no node is ignored",
	      other == NB_CHANGE_OK);
}

/*
 * The rules of an entry that read other leaves of it hold for the tree
 * the commit makes, not for the leaf it edits: a permit entry with
 * exit-policy next that becomes a deny is refused, as the same tree sent
 * whole is.
 */
static void entry_rule_cases(void)
{
	struct nb_config *candidate;
	bool made, deny;

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "10") "/exit-policy", "next");
	made = commit(candidate) == NB_OK;

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "10") "/action", "deny");
	deny = commit(candidate) != NB_OK;

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, RMAP("E"), NULL);
	commit(candidate);
	check("rules: a permit entry with exit-policy next is taken, its action changed to deny refused",
	      made && deny);
}

static bool step_commit(struct nb_config *candidate, unsigned int set)
{
	bool ok;

	reset_counts();
	step_calls = step_set = step_set_at_applied = 0;
	ok = commit(candidate) == NB_OK;
	printf("   %u steps, set 0x%x, %u hooks, set 0x%x behind the dispatch, 0x%x behind the end\n",
	       step_calls, step_set, hook_calls(), step_set_at_applied, step_touched());
	return ok && step_calls == 1 && step_set == set && !hook_calls() && !step_touched();
}

/* The process ends at an assertion when it does what. */
static bool ends(void (*what)(void))
{
	int status = 0;
	pid_t child;

	fflush(stdout);
	child = fork();
	if (child == 0) {
		/* no output and no core file of the end that is asked for */
		freopen("/dev/null", "w", stdout);
		freopen("/dev/null", "w", stderr);
		signal(SIGABRT, SIG_DFL);
		setrlimit(RLIMIT_CORE, &(struct rlimit){});
		what();
		_exit(0);
	}
	return child > 0 && waitpid(child, &status, 0) == child && WIFSIGNALED(status) &&
	       WTERMSIG(status) == SIGABRT;
}

static void hooks_none(void)
{
	route_map_add_hook(NULL);
	route_map_delete_hook(NULL);
	route_map_event_hook(NULL);
	access_list_add_hook(NULL);
	access_list_delete_hook(NULL);
	prefix_list_add_hook(NULL);
	prefix_list_delete_hook(NULL);
}

static void access_hook(struct access_list *access)
{
}

static void rmap_add_set(void)
{
	route_map_add_hook(rmap_add);
}

static void rmap_delete_set(void)
{
	route_map_delete_hook(rmap_delete);
}

static void rmap_event_set(void)
{
	route_map_event_hook(rmap_event);
}

static void access_add_set(void)
{
	access_list_add_hook(access_hook);
}

static void access_delete_set(void)
{
	access_list_delete_hook(access_hook);
}

static void plist_add_set(void)
{
	prefix_list_add_hook(plist_add);
}

static void plist_delete_set(void)
{
	prefix_list_delete_hook(plist_delete);
}

static void step_take(void)
{
	policy_hold_step_set(step);
}

/* A daemon has one step or hooks: the second of the two ends it where it starts. */
static void step_or_hooks_cases(void)
{
	static const struct {
		const char *name;
		void (*set)(void);
	} hooks[] = {
		{ "add of a map", rmap_add_set },
		{ "delete of a map", rmap_delete_set },
		{ "event of a map", rmap_event_set },
		{ "add of an access list", access_add_set },
		{ "delete of an access list", access_delete_set },
		{ "add of a prefix list", plist_add_set },
		{ "delete of a prefix list", plist_delete_set },
	};
	char name[128];

	for (unsigned int i = 0; i < array_size(hooks); i++) {
		hooks_none();
		hooks[i].set();
		snprintfrr(name, sizeof(name), "either: no step beside the hook for the %s",
			   hooks[i].name);
		check(name, ends(step_take));

		hooks_none();
		step_take();
		snprintfrr(name, sizeof(name), "either: no hook for the %s beside a step",
			   hooks[i].name);
		check(name, ends(hooks[i].set));

		hooks_none();
		policy_hold_step_set(NULL);
	}
}

#define S_LIST(type) "/frr-filter:lib/prefix-list[type='" type "'][name='S']"

/* A daemon with one step: a list, the map that names it and the one that calls that map. */
static void step_cases(void)
{
	struct nb_config *candidate;
	struct prefix_list *list;
	bool ok;

	step_object[0] = policy_object_hold_name(POLICY_PREFIX_LIST, AFI_IP, POLICY_SPACE_CONFIG,
						 "S");
	step_object[1] = policy_object_hold_name(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, "NAMES");
	step_object[2] = policy_object_hold_name(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, "CALLS");
	step_object[3] = policy_object_hold_name(POLICY_PREFIX_LIST, AFI_IP6, POLICY_SPACE_CONFIG,
						 "S");
	hooks_none();
	policy_hold_step_set(step);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, S_LIST("ipv4") "/entry[sequence='5']/ipv4-prefix",
	     "10.0.5.0/24");
	edit(candidate, NB_OP_MODIFY, S_LIST("ipv4") "/entry[sequence='5']/action", "permit");
	edit(candidate, NB_OP_MODIFY, S_LIST("ipv6") "/entry[sequence='5']/ipv6-prefix",
	     "2001:db8::/32");
	edit(candidate, NB_OP_MODIFY, S_LIST("ipv6") "/entry[sequence='5']/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("NAMES", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY,
	     ENTRY("NAMES", "10") MATCH("frr-route-map:ipv4-prefix-list") "/list-name", "S");
	edit(candidate, NB_OP_MODIFY, ENTRY("CALLS", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("CALLS", "10") "/call", "NAMES");
	check("step: policies that a commit makes are one step, and no hook",
	      step_commit(candidate, 0xf));

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, S_LIST("ipv4") "/entry[sequence='5']/action", "deny");
	check("step: a changed list is in the set with the map that names it and its caller",
	      step_commit(candidate, 0x7));

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, S_LIST("ipv6") "/entry[sequence='5']/action", "deny");
	/* the maps depend on a name, whatever its family is */
	check("step: a changed list leaves the list of the other family out",
	      step_commit(candidate, 0xe));

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, S_LIST("ipv4") "/entry[sequence='5']/action", "permit");
	dispatch_at_applied = true;
	ok = step_commit(candidate, 0x7);
	dispatch_at_applied = false;
	check("step: a dispatch runs it, and its set stays open until the end",
	      ok && step_set_at_applied == 0x7);

	list = prefix_list_lookup(AFI_IP, "S");
	reset_counts();
	step_calls = step_set = 0;
	prefix_list_changed(list);
	check("step: a change outside of a commit is a step of its own",
	      step_calls == 1 && step_set == 0x7 && !hook_calls() && !step_touched());

	/* the value stays, only its default flag changes */
	step_calls = 0;
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, RMAP("NAMES") "/optimization-disabled", "false");
	ok = commit(candidate) == NB_OK;
	check("step: a commit that changes no policy has none", ok && !step_calls);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, RMAP("CALLS"), NULL);
	edit(candidate, NB_OP_DESTROY, RMAP("NAMES"), NULL);
	edit(candidate, NB_OP_DESTROY, S_LIST("ipv4"), NULL);
	check("step: policies that go are in the set of whoever still holds them",
	      step_commit(candidate, 0x7));

	policy_hold_step_set(NULL);
	for (unsigned int i = 0; i < array_size(step_object); i++) {
		policy_object_release(step_object[i]);
		step_object[i] = NULL;
	}
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	route_map_init();
	/* prefix lists, metric-type and match tag are clauses of this process */
	routemap_clauses_daemon_set(ROUTEMAP_DAEMON_OSPFD | ROUTEMAP_DAEMON_OSPF6D);
	access_list_init();
	prefix_list_init();

	route_map_add_hook(rmap_add);
	route_map_delete_hook(rmap_delete);
	route_map_event_hook(rmap_event);
	route_map_install_match(&plist_match_cmd);
	route_map_install_match(&plist6_match_cmd);
	route_map_install_match(&source_protocol_match_cmd);
	route_map_install_set(&metric_type_set_cmd);
	/* match tag is the process's own clause, its rule is not installed */
	prefix_list_add_hook(plist_add);
	prefix_list_delete_hook(plist_delete);
	hook_register(nb_transaction_applied, applied);

	base_config();
	once_per_name_cases();
	received_list_cases();
	hold_in_hook_cases();
	abort_cases();
	kept_object_cases();
	same_object_cases();
	holder_cases();
	list_holder_cases();
	delayed_update_cases();
	delayed_update_twice_cases();
	foreign_clause_cases();
	affected_set_cases();
	absent_binding_cases();
	dispatch_cases();
	clause_identity_cases();
	augment_cases();
	entry_rule_cases();
	step_cases();
	step_or_hooks_cases();
	printf("end.\n");

	hook_unregister(nb_transaction_applied, applied);
	route_map_finish();
	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
