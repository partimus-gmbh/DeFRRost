// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rows of bgpd in the inventory of the route-map clauses
 * (lib/routemap_clauses.c) against what
 * bgpd's route-map init registers in its own process:
 * - every row of bgpd has its rule installed;
 * - every rule bgpd installs is the rule of a row of bgpd;
 * - every set clause whose value names an object declares the dependency
 *   in its rule (func_get_dependency), so that a change of the object
 *   makes bgpd evaluate the map anew. The rules of
 *   `set comm-list ... add|delete|replace`, `set large-comm-list ... delete`
 *   and `set extended-comm-list ... delete` declare none, which this check
 *   reports;
 * - a declared dependency is the object the value names, of the row's
 *   kind: the map depends on it after the set rule is added;
 * - every match clause of bgpd whose value names an object
 *   registers the dependency under the event of the object's kind, when
 *   the map is built from the configuration (the value written to the first operand of the row);
 * - set evpn gateway-ip leaves exactly the overlay index the attribute
 *   names, counted by its memory type;
 * - the label matches of EVPN read the field they name on the routes that
 *   have it, coded as the encapsulation of the route says;
 * - the label sets of EVPN write that field, and a later entry matches on
 *   what they left;
 * - the checks that would fail first in APPLY refuse in VALIDATE:
 *   match rpki without its rule (bgpd without -M rpki), and taken once a
 *   rule "rpki" is installed; match script exactly where scripting is not
 *   built; two clauses that install one rule in one entry;
 * - a match of one address family is false on a route of the other, a prefix
 *   list without an entry matches nothing, and a match that has nothing to
 *   compare is false;
 * - every rule bgpd installs says what it reads beside the route and the
 *   objects it names, and bgp_vpn_map_reads() finds each input that the VPN
 *   policies follow, wherever in a map the rule stands.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"
#include "routemap.h"
#include "routemap_clauses.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_clist.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_routemap_nb.h"

#include "tests/lib/routemap_family.h"
#include "tests/lib/routemap_takers.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void print_finding(const struct routemap_clause *row, const char *finding, void *arg)
{
	printf("   %s%s%s: %s\n", row ? row->module : "", row ? ":" : "", row ? row->identity : "",
	       finding);
}

/*
 * A value of each set clause of bgpd that names an object, in the form
 * the rule gets it (routemap_clause_text()), the object named "L".
 */
static const struct {
	const char *identity;
	const char *arg;
} samples[] = {
	{ "as-path-exclude", "as-path-access-list L" },
	{ "as-path-replace", "as-path-access-list L 65001" },
	{ "comm-list-add", "L add" },
	{ "comm-list-delete", "L delete" },
	{ "comm-list-replace", "L replace" },
	{ "large-comm-list-delete", "L" },
	{ "extended-comm-list-delete", "L" },
};

static const char *sample_of(const struct routemap_clause *row)
{
	size_t s;

	if (strcmp(row->module, "frr-bgp-route-map"))
		return NULL;
	for (s = 0; s < array_size(samples); s++)
		if (!strcmp(samples[s].identity, row->identity))
			return samples[s].arg;
	return NULL;
}

static void dependency_cases(struct route_map_index *rmi)
{
	const struct route_map_rule_cmd *cmd;
	const struct routemap_clause *row;
	bool covered = true, as_declared = true;
	route_map_event_t event;
	const char *arg;
	size_t i;

	check("bgpd: every set clause that names an object declares its dependency in its rule",
	      routemap_clauses_check_dependencies(ROUTEMAP_DAEMON_BGPD, print_finding, NULL) == 0);

	for (i = 0; i < routemap_clauses_count; i++) {
		row = &routemap_clauses[i];
		if (row->kind != ROUTEMAP_CLAUSE_SET || row->list == ROUTEMAP_LIST_NONE ||
		    !CHECK_FLAG(row->daemons, ROUTEMAP_DAEMON_BGPD))
			continue;
		arg = sample_of(row);
		if (!arg) {
			printf("   %s: no value in this test\n", row->identity);
			covered = false;
			continue;
		}
		cmd = route_map_rule_cmd_find(true, row->rule);
		/* a rule without the declaration is the case above */
		if (!cmd || !cmd->func_get_dependency)
			continue;
		event = routemap_list_event(row->list);
		if (route_map_add_set(rmi, row->rule, arg) != RMAP_COMPILE_SUCCESS ||
		    !route_map_depends_on(event, "L", "RM")) {
			printf("   %s \"%s\": the map does not depend on L under event %d\n",
			       row->rule, arg, event);
			as_declared = false;
		}
		route_map_delete_set(rmi, row->rule, arg);
		if (route_map_depends_on(event, "L", "RM")) {
			printf("   %s \"%s\": the dependency stays with the rule gone\n",
			       row->rule, arg);
			as_declared = false;
		}
	}
	check("bgpd: a declared dependency is the object the value names, of the row's kind",
	      covered && as_declared);
}

/* The first operand of the first required group of a row, as has() is asked for it. */
static bool first_operand(const char *path, void *arg)
{
	char *first = arg;

	if (!first[0])
		strlcpy(first, path, 128);
	return true;
}

/* The xpath of the entry seq of the map NB. */
static void entry_xpath(char *xpath, size_t len, unsigned int seq)
{
	snprintfrr(xpath, len, "/frr-route-map:lib/route-map[name='NB']/entry[sequence='%u']", seq);
}

/*
 * Write a clause of row with value into entry seq of candidate: its
 * action, its condition or action key and its operand.
 */
static bool edit_clause_operand(struct nb_config *candidate, unsigned int seq,
				const struct routemap_clause *row, const char *operand,
				const char *value)
{
	char entry[256], xpath[XPATH_MAXLEN];
	bool set = row->kind == ROUTEMAP_CLAUSE_SET;
	bool augment = strcmp(row->module, "frr-route-map") != 0;

	entry_xpath(entry, sizeof(entry), seq);
	snprintfrr(xpath, sizeof(xpath), "%s/action", entry);
	if (nb_candidate_edit_config_change(candidate, NB_OP_MODIFY, xpath, "permit", false) !=
	    NB_CHANGE_OK)
		return false;
	snprintfrr(xpath, sizeof(xpath), "%s/%s[%s='%s:%s']/%s/%s%s%s", entry,
		   set ? "set-action" : "match-condition", set ? "action" : "condition",
		   row->module, row->identity, set ? "rmap-set-action" : "rmap-match-condition",
		   augment ? row->module : "", augment ? ":" : "", operand);
	return nb_candidate_edit_config_change(candidate, NB_OP_MODIFY, xpath, value, false) ==
	       NB_CHANGE_OK;
}

/* edit_clause_operand() of the first operand of row. */
static bool edit_clause(struct nb_config *candidate, unsigned int seq,
			const struct routemap_clause *row, const char *value)
{
	char operand[128] = "";

	routemap_clause_operands_present(row, first_operand, operand, NULL, 0);
	return edit_clause_operand(candidate, seq, row, operand, value);
}

/*
 * Every match of bgpd that names an object, applied through the
 * northbound callbacks, makes the map depend on the object under the
 * event of its kind (the column list and routemap_list_event()).
 */
static void match_event_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	struct nb_context context = { .client = NB_CLIENT_NONE };
	const struct routemap_clause *row;
	char errmsg[BUFSIZ] = "", name[32], entry[256], condition[128];
	const struct lyd_node *clause;
	bool edited = true, depends = true, operands = true;
	unsigned int seq, rows = 0;
	size_t i;

	for (i = 0; i < routemap_clauses_count; i++) {
		row = &routemap_clauses[i];
		if (row->kind != ROUTEMAP_CLAUSE_MATCH || row->list == ROUTEMAP_LIST_NONE ||
		    !CHECK_FLAG(row->daemons, ROUTEMAP_DAEMON_BGPD))
			continue;
		seq = 10 * (i + 1);
		snprintfrr(name, sizeof(name), "L%u", seq);
		if (!edit_clause(candidate, seq, row, name)) {
			printf("   %s:%s: the edit fails\n", row->module, row->identity);
			edited = false;
		}
		rows++;
	}
	if (edited && nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg)) != NB_OK) {
		printf("   the commit fails: %s\n", errmsg);
		edited = false;
	}
	for (i = 0; edited && i < routemap_clauses_count; i++) {
		row = &routemap_clauses[i];
		if (row->kind != ROUTEMAP_CLAUSE_MATCH || row->list == ROUTEMAP_LIST_NONE ||
		    !CHECK_FLAG(row->daemons, ROUTEMAP_DAEMON_BGPD))
			continue;
		seq = 10 * (i + 1);
		snprintfrr(name, sizeof(name), "L%u", seq);
		if (!route_map_depends_on(routemap_list_event(row->list), name, "NB")) {
			printf("   %s:%s: the map does not depend on %s under event %d\n",
			       row->module, row->identity, name, routemap_list_event(row->list));
			depends = false;
		}
		/* the operands as the tree holds them */
		entry_xpath(entry, sizeof(entry), seq);
		snprintfrr(condition, sizeof(condition), "%s:%s", row->module, row->identity);
		clause = yang_dnode_getf(running_config->dnode,
					 "%s/match-condition[condition=%pSX]", entry, condition);
		if (!clause || !routemap_clause_operands_present(row, routemap_clause_dnode_has,
								 (void *)clause, NULL, 0)) {
			printf("   %s:%s: the tree lacks its operands\n", row->module,
			       row->identity);
			operands = false;
		}
	}
	nb_config_free(candidate);
	check("bgpd: every match that names an object registers it under the event of its kind",
	      edited && depends && rows > 0);
	check("bgpd: the operands of every such match are found in the tree", edited && operands);
}

/* Whether operand of row is a boolean leaf of a loaded module. */
static bool operand_is_boolean(const struct routemap_clause *row, const char *operand)
{
	bool set = row->kind == ROUTEMAP_CLAUSE_SET;
	bool augment = strcmp(row->module, "frr-route-map") != 0;
	const struct lysc_node *snode;
	char path[XPATH_MAXLEN];

	snprintfrr(path, sizeof(path), "/frr-route-map:lib/route-map/entry/%s/%s/%s%s%s",
		   set ? "set-action" : "match-condition",
		   set ? "rmap-set-action" : "rmap-match-condition", augment ? row->module : "",
		   augment ? ":" : "", operand);
	snode = lys_find_path(ly_native_ctx, NULL, path, 0);
	return snode && snode->nodetype == LYS_LEAF &&
	       ((const struct lysc_node_leaf *)snode)->type->basetype == LY_TYPE_BOOL;
}

/*
 * The candidate with the clause of row in entry 5, operand at value:
 * whether it validates, errmsg the refusal.
 */
static int validate_operand(const struct routemap_clause *row, const char *operand,
			    const char *value, char *errmsg, size_t errmsg_len)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	struct nb_context context = { .client = NB_CLIENT_NONE };
	int ret = NB_ERR;

	errmsg[0] = '\0';
	if (edit_clause_operand(candidate, 5, row, operand, value))
		ret = nb_candidate_validate(&context, candidate, errmsg, errmsg_len);
	else
		snprintfrr(errmsg, errmsg_len, "the edit fails");
	nb_config_free(candidate);
	return ret;
}

/*
 * A boolean operand that a clause requires is a value only when true:
 * every such operand of every row is refused at false, with the advice
 * to delete it, and taken at true.
 */
static void boolean_operand_cases(void)
{
	char groups[512], errmsg[BUFSIZ], *group, *rest, *alt, *alts;
	unsigned int cases = 0;
	bool ok = true;
	size_t i;
	int ret;

	for (i = 0; i < routemap_clauses_count; i++) {
		const struct routemap_clause *row = &routemap_clauses[i];

		strlcpy(groups, row->operands ? row->operands : "", sizeof(groups));
		for (rest = groups; (group = strsep(&rest, " "));) {
			if (!*group || *group == '?')
				continue;
			for (alts = group; (alt = strsep(&alts, "|"));) {
				if (!operand_is_boolean(row, alt))
					continue;
				cases++;
				ret = validate_operand(row, alt, "false", errmsg, sizeof(errmsg));
				printf("   %s:%s %s false: %d %s\n", row->module, row->identity,
				       alt, ret, errmsg);
				if (ret != NB_ERR_VALIDATION ||
				    !strstr(errmsg, "delete the clause or the leaf"))
					ok = false;
				ret = validate_operand(row, alt, "true", errmsg, sizeof(errmsg));
				if (ret != NB_OK) {
					printf("   %s:%s %s true: %d %s\n", row->module,
					       row->identity, alt, ret, errmsg);
					ok = false;
				}
			}
		}
	}
	/* peer-local, preference twice, the three none leaves, the five of set-metric */
	check("bgpd: a required boolean operand is refused at false and taken at true",
	      ok && cases >= 11);
}

/* Whether a candidate with the clauses rows (value each) in one entry validates. */
static int validate_entry(const struct routemap_clause *const *rows, const char *const *values,
			  size_t n, char *errmsg, size_t errmsg_len)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	struct nb_context context = { .client = NB_CLIENT_NONE };
	bool edited = true;
	int ret = NB_ERR;
	size_t i;

	for (i = 0; edited && i < n; i++)
		edited = rows[i] && edit_clause(candidate, 5, rows[i], values[i]);
	if (edited)
		ret = nb_candidate_validate(&context, candidate, errmsg, errmsg_len);
	else
		snprintfrr(errmsg, errmsg_len, "the edit fails");
	nb_config_free(candidate);
	return ret;
}

static enum route_map_cmd_result_t stub_match(void *rule, const struct prefix *prefix, void *object)
{
	return RMAP_NOMATCH;
}

static void *stub_compile(const char *arg)
{
	return XSTRDUP(MTYPE_TMP, arg);
}

static void stub_free(void *rule)
{
	XFREE(MTYPE_TMP, rule);
}

/* A rule "rpki" as bgp_rpki.c installs it, for the case with the module. */
static const struct route_map_rule_cmd stub_rpki_cmd = {
	"rpki",
	stub_match,
	stub_compile,
	stub_free,
};

/* The runtime checks of bgpd's clauses in VALIDATE. */
static void runtime_cases(void)
{
	const struct routemap_clause *rpki = routemap_clause_find("frr-bgp-route-map", "rpki");
	const struct routemap_clause *script = routemap_clause_find("frr-bgp-route-map",
								    "match-script");
	const struct routemap_clause *pair[2] = {
		routemap_clause_find("frr-route-map", "ipv4-next-hop"),
		routemap_clause_find("frr-bgp-route-map", "set-ipv4-nexthop"),
	};
	const char *pair_values[2] = { "10.0.0.1", "peer-address" };
	const char *valid[1] = { "valid" };
	const char *script_name[1] = { "S" };
	char errmsg[BUFSIZ] = "";
	bool refused, taken, script_ok, alone;
	int ret;

	ret = validate_entry(&rpki, valid, 1, errmsg, sizeof(errmsg));
	printf("   match rpki: %d %s\n", ret, errmsg);
	refused = ret == NB_ERR_VALIDATION && strstr(errmsg, "\"rpki\"");
	route_map_install_match(&stub_rpki_cmd);
	errmsg[0] = '\0';
	taken = validate_entry(&rpki, valid, 1, errmsg, sizeof(errmsg)) == NB_OK;
	check("bgpd: match rpki without its rule is refused in VALIDATE, taken once the rule is installed",
	      refused && taken);

	errmsg[0] = '\0';
	ret = validate_entry(&script, script_name, 1, errmsg, sizeof(errmsg));
	printf("   match script: %d %s\n", ret, errmsg);
	script_ok = route_map_rule_cmd_find(false, "script") ? ret == NB_OK
							     : ret == NB_ERR_VALIDATION;
	check("bgpd: match script is refused in VALIDATE exactly where scripting is not built",
	      script_ok);

	errmsg[0] = '\0';
	alone = validate_entry(pair, pair_values, 1, errmsg, sizeof(errmsg)) == NB_OK &&
		validate_entry(pair + 1, pair_values + 1, 1, errmsg, sizeof(errmsg)) == NB_OK;
	errmsg[0] = '\0';
	ret = validate_entry(pair, pair_values, 2, errmsg, sizeof(errmsg));
	printf("   both next-hop sets: %d %s\n", ret, errmsg);
	check("bgpd: two clauses that install one rule are refused in one entry, each alone is taken",
	      alone && ret == NB_ERR_VALIDATION && strstr(errmsg, "\"ip next-hop\""));
}

/* The overlay indexes held now beyond before. */
static long overlays_since(size_t before)
{
	return (long)(MTYPE_BGP_EVPN_OVERLAY->n_alloc - before);
}

/* Whether the overlay index of attr is the gateway IP address. */
static bool gateway_is(struct attr *attr, const char *address)
{
	struct bgp_route_evpn *bre = bgp_attr_get_evpn_overlay(attr);
	struct ipaddr gw;

	assert(str2ipaddr(address, &gw) == 0);
	return bre && bre->type == OVERLAY_INDEX_GATEWAY_IP && !ipaddr_cmp(&bre->gw_ip, &gw);
}

/* Apply map to prefix with the attribute attr and what the path has beside it. */
static void apply_map_beside(struct route_map *map, const struct prefix *prefix, struct attr *attr,
			     struct bgp_path_info_extra *extra)
{
	struct bgp_path_info path = { .extra = extra };

	bgp_path_info_attr_init(&path, attr);
	assert(route_map_apply(map, prefix, &path) == RMAP_PERMITMATCH);
}

/* Apply map to prefix with the attribute attr. */
static void apply_map(struct route_map *map, const struct prefix *prefix, struct attr *attr)
{
	apply_map_beside(map, prefix, attr, NULL);
}

/* set evpn gateway-ip on the routes it acts on and on those it skips */
static void gateway_ip_cases(void)
{
	static const char *const skipped[] = {
		"10.1.0.0/24",
		"[2]:[0]:[48]:[02:00:00:00:00:01]:[32]:[10.1.0.1]",
		"[5]:[0]:[64]:[2001:db8:1::]",
	};
	struct route_map *map = route_map_get("GATEWAY-IP");
	struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);
	struct prefix_evpn type5 = {
		.family = AF_EVPN,
		.prefixlen = EVPN_ROUTE_PREFIXLEN,
		.prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE,
	};
	struct prefix_evpn type2 = type5, type5_v6 = type5;
	const struct prefix *others[3];
	struct prefix unicast;
	size_t before;
	unsigned int i;
	bool ok = true;

	type5.prefix.prefix_addr.ip_prefix_length = 24;
	assert(str2ipaddr("10.1.0.0", &type5.prefix.prefix_addr.ip) == 0);
	type5_v6.prefix.prefix_addr.ip_prefix_length = 64;
	assert(str2ipaddr("2001:db8:1::", &type5_v6.prefix.prefix_addr.ip) == 0);
	type2.prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
	assert(str2ipaddr("10.1.0.1", &type2.prefix.macip_addr.ip) == 0);
	assert(str2prefix(skipped[0], &unicast));
	others[0] = &unicast;
	others[1] = (struct prefix *)&type2;
	others[2] = (struct prefix *)&type5_v6;

	assert(route_map_add_set(index, "evpn gateway-ip ipv4", "192.0.2.10") ==
	       RMAP_COMPILE_SUCCESS);
	before = MTYPE_BGP_EVPN_OVERLAY->n_alloc;

	for (i = 0; i < array_size(others); i++) {
		struct attr attr = {};

		apply_map(map, others[i], &attr);
		if (overlays_since(before) != 0 || bgp_attr_get_evpn_overlay(&attr)) {
			printf("   %s: %ld overlay indexes held, 0 are due\n", skipped[i],
			       overlays_since(before));
			ok = false;
		}
		bgp_attr_flush(&attr);
		before = MTYPE_BGP_EVPN_OVERLAY->n_alloc;
	}
	check("bgpd: set evpn gateway-ip allocates nothing for a route it skips", ok);

	/*
	 * the export map of a tenant gets the prefix of the tenant, and a path that
	 * says that an IP prefix route is made of it
	 */
	{
		struct bgp_path_info_extra_type5 made = {};
		struct bgp_path_info_extra_evpn evpn = { .type5 = &made };
		struct bgp_path_info_extra extra = { .evpn = &evpn };
		struct attr attr = {}, other = {};
		struct prefix ipv6;

		assert(str2prefix("2001:db8:1::/64", &ipv6));
		apply_map_beside(map, &unicast, &attr, &extra);
		apply_map_beside(map, &ipv6, &other, &extra);
		check("bgpd: set evpn gateway-ip acts on a prefix that is exported to EVPN",
		      gateway_is(&attr, "192.0.2.10") && !bgp_attr_get_evpn_overlay(&other));
		bgp_attr_flush(&attr);
		bgp_attr_flush(&other);
		evpn.type5 = NULL;
		apply_map_beside(map, &unicast, &other, &extra);
		check("bgpd: set evpn gateway-ip leaves a unicast route that comes from EVPN",
		      !bgp_attr_get_evpn_overlay(&other));
		bgp_attr_flush(&other);
		before = MTYPE_BGP_EVPN_OVERLAY->n_alloc;
	}

	{
		struct attr attr = {}, received = {}, *stored;
		struct bgp_route_evpn *bre;

		/* an overlay index of the attribute's own, as a received route has it */
		bre = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*bre));
		bre->type = OVERLAY_INDEX_GATEWAY_IP;
		assert(str2ipaddr("192.0.2.1", &bre->gw_ip) == 0);
		bgp_attr_set_evpn_overlay(&attr, bre);
		apply_map(map, (struct prefix *)&type5, &attr);
		printf("   its own one replaced: %ld held\n", overlays_since(before));
		check("bgpd: set evpn gateway-ip frees the overlay index of the attribute's own it replaces",
		      gateway_is(&attr, "192.0.2.10") && overlays_since(before) == 1);
		bgp_attr_flush(&attr);
		before = MTYPE_BGP_EVPN_OVERLAY->n_alloc;

		/* one that the interned attribute of a stored path holds */
		bre = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*bre));
		bre->type = OVERLAY_INDEX_GATEWAY_IP;
		assert(str2ipaddr("192.0.2.1", &bre->gw_ip) == 0);
		bgp_attr_set_evpn_overlay(&received, bre);
		stored = bgp_attr_intern(&received);
		bgp_attr_dup_into(&attr, stored);
		apply_map(map, (struct prefix *)&type5, &attr);
		ok = gateway_is(&attr, "192.0.2.10") && gateway_is(stored, "192.0.2.1") &&
		     overlays_since(before) == 2;
		bgp_attr_flush(&attr);
		ok = ok && gateway_is(stored, "192.0.2.1") && overlays_since(before) == 1;
		bgp_attr_unintern(&stored);
		check("bgpd: set evpn gateway-ip leaves an interned overlay index to its holders",
		      ok && overlays_since(before) == 0);
	}
	route_map_delete(map);
}

/* A list of extended communities: a route target if rt, a router MAC if rmac. */
static struct ecommunity *communities(bool rt, bool rmac)
{
	struct ecommunity_val val = { .val = { ECOMMUNITY_ENCODE_EVPN,
					       ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC, 0x02, 0, 0, 0, 0,
					       1 } };
	struct ecommunity *ecom = rt ? ecommunity_str2com("65000:1", ECOMMUNITY_ROUTE_TARGET, 0)
				     : ecommunity_new();

	if (rmac)
		ecommunity_add_val(ecom, &val, true, true);
	return ecom;
}

/* The router MAC of attr is mac, NULL for none, in its communities as beside them. */
static bool router_mac_is(struct attr *attr, const char *mac)
{
	struct ethaddr due = {}, said = {};

	if (mac)
		assert(prefix_str2mac(mac, &due));
	return bgp_attr_rmac(attr, &said) == !!mac && !memcmp(&said, &due, sizeof(due)) &&
	       !memcmp(bgp_attr_get_rmac(attr), &due, sizeof(due));
}

/* attr has ecom and says so by its flag, NULL for no community at all. */
static bool communities_are(const struct attr *attr, struct ecommunity *ecom)
{
	const struct ecommunity *have = bgp_attr_get_ecommunity(attr);
	bool ok = !!CHECK_FLAG(attr->flag, ATTR_FLAG_BIT(BGP_ATTR_EXT_COMMUNITIES)) == !!have &&
		  (ecom ? have && ecommunity_cmp(have, ecom) : !have);

	if (ecom)
		ecommunity_free(&ecom);
	return ok;
}

/*
 * RFC 9136 Table 1: the overlay index of an IP prefix route is its gateway IP or its router
 * MAC. The clause that gives a route the one takes the other from it.
 */
static void gateway_ip_router_mac_cases(void)
{
	static const struct {
		const char *what, *clause, *gateway, *prefix;
		uint8_t length;
	} families[] = {
		{ "IPv4", "evpn gateway-ip ipv4", "192.0.2.10", "10.1.0.0", 24 },
		{ "IPv6", "evpn gateway-ip ipv6", "2001:db8::10", "2001:db8:1::", 64 },
	};
	static const char *const none[] = { "0.0.0.0", "::" };
	const char *mac = "02:00:00:00:00:01", *other = "02:00:00:00:00:02";
	struct ethaddr rmac;

	assert(prefix_str2mac(mac, &rmac));
	for (unsigned int i = 0; i < array_size(families); i++) {
		struct route_map *map = route_map_get("GATEWAY-AND-MAC");
		struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);
		struct prefix_evpn type5 = {
			.family = AF_EVPN,
			.prefixlen = EVPN_ROUTE_PREFIXLEN,
			.prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE,
			.prefix.prefix_addr.ip_prefix_length = families[i].length,
		};
		size_t before = MTYPE_ECOMMUNITY->n_alloc;
		char name[160];
		bool ok = true;

		assert(str2ipaddr(families[i].prefix, &type5.prefix.prefix_addr.ip) == 0);
		assert(route_map_add_set(index, families[i].clause, families[i].gateway) ==
		       RMAP_COMPILE_SUCCESS);

		/* rt: one that stays, stored: the list is that of an interned attribute */
		for (int rt = 0; rt <= 1; rt++)
			for (int stored = 0; stored <= 1; stored++) {
				struct attr received = {}, attr = {}, *held;

				bgp_attr_set_ecommunity(&received, communities(rt, true));
				bgp_attr_set_rmac(&received, &rmac);
				if (!stored) {
					apply_map(map, (struct prefix *)&type5, &received);
					ok = ok && router_mac_is(&received, NULL) &&
					     communities_are(&received,
							     rt ? communities(true, false) : NULL);
					bgp_attr_flush(&received);
					continue;
				}
				held = bgp_attr_intern(&received);
				bgp_attr_dup_into(&attr, held);
				apply_map(map, (struct prefix *)&type5, &attr);
				ok = ok && router_mac_is(&attr, NULL) &&
				     router_mac_is(held, mac) &&
				     communities_are(&attr, rt ? communities(true, false) : NULL);
				bgp_attr_flush(&attr);
				ok = ok && router_mac_is(held, mac);
				bgp_attr_unintern(&held);
			}
		snprintfrr(name, sizeof(name),
			   "bgpd: set evpn gateway-ip takes the router MAC from a route, %s",
			   families[i].what);
		check(name, ok);
		snprintfrr(name, sizeof(name),
			   "bgpd: set evpn gateway-ip leaves no list of communities behind, %s",
			   families[i].what);
		check(name, MTYPE_ECOMMUNITY->n_alloc == before);

		{
			struct attr attr = {};

			bgp_attr_set_ecommunity(&attr, communities(true, true));
			bgp_attr_set_rmac(&attr, &rmac);
			assert(route_map_add_set(index, "extcommunity evpn rmac", other) ==
			       RMAP_COMPILE_SUCCESS);
			apply_map(map, (struct prefix *)&type5, &attr);
			snprintfrr(name, sizeof(name),
				   "bgpd: a router MAC that the map sets behind the gateway IP stays, %s",
				   families[i].what);
			check(name, router_mac_is(&attr, other) &&
					    gateway_is(&attr, families[i].gateway));
			bgp_attr_flush(&attr);
		}
		route_map_delete(map);

		/* the address zero is no gateway IP: the route goes by its router MAC */
		{
			struct attr attr = {};

			map = route_map_get("GATEWAY-AND-MAC");
			index = route_map_index_get(map, RMAP_PERMIT, 10);
			assert(route_map_add_set(index, families[i].clause, none[i]) ==
			       RMAP_COMPILE_SUCCESS);
			bgp_attr_set_ecommunity(&attr, communities(true, true));
			bgp_attr_set_rmac(&attr, &rmac);
			apply_map(map, (struct prefix *)&type5, &attr);
			snprintfrr(name, sizeof(name),
				   "bgpd: a gateway IP of zero leaves the router MAC to the route, %s",
				   families[i].what);
			check(name, router_mac_is(&attr, mac));
			bgp_attr_flush(&attr);
			route_map_delete(map);
		}
	}
}

/*
 * The EVPN routes that the label clauses tell apart, with the labels of
 * each as its encapsulation codes them: a VNI fills the field, an MPLS
 * label its upper 20 bits.
 */
enum label_route {
	RT2_VXLAN,
	RT2_MAC_VXLAN,
	RT5_VXLAN,
	RT2_MPLS,
	RT2_MAC_MPLS,
	RT5_MPLS,
	RT1_VXLAN,
	RT3_VXLAN,
	UNICAST,
	LABEL_ROUTES,
};

static const struct {
	const char *name;
	uint8_t type;
	bool vxlan;
	uint8_t num_labels;
	uint32_t labels[2];
} label_routes[LABEL_ROUTES] = {
	[RT2_VXLAN] = { "type 2, VXLAN", BGP_EVPN_MAC_IP_ROUTE, true, 2, { 20, 10 } },
	[RT2_MAC_VXLAN] = { "type 2 MAC-only, VXLAN", BGP_EVPN_MAC_IP_ROUTE, true, 1, { 20 } },
	[RT5_VXLAN] = { "type 5, VXLAN", BGP_EVPN_IP_PREFIX_ROUTE, true, 1, { 10 } },
	[RT2_MPLS] = { "type 2, MPLS", BGP_EVPN_MAC_IP_ROUTE, false, 2, { 20, 10 } },
	[RT2_MAC_MPLS] = { "type 2 MAC-only, MPLS", BGP_EVPN_MAC_IP_ROUTE, false, 1, { 20 } },
	[RT5_MPLS] = { "type 5, MPLS", BGP_EVPN_IP_PREFIX_ROUTE, false, 1, { 10 } },
	[RT1_VXLAN] = { "type 1, VXLAN", BGP_EVPN_AD_ROUTE, true, 1, { 20 } },
	[RT3_VXLAN] = { "type 3, VXLAN", BGP_EVPN_IMET_ROUTE, true, 0, {} },
	[UNICAST] = { "IPv4 unicast", 0, false, 1, { 20 } },
};

/* value as a label field of an encapsulation */
static mpls_label_t label_coded(bool vxlan, uint32_t value)
{
	mpls_label_t label = 0;

	if (vxlan)
		vni2label(value, &label);
	else
		encode_label(value, &label);
	return label;
}

/* A route of label_routes[] as a route-map gets it. */
struct label_path {
	struct prefix prefix;
	struct attr attr;
	struct bgp_labels labels;
	struct bgp_path_info_extra extra;
	struct bgp_path_info path;
};

static void label_path_init(struct label_path *lp, enum label_route route)
{
	struct prefix_evpn *evp = (struct prefix_evpn *)&lp->prefix;
	uint8_t i;

	memset(lp, 0, sizeof(*lp));
	if (route == UNICAST) {
		assert(str2prefix("10.1.0.0/24", &lp->prefix));
	} else {
		evp->family = AF_EVPN;
		evp->prefixlen = EVPN_ROUTE_PREFIXLEN;
		evp->prefix.route_type = label_routes[route].type;
	}
	if (route == RT2_VXLAN || route == RT2_MPLS)
		assert(str2ipaddr("10.1.0.1", &evp->prefix.macip_addr.ip) == 0);
	if (label_routes[route].vxlan)
		lp->attr.encap_tunneltype = BGP_ENCAP_TYPE_VXLAN;
	lp->labels.num_labels = label_routes[route].num_labels;
	for (i = 0; i < lp->labels.num_labels; i++)
		lp->labels.label[i] = label_coded(label_routes[route].vxlan,
						  label_routes[route].labels[i]);
	lp->extra.labels = &lp->labels;
	lp->path.extra = &lp->extra;
	bgp_path_info_attr_init(&lp->path, &lp->attr);
}

/* Each label match on every route: the routes whose field has the value, no other. */
static void label_match_cases(void)
{
#define R(route) (1U << (route))
	static const struct {
		const char *rule;
		const char *value;
		unsigned int matched;
	} cases[] = {
		{ "evpn l2vni", "20", R(RT2_VXLAN) | R(RT2_MAC_VXLAN) },
		{ "evpn l2vni", "10", 0 },
		{ "evpn l3vni", "10", R(RT2_VXLAN) | R(RT5_VXLAN) },
		{ "evpn l3vni", "20", 0 },
		{ "evpn l3vni", "0", 0 },
		{ "evpn rt2-mpls-label1", "20",
		  R(RT2_VXLAN) | R(RT2_MAC_VXLAN) | R(RT2_MPLS) | R(RT2_MAC_MPLS) },
		{ "evpn rt2-mpls-label1", "10", 0 },
		{ "evpn rt2-mpls-label2", "10", R(RT2_VXLAN) | R(RT2_MPLS) },
		{ "evpn rt2-mpls-label2", "20", 0 },
		{ "evpn rt2-mpls-label2", "0", 0 },
		{ "evpn rt5-mpls-label", "10", R(RT5_VXLAN) | R(RT5_MPLS) },
		{ "evpn rt5-mpls-label", "20", 0 },
		/* the field of the MPLS label 20 read as a VNI, and the reverse */
		{ "evpn rt2-mpls-label1", "321", 0 },
	};
	static const char *const refused[] = { "", "20x", "16777216", "-1" };
	struct route_map *map = route_map_get("LABEL-MATCH");
	struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);
	struct label_path lp;
	unsigned int i, r, matched;
	char name[128];
	bool ok = true;

	for (i = 0; i < array_size(cases); i++) {
		snprintfrr(name, sizeof(name), "bgpd: match %s %s: the routes with the field",
			   cases[i].rule, cases[i].value);
		if (route_map_add_match(index, cases[i].rule, cases[i].value,
					RMAP_EVENT_MATCH_ADDED) != RMAP_COMPILE_SUCCESS) {
			printf("   no rule takes it\n");
			check(name, false);
			continue;
		}
		matched = 0;
		for (r = 0; r < LABEL_ROUTES; r++) {
			label_path_init(&lp, r);
			if (route_map_apply(map, &lp.prefix, &lp.path) == RMAP_PERMITMATCH)
				matched |= R(r);
			if (CHECK_FLAG(matched ^ cases[i].matched, R(r)))
				printf("   %s: %d matches\n", label_routes[r].name,
				       !!CHECK_FLAG(matched, R(r)));
		}
		check(name, matched == cases[i].matched);
		route_map_delete_match(index, cases[i].rule, cases[i].value,
				       RMAP_EVENT_MATCH_DELETED);
	}
	for (i = 0; i < array_size(refused); i++)
		if (route_map_add_match(index, "evpn l2vni", refused[i], RMAP_EVENT_MATCH_ADDED) !=
		    RMAP_COMPILE_ERROR) {
			printf("   \"%s\" is not refused\n", refused[i]);
			ok = false;
		}
	check("bgpd: match evpn l2vni: a value that is no label field is refused", ok);
	route_map_delete(map);
#undef R
}

/* The value of field of lp's route after the sets of map, -1 where it has none of values. */
static int64_t label_after(struct route_map *map, enum label_route route, const char *field)
{
	/* what the routes have, what the cases set, what an MPLS label would be cut to */
	static const uint32_t values[] = {
		0, 7, 10, 20, 110, 111, 112, 120, 121, 0xfffff, 0x100007, 0xffffff,
	};
	struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 20);
	struct label_path lp;
	int64_t found = -1;
	char value[16];
	unsigned int i;

	for (i = 0; i < array_size(values); i++) {
		snprintfrr(value, sizeof(value), "%u", values[i]);
		assert(route_map_add_match(index, field, value, RMAP_EVENT_MATCH_ADDED) ==
		       RMAP_COMPILE_SUCCESS);
		label_path_init(&lp, route);
		if (route_map_apply(map, &lp.prefix, &lp.path) == RMAP_PERMITMATCH)
			found = values[i];
		bgp_attr_extra_discard(&lp.attr);
		route_map_delete_match(index, field, value, RMAP_EVENT_MATCH_DELETED);
	}
	return found;
}

/*
 * Each label set on every route, read by the matches of a later entry: the
 * field it names is set on the routes that have it, every other field and
 * route stays. A value is coded as the encapsulation of the route says, one
 * that an MPLS label cannot hold sets none.
 */
static void label_set_cases(void)
{
#define R(route) (1U << (route))
#define RT2_VNI	 (R(RT2_VXLAN) | R(RT2_MAC_VXLAN))
#define RT2_ALL	 (RT2_VNI | R(RT2_MPLS) | R(RT2_MAC_MPLS))
	static const struct {
		const char *rule;
		const char *value;
		/* the field it sets on routes, and what it holds then */
		uint8_t field;
		int64_t label;
		unsigned int routes;
	} cases[] = {
		{ "evpn l2vni", "120", 0, 120, RT2_VNI },
		{ "evpn l3vni", "110", 1, 110, RT2_VNI },
		{ "evpn l3vni", "110", 0, 110, R(RT5_VXLAN) },
		{ "evpn rt2-mpls-label1", "121", 0, 121, RT2_ALL },
		{ "evpn rt2-mpls-label2", "111", 1, 111, RT2_ALL },
		{ "evpn rt2-mpls-label2", "0", 1, 0, RT2_ALL },
		{ "evpn rt2-mpls-label2", "none", 1, -1, RT2_ALL },
		{ "evpn rt5-mpls-label", "112", 0, 112, R(RT5_VXLAN) | R(RT5_MPLS) },
		{ "evpn rt2-mpls-label1", "1048575", 0, 0xfffff, RT2_ALL },
		{ "evpn rt2-mpls-label1", "1048583", 0, 0x100007, RT2_VNI },
		{ "evpn rt2-mpls-label2", "16777215", 1, 0xffffff, RT2_VNI },
	};
	static const char *const refused[] = { "", "20x", "16777216", "none" };
	unsigned int i, r, f;
	char name[128];
	bool ok = true;

	for (i = 0; i < array_size(cases); i++) {
		struct route_map *map = route_map_get("LABEL-SET");
		struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);
		const char *which = "";

		/* l3vni names a field of type 2 and one of type 5 */
		if (cases[i].routes == R(RT5_VXLAN))
			which = " (type 5)";
		snprintfrr(name, sizeof(name), "bgpd: set %s %s: the field of the routes with it%s",
			   cases[i].rule, cases[i].value, which);
		index->exitpolicy = RMAP_NEXT;
		ok = route_map_add_set(index, cases[i].rule, cases[i].value) ==
		     RMAP_COMPILE_SUCCESS;
		if (!ok)
			printf("   no rule takes it\n");
		for (r = 0; ok && r <= RT5_MPLS; r++) {
			bool type5 = label_routes[r].type == BGP_EVPN_IP_PREFIX_ROUTE;

			/* the other type of l3vni is a case of its own */
			if (!strcmp(cases[i].rule, "evpn l3vni") && label_routes[r].vxlan &&
			    type5 != (cases[i].routes == R(RT5_VXLAN)))
				continue;
			for (f = 0; f < (type5 ? 1 : 2); f++) {
				int64_t due = f < label_routes[r].num_labels
						      ? (int64_t)label_routes[r].labels[f]
						      : -1;
				int64_t got = label_after(map, r,
							  type5 ? "evpn rt5-mpls-label"
							  : f	? "evpn rt2-mpls-label2"
								: "evpn rt2-mpls-label1");

				if (CHECK_FLAG(cases[i].routes, R(r)) && f == cases[i].field)
					due = cases[i].label;
				if (got == due)
					continue;
				printf("   %s, field %u: %" PRId64 ", %" PRId64 " is due\n",
				       label_routes[r].name, f, got, due);
				ok = false;
			}
		}
		check(name, ok);
		route_map_delete(map);
	}

	{
		struct route_map *map = route_map_get("LABEL-SET");
		struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);

		ok = true;
		for (i = 0; i < array_size(refused); i++)
			if (route_map_add_set(index, "evpn l2vni", refused[i]) !=
			    RMAP_COMPILE_ERROR) {
				printf("   \"%s\" is not refused\n", refused[i]);
				ok = false;
			}
		check("bgpd: set evpn l2vni: a value that is no label field is refused", ok);
		route_map_delete(map);
	}
#undef RT2_ALL
#undef RT2_VNI
#undef R
}

/*
 * A label set on a route that has none of the label fields, a prefix of
 * another table included, leaves nothing behind in its attributes.
 */
static void label_set_elsewhere_case(void)
{
	static const char *const rules[] = {
		"evpn l2vni",		"evpn l3vni",	       "evpn rt2-mpls-label1",
		"evpn rt2-mpls-label2", "evpn rt5-mpls-label",
	};
	static const enum label_route routes[] = { RT1_VXLAN, RT3_VXLAN, UNICAST };
	struct route_map *map = route_map_get("LABEL-ELSEWHERE");
	struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);
	struct label_path lp;
	unsigned int i;
	bool ok = true;

	for (i = 0; ok && i < array_size(rules); i++)
		ok = route_map_add_set(index, rules[i], "120") == RMAP_COMPILE_SUCCESS;
	for (i = 0; ok && i < array_size(routes); i++) {
		label_path_init(&lp, routes[i]);
		if (route_map_apply(map, &lp.prefix, &lp.path) != RMAP_PERMITMATCH ||
		    lp.attr.extra) {
			printf("   %s: a label is set\n", label_routes[routes[i]].name);
			ok = false;
		}
		bgp_attr_extra_discard(&lp.attr);
	}
	check("bgpd: set evpn labels: nothing on a route without the fields", ok);
	route_map_delete(map);
}

/* An entry that matches the L2VNI first tells a VXLAN route from an MPLS one. */
static void label_encapsulation_case(void)
{
	static const struct {
		enum label_route route;
		const char *label1;
	} cases[] = {
		{ RT2_VXLAN, "120" },
		{ RT2_MAC_VXLAN, "120" },
		{ RT2_MPLS, "121" },
		{ RT2_MAC_MPLS, "121" },
	};
	struct route_map *map = route_map_get("LABEL-ENCAP");
	struct route_map *read = route_map_get("LABEL-READ");
	struct route_map_index *vni = route_map_index_get(map, RMAP_PERMIT, 10);
	struct route_map_index *mpls = route_map_index_get(map, RMAP_PERMIT, 20);
	struct route_map_index *index = route_map_index_get(read, RMAP_PERMIT, 10);
	struct label_path lp;
	unsigned int i;
	bool ok;

	ok = route_map_add_match(vni, "evpn l2vni", "20", RMAP_EVENT_MATCH_ADDED) ==
		     RMAP_COMPILE_SUCCESS &&
	     route_map_add_set(vni, "evpn l2vni", "120") == RMAP_COMPILE_SUCCESS &&
	     route_map_add_match(mpls, "evpn rt2-mpls-label1", "20", RMAP_EVENT_MATCH_ADDED) ==
		     RMAP_COMPILE_SUCCESS &&
	     route_map_add_set(mpls, "evpn rt2-mpls-label1", "121") == RMAP_COMPILE_SUCCESS;
	for (i = 0; ok && i < array_size(cases); i++) {
		label_path_init(&lp, cases[i].route);
		assert(route_map_add_match(index, "evpn rt2-mpls-label1", cases[i].label1,
					   RMAP_EVENT_MATCH_ADDED) == RMAP_COMPILE_SUCCESS);
		if (route_map_apply(map, &lp.prefix, &lp.path) != RMAP_PERMITMATCH ||
		    route_map_apply(read, &lp.prefix, &lp.path) != RMAP_PERMITMATCH) {
			printf("   %s: Label1 is not %s\n", label_routes[cases[i].route].name,
			       cases[i].label1);
			ok = false;
		}
		route_map_delete_match(index, "evpn rt2-mpls-label1", cases[i].label1,
				       RMAP_EVENT_MATCH_DELETED);
		bgp_attr_extra_discard(&lp.attr);
	}
	check("bgpd: match evpn l2vni before rt2-mpls-label1 tells VXLAN from MPLS", ok);
	route_map_delete(map);
	route_map_delete(read);
}

/* the modules of bgpd that hold route-maps, with their callbacks */
/*
 * What a rule reads that changes without the route, the map or an object the
 * rule names. Four have their question, bgp_vpn_map_reads(): who changes one
 * asks the VPN policies that read it. For the others nobody asks
 * a VPN policy again, or the routes of the neighbor go and come with them.
 */
#define READS_GROUP	 (1U << 0) /* the name of the peer's group */
#define READS_LOCAL_PREF (1U << 1) /* the default local preference */
#define READS_RPKI	 (1U << 2) /* the validator */
#define READS_SELECTION	 (1U << 3) /* the selected path, its multipaths */
#define READS_METRIC	 (1U << 4) /* the metric of the next hop */
#define READS_RTT	 (1U << 5)
#define READS_RANDOM	 (1U << 6)
#define READS_INTERFACE	 (1U << 7) /* the index of a name */
#define READS_NEIGHBOR	 (1U << 8) /* addresses, AS numbers, flags */
#define READS_SCRIPT	 (1U << 9)
#define READS_ALIAS	 (1U << 10) /* the aliases of communities */
#define READS_VRF_NAME	 (1U << 11)
#define READS_ASKED	 (READS_GROUP | READS_LOCAL_PREF | READS_RPKI | READS_METRIC)

static const struct {
	bool set;
	const char *rule;
	const char *arg;
	unsigned int reads;
	/* where bgp_vpn_map_reads() says yes and the rule does not come to it */
	unsigned int too_often;
} reads_rows[] = {
	{ false, "peer", "GOLD", READS_GROUP | READS_NEIGHBOR },
	{ false, "peer", "192.0.2.1", READS_NEIGHBOR, READS_GROUP },
	{ false, "peer", "local", 0, READS_GROUP },
	{ false, "src-peer", "GOLD", READS_GROUP | READS_NEIGHBOR },
	{ false, "src-peer", "192.0.2.1", READS_NEIGHBOR, READS_GROUP },
	{ false, "alias", "A", READS_ALIAS },
	{ false, "local-preference", "100", 0 },
	{ false, "script", "S", READS_SCRIPT },
	{ false, "ip address", "L", 0 },
	{ false, "ip next-hop", "L", 0 },
	{ false, "ip route-source", "L", READS_NEIGHBOR },
	{ false, "ip address prefix-list", "L", 0 },
	{ false, "ip next-hop prefix-list", "L", 0 },
	{ false, "ip next-hop type", "blackhole", 0 },
	{ false, "ip next-hop address", "192.0.2.1", 0 },
	{ false, "ip route-source prefix-list", "L", READS_NEIGHBOR },
	{ false, "ipv6 address", "L", 0 },
	{ false, "ipv6 next-hop", "L", 0 },
	{ false, "ipv6 next-hop address", "2001:db8::1", 0 },
	{ false, "ipv6 next-hop prefix-list", "L", 0 },
	{ false, "ipv6 address prefix-list", "L", 0 },
	{ false, "ipv6 next-hop type", "blackhole", 0 },
	{ false, "source-protocol", "bgp", 0 },
	{ false, "as-path", "L", 0 },
	{ false, "as-path-count", "3", 0 },
	{ false, "community", "L", 0 },
	{ false, "large-community", "L", 0 },
	{ false, "extcommunity", "L", 0 },
	{ false, "community-limit", "3", 0 },
	{ false, "extcommunity-limit", "3", 0 },
	{ false, "metric", "10", 0 },
	{ false, "origin", "igp", 0 },
	{ false, "probability", "50", READS_RANDOM },
	{ false, "interface", "eth0", READS_INTERFACE },
	{ false, "tag", "10", 0 },
	{ false, "mac address", "L", 0 },
	{ false, "evpn vni", "10", 0 },
	{ false, "evpn l2vni", "10", 0 },
	{ false, "evpn l3vni", "10", 0 },
	{ false, "evpn rt2-mpls-label1", "10", 0 },
	{ false, "evpn rt2-mpls-label2", "10", 0 },
	{ false, "evpn rt5-mpls-label", "10", 0 },
	{ false, "evpn route-type", "prefix", 0 },
	{ false, "evpn rd", "65001:1", 0 },
	{ false, "evpn default-route", NULL, 0 },
	{ false, "source-vrf", "RED", READS_VRF_NAME },
	/* what a neighbor sent, no question to the validator */
	{ false, "rpki-extcommunity", "valid", 0 },
	{ false, "vpn dataplane", "mpls", 0 },
	{ false, "rpki", "invalid", READS_RPKI },
	{ false, "aspa", "invalid", READS_RPKI },

	{ true, "local-preference", "100", 0 },
	{ true, "local-preference", "+10", READS_LOCAL_PREF },
	{ true, "local-preference", "-10", READS_LOCAL_PREF },
	{ true, "local-preference", "rtt", READS_RTT },
	{ true, "local-preference", "+rtt", READS_RTT | READS_LOCAL_PREF },
	{ true, "local-preference", "-rtt", READS_RTT | READS_LOCAL_PREF },
	{ true, "local-preference", "igp", READS_METRIC },
	{ true, "local-preference", "+igp", READS_METRIC | READS_LOCAL_PREF },
	{ true, "local-preference", "-aigp", READS_LOCAL_PREF },
	{ true, "weight", "10", 0 },
	{ true, "weight", "+rtt", READS_RTT },
	{ true, "weight", "igp", READS_METRIC },
	{ true, "metric", "10", 0 },
	{ true, "metric", "+10", 0 },
	{ true, "metric", "-10", 0 },
	{ true, "metric", "rtt", READS_RTT },
	{ true, "metric", "igp", READS_METRIC },
	{ true, "metric", "aigp", 0 },
	{ true, "distance", "10", 0 },
	{ true, "aigp-metric", "10", 0 },
	{ true, "aigp-metric", "igp-metric", READS_METRIC },
	{ true, "evpn gateway-ip ipv4", "192.0.2.1", 0 },
	{ true, "evpn gateway-ip ipv6", "2001:db8::1", 0 },
	{ true, "extcommunity evpn rmac", "00:00:5e:00:53:01", 0 },
	{ true, "evpn l2vni", "10", 0 },
	{ true, "evpn l3vni", "10", 0 },
	{ true, "evpn rt2-mpls-label1", "10", 0 },
	{ true, "evpn rt2-mpls-label2", "10", 0 },
	{ true, "evpn rt5-mpls-label", "10", 0 },
	{ true, "table", "10", 0 },
	{ true, "sr-te color", "10", 0 },
	{ true, "ip next-hop", "192.0.2.1", 0 },
	{ true, "ip next-hop", "peer-address", READS_NEIGHBOR },
	{ true, "ip next-hop", "unchanged", 0 },
	{ true, "label-index", "10", 0 },
	{ true, "as-path prepend", "65001", 0 },
	{ true, "as-path exclude", "65001", READS_NEIGHBOR },
	{ true, "as-path replace", "65001", READS_NEIGHBOR },
	{ true, "origin", "igp", 0 },
	{ true, "atomic-aggregate", NULL, 0 },
	{ true, "aggregator as", "65001 192.0.2.1", 0 },
	{ true, "community", "65001:1", 0 },
	{ true, "comm-list-delete", "L delete", 0 },
	{ true, "comm-list-add", "L add", 0 },
	{ true, "comm-list-replace", "L replace", 0 },
	{ true, "extended-comm-list", "L delete", 0 },
	{ true, "large-community", "65001:1:1", 0 },
	{ true, "large-comm-list", "L delete", 0 },
	{ true, "ipv4 vpn next-hop", "192.0.2.1", 0 },
	{ true, "ipv6 vpn next-hop", "2001:db8::1", 0 },
	{ true, "originator-id", "192.0.2.1", 0 },
	{ true, "extcommunity rt", "65001:1", 0 },
	{ true, "extcommunity nt", "192.0.2.1:0", 0 },
	{ true, "extcommunity soo", "65001:1", 0 },
	{ true, "extcommunity color", "10", 0 },
	{ true, "extcommunity", "none", 0 },
	{ true, "extcommunity bandwidth", "100", READS_NEIGHBOR },
	{ true, "extcommunity bandwidth", "cumulative", READS_NEIGHBOR | READS_SELECTION },
	{ true, "extcommunity bandwidth", "num-multipaths", READS_NEIGHBOR | READS_SELECTION },
	{ true, "tag", "10", 0 },
	{ true, "l3vpn next-hop encapsulation", "gre", 0 },
	{ true, "ipv6 next-hop global", "2001:db8::1", 0 },
	{ true, "ipv6 next-hop prefer-global", NULL, 0 },
	{ true, "ipv6 next-hop local", "fe80::1", 0 },
	{ true, "ipv6 next-hop peer-address", NULL, READS_NEIGHBOR },
};

static const struct {
	enum bgp_vpn_map_input input;
	unsigned int bit;
} reads_inputs[] = {
	{ BGP_VPN_MAP_PEER_GROUP, READS_GROUP },
	{ BGP_VPN_MAP_LOCAL_PREF, READS_LOCAL_PREF },
	{ BGP_VPN_MAP_RPKI, READS_RPKI },
	{ BGP_VPN_MAP_IGP_METRIC, READS_METRIC },
};

static const struct route_map_rule_cmd stub_aspa_cmd = {
	"aspa",
	stub_match,
	stub_compile,
	stub_free,
};

struct reads_walk {
	bool set;
	bool ok;
	unsigned int rules;
};

static void reads_rule_has_row(const struct route_map_rule_cmd *cmd, void *arg)
{
	struct reads_walk *walk = arg;
	size_t r;

	walk->rules++;
	for (r = 0; r < array_size(reads_rows); r++)
		if (reads_rows[r].set == walk->set && strmatch(reads_rows[r].rule, cmd->str))
			return;
	printf("   %s %s: nobody said what it reads\n", walk->set ? "set" : "match", cmd->str);
	walk->ok = false;
}

/* What bgp_vpn_map_reads() says of map, as READS_ bits. */
static unsigned int map_reads(const struct route_map *map)
{
	unsigned int said = 0;
	size_t i;

	for (i = 0; i < array_size(reads_inputs); i++)
		if (bgp_vpn_map_reads(map, reads_inputs[i].input))
			said |= reads_inputs[i].bit;
	return said;
}

static bool reads_rule_add(struct route_map_index *entry, size_t r)
{
	enum rmap_compile_rets ret;

	if (reads_rows[r].set)
		ret = route_map_add_set(entry, reads_rows[r].rule, reads_rows[r].arg);
	else
		ret = route_map_add_match(entry, reads_rows[r].rule, reads_rows[r].arg,
					  RMAP_EVENT_MATCH_ADDED);
	if (ret != RMAP_COMPILE_SUCCESS)
		printf("   %s %s %s: not taken (%d)\n", reads_rows[r].set ? "set" : "match",
		       reads_rows[r].rule, reads_rows[r].arg ? reads_rows[r].arg : "", ret);
	return ret == RMAP_COMPILE_SUCCESS;
}

/* The rule of row r in a map of two entries, in the one numbered place. */
static bool reads_row_in_place(size_t r, unsigned int place)
{
	unsigned int want = (reads_rows[r].reads | reads_rows[r].too_often) & READS_ASKED, said;
	struct route_map *map = route_map_get("READS");
	bool ok = true;
	int seq;

	for (seq = 10; seq <= 30; seq += 10) {
		struct route_map_index *entry = route_map_index_get(map, RMAP_PERMIT, seq);

		if ((unsigned int)seq == place)
			ok = reads_rule_add(entry, r);
	}
	said = map_reads(map);
	if (ok && said != want) {
		printf("   %s %s %s in entry %u: said %#x, want %#x\n",
		       reads_rows[r].set ? "set" : "match", reads_rows[r].rule,
		       reads_rows[r].arg ? reads_rows[r].arg : "", place, said, want);
		ok = false;
	}
	route_map_delete(map);
	return ok;
}

static void vpn_map_reads_cases(void)
{
	struct reads_walk match = { .set = false, .ok = true }, set = { .set = true, .ok = true };
	struct route_map_index *entry;
	unsigned int rows = 0, place;
	struct route_map *map;
	bool ok = true;
	size_t r;

	/* bgp_rpki.c is a module: runtime_cases() installed the stand-in of its other rule */
	route_map_install_match(&stub_aspa_cmd);
	printf("   optional rules: rpki stand-in, aspa stand-in, script %s\n",
	       route_map_rule_cmd_find(false, "script") ? "built" : "not built");

	route_map_rule_cmd_walk(false, reads_rule_has_row, &match);
	route_map_rule_cmd_walk(true, reads_rule_has_row, &set);
	printf("   %u match rules, %u set rules\n", match.rules, set.rules);
	check("bgpd: every rule says what it reads beside the route",
	      match.ok && set.ok && match.rules && set.rules);

	for (r = 0; r < array_size(reads_rows); r++) {
		if (!route_map_rule_cmd_find(reads_rows[r].set, reads_rows[r].rule)) {
			printf("   %s %s: not installed\n", reads_rows[r].set ? "set" : "match",
			       reads_rows[r].rule);
			ok &= strmatch(reads_rows[r].rule, "script");
			continue;
		}
		rows++;
		for (place = 10; place <= 30; place += 10)
			ok &= reads_row_in_place(r, place);
	}
	printf("   %u rows in 3 places\n", rows);
	check("bgpd: a VPN policy's map is found to read what a rule of it reads", ok);

	check("bgpd: no map and an empty map read nothing",
	      map_reads(NULL) == 0 && map_reads(route_map_get("READS")) == 0);
	map = route_map_get("READS");
	entry = route_map_index_get(map, RMAP_PERMIT, 10);
	ok = map_reads(map) == 0;
	entry = route_map_index_get(map, RMAP_PERMIT, 20);
	entry->nextrm = XSTRDUP(MTYPE_ROUTE_MAP_NAME, "CALLED");
	ok &= map_reads(map) == READS_ASKED;
	check("bgpd: a map that calls another reads everything", ok);
	route_map_delete(map);
}

/* The answer of a match about an IPv4 or IPv6 route, or the EVPN type 5 route of it. */
static enum route_map_cmd_result_t answer_about(const char *rule, const char *arg,
						const char *text, bool type5, struct label_path *lp)
{
	struct prefix prefix;

	assert(str2prefix(text, &prefix));
	if (type5) {
		struct prefix_evpn *evp = (struct prefix_evpn *)&lp->prefix;

		evp->family = AF_EVPN;
		evp->prefixlen = EVPN_ROUTE_PREFIXLEN;
		evp->prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
		evp->prefix.prefix_addr.ip_prefix_length = prefix.prefixlen;
		if (prefix.family == AF_INET) {
			evp->prefix.prefix_addr.ip.ipa_type = IPADDR_V4;
			evp->prefix.prefix_addr.ip.ipaddr_v4 = prefix.u.prefix4;
		} else {
			evp->prefix.prefix_addr.ip.ipa_type = IPADDR_V6;
			evp->prefix.prefix_addr.ip.ipaddr_v6 = prefix.u.prefix6;
		}
	} else {
		lp->prefix = prefix;
	}
	return clause_answer(rule, arg, &lp->prefix, &lp->path);
}

static void other_family_cases(void)
{
	static const struct {
		const char *rule, *arg, *route;
		bool type5;
		bool matched;
	} cases[] = {
		{ "ip address prefix-list", "FOUR", FAMILY_ROUTE4, true, true },
		{ "ip address prefix-list", "FOUR", FAMILY_ROUTE6, true, false },
		{ "ip address prefix-list", "EMPTY", FAMILY_ROUTE4, true, false },
		{ "ip address prefix-list", "EMPTY", FAMILY_ROUTE6, true, false },
		{ "ipv6 address prefix-list", "SIX", FAMILY_ROUTE6, true, true },
		{ "ipv6 address prefix-list", "EMPTY", FAMILY_ROUTE4, true, false },
		{ "ip next-hop prefix-list", "EMPTY", FAMILY_ROUTE4, false, false },
		{ "ipv6 next-hop prefix-list", "EMPTY", FAMILY_ROUTE6, false, false },
		/* the first octet of these reads as the type of an EVPN route */
		{ "evpn route-type", "prefix", "5.1.0.0/16", false, false },
		{ "evpn route-type", "macip", "2.1.0.0/16", false, false },
		{ "mac address", "MACS", "2.1.0.0/16", false, false },
		{ "evpn default-route", "", "5.0.0.0/8", false, false },
	};
	struct filter *any = filter_new();
	unsigned int i, wrong;
	struct label_path lp;
	bool matched;

	family_lists();
	any->type = FILTER_PERMIT;
	any->seq = 5;
	any->u.zfilter.prefix.family = AF_ETHERNET;
	policy_object_edit(&access_list_get(AFI_L2VPN, "MACS")->obj, NULL, any);

	label_path_init(&lp, UNICAST);
	wrong = family_check(&lp.path);
	for (i = 0; i < array_size(cases); i++) {
		label_path_init(&lp, UNICAST);
		matched = answer_about(cases[i].rule, cases[i].arg, cases[i].route, cases[i].type5,
				       &lp) == RMAP_MATCH;
		if (matched == cases[i].matched)
			continue;
		printf("   match %s %s, type 5 %d: %d on %s\n", cases[i].rule, cases[i].arg,
		       cases[i].type5, matched, cases[i].route);
		wrong++;
	}
	check("bgpd: a match of the other family is false, one with an empty list too", !wrong);
}

/*
 * match evpn vni is false on a route outside of EVPN, also where the route
 * was imported from EVPN with its VNI or its first octet reads as a route
 * type. It ignores the EVPN routes that carry no VNI.
 */
static void vni_family_cases(void)
{
	static const struct {
		const char *route;
		bool vxlan;
	} cases[] = {
		{ "10.1.0.0/16", false },
		{ "10.1.0.0/16", true },
		{ "5.1.0.0/16", true },
		{ "2001:db8::/32", true },
	};
	struct label_path lp;
	unsigned int i;
	bool ok = true;

	for (i = 0; i < array_size(cases); i++) {
		label_path_init(&lp, UNICAST);
		if (cases[i].vxlan) {
			lp.attr.encap_tunneltype = BGP_ENCAP_TYPE_VXLAN;
			lp.labels.label[0] = label_coded(true, 20);
		}
		if (answer_about("evpn vni", "20", cases[i].route, false, &lp) != RMAP_NOMATCH) {
			printf("   not false on %s, VXLAN %d\n", cases[i].route, cases[i].vxlan);
			ok = false;
		}
	}
	check("bgpd: match evpn vni is false on a route outside of EVPN", ok);

	label_path_init(&lp, RT3_VXLAN);
	ok = clause_answer("evpn vni", "20", &lp.prefix, &lp.path) == RMAP_NOOP;
	((struct prefix_evpn *)&lp.prefix)->prefix.route_type = BGP_EVPN_ES_ROUTE;
	ok &= clause_answer("evpn vni", "20", &lp.prefix, &lp.path) == RMAP_NOOP;
	check("bgpd: match evpn vni ignores an EVPN route without a VNI", ok);
}

/*
 * The same through a map: whether an entry takes a route that its prefix list
 * has, and what is left where the VNI is all that each entry asks for.
 */
static void vni_map_cases(void)
{
	static const struct {
		const char *name;
		/* of the first entry. The second one is a permit */
		enum route_map_type first;
		bool listed;
		/* the VNI of the second entry, NULL: it takes all routes, "": there is none */
		const char *second;
		route_map_result_t ipv4, type3;
	} cases[] = {
		{ "permit the list and VNI 100", RMAP_PERMIT, true, "", RMAP_DENYMATCH,
		  RMAP_DENYMATCH },
		{ "deny the list and VNI 100, permit", RMAP_DENY, true, NULL, RMAP_PERMITMATCH,
		  RMAP_PERMITMATCH },
		{ "permit VNI 100", RMAP_PERMIT, false, "", RMAP_DENYMATCH, RMAP_PERMITMATCH },
		{ "permit VNI 100, permit VNI 200", RMAP_PERMIT, false, "200", RMAP_DENYMATCH,
		  RMAP_PERMITMATCH },
	};
	struct route_map_index *entry;
	struct route_map *map;
	struct label_path lp;
	unsigned int i;
	bool four = true, three = true;

	for (i = 0; i < array_size(cases); i++) {
		map = route_map_get("VNI-MAP");
		entry = route_map_index_get(map, cases[i].first, 10);
		assert(!cases[i].listed ||
		       route_map_add_match(entry, "ip address prefix-list", "FOUR",
					   RMAP_EVENT_PLIST_ADDED) == RMAP_COMPILE_SUCCESS);
		assert(route_map_add_match(entry, "evpn vni", "100", RMAP_EVENT_MATCH_ADDED) ==
		       RMAP_COMPILE_SUCCESS);
		if (!cases[i].second || *cases[i].second)
			entry = route_map_index_get(map, RMAP_PERMIT, 20);
		if (cases[i].second && *cases[i].second)
			assert(route_map_add_match(entry, "evpn vni", cases[i].second,
						   RMAP_EVENT_MATCH_ADDED) == RMAP_COMPILE_SUCCESS);

		label_path_init(&lp, UNICAST);
		assert(str2prefix(FAMILY_ROUTE4, &lp.prefix));
		if (route_map_apply(map, &lp.prefix, &lp.path) != cases[i].ipv4) {
			printf("   %s: the wrong answer on an IPv4 route\n", cases[i].name);
			four = false;
		}
		label_path_init(&lp, RT3_VXLAN);
		if (route_map_apply(map, &lp.prefix, &lp.path) != cases[i].type3) {
			printf("   %s: the wrong answer on a type 3 route\n", cases[i].name);
			three = false;
		}
		route_map_delete(map);
	}
	check("bgpd: an entry with evpn vni does not take a route outside of EVPN", four);
	check("bgpd: entries with evpn vni alone skip a type 3 route", three);
}

/* A match that has nothing to compare is false, no answer of its own. */
static void nothing_to_compare_cases(void)
{
	static const struct {
		int master, style;
		const char *rule;
	} lists[] = {
		{ COMMUNITY_LIST_MASTER, COMMUNITY_LIST_EXPANDED, "community" },
		{ LARGE_COMMUNITY_LIST_MASTER, LARGE_COMMUNITY_LIST_EXPANDED, "large-community" },
		{ EXTCOMMUNITY_LIST_MASTER, EXTCOMMUNITY_LIST_EXPANDED, "extcommunity" },
	};
	struct community_list_value value;
	struct label_path lp;
	bool ok = true;
	unsigned int i;

	for (i = 0; i < array_size(lists); i++) {
		value = (struct community_list_value){
			.seq = 5,
			.direct = COMMUNITY_PERMIT,
			.regex = ".*",
		};
		community_list_replace(lists[i].master, "ALL", lists[i].style, &value, 1);
		label_path_init(&lp, UNICAST);
		if (answer_about(lists[i].rule, "ALL any", FAMILY_ROUTE4, false, &lp) !=
		    RMAP_NOMATCH) {
			printf("   match %s ALL any: not false\n", lists[i].rule);
			ok = false;
		}
	}
	check("bgpd: match any of a community list is false without a community", ok);

	label_path_init(&lp, UNICAST);
	check("bgpd: match vpn dataplane is false on a unicast route",
	      answer_about("vpn dataplane", "mpls", FAMILY_ROUTE4, false, &lp) == RMAP_NOMATCH);
}

/* match evpn rd takes the text the model gives, with the type in front or without */
static void rd_cases(void)
{
	static const struct {
		const char *text;
		uint8_t val[RD_BYTES];
	} rds[] = {
		{ "65001:100", { 0, 0, 0xfd, 0xe9, 0, 0, 0, 100 } },
		{ "0:65001:100", { 0, 0, 0xfd, 0xe9, 0, 0, 0, 100 } },
		{ "0:0:4294967295", { 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff } },
		{ "192.0.2.1:100", { 0, 1, 192, 0, 2, 1, 0, 100 } },
		{ "1:192.0.2.1:100", { 0, 1, 192, 0, 2, 1, 0, 100 } },
		{ "4200000000:100", { 0, 2, 0xfa, 0x56, 0xea, 0, 0, 100 } },
		{ "2:4200000000:100", { 0, 2, 0xfa, 0x56, 0xea, 0, 0, 100 } },
		/* an AS of two bytes in a field of four */
		{ "2:100:5", { 0, 2, 0, 0, 0, 100, 0, 5 } },
		/* the largest number of each type */
		{ "65535:4294967295", { 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } },
		{ "255.255.255.255:65535", { 0, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } },
		{ "4294967295:65535", { 0, 2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } },
		{ "65535.65535:65535", { 0, 2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } },
	};
	static const char *const refused[] = { "0:4200000000:1", "0:192.0.2.1:1", "1:65001:1",
					       "3:65001:1",	 "0:65001:",	  "65001",
					       "0:65001:1x" };
	/* a type that is no number, and other text around the parts */
	static const char *const no_text[] = { "junk:65000:50", ":65000:50",   "0x:65000:50",
					       "00:65000:50",	"-0:65000:50", "0:65000:50:1",
					       "junk:50",	":50",	       "65000:-1",
					       "65000: 1",	"65000x:1" };
	static const struct {
		const char *what;
		const char *text[4];
	} too_large[] = {
		{ "type 0",
		  { "65000:4294967296", "0:65000:4294967296", "0:65536:1",
		    "65000:18446744073709551617" } },
		{ "type 1",
		  { "192.0.2.1:65536", "1:192.0.2.1:65536", "192.0.2.256:1", "192.0.2:1" } },
		{ "type 2",
		  { "65536:65536", "2:65000:65536", "2:4294967296:1", "1.10:4294967295" } },
	};
	const struct routemap_clause *row = routemap_clause_by_value("frr-bgp-route-map:evpn-rd");
	char errmsg[BUFSIZ], what[128];
	struct prefix_rd rd;
	unsigned int i, j;
	bool ok = true;

	for (i = 0; i < array_size(rds); i++) {
		memset(&rd, 0, sizeof(rd));
		if (str2prefix_rd(rds[i].text, &rd) && !memcmp(rd.val, rds[i].val, RD_BYTES))
			continue;
		printf("   %s is read as %u %u.%u.%u.%u.%u.%u\n", rds[i].text, rd.val[1],
		       rd.val[2], rd.val[3], rd.val[4], rd.val[5], rd.val[6], rd.val[7]);
		ok = false;
	}
	check("bgpd: a route distinguisher with its type in front is read whole", ok);
	ok = true;
	for (i = 0; i < array_size(refused); i++)
		if (str2prefix_rd(refused[i], &rd)) {
			printf("   %s is taken\n", refused[i]);
			ok = false;
		}
	check("bgpd: a route distinguisher that does not fit its type is refused", ok);
	ok = true;
	for (i = 0; i < array_size(no_text); i++)
		if (str2prefix_rd(no_text[i], &rd)) {
			printf("   %s is taken\n", no_text[i]);
			ok = false;
		}
	check("bgpd: a text that is no route distinguisher is refused", ok);
	for (i = 0; i < array_size(too_large); i++) {
		ok = true;
		for (j = 0; j < array_size(too_large[i].text); j++)
			if (str2prefix_rd(too_large[i].text[j], &rd)) {
				printf("   %s is taken\n", too_large[i].text[j]);
				ok = false;
			}
		snprintfrr(what, sizeof(what),
			   "bgpd: a route distinguisher of %s with a number out of its range is refused",
			   too_large[i].what);
		check(what, ok);
	}

	/* the type of the model takes both, bgpd has no eight bytes for them */
	ok = validate_operand(row, "route-distinguisher", "1.10:65535", errmsg, sizeof(errmsg)) ==
	     NB_OK;
	for (i = 0; i < 2; i++)
		if (validate_operand(row, "route-distinguisher",
				     i ? "1.10:65536" : "6:00:11:22:33:44:55", errmsg,
				     sizeof(errmsg)) == NB_OK ||
		    !strstr(errmsg, "route distinguisher")) {
			printf("   the commit says: %s\n", errmsg);
			ok = false;
		}
	check("bgpd: a commit with a route distinguisher that bgpd cannot read is refused", ok);
}

/* Whether an entry that matches the alias sees what the entry in front of it sets. */
static bool alias_of_set(const char *name, const char *set, const char *value)
{
	struct route_map *map = route_map_get(name);
	struct route_map_index *sets = route_map_index_get(map, RMAP_PERMIT, 10);
	struct route_map_index *matches = route_map_index_get(map, RMAP_PERMIT, 20);
	struct lcommunity *lcom;
	struct community *com;
	struct label_path lp;

	sets->exitpolicy = RMAP_NEXT;
	assert(route_map_add_set(sets, set, value) == RMAP_COMPILE_SUCCESS);
	assert(route_map_add_match(matches, "alias", "made", RMAP_EVENT_MATCH_ADDED) ==
	       RMAP_COMPILE_SUCCESS);
	assert(route_map_add_set(matches, "metric", "7") == RMAP_COMPILE_SUCCESS);

	label_path_init(&lp, UNICAST);
	route_map_apply(map, &lp.prefix, &lp.path);
	com = bgp_attr_get_community(&lp.attr);
	lcom = bgp_attr_get_lcommunity(&lp.attr);
	community_free(&com);
	lcommunity_free(&lcom);
	route_map_delete(map);
	return lp.attr.med == 7;
}

/* match alias reads the aliases, not the communities that have none */
static void alias_cases(void)
{
	static const struct community_alias_value made = { "made", "65001:1" };
	static const struct community_alias_value made_large = { "made", "65001:1:1" };
	struct community *com;
	struct label_path lp;

	bgp_community_alias_init();
	com = community_intern(community_str2com("65001:1 65001:2"));
	label_path_init(&lp, UNICAST);
	bgp_attr_set_community(&lp.attr, com);

	check("bgpd: match alias is false for the text of a community without an alias",
	      answer_about("alias", "65001:2", FAMILY_ROUTE4, false, &lp) == RMAP_NOMATCH);
	bgp_community_aliases_replace(&made, 1);
	check("bgpd: match alias takes the alias of a community",
	      answer_about("alias", "made", FAMILY_ROUTE4, false, &lp) == RMAP_MATCH);
	check("bgpd: match alias is false for the text of a community that has an alias",
	      answer_about("alias", "65001:1", FAMILY_ROUTE4, false, &lp) == RMAP_NOMATCH);
	check("bgpd: match alias takes the alias of a community that an entry before it sets",
	      alias_of_set("ALIAS-SET", "community", "65001:1"));
	bgp_community_aliases_replace(&made_large, 1);
	check("bgpd: match alias takes the alias of a large community that an entry before it sets",
	      alias_of_set("ALIAS-SET-LARGE", "large-community", "65001:1:1"));
	bgp_community_alias_finish();
	community_unintern(&com);
}

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,
	&frr_route_map_info,
	&frr_bgp_route_map_info,
	/* frr-bgp: bgpd reads its profile defaults from it */
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

int main(void)
{
	struct route_map_index *rmi;
	struct route_map *map;

	/* what was printed stays when a sanitizer ends the program */
	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	cmd_init(1);
	cmd_hostname_set("test");
	master = event_master_create("test bgp routemap clauses");
	/* the order of frr_init: nb_init installs its debugs into debug_init's list */
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_attr_init();
	bgp_route_map_init();

	check("bgpd: every row of bgpd has its rule",
	      routemap_clauses_check_rows(ROUTEMAP_DAEMON_BGPD, print_finding, NULL) == 0);
	check("bgpd: every rule bgpd installs is the rule of a row of bgpd",
	      routemap_clauses_check_rules(ROUTEMAP_DAEMON_BGPD, print_finding, NULL) == 0);

	map = route_map_get("RM");
	rmi = route_map_index_get(map, RMAP_PERMIT, 10);
	dependency_cases(rmi);
	match_event_cases();
	runtime_cases();
	boolean_operand_cases();
	gateway_ip_cases();
	gateway_ip_router_mac_cases();
	label_match_cases();
	label_set_cases();
	label_set_elsewhere_case();
	label_encapsulation_case();
	vpn_map_reads_cases();
	other_family_cases();
	nothing_to_compare_cases();
	vni_family_cases();
	vni_map_cases();
	alias_cases();
	rd_cases();
	check("bgpd: the values that each rule takes are those of the list, and the table says so",
	      routemap_takers_check(ROUTEMAP_DAEMON_BGPD));

	printf("end.\n");
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed;
}
