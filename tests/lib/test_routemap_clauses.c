// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The inventory of the route-map clauses (lib/routemap_clauses.[ch]) on the real
 * schema, and the open questions that a run settles:
 * - every match and set identity of frr-route-map and of the five modules
 *   that augment it has exactly one row, of its kind, and every row is
 *   such an identity;
 * - every row says its rule and daemons, the kind and type of the object
 *   it names, and a hook exactly where the library hands it over; every
 *   lookup has a defined answer;
 * - a backend that has frr-route-map but not the module of a
 *   condition's identity, given an entry keyed by that identity (as
 *   lib/mgmt_be_client.c hands it each edit of mgmtd's transaction);
 * - libyang with a leafref and a must inside a when-case of a list
 *   keyed by an identity;
 * - the operands of every row are the leaves of its case in the
 *   schema; the rank of every set row; the two pairs of rows
 *   that share a rule; the contexts that honour each row; the
 *   readers and the processes are whole (their places are checked
 *   against the sources by tests/lib/test_routemap_clauses.py).
 *
 * With the argument "rows" the program prints the rows and nothing else,
 * for the check against the sources of the daemons
 * (tests/lib/test_routemap_clauses.py).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "routemap.h"
#include "routemap_clauses.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* the policy modules as mgmtd loads them, without callbacks */
static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_cli_info,
	&frr_route_map_cli_info,
};

/* frr-route-map and the modules that augment it with clauses */
static const char *const clause_modules[] = {
	"frr-route-map",       "frr-bgp-route-map", "frr-ospf-route-map",
	"frr-ospf6-route-map", "frr-pim-route-map", "frr-zebra-route-map",
};

/* The stem of the function that registers each hook (route_map_<stem>_hook()). */
static const char *const hook_stems[ROUTEMAP_HOOK_END] = {
	[ROUTEMAP_HOOK_NONE] = "-",
	[ROUTEMAP_HOOK_MATCH_INTERFACE] = "match_interface",
	[ROUTEMAP_HOOK_MATCH_IP_ADDRESS] = "match_ip_address",
	[ROUTEMAP_HOOK_MATCH_IP_ADDRESS_PREFIX_LIST] = "match_ip_address_prefix_list",
	[ROUTEMAP_HOOK_MATCH_IP_NEXT_HOP] = "match_ip_next_hop",
	[ROUTEMAP_HOOK_MATCH_IP_NEXT_HOP_PREFIX_LIST] = "match_ip_next_hop_prefix_list",
	[ROUTEMAP_HOOK_MATCH_IP_NEXT_HOP_TYPE] = "match_ip_next_hop_type",
	[ROUTEMAP_HOOK_MATCH_IPV6_ADDRESS] = "match_ipv6_address",
	[ROUTEMAP_HOOK_MATCH_IPV6_ADDRESS_PREFIX_LIST] = "match_ipv6_address_prefix_list",
	[ROUTEMAP_HOOK_MATCH_IPV6_NEXT_HOP] = "match_ipv6_next_hop",
	[ROUTEMAP_HOOK_MATCH_IPV6_NEXT_HOP_PREFIX_LIST] = "match_ipv6_next_hop_prefix_list",
	[ROUTEMAP_HOOK_MATCH_IPV6_NEXT_HOP_TYPE] = "match_ipv6_next_hop_type",
	[ROUTEMAP_HOOK_MATCH_METRIC] = "match_metric",
	[ROUTEMAP_HOOK_MATCH_TAG] = "match_tag",
	[ROUTEMAP_HOOK_SET_IP_NEXTHOP] = "set_ip_nexthop",
	[ROUTEMAP_HOOK_SET_IPV6_NEXTHOP_LOCAL] = "set_ipv6_nexthop_local",
	[ROUTEMAP_HOOK_SET_METRIC] = "set_metric",
	[ROUTEMAP_HOOK_SET_MIN_METRIC] = "set_min_metric",
	[ROUTEMAP_HOOK_SET_MAX_METRIC] = "set_max_metric",
	[ROUTEMAP_HOOK_SET_TAG] = "set_tag",
	[ROUTEMAP_HOOK_SET_SRTE_COLOR] = "set_srte_color",
};

/* clang-format off */
/*
 * The shape of the route-map schema in small: an identity-keyed list, a
 * container with a choice whose cases have a when on the key, a leafref to
 * a list keyed by type and name and a must that picks the type.
 */
static const char clause_refs_module[] =
	"module frr-test-clause-refs {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-clause-refs\";\n"
	"  prefix t;\n"
	"  identity kind;\n"
	"  identity by-list {\n"
	"    base kind;\n"
	"  }\n"
	"  identity by-value {\n"
	"    base kind;\n"
	"  }\n"
	"  container top {\n"
	"    list target {\n"
	"      key \"type name\";\n"
	"      leaf type {\n"
	"        type enumeration {\n"
	"          enum ipv4;\n"
	"          enum ipv6;\n"
	"        }\n"
	"      }\n"
	"      leaf name {\n"
	"        type string;\n"
	"      }\n"
	"    }\n"
	"    list entry {\n"
	"      key \"condition\";\n"
	"      leaf condition {\n"
	"        type identityref {\n"
	"          base kind;\n"
	"        }\n"
	"      }\n"
	"      container value {\n"
	"        choice value {\n"
	"          case list-name {\n"
	"            when \"derived-from-or-self(../condition, 't:by-list')\";\n"
	"            leaf list-name {\n"
	"              type leafref {\n"
	"                path \"/t:top/t:target/t:name\";\n"
	"              }\n"
	"              must \"/t:top/t:target[t:type = 'ipv4'][t:name = current()]\";\n"
	"            }\n"
	"          }\n"
	"          case number {\n"
	"            when \"derived-from-or-self(../condition, 't:by-value')\";\n"
	"            leaf number {\n"
	"              type uint32;\n"
	"            }\n"
	"          }\n"
	"        }\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed clause_refs_embed = {
	.mod_name = "frr-test-clause-refs",
	.data = clause_refs_module,
	.format = LYS_IN_YANG,
};
/* clang-format on */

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

/* A finding that is due: counted by the check, not printed. */
static void count_finding(const struct routemap_clause *row, const char *finding, void *arg)
{
}

static const char *const missing_names[] = {
	[ROUTEMAP_MISSING_DENY] = "deny",
	[ROUTEMAP_MISSING_NO_POLICY] = "no-policy",
	[ROUTEMAP_MISSING_PERMIT] = "permit",
};

/*
 * The readers, the contexts and the processes, one per line, for the
 * check of the sources: "reader", file, function; "context", file,
 * function; "process", name, the today flags, the sources.
 */
static void print_others(void)
{
	const struct routemap_reader *reader;
	const struct routemap_process *proc;
	char file[128];
	const char *space;
	size_t i;

	for (i = 0; i < routemap_readers_count; i++) {
		reader = &routemap_readers[i];
		printf("reader\t%s\t%s\t%s\n", reader->file, reader->function,
		       missing_names[reader->missing]);
	}
	for (i = 0; i < ROUTEMAP_CTX_END; i++) {
		if (!routemap_contexts[i].reader)
			continue;
		space = strchr(routemap_contexts[i].reader, ' ');
		if (!space)
			continue;
		strlcpy(file, routemap_contexts[i].reader,
			MIN(sizeof(file), (size_t)(space - routemap_contexts[i].reader) + 1));
		printf("context\t%s\t%s\n", file, space + 1);
	}
	for (i = 0; i < routemap_processes_count; i++) {
		proc = &routemap_processes[i];
		printf("process\t%s\t%s%s%s\t%s\n", proc->name,
		       CHECK_FLAG(proc->flags, ROUTEMAP_PROC_LISTS_TODAY) ? "lists," : "",
		       CHECK_FLAG(proc->flags, ROUTEMAP_PROC_FILTER_INFO_TODAY) ? "filter-info,"
										: "",
		       CHECK_FLAG(proc->flags, ROUTEMAP_PROC_RMAP_INFO_TODAY) ? "rmap-info," : "",
		       proc->sources);
	}
}

/* The rows, one per line, tab between the fields, for the check of the sources. */
static void print_rows(void)
{
	const struct routemap_clause *row;
	unsigned int bit;
	size_t i;

	for (i = 0; i < routemap_clauses_count; i++) {
		row = &routemap_clauses[i];
		printf("row\t%s\t%s\t%s\t%s\t", row->module, row->identity,
		       row->kind == ROUTEMAP_CLAUSE_SET ? "set" : "match", row->rule);
		for (bit = 1; bit < ROUTEMAP_DAEMON_END; bit <<= 1)
			if (CHECK_FLAG(row->daemons, bit))
				printf("%s,", routemap_daemon_name(bit));
		printf("\t%s\t%s\n", row->hook < ROUTEMAP_HOOK_END ? hook_stems[row->hook] : "?",
		       CHECK_FLAG(row->flags,
				  ROUTEMAP_CLAUSE_F_MODULE | ROUTEMAP_CLAUSE_F_SCRIPTING)
			       ? "optional"
			       : "always");
	}
	print_others();
}

/* What a backend does with an edit. */
enum backend_edit {
	BACKEND_REFUSES, /* the edit fails: the backend fails mgmtd's transaction */
	BACKEND_DROPS,	 /* the edit succeeds and the candidate does not have the entry */
	BACKEND_TAKES,	 /* the candidate has the entry */
};

/*
 * What a backend whose schema has frr-route-map, and so every module
 * that augments it (nb_init()), does with the edit that creates an entry keyed by
 * it, as lib/mgmt_be_client.c makes it (in_backend true).
 */
static enum backend_edit edit_in_backend(const char *condition)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	enum nb_change_result result;
	enum backend_edit what;
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath),
		   "/frr-route-map:lib/route-map[name='M']/entry[sequence='10']/match-condition[condition=%pSX]",
		   condition);
	result = nb_candidate_edit_config_change(candidate, NB_OP_CREATE, xpath, NULL, true);
	if (result != NB_CHANGE_OK)
		what = BACKEND_REFUSES;
	else if (yang_dnode_exists(candidate->dnode, xpath))
		what = BACKEND_TAKES;
	else
		what = BACKEND_DROPS;
	printf("   %s: result %d, %s\n", condition, result,
	       what == BACKEND_REFUSES ? "refused"
	       : what == BACKEND_DROPS ? "dropped"
				       : "taken");
	nb_config_free(candidate);
	return what;
}

/*
 * The process loads frr-route-map alone, as mgmtd does: nb_init() loads every
 * module that augments it with clauses.
 */
static void augment_cases(void)
{
	bool all = true;

	for (size_t m = 0; m < array_size(clause_modules); m++)
		if (!yang_module_find(clause_modules[m])) {
			printf("   %s is not loaded\n", clause_modules[m]);
			all = false;
		}
	check("augments: a process that loads frr-route-map has every module of its clauses", all);
}

/*
 * What a commit of mgmtd says of edits on top of base (NULL: running), as
 * (operation, xpath, value) triples ending in a NULL xpath: NB_OK or the
 * error, with its text in errmsg.
 */
struct tree_edit {
	enum nb_operation op;
	const char *xpath;
	const char *value;
};

static int validate_edits(const struct nb_config *base, const struct tree_edit *edits,
			  char *errmsg, size_t errmsg_len)
{
	struct nb_config *candidate = nb_config_dup(base ? base : running_config);
	struct nb_context context = { .client = NB_CLIENT_NONE };
	int ret = NB_OK;

	errmsg[0] = '\0';
	for (; edits->xpath; edits++)
		if (nb_candidate_edit_config_change(candidate, edits->op, edits->xpath,
						    edits->value, false) != NB_CHANGE_OK) {
			snprintfrr(errmsg, errmsg_len, "the edit of %s failed", edits->xpath);
			ret = NB_ERR;
			break;
		}
	if (ret == NB_OK)
		ret = nb_candidate_validate(&context, candidate, errmsg, errmsg_len);
	printf("   %s\n", ret == NB_OK ? "taken" : errmsg);
	nb_config_free(candidate);
	return ret;
}

#define RM_ENTRY "/frr-route-map:lib/route-map[name='O']/entry[sequence='10']"
#define RM_TAG	 RM_ENTRY "/match-condition[condition='frr-route-map:match-tag']"
#define RM_LPREF RM_ENTRY "/set-action[action='frr-bgp-route-map:set-local-preference']"
#define PL_ENTRY "/frr-filter:lib/prefix-list[type='ipv4'][name='P']/entry[sequence='5']"

/* mgmtd refuses what every process that applies the policy refuses */
static void mgmtd_rule_cases(void)
{
	const struct tree_edit tag_bare[] = {
		{ NB_OP_MODIFY, RM_ENTRY "/action", "permit" },
		{ NB_OP_CREATE, RM_TAG, NULL },
		{},
	};
	const struct tree_edit tag_set[] = {
		{ NB_OP_MODIFY, RM_ENTRY "/action", "permit" },
		{ NB_OP_CREATE, RM_TAG, NULL },
		{ NB_OP_MODIFY, RM_TAG "/rmap-match-condition/tag", "5" },
		{},
	};
	const struct tree_edit lpref_set[] = {
		{ NB_OP_MODIFY, RM_ENTRY "/action", "permit" },
		{ NB_OP_CREATE, RM_LPREF, NULL },
		{ NB_OP_MODIFY, RM_LPREF "/rmap-set-action/frr-bgp-route-map:local-pref", "200" },
		{},
	};
	const struct tree_edit lpref_removed[] = {
		{ NB_OP_DESTROY, RM_LPREF "/rmap-set-action/frr-bgp-route-map:local-pref", NULL },
		{},
	};
	const struct tree_edit plist_bad[] = {
		{ NB_OP_MODIFY, PL_ENTRY "/action", "permit" },
		{ NB_OP_MODIFY, PL_ENTRY "/ipv4-prefix", "10.0.0.0/24" },
		{ NB_OP_MODIFY, PL_ENTRY "/ipv4-prefix-length-greater-or-equal", "16" },
		{},
	};
	const struct tree_edit plist_good[] = {
		{ NB_OP_MODIFY, PL_ENTRY "/action", "permit" },
		{ NB_OP_MODIFY, PL_ENTRY "/ipv4-prefix", "10.0.0.0/24" },
		{ NB_OP_MODIFY, PL_ENTRY "/ipv4-prefix-length-greater-or-equal", "28" },
		{},
	};
	struct nb_config *base;
	char errmsg[BUFSIZ];
	bool bare, set, removed;

	bare = validate_edits(NULL, tag_bare, errmsg, sizeof(errmsg)) != NB_OK &&
	       strstr(errmsg, "frr-route-map:match-tag") && strstr(errmsg, "tag");
	set = validate_edits(NULL, tag_set, errmsg, sizeof(errmsg)) == NB_OK &&
	      validate_edits(NULL, lpref_set, errmsg, sizeof(errmsg)) == NB_OK;

	/* a clause in the tree whose operand, a node of an augment, goes */
	base = nb_config_dup(running_config);
	for (const struct tree_edit *e = lpref_set; e->xpath; e++)
		nb_candidate_edit_config_change(base, e->op, e->xpath, e->value, false);
	nb_config_replace(running_config, base, true);
	removed = validate_edits(NULL, lpref_removed, errmsg, sizeof(errmsg)) != NB_OK &&
		  strstr(errmsg, "frr-bgp-route-map:set-local-preference");
	nb_config_free(base);
	base = nb_config_new(NULL);
	nb_config_replace(running_config, base, false);

	check("mgmtd: a route-map clause without its operand is refused, with it taken",
	      bare && set);
	check("mgmtd: taking away the operand of a clause, a node of an augment, is refused",
	      removed);
	check("mgmtd: a prefix-list entry whose ge is below its prefix length is refused, a good one taken",
	      validate_edits(NULL, plist_bad, errmsg, sizeof(errmsg)) != NB_OK &&
		      strstr(errmsg, "Invalid prefix range") &&
		      validate_edits(NULL, plist_good, errmsg, sizeof(errmsg)) == NB_OK);
}

/* Make running hold the tree of edits, or nothing for NULL. */
static void running_holds(const struct tree_edit *edits)
{
	struct nb_config *base = nb_config_new(NULL);

	for (; edits && edits->xpath; edits++)
		if (nb_candidate_edit_config_change(base, edits->op, edits->xpath, edits->value,
						    false) != NB_CHANGE_OK)
			printf("   the edit of %s fails\n", edits->xpath);
	nb_config_replace(running_config, base, false);
}

#define ACL_ENTRY(name, seq)                                                                      \
	"/frr-filter:lib/access-list[type='ipv4'][name='" name "']/entry[sequence='" seq "']"
#define QUOTED_ACL "/frr-filter:lib/access-list[type='ipv4'][name=\"O'Brien\"]/entry[sequence='5']"
#define QUOTED_PL  "/frr-filter:lib/prefix-list[type='ipv4'][name=\"O'Brien\"]/entry[sequence='5']"

/*
 * The checks of the lists in mgmtd: a name with a quote, entries
 * that differ in a value only one of them has, and the lists a commit
 * does not change.
 */
static void mgmtd_filter_cases(void)
{
	const struct tree_edit quoted[] = {
		{ NB_OP_MODIFY, QUOTED_ACL "/action", "permit" },
		{ NB_OP_MODIFY, QUOTED_ACL "/host", "10.0.0.1" },
		{ NB_OP_MODIFY, QUOTED_PL "/action", "permit" },
		{ NB_OP_MODIFY, QUOTED_PL "/ipv4-prefix", "10.0.0.0/24" },
		{},
	};
	/* the source alone, and the same source with a destination */
	const struct tree_edit narrower[] = {
		{ NB_OP_MODIFY, ACL_ENTRY("W", "5") "/action", "permit" },
		{ NB_OP_MODIFY, ACL_ENTRY("W", "5") "/host", "10.0.0.1" },
		{ NB_OP_MODIFY, ACL_ENTRY("W", "10") "/action", "permit" },
		{ NB_OP_MODIFY, ACL_ENTRY("W", "10") "/host", "10.0.0.1" },
		{ NB_OP_MODIFY, ACL_ENTRY("W", "10") "/destination-host", "10.0.0.2" },
		{},
	};
	const struct tree_edit same[] = {
		{ NB_OP_MODIFY, ACL_ENTRY("S", "5") "/action", "permit" },
		{ NB_OP_MODIFY, ACL_ENTRY("S", "5") "/host", "10.0.0.1" },
		{ NB_OP_CREATE, ACL_ENTRY("S", "5") "/destination-any", NULL },
		{ NB_OP_MODIFY, ACL_ENTRY("S", "10") "/action", "permit" },
		{ NB_OP_MODIFY, ACL_ENTRY("S", "10") "/host", "10.0.0.1" },
		{ NB_OP_CREATE, ACL_ENTRY("S", "10") "/destination-any", NULL },
		{},
	};
	/* a list that holds a duplicate already, as no commit makes one */
	const struct tree_edit held_dup[] = {
		{ NB_OP_MODIFY, ACL_ENTRY("D", "5") "/action", "permit" },
		{ NB_OP_CREATE, ACL_ENTRY("D", "5") "/any", NULL },
		{ NB_OP_MODIFY, ACL_ENTRY("D", "10") "/action", "permit" },
		{ NB_OP_CREATE, ACL_ENTRY("D", "10") "/any", NULL },
		{},
	};
	const struct tree_edit other_list[] = {
		{ NB_OP_MODIFY, PL_ENTRY "/action", "permit" },
		{ NB_OP_MODIFY, PL_ENTRY "/ipv4-prefix", "10.0.0.0/24" },
		{},
	};
	const struct tree_edit destination_goes[] = {
		{ NB_OP_DESTROY, ACL_ENTRY("W", "10") "/destination-host", NULL },
		{},
	};
	char errmsg[BUFSIZ];
	bool distinct, dup, unchanged, goes;

	check("mgmtd: an access-list and a prefix-list whose name holds a quote are refused",
	      validate_edits(NULL, quoted, errmsg, sizeof(errmsg)) != NB_OK &&
		      strstr(errmsg, "key name is O'Brien, a list key cannot hold a quote"));

	distinct = validate_edits(NULL, narrower, errmsg, sizeof(errmsg)) == NB_OK;
	dup = validate_edits(NULL, same, errmsg, sizeof(errmsg)) != NB_OK &&
	      strstr(errmsg, "duplicated access list value") && strstr(errmsg, "sequence 5");
	check("mgmtd: two entries that differ in a value one of them has are taken, a duplicate refused",
	      distinct && dup);

	running_holds(held_dup);
	unchanged = validate_edits(NULL, other_list, errmsg, sizeof(errmsg)) == NB_OK;
	running_holds(narrower);
	goes = validate_edits(NULL, destination_goes, errmsg, sizeof(errmsg)) != NB_OK &&
	       strstr(errmsg, "duplicated access list value");
	running_holds(NULL);
	check("mgmtd: a commit is checked on the lists it changes, a list it leaves alone is not",
	      unchanged);
	check("mgmtd: taking a value away so that an entry repeats another is refused", goes);
}

#define RM_AT(map, seq) "/frr-route-map:lib/route-map[name='" map "']/entry[sequence='" seq "']"
#define RM_E(seq)	RM_AT("E", seq)

/*
 * What a commit says of count maps that each call the next one, the last
 * one calls the map ends_at (NULL: none). The maps are made from the first
 * one on, or from the last one on.
 */
static int validate_chain(unsigned int count, bool last_first, const char *ends_at, char *errmsg,
			  size_t errmsg_len)
{
	char xpath[2 * 16][XPATH_MAXLEN], called[16][16];
	struct tree_edit edits[2 * 16 + 1] = {}, *edit = edits;
	unsigned int i, at;

	assert(count <= array_size(called));
	for (i = 0; i < count; i++) {
		at = last_first ? count - 1 - i : i;
		snprintfrr(xpath[2 * i], sizeof(xpath[0]), RM_AT("N%u", "10") "/action", at);
		*edit++ = (struct tree_edit){ NB_OP_MODIFY, xpath[2 * i], "permit" };
		snprintfrr(called[i], sizeof(called[0]), "N%u", at + 1);
		if (at == count - 1 && !ends_at)
			continue;
		snprintfrr(xpath[2 * i + 1], sizeof(xpath[0]), RM_AT("N%u", "10") "/call", at);
		*edit++ = (struct tree_edit){ NB_OP_MODIFY, xpath[2 * i + 1],
					      at == count - 1 ? ends_at : called[i] };
	}
	return validate_edits(NULL, edits, errmsg, errmsg_len);
}

/* A chain of calls is as long as the engine follows it, a longer one lets no route through */
static void mgmtd_chain_cases(void)
{
	char errmsg[BUFSIZ];
	bool taken = true, refused = true, circle = true;
	int last_first;

	for (last_first = 0; last_first < 2; last_first++) {
		if (validate_chain(RMAP_RECURSION_LIMIT + 1, last_first, NULL, errmsg,
				   sizeof(errmsg)) != NB_OK)
			taken = false;
		if (validate_chain(RMAP_RECURSION_LIMIT + 1, last_first, "NOWHERE", errmsg,
				   sizeof(errmsg)) != NB_OK)
			taken = false;
		if (validate_chain(RMAP_RECURSION_LIMIT + 2, last_first, NULL, errmsg,
				   sizeof(errmsg)) == NB_OK ||
		    !strstr(errmsg, "a chain of more than 10 calls"))
			refused = false;
		if (validate_chain(RMAP_RECURSION_LIMIT + 1, last_first, "N0", errmsg,
				   sizeof(errmsg)) == NB_OK ||
		    !strstr(errmsg, "circle"))
			circle = false;
		if (validate_chain(RMAP_RECURSION_LIMIT + 4, last_first, "N0", errmsg,
				   sizeof(errmsg)) == NB_OK)
			circle = false;
	}
	check("mgmtd: a chain of ten calls is taken, also where its last map calls one that is not there",
	      taken);
	check("mgmtd: a chain of eleven calls is refused", refused);
	check("mgmtd: a circle of eleven maps and one of fourteen are refused", circle);
}

/*
 * The rules of a route-map entry that read other leaves of it, its map or
 * the maps it calls, which mgmtd holds without callbacks: a deny entry goes
 * on to no other entry, a map does not call itself, also not through other
 * maps, a goto jumps forward. An entry that keeps them is taken.
 */
static void mgmtd_entry_cases(void)
{
	const struct tree_edit deny_next[] = {
		{ NB_OP_MODIFY, RM_E("10") "/action", "deny" },
		{ NB_OP_MODIFY, RM_E("10") "/exit-policy", "next" },
		{},
	};
	const struct tree_edit self_call[] = {
		{ NB_OP_MODIFY, RM_E("10") "/action", "permit" },
		{ NB_OP_MODIFY, RM_E("10") "/call", "E" },
		{},
	};
	const struct tree_edit goto_back[] = {
		{ NB_OP_MODIFY, RM_E("10") "/action", "permit" },
		{ NB_OP_MODIFY, RM_E("10") "/exit-policy", "goto" },
		{ NB_OP_MODIFY, RM_E("10") "/goto-value", "10" },
		{},
	};
	const struct tree_edit good[] = {
		{ NB_OP_MODIFY, RM_E("10") "/action", "permit" },
		{ NB_OP_MODIFY, RM_E("10") "/exit-policy", "goto" },
		{ NB_OP_MODIFY, RM_E("10") "/goto-value", "20" },
		{ NB_OP_MODIFY, RM_E("10") "/call", "F" },
		{ NB_OP_MODIFY, RM_E("20") "/action", "deny" },
		{},
	};
	const struct tree_edit permit_next[] = {
		{ NB_OP_MODIFY, RM_E("10") "/action", "permit" },
		{ NB_OP_MODIFY, RM_E("10") "/exit-policy", "next" },
		{},
	};
	const struct tree_edit to_deny[] = {
		{ NB_OP_MODIFY, RM_E("10") "/action", "deny" },
		{},
	};
	/* C calls D and E, D and E call F, then F calls C or G */
	const struct tree_edit circle[] = {
		{ NB_OP_MODIFY, RM_AT("C", "10") "/action", "permit" },
		{ NB_OP_MODIFY, RM_AT("C", "10") "/call", "D" },
		{ NB_OP_MODIFY, RM_AT("C", "20") "/action", "permit" },
		{ NB_OP_MODIFY, RM_AT("C", "20") "/call", "E" },
		{ NB_OP_MODIFY, RM_AT("D", "10") "/action", "permit" },
		{ NB_OP_MODIFY, RM_AT("D", "10") "/call", "F" },
		{ NB_OP_MODIFY, RM_AT("E", "10") "/action", "permit" },
		{ NB_OP_MODIFY, RM_AT("E", "10") "/call", "F" },
		{ NB_OP_MODIFY, RM_AT("F", "10") "/action", "permit" },
		{ NB_OP_MODIFY, RM_AT("F", "10") "/call", "C" },
		{},
	};
	const struct tree_edit no_circle[] = {
		{ NB_OP_MODIFY, RM_AT("C", "10") "/action", "permit" },
		{ NB_OP_MODIFY, RM_AT("C", "10") "/call", "D" },
		{ NB_OP_MODIFY, RM_AT("C", "20") "/action", "permit" },
		{ NB_OP_MODIFY, RM_AT("C", "20") "/call", "E" },
		{ NB_OP_MODIFY, RM_AT("D", "10") "/action", "permit" },
		{ NB_OP_MODIFY, RM_AT("D", "10") "/call", "F" },
		{ NB_OP_MODIFY, RM_AT("E", "10") "/action", "permit" },
		{ NB_OP_MODIFY, RM_AT("E", "10") "/call", "F" },
		{ NB_OP_MODIFY, RM_AT("F", "10") "/action", "permit" },
		{ NB_OP_MODIFY, RM_AT("F", "10") "/call", "G" },
		{},
	};
	char errmsg[BUFSIZ];
	bool refused, became;

	refused = validate_edits(NULL, deny_next, errmsg, sizeof(errmsg)) != NB_OK &&
		  strstr(errmsg, "route-map E sequence 10") &&
		  validate_edits(NULL, self_call, errmsg, sizeof(errmsg)) != NB_OK &&
		  strstr(errmsg, "route-map E sequence 10") &&
		  validate_edits(NULL, goto_back, errmsg, sizeof(errmsg)) != NB_OK &&
		  strstr(errmsg, "route-map E sequence 10");
	check("mgmtd: a deny entry with exit-policy next, a map calling itself and a goto back are refused",
	      refused);
	check("mgmtd: an entry with a goto forward and a call of another map is taken",
	      validate_edits(NULL, good, errmsg, sizeof(errmsg)) == NB_OK);

	running_holds(permit_next);
	became = validate_edits(NULL, to_deny, errmsg, sizeof(errmsg)) != NB_OK;
	running_holds(NULL);
	check("mgmtd: a permit entry with exit-policy next that becomes a deny is refused", became);

	refused = validate_edits(NULL, circle, errmsg, sizeof(errmsg)) != NB_OK;
	if (!refused || !strstr(errmsg, "circle"))
		printf("   %s\n", refused ? errmsg : "taken");
	check("mgmtd: maps that call each other in a circle are refused",
	      refused && strstr(errmsg, "circle"));
	check("mgmtd: two maps that call the same one, and a map that is not there, are taken",
	      validate_edits(NULL, no_circle, errmsg, sizeof(errmsg)) == NB_OK);
}

#define RM_F		 "/frr-route-map:lib/route-map[name='F']/entry[sequence='10']"
#define RM_F_SET(action) RM_F "/set-action[action='frr-bgp-route-map:set-evpn-" action "']"
#define RM_F_LABEL(field, value)                                                                  \
	{ NB_OP_MODIFY, RM_F_SET(field) "/rmap-set-action/frr-bgp-route-map:evpn-" field, value }

/* Whether the refusal errmsg names the set clauses of the fields a and b, and the field. */
static bool names_the_pair(const char *errmsg, const char *a, const char *b, const char *field)
{
	char name[2][64];

	snprintfrr(name[0], sizeof(name[0]), "frr-bgp-route-map:set-evpn-%s ", a);
	snprintfrr(name[1], sizeof(name[1]), "frr-bgp-route-map:set-evpn-%s ", b);
	return strstr(errmsg, "route-map F sequence 10") && strstr(errmsg, name[0]) &&
	       strstr(errmsg, name[1]) && strstr(errmsg, field);
}

/*
 * The set clauses of the EVPN label fields. Two that write one field of
 * one route are refused in an entry, in whichever order they arrive and
 * also when the second joins an entry that has the first. The clauses of
 * two fields are taken together, and each clause alone.
 */
static void mgmtd_label_field_cases(void)
{
	const struct {
		const char *a, *b, *field;
		struct tree_edit edits[4];
	} pairs[] = {
		{ "l2vni",
		  "rt2-mpls-label1",
		  "the MPLS Label1 of EVPN type-2 routes",
		  { { NB_OP_MODIFY, RM_F "/action", "permit" },
		    RM_F_LABEL("l2vni", "20"),
		    RM_F_LABEL("rt2-mpls-label1", "21") } },
		{ "l3vni",
		  "rt2-mpls-label2",
		  "the MPLS Label2 of EVPN type-2 routes",
		  { { NB_OP_MODIFY, RM_F "/action", "permit" },
		    RM_F_LABEL("l3vni", "10"),
		    RM_F_LABEL("rt2-mpls-label2", "none") } },
		{ "l3vni",
		  "rt5-mpls-label",
		  "the MPLS Label of EVPN type-5 routes",
		  { { NB_OP_MODIFY, RM_F "/action", "permit" },
		    RM_F_LABEL("l3vni", "10"),
		    RM_F_LABEL("rt5-mpls-label", "11") } },
	};
	const struct tree_edit vnis[] = {
		{ NB_OP_MODIFY, RM_F "/action", "permit" },
		RM_F_LABEL("l2vni", "20"),
		RM_F_LABEL("l3vni", "10"),
		{},
	};
	const struct tree_edit mpls_labels[] = {
		{ NB_OP_MODIFY, RM_F "/action", "permit" },
		RM_F_LABEL("rt2-mpls-label1", "21"),
		RM_F_LABEL("rt2-mpls-label2", "11"),
		RM_F_LABEL("rt5-mpls-label", "12"),
		{},
	};
	bool together = true, joins = true, alone = true, taken;
	struct tree_edit edits[4] = {}, one[3] = {}, second[2] = {};
	char errmsg[BUFSIZ];
	size_t i, first;

	for (i = 0; i < array_size(pairs); i++)
		for (first = 1; first <= 2; first++) {
			edits[0] = one[0] = pairs[i].edits[0];
			edits[1] = one[1] = pairs[i].edits[first];
			edits[2] = second[0] = pairs[i].edits[3 - first];

			alone &= validate_edits(NULL, one, errmsg, sizeof(errmsg)) == NB_OK;
			together &= validate_edits(NULL, edits, errmsg, sizeof(errmsg)) != NB_OK &&
				    names_the_pair(errmsg, pairs[i].a, pairs[i].b, pairs[i].field);
			running_holds(one);
			joins &= validate_edits(NULL, second, errmsg, sizeof(errmsg)) != NB_OK &&
				 names_the_pair(errmsg, pairs[i].a, pairs[i].b, pairs[i].field);
			running_holds(NULL);
		}
	taken = validate_edits(NULL, vnis, errmsg, sizeof(errmsg)) == NB_OK &&
		validate_edits(NULL, mpls_labels, errmsg, sizeof(errmsg)) == NB_OK;
	check("mgmtd: two set clauses of one EVPN label field are refused in one entry, both and the field named",
	      together);
	check("mgmtd: a set clause that joins one of its EVPN label field is refused", joins);
	check("mgmtd: a set clause of an EVPN label field is taken alone", alone);
	check("mgmtd: the set clauses of different EVPN label fields are taken in one entry",
	      taken);
}

/* Two set clauses that replace one attribute. */
struct clause_pair {
	const char *a, *b;
	bool seen;
};

/* The pair of a and b in the list pairs of n, NULL for none. */
static struct clause_pair *pair_of(struct clause_pair *pairs, size_t n,
				   const struct routemap_clause *a, const struct routemap_clause *b)
{
	size_t i;

	for (i = 0; i < n; i++)
		if ((!strcmp(pairs[i].a, a->identity) && !strcmp(pairs[i].b, b->identity)) ||
		    (!strcmp(pairs[i].a, b->identity) && !strcmp(pairs[i].b, a->identity)))
			return &pairs[i];
	return NULL;
}

/*
 * Whether an entry with the set clauses a and b is refused for the two of
 * them: by the rule they share, or by a refusal that names both. They have
 * no operands here, the refusal for that names one clause.
 */
static bool pair_refused(const struct routemap_clause *a, const struct routemap_clause *b)
{
	char xpath[2][XPATH_MAXLEN], name[2][128], errmsg[BUFSIZ];
	const struct routemap_clause *rows[2] = { a, b };
	const struct tree_edit edits[] = {
		{ NB_OP_MODIFY, RM_F "/action", "permit" },
		{ NB_OP_CREATE, xpath[0], NULL },
		{ NB_OP_CREATE, xpath[1], NULL },
		{},
	};
	size_t i;

	if (routemap_clauses_share_rule(a, b))
		return true;
	for (i = 0; i < 2; i++) {
		snprintfrr(name[i], sizeof(name[i]), "%s:%s", rows[i]->module, rows[i]->identity);
		snprintfrr(xpath[i], sizeof(xpath[i]), RM_F "/set-action[action=%pSX]", name[i]);
	}
	return validate_edits(NULL, edits, errmsg, sizeof(errmsg)) != NB_OK &&
	       strstr(errmsg, name[0]) && strstr(errmsg, name[1]);
}

/*
 * Every two set clauses of one daemon that replace one attribute: one entry
 * cannot hold both, or they are written down here, as a pair that never
 * acts on one route or as one of which the later name wins
 * (test_routemap_set_order.c). A new clause has to be one of the three.
 */
static void replace_pair_case(void)
{
	/* the fields of two route types, the gateways of two address families */
	struct clause_pair never_meet[] = {
		{ "set-evpn-rt2-mpls-label2", "set-evpn-rt5-mpls-label" },
		{ "set-evpn-gateway-ip-ipv4", "set-evpn-gateway-ip-ipv6" },
	};
	struct clause_pair later_name_wins[] = {
		{ "comm-list-replace", "set-community" },
		{ "ipv4-vpn-address", "ipv6-vpn-address" },
		{ "ipv6-nexthop-global", "ipv6-peer-address" },
	};
	const struct routemap_clause *a, *b;
	struct clause_pair *apart, *ordered;
	bool ok = true;
	size_t i, j;

	for (i = 0; i < routemap_clauses_count; i++)
		for (j = i + 1; j < routemap_clauses_count; j++) {
			a = &routemap_clauses[i];
			b = &routemap_clauses[j];
			if (a->rank != ROUTEMAP_RANK_REPLACE || b->rank != ROUTEMAP_RANK_REPLACE ||
			    strcmp(a->attribute, b->attribute) || !(a->daemons & b->daemons))
				continue;
			apart = pair_of(never_meet, array_size(never_meet), a, b);
			ordered = pair_of(later_name_wins, array_size(later_name_wins), a, b);
			if (apart)
				apart->seen = true;
			if (ordered)
				ordered->seen = true;
			if (pair_refused(a, b) + !!apart + !!ordered != 1) {
				printf("   %s:%s and %s:%s: not one of refused, never meeting, ordered by name\n",
				       a->module, a->identity, b->module, b->identity);
				ok = false;
			}
		}
	for (i = 0; i < array_size(never_meet); i++)
		ok &= never_meet[i].seen;
	for (i = 0; i < array_size(later_name_wins); i++)
		ok &= later_name_wins[i].seen;
	check("ranks: two set clauses that replace one attribute are refused in one entry, never meet or go by name",
	      ok);
}

#define BGP_LIB_LIST(list) "/frr-filter:lib/frr-bgp-filter:" list "[name='C']/entry[sequence='10']"

/*
 * The BGP lists that frr-bgp-filter puts below /frr-filter:lib: no process
 * builds them (bgpd reads /frr-bgp-policy:bgp-policy), mgmtd refuses them.
 */
static void mgmtd_bgp_filter_cases(void)
{
	const struct tree_edit community[] = {
		{ NB_OP_MODIFY, BGP_LIB_LIST("community-list") "/action", "permit" },
		{ NB_OP_MODIFY, BGP_LIB_LIST("community-list") "/type", "community-list-standard" },
		{},
	};
	const struct tree_edit as_path[] = {
		{ NB_OP_MODIFY, BGP_LIB_LIST("as-path-list") "/action", "permit" },
		{ NB_OP_MODIFY, BGP_LIB_LIST("as-path-list") "/as-path", "^65001_" },
		{},
	};
	char errmsg[BUFSIZ];
	bool comm, path;

	comm = validate_edits(NULL, community, errmsg, sizeof(errmsg)) != NB_OK &&
	       strstr(errmsg, "frr-bgp-policy:bgp-policy");
	path = validate_edits(NULL, as_path, errmsg, sizeof(errmsg)) != NB_OK &&
	       strstr(errmsg, "frr-bgp-policy:bgp-policy");
	check("mgmtd: a BGP list below /frr-filter:lib is refused, the message names bgp-policy",
	      comm && path);
}

static void identity_key_cases(void)
{
	check("identity keys: a backend that does not apply frr-bgp-route-map takes an entry keyed by its identity",
	      edit_in_backend("frr-bgp-route-map:match-community") == BACKEND_TAKES);
	check("identity keys: the same backend takes an entry keyed by an identity of frr-route-map",
	      edit_in_backend("frr-route-map:match-tag") == BACKEND_TAKES);
	check("identity keys: the same backend refuses an entry keyed by an identity no module has",
	      edit_in_backend("frr-no-such-route-map:match-x") == BACKEND_REFUSES);
}

/* The schema of every clause module and of the leafref module, outside the daemon's context. */
static struct ly_ctx *schema_context(void)
{
	struct ly_ctx *ctx = yang_ctx_new_setup(true, false, false);
	size_t m;

	if (!ctx) {
		printf("no context\n");
		exit(1);
	}
	for (m = 0; m < array_size(clause_modules); m++)
		if (!ly_ctx_load_module(ctx, clause_modules[m], NULL, NULL)) {
			printf("cannot load %s: %s\n", clause_modules[m], ly_last_errmsg());
			exit(1);
		}
	if (!ly_ctx_load_module(ctx, "frr-test-clause-refs", NULL, NULL)) {
		printf("cannot load frr-test-clause-refs: %s\n", ly_last_errmsg());
		exit(1);
	}
	return ctx;
}

/* The identity name of module, NULL where it has none. */
static const struct lysc_ident *identity_of(const struct lys_module *module, const char *name)
{
	LYA_COUNT_T i;

	for (i = 0; i < LYA_COUNT(module->identities); i++)
		if (!strcmp(module->identities[i].name, name))
			return &module->identities[i];
	return NULL;
}

/* What the walk over the identities derived from a base counts. */
struct ident_walk {
	enum routemap_clause_kind kind;
	bool *seen;
	size_t identities;
	bool one_row;
};

static void walk_derived(const struct lysc_ident *base, struct ident_walk *walk)
{
	const struct lysc_ident *ident;
	unsigned int rows;
	LYA_COUNT_T j;
	size_t i;

	for (j = 0; j < LYA_COUNT(base->derived); j++) {
		ident = base->derived[j];
		walk->identities++;
		rows = 0;
		for (i = 0; i < routemap_clauses_count; i++)
			if (!strcmp(routemap_clauses[i].module, ident->module->name) &&
			    !strcmp(routemap_clauses[i].identity, ident->name)) {
				rows++;
				walk->seen[i] = true;
				if (routemap_clauses[i].kind != walk->kind) {
					printf("   %s:%s: the row is of the other kind\n",
					       ident->module->name, ident->name);
					walk->one_row = false;
				}
			}
		if (rows != 1) {
			printf("   %s:%s: %u rows\n", ident->module->name, ident->name, rows);
			walk->one_row = false;
		}
		walk_derived(ident, walk);
	}
}

static void schema_cases(struct ly_ctx *ctx)
{
	static const char *const bases[] = {
		[ROUTEMAP_CLAUSE_MATCH] = "rmap-match-type",
		[ROUTEMAP_CLAUSE_SET] = "rmap-set-type",
	};
	const struct lys_module *rm = ly_ctx_get_module_implemented(ctx, "frr-route-map");
	struct ident_walk walk = { .one_row = true };
	const struct lysc_ident *base;
	bool all_seen = true;
	size_t i;

	walk.seen = XCALLOC(MTYPE_TMP, routemap_clauses_count * sizeof(bool));
	for (walk.kind = ROUTEMAP_CLAUSE_MATCH; walk.kind <= ROUTEMAP_CLAUSE_SET; walk.kind++) {
		base = rm ? identity_of(rm, bases[walk.kind]) : NULL;
		if (!base) {
			printf("   frr-route-map has no %s\n", bases[walk.kind]);
			walk.one_row = false;
			continue;
		}
		walk_derived(base, &walk);
	}
	printf("   %zu identities, %zu rows\n", walk.identities, routemap_clauses_count);
	check("schema: every match and set identity of the six modules has exactly one row of its kind",
	      walk.one_row && walk.identities > 0);

	for (i = 0; i < routemap_clauses_count; i++)
		if (!walk.seen[i]) {
			printf("   %s:%s: no such identity\n", routemap_clauses[i].module,
			       routemap_clauses[i].identity);
			all_seen = false;
		}
	check("schema: every row is a match or set identity of its module", all_seen);
	XFREE(MTYPE_TMP, walk.seen);
}

/* Whether the list kind and type of row agree. */
static bool list_ok(const struct routemap_clause *row)
{
	switch (row->list) {
	case ROUTEMAP_LIST_NONE:
		return row->list_type == ROUTEMAP_LIST_TYPE_NONE &&
		       !CHECK_FLAG(row->flags, ROUTEMAP_CLAUSE_F_LIST_FORM);
	case ROUTEMAP_LIST_ACCESS:
		return row->list_type != ROUTEMAP_LIST_TYPE_NONE;
	case ROUTEMAP_LIST_PREFIX:
		return row->list_type == ROUTEMAP_LIST_TYPE_IPV4 ||
		       row->list_type == ROUTEMAP_LIST_TYPE_IPV6;
	case ROUTEMAP_LIST_AS_PATH:
	case ROUTEMAP_LIST_COMMUNITY:
	case ROUTEMAP_LIST_LARGE_COMMUNITY:
	case ROUTEMAP_LIST_EXTCOMMUNITY:
	case ROUTEMAP_LIST_COMMUNITY_ALIAS:
		return row->list_type == ROUTEMAP_LIST_TYPE_NONE;
	}
	return false;
}

static void table_cases(void)
{
	const struct routemap_clause *row;
	bool rows_ok = true, lookups_ok = true, events_ok;
	char value[128];
	unsigned int bit;
	size_t i, j;

	for (i = 0; i < routemap_clauses_count; i++) {
		row = &routemap_clauses[i];
		if (!row->rule || !row->rule[0] || !row->daemons ||
		    row->daemons >= ROUTEMAP_DAEMON_END ||
		    CHECK_FLAG(row->daemons, ROUTEMAP_DAEMON_RETIRED) || !list_ok(row) ||
		    row->hook >= ROUTEMAP_HOOK_END ||
		    (row->hook != ROUTEMAP_HOOK_NONE) != !strcmp(row->module, "frr-route-map")) {
			printf("   %s:%s: not a whole row\n", row->module, row->identity);
			rows_ok = false;
		}
		for (j = i + 1; j < routemap_clauses_count; j++)
			if (!strcmp(row->module, routemap_clauses[j].module) &&
			    !strcmp(row->identity, routemap_clauses[j].identity)) {
				printf("   %s:%s: two rows\n", row->module, row->identity);
				rows_ok = false;
			}
		snprintfrr(value, sizeof(value), "%s:%s", row->module, row->identity);
		if (routemap_clause_find(row->module, row->identity) != row ||
		    routemap_clause_by_value(value) != row ||
		    routemap_clause_by_value(row->identity)) {
			printf("   %s: its lookups find another row\n", value);
			lookups_ok = false;
		}
	}
	check("table: every row says its rule, daemons and the kind and type of what it names, a hook exactly in frr-route-map",
	      rows_ok && routemap_clauses_count > 0);

	for (bit = 1; bit < ROUTEMAP_DAEMON_END; bit <<= 1)
		if (!routemap_daemon_name(bit) != !!CHECK_FLAG(ROUTEMAP_DAEMON_RETIRED, bit))
			lookups_ok = false;
	check("table: every lookup has a defined answer, none where no row or daemon is",
	      lookups_ok && !routemap_clause_find(NULL, "match-tag") &&
		      !routemap_clause_find("frr-route-map", NULL) &&
		      !routemap_clause_find("frr-route-map", "match-nothing") &&
		      !routemap_clause_find("frr-bgp-route-map", "match-tag") &&
		      !routemap_clause_by_value(NULL) && !routemap_clause_by_value("") &&
		      !routemap_clause_by_value(":match-tag") &&
		      !routemap_clause_by_value("frr-route-map:") &&
		      !routemap_clause_by_value("frr-route-mapx:match-tag") &&
		      !routemap_clause_by_value("frr-route:match-tag") &&
		      !routemap_daemon_name(0) && !routemap_daemon_name(ROUTEMAP_DAEMON_END) &&
		      !routemap_daemon_name(ROUTEMAP_DAEMON_BGPD | ROUTEMAP_DAEMON_ZEBRA));

	events_ok = routemap_list_event(ROUTEMAP_LIST_NONE) == RMAP_EVENT_MATCH_ADDED &&
		    routemap_list_event(ROUTEMAP_LIST_ACCESS) == RMAP_EVENT_FILTER_ADDED &&
		    routemap_list_event(ROUTEMAP_LIST_PREFIX) == RMAP_EVENT_PLIST_ADDED &&
		    routemap_list_event(ROUTEMAP_LIST_AS_PATH) == RMAP_EVENT_ASLIST_ADDED &&
		    routemap_list_event(ROUTEMAP_LIST_COMMUNITY) == RMAP_EVENT_CLIST_ADDED &&
		    routemap_list_event(ROUTEMAP_LIST_LARGE_COMMUNITY) == RMAP_EVENT_LLIST_ADDED &&
		    routemap_list_event(ROUTEMAP_LIST_EXTCOMMUNITY) == RMAP_EVENT_ECLIST_ADDED &&
		    routemap_list_event(ROUTEMAP_LIST_COMMUNITY_ALIAS) == RMAP_EVENT_ALIAS_ADDED &&
		    routemap_list_event((enum routemap_list_kind)1000) == RMAP_EVENT_MATCH_ADDED;
	check("table: the event of every kind of object is the library's ADDED event of it",
	      events_ok);

	/* the rows of one kind that install one rule: one replaces the other in an entry */
	for (i = 0; i < routemap_clauses_count; i++)
		for (j = i + 1; j < routemap_clauses_count; j++)
			if (routemap_clauses[i].kind == routemap_clauses[j].kind &&
			    !strcmp(routemap_clauses[i].rule, routemap_clauses[j].rule) &&
			    (routemap_clauses[i].daemons & routemap_clauses[j].daemons))
				printf("   one rule \"%s\": %s:%s and %s:%s\n",
				       routemap_clauses[i].rule, routemap_clauses[i].module,
				       routemap_clauses[i].identity, routemap_clauses[j].module,
				       routemap_clauses[j].identity);
}

/* A leaf below a case of the clauses' choice: its path from the case on, its choice and case. */
struct schema_leaf {
	char path[128];
	/* the innermost choice below the clause's case, NULL for none, and its case */
	const struct lysc_node *choice;
	const struct lysc_node *ccase;
	/* mandatory and without a when of its own */
	bool mandatory;
};

#define SCHEMA_LEAVES_MAX 16

static void leaves_below(const struct lysc_node *node, const char *prefix,
			 const struct lysc_node *choice, const struct lysc_node *ccase,
			 struct schema_leaf *out, size_t *n)
{
	const struct lysc_node *child;
	char path[128];

	LY_LIST_FOR (lysc_node_child(node), child) {
		switch (child->nodetype) {
		case LYS_LEAF:
		case LYS_LEAFLIST:
			if (*n >= SCHEMA_LEAVES_MAX)
				break;
			snprintfrr(out[*n].path, sizeof(out[*n].path), "%s%s", prefix, child->name);
			out[*n].choice = choice;
			out[*n].ccase = ccase;
			/* a leaf mandatory under its own when only is not required by the case */
			out[*n].mandatory = CHECK_FLAG(child->flags, LYS_MAND_TRUE) &&
					    !LYA_COUNT(lysc_node_when(child));
			(*n)++;
			break;
		case LYS_CONTAINER:
			snprintfrr(path, sizeof(path), "%s%s/", prefix, child->name);
			leaves_below(child, path, choice, ccase, out, n);
			break;
		case LYS_CHOICE:
			leaves_below(child, prefix, child, NULL, out, n);
			break;
		case LYS_CASE:
			leaves_below(child, prefix, choice, child, out, n);
			break;
		default:
			break;
		}
	}
}

/* Whether a when of ccase names module:identity (unprefixed: of the case's module). */
static bool case_names(const struct lysc_node *ccase, const char *module, const char *identity)
{
	struct lysc_when **whens = lysc_node_when(ccase);
	const char *expr, *open, *close, *colon;
	char name[128];
	LYA_COUNT_T i;
	size_t len;

	for (i = 0; i < LYA_COUNT(whens); i++) {
		expr = lyxp_get_expr(whens[i]->cond);
		while (expr && (open = strchr(expr, '\'')) && (close = strchr(open + 1, '\''))) {
			len = MIN((size_t)(close - open - 1), sizeof(name) - 1);
			memcpy(name, open + 1, len);
			name[len] = '\0';
			expr = close + 1;
			colon = strchr(name, ':');
			if (colon ? (strlen(module) == (size_t)(colon - name) &&
				     !strncmp(name, module, colon - name) &&
				     !strcmp(colon + 1, identity))
				  : (!strcmp(ccase->module->name, module) &&
				     !strcmp(name, identity)))
				return true;
		}
	}
	return false;
}

/* The leaves of the cases of the clauses' choice whose when names row. */
static size_t row_leaves(struct ly_ctx *ctx, const struct routemap_clause *row,
			 struct schema_leaf *out)
{
	const char *path =
		row->kind == ROUTEMAP_CLAUSE_SET
			? "/frr-route-map:lib/route-map/entry/set-action/rmap-set-action"
			: "/frr-route-map:lib/route-map/entry/match-condition/rmap-match-condition";
	const struct lysc_node *box, *choice, *ccase;
	size_t n = 0;

	/* a data path: the choice is a child of the container */
	box = lys_find_path(ctx, NULL, path, 0);
	if (!box)
		return 0;
	LY_LIST_FOR (lysc_node_child(box), choice) {
		if (choice->nodetype != LYS_CHOICE)
			continue;
		LY_LIST_FOR (lysc_node_child(choice), ccase)
			if (case_names(ccase, row->module, row->identity))
				leaves_below(ccase, "", NULL, NULL, out, &n);
	}
	return n;
}

/* The has() of the operands: every operand of the row given as arg is there. */
static bool has_known(const char *path, void *arg)
{
	return routemap_clause_operand_known(arg, path);
}

/* The has() of the operands: none is there. */
static bool has_none(const char *path, void *arg)
{
	return false;
}

/* The next group of a column of operands, as the header describes it. */
static bool group_next(const char **cursor, char *group, size_t len, bool *optional)
{
	const char *start = *cursor, *end;

	while (*start == ' ')
		start++;
	if (!*start)
		return false;
	end = strchr(start, ' ');
	if (!end)
		end = start + strlen(start);
	*cursor = end;
	*optional = *start == '?';
	if (*optional)
		start++;
	strlcpy(group, start, MIN(len, (size_t)(end - start) + 1));
	return true;
}

/* The next alternative of a group. */
static bool alt_next(const char **cursor, char *alt, size_t len)
{
	const char *start = *cursor, *end;

	if (!*start)
		return false;
	end = strchr(start, '|');
	if (!end)
		end = start + strlen(start);
	*cursor = *end ? end + 1 : end;
	strlcpy(alt, start, MIN(len, (size_t)(end - start) + 1));
	return true;
}

/* The leaf of path among leaves, NULL for none. */
static const struct schema_leaf *leaf_at(const struct schema_leaf *leaves, size_t n,
					 const char *path)
{
	size_t l;

	for (l = 0; l < n; l++)
		if (!strcmp(leaves[l].path, path))
			return &leaves[l];
	return NULL;
}

#define GROUPS_MAX 8

/*
 * The column operands against the schema: the paths of a row are the
 * leaves of its case; the alternatives of a group are the cases of one
 * choice, two groups are never in one choice; a mandatory leaf is not
 * optional; every row has a required group; the lookups follow the column.
 */
static void operand_cases(struct ly_ctx *ctx)
{
	struct schema_leaf leaves[SCHEMA_LEAVES_MAX];
	const struct lysc_node *group_choice[GROUPS_MAX];
	const struct schema_leaf *leaf, *first;
	const struct routemap_clause *row;
	const char *groups, *alts;
	char group[256], alt[128], missing[256];
	bool optional, same = true, shape = true, present = true;
	size_t i, n, l, g, k, ngroups;

	for (i = 0; i < routemap_clauses_count; i++) {
		row = &routemap_clauses[i];
		n = row_leaves(ctx, row, leaves);
		if (n == 0) {
			printf("   %s:%s: no case names it\n", row->module, row->identity);
			same = false;
		}
		/* every leaf of the case is an operand of the row */
		for (l = 0; l < n; l++)
			if (!routemap_clause_operand_known(row, leaves[l].path)) {
				printf("   %s:%s: the leaf %s is no operand\n", row->module,
				       row->identity, leaves[l].path);
				same = false;
			}
		/* every operand is a leaf of the case, in the shape the column says */
		groups = row->operands ? row->operands : "";
		ngroups = 0;
		while (group_next(&groups, group, sizeof(group), &optional)) {
			alts = group;
			first = NULL;
			while (alt_next(&alts, alt, sizeof(alt))) {
				leaf = leaf_at(leaves, n, alt);
				if (!leaf) {
					printf("   %s:%s: the operand %s is no leaf of its case\n",
					       row->module, row->identity, alt);
					same = false;
					continue;
				}
				if (optional && leaf->mandatory) {
					printf("   %s:%s: the mandatory %s is optional\n",
					       row->module, row->identity, alt);
					shape = false;
				}
				if (strchr(group, '|') &&
				    (!leaf->choice || (first && (first->choice != leaf->choice ||
								 first->ccase == leaf->ccase)))) {
					printf("   %s:%s: %s is no case of the choice of its group\n",
					       row->module, row->identity, alt);
					shape = false;
				}
				if (!first)
					first = leaf;
			}
			if (ngroups < GROUPS_MAX)
				group_choice[ngroups] = (strchr(group, '|') && first)
								? first->choice
								: NULL;
			ngroups++;
		}
		for (g = 0; g < MIN(ngroups, GROUPS_MAX); g++)
			for (k = g + 1; k < MIN(ngroups, GROUPS_MAX); k++)
				if (group_choice[g] && group_choice[g] == group_choice[k]) {
					printf("   %s:%s: two groups in one choice\n", row->module,
					       row->identity);
					shape = false;
				}

		/* the lookup: all operands there, then none */
		missing[0] = '\0';
		if (!routemap_clause_operands_present(row, has_known, (void *)row, NULL, 0) ||
		    routemap_clause_operands_present(row, has_none, NULL, missing,
						     sizeof(missing)) ||
		    !missing[0]) {
			printf("   %s:%s: the lookup of the operands does not follow the column\n",
			       row->module, row->identity);
			present = false;
		}
	}
	check("operands: the operands of every row are the leaves of its case", same);
	check("operands: alternatives are the cases of one choice, groups apart, no mandatory leaf optional",
	      shape);
	check("operands: every row has a required operand, the lookup finds a missing one",
	      present);
}

/* The rows of a module:identity, for the cases below. */
static const struct routemap_clause *row_of(const char *module, const char *identity)
{
	const struct routemap_clause *row = routemap_clause_find(module, identity);

	if (!row)
		printf("   no row %s:%s\n", module, identity);
	return row;
}

/* Whether name ends in suffix. */
static bool ends_in(const char *name, const char *suffix)
{
	size_t n = strlen(name), s = strlen(suffix);

	return n >= s && !strcmp(name + n - s, suffix);
}

/*
 * Every set row has a rank and an attribute, no match row has; the
 * names that say clear or add have that rank; the rows of one rule rank
 * alike.
 */
static void rank_cases(void)
{
	const struct routemap_clause *row;
	bool ok = true;
	size_t i, j;

	for (i = 0; i < routemap_clauses_count; i++) {
		row = &routemap_clauses[i];
		if ((row->kind == ROUTEMAP_CLAUSE_SET) !=
			    (row->rank != ROUTEMAP_RANK_NONE && row->attribute != NULL) ||
		    (row->kind == ROUTEMAP_CLAUSE_MATCH && row->attribute)) {
			printf("   %s:%s: rank and attribute do not fit its kind\n", row->module,
			       row->identity);
			ok = false;
		}
		if (row->kind != ROUTEMAP_CLAUSE_SET)
			continue;
		if ((ends_in(row->identity, "-none") || ends_in(row->identity, "-delete") ||
		     ends_in(row->identity, "exclude")) &&
		    row->rank != ROUTEMAP_RANK_CLEAR) {
			printf("   %s:%s: clears, ranked otherwise\n", row->module, row->identity);
			ok = false;
		}
		if ((ends_in(row->identity, "-add") || ends_in(row->identity, "prepend")) &&
		    row->rank != ROUTEMAP_RANK_ADD) {
			printf("   %s:%s: adds, ranked otherwise\n", row->module, row->identity);
			ok = false;
		}
		for (j = 0; j < routemap_clauses_count; j++)
			if (routemap_clauses_share_rule(row, &routemap_clauses[j]) &&
			    (row->rank != routemap_clauses[j].rank ||
			     strcmp(row->attribute, routemap_clauses[j].attribute))) {
				printf("   %s:%s: one rule, another rank\n", row->module,
				       row->identity);
				ok = false;
			}
	}
	check("ranks: every set row has a rank and an attribute, clear and add by its name", ok);
}

/*
 * The set rows have one total order: the rank, then the name of the
 * identity, equal only to itself.
 */
static void rank_order_case(void)
{
	const struct routemap_clause *row, *other, *third;
	bool ok = true;
	size_t i, j, k;
	int cmp;

	for (i = 0; i < routemap_clauses_count; i++) {
		row = &routemap_clauses[i];
		if (row->kind != ROUTEMAP_CLAUSE_SET)
			continue;
		for (j = 0; j < routemap_clauses_count; j++) {
			other = &routemap_clauses[j];
			if (other->kind != ROUTEMAP_CLAUSE_SET)
				continue;
			cmp = routemap_clause_set_cmp(row, other);
			if ((cmp == 0) != (i == j) ||
			    (cmp < 0) != (routemap_clause_set_cmp(other, row) > 0) ||
			    (row->rank != other->rank && (cmp < 0) != (row->rank < other->rank)) ||
			    (row->rank == other->rank && strcmp(row->identity, other->identity) &&
			     (cmp < 0) != (strcmp(row->identity, other->identity) < 0))) {
				printf("   %s and %s: no order by rank and name\n", row->identity,
				       other->identity);
				ok = false;
			}
			for (k = 0; k < routemap_clauses_count; k++) {
				third = &routemap_clauses[k];
				if (third->kind == ROUTEMAP_CLAUSE_SET && cmp < 0 &&
				    routemap_clause_set_cmp(other, third) < 0 &&
				    routemap_clause_set_cmp(row, third) >= 0)
					ok = false;
			}
		}
	}
	check("ranks: the set rows have one total order, the rank, then the name of the identity",
	      ok);
}

/* The rows that share a rule, exactly two pairs. */
static void shared_rule_cases(void)
{
	const struct routemap_clause *a, *b;
	unsigned int pairs = 0;
	size_t i, j;

	for (i = 0; i < routemap_clauses_count; i++)
		for (j = i + 1; j < routemap_clauses_count; j++)
			if (routemap_clauses_share_rule(&routemap_clauses[i],
							&routemap_clauses[j])) {
				printf("   one rule \"%s\": %s:%s and %s:%s\n",
				       routemap_clauses[i].rule, routemap_clauses[i].module,
				       routemap_clauses[i].identity, routemap_clauses[j].module,
				       routemap_clauses[j].identity);
				pairs++;
			}
	a = row_of("frr-route-map", "ipv4-next-hop");
	b = row_of("frr-bgp-route-map", "set-ipv4-nexthop");
	check("shared rules: two pairs, ip next-hop of frr-route-map and bgpd, metric-type of ospfd and ospf6d",
	      pairs == 2 && routemap_clauses_share_rule(a, b) &&
		      routemap_clauses_share_rule(b, a) && !routemap_clauses_share_rule(a, a) &&
		      routemap_clauses_share_rule(row_of("frr-ospf-route-map", "metric-type"),
						  row_of("frr-ospf6-route-map", "metric-type")) &&
		      !routemap_clauses_share_rule(row_of("frr-route-map", "match-tag"),
						   row_of("frr-route-map", "set-tag")));
}

/* The attributes the RIB table map keeps (bgp_zebra.c, the table_map branch). */
static bool rib_attribute(const char *attribute)
{
	static const char *const kept[] = {
		"metric",
		"tag",
		"next-hop",
		"ipv6-next-hop-local",
		"ipv6-next-hop-global",
		"ipv6-next-hop-prefer-global",
	};
	size_t i;

	for (i = 0; i < array_size(kept); i++)
		if (attribute && !strcmp(kept[i], attribute))
			return true;
	return false;
}

/*
 * Every context names
 its daemon and reader; a match row is honoured
 * in every context of a daemon of the row; a set row nowhere it is
 * dropped, in the RIB context exactly where it keeps metric, tag or next
 * hop; the mask is the contexts that honour.
 */
static void context_cases(void)
{
	const struct routemap_context_info *ctx;
	const struct routemap_clause *row;
	bool named = true, ok = true, want;
	unsigned int mask;
	size_t i;
	int c;

	for (c = 0; c < ROUTEMAP_CTX_END; c++) {
		ctx = &routemap_contexts[c];
		/* a retired value: an empty slot */
		if (!ctx->name && !ctx->reader && !ctx->daemon)
			continue;
		if (!ctx->name || !ctx->reader || !strchr(ctx->reader, ' ') ||
		    !routemap_daemon_name(ctx->daemon)) {
			printf("   context %d: not whole\n", c);
			named = false;
		}
	}
	check("contexts: every context names its daemon and the reader that applies its map",
	      named);

	for (i = 0; i < routemap_clauses_count; i++) {
		row = &routemap_clauses[i];
		mask = 0;
		for (c = 0; c < ROUTEMAP_CTX_END; c++) {
			ctx = &routemap_contexts[c];
			if (!CHECK_FLAG(row->daemons, ctx->daemon))
				want = false;
			else if (row->kind == ROUTEMAP_CLAUSE_MATCH)
				want = true;
			else if (ctx->sets == ROUTEMAP_SETS_NONE)
				want = false;
			else if (ctx->sets == ROUTEMAP_SETS_RIB)
				want = CHECK_FLAG(row->daemons, ROUTEMAP_DAEMON_BGPD) &&
				       rib_attribute(row->attribute) &&
				       CHECK_FLAG(row->flags, ROUTEMAP_CLAUSE_F_RIB_SET);
			else
				want = true;
			if (routemap_clause_honoured(row, c) != want) {
				printf("   %s:%s in %s: %s\n", row->module, row->identity,
				       ctx->name, want ? "not honoured" : "honoured");
				ok = false;
			}
			if (want)
				mask |= 1U << c;
		}
		if (routemap_clause_contexts(row) != mask ||
		    (CHECK_FLAG(row->flags, ROUTEMAP_CLAUSE_F_RIB_SET) &&
		     (row->kind != ROUTEMAP_CLAUSE_SET || !rib_attribute(row->attribute)))) {
			printf("   %s:%s: the mask is not the contexts\n", row->module,
			       row->identity);
			ok = false;
		}
	}
	check("contexts: matches everywhere their daemon is, sets where the context keeps them",
	      ok && !routemap_clause_honoured(row_of("frr-route-map", "set-tag"), ROUTEMAP_CTX_END) &&
		      !routemap_clause_honoured(NULL, ROUTEMAP_CTX_BGP_IMPORT) &&
		      routemap_clause_honoured(row_of("frr-route-map", "set-tag"),
					       ROUTEMAP_CTX_BGP_RIB) &&
		      !routemap_clause_honoured(row_of("frr-bgp-route-map", "set-local-preference"),
						ROUTEMAP_CTX_BGP_RIB) &&
		      !routemap_clause_honoured(row_of("frr-bgp-route-map", "weight"),
						ROUTEMAP_CTX_BGP_ALLOW_OWN_AS) &&
		      routemap_clause_honoured(row_of("frr-bgp-route-map", "as-path-list"),
					       ROUTEMAP_CTX_BGP_SUPPRESS) &&
		      routemap_clause_honoured(row_of("frr-zebra-route-map", "src-address"),
					       ROUTEMAP_CTX_ZEBRA_PROTOCOL) &&
		      !routemap_clause_honoured(row_of("frr-zebra-route-map", "src-address"),
						ROUTEMAP_CTX_ZEBRA_IMPORT_TABLE) &&
		      !routemap_clause_honoured(row_of("frr-zebra-route-map", "src-address"),
						ROUTEMAP_CTX_ZEBRA_NHT) &&
		      !routemap_clause_honoured(row_of("frr-bgp-route-map", "match-community"),
						ROUTEMAP_CTX_ZEBRA_PROTOCOL));
}

/* The readers and the processes: whole rows, every process once, the lookup. */
static void reader_process_cases(void)
{
	const struct routemap_process *proc;
	bool readers_ok = routemap_readers_count > 0, procs_ok = routemap_processes_count > 0;
	unsigned int daemons = 0;
	size_t i, j;

	for (i = 0; i < routemap_readers_count; i++)
		if (!routemap_readers[i].processes || !routemap_readers[i].consumer ||
		    !routemap_readers[i].file || !routemap_readers[i].function ||
		    routemap_readers[i].missing > ROUTEMAP_MISSING_PERMIT) {
			printf("   reader %zu: not whole\n", i);
			readers_ok = false;
		}
	check("readers: every reader says who reads what, where, and what a missing object does",
	      readers_ok);

	for (i = 0; i < routemap_processes_count; i++) {
		const char *name, *wrong = NULL;

		proc = &routemap_processes[i];
		name = proc->name ? proc->name : "?";
		if (!proc->name)
			wrong = "no name";
		else if (!proc->sources)
			wrong = "no sources";
		else if (!CHECK_FLAG(proc->flags, ROUTEMAP_PROC_FILTER_BACKEND))
			wrong = "flags: not a filter backend";
		else if ((proc->daemon != 0) !=
			 !!CHECK_FLAG(proc->flags, ROUTEMAP_PROC_RMAP_BACKEND))
			wrong = proc->daemon ? "daemon set, flags: not a route-map backend"
					     : "no daemon, flags: a route-map backend";
		else if (proc->daemon && (!routemap_daemon_name(proc->daemon) ||
					  strcmp(routemap_daemon_name(proc->daemon), proc->name)))
			wrong = "daemon: its name is not the process name";
		else if (routemap_process_find(proc->name) != proc)
			wrong = "the lookup finds another row";
		if (wrong) {
			printf("   process %s: %s\n", name, wrong);
			procs_ok = false;
		}
		if (proc->daemon & daemons) {
			printf("   process %s: daemon: a second process of the daemon\n", name);
			procs_ok = false;
		}
		daemons |= proc->daemon;
		for (j = i + 1; proc->name && j < routemap_processes_count; j++)
			if (routemap_processes[j].name &&
			    !strcmp(proc->name, routemap_processes[j].name)) {
				printf("   process %s: name: twice in the table\n", name);
				procs_ok = false;
			}
	}
	if (daemons != ((ROUTEMAP_DAEMON_END - 1) & ~ROUTEMAP_DAEMON_RETIRED)) {
		printf("   daemons of the processes 0x%x, of the rows 0x%x\n", daemons,
		       (ROUTEMAP_DAEMON_END - 1) & ~ROUTEMAP_DAEMON_RETIRED);
		procs_ok = false;
	}
	if (routemap_process_find(NULL) || routemap_process_find("watchfrr")) {
		printf("   the lookup finds a process for NULL or watchfrr\n");
		procs_ok = false;
	}
	if (!routemap_process_find("ospfd") ||
	    !CHECK_FLAG(routemap_process_find("ospfd")->flags, ROUTEMAP_PROC_INSTANCES)) {
		printf("   process ospfd: flags: not instances\n");
		procs_ok = false;
	}
	if (!routemap_process_find("ldpd") || !routemap_process_find("ldpd")->role) {
		printf("   process ldpd: no role\n");
		procs_ok = false;
	}
	check("processes: every process a filter backend, the route-map backends exactly the daemons of the rows",
	      procs_ok);
}

/* Whether libyang takes json as valid data of ctx. */
static bool valid(struct ly_ctx *ctx, const char *json)
{
	struct lyd_node *dnode = NULL;
	bool ok;

	ok = !lyd_parse_data_mem(ctx, json, LYD_JSON, LYD_PARSE_STRICT, LYD_VALIDATE_NO_STATE,
				 &dnode);
	if (!ok)
		printf("   refused: %s\n", ly_last_errmsg());
	lyd_free_all(dnode);
	return ok;
}

#define REFS_TOP(targets, entries)                                                                \
	"{\"frr-test-clause-refs:top\":{\"target\":[" targets "],\"entry\":[" entries "]}}"
#define REFS_TARGET(type, name) "{\"type\":\"" type "\",\"name\":\"" name "\"}"
#define REFS_BY_LIST(name)                                                                        \
	"{\"condition\":\"frr-test-clause-refs:by-list\",\"value\":{\"list-name\":\"" name "\"}}"

static void leafref_when_cases(struct ly_ctx *ctx)
{
	check("when-case: a leafref and a must in a when-case of an identity-keyed list take an existing object of the type",
	      valid(ctx, REFS_TOP(REFS_TARGET("ipv4", "L"), REFS_BY_LIST("L"))));
	check("when-case: the leafref refuses a missing object",
	      !valid(ctx, REFS_TOP(REFS_TARGET("ipv4", "M"), REFS_BY_LIST("L"))));
	check("when-case: the must refuses an object of the other type",
	      !valid(ctx, REFS_TOP(REFS_TARGET("ipv6", "L"), REFS_BY_LIST("L"))));
	check("when-case: a leaf of a case whose when is false is refused",
	      !valid(ctx,
		     REFS_TOP(REFS_TARGET("ipv4", "L"),
			      "{\"condition\":\"frr-test-clause-refs:by-value\",\"value\":{\"list-name\":\"L\"}}")));
	check("when-case: the leaf of the case whose when holds is taken",
	      valid(ctx,
		    REFS_TOP(REFS_TARGET("ipv4", "L"),
			     "{\"condition\":\"frr-test-clause-refs:by-value\",\"value\":{\"number\":5}}")));
}

int main(int argc, char **argv)
{
	struct ly_ctx *ctx;

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&clause_refs_embed);
	nb_init(master, modules, array_size(modules), false);

	if (argc > 1 && !strcmp(argv[1], "rows")) {
		print_rows();
	} else {
		augment_cases();
		mgmtd_rule_cases();
		identity_key_cases();
		ctx = schema_context();
		schema_cases(ctx);
		operand_cases(ctx);
		table_cases();
		rank_cases();
		rank_order_case();
		shared_rule_cases();
		context_cases();
		reader_process_cases();
		leafref_when_cases(ctx);
		ly_ctx_destroy(ctx);
		/* the checks of a daemon in a process without one: nothing registered */
		check("table: the checks of a daemon find its rows missing where no daemon ran its init",
		      routemap_clauses_check_rows(ROUTEMAP_DAEMON_BGPD, count_finding, NULL) > 0 &&
			      routemap_clauses_check_rules(ROUTEMAP_DAEMON_BGPD, print_finding,
							   NULL) == 0);
		mgmtd_filter_cases();
		mgmtd_entry_cases();
		mgmtd_chain_cases();
		mgmtd_label_field_cases();
		replace_pair_case();
		mgmtd_bgp_filter_cases();
		printf("end.\n");
	}

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
