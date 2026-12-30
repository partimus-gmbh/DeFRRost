// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the show and clear commands of route-maps and prefix lists say about
 * the policies of /policy that this process applies: their texts, their JSON,
 * and the counters over changes of the configuration.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "buffer.h"
#include "command.h"
#include "json.h"
#include "plist.h"
#include "routemap.h"

#include "tests/lib/policy_render_test.h"

static bool failed;

static void check(const char *what, bool right)
{
	printf("%s: %s\n", what, right ? "OK" : "failed!");
	failed = failed || !right;
}

/* ---- the daemon ---- */

DEFINE_MTYPE_STATIC(LIB, TEST_VALUE, "Policy test value");

static void *value_new(size_t size)
{
	return XCALLOC(MTYPE_TEST_VALUE, size);
}

static void value_free(void *value)
{
	XFREE(MTYPE_TEST_VALUE, value);
}

/* A route is its tag. */
static bool tag_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return *(const uint32_t *)object == *(const uint32_t *)value;
}

static bool never_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return false;
}

static void no_change(const void *value, const struct prefix *prefix, void *object)
{
}

static const struct policy_condition_type tag_type = { "tag", tag_holds, value_free };
static const struct policy_condition_type rpki_type = { "rpki", never_holds };
static const struct policy_action_type metric_type = { "metric/set", 0, no_change, value_free };
static const struct policy_action_type community_type = { "community/add", 0, no_change };
static const struct policy_action_type prepend_type = { "as-path/prepend", 0, no_change };

/* The module that validates is not loaded. */
static bool make_rpki(struct policy_render *render, const struct lyd_node *node, void **value)
{
	policy_render_cannot(render, node, "needs a validator");
	return false;
}

static const struct policy_render_row rows[] = {
	{ .condition = &tag_type, .make = policy_make_uint32 },
	{ .condition = &policy_condition_prefix_list, .make = policy_make_prefix_list },
	{ .condition = &rpki_type, .make = make_rpki },
	{ .action = &metric_type, .make = policy_make_uint32 },
	{ .action = &community_type, .make = policy_make_none, .leaves = "community well-known" },
	{ .action = &prepend_type, .make = policy_make_none, .leaves = "last-as sequence repeat" },
	{},
};

static const struct policy_daemon test_daemon = { .rows = rows, .value_new = value_new };

/* ---- the configurations ---- */

static bool commit(const char *policy)
{
	char *data = darr_strdup("{\"frr-policy:policy\":{");
	char reason[8192];
	struct lyd_node *tree;
	bool taken;

	darr_in_strcat(data, policy);
	darr_in_strcat(data, "},\"frr-vrf:vrf\":[{\"name\":\"default\"}]}");
	tree = policy_tree(data, reason, sizeof(reason));
	if (!tree)
		printf("   %s\n   %s\n", data, reason);
	assert(tree);
	taken = render_commit(tree);
	lyd_free_all(tree);
	darr_free(data);
	return taken;
}

#define PREFIX(prefix, type, more) "{\"ip-prefix\":\"" prefix "\",\"type\":\"" type "\"" more "}"
#define NETS_CONTENT                                                                               \
	PREFIX("10.0.0.0/8", "range", ",\"min-length\":16,\"max-length\":24")                      \
	"," PREFIX("10.1.0.0/16", "exact",                                                         \
		   "") "," PREFIX("10.1.0.0/16", "longer",                                         \
				  "") "," PREFIX("192.0.2.0/24", "through",                        \
						 ",\"max-length\":30") "," PREFIX("2001:db8::/32", \
										  "orlonger", "")
#define LISTS(nets)                                                                               \
	"\"prefix-list\":["                                                                       \
	"{\"name\":\"EMPTY\"},"                                                                   \
	"{\"name\":\"NETS\",\"prefix\":[" nets "]},"                                              \
	"{\"name\":\"SIX\",\"prefix\":[" PREFIX("2001:db8:6::/48", "exact", "") "]}]"

#define ENTRY(name, from, action)                                                                 \
	"{\"name\":\"" name "\",\"from\":{" from "},\"action\":{" action "}}"
#define NEXT ENTRY("next", "\"tag\":1", "\"type\":\"next-entry\",\"metric\":{\"set\":10}")
#define CALL                                                                                      \
	ENTRY("call", "\"tag\":2,\"policy\":\"CALLED\"",                                          \
	      "\"type\":\"accept\",\"community\":{\"add\":{\"community\":["                       \
	      "{\"global-admin\":65000,\"local-admin\":1},"                                       \
	      "{\"global-admin\":65000,\"local-admin\":2}],\"well-known\":[\"no-export\"]}},"     \
	      "\"as-path\":{\"prepend\":{\"sequence\":["                                          \
	      "{\"name\":\"a\",\"as-number\":65001,\"repeat\":2}]}}")
#define NETS                                                                                      \
	ENTRY("nets", "\"family\":[\"ipv4-unicast\",\"ipv6-unicast\"],\"prefix-list\":\"NETS\"",  \
	      "\"type\":\"reject\"")
#define BROKEN                                                                                    \
	ENTRY("broken", "\"tag\":4,\"rpki\":\"valid\"",                                           \
	      "\"type\":\"accept\",\"weight\":5,\"metric\":{\"set\":20}")
#define LEAVE(name) ENTRY(name, "\"tag\":5", "\"type\":\"next-policy\"")
#define DEFAULT	    "\"default-action\":{\"type\":\"accept\",\"metric\":{\"set\":30}}"

/* The others that are there: one that is called, one without an entry, one with a broken end. */
#define OTHERS                                                                                     \
	",{\"name\":\"CALLED\",\"entry\":[" ENTRY("all", "",                                       \
						  "\"type\":\"accept\"") "]},"                     \
									 "{\"name\":\"NOTHING\"}," \
									 "{\"name\":\"WEIGHT\",\"default-action\":{\"type\":\"accept\",\"weight\":5}}"
#define POLICIES(entries)                                                                         \
	"\"policy-statement\":[{\"name\":\"EVERY\",\"entry\":[" entries "]," DEFAULT "}" OTHERS "]"

#define WHOLE                                                                                     \
	LISTS(NETS_CONTENT) "," POLICIES(NEXT "," CALL "," NETS "," BROKEN "," LEAVE("leave"))

/* ---- the commands ---- */

/* What the command says, good until the next one. */
static const char *say(const char *command, int *result)
{
	static char *said;
	struct vty *vty = vty_new();
	char *from, *to;

	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	*result = cmd_execute(vty, command, NULL, 0);
	XFREE(MTYPE_TMP, said);
	said = buffer_getstr(vty->obuf);
	vty_close(vty);
	/* a terminal has the ends of its lines in two characters */
	for (from = to = said; *from; from++)
		if (*from != '\r')
			*to++ = *from;
	*to = '\0';
	return said;
}

static bool says_as(const char *command, int result, const char *text)
{
	int got;
	const char *said = say(command, &got);

	if (got != result)
		printf("   %s: the result is %d, not %d\n", command, got, result);
	if (!strmatch(said, text))
		printf("   %s says\n%s   and not\n%s", command, said, text);
	return got == result && strmatch(said, text);
}

static bool says(const char *command, const char *text)
{
	return says_as(command, CMD_SUCCESS, text);
}

static bool says_json(const char *command, const char *text)
{
	int got;
	const char *said = say(command, &got);
	json_object *one = json_tokener_parse(said), *two = json_tokener_parse(text);
	bool right = one && two && json_object_equal(one, two);

	if (!right)
		printf("   %s says\n%s   and not\n%s\n", command, said, text);
	json_object_put(one);
	json_object_put(two);
	return right;
}

/* A walk of the policy for a route of IPv4 with the tag. */
static bool ask(const char *policy, const char *text, uint32_t tag)
{
	struct policy_statement *statement =
		policy_config_find(POLICY_STATEMENT, policy)->statement;
	struct prefix prefix;
	const struct policy_route route = { .family = POLICY_FAMILY_IPV4_UNICAST,
					    .prefix = &prefix,
					    .match = &tag };

	assert(str2prefix(text, &prefix));
	return policy_apply(&statement, 1, &route, NULL);
}

/*
 * Six walks: the third entry decides two, the default action two, each other
 * entry one, but for the broken one. An entry counts the routes that it is
 * asked about, those that no entry before it decided.
 */
static void ask_all(void)
{
	(void)ask("EVERY", "172.16.0.0/16", 1);
	(void)ask("EVERY", "172.16.0.0/16", 2);
	(void)ask("EVERY", "10.1.0.0/16", 3);
	(void)ask("EVERY", "10.2.0.0/16", 3);
	(void)ask("EVERY", "172.16.0.0/16", 4);
	(void)ask("EVERY", "172.16.0.0/16", 5);
}

#define EVERY_HEAD(invoked, uses) "route-map: EVERY Invoked: " invoked " Uses: " uses "\n"
#define NEXT_SAID(position, hits)                                                                 \
	" next-entry, sequence " position ", entry next Invoked " hits "\n"                       \
	"  From:\n"                                                                               \
	"    tag 1\n"                                                                             \
	"  Action:\n"                                                                             \
	"    metric/set 10\n"
#define CALL_SAID(position, hits)                                                                 \
	" accept, sequence " position ", entry call Invoked " hits "\n"                           \
	"  From:\n"                                                                               \
	"    tag 2\n"                                                                             \
	"    policy CALLED\n"                                                                     \
	"  Action:\n"                                                                             \
	"    community/add 65000:1 65000:2 well-known no-export\n"                                \
	"    as-path/prepend sequence a as-number 65001 repeat 2\n"
#define NETS_SAID(position, hits)                                                                 \
	" reject, sequence " position ", entry nets Invoked " hits "\n"                           \
	"  From:\n"                                                                               \
	"    family ipv4-unicast ipv6-unicast\n"                                                  \
	"    prefix-list NETS\n"                                                                  \
	"  Action:\n"
#define BROKEN_SAID(position, hits)                                                               \
	" accept, sequence " position ", entry broken Invoked " hits "\n"                         \
	"  Inactive here, never matches:\n"                                                       \
	"    rpki: rpki needs a validator\n"                                                      \
	"    weight: not applied by this daemon\n"                                                \
	"  From:\n"                                                                               \
	"    tag 4\n"                                                                             \
	"  Action:\n"                                                                             \
	"    metric/set 20\n"
#define LEAVE_SAID(position, name, hits)                                                          \
	" next-policy, sequence " position ", entry " name " Invoked " hits "\n"                  \
	"  From:\n"                                                                               \
	"    tag 5\n"                                                                             \
	"  Action:\n"
#define DEFAULT_SAID(hits)                                                                        \
	" default-action accept Invoked " hits "\n"                                               \
	"  Action:\n"                                                                             \
	"    metric/set 30\n"

#define CALLED_SAID(invoked)                                                                      \
	"route-map: CALLED Invoked: " invoked " Uses: 1\n"                                        \
	" accept, sequence 1, entry all Invoked " invoked "\n"                                    \
	"  From:\n"                                                                               \
	"  Action:\n"
#define NOTHING_SAID "route-map: NOTHING Invoked: 0 Uses: 0\n"
#define WEIGHT_SAID                                                                               \
	"route-map: WEIGHT Invoked: 0 Uses: 0\n"                                                  \
	" default-action accept Invoked 0\n"                                                      \
	"  Inactive here, counts as not set:\n"                                                   \
	"    weight: not applied by this daemon\n"                                                \
	"  Action:\n"

#define EVERY_JSON                                                                                \
	"{\"EVERY\":{\"invoked\":6,\"useCount\":0,\"rules\":["                                    \
	"{\"sequenceNumber\":1,\"name\":\"next\",\"type\":\"next-entry\",\"invoked\":6,"          \
	"\"matchClauses\":[\"tag 1\"],\"setClauses\":[\"metric/set 10\"]},"                       \
	"{\"sequenceNumber\":2,\"name\":\"call\",\"type\":\"accept\",\"invoked\":6,"              \
	"\"matchClauses\":[\"tag 2\",\"policy CALLED\"],"                                         \
	"\"setClauses\":[\"community/add 65000:1 65000:2 well-known no-export\","                 \
	"\"as-path/prepend sequence a as-number 65001 repeat 2\"]},"                              \
	"{\"sequenceNumber\":3,\"name\":\"nets\",\"type\":\"reject\",\"invoked\":5,"              \
	"\"matchClauses\":[\"family ipv4-unicast ipv6-unicast\",\"prefix-list NETS\"],"           \
	"\"setClauses\":[]},"                                                                     \
	"{\"sequenceNumber\":4,\"name\":\"broken\",\"type\":\"accept\",\"invoked\":3,"            \
	"\"inactiveClauses\":["                                                                   \
	"{\"clause\":\"rpki\",\"reason\":\"rpki needs a validator\"},"                            \
	"{\"clause\":\"weight\",\"reason\":\"not applied by this daemon\"}],"                     \
	"\"matchClauses\":[\"tag 4\"],\"setClauses\":[\"metric/set 20\"]},"                       \
	"{\"sequenceNumber\":5,\"name\":\"leave\",\"type\":\"next-policy\",\"invoked\":3,"        \
	"\"matchClauses\":[\"tag 5\"],\"setClauses\":[]}],"                                       \
	"\"defaultAction\":{\"type\":\"accept\",\"invoked\":2,"                                   \
	"\"setClauses\":[\"metric/set 30\"]}}}"
#define WEIGHT_JSON                                                                               \
	"{\"WEIGHT\":{\"invoked\":0,\"useCount\":0,\"rules\":[],"                                 \
	"\"defaultAction\":{\"type\":\"accept\",\"invoked\":0,"                                   \
	"\"inactiveClauses\":[{\"clause\":\"weight\","                                            \
	"\"reason\":\"not applied by this daemon\"}],"                                            \
	"\"setClauses\":[]}}}"

static void statements_said(void)
{
	static const char *const names[] = { "EVERY", "NOTHING" };
	struct policy_chain *one, *two;

	assert(commit(WHOLE));
	ask_all();
	check("a policy with every kind of entry",
	      says("show route-map EVERY",
		   "NONE:\n" EVERY_HEAD("6", "0") NEXT_SAID("1", "6") CALL_SAID("2", "6")
			   NETS_SAID("3", "5") BROKEN_SAID("4", "3") LEAVE_SAID("5", "leave", "3")
				   DEFAULT_SAID("2")));
	check("the policy in JSON", says_json("show route-map EVERY json", EVERY_JSON));
	check("all policies by name",
	      says("show route-map",
		   "NONE:\n" CALLED_SAID("1") EVERY_HEAD("6", "0") NEXT_SAID("1", "6")
			   CALL_SAID("2", "6") NETS_SAID("3", "5") BROKEN_SAID("4", "3")
				   LEAVE_SAID("5", "leave", "3") DEFAULT_SAID("2")
					   NOTHING_SAID WEIGHT_SAID));
	check("a policy that is not there",
	      says("show route-map NOBODY", "NONE:\nNONE: 'route-map NOBODY' not found\n") &&
		      says_json("show route-map NOBODY json", "{}") &&
		      says("clear route-map counters NOBODY",
			   "NONE: 'route-map NOBODY' not found\n"));

	/* two places with one chain, one place with another */
	one = policy_chain_hold_names(POLICY_STATEMENT, names, 2);
	two = policy_chain_hold_names(POLICY_STATEMENT, names, 1);
	(void)policy_chain_hold(one);
	check("the places that name a policy",
	      says("show route-map NOTHING", "NONE:\nroute-map: NOTHING Invoked: 0 Uses: 2\n") &&
		      says_json("show route-map-unused json", WEIGHT_JSON));
	policy_chain_release(one);
	policy_chain_release(one);
	policy_chain_release(two);
	check("the policies that nothing names",
	      says("show route-map-unused",
		   "\nNONE:\n" EVERY_HEAD("6", "0") NEXT_SAID("1", "6") CALL_SAID("2", "6")
			   NETS_SAID("3", "5") BROKEN_SAID("4", "3") LEAVE_SAID("5", "leave", "3")
				   DEFAULT_SAID("2") NOTHING_SAID WEIGHT_SAID));
}

static void statements_counted(void)
{
	/* another content of one entry, and an entry in front of all */
	assert(commit(LISTS(NETS_CONTENT) "," POLICIES(
		ENTRY("first", "\"tag\":99", "\"type\":\"reject\"") "," LEAVE("leave") "," NETS)));
	check("the counters of the entries that a change moves",
	      says("show route-map EVERY",
		   "NONE:\n" EVERY_HEAD("6", "0") " reject, sequence 1, entry first Invoked 0\n  From:\n    tag 99\n  Action:\n" LEAVE_SAID(
			   "2", "leave", "3") NETS_SAID("3", "5") DEFAULT_SAID("2")));
	assert(commit(LISTS(NETS_CONTENT) "," POLICIES(LEAVE("gone") "," NETS)));
	check("an entry with another name begins anew",
	      says("show route-map EVERY",
		   "NONE:\n" EVERY_HEAD("6", "0") LEAVE_SAID("1", "gone", "0") NETS_SAID("2", "5")
			   DEFAULT_SAID("2")));

	(void)ask("CALLED", "10.0.0.0/8", 0);
	check("the counters of one policy are cleared",
	      says("clear route-map counters EVERY", "") &&
		      says("show route-map EVERY",
			   "NONE:\n" EVERY_HEAD("0", "0") LEAVE_SAID("1", "gone", "0")
				   NETS_SAID("2", "0") DEFAULT_SAID("0")) &&
		      says("show route-map CALLED",
			   "NONE:\nroute-map: CALLED Invoked: 2 Uses: 0\n"
			   " accept, sequence 1, entry all Invoked 2\n  From:\n  Action:\n"));
	check("the counters of all policies are cleared",
	      says("clear route-map counters", "") &&
		      says("show route-map CALLED",
			   "NONE:\nroute-map: CALLED Invoked: 0 Uses: 0\n"
			   " accept, sequence 1, entry all Invoked 0\n  From:\n  Action:\n"));

	(void)ask("CALLED", "10.0.0.0/8", 0);
	assert(commit(LISTS(NETS_CONTENT)) && commit(WHOLE));
	check("a policy that was gone begins anew",
	      says("show route-map CALLED", "NONE:\n" CALLED_SAID("0")));
}

#define V4 "NONE: ip prefix-list "
#define V6 "NONE: ipv6 prefix-list "
#define NETS4(ten, exact, longer, documentation)                                                  \
	"   10.0.0.0/8 range min-length 16 max-length 24 (hit count: " ten ")\n"                  \
	"   10.1.0.0/16 exact (hit count: " exact ")\n"                                           \
	"   10.1.0.0/16 longer (hit count: " longer ")\n"                                         \
	"   192.0.2.0/24 through max-length 30 (hit count: " documentation ")\n"

#define NETS4_JSON                                                                                \
	"{\"NETS\":{\"addressFamily\":\"IPv4\",\"count\":4,\"entries\":["                         \
	"{\"prefix\":\"10.0.0.0/8\",\"type\":\"range\",\"minimumPrefixLength\":16,"               \
	"\"maximumPrefixLength\":24,\"hitCount\":1},"                                             \
	"{\"prefix\":\"10.1.0.0/16\",\"type\":\"exact\",\"minimumPrefixLength\":16,"              \
	"\"maximumPrefixLength\":16,\"hitCount\":1},"                                             \
	"{\"prefix\":\"10.1.0.0/16\",\"type\":\"longer\",\"minimumPrefixLength\":17,"             \
	"\"maximumPrefixLength\":32,\"hitCount\":1},"                                             \
	"{\"prefix\":\"192.0.2.0/24\",\"type\":\"through\",\"minimumPrefixLength\":24,"           \
	"\"maximumPrefixLength\":30,\"hitCount\":0}]}}"
#define NETS6_SUMMARY_JSON                                                                        \
	"{\"NETS\":{\"addressFamily\":\"IPv6\",\"count\":1,"                                      \
	"\"rangeEntries\":1}}"
#define NETS6_DETAIL_JSON                                                                         \
	"{\"NETS\":{\"addressFamily\":\"IPv6\",\"count\":1,"                                      \
	"\"rangeEntries\":1,\"entries\":["                                                        \
	"{\"prefix\":\"2001:db8::/32\",\"type\":\"orlonger\","                                    \
	"\"minimumPrefixLength\":32,\"maximumPrefixLength\":128,"                                 \
	"\"hitCount\":0}]}}"

static void prefixes_said(void)
{
	/* the hits of ask_all() before this are those of the list too */
	assert(commit("") && commit(WHOLE));
	ask_all();
	(void)ask("EVERY", "10.1.128.0/17", 3);

	check("the entries of a prefix list",
	      says("show ip prefix-list NETS", V4 "NETS: 4 entries\n" NETS4("1", "1", "1", "0")) &&
		      says("show ipv6 prefix-list NETS",
			   V6 "NETS: 1 entries\n   2001:db8::/32 orlonger (hit count: 0)\n"));
	check("the prefix list in JSON", says_json("show ip prefix-list NETS json", NETS4_JSON));
	check("the summary and the detail of a prefix list",
	      says("show ip prefix-list summary NETS",
		   V4 "NETS:\n   count: 4, range entries: 3\n") &&
		      says("show ip prefix-list detail NETS", V4
			   "NETS:\n   count: 4, range entries: 3\n" NETS4("1", "1", "1", "0")) &&
		      says_json("show ipv6 prefix-list summary NETS json", NETS6_SUMMARY_JSON) &&
		      says_json("show ipv6 prefix-list detail NETS json", NETS6_DETAIL_JSON));
	check("all prefix lists that have the family or nothing",
	      says("show ip prefix-list",
		   V4 "EMPTY: 0 entries\n" V4 "NETS: 4 entries\n" NETS4("1", "1", "1", "0")) &&
		      says("show ipv6 prefix-list summary",
			   V6 "EMPTY:\n   count: 0, range entries: 0\n" V6
			      "NETS:\n   count: 1, range entries: 1\n" V6
			      "SIX:\n   count: 1, range entries: 0\n") &&
		      says("show ip prefix-list SIX", V4 "SIX: 0 entries\n"));
	check("a prefix list that is not there",
	      says_as("show ip prefix-list NOBODY", CMD_WARNING,
		      "% Can't find specified prefix-list\n") &&
		      says_json("show ipv6 prefix-list NOBODY json", "{}") &&
		      says_as("show ip prefix-list NOBODY 10.0.0.0/8", CMD_WARNING,
			      "% Can't find specified prefix-list\n") &&
		      says_as("clear ip prefix-list NOBODY", CMD_WARNING,
			      "% Can't find specified prefix-list\n"));
	check("the entries that take a prefix, and the one that decides",
	      says("show ip prefix-list NETS 10.1.128.0/17",
		   "   10.0.0.0/8 range min-length 16 max-length 24 (hit count: 1)\n"
		   "   10.1.0.0/16 longer (hit count: 1)\n") &&
		      says("show ip prefix-list NETS 10.1.0.0/16 first-match",
			   "   10.1.0.0/16 exact (hit count: 1)\n") &&
		      says("show ip prefix-list NETS 10.0.0.0/8", "") &&
		      says("show ip prefix-list NETS 10.0.0.0/8 first-match", ""));
	check("the entries below a prefix",
	      says("show ip prefix-list NETS 10.1.0.0/16 longer",
		   "   10.1.0.0/16 exact (hit count: 1)\n"
		   "   10.1.0.0/16 longer (hit count: 1)\n") &&
		      says("show ipv6 prefix-list NETS ::/0 longer",
			   "   2001:db8::/32 orlonger (hit count: 0)\n"));
	check("whether a prefix list takes a prefix",
	      says("debug prefix-list NETS match 10.1.128.0/17",
		   "prefix-list NETS takes 10.1.128.0/17: 10.1.0.0/16 longer\n") &&
		      says_as("debug prefix-list NETS match 10.0.0.0/8", CMD_WARNING,
			      "prefix-list NETS does not take 10.0.0.0/8\n") &&
		      says("debug prefix-list NETS match 10.1.2.3/32 address-mode",
			   "prefix-list NETS takes 10.1.2.3/32: 10.1.0.0/16 exact\n") &&
		      says_as("debug prefix-list NOBODY match 10.0.0.0/8", CMD_WARNING,
			      "% Can't find specified prefix-list\n"));
}

static void prefixes_counted(void)
{
	/* the entry with a range is gone, and one is new */
	assert(commit(LISTS(PREFIX("10.1.0.0/16", "longer",
				   "") "," PREFIX("10.1.0.0/16", "exact",
						  "") "," PREFIX("10.9.0.0/16", "exact",
								 "")) "," POLICIES(NETS)));
	check("the hits of the entries that stay",
	      says("show ip prefix-list NETS", V4 "NETS: 3 entries\n"
						  "   10.1.0.0/16 exact (hit count: 1)\n"
						  "   10.1.0.0/16 longer (hit count: 1)\n"
						  "   10.9.0.0/16 exact (hit count: 0)\n"));

	assert(commit(WHOLE));
	(void)policy_prefix_set_match(policy_config_find(POLICY_PREFIXES, "NETS")->prefixes.set,
				      &(struct prefix){
					      .family = AF_INET6,
					      .prefixlen = 48,
					      .u.prefix6.s6_addr = { 0x20, 0x01, 0x0d, 0xb8 } },
				      false);
	ask_all();
	(void)ask("EVERY", "192.0.2.0/25", 3);
	check("the hits of the entries that cover a prefix are cleared",
	      says("clear ip prefix-list NETS 10.1.5.0/24", "") &&
		      says("show ip prefix-list NETS",
			   V4 "NETS: 4 entries\n" NETS4("0", "0", "0", "1")));
	check("the hits of a family are cleared",
	      says("clear ip prefix-list NETS", "") &&
		      says("show ip prefix-list NETS",
			   V4 "NETS: 4 entries\n" NETS4("0", "0", "0", "0")) &&
		      says("show ipv6 prefix-list NETS",
			   V6 "NETS: 1 entries\n   2001:db8::/32 orlonger (hit count: 1)\n") &&
		      says("clear ipv6 prefix-list", "") &&
		      says("show ipv6 prefix-list NETS",
			   V6 "NETS: 1 entries\n   2001:db8::/32 orlonger (hit count: 0)\n"));
}

int main(int argc, char **argv)
{
	struct event_loop *loop = event_master_create(NULL);

	render_begin(loop, &test_daemon, NULL);
	prefix_list_init();
	route_map_init();

	statements_said();
	statements_counted();
	prefixes_said();
	prefixes_counted();

	assert(commit(""));
	check("nothing is said of an empty configuration",
	      says("show route-map", "NONE:\n") &&
		      says("show route-map-unused", "\nNONE: None\n") &&
		      says_json("show route-map json", "{}") && says("show ip prefix-list", "") &&
		      says_json("show ip prefix-list json", "{}"));

	render_end();
	route_map_finish();
	prefix_list_reset();
	check("no memory is left", !memory_is_left());
	event_master_free(loop);
	return failed;
}
