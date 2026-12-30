// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Every change from one small configuration of policies to another.
 *
 * A state has two statements, of which the first may ask the second, a prefix
 * list, a community list and a VRF, each absent or with one of a few contents.
 * Each pair of states, in both directions, is one commit of the walk. After it
 * - the objects, what they decide and what they answer are those that the new
 *   state gives when it is built from nothing,
 * - the release step had the names whose content differs, whatever their
 *   descriptions say, and the statements that reach one of them, and no more,
 * - each name is held as often as a statement points to it,
 * - a statement that somebody holds is where it was.
 *
 * What a state decides is worked out here from its parts as well.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "tests/lib/policy_render_test.h"

static bool failed;

static void check(const char *what, unsigned int wrong)
{
	printf("%s: %s\n", what, wrong ? "failed!" : "OK");
	if (wrong)
		printf("   %u times\n", wrong);
	failed = failed || wrong;
}

/* ---- the states ---- */

/* The entries of the first statement. The second of them needs all other names. */
enum first {
	FIRST_ABSENT,
	FIRST_DEFAULT,
	FIRST_ONE,
	FIRST_ONE_TWO,
	FIRST_TWO_ONE,
	FIRST_TWO,
	FIRST_ONE_BROKEN,
	FIRST_END,
};

/* The second statement: absent, by the prefix list with a change, by a tag without one. */
enum second { SECOND_ABSENT, SECOND_PREFIX, SECOND_TAG, SECOND_END };
/* The last has the content of the one before it, with other descriptions. */
enum prefixes { PREFIXES_ABSENT, PREFIXES_16, PREFIXES_8, PREFIXES_8_DESCRIBED, PREFIXES_END };
enum communities { COMMUNITIES_ABSENT, COMMUNITIES_1, COMMUNITIES_2, COMMUNITIES_END };
/* Without a linux-vrf it is the name. */
enum source_vrf { VRF_ABSENT, VRF_NAME, VRF_LINUX, VRF_END };

struct state {
	enum first first;
	enum second second;
	enum prefixes prefixes;
	enum communities communities;
	enum source_vrf vrf;
	/* built from nothing */
	char *text;
};

static struct state *states;

/* The names of a state, for a set of them. */
enum name { NAME_FIRST, NAME_SECOND, NAME_PREFIXES, NAME_COMMUNITIES, NAME_VRF, NAME_END };

static const struct {
	enum policy_kind kind;
	const char *name;
} names[] = {
	[NAME_FIRST] = { POLICY_STATEMENT, "FIRST" },
	[NAME_SECOND] = { POLICY_STATEMENT, "SECOND" },
	[NAME_PREFIXES] = { POLICY_PREFIXES, "NETS" },
	[NAME_COMMUNITIES] = { POLICY_COMMUNITIES, "TAGGED" },
	[NAME_VRF] = { POLICY_VRF, "red" },
};

static bool has_one(const struct state *state)
{
	return state->first == FIRST_ONE || state->first == FIRST_ONE_TWO ||
	       state->first == FIRST_TWO_ONE;
}

static bool has_two(const struct state *state)
{
	return state->first == FIRST_ONE_TWO || state->first == FIRST_TWO_ONE ||
	       state->first == FIRST_TWO;
}

/* The names that the content of a statement of the state points to. */
static unsigned int points_to(const struct state *state, enum name name)
{
	unsigned int all = 0;

	if (name == NAME_SECOND)
		return state->second == SECOND_PREFIX ? 1U << NAME_PREFIXES : 0;
	if (name != NAME_FIRST)
		return 0;
	if (has_one(state) || state->first == FIRST_ONE_BROKEN)
		all |= 1U << NAME_PREFIXES;
	if (has_two(state))
		all |= 1U << NAME_SECOND | 1U << NAME_COMMUNITIES | 1U << NAME_VRF;
	return all;
}

static bool is_there(const struct state *state, enum name name)
{
	switch (name) {
	case NAME_FIRST:
		return state->first != FIRST_ABSENT;
	case NAME_SECOND:
		return state->second != SECOND_ABSENT;
	case NAME_PREFIXES:
		return state->prefixes != PREFIXES_ABSENT;
	case NAME_COMMUNITIES:
		return state->communities != COMMUNITIES_ABSENT;
	case NAME_VRF:
		return state->vrf != VRF_ABSENT;
	case NAME_END:
		break;
	}
	return false;
}

/* No statement names what is not there. */
static bool is_closed(const struct state *state)
{
	const unsigned int wanted = points_to(state, NAME_FIRST) | points_to(state, NAME_SECOND);

	for (enum name name = 0; name < NAME_END; name++)
		if (CHECK_FLAG(wanted, 1U << name) && !is_there(state, name))
			return false;
	return true;
}

/* What nobody asks about is there in one form or absent, the last two together. */
static bool is_worth_it(const struct state *state)
{
	const unsigned int wanted = points_to(state, NAME_FIRST) | points_to(state, NAME_SECOND);

	if (!CHECK_FLAG(wanted, 1U << NAME_PREFIXES) && state->prefixes != PREFIXES_ABSENT &&
	    state->prefixes != PREFIXES_8)
		return false;
	return has_two(state) ||
	       (state->communities == COMMUNITIES_ABSENT && state->vrf == VRF_ABSENT) ||
	       (state->communities == COMMUNITIES_1 && state->vrf == VRF_NAME);
}

static void states_make(void)
{
	const unsigned int count = FIRST_END * SECOND_END * PREFIXES_END * COMMUNITIES_END *
				   VRF_END;
	struct state state = {};
	unsigned int rest;

	for (unsigned int number = 0; number < count; number++) {
		rest = number;
		state.first = rest % FIRST_END;
		rest /= FIRST_END;
		state.second = rest % SECOND_END;
		rest /= SECOND_END;
		state.prefixes = rest % PREFIXES_END;
		rest /= PREFIXES_END;
		state.communities = rest % COMMUNITIES_END;
		state.vrf = rest / COMMUNITIES_END;
		if (is_closed(&state) && is_worth_it(&state))
			*darr_append(states) = state;
	}
}

#define ENTRY_ONE                                                                                 \
	"{\"name\":\"one\",\"from\":{\"tag\":1,\"prefix-list\":\"NETS\"},"                        \
	"\"action\":{\"type\":\"accept\",\"metric\":{\"set\":10}}}"
#define ENTRY_ONE_BROKEN                                                                          \
	"{\"name\":\"one\",\"from\":{\"rpki\":\"valid\",\"prefix-list\":\"NETS\"},"               \
	"\"action\":{\"type\":\"accept\",\"metric\":{\"set\":10}}}"
#define ENTRY_TWO                                                                                   \
	"{\"name\":\"two\",\"from\":{\"community\":{\"list\":\"TAGGED\",\"match\":\"any-member\"}," \
	"\"source-vrf\":\"red\",\"policy\":\"SECOND\"},\"action\":{\"type\":\"accept\"}}"
#define FIRST_TEXT(entries)                                                                       \
	"{\"name\":\"FIRST\",\"entry\":[" entries "],\"default-action\":{\"type\":\"reject\"}}"

static const char *const first_text[] = {
	[FIRST_ABSENT] = "",
	/* no row has the weight, so there is no default action */
	[FIRST_DEFAULT] = "{\"name\":\"FIRST\",\"default-action\":"
			  "{\"type\":\"accept\",\"weight\":5,\"metric\":{\"set\":30}}}",
	[FIRST_ONE] = FIRST_TEXT(ENTRY_ONE),
	[FIRST_ONE_TWO] = FIRST_TEXT(ENTRY_ONE "," ENTRY_TWO),
	[FIRST_TWO_ONE] = FIRST_TEXT(ENTRY_TWO "," ENTRY_ONE),
	[FIRST_TWO] = FIRST_TEXT(ENTRY_TWO),
	[FIRST_ONE_BROKEN] = FIRST_TEXT(ENTRY_ONE_BROKEN),
};

static const char *const second_text[] = {
	[SECOND_ABSENT] = "",
	/* two entries with a list, which is what a statement has an index for */
	[SECOND_PREFIX] = "{\"name\":\"SECOND\",\"entry\":[{\"name\":\"none\","
			  "\"from\":{\"tag\":9,\"prefix-list\":\"NETS\"},"
			  "\"action\":{\"type\":\"reject\"}},{\"name\":\"nets\","
			  "\"from\":{\"prefix-list\":\"NETS\"},"
			  "\"action\":{\"type\":\"accept\",\"metric\":{\"set\":20}}}]}",
	[SECOND_TAG] = "{\"name\":\"SECOND\",\"entry\":[{\"name\":\"tag\",\"from\":{\"tag\":2},"
		       "\"action\":{\"type\":\"reject\"}}],"
		       "\"default-action\":{\"type\":\"accept\"}}",
};

static const char *const prefixes_text[] = {
	[PREFIXES_ABSENT] = "",
	[PREFIXES_16] = "{\"name\":\"NETS\",\"prefix\":"
			"[{\"ip-prefix\":\"10.1.0.0/16\",\"type\":\"orlonger\"}]}",
	[PREFIXES_8] = "{\"name\":\"NETS\",\"prefix\":"
		       "[{\"ip-prefix\":\"10.0.0.0/8\",\"type\":\"orlonger\"}]}",
	[PREFIXES_8_DESCRIBED] = "{\"name\":\"NETS\",\"description\":\"ours\",\"prefix\":"
				 "[{\"ip-prefix\":\"10.0.0.0/8\",\"type\":\"orlonger\","
				 "\"description\":\"all\"}]}",
};

static const char *const communities_text[] = {
	[COMMUNITIES_ABSENT] = "",
	[COMMUNITIES_1] = "{\"name\":\"TAGGED\",\"community\":"
			  "[{\"global-admin\":64500,\"local-admin\":1}]}",
	[COMMUNITIES_2] = "{\"name\":\"TAGGED\",\"community\":"
			  "[{\"global-admin\":64500,\"local-admin\":2}]}",
};

static const char *const vrf_text[] = {
	[VRF_ABSENT] = "",
	[VRF_NAME] = ",{\"name\":\"red\"}",
	[VRF_LINUX] = ",{\"name\":\"red\",\"linux-vrf\":\"vrf-red\"}",
};

static struct lyd_node *state_tree(const struct state *state)
{
	char *data = darr_strdup("{\"frr-policy:policy\":{\"policy-statement\":[");
	char reason[8192];
	struct lyd_node *tree;

	darr_in_strcat(data, first_text[state->first]);
	if (state->first != FIRST_ABSENT && state->second != SECOND_ABSENT)
		darr_in_strcat(data, ",");
	darr_in_strcat(data, second_text[state->second]);
	darr_in_strcat(data, "],\"prefix-list\":[");
	darr_in_strcat(data, prefixes_text[state->prefixes]);
	darr_in_strcat(data, "],\"community-list\":[");
	darr_in_strcat(data, communities_text[state->communities]);
	darr_in_strcat(data, "]},\"frr-vrf:vrf\":[{\"name\":\"default\"}");
	darr_in_strcat(data, vrf_text[state->vrf]);
	darr_in_strcat(data, "]}");
	tree = policy_tree(data, reason, sizeof(reason));
	if (!tree)
		printf("   %s\n   %s\n", data, reason);
	assert(tree);
	darr_free(data);
	return tree;
}

/* ---- the daemon ---- */

struct route {
	uint32_t tag;
	uint8_t community[POLICY_COMMUNITY_SIZE];
	const char *vrf;
	uint32_t metric;
};

DEFINE_MTYPE_STATIC(LIB, TEST_VALUE, "Policy test value");

static void *value_new(size_t size)
{
	return XCALLOC(MTYPE_TEST_VALUE, size);
}

static void value_free(void *value)
{
	XFREE(MTYPE_TEST_VALUE, value);
}

static bool tag_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return ((const struct route *)object)->tag == *(const uint32_t *)value;
}

static bool community_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct policy_value_list *list = value;

	return policy_value_set_any(list->values, ((const struct route *)object)->community, 1);
}

static bool vrf_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct policy_vrf *vrf = value;

	return vrf->linux_name && strmatch(vrf->linux_name, ((const struct route *)object)->vrf);
}

static bool rpki_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return true;
}

static void metric_change(const void *value, const struct prefix *prefix, void *object)
{
	((struct route *)object)->metric = *(const uint32_t *)value;
}

static const struct policy_condition_type tag_type = { "tag", tag_holds, value_free };
static const struct policy_condition_type community_type = { "community", community_holds };
static const struct policy_condition_type vrf_type = { "source-vrf", vrf_holds };
static const struct policy_condition_type rpki_type = { "rpki", rpki_holds, NULL,
							1U << POLICY_ASK_RPKI };
static const struct policy_action_type metric_type = { "metric/set", 0, metric_change, value_free,
						       1U << POLICY_ASK_CHANGES };

static bool make_communities(struct policy_render *render, const struct lyd_node *node,
			     void **value)
{
	*value = &policy_render_name(render, POLICY_COMMUNITIES, policy_render_leaf(node, "list"))
			  ->values;
	return true;
}

/* The module that validates is not loaded. */
static bool make_rpki(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return false;
}

static const struct policy_render_row rows[] = {
	{ .condition = &tag_type, .make = policy_make_uint32 },
	{ .condition = &policy_condition_prefix_list, .make = policy_make_prefix_list },
	{ .condition = &community_type, .make = make_communities, .leaves = "list match" },
	{ .condition = &vrf_type, .make = policy_make_vrf },
	{ .condition = &rpki_type, .make = make_rpki },
	{ .action = &metric_type, .make = policy_make_uint32 },
	{},
};

static const struct policy_daemon test_daemon = { .rows = rows, .value_new = value_new };

static void read_communities(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s/list=%s", path, THING_NAME(value, policy_value_list, values));
	line_add(lines, "%s/match=any-member", path);
}

static const struct row_reader readers[] = {
	{ "from/tag", read_number },
	{ "from/prefix-list", read_prefix_list },
	{ "from/community", read_communities },
	{ "from/source-vrf", read_vrf },
	{ "action/metric/set", read_number },
	{},
};

static bool leaf_is_applied(const char *path, const struct lyd_node *leaf)
{
	return !strmatch(path, "from/rpki") && !strmatch(path, "action/weight");
}

/* ---- what a state decides ---- */

static const char *const probe_prefixes[] = { "10.1.2.0/24", "10.2.0.0/16", "192.0.2.0/24" };
static const char *const probe_vrfs[] = { "red", "vrf-red" };

#define PROBES (array_size(probe_prefixes) * 3 * 2 * array_size(probe_vrfs))

static void probe(unsigned int number, struct route *route, struct prefix *prefix)
{
	(void)str2prefix(probe_prefixes[number % array_size(probe_prefixes)], prefix);
	number /= array_size(probe_prefixes);
	*route = (struct route){ .tag = 1 + number % 3 };
	number /= 3;
	route->community[0] = 64500 >> 8;
	route->community[1] = 64500 & 0xff;
	route->community[3] = 1 + number % 2;
	route->vrf = probe_vrfs[number / 2];
}

static void *route_copy(const void *object)
{
	struct route *copy = value_new(sizeof(*copy));

	*copy = *(const struct route *)object;
	return copy;
}

static void route_take(void *object, void *copy)
{
	*(struct route *)object = *(struct route *)copy;
	value_free(copy);
}

static const struct policy_route_ops route_ops = { route_copy, route_take, value_free };

static bool decide(struct policy_statement *statement, const struct prefix *prefix,
		   struct route *route, struct policy_result *result)
{
	const struct policy_route what = { .family = POLICY_FAMILY_IPV4_UNICAST,
					   .prefix = prefix,
					   .match = route,
					   .set = route,
					   .ops = &route_ops };

	return policy_apply(&statement, 1, &what, result);
}

static bool in_nets(const struct state *state, unsigned int number)
{
	const unsigned int prefix = number % array_size(probe_prefixes);

	return prefix == 0 || (prefix == 1 && state->prefixes != PREFIXES_16);
}

/* The first statement about a route, from the parts of the state. */
static bool expected(const struct state *state, unsigned int number, uint32_t *metric)
{
	const bool nets = in_nets(state, number);
	struct prefix prefix;
	struct route route;
	bool one, two;

	probe(number, &route, &prefix);
	one = has_one(state) && route.tag == 1 && nets;
	two = has_two(state) &&
	      route.community[3] == (state->communities == COMMUNITIES_1 ? 1 : 2) &&
	      strmatch(route.vrf, state->vrf == VRF_LINUX ? "vrf-red" : "red") &&
	      (state->second == SECOND_PREFIX ? nets : route.tag != 2);
	*metric = 0;
	if (two && (!one || state->first == FIRST_TWO_ONE))
		*metric = state->second == SECOND_PREFIX ? 20 : 0;
	else if (one)
		*metric = 10;
	return one || two;
}

/* An entry that never runs asks nothing and changes nothing. */
static bool expected_answer(const struct state *state, enum policy_question question)
{
	if (question == POLICY_ASK_CHANGES)
		return has_one(state) || (has_two(state) && state->second == SECOND_PREFIX);
	return question == POLICY_ASK_CONDITION && (has_one(state) || has_two(state));
}

static unsigned int decides_wrong(const struct state *state)
{
	struct policy_config *config = policy_config_find(POLICY_STATEMENT, "FIRST");
	struct policy_result result;
	unsigned int wrong = 0;
	struct prefix prefix;
	struct route route;
	uint32_t metric;
	bool accept;

	for (unsigned int i = 0; config && i < PROBES; i++) {
		probe(i, &route, &prefix);
		accept = expected(state, i, &metric);
		if (decide(config->statement, &prefix, &route, &result) != accept ||
		    (accept && route.metric != metric))
			wrong++;
	}
	for (enum policy_question question = 0; config && question < POLICY_ASK_END; question++)
		if (policy_chain_answer(&config->statement, 1, question,
					POLICY_FAMILY_IPV4_UNICAST) !=
		    expected_answer(state, question))
			wrong++;
	return wrong + (is_there(state, NAME_FIRST) != (config != NULL));
}

/* ---- the text of what is there ---- */

static void read_decisions(struct lines *lines, struct policy_config *config)
{
	struct policy_result result;
	struct prefix prefix;
	struct route route;
	char made[3 * PROBES + 1] = "";

	for (unsigned int i = 0; i < PROBES; i++) {
		probe(i, &route, &prefix);
		(void)decide(config->statement, &prefix, &route, &result);
		/* who decided, the entry, and the metric in tens */
		made[3 * i] = 'a' + 2 * result.decider + result.accept;
		made[3 * i + 1] = '0' + (result.decider == POLICY_DECIDER_ENTRY ? result.entry : 0);
		made[3 * i + 2] = '0' + route.metric / 10;
	}
	line_add(lines, "decisions %s: %s", config->obj.name, made);
	for (enum policy_question question = 0; question < POLICY_ASK_END; question++)
		line_add(lines, "answer %s %u: %u", config->obj.name, question,
			 policy_chain_answer(&config->statement, 1, question,
					     POLICY_FAMILY_IPV4_UNICAST));
}

static char *text_now(void)
{
	struct policy_config *config;
	struct lines lines = {};

	read_objects(&lines, readers);
	for (enum name name = NAME_FIRST; name <= NAME_SECOND; name++) {
		config = policy_config_find(POLICY_STATEMENT, names[name].name);
		if (config)
			read_decisions(&lines, config);
	}
	return lines_end(&lines);
}

static unsigned int tree_differs(const struct lyd_node *tree)
{
	struct lines made = {}, told = {};
	char *one, *two;
	bool same;

	read_objects(&made, readers);
	tell_tree(&told, tree, leaf_is_applied);
	one = lines_end(&made);
	two = lines_end(&told);
	same = lines_same("the objects have", one, two);
	darr_free(one);
	darr_free(two);
	return !same;
}

/* ---- the release step ---- */

/* The names that the step of the last commit had, and how often it ran. */
static unsigned int touched, steps;

static void release_step(void)
{
	struct policy_object *obj;

	steps++;
	for (enum name name = 0; name < NAME_VRF; name++) {
		obj = policy_object_find(names[name].kind, 0, POLICY_SPACE_CONFIG,
					 names[name].name);
		if (policy_release_touched(obj))
			touched |= 1U << name;
	}
}

static int prefixes_content(const struct state *state)
{
	return state->prefixes == PREFIXES_8_DESCRIBED ? PREFIXES_8 : state->prefixes;
}

/* The names that change from one state to the other, and what reaches one. */
static unsigned int expected_touched(const struct state *from, const struct state *to)
{
	unsigned int all = 0;

	if (from->prefixes != to->prefixes && prefixes_content(from) != prefixes_content(to))
		all |= 1U << NAME_PREFIXES;
	if (from->communities != to->communities)
		all |= 1U << NAME_COMMUNITIES;
	if (from->vrf != to->vrf)
		all |= 1U << NAME_VRF;
	if (from->second != to->second || CHECK_FLAG(all, points_to(to, NAME_SECOND)))
		all |= 1U << NAME_SECOND;
	if (from->first != to->first || CHECK_FLAG(all, points_to(to, NAME_FIRST)))
		all |= 1U << NAME_FIRST;
	UNSET_FLAG(all, 1U << NAME_VRF);
	return all;
}

/* ---- the walk ---- */

static unsigned int wrong_text, wrong_touched, wrong_steps, wrong_holds, wrong_place, refused;
/* What a chain does for the name that it has. */
static struct policy_object *held;

static bool holds_right(const struct state *state, enum name name)
{
	const struct policy_object *obj =
		policy_object_find(names[name].kind, 0, POLICY_SPACE_CONFIG, names[name].name);
	unsigned int holds = obj && obj == held;

	/* the second statement has two entries with the list */
	if (CHECK_FLAG(points_to(state, NAME_FIRST), 1U << name))
		holds++;
	if (CHECK_FLAG(points_to(state, NAME_SECOND), 1U << name))
		holds += 2;
	if (!obj)
		return !holds && (name == NAME_VRF || !is_there(state, name));
	return obj->holds == holds && obj->present == (name != NAME_VRF && is_there(state, name));
}

/* Print the first few of what is wrong. */
static bool report(unsigned int *wrong, const struct state *from, const struct state *to)
{
	if ((*wrong)++ > 2)
		return false;
	printf("   from %u %u %u %u %u to %u %u %u %u %u:\n", from->first, from->second,
	       from->prefixes, from->communities, from->vrf, to->first, to->second, to->prefixes,
	       to->communities, to->vrf);
	return true;
}

static void change(const struct state *from, const struct state *to, const struct lyd_node *tree)
{
	const unsigned int names_touched = expected_touched(from, to);
	char *text;

	touched = 0;
	steps = 0;
	if (!render_commit(tree))
		refused++;
	if (touched != names_touched && report(&wrong_touched, from, to))
		printf("   the step had %x, not %x\n", touched, names_touched);
	/* a VRF that nobody names is no policy */
	if (steps != !!names_touched && report(&wrong_steps, from, to))
		printf("   %u steps\n", steps);
	for (enum name name = 0; name < NAME_END; name++)
		if (!holds_right(to, name) && report(&wrong_holds, from, to))
			printf("   the holders of %s\n", names[name].name);
	if (held != policy_object_find(POLICY_STATEMENT, 0, POLICY_SPACE_CONFIG, "FIRST"))
		wrong_place++;
	text = text_now();
	if (!strmatch(text, to->text) && report(&wrong_text, from, to))
		(void)lines_same("now", text, to->text);
	darr_free(text);
}

static unsigned int votes;
static bool vote_takes;

static bool vote(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	votes++;
	if (!vote_takes)
		strlcpy(errmsg, "this daemon cannot apply it", errmsg_len);
	return vote_takes;
}

/* A daemon that refuses a policy keeps what it has, and no step runs. */
static unsigned int vote_wrong(const struct lyd_node *tree)
{
	unsigned int wrong = 0;
	char *before = text_now(), *after;

	policy_module_start(&test_daemon, vote);
	votes = steps = 0;
	vote_takes = false;
	wrong += render_commit(tree) || votes != 1 || steps;
	after = text_now();
	wrong += strcmp(before, after) != 0;
	darr_free(after);

	vote_takes = true;
	wrong += !render_commit(tree) || votes != 2 || steps != 1;
	after = text_now();
	wrong += strcmp(before, after) == 0;
	darr_free(after);
	darr_free(before);

	wrong += !render_commit(NULL) || votes != 3;
	policy_module_start(&test_daemon, NULL);
	return wrong;
}

int main(int argc, char **argv)
{
	struct event_loop *loop = event_master_create(NULL);
	unsigned int told = 0, decided = 0, left = 0, memory;
	struct lyd_node **trees = NULL;
	struct state *from, *to;

	render_begin(loop, &test_daemon, NULL);
	policy_hold_step_set(release_step);
	states_make();
	printf("%u states\n", darr_len(states));

	darr_foreach_p (states, to) {
		*darr_append(trees) = state_tree(to);
		if (!render_commit(*darr_last(trees)))
			refused++;
		told += tree_differs(*darr_last(trees));
		decided += decides_wrong(to);
		to->text = text_now();
		if (!render_commit(NULL))
			refused++;
		left += !nothing_is_there();
	}
	check("the objects say what the tree says", told);
	check("a policy decides and answers as its parts say", decided);
	check("nothing is left of an empty configuration", left);
	memory = memory_is_left();
	check("no memory is left of it", memory);

	check("a daemon that refuses a policy keeps what it has", vote_wrong(*darr_last(trees)));

	held = policy_object_hold_name(POLICY_STATEMENT, 0, POLICY_SPACE_CONFIG, "FIRST");
	if (!render_commit(trees[0]))
		refused++;
	for (unsigned int i = 0; i < darr_len(states); i++) {
		from = &states[i];
		if (i)
			change(from - 1, from, trees[i]);
		for (unsigned int n = i + 1; n < darr_len(states); n++) {
			change(from, &states[n], trees[n]);
			change(&states[n], from, trees[i]);
		}
	}
	check("a change gives what the new state gives from nothing", wrong_text);
	check("the step has what changed and what reaches it", wrong_touched);
	check("one step for a change, none for a description", wrong_steps);
	check("a name is held by the contents that point to it", wrong_holds);
	check("a statement that is held stays where it is", wrong_place);
	check("every configuration is taken", refused);

	/* the end of a daemon that has the largest state */
	policy_object_release(held);
	for (unsigned int i = 0; i < darr_len(states); i++) {
		darr_free(states[i].text);
		if (states[i].first == FIRST_ONE_TWO && states[i].second == SECOND_PREFIX)
			(void)render_commit(trees[i]);
		lyd_free_all(trees[i]);
	}
	darr_free(trees);
	darr_free(states);
	policy_hold_step_set(render_step_none);
	render_end();
	memory = memory_is_left();
	check("nothing is left of a daemon that ended", memory);
	event_master_free(loop);
	return failed;
}
