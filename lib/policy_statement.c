// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "lib_errors.h"
#include "log.h"
#include "memory.h"
#include "policy_index.h"
#include "policy_prefix_set.h"
#include "policy_reach.h"
#include "policy_statement.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_STATEMENT, "Policy statement");

struct condition {
	const struct policy_condition_type *type;
	void *value;
};

struct action {
	const struct policy_action_type *type;
	void *value;
	/* how many were added before it */
	uint32_t added;
};

/* An entry, or a default action, which has actions alone. */
struct entry {
	char *name;
	uint32_t families;
	enum policy_type type;
	bool broken;
	/* the list among the conditions, for the index */
	const struct policy_prefix_list *list;
	struct policy_statement *called;
	/* the first one of the body's, and the first behind the last */
	uint32_t conditions;
	uint32_t conditions_end;
	uint32_t actions;
	uint32_t actions_end;
};

struct policy_body {
	/* darrs, the conditions and actions of all entries behind each other */
	struct entry *entries;
	struct condition *conditions;
	struct action *actions;
	/* not set: no default action */
	bool has_fallback;
	struct entry fallback;
};

struct policy_builder {
	struct policy_body *body;
	/* what is added belongs to the default action, else to the last entry */
	bool in_fallback;
};

struct policy_statement {
	char *name;
	/* NULL: nothing defines the name */
	struct policy_body *body;
	/* the entries that a prefix rules out, NULL: ask all */
	struct policy_index *index;
	/* of each question the families for which it is answered with yes */
	uint32_t answers[POLICY_ASK_END];
	/* its place in the row that policy_statements_answer() works on */
	uint32_t number;
};

static bool prefix_list_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct policy_prefix_list *list = value;

	return list->set && policy_prefix_set_match(list->set, prefix, false);
}

const struct policy_condition_type policy_condition_prefix_list = {
	.name = "prefix-list",
	.holds = prefix_list_holds,
};

/* The entry or the default action that is open. */
static struct entry *builder_open(struct policy_builder *builder)
{
	if (builder->in_fallback)
		return &builder->body->fallback;
	assert(darr_len(builder->body->entries));
	return darr_last(builder->body->entries);
}

struct policy_builder *policy_builder_new(void)
{
	struct policy_builder *builder = XCALLOC(MTYPE_POLICY_STATEMENT, sizeof(*builder));

	builder->body = XCALLOC(MTYPE_POLICY_STATEMENT, sizeof(*builder->body));
	return builder;
}

static struct entry entry_make(const struct policy_body *body, enum policy_type type)
{
	return (struct entry){
		.families = POLICY_FAMILIES_ALL,
		.type = type,
		.conditions = darr_len(body->conditions),
		.conditions_end = darr_len(body->conditions),
		.actions = darr_len(body->actions),
		.actions_end = darr_len(body->actions),
	};
}

void policy_builder_entry(struct policy_builder *builder, const char *name, enum policy_type type)
{
	struct entry *entry = darr_append(builder->body->entries);

	*entry = entry_make(builder->body, type);
	entry->name = XSTRDUP(MTYPE_POLICY_STATEMENT, name);
	builder->in_fallback = false;
}

bool policy_builder_default(struct policy_builder *builder, enum policy_type type)
{
	assert(!builder->body->has_fallback);
	if (type == POLICY_NEXT_ENTRY)
		return false;
	builder->body->fallback = entry_make(builder->body, type);
	builder->body->has_fallback = true;
	builder->in_fallback = true;
	return true;
}

void policy_builder_families(struct policy_builder *builder, uint32_t families)
{
	assert(!builder->in_fallback);
	builder_open(builder)->families = families;
}

void policy_builder_condition(struct policy_builder *builder,
			      const struct policy_condition_type *type, void *value)
{
	struct entry *entry = builder_open(builder);

	assert(!builder->in_fallback);
	*darr_append(builder->body->conditions) = (struct condition){ type, value };
	entry->conditions_end++;
}

void policy_builder_prefix_list(struct policy_builder *builder,
				const struct policy_condition_type *type,
				struct policy_prefix_list *list)
{
	struct entry *entry = builder_open(builder);

	assert(!entry->list);
	policy_builder_condition(builder, type, list);
	entry->list = list;
}

void policy_builder_call(struct policy_builder *builder, struct policy_statement *called)
{
	struct entry *entry = builder_open(builder);

	assert(!builder->in_fallback && !entry->called);
	entry->called = called;
}

bool policy_builder_action(struct policy_builder *builder, const struct policy_action_type *type,
			   void *value)
{
	struct entry *entry = builder_open(builder);

	if (entry->type == POLICY_REJECT) {
		if (type->value_free)
			type->value_free(value);
		return false;
	}
	*darr_append(builder->body->actions) = (struct action){ type, value, entry->actions_end };
	entry->actions_end++;
	return true;
}

void policy_builder_broken(struct policy_builder *builder)
{
	builder_open(builder)->broken = true;
}

static int action_cmp(const void *a, const void *b)
{
	const struct action *one = a, *two = b;
	int cmp = numcmp(one->type->rank, two->type->rank);

	if (!cmp)
		cmp = strcmp(one->type->name, two->type->name);
	return cmp ? cmp : numcmp(one->added, two->added);
}

static void entry_sort_actions(const struct policy_body *body, const struct entry *entry)
{
	if (entry->actions_end - entry->actions > 1)
		qsort(&body->actions[entry->actions], entry->actions_end - entry->actions,
		      sizeof(*body->actions), action_cmp);
}

struct policy_body *policy_builder_finish(struct policy_builder *builder)
{
	struct policy_body *body = builder->body;
	const struct entry *entry;

	darr_foreach_p (body->entries, entry)
		entry_sort_actions(body, entry);
	if (body->has_fallback)
		entry_sort_actions(body, &body->fallback);
	XFREE(MTYPE_POLICY_STATEMENT, builder);
	return body;
}

void policy_builder_free(struct policy_builder *builder)
{
	if (!builder)
		return;
	policy_body_free(builder->body);
	XFREE(MTYPE_POLICY_STATEMENT, builder);
}

void policy_body_free(struct policy_body *body)
{
	const struct condition *condition;
	const struct action *action;
	struct entry *entry;

	if (!body)
		return;
	darr_foreach_p (body->conditions, condition)
		if (condition->type->value_free)
			condition->type->value_free(condition->value);
	darr_foreach_p (body->actions, action)
		if (action->type->value_free)
			action->type->value_free(action->value);
	darr_foreach_p (body->entries, entry)
		XFREE(MTYPE_POLICY_STATEMENT, entry->name);
	darr_free(body->conditions);
	darr_free(body->actions);
	darr_free(body->entries);
	XFREE(MTYPE_POLICY_STATEMENT, body);
}

static void entry_read(const struct policy_body *body, const struct entry *entry,
		       const struct policy_body_reader *reader, void *arg)
{
	uint32_t i;

	if (reader->entry)
		reader->entry(arg, entry->name, entry->type, entry->families, entry->broken);
	for (i = entry->conditions; reader->condition && i < entry->conditions_end; i++)
		reader->condition(arg, body->conditions[i].type, body->conditions[i].value);
	if (reader->call && entry->called)
		reader->call(arg, entry->called);
	for (i = entry->actions; reader->action && i < entry->actions_end; i++)
		reader->action(arg, body->actions[i].type, body->actions[i].value);
}

void policy_body_read(const struct policy_body *body, const struct policy_body_reader *reader,
		      void *arg)
{
	const struct entry *entry;

	darr_foreach_p (body->entries, entry)
		entry_read(body, entry, reader, arg);
	if (body->has_fallback)
		entry_read(body, &body->fallback, reader, arg);
}

/* Until the answers are made the safe one is yes: a called statement works on a copy. */
static void statement_answer_all(struct policy_statement *statement)
{
	memset(statement->answers, 0xff, sizeof(statement->answers));
}

struct policy_statement *policy_statement_new(const char *name)
{
	struct policy_statement *statement = XCALLOC(MTYPE_POLICY_STATEMENT, sizeof(*statement));

	statement->name = XSTRDUP(MTYPE_POLICY_STATEMENT, name);
	statement_answer_all(statement);
	return statement;
}

void policy_statement_free(struct policy_statement *statement)
{
	if (!statement)
		return;
	policy_body_free(statement->body);
	policy_index_free(statement->index);
	XFREE(MTYPE_POLICY_STATEMENT, statement->name);
	XFREE(MTYPE_POLICY_STATEMENT, statement);
}

const char *policy_statement_name(const struct policy_statement *statement)
{
	return statement->name;
}

uint32_t policy_statement_entries(const struct policy_statement *statement)
{
	return statement->body ? darr_len(statement->body->entries) : 0;
}

const char *policy_statement_entry_name(const struct policy_statement *statement, uint32_t entry)
{
	return entry < policy_statement_entries(statement) ? statement->body->entries[entry].name
							   : NULL;
}

/* One entry with a list is asked as fast as the index is. */
#define POLICY_INDEX_ENTRIES 2

void policy_statement_lists_changed(struct policy_statement *statement)
{
	struct policy_index_entry *entries = NULL;
	const struct entry *entry;
	uint32_t listed = 0;

	policy_index_free(statement->index);
	statement->index = NULL;
	if (!statement->body)
		return;
	darr_foreach_p (statement->body->entries, entry) {
		*darr_append(entries) = (struct policy_index_entry){
			.listed = entry->list != NULL,
			.set = entry->list ? entry->list->set : NULL,
		};
		listed += entry->list != NULL;
	}
	if (listed >= POLICY_INDEX_ENTRIES)
		statement->index = policy_index_new(entries, darr_len(entries));
	darr_free(entries);
}

struct policy_body *policy_statement_exchange(struct policy_statement *statement,
					      struct policy_body *body)
{
	struct policy_body *old = statement->body;

	statement->body = body;
	statement_answer_all(statement);
	policy_statement_lists_changed(statement);
	return old;
}

/* What the actions and conditions of an entry answer by themselves. */
static unsigned int entry_answers(const struct policy_body *body, const struct entry *entry)
{
	const struct condition *condition;
	const struct action *action;
	unsigned int answers = 0;
	uint32_t i;

	for (i = entry->conditions; i < entry->conditions_end; i++) {
		condition = &body->conditions[i];
		answers |= condition->type->answers | 1U << POLICY_ASK_CONDITION;
	}
	for (i = entry->actions; i < entry->actions_end; i++) {
		action = &body->actions[i];
		answers |= action->type->answers | 1U << POLICY_ASK_CHANGES;
		if (action->type->answers_of)
			answers |= action->type->answers_of(action->value);
	}
	if (entry->called)
		answers |= 1U << POLICY_ASK_CONDITION;
	return answers;
}

/* The answers of all that the statement calls are made. */
static void statement_answer(struct policy_statement *statement)
{
	const struct policy_body *body = statement->body;
	unsigned int answers, question;
	const struct entry *entry;

	memset(statement->answers, 0, sizeof(statement->answers));
	if (!body)
		return;
	darr_foreach_p (body->entries, entry) {
		if (entry->broken)
			continue;
		answers = entry_answers(body, entry);
		for (question = 0; question < POLICY_ASK_END; question++) {
			if (CHECK_FLAG(answers, 1U << question))
				statement->answers[question] |= entry->families;
			/* that there is a condition was said above, the call is one */
			if (entry->called)
				statement->answers[question] |= entry->families &
								entry->called->answers[question];
		}
	}
	if (!body->has_fallback || body->fallback.broken)
		return;
	answers = entry_answers(body, &body->fallback);
	for (question = 0; question < POLICY_ASK_END; question++)
		if (CHECK_FLAG(answers, 1U << question))
			statement->answers[question] = POLICY_FAMILIES_ALL;
}

void policy_statements_answer(struct policy_statement *const *statements, uint32_t count)
{
	struct policy_call *calls = NULL;
	const struct entry *entry;
	struct policy_reach *reach;
	uint32_t i;

	for (i = 0; i < count; i++)
		statements[i]->number = i;
	for (i = 0; i < count; i++) {
		if (!statements[i]->body)
			continue;
		darr_foreach_p (statements[i]->body->entries, entry) {
			if (!entry->called)
				continue;
			assert(entry->called->number < count &&
			       statements[entry->called->number] == entry->called);
			*darr_append(calls) = (struct policy_call){ i, entry->called->number };
		}
	}

	reach = policy_reach_new(count, calls, darr_len(calls));
	if (reach->ordered < count)
		for (i = 0; i < count; i++)
			statement_answer_all(statements[i]);
	for (i = 0; i < reach->ordered; i++)
		statement_answer(statements[reach->order[i]]);
	policy_reach_free(reach);
	darr_free(calls);
}

bool policy_chain_answer(struct policy_statement *const *chain, unsigned int count,
			 enum policy_question question, unsigned int family)
{
	unsigned int i;

	for (i = 0; i < count; i++)
		if (CHECK_FLAG(chain[i]->answers[question], 1U << family))
			return true;
	return false;
}

static void actions_run(const struct policy_body *body, const struct entry *entry,
			const struct policy_route *route)
{
	const struct action *action;
	uint32_t i;

	/* a place that only decides */
	if (!route->ops)
		return;
	for (i = entry->actions; i < entry->actions_end; i++) {
		action = &body->actions[i];
		action->type->change(action->value, route->prefix, route->set);
	}
}

static bool chain_walk(struct policy_statement *const *chain, unsigned int count,
		       const struct policy_route *route, unsigned int depth,
		       struct policy_result *result);

/*
 * The condition `policy`: the called statement accepts the route, as a chain
 * of one, and what it changed stays. When it does not, nothing of it stays.
 */
static bool called_accepts(struct policy_statement *called, const struct policy_route *route,
			   unsigned int depth)
{
	struct policy_route inner = *route;
	struct policy_result result;

	if (depth == POLICY_DEPTH_MAX) {
		flog_warn(EC_LIB_RMAP_RECURSION_LIMIT,
			  "policy statement %s: more than %d calls behind each other, not asked",
			  called->name, POLICY_DEPTH_MAX);
		return false;
	}
	if (!route->ops || !policy_chain_answer(&called, 1, POLICY_ASK_CHANGES, route->family))
		return chain_walk(&called, 1, route, depth + 1, &result);

	inner.set = route->ops->copy(route->set);
	if (route->match == route->set)
		inner.match = inner.set;
	if (!chain_walk(&called, 1, &inner, depth + 1, &result)) {
		route->ops->drop(inner.set);
		return false;
	}
	route->ops->take(route->set, inner.set);
	return true;
}

/* The family first, a called statement last: it is the one condition that can change the route. */
static bool entry_matches(const struct policy_body *body, const struct entry *entry,
			  const struct policy_route *route, unsigned int depth)
{
	const struct condition *condition;
	uint32_t i;

	if (entry->broken || !CHECK_FLAG(entry->families, 1U << route->family))
		return false;
	for (i = entry->conditions; i < entry->conditions_end; i++) {
		condition = &body->conditions[i];
		if (!condition->type->holds(condition->value, route->prefix, route->match))
			return false;
	}
	return !entry->called || called_accepts(entry->called, route, depth);
}

/* POLICY_FLOW_STATEMENT: it did not decide. result has the decider when an entry or the default did. */
static enum policy_flow statement_walk(const struct policy_statement *statement,
				       const struct policy_route *route, unsigned int depth,
				       struct policy_result *result)
{
	const struct policy_body *body = statement->body;
	struct policy_candidates candidates;
	const struct entry *entry;
	enum policy_flow flow;
	uint32_t count, i;
	bool matches;

	if (!body)
		return POLICY_FLOW_REJECT;

	count = darr_len(body->entries);
	policy_candidates_start(&candidates, statement->index, route->prefix);
	for (i = policy_candidates_next(&candidates, 0); i < count;
	     i = policy_candidates_next(&candidates, i + 1)) {
		entry = &body->entries[i];
		matches = entry_matches(body, entry, route, depth);
		if (matches)
			actions_run(body, entry, route);
		flow = policy_flow_entry(matches, entry->type);
		if (flow == POLICY_FLOW_ENTRY)
			continue;
		if (flow != POLICY_FLOW_STATEMENT) {
			result->decider = POLICY_DECIDER_ENTRY;
			result->entry = i;
		}
		return flow;
	}

	matches = body->has_fallback && !body->fallback.broken;
	if (matches)
		actions_run(body, &body->fallback, route);
	flow = policy_flow_default(matches, body->fallback.type);
	if (flow != POLICY_FLOW_STATEMENT)
		result->decider = POLICY_DECIDER_DEFAULT;
	return flow;
}

static bool chain_walk(struct policy_statement *const *chain, unsigned int count,
		       const struct policy_route *route, unsigned int depth,
		       struct policy_result *result)
{
	enum policy_flow flow = POLICY_FLOW_STATEMENT;
	unsigned int i;

	*result = (struct policy_result){ .decider = POLICY_DECIDER_NONE };
	for (i = 0; i < count && flow == POLICY_FLOW_STATEMENT; i++) {
		flow = statement_walk(chain[i], route, depth, result);
		if (result->decider != POLICY_DECIDER_NONE)
			result->statement = i;
	}
	if (flow == POLICY_FLOW_STATEMENT)
		flow = policy_flow_end();
	result->accept = flow == POLICY_FLOW_ACCEPT;
	return result->accept;
}

bool policy_apply(struct policy_statement *const *chain, unsigned int count,
		  const struct policy_route *route, struct policy_result *result)
{
	struct policy_result unread;

	return chain_walk(chain, count, route, 0, result ? result : &unread);
}

int policy_decider_cmp(const struct policy_result *a, const struct policy_result *b)
{
	/* the end of the chain is the first value of the enum and stands last */
	bool a_none = a->decider == POLICY_DECIDER_NONE, b_none = b->decider == POLICY_DECIDER_NONE;

	if (a_none || b_none)
		return numcmp(a_none, b_none);
	if (a->statement != b->statement)
		return numcmp(a->statement, b->statement);
	if (a->decider != b->decider)
		return numcmp(a->decider, b->decider);
	return numcmp(a->entry, b->entry);
}
