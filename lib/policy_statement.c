// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_statement.h"

static bool prefix_list_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return false;
}

const struct policy_condition_type policy_condition_prefix_list = {
	.name = "prefix-list",
	.holds = prefix_list_holds,
};

struct policy_builder *policy_builder_new(void)
{
	return NULL;
}

void policy_builder_entry(struct policy_builder *builder, const char *name, enum policy_type type)
{
}

bool policy_builder_default(struct policy_builder *builder, enum policy_type type)
{
	return false;
}

void policy_builder_families(struct policy_builder *builder, uint32_t families)
{
}

void policy_builder_condition(struct policy_builder *builder,
			      const struct policy_condition_type *type, void *value)
{
}

void policy_builder_prefix_list(struct policy_builder *builder,
				const struct policy_condition_type *type,
				struct policy_prefix_list *list)
{
}

void policy_builder_call(struct policy_builder *builder, struct policy_statement *called)
{
}

bool policy_builder_action(struct policy_builder *builder, const struct policy_action_type *type,
			   void *value)
{
	return false;
}

void policy_builder_broken(struct policy_builder *builder)
{
}

struct policy_body *policy_builder_finish(struct policy_builder *builder)
{
	return NULL;
}

void policy_builder_free(struct policy_builder *builder)
{
}

void policy_body_free(struct policy_body *body)
{
}

struct policy_statement *policy_statement_new(const char *name)
{
	return NULL;
}

void policy_statement_free(struct policy_statement *statement)
{
}

const char *policy_statement_name(const struct policy_statement *statement)
{
	return NULL;
}

uint32_t policy_statement_entries(const struct policy_statement *statement)
{
	return 0;
}

const char *policy_statement_entry_name(const struct policy_statement *statement, uint32_t entry)
{
	return NULL;
}

struct policy_body *policy_statement_exchange(struct policy_statement *statement,
					      struct policy_body *body)
{
	return NULL;
}

void policy_statement_lists_changed(struct policy_statement *statement)
{
}

void policy_statements_answer(struct policy_statement *const *statements, uint32_t count)
{
}

bool policy_chain_answer(struct policy_statement *const *chain, unsigned int count,
			 enum policy_question question, unsigned int family)
{
	return false;
}

bool policy_apply(struct policy_statement *const *chain, unsigned int count,
		  const struct policy_route *route, struct policy_result *result)
{
	return false;
}

int policy_decider_cmp(const struct policy_result *a, const struct policy_result *b)
{
	return 0;
}
