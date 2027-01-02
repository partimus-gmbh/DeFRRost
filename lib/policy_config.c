// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The names of /policy, one object for each.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "memory.h"
#include "policy_community_set.h"
#include "policy_config.h"
#include "policy_number_set.h"
#include "policy_prefix_set.h"
#include "policy_release.h"
#include "policy_value_set.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_CONFIG, "Policy name");
DEFINE_MTYPE_STATIC(LIB, POLICY_CONFIG_TEXT, "Policy name text");
DEFINE_MTYPE_STATIC(LIB, POLICY_CONTENT, "Policy statement content");

static struct policy_object *config_new(const char *name)
{
	struct policy_config *config = XCALLOC(MTYPE_POLICY_CONFIG, sizeof(*config));

	config->obj.name = XSTRDUP(MTYPE_POLICY_CONFIG_TEXT, name);
	return &config->obj;
}

static void config_free(struct policy_object *obj)
{
	struct policy_config *config = policy_config_of(obj);

	XFREE(MTYPE_POLICY_CONFIG_TEXT, config->obj.name);
	XFREE(MTYPE_POLICY_CONFIG, config);
}

static struct policy_object *statement_new(const char *name)
{
	struct policy_object *obj = config_new(name);

	policy_config_of(obj)->statement = policy_statement_new(name);
	return obj;
}

static void statement_free(struct policy_object *obj)
{
	policy_statement_free(policy_config_of(obj)->statement);
	config_free(obj);
}

static void statement_exchange(struct policy_object *obj, void *out, void *in)
{
	struct policy_config *config = policy_config_of(obj);
	struct policy_content *content = in;

	config->content = content;
	config->built = true;
	/* the old body goes with its content */
	(void)policy_statement_exchange(config->statement, content ? content->body : NULL);
}

static void statement_part_free(struct policy_object *obj, void *part)
{
	struct policy_content *content = part;
	struct policy_object **name;

	policy_body_free(content->body);
	darr_foreach_p (content->names, name)
		policy_object_release(*name);
	darr_free(content->names);
	XFREE(MTYPE_POLICY_CONTENT, content);
}

static void prefixes_exchange(struct policy_object *obj, void *out, void *in)
{
	struct policy_config *config = policy_config_of(obj);

	config->content = in;
	config->prefixes.set = in;
}

static void prefixes_free(struct policy_object *obj, void *part)
{
	policy_prefix_set_free(part);
}

static void values_exchange(struct policy_object *obj, void *out, void *in)
{
	struct policy_config *config = policy_config_of(obj);

	config->content = in;
	config->values.values = in;
}

static void values_free(struct policy_object *obj, void *part)
{
	policy_value_set_free(part);
}

static void patterns_exchange(struct policy_object *obj, void *out, void *in)
{
	struct policy_config *config = policy_config_of(obj);

	config->content = in;
	config->values.patterns = in;
}

static void patterns_free(struct policy_object *obj, void *part)
{
	policy_pattern_set_free(part);
}

static void numbers_exchange(struct policy_object *obj, void *out, void *in)
{
	struct policy_config *config = policy_config_of(obj);

	config->content = in;
	config->numbers.set = in;
}

static void numbers_free(struct policy_object *obj, void *part)
{
	policy_number_set_release(part);
}

static void vrf_exchange(struct policy_object *obj, void *out, void *in)
{
	struct policy_config *config = policy_config_of(obj);

	config->content = in;
	config->vrf.linux_name = in;
}

static void vrf_part_free(struct policy_object *obj, void *part)
{
	XFREE(MTYPE_POLICY_CONFIG_TEXT, part);
}

/* A VRF is defined by nobody here, so its last holder ends the content too. */
static void vrf_free(struct policy_object *obj)
{
	XFREE(MTYPE_POLICY_CONFIG_TEXT, policy_config_of(obj)->vrf.linux_name);
	config_free(obj);
}

static const struct policy_object_ops statement_ops = { statement_new, statement_free,
							statement_exchange, statement_part_free };
static const struct policy_object_ops prefixes_ops = { config_new, config_free, prefixes_exchange,
						       prefixes_free };
static const struct policy_object_ops values_ops = { config_new, config_free, values_exchange,
						     values_free };
static const struct policy_object_ops patterns_ops = { config_new, config_free, patterns_exchange,
						       patterns_free };
static const struct policy_object_ops numbers_ops = { config_new, config_free, numbers_exchange,
						      numbers_free };
static const struct policy_object_ops vrf_ops = { config_new, vrf_free, vrf_exchange,
						  vrf_part_free };

static const struct {
	enum policy_kind kind;
	const struct policy_object_ops *ops;
} kinds[] = {
	{ POLICY_STATEMENT, &statement_ops },
	{ POLICY_PREFIXES, &prefixes_ops },
	{ POLICY_MACS, &values_ops },
	{ POLICY_COMMUNITIES, &values_ops },
	{ POLICY_COMMUNITY_PATTERNS, &patterns_ops },
	{ POLICY_COMMUNITY_NAMED, &values_ops },
	{ POLICY_LARGE_COMMUNITIES, &values_ops },
	{ POLICY_LARGE_COMMUNITY_PATTERNS, &patterns_ops },
	{ POLICY_LARGE_COMMUNITY_NAMED, &values_ops },
	{ POLICY_EXT_COMMUNITIES, &values_ops },
	{ POLICY_EXT_COMMUNITY_PATTERNS, &patterns_ops },
	{ POLICY_AS_NUMBERS, &numbers_ops },
	{ POLICY_VRF, &vrf_ops },
};

static void __attribute__((_CONSTRUCTOR(1000))) policy_config_setup(void)
{
	for (size_t i = 0; i < array_size(kinds); i++)
		policy_object_ops_set(kinds[i].kind, kinds[i].ops);
}

struct policy_config *policy_config_find(enum policy_kind kind, const char *name)
{
	struct policy_object *obj = policy_object_find(kind, 0, POLICY_SPACE_CONFIG, name);

	return obj && obj->present ? policy_config_of(obj) : NULL;
}

struct policy_config *policy_config_define(enum policy_kind kind, const char *name)
{
	return policy_config_of(policy_object_define(kind, 0, POLICY_SPACE_CONFIG, name));
}

static void content_set(struct policy_config *config, void *content)
{
	policy_release_add(&config->obj);
	policy_object_edit(&config->obj, config->content, content);
}

void policy_config_undefine(struct policy_config *config)
{
	if (!config)
		return;
	content_set(config, NULL);
	policy_object_undefine(&config->obj);
}

/* No step follows, so none is told. */
static void kind_end(enum policy_kind kind)
{
	struct policy_object *obj = policy_object_next(kind, 0, POLICY_SPACE_CONFIG, NULL), *next;

	while (obj) {
		/* what goes with its content can be the next one */
		policy_object_hold(obj);
		if (obj->present) {
			policy_object_edit(obj, policy_config_of(obj)->content, NULL);
			policy_object_undefine(obj);
		}
		next = policy_object_next(kind, 0, POLICY_SPACE_CONFIG, obj);
		policy_object_release(obj);
		obj = next;
	}
}

void policy_config_end(void)
{
	for (size_t i = 0; i < array_size(kinds); i++)
		kind_end(kinds[i].kind);
}

void policy_config_prefixes_set(struct policy_config *config, struct policy_prefix_set *set)
{
	content_set(config, set);
}

void policy_config_values_set(struct policy_config *config, struct policy_value_set *values)
{
	content_set(config, values);
}

void policy_config_patterns_set(struct policy_config *config, struct policy_pattern_set *patterns)
{
	content_set(config, patterns);
}

void policy_config_numbers_set(struct policy_config *config, struct policy_number_set *set)
{
	content_set(config, set);
}

bool policy_config_vrf_set(struct policy_config *config, const char *linux_name)
{
	const char *now = config->vrf.linux_name;

	if (now == linux_name || (now && linux_name && strmatch(now, linux_name)))
		return false;
	content_set(config, linux_name ? XSTRDUP(MTYPE_POLICY_CONFIG_TEXT, linux_name) : NULL);
	return true;
}

void policy_config_statement_set(struct policy_config *config, struct policy_body *body,
				 struct policy_object **names)
{
	struct policy_content *content = XCALLOC(MTYPE_POLICY_CONTENT, sizeof(*content));

	content->body = body;
	content->names = names;
	content_set(config, content);
}

#define FOREACH_STATEMENT(obj)                                                                    \
	for (obj = policy_object_next(POLICY_STATEMENT, 0, POLICY_SPACE_CONFIG, NULL); obj;       \
	     obj = policy_object_next(POLICY_STATEMENT, 0, POLICY_SPACE_CONFIG, obj))

/*
 * Whether the commit changed something that the content names: a list that the
 * statement keeps something of, prefixes or ASes, or with all anything.
 */
static bool names_changed(const struct policy_config *config, bool all)
{
	const struct policy_content *content = config->content;
	struct policy_object **name;

	if (!content)
		return false;
	darr_foreach_p (content->names, name)
		if ((*name)->waiting && (all || (*name)->kind == POLICY_PREFIXES ||
					 (*name)->kind == POLICY_AS_NUMBERS))
			return true;
	return false;
}

void policy_config_settle(void)
{
	struct policy_statement **statements = NULL;
	struct policy_config *config;
	struct policy_object *obj;
	bool more;

	FOREACH_STATEMENT(obj)
	{
		config = policy_config_of(obj);
		/* a content of this commit was made behind its lists */
		if (!config->built && names_changed(config, false))
			policy_statement_lists_changed(config->statement);
		config->built = false;
		*darr_append(statements) = config->statement;
	}
	policy_statements_answer(statements, darr_len(statements));
	darr_free(statements);

	/* one round more than the calls that stand behind each other, at most */
	do {
		more = false;
		FOREACH_STATEMENT(obj)
		{
			if (obj->waiting || !names_changed(policy_config_of(obj), true))
				continue;
			policy_release_add(obj);
			more = true;
		}
	} while (more);
}

static void chain_statements(const struct policy_chain *chain,
			     struct policy_statement *statements[POLICY_CHAIN_MAX])
{
	unsigned int i;

	assert(chain->count <= POLICY_CHAIN_MAX);
	for (i = 0; i < chain->count; i++) {
		assert(chain->policies[i]->kind == POLICY_STATEMENT);
		statements[i] = policy_config_of(chain->policies[i])->statement;
	}
}

bool policy_chain_apply(const struct policy_chain *chain, const struct policy_route *route,
			struct policy_result *result)
{
	struct policy_statement *statements[POLICY_CHAIN_MAX];

	if (!chain)
		return policy_apply(NULL, 0, route, result);
	chain_statements(chain, statements);
	return policy_apply(statements, chain->count, route, result);
}

bool policy_chain_contains(const struct policy_chain *chain, enum policy_question question,
			   unsigned int family)
{
	struct policy_statement *statements[POLICY_CHAIN_MAX];

	if (!chain)
		return false;
	chain_statements(chain, statements);
	return policy_chain_answer(statements, chain->count, question, family);
}
