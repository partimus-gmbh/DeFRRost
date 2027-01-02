// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The names of /policy (frr-policy): the policy statements, the lists that they
 * name and the community aliases, each an object of its name
 * (policy_object.h).
 *
 * A name has its thing, which a condition, an action, a calling statement or a
 * chain keeps a pointer to: a struct policy_statement, policy_prefix_list,
 * policy_value_list, policy_number_list or policy_vrf. A commit exchanges what the thing holds. A
 * statement holds the names that its content has a pointer to, for as long as
 * the content is there: a list that goes in the commit that stops to name it
 * ends behind the old content.
 *
 * This file knows no tree. policy_render.h makes the contents from it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_CONFIG_H
#define _FRR_POLICY_CONFIG_H

#include "policy_chain.h"
#include "policy_number_set.h"
#include "policy_object.h"
#include "policy_statement.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The content of a statement, and the names that it has a pointer to. */
struct policy_content {
	struct policy_body *body;
	/* a dynamic array, each held for the content */
	struct policy_object **names;
};

struct policy_config {
	struct policy_object obj;
	/* the thing of the name, by obj.kind */
	union {
		struct policy_statement *statement;
		struct policy_prefix_list prefixes;
		struct policy_value_list values;
		struct policy_number_list numbers;
		struct policy_vrf vrf;
	};
	/* what the thing holds now, of a statement a struct policy_content. NULL for none */
	void *content;
	/* of a statement: the commit that is open made its content */
	bool built;
};

/* The daemon ends: nothing defines a name any more. A name goes with its last holder. */
extern void policy_config_end(void);

static inline struct policy_config *policy_config_of(struct policy_object *obj)
{
	return (struct policy_config *)obj;
}

/* The configured one of the name, NULL for none. */
extern struct policy_config *policy_config_find(enum policy_kind kind, const char *name);
/* Something defines the name. */
extern struct policy_config *policy_config_define(enum policy_kind kind, const char *name);
/* Nothing does any more, and its content goes. NULL: nothing. */
extern void policy_config_undefine(struct policy_config *config);

/*
 * Give the thing its new content, NULL for none, and tell the next release step
 * (policy_release.h). The old one ends with the commit.
 */
extern void policy_config_prefixes_set(struct policy_config *config, struct policy_prefix_set *set);
extern void policy_config_values_set(struct policy_config *config, struct policy_value_set *values);
extern void policy_config_patterns_set(struct policy_config *config,
				       struct policy_pattern_set *patterns);
extern void policy_config_numbers_set(struct policy_config *config, struct policy_number_set *set);
/* It copies the name. False for the same name as before, which changes nothing. */
extern bool policy_config_vrf_set(struct policy_config *config, const char *linux_name);
/* names is a dynamic array of objects that are held, both are the statement's from then on. */
extern void policy_config_statement_set(struct policy_config *config, struct policy_body *body,
					struct policy_object **names);

/*
 * The end of the changes of a commit, behind the last of the functions above:
 * the statements whose lists changed, the answers of all, and the release step
 * is told each statement that reaches a name which changed.
 */
extern void policy_config_settle(void);

/*
 * Ask the statements of a chain, whose kind is POLICY_STATEMENT, about a route
 * (policy_apply()). A name that nothing defines rejects the route, the names
 * behind it are not asked. False for NULL: what a place does that names no
 * policy is up to the place, which looks for its chain first. result may be
 * NULL.
 */
extern bool policy_chain_apply(const struct policy_chain *chain, const struct policy_route *route,
			       struct policy_result *result);
/* Whether a statement of such a chain answers yes (policy_chain_answer()). False for NULL. */
extern bool policy_chain_contains(const struct policy_chain *chain, enum policy_question question,
				  unsigned int family);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_CONFIG_H */
