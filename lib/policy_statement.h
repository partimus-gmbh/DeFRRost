// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Policy statements and the walk of a chain of them.
 *
 * A statement has entries in the order of the operator and a default action. An
 * entry matches a route when all its conditions are true. What follows then is in
 * lib/policy_flow.h.
 *
 * struct policy_statement is the stable thing of a name: whoever names it holds
 * this pointer. Its content (struct policy_body) is built once, never changes and
 * is exchanged as a whole. What was worked out of the content is beside it: the
 * index of the prefix lists and the answers to the questions without a route.
 *
 * This file knows no daemon, no tree and no hook. What a condition reads and an
 * action writes is the daemon's (struct policy_condition_type,
 * struct policy_action_type).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_STATEMENT_H
#define _FRR_POLICY_STATEMENT_H

#include "prefix.h"
#include "policy_flow.h"

#ifdef __cplusplus
extern "C" {
#endif

struct debug;
struct policy_pattern_set;
struct policy_prefix_set;
struct policy_statement;
struct policy_body;
struct policy_builder;
struct policy_value_set;

/* How many calls (the condition `policy`) may stand behind each other. */
#define POLICY_DEPTH_MAX 10

/* Address families as bits. The numbers are the caller's, below 32. */
#define POLICY_FAMILIES_ALL UINT32_MAX

/* What a chain is asked without a route. */
enum policy_question {
	/* an action changes a route */
	POLICY_ASK_CHANGES,
	/* an action gives the route a route target: not one that only takes some off */
	POLICY_ASK_ROUTE_TARGET,
	/* a condition reads the answer of a validator */
	POLICY_ASK_RPKI,
	/* an entry has a condition, not counting the family and what a called statement has */
	POLICY_ASK_CONDITION,
	/* a condition reads which neighbor the route is about to be sent to */
	POLICY_ASK_RECEIVER,
	/* an action allows an AS of this router in the path in any number */
	POLICY_ASK_OWN_AS_UNLIMITED,
	/* the first value that is not a question */
	POLICY_ASK_END,
};

/* A condition below `from`. It is true or false. */
struct policy_condition_type {
	const char *name;
	bool (*holds)(const void *value, const struct prefix *prefix, const void *object);
	/* NULL for a value that is not freed */
	void (*value_free)(void *value);
	/* the questions it answers with yes (1U << enum policy_question) */
	unsigned int answers;
};

/* A change below `action`. */
struct policy_action_type {
	const char *name;
	/* the changes of an entry run by rank, then by name */
	int rank;
	void (*change)(const void *value, const struct prefix *prefix, void *object);
	void (*value_free)(void *value);
	/* as above, and more of them that the value decides, NULL for none */
	unsigned int answers;
	unsigned int (*answers_of)(const void *value);
	/* a list may have another set now, for a value with something made of it. NULL for none */
	void (*lists_changed)(void *value);
};

/* The stable thing of a prefix list: the set (no ordered list) it has now, NULL for none. */
struct policy_prefix_list {
	struct policy_prefix_set *set;
};

/*
 * The stable thing of a list of values, MAC addresses or communities of one
 * kind: its values or its patterns, and neither of the two while it has no
 * content.
 */
struct policy_value_list {
	struct policy_value_set *values;
	struct policy_pattern_set *patterns;
};

/* The stable thing of a VRF that a policy names: its name in Linux, NULL for none. */
struct policy_vrf {
	char *linux_name;
};

/*
 * The set of the list takes the prefix of the route. False for a route that is
 * not of IPv4 or IPv6. A daemon whose other routes have an address has a type
 * of its own, which says the same for IPv4 and IPv6.
 */
extern const struct policy_condition_type policy_condition_prefix_list;

/*
 * Build a content. An entry, or the default action, is opened, and what is
 * added belongs to it until the next one is opened. A value is the builder's
 * from then on, whatever the function returns.
 */
extern struct policy_builder *policy_builder_new(void);
extern void policy_builder_entry(struct policy_builder *builder, const char *name,
				 enum policy_type type);
/* False for next-entry, which no default action has. */
extern bool policy_builder_default(struct policy_builder *builder, enum policy_type type);

/* The entry is for these families alone. Without a call it is for all. */
extern void policy_builder_families(struct policy_builder *builder, uint32_t families);
extern void policy_builder_condition(struct policy_builder *builder,
				     const struct policy_condition_type *type, void *value);
/* The condition `prefix-list`, at most one. The list outlives the content. */
extern void policy_builder_prefix_list(struct policy_builder *builder,
				       const struct policy_condition_type *type,
				       struct policy_prefix_list *list);
/* The condition `policy`, at most one. The statement outlives the content. */
extern void policy_builder_call(struct policy_builder *builder, struct policy_statement *called);
/* False behind a reject, which changes nothing. */
extern bool policy_builder_action(struct policy_builder *builder,
				  const struct policy_action_type *type, void *value);
/*
 * This process cannot run a part of what is open: the entry never matches, the
 * default action counts as not set.
 */
extern void policy_builder_broken(struct policy_builder *builder);

/* What is said of an entry or a default action, for a show. */
enum policy_note {
	/* a condition or a change: its path below `from` or the action, and its value */
	POLICY_NOTE_FROM,
	POLICY_NOTE_ACTION,
	/* one that this process cannot run, and why */
	POLICY_NOTE_BROKEN,
};

/* Say it of what is open. Both texts are copied. */
extern void policy_builder_note(struct policy_builder *builder, enum policy_note note,
				const char *path, const char *text);

/* The content of what was added, it ends the builder. */
extern struct policy_body *policy_builder_finish(struct policy_builder *builder);
/* Free a builder that is not finished, NULL is none. */
extern void policy_builder_free(struct policy_builder *builder);
extern void policy_body_free(struct policy_body *body);

/* What reads a content back, each function NULL for one that does not ask. */
struct policy_body_reader {
	/* what follows belongs to the entry. The default action is the last, without a name */
	void (*entry)(void *arg, const char *name, enum policy_type type, uint32_t families,
		      bool broken);
	void (*condition)(void *arg, const struct policy_condition_type *type, const void *value);
	void (*call)(void *arg, const struct policy_statement *called);
	void (*action)(void *arg, const struct policy_action_type *type, const void *value);
};

/* The entries in their order, each with its conditions, its call, and its actions as they run. */
extern void policy_body_read(const struct policy_body *body,
			     const struct policy_body_reader *reader, void *arg);

/* A statement without content. It rejects every route. */
extern struct policy_statement *policy_statement_new(const char *name);
/* With its content. Nobody calls it any more. */
extern void policy_statement_free(struct policy_statement *statement);
extern const char *policy_statement_name(const struct policy_statement *statement);
extern uint32_t policy_statement_entries(const struct policy_statement *statement);
extern const char *policy_statement_entry_name(const struct policy_statement *statement,
					       uint32_t entry);

/* An entry, or behind the last one the default action. */
struct policy_entry_state {
	/* NULL for the default action */
	const char *name;
	enum policy_type type;
	/* policy_builder_broken() */
	bool broken;
	/* the routes that it was asked about, whether it matched them or not */
	uint64_t asked;
};

/* False for an entry, or a default action, that is not there. */
extern bool policy_statement_entry_state(const struct policy_statement *statement, uint32_t entry,
					 struct policy_entry_state *state);
/*
 * The path of the next note of the entry at or behind *at, which starts as 0,
 * NULL behind the last one. The notes stand as they were said.
 */
extern const char *policy_statement_note(const struct policy_statement *statement, uint32_t entry,
					 enum policy_note note, uint32_t *at, const char **text);
/* The walks through the statement, also those of a statement that calls it. */
extern uint64_t policy_statement_asked(const struct policy_statement *statement);
/* Count the walks, and what each entry is asked, from 0. */
extern void policy_statement_clear(struct policy_statement *statement);

/*
 * A commit does three things in this order, and no walk runs in between:
 *
 * 1. the lists get their new sets, the statements their new contents. An entry
 *    goes on with the count of the one that had its name. The old content is
 *    returned, the caller frees it when nobody reads it any more;
 * 2. a statement whose content stayed but one of whose lists got a new set is
 *    told so;
 * 3. the answers of all statements are made again.
 */
extern struct policy_body *policy_statement_exchange(struct policy_statement *statement,
						     struct policy_body *body);
extern void policy_statement_lists_changed(struct policy_statement *statement);
/*
 * statements are all there are, each that one of them calls is among them. A
 * statement that calls in a circle, which no configuration has, answers every
 * question with yes.
 */
extern void policy_statements_answer(struct policy_statement *const *statements, uint32_t count);

/*
 * Whether a statement of the chain answers the question with yes for routes of
 * the family: an entry for other families does not count.
 */
extern bool policy_chain_answer(struct policy_statement *const *chain, unsigned int count,
				enum policy_question question, unsigned int family);

/* What the actions write, when a called statement may have to be taken back. */
struct policy_route_ops {
	/* a working copy of object */
	void *(*copy)(const void *object);
	/* the content of copy becomes that of object, copy is gone */
	void (*take)(void *object, void *copy);
	/* copy is gone */
	void (*drop)(void *copy);
};

struct policy_route {
	/* of the place that asks */
	unsigned int family;
	const struct prefix *prefix;
	/*
	 * Conditions read match, actions write set. Where both are one object a
	 * later condition sees an earlier change. The caller made set for this
	 * walk: after a reject it holds what was changed until then.
	 */
	const void *match;
	void *set;
	/* NULL: the place only decides, and no action runs */
	const struct policy_route_ops *ops;
};

enum policy_decider {
	/* the end of the chain, or a statement without content: always a reject */
	POLICY_DECIDER_NONE,
	POLICY_DECIDER_ENTRY,
	POLICY_DECIDER_DEFAULT,
};

struct policy_result {
	bool accept;
	enum policy_decider decider;
	/* the place of the statement in the chain */
	unsigned int statement;
	/* the place of the entry in it */
	uint32_t entry;
};

/* Say how a chain decides about each route, with detail also what each entry says. */
extern struct debug policy_dbg;
extern struct debug policy_dbg_detail;

/* Ask the statements of a chain in their order. True for an accept. result may be NULL. */
extern bool policy_apply(struct policy_statement *const *chain, unsigned int count,
			 const struct policy_route *route, struct policy_result *result);

/*
 * Below 0 when a decided further to the front of the chain than b: by the
 * statement, then by the entry, the default action behind all entries, the end
 * of the chain behind everything.
 */
extern int policy_decider_cmp(const struct policy_result *a, const struct policy_result *b);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_STATEMENT_H */
