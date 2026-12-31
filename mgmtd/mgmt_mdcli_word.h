// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MD-CLI: a value of several parts as one word, 64500:100.
 *
 * What a word looks like is in the schema (frr-cli:compact-form): the
 * template of its parts at the list or container that has them, or the names
 * of such children at a container whose value has one of several types.
 * Nothing here knows a node of a module, a session or a datastore.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _MGMT_MDCLI_WORD_H_
#define _MGMT_MDCLI_WORD_H_

#include "yang.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MDCLI_PARTS	8
#define MDCLI_PART_LEN	64
#define MDCLI_VALUE_LEN (MDCLI_PARTS * MDCLI_PART_LEN)
#define MDCLI_FORM_LEN	512

/* A template: the leaf of each part in the order of the word, NULL for a star. */
struct mdcli_form {
	const struct lysc_node *snode; /* the list or container with the leafs */
	int n;
	const struct lysc_node *leaf[MDCLI_PARTS];
};

/* A value: what each part of the form has, "*" for a star. */
struct mdcli_value {
	struct mdcli_form form;
	char part[MDCLI_PARTS][MDCLI_PART_LEN];
};

/*
 * The k-th form of the words that at takes: the template of at itself, or
 * those of the children that at names, in that order. False behind the last.
 */
extern bool mdcli_form_at(const struct lysc_node *at, unsigned int k, struct mdcli_form *form);
/* Whether snode has a compact-form that is no template and names no children with one. */
extern bool mdcli_form_broken(const struct lysc_node *snode);
/* Whether snode is a list whose entries are a value and nothing else. */
extern bool mdcli_form_is_entry(const struct lysc_node *snode);
/* What form takes, with the range or the type of each part: "<0-65535>:<0-65535>". */
extern void mdcli_form_text(const struct mdcli_form *form, char *out, size_t size);
/* Whether a word of form can begin with text. */
extern bool mdcli_form_begins(const struct mdcli_form *form, const char *text);

/* The value that word is at at, of the first form that takes it. False for none. */
extern bool mdcli_word_parse(const struct lysc_node *at, const char *word,
			     struct mdcli_value *value);
/*
 * The text that reads back to value at at: its word, behind the name of the
 * child that has it where the word alone would be another value. False for a
 * value that is none of at, or with a part that its leaf does not take.
 */
extern bool mdcli_word_print(const struct lysc_node *at, const struct mdcli_value *value,
			     char *out, size_t size);
/* The value that a list entry or container has. False when a part is missing. */
extern bool mdcli_value_get(const struct lyd_node *node, struct mdcli_value *value);

#ifdef __cplusplus
}
#endif

#endif /* _MGMT_MDCLI_WORD_H_ */
