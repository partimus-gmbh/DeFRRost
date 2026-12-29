// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The cases of test_policy_cases.tbl, and the schema they are written in, for
 * the programs that read them. The file says what its lines mean.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TESTS_LIB_POLICY_CASES_H
#define _TESTS_LIB_POLICY_CASES_H

#include <zebra.h>

#include "darr.h"
#include "yang.h"

struct policy_case {
	char *name;
	char *data;
	/* what the schema says, what a binding says: NULL where it is taken */
	char *schema;
	char *refused;
	/* PLACE FAMILY CHAIN... */
	char **binds;
	bool external;
};

/* The module with those it imports. */
static inline bool policy_schema_load(void)
{
	yang_init(true, false, false);
	return yang_module_load("frr-policy", NULL) != NULL;
}

/* The tree of data, NULL with what libyang says of it in reason. */
static inline struct lyd_node *policy_tree(const char *data, char *reason, size_t len)
{
	const struct ly_err_item *item;
	struct lyd_node *tree = NULL;

	reason[0] = '\0';
	ly_err_clean(ly_native_ctx, NULL);
	if (lyd_parse_data_mem(ly_native_ctx, data, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &tree) == LY_SUCCESS)
		return tree;
	for (item = ly_err_first(ly_native_ctx); item; item = item->next) {
		strlcat(reason, item->msg, len);
		strlcat(reason, "\n", len);
	}
	lyd_free_all(tree);
	return NULL;
}

static inline char *policy_case_text(const char *line, const char *word)
{
	size_t len = strlen(word);

	return !strncmp(line, word, len) && line[len] == ' ' ? strdup(line + len + 1) : NULL;
}

/* A line of a case behind its name. */
static inline bool policy_case_line(struct policy_case *one, const char *line)
{
	const struct {
		const char *word;
		char **text;
	} fields[] = {
		{ "data", &one->data },
		{ "schema", &one->schema },
		{ "refused", &one->refused },
	};
	char *text;
	size_t i;

	for (i = 0; i < array_size(fields); i++) {
		text = policy_case_text(line, fields[i].word);
		if (text) {
			*fields[i].text = text;
			return true;
		}
	}
	text = policy_case_text(line, "bind");
	if (text) {
		*darr_append(one->binds) = text;
		return true;
	}
	one->external = strmatch(line, "external");
	return one->external;
}

/* The cases of the file at path, a darr. */
static inline struct policy_case *policy_cases_read(const char *path)
{
	struct policy_case *all = NULL, *now = NULL;
	char *line = NULL, *name;
	size_t size = 0;
	FILE *file = fopen(path, "r");

	if (!file)
		return NULL;
	while (getline(&line, &size, file) >= 0) {
		line[strcspn(line, "\n")] = '\0';
		if (!line[0] || line[0] == '#')
			continue;
		name = policy_case_text(line, "case");
		if (name) {
			now = darr_appendz(all);
			now->name = name;
		} else if (!now || !policy_case_line(now, line)) {
			printf("no such line: %s\n", line);
			assert(0);
		}
	}
	free(line);
	fclose(file);
	return all;
}

static inline void policy_cases_free(struct policy_case *all)
{
	struct policy_case *one;
	char **bind;

	darr_foreach_p (all, one) {
		darr_foreach_p (one->binds, bind)
			free(*bind);
		darr_free(one->binds);
		free(one->name);
		free(one->data);
		free(one->schema);
		free(one->refused);
	}
	darr_free(all);
}

#endif /* _TESTS_LIB_POLICY_CASES_H */
