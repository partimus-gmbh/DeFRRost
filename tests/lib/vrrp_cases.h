// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Trees of frr-vrrp, some with a bridge domain beside the groups, and the cases of
 * test_vrrp_cases.tbl. The file says what its lines mean.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TESTS_LIB_VRRP_CASES_H
#define _TESTS_LIB_VRRP_CASES_H

#include <zebra.h>

#include "darr.h"
#include "printfrr.h"
#include "yang.h"

struct vrrp_case {
	char *name;
	/* the entries of the lists, with a comma between two */
	char *groups;
	char *sets;
	/* what refuses it says. Both NULL: it is accepted */
	char *schema;
	char *commit;
};

static inline bool vrrp_schema_load(void)
{
	yang_init(true, false, false);
	/* a module that is only imported has no data */
	return yang_module_load("frr-services", NULL) && yang_module_load("frr-vrrp", NULL);
}

/*
 * The tree of a commit with these groups and anycast sets. NULL when the schema
 * refuses it, with what libyang says in reason.
 */
static inline struct lyd_node *vrrp_tree(const char *groups, const char *sets, char *reason,
					 size_t len)
{
	const struct ly_err_item *item;
	struct lyd_node *tree = NULL;
	char *data;

	data = darr_strdup("{\"frr-vrrp:vrrp\":{\"group\":[");
	darr_in_strcat(data, groups);
	darr_in_strcat(data, "]}");
	if (sets) {
		darr_in_strcat(data, ",\"frr-vrf:vrf\":[{\"name\":\"t10\",\"type\":\"tenant\"}],"
				     "\"frr-services:services\":{\"vpls\":[{\"name\":\"web\","
				     "\"vrf\":\"t10\",\"irb\":{\"dataplane\":{\"linux\":"
				     "{\"unique-on-interface\":\"svi\"}},"
				     "\"unique\":{\"ipv4\":{\"address\":[\"10.0.0.250/24\"]},"
				     "\"ipv6\":{\"address\":[\"2001:db8::250/64\"]}},"
				     "\"anycast\":[");
		darr_in_strcat(data, sets);
		darr_in_strcat(data, "]}}]}");
	}
	darr_in_strcat(data, "}");

	reason[0] = '\0';
	ly_err_clean(ly_native_ctx, NULL);
	if (lyd_parse_data_mem(ly_native_ctx, data, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &tree) != LY_SUCCESS) {
		for (item = ly_err_first(ly_native_ctx); item; item = item->next) {
			strlcat(reason, item->msg, len);
			strlcat(reason, "\n", len);
		}
		lyd_free_all(tree);
		tree = NULL;
	}
	darr_free(data);
	return tree;
}

/* The words of the line behind word, NULL when it is another line. */
static inline const char *vrrp_case_text(const char *line, const char *word)
{
	size_t len = strlen(word);

	return !strncmp(line, word, len) && line[len] == ' ' ? line + len + 1 : NULL;
}

static inline void vrrp_case_entry(char **list, const char *entry)
{
	if (*list)
		darr_in_strcat(*list, ",");
	darr_in_strcat(*list, entry);
}

/* One group with count addresses. */
static inline void vrrp_case_many(struct vrrp_case *one, bool ipv6, int count)
{
	char addr[64];
	int i;

	vrrp_case_entry(&one->groups, "{\"interface\":\"eth0\",\"group-id\":5,");
	darr_in_strcat(one->groups, ipv6 ? "\"ipv6\":{\"link-local\":\"fe80::5\",\"address\":["
					 : "\"ipv4\":{\"address\":[");
	for (i = 0; i < count; i++) {
		snprintfrr(addr, sizeof(addr),
			   ipv6 ? "%s{\"ip\":\"2001:db8::1:%x\"}" : "%s{\"ip\":\"10.0.2.%d\"}",
			   i ? "," : "", i);
		darr_in_strcat(one->groups, addr);
	}
	darr_in_strcat(one->groups, "]}}");
}

static inline bool vrrp_case_line(struct vrrp_case *one, const char *line)
{
	const char *text = strchr(line, ' ');

	if (!text)
		return false;
	text++;
	if (vrrp_case_text(line, "group"))
		vrrp_case_entry(&one->groups, text);
	else if (vrrp_case_text(line, "set"))
		vrrp_case_entry(&one->sets, text);
	else if (vrrp_case_text(line, "ipv4-addresses"))
		vrrp_case_many(one, false, atoi(text));
	else if (vrrp_case_text(line, "ipv6-addresses"))
		vrrp_case_many(one, true, atoi(text));
	else if (vrrp_case_text(line, "schema"))
		one->schema = darr_strdup(text);
	else if (vrrp_case_text(line, "commit"))
		one->commit = darr_strdup(text);
	else
		return false;
	return true;
}

/* The cases of the file that VRRP_CASES_TBL names, a darr. */
static inline struct vrrp_case *vrrp_cases_read(void)
{
	struct vrrp_case *all = NULL, *now = NULL;
	char *line = NULL;
	const char *name;
	size_t size = 0;
	FILE *file = fopen(getenv("VRRP_CASES_TBL") ?: "test_vrrp_cases.tbl", "r");

	if (!file)
		return NULL;
	while (getline(&line, &size, file) >= 0) {
		line[strcspn(line, "\n")] = '\0';
		if (!line[0] || line[0] == '#')
			continue;
		name = vrrp_case_text(line, "case");
		if (name) {
			now = darr_appendz(all);
			now->name = darr_strdup(name);
		} else if (!now || !vrrp_case_line(now, line)) {
			printf("no such line: %s\n", line);
			exit(1);
		}
	}
	free(line);
	fclose(file);
	return all;
}

static inline void vrrp_cases_free(struct vrrp_case *all)
{
	struct vrrp_case *one;

	darr_foreach_p (all, one) {
		darr_free(one->name);
		darr_free(one->groups);
		darr_free(one->sets);
		darr_free(one->schema);
		darr_free(one->commit);
	}
	darr_free(all);
}

#endif /* _TESTS_LIB_VRRP_CASES_H */
