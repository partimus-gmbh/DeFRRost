// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * The xpath walks of frrstr.c and yang.c over key predicates. A quoted
 * XPath literal ends at its quote and has no escapes: a key that ends in a
 * backslash, or holds the other quote, is one literal. A key predicate
 * built from a value quotes it with the kind of quote the value does not
 * hold.
 */
#include <zebra.h>

#include "frrstr.h"
#include "northbound.h"
#include "yang.h"

static int fail;

static void skip_over(const char *s, int c, const char *want)
{
	const char *got = frrstr_skip_over_char(s, c);

	if ((!got && !want) || (got && want && !strcmp(got, want))) {
		printf("skip over '%c' in %s: %s\n", c, s, got ? got : "(none)");
		return;
	}
	printf("skip over '%c' in %s: %s, expected %s!\n", c, s, got ? got : "(none)",
	       want ? want : "(none)");
	fail = 1;
}

static void back_to(const char *s, int c, int want)
{
	const char *got = frrstr_back_to_char(s, c);
	int at = got ? (int)(got - s) : -1;

	if (at == want) {
		printf("back to '%c' in %s: %d\n", c, s, at);
		return;
	}
	printf("back to '%c' in %s: %d, expected %d!\n", c, s, at, want);
	fail = 1;
}

static void pop_node(const char *s, const char *want)
{
	char buf[256];

	strlcpy(buf, s, sizeof(buf));
	if (yang_xpath_pop_node(buf) == NB_OK && !strcmp(buf, want)) {
		printf("pop %s: %s\n", s, buf);
		return;
	}
	printf("pop %s: %s, expected %s!\n", s, buf, want);
	fail = 1;
}

static void key_preds(const struct lysc_node *snode, const char *value, const char *want)
{
	struct yang_list_keys keys = { .num = 1 };
	char buf[256] = "";
	struct ly_set *set = NULL;
	char xpath[300];

	strlcpy(keys.key[0], value, sizeof(keys.key[0]));
	yang_get_key_preds(buf, snode, &keys, sizeof(buf));
	snprintf(xpath, sizeof(xpath), "/frr-interface:lib/interface%s", buf);
	/* the predicate parses: the schema lookup of the path finds the list */
	if (!strcmp(buf, want) && !lys_find_xpath(ly_native_ctx, NULL, xpath, 0, &set) &&
	    set->count == 1) {
		printf("key predicate of %s: %s\n", value, buf);
		ly_set_free(set, NULL);
		return;
	}
	printf("key predicate of %s: %s, expected %s!\n", value, buf, want);
	ly_set_free(set, NULL);
	fail = 1;
}

int main(int argc, char **argv)
{
	const struct lysc_node *snode;

	skip_over("name='west']/as", ']', "/as");
	skip_over("name='west\\']/as", ']', "/as");
	skip_over("name=\"o'neil\"]/as", ']', "/as");
	skip_over("name='a]b']/as", ']', "/as");
	skip_over("name='open", ']', NULL);
	/* outside a literal a backslash still escapes */
	skip_over("a\\]b]c", ']', "c");

	back_to("/bgp/view[name='west\\']/as", '/', 23);
	back_to("/bgp/view[name='a/b\\']", '/', 4);
	back_to("/bgp/view[name=\"o'ne/il\"]", '/', 4);

	pop_node("/frr-bgp:bgp/view[name='west\\']/autonomous-system",
		 "/frr-bgp:bgp/view[name='west\\']");
	pop_node("/frr-bgp:bgp/view[name='w/est\\']", "/frr-bgp:bgp");

	yang_init(true, false, false);
	yang_module_load("frr-interface", NULL);
	yang_init_loading_complete();
	snode = lys_find_path(ly_native_ctx, NULL, "/frr-interface:lib/interface", 0);
	assert(snode);
	key_preds(snode, "west", "[name='west']");
	key_preds(snode, "o'neil", "[name=\"o'neil\"]");
	key_preds(snode, "say \"hi\"", "[name='say \"hi\"']");
	yang_terminate();

	return fail;
}
