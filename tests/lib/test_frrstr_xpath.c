// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * The xpath walks of frrstr.c and yang.c over key predicates. A quoted
 * XPath literal ends at its quote and has no escapes: a key that ends in a
 * backslash, or holds the other quote, is one literal.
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

int main(int argc, char **argv)
{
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

	return fail;
}
