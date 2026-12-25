// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * A list key with a quote is refused at the validation of a candidate,
 * which every commit of a daemon and of mgmtd passes. The error names the
 * list and the key. A key with a backslash is taken: an XPath literal has
 * no escapes.
 */
#include <zebra.h>

#include "northbound.h"
#include "yang.h"

static int fail;

static void validate(const char *name, const char *want)
{
	char errmsg[BUFSIZ] = "";
	struct lyd_node *tree = NULL;
	struct nb_config *candidate;
	struct lyd_node *list;
	int ret;

	/* a list without leaf-lists, its key set by value */
	if (lyd_new_path(NULL, ly_native_ctx, "/frr-interface:lib", NULL, 0, &tree) || /* dflt-ok */
	    lyd_new_list(tree, NULL, "interface", 0, &list, name)) {
		printf("cannot make the interface %s: %s\n", name, ly_errmsg(ly_native_ctx));
		exit(1);
	}
	candidate = nb_config_new(tree);
	ret = nb_candidate_validate_yang(candidate, true, errmsg, sizeof(errmsg));
	if (want && ret == NB_ERR_VALIDATION && strstr(errmsg, want))
		printf("interface %s: refused: OK\n", name);
	else if (!want && ret == NB_OK)
		printf("interface %s: taken: OK\n", name);
	else {
		printf("interface %s: returned %d (%s), want %s: failed\n", name, ret, errmsg,
		       want ? want : "taken");
		fail = 1;
	}
	nb_config_free(candidate);
}

int main(int argc, char **argv)
{
	yang_init(true, false, false);
	yang_module_load("frr-interface", NULL);

	validate("eth0", NULL);
	validate("west\\", NULL);
	validate("o'neil",
		 "/frr-interface:lib/interface: key name is o'neil, a list key cannot hold a quote");
	validate("say \"hi\"",
		 "/frr-interface:lib/interface: key name is say \"hi\", a list key cannot hold a quote");

	yang_terminate();
	return fail;
}
