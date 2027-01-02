// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The aliases of /policy as the shows read them: one table by the community and
 * one by the name, which a commit builds at once.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "northbound.h"
#include "policy_module.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_model.h"

#include "tests/bgpd/test_bgp_model_process.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* A community without an alias is its own text, and so is a name that is none. */
static bool alias_is(const char *community, const char *alias)
{
	const char *found = bgp_community2alias(community);

	if (strmatch(found, alias) &&
	    (strmatch(community, alias) || strmatch(bgp_alias2community(alias), community)))
		return true;
	printf("   %s is %s, not %s\n", community, found, alias);
	return false;
}

#define ALIAS_OF(name, number)                                                                    \
	"{\"name\":\"" name                                                                       \
	"\",\"value\":{\"community\":[{\"global-admin\":65001,\"local-admin\":" number "}]}}"
#define LARGE_ALIAS(name)                                                                         \
	"{\"name\":\"" name "\",\"value\":{\"large-community\":[{\"global-admin\":1,"             \
	"\"local-data-1\":2,\"local-data-2\":3}]}}"
#define ALIASES(aliases, large)                                                                   \
	"{\"frr-policy:policy\":{\"community-alias\":[" aliases                                   \
	"],\"large-community-alias\":[" large "]}}"

static void apply_ahead(const struct nb_config_cbs *changes, const struct lyd_node *tree)
{
	frr_bgp_info.apply_ahead(changes, tree);
}

/* The harness runs the callbacks of bgpd, but not what bgpd does ahead of them. */
static const struct frr_yang_module_info bgp_schema = {
	.name = "frr-bgp",
	.ignore_cfg_cbs = true,
	.validate_on = bgp_model_validate_on,
	.apply_ahead = apply_ahead,
	.nodes = { { .xpath = NULL } },
};

int main(void)
{
	const struct frr_yang_module_info *const modules[] = { &frr_policy_info, &bgp_schema };
	uint32_t generation;

	model_process_modules_set(modules, array_size(modules));
	model_process_startup();

	if (!model_committed(
		    ALIASES(ALIAS_OF("one", "1") "," ALIAS_OF("two", "2"), LARGE_ALIAS("large"))))
		printf("   %s\n", model_refusal());
	check("a community and a large community", alias_is("65001:1", "one") &&
							   alias_is("65001:2", "two") &&
							   alias_is("1:2:3", "large"));

	generation = bgp_community_alias_generation();
	model_committed(
		ALIASES(ALIAS_OF("two", "1") "," ALIAS_OF("large", "2"), LARGE_ALIAS("one")));
	check("three names that change places in one commit",
	      alias_is("65001:1", "two") && alias_is("65001:2", "large") &&
		      alias_is("1:2:3", "one"));
	check("a text made before the commit is made anew",
	      generation != bgp_community_alias_generation());

	generation = bgp_community_alias_generation();
	model_committed("{\"frr-policy:policy\":{\"community-alias\":[" ALIAS_OF("two", "1") "," ALIAS_OF(
		"large",
		"2") "],\"large-community-alias\":[" LARGE_ALIAS("one") "],"
									"\"prefix-list\":[{\"name\":\"P\"}]}}");
	check("a commit without an alias leaves the texts",
	      generation == bgp_community_alias_generation());

	model_committed(ALIASES(ALIAS_OF("two", "9") "," ALIAS_OF("large", "2"), ""));
	check("a name goes to another community, one goes",
	      alias_is("65001:1", "65001:1") && alias_is("65001:9", "two") &&
		      alias_is("65001:2", "large") && alias_is("1:2:3", "1:2:3") &&
		      strmatch(bgp_alias2community("one"), "one"));

	model_committed(NULL);
	check("the last ones go", alias_is("65001:9", "65001:9") && alias_is("65001:2", "65001:2"));

	model_process_shutdown();
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed;
}
