// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The words of the text of a route-map set rule that bgpd compiles into a
 * buffer of a fixed size: a word that does not fit is refused where the
 * rule is compiled, not copied and not cut.
 *
 * route_map_add_set() runs the compiler of the rule, which every way in
 * reaches: the classic commands and the northbound leaves, of which
 * replace-as-path is a string without a length limit. Its validation
 * (bgp_route_set_aspath_replace_check()) gives the text of the refusal.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "qobj.h"
#include "vty.h"
#include "privs.h"
#include "routemap.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_network.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;

/* longer than any AS number (ASN_STRING_MAX_SIZE) and than any buffer */
#define LONG_WORD "1234567890123456789012345678901234567890123456789012345678901234"

static struct route_map_index *rmi;

static void compiled(const char *set, const char *arg, enum rmap_compile_rets want, int *errors)
{
	enum rmap_compile_rets got = route_map_add_set(rmi, set, arg);

	if (got != want) {
		printf("failed: set %s %s compiled to %d, due %d\n", set, arg, got, want);
		(*errors)++;
	}
}

static void test_set_words(void)
{
	int errors = 0;

	printf("set-rule-words\n");

	/* set as-path replace: what the classic commands give */
	compiled("as-path replace", "any", RMAP_COMPILE_SUCCESS, &errors);
	compiled("as-path replace", "65000", RMAP_COMPILE_SUCCESS, &errors);
	compiled("as-path replace", "any 65001", RMAP_COMPILE_SUCCESS, &errors);
	compiled("as-path replace", "65535.65535 4294967295", RMAP_COMPILE_SUCCESS, &errors);
	compiled("as-path replace", "as-path-access-list L", RMAP_COMPILE_SUCCESS, &errors);
	compiled("as-path replace", "as-path-access-list L 65001", RMAP_COMPILE_SUCCESS, &errors);
	/* and what only the northbound string can give */
	compiled("as-path replace", LONG_WORD " 65001", RMAP_COMPILE_ERROR, &errors);
	compiled("as-path replace", "65000 " LONG_WORD, RMAP_COMPILE_ERROR, &errors);
	compiled("as-path replace", "as-path-access-list L " LONG_WORD, RMAP_COMPILE_ERROR,
		 &errors);
	compiled("as-path replace", "foo 65001", RMAP_COMPILE_ERROR, &errors);
	compiled("as-path replace", "65000 65001 65002", RMAP_COMPILE_ERROR, &errors);
	compiled("as-path replace", "as-path-access-list", RMAP_COMPILE_ERROR, &errors);
	compiled("as-path replace", "", RMAP_COMPILE_ERROR, &errors);

	/* set extcommunity bandwidth: the bandwidth before non-transitive */
	compiled("extcommunity bandwidth", "100 non-transitive", RMAP_COMPILE_SUCCESS, &errors);
	compiled("extcommunity bandwidth", LONG_WORD " non-transitive", RMAP_COMPILE_ERROR,
		 &errors);

	/* set aggregator as: a cut AS number left its rest as the address */
	compiled("aggregator as", "65000 192.0.2.1", RMAP_COMPILE_SUCCESS, &errors);
	compiled("aggregator as", "65535.655355 192.0.2.1", RMAP_COMPILE_ERROR, &errors);
	compiled("aggregator as", LONG_WORD " 192.0.2.1", RMAP_COMPILE_ERROR, &errors);
	compiled("aggregator as", "65000 " LONG_WORD, RMAP_COMPILE_ERROR, &errors);

	if (errors)
		failed++;
	else
		printf("OK\n");
}

static void refused(const char *arg, const char *want, int *errors)
{
	char errmsg[BUFSIZ] = "";

	if (bgp_route_set_aspath_replace_check(arg, errmsg, sizeof(errmsg)) ||
	    strcmp(errmsg, want)) {
		printf("failed: set as-path replace %s: '%s', due '%s'\n", arg, errmsg, want);
		(*errors)++;
	}
}

static void test_aspath_replace_texts(void)
{
	char errmsg[BUFSIZ] = "";
	int errors = 0;

	printf("aspath-replace-texts\n");

	if (!bgp_route_set_aspath_replace_check("65000 65001", errmsg, sizeof(errmsg))) {
		printf("failed: set as-path replace 65000 65001: '%s'\n", errmsg);
		errors++;
	}
	refused(LONG_WORD " 65001",
		"The AS number " LONG_WORD " of set as-path replace is longer than 11 characters",
		&errors);
	refused("65000 " LONG_WORD,
		"The AS number " LONG_WORD " of set as-path replace is longer than 11 characters",
		&errors);
	refused("foo", "Invalid AS value foo", &errors);
	refused("any foo", "Invalid AS configured value foo", &errors);

	if (errors)
		failed++;
	else
		printf("OK\n");
}

int main(void)
{
	struct route_map *map;

	qobj_init();
	cmd_init(0);
	master = event_master_create("test rmap set words");
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_route_map_init();

	map = route_map_get("RM");
	rmi = route_map_index_get(map, RMAP_PERMIT, 10);

	test_set_words();
	test_aspath_replace_texts();

	printf("failures: %d\n", failed);
	return failed;
}
