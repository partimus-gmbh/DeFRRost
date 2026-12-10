// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The reader of the profile blocks (lib/defaults_yang.h) on a module of its
 * own: the value of a leaf in both profiles, a profile without a block that
 * takes its base profile's, a leaf without a block, a value that does not
 * parse as the leaf's type, a block of an unknown profile, a leaf without
 * a traditional block, the keys and the lookup by node, a grouping's leaf
 * under two paths, the value of a named profile, the nodes above the
 * profile leaves, and a second YANG context after the first is gone.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <libyang/libyang.h>

#include "defaults.h"
#include "defaults_yang.h"
#include "printfrr.h"
#include "yang.h"

static const char test_module[] = "module frr-test-profile {\n"
				  "  yang-version 1.1;\n"
				  "  namespace \"urn:frr:test-profile\";\n"
				  "  prefix tp;\n"
				  "  import frr-defaults { prefix d; }\n"
				  "  d:profile \"d:traditional\" { d:value \"1\"; }\n"
				  "  typedef blocked {\n"
				  "    type uint8 {\n"
				  "      d:profile \"d:traditional\" { d:value \"1\"; }\n"
				  "    }\n"
				  "  }\n"
				  "  grouping timers {\n"
				  "    leaf timer {\n"
				  "      type uint16;\n"
				  "      d:profile \"d:traditional\" { d:value \"180\"; }\n"
				  "      d:profile \"d:datacenter\" { d:value \"9\"; }\n"
				  "    }\n"
				  "  }\n"
				  "  container a {\n"
				  "    uses timers;\n"
				  "    leaf flag {\n"
				  "      type boolean;\n"
				  "      d:profile \"d:traditional\" { d:value \"false\"; }\n"
				  "      d:profile \"d:datacenter\" { d:value \"true\"; }\n"
				  "    }\n"
				  "    leaf inherited {\n"
				  "      type boolean;\n"
				  "      d:profile \"d:traditional\" { d:value \"true\"; }\n"
				  "    }\n"
				  "    leaf name {\n"
				  "      type string;\n"
				  "      d:profile \"d:traditional\" { d:value \"slow\"; }\n"
				  "      d:profile \"d:datacenter\" { d:value \"fast\"; }\n"
				  "    }\n"
				  "    leaf plain {\n"
				  "      type boolean;\n"
				  "      default \"false\";\n"
				  "    }\n"
				  "    leaf bad-value {\n"
				  "      type uint8;\n"
				  "      d:profile \"d:traditional\" { d:value \"300\"; }\n"
				  "    }\n"
				  "    leaf bad-datacenter {\n"
				  "      type boolean;\n"
				  "      d:profile \"d:traditional\" { d:value \"true\"; }\n"
				  "      d:profile \"d:datacenter\" { d:value \"maybe\"; }\n"
				  "    }\n"
				  "    leaf unknown-profile {\n"
				  "      type boolean;\n"
				  "      d:profile \"d:traditional\" { d:value \"true\"; }\n"
				  "      d:profile \"d:enterprise\" { d:value \"false\"; }\n"
				  "    }\n"
				  "    leaf no-traditional {\n"
				  "      type boolean;\n"
				  "      d:profile \"d:datacenter\" { d:value \"true\"; }\n"
				  "    }\n"
				  "    leaf with-default {\n"
				  "      type boolean;\n"
				  "      default \"false\";\n"
				  "      d:profile \"d:traditional\" { d:value \"true\"; }\n"
				  "    }\n"
				  "    leaf mandatory-leaf {\n"
				  "      type boolean;\n"
				  "      mandatory true;\n"
				  "      d:profile \"d:traditional\" { d:value \"true\"; }\n"
				  "    }\n"
				  "    leaf state-leaf {\n"
				  "      type boolean;\n"
				  "      config false;\n"
				  "      d:profile \"d:traditional\" { d:value \"true\"; }\n"
				  "    }\n"
				  "    leaf empty-leaf {\n"
				  "      type empty;\n"
				  "      d:profile \"d:traditional\" { d:value \"\"; }\n"
				  "    }\n"
				  "    leaf twice {\n"
				  "      type boolean;\n"
				  "      d:profile \"d:traditional\" { d:value \"true\"; }\n"
				  "      d:profile \"d:traditional\" { d:value \"false\"; }\n"
				  "    }\n"
				  "    container on-container {\n"
				  "      d:profile \"d:traditional\" { d:value \"true\"; }\n"
				  "    }\n"
				  "    leaf on-type {\n"
				  "      type uint8 {\n"
				  "        d:profile \"d:traditional\" { d:value \"1\"; }\n"
				  "      }\n"
				  "    }\n"
				  "    leaf on-typedef {\n"
				  "      type blocked;\n"
				  "    }\n"
				  "  }\n"
				  "  container b {\n"
				  "    uses timers;\n"
				  "    action clear {\n"
				  "      input {\n"
				  "        leaf hard {\n"
				  "          type boolean;\n"
				  "          d:profile \"d:traditional\" { d:value \"true\"; }\n"
				  "        }\n"
				  "      }\n"
				  "    }\n"
				  "  }\n"
				  "  rpc reset {\n"
				  "    input {\n"
				  "      leaf hard {\n"
				  "        type boolean;\n"
				  "        d:profile \"d:traditional\" { d:value \"true\"; }\n"
				  "      }\n"
				  "    }\n"
				  "  }\n"
				  "  notification changed {\n"
				  "    leaf hard {\n"
				  "      type boolean;\n"
				  "      d:profile \"d:traditional\" { d:value \"true\"; }\n"
				  "    }\n"
				  "  }\n"
				  "  container none {\n"
				  "    leaf other {\n"
				  "      type boolean;\n"
				  "    }\n"
				  "  }\n"
				  "}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-profile",
	.data = test_module,
	.format = LYS_IN_YANG,
};

#define TOP "/frr-test-profile:a/"

static struct frr_profile_key timer_a = { .xpath = TOP "timer", .type = FRR_PROFILE_UINT };
static struct frr_profile_key timer_b = { .xpath = "/frr-test-profile:b/timer",
					  .type = FRR_PROFILE_UINT };
static struct frr_profile_key flag = { .xpath = TOP "flag", .type = FRR_PROFILE_BOOL };
static struct frr_profile_key inherited = { .xpath = TOP "inherited", .type = FRR_PROFILE_BOOL };
static struct frr_profile_key name = { .xpath = TOP "name", .type = FRR_PROFILE_STRING };
static struct frr_profile_key timer_text = { .xpath = TOP "timer", .type = FRR_PROFILE_STRING };

/* keys that do not resolve */
static struct frr_profile_key plain = { .xpath = TOP "plain", .type = FRR_PROFILE_BOOL };
static struct frr_profile_key flag_as_uint = { .xpath = TOP "flag", .type = FRR_PROFILE_UINT };
static struct frr_profile_key missing = { .xpath = TOP "missing", .type = FRR_PROFILE_BOOL };

static struct frr_profile_key *const good_keys[] = {
	&timer_a, &timer_b, &flag, &inherited, &name, &timer_text,
};
static struct frr_profile_key *const bad_keys[] = { &plain, &flag_as_uint, &missing };

static int failed;
static char faults[32][512];
static unsigned int nfaults;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void collect(const char *msg, void *arg)
{
	if (nfaults < array_size(faults))
		strlcpy(faults[nfaults], msg, sizeof(faults[0]));
	nfaults++;
}

/* A fault was reported that starts with the path and holds the text. */
static bool fault_of(const char *path, const char *text)
{
	for (unsigned int i = 0; i < nfaults && i < array_size(faults); i++)
		if (!strncmp(faults[i], path, strlen(path)) && strstr(faults[i], text))
			return true;
	return false;
}

static void context_new(void)
{
	yang_init(true, true, false);
	yang_module_load("frr-test-profile", NULL);
	yang_init_loading_complete();
}

static unsigned int load(void)
{
	nfaults = 0;
	return frr_profile_load(collect, NULL);
}

static const struct lysc_node *node(const char *xpath)
{
	return lys_find_path(ly_native_ctx, NULL, xpath, 0);
}

static void fault_cases(unsigned int count)
{
	check("faults: a value that is no value of the leaf's type",
	      fault_of(TOP "bad-value", "300 of the profile traditional"));
	check("faults: a value of the datacenter block that does not parse",
	      fault_of(TOP "bad-datacenter", "maybe of the profile datacenter"));
	check("faults: a block of an unknown profile",
	      fault_of(TOP "unknown-profile", "unknown profile d:enterprise"));
	check("faults: a leaf without a traditional block",
	      fault_of(TOP "no-traditional", "no block of the profile traditional"));
	check("faults: a key of a leaf without a block", fault_of(TOP "plain", "no profile block"));
	check("faults: a key read as another type", fault_of(TOP "flag", "not read as unsigned"));
	check("faults: a key of no leaf", fault_of(TOP "missing", "no such leaf"));
	check("faults: a leaf with blocks and a YANG default",
	      fault_of(TOP "with-default", "has the YANG default false"));
	check("faults: a mandatory leaf with blocks", fault_of(TOP "mandatory-leaf", "mandatory"));
	check("faults: a config false leaf with blocks",
	      fault_of(TOP "state-leaf", "no configuration"));
	check("faults: a leaf with blocks below an RPC, an action or a notification",
	      fault_of("/frr-test-profile:reset/hard", "no configuration") &&
		      fault_of("/frr-test-profile:b/clear/hard", "no configuration") &&
		      fault_of("/frr-test-profile:changed/hard", "no configuration"));
	check("faults: a leaf of type empty with blocks", fault_of(TOP "empty-leaf", "type empty"));
	check("faults: two blocks of one profile",
	      fault_of(TOP "twice", "two blocks of the profile d:traditional"));
	check("faults: a block on a node that is no leaf",
	      fault_of(TOP "on-container", "on a node that is no leaf"));
	check("faults: a block on the type of a leaf", fault_of(TOP "on-type", "on the type"));
	check("faults: a block on the type of a typedef",
	      fault_of(TOP "on-typedef", "on the type"));
	check("faults: a block on the module", fault_of("frr-test-profile:", "on the module"));
	check("faults: no other fault", count == 19 && nfaults == 19);
	for (unsigned int i = 0; i < nfaults && i < array_size(faults); i++)
		printf("  fault: %s\n", faults[i]);

	check("faults: a leaf with a fault is not read",
	      !frr_profile_leaf_of(node(TOP "bad-value")) &&
		      !frr_profile_leaf_of(node(TOP "bad-datacenter")) &&
		      !frr_profile_leaf_of(node(TOP "unknown-profile")) &&
		      !frr_profile_leaf_of(node(TOP "no-traditional")) &&
		      !frr_profile_leaf_of(node(TOP "plain")) &&
		      !frr_profile_leaf_of(node(TOP "with-default")) &&
		      !frr_profile_leaf_of(node(TOP "mandatory-leaf")) &&
		      !frr_profile_leaf_of(node(TOP "state-leaf")) &&
		      !frr_profile_leaf_of(node(TOP "empty-leaf")) &&
		      !frr_profile_leaf_of(node(TOP "twice")));
	check("faults: the keys that do not resolve hold no leaf",
	      !plain.leaf && !flag_as_uint.leaf && !missing.leaf);
}

static void value_cases(void)
{
	const struct lysc_node *a = node(TOP "timer");
	const struct lysc_node *b = node("/frr-test-profile:b/timer");
	bool ok = true;

	for (unsigned int i = 0; i < array_size(good_keys); i++)
		ok = ok && good_keys[i]->leaf;
	check("keys: every key of a leaf with blocks resolves", ok);

	frr_defaults_profile_set("traditional");
	check("traditional: the values of the traditional blocks",
	      frr_profile_uint(&timer_a) == 180 && !frr_profile_bool(&flag) &&
		      frr_profile_bool(&inherited) && !strcmp(frr_profile_string(&name), "slow") &&
		      !strcmp(frr_profile_string(&timer_text), "180"));

	frr_defaults_profile_set("datacenter");
	check("datacenter: the values of the datacenter blocks",
	      frr_profile_uint(&timer_a) == 9 && frr_profile_bool(&flag) &&
		      !strcmp(frr_profile_string(&name), "fast") &&
		      !strcmp(frr_profile_string(&timer_text), "9"));
	check("datacenter: a leaf without a datacenter block takes traditional's",
	      frr_profile_bool(&inherited));

	check("nodes: a grouping's leaf answers under both paths",
	      a && b && a != b && frr_profile_leaf_of(a) && frr_profile_leaf_of(b) &&
		      frr_profile_leaf_of(a) != frr_profile_leaf_of(b) &&
		      frr_profile_leaf_uint(frr_profile_leaf_of(a)) == 9 &&
		      frr_profile_leaf_uint(frr_profile_leaf_of(b)) == 9 &&
		      frr_profile_uint(&timer_b) == 9);
	check("nodes: a node without a block has no leaf", !frr_profile_leaf_of(node(TOP "plain")));

	frr_defaults_profile_set("traditional");
	check("nodes: the value follows the active profile",
	      frr_profile_leaf_uint(frr_profile_leaf_of(b)) == 180);
}

static void named_cases(void)
{
	const struct frr_profile_leaf *timer = frr_profile_leaf_of(node(TOP "timer"));
	const struct frr_profile_leaf *inh = frr_profile_leaf_of(node(TOP "inherited"));

	frr_defaults_profile_set("traditional");
	check("named: the value of each profile whichever is active",
	      timer && !strcmp(frr_profile_leaf_string_in(timer, "datacenter"), "9") &&
		      !strcmp(frr_profile_leaf_string_in(timer, "traditional"), "180"));
	frr_defaults_profile_set("datacenter");
	check("named: the active profile does not change the named one",
	      !strcmp(frr_profile_leaf_string_in(timer, "traditional"), "180") &&
		      !strcmp(frr_profile_leaf_string(timer), "9"));
	check("named: a profile without a block takes its base profile's",
	      inh && !strcmp(frr_profile_leaf_string_in(inh, "datacenter"), "true"));
	check("named: an unknown profile reads as traditional",
	      !strcmp(frr_profile_leaf_string_in(timer, "enterprise"), "180"));
	frr_defaults_profile_set("traditional");

	check("below: a leaf with blocks and the containers above it",
	      frr_profile_leaves_below(node(TOP "timer")) &&
		      frr_profile_leaves_below(node("/frr-test-profile:a")) &&
		      frr_profile_leaves_below(node("/frr-test-profile:b")));
	check("below: no node without a profile leaf",
	      !frr_profile_leaves_below(node(TOP "plain")) &&
		      !frr_profile_leaves_below(node(TOP "bad-value")) &&
		      !frr_profile_leaves_below(node("/frr-test-profile:none")) &&
		      !frr_profile_leaves_below(node("/frr-test-profile:none/other")));
}

static void profile_cases(void)
{
	const char *const *names = frr_profile_names();
	bool trad = false, dc = false;
	unsigned int n = 0;

	for (; names[n]; n++) {
		trad = trad || !strcmp(names[n], "traditional");
		dc = dc || !strcmp(names[n], "datacenter");
	}
	check("profiles: traditional and datacenter, from the identities", trad && dc && n == 2);
}

int main(int argc, char **argv)
{
	const struct frr_profile_leaf *leaf_b;
	unsigned int count, again;

	yang_module_embed(&test_embed);
	for (unsigned int i = 0; i < array_size(good_keys); i++)
		frr_profile_key_register(good_keys[i]);
	for (unsigned int i = 0; i < array_size(bad_keys); i++)
		frr_profile_key_register(bad_keys[i]);

	context_new();
	count = load();
	fault_cases(count);
	value_cases();
	named_cases();
	profile_cases();

	/* the reader goes with the context, a new context is read anew */
	yang_terminate();
	check("context: no key holds a leaf after the context is gone",
	      !timer_a.leaf && !flag.leaf && !frr_profile_leaf_of(NULL) &&
		      !frr_profile_leaves_below(NULL));
	context_new();
	again = load();
	check("context: a new context reads the same", again == count && timer_a.leaf);
	frr_defaults_profile_set("datacenter");
	leaf_b = frr_profile_leaf_of(node("/frr-test-profile:b/timer"));
	check("context: the leaves of the new context answer",
	      frr_profile_uint(&timer_a) == 9 && leaf_b && frr_profile_leaf_uint(leaf_b) == 9);
	frr_defaults_profile_set("traditional");

	for (unsigned int i = 0; i < array_size(bad_keys); i++)
		frr_profile_key_unregister(bad_keys[i]);
	check("keys: without the unsound keys only the module's own faults stay", load() == 16);

	printf("end.\n");
	yang_terminate();
	return failed;
}
