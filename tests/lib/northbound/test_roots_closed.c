// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The configuration paths a client of mgmtd takes, closed under their
 * required references (mgmt_be_roots_unreached()): for sets of paths
 * over a schema of four modules, the references whose target is below
 * none of the paths.
 *
 * - A leafref with require-instance true, one in a union, and one that
 *   another module augments into a path: each needs its target's path.
 * - A leafref with require-instance false, one to a node of the same
 *   path, and one in state data: none needs anything.
 * - A must and a when: each needs every node its expression reads, a
 *   list or container above a path excepted, whose entries mgmtd sends
 *   with the path.
 * - A path below a top-level node holds what is below it and the keys of
 *   the list entries above it, which mgmtd sends with it, and nothing else
 *   beside it. The entries above it are validated with it: the must and
 *   the when of a list above a path, and the reference of its key, each
 *   need what they read. A path of a module the process does not load holds
 *   nothing, and the references of a module whose paths are not taken
 *   do not count.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "log.h"
#include "mgmt_be_daemon.h"
#include "northbound.h"
#include "printfrr.h"
#include "yang.h"

static struct event_loop *master;

/* clang-format off */
static const char module_a[] =
	"module frr-test-ra {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-ra\";\n"
	"  prefix a;\n"
	"  import frr-test-rb { prefix b; }\n"
	"  import frr-test-rc { prefix c; }\n"
	"  container a {\n"
	"    leaf own { type string; }\n"
	"    leaf required { type leafref { path \"/b:b/b:item/b:name\"; } }\n"
	"    leaf to-label { type leafref { path \"/b:b/b:item/b:label\"; } }\n"
	"    leaf loose {\n"
	"      type leafref {\n"
	"        path \"/b:b/b:item/b:name\";\n"
	"        require-instance false;\n"
	"      }\n"
	"    }\n"
	"    leaf inner { type leafref { path \"../own\"; } }\n"
	"    leaf either {\n"
	"      type union {\n"
	"        type uint8;\n"
	"        type leafref { path \"/c:c/c:x\"; }\n"
	"      }\n"
	"    }\n"
	"    container st {\n"
	"      config false;\n"
	"      leaf s { type leafref { path \"/c:c/c:x\"; } }\n"
	"    }\n"
	"    leaf checked {\n"
	"      type string;\n"
	"      must \"../own = /b:b/b:item[b:name = current()]/b:label\";\n"
	"    }\n"
	"    container guarded {\n"
	"      when \"/c:c/c:x = 'on'\";\n"
	"      leaf g2 { type string; }\n"
	"    }\n"
	"  }\n"
	"}\n";

static const char module_b[] =
	"module frr-test-rb {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-rb\";\n"
	"  prefix b;\n"
	"  import frr-test-rc { prefix c; }\n"
	"  container b {\n"
	"    list item {\n"
	"      key name;\n"
	"      leaf name { type string; }\n"
	"      leaf label { type string; }\n"
	"      container sub {\n"
	"        leaf s { type string; }\n"
	"      }\n"
	"    }\n"
	"    list other {\n"
	"      key name;\n"
	"      leaf name { type string; }\n"
	"      leaf to-c { type leafref { path \"/c:c/c:x\"; } }\n"
	"    }\n"
	"  }\n"
	"}\n";

static const char module_c[] =
	"module frr-test-rc {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-rc\";\n"
	"  prefix c;\n"
	"  container c {\n"
	"    leaf x { type string; }\n"
	"  }\n"
	"}\n";

static const char module_aug[] =
	"module frr-test-raug {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-raug\";\n"
	"  prefix g;\n"
	"  import frr-test-ra { prefix a; }\n"
	"  import frr-test-rc { prefix c; }\n"
	"  augment \"/a:a\" {\n"
	"    leaf g { type leafref { path \"/c:c/c:x\"; } }\n"
	"  }\n"
	"}\n";

static const char module_d[] =
	"module frr-test-rd {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-rd\";\n"
	"  prefix d;\n"
	"  import frr-test-rc { prefix c; }\n"
	"  container d {\n"
	"    list checked {\n"
	"      key name;\n"
	"      must \"label != 'bad'\";\n"
	"      leaf name { type string; }\n"
	"      leaf label { type string; }\n"
	"      container sub {\n"
	"        leaf s { type string; }\n"
	"      }\n"
	"    }\n"
	"    list guarded {\n"
	"      key name;\n"
	"      when \"/c:c/c:x = 'on'\";\n"
	"      leaf name { type string; }\n"
	"      container sub {\n"
	"        leaf s { type string; }\n"
	"      }\n"
	"    }\n"
	"    list named {\n"
	"      key name;\n"
	"      leaf name { type leafref { path \"/c:c/c:x\"; } }\n"
	"      container sub {\n"
	"        leaf s { type string; }\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed embeds[] = {
	{ .mod_name = "frr-test-ra", .data = module_a, .format = LYS_IN_YANG },
	{ .mod_name = "frr-test-rb", .data = module_b, .format = LYS_IN_YANG },
	{ .mod_name = "frr-test-rc", .data = module_c, .format = LYS_IN_YANG },
	{ .mod_name = "frr-test-raug", .data = module_aug, .format = LYS_IN_YANG },
	{ .mod_name = "frr-test-rd", .data = module_d, .format = LYS_IN_YANG },
};

static const struct frr_yang_module_info info_a = {
	.name = "frr-test-ra", .ignore_cfg_cbs = true, .nodes = { { .xpath = NULL } },
};
static const struct frr_yang_module_info info_b = {
	.name = "frr-test-rb", .ignore_cfg_cbs = true, .nodes = { { .xpath = NULL } },
};
static const struct frr_yang_module_info info_c = {
	.name = "frr-test-rc", .ignore_cfg_cbs = true, .nodes = { { .xpath = NULL } },
};
static const struct frr_yang_module_info info_aug = {
	.name = "frr-test-raug", .ignore_cfg_cbs = true, .nodes = { { .xpath = NULL } },
};
static const struct frr_yang_module_info info_d = {
	.name = "frr-test-rd", .ignore_cfg_cbs = true, .nodes = { { .xpath = NULL } },
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&info_c, &info_b, &info_a, &info_aug, &info_d,
};

static void unreached(const char *from, const char *target, void *arg)
{
	printf("   %s needs %s\n", from, target);
}

static void check(const char *name, const char *const *xpaths, unsigned int nxpaths)
{
	unsigned int count;

	printf("== %s:", name);
	for (unsigned int i = 0; i < nxpaths; i++)
		printf(" %s", xpaths[i]);
	printf("\n");
	count = mgmt_be_roots_unreached(xpaths, nxpaths, unreached, NULL);
	printf("   %u unreached\n", count);
}

#define CHECK(name, ...)                                                                          \
	do {                                                                                      \
		static const char *const xpaths[] = { __VA_ARGS__ };                              \
		check(name, xpaths, array_size(xpaths));                                          \
	} while (0)

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	for (size_t i = 0; i < array_size(embeds); i++)
		yang_module_embed(&embeds[i]);
	nb_init(master, modules, array_size(modules), false);

	CHECK("a alone", "/frr-test-ra:a");
	CHECK("a and b", "/frr-test-ra:a", "/frr-test-rb:b");
	CHECK("a and b's items", "/frr-test-ra:a", "/frr-test-rb:b/item");
	CHECK("a and b's other list", "/frr-test-ra:a", "/frr-test-rb:b/other");
	CHECK("a and a container of b's items", "/frr-test-ra:a", "/frr-test-rb:b/item/sub");
	CHECK("a, b and c", "/frr-test-ra:a", "/frr-test-rb:b", "/frr-test-rc:c");
	CHECK("b's other list alone", "/frr-test-rb:b/other");
	CHECK("b and c without a", "/frr-test-rb:b", "/frr-test-rc:c");
	CHECK("a, b, c and a module not loaded", "/frr-test-ra:a", "/frr-test-rb:b",
	      "/frr-test-rc:c", "/frr-test-absent:z");

	CHECK("d whole", "/frr-test-rd:d");
	CHECK("d whole and c", "/frr-test-rd:d", "/frr-test-rc:c");
	CHECK("a container below d's checked entries", "/frr-test-rd:d/checked/sub");
	CHECK("a container below d's checked entries and their label",
	      "/frr-test-rd:d/checked/sub", "/frr-test-rd:d/checked/label");
	CHECK("a container below d's guarded entries", "/frr-test-rd:d/guarded/sub");
	CHECK("a container below d's guarded entries and c", "/frr-test-rd:d/guarded/sub",
	      "/frr-test-rc:c");
	CHECK("a container below d's named entries", "/frr-test-rd:d/named/sub");
	CHECK("a container below d's named entries and c", "/frr-test-rd:d/named/sub",
	      "/frr-test-rc:c");

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
