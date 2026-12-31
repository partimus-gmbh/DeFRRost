// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The check of a process's callback tables against its modules
 * (nb_validate_callbacks_count()), for the state below a root list that
 * one process answers and the others only load: a list with two state
 * leaves, and a module that augments a list with state of its own below
 * it.
 *
 * - A table that answers no state below the list and says so, a table
 *   that answers all of it, and a table that answers the list and the
 *   augment's state but says the two leaves are answered elsewhere: no
 *   error. The nodes said to be answered elsewhere are configuration
 *   only for the process.
 * - The first table without saying so: every getter it lacks is an
 *   error. A getter below a node said to be answered elsewhere is one.
 * - A path that a table gives twice, or that two tables of the process
 *   give, is an error: the second entry would replace the first.
 *
 * Each case runs in a process of its own: a process loads its modules
 * once.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/wait.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "yang.h"

#include "tests/helpers/c/fork_alone.h"

/* clang-format off */
static const char module_list[] =
	"module frr-test-cbl {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-cbl\";\n"
	"  prefix l;\n"
	"  list vrf {\n"
	"    key name;\n"
	"    leaf name { type string; }\n"
	"    leaf linux-vrf { type string; }\n"
	"    leaf oper-vrf { config false; type string; }\n"
	"    leaf vrf-origin { config false; type string; }\n"
	"  }\n"
	"}\n";

static const char module_aug[] =
	"module frr-test-cba {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-cba\";\n"
	"  prefix a;\n"
	"  import frr-test-cbl { prefix l; }\n"
	"  augment \"/l:vrf\" {\n"
	"    container sessions {\n"
	"      list peer {\n"
	"        key addr;\n"
	"        leaf addr { type string; }\n"
	"        leaf discr { config false; type uint32; }\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"}\n";
/* clang-format on */

static struct yang_module_embed embeds[] = {
	{ .mod_name = "frr-test-cbl", .data = module_list, .format = LYS_IN_YANG },
	{ .mod_name = "frr-test-cba", .data = module_aug, .format = LYS_IN_YANG },
};

static void finish(struct nb_cb_apply_finish_args *args)
{
}

static const void *get_next(struct nb_cb_get_next_args *args)
{
	return NULL;
}

static int get_keys(struct nb_cb_get_keys_args *args)
{
	args->keys->num = 0;
	return NB_OK;
}

static const void *lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	return NULL;
}

static struct yang_data *get_elem(struct nb_cb_get_elem_args *args)
{
	return NULL;
}

#define VRF	     "/frr-test-cbl:vrf"
#define PEER	     VRF "/frr-test-cba:sessions/peer"
#define LIST_GETTERS .get_next = get_next, .get_keys = get_keys, .lookup_entry = lookup_entry

/* Loads the list, answers none of its state: says so. */
static const struct frr_yang_module_info list_elsewhere = {
	.name = "frr-test-cbl",
	.nodes = {
		{ .xpath = VRF,
		  .cbs = { .flags = F_NB_CB_FINISH_OBJECT | F_NB_CB_STATE_ELSEWHERE,
			   .apply_finish = finish } },
		{ .xpath = NULL },
	},
};

/* The same without saying so. */
static const struct frr_yang_module_info list_silent = {
	.name = "frr-test-cbl",
	.nodes = {
		{ .xpath = VRF, .cbs = { .flags = F_NB_CB_FINISH_OBJECT, .apply_finish = finish } },
		{ .xpath = NULL },
	},
};

/* Says so and has a getter below the list all the same. */
static const struct frr_yang_module_info list_elsewhere_getter = {
	.name = "frr-test-cbl",
	.nodes = {
		{ .xpath = VRF,
		  .cbs = { .flags = F_NB_CB_FINISH_OBJECT | F_NB_CB_STATE_ELSEWHERE,
			   .apply_finish = finish } },
		{ .xpath = VRF "/oper-vrf", .cbs = { .get_elem = get_elem } },
		{ .xpath = NULL },
	},
};

/* Answers the list and both leaves. */
static const struct frr_yang_module_info list_provider = {
	.name = "frr-test-cbl",
	.nodes = {
		{ .xpath = VRF,
		  .cbs = { .flags = F_NB_CB_FINISH_OBJECT, .apply_finish = finish, LIST_GETTERS } },
		{ .xpath = VRF "/oper-vrf", .cbs = { .get_elem = get_elem } },
		{ .xpath = VRF "/vrf-origin", .cbs = { .get_elem = get_elem } },
		{ .xpath = NULL },
	},
};

/* Answers the list and the augment's state, the two leaves elsewhere. */
static const struct frr_yang_module_info list_mixed = {
	.name = "frr-test-cbl",
	.nodes = {
		{ .xpath = VRF,
		  .cbs = { .flags = F_NB_CB_FINISH_OBJECT, .apply_finish = finish, LIST_GETTERS } },
		{ .xpath = VRF "/oper-vrf", .cbs = { .flags = F_NB_CB_STATE_ELSEWHERE } },
		{ .xpath = VRF "/vrf-origin", .cbs = { .flags = F_NB_CB_STATE_ELSEWHERE } },
		{ .xpath = NULL },
	},
};

/* The augment held: no callback of it runs or is needed. */
static const struct frr_yang_module_info aug_held = {
	.name = "frr-test-cba",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

/* The augment's state answered. */
static const struct frr_yang_module_info aug_provider = {
	.name = "frr-test-cba",
	.nodes = {
		{ .xpath = PEER, .cbs = { LIST_GETTERS } },
		{ .xpath = PEER "/discr", .cbs = { .get_elem = get_elem } },
		{ .xpath = NULL },
	},
};

/* Answers the list and both leaves, and gives one leaf twice. */
static const struct frr_yang_module_info list_twice = {
	.name = "frr-test-cbl",
	.nodes = {
		{ .xpath = VRF,
		  .cbs = { .flags = F_NB_CB_FINISH_OBJECT, .apply_finish = finish, LIST_GETTERS } },
		{ .xpath = VRF "/oper-vrf", .cbs = { .get_elem = get_elem } },
		{ .xpath = VRF "/vrf-origin", .cbs = { .get_elem = get_elem } },
		{ .xpath = VRF "/oper-vrf", .cbs = { .get_elem = get_elem } },
		{ .xpath = NULL },
	},
};

/* The augment's state answered, and a leaf of the list given too. */
static const struct frr_yang_module_info aug_claims = {
	.name = "frr-test-cba",
	.nodes = {
		{ .xpath = PEER, .cbs = { LIST_GETTERS } },
		{ .xpath = PEER "/discr", .cbs = { .get_elem = get_elem } },
		{ .xpath = VRF "/vrf-origin", .cbs = { .get_elem = get_elem } },
		{ .xpath = NULL },
	},
};

static void print_config_only(const char *xpath)
{
	const struct nb_node *nn = nb_node_find(xpath);

	if (!nn)
		return;
	printf("   %s: %s\n", xpath,
	       CHECK_FLAG(nn->flags, F_NB_NODE_CONFIG_ONLY) ? "configuration only" : "state");
}

static void process(const char *what, const struct frr_yang_module_info *const modules[],
		    size_t nmodules)
{
	struct event_loop *master;

	printf("== %s\n", what);
	fflush(stdout);

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	for (size_t i = 0; i < array_size(embeds); i++)
		yang_module_embed(&embeds[i]);
	nb_load_modules(modules, nmodules, false);

	printf("   %u error(s)\n", nb_validate_callbacks_count());
	print_config_only(VRF);
	print_config_only(VRF "/oper-vrf");
	print_config_only(VRF "/vrf-origin");
	print_config_only(VRF "/frr-test-cba:sessions");
	print_config_only(PEER);
	fflush(stdout);

	nb_nodes_delete();
	cmd_terminate();
	vty_terminate();
	yang_terminate();
	event_master_free(master);
}

static void in_child(const char *what, const struct frr_yang_module_info *const modules[],
		     size_t nmodules)
{
	int status;
	pid_t pid;

	fflush(stdout);
	pid = fork_alone();
	assert(pid >= 0);
	if (pid == 0) {
		process(what, modules, nmodules);
		exit(0);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	printf("\n");
}

#define CASE(what, ...)                                                                           \
	do {                                                                                      \
		static const struct frr_yang_module_info *const modules[] = { __VA_ARGS__ };      \
		in_child(what, modules, array_size(modules));                                     \
	} while (0)

int main(int argc, char **argv)
{
	CASE("the list answered elsewhere, the augment held", &list_elsewhere, &aug_held);
	CASE("the list answered elsewhere, without the augment", &list_elsewhere);
	CASE("the list and both leaves answered", &list_provider);
	CASE("the list and the augment answered, the two leaves elsewhere", &list_mixed,
	     &aug_provider);
	CASE("the list not answered and not said so, the augment held", &list_silent, &aug_held);
	CASE("the list answered elsewhere with a getter below it", &list_elsewhere_getter,
	     &aug_held);
	CASE("a leaf given twice in one table", &list_twice);
	CASE("a leaf given by two tables", &list_provider, &aug_claims);
	printf("end.\n");
	return 0;
}
