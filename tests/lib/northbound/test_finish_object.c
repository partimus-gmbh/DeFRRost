// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Objects (F_NB_CB_FINISH_OBJECT) of a module that a daemon does not own,
 * as bgpd implements the l3vpn entries of zebra's frr-services:
 *
 * - The module is loaded with ignore_cfg_cbs and names one object: the
 *   object's finish runs, nothing else of the module needs or gets a
 *   callback, a state leaf in the object included. Nodes that another
 *   module augments into the object need no callbacks either: the
 *   object's finish owns their changes.
 * - An object inside a node that is deleted hears its own deletion, also
 *   where the node is an entry of another module's list between it and
 *   the enclosing object, or the enclosing object itself.
 * - The finish gets the tree being committed (args->tree), also for a
 *   deleted object, while its transaction is open.
 * - A module's validate_candidate runs when its nodes change, also when
 *   they go with a deleted list entry of another module, and not when
 *   only a node of another module beside them changes.
 * - A daemon that is a backend takes a path of a module it does not have
 *   as nothing (zebra and the frr-bgp nodes below its l3vpn entries).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "log.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"
#include "yang_wrappers.h"

static struct event_loop *master;

#define OBJ   "/frr-test-objects:top/obj[name='a']"
#define OTHER "/frr-test-objects:top/other"
#define GROUP OBJ "/frr-test-objects-aug:group[id='1']"
#define ITEM  GROUP "/item[name='i']"

/* clang-format off */
static const char objects_module[] =
	"module frr-test-objects {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-objects\";\n"
	"  prefix o;\n"
	"  container top {\n"
	"    leaf other {\n"
	"      type uint8;\n"
	"    }\n"
	"    list obj {\n"
	"      key \"name\";\n"
	"      leaf name {\n"
	"        type string;\n"
	"      }\n"
	"      leaf v {\n"
	"        type uint8;\n"
	"      }\n"
	"      leaf state {\n"
	"        config false;\n"
	"        type uint8;\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"}\n";

static const char augment_module[] =
	"module frr-test-objects-aug {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-objects-aug\";\n"
	"  prefix a;\n"
	"  import frr-test-objects {\n"
	"    prefix o;\n"
	"  }\n"
	"  augment \"/o:top/o:obj\" {\n"
	"    container ext {\n"
	"      leaf x {\n"
	"        type uint8;\n"
	"      }\n"
	"    }\n"
	"    list group {\n"
	"      key \"id\";\n"
	"      leaf id {\n"
	"        type uint8;\n"
	"      }\n"
	"      list item {\n"
	"        key \"name\";\n"
	"        leaf name {\n"
	"          type string;\n"
	"        }\n"
	"        leaf v {\n"
	"          type uint8;\n"
	"        }\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed objects_embed = {
	.mod_name = "frr-test-objects",
	.data = objects_module,
	.format = LYS_IN_YANG,
};

static struct yang_module_embed augment_embed = {
	.mod_name = "frr-test-objects-aug",
	.data = augment_module,
	.format = LYS_IN_YANG,
};
/* clang-format on */

static int validate_objects(const struct nb_config *candidate, const struct nb_config_cbs *changes,
			    char *errmsg, size_t errmsg_len)
{
	printf("   validate frr-test-objects\n");
	return NB_OK;
}

static int validate_augment(const struct nb_config *candidate, const struct nb_config_cbs *changes,
			    char *errmsg, size_t errmsg_len)
{
	printf("   validate frr-test-objects-aug\n");
	return NB_OK;
}

static void obj_finish(struct nb_cb_apply_finish_args *args)
{
	char xpath[XPATH_MAXLEN];
	char other[8] = "unset";

	yang_dnode_get_path(args->dnode, xpath, sizeof(xpath));
	if (args->tree && yang_dnode_exists(args->tree, OTHER))
		snprintfrr(other, sizeof(other), "%u", yang_dnode_get_uint8(args->tree, OTHER));
	printf("   finish %s: %s, old %s, in the tree %s, other %s, transaction %s\n", xpath,
	       args->deleted ? "deleted" : "changed", args->old_dnode ? "yes" : "no",
	       args->tree && yang_dnode_exists(args->tree, xpath) ? "yes" : "no", other,
	       nb_transaction_open() ? "open" : "none");
}

/* clang-format off */
static const struct frr_yang_module_info frr_test_objects_info = {
	.name = "frr-test-objects",
	.ignore_cfg_cbs = true,
	.validate_candidate = validate_objects,
	.nodes = {
		{
			.xpath = "/frr-test-objects:top/obj",
			.cbs.apply_finish = obj_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = NULL,
		},
	}
};

static const struct frr_yang_module_info frr_test_objects_aug_info = {
	.name = "frr-test-objects-aug",
	.validate_candidate = validate_augment,
	.nodes = {
		{
			.xpath = "/frr-test-objects:top/obj/frr-test-objects-aug:group/item",
			.cbs.apply_finish = obj_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = NULL,
		},
	}
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_objects_info,
	&frr_test_objects_aug_info,
};

/* One commit of the candidate edited with operation at xpath (value). */
static void commit(enum nb_operation operation, const char *xpath, const char *value)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	struct nb_config *candidate = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = {};
	int ret;

	if (nb_candidate_edit(candidate, nb_node_find(xpath), operation, xpath, value)) {
		printf("   cannot edit the candidate\n");
		exit(1);
	}
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	printf("   commit: %s%s%s\n", nb_err_name(ret), errmsg[0] ? ": " : "", errmsg);
	nb_config_free(candidate);
}

static char *candidate_print(const struct nb_config *candidate)
{
	char *out = NULL;

	lyd_print_mem(&out, candidate->dnode, LYD_JSON,
		      LYD_PRINT_SIBLINGS | LYD_PRINT_SHRINK | LYD_PRINT_WD_EXPLICIT);
	return out ? out : strdup("");
}

/* An edit of a path of a module that is not loaded, in a backend or not. */
static void absent_module(bool in_backend)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	char *before = candidate_print(candidate);
	enum nb_change_result result;
	char *after;

	result = nb_candidate_edit_config_change(candidate, NB_OP_MODIFY, "/frr-test-absent:c/n",
						 "1", in_backend);
	after = candidate_print(candidate);
	printf("   %s: %s, candidate %s\n", in_backend ? "in a backend" : "elsewhere",
	       result == NB_CHANGE_OK ? "taken" : "refused",
	       strcmp(before, after) ? "changed" : "unchanged");
	free(before);
	free(after);
	nb_config_free(candidate);
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&objects_embed);
	yang_module_embed(&augment_embed);
	nb_init(master, modules, array_size(modules), false);

	printf("== an object made\n");
	commit(NB_OP_MODIFY, OBJ "/v", "1");

	printf("== a leaf that another module augments into the object\n");
	commit(NB_OP_MODIFY, OBJ "/frr-test-objects-aug:ext/x", "5");

	printf("== a leaf of the object's own module beside the augment\n");
	commit(NB_OP_MODIFY, OBJ "/v", "2");

	printf("== a leaf of the module outside the object\n");
	commit(NB_OP_MODIFY, OTHER, "3");

	printf("== the object deleted, the augment in it\n");
	commit(NB_OP_DESTROY, OBJ, NULL);

	printf("== an object inside the object, in a list entry of another module\n");
	commit(NB_OP_MODIFY, ITEM "/v", "1");

	printf("== the list entry between the two objects deleted\n");
	commit(NB_OP_DESTROY, GROUP, NULL);

	printf("== the inner object made again\n");
	commit(NB_OP_MODIFY, ITEM "/v", "2");

	printf("== the outer object deleted with the inner one in it\n");
	commit(NB_OP_DESTROY, OBJ, NULL);

	printf("== a path of a module the daemon does not have\n");
	absent_module(true);
	absent_module(false);

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
