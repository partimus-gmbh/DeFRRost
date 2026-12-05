// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A module's validate_candidate runs for the changes of nodes of another
 * module that it names (frr_yang_module_info.validate_on), as frr-bgp's
 * rules run for the vrf leaf of an l3vpn entry of frr-services, which names
 * the VRF of the tenant's BGP:
 *
 * - a named node made, changed or removed: the module that names it
 *   validates, beside the module of the node (a deleted list entry is
 *   validated by every module with a node in it, the implicit containers
 *   of an augment included);
 * - another node of that module beside it: only that module validates;
 * - a node of the naming module: only that module validates;
 * - a node below a named container, a leaf
 *   three levels down or a list entry made or deleted there: validated as
 *   the container itself; a node of a sibling container is not.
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

static struct event_loop *master;

#define ENTRY "/frr-test-svc:top/entry[name='a']"

/* clang-format off */
static const char svc_module[] =
	"module frr-test-svc {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-svc\";\n"
	"  prefix s;\n"
	"  container top {\n"
	"    list entry {\n"
	"      key \"name\";\n"
	"      leaf name {\n"
	"        type string;\n"
	"      }\n"
	"      leaf vrf {\n"
	"        type string;\n"
	"      }\n"
	"      leaf other {\n"
	"        type uint8;\n"
	"      }\n"
	"      container pol {\n"
	"        container l1 {\n"
	"          container l2 {\n"
	"            leaf l3 {\n"
	"              type uint8;\n"
	"            }\n"
	"          }\n"
	"          list item {\n"
	"            key \"id\";\n"
	"            leaf id {\n"
	"              type uint8;\n"
	"            }\n"
	"          }\n"
	"        }\n"
	"      }\n"
	"      container sib {\n"
	"        leaf s {\n"
	"          type uint8;\n"
	"        }\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"}\n";

static const char aug_module[] =
	"module frr-test-svc-aug {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-svc-aug\";\n"
	"  prefix a;\n"
	"  import frr-test-svc {\n"
	"    prefix s;\n"
	"  }\n"
	"  augment \"/s:top/s:entry\" {\n"
	"    container ext {\n"
	"      leaf x {\n"
	"        type uint8;\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed svc_embed = {
	.mod_name = "frr-test-svc",
	.data = svc_module,
	.format = LYS_IN_YANG,
};

static struct yang_module_embed aug_embed = {
	.mod_name = "frr-test-svc-aug",
	.data = aug_module,
	.format = LYS_IN_YANG,
};
/* clang-format on */

static int validate_svc(const struct nb_config *candidate, const struct nb_config_cbs *changes,
			char *errmsg, size_t errmsg_len)
{
	printf("   validate frr-test-svc\n");
	return NB_OK;
}

static int validate_aug(const struct nb_config *candidate, const struct nb_config_cbs *changes,
			char *errmsg, size_t errmsg_len)
{
	printf("   validate frr-test-svc-aug\n");
	return NB_OK;
}

static const char *const aug_validate_on[] = {
	"/frr-test-svc:top/entry/vrf",
	/* a container, named with all below it */
	"/frr-test-svc:top/entry/pol",
	NULL,
};

/* clang-format off */
static const struct frr_yang_module_info frr_test_svc_info = {
	.name = "frr-test-svc",
	.ignore_cfg_cbs = true,
	.validate_candidate = validate_svc,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info frr_test_svc_aug_info = {
	.name = "frr-test-svc-aug",
	.ignore_cfg_cbs = true,
	.validate_candidate = validate_aug,
	.validate_on = aug_validate_on,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_svc_info,
	&frr_test_svc_aug_info,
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

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&svc_embed);
	yang_module_embed(&aug_embed);
	nb_init(master, modules, array_size(modules), false);

	printf("== an entry made with the named leaf\n");
	commit(NB_OP_MODIFY, ENTRY "/vrf", "red");

	printf("== the named leaf changed alone\n");
	commit(NB_OP_MODIFY, ENTRY "/vrf", "blue");

	printf("== another leaf of the entry beside it\n");
	commit(NB_OP_MODIFY, ENTRY "/other", "1");

	printf("== a leaf of the naming module\n");
	commit(NB_OP_MODIFY, ENTRY "/frr-test-svc-aug:ext/x", "2");

	printf("== a leaf three levels below a named container\n");
	commit(NB_OP_MODIFY, ENTRY "/pol/l1/l2/l3", "3");

	printf("== that leaf changed alone\n");
	commit(NB_OP_MODIFY, ENTRY "/pol/l1/l2/l3", "4");

	printf("== a list entry below the named container made, then deleted\n");
	commit(NB_OP_CREATE_EXCL, ENTRY "/pol/l1/item[id='1']", NULL);
	commit(NB_OP_DESTROY, ENTRY "/pol/l1/item[id='1']", NULL);

	printf("== a leaf of a sibling container of the named one\n");
	commit(NB_OP_MODIFY, ENTRY "/sib/s", "5");

	printf("== the leaf below the named container removed\n");
	commit(NB_OP_DESTROY, ENTRY "/pol/l1/l2/l3", NULL);

	printf("== the named leaf removed\n");
	commit(NB_OP_DESTROY, ENTRY "/vrf", NULL);

	printf("== the named leaf made again, then the entry deleted\n");
	commit(NB_OP_MODIFY, ENTRY "/vrf", "green");
	commit(NB_OP_DESTROY, ENTRY, NULL);

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
