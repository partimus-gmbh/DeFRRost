// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Synthetic modules of the unit programs for a model-driven root list
 * beside classic configuration in one module:
 *
 *   frr-test-mixed      a classic container `lib` with a list, a classic
 *                       container `misc`, and the root list `entry` that
 *                       carries frr-cli:model-driven itself, with a nested
 *                       list `sub`
 *   frr-test-mixed-aug  a container augmented into `entry`, a leaf into
 *                       the classic list
 *   frr-test-md         model-driven as a module
 *   frr-test-classic    classic as a module
 *
 * The modules carry no callbacks: a program loads them with
 * root_list_module_embed() and lists root_list_module_infos with its own.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ROOT_LIST_MODULE_H
#define _ROOT_LIST_MODULE_H

#include "northbound.h"
#include "yang.h"

#define RLM_ENTRY(name) "/frr-test-mixed:entry[name='" name "']"
#define RLM_ENTRIES	"/frr-test-mixed:entry"
#define RLM_ITEM(name)	"/frr-test-mixed:lib/item[name='" name "']"
#define RLM_MISC	"/frr-test-mixed:misc"
#define RLM_MD_CFG	"/frr-test-md:cfg"
#define RLM_CLASSIC_TOP "/frr-test-classic:top"

/* clang-format off */
static const char rlm_mixed_module[] =
	"module frr-test-mixed {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-mixed\";\n"
	"  prefix m;\n"
	"  import frr-cli {\n"
	"    prefix frr-cli;\n"
	"  }\n"
	"  container lib {\n"
	"    list item {\n"
	"      key \"name\";\n"
	"      leaf name {\n"
	"        type string;\n"
	"      }\n"
	"      leaf v {\n"
	"        type uint8;\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"  container misc {\n"
	"    leaf x {\n"
	"      type uint8;\n"
	"    }\n"
	"  }\n"
	"  list entry {\n"
	"    frr-cli:model-driven;\n"
	"    key \"name\";\n"
	"    leaf name {\n"
	"      type string;\n"
	"    }\n"
	"    leaf kind {\n"
	"      type enumeration {\n"
	"        enum plain;\n"
	"        enum tenant;\n"
	"      }\n"
	"      default \"plain\";\n"
	"    }\n"
	"    leaf label {\n"
	"      type string;\n"
	"    }\n"
	"    leaf-list tag {\n"
	"      type string;\n"
	"    }\n"
	"    list sub {\n"
	"      key \"id\";\n"
	"      leaf id {\n"
	"        type uint8;\n"
	"      }\n"
	"      leaf v {\n"
	"        type uint8;\n"
	"      }\n"
	"    }\n"
	"    leaf oper {\n"
	"      config false;\n"
	"      type uint32;\n"
	"    }\n"
	"  }\n"
	"}\n";

static const char rlm_mixed_aug_module[] =
	"module frr-test-mixed-aug {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-mixed-aug\";\n"
	"  prefix a;\n"
	"  import frr-test-mixed {\n"
	"    prefix m;\n"
	"  }\n"
	"  augment \"/m:entry\" {\n"
	"    container ext {\n"
	"      leaf x {\n"
	"        type uint8;\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"  augment \"/m:lib/m:item\" {\n"
	"    leaf y {\n"
	"      type uint8;\n"
	"    }\n"
	"  }\n"
	"}\n";

static const char rlm_md_module[] =
	"module frr-test-md {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-md\";\n"
	"  prefix d;\n"
	"  import frr-cli {\n"
	"    prefix frr-cli;\n"
	"  }\n"
	"  frr-cli:model-driven;\n"
	"  container cfg {\n"
	"    leaf a {\n"
	"      type uint8;\n"
	"    }\n"
	"  }\n"
	"}\n";

static const char rlm_classic_module[] =
	"module frr-test-classic {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-classic\";\n"
	"  prefix c;\n"
	"  container top {\n"
	"    leaf b {\n"
	"      type uint8;\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed rlm_embeds[] = {
	{ .mod_name = "frr-test-mixed", .data = rlm_mixed_module, .format = LYS_IN_YANG },
	{ .mod_name = "frr-test-mixed-aug", .data = rlm_mixed_aug_module, .format = LYS_IN_YANG },
	{ .mod_name = "frr-test-md", .data = rlm_md_module, .format = LYS_IN_YANG },
	{ .mod_name = "frr-test-classic", .data = rlm_classic_module, .format = LYS_IN_YANG },
};

static const struct frr_yang_module_info rlm_mixed_info = {
	.name = "frr-test-mixed",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
static const struct frr_yang_module_info rlm_mixed_aug_info = {
	.name = "frr-test-mixed-aug",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
static const struct frr_yang_module_info rlm_md_info = {
	.name = "frr-test-md",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
static const struct frr_yang_module_info rlm_classic_info = {
	.name = "frr-test-classic",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */

#define ROOT_LIST_MODULE_INFOS                                                                    \
	&rlm_mixed_info, &rlm_mixed_aug_info, &rlm_md_info, &rlm_classic_info

/* Before nb_init(): the modules are found by name when it loads them. */
static inline void root_list_module_embed(void)
{
	for (size_t i = 0; i < array_size(rlm_embeds); i++)
		yang_module_embed(&rlm_embeds[i]);
}

#endif /* _ROOT_LIST_MODULE_H */
