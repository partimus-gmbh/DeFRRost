// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Model-driven modules and the YANG section of the configuration file.
 *
 * A module that carries the statement frr-cli:model-driven is owned by the
 * MD-CLI, every other module by the legacy CLI. Ownership of a data tree
 * goes by the module of its top-level node, so a node that one module
 * augments into another module's tree belongs to the owner of that tree.
 *
 * The configuration of the model-driven modules is saved after the text
 * configuration of a file, behind the line YANG_CONFIG_SECTION_DIVIDER, as
 * one JSON document up to the end of the file.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MODEL_DRIVEN_H_
#define _FRR_MODEL_DRIVEN_H_

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

struct lys_module;
struct lyd_node;
struct frr_yang_module_info;

/* The module frr-cli: the extension and the settings of the CLI. */
extern const struct frr_yang_module_info frr_cli_info;

/* The CLI engine that owns a module. */
enum cli_engine {
	CLI_ENGINE_LEGACY = 0,
	CLI_ENGINE_MD = 1,
};
#define CLI_ENGINE_COUNT 2

extern const char *cli_engine_name(enum cli_engine engine);

/* True for a module that carries frr-cli:model-driven. */
extern bool yang_module_is_model_driven(const struct lys_module *module);

/* The engine that owns module. */
extern enum cli_engine yang_module_engine(const struct lys_module *module);

/* The engine that owns the data tree dnode is part of, decided by the
 * module of the tree's top-level node.
 */
extern enum cli_engine yang_dnode_engine(const struct lyd_node *dnode);

/* A copy of the top-level trees of tree (and its siblings) that engine owns,
 * NULL when there are none.
 */
extern struct lyd_node *yang_dnode_dup_engine(const struct lyd_node *tree, enum cli_engine engine);

/* Replace the top-level trees of *tree that engine owns with src, which is
 * consumed and may be NULL. The implicit default nodes are added again.
 */
extern void yang_dnode_replace_engine(struct lyd_node **tree, struct lyd_node *src,
				      enum cli_engine engine);

/* The line that ends the text configuration of a file. */
#define YANG_CONFIG_SECTION_DIVIDER "yang-config json"

/* True for a line that is the divider, trailing white space ignored. */
extern bool yang_config_section_is_divider(const char *line);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MODEL_DRIVEN_H_ */
