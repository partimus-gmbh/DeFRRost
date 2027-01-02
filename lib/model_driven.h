// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Model-driven configuration and the YANG section of the configuration file.
 *
 * A top-level node is owned by the MD-CLI when it or its module carries
 * the statement frr-cli:model-driven, else by the legacy CLI: one module
 * may hold roots of both. Ownership of a data tree goes by its top-level
 * node, so a node that one module augments into another module's tree
 * belongs to the owner of that tree.
 *
 * The configuration of the model-driven roots is saved after the text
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
struct nb_config;

/* The module frr-cli: the extension and the settings of the CLI. */
extern const struct frr_yang_module_info frr_cli_info;

/* The CLI engine that owns a module. */
enum cli_engine {
	CLI_ENGINE_LEGACY = 0,
	CLI_ENGINE_MD = 1,
};
#define CLI_ENGINE_COUNT 2

/* A set of engines, a bit per engine. */
#define CLI_ENGINE_BIT(engine) (1u << (engine))
#define CLI_ENGINE_ALL	       ((1u << CLI_ENGINE_COUNT) - 1)
#define FOREACH_CLI_ENGINE(engine)                                                                \
	for ((engine) = CLI_ENGINE_LEGACY; (engine) < CLI_ENGINE_COUNT; (engine)++)

extern const char *cli_engine_name(enum cli_engine engine);

struct lysc_node;
/* True for a module that carries frr-cli:model-driven as its own statement. */
extern bool yang_module_is_model_driven(const struct lys_module *module);

/* The engine that owns the schema tree snode is part of, decided by the
 * tree's top-level node.
 */
extern enum cli_engine yang_snode_engine(const struct lysc_node *snode);

/* The engine that owns the data tree dnode is part of, decided by the
 * tree's top-level node.
 */
extern enum cli_engine yang_dnode_engine(const struct lyd_node *dnode);

/* The module of the first node of xpath, NULL for the root and for a
 * module that is not loaded.
 */
extern const struct lys_module *yang_xpath_module(const char *xpath);

/* The engine that owns the data at xpath, by its first node. A module of
 * one kind decides for every root of its own, one it does not have
 * included. False for the root, for a module that is not loaded and for a
 * root that a module of both kinds does not have.
 */
extern bool yang_xpath_engine(const char *xpath, enum cli_engine *engine);

/* The first node of xpath as module:name in buf, NULL for the root. */
extern const char *yang_xpath_top_name(const char *xpath, char *buf, size_t size);

/* The engines whose trees differ between a and b (with their siblings). A
 * value set explicitly differs from the same value as an implicit default.
 */
extern unsigned int yang_dnode_engines_differ(const struct lyd_node *a, const struct lyd_node *b);

/* Whether the trees of engine differ between a and b (with their siblings).
 * With defaults every node counts, and a value set explicitly differs from the
 * same value as an implicit default. Without, an implicit node is as good as
 * none: two trees that differ in implicit nodes alone are the same, a value
 * set explicitly still differs from its implicit default. Neither tree is
 * copied or changed.
 */
extern bool yang_dnode_engine_differs(const struct lyd_node *a, const struct lyd_node *b,
				      enum cli_engine engine, bool defaults);

/* A copy of the top-level trees of tree (and its siblings) that engine owns,
 * NULL when there are none. A copy fails only when memory does, and that
 * stops the process as yang_dnode_dup() does.
 */
extern struct lyd_node *yang_dnode_dup_engine(const struct lyd_node *tree, enum cli_engine engine);

/* Replace the top-level trees of *dst that engine owns with a copy of those
 * of src, as src has them: for a copy between datastores, which have their
 * implicit default nodes. None is added, for that costs more than the copy
 * itself. Data that may lack them goes through yang_dnode_replace_engine().
 * Trees of *dst that hold the nodes of src already stay, with the flags of src:
 * the result is the same, and nothing is copied.
 */
extern void yang_dnode_copy_engine(struct lyd_node **dst, const struct lyd_node *src,
				   enum cli_engine engine);

/* Replace the top-level trees of *tree that engine owns with src, which is
 * consumed and may be NULL. The nodes of src keep their flags, LYD_NEW
 * included. The implicit default nodes that src lacks are added.
 */
extern void yang_dnode_replace_engine(struct lyd_node **tree, struct lyd_node *src,
				      enum cli_engine engine);

/* A copy of base whose trees of the engines in the set engines are those of
 * src: what running becomes when a commit of these engines takes the
 * candidate src.
 */
extern struct nb_config *nb_config_dup_engines(const struct nb_config *base,
					       const struct nb_config *src, unsigned int engines);

/* Replace the trees of the engines in the set engines of dst with those of
 * src.
 */
extern void nb_config_copy_engines(struct nb_config *dst, const struct nb_config *src,
				   unsigned int engines);

/*
 * The line that ends the text configuration of a file. A loader merges the
 * section into the model-driven configuration, except at startup and when
 * the divider is followed by YANG_CONFIG_SECTION_REPLACE (the files
 * frr-reload hands to vtysh): then the section replaces it. At the start
 * of mgmtd from per-daemon files, the sections of all its files together
 * replace it, each merged into those read before it.
 */
#define YANG_CONFIG_SECTION_DIVIDER "yang-config json"
#define YANG_CONFIG_SECTION_REPLACE "replace"

/*
 * True for a line that is the divider, alone or followed by
 * YANG_CONFIG_SECTION_REPLACE, white space between and after ignored.
 * *replace (may be NULL) tells which.
 */
extern bool yang_config_section_is_divider(const char *line, bool *replace);

/*
 * The rest of fp, the bytes of a YANG section or of a JSON file of
 * model-driven configuration: NUL terminated, *lenp counts them without
 * it. Free with XFREE(MTYPE_TMP, ...). NULL on a read error, which is no
 * end of file, errno then says why.
 */
extern char *yang_config_read(FILE *fp, size_t *lenp);

/*
 * JSON's white space (RFC 8259, section 2): space, tab, LF and CR. A YANG
 * section of nothing else is empty, any other byte makes it a document.
 */
static inline bool yang_config_json_ws(char c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/* A section nests at most this many objects and arrays, its own object counted */
#define YANG_CONFIG_JSON_DEPTH_MAX 512

/*
 * Whether data, len bytes with a NUL after them, is a YANG section in strict
 * JSON (RFC 8259): one object with nothing but JSON white space before and
 * behind it, or white space alone. No NUL byte, no comments, single quotes
 * or trailing commas, which json-c accepts. libyang's JSON parser reads the
 * first value and nothing behind it: data is checked with this before it.
 */
extern bool yang_config_json_is_section(const char *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MODEL_DRIVEN_H_ */
