// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Model-driven modules and the YANG section of the configuration file.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <libyang/libyang.h>
#include <libyang/plugins_exts.h>

#include "lib_errors.h"
#include "model_driven.h"
#include "northbound.h"
#include "yang.h"

/* mgmtd keeps frr-cli itself, no daemon applies it. */
const struct frr_yang_module_info frr_cli_info = {
	.name = "frr-cli",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

const char *cli_engine_name(enum cli_engine engine)
{
	switch (engine) {
	case CLI_ENGINE_LEGACY:
		return "legacy-cli";
	case CLI_ENGINE_MD:
		return "md-cli";
	}
	return "unknown";
}

bool yang_module_is_model_driven(const struct lys_module *module)
{
	const struct lysc_ext_instance *ext;
	LYA_COUNT_T i;

	if (!module || !module->compiled)
		return false;

	for (i = 0; i < LYA_COUNT(module->compiled->exts); i++) {
		ext = &module->compiled->exts[i];
		if (ext->parent_stmt == LY_STMT_MODULE && !strcmp(ext->def->name, "model-driven") &&
		    !strcmp(ext->def->module->name, "frr-cli"))
			return true;
	}
	return false;
}

enum cli_engine yang_module_engine(const struct lys_module *module)
{
	return yang_module_is_model_driven(module) ? CLI_ENGINE_MD : CLI_ENGINE_LEGACY;
}

enum cli_engine yang_dnode_engine(const struct lyd_node *dnode)
{
	while (lyd_parent(dnode))
		dnode = lyd_parent(dnode);
	return yang_module_engine(lyd_owner_module(dnode));
}

const struct lys_module *yang_xpath_module(const char *xpath)
{
	const char *colon, *stop;
	char name[256];
	size_t len;

	while (*xpath == '/')
		xpath++;
	colon = strchr(xpath, ':');
	stop = strpbrk(xpath, "/[");
	if (!colon || (stop && stop < colon))
		return NULL;
	len = colon - xpath;
	if (!len || len >= sizeof(name))
		return NULL;
	memcpy(name, xpath, len);
	name[len] = '\0';
	return ly_ctx_get_module_implemented(ly_native_ctx, name);
}

bool yang_xpath_engine(const char *xpath, enum cli_engine *engine)
{
	const struct lys_module *module = yang_xpath_module(xpath);

	if (!module)
		return false;
	*engine = yang_module_engine(module);
	return true;
}

unsigned int yang_dnode_engines_differ(const struct lyd_node *a, const struct lyd_node *b)
{
	struct lyd_node *pa, *pb;
	enum cli_engine engine;
	unsigned int engines = 0;

	/* trees that cannot be copied cannot be compared: they count as differing */
	FOREACH_CLI_ENGINE (engine) {
		pa = pb = NULL;
		if (yang_dnode_dup_engine(a, engine, &pa) ||
		    yang_dnode_dup_engine(b, engine, &pb) || (!pa) != (!pb) ||
		    (pa && lyd_compare_siblings(pa, pb,
						LYD_COMPARE_FULL_RECURSION | LYD_COMPARE_DEFAULTS)))
			engines |= CLI_ENGINE_BIT(engine);
		lyd_free_all(pa);
		lyd_free_all(pb);
	}
	return engines;
}

LY_ERR yang_dnode_dup_engine(const struct lyd_node *tree, enum cli_engine engine,
			     struct lyd_node **dup)
{
	struct lyd_node *root = NULL, *copy;
	const struct lyd_node *node;
	LY_ERR err;

	*dup = NULL;
	if (!tree)
		return LY_SUCCESS;
	LY_LIST_FOR (lyd_first_sibling(tree), node) {
		if (yang_dnode_engine(node) != engine)
			continue;
		err = lyd_dup_single(node, NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS, &copy);
		if (!err) {
			err = lyd_insert_sibling(root, copy, &root);
			if (err)
				lyd_free_tree(copy);
		}
		if (err) {
			lyd_free_all(root);
			return err;
		}
	}
	*dup = root;
	return LY_SUCCESS;
}

LY_ERR yang_dnode_copy_engine(struct lyd_node **dst, const struct lyd_node *src,
			      enum cli_engine engine)
{
	struct lyd_node *dup;
	LY_ERR err;

	err = yang_dnode_dup_engine(src, engine, &dup);
	if (err) {
		flog_err(EC_LIB_LIBYANG, "%s: the trees of a CLI engine cannot be copied: %s",
			 __func__, ly_errmsg(ly_native_ctx));
		return err;
	}
	yang_dnode_replace_engine(dst, dup, engine);
	return LY_SUCCESS;
}

void yang_dnode_replace_engine(struct lyd_node **tree, struct lyd_node *src, enum cli_engine engine)
{
	struct lyd_node *first = *tree ? lyd_first_sibling(*tree) : NULL;
	struct lyd_node *node, *next;

	for (node = first; node; node = next) {
		next = node->next;
		if (yang_dnode_engine(node) != engine)
			continue;
		if (node == first)
			first = next;
		lyd_free_tree(node);
	}

	/*
	 * Moved, not merged: the trees of engine are gone, and a merge would
	 * mark every node it adds as new. Validation takes a choice's case as
	 * replaced only when the other case is not new, so the flags of src
	 * must stay as they are.
	 */
	for (node = src ? lyd_first_sibling(src) : NULL; node; node = next) {
		next = node->next;
		lyd_unlink_tree(node);
		lyd_insert_sibling(first, node, &first);
	}
	*tree = first;
	lyd_new_implicit_all(tree, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL);
}

struct nb_config *nb_config_dup_engines(const struct nb_config *base, const struct nb_config *src,
					unsigned int engines)
{
	struct nb_config *dup;

	if (engines == CLI_ENGINE_ALL)
		return nb_config_dup(src);
	dup = nb_config_dup(base);
	if (nb_config_copy_engines(dup, src, engines)) {
		nb_config_free(dup);
		return NULL;
	}
	dup->version = src->version;
	return dup;
}

LY_ERR nb_config_copy_engines(struct nb_config *dst, const struct nb_config *src,
			      unsigned int engines)
{
	enum cli_engine engine;
	LY_ERR err, ret = LY_SUCCESS;

	FOREACH_CLI_ENGINE (engine) {
		if (!(engines & CLI_ENGINE_BIT(engine)))
			continue;
		err = yang_dnode_copy_engine(&dst->dnode, src->dnode, engine);
		if (err)
			ret = err;
	}
	return ret;
}

static const char *skip_space(const char *s)
{
	while (isspace((unsigned char)*s))
		s++;
	return s;
}

bool yang_config_section_is_divider(const char *line, bool *replace)
{
	size_t len = strlen(YANG_CONFIG_SECTION_DIVIDER);
	size_t rlen = strlen(YANG_CONFIG_SECTION_REPLACE);
	const char *rest;
	bool repl = false;

	if (strncmp(line, YANG_CONFIG_SECTION_DIVIDER, len))
		return false;
	rest = line + len;
	if (isspace((unsigned char)*rest)) {
		rest = skip_space(rest);
		if (!strncmp(rest, YANG_CONFIG_SECTION_REPLACE, rlen) &&
		    (!rest[rlen] || isspace((unsigned char)rest[rlen]))) {
			repl = true;
			rest += rlen;
		}
	}
	if (*skip_space(rest))
		return false;
	if (replace)
		*replace = repl;
	return true;
}

char *yang_config_read(FILE *fp, size_t *lenp)
{
	size_t len = 0, size = 0, n;
	char *data = NULL;
	int err;

	do {
		if (len + 4096 > size) {
			size = size * 2 + 4096;
			data = XREALLOC(MTYPE_TMP, data, size + 1);
		}
		n = fread(data + len, 1, size - len, fp);
		len += n;
	} while (n > 0);
	if (ferror(fp)) {
		err = errno;
		XFREE(MTYPE_TMP, data);
		errno = err;
		return NULL;
	}
	data[len] = '\0';
	*lenp = len;
	return data;
}
