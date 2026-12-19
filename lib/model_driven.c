// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Model-driven modules and the YANG section of the configuration file.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <libyang/libyang.h>
#include <libyang/plugins_exts.h>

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

enum cli_engine yang_snode_engine(const struct lysc_node *snode)
{
	return yang_module_engine(snode->module);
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

const char *yang_xpath_top_name(const char *xpath, char *buf, size_t size)
{
	return NULL;
}

unsigned int yang_dnode_engines_differ(const struct lyd_node *a, const struct lyd_node *b)
{
	struct lyd_node *pa, *pb;
	enum cli_engine engine;
	unsigned int engines = 0;

	FOREACH_CLI_ENGINE (engine) {
		pa = yang_dnode_dup_engine(a, engine);
		pb = yang_dnode_dup_engine(b, engine);
		if ((!pa) != (!pb) ||
		    (pa && lyd_compare_siblings(pa, pb,
						LYD_COMPARE_FULL_RECURSION | LYD_COMPARE_DEFAULTS)))
			engines |= CLI_ENGINE_BIT(engine);
		lyd_free_all(pa);
		lyd_free_all(pb);
	}
	return engines;
}

struct lyd_node *yang_dnode_dup_engine(const struct lyd_node *tree, enum cli_engine engine)
{
	struct lyd_node *root = NULL, *copy;
	const struct lyd_node *node;
	LY_ERR err;

	if (!tree)
		return NULL;
	LY_LIST_FOR (lyd_first_sibling(tree), node) {
		if (yang_dnode_engine(node) != engine)
			continue;
		/* as yang_dnode_dup(): a copy fails only when memory does */
		err = lyd_dup_single(node, NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS, &copy);
		assert(!err);
		err = lyd_insert_sibling(root, copy, &root);
		assert(!err);
	}
	return root;
}

void yang_dnode_copy_engine(struct lyd_node **dst, const struct lyd_node *src,
			    enum cli_engine engine)
{
	yang_dnode_replace_engine(dst, yang_dnode_dup_engine(src, engine), engine);
}

void yang_dnode_replace_engine(struct lyd_node **tree, struct lyd_node *src, enum cli_engine engine)
{
	struct lyd_node *first = *tree ? lyd_first_sibling(*tree) : NULL;
	struct lyd_node *node, *next;
	LY_ERR err;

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
	 * must stay as they are. The top-level trees of one engine never
	 * collide with those of another: inserting them and their implicit
	 * nodes fails only when memory does.
	 */
	for (node = src ? lyd_first_sibling(src) : NULL; node; node = next) {
		next = node->next;
		lyd_unlink_tree(node);
		err = lyd_insert_sibling(first, node, &first);
		assert(!err);
	}
	*tree = first;
	err = lyd_new_implicit_all(tree, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL);
	assert(!err);
}

struct nb_config *nb_config_dup_engines(const struct nb_config *base, const struct nb_config *src,
					unsigned int engines)
{
	struct nb_config *dup;

	if (engines == CLI_ENGINE_ALL)
		return nb_config_dup(src);
	dup = nb_config_dup(base);
	nb_config_copy_engines(dup, src, engines);
	dup->version = src->version;
	return dup;
}

void nb_config_copy_engines(struct nb_config *dst, const struct nb_config *src,
			    unsigned int engines)
{
	enum cli_engine engine;

	FOREACH_CLI_ENGINE (engine)
		if (engines & CLI_ENGINE_BIT(engine))
			yang_dnode_copy_engine(&dst->dnode, src->dnode, engine);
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

/*
 * A strict JSON (RFC 8259) syntax check: no comments, no single quotes, no
 * trailing commas, which json-c accepts. Each json_*() takes p at the start
 * of its token and returns the position after it, NULL on a syntax error.
 */
static const char *json_value(const char *p, int depth);

static const char *json_ws(const char *p)
{
	while (yang_config_json_ws(*p))
		p++;
	return p;
}

/* The length of the UTF-8 sequence at p, 0 when it is none (RFC 3629) */
static size_t utf8_len(const char *s)
{
	const unsigned char *p = (const unsigned char *)s;
	unsigned int cp;
	size_t len;

	if (p[0] < 0x80)
		return 1;
	if (p[0] >= 0xc2 && p[0] <= 0xdf)
		len = 2, cp = p[0] & 0x1f;
	else if (p[0] >= 0xe0 && p[0] <= 0xef)
		len = 3, cp = p[0] & 0x0f;
	else if (p[0] >= 0xf0 && p[0] <= 0xf4)
		len = 4, cp = p[0] & 0x07;
	else
		return 0;
	for (size_t i = 1; i < len; i++) {
		if ((p[i] & 0xc0) != 0x80)
			return 0;
		cp = (cp << 6) | (p[i] & 0x3f);
	}
	if ((len == 3 && (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff))) ||
	    (len == 4 && (cp < 0x10000 || cp > 0x10ffff)))
		return 0;
	return len;
}

static const char *json_string(const char *p)
{
	size_t len;

	if (*p++ != '"')
		return NULL;
	for (; *p != '"'; p++) {
		if ((unsigned char)*p < 0x20)
			return NULL;
		if ((unsigned char)*p >= 0x80) {
			len = utf8_len(p);
			if (!len)
				return NULL;
			p += len - 1;
			continue;
		}
		if (*p != '\\')
			continue;
		p++;
		if (*p == 'u') {
			for (int i = 1; i <= 4; i++)
				if (!isxdigit((unsigned char)p[i]))
					return NULL;
			p += 4;
		} else if (!*p || !strchr("\"\\/bfnrt", *p)) {
			return NULL;
		}
	}
	return p + 1;
}

static const char *json_number(const char *p)
{
	if (*p == '-')
		p++;
	if (*p == '0')
		p++;
	else if (isdigit((unsigned char)*p))
		while (isdigit((unsigned char)*p))
			p++;
	else
		return NULL;
	if (*p == '.') {
		if (!isdigit((unsigned char)*++p))
			return NULL;
		while (isdigit((unsigned char)*p))
			p++;
	}
	if (*p == 'e' || *p == 'E') {
		p++;
		if (*p == '+' || *p == '-')
			p++;
		if (!isdigit((unsigned char)*p))
			return NULL;
		while (isdigit((unsigned char)*p))
			p++;
	}
	return p;
}

/* an object ('{') or an array ('['): members separated by commas */
static const char *json_container(const char *p, int depth)
{
	char close = *p == '{' ? '}' : ']';
	bool object = *p == '{';

	/* the section's own object is at depth 0 */
	if (depth >= YANG_CONFIG_JSON_DEPTH_MAX)
		return NULL;
	p = json_ws(p + 1);
	if (*p == close)
		return p + 1;
	for (;;) {
		if (object) {
			p = json_string(p);
			if (!p)
				return NULL;
			p = json_ws(p);
			if (*p++ != ':')
				return NULL;
		}
		p = json_value(p, depth + 1);
		if (!p)
			return NULL;
		if (*p == close)
			return p + 1;
		if (*p != ',')
			return NULL;
		p = json_ws(p + 1);
	}
}

/* a value with the whitespace around it */
static const char *json_value(const char *p, int depth)
{
	p = json_ws(p);
	if (*p == '{' || *p == '[')
		p = json_container(p, depth);
	else if (*p == '"')
		p = json_string(p);
	else if (!strncmp(p, "true", 4))
		p += 4;
	else if (!strncmp(p, "false", 5))
		p += 5;
	else if (!strncmp(p, "null", 4))
		p += 4;
	else
		p = json_number(p);
	return p ? json_ws(p) : NULL;
}

bool yang_config_json_is_section(const char *data, size_t len)
{
	const char *p;

	/* every byte counts: a NUL would end the section early for a C string */
	if (memchr(data, '\0', len))
		return false;
	p = json_ws(data);
	if (!*p)
		return true;
	if (*p != '{')
		return false;
	p = json_value(p, 0);
	return p && !*p;
}
