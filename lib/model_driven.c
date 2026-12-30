// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Model-driven configuration and the YANG section of the configuration file.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <libyang/libyang.h>
#include <libyang/plugins_exts.h>

#include "model_driven.h"
#include "northbound.h"
#include "printfrr.h"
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

/* True for a schema node that carries frr-cli:model-driven as its own statement */
static bool snode_is_model_driven(const struct lysc_node *snode)
{
	LYA_COUNT_T i;

	for (i = 0; i < LYA_COUNT(snode->exts); i++)
		if (!strcmp(snode->exts[i].def->name, "model-driven") &&
		    !strcmp(snode->exts[i].def->module->name, "frr-cli"))
			return true;
	return false;
}

enum cli_engine yang_snode_engine(const struct lysc_node *snode)
{
	/* the top of the tree snode is in: an augmented node goes with its target */
	while (snode->parent)
		snode = snode->parent;
	if (yang_module_is_model_driven(snode->module) || snode_is_model_driven(snode))
		return CLI_ENGINE_MD;
	return CLI_ENGINE_LEGACY;
}

enum cli_engine yang_dnode_engine(const struct lyd_node *dnode)
{
	while (lyd_parent(dnode))
		dnode = lyd_parent(dnode);
	/* an opaque node has no schema: no module the MD-CLI owns knows it */
	return dnode->schema ? yang_snode_engine(dnode->schema) : CLI_ENGINE_LEGACY;
}

/* The first node of xpath: its module's name and its own, false for none */
static bool xpath_top(const char *xpath, const char **module, size_t *module_len,
		      const char **name, size_t *name_len)
{
	const char *colon, *stop;

	while (*xpath == '/')
		xpath++;
	colon = strchr(xpath, ':');
	stop = xpath + strcspn(xpath, "/[ \t");
	if (!colon || colon > stop || colon == xpath || colon + 1 == stop)
		return false;
	*module = xpath;
	*module_len = colon - xpath;
	*name = colon + 1;
	*name_len = stop - (colon + 1);
	return true;
}

const struct lys_module *yang_xpath_module(const char *xpath)
{
	const char *module, *name;
	size_t module_len, name_len;
	char buf[256];

	if (!xpath_top(xpath, &module, &module_len, &name, &name_len) || module_len >= sizeof(buf))
		return NULL;
	memcpy(buf, module, module_len);
	buf[module_len] = '\0';
	return ly_ctx_get_module_implemented(ly_native_ctx, buf);
}

const char *yang_xpath_top_name(const char *xpath, char *buf, size_t size)
{
	const char *module, *name;
	size_t module_len, name_len;

	if (!xpath_top(xpath, &module, &module_len, &name, &name_len))
		return NULL;
	snprintfrr(buf, size, "%.*s:%.*s", (int)module_len, module, (int)name_len, name);
	return buf;
}

bool yang_xpath_engine(const char *xpath, enum cli_engine *engine)
{
	const struct lys_module *module = yang_xpath_module(xpath);
	const struct lysc_node *top = NULL, *found = NULL;
	unsigned int engines = 0;
	const char *mname, *name;
	size_t mlen, len;

	if (!module || !module->compiled)
		return false;
	xpath_top(xpath, &mname, &mlen, &name, &len);
	while ((top = lys_getnext(top, NULL, module->compiled, 0))) {
		engines |= CLI_ENGINE_BIT(yang_snode_engine(top));
		if (strlen(top->name) == len && !strncmp(top->name, name, len))
			found = top;
	}

	if (!engines)
		engines = CLI_ENGINE_BIT(yang_module_is_model_driven(module) ? CLI_ENGINE_MD
									     : CLI_ENGINE_LEGACY);
	/*
	 * A module of one kind decides for every root, one it does not have
	 * included (a wildcard, a typo that lib refuses later). In a module
	 * of both kinds only a root it has tells the engine.
	 */
	if (engines != CLI_ENGINE_ALL) {
		*engine = engines == CLI_ENGINE_BIT(CLI_ENGINE_MD) ? CLI_ENGINE_MD
								   : CLI_ENGINE_LEGACY;
		return true;
	}
	if (!found)
		return false;
	*engine = yang_snode_engine(found);
	return true;
}

/* The first top-level tree of engine at or behind node, NULL for none. */
static const struct lyd_node *engine_tree(const struct lyd_node *node, enum cli_engine engine)
{
	while (node && yang_dnode_engine(node) != engine)
		node = node->next;
	return node;
}

/* The top-level tree in front of node of the same schema node, NULL for none. */
static const struct lyd_node *tree_before(const struct lyd_node *node)
{
	/* the first of all siblings has the last one as its prev */
	return node->prev->next && node->prev->schema == node->schema ? node->prev : NULL;
}

/* Whether the entry in front of a is that in front of b, in a list that the user orders. */
static bool same_place(const struct lyd_node *a, const struct lyd_node *b)
{
	const struct lyd_node *pa, *pb;

	if (!a->schema || !lysc_is_userordered(a->schema))
		return true;
	pa = tree_before(a);
	pb = tree_before(b);
	return pa && pb ? !lyd_compare_single(pa, pb, 0) : pa == pb;
}

/* Whether node was set and is not among siblings. */
static bool set_and_missing(const struct lyd_node *node, const struct lyd_node *siblings)
{
	struct lyd_node *match;

	return node && !CHECK_FLAG(node->flags, LYD_DEFAULT) &&
	       lyd_find_sibling_first(siblings, node, &match);
}

/*
 * Whether one node says that a and b, of the same instance, differ: a value
 * that is another one, or a node that was set and is not in the other tree.
 * False says nothing: they may still differ.
 */
static bool plainly_differs(const struct lyd_node *a, const struct lyd_node *b)
{
	const struct lyd_node *x = lyd_child(a), *y = lyd_child(b);

	if (!a->schema || !b->schema)
		return false;
	if (!CHECK_FLAG(a->schema->nodetype, LYS_CONTAINER | LYS_LIST))
		return !CHECK_FLAG(a->flags & b->flags, LYD_DEFAULT) && lyd_compare_single(a, b, 0);
	/* side by side as long as they go together */
	for (; x && y && x->schema && x->schema == y->schema; x = x->next, y = y->next) {
		if (CHECK_FLAG(x->schema->nodetype, LYS_LIST | LYS_LEAFLIST) &&
		    lyd_compare_single(x, y, 0))
			break;
		if (plainly_differs(x, y))
			return true;
	}
	return set_and_missing(x, lyd_child(b)) || set_and_missing(y, lyd_child(a));
}

/* Whether the top-level trees a and b, of the same instance, differ. */
static bool tree_differs(const struct lyd_node *a, const struct lyd_node *b, bool defaults)
{
	struct lyd_node *diff = NULL;
	bool differs;

	if (!lyd_compare_single(a, b, LYD_COMPARE_FULL_RECURSION | LYD_COMPARE_DEFAULTS))
		return false;
	if (defaults || plainly_differs(a, b))
		return true;
	/* an implicit node on one side alone, or another order, may be all of it */
	differs = lyd_diff_tree(a, b, 0, &diff) || diff;
	lyd_free_all(diff);
	ly_err_clean(LYD_CTX(a), NULL);
	return differs;
}

/*
 * Whether a tree of engine in a has none like it in b. Without defaults a tree
 * of implicit nodes alone is as good as none.
 */
static bool tree_missing(const struct lyd_node *a, const struct lyd_node *b,
			 enum cli_engine engine, bool defaults)
{
	const struct lyd_node *node;
	struct lyd_node *match;

	for (node = engine_tree(a, engine); node; node = engine_tree(node->next, engine))
		if ((defaults || !CHECK_FLAG(node->flags, LYD_DEFAULT)) &&
		    lyd_find_sibling_first(b, node, &match))
			return true;
	return false;
}

bool yang_dnode_engine_differs(const struct lyd_node *a, const struct lyd_node *b,
			       enum cli_engine engine, bool defaults)
{
	const struct lyd_node *node;
	struct lyd_node *match;

	a = a ? lyd_first_sibling(a) : NULL;
	b = b ? lyd_first_sibling(b) : NULL;
	if (tree_missing(a, b, engine, defaults) || tree_missing(b, a, engine, defaults))
		return true;
	for (node = engine_tree(a, engine); node; node = engine_tree(node->next, engine))
		if (!lyd_find_sibling_first(b, node, &match) &&
		    (!same_place(node, match) || tree_differs(node, match, defaults)))
			return true;
	return false;
}

unsigned int yang_dnode_engines_differ(const struct lyd_node *a, const struct lyd_node *b)
{
	enum cli_engine engine;
	unsigned int engines = 0;

	FOREACH_CLI_ENGINE (engine)
		if (yang_dnode_engine_differs(a, b, engine, true))
			engines |= CLI_ENGINE_BIT(engine);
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

/* The top-level trees of *tree that engine owns become src, which is consumed. */
static void engine_trees_move(struct lyd_node **tree, struct lyd_node *src, enum cli_engine engine)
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
	 * collide with those of another: inserting them fails only when memory
	 * does.
	 */
	for (node = src ? lyd_first_sibling(src) : NULL; node; node = next) {
		next = node->next;
		lyd_unlink_tree(node);
		err = lyd_insert_sibling(first, node, &first);
		assert(!err);
	}
	*tree = first;
}

/*
 * Whether node has metadata of its own. The index that libyang keeps at the
 * first entry of a list it sorts is none: it points to the entries beside it.
 */
static bool has_metadata(const struct lyd_node *node)
{
	const struct lyd_meta *meta;

	LY_LIST_FOR (node->meta, meta)
		if (!strmatch(meta->name, "lyds_tree"))
			return true;
	return false;
}

/*
 * Whether the trees dst and src hold the same nodes in the same order, whatever
 * their flags are. A node with metadata or without a schema is never the same.
 */
static bool same_nodes(const struct lyd_node *dst, const struct lyd_node *src)
{
	const struct lyd_node *a, *b;

	if (!dst->schema || dst->schema != src->schema || has_metadata(dst) || has_metadata(src))
		return false;
	/* flags inside of a payload would stay the old ones */
	if (CHECK_FLAG(dst->schema->nodetype, LYD_NODE_ANY))
		return false;
	if (!CHECK_FLAG(dst->schema->nodetype, LYS_CONTAINER | LYS_LIST))
		return !lyd_compare_single(dst, src, LYD_COMPARE_FULL_RECURSION);
	for (a = lyd_child(dst), b = lyd_child(src); a && b; a = a->next, b = b->next)
		if (!same_nodes(a, b))
			return false;
	return !a && !b;
}

/* The flags of src for dst, two trees of the same nodes. */
static void take_flags(struct lyd_node *dst, const struct lyd_node *src)
{
	struct lyd_node *a = lyd_child(dst);
	const struct lyd_node *b = lyd_child(src);

	dst->flags = src->flags;
	for (; a; a = a->next, b = b->next)
		take_flags(a, b);
}

/* Make the trees of engine in dst those of src by their flags alone. False: they differ. */
static bool engine_trees_stay(struct lyd_node *dst, const struct lyd_node *src,
			      enum cli_engine engine)
{
	const struct lyd_node *a = engine_tree(dst, engine), *b = engine_tree(src, engine);

	for (; a && b; a = engine_tree(a->next, engine), b = engine_tree(b->next, engine))
		if (!same_nodes(a, b))
			return false;
	if (a || b)
		return false;
	b = engine_tree(src, engine);
	for (; dst; dst = dst->next) {
		if (yang_dnode_engine(dst) != engine)
			continue;
		take_flags(dst, b);
		b = engine_tree(b->next, engine);
	}
	return true;
}

void yang_dnode_copy_engine(struct lyd_node **dst, const struct lyd_node *src,
			    enum cli_engine engine)
{
	/* what a commit or a discard leaves as it was costs no copy */
	if (engine_trees_stay(*dst ? lyd_first_sibling(*dst) : NULL,
			      src ? lyd_first_sibling(src) : NULL, engine))
		return;
	engine_trees_move(dst, yang_dnode_dup_engine(src, engine), engine);
}

void yang_dnode_replace_engine(struct lyd_node **tree, struct lyd_node *src, enum cli_engine engine)
{
	LY_ERR err;

	engine_trees_move(tree, src, engine);
	/* fails only when memory does */
	err = lyd_new_implicit_all(tree, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL);
	assert(!err);
}

struct nb_config *nb_config_dup_engines(const struct nb_config *base, const struct nb_config *src,
					unsigned int engines)
{
	struct nb_config *dup;
	enum cli_engine engine;

	if (engines == CLI_ENGINE_ALL)
		return nb_config_dup(src);
	dup = nb_config_new(NULL);
	/* each tree is copied once, from where it comes */
	FOREACH_CLI_ENGINE (engine)
		yang_dnode_copy_engine(&dup->dnode,
				       engines & CLI_ENGINE_BIT(engine) ? src->dnode : base->dnode,
				       engine);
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
