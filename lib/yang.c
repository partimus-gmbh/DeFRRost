// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2018  NetDEF, Inc.
 *                     Renato Westphal
 */

#include <zebra.h>

#include "darr.h"
#include "debug.h"
#include "log.h"
#include "printfrr.h"
#include "lib_errors.h"
#include "defaults_yang.h"
#include "yang.h"
#include "yang_constraints.h"
#include "yang_enum.h"
#include "yang_translator.h"
#include <libyang/version.h>
#include "northbound.h"
#include "frrstr.h"
#include "darr.h"

#include "lib/config_paths.h"

DEFINE_MTYPE_STATIC(LIB, YANG_MODULE, "YANG module");
DEFINE_MTYPE_STATIC(LIB, YANG_DATA, "YANG data structure");

#define yang_lyd_find_xpath3(ctx_node, tree, xpath, format, prefix_data, vars, set)               \
	lyd_find_xpath3(ctx_node, tree, xpath, LY_VALUE_JSON, NULL, vars, set)

/* libyang container. */
struct ly_ctx *ly_native_ctx;

static struct yang_module_embed *embeds, **embedupd = &embeds;

void yang_module_embed(struct yang_module_embed *embed)
{
	embed->next = NULL;
	*embedupd = embed;
	embedupd = &embed->next;
}

static LY_ERR yang_module_imp_clb(const char *mod_name, const char *mod_rev,
				  const char *submod_name,
				  const char *submod_rev, void *user_data,
				  LYS_INFORMAT *format,
				  const char **module_data,
				  void (**free_module_data)(void *, void *))
{
	struct yang_module_embed *e;

	if (!strcmp(mod_name, "ietf-inet-types") ||
	    !strcmp(mod_name, "ietf-yang-types") ||
	    !strcmp(mod_name, "ietf-yang-metadata"))
		/* libyang has these built in, don't try finding them here */
		return LY_ENOTFOUND;

	for (e = embeds; e; e = e->next) {
		if (e->sub_mod_name && submod_name) {
			if (strcmp(e->sub_mod_name, submod_name))
				continue;

			if (submod_rev && strcmp(e->sub_mod_rev, submod_rev))
				continue;
		} else {
			if (strcmp(e->mod_name, mod_name))
				continue;

			if (mod_rev && strcmp(e->mod_rev, mod_rev))
				continue;
		}

		*format = e->format;
		*module_data = e->data;
		return LY_SUCCESS;
	}

	/* We get here for indirect modules like ietf-inet-types */
	zlog_debug(
		"YANG model \"%s@%s\" \"%s@%s\"not embedded, trying external file",
		mod_name, mod_rev ? mod_rev : "*",
		submod_name ? submod_name : "*", submod_rev ? submod_rev : "*");

	return LY_ENOTFOUND;
}

/* clang-format off */
static const char *const frr_native_modules[] = {
	"frr-affinity-map",
	"frr-interface",
	"frr-isisd",
	"frr-nexthop",
	"frr-pathd",
	"frr-policy",
	"frr-routing",
	"frr-vrf",
	"frr-vrrpd",
	"frr-zebra",
	"ietf-syslog-types",
};
/* clang-format on */

/* Generate the yang_modules tree. */
static inline int yang_module_compare(const struct yang_module *a,
				      const struct yang_module *b)
{
	return strcmp(a->name, b->name);
}
RB_GENERATE(yang_modules, yang_module, entry, yang_module_compare)

struct yang_modules yang_modules = RB_INITIALIZER(&yang_modules);

struct yang_module *yang_module_load(const char *module_name,
				     const char **features)
{
	struct yang_module *module;
	const struct lys_module *module_info;

	if (features)
		DEBUGD(&nb_dbg_events, "yang: loading module %s features: %pSA", module_name,
		       features);
	else
		DEBUGD(&nb_dbg_events, "yang: loading module %s", module_name);

	module_info = ly_ctx_load_module(ly_native_ctx, module_name, NULL, features);
	if (!module_info) {
		flog_err(EC_LIB_YANG_MODULE_LOAD,
			 "%s: failed to load data model: %s", __func__,
			 module_name);
		exit(1);
	}

	module = XCALLOC(MTYPE_YANG_MODULE, sizeof(*module));
	module->name = module_name;
	module->info = module_info;

	if (RB_INSERT(yang_modules, &yang_modules, module) != NULL) {
		flog_err(EC_LIB_YANG_MODULE_LOADED_ALREADY,
			 "%s: YANG module is loaded already: %s", __func__,
			 module_name);
		exit(1);
	}

	return module;
}

void yang_module_load_all(void)
{
	static const char * const all_features[] = { "*", NULL };

	for (size_t i = 0; i < array_size(frr_native_modules); i++)
		yang_module_load(frr_native_modules[i], (const char **)all_features);
}

struct yang_module *yang_module_find(const char *module_name)
{
	struct yang_module s;

	s.name = module_name;
	return RB_FIND(yang_modules, &yang_modules, &s);
}

int yang_snodes_iterate_subtree(const struct lysc_node *snode,
				const struct lys_module *module,
				yang_iterate_cb cb, uint16_t flags, void *arg)
{
	const struct lysc_node *child;
	int ret = YANG_ITER_CONTINUE;

	if (module && snode->module != module)
		goto next;

	switch (snode->nodetype) {
	case LYS_CONTAINER:
		if (CHECK_FLAG(flags, YANG_ITER_FILTER_NPCONTAINERS)) {
			if (!CHECK_FLAG(snode->flags, LYS_PRESENCE))
				goto next;
		}
		break;
	case LYS_LEAF:
		if (CHECK_FLAG(flags, YANG_ITER_FILTER_LIST_KEYS)) {
			/* Ignore list keys. */
			if (lysc_is_key(snode))
				goto next;
		}
		break;
	case LYS_INPUT:
	case LYS_OUTPUT:
		if (CHECK_FLAG(flags, YANG_ITER_FILTER_INPUT_OUTPUT))
			goto next;
		break;
	default:
		assert(snode->nodetype != LYS_AUGMENT
		       && snode->nodetype != LYS_GROUPING
		       && snode->nodetype != LYS_USES);
		break;
	}

	ret = (*cb)(snode, arg);
	if (ret == YANG_ITER_STOP)
		return ret;

next:
	/*
	 * YANG leafs and leaf-lists can't have child nodes.
	 */
	if (CHECK_FLAG(snode->nodetype, LYS_LEAF | LYS_LEAFLIST))
		return YANG_ITER_CONTINUE;

	LY_LIST_FOR (lysc_node_child(snode), child) {
		ret = yang_snodes_iterate_subtree(child, module, cb, flags,
						  arg);
		if (ret == YANG_ITER_STOP)
			return ret;
	}
	LY_LIST_FOR ((const struct lysc_node *)lysc_node_notifs(snode), child) {
		ret = yang_snodes_iterate_subtree(child, module, cb, flags, arg);
		if (ret == YANG_ITER_STOP)
			return ret;
	}
	LY_LIST_FOR ((const struct lysc_node *)lysc_node_actions(snode), child) {
		ret = yang_snodes_iterate_subtree(child, module, cb, flags, arg);
		if (ret == YANG_ITER_STOP)
			return ret;
	}
	return ret;
}

int yang_snodes_iterate(const struct lys_module *module, yang_iterate_cb cb,
			uint16_t flags, void *arg)
{
	const struct lys_module *module_iter;
	uint32_t idx = 0;
	int ret = YANG_ITER_CONTINUE;

	idx = ly_ctx_internal_modules_count(ly_native_ctx);
	while ((module_iter = ly_ctx_get_module_iter(ly_native_ctx, &idx))) {
		struct lysc_node *snode;

		if (!module_iter->implemented)
			continue;

		LY_LIST_FOR (module_iter->compiled->data, snode) {
			ret = yang_snodes_iterate_subtree(snode, module, cb,
							  flags, arg);
			if (ret == YANG_ITER_STOP)
				return ret;
		}
		if (module_iter->compiled->rpcs) {
			LY_LIST_FOR (&module_iter->compiled->rpcs->node, snode) {
				ret = yang_snodes_iterate_subtree(snode, module,
								  cb, flags,
								  arg);
				if (ret == YANG_ITER_STOP)
					return ret;
			}
		}

		if (module_iter->compiled->notifs) {
			LY_LIST_FOR (&module_iter->compiled->notifs->node,
				     snode) {
				ret = yang_snodes_iterate_subtree(snode, module,
								  cb, flags,
								  arg);
				if (ret == YANG_ITER_STOP)
					return ret;
			}
		}
	}

	return ret;
}

void yang_snode_get_path(const struct lysc_node *snode,
			 enum yang_path_type type, char *xpath,
			 size_t xpath_len)
{
	switch (type) {
	case YANG_PATH_SCHEMA:
		(void)lysc_path(snode, LYSC_PATH_LOG, xpath, xpath_len);
		break;
	case YANG_PATH_DATA:
		(void)lysc_path(snode, LYSC_PATH_DATA, xpath, xpath_len);
		break;
	default:
		flog_err(EC_LIB_DEVELOPMENT, "%s: unknown yang path type: %u",
			 __func__, type);
		exit(1);
	}
}

LY_ERR yang_resolve_snode_xpath(struct ly_ctx *ly_ctx, const char *xpath,
				const struct lysc_node ***snodes, bool *simple)
{
	struct lysc_node *snode = NULL;
	struct ly_set *set = NULL;
	LY_ERR err;

	/* lys_find_path will not resolve complex xpaths */
	snode = (struct lysc_node *)lys_find_path(ly_ctx, NULL, xpath, 0);
	if (snode) {
		*darr_append(*snodes) = snode;
		*simple = true;
		return LY_SUCCESS;
	}

	/* Try again to catch complex query cases */
	err = lys_find_xpath(ly_native_ctx, NULL, xpath, 0, &set);
	if (err)
		return err;
	if (!set->count) {
		ly_set_free(set, NULL);
		return LY_ENOTFOUND;
	}

	*simple = false;
	darr_ensure_i(*snodes, set->count - 1);
	memcpy(*snodes, set->snodes, set->count * sizeof(set->snodes[0]));
	ly_set_free(set, NULL);
	return LY_SUCCESS;
}


struct lysc_node *yang_find_snode(struct ly_ctx *ly_ctx, const char *xpath,
				  uint32_t options)
{
	struct lysc_node *snode;

	snode = (struct lysc_node *)lys_find_path(ly_ctx, NULL, xpath, 0);

	return snode;
}

struct lysc_node *yang_snode_real_parent(const struct lysc_node *snode)
{
	struct lysc_node *parent = snode->parent;

	while (parent) {
		switch (parent->nodetype) {
		case LYS_CONTAINER:
			if (CHECK_FLAG(parent->flags, LYS_PRESENCE))
				return parent;
			break;
		case LYS_LIST:
			return parent;
		default:
			break;
		}
		parent = parent->parent;
	}

	return NULL;
}

struct lysc_node *yang_snode_parent_list(const struct lysc_node *snode)
{
	struct lysc_node *parent = snode->parent;

	while (parent) {
		switch (parent->nodetype) {
		case LYS_LIST:
			return parent;
		default:
			break;
		}
		parent = parent->parent;
	}

	return NULL;
}

bool yang_snode_is_typeless_data(const struct lysc_node *snode)
{
	const struct lysc_node_leaf *sleaf;

	switch (snode->nodetype) {
	case LYS_LEAF:
		sleaf = (struct lysc_node_leaf *)snode;
		if (sleaf->type->basetype == LY_TYPE_EMPTY)
			return true;
		return false;
	case LYS_LEAFLIST:
		return false;
	default:
		return true;
	}
}

const char *yang_snode_get_default(const struct lysc_node *snode)
{
	const struct lysc_node_leaf *sleaf;

	switch (snode->nodetype) {
	case LYS_LEAF:
		sleaf = (const struct lysc_node_leaf *)snode;
		/* NOTE: this is value in the schema, not necessarily the canonical form */
		return sleaf->dflt.str;
	case LYS_LEAFLIST:
		/* TODO: check leaf-list default values */
		return NULL;
	default:
		return NULL;
	}
}

const struct lysc_type *yang_snode_get_type(const struct lysc_node *snode)
{
	struct lysc_node_leaf *sleaf = (struct lysc_node_leaf *)snode;
	struct lysc_type *type;

	if (!CHECK_FLAG(sleaf->nodetype, LYS_LEAF | LYS_LEAFLIST))
		return NULL;

	type = sleaf->type;
	while (type->basetype == LY_TYPE_LEAFREF)
		type = ((struct lysc_type_leafref *)type)->realtype;

	return type;
}

unsigned int yang_snode_num_keys(const struct lysc_node *snode)
{
	const struct lysc_node_leaf *skey;
	uint count = 0;

	if (!CHECK_FLAG(snode->nodetype, LYS_LIST))
		return 0;

	/* Walk list of children */
	LY_FOR_KEYS (snode, skey) {
		count++;
	}
	return count;
}

LY_ERR yang_dnode_select(const struct lyd_node *tree, const char *xpath,
			 struct lyd_node **selection)
{
	struct ly_set *set = NULL;
	struct lyd_node *dup;
	LY_ERR err;

	*selection = NULL;
	if (!tree)
		return LY_SUCCESS;
	err = lyd_find_xpath(tree, xpath, &set);
	for (uint32_t k = 0; !err && k < set->count; k++) {
		/* as yang_dnode_dup(): a copy fails only when memory does */
		err = lyd_dup_single(set->dnodes[k], NULL,
				     LYD_DUP_RECURSIVE | LYD_DUP_WITH_PARENTS | LYD_DUP_WITH_FLAGS,
				     &dup);
		assert(!err);
		while (lyd_parent(dup))
			dup = lyd_parent(dup);
		/* the copies of one tree never collide: shared parents merge */
		err = lyd_merge_siblings(selection, dup, LYD_MERGE_DESTRUCT | LYD_MERGE_WITH_FLAGS);
	}
	ly_set_free(set, NULL);
	if (err) {
		lyd_free_all(*selection);
		*selection = NULL;
	} else if (*selection) {
		*selection = lyd_first_sibling(*selection);
	}
	return err;
}

bool yang_dnode_path(const struct lyd_node *dnode, char *xpath, size_t xpath_len)
{
	/* into a buffer of the caller lyd_path() writes what it has and does not say so */
	char *path = lyd_path(dnode, LYD_PATH_STD, NULL, 0);
	bool ok = path && strlcpy(xpath, path, xpath_len) < xpath_len;

	free(path);
	return ok;
}

char *yang_dnode_get_path(const struct lyd_node *dnode, char *xpath,
			  size_t xpath_len)
{
	return lyd_path(dnode, LYD_PATH_STD, xpath, xpath_len);
}

/*
 * XPath does not read a tree that hangs nowhere, and an opaque node has no
 * schema to look a name up in.
 */
static bool yang_dnode_in_whole_tree(const struct lyd_node *dnode)
{
	while (dnode->schema && dnode->parent)
		dnode = lyd_parent(dnode);
	return dnode->schema && !lysc_data_parent(dnode->schema);
}

/* one step of a path of names: a name with or without its module, or one or two dots */
struct yang_path_step {
	const char *module;
	size_t module_len;
	const char *name;
	size_t name_len;
	size_t dots;
};

static size_t yang_path_name_len(const char *p)
{
	if (!isalpha((unsigned char)*p) && *p != '_')
		return 0;
	return strspn(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.");
}

/* Read the step at *path and pass over it, false when it is no step of a path of names. */
static bool yang_path_step_read(const char **path, struct yang_path_step *step)
{
	const char *p = *path;

	memset(step, 0, sizeof(*step));
	step->dots = strspn(p, ".");
	if (step->dots > 2)
		return false;
	p += step->dots;
	if (!step->dots) {
		step->name = p;
		step->name_len = yang_path_name_len(p);
		if (!step->name_len)
			return false;
		p += step->name_len;
		if (*p == ':') {
			step->module = step->name;
			step->module_len = step->name_len;
			step->name = ++p;
			step->name_len = yang_path_name_len(p);
			if (!step->name_len)
				return false;
			p += step->name_len;
		}
	}
	if (*p == '/' && p[1])
		p++;
	else if (*p)
		return false;
	*path = p;
	return true;
}

/* Find up to limit children of parent for a name, false when the name alone does not decide. */
static bool yang_dnode_find_children(const struct lyd_node *parent,
				     const struct yang_path_step *step, uint32_t limit,
				     struct yang_dnode_hits *hits)
{
	const struct lyd_node *children = lyd_child(parent);
	const struct lysc_node *schema = NULL, *own = NULL, *other = NULL;
	uint32_t others = 0;
	struct lyd_node *node;

	hits->first = NULL;
	hits->count = 0;

	/* the names of an operation are in its input and in its output */
	if (!CHECK_FLAG(parent->schema->nodetype, LYS_CONTAINER | LYS_LIST | LYS_NOTIF))
		return false;
	/* opaque nodes and data of an extension stand behind all others */
	if (children && (!children->prev->schema ||
			 lysc_data_parent(children->prev->schema) != parent->schema))
		return false;

	while ((schema = lys_getnext(schema, parent->schema, NULL, 0))) {
		const struct lys_module *module = schema->module;

		if (strncmp(schema->name, step->name, step->name_len) ||
		    schema->name[step->name_len])
			continue;
		if (step->module ? !strncmp(module->name, step->module, step->module_len) &&
					   !module->name[step->module_len]
				 : module == parent->schema->module) {
			own = schema;
		} else if (!step->module) {
			other = schema;
			others++;
		}
	}
	if (own && !CHECK_FLAG(own->nodetype, LYS_LIST | LYS_LEAFLIST)) {
		/* hides the nodes of that name of other modules */
		others = 0;
	} else if (!own && others == 1) {
		own = other;
		others = 0;
	}
	/* no such name. The module of a name may not exist, which is an error */
	if (!own && !others && !step->module)
		return true;
	if (!own || others || CHECK_FLAG(own->nodetype, LYS_RPC | LYS_ACTION | LYS_NOTIF))
		return false;

	if (lyd_find_sibling_val(children, own, NULL, 0, &node))
		return true;
	/* the entries of a list stand side by side */
	for (hits->first = node; node && node->schema == own && hits->count < limit;
	     node = node->next) {
		if (CHECK_FLAG(node->flags, LYD_WHEN_FALSE))
			return false;
		hits->looked_at++;
		hits->count++;
	}
	return true;
}

bool yang_dnode_find_by_names(const struct lyd_node *dnode, const char *path, uint32_t limit,
			      struct yang_dnode_hits *hits)
{
	struct yang_path_step step;

	memset(hits, 0, sizeof(*hits));
	if (!dnode || !*path || !yang_dnode_in_whole_tree(dnode))
		return false;

	hits->first = (struct lyd_node *)dnode;
	hits->count = 1;
	while (*path) {
		if (!yang_path_step_read(&path, &step) || hits->count > 1)
			return false;
		if (!hits->count) {
			/* nothing is below nothing, but the module may not exist */
			if (step.module)
				return false;
		} else if (step.name) {
			if (!yang_dnode_find_children(hits->first, &step, *path ? 2 : limit, hits))
				return false;
		} else if (step.dots == 2) {
			hits->first = lyd_parent(hits->first);
			if (!hits->first || CHECK_FLAG(hits->first->flags, LYD_WHEN_FALSE))
				return false;
		}
	}
	/* the path can end at a node that no search was made for */
	hits->count = MIN(hits->count, limit);
	if (!hits->count)
		hits->first = NULL;
	return true;
}

struct lyd_node *yang_dnode_get(const struct lyd_node *dnode, const char *xpath)
{
	struct yang_dnode_hits hits;
	struct ly_set *set = NULL;

	/*
	 * XXX a lot of the code uses this for style I guess. It shouldn't, as
	 * it adds to the xpath parsing complexity in libyang.
	 */
	if (xpath[0] == '.' && xpath[1] == '/')
		xpath += 2;

	if (!yang_dnode_find_by_names(dnode, xpath, UINT32_MAX, &hits)) {
		/* a bad xpath finds nothing: mgmtd is asked for them */
		if (lyd_find_xpath(dnode, xpath, &set))
			return NULL;
		hits.count = set->count;
		hits.first = set->count ? set->dnodes[0] : NULL;
		ly_set_free(set, NULL);
	}

	if (hits.count > 1) {
		flog_warn(EC_LIB_YANG_DNODE_NOT_FOUND,
			  "%s: found %u elements (expected 0 or 1) [xpath %s]", __func__,
			  hits.count, xpath);
		return NULL;
	}
	return hits.first;
}

struct lyd_node *yang_dnode_getf(const struct lyd_node *dnode,
				 const char *xpath_fmt, ...)
{
	va_list ap;
	char xpath[XPATH_MAXLEN];

	va_start(ap, xpath_fmt);
	vsnprintfrr(xpath, sizeof(xpath), xpath_fmt, ap);
	va_end(ap);

	return yang_dnode_get(dnode, xpath);
}

bool yang_dnode_exists(const struct lyd_node *dnode, const char *xpath)
{
	struct yang_dnode_hits hits;
	struct ly_set *set = NULL;
	bool exists = false;

	if (xpath[0] == '.' && xpath[1] == '/')
		xpath += 2;
	if (yang_dnode_find_by_names(dnode, xpath, 1, &hits))
		return hits.count > 0;
	if (lyd_find_xpath(dnode, xpath, &set))
		return false;
	exists = set->count > 0;
	ly_set_free(set, NULL);
	return exists;
}

bool yang_dnode_existsf(const struct lyd_node *dnode, const char *xpath_fmt,
			...)
{
	va_list ap;
	char xpath[XPATH_MAXLEN];

	va_start(ap, xpath_fmt);
	vsnprintfrr(xpath, sizeof(xpath), xpath_fmt, ap);
	va_end(ap);

	return yang_dnode_exists(dnode, xpath);
}

void yang_dnode_iterate(yang_dnode_iter_cb cb, void *arg,
			const struct lyd_node *dnode, const char *xpath_fmt,
			...)
{
	va_list ap;
	char xpath[XPATH_MAXLEN];
	struct yang_dnode_hits hits;
	struct ly_set *set = NULL;
	LY_ERR err;

	va_start(ap, xpath_fmt);
	vsnprintfrr(xpath, sizeof(xpath), xpath_fmt, ap);
	va_end(ap);

	/* a set in both cases: cb may unlink the node it gets */
	if (yang_dnode_find_by_names(dnode, xpath, UINT32_MAX, &hits)) {
		err = ly_set_new(&set);
		for (struct lyd_node *node = hits.first; !err && hits.count--; node = node->next)
			err = ly_set_add(set, node, 1, NULL);
	} else {
		err = lyd_find_xpath(dnode, xpath, &set);
	}
	if (err) {
		assert(0); /* XXX libyang2: ly1 code asserted success */
		ly_set_free(set, NULL);
		return;
	}
	for (unsigned int i = 0; i < set->count; i++) {
		int ret;

		ret = (*cb)(set->dnodes[i], arg);
		if (ret == YANG_ITER_STOP)
			break;
	}

	ly_set_free(set, NULL);
}

uint32_t yang_dnode_count(const struct lyd_node *dnode, const char *xpath_fmt,
			  ...)
{
	va_list ap;
	char xpath[XPATH_MAXLEN];
	struct yang_dnode_hits hits;
	struct ly_set *set = NULL;
	uint32_t count;

	va_start(ap, xpath_fmt);
	vsnprintfrr(xpath, sizeof(xpath), xpath_fmt, ap);
	va_end(ap);

	if (yang_dnode_find_by_names(dnode, xpath, UINT32_MAX, &hits))
		return hits.count;
	if (lyd_find_xpath(dnode, xpath, &set)) {
		assert(0);
		return 0;
	}

	count = set->count;

	ly_set_free(set, NULL);

	return count;
}

bool yang_dnode_is_default(const struct lyd_node *dnode, const char *xpath)
{
	const struct lysc_node *snode;
	struct lysc_node_leaf *sleaf;

	if (xpath)
		dnode = yang_dnode_get(dnode, xpath);

	assert(dnode);
	snode = dnode->schema;
	switch (snode->nodetype) {
	case LYS_LEAF:
		sleaf = (struct lysc_node_leaf *)snode;
		if (sleaf->type->basetype == LY_TYPE_EMPTY)
			return false;
		return lyd_is_default(dnode);
	case LYS_LEAFLIST:
		/* TODO: check leaf-list default values */
		return false;
	case LYS_CONTAINER:
		if (CHECK_FLAG(snode->flags, LYS_PRESENCE))
			return false;
		return true;
	default:
		return false;
	}
}

bool yang_dnode_is_defaultf(const struct lyd_node *dnode, const char *xpath_fmt,
			    ...)
{
	if (!xpath_fmt)
		return yang_dnode_is_default(dnode, NULL);
	else {
		va_list ap;
		char xpath[XPATH_MAXLEN];

		va_start(ap, xpath_fmt);
		vsnprintfrr(xpath, sizeof(xpath), xpath_fmt, ap);
		va_end(ap);

		return yang_dnode_is_default(dnode, xpath);
	}
}

bool yang_dnode_is_default_recursive(const struct lyd_node *dnode)
{
	struct lyd_node *root, *dnode_iter;

	if (!yang_dnode_is_default(dnode, NULL))
		return false;

	if (CHECK_FLAG(dnode->schema->nodetype, LYS_LEAF | LYS_LEAFLIST))
		return true;

	LY_LIST_FOR (lyd_child(dnode), root) {
		LYD_TREE_DFS_BEGIN (root, dnode_iter) {
			if (!yang_dnode_is_default(dnode_iter, NULL))
				return false;

			LYD_TREE_DFS_END(root, dnode_iter);
		}
	}

	return true;
}

void yang_dnode_change_leaf(struct lyd_node *dnode, const char *value)
{
	assert(dnode->schema->nodetype == LYS_LEAF);
	lyd_change_term(dnode, value);
}

struct lyd_node *yang_dnode_new(struct ly_ctx *ly_ctx, bool config_only)
{
	struct lyd_node *dnode = NULL;
	int options = config_only ? LYD_VALIDATE_NO_STATE : 0;

	if (lyd_validate_all(&dnode, ly_ctx, options, NULL) != 0) {
		/* Should never happen. */
		flog_err(EC_LIB_LIBYANG, "%s: lyd_validate() failed", __func__);
		exit(1);
	}

	return dnode;
}

struct lyd_node *yang_dnode_dup(const struct lyd_node *dnode)
{
	struct lyd_node *dup = NULL;
	LY_ERR err;
	err = lyd_dup_siblings(dnode, NULL,
			       LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS, &dup);
	assert(!err);
	return dup;
}

void yang_dnode_free(struct lyd_node *dnode)
{
	while (dnode->parent)
		dnode = lyd_parent(dnode);
	lyd_free_all(dnode);
}

void yang_dnode_rpc_output_add(struct lyd_node *output, const char *xpath,
			       const char *value)
{
	LY_ERR err;

	err = lyd_new_path(output, ly_native_ctx, xpath, value,
			   LYD_NEW_VAL_OUTPUT | LYD_NEW_PATH_UPDATE, NULL);
	assert(err == LY_SUCCESS);
}

struct lyd_node *yang_state_new(struct lyd_node *tree, const char *path, const char *value)
{
	struct lyd_node *dnode, *parent;
	LY_ERR err;

	err = yang_new_path2(tree, ly_native_ctx, path, value, 0, LYD_NEW_PATH_UPDATE, &parent,
			     &dnode);
	assert(err == LY_SUCCESS);

	/*
	 * If the node exists and isn't updated returned dnode will be NULL, so
	 * we need to find it. But even if returned it can be the first newly
	 * created node (could be container of path) not the actual path dnode.
	 * So we always find.
	 */
	err = lyd_find_path(tree ?: parent, path, false, &dnode);
	assert(err == LY_SUCCESS);

	return dnode;
}

void yang_state_delete(struct lyd_node *tree, const char *path)
{
	LY_ERR err;

	if (!tree)
		return;

	if (path) {
		err = lyd_find_path(tree, path, false, &tree);
		if (err != LY_SUCCESS) {
			zlog_info("State %s has already been deleted", path);
			return;
		}
	}
	lyd_free_tree(tree);
}

PRINTFRR(2, 0)
struct lyd_node *yang_state_new_vpathf(struct lyd_node *tree, const char *path_fmt,
				       const char *value, va_list ap)
{
	struct lyd_node *dnode;
	char *path;

	path = darr_vsprintf(path_fmt, ap);
	dnode = yang_state_new(tree, path, value);
	darr_free(path);

	return dnode;
}

struct lyd_node *yang_state_new_pathf(struct lyd_node *tree, const char *path_fmt,
				      const char *value, ...)
{
	struct lyd_node *dnode;
	va_list ap;

	va_start(ap, value);
	dnode = yang_state_new_vpathf(tree, path_fmt, value, ap);
	va_end(ap);

	return dnode;
}

PRINTFRR(2, 0)
void yang_state_delete_vpathf(struct lyd_node *tree, const char *path_fmt, va_list ap)
{
	char *path;

	path = darr_vsprintf(path_fmt, ap);
	yang_state_delete(tree, path);
	darr_free(path);
}

void yang_state_delete_pathf(struct lyd_node *tree, const char *path_fmt, ...)
{
	va_list ap;

	va_start(ap, path_fmt);
	yang_state_delete_vpathf(tree, path_fmt, ap);
	va_end(ap);
}

PRINTFRR(3, 0)
struct lyd_node *yang_state_vnewf(struct lyd_node *tree, const char *path, const char *val_fmt,
				  va_list ap)
{
	struct lyd_node *dnode;
	char *value;

	value = darr_vsprintf(val_fmt, ap);
	dnode = yang_state_new(tree, path, value);
	darr_free(value);

	return dnode;
}

struct lyd_node *yang_state_newf(struct lyd_node *tree, const char *path, const char *val_fmt, ...)
{
	struct lyd_node *dnode;
	va_list ap;

	va_start(ap, val_fmt);
	dnode = yang_state_vnewf(tree, path, val_fmt, ap);
	va_end(ap);

	return dnode;
}

void yang_dnode_drop_dflt_instance(struct lyd_node **root, const char *xpath)
{
	struct lyd_node *dnode;

	dnode = yang_dnode_get(*root, xpath);
	if (!dnode || dnode->schema->nodetype != LYS_LEAFLIST ||
	    !CHECK_FLAG(dnode->flags, LYD_DEFAULT))
		return;

	if (*root == dnode)
		*root = dnode->next;
	lyd_free_tree(dnode);
}

/*
 * The instance a path-and-value write targets. For a leaf-list the value
 * names the instance whether or not the path carries a predicate, so let
 * libyang build the node in a scratch tree and take its instance path.
 */
static bool yang_config_target(const char *xpath, const char *value, char *target, size_t len)
{
	struct lyd_node *scratch = NULL, *node = NULL;
	bool ok = false;

	if (!value)
		return false;
	if (!yang_new_path2(NULL, ly_native_ctx, xpath, value, 0, 0, &scratch, &node) && node &&
	    node->schema->nodetype == LYS_LEAFLIST)
		ok = yang_dnode_path(node, target, len);
	lyd_free_all(scratch);
	return ok;
}

/* The first of siblings that belongs to in, a case or a choice. */
static struct lyd_node *yang_dnode_inside(const struct lyd_node *siblings,
					  const struct lysc_node *in)
{
	const struct lysc_node *snode;
	struct lyd_node *found;

	LY_LIST_FOR (lysc_node_child(in), snode) {
		if (snode->nodetype & (LYS_CHOICE | LYS_CASE))
			found = yang_dnode_inside(siblings, snode);
		else if (lyd_find_sibling_val(siblings, snode, NULL, 0, &found))
			found = NULL;
		if (found)
			return found;
	}
	return NULL;
}

struct lyd_node *yang_dnode_other_case(const struct lyd_node *siblings,
				       const struct lysc_node *snode)
{
	const struct lysc_node *other;
	struct lyd_node *found;

	for (; snode->parent && snode->parent->nodetype & (LYS_CHOICE | LYS_CASE);
	     snode = snode->parent) {
		if (snode->nodetype != LYS_CASE)
			continue;
		LY_LIST_FOR (lysc_node_child(snode->parent), other) {
			found = other != snode ? yang_dnode_inside(siblings, other) : NULL;
			if (found)
				return found;
		}
	}
	return NULL;
}

/* Take dnode out of the tree at *root, a pointer to one of its top-level nodes. */
static void yang_dnode_take(struct lyd_node *dnode, void *arg)
{
	struct lyd_node **root = arg;

	/* the first sibling's prev is the last one */
	if (*root == dnode)
		*root = dnode->next ?: (dnode->prev != dnode ? dnode->prev : NULL);
	lyd_free_tree(dnode);
}

static struct lyd_node *yang_cases_siblings(struct lyd_node *const *root,
					    const struct lyd_node *parent)
{
	return parent ? lyd_child(parent) : *root;
}

/* The first of its list or leaf-list next to each other, or another node: one asks for all. */
static bool yang_dnode_leads(const struct lyd_node *dnode)
{
	return !dnode->prev->next || dnode->prev->schema != dnode->schema;
}

static void yang_cases_make_room_below(struct lyd_node *const *root, struct lyd_node *parent,
				       const struct lyd_node *src, yang_dnode_take_cb take,
				       void *arg)
{
	const struct lyd_node *node;
	struct lyd_node *other, *match;

	LY_LIST_FOR (src, node) {
		if (!node->schema)
			continue;
		if (!CHECK_FLAG(node->flags, LYD_DEFAULT) && yang_dnode_leads(node))
			while ((other = yang_dnode_other_case(yang_cases_siblings(root, parent),
							      node->schema)))
				take(other, arg);
		if (lyd_child(node) &&
		    !lyd_find_sibling_first(yang_cases_siblings(root, parent), node, &match))
			yang_cases_make_room_below(root, match, lyd_child(node), take, arg);
	}
}

void yang_cases_make_room(struct lyd_node *const *root, const struct lyd_node *src,
			  yang_dnode_take_cb take, void *arg)
{
	yang_cases_make_room_below(root, NULL, src, take, arg);
}

static bool yang_cases_settle_below(struct lyd_node *const *root, struct lyd_node *parent,
				    const struct lyd_node *src, yang_dnode_take_cb take, void *arg,
				    const struct lyd_node **one, const struct lyd_node **two)
{
	struct lyd_node *other, *match;
	const struct lyd_node *node;

	LY_LIST_FOR (src, node) {
		if (!node->schema)
			continue;
		match = NULL;
		if (lyd_find_sibling_first(yang_cases_siblings(root, parent), node, &match))
			continue;
		while (yang_dnode_leads(node) &&
		       (other = yang_dnode_other_case(yang_cases_siblings(root, parent),
						      node->schema))) {
			if (CHECK_FLAG(match->flags, LYD_DEFAULT)) {
				take(match, arg);
				match = NULL;
				break;
			}
			if (!CHECK_FLAG(other->flags, LYD_DEFAULT)) {
				*one = match;
				*two = other;
				return false;
			}
			take(other, arg);
		}
		if (match && lyd_child(node) &&
		    !yang_cases_settle_below(root, match, lyd_child(node), take, arg, one, two))
			return false;
	}
	return true;
}

bool yang_cases_settle(struct lyd_node *const *root, const struct lyd_node *src,
		       yang_dnode_take_cb take, void *arg, const struct lyd_node **one,
		       const struct lyd_node **two)
{
	return yang_cases_settle_below(root, NULL, src, take, arg, one, two);
}

LY_ERR yang_config_new_path(struct lyd_node **root, const char *xpath, const char *value,
			    uint32_t options, struct lyd_node **new_node)
{
	struct lyd_node *top = NULL, *other;
	char target[XPATH_MAXLEN];
	const char *drop = xpath;
	LY_ERR err;

	if (yang_config_target(xpath, value, target, sizeof(target)))
		drop = target;
	yang_dnode_drop_dflt_instance(root, drop);
	err = yang_new_path2(*root, ly_native_ctx, xpath, value, 0, options, &top, new_node);
	if (err)
		return err;
	/* below the first node that it created no other case can be */
	while (top && (other = yang_dnode_other_case(lyd_first_sibling(top), top->schema))) {
		if (CHECK_FLAG(top->flags, LYD_DEFAULT)) {
			other = top;
			top = NULL;
			if (new_node)
				*new_node = NULL;
		}
		yang_dnode_take(other, root);
	}
	/*
	 * What the path created holds its defaults, the containers it made on
	 * the way to the last node as well as that node.
	 */
	if (top && lyd_new_implicit_tree(top, LYD_IMPLICIT_NO_STATE, NULL))
		flog_warn(EC_LIB_LIBYANG, "%s: the defaults below %s were not created", __func__,
			  xpath);
	/* a node of a module that sorts first goes before *root */
	*root = lyd_first_sibling(*root ?: top);
	return LY_SUCCESS;
}

LY_ERR yang_config_merge(struct lyd_node **dst, struct lyd_node *src, uint32_t options)
{
	const struct lyd_node *top, *dnode, *one, *two;
	char xpath[XPATH_MAXLEN];
	LY_ERR err;

	LY_LIST_FOR (src, top) {
		LYD_TREE_DFS_BEGIN (top, dnode) {
			if (dnode->schema && dnode->schema->nodetype == LYS_LEAFLIST &&
			    !CHECK_FLAG(dnode->flags, LYD_DEFAULT)) {
				if (yang_dnode_path(dnode, xpath, sizeof(xpath)))
					yang_dnode_drop_dflt_instance(dst, xpath);
			}
			LYD_TREE_DFS_END(top, dnode);
		}
	}

	yang_cases_make_room(dst, src, yang_dnode_take, dst);
	/*
	 * Not with LYD_MERGE_DESTRUCT: src is read again after the merge, and
	 * a merge that consumes its source sorts lists the user orders (libyang
	 * 5.11, see nb_edit_journal_merge()).
	 */
	err = lyd_merge_siblings(dst, src, options & ~LYD_MERGE_DESTRUCT);
	if (!err)
		yang_cases_settle(dst, src, yang_dnode_take, dst, &one, &two);
	if (options & LYD_MERGE_DESTRUCT)
		lyd_free_all(src);
	return err;
}

LY_ERR yang_config_insert_tree(struct lyd_node **root, struct lyd_node *tree)
{
	struct lyd_node *other;
	LY_ERR err;

	while (*root && (other = yang_dnode_other_case(*root, tree->schema))) {
		if (CHECK_FLAG(tree->flags, LYD_DEFAULT)) {
			lyd_free_tree(tree);
			return LY_SUCCESS;
		}
		yang_dnode_take(other, root);
	}
	err = lyd_insert_sibling(*root, tree, root);
	if (err)
		lyd_free_tree(tree);
	return err;
}

/*
 * The first attribute of node that came with the data. libyang itself keeps
 * the index of a list that the system orders as one, which nobody sent.
 */
static const struct lyd_meta *node_attribute(const struct lyd_node *node)
{
	const struct lyd_meta *meta;

	LY_LIST_FOR (node->meta, meta) {
		if (strcmp(meta->annotation->module->name, "yang") ||
		    strcmp(meta->name, "lyds_tree"))
			return meta;
	}
	return NULL;
}

bool yang_config_holds_attribute(const struct lyd_node *tree, const char *what, char *errmsg,
				 size_t errmsg_len)
{
	const struct lyd_node *top, *node;
	const struct lyd_meta *meta;
	char xpath[XPATH_MAXLEN];

	LY_LIST_FOR (tree, top) {
		LYD_TREE_DFS_BEGIN (top, node) {
			if (node->schema && (node->schema->nodetype & LYD_NODE_TERM) &&
			    (CHECK_FLAG(node->flags, LYD_DEFAULT) ||
			     lyd_find_meta(node->meta, NULL,
					   "ietf-netconf-with-defaults:default"))) {
				snprintfrr(errmsg, errmsg_len,
					   "%s holds the default of %s, which is not configuration",
					   what,
					   lyd_path(node, LYD_PATH_STD, xpath, sizeof(xpath)));
				return true;
			}
			meta = node->schema ? node_attribute(node) : NULL;
			if (meta) {
				snprintfrr(errmsg, errmsg_len,
					   "%s holds the attribute %s:%s at %s, which is not configuration",
					   what, meta->annotation->module->name, meta->name,
					   lyd_path(node, LYD_PATH_STD, xpath, sizeof(xpath)));
				return true;
			}
			LYD_TREE_DFS_END(top, node);
		}
	}
	return false;
}

struct yang_data *yang_data_new(const char *xpath, const char *value)
{
	struct yang_data *data;

	data = XCALLOC(MTYPE_YANG_DATA, sizeof(*data));
	strlcpy(data->xpath, xpath, sizeof(data->xpath));
	if (value)
		data->value = XSTRDUP(MTYPE_YANG_DATA, value);

	return data;
}

void yang_data_free(struct yang_data *data)
{
	XFREE(MTYPE_YANG_DATA, data->value);
	XFREE(MTYPE_YANG_DATA, data);
}

struct list *yang_data_list_new(void)
{
	struct list *list;

	list = list_new();
	list->del = (void (*)(void *))yang_data_free;

	return list;
}

struct yang_data *yang_data_list_find(const struct list *list,
				      const char *xpath_fmt, ...)
{
	char xpath[XPATH_MAXLEN];
	struct yang_data *data;
	struct listnode *node;
	va_list ap;

	va_start(ap, xpath_fmt);
	vsnprintfrr(xpath, sizeof(xpath), xpath_fmt, ap);
	va_end(ap);

	for (ALL_LIST_ELEMENTS_RO(list, node, data))
		if (strmatch(data->xpath, xpath))
			return data;

	return NULL;
}

/* Make libyang log its errors using FRR logging infrastructure. */
static void ly_zlog_cb(LY_LOG_LEVEL level, const char *msg, const char *data_path,
		       const char *schema_path, uint64_t line)
{
	int priority = LOG_ERR;

	switch (level) {
	case LY_LLERR:
		priority = LOG_ERR;
		break;
	case LY_LLWRN:
		priority = LOG_WARNING;
		break;
	case LY_LLVRB:
	case LY_LLDBG:
		priority = LOG_DEBUG;
		break;
	}

	if (data_path)
		zlog(priority, "libyang: %s (%s)", msg, data_path);
	else if (schema_path)
		zlog(priority, "libyang: %s (%s)", msg, schema_path);
	else if (line)
		zlog(priority, "libyang: %s (line %" PRIu64 ")", msg, line);
	else
		zlog(priority, "libyang: %s", msg);
}

LY_ERR yang_parse_data(const char *xpath, LYD_FORMAT format, bool as_subtree, bool is_oper,
		       bool validate, const char *data, struct lyd_node **tree)
{
	struct ly_in *in = NULL;
	struct lyd_node *subtree = NULL;
	uint32_t parse_options = LYD_PARSE_STRICT | LYD_PARSE_ONLY;
	uint32_t validate_options = LYD_VALIDATE_PRESENT;
	LY_ERR err;

	err = ly_in_new_memory(data, &in);
	if (err != LY_SUCCESS)
		return err;

	if (as_subtree) {
		struct lyd_node *parent;

		/*
		 * Create the subtree branch from root using the xpath. This
		 * will be used below to parse the data rooted at the subtree --
		 * a common YANG JSON technique (vs XML which starts all
		 * data trees from the root).
		 */
		err = yang_new_path2(NULL, ly_native_ctx, xpath, NULL, 0, 0, &parent, &subtree);
		if (err != LY_SUCCESS)
			goto done;
		err = lyd_find_path(parent, xpath, false, &subtree);
		if (err != LY_SUCCESS)
			goto done;
	}

	if (is_oper)
		validate_options |= LYD_VALIDATE_OPERATIONAL;

#ifdef LYD_VALIDATE_NOT_FINAL
	if (!validate)
		validate_options |= LYD_VALIDATE_NOT_FINAL;
#endif

	err = lyd_parse_data(ly_native_ctx, subtree, in, format, parse_options, validate_options,
			     tree);
	if (err == LY_SUCCESS && subtree)
		*tree = subtree;
done:
	ly_in_free(in, 0);
	if (err != LY_SUCCESS) {
		if (*tree)
			lyd_free_all(*tree);
		else if (subtree)
			lyd_free_all(subtree);
		*tree = NULL;
	}
	return err;
}

static LY_ERR yang_parse_op(const struct ly_ctx *ctx, struct lyd_node *parent, struct ly_in *in,
			    LYD_FORMAT format, enum lyd_type data_type, struct lyd_node **tree,
			    struct lyd_node **op)
{
	return lyd_parse_op(ctx, parent, in, format, data_type,
			    format == LYD_LYB ? LYD_PARSE_LYB_SKIP_MODULE_CHECK : 0, tree, op);
}

LY_ERR yang_parse_notification(const char *xpath, LYD_FORMAT format,
			       const char *data, struct lyd_node **notif)
{
	struct lyd_node *tree = NULL;
	struct ly_set *set = NULL;
	struct ly_in *in = NULL;
	LY_ERR err;

	err = ly_in_new_memory(data, &in);
	if (err) {
		zlog_err("Failed to initialize ly_in: %s", ly_last_errmsg());
		return err;
	}

	err = yang_parse_op(ly_native_ctx, NULL, in, format, LYD_TYPE_NOTIF_YANG, &tree, NULL);
	ly_in_free(in, 0);
	if (err) {
		zlog_err("Failed to parse notification: %s", ly_last_errmsg());
		return err;
	}

	err = yang_lyd_find_xpath3(NULL, tree, xpath, LY_VALUE_JSON, NULL, NULL,
				   &set);
	if (err) {
		zlog_err("Failed to parse notification: %s", ly_last_errmsg());
		lyd_free_all(tree);
		return err;
	}
	if (set->count == 0) {
		zlog_err("Notification not found in the parsed tree: %s", xpath);
		ly_set_free(set, NULL);
		lyd_free_all(tree);
		return LY_ENOTFOUND;
	}
	*notif = set->dnodes[0];
	ly_set_free(set, NULL);
	return LY_SUCCESS;
}

LY_ERR yang_parse_restconf_rpc(const char *xpath, LYD_FORMAT format, const char *data, bool reply,
			       struct lyd_node **rpc)
{
	const struct lysc_node *snode;
	struct lyd_node *dnode = NULL;
	struct ly_in *in = NULL;
	LY_ERR err;

	snode = lys_find_path(ly_native_ctx, NULL, xpath, 0);
	if (!snode) {
		zlog_err("Failed to find RPC/action schema node: %s", xpath);
		return LY_ENOTFOUND;
	}
	if (snode->nodetype != LYS_RPC && snode->nodetype != LYS_ACTION) {
		zlog_err("Node '%s' is not an RPC/action", xpath);
		return LY_ENOTFOUND;
	}
	/* Get the tree for the RPC/Action */
	err = yang_new_path2(NULL, ly_native_ctx, xpath, NULL, 0, 0, NULL, &dnode);
	if (err) {
		zlog_err("Failed to create parent node for action: %s", ly_last_errmsg());
		goto done;
	}

	if (!data)
		goto done;

	err = ly_in_new_memory(data, &in);
	if (err) {
		zlog_err("Failed to initialize ly_in: %s", ly_last_errmsg());
		goto done;
	}

	err = yang_parse_op(ly_native_ctx, dnode, in, format,
			    reply ? LYD_TYPE_REPLY_RESTCONF : LYD_TYPE_RPC_RESTCONF, NULL, NULL);
	ly_in_free(in, 0);
	if (err) {
		zlog_err("Failed to parse RPC/action: %s", ly_last_errmsg());
		goto done;
	}
done:
	if (err)
		lyd_free_all(dnode);
	else
		*rpc = dnode;
	return err;
}

LY_ERR yang_parse_rpc(const char *xpath, LYD_FORMAT format, const char *data, bool reply,
		      struct lyd_node **rpc)
{
	const struct lysc_node *snode;
	struct lyd_node *parent = NULL;
	struct ly_in *in = NULL;
	LY_ERR err;

	snode = lys_find_path(ly_native_ctx, NULL, xpath, 0);
	if (!snode) {
		zlog_err("Failed to find RPC/action schema node: %s", xpath);
		return LY_ENOTFOUND;
	}

	/* If it's an action, create its parent */
	if (snode->nodetype == LYS_ACTION) {
		char *parent_xpath = XSTRDUP(MTYPE_TMP, xpath);

		if (yang_xpath_pop_node(parent_xpath) != NB_OK) {
			XFREE(MTYPE_TMP, parent_xpath);
			zlog_err("Invalid action xpath: %s", xpath);
			return LY_EINVAL;
		}

		err = yang_new_path2(NULL, ly_native_ctx, parent_xpath, NULL, 0, 0, NULL, &parent);
		XFREE(MTYPE_TMP, parent_xpath);
		if (err) {
			zlog_err("Failed to create parent node for action: %s",
				 ly_last_errmsg());
			return err;
		}
	} else if (snode->nodetype != LYS_RPC) {
		zlog_err("Schema node is not an RPC/action: %s", xpath);
		return LY_EINVAL;
	}

	err = ly_in_new_memory(data, &in);
	if (err) {
		lyd_free_all(parent);
		zlog_err("Failed to initialize ly_in: %s", ly_last_errmsg());
		return err;
	}

	err = yang_parse_op(ly_native_ctx, parent, in, format,
			    reply ? LYD_TYPE_REPLY_YANG : LYD_TYPE_RPC_YANG, NULL, rpc);
	ly_in_free(in, 0);
	if (err) {
		lyd_free_all(parent);
		zlog_err("Failed to parse RPC/action: %s", ly_last_errmsg());
		return err;
	}

	return LY_SUCCESS;
}

static ssize_t yang_print_darr(void *arg, const void *buf, size_t count)
{
	uint8_t *dst = darr_append_n(*(uint8_t **)arg, count);

	memcpy(dst, buf, count);
	return count;
}

LY_ERR yang_print_tree_append(uint8_t **darr, const struct lyd_node *root,
			      LYD_FORMAT format, uint32_t options)
{
	LY_ERR err;

	/* Can't use binary+shrink due to required restrictions */
	if (format == LYD_LYB)
		options &= ~LYD_PRINT_SHRINK;

	err = lyd_print_clb(yang_print_darr, darr, root, format, options);
	if (err)
		zlog_err("Failed to save yang tree: %s", ly_last_errmsg());
	else if (format != LYD_LYB)
		*darr_append(*darr) = 0;
	return err;
}

uint8_t *yang_print_tree(const struct lyd_node *root, LYD_FORMAT format,
			 uint32_t options)
{
	uint8_t *darr = NULL;

	if (yang_print_tree_append(&darr, root, format, options))
		return NULL;
	return darr;
}

char *yang_convert_lyd_format(const char *data, size_t data_len,
			      LYD_FORMAT in_format, LYD_FORMAT out_format,
			      bool shrink)
{
	struct lyd_node *tree = NULL;
	uint32_t parse_options = LYD_PARSE_ONLY;
	uint32_t options = LYD_PRINT_WD_EXPLICIT | LYD_PRINT_SIBLINGS;
	uint8_t *result = NULL;
	LY_ERR err;

	assert(out_format != LYD_LYB);

	if (in_format != LYD_LYB && (!data_len || data[data_len - 1] != 0)) {
		zlog_err("Corrupt input data, no NUL terminating byte");
		return NULL;
	}

	if (in_format == out_format)
		return darr_strdup((const char *)data);

#ifdef LYD_PARSE_LYB_SKIP_MODULE_CHECK
	if (in_format == LYD_LYB)
		parse_options |= LYD_PARSE_LYB_SKIP_MODULE_CHECK;
#endif
	err = lyd_parse_data_mem(ly_native_ctx, (const char *)data, in_format, parse_options, 0,
				 &tree);

	if (err) {
		flog_err_sys(EC_LIB_LIBYANG,
			     "cannot parse input data to convert: %s",
			     ly_last_errmsg());
		return NULL;
	}

	if (shrink)
		options |= LYD_PRINT_SHRINK;

	/* Take a guess at the initial capacity based on input data size */
	darr_ensure_cap(result, data_len);
	err = yang_print_tree_append(&result, tree, out_format, options);
	lyd_free_all(tree);
	if (err) {
		darr_free(result);
		return NULL;
	}
	return (char *)result;
}

const char *yang_print_errors(struct ly_ctx *ly_ctx, char *buf, size_t buf_len)
{
	const struct ly_err_item *ei;

	ei = ly_err_first(ly_ctx);
	if (!ei)
		return "";

	strlcpy(buf, "YANG error(s):\n", buf_len);
	for (; ei; ei = ei->next) {
		if (ei->data_path) {
			strlcat(buf, " Path: ", buf_len);
			strlcat(buf, ei->data_path, buf_len);
			strlcat(buf, "\n", buf_len);
		}
		strlcat(buf, " Error: ", buf_len);
		strlcat(buf, ei->msg, buf_len);
		strlcat(buf, "\n", buf_len);
	}

	ly_err_clean(ly_ctx, NULL);

	return buf;
}

void yang_debugging_set(bool enable)
{
	if (enable) {
		ly_log_level(LY_LLDBG);
		ly_log_dbg_groups(0xFF);
	} else {
		ly_log_level(LY_LLERR);
		ly_log_dbg_groups(0);
	}
}

struct ly_ctx *yang_ctx_new_setup(bool embedded_modules, bool explicit_compile, bool load_library)
{
	struct ly_ctx *ctx = NULL;
	char search_dir[PATH_MAX] = {};
	uint options;
	LY_ERR err;

	if (access(YANG_MODELS_PATH, R_OK | X_OK) == 0) {
		strlcat(search_dir, YANG_MODELS_PATH, sizeof(search_dir));
	} else {
		if (errno == ENOENT)
			zlog_info("yang model directory \"%s\" does not exist",
				  YANG_MODELS_PATH);
		else
			flog_err_sys(EC_LIB_LIBYANG,
				     "cannot access yang model directory \"%s\"",
				     YANG_MODELS_PATH);
	}

	if (search_dir[0])
		strlcat(search_dir, ":", sizeof(search_dir));
	strlcat(search_dir, ly_yang_module_dir(), sizeof(search_dir));

	options = LY_CTX_DISABLE_SEARCHDIR_CWD;
	options |= LY_CTX_LYB_HASHES;
	if (!load_library)
		options |= LY_CTX_NO_YANGLIBRARY;
	if (explicit_compile)
		options |= LY_CTX_EXPLICIT_COMPILE;
	err = ly_ctx_new(search_dir, options, &ctx);
	if (err)
		return NULL;

	if (embedded_modules)
		ly_ctx_set_module_imp_clb(ctx, yang_module_imp_clb, NULL);

	return ctx;
}

void yang_init(bool embedded_modules, bool defer_compile, bool load_library)
{
	/* Initialize libyang global parameters that affect all containers. */
	ly_set_log_clb(ly_zlog_cb);
	ly_log_options(LY_LOLOG | LY_LOSTORE);

	/* Initialize libyang container for native models. */
	ly_native_ctx = yang_ctx_new_setup(embedded_modules, defer_compile, load_library);
	if (!ly_native_ctx) {
		flog_err(EC_LIB_LIBYANG, "%s: ly_ctx_new() failed", __func__);
		exit(1);
	}

	yang_translator_init();
}

void yang_init_loading_complete(void)
{
	/* Compile everything */
	if (ly_ctx_compile(ly_native_ctx) != LY_SUCCESS) {
		flog_err(EC_LIB_YANG_MODULE_LOAD,
			 "%s: failed to compile loaded modules: %s", __func__,
			 ly_errmsg(ly_native_ctx));
		exit(1);
	}
}

void yang_terminate(void)
{
	struct yang_module *module;

	yang_translator_terminate();
	yang_enum_terminate();
	yang_constraints_terminate();
	/* it holds nodes of the context */
	frr_profile_unload();

	while (!RB_EMPTY(yang_modules, &yang_modules)) {
		module = RB_ROOT(yang_modules, &yang_modules);

		/*
		 * We shouldn't call ly_ctx_remove_module() here because this
		 * function also removes other modules that depend on it.
		 *
		 * ly_ctx_destroy() will release all memory for us.
		 */
		RB_REMOVE(yang_modules, &yang_modules, module);
		XFREE(MTYPE_YANG_MODULE, module);
	}

	ly_ctx_destroy(ly_native_ctx);
}

const struct lyd_node *yang_dnode_get_parent(const struct lyd_node *dnode,
					     const char *name)
{
	const struct lyd_node *orig_dnode = dnode;

	while (orig_dnode) {
		switch (orig_dnode->schema->nodetype) {
		case LYS_LIST:
		case LYS_CONTAINER:
			if (!strcmp(orig_dnode->schema->name, name))
				return orig_dnode;
			break;
		default:
			break;
		}

		orig_dnode = lyd_parent(orig_dnode);
	}

	return NULL;
}

bool yang_is_last_list_dnode(const struct lyd_node *dnode)
{
	return (((dnode->next == NULL)
	     || (dnode->next
		 && (strcmp(dnode->next->schema->name, dnode->schema->name)
		     != 0)))
	    && dnode->prev
	    && ((dnode->prev == dnode)
		|| (strcmp(dnode->prev->schema->name, dnode->schema->name)
		    != 0)));
}

bool yang_is_last_level_dnode(const struct lyd_node *dnode)
{
	const struct lyd_node *parent;
	const struct lyd_node *key_leaf;
	uint8_t keys_size;

	switch (dnode->schema->nodetype) {
	case LYS_LIST:
		assert(dnode->parent);
		parent = lyd_parent(dnode);
		uint snode_num_keys = yang_snode_num_keys(parent->schema);
		/* XXX libyang2: q: really don't understand this code. */
		key_leaf = dnode->prev;
		for (keys_size = 1; keys_size < snode_num_keys; keys_size++)
			key_leaf = key_leaf->prev;
		if (key_leaf->prev == dnode)
			return true;
		break;
	case LYS_CONTAINER:
		return true;
	default:
		break;
	}

	return false;
}

const struct lyd_node *
yang_get_subtree_with_no_sibling(const struct lyd_node *dnode)
{
	bool parent = true;
	const struct lyd_node *node;

	node = dnode;
	if (node->schema->nodetype != LYS_LIST)
		return node;

	while (parent) {
		switch (node->schema->nodetype) {
		case LYS_CONTAINER:
			if (!CHECK_FLAG(node->schema->flags, LYS_PRESENCE)) {
				if (node->parent
				    && (node->parent->schema->module
					== dnode->schema->module))
					node = lyd_parent(node);
				else
					parent = false;
			} else
				parent = false;
			break;
		case LYS_LIST:
			if (yang_is_last_list_dnode(node)
			    && yang_is_last_level_dnode(node)) {
				if (node->parent
				    && (node->parent->schema->module
					== dnode->schema->module))
					node = lyd_parent(node);
				else
					parent = false;
			} else
				parent = false;
			break;
		default:
			parent = false;
			break;
		}
	}
	return node;
}

uint32_t yang_get_list_pos(const struct lyd_node *node)
{
	return lyd_list_pos(node);
}

uint32_t yang_get_list_elements_count(const struct lyd_node *node)
{
	unsigned int count;
	const struct lysc_node *schema;

	if (!node
	    || ((node->schema->nodetype != LYS_LIST)
		&& (node->schema->nodetype != LYS_LEAFLIST))) {
		return 0;
	}

	schema = node->schema;
	count = 0;
	do {
		if (node->schema == schema)
			++count;
		node = node->next;
	} while (node);
	return count;
}
int yang_get_key_pred_strlen(const struct lysc_node *snode, const struct yang_list_keys *keys)
{
	const struct lysc_node_leaf *skey;
	size_t len = 0;
	size_t i = 0;

	LY_FOR_KEYS (snode, skey) {
		/* [%s='%s'] */
		len += 5 + strlen(skey->name) + strlen(keys->key[i]);
		i++;
	}
	return len;
}

int yang_get_key_preds(char *s, const struct lysc_node *snode, const struct yang_list_keys *keys, ssize_t space)
{
	const struct lysc_node_leaf *skey;
	ssize_t len2, len = 0;
	ssize_t i = 0;

	LY_FOR_KEYS (snode, skey) {
		char quote;

		assert(i < keys->num);
		/* an XPath literal has no escapes: the quote the value lacks */
		quote = strchr(keys->key[i], '\'') ? '"' : '\'';
		len2 = snprintf(s + len, space - len, "[%s=%c%s%c]", skey->name, quote,
				keys->key[i], quote);
		if (len2 > space - len)
			len = space;
		else
			len += len2;
		i++;
	}

	assert(i == keys->num);
	return i;
}

bool yang_dnode_bad_quotes(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *root, *node, *key;
	char path[XPATH_MAXLEN];
	const char *value;

	if (!tree)
		return false;
	LY_LIST_FOR (lyd_first_sibling(tree), root) {
		LYD_TREE_DFS_BEGIN (root, node) {
			if (node->schema && node->schema->nodetype == LYS_LIST)
				for (key = lyd_child(node); key && lysc_is_key(key->schema);
				     key = key->next) {
					value = lyd_get_value(key);
					if (!value || !strpbrk(value, "'\""))
						continue;
					lysc_path(node->schema, LYSC_PATH_DATA, path, sizeof(path));
					snprintfrr(errmsg, errmsg_len,
						   "%s: key %s is %s, a list key cannot hold a quote (' or \")",
						   path, key->schema->name, value);
					return true;
				}
			if (node->schema && node->schema->nodetype == LYS_LEAFLIST) {
				value = lyd_get_value(node);
				if (value && strchr(value, '\'') && strchr(value, '"')) {
					lysc_path(node->schema, LYSC_PATH_DATA, path, sizeof(path));
					snprintfrr(errmsg, errmsg_len,
						   "%s: value %s, a value of a leaf-list cannot hold both quotes (' and \")",
						   path, value);
					return true;
				}
			}
			LYD_TREE_DFS_END(root, node);
		}
	}
	return false;
}

int yang_get_node_keys(const struct lyd_node *node, struct yang_list_keys *keys)
{
	const struct lyd_node *child = lyd_child(node);

	keys->num = 0;
	for (; child && lysc_is_key(child->schema); child = child->next) {
		const char *value = lyd_get_value(child);

		if (!value)
			return NB_ERR;
		strlcpy(keys->key[keys->num], value,
			sizeof(keys->key[keys->num]));
		keys->num++;
	}
	return NB_OK;
}

int yang_xpath_pop_node(char *xpath)
{
	int len = strlen(xpath);
	bool abs = xpath[0] == '/';
	char *slash;

	/* "//" or "/" => NULL */
	if (abs && (len == 1 || (len == 2 && xpath[1] == '/')))
		return NB_ERR_NOT_FOUND;

	slash = (char *)frrstr_back_to_char(xpath, '/');
	/* "/foo/bar/" or "/foo/bar//" => "/foo " */
	if (slash && slash == &xpath[len - 1]) {
		xpath[--len] = 0;
		slash = (char *)frrstr_back_to_char(xpath, '/');
		if (slash && slash == &xpath[len - 1]) {
			xpath[--len] = 0;
			slash = (char *)frrstr_back_to_char(xpath, '/');
		}
	}
	if (!slash)
		return NB_ERR_NOT_FOUND;
	*slash = 0;
	return NB_OK;
}

/*
 * ------------------------
 * Libyang Future Functions
 * ------------------------
 *
 * All these functions are implemented in libyang versions (perhaps unreleased)
 * beyond what we require currently so we must supply the functionality.
 */

/*
 * lyd_new_list3() is not used because of
 * https://github.com/CESNET/libyang/issues/2149
 */
LY_ERR yang_lyd_new_list(struct lyd_node *parent, const struct lys_module *module, const char *name,
			 const struct yang_list_keys *list_keys, struct lyd_node **node)
{
	struct lyd_node *pnode = parent;
	const char(*keys)[LIST_MAXKEYLEN] = list_keys->key;

	assert(list_keys->num <= 8);
	switch (list_keys->num) {
	case 0:
		return lyd_new_list(pnode, module, name, false, node);
	case 1:
		return lyd_new_list(pnode, module, name, false, node, keys[0]);
	case 2:
		return lyd_new_list(pnode, module, name, false, node, keys[0], keys[1]);
	case 3:
		return lyd_new_list(pnode, module, name, false, node, keys[0], keys[1], keys[2]);
	case 4:
		return lyd_new_list(pnode, module, name, false, node, keys[0], keys[1], keys[2],
				    keys[3]);
	case 5:
		return lyd_new_list(pnode, module, name, false, node, keys[0], keys[1], keys[2],
				    keys[3], keys[4]);
	case 6:
		return lyd_new_list(pnode, module, name, false, node, keys[0], keys[1], keys[2],
				    keys[3], keys[4], keys[5]);
	case 7:
		return lyd_new_list(pnode, module, name, false, node, keys[0], keys[1], keys[2],
				    keys[3], keys[4], keys[5], keys[6]);
	case 8:
		return lyd_new_list(pnode, module, name, false, node, keys[0], keys[1], keys[2],
				    keys[3], keys[4], keys[5], keys[6], keys[7]);
	}
	_Static_assert(LIST_MAXKEYS == 8, "max key mismatch in switch unroll");
	/*NOTREACHED*/
	return LY_EINVAL;
}


/* lyd_trim_xpath() with FRR error logging. */
LY_ERR yang_lyd_trim_xpath(struct lyd_node **root, const char *xpath)
{
	LY_ERR err;
	err = lyd_trim_xpath(root, xpath, NULL);
	if (err) {
		flog_err_sys(EC_LIB_LIBYANG, "cannot obtain specific result for xpath \"%s\": %s",
			     xpath, ly_strerrcode(err));
		return err;
	}
	return LY_SUCCESS;
}


/*
 * Handle NBC API changes between versions of Libyang
 */

#undef lyd_new_path2

#define LY_SZ(x) ((x) * 8)

LY_ERR yang_new_path2(struct lyd_node *parent, const struct ly_ctx *ctx, const char *path,
		      const void *value, uint32_t value_size_bytes, uint32_t options,
		      struct lyd_node **new_parent, struct lyd_node **new_node)
{
	return lyd_new_path2(parent, ctx, path, value, LY_SZ(value_size_bytes), 0, options,
			     new_parent, new_node);
}

#undef LY_SZ
