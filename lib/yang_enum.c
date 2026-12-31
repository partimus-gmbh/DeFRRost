// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * Where the number of an enumeration comes from, see yang_enum.h.
 *
 * The parsed modules hold every definition of an enumeration: a typedef
 * whose type is "enumeration", or a "type enumeration" statement of a leaf,
 * a leaf-list, a union member or a deviation. A type statement that names a
 * typedef can restrict it to some of its enums. Their numbers stay those of
 * the definition [RFC 7950 9.6.4.2], which the names of the typedefs lead
 * to.
 *
 * A typedef keeps a pointer to its compiled type, which every leaf of that
 * typedef shares. The type of a leaf that defines or restricts an
 * enumeration itself has no such pointer: its compiled type is matched by
 * the leaf's name, the typedef's name and the enums' names, descriptions and
 * numbers. When two statements match and disagree, the type is not known.
 */
#include <zebra.h>

#include "darr.h"
#include "lib_errors.h"
#include "log.h"
#include "yang.h"
#include "yang_enum.h"

struct yang_enum_def {
	/* a typedef's compiled type, NULL for a type statement of a leaf */
	const struct lysc_type *compiled;
	/* the parsed type statement that lists the enums of the type */
	const struct lysp_type *ptype;
	/* the "type enumeration" statement that numbers them, ptype when nothing restricts it */
	const struct lysp_type *base;
	/* the typedef that a leaf's type statement names, NULL for "enumeration" */
	const char *type_name;
	/* the leaf of a type statement, NULL where any leaf matches */
	const char *leaf;
};

/* what is known of one context, built at its first question */
static struct {
	const struct ly_ctx *ctx;
	uint16_t changes;
	struct yang_enum_def *defs;
} yang_enums;

const char *yang_enum_numbers_name(enum yang_enum_numbers numbers)
{
	switch (numbers) {
	case YANG_ENUM_VALUES:
		return "values";
	case YANG_ENUM_COUNTED:
		return "counted";
	case YANG_ENUM_UNKNOWN:
		return "unknown";
	}
	return "unknown";
}

/*
 * The number that the definition base gives its enum name, a value or the
 * highest number before it plus one, and which of the two. False: base has
 * no such enum.
 */
static bool enum_number(const struct lysp_type *base, const char *name, int64_t *number,
			bool *has_value)
{
	LYA_COUNT_T u;
	int64_t highest = -1;

	for (u = 0; u < LYA_COUNT(base->enums); u++) {
		const struct lysp_type_enum *penum = &base->enums[u];

		*has_value = CHECK_FLAG(penum->flags, LYS_SET_VALUE);
		*number = *has_value ? penum->value : highest + 1;
		if (!strcmp(penum->name, name))
			return true;
		if (u == 0 || *number > highest)
			highest = *number;
	}
	return false;
}

/* The kind of the enums that type has: one of a feature that is off is not among them. */
static enum yang_enum_numbers enum_def_numbers(const struct yang_enum_def *def,
					       const struct lysc_type_enum *type)
{
	LYA_COUNT_T u;
	int64_t number;
	bool has_value;

	for (u = 0; u < LYA_COUNT(type->enums); u++) {
		if (!enum_number(def->base, type->enums[u].name, &number, &has_value))
			return YANG_ENUM_UNKNOWN;
		if (!has_value)
			return YANG_ENUM_COUNTED;
	}
	return YANG_ENUM_VALUES;
}

/* The name of the type that the statement ptype names, without its prefix. */
static const char *type_local_name(const struct lysp_type *ptype)
{
	const char *colon = strchr(ptype->name, ':');

	return colon ? colon + 1 : ptype->name;
}

/* The module whose types the statement ptype names, NULL: not known. */
static const struct lys_module *type_module(const struct lysp_type *ptype)
{
	const struct lysp_module *pmod = ptype->pmod;
	const char *colon = strchr(ptype->name, ':'), *own;
	size_t len = colon ? colon - ptype->name : 0;
	LYA_COUNT_T u;

	if (!colon)
		return pmod->mod;
	own = pmod->is_submod ? ((const struct lysp_submodule *)pmod)->prefix : pmod->mod->prefix;
	if (strlen(own) == len && !strncmp(own, ptype->name, len))
		return pmod->mod;
	for (u = 0; u < LYA_COUNT(pmod->imports); u++) {
		const struct lysp_import *import = &pmod->imports[u];

		if (strlen(import->prefix) == len && !strncmp(import->prefix, ptype->name, len))
			return import->module;
	}
	return NULL;
}

static const struct lysp_tpdf *typedef_named(const struct lysp_tpdf *tpdfs, const char *name)
{
	LYA_COUNT_T u;

	for (u = 0; u < LYA_COUNT(tpdfs); u++)
		if (!strcmp(tpdfs[u].name, name))
			return &tpdfs[u];
	return NULL;
}

/*
 * The typedef that the type statement ptype names: one of the nodes around
 * it, from *at up, or one of a module [RFC 7950 5.5]. *at becomes the node
 * the typedef stands in, NULL for one of a module. NULL: a built-in type.
 */
static const struct lysp_tpdf *typedef_find(const struct lysp_type *ptype,
					    const struct lysp_node **at)
{
	const struct lys_module *mod = type_module(ptype);
	const char *name = type_local_name(ptype);
	const struct lysp_tpdf *tpdf;
	LYA_COUNT_T u;

	if (!mod || !mod->parsed)
		return NULL;
	if (mod == ptype->pmod->mod)
		for (; *at; *at = (*at)->parent) {
			tpdf = typedef_named(lysp_node_typedefs(*at), name);
			if (tpdf)
				return tpdf;
		}
	*at = NULL;
	tpdf = typedef_named(mod->parsed->typedefs, name);
	for (u = 0; !tpdf && u < LYA_COUNT(mod->parsed->includes); u++)
		if (mod->parsed->includes[u].submodule)
			tpdf = typedef_named(mod->parsed->includes[u].submodule->typedefs, name);
	return tpdf;
}

/*
 * Note the type statement ptype, which stands in at, when it is an
 * enumeration: the statement that lists its enums, and at the end of the
 * typedefs the one that numbers them.
 */
static void enum_def_add(const struct lysc_type *compiled, const struct lysp_type *ptype,
			 const struct lysp_node *at, const char *leaf)
{
	struct yang_enum_def def = { .compiled = compiled, .leaf = leaf };
	const struct lysp_tpdf *tpdf;

	if (strcmp(ptype->name, "enumeration"))
		def.type_name = type_local_name(ptype);
	while (true) {
		if (!def.ptype && ptype->enums)
			def.ptype = ptype;
		if (!strcmp(ptype->name, "enumeration"))
			break;
		tpdf = typedef_find(ptype, &at);
		/* no enumeration, or a type that no compiled leaf has */
		if (!tpdf || !tpdf->type.compiled)
			return;
		ptype = &tpdf->type;
	}
	def.base = ptype;
	*darr_append(yang_enums.defs) = def;
}

/*
 * The type statement of a leaf or of a union member: an enumeration, a
 * restriction, which has a compiled type of its own, or a union with members.
 */
static void walk_type(const struct lysp_type *ptype, const struct lysp_node *at, const char *leaf)
{
	LYA_COUNT_T u;

	if (ptype->enums || ptype->exts)
		enum_def_add(NULL, ptype, at, leaf);
	if (!strcmp(ptype->name, "union"))
		for (u = 0; u < LYA_COUNT(ptype->types); u++)
			walk_type(&ptype->types[u], at, leaf);
}

/* the typedefs that stand in the node at, NULL: in a module */
static void walk_typedefs(const struct lysp_tpdf *tpdfs, const struct lysp_node *at)
{
	LYA_COUNT_T u;

	for (u = 0; u < LYA_COUNT(tpdfs); u++) {
		const struct lysp_tpdf *tpdf = &tpdfs[u];
		const struct lysc_type *compiled = tpdf->type.compiled;

		/* a typedef no compiled leaf uses */
		if (!compiled)
			continue;
		if (compiled->basetype == LY_TYPE_UNION)
			walk_type(&tpdf->type, at, NULL);
		else if (compiled->basetype == LY_TYPE_ENUM)
			enum_def_add(compiled, &tpdf->type, at, NULL);
	}
}

static void walk_nodes(const struct lysp_node *node);

static void walk_node(const struct lysp_node *node)
{
	walk_typedefs(lysp_node_typedefs(node), node);
	walk_nodes((const struct lysp_node *)lysp_node_groupings(node));

	switch (node->nodetype) {
	case LYS_LEAF:
		walk_type(&((const struct lysp_node_leaf *)node)->type, node, node->name);
		return;
	case LYS_LEAFLIST:
		walk_type(&((const struct lysp_node_leaflist *)node)->type, node, node->name);
		return;
	case LYS_USES:
		walk_nodes(
			(const struct lysp_node *)((const struct lysp_node_uses *)node)->augments);
		return;
	case LYS_RPC:
	case LYS_ACTION: {
		const struct lysp_node_action *action = (const struct lysp_node_action *)node;

		if (action->input.nodetype)
			walk_node(&action->input.node);
		if (action->output.nodetype)
			walk_node(&action->output.node);
		return;
	}
	default:
		break;
	}

	walk_nodes(lysp_node_child(node));
	walk_nodes((const struct lysp_node *)lysp_node_actions(node));
	walk_nodes((const struct lysp_node *)lysp_node_notifs(node));
}

/* node and its siblings */
static void walk_nodes(const struct lysp_node *node)
{
	for (; node; node = node->next)
		walk_node(node);
}

static void walk_deviations(const struct lysp_deviation *devs)
{
	LYA_COUNT_T u;
	const struct lysp_deviate *dev;

	for (u = 0; u < LYA_COUNT(devs); u++)
		for (dev = devs[u].deviates; dev; dev = dev->next) {
			const struct lysp_deviate_rpl *rpl = (const struct lysp_deviate_rpl *)dev;

			if (dev->mod == LYS_DEV_REPLACE && rpl->type)
				walk_type(rpl->type, NULL, NULL);
		}
}

#define WALK_MODULE(pmod)                                                                         \
	do {                                                                                      \
		walk_typedefs((pmod)->typedefs, NULL);                                            \
		walk_nodes((const struct lysp_node *)(pmod)->groupings);                          \
		walk_nodes((pmod)->data);                                                         \
		walk_nodes((const struct lysp_node *)(pmod)->augments);                           \
		walk_nodes((const struct lysp_node *)(pmod)->rpcs);                               \
		walk_nodes((const struct lysp_node *)(pmod)->notifs);                             \
		walk_deviations((pmod)->deviations);                                              \
	} while (0)

static void yang_enums_learn(const struct ly_ctx *ctx)
{
	const struct lys_module *mod;
	LYA_COUNT_T u;
	uint32_t idx = 0;

	if (yang_enums.ctx == ctx && yang_enums.changes == ly_ctx_get_change_count(ctx))
		return;

	darr_free(yang_enums.defs);
	yang_enums.ctx = ctx;
	yang_enums.changes = ly_ctx_get_change_count(ctx);

	while ((mod = ly_ctx_get_module_iter(ctx, &idx))) {
		if (!mod->parsed)
			continue;
		WALK_MODULE(mod->parsed);
		for (u = 0; u < LYA_COUNT(mod->parsed->includes); u++)
			if (mod->parsed->includes[u].submodule)
				WALK_MODULE(mod->parsed->includes[u].submodule);
	}
}

static bool str_same(const char *a, const char *b)
{
	return a == b || (a && b && !strcmp(a, b));
}

/*
 * Whether the compiled enums of type are the parsed enums of def: the same
 * names in the same order (an enum an if-feature takes out is missing), the
 * same descriptions and the same numbers.
 */
static bool enum_def_matches(const struct yang_enum_def *def, const struct lysc_type_enum *type)
{
	LYA_COUNT_T u, v = 0;
	int64_t number;
	bool has_value;

	for (u = 0; u < LYA_COUNT(def->ptype->enums); u++) {
		const struct lysp_type_enum *penum = &def->ptype->enums[u];

		if (v == LYA_COUNT(type->enums) || strcmp(type->enums[v].name, penum->name))
			continue;
		if (!enum_number(def->base, penum->name, &number, &has_value) ||
		    type->enums[v].value != number || !str_same(type->enums[v].dsc, penum->dsc))
			return false;
		v++;
	}
	return v == LYA_COUNT(type->enums);
}

enum yang_enum_numbers yang_enum_numbers(const struct lysc_node *leaf, const struct lysc_type *type)
{
	const struct lysc_type_enum *etype = (const struct lysc_type_enum *)type;
	const struct yang_enum_def *def;
	enum yang_enum_numbers numbers, found = YANG_ENUM_UNKNOWN;
	bool any = false;

	if (type->basetype != LY_TYPE_ENUM)
		return YANG_ENUM_UNKNOWN;

	yang_enums_learn(leaf->module->ctx);

	darr_foreach_p (yang_enums.defs, def)
		if (def->compiled == type)
			return enum_def_numbers(def, etype);

	darr_foreach_p (yang_enums.defs, def) {
		if (def->compiled || (def->leaf && strcmp(def->leaf, leaf->name)) ||
		    !str_same(def->type_name, type->name))
			continue;
		if (!enum_def_matches(def, etype))
			continue;
		numbers = enum_def_numbers(def, etype);
		if (any && numbers != found)
			return YANG_ENUM_UNKNOWN;
		found = numbers;
		any = true;
	}
	return found;
}

void yang_enum_require_values(const struct lysc_node *leaf, const struct lysc_type *type,
			      const char *caller)
{
	enum yang_enum_numbers numbers = yang_enum_numbers(leaf, type);
	char path[XPATH_MAXLEN];

	if (numbers == YANG_ENUM_VALUES)
		return;

	lysc_path(leaf, LYSC_PATH_DATA, path, sizeof(path));
	flog_err(EC_LIB_YANG_DATA_CONVERT,
		 "%s: the enums of %s do not all have a value (%s), read it by name", caller, path,
		 yang_enum_numbers_name(numbers));
	zlog_backtrace(LOG_ERR);
	abort();
}

struct yang_enum_check_arg {
	yang_enum_report_cb cb;
	void *arg;
	unsigned int unknown;
};

static void enum_check_type(const struct lysc_node *leaf, const struct lysc_type *type,
			    struct yang_enum_check_arg *check)
{
	enum yang_enum_numbers numbers;
	LYA_COUNT_T u;

	if (type->basetype == LY_TYPE_UNION) {
		const struct lysc_type_union *un = (const struct lysc_type_union *)type;

		for (u = 0; u < LYA_COUNT(un->types); u++)
			enum_check_type(leaf, un->types[u], check);
		return;
	}
	if (type->basetype != LY_TYPE_ENUM)
		return;

	numbers = yang_enum_numbers(leaf, type);
	if (numbers == YANG_ENUM_VALUES)
		return;
	if (numbers == YANG_ENUM_UNKNOWN)
		check->unknown++;
	if (check->cb)
		check->cb(leaf, type, numbers, check->arg);
}

static LY_ERR enum_check_node(struct lysc_node *node, void *arg, ly_bool *dfs_continue)
{
	if (node->nodetype == LYS_LEAF)
		enum_check_type(node, ((struct lysc_node_leaf *)node)->type, arg);
	else if (node->nodetype == LYS_LEAFLIST)
		enum_check_type(node, ((struct lysc_node_leaflist *)node)->type, arg);
	return LY_SUCCESS;
}

unsigned int yang_enum_check(const struct ly_ctx *ctx, yang_enum_report_cb cb, void *arg)
{
	struct yang_enum_check_arg check = { .cb = cb, .arg = arg };
	const struct lys_module *mod;
	uint32_t idx = 0;

	while ((mod = ly_ctx_get_module_iter(ctx, &idx)))
		if (mod->implemented && mod->compiled)
			lysc_module_dfs_full(mod, enum_check_node, &check);
	return check.unknown;
}

void yang_enum_terminate(void)
{
	darr_free(yang_enums.defs);
	yang_enums.ctx = NULL;
	yang_enums.changes = 0;
}
