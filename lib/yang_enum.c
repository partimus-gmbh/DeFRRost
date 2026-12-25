// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * Where the number of an enumeration comes from, see yang_enum.h.
 *
 * The parsed modules hold every definition of an enumeration: a typedef
 * whose type is "enumeration", or a "type enumeration" statement of a leaf,
 * a leaf-list, a union member or a deviation. A typedef keeps a pointer to
 * its compiled type, which every leaf of that typedef shares. An inline
 * definition has no such pointer: its compiled type is matched by the
 * leaf's name and the enums' names, descriptions and numbers. When two
 * definitions match and disagree, the type is not known.
 */
#include <zebra.h>

#include "darr.h"
#include "lib_errors.h"
#include "log.h"
#include "yang.h"
#include "yang_enum.h"

struct yang_enum_def {
	/* a typedef's compiled type, NULL for an inline definition */
	const struct lysc_type *compiled;
	/* the parsed type statement */
	const struct lysp_type *ptype;
	/* the leaf of an inline definition, NULL where any leaf matches */
	const char *leaf;
	enum yang_enum_numbers numbers;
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

static enum yang_enum_numbers enum_def_numbers(const struct lysp_type *ptype)
{
	LYA_COUNT_T u;

	for (u = 0; u < LYA_COUNT(ptype->enums); u++)
		if (!(ptype->enums[u].flags & LYS_SET_VALUE))
			return YANG_ENUM_COUNTED;
	return YANG_ENUM_VALUES;
}

static void enum_def_add(const struct lysc_type *compiled, const struct lysp_type *ptype,
			 const char *leaf, enum yang_enum_numbers numbers)
{
	struct yang_enum_def *def = darr_append(yang_enums.defs);

	def->compiled = compiled;
	def->ptype = ptype;
	def->leaf = leaf;
	def->numbers = numbers;
}

/* an inline type statement: an enumeration, or a union with members */
static void walk_type(const struct lysp_type *ptype, const char *leaf)
{
	LYA_COUNT_T u;

	if (!strcmp(ptype->name, "enumeration")) {
		enum_def_add(NULL, ptype, leaf, enum_def_numbers(ptype));
		return;
	}
	if (!strcmp(ptype->name, "union"))
		for (u = 0; u < LYA_COUNT(ptype->types); u++)
			walk_type(&ptype->types[u], leaf);
}

static void walk_typedefs(const struct lysp_tpdf *tpdfs)
{
	LYA_COUNT_T u;

	for (u = 0; u < LYA_COUNT(tpdfs); u++) {
		const struct lysp_tpdf *tpdf = &tpdfs[u];
		const struct lysc_type *compiled = tpdf->type.compiled;

		/* a typedef no compiled leaf uses */
		if (!compiled)
			continue;
		if (compiled->basetype == LY_TYPE_UNION) {
			walk_type(&tpdf->type, NULL);
			continue;
		}
		if (compiled->basetype != LY_TYPE_ENUM)
			continue;
		if (!strcmp(tpdf->type.name, "enumeration"))
			enum_def_add(compiled, &tpdf->type, NULL, enum_def_numbers(&tpdf->type));
		else if (tpdf->type.enums)
			/* a restriction of another typedef: its own compiled type */
			enum_def_add(compiled, &tpdf->type, NULL, YANG_ENUM_UNKNOWN);
		/* else it shares the compiled type of the typedef it names */
	}
}

static void walk_nodes(const struct lysp_node *node);

static void walk_node(const struct lysp_node *node)
{
	walk_typedefs(lysp_node_typedefs(node));
	walk_nodes((const struct lysp_node *)lysp_node_groupings(node));

	switch (node->nodetype) {
	case LYS_LEAF:
		walk_type(&((const struct lysp_node_leaf *)node)->type, node->name);
		return;
	case LYS_LEAFLIST:
		walk_type(&((const struct lysp_node_leaflist *)node)->type, node->name);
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
				walk_type(rpl->type, NULL);
		}
}

#define WALK_MODULE(pmod)                                                                         \
	do {                                                                                      \
		walk_typedefs((pmod)->typedefs);                                                  \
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
 * Whether the compiled enums of type are the parsed enums of ptype: the
 * same names in the same order (an enum an if-feature takes out is
 * missing), the same descriptions and the same numbers, a value or the
 * highest number before it plus one.
 */
static bool enum_def_matches(const struct lysp_type *ptype, const struct lysc_type_enum *type)
{
	LYA_COUNT_T u, v = 0;
	int64_t number, highest = -1;

	for (u = 0; u < LYA_COUNT(ptype->enums); u++) {
		const struct lysp_type_enum *penum = &ptype->enums[u];

		number = (penum->flags & LYS_SET_VALUE) ? penum->value : highest + 1;
		if (u == 0 || number > highest)
			highest = number;
		if (v < LYA_COUNT(type->enums) && !strcmp(type->enums[v].name, penum->name)) {
			if (type->enums[v].value != number ||
			    !str_same(type->enums[v].dsc, penum->dsc))
				return false;
			v++;
		}
	}
	return v == LYA_COUNT(type->enums);
}

enum yang_enum_numbers yang_enum_numbers(const struct lysc_node *leaf, const struct lysc_type *type)
{
	const struct yang_enum_def *def;
	enum yang_enum_numbers found = YANG_ENUM_UNKNOWN;
	bool any = false;

	if (type->basetype != LY_TYPE_ENUM)
		return YANG_ENUM_UNKNOWN;

	yang_enums_learn(leaf->module->ctx);

	darr_foreach_p (yang_enums.defs, def)
		if (def->compiled == type)
			return def->numbers;

	/* a typedef's type that a leaf restricts: not followed */
	if (type->name)
		return YANG_ENUM_UNKNOWN;

	darr_foreach_p (yang_enums.defs, def) {
		if (def->compiled || (def->leaf && strcmp(def->leaf, leaf->name)))
			continue;
		if (!enum_def_matches(def->ptype, (const struct lysc_type_enum *)type))
			continue;
		if (any && def->numbers != found)
			return YANG_ENUM_UNKNOWN;
		found = def->numbers;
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
