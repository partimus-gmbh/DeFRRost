// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MD-CLI engine: info, compare and the data of /state.
 *
 * info prints the data below a place as a tree of braces (the default),
 * one line per value relative to the place (flat), one line per value with
 * the absolute path (full-context), or as JSON or XML. Values that are
 * defaults show only with detail.
 *
 * compare prints the difference between the model-driven part of running
 * and of the candidate in the same layouts, + for what the candidate adds,
 * - for what it takes away, a changed value as - old and + new, ~ for an
 * entry of a list the user orders that moved.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "model_driven.h"
#include "northbound_order.h"

#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_mdcli.h"

static void indent(struct vty *vty, int depth)
{
	vty_out(vty, "%*s", depth * 4, "");
}

/*
 * The text of an entry of a list or leaf-list behind out: its name and what
 * names it, without named only that.
 */
static void add_entry(const struct lyd_node *n, enum mdcli_region region, bool named, char *out,
		      size_t size)
{
	const char **vals = NULL;
	const struct lyd_node *k;

	if (n->schema->nodetype == LYS_LIST) {
		LY_LIST_FOR (lyd_child(n), k) {
			if (!lysc_is_key(k->schema))
				break;
			*darr_append(vals) = lyd_get_value(k);
		}
	} else {
		*darr_append(vals) = lyd_get_value(n);
	}
	mdcli_add_entry(out, size, n->schema, region, vals, named);
	darr_free(vals);
}

static bool is_key(const struct lyd_node *n)
{
	return n->schema->nodetype == LYS_LEAF && lysc_is_key(n->schema);
}

/* True if a node shows anything: a leaf with a value, a presence container,
 * a list entry, or a container with such below it. A default shows with
 * detail only.
 */
static bool shows(const struct lyd_node *n, bool detail)
{
	const struct lyd_node *c;

	if ((n->flags & LYD_DEFAULT) && !detail)
		return false;
	if (n->schema->nodetype & (LYS_LEAF | LYS_LEAFLIST | LYS_LIST))
		return true;
	if (n->schema->flags & LYS_PRESENCE)
		return true;
	LY_LIST_FOR (lyd_child(n), c)
		if (shows(c, detail))
			return true;
	return false;
}

static bool has_values(const struct lyd_node *n, bool detail)
{
	const struct lyd_node *c;

	LY_LIST_FOR (lyd_child(n), c)
		if (!is_key(c) && shows(c, detail))
			return true;
	return false;
}

/* What a container with a compact form shows. */
enum word_state {
	WORD_NONE,   /* nothing is set */
	WORD_WHOLE,  /* its value, one word */
	WORD_PARTLY, /* a part of a value, or nodes beside it */
};

static enum word_state container_word(const struct lyd_node *n, bool detail, char *out, size_t size)
{
	const struct lyd_node *c, *has = NULL;
	struct mdcli_value value;

	if (!n || !shows(n, detail))
		return WORD_NONE;
	mdcli_form_at(n->schema, 0, &value.form);
	if (value.form.snode == n->schema) {
		has = n;
	} else {
		/* the one child that shows is the type of the value */
		LY_LIST_FOR (lyd_child(n), c) {
			if (!shows(c, detail))
				continue;
			if (has || c->schema->nodetype != LYS_CONTAINER)
				return WORD_PARTLY;
			has = c;
		}
	}
	if (has && mdcli_value_get(has, &value) && mdcli_word_print(n->schema, &value, out, size))
		return WORD_WHOLE;
	return WORD_PARTLY;
}

static bool takes_words(const struct lysc_node *snode)
{
	struct mdcli_form form;

	return snode->nodetype == LYS_CONTAINER && mdcli_form_at(snode, 0, &form);
}

static void out_leaf_line(struct vty *vty, const struct lyd_node *n, enum mdcli_format fmt,
			  int depth, const char *path, enum mdcli_region region)
{
	char val[XPATH_MAXLEN] = "", name[256];

	if (fmt == MDCLI_FMT_TREE) {
		indent(vty, depth + 1);
		vty_out(vty, "%s", mdcli_name(n->schema, region, name, sizeof(name)));
	} else {
		vty_out(vty, "    %s", path);
	}
	if (!mdcli_leaf_is_empty(n->schema)) {
		mdcli_add_value(val, sizeof(val), mdcli_value_out(n->schema, lyd_get_value(n)),
				false);
		vty_out(vty, " %s", val);
	}
	vty_out(vty, "\n");
}

/* All values of a leaf-list in one line, printed at its first instance. */
static void out_leaflist_line(struct vty *vty, const struct lyd_node *n, enum mdcli_format fmt,
			      int depth, const char *path, bool detail, enum mdcli_region region)
{
	const struct lyd_node *v;
	char val[XPATH_MAXLEN], name[256];

	if (fmt == MDCLI_FMT_TREE) {
		indent(vty, depth + 1);
		vty_out(vty, "%s [", mdcli_name(n->schema, region, name, sizeof(name)));
	} else {
		vty_out(vty, "    %s [", path);
	}
	for (v = n; v && v->schema == n->schema; v = v->next) {
		if (!shows(v, detail))
			continue;
		val[0] = '\0';
		mdcli_add_value(val, sizeof(val), mdcli_value_out(v->schema, lyd_get_value(v)),
				false);
		vty_out(vty, "%s%s", v == n ? "" : " ", val);
	}
	vty_out(vty, "]\n");
}

static void render_children(struct vty *vty, const struct lyd_node *first, enum mdcli_format fmt,
			    int depth, const char *prefix, bool detail, enum mdcli_region region)
{
	const struct lyd_node *n;

	LY_LIST_FOR (first, n) {
		const struct lysc_node *sn = n->schema;
		char path[XPATH_MAXLEN], buf[256], word[MDCLI_VALUE_LEN];
		const char *name;
		bool line;

		if (is_key(n) || !shows(n, detail))
			continue;
		name = mdcli_name(sn, region, buf, sizeof(buf));
		snprintfrr(path, sizeof(path), "%s%s%s", prefix, *prefix ? " " : "", name);

		switch (sn->nodetype) {
		case LYS_LEAF:
			out_leaf_line(vty, n, fmt, depth, path, region);
			break;
		case LYS_LEAFLIST:
			if (n->prev != n && n->prev->next && n->prev->schema == sn)
				break;
			out_leaflist_line(vty, n, fmt, depth, path, detail, region);
			break;
		case LYS_CONTAINER:
		case LYS_LIST: {
			char head[XPATH_MAXLEN] = "";

			/* a value is one line, like a leaf: nothing is below it */
			line = mdcli_form_is_entry(sn);
			if (sn->nodetype == LYS_LIST) {
				add_entry(n, region, true, head, sizeof(head));
			} else {
				strlcpy(head, name, sizeof(head));
				if (takes_words(sn) &&
				    container_word(n, detail, word, sizeof(word)) == WORD_WHOLE) {
					strlcat(head, " ", sizeof(head));
					strlcat(head, word, sizeof(head));
					line = true;
				}
			}
			if (line && fmt == MDCLI_FMT_TREE) {
				indent(vty, depth + 1);
				vty_out(vty, "%s\n", head);
				break;
			}
			if (fmt == MDCLI_FMT_TREE) {
				indent(vty, depth + 1);
				vty_out(vty, "%s {\n", head);
				render_children(vty, lyd_child(n), fmt, depth + 1, "", detail,
						region);
				indent(vty, depth + 1);
				vty_out(vty, "}\n");
				break;
			}
			snprintfrr(path, sizeof(path), "%s%s%s", prefix, *prefix ? " " : "", head);
			if (line || !has_values(n, detail))
				vty_out(vty, "    %s\n", path);
			else
				render_children(vty, lyd_child(n), fmt, depth + 1, path, detail,
						region);
			break;
		}
		default:
			break;
		}
	}
}

/* The tree as JSON or XML: every node at xpath with its parents, or all
 * top nodes the region shows.
 */
static bool render_data(struct vty *vty, const struct lyd_node *tree, const struct mdcli_pos *pos,
			enum mdcli_format fmt, bool detail)
{
	LYD_FORMAT format = fmt == MDCLI_FMT_XML ? LYD_XML : LYD_JSON;
	uint32_t options = detail ? LYD_PRINT_WD_ALL : LYD_PRINT_WD_EXPLICIT;
	struct lyd_node *top = NULL;
	char errmsg[BUFSIZ];
	char *out = NULL;
	LY_ERR err = LY_SUCCESS;

	if (pos->xpath[0]) {
		/* every instance the place selects: a list's entries, a leaf-list's values */
		err = yang_dnode_select(tree, pos->xpath, &top);
		if (!err && top)
			err = lyd_print_mem(&out, top, format, options | LYD_PRINT_SIBLINGS);
	} else if (pos->region == MDCLI_CONFIGURE) {
		top = yang_dnode_dup_engine(tree, CLI_ENGINE_MD);
		if (top)
			err = lyd_print_mem(&out, top, format, options | LYD_PRINT_SIBLINGS);
	} else if (tree) {
		err = lyd_print_mem(&out, lyd_first_sibling(tree), format,
				    options | LYD_PRINT_SIBLINGS);
	}
	lyd_free_all(top);

	if (err) {
		vty_out(vty, "%% The data cannot be shown: %s\n%s", ly_strerrcode(err),
			yang_print_errors(ly_native_ctx, errmsg, sizeof(errmsg)));
		free(out);
		return false;
	}
	if (out && *out)
		vty_out(vty, "%s", out);
	else if (format == LYD_JSON)
		vty_out(vty, "{\n}\n");
	free(out);
	return true;
}

/*
 * The entries of the list a place without key values selects, each with
 * its word and key, as the children of the list's parent show them.
 */
static bool render_selection(struct vty *vty, const struct lyd_node *tree,
			     const struct mdcli_pos *pos, enum mdcli_format fmt, bool detail)
{
	char prefix[XPATH_MAXLEN] = "", errmsg[BUFSIZ];
	struct lyd_node *sel = NULL;
	struct ly_set *set = NULL;
	LY_ERR err;

	/* the display path of the parent: the list's word comes with each entry */
	if (fmt == MDCLI_FMT_FULL)
		strlcpy(prefix, pos->disp,
			MIN(sizeof(prefix), pos->lv[pos->depth - 1].disp_len + 1));
	err = yang_dnode_select(tree, pos->xpath, &sel);
	/* in the copy the entries are siblings below one parent, with its keys */
	if (!err && sel)
		err = lyd_find_xpath(sel, pos->xpath, &set);
	if (err) {
		vty_out(vty, "%% The data cannot be shown: %s\n%s", ly_strerrcode(err),
			yang_print_errors(ly_native_ctx, errmsg, sizeof(errmsg)));
		lyd_free_all(sel);
		return false;
	}
	if (set && set->count)
		render_children(vty, lyd_first_sibling(set->dnodes[0]), fmt, 0, prefix, detail,
				pos->region);
	ly_set_free(set, NULL);
	lyd_free_all(sel);
	return true;
}

bool mdcli_render_info(struct vty *vty, const struct lyd_node *tree, const struct mdcli_pos *pos,
		       enum mdcli_format fmt, bool detail)
{
	const char *prefix = fmt == MDCLI_FMT_FULL ? pos->disp : "";
	struct lyd_node *node = NULL, *top;
	char errmsg[BUFSIZ], name[256], word[MDCLI_VALUE_LEN];
	LY_ERR err;

	if (fmt == MDCLI_FMT_JSON || fmt == MDCLI_FMT_XML)
		return render_data(vty, tree, pos, fmt, detail);
	if (pos->select)
		return render_selection(vty, tree, pos, fmt, detail);

	if (pos->xpath[0]) {
		err = mdcli_find(tree, pos->xpath, &node);
		if (err) {
			vty_out(vty, "%% The data cannot be shown: %s\n%s", ly_strerrcode(err),
				yang_print_errors(ly_native_ctx, errmsg, sizeof(errmsg)));
			return false;
		}
		if (!node)
			return true;
		if (node->schema->nodetype == LYS_LEAF) {
			/* info of one leaf: its line */
			out_leaf_line(vty, node, MDCLI_FMT_FLAT, 0,
				      mdcli_name(node->schema, pos->region, name, sizeof(name)),
				      pos->region);
			return true;
		}
		if (node->schema->nodetype == LYS_LEAFLIST) {
			while (node->prev != node && node->prev->next &&
			       node->prev->schema == node->schema)
				node = node->prev;
			out_leaflist_line(vty, node, MDCLI_FMT_FLAT, 0,
					  mdcli_name(node->schema, pos->region, name, sizeof(name)),
					  detail, pos->region);
			return true;
		}
		if (takes_words(node->schema) &&
		    container_word(node, detail, word, sizeof(word)) == WORD_WHOLE) {
			vty_out(vty, "    %s%s%s\n", prefix, *prefix ? " " : "", word);
			return true;
		}
		render_children(vty, lyd_child(node), fmt, 0, prefix, detail, pos->region);
		return true;
	}

	if (pos->region == MDCLI_CONFIGURE) {
		top = yang_dnode_dup_engine(tree, CLI_ENGINE_MD);
		render_children(vty, top, fmt, 0, prefix, detail, pos->region);
		lyd_free_all(top);
	} else if (tree) {
		render_children(vty, lyd_first_sibling(tree), fmt, 0, prefix, detail, pos->region);
	}
	return true;
}

int mdcli_render_state(struct vty *vty, LYD_FORMAT format, const void *result, int partial_error,
		       const struct mdcli_pos *pos, enum mdcli_format fmt, bool detail)
{
	struct lyd_node *tree = NULL;
	uint32_t options = LYD_PARSE_ONLY;
	int ret = CMD_SUCCESS;

#ifdef LYD_PARSE_LYB_SKIP_MODULE_CHECK
	if (format == LYD_LYB)
		options |= LYD_PARSE_LYB_SKIP_MODULE_CHECK;
#endif
	if (lyd_parse_data_mem(ly_native_ctx, result, format == LYD_LYB ? LYD_LYB : LYD_JSON,
			       options, 0, &tree)) {
		vty_out(vty, "%% The operational data does not parse\n");
		ret = CMD_WARNING;
	} else if (tree && !mdcli_render_info(vty, tree, pos, fmt, detail)) {
		ret = CMD_WARNING;
	}
	lyd_free_all(tree);
	/* what was read is shown, and that it is not all of it */
	if (partial_error) {
		vty_out(vty, "%% The state is incomplete, a part of it could not be read\n");
		ret = CMD_WARNING;
	}
	return ret;
}

/*
 * compare
 */

/* The model-driven parts of running and of the candidate, and their diff. */
struct candidate_diff {
	struct lyd_node *run, *cand, *diff;
};

/*
 * The diff of the candidate against running, NULL when they are equal. A
 * failure is not "equal": it returns libyang's error, and its messages stay
 * in the context's error list for the caller to print.
 */
static LY_ERR candidate_diff(struct candidate_diff *d)
{
	memset(d, 0, sizeof(*d));
	ly_err_clean(ly_native_ctx, NULL);
	d->run = yang_dnode_dup_engine(running_config->dnode, CLI_ENGINE_MD);
	d->cand = yang_dnode_dup_engine(mdcli_candidate()->dnode, CLI_ENGINE_MD);
	return lyd_diff_siblings(d->run, d->cand, 0, &d->diff);
}

static void candidate_diff_free(struct candidate_diff *d)
{
	lyd_free_all(d->run);
	lyd_free_all(d->cand);
	lyd_free_all(d->diff);
}

static const char *diff_op(const struct lyd_node *n)
{
	const struct lyd_meta *m;

	for (; n; n = lyd_parent(n)) {
		m = lyd_find_meta(n->meta, NULL, "yang:operation");
		if (m)
			return lyd_get_meta_value(m);
	}
	return "none";
}

static char op_mark(const char *op)
{
	if (!strcmp(op, "create"))
		return '+';
	if (!strcmp(op, "delete"))
		return '-';
	return ' ';
}

struct diff_counts {
	unsigned int added, deleted, modified;
};

static void diff_line(struct vty *vty, char mark, int depth, const char *text)
{
	vty_out(vty, "%c   ", mark);
	indent(vty, depth);
	vty_out(vty, "%s\n", text);
}

/* A node of a diff that shows: nobody set a default. */
static bool diff_shows(const struct lyd_node *n)
{
	const struct lyd_node *c;

	if (n->flags & LYD_DEFAULT)
		return false;
	if (n->schema->nodetype == LYS_CONTAINER && !(n->schema->flags & LYS_PRESENCE)) {
		LY_LIST_FOR (lyd_child(n), c)
			if (diff_shows(c))
				return true;
		return false;
	}
	return true;
}

/* The first sibling of the instances of the list or leaf-list n is one of, in tree. */
static struct lyd_node *siblings_at(struct lyd_node *tree, const struct lyd_node *n)
{
	char xpath[XPATH_MAXLEN];
	struct lyd_node *parent = NULL;

	if (!lyd_parent(n))
		return tree;
	if (!tree || !lyd_path(lyd_parent(n), LYD_PATH_STD, xpath, sizeof(xpath)) ||
	    lyd_find_path(tree, xpath, false, &parent))
		return NULL;
	return lyd_child(parent);
}

/* The instances of schema among the siblings that somebody set, in their order: a darr. */
static const struct lyd_node **instances(const struct lyd_node *first,
					 const struct lysc_node *schema)
{
	const struct lyd_node **found = NULL, *n;

	LY_LIST_FOR (first, n)
		if (n->schema == schema && !(n->flags & LYD_DEFAULT))
			*darr_append(found) = n;
	return found;
}

/*
 * The order of a list or leaf-list the user orders, whose first node in the
 * diff is n: a line for each entry that moved, and one for each new entry
 * that is not at the end. They are the fewest steps from running's order to
 * the candidate's (northbound_order.h), whatever was typed. The diff itself has a node for every entry that a
 * moved one passed.
 */
static void render_order(struct vty *vty, const struct candidate_diff *d, const struct lyd_node *n,
			 enum mdcli_format fmt, int depth, const char *prefix,
			 struct diff_counts *cnt)
{
	const struct lysc_node *sn = n->schema;
	struct lyd_node *run = siblings_at(d->run, n), *match;
	const struct lyd_node **was = instances(run, sn);
	const struct lyd_node **is = instances(siblings_at(d->cand, n), sn);
	const struct lyd_node **entries = NULL;
	char text[XPATH_MAXLEN];
	struct nb_order_step *steps, *step;
	uint32_t *order = NULL;

	/* the number of an entry: its place in running, a new one follows */
	for (uint32_t i = 0; i < darr_len(was); i++) {
		((struct lyd_node *)was[i])->priv = (void *)(uintptr_t)i;
		*darr_append(entries) = was[i];
	}
	for (uint32_t i = 0; i < darr_len(is); i++) {
		if (run && !lyd_find_sibling_first(run, is[i], &match) &&
		    !(match->flags & LYD_DEFAULT)) {
			*darr_append(order) = (uint32_t)(uintptr_t)match->priv;
			continue;
		}
		*darr_append(order) = darr_len(entries);
		*darr_append(entries) = is[i];
	}

	steps = nb_order_steps(darr_len(was), order, darr_len(order));
	darr_foreach_p (steps, step) {
		if (step->op == NB_ORDER_DELETE || step->appended)
			continue;
		snprintfrr(text, sizeof(text), "%s%s", prefix, *prefix ? " " : "");
		add_entry(entries[step->entry], MDCLI_CONFIGURE, true, text, sizeof(text));
		strlcat(text, step->op == NB_ORDER_MOVE ? " (moved " : " (placed ", sizeof(text));
		if (step->after == NB_ORDER_FIRST) {
			strlcat(text, "first", sizeof(text));
		} else {
			strlcat(text, "after ", sizeof(text));
			add_entry(entries[step->after], MDCLI_CONFIGURE, false, text, sizeof(text));
		}
		strlcat(text, ")", sizeof(text));
		diff_line(vty, step->op == NB_ORDER_MOVE ? '~' : '+',
			  fmt == MDCLI_FMT_TREE ? depth : 0, text);
		cnt->modified += step->op == NB_ORDER_MOVE;
	}
	darr_free(steps);
	darr_free(order);
	darr_free(entries);
	darr_free(was);
	darr_free(is);
}

/* Whether the first of the siblings with n's schema that shows is n. */
static bool diff_is_first(const struct lyd_node *first, const struct lyd_node *n)
{
	const struct lyd_node *c;

	LY_LIST_FOR (first, c)
		if (c->schema == n->schema && diff_shows(c))
			return c == n;
	return false;
}

/* Whether a difference shows below n, its keys apart. */
static bool diff_below(const struct lyd_node *n)
{
	const struct lyd_node *c;

	LY_LIST_FOR (lyd_child(n), c)
		if (!is_key(c) && diff_shows(c))
			return true;
	return false;
}

static void render_diff_leaf(struct vty *vty, const struct lyd_node *n, enum mdcli_format fmt,
			     int depth, const char *path, struct diff_counts *cnt)
{
	const struct lysc_node *sn = n->schema;
	const char *op = diff_op(n);
	char mark = op_mark(op);
	char val[XPATH_MAXLEN] = "", text[XPATH_MAXLEN], buf[256];
	const char *name = fmt == MDCLI_FMT_TREE
				   ? mdcli_name(sn, MDCLI_CONFIGURE, buf, sizeof(buf))
				   : path;
	const struct lyd_meta *orig;
	bool empty = mdcli_leaf_is_empty(sn);

	/* a value of a leaf-list that another one passed: render_order() */
	if (!strcmp(op, "none") || (!strcmp(op, "replace") && sn->nodetype == LYS_LEAFLIST))
		return;
	if (!empty)
		mdcli_add_value(val, sizeof(val), mdcli_value_out(sn, lyd_get_value(n)), false);
	orig = lyd_find_meta(n->meta, NULL, "yang:orig-value");
	if (!strcmp(op, "replace") && orig) {
		char old[XPATH_MAXLEN] = "";

		mdcli_add_value(old, sizeof(old), mdcli_value_out(sn, lyd_get_meta_value(orig)),
				false);
		snprintfrr(text, sizeof(text), "%s %s", name, old);
		diff_line(vty, '-', fmt == MDCLI_FMT_TREE ? depth : 0, text);
		mark = '+';
		cnt->modified++;
	} else if (mark == '+') {
		cnt->added++;
	} else if (mark == '-') {
		cnt->deleted++;
	}
	snprintfrr(text, sizeof(text), "%s%s%s", name, empty ? "" : " ", val);
	diff_line(vty, mark, fmt == MDCLI_FMT_TREE ? depth : 0, text);
}

/* The node of tree at the place of n (of another tree), NULL if none. */
static const struct lyd_node *same_in(const struct lyd_node *tree, const struct lyd_node *n)
{
	char xpath[XPATH_MAXLEN];
	struct lyd_node *found = NULL;

	if (!lyd_path(n, LYD_PATH_STD, xpath, sizeof(xpath)) || mdcli_find(tree, xpath, &found))
		return NULL;
	return found;
}

/*
 * The value of a container with a compact form, as a leaf: text is what
 * stands in front of its word. False when running or the candidate has it
 * not whole, its parts show then.
 */
static bool render_diff_word(struct vty *vty, const struct candidate_diff *d,
			     const struct lyd_node *n, int depth, const char *text,
			     struct diff_counts *cnt)
{
	char was[MDCLI_VALUE_LEN], is[MDCLI_VALUE_LEN], line[XPATH_MAXLEN];
	enum word_state old = container_word(same_in(d->run, n), false, was, sizeof(was));
	enum word_state new = container_word(same_in(d->cand, n), false, is, sizeof(is));

	if (old == WORD_PARTLY || new == WORD_PARTLY)
		return false;
	if (old == WORD_WHOLE) {
		snprintfrr(line, sizeof(line), "%s %s", text, was);
		diff_line(vty, '-', depth, line);
	}
	if (new == WORD_WHOLE) {
		snprintfrr(line, sizeof(line), "%s %s", text, is);
		diff_line(vty, '+', depth, line);
	}
	if (old == new)
		cnt->modified++;
	else if (new == WORD_WHOLE)
		cnt->added++;
	else
		cnt->deleted++;
	return true;
}

static void render_diff(struct vty *vty, const struct candidate_diff *d,
			const struct lyd_node *first, enum mdcli_format fmt, int depth,
			const char *prefix, struct diff_counts *cnt)
{
	const struct lysc_node *ordered = NULL;
	const struct lyd_node *n;

	LY_LIST_FOR (first, n) {
		const struct lysc_node *sn = n->schema;
		char mark = op_mark(diff_op(n));
		char path[XPATH_MAXLEN], text[XPATH_MAXLEN] = "", buf[256];
		const char *name;

		if (is_key(n) || !diff_shows(n))
			continue;
		name = mdcli_name(sn, MDCLI_CONFIGURE, buf, sizeof(buf));
		snprintfrr(path, sizeof(path), "%s%s%s", prefix, *prefix ? " " : "", name);
		if (lysc_is_userordered(sn) && sn != ordered) {
			ordered = sn;
			if (diff_is_first(first, n))
				render_order(vty, d, n, fmt, depth, prefix, cnt);
		}

		if (sn->nodetype & (LYS_LEAF | LYS_LEAFLIST)) {
			render_diff_leaf(vty, n, fmt, depth, path, cnt);
			continue;
		}
		if (!(sn->nodetype & (LYS_CONTAINER | LYS_LIST)))
			continue;
		if (takes_words(sn) &&
		    render_diff_word(vty, d, n, fmt == MDCLI_FMT_TREE ? depth : 0,
				     fmt == MDCLI_FMT_TREE ? name : path, cnt))
			continue;
		/* an entry that moved or that another one passed */
		if (lysc_is_userordered(sn) && mark == ' ' && !diff_below(n))
			continue;
		/*
		 * A list entry and a presence container are data of their own
		 * and count once, beside their leaves. A container without
		 * presence only holds its children.
		 */
		if (sn->nodetype == LYS_LIST || (sn->flags & LYS_PRESENCE)) {
			if (mark == '+')
				cnt->added++;
			else if (mark == '-')
				cnt->deleted++;
		}
		if (sn->nodetype == LYS_LIST) {
			add_entry(n, MDCLI_CONFIGURE, true, text, sizeof(text));
			snprintfrr(path, sizeof(path), "%s%s%s", prefix, *prefix ? " " : "", text);
		} else {
			strlcpy(text, name, sizeof(text));
		}
		if (mdcli_form_is_entry(sn)) {
			if (mark != ' ')
				diff_line(vty, mark, fmt == MDCLI_FMT_TREE ? depth : 0,
					  fmt == MDCLI_FMT_TREE ? text : path);
			continue;
		}
		if (fmt == MDCLI_FMT_TREE) {
			strlcat(text, " {", sizeof(text));
			diff_line(vty, mark, depth, text);
			render_diff(vty, d, lyd_child(n), fmt, depth + 1, "", cnt);
			diff_line(vty, mark, depth, "}");
			continue;
		}
		if (mark != ' ' && !has_values(n, false))
			diff_line(vty, mark, 0, path);
		render_diff(vty, d, lyd_child(n), fmt, 0, path, cnt);
	}
}

int mdcli_compare(struct mdcli_session *s, struct mdcli_word *w, int n)
{
	enum mdcli_format fmt = MDCLI_FMT_TREE;
	struct diff_counts cnt = {};
	const struct mdcli_pos *pos = &s->pos;
	struct candidate_diff d;
	struct lyd_node *start = NULL;
	char errmsg[BUFSIZ] = "";
	bool summary = false;
	const char *prefix;
	LY_ERR err;

	if (s->mode == MDCLI_MODE_NONE) {
		vty_out(s->vty,
			"%% Not in a configuration mode, there is no candidate to compare\n");
		return CMD_WARNING;
	}
	for (int i = 0; i < n; i++) {
		if (mdcli_word_is(&w[i], "flat")) {
			fmt = MDCLI_FMT_FLAT;
		} else if (mdcli_word_is(&w[i], "full-context")) {
			fmt = MDCLI_FMT_FULL;
		} else if (mdcli_word_is(&w[i], "summary")) {
			summary = true;
		} else {
			vty_out(s->vty, "%% compare [flat|full-context|summary]\n");
			return CMD_WARNING;
		}
	}
	if (pos->region != MDCLI_CONFIGURE && pos->region != MDCLI_ROOT) {
		vty_out(s->vty, "%% compare works on /configure\n");
		return CMD_WARNING;
	}

	err = candidate_diff(&d);
	if (err != LY_SUCCESS) {
		vty_out(s->vty, "%% The candidate cannot be compared with running: %s\n%s",
			ly_strerrcode(err),
			yang_print_errors(ly_native_ctx, errmsg, sizeof(errmsg)));
		candidate_diff_free(&d);
		return CMD_WARNING;
	}
	if (d.diff && pos->xpath[0]) {
		err = mdcli_find(d.diff, pos->xpath, &start);
		if (err) {
			vty_out(s->vty, "%% The changes below this place cannot be found: %s\n%s",
				ly_strerrcode(err),
				yang_print_errors(ly_native_ctx, errmsg, sizeof(errmsg)));
			candidate_diff_free(&d);
			return CMD_WARNING;
		}
		start = start ? lyd_child(start) : NULL;
	} else {
		start = d.diff;
	}
	prefix = fmt != MDCLI_FMT_FULL ? "" : pos->region == MDCLI_ROOT ? "/configure" : pos->disp;

	if (summary) {
		/* count without printing: render into a vty that drops it */
		struct vty *quiet = mdcli_vty_discard_new();

		render_diff(quiet, &d, start, fmt, 0, prefix, &cnt);
		mdcli_vty_discard_close(quiet);
		vty_out(s->vty, "Added %u, deleted %u, modified %u\n", cnt.added, cnt.deleted,
			cnt.modified);
	} else if (start) {
		render_diff(s->vty, &d, start, fmt, 0, prefix, &cnt);
	}
	candidate_diff_free(&d);
	return CMD_SUCCESS;
}
