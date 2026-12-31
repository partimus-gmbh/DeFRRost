// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MD-CLI engine: words, paths and the walk over the schema.
 *
 * A path is a list of words: the region (configure, state, show), then the
 * names of containers, lists with their key values, and a leaf or
 * leaf-list with its values. Nothing here knows a node of a module, every
 * name comes from the compiled schema.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "buffer.h"
#include "darr.h"
#include "model_driven.h"

#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_mdcli.h"

/*
 * Words
 */

int mdcli_tokenize(const char *line, char *buf, struct mdcli_word *w, int max)
{
	const char *p = line;
	char *out = buf;
	int n = 0;

	while (*p) {
		if (isspace((unsigned char)*p)) {
			p++;
			continue;
		}
		if (n >= max)
			return -1;
		w[n].s = out;
		if (*p == '[' || *p == ']') {
			w[n++].quoted = false;
			*out++ = *p++;
			*out++ = '\0';
			continue;
		}
		if (*p == '"') {
			w[n++].quoted = true;
			for (p++; *p != '"'; p++) {
				if (!*p)
					return -1;
				if (*p == '\\' && p[1])
					p++;
				*out++ = *p;
			}
			p++;
			*out++ = '\0';
			continue;
		}
		w[n++].quoted = false;
		while (*p && !isspace((unsigned char)*p) && *p != '[' && *p != ']')
			*out++ = *p++;
		*out++ = '\0';
	}
	return n;
}

bool mdcli_word_is(const struct mdcli_word *w, const char *word)
{
	return !w->quoted && !strcmp(w->s, word);
}

/*
 * Places
 */

void mdcli_pos_root(struct mdcli_pos *pos)
{
	pos->region = MDCLI_ROOT;
	pos->depth = 0;
	pos->select = false;
	pos->lv[0].snode = NULL;
	pos->lv[0].xpath_len = 0;
	pos->lv[0].disp_len = 1;
	pos->xpath[0] = '\0';
	strlcpy(pos->disp, "/", sizeof(pos->disp));
}

static const char *const region_names[] = {
	[MDCLI_ROOT] = "",
	[MDCLI_CONFIGURE] = "configure",
	[MDCLI_STATE] = "state",
	[MDCLI_SHOW] = "show",
};

void mdcli_pos_region(struct mdcli_pos *pos, enum mdcli_region region)
{
	mdcli_pos_root(pos);
	if (region == MDCLI_ROOT)
		return;
	pos->region = region;
	pos->depth = 1;
	snprintfrr(pos->disp, sizeof(pos->disp), "/%s", region_names[region]);
	pos->lv[1].snode = NULL;
	pos->lv[1].xpath_len = 0;
	pos->lv[1].disp_len = strlen(pos->disp);
}

void mdcli_pos_up(struct mdcli_pos *pos, int depth)
{
	if (depth <= 0) {
		mdcli_pos_root(pos);
		return;
	}
	if (depth >= pos->depth)
		return;
	pos->depth = depth;
	pos->xpath[pos->lv[depth].xpath_len] = '\0';
	pos->disp[pos->lv[depth].disp_len] = '\0';
}

static bool pos_push(struct mdcli_pos *pos, const struct lysc_node *snode)
{
	if (pos->depth >= MDCLI_DEPTH - 1)
		return false;
	pos->depth++;
	pos->lv[pos->depth].snode = snode;
	pos->lv[pos->depth].xpath_len = strlen(pos->xpath);
	pos->lv[pos->depth].disp_len = strlen(pos->disp);
	return true;
}

void mdcli_pos_add_word(struct mdcli_pos *pos, const char *word)
{
	strlcat(pos->disp, " ", sizeof(pos->disp));
	strlcat(pos->disp, word, sizeof(pos->disp));
	pos_push(pos, NULL);
}

const struct lysc_node *mdcli_pos_snode(const struct mdcli_pos *pos)
{
	return pos->lv[pos->depth].snode;
}

/*
 * Values
 */

bool mdcli_is_numeric(const struct lysc_node *snode)
{
	LY_DATA_TYPE base;

	if (!(snode->nodetype & (LYS_LEAF | LYS_LEAFLIST)))
		return false;
	base = ((const struct lysc_node_leaf *)snode)->type->basetype;
	return base == LY_TYPE_INT8 || base == LY_TYPE_INT16 || base == LY_TYPE_INT32 ||
	       base == LY_TYPE_INT64 || base == LY_TYPE_UINT8 || base == LY_TYPE_UINT16 ||
	       base == LY_TYPE_UINT32 || base == LY_TYPE_UINT64 || base == LY_TYPE_DEC64 ||
	       base == LY_TYPE_BOOL || base == LY_TYPE_ENUM;
}

bool mdcli_leaf_is_empty(const struct lysc_node *snode)
{
	return snode->nodetype == LYS_LEAF &&
	       ((const struct lysc_node_leaf *)snode)->type->basetype == LY_TYPE_EMPTY;
}

/* Append value to out, in quotes when it needs them (or always). */
void mdcli_add_value(char *out, size_t size, const char *value, bool always_quote)
{
	bool quote = always_quote || !*value;
	char buf[XPATH_MAXLEN];
	size_t o = 0;

	for (const char *p = value; *p; p++)
		if (isspace((unsigned char)*p) || strchr("\"[]{}#;'\\", *p))
			quote = true;
	if (!quote) {
		strlcat(out, value, size);
		return;
	}
	buf[o++] = '"';
	for (const char *p = value; *p && o + 3 < sizeof(buf); p++) {
		if (*p == '"' || *p == '\\')
			buf[o++] = '\\';
		buf[o++] = *p;
	}
	buf[o++] = '"';
	buf[o] = '\0';
	strlcat(out, buf, size);
}

static void add_xpath_node(char *xpath, size_t size, const struct lysc_node *snode)
{
	const struct lysc_node *parent = lysc_data_parent(snode);
	char buf[256];

	if (!parent || parent->module != snode->module)
		snprintfrr(buf, sizeof(buf), "/%s:%s", snode->module->name, snode->name);
	else
		snprintfrr(buf, sizeof(buf), "/%s", snode->name);
	strlcat(xpath, buf, size);
}

bool mdcli_value_in_path(struct vty *vty, const struct lysc_node *snode, const char *value)
{
	if (!strchr(value, '\'') || !strchr(value, '"'))
		return true;
	vty_out(vty, "%% %s: no path can name a value with both ' and \", as %s\n", snode->name,
		value);
	return false;
}

void mdcli_add_predicate(char *xpath, size_t size, const char *key, const char *value)
{
	char buf[XPATH_MAXLEN];
	char q = strchr(value, '\'') ? '"' : '\'';

	snprintfrr(buf, sizeof(buf), "[%s=%c%s%c]", key, q, value, q);
	strlcat(xpath, buf, size);
}

LY_ERR mdcli_find(const struct lyd_node *tree, const char *xpath, struct lyd_node **node)
{
	struct ly_set *set = NULL;
	LY_ERR err;

	*node = NULL;
	if (!tree)
		return LY_SUCCESS;
	/* not lyd_find_path(): it returns the parent of a node that is not
	 * there, and logs an error for a leaf-list without a value
	 */
	err = lyd_find_xpath(tree, xpath, &set);
	if (!err && set->count)
		*node = set->dnodes[0];
	ly_set_free(set, NULL);
	return err;
}

/*
 * The schema
 */

static void each_in(const struct lysc_node *first, enum mdcli_region region, mdcli_child_fn fn,
		    void *arg)
{
	const struct lysc_node *c;

	LY_LIST_FOR (first, c) {
		if (c->nodetype & (LYS_CHOICE | LYS_CASE)) {
			each_in(lysc_node_child(c), region, fn, arg);
			continue;
		}
		if (!(c->nodetype & (LYS_CONTAINER | LYS_LIST | LYS_LEAF | LYS_LEAFLIST)))
			continue;
		if (region == MDCLI_CONFIGURE && !(c->flags & LYS_CONFIG_W))
			continue;
		fn(c, arg);
	}
}

struct md_root_arg {
	mdcli_child_fn fn;
	void *arg;
};

static void md_root_fn(const struct lysc_node *c, void *arg)
{
	struct md_root_arg *ra = arg;

	if (yang_snode_engine(c) == CLI_ENGINE_MD)
		ra->fn(c, ra->arg);
}

/* The children of parent, NULL for the top of a region: the model-driven
 * roots in /configure, the roots of every implemented module in /state.
 */
void mdcli_each_child(const struct lysc_node *parent, enum mdcli_region region, mdcli_child_fn fn,
		      void *arg)
{
	struct md_root_arg ra = { .fn = fn, .arg = arg };
	const struct lys_module *module;
	uint32_t idx = 0;

	if (parent) {
		each_in(lysc_node_child(parent), region, fn, arg);
		return;
	}
	while ((module = ly_ctx_get_module_iter(ly_native_ctx, &idx))) {
		if (!module->implemented || !module->compiled)
			continue;
		if (region == MDCLI_CONFIGURE)
			each_in(module->compiled->data, region, md_root_fn, &ra);
		else
			each_in(module->compiled->data, region, fn, arg);
	}
}

/*
 * Names. A child is named by its name or by module:name, the module that
 * defines it. Where several children of one parent carry a name (an augment
 * adds a node of a name the parent has, two modules have a top-level node of
 * one name), the bare name is ambiguous: module:name reaches each of them,
 * and output names them so. The identities a leaf takes follow the same
 * rule.
 */

struct find_arg {
	const char *module; /* NULL for a bare name */
	size_t module_len;
	const char *name;
	const struct lysc_node *found;
	unsigned int count;
	struct vty *vty; /* lists the matches when set */
};

static bool module_is(const struct lys_module *module, const char *name, size_t len)
{
	return strlen(module->name) == len && !strncmp(module->name, name, len);
}

static void find_fn(const struct lysc_node *c, void *arg)
{
	struct find_arg *fa = arg;

	if (strcmp(c->name, fa->name))
		return;
	if (fa->module && !module_is(c->module, fa->module, fa->module_len))
		return;
	if (fa->vty)
		vty_out(fa->vty, " %s:%s", c->module->name, c->name);
	if (!fa->found)
		fa->found = c;
	fa->count++;
}

/* The child word names, NULL for none. *count tells how many children the
 * word fits, more than one only for a bare name.
 */
static const struct lysc_node *find_child(const struct lysc_node *parent, enum mdcli_region region,
					  const char *word, unsigned int *count)
{
	const char *colon = strchr(word, ':');
	struct find_arg fa = { .name = word };

	if (colon) {
		fa.module = word;
		fa.module_len = colon - word;
		fa.name = colon + 1;
	}
	mdcli_each_child(parent, region, find_fn, &fa);
	*count = fa.count;
	return fa.found;
}

static void out_ambiguous(struct vty *vty, const struct lysc_node *parent,
			  enum mdcli_region region, const char *name)
{
	struct find_arg fa = { .name = name, .vty = vty };

	vty_out(vty, "%% %s is ambiguous here, name one of:", name);
	mdcli_each_child(parent, region, find_fn, &fa);
	vty_out(vty, "\n");
}

struct vty *mdcli_vty_discard_new(void)
{
	struct vty *vty = vty_new();

	vty->type = VTY_FILE;
	vty->wfd = -1;
	/* never flushed while it is used: what it holds is dropped at the close */
	vty->vty_buf_threshold = SIZE_MAX;
	return vty;
}

void mdcli_vty_discard_close(struct vty *vty)
{
	buffer_reset(vty->obuf);
	vty_close(vty);
}

const char *mdcli_name(const struct lysc_node *snode, enum mdcli_region region, char *buf,
		       size_t size)
{
	struct find_arg fa = { .name = snode->name };

	mdcli_each_child(lysc_data_parent(snode), region, find_fn, &fa);
	if (fa.count < 2)
		return snode->name;
	snprintfrr(buf, size, "%s:%s", snode->module->name, snode->name);
	return buf;
}

/* The type of a leaf or leaf-list, that of the target for a leafref. */
static const struct lysc_type *leaf_type(const struct lysc_node *snode)
{
	const struct lysc_type *type;

	if (!(snode->nodetype & (LYS_LEAF | LYS_LEAFLIST)))
		return NULL;
	type = ((const struct lysc_node_leaf *)snode)->type;
	if (type->basetype == LY_TYPE_LEAFREF)
		type = ((const struct lysc_type_leafref *)type)->realtype;
	return type;
}

static void idents_add(const struct lysc_ident ***set, struct lysc_ident *const *idents)
{
	LYA_COUNT_T k;

	for (k = 0; k < LYA_COUNT(idents); k++) {
		const struct lysc_ident *id = idents[k];
		bool seen = false;

		for (uint32_t j = 0; j < darr_len(*set) && !seen; j++)
			seen = (*set)[j] == id;
		if (seen)
			continue;
		/* a value names an identity of an implemented module only */
		if (id->module->implemented)
			*darr_append(*set) = id;
		idents_add(set, id->derived);
	}
}

/* The identities a leaf of snode takes (a darr), NULL for a type that is
 * no identityref.
 */
static const struct lysc_ident **leaf_idents(const struct lysc_node *snode)
{
	const struct lysc_type *type = leaf_type(snode);
	const struct lysc_type_identityref *it;
	const struct lysc_ident **set = NULL;
	LYA_COUNT_T k;

	if (!type || type->basetype != LY_TYPE_IDENT)
		return NULL;
	it = (const struct lysc_type_identityref *)type;
	for (k = 0; k < LYA_COUNT(it->bases); k++)
		idents_add(&set, it->bases[k]->derived);
	return set;
}

/* The identities of set word names: module:name or a bare name. With vty
 * set, each is listed as module:name.
 */
static const struct lysc_ident *idents_find(const struct lysc_ident **set, const char *word,
					    unsigned int *count, struct vty *vty)
{
	const char *colon = strchr(word, ':');
	const char *name = colon ? colon + 1 : word;
	const struct lysc_ident *found = NULL;

	*count = 0;
	for (uint32_t k = 0; k < darr_len(set); k++) {
		if (strcmp(set[k]->name, name))
			continue;
		if (colon && !module_is(set[k]->module, word, colon - word))
			continue;
		if (vty)
			vty_out(vty, " %s:%s", set[k]->module->name, set[k]->name);
		if (!found)
			found = set[k];
		(*count)++;
	}
	return found;
}

bool mdcli_value_in(struct vty *vty, const struct lysc_node *snode, const char *word, char *buf,
		    size_t size, const char **value)
{
	const struct lysc_ident **set = leaf_idents(snode);
	const struct lysc_ident *id;
	unsigned int count;

	*value = word;
	/* a leaf is set by its path and a value beside it */
	if (!set)
		return !(lysc_is_key(snode) || snode->nodetype == LYS_LEAFLIST) ||
		       mdcli_value_in_path(vty, snode, word);
	id = idents_find(set, word, &count, NULL);
	if (count == 1) {
		snprintfrr(buf, size, "%s:%s", id->module->name, id->name);
		*value = buf;
	} else if (count > 1) {
		vty_out(vty, "%% %s is ambiguous for %s, name one of:", word, snode->name);
		idents_find(set, word, &count, vty);
		vty_out(vty, "\n");
	} else {
		vty_out(vty, "%% %s is no value of %s\n", word, snode->name);
	}
	darr_free(set);
	return count == 1;
}

const char *mdcli_value_out(const struct lysc_node *snode, const char *value)
{
	const struct lysc_ident **set = leaf_idents(snode);
	const char *colon = strchr(value, ':');
	unsigned int count = 0;

	if (set && colon)
		idents_find(set, colon + 1, &count, NULL);
	darr_free(set);
	return count == 1 ? colon + 1 : value;
}

/* Whether w names an entry of the list snode as one word, and not by its first key. */
static bool is_compact(const struct lysc_node *snode, const struct mdcli_word *w)
{
	struct mdcli_form form;

	return snode->nodetype == LYS_LIST && mdcli_form_at(snode, 0, &form) && strchr(w->s, ':');
}

size_t mdcli_instance_words(const struct lysc_node *snode, const struct mdcli_word *w, int n)
{
	const struct lysc_node *c;
	size_t keys = 0;

	if (snode->nodetype == LYS_LEAFLIST || (n > 0 && is_compact(snode, w)))
		return 1;
	LY_LIST_FOR (lysc_node_child(snode), c)
		if (lysc_is_key(c))
			keys++;
	return keys;
}

/* The forms of the words that at takes, as in "A, B or C". */
static void out_forms(struct vty *vty, const struct lysc_node *at)
{
	char text[MDCLI_FORM_LEN];
	struct mdcli_form form, next;

	for (unsigned int k = 0; mdcli_form_at(at, k, &form); k++) {
		mdcli_form_text(&form, text, sizeof(text));
		if (k)
			vty_out(vty, "%s", mdcli_form_at(at, k + 1, &next) ? ", " : " or ");
		vty_out(vty, "%s", text);
	}
	vty_out(vty, "\n");
}

static void out_no_value(struct vty *vty, const struct lysc_node *at, const char *word)
{
	vty_out(vty, "%% %s is no value of %s, it takes ", word, at->name);
	out_forms(vty, at);
}

/* The value that the entry of the list snode with these key values is. */
static bool entry_value(const struct lysc_node *snode, const char *const *vals,
			struct mdcli_value *value)
{
	const struct lysc_node *k;

	if (snode->nodetype != LYS_LIST || !mdcli_form_at(snode, 0, &value->form))
		return false;
	for (int i = 0; i < value->form.n; i++) {
		const char *part = "*";

		if (value->form.leaf[i]) {
			const char *const *v = vals;

			LY_LIST_FOR (lysc_node_child(snode), k) {
				if (k == value->form.leaf[i])
					break;
				v++;
			}
			part = *v;
		}
		if (strlcpy(value->part[i], part, MDCLI_PART_LEN) >= MDCLI_PART_LEN)
			return false;
	}
	return true;
}

void mdcli_add_entry(char *out, size_t size, const struct lysc_node *snode,
		     enum mdcli_region region, const char *const *vals, bool named)
{
	const struct lysc_node *parent = lysc_data_parent(snode), *k;
	char word[MDCLI_VALUE_LEN], buf[256];
	struct mdcli_value value;
	bool compact = entry_value(snode, vals, &value);

	/* a word of the container that names the list stands for list and entry */
	if (compact && parent && mdcli_word_print(parent, &value, word, sizeof(word))) {
		strlcat(out, word, size);
		return;
	}
	if (named) {
		strlcat(out, mdcli_name(snode, region, buf, sizeof(buf)), size);
		strlcat(out, " ", size);
	}
	if (compact && mdcli_word_print(snode, &value, word, sizeof(word))) {
		strlcat(out, word, size);
		return;
	}
	if (snode->nodetype == LYS_LEAFLIST) {
		mdcli_add_value(out, size, mdcli_value_out(snode, vals[0]), false);
		return;
	}
	LY_LIST_FOR (lysc_node_child(snode), k) {
		if (!lysc_is_key(k))
			break;
		if (k != lysc_node_child(snode))
			strlcat(out, " ", size);
		mdcli_add_value(out, size, mdcli_value_out(k, *vals++), !mdcli_is_numeric(k));
	}
}

static bool candidate_has(const char *xpath)
{
	struct nb_config *candidate = mdcli_candidate();

	return candidate->dnode && yang_dnode_exists(candidate->dnode, xpath);
}

static void add_change(struct nb_cfg_change **changes, const char *xpath, enum nb_operation op,
		       const char *value)
{
	struct nb_cfg_change *change = darr_append(*changes);

	strlcpy(change->xpath, xpath, sizeof(change->xpath));
	change->operation = op;
	change->value = value;
}

static enum mdcli_walk refuse_edit(struct mdcli_session *s)
{
	if (s->mode == MDCLI_MODE_READ_ONLY)
		vty_out(s->vty, "%% The read-only mode cannot change the configuration\n");
	else
		vty_out(s->vty, "%% Not in a configuration mode, nothing can be changed\n");
	return MDCLI_WALK_ERR;
}

/* A container or list entry the candidate may have to create. */
static enum mdcli_walk walk_create(struct mdcli_session *s, struct mdcli_pos *pos,
				   const struct lysc_node *snode, struct nb_cfg_change **changes)
{
	if (!changes || pos->region != MDCLI_CONFIGURE)
		return MDCLI_WALK_END;
	if (snode->nodetype == LYS_CONTAINER && !(snode->flags & LYS_PRESENCE))
		return MDCLI_WALK_END;
	if (candidate_has(pos->xpath))
		return MDCLI_WALK_END;
	if (!mdcli_writable(s))
		return refuse_edit(s);
	/* mgmt_owner admits it with the line's other changes (apply_changes()) */
	add_change(changes, pos->xpath, NB_OP_CREATE, NULL);
	return MDCLI_WALK_END;
}

static enum mdcli_walk walk_region(struct mdcli_session *s, struct mdcli_pos *pos,
				   const struct mdcli_word *w)
{
	if (mdcli_word_is(w, "configure"))
		mdcli_pos_region(pos, MDCLI_CONFIGURE);
	else if (mdcli_word_is(w, "state"))
		mdcli_pos_region(pos, MDCLI_STATE);
	else if (mdcli_word_is(w, "show"))
		mdcli_pos_region(pos, MDCLI_SHOW);
	else
		return MDCLI_WALK_STOP;
	return MDCLI_WALK_END;
}

/*
 * The entry of the list value->form.snode that value is: its predicates and
 * its text. False with a message: no path can name it.
 */
static bool add_value_entry(struct vty *vty, const struct mdcli_value *value,
			    enum mdcli_region region, char *xpath, size_t xpath_size, char *disp,
			    size_t disp_size)
{
	const struct lysc_node *k;
	const char *vals[MDCLI_PARTS];
	int n = 0;

	LY_LIST_FOR (lysc_node_child(value->form.snode), k) {
		if (!lysc_is_key(k))
			break;
		for (int i = 0; i < value->form.n; i++)
			if (value->form.leaf[i] == k)
				vals[n] = value->part[i];
		if (!mdcli_value_in_path(vty, k, vals[n]))
			return false;
		mdcli_add_predicate(xpath, xpath_size, k->name, vals[n++]);
	}
	mdcli_add_entry(disp, disp_size, value->form.snode, region, vals, true);
	return true;
}

bool mdcli_add_instance(struct vty *vty, const struct lysc_node *snode, enum mdcli_region region,
			const struct mdcli_word *w, char *xpath, size_t xpath_size, char *disp,
			size_t disp_size)
{
	const char **vals = NULL, *text;
	struct mdcli_value value;
	const struct lysc_node *k;
	char buf[XPATH_MAXLEN];
	bool ok = true;

	if (is_compact(snode, w)) {
		if (!mdcli_word_parse(snode, w->s, &value)) {
			out_no_value(vty, snode, w->s);
			return false;
		}
		return add_value_entry(vty, &value, region, xpath, xpath_size, disp, disp_size);
	}
	if (snode->nodetype == LYS_LEAFLIST) {
		if (!mdcli_value_in(vty, snode, w->s, buf, sizeof(buf), &text))
			return false;
		mdcli_add_predicate(xpath, xpath_size, ".", text);
		mdcli_add_entry(disp, disp_size, snode, region, &text, true);
		return true;
	}
	LY_LIST_FOR (lysc_node_child(snode), k) {
		if (!lysc_is_key(k))
			continue;
		ok = mdcli_value_in(vty, k, w->s, buf, sizeof(buf), &text);
		if (!ok)
			break;
		mdcli_add_predicate(xpath, xpath_size, k->name, text);
		/* the text shows an identity by its name, from the word as well */
		*darr_append(vals) = w->s;
		w++;
	}
	if (ok)
		mdcli_add_entry(disp, disp_size, snode, region, vals, true);
	darr_free(vals);
	return ok;
}

static enum mdcli_walk walk_list(struct mdcli_session *s, struct mdcli_pos *pos,
				 const struct lysc_node *snode, struct mdcli_word *w, int n,
				 int *i, enum mdcli_walk_select select)
{
	size_t nkeys = mdcli_instance_words(snode, w + *i, n - *i);
	bool every = select == MDCLI_SELECT_LIST && *i == n;
	struct mdcli_form form;
	char name[256];

	if (*i + (int)nkeys > n && !every) {
		if (!mdcli_form_at(snode, 0, &form)) {
			vty_out(s->vty, "%% %s needs %zu key value%s\n", snode->name, nkeys,
				nkeys == 1 ? "" : "s");
		} else if (*i < n) {
			out_no_value(s->vty, snode, w[*i].s);
		} else {
			vty_out(s->vty, "%% %s needs a value: ", snode->name);
			out_forms(s->vty, snode);
		}
		return MDCLI_WALK_ERR;
	}
	add_xpath_node(pos->xpath, sizeof(pos->xpath), snode);
	strlcat(pos->disp, " ", sizeof(pos->disp));
	if (every) {
		strlcat(pos->disp, mdcli_name(snode, pos->region, name, sizeof(name)),
			sizeof(pos->disp));
		pos->select = true;
		return MDCLI_WALK_SELECT;
	}
	if (!mdcli_add_instance(s->vty, snode, pos->region, &w[*i], pos->xpath, sizeof(pos->xpath),
				pos->disp, sizeof(pos->disp)))
		return MDCLI_WALK_ERR;
	*i += nkeys;
	return MDCLI_WALK_END;
}

/* A value of the leaf: an identity in its module:name form. */
static bool leaf_value(struct mdcli_session *s, struct mdcli_leaf *leaf, const char *word)
{
	char buf[XPATH_MAXLEN];
	const char *value;
	size_t len;

	if (leaf->nvals >= MDCLI_WORDS) {
		vty_out(s->vty, "%% Too many values for %s\n", leaf->snode->name);
		return false;
	}
	if (!mdcli_value_in(s->vty, leaf->snode, word, buf, sizeof(buf), &value))
		return false;
	if (value != word) {
		len = strlen(value) + 1;
		if (leaf->valbuf_len + len > sizeof(leaf->valbuf)) {
			vty_out(s->vty, "%% Too many values for %s\n", leaf->snode->name);
			return false;
		}
		memcpy(leaf->valbuf + leaf->valbuf_len, value, len);
		value = leaf->valbuf + leaf->valbuf_len;
		leaf->valbuf_len += len;
	}
	leaf->vals[leaf->nvals++] = value;
	return true;
}

static enum mdcli_walk walk_leaf(struct mdcli_session *s, struct mdcli_pos *pos,
				 const struct lysc_node *snode, struct mdcli_word *w, int n,
				 int *i, struct mdcli_leaf *leaf)
{
	leaf->snode = snode;
	strlcpy(leaf->xpath, pos->xpath, sizeof(leaf->xpath));
	add_xpath_node(leaf->xpath, sizeof(leaf->xpath), snode);
	leaf->nvals = 0;
	leaf->valbuf_len = 0;
	leaf->bracketed = false;
	if (mdcli_leaf_is_empty(snode))
		return MDCLI_WALK_LEAF;
	if (*i < n && mdcli_word_is(&w[*i], "[")) {
		leaf->bracketed = true;
		for ((*i)++; *i < n && !mdcli_word_is(&w[*i], "]"); (*i)++)
			if (!leaf_value(s, leaf, w[*i].s))
				return MDCLI_WALK_ERR;
		if (*i >= n) {
			vty_out(s->vty, "%% A ] is missing\n");
			return MDCLI_WALK_ERR;
		}
		(*i)++;
	} else if (*i < n) {
		if (!leaf_value(s, leaf, w[*i].s))
			return MDCLI_WALK_ERR;
		(*i)++;
	}
	return MDCLI_WALK_LEAF;
}

/* No name begins like the word of a value: with a digit or a star. */
static bool is_no_name(const struct mdcli_word *w)
{
	return w->quoted || !(isalpha((unsigned char)w->s[0]) || w->s[0] == '_');
}

/*
 * A word at a container that takes the words of its value: an entry of one
 * of its lists, where the walk goes on, or all of its leafs at once, which
 * leaf then has.
 */
static enum mdcli_walk walk_word(struct mdcli_session *s, struct mdcli_pos *pos,
				 const struct mdcli_word *w, struct mdcli_leaf *leaf,
				 struct nb_cfg_change **changes)
{
	const struct lysc_node *at = mdcli_pos_snode(pos);
	struct mdcli_form form;

	if (!at || at->nodetype != LYS_CONTAINER || !mdcli_form_at(at, 0, &form) || !is_no_name(w))
		return MDCLI_WALK_STOP;
	if (!mdcli_word_parse(at, w->s, &leaf->value)) {
		out_no_value(s->vty, at, w->s);
		return MDCLI_WALK_ERR;
	}
	if (leaf->value.form.snode->nodetype != LYS_LIST) {
		leaf->snode = at;
		strlcpy(leaf->xpath, pos->xpath, sizeof(leaf->xpath));
		leaf->vals[0] = w->s;
		leaf->nvals = 1;
		leaf->bracketed = false;
		return MDCLI_WALK_LEAF;
	}
	add_xpath_node(pos->xpath, sizeof(pos->xpath), leaf->value.form.snode);
	strlcat(pos->disp, " ", sizeof(pos->disp));
	if (!add_value_entry(s->vty, &leaf->value, pos->region, pos->xpath, sizeof(pos->xpath),
			     pos->disp, sizeof(pos->disp)))
		return MDCLI_WALK_ERR;
	pos_push(pos, leaf->value.form.snode);
	return walk_create(s, pos, leaf->value.form.snode, changes);
}

void mdcli_value_changes(const struct mdcli_leaf *leaf, struct nb_cfg_change **changes)
{
	const struct mdcli_form *form = &leaf->value.form;
	char xpath[XPATH_MAXLEN], part[XPATH_MAXLEN];

	strlcpy(xpath, leaf->xpath, sizeof(xpath));
	if (form->snode != leaf->snode)
		add_xpath_node(xpath, sizeof(xpath), form->snode);
	for (int i = 0; i < form->n; i++) {
		if (!form->leaf[i])
			continue;
		strlcpy(part, xpath, sizeof(part));
		add_xpath_node(part, sizeof(part), form->leaf[i]);
		add_change(changes, part, NB_OP_MODIFY, leaf->value.part[i]);
	}
}

enum mdcli_walk mdcli_walk(struct mdcli_session *s, struct mdcli_pos *pos, struct mdcli_word *w,
			   int n, int *i, struct mdcli_leaf *leaf, struct nb_cfg_change **changes,
			   enum mdcli_walk_select select)
{
	const struct lysc_node *snode;
	unsigned int count;
	enum mdcli_walk r;
	char name[256];

	while (*i < n) {
		if (pos->region == MDCLI_ROOT) {
			r = walk_region(s, pos, &w[*i]);
			if (r != MDCLI_WALK_END)
				return r;
			(*i)++;
			continue;
		}
		if (pos->region == MDCLI_SHOW) {
			/* the words of a show command: vtysh checked them */
			mdcli_pos_add_word(pos, w[(*i)++].s);
			continue;
		}
		if (pos->depth >= MDCLI_DEPTH - 1) {
			vty_out(s->vty, "%% The path is too deep\n");
			return MDCLI_WALK_ERR;
		}
		snode = w[*i].quoted
				? NULL
				: find_child(mdcli_pos_snode(pos), pos->region, w[*i].s, &count);
		if (!snode) {
			r = walk_word(s, pos, &w[*i], leaf, changes);
			if (r == MDCLI_WALK_STOP || r == MDCLI_WALK_ERR)
				return r;
			(*i)++;
			if (r == MDCLI_WALK_LEAF)
				return r;
			continue;
		}
		if (count > 1) {
			out_ambiguous(s->vty, mdcli_pos_snode(pos), pos->region, w[*i].s);
			return MDCLI_WALK_ERR;
		}
		(*i)++;

		switch (snode->nodetype) {
		case LYS_CONTAINER:
			add_xpath_node(pos->xpath, sizeof(pos->xpath), snode);
			strlcat(pos->disp, " ", sizeof(pos->disp));
			strlcat(pos->disp, mdcli_name(snode, pos->region, name, sizeof(name)),
				sizeof(pos->disp));
			r = MDCLI_WALK_END;
			break;
		case LYS_LIST:
			r = walk_list(s, pos, snode, w, n, i, select);
			if (r != MDCLI_WALK_END && r != MDCLI_WALK_SELECT)
				return r;
			break;
		case LYS_LEAF:
		case LYS_LEAFLIST:
			return walk_leaf(s, pos, snode, w, n, i, leaf);
		default:
			return MDCLI_WALK_STOP;
		}
		/* the level starts where the parent ended */
		pos->depth++;
		pos->lv[pos->depth].snode = snode;
		pos->lv[pos->depth].xpath_len = strlen(pos->xpath);
		pos->lv[pos->depth].disp_len = strlen(pos->disp);
		/* a selection is a read: nothing to create */
		if (r == MDCLI_WALK_SELECT)
			return r;
		r = walk_create(s, pos, snode, changes);
		if (r != MDCLI_WALK_END)
			return r;
	}
	return MDCLI_WALK_END;
}

/*
 * Completion and help: one line per candidate, "word<TAB>help"
 */

/* The first sentence of a description, on one line. */
static void out_first_sentence(struct vty *vty, const char *dsc)
{
	bool space = false;
	size_t n = 0;

	if (!dsc)
		return;
	for (const char *p = dsc; *p && n < 100; p++) {
		if (isspace((unsigned char)*p)) {
			space = true;
			continue;
		}
		if (space && n) {
			vty_out(vty, " ");
			n++;
		}
		space = false;
		vty_out(vty, "%c", *p);
		n++;
		if (*p == '.' && (!p[1] || isspace((unsigned char)p[1])))
			break;
	}
}

struct names_arg {
	struct vty *vty;
	const char *prefix;
	enum mdcli_region region;
};

/*
 * The word completion offers for a name that is name where unique and
 * module:name always (short): a prefix the user qualified, one with a
 * colon, is completed in the qualified form.
 */
static const char *completion_word(const char *prefix, const char *module, const char *name,
				   const char *short_form, char *buf, size_t size)
{
	if (!strchr(prefix, ':'))
		return short_form;
	snprintfrr(buf, size, "%s:%s", module, name);
	return buf;
}

static void names_fn(const struct lysc_node *c, void *arg)
{
	struct names_arg *na = arg;
	char buf[256], qualified[256];
	const char *name = completion_word(na->prefix, c->module->name, c->name,
					   mdcli_name(c, na->region, buf, sizeof(buf)), qualified,
					   sizeof(qualified));

	if (strncmp(name, na->prefix, strlen(na->prefix)))
		return;
	vty_out(na->vty, "%s\t", name);
	out_first_sentence(na->vty, c->dsc);
	vty_out(na->vty, "\n");
}

static void out_words(struct vty *vty, const char *const *words, const char *help,
		      const char *prefix)
{
	for (; *words; words++)
		if (!strncmp(*words, prefix, strlen(prefix)))
			vty_out(vty, "%s\t%s\n", *words, help);
}

/* A leaf whose values completion can list: a boolean, an enumeration or
 * an identityref.
 */
static bool value_set_closed(const struct lysc_node *snode)
{
	const struct lysc_type *type = leaf_type(snode);

	return type && (type->basetype == LY_TYPE_BOOL || type->basetype == LY_TYPE_ENUM ||
			type->basetype == LY_TYPE_IDENT);
}

static void complete_value(struct vty *vty, const struct lysc_node *snode, const char *prefix)
{
	const struct lysc_type *type = leaf_type(snode);
	static const char *const bools[] = { "true", "false", NULL };
	const struct lysc_type_enum *et;
	const struct lysc_ident **set;
	LYA_COUNT_T k;

	if (!type)
		return;
	if (type->basetype == LY_TYPE_BOOL) {
		out_words(vty, bools, "", prefix);
		return;
	}
	if (type->basetype == LY_TYPE_IDENT) {
		set = leaf_idents(snode);
		for (uint32_t j = 0; j < darr_len(set); j++) {
			char canon[XPATH_MAXLEN];
			const char *word;

			snprintfrr(canon, sizeof(canon), "%s:%s", set[j]->module->name,
				   set[j]->name);
			word = strchr(prefix, ':') ? canon : mdcli_value_out(snode, canon);
			if (strncmp(word, prefix, strlen(prefix)))
				continue;
			vty_out(vty, "%s\t", word);
			out_first_sentence(vty, set[j]->dsc);
			vty_out(vty, "\n");
		}
		darr_free(set);
		return;
	}
	if (type->basetype != LY_TYPE_ENUM)
		return;
	et = (const struct lysc_type_enum *)type;
	for (k = 0; k < LYA_COUNT(et->enums); k++)
		if (!strncmp(et->enums[k].name, prefix, strlen(prefix))) {
			vty_out(vty, "%s\t", et->enums[k].name);
			out_first_sentence(vty, et->enums[k].dsc);
			vty_out(vty, "\n");
		}
}

/*
 * The entries the candidate has at xpath, a list, by their word at at (the
 * list or the container that names it) or their first key value, or the
 * values when it is a leaf-list. Not a value that only the schema gives: no
 * command finds it there.
 */
static void complete_instances(struct vty *vty, const char *xpath, const struct lysc_node *at,
			       const char *prefix)
{
	struct nb_config *candidate = mdcli_candidate();
	struct ly_set *set = NULL;
	const struct lyd_node *key;
	const char *value;

	if (!candidate->dnode || lyd_find_xpath(candidate->dnode, xpath, &set))
		return;
	for (uint32_t k = 0; k < set->count; k++) {
		char word[XPATH_MAXLEN] = "";
		struct mdcli_value whole;

		key = set->dnodes[k];
		if (CHECK_FLAG(key->flags, LYD_DEFAULT))
			continue;
		if (mdcli_value_get(key, &whole) &&
		    mdcli_word_print(at, &whole, word, sizeof(word))) {
			/* the name of a type and a word are two words */
			if (!strchr(word, ' ') && !strncmp(word, prefix, strlen(prefix)))
				vty_out(vty, "%s\tan entry of %s\n", word, at->name);
			continue;
		}
		if (key->schema->nodetype == LYS_LIST)
			key = lyd_child(key);
		if (!key || (key->schema->nodetype == LYS_LEAF && !lysc_is_key(key->schema)))
			continue;
		value = mdcli_value_out(key->schema, lyd_get_value(key));
		if (strncmp(value, prefix, strlen(prefix)))
			continue;
		mdcli_add_value(word, sizeof(word), value, false);
		vty_out(vty, "%s\tan entry of %s\n", word, at->name);
	}
	ly_set_free(set, NULL);
}

/*
 * The words that at, with its path xpath, takes: a hint for each form that
 * prefix can still become, and the entries the candidate has. A hint is a
 * line that begins with a tab: it is shown and never typed.
 */
static void complete_words(struct vty *vty, const char *xpath, const struct lysc_node *at,
			   const char *prefix)
{
	char text[MDCLI_FORM_LEN], list[XPATH_MAXLEN];
	struct mdcli_form form;

	for (unsigned int k = 0; mdcli_form_at(at, k, &form); k++) {
		if (!mdcli_form_begins(&form, prefix))
			continue;
		mdcli_form_text(&form, text, sizeof(text));
		vty_out(vty, "\t%s\t", text);
		out_first_sentence(vty, form.snode->dsc);
		vty_out(vty, "\n");
	}
	for (unsigned int k = 0; mdcli_form_at(at, k, &form); k++) {
		if (form.snode->nodetype != LYS_LIST)
			continue;
		strlcpy(list, xpath, sizeof(list));
		if (form.snode != at)
			add_xpath_node(list, sizeof(list), form.snode);
		complete_instances(vty, list, at, prefix);
	}
}

/* What names an entry of the list below pos: its words, or the keys the candidate has. */
static void complete_keys(struct vty *vty, const struct mdcli_pos *pos,
			  const struct lysc_node *list, const char *prefix)
{
	char xpath[XPATH_MAXLEN];
	struct mdcli_form form;

	strlcpy(xpath, pos->xpath, sizeof(xpath));
	add_xpath_node(xpath, sizeof(xpath), list);
	if (mdcli_form_at(list, 0, &form))
		complete_words(vty, xpath, list, prefix);
	else
		complete_instances(vty, xpath, list, prefix);
}

const struct lysc_node *mdcli_ordered_target(enum mdcli_walk walk, const struct mdcli_pos *pos,
					     const struct mdcli_leaf *leaf, char *list, size_t size)
{
	const struct lysc_node *snode;

	list[0] = '\0';
	if (pos->region != MDCLI_CONFIGURE)
		return NULL;
	if (walk == MDCLI_WALK_LEAF) {
		if (leaf->snode->nodetype != LYS_LEAFLIST || !lysc_is_userordered(leaf->snode))
			return NULL;
		strlcpy(list, leaf->xpath, size);
		return leaf->snode;
	}
	if (walk != MDCLI_WALK_END && walk != MDCLI_WALK_STOP)
		return NULL;
	snode = mdcli_pos_snode(pos);
	if (!snode || snode->nodetype != LYS_LIST || !lysc_is_userordered(snode))
		return NULL;
	/* the level above ends where the path of its node does */
	strlcpy(list, pos->xpath, MIN(size, pos->lv[pos->depth - 1].xpath_len + 1));
	add_xpath_node(list, size, snode);
	return snode;
}

static const char *const insert_places[] = { "first", "last", "before", "after", NULL };

/* The words behind the entry of an insert: a place, then the entry it is counted from. */
static void complete_insert(struct vty *vty, const struct lysc_node *snode, const char *list,
			    const struct mdcli_word *w, int n, const char *prefix)
{
	if (!n)
		out_words(vty, insert_places, "place", prefix);
	else if (n == 1 && (mdcli_word_is(&w[0], "before") || mdcli_word_is(&w[0], "after")))
		complete_instances(vty, list, snode, prefix);
}

static const char *const commands_root[] = {
	"edit-config", "configure", "info", "exit", "pwd", NULL,
};
static const char *const commands_edit[] = {
	"info", "compare",  "validate", "commit", "discard", "delete", "insert",      "edit",
	"load", "rollback", "exit",	"back",	  "top",     "pwd",    "quit-config", NULL,
};
static const char *const modes[] = { "exclusive", "global", "read-only", "private", NULL };
static const char *const info_words[] = { "flat",    "full-context", "json",	 "xml", "detail",
					  "running", "candidate",    "intended", NULL };
static const char *const compare_words[] = { "flat", "full-context", "summary", NULL };

static bool is_info_word(const struct mdcli_word *w)
{
	for (const char *const *p = info_words; *p; p++)
		if (mdcli_word_is(w, *p))
			return true;
	return false;
}

void mdcli_complete(struct mdcli_session *s, char *line)
{
	struct vty *vty = s->vty;
	struct mdcli_word wbuf[MDCLI_WORDS], *w = wbuf;
	char *buf = XMALLOC(MTYPE_TMP, strlen(line) * 2 + 2);
	size_t len = strlen(line);
	bool partial = len && !isspace((unsigned char)line[len - 1]);
	const char *prefix = "";
	struct mdcli_leaf leaf;
	struct mdcli_pos pos;
	struct vty *quiet;
	const struct lysc_node *target = NULL;
	char list_xpath[XPATH_MAXLEN];
	bool first_word, insert = false;
	enum mdcli_walk r;
	int n, i = 0;

	n = mdcli_tokenize(line, buf, w, MDCLI_WORDS);
	if (n < 0) {
		XFREE(MTYPE_TMP, buf);
		return;
	}
	if (partial && n)
		prefix = w[--n].s;
	first_word = n == 0;

	if (n && !w[0].quoted &&
	    (!strcmp(w[0].s, "edit-config") || !strcmp(w[0].s, "configure")) && n == 1) {
		out_words(vty, modes, "configuration mode", prefix);
		XFREE(MTYPE_TMP, buf);
		return;
	}
	if (n && mdcli_word_is(&w[0], "compare")) {
		if (n == 1)
			out_words(vty, compare_words, "format", prefix);
		XFREE(MTYPE_TMP, buf);
		return;
	}
	if (n && (mdcli_word_is(&w[0], "info") || mdcli_word_is(&w[0], "delete") ||
		  mdcli_word_is(&w[0], "discard") || mdcli_word_is(&w[0], "insert"))) {
		bool info = mdcli_word_is(&w[0], "info");

		insert = mdcli_word_is(&w[0], "insert");
		w++;
		n--;
		while (info && n && is_info_word(&w[0])) {
			w++;
			n--;
		}
		if (info && !n && prefix[0] != '/')
			out_words(vty, info_words, "format or datastore", prefix);
		first_word = false;
	}

	if (n && !w[0].quoted && w[0].s[0] == '/') {
		w[0].s++;
		mdcli_pos_root(&pos);
		if (!*w[0].s) {
			w++;
			n--;
		}
	} else if (!n && prefix[0] == '/') {
		prefix++;
		mdcli_pos_root(&pos);
	} else {
		pos = s->pos;
	}

	/* the messages of the walk are no candidates: they go nowhere */
	quiet = mdcli_vty_discard_new();
	s->vty = quiet;
	/* a list without its key values stops the walk: its keys are offered */
	r = mdcli_walk(s, &pos, w, n, &i, &leaf, NULL, MDCLI_SELECT_NONE);
	s->vty = vty;
	mdcli_vty_discard_close(quiet);
	if (insert)
		target = mdcli_ordered_target(r, &pos, &leaf, list_xpath, sizeof(list_xpath));
	if (target && (r != MDCLI_WALK_LEAF || leaf.nvals))
		complete_insert(vty, target, list_xpath, w + i, n - i, prefix);
	if (r == MDCLI_WALK_LEAF && insert && i == n) {
		/* a value the leaf-list has, not any its type allows */
		if (target && !leaf.nvals)
			complete_instances(vty, list_xpath, target, prefix);
	} else if (r == MDCLI_WALK_LEAF && i == n) {
		if (leaf.snode->nodetype & (LYS_LEAF | LYS_LEAFLIST))
			complete_value(vty, leaf.snode, prefix);
	} else if (r == MDCLI_WALK_END && i == n) {
		if (pos.region == MDCLI_ROOT) {
			static const char *const regions[] = { "configure", "state", "show", NULL };

			if (first_word)
				out_words(vty, commands_root, "", prefix);
			out_words(vty, regions + (first_word ? 1 : 0), "", prefix);
		} else if (pos.region != MDCLI_SHOW) {
			if (first_word && s->mode != MDCLI_MODE_NONE)
				out_words(vty, commands_edit, "", prefix);
			mdcli_each_child(mdcli_pos_snode(&pos), pos.region, names_fn,
					 &(struct names_arg){ .vty = vty,
							      .prefix = prefix,
							      .region = pos.region });
			/* an entry has no further words of its value */
			if (mdcli_pos_snode(&pos) &&
			    mdcli_pos_snode(&pos)->nodetype == LYS_CONTAINER)
				complete_words(vty, pos.xpath, mdcli_pos_snode(&pos), prefix);
		}
	} else if (r == MDCLI_WALK_ERR && i == n && n) {
		/* the last word is a list without its key values: offer the
		 * values a key of a closed set takes, else those the candidate
		 * has
		 */
		unsigned int count;
		const struct lysc_node *list = find_child(mdcli_pos_snode(&pos), pos.region,
							  w[n - 1].s, &count);
		const struct lysc_node *key = list ? lysc_node_child(list) : NULL;

		if (list && count == 1 && list->nodetype == LYS_LIST) {
			if (key && lysc_is_key(key) && value_set_closed(key))
				complete_value(vty, key, prefix);
			else
				complete_keys(vty, &pos, list, prefix);
		}
	}
	XFREE(MTYPE_TMP, buf);
}
