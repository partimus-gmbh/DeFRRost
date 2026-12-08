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

/* The children of parent, NULL for the top of a region: the model-driven
 * modules in /configure, every implemented module in /state.
 */
void mdcli_each_child(const struct lysc_node *parent, enum mdcli_region region, mdcli_child_fn fn,
		      void *arg)
{
	const struct lys_module *module;
	uint32_t idx = 0;

	if (parent) {
		each_in(lysc_node_child(parent), region, fn, arg);
		return;
	}
	while ((module = ly_ctx_get_module_iter(ly_native_ctx, &idx))) {
		if (!module->implemented || !module->compiled)
			continue;
		if (region == MDCLI_CONFIGURE && !yang_module_is_model_driven(module))
			continue;
		each_in(module->compiled->data, region, fn, arg);
	}
}

struct find_arg {
	const char *name;
	const struct lysc_node *found;
};

static void find_fn(const struct lysc_node *c, void *arg)
{
	struct find_arg *fa = arg;

	if (!fa->found && !strcmp(c->name, fa->name))
		fa->found = c;
}

static const struct lysc_node *find_child(const struct lysc_node *parent, enum mdcli_region region,
					  const char *name)
{
	struct find_arg fa = { .name = name };

	mdcli_each_child(parent, region, find_fn, &fa);
	return fa.found;
}

static size_t key_count(const struct lysc_node *list)
{
	const struct lysc_node *c;
	size_t n = 0;

	LY_LIST_FOR (lysc_node_child(list), c)
		if (lysc_is_key(c))
			n++;
	return n;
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
	if (!mdcli_candidate_free(s))
		return MDCLI_WALK_ERR;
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

static enum mdcli_walk walk_list(struct mdcli_session *s, struct mdcli_pos *pos,
				 const struct lysc_node *snode, struct mdcli_word *w, int n, int *i)
{
	const struct lysc_node *k;
	size_t nkeys = key_count(snode);

	if (*i + (int)nkeys > n) {
		vty_out(s->vty, "%% %s needs %zu key value%s\n", snode->name, nkeys,
			nkeys == 1 ? "" : "s");
		return MDCLI_WALK_ERR;
	}
	add_xpath_node(pos->xpath, sizeof(pos->xpath), snode);
	strlcat(pos->disp, " ", sizeof(pos->disp));
	strlcat(pos->disp, snode->name, sizeof(pos->disp));
	LY_LIST_FOR (lysc_node_child(snode), k) {
		if (!lysc_is_key(k))
			continue;
		mdcli_add_predicate(pos->xpath, sizeof(pos->xpath), k->name, w[*i].s);
		strlcat(pos->disp, " ", sizeof(pos->disp));
		mdcli_add_value(pos->disp, sizeof(pos->disp), w[*i].s, !mdcli_is_numeric(k));
		(*i)++;
	}
	return MDCLI_WALK_END;
}

static enum mdcli_walk walk_leaf(struct mdcli_session *s, struct mdcli_pos *pos,
				 const struct lysc_node *snode, struct mdcli_word *w, int n,
				 int *i, struct mdcli_leaf *leaf)
{
	leaf->snode = snode;
	strlcpy(leaf->xpath, pos->xpath, sizeof(leaf->xpath));
	add_xpath_node(leaf->xpath, sizeof(leaf->xpath), snode);
	leaf->nvals = 0;
	leaf->bracketed = false;
	if (mdcli_leaf_is_empty(snode))
		return MDCLI_WALK_LEAF;
	if (*i < n && mdcli_word_is(&w[*i], "[")) {
		leaf->bracketed = true;
		for ((*i)++; *i < n && !mdcli_word_is(&w[*i], "]"); (*i)++) {
			if (leaf->nvals >= MDCLI_WORDS)
				return MDCLI_WALK_ERR;
			leaf->vals[leaf->nvals++] = w[*i].s;
		}
		if (*i >= n) {
			vty_out(s->vty, "%% A ] is missing\n");
			return MDCLI_WALK_ERR;
		}
		(*i)++;
	} else if (*i < n) {
		leaf->vals[leaf->nvals++] = w[(*i)++].s;
	}
	return MDCLI_WALK_LEAF;
}

enum mdcli_walk mdcli_walk(struct mdcli_session *s, struct mdcli_pos *pos, struct mdcli_word *w,
			   int n, int *i, struct mdcli_leaf *leaf, struct nb_cfg_change **changes)
{
	const struct lysc_node *snode;
	enum mdcli_walk r;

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
		snode = find_child(mdcli_pos_snode(pos), pos->region, w[*i].s);
		if (!snode || w[*i].quoted)
			return MDCLI_WALK_STOP;
		(*i)++;

		switch (snode->nodetype) {
		case LYS_CONTAINER:
			add_xpath_node(pos->xpath, sizeof(pos->xpath), snode);
			strlcat(pos->disp, " ", sizeof(pos->disp));
			strlcat(pos->disp, snode->name, sizeof(pos->disp));
			break;
		case LYS_LIST:
			r = walk_list(s, pos, snode, w, n, i);
			if (r != MDCLI_WALK_END)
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
};

static void names_fn(const struct lysc_node *c, void *arg)
{
	struct names_arg *na = arg;

	if (strncmp(c->name, na->prefix, strlen(na->prefix)))
		return;
	vty_out(na->vty, "%s\t", c->name);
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

static void complete_value(struct vty *vty, const struct lysc_node *snode, const char *prefix)
{
	const struct lysc_type *type = ((const struct lysc_node_leaf *)snode)->type;
	static const char *const bools[] = { "true", "false", NULL };
	const struct lysc_type_enum *et;
	LYA_COUNT_T k;

	if (type->basetype == LY_TYPE_BOOL) {
		out_words(vty, bools, "", prefix);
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

/* The key values of the entries of the list at pos the candidate has. */
static void complete_keys(struct vty *vty, const struct mdcli_pos *pos,
			  const struct lysc_node *list, const char *prefix)
{
	struct nb_config *candidate = mdcli_candidate();
	char xpath[XPATH_MAXLEN];
	struct ly_set *set = NULL;
	const struct lyd_node *key;

	if (!candidate->dnode)
		return;
	strlcpy(xpath, pos->xpath, sizeof(xpath));
	add_xpath_node(xpath, sizeof(xpath), list);
	if (lyd_find_xpath(candidate->dnode, xpath, &set))
		return;
	for (uint32_t k = 0; k < set->count; k++) {
		char word[XPATH_MAXLEN] = "";

		key = lyd_child(set->dnodes[k]);
		if (!key || !lysc_is_key(key->schema))
			continue;
		if (strncmp(lyd_get_value(key), prefix, strlen(prefix)))
			continue;
		mdcli_add_value(word, sizeof(word), lyd_get_value(key), false);
		vty_out(vty, "%s\tan entry of %s\n", word, list->name);
	}
	ly_set_free(set, NULL);
}

static const char *const commands_root[] = {
	"edit-config", "configure", "info", "exit", "pwd", NULL,
};
static const char *const commands_edit[] = {
	"info",	    "compare", "validate", "commit", "discard", "delete",      "edit", "load",
	"rollback", "exit",    "back",	   "top",    "pwd",	"quit-config", NULL,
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
	bool first_word;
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
		  mdcli_word_is(&w[0], "discard"))) {
		bool info = mdcli_word_is(&w[0], "info");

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

	r = mdcli_walk(s, &pos, w, n, &i, &leaf, NULL);
	if (r == MDCLI_WALK_LEAF && i == n) {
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
					 &(struct names_arg){ .vty = vty, .prefix = prefix });
		}
	} else if (r == MDCLI_WALK_ERR && i < n) {
		/* the walk ran out of key values: offer those the candidate has */
		const struct lysc_node *list = find_child(mdcli_pos_snode(&pos), pos.region,
							  w[i].s);

		if (list && list->nodetype == LYS_LIST && i + 1 == n)
			complete_keys(vty, &pos, list, prefix);
	}
	XFREE(MTYPE_TMP, buf);
}
