// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MD-CLI: a value of several parts as one word, 64500:100.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "mgmtd/mgmt_mdcli_word.h"

/* The argument of the compact-form of snode, NULL without one. */
static const char *compact_form(const struct lysc_node *snode)
{
	LYA_COUNT_T i;

	for (i = 0; i < LYA_COUNT(snode->exts); i++)
		if (!strcmp(snode->exts[i].def->name, "compact-form") &&
		    !strcmp(snode->exts[i].def->module->name, "frr-cli"))
			return snode->exts[i].argument;
	return NULL;
}

static const struct lysc_node *child_named(const struct lysc_node *snode, const char *name,
					   size_t len)
{
	const struct lysc_node *c = NULL;

	while ((c = lys_getnext(c, snode, NULL, 0)))
		if (strlen(c->name) == len && !strncmp(c->name, name, len))
			return c;
	return NULL;
}

/* The template arg of snode. False for an argument that is none. */
static bool form_read(const struct lysc_node *snode, const char *arg, struct mdcli_form *form)
{
	const struct lysc_node *c = NULL;
	int leafs = 0;
	size_t len;

	if (!strchr(arg, ':'))
		return false;
	form->snode = snode;
	form->n = 0;
	for (;; arg += len + 1) {
		if (form->n == MDCLI_PARTS)
			return false;
		len = strcspn(arg, ":");
		c = NULL;
		if (len != 1 || *arg != '*') {
			c = child_named(snode, arg, len);
			if (!c || c->nodetype != LYS_LEAF)
				return false;
			leafs++;
		}
		form->leaf[form->n++] = c;
		if (!arg[len])
			break;
	}

	/* the parts are the whole of the value: the keys, or all that a container has */
	for (c = NULL; (c = lys_getnext(c, snode, NULL, 0));)
		if (snode->nodetype != LYS_LIST || lysc_is_key(c))
			leafs--;
	return !leafs;
}

bool mdcli_form_at(const struct lysc_node *at, unsigned int k, struct mdcli_form *form)
{
	const char *arg = compact_form(at), *sub;
	const struct lysc_node *c;
	size_t len;

	if (!arg)
		return false;
	if (strchr(arg, ':'))
		return !k && form_read(at, arg, form);
	for (;; arg += len + 1) {
		len = strcspn(arg, " ");
		if (!k)
			break;
		if (!arg[len])
			return false;
		k--;
	}
	c = child_named(at, arg, len);
	sub = c ? compact_form(c) : NULL;
	return sub && form_read(c, sub, form);
}

bool mdcli_form_broken(const struct lysc_node *snode)
{
	const char *arg = compact_form(snode);
	struct mdcli_form form;
	unsigned int k = 0;

	if (!arg)
		return false;
	for (; *arg; arg++)
		if (*arg == ' ' && !mdcli_form_at(snode, k++, &form))
			return true;
	return !mdcli_form_at(snode, k, &form);
}

bool mdcli_form_is_entry(const struct lysc_node *snode)
{
	const struct lysc_node *c = NULL;
	struct mdcli_form form;

	if (snode->nodetype != LYS_LIST || !mdcli_form_at(snode, 0, &form))
		return false;
	while ((c = lys_getnext(c, snode, NULL, 0)))
		if (!lysc_is_key(c))
			return false;
	return true;
}

/* The values that a type of whole numbers takes. False for another type. */
static bool type_range(const struct lysc_type *type, uint64_t *min, uint64_t *max)
{
	const struct lysc_range *range;

	*min = 0;
	if (type->basetype == LY_TYPE_UINT8)
		*max = UINT8_MAX;
	else if (type->basetype == LY_TYPE_UINT16)
		*max = UINT16_MAX;
	else if (type->basetype == LY_TYPE_UINT32)
		*max = UINT32_MAX;
	else if (type->basetype == LY_TYPE_UINT64)
		*max = UINT64_MAX;
	else
		return false;
	range = ((const struct lysc_type_num *)type)->range;
	if (range && LYA_COUNT(range->parts)) {
		*min = range->parts[0].min_u64;
		*max = range->parts[LYA_COUNT(range->parts) - 1].max_u64;
	}
	return true;
}

static const struct lysc_type *part_type(const struct lysc_node *leaf)
{
	return ((const struct lysc_node_leaf *)leaf)->type;
}

void mdcli_form_text(const struct mdcli_form *form, char *out, size_t size)
{
	uint64_t min, max;
	char buf[128];

	out[0] = '\0';
	for (int i = 0; i < form->n; i++) {
		const struct lysc_node *leaf = form->leaf[i];

		if (!leaf)
			strlcpy(buf, "*", sizeof(buf));
		else if (type_range(part_type(leaf), &min, &max))
			snprintfrr(buf, sizeof(buf), "<%" PRIu64 "-%" PRIu64 ">", min, max);
		else
			snprintfrr(buf, sizeof(buf), "<%s>", part_type(leaf)->name ?: leaf->name);
		if (i)
			strlcat(out, ":", size);
		strlcat(out, buf, size);
	}
}

/* Whether leaf takes text and shows it so: a word is written as it is shown. */
static bool part_takes(const struct lysc_node *leaf, const char *text)
{
	const char *canonical = NULL;
	uint32_t llopts = 0;
	LY_ERR err;
	bool same;

	if (!leaf)
		return !strcmp(text, "*");
	/* the word of another type is a question, no error */
	ly_temp_log_options(&llopts);
	err = lyd_value_validate(leaf, text, strlen(text), NULL, NULL, &canonical);
	ly_temp_log_options(NULL);
	same = (err == LY_SUCCESS || err == LY_EINCOMPLETE) && canonical &&
	       !strcmp(canonical, text);
	if (canonical)
		lydict_remove(leaf->module->ctx, canonical);
	return same;
}

/* Whether a part that leaf takes can begin with text. */
static bool part_begins(const struct lysc_node *leaf, const char *text)
{
	uint64_t min, max;

	if (!*text || part_takes(leaf, text))
		return true;
	if (!leaf)
		return false;
	if (!type_range(part_type(leaf), &min, &max))
		return true;
	/* more digits only make it higher */
	return *text != '0' && strspn(text, "0123456789") == strlen(text) && strlen(text) < 20 &&
	       strtoull(text, NULL, 10) < min;
}

bool mdcli_form_begins(const struct mdcli_form *form, const char *text)
{
	char part[MDCLI_PART_LEN];
	size_t len;

	for (int i = 0; i < form->n; i++, text += len + 1) {
		len = strcspn(text, ":");
		if (len >= sizeof(part))
			return false;
		memcpy(part, text, len);
		part[len] = '\0';
		if (!text[len])
			return part_begins(form->leaf[i], part);
		if (!part_takes(form->leaf[i], part))
			return false;
	}
	return false;
}

static bool form_parse(const struct mdcli_form *form, const char *word, struct mdcli_value *value)
{
	size_t len;

	value->form = *form;
	for (int i = 0; i < form->n; i++, word += len + 1) {
		len = strcspn(word, ":");
		/* a colon behind every part but the last */
		if (len >= MDCLI_PART_LEN || (word[len] == ':') != (i < form->n - 1))
			return false;
		memcpy(value->part[i], word, len);
		value->part[i][len] = '\0';
		if (!part_takes(form->leaf[i], value->part[i]))
			return false;
	}
	return true;
}

bool mdcli_word_parse(const struct lysc_node *at, const char *word, struct mdcli_value *value)
{
	struct mdcli_form form;

	for (unsigned int k = 0; mdcli_form_at(at, k, &form); k++)
		if (form_parse(&form, word, value))
			return true;
	return false;
}

bool mdcli_word_print(const struct lysc_node *at, const struct mdcli_value *value, char *out,
		      size_t size)
{
	const struct lysc_node *has = value->form.snode;
	char word[MDCLI_VALUE_LEN] = "";
	struct mdcli_value again;
	struct mdcli_form form;
	unsigned int k = 0;

	while (mdcli_form_at(at, k, &form) && form.snode != has)
		k++;
	if (!mdcli_form_at(at, k, &form))
		return false;
	for (int i = 0; i < value->form.n; i++) {
		if (i)
			strlcat(word, ":", sizeof(word));
		strlcat(word, value->part[i], sizeof(word));
	}
	if (!form_parse(&form, word, &again))
		return false;
	out[0] = '\0';
	if (mdcli_word_parse(at, word, &again) && again.form.snode != has) {
		strlcpy(out, has->name, size);
		strlcat(out, " ", size);
	}
	return strlcat(out, word, size) < size;
}

bool mdcli_value_get(const struct lyd_node *node, struct mdcli_value *value)
{
	const struct lyd_node *c;

	if (!mdcli_form_at(node->schema, 0, &value->form) || value->form.snode != node->schema)
		return false;
	for (int i = 0; i < value->form.n; i++) {
		if (!value->form.leaf[i]) {
			strlcpy(value->part[i], "*", MDCLI_PART_LEN);
			continue;
		}
		LY_LIST_FOR (lyd_child(node), c)
			if (c->schema == value->form.leaf[i])
				break;
		if (!c ||
		    strlcpy(value->part[i], lyd_get_value(c), MDCLI_PART_LEN) >= MDCLI_PART_LEN)
			return false;
	}
	return true;
}
