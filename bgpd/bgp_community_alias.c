// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP community, large-community aliasing.
 *
 * Copyright (C) 2021 Donatas Abraitis <donatas.abraitis@gmail.com>
 */

#include "zebra.h"

#include "darr.h"
#include "memory.h"
#include "lib/jhash.h"
#include "frrstr.h"
#include "policy_hold.h"
#include "policy_object.h"
#include "routemap.h"
#include "typesafe.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_community_alias.h"

/* The community of an alias, the content of its object. */
PREDECL_HASH(alias_texts);
struct alias_text {
	struct alias_texts_item item;
	struct community_alias *alias;

	/* as it was set, "65001:1" or "1:2:3" */
	char community[LCOMMUNITY_SIZE * 3];
	/*
	 * The community as the str of a route's community spells it
	 * (no-export for 65535:65281), so an alias is found under the text it
	 * was set with and under the text of a route.
	 */
	char key[LCOMMUNITY_SIZE * 3];
};

/* An alias: one object for its name (lib/policy_object.h). */
struct community_alias {
	struct policy_object obj;
	char *name;

	/* NULL while nothing defines the alias */
	struct alias_text *text;
	/* while the aliases are replaced: it stays as it is, it is in the changed ones */
	bool kept, changed;
};

static int alias_text_cmp(const struct alias_text *a, const struct alias_text *b)
{
	return strcmp(a->key, b->key);
}

static uint32_t alias_text_hash(const struct alias_text *text)
{
	return jhash(text->key, strlen(text->key), 0);
}

DECLARE_HASH(alias_texts, struct alias_text, item, alias_text_cmp, alias_text_hash);

/* The aliases by their community, what `match alias` reads. */
static struct alias_texts_head alias_texts;
static uint32_t bgp_ca_generation;

uint32_t bgp_community_alias_generation(void)
{
	return bgp_ca_generation;
}

/*
 * The key of the one community or large community of a text. A text that is
 * not one value is its own key.
 */
static void bgp_ca_key_fill(struct alias_text *text)
{
	struct community *com;
	struct lcommunity *lcom;

	memset(text->key, 0, sizeof(text->key));
	com = community_str2com(text->community);
	if (com) {
		strlcpy(text->key, com->size == 1 ? community_str(com, false) : text->community,
			sizeof(text->key));
		community_free(&com);
		return;
	}
	lcom = lcommunity_str2com(text->community);
	strlcpy(text->key, lcom && lcom->size == 1 ? lcommunity_str(lcom, false) : text->community,
		sizeof(text->key));
	lcommunity_free(&lcom);
}

static struct community_alias *community_alias_of(struct policy_object *obj)
{
	return obj ? container_of(obj, struct community_alias, obj) : NULL;
}

static struct policy_object *community_alias_object_new(const char *name)
{
	struct community_alias *alias = XCALLOC(MTYPE_COMMUNITY_ALIAS, sizeof(*alias));

	alias->name = XSTRDUP(MTYPE_COMMUNITY_ALIAS, name);
	alias->obj.name = alias->name;
	return &alias->obj;
}

static void community_alias_object_free(struct policy_object *obj)
{
	struct community_alias *alias = community_alias_of(obj);

	XFREE(MTYPE_COMMUNITY_ALIAS, alias->name);
	XFREE(MTYPE_COMMUNITY_ALIAS, alias);
}

static void community_alias_text_exchange(struct policy_object *obj, void *out, void *in)
{
	struct community_alias *alias = community_alias_of(obj);

	if (out && alias_texts_find(&alias_texts, out) == out)
		alias_texts_del(&alias_texts, out);
	alias->text = in;
	if (in) {
		alias->text->alias = alias;
		alias_texts_add(&alias_texts, in);
	}
}

static void community_alias_text_free(struct policy_object *obj, void *part)
{
	XFREE(MTYPE_COMMUNITY_ALIAS, part);
}

static const struct policy_object_ops community_alias_object_ops = {
	.object_new = community_alias_object_new,
	.object_free = community_alias_object_free,
	.exchange = community_alias_text_exchange,
	.part_free = community_alias_text_free,
};

static void __attribute__((_CONSTRUCTOR(1000))) community_alias_object_setup(void)
{
	policy_object_ops_set(POLICY_COMMUNITY_ALIAS, &community_alias_object_ops);
}

/* The alias of the name, NULL while nothing defines it. */
static struct community_alias *community_alias_lookup(const char *name)
{
	struct policy_object *obj = policy_object_find(POLICY_COMMUNITY_ALIAS, 0,
						       POLICY_SPACE_CONFIG, name);

	return obj && obj->present ? community_alias_of(obj) : NULL;
}

/* The alias behind alias in the order of the names, the first one for NULL. */
static struct community_alias *community_alias_next(struct community_alias *alias)
{
	struct policy_object *obj = alias ? &alias->obj : NULL;

	do
		obj = policy_object_next(POLICY_COMMUNITY_ALIAS, 0, POLICY_SPACE_CONFIG, obj);
	while (obj && !obj->present);
	return community_alias_of(obj);
}

/* The alias is in the changed ones once, held. */
static void community_alias_change(struct community_alias ***changed, struct community_alias *alias)
{
	if (alias->changed)
		return;
	alias->changed = true;
	policy_object_hold(&alias->obj);
	*darr_append(*changed) = alias;
}

/* The route-maps that match the alias are told, in a commit by the hold at its end. */
static void community_alias_tell(struct community_alias *alias)
{
	if (policy_hold_active())
		policy_hold_record(POLICY_COMMUNITY_ALIAS, 0, alias->name);
	else
		route_map_notify_dependencies(alias->name, alias->obj.present
								   ? RMAP_EVENT_ALIAS_ADDED
								   : RMAP_EVENT_ALIAS_DELETED);
}

void bgp_community_aliases_replace(const struct community_alias_value *values, size_t count)
{
	struct community_alias **changed = NULL, *alias;
	struct alias_text *text;
	size_t i;

	for (i = 0; i < count; i++) {
		alias = community_alias_lookup(values[i].alias);
		if (alias && !strcmp(alias->text->community, values[i].community))
			alias->kept = true;
	}
	/* every community that changes leaves its alias before one comes to another */
	for (alias = community_alias_next(NULL); alias; alias = community_alias_next(alias)) {
		if (!alias->kept) {
			community_alias_change(&changed, alias);
			policy_object_edit(&alias->obj, alias->text, NULL);
		}
		alias->kept = false;
	}
	for (i = 0; i < count; i++) {
		alias = community_alias_of(policy_object_define(POLICY_COMMUNITY_ALIAS, 0,
								POLICY_SPACE_CONFIG,
								values[i].alias));
		if (alias->text)
			continue;
		text = XCALLOC(MTYPE_COMMUNITY_ALIAS, sizeof(*text));
		strlcpy(text->community, values[i].community, sizeof(text->community));
		bgp_ca_key_fill(text);
		policy_object_edit(&alias->obj, NULL, text);
		community_alias_change(&changed, alias);
	}
	if (changed)
		bgp_ca_generation++;
	for (i = 0; i < darr_len(changed); i++) {
		alias = changed[i];
		alias->changed = false;
		if (!alias->text)
			policy_object_undefine(&alias->obj);
		community_alias_tell(alias);
		policy_object_release(&alias->obj);
	}
	darr_free(changed);
}

void bgp_community_alias_init(void)
{
	alias_texts_init(&alias_texts);
}

void bgp_community_alias_finish(void)
{
	bgp_community_aliases_replace(NULL, 0);
	alias_texts_fini(&alias_texts);
}

/*
 * The order in which the aliases are shown: by the value of their
 * community as bgpd holds it (no-export and 65535:65281 are one value),
 * communities before large communities, a text that is not one value of
 * either kind last; then by key and alias, so that the order depends on
 * nothing but the configuration.
 */
struct ca_order {
	const struct alias_text *ca;
	/* 0: one community, 1: one large community, 2: any other text */
	unsigned int rank;
	/* the value in network byte order, a community in the first 4 bytes */
	uint8_t value[LCOMMUNITY_SIZE];
};

static void bgp_ca_order_fill(struct ca_order *o, const struct alias_text *ca)
{
	struct community *com;
	struct lcommunity *lcom;

	o->ca = ca;
	o->rank = 2;
	com = community_str2com(ca->community);
	if (com && com->size == 1) {
		o->rank = 0;
		memcpy(o->value, com->val, sizeof(uint32_t));
	}
	community_free(&com);
	if (o->rank != 2)
		return;
	lcom = lcommunity_str2com(ca->community);
	if (lcom && lcom->size == 1) {
		o->rank = 1;
		memcpy(o->value, lcom->val, LCOMMUNITY_SIZE);
	}
	lcommunity_free(&lcom);
}

static int bgp_ca_order_cmp(const void *p1, const void *p2)
{
	const struct ca_order *o1 = p1;
	const struct ca_order *o2 = p2;
	int ret;

	if (o1->rank != o2->rank)
		return o1->rank < o2->rank ? -1 : 1;
	ret = memcmp(o1->value, o2->value, sizeof(o1->value));
	if (ret)
		return ret;
	ret = strcmp(o1->ca->key, o2->ca->key);
	if (ret)
		return ret;
	return strcmp(o1->ca->alias->name, o2->ca->alias->name);
}

/* func is called with each alias, in the order of bgp_ca_order_cmp(). */
static void bgp_ca_walk_sorted(void (*func)(const struct alias_text *ca, void *arg), void *arg)
{
	const struct alias_text *text;
	struct ca_order *order;
	size_t i, count = 0;

	order = XCALLOC(MTYPE_TMP, (alias_texts_count(&alias_texts) + 1) * sizeof(*order));
	frr_each (alias_texts, &alias_texts, text)
		bgp_ca_order_fill(&order[count++], text);
	qsort(order, count, sizeof(*order), bgp_ca_order_cmp);
	for (i = 0; i < count; i++)
		func(order[i].ca, arg);
	XFREE(MTYPE_TMP, order);
}

static void bgp_community_alias_show(const struct alias_text *ca, void *arg)
{
	struct vty *vty = arg;

	vty_out(vty, "bgp community alias %s %s\n", ca->community, ca->alias->name);
}

/* The lines of the running configuration (and of show bgp state-text). */
int bgp_community_alias_write(struct vty *vty)
{
	bgp_ca_walk_sorted(bgp_community_alias_show, vty);
	return 1;
}

const char *bgp_community2alias(const char *community)
{
	struct alias_text ref = {};
	const struct alias_text *text;

	strlcpy(ref.community, community, sizeof(ref.community));
	bgp_ca_key_fill(&ref);
	text = alias_texts_const_find(&alias_texts, &ref);
	return text ? text->alias->name : community;
}

const char *bgp_alias2community(const char *name)
{
	const struct community_alias *alias = community_alias_lookup(name);

	return alias ? alias->text->community : name;
}

/* Communities structs cache `->str` without aliases (AS:VAL and
 * well-known names only), which is used for matching.
 * This is a helper to convert it into the aliased version
 * for outputs. The result must be freed with MTYPE_TMP.
 */
char *bgp_community2alias_str(const char *str)
{
	char **communities;
	char *aliasstr;
	int num, i;

	frrstr_split(str, " ", &communities, &num);
	const char *aliases[num];

	for (i = 0; i < num; i++)
		aliases[i] = bgp_community2alias(communities[i]);

	aliasstr = frrstr_join(aliases, num, " ");

	for (i = 0; i < num; i++)
		XFREE(MTYPE_TMP, communities[i]);
	XFREE(MTYPE_TMP, communities);

	return aliasstr;
}

static void bgp_community_alias_complete(const struct alias_text *ca, void *arg)
{
	vector comps = arg;

	vector_set(comps, XSTRDUP(MTYPE_COMPLETION, ca->alias->name));
}

/* The alias names, in the order of the lines of the configuration. */
static void bgp_community_alias_cmd_completion(vector comps,
					       struct cmd_token *token)
{
	bgp_ca_walk_sorted(bgp_community_alias_complete, comps);
}

static const struct cmd_variable_handler community_alias_handlers[] = {
	{.varname = "alias_name",
	 .completions = bgp_community_alias_cmd_completion},
	{.tokenname = "ALIAS_NAME",
	 .completions = bgp_community_alias_cmd_completion},
	{.completions = NULL}};

void bgp_community_alias_command_completion_setup(void)
{
	cmd_variable_handler_register(community_alias_handlers);
}
