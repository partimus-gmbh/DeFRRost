// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP community, large-community aliasing.
 *
 * Copyright (C) 2021 Donatas Abraitis <donatas.abraitis@gmail.com>
 */

#include "zebra.h"

#include "memory.h"
#include "lib/jhash.h"
#include "frrstr.h"
#include "routemap.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_community_alias.h"

struct hash *bgp_ca_alias_hash;
static struct hash *bgp_ca_community_hash;
static uint32_t bgp_ca_generation;

uint32_t bgp_community_alias_generation(void)
{
	return bgp_ca_generation;
}

/*
 * The key of ca: its one community or large community as the str of a
 * route's (large) community spells it. A text that is not one value is its
 * own key.
 */
static void bgp_ca_key_fill(struct community_alias *ca)
{
	struct community *com;
	struct lcommunity *lcom;

	memset(ca->key, 0, sizeof(ca->key));
	com = community_str2com(ca->community);
	if (com) {
		strlcpy(ca->key, com->size == 1 ? community_str(com, false) : ca->community,
			sizeof(ca->key));
		community_free(&com);
		return;
	}
	lcom = lcommunity_str2com(ca->community);
	strlcpy(ca->key, lcom && lcom->size == 1 ? lcommunity_str(lcom, false) : ca->community,
		sizeof(ca->key));
	lcommunity_free(&lcom);
}

/*
 * The keys of both tables are texts, hashed as texts. Nothing that is shown
 * walks a table in hash order: the writer and the completion of alias names
 * sort the entries (bgp_ca_walk_sorted()).
 */
static unsigned int bgp_ca_community_hash_key(const void *p)
{
	const struct community_alias *ca = p;

	return jhash(ca->key, strlen(ca->key), 0);
}

static bool bgp_ca_community_hash_cmp(const void *p1, const void *p2)
{
	const struct community_alias *ca1 = p1;
	const struct community_alias *ca2 = p2;

	return (strcmp(ca1->key, ca2->key) == 0);
}

static unsigned int bgp_ca_alias_hash_key(const void *p)
{
	const struct community_alias *ca = p;

	return jhash(ca->alias, strlen(ca->alias), 0);
}

static bool bgp_ca_alias_hash_cmp(const void *p1, const void *p2)
{
	const struct community_alias *ca1 = p1;
	const struct community_alias *ca2 = p2;

	return (strcmp(ca1->alias, ca2->alias) == 0);
}

static void *bgp_community_alias_alloc(void *p)
{
	const struct community_alias *ca = p;
	struct communtiy_alias *new;

	new = XCALLOC(MTYPE_COMMUNITY_ALIAS, sizeof(struct community_alias));
	memcpy(new, ca, sizeof(struct community_alias));

	return new;
}

void bgp_community_alias_init(void)
{
	bgp_ca_community_hash = hash_create(bgp_ca_community_hash_key,
					       bgp_ca_community_hash_cmp,
					       "BGP community alias (community)");
	bgp_ca_alias_hash =
		hash_create(bgp_ca_alias_hash_key, bgp_ca_alias_hash_cmp,
			    "BGP community alias (alias)");
}

static void bgp_ca_free(void *ca)
{
	XFREE(MTYPE_COMMUNITY_ALIAS, ca);
}

void bgp_community_alias_finish(void)
{
	hash_clean_and_free(&bgp_ca_community_hash, bgp_ca_free);
	hash_clean_and_free(&bgp_ca_alias_hash, bgp_ca_free);
}

/*
 * The order in which the entries of a table are shown: by the value of their
 * community as bgpd holds it (no-export and 65535:65281 are one value),
 * communities before large communities, a text that is not one value of
 * either kind last; then by key and alias, so that the order depends on
 * nothing but the configuration.
 */
struct ca_order {
	const struct community_alias *ca;
	/* 0: one community, 1: one large community, 2: any other text */
	unsigned int rank;
	/* the value in network byte order, a community in the first 4 bytes */
	uint8_t value[LCOMMUNITY_SIZE];
};

struct ca_collect {
	struct ca_order *order;
	size_t count;
};

static void bgp_ca_collect(struct hash_bucket *bucket, void *arg)
{
	struct ca_collect *collect = arg;
	const struct community_alias *ca = bucket->data;
	struct ca_order *o = &collect->order[collect->count++];
	struct community *com;
	struct lcommunity *lcom;

	memset(o, 0, sizeof(*o));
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
	return strcmp(o1->ca->alias, o2->ca->alias);
}

/* func is called with each entry of table, in the order of bgp_ca_order_cmp(). */
static void bgp_ca_walk_sorted(struct hash *table,
			       void (*func)(const struct community_alias *ca, void *arg), void *arg)
{
	struct ca_collect collect = {};
	size_t i;

	collect.order = XCALLOC(MTYPE_TMP, (hashcount(table) + 1) * sizeof(*collect.order));
	hash_iterate(table, bgp_ca_collect, &collect);
	qsort(collect.order, collect.count, sizeof(*collect.order), bgp_ca_order_cmp);
	for (i = 0; i < collect.count; i++)
		func(collect.order[i].ca, arg);
	XFREE(MTYPE_TMP, collect.order);
}

static void bgp_community_alias_show(const struct community_alias *ca, void *arg)
{
	struct vty *vty = arg;

	vty_out(vty, "bgp community alias %s %s\n", ca->community, ca->alias);
}

/* The lines of the running configuration (and of show bgp state-text). */
int bgp_community_alias_write(struct vty *vty)
{
	bgp_ca_walk_sorted(bgp_ca_community_hash, bgp_community_alias_show, vty);
	return 1;
}

/*
 * The community table is what `match alias` reads (bgp_community2alias()):
 * an alias that comes into it or leaves it changes the result of the
 * route-maps that match that alias. They are told as the users of a list
 * are told of a change of the list, through their dependency on the alias
 * (bgpd/bgp_routemap_nb_config.c registers it). A rename is the old alias
 * leaving and the new one coming.
 */
void bgp_ca_community_insert(struct community_alias *ca)
{
	struct community_alias *held;

	bgp_ca_key_fill(ca);
	held = hash_get(bgp_ca_community_hash, ca, bgp_community_alias_alloc);
	bgp_ca_generation++;
	route_map_notify_dependencies(held->alias, RMAP_EVENT_ALIAS_ADDED);
}

void bgp_ca_alias_insert(struct community_alias *ca)
{
	bgp_ca_key_fill(ca);
	(void)hash_get(bgp_ca_alias_hash, ca, bgp_community_alias_alloc);
	bgp_ca_generation++;
}

void bgp_ca_community_delete(struct community_alias *ca)
{
	struct community_alias *data;

	bgp_ca_key_fill(ca);
	data = hash_release(bgp_ca_community_hash, ca);
	bgp_ca_generation++;
	/* the alias the table held, which need not be the one of ca */
	if (data)
		route_map_notify_dependencies(data->alias, RMAP_EVENT_ALIAS_DELETED);
	XFREE(MTYPE_COMMUNITY_ALIAS, data);
}

void bgp_ca_alias_delete(struct community_alias *ca)
{
	struct community_alias *data;

	data = hash_release(bgp_ca_alias_hash, ca);
	XFREE(MTYPE_COMMUNITY_ALIAS, data);
	bgp_ca_generation++;
}

struct community_alias *bgp_ca_community_lookup(struct community_alias *ca)
{
	bgp_ca_key_fill(ca);
	return hash_lookup(bgp_ca_community_hash, ca);
}

struct community_alias *bgp_ca_alias_lookup(struct community_alias *ca)
{
	return hash_lookup(bgp_ca_alias_hash, ca);
}

const char *bgp_community2alias(const char *community)
{
	struct community_alias ca;
	struct community_alias *find;

	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.community, community, sizeof(ca.community));

	find = bgp_ca_community_lookup(&ca);
	if (find)
		return find->alias;

	return community;
}

const char *bgp_alias2community(char *alias)
{
	struct community_alias ca;
	struct community_alias *find;

	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.alias, alias, sizeof(ca.alias));

	find = bgp_ca_alias_lookup(&ca);
	if (find)
		return find->community;

	return alias;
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

static void bgp_community_alias_complete(const struct community_alias *ca, void *arg)
{
	vector comps = arg;

	vector_set(comps, XSTRDUP(MTYPE_COMPLETION, ca->alias));
}

/* The alias names, in the order of the lines of the configuration. */
static void bgp_community_alias_cmd_completion(vector comps,
					       struct cmd_token *token)
{
	bgp_ca_walk_sorted(bgp_ca_alias_hash, bgp_community_alias_complete, comps);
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
