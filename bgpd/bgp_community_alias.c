// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP community, large-community aliasing.
 *
 * Copyright (C) 2021 Donatas Abraitis <donatas.abraitis@gmail.com>
 */

#include "zebra.h"

#include "memory.h"
#include "lib/jhash.h"
#include "frrstr.h"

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
 * The keys of both tables are texts, and both hashes take the whole
 * zero-padded buffer, as classic bgpd hashed its community and alias
 * buffers: bgp_community_alias_write() and the completion of alias names
 * walk the tables in hash order, so the order of the lines of the running
 * configuration and of the completions stays the classic one (for a key
 * that equals its text, the hash is the classic one byte for byte).
 *
 * That needs a buffer that is zero behind the text, whatever the caller left
 * in it (a longer text that a key replaced, an alias copied over a longer
 * one): bgp_ca_key_fill() clears key before it writes it, and
 * bgp_ca_alias_clean() clears alias behind its text. Every function of the
 * tables that hashes calls the one of its table first.
 */
static unsigned int bgp_ca_community_hash_key(const void *p)
{
	const struct community_alias *ca = p;

	return jhash(ca->key, sizeof(ca->key), 0);
}

static void bgp_ca_alias_clean(struct community_alias *ca)
{
	size_t len = strnlen(ca->alias, sizeof(ca->alias) - 1);

	memset(ca->alias + len, 0, sizeof(ca->alias) - len);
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

	return jhash(ca->alias, sizeof(ca->alias), 0);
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

static void bgp_community_alias_show_iterator(struct hash_bucket *hb,
					      struct vty *vty)
{
	struct community_alias *ca = hb->data;

	vty_out(vty, "bgp community alias %s %s\n", ca->community, ca->alias);
}

int bgp_community_alias_write(struct vty *vty)
{
	hash_iterate(bgp_ca_community_hash,
		     (void (*)(struct hash_bucket *,
			       void *))bgp_community_alias_show_iterator,
		     vty);
	return 1;
}

void bgp_ca_community_insert(struct community_alias *ca)
{
	bgp_ca_key_fill(ca);
	(void)hash_get(bgp_ca_community_hash, ca, bgp_community_alias_alloc);
	bgp_ca_generation++;
}

void bgp_ca_alias_insert(struct community_alias *ca)
{
	bgp_ca_key_fill(ca);
	bgp_ca_alias_clean(ca);
	(void)hash_get(bgp_ca_alias_hash, ca, bgp_community_alias_alloc);
	bgp_ca_generation++;
}

void bgp_ca_community_delete(struct community_alias *ca)
{
	struct community_alias *data;

	bgp_ca_key_fill(ca);
	data = hash_release(bgp_ca_community_hash, ca);
	XFREE(MTYPE_COMMUNITY_ALIAS, data);
	bgp_ca_generation++;
}

void bgp_ca_alias_delete(struct community_alias *ca)
{
	struct community_alias *data;

	bgp_ca_alias_clean(ca);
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
	bgp_ca_alias_clean(ca);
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

static int bgp_community_alias_vector_walker(struct hash_bucket *bucket,
					     void *data)
{
	vector *comps = data;
	struct community_alias *alias = bucket->data;

	vector_set(*comps, XSTRDUP(MTYPE_COMPLETION, alias->alias));

	return 1;
}

static void bgp_community_alias_cmd_completion(vector comps,
					       struct cmd_token *token)
{
	hash_walk(bgp_ca_alias_hash, bgp_community_alias_vector_walker, &comps);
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
