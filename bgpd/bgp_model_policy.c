// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bgpd as a backend of mgmtd for the match lists of BGP (frr-bgp-policy).
 *
 * Every list is one northbound object. A list that changed is made anew
 * from the tree: bgpd's list of the name goes and its entries are set in
 * the order of the tree, in one call, so no route is looked at in between.
 * What the setters refuse, and an entry they would leave out because it
 * repeats another one, is refused by the validation of the candidate,
 * before anything is applied. The aliases are few and are compared as a
 * whole with what bgpd holds.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "hash.h"
#include "log.h"
#include "northbound.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_clist.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_regex.h"

#define POLICY "/frr-bgp-policy:bgp-policy"

/* Whether child is a node of the name. */
static bool is_named(const struct lyd_node *child, const char *name)
{
	return !strcmp(child->schema->name, name);
}

/* A text grows by a piece, with a space in front where it has one already. */
static void text_add(char **text, const char *fmt, ...) PRINTFRR(2, 3);
static void text_add(char **text, const char *fmt, ...)
{
	size_t have = *text ? strlen(*text) : 0;
	char piece[128];
	va_list ap;
	size_t more;

	va_start(ap, fmt);
	vsnprintf(piece, sizeof(piece), fmt, ap);
	va_end(ap);
	more = strlen(piece);
	*text = XREALLOC(MTYPE_TMP, *text, have + more + 2);
	if (have)
		(*text)[have++] = ' ';
	memcpy(*text + have, piece, more + 1);
}

static bool permits(const struct lyd_node *entry)
{
	return bgp_model_value_is(entry, "action", "permit");
}

/*
 * AS path lists.
 */

static void as_path_list_finish(struct nb_cb_apply_finish_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result ret = BGP_CFG_OK;
	const struct lyd_node *entry;
	char text[256];

	if (as_list_lookup(name))
		ret = bgp_as_path_list_unset(name, &out);
	if (!args->deleted) {
		LY_LIST_FOR (lyd_child(args->dnode), entry) {
			if (!is_named(entry, "entry") || ret != BGP_CFG_OK)
				continue;
			ret = bgp_as_path_list_entry_set(name,
							 yang_dnode_get_uint32(entry, "sequence"),
							 permits(entry) ? AS_FILTER_PERMIT
									: AS_FILTER_DENY,
							 yang_dnode_get_string(entry, "regex"),
							 &out);
		}
	}
	bgp_model_out_line(&out, text, sizeof(text));
	if (ret != BGP_CFG_OK)
		zlog_err("BGP model: as-path-list %s was not applied (%s)", name, text);
}

/* What the AS path lists of a tree hold that bgpd refuses or leaves out. */
static int as_path_lists_validate(const struct lyd_node *policy, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *list, *entry, *other;
	const char *regex;

	LY_LIST_FOR (lyd_child(policy), list) {
		if (!is_named(list, "as-path-list"))
			continue;
		LY_LIST_FOR (lyd_child(list), entry) {
			struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

			if (!is_named(entry, "entry"))
				continue;
			regex = yang_dnode_get_string(entry, "regex");
			if (bgp_as_path_regex_check(regex, &out) != BGP_CFG_OK) {
				bgp_model_out_line(&out, errmsg, errmsg_len);
				return NB_ERR_VALIDATION;
			}
			bgp_cfg_out_fini(&out);
			for (other = lyd_child(list); other != entry; other = other->next) {
				if (!is_named(other, "entry") || permits(other) != permits(entry) ||
				    strcmp(yang_dnode_get_string(other, "regex"), regex))
					continue;
				snprintf(errmsg, errmsg_len,
					 "as-path-list %s: entry %s repeats entry %s",
					 yang_dnode_get_string(list, "name"),
					 yang_dnode_get_string(entry, "sequence"),
					 yang_dnode_get_string(other, "sequence"));
				return NB_ERR_VALIDATION;
			}
		}
	}
	return NB_OK;
}

/*
 * The three kinds of community lists. They differ in the values of a
 * standard entry: how the model writes them, and how bgpd reads their text.
 */

struct clist_kind {
	/* the list of the model */
	const char *node;
	/* which lists of bgpd, and their two styles */
	int master;
	int standard;
	int expanded;
	int (*set)(struct community_list_handler *ch, const char *name, const char *str,
		   const char *seq, int direct, int style);
	void (*unset)(struct community_list_handler *ch, const char *name, const char *str,
		      const char *seq, int direct, int style);
	/* the values of a standard entry as the text bgpd reads */
	char *(*values)(const struct lyd_node *entry);
	/* that text read, NULL where it does not read. same: two of them are equal */
	void *(*parse)(const char *str);
	bool (*same)(const void *one, const void *other);
	void (*free)(void *parsed);
};

static char *standard_community_values(const struct lyd_node *entry)
{
	const struct lyd_node *value;
	const char *name;
	char *text = NULL;

	LY_LIST_FOR (lyd_child(entry), value) {
		if (is_named(value, "community")) {
			text_add(&text, "%u:%u", yang_dnode_get_uint16(value, "global-admin"),
				 yang_dnode_get_uint16(value, "local-admin"));
		} else if (is_named(value, "well-known")) {
			name = yang_dnode_get_string(value, NULL);
			/* the one name the model writes another way than bgpd reads it */
			text_add(&text, "%s", !strcmp(name, "local-as") ? "local-AS" : name);
		}
	}
	return text;
}

static void *standard_community_read(const char *str)
{
	return community_str2com(str);
}

static bool standard_community_same(const void *one, const void *other)
{
	return community_cmp(one, other);
}

static void standard_community_free(void *parsed)
{
	struct community *com = parsed;

	community_free(&com);
}

static char *large_community_values(const struct lyd_node *entry)
{
	const struct lyd_node *value;
	char *text = NULL;

	LY_LIST_FOR (lyd_child(entry), value)
		if (is_named(value, "large-community"))
			text_add(&text, "%u:%u:%u", yang_dnode_get_uint32(value, "global-admin"),
				 yang_dnode_get_uint32(value, "local-data-1"),
				 yang_dnode_get_uint32(value, "local-data-2"));
	return text;
}

static void *large_community_read(const char *str)
{
	return lcommunity_str2com(str);
}

static void large_community_read_free(void *parsed)
{
	struct lcommunity *lcom = parsed;

	lcommunity_free(&lcom);
}

/* The values of one subtype (set: route-target or route-origin) with its keyword. */
static void ext_community_set_values(const struct lyd_node *entry, const char *set,
				     const char *keyword, char **text)
{
	const struct lyd_node *values = yang_dnode_get(entry, set);
	const struct lyd_node *value;

	if (!values)
		return;
	LY_LIST_FOR (lyd_child(values), value)
		if (is_named(value, "as2") || is_named(value, "ipv4") || is_named(value, "as4"))
			text_add(text, "%s %s:%s", keyword,
				 yang_dnode_get_string(value, "global-admin"),
				 yang_dnode_get_string(value, "local-admin"));
}

static char *ext_community_values(const struct lyd_node *entry)
{
	char *text = NULL;

	ext_community_set_values(entry, "route-target", "rt", &text);
	ext_community_set_values(entry, "route-origin", "soo", &text);
	return text;
}

static void *ext_community_read(const char *str)
{
	return ecommunity_str2com(str, 0, 1);
}

static void ext_community_read_free(void *parsed)
{
	struct ecommunity *ecom = parsed;

	ecommunity_free(&ecom);
}

/* clang-format off */
static const struct clist_kind community_kind = {
	.node = "community-list",
	.master = COMMUNITY_LIST_MASTER,
	.standard = COMMUNITY_LIST_STANDARD, .expanded = COMMUNITY_LIST_EXPANDED,
	.set = community_list_set, .unset = community_list_unset,
	.values = standard_community_values,
	.parse = standard_community_read, .same = standard_community_same, .free = standard_community_free,
};

static const struct clist_kind large_community_kind = {
	.node = "large-community-list",
	.master = LARGE_COMMUNITY_LIST_MASTER,
	.standard = LARGE_COMMUNITY_LIST_STANDARD, .expanded = LARGE_COMMUNITY_LIST_EXPANDED,
	.set = lcommunity_list_set, .unset = lcommunity_list_unset,
	.values = large_community_values,
	.parse = large_community_read, .same = lcommunity_cmp,
	.free = large_community_read_free,
};

static const struct clist_kind ext_community_kind = {
	.node = "extended-community-list",
	.master = EXTCOMMUNITY_LIST_MASTER,
	.standard = EXTCOMMUNITY_LIST_STANDARD, .expanded = EXTCOMMUNITY_LIST_EXPANDED,
	.set = extcommunity_list_set, .unset = extcommunity_list_unset,
	.values = ext_community_values,
	.parse = ext_community_read, .same = ecommunity_cmp,
	.free = ext_community_read_free,
};
/* clang-format on */

/* The text of an entry as bgpd reads it: the caller frees it (MTYPE_TMP). */
static char *clist_entry_text(const struct clist_kind *kind, const struct lyd_node *list,
			      const struct lyd_node *entry)
{
	if (bgp_model_value_is(list, "type", "expanded"))
		return XSTRDUP(MTYPE_TMP, yang_dnode_get_string(entry, "regex"));
	return kind->values(entry);
}

static void clist_finish(const struct clist_kind *kind, struct nb_cb_apply_finish_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	const struct lyd_node *entry;
	const char *error;
	char *text;
	int style, ret;

	if (community_list_lookup(bgp_clist, name, 0, kind->master))
		kind->unset(bgp_clist, name, NULL, NULL, 0, kind->standard);
	if (args->deleted)
		return;
	style = bgp_model_value_is(args->dnode, "type", "expanded") ? kind->expanded
								     : kind->standard;
	LY_LIST_FOR (lyd_child(args->dnode), entry) {
		if (!is_named(entry, "entry"))
			continue;
		text = clist_entry_text(kind, args->dnode, entry);
		ret = kind->set(bgp_clist, name, text ? text : "",
				yang_dnode_get_string(entry, "sequence"),
				permits(entry) ? COMMUNITY_PERMIT : COMMUNITY_DENY, style);
		XFREE(MTYPE_TMP, text);
		if (ret < 0) {
			error = community_list_error_text(ret);
			zlog_err("BGP model: %s %s entry %s was not applied (%s)", kind->node,
				 name, yang_dnode_get_string(entry, "sequence"),
				 error ? error : "no text");
		}
	}
}

static void community_list_finish(struct nb_cb_apply_finish_args *args)
{
	clist_finish(&community_kind, args);
}

static void large_community_list_finish(struct nb_cb_apply_finish_args *args)
{
	clist_finish(&large_community_kind, args);
}

static void ext_community_list_finish(struct nb_cb_apply_finish_args *args)
{
	clist_finish(&ext_community_kind, args);
}

/* What the lists of a kind hold in a tree that bgpd refuses or leaves out. */
static int clists_validate(const struct clist_kind *kind, const struct lyd_node *policy,
			   char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *list, *entry, *other;
	char *text, *other_text;
	void *parsed, *other_parsed;
	struct frregex *regex;
	bool expanded, same, reads;
	const char *bad = NULL;

	LY_LIST_FOR (lyd_child(policy), list) {
		if (!is_named(list, kind->node))
			continue;
		expanded = bgp_model_value_is(list, "type", "expanded");
		LY_LIST_FOR (lyd_child(list), entry) {
			if (!is_named(entry, "entry"))
				continue;
			text = clist_entry_text(kind, list, entry);
			parsed = NULL;
			if (expanded) {
				regex = bgp_regcomp(text ? text : "");
				reads = regex != NULL;
				if (regex)
					bgp_regex_free(regex);
			} else {
				parsed = kind->parse(text ? text : "");
				reads = parsed != NULL;
			}
			if (!reads)
				bad = "its value is not one bgpd reads";
			/* the entries in front of it: bgpd leaves a repeated one out */
			for (other = lyd_child(list); !bad && other != entry; other = other->next) {
				if (!is_named(other, "entry") || permits(other) != permits(entry))
					continue;
				other_text = clist_entry_text(kind, list, other);
				if (expanded) {
					same = !strcmp(other_text, text);
				} else {
					other_parsed = kind->parse(other_text ? other_text : "");
					same = other_parsed && kind->same(other_parsed, parsed);
					if (other_parsed)
						kind->free(other_parsed);
				}
				XFREE(MTYPE_TMP, other_text);
				if (same)
					bad = "it repeats an entry in front of it";
			}
			if (parsed)
				kind->free(parsed);
			XFREE(MTYPE_TMP, text);
			if (bad) {
				snprintf(errmsg, errmsg_len, "%s %s entry %s: %s", kind->node,
					 yang_dnode_get_string(list, "name"),
					 yang_dnode_get_string(entry, "sequence"), bad);
				return NB_ERR_VALIDATION;
			}
		}
	}
	return NB_OK;
}

/*
 * The aliases of communities and of large communities. bgpd keeps both in
 * one pair of tables, by the text of the community and by the alias.
 */

/* The alias a tree gives the community of a text, NULL for none. */
static const char *alias_in_tree(const struct lyd_node *policy, const char *community)
{
	unsigned int one, two, three;
	const struct lyd_node *entry = NULL;
	char xpath[XPATH_MAXLEN];

	if (sscanf(community, "%u:%u:%u", &one, &two, &three) == 3) {
		snprintf(xpath, sizeof(xpath),
			 "large-community-alias[global-admin='%u'][local-data-1='%u'][local-data-2='%u']",
			 one, two, three);
		entry = yang_dnode_get(policy, xpath);
	} else if (sscanf(community, "%u:%u", &one, &two) == 2) {
		snprintf(xpath, sizeof(xpath),
			 "community-alias[global-admin='%u'][local-admin='%u']", one, two);
		entry = yang_dnode_get(policy, xpath);
	}
	return entry ? yang_dnode_get_string(entry, "alias") : NULL;
}

struct alias_walk {
	const struct lyd_node *policy;
	/* what bgpd holds and the tree does not: copies, taken out after the walk */
	struct community_alias *gone;
	size_t count;
};

static void alias_stale(struct hash_bucket *bucket, void *arg)
{
	const struct community_alias *ca = bucket->data;
	struct alias_walk *walk = arg;
	const char *alias = alias_in_tree(walk->policy, ca->community);

	if (alias && !strcmp(alias, ca->alias))
		return;
	walk->gone = XREALLOC(MTYPE_TMP, walk->gone, (walk->count + 1) * sizeof(*walk->gone));
	walk->gone[walk->count++] = *ca;
}

static void alias_put(const char *community, const char *alias)
{
	struct community_alias ca = {};

	strlcpy(ca.community, community, sizeof(ca.community));
	strlcpy(ca.alias, alias, sizeof(ca.alias));
	if (bgp_ca_community_lookup(&ca))
		return;
	bgp_ca_alias_insert(&ca);
	bgp_ca_community_insert(&ca);
}

/* The aliases of bgpd become the ones of the tree (policy, NULL: none). */
static void aliases_apply(const struct lyd_node *policy)
{
	struct alias_walk walk = { .policy = policy };
	const struct lyd_node *entry;
	char community[64];
	size_t i;

	hash_iterate(bgp_ca_alias_hash, alias_stale, &walk);
	for (i = 0; i < walk.count; i++) {
		bgp_ca_alias_delete(&walk.gone[i]);
		bgp_ca_community_delete(&walk.gone[i]);
	}
	XFREE(MTYPE_TMP, walk.gone);
	LY_LIST_FOR (lyd_child(policy), entry) {
		if (is_named(entry, "community-alias"))
			snprintf(community, sizeof(community), "%u:%u",
				 yang_dnode_get_uint16(entry, "global-admin"),
				 yang_dnode_get_uint16(entry, "local-admin"));
		else if (is_named(entry, "large-community-alias"))
			snprintf(community, sizeof(community), "%u:%u:%u",
				 yang_dnode_get_uint32(entry, "global-admin"),
				 yang_dnode_get_uint32(entry, "local-data-1"),
				 yang_dnode_get_uint32(entry, "local-data-2"));
		else
			continue;
		alias_put(community, yang_dnode_get_string(entry, "alias"));
	}
}

/*
 * One alias changed: all of them are compared with the tree it is in,
 * because two aliases that change places in one commit cannot be set one
 * after the other. A removed alias has a node of the tree before the commit
 * only, so it is taken out by itself.
 */
static void alias_finish(struct nb_cb_apply_finish_args *args)
{
	struct community_alias ca = {};

	if (!args->deleted) {
		aliases_apply(lyd_parent(args->dnode));
		return;
	}
	if (is_named(args->dnode, "community-alias"))
		snprintf(ca.community, sizeof(ca.community), "%u:%u",
			 yang_dnode_get_uint16(args->dnode, "global-admin"),
			 yang_dnode_get_uint16(args->dnode, "local-admin"));
	else
		snprintf(ca.community, sizeof(ca.community), "%u:%u:%u",
			 yang_dnode_get_uint32(args->dnode, "global-admin"),
			 yang_dnode_get_uint32(args->dnode, "local-data-1"),
			 yang_dnode_get_uint32(args->dnode, "local-data-2"));
	strlcpy(ca.alias, yang_dnode_get_string(args->dnode, "alias"), sizeof(ca.alias));
	/* only while bgpd holds that pair: another alias of the commit may have the name by now */
	if (bgp_ca_community_lookup(&ca) && !strcmp(bgp_ca_community_lookup(&ca)->alias, ca.alias)) {
		bgp_ca_alias_delete(&ca);
		bgp_ca_community_delete(&ca);
	}
}

/* An alias names one community: of the two lists together. */
static int aliases_validate(const struct lyd_node *policy, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *entry, *other;
	const char *alias;

	LY_LIST_FOR (lyd_child(policy), entry) {
		if (!is_named(entry, "large-community-alias"))
			continue;
		alias = yang_dnode_get_string(entry, "alias");
		LY_LIST_FOR (lyd_child(policy), other) {
			if (!is_named(other, "community-alias") ||
			    strcmp(yang_dnode_get_string(other, "alias"), alias))
				continue;
			snprintf(errmsg, errmsg_len,
				 "The alias %s names a community and a large community", alias);
			return NB_ERR_VALIDATION;
		}
	}
	return NB_OK;
}

static int bgp_model_policy_validate_candidate(const struct nb_config *candidate,
					       const struct nb_config_cbs *changes, char *errmsg,
					       size_t errmsg_len)
{
	const struct lyd_node *policy = yang_dnode_get(candidate->dnode, POLICY);
	int ret;

	if (!bgp_model_mode() || !policy)
		return NB_OK;
	ret = as_path_lists_validate(policy, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = clists_validate(&community_kind, policy, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = clists_validate(&large_community_kind, policy, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = clists_validate(&ext_community_kind, policy, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = aliases_validate(policy, errmsg, errmsg_len);
	return ret;
}

/* clang-format off */
const struct frr_yang_module_info frr_bgp_policy_info = {
	.name = "frr-bgp-policy",
	.validate_candidate = bgp_model_policy_validate_candidate,
	.nodes = {
		{
			.xpath = POLICY "/as-path-list",
			.cbs.apply_finish = as_path_list_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = POLICY "/community-list",
			.cbs.apply_finish = community_list_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = POLICY "/large-community-list",
			.cbs.apply_finish = large_community_list_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = POLICY "/extended-community-list",
			.cbs.apply_finish = ext_community_list_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = POLICY "/community-alias",
			.cbs.apply_finish = alias_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = POLICY "/large-community-alias",
			.cbs.apply_finish = alias_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = NULL,
		},
	}
};
/* clang-format on */
