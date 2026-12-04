// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bgpd as a backend of mgmtd for the match lists of BGP (frr-bgp-policy).
 *
 * Every list is one northbound object. A list that changed is made anew
 * from the tree in one step of bgpd's, whose route-maps and peers are told
 * once the list is complete. A community list takes values built from the
 * tree, not text, so a value keeps its kind and its sequence number.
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
	struct bgp_as_path_entry *entries = NULL;
	const struct lyd_node *entry;
	enum bgp_cfg_result ret;
	size_t count = 0;
	char text[256];

	if (!args->deleted) {
		LY_LIST_FOR (lyd_child(args->dnode), entry) {
			if (!is_named(entry, "entry"))
				continue;
			entries = XREALLOC(MTYPE_TMP, entries, (count + 1) * sizeof(*entries));
			entries[count].seq = yang_dnode_get_uint32(entry, "sequence");
			entries[count].type = permits(entry) ? AS_FILTER_PERMIT : AS_FILTER_DENY;
			entries[count].regstr = yang_dnode_get_string(entry, "regex");
			count++;
		}
	}
	/* in one step: route-maps and peers see the list complete, never half made */
	ret = bgp_as_path_list_replace(name, entries, count, &out);
	XFREE(MTYPE_TMP, entries);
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
 * standard entry: how the model writes them, and how bgpd's value of them
 * is built. The value built is the one the validation compares and the one
 * the list takes, so both see the same value.
 */

struct clist_kind {
	/* the list of the model */
	const char *node;
	/* which lists of bgpd, and their two styles */
	int master;
	int standard;
	int expanded;
	/* the value of a standard entry, NULL where bgpd does not read it */
	void *(*build)(const struct lyd_node *entry);
	/* two values are equal */
	bool (*same)(const void *one, const void *other);
	void (*free)(void *built);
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

static void *standard_community_build(const struct lyd_node *entry)
{
	char *text = standard_community_values(entry);
	struct community *com = community_str2com(text ? text : "");

	XFREE(MTYPE_TMP, text);
	return com;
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

static void *large_community_build(const struct lyd_node *entry)
{
	char *text = large_community_values(entry);
	struct lcommunity *lcom = lcommunity_str2com(text ? text : "");

	XFREE(MTYPE_TMP, text);
	return lcom;
}

static void large_community_read_free(void *parsed)
{
	struct lcommunity *lcom = parsed;

	lcommunity_free(&lcom);
}

/*
 * The values of one subtype (set: route-target or route-origin) are added
 * to ecom, each of the encoding of its list: a text would lose it, bgpd
 * reads an AS below 65536 as the 2-byte-AS kind.
 */
static void ext_community_set_values(const struct lyd_node *entry, const char *set,
				     uint8_t sub_type, struct ecommunity *ecom)
{
	const struct lyd_node *values = yang_dnode_get(entry, set);
	const struct lyd_node *value;
	struct ecommunity_val eval;
	struct in_addr ip;

	if (!values)
		return;
	LY_LIST_FOR (lyd_child(values), value) {
		memset(&eval, 0, sizeof(eval));
		if (is_named(value, "as2")) {
			encode_route_target_as(yang_dnode_get_uint16(value, "global-admin"),
					       yang_dnode_get_uint32(value, "local-admin"), &eval,
					       true);
		} else if (is_named(value, "ipv4")) {
			yang_dnode_get_ipv4(&ip, value, "global-admin");
			encode_route_target_ip(&ip, yang_dnode_get_uint16(value, "local-admin"),
					       &eval, true);
		} else if (is_named(value, "as4")) {
			encode_route_target_as4(yang_dnode_get_uint32(value, "global-admin"),
						yang_dnode_get_uint16(value, "local-admin"), &eval,
						true);
		} else {
			continue;
		}
		/* the encoders write the route target subtype */
		eval.val[1] = sub_type;
		ecommunity_add_val(ecom, &eval, false, false);
	}
}

static void *ext_community_build(const struct lyd_node *entry)
{
	struct ecommunity *ecom = ecommunity_new();

	ext_community_set_values(entry, "route-target", ECOMMUNITY_ROUTE_TARGET, ecom);
	ext_community_set_values(entry, "route-origin", ECOMMUNITY_SITE_ORIGIN, ecom);
	if (!ecom->size)
		ecommunity_free(&ecom);
	return ecom;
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
	.build = standard_community_build,
	.same = standard_community_same, .free = standard_community_free,
};

static const struct clist_kind large_community_kind = {
	.node = "large-community-list",
	.master = LARGE_COMMUNITY_LIST_MASTER,
	.standard = LARGE_COMMUNITY_LIST_STANDARD, .expanded = LARGE_COMMUNITY_LIST_EXPANDED,
	.build = large_community_build,
	.same = lcommunity_cmp, .free = large_community_read_free,
};

static const struct clist_kind ext_community_kind = {
	.node = "extended-community-list",
	.master = EXTCOMMUNITY_LIST_MASTER,
	.standard = EXTCOMMUNITY_LIST_STANDARD, .expanded = EXTCOMMUNITY_LIST_EXPANDED,
	.build = ext_community_build,
	.same = ecommunity_cmp, .free = ext_community_read_free,
};
/* clang-format on */

static void clist_finish(const struct clist_kind *kind, struct nb_cb_apply_finish_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct community_list_value *values = NULL;
	const struct lyd_node *entry;
	const char *error;
	size_t count = 0, i;
	bool expanded;

	expanded = !args->deleted && bgp_model_value_is(args->dnode, "type", "expanded");
	if (!args->deleted) {
		LY_LIST_FOR (lyd_child(args->dnode), entry) {
			if (!is_named(entry, "entry"))
				continue;
			values = XREALLOC(MTYPE_TMP, values, (count + 1) * sizeof(*values));
			memset(&values[count], 0, sizeof(*values));
			/* a number: the text read by atol() saturates where long is 32 bits */
			values[count].seq = yang_dnode_get_uint32(entry, "sequence");
			values[count].direct = permits(entry) ? COMMUNITY_PERMIT : COMMUNITY_DENY;
			if (expanded)
				values[count].regex = yang_dnode_get_string(entry, "regex");
			else
				values[count].value = kind->build(entry);
			count++;
		}
	}
	community_list_replace(bgp_clist, kind->master, name,
			       expanded ? kind->expanded : kind->standard, values, count);

	/* the entries are in the order of the tree */
	i = 0;
	LY_LIST_FOR (args->deleted ? NULL : lyd_child(args->dnode), entry) {
		if (!is_named(entry, "entry"))
			continue;
		if (values[i].ret < 0) {
			error = community_list_error_text(values[i].ret);
			zlog_err("BGP model: %s %s entry %s was not applied (%s)", kind->node,
				 name, yang_dnode_get_string(entry, "sequence"),
				 error ? error : "no text");
		}
		i++;
	}
	XFREE(MTYPE_TMP, values);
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
	const char *regex_str = NULL;
	void *built, *other_built;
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
			built = NULL;
			if (expanded) {
				regex_str = yang_dnode_get_string(entry, "regex");
				regex = bgp_regcomp(regex_str);
				reads = regex != NULL;
				if (regex)
					bgp_regex_free(regex);
			} else {
				/* the value the list takes in clist_finish() */
				built = kind->build(entry);
				reads = built != NULL;
			}
			if (!reads)
				bad = "its value is not one bgpd reads";
			/* the entries in front of it: bgpd leaves a repeated one out */
			for (other = lyd_child(list); !bad && other != entry; other = other->next) {
				if (!is_named(other, "entry") || permits(other) != permits(entry))
					continue;
				if (expanded) {
					same = !strcmp(yang_dnode_get_string(other, "regex"),
						       regex_str);
				} else {
					other_built = kind->build(other);
					same = other_built && kind->same(other_built, built);
					if (other_built)
						kind->free(other_built);
				}
				if (same)
					bad = "it repeats an entry in front of it";
			}
			if (built)
				kind->free(built);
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
