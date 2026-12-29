// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bgpd as a backend of mgmtd for the match lists of BGP (frr-bgp-policy).
 *
 * A list that a commit changes gets its entries from the tree in one step,
 * before the first callback of the commit. The route-maps and peers that use
 * it are told at the end. A community list takes values built from the
 * tree, not text, so a value keeps its kind and its sequence number.
 * What the setters refuse, and an entry they would leave out because it
 * repeats another one, is refused by the validation of the candidate,
 * before anything is applied: the rules of bgpd/bgp_model_rules.c, which
 * mgmtd runs at the commit too.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "log.h"
#include "northbound.h"
#include "policy_change.h"
#include "printfrr.h"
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
	vsnprintfrr(piece, sizeof(piece), fmt, ap);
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

static void as_path_list_build(const struct policy_change *change)
{
	const char *name = yang_dnode_get_string(change->policy, "name");
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_as_path_entry *entries = NULL, *new;
	const struct lyd_node *entry;
	enum bgp_cfg_result ret;
	char text[256];

	LY_LIST_FOR (change->gone ? NULL : lyd_child(change->policy), entry) {
		if (!is_named(entry, "entry"))
			continue;
		new = darr_append(entries);
		new->seq = yang_dnode_get_uint32(entry, "sequence");
		new->type = permits(entry) ? AS_FILTER_PERMIT : AS_FILTER_DENY;
		new->regstr = yang_dnode_get_string(entry, "regex");
	}
	ret = bgp_as_path_list_replace(name, entries, darr_len(entries), &out);
	darr_free(entries);
	bgp_model_out_line(&out, text, sizeof(text));
	if (ret != BGP_CFG_OK)
		zlog_err("BGP model: as-path-list %s was not applied (%s)", name, text);
}

/*
 * The three kinds of community lists. They differ in the values of a
 * standard entry: how the model writes them, and how bgpd's value of them
 * is built. The validation compares the typed values of the tree
 * (bgpd/bgp_model_rules.c), and the value built holds the same set of
 * them: the list takes it.
 */

struct clist_kind {
	/* the list of the model */
	const char *node;
	/* which lists of bgpd, and their two styles */
	int master;
	int standard;
	int expanded;
	/* the value of a standard entry */
	void *(*build)(const struct lyd_node *entry);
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

/* The colors of an entry (RFC 9256 section 8.8.1) are added to ecom. */
static void ext_community_colors(const struct lyd_node *entry, struct ecommunity *ecom)
{
	const struct lyd_node *value;
	struct ecommunity_val eval;

	LY_LIST_FOR (lyd_child(entry), value) {
		if (!is_named(value, "color"))
			continue;
		encode_color(yang_dnode_get_uint32(value, "value"),
			     yang_dnode_get_uint8(value, "co-bits"), &eval);
		ecommunity_add_val(ecom, &eval, false, false);
	}
}

static void *ext_community_build(const struct lyd_node *entry)
{
	struct ecommunity *ecom = ecommunity_new();

	ext_community_set_values(entry, "route-target", ECOMMUNITY_ROUTE_TARGET, ecom);
	ext_community_set_values(entry, "route-origin", ECOMMUNITY_SITE_ORIGIN, ecom);
	ext_community_colors(entry, ecom);
	if (!ecom->size)
		ecommunity_free(&ecom);
	return ecom;
}

static const struct clist_kind community_kind = {
	.node = "community-list",
	.master = COMMUNITY_LIST_MASTER,
	.standard = COMMUNITY_LIST_STANDARD,
	.expanded = COMMUNITY_LIST_EXPANDED,
	.build = standard_community_build,
};

static const struct clist_kind large_community_kind = {
	.node = "large-community-list",
	.master = LARGE_COMMUNITY_LIST_MASTER,
	.standard = LARGE_COMMUNITY_LIST_STANDARD,
	.expanded = LARGE_COMMUNITY_LIST_EXPANDED,
	.build = large_community_build,
};

static const struct clist_kind ext_community_kind = {
	.node = "extended-community-list",
	.master = EXTCOMMUNITY_LIST_MASTER,
	.standard = EXTCOMMUNITY_LIST_STANDARD,
	.expanded = EXTCOMMUNITY_LIST_EXPANDED,
	.build = ext_community_build,
};

static void clist_build(const struct clist_kind *kind, const struct policy_change *change)
{
	const char *name = yang_dnode_get_string(change->policy, "name");
	struct community_list_value *values = NULL, *new;
	const struct lyd_node *entry;
	const char *error;
	size_t i;
	bool expanded;

	expanded = !change->gone && bgp_model_value_is(change->policy, "type", "expanded");
	LY_LIST_FOR (change->gone ? NULL : lyd_child(change->policy), entry) {
		if (!is_named(entry, "entry"))
			continue;
		new = darr_append(values);
		memset(new, 0, sizeof(*new));
		/* a number: the text read by atol() saturates where long is 32 bits */
		new->seq = yang_dnode_get_uint32(entry, "sequence");
		new->direct = permits(entry) ? COMMUNITY_PERMIT : COMMUNITY_DENY;
		if (expanded)
			new->regex = yang_dnode_get_string(entry, "regex");
		else
			new->value = kind->build(entry);
	}
	community_list_replace(kind->master, name, expanded ? kind->expanded : kind->standard,
			       values, darr_len(values));

	for (i = 0; i < darr_len(values); i++) {
		if (values[i].ret >= 0)
			continue;
		error = community_list_error_text(values[i].ret);
		zlog_err("BGP model: %s %s entry %" PRId64 " was not applied (%s)", kind->node,
			 name, values[i].seq, error ? error : "no text");
	}
	darr_free(values);
}

/*
 * The aliases of communities and of large communities are one kind of object
 * in bgpd. They are all built together: two of them can change places.
 */
static void aliases_build(const struct lyd_node *tree)
{
	struct community_alias_value *values = NULL, *new;
	const struct lyd_node *policy, *entry;
	uint i;

	policy = tree ? yang_dnode_get(tree, POLICY) : NULL;
	LY_LIST_FOR (policy ? lyd_child(policy) : NULL, entry) {
		if (!is_named(entry, "community-alias") &&
		    !is_named(entry, "large-community-alias"))
			continue;
		new = darr_append(values);
		new->alias = yang_dnode_get_string(entry, "alias");
		if (is_named(entry, "community-alias"))
			new->community = darr_sprintf("%u:%u",
						      yang_dnode_get_uint16(entry, "global-admin"),
						      yang_dnode_get_uint16(entry, "local-admin"));
		else
			new->community = darr_sprintf("%u:%u:%u",
						      yang_dnode_get_uint32(entry, "global-admin"),
						      yang_dnode_get_uint32(entry, "local-data-1"),
						      yang_dnode_get_uint32(entry, "local-data-2"));
	}
	bgp_community_aliases_replace(values, darr_len(values));
	for (i = 0; i < darr_len(values); i++)
		darr_free(values[i].community);
	darr_free(values);
}

/*
 * Before the first callback of a commit: each list that it changes gets its
 * entries from the tree in one step, so whoever is called by the commit finds
 * the lists as it leaves them.
 */
static void bgp_model_policy_apply_ahead(const struct nb_config_cbs *changes,
					 const struct lyd_node *tree)
{
	static const struct clist_kind *const clists[] = {
		&community_kind,
		&large_community_kind,
		&ext_community_kind,
	};
	struct policy_change *all = policy_changes_gather(changes, tree, "frr-bgp-policy");
	bool aliases = false;
	size_t from, i;

	for (from = 0; from < darr_len(all); from = policy_changes_end(all, from)) {
		if (is_named(all[from].policy, "as-path-list"))
			as_path_list_build(&all[from]);
		else if (is_named(all[from].policy, "community-alias") ||
			 is_named(all[from].policy, "large-community-alias"))
			aliases = true;
		for (i = 0; i < array_size(clists); i++)
			if (is_named(all[from].policy, clists[i]->node))
				clist_build(clists[i], &all[from]);
	}
	if (aliases)
		aliases_build(tree);
	darr_free(all);
}

/* The rules mgmtd runs at the commit too (bgpd/bgp_model_rules.c). */
static int bgp_model_policy_validate_candidate(const struct nb_config *candidate,
					       const struct nb_config_cbs *changes, char *errmsg,
					       size_t errmsg_len)
{
	return bgp_model_policy_rules(candidate, changes, errmsg, errmsg_len);
}

const struct frr_yang_module_info frr_bgp_policy_info = {
	.name = "frr-bgp-policy",
	.ignore_cfg_cbs = true,
	.validate_candidate = bgp_model_policy_validate_candidate,
	.apply_ahead = bgp_model_policy_apply_ahead,
	.nodes = {
		{
			.xpath = NULL,
		},
	},
};
