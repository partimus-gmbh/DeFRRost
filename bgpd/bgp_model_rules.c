// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of the BGP match lists (frr-bgp-policy) that read nothing but
 * the candidate tree.
 *
 * mgmtd and bgpd compile this file. mgmtd refuses at the commit what bgpd
 * would refuse, also while bgpd is away: otherwise mgmtd's running holds
 * what bgpd refuses at its start, and bgpd refuses all of it, valid parts
 * included, at every reconnect. bgpd runs the same code on what it
 * receives.
 *
 * Nothing here needs bgpd's state, parsers or attribute code. A value of a
 * standard community list entry is compared as the model types it: the
 * equality bgpd's lists use when they leave out an entry that repeats one
 * in front of it (community_list_dup_check()), as the values are built by
 * bgpd/bgp_model_policy.c. An extended community of the 4-byte-AS kind is
 * not the 2-byte-AS one with the same numbers, a well-known community is
 * the numbered one of its value.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frregex_real.h"
#include "northbound.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgp_community_wellknown.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_regex.h"

#define POLICY "/frr-bgp-policy:bgp-policy"

bool bgp_model_value_is(const struct lyd_node *inst, const char *path, const char *name)
{
	const struct lyd_node *leaf = inst ? yang_dnode_get(inst, path) : NULL;
	const struct lysc_type_enum *named;
	unsigned int at;
	bool known = false;

	if (!leaf)
		return false;
	named = (const struct lysc_type_enum *)((const struct lysc_node_leaf *)leaf->schema)->type;
	if (named->basetype == LY_TYPE_ENUM)
		for (at = 0; at < LYA_COUNT(named->enums); at++)
			if (!strcmp(named->enums[at].name, name))
				known = true;
	assertf(known, "the model has no value %s of %s", name, path);
	return !strcmp(yang_dnode_get_string(leaf, NULL), name);
}

/*
 * Regular expressions.
 */

/*
 * Character `_' has special mean.  It represents [,{}() ] and the
 * beginning of the line(^) and the end of the line ($).
 *
 * (^|[,{}() ]|$)
 */
bool bgp_regex_compile(struct frregex *regex, const char *regstr)
{
	/* Convert _ character to generic regular expression. */
	int i, j;
	int len;
	int magic = 0;
	char *magic_str;
	char magic_regexp[] = "(^|[,{}() ]|$)";
	int ret;

	len = strlen(regstr);
	for (i = 0; i < len; i++)
		if (regstr[i] == '_')
			magic++;

	magic_str = XMALLOC(MTYPE_TMP, len + (14 * magic) + 1);

	for (i = 0, j = 0; i < len; i++) {
		if (regstr[i] == '_') {
			memcpy(magic_str + j, magic_regexp, strlen(magic_regexp));
			j += strlen(magic_regexp);
		} else
			magic_str[j++] = regstr[i];
	}
	magic_str[j] = '\0';

	ret = regcomp(&regex->real, magic_str, REG_EXTENDED | REG_NOSUB);

	XFREE(MTYPE_TMP, magic_str);

	return ret == 0;
}

/* Whether regstr compiles as bgpd compiles it (bgp_regcomp()). */
static bool regex_compiles(const char *regstr)
{
	struct frregex regex;

	if (!bgp_regex_compile(&regex, regstr))
		return false;
	regfree(&regex.real);
	return true;
}

bool config_bgp_aspath_validate(const char *regstr)
{
	char valid_chars[] = "1234567890_^|[,{}() ]$*+.?-\\";

	if (strspn(regstr, valid_chars) == strlen(regstr))
		return true;
	return false;
}

const char *bgp_as_path_regex_refusal(const char *regstr)
{
	if (!regex_compiles(regstr))
		return "can't compile regexp";
	if (!config_bgp_aspath_validate(regstr))
		return "Invalid character in as-path access-list";
	return NULL;
}

/*
 * The lists of the tree.
 */

/* Whether child is a node of the name. */
static bool is_named(const struct lyd_node *child, const char *name)
{
	return !strcmp(child->schema->name, name);
}

static bool permits(const struct lyd_node *entry)
{
	return bgp_model_value_is(entry, "action", "permit");
}

/* What the AS path lists of a tree hold that bgpd refuses or leaves out. */
static int as_path_lists_validate(const struct lyd_node *policy, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *list, *entry, *other;
	const char *regex, *refusal;

	LY_LIST_FOR (lyd_child(policy), list) {
		if (!is_named(list, "as-path-list"))
			continue;
		LY_LIST_FOR (lyd_child(list), entry) {
			if (!is_named(entry, "entry"))
				continue;
			regex = yang_dnode_get_string(entry, "regex");
			refusal = bgp_as_path_regex_refusal(regex);
			if (refusal) {
				snprintfrr(errmsg, errmsg_len, "%s %s", refusal, regex);
				return NB_ERR_VALIDATION;
			}
			for (other = lyd_child(list); other != entry; other = other->next) {
				if (!is_named(other, "entry") || permits(other) != permits(entry) ||
				    strcmp(yang_dnode_get_string(other, "regex"), regex))
					continue;
				snprintfrr(errmsg, errmsg_len,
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
 * The values of a standard entry, as the model types them: a set, sorted
 * and without repeats, as bgpd holds the value it builds of them (a
 * community, large community or extended community attribute is a sorted
 * set). Two entries hold the same value when the sets are equal.
 */
struct typed_value {
	/* the kind of value, then its numbers */
	uint32_t part[4];
};

struct typed_values {
	struct typed_value *at;
	size_t count;
};

static void typed_add(struct typed_values *values, uint32_t kind, uint32_t one, uint32_t two,
		      uint32_t three)
{
	struct typed_value *value;

	values->at = XREALLOC(MTYPE_TMP, values->at, (values->count + 1) * sizeof(*values->at));
	value = &values->at[values->count++];
	value->part[0] = kind;
	value->part[1] = one;
	value->part[2] = two;
	value->part[3] = three;
}

static int typed_order(const void *one, const void *other)
{
	return memcmp(one, other, sizeof(struct typed_value));
}

static void typed_sort(struct typed_values *values)
{
	size_t from, to = 0;

	if (!values->count)
		return;
	qsort(values->at, values->count, sizeof(*values->at), typed_order);
	for (from = 1; from < values->count; from++)
		if (typed_order(&values->at[to], &values->at[from]))
			values->at[++to] = values->at[from];
	values->count = to + 1;
}

static bool typed_same(const struct typed_values *one, const struct typed_values *other)
{
	return one->count == other->count &&
	       !memcmp(one->at, other->at, one->count * sizeof(*one->at));
}

/* The well-known communities of the model, and the value bgpd reads for each. */
static const struct {
	const char *name;
	uint32_t value;
} well_known[] = {
	{ "no-export", COMMUNITY_NO_EXPORT },
	{ "no-advertise", COMMUNITY_NO_ADVERTISE },
	{ "local-as", COMMUNITY_LOCAL_AS },
	{ "no-peer", COMMUNITY_NO_PEER },
	{ "blackhole", COMMUNITY_BLACKHOLE },
	{ "graceful-shutdown", COMMUNITY_GSHUT },
	{ "accept-own", COMMUNITY_ACCEPT_OWN },
	{ "accept-own-nexthop", COMMUNITY_ACCEPT_OWN_NEXTHOP },
	{ "llgr-stale", COMMUNITY_LLGR_STALE },
	{ "no-llgr", COMMUNITY_NO_LLGR },
	{ "route-filter-v4", COMMUNITY_ROUTE_FILTER_v4 },
	{ "route-filter-v6", COMMUNITY_ROUTE_FILTER_v6 },
	{ "route-filter-translated-v4", COMMUNITY_ROUTE_FILTER_TRANSLATED_v4 },
	{ "route-filter-translated-v6", COMMUNITY_ROUTE_FILTER_TRANSLATED_v6 },
};

/*
 * A community is one 32-bit value, numbered or well-known: 65535:65281 is
 * no-export. false: a name bgpd has no value for.
 */
static bool community_typed(const struct lyd_node *entry, struct typed_values *values)
{
	const struct lyd_node *value;
	size_t at;

	LY_LIST_FOR (lyd_child(entry), value) {
		if (is_named(value, "community")) {
			typed_add(values, 0,
				  ((uint32_t)yang_dnode_get_uint16(value, "global-admin") << 16) |
					  yang_dnode_get_uint16(value, "local-admin"),
				  0, 0);
		} else if (is_named(value, "well-known")) {
			for (at = 0; at < array_size(well_known); at++)
				if (bgp_model_value_is(value, ".", well_known[at].name))
					break;
			if (at == array_size(well_known))
				return false;
			typed_add(values, 0, well_known[at].value, 0, 0);
		}
	}
	return true;
}

static bool large_community_typed(const struct lyd_node *entry, struct typed_values *values)
{
	const struct lyd_node *value;

	LY_LIST_FOR (lyd_child(entry), value)
		if (is_named(value, "large-community"))
			typed_add(values, 0, yang_dnode_get_uint32(value, "global-admin"),
				  yang_dnode_get_uint32(value, "local-data-1"),
				  yang_dnode_get_uint32(value, "local-data-2"));
	return true;
}

/*
 * An extended community: its subtype (set: route-target 1, route-origin 2)
 * and its encoding make its kind, as in its first two octets.
 */
static void ext_community_set_typed(const struct lyd_node *entry, const char *set,
				    uint32_t sub_type, struct typed_values *values)
{
	const struct lyd_node *parent = yang_dnode_get(entry, set);
	const struct lyd_node *value;
	struct in_addr ip;

	if (!parent)
		return;
	LY_LIST_FOR (lyd_child(parent), value) {
		if (is_named(value, "as2")) {
			typed_add(values, (sub_type << 2) | 0,
				  yang_dnode_get_uint16(value, "global-admin"),
				  yang_dnode_get_uint32(value, "local-admin"), 0);
		} else if (is_named(value, "ipv4")) {
			yang_dnode_get_ipv4(&ip, value, "global-admin");
			typed_add(values, (sub_type << 2) | 1, ntohl(ip.s_addr),
				  yang_dnode_get_uint16(value, "local-admin"), 0);
		} else if (is_named(value, "as4")) {
			typed_add(values, (sub_type << 2) | 2,
				  yang_dnode_get_uint32(value, "global-admin"),
				  yang_dnode_get_uint16(value, "local-admin"), 0);
		}
	}
}

static bool ext_community_typed(const struct lyd_node *entry, struct typed_values *values)
{
	ext_community_set_typed(entry, "route-target", 1, values);
	ext_community_set_typed(entry, "route-origin", 2, values);
	return true;
}

struct clist_kind {
	/* the list of the model */
	const char *node;
	/* the values of a standard entry; false: one bgpd does not read */
	bool (*typed)(const struct lyd_node *entry, struct typed_values *values);
};

/* clang-format off */
static const struct clist_kind clist_kinds[] = {
	{ .node = "community-list", .typed = community_typed },
	{ .node = "large-community-list", .typed = large_community_typed },
	{ .node = "extended-community-list", .typed = ext_community_typed },
};
/* clang-format on */

/*
 * The values of a standard entry, sorted: false where bgpd does not read
 * them, and bgpd reads no entry without a value.
 */
static bool clist_entry_typed(const struct clist_kind *kind, const struct lyd_node *entry,
			      struct typed_values *values)
{
	bool reads = kind->typed(entry, values);

	typed_sort(values);
	return reads && values->count;
}

/* What the lists of a kind hold in a tree that bgpd refuses or leaves out. */
static int clists_validate(const struct clist_kind *kind, const struct lyd_node *policy,
			   char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *list, *entry, *other;
	struct typed_values values, other_values;
	const char *regex_str = NULL;
	bool expanded, same, reads;
	const char *bad = NULL;

	LY_LIST_FOR (lyd_child(policy), list) {
		if (!is_named(list, kind->node))
			continue;
		expanded = bgp_model_value_is(list, "type", "expanded");
		LY_LIST_FOR (lyd_child(list), entry) {
			if (!is_named(entry, "entry"))
				continue;
			memset(&values, 0, sizeof(values));
			if (expanded) {
				regex_str = yang_dnode_get_string(entry, "regex");
				reads = regex_compiles(regex_str);
			} else {
				/* the values of the value clist_finish() builds */
				reads = clist_entry_typed(kind, entry, &values);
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
					memset(&other_values, 0, sizeof(other_values));
					same = clist_entry_typed(kind, other, &other_values) &&
					       typed_same(&other_values, &values);
					XFREE(MTYPE_TMP, other_values.at);
				}
				if (same)
					bad = "it repeats an entry in front of it";
			}
			XFREE(MTYPE_TMP, values.at);
			if (bad) {
				snprintfrr(errmsg, errmsg_len, "%s %s entry %s: %s", kind->node,
					   yang_dnode_get_string(list, "name"),
					   yang_dnode_get_string(entry, "sequence"), bad);
				return NB_ERR_VALIDATION;
			}
		}
	}
	return NB_OK;
}

/*
 * An alias names one community: of the two lists together. Its name never
 * reads as a community (community_alias_name_reads_as_community(), the
 * rule of the classic command too).
 */
static int aliases_validate(const struct lyd_node *policy, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *entry, *other;
	const char *alias;

	LY_LIST_FOR (lyd_child(policy), entry) {
		if (!is_named(entry, "community-alias") &&
		    !is_named(entry, "large-community-alias"))
			continue;
		alias = yang_dnode_get_string(entry, "alias");
		if (community_alias_name_reads_as_community(alias)) {
			snprintfrr(errmsg, errmsg_len, COMMUNITY_ALIAS_READS_AS_COMMUNITY, alias);
			return NB_ERR_VALIDATION;
		}
	}

	LY_LIST_FOR (lyd_child(policy), entry) {
		if (!is_named(entry, "large-community-alias"))
			continue;
		alias = yang_dnode_get_string(entry, "alias");
		LY_LIST_FOR (lyd_child(policy), other) {
			if (!is_named(other, "community-alias") ||
			    strcmp(yang_dnode_get_string(other, "alias"), alias))
				continue;
			snprintfrr(errmsg, errmsg_len,
				   "The alias %s names a community and a large community", alias);
			return NB_ERR_VALIDATION;
		}
	}
	return NB_OK;
}

int bgp_model_policy_rules(const struct nb_config *candidate, const struct nb_config_cbs *changes,
			   char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *policy;
	size_t at;
	int ret;

	policy = candidate->dnode ? yang_dnode_get(candidate->dnode, POLICY) : NULL;
	if (!policy)
		return NB_OK;
	ret = as_path_lists_validate(policy, errmsg, errmsg_len);
	for (at = 0; ret == NB_OK && at < array_size(clist_kinds); at++)
		ret = clists_validate(&clist_kinds[at], policy, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = aliases_validate(policy, errmsg, errmsg_len);
	return ret;
}

/* clang-format off */
const struct frr_yang_module_info frr_bgp_policy_cli_info = {
	.name = "frr-bgp-policy",
	.ignore_cfg_cbs = true,
	.validate_candidate = bgp_model_policy_rules,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */
