// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of the BGP models that read nothing but the candidate tree: of
 * the match lists (frr-bgp-policy) and of the instances and their
 * neighbors (frr-bgp), with the resolver and the leaf table of the
 * neighbors that bgpd reads them by.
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

#include "darr.h"
#include "frregex_real.h"
#include "frrstr.h"
/* the primary address of a tenant */
#include "ipaddr.h"
#include "jhash.h"
/* the addresses of the default VRF */
#include "memory.h"
#include "northbound.h"
#include "prefix.h"
#include "printfrr.h"
#include "sockunion.h"
#include "typesafe.h"
/* the name of the default VRF */
#include "vrf.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgp_community_wellknown.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_dpath.h"
#include "bgpd/bgp_model_policy_refs.h"
#include "bgpd/bgp_regex.h"
/* zebra's table of the EVPN service leaves */
#include "zebra/zebra_services.h"

#define POLICY "/frr-bgp-policy:bgp-policy"

/* Whether the leaf of schema has the named value name. */
static bool schema_has_value(const struct lysc_node *schema, const char *name)
{
	const struct lysc_type_enum *named;
	unsigned int at;

	named = (const struct lysc_type_enum *)((const struct lysc_node_leaf *)schema)->type;
	if (named->basetype == LY_TYPE_ENUM)
		for (at = 0; at < LYA_COUNT(named->enums); at++)
			if (!strcmp(named->enums[at].name, name))
				return true;
	return false;
}

/* Whether leaf, NULL where the tree has none, has the named value name. */
static bool leaf_is(const struct lyd_node *leaf, const char *name)
{
	if (!leaf)
		return false;
	assertf(schema_has_value(leaf->schema, name), "the model has no value %s of %s", name,
		leaf->schema->name);
	return !strcmp(yang_dnode_get_string(leaf, NULL), name);
}

bool bgp_model_value_is(const struct lyd_node *inst, const char *path, const char *name)
{
	return leaf_is(inst ? yang_dnode_get(inst, path) : NULL, name);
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

/*
 * The child of node of the name, NULL without one. The lists have thousands of
 * entries, and a path is a parse and an evaluation for each.
 */
static const struct lyd_node *child_of(const struct lyd_node *node, const char *name)
{
	const struct lyd_node *child;

	LY_LIST_FOR (lyd_child(node), child)
		if (is_named(child, name))
			return child;
	return NULL;
}

/*
 * What the entries of a list hold, each with its action, to find a repeated
 * one in one pass: the value as octets, a text or typed values.
 */
PREDECL_HASH(held_values);

struct held_value {
	struct held_values_item item;
	const struct lyd_node *entry;
	bool permit;
	size_t size;
	uint8_t value[];
};

static int held_value_cmp(const struct held_value *one, const struct held_value *other)
{
	int ret = numcmp(one->permit, other->permit);

	if (!ret)
		ret = numcmp(one->size, other->size);
	return ret ? ret : memcmp(one->value, other->value, one->size);
}

static uint32_t held_value_hash(const struct held_value *held)
{
	return jhash(held->value, held->size, held->permit);
}

DECLARE_HASH(held_values, struct held_value, item, held_value_cmp, held_value_hash);

/* The entry that holds the value with this action already, NULL: now entry does. */
static const struct lyd_node *held_before(struct held_values_head *held,
					  const struct lyd_node *entry, bool permit,
					  const void *value, size_t size)
{
	struct held_value *own = XMALLOC(MTYPE_TMP, sizeof(*own) + size), *first;

	own->entry = entry;
	own->permit = permit;
	own->size = size;
	memcpy(own->value, value, size);
	first = held_values_add(held, own);
	if (!first)
		return NULL;
	XFREE(MTYPE_TMP, own);
	return first->entry;
}

static void held_values_end(struct held_values_head *held)
{
	struct held_value *one;

	while ((one = held_values_pop(held)))
		XFREE(MTYPE_TMP, one);
	held_values_fini(held);
}

static bool permits(const struct lyd_node *entry)
{
	return leaf_is(child_of(entry, "action"), "permit");
}

/* What an AS path list holds that bgpd refuses or leaves out. */
static int as_path_list_validate(const struct lyd_node *list, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *entry, *first;
	struct held_values_head held;
	const char *regex, *refusal;
	int ret = NB_OK;

	held_values_init(&held);
	LY_LIST_FOR (lyd_child(list), entry) {
		if (!is_named(entry, "entry"))
			continue;
		regex = yang_dnode_get_string(child_of(entry, "regex"), NULL);
		refusal = bgp_as_path_regex_refusal(regex);
		if (refusal) {
			snprintfrr(errmsg, errmsg_len, "%s %s", refusal, regex);
			ret = NB_ERR_VALIDATION;
			break;
		}
		first = held_before(&held, entry, permits(entry), regex, strlen(regex));
		if (first) {
			snprintfrr(errmsg, errmsg_len, "as-path-list %s: entry %s repeats entry %s",
				   yang_dnode_get_string(list, "name"),
				   yang_dnode_get_string(entry, "sequence"),
				   yang_dnode_get_string(first, "sequence"));
			ret = NB_ERR_VALIDATION;
			break;
		}
	}
	held_values_end(&held);
	return ret;
}

static int as_path_lists_validate(const struct lyd_node *policy, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *list;
	int ret = NB_OK;

	LY_LIST_FOR (lyd_child(policy), list) {
		if (is_named(list, "as-path-list"))
			ret = as_path_list_validate(list, errmsg, errmsg_len);
		if (ret != NB_OK)
			break;
	}
	return ret;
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

static uint16_t number16_of(const struct lyd_node *value, const char *leaf)
{
	return yang_dnode_get_uint16(child_of(value, leaf), NULL);
}

static uint32_t number32_of(const struct lyd_node *value, const char *leaf)
{
	return yang_dnode_get_uint32(child_of(value, leaf), NULL);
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
				  ((uint32_t)number16_of(value, "global-admin") << 16) |
					  number16_of(value, "local-admin"),
				  0, 0);
		} else if (is_named(value, "well-known")) {
			for (at = 0; at < array_size(well_known); at++)
				if (leaf_is(value, well_known[at].name))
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
			typed_add(values, 0, number32_of(value, "global-admin"),
				  number32_of(value, "local-data-1"),
				  number32_of(value, "local-data-2"));
	return true;
}

/*
 * An extended community: its subtype (set: route-target 1, route-origin 2,
 * a color 3) and its encoding make its kind, as in its first two octets.
 */
static void ext_community_set_typed(const struct lyd_node *entry, const char *set,
				    uint32_t sub_type, struct typed_values *values)
{
	const struct lyd_node *parent = child_of(entry, set);
	const struct lyd_node *value;
	struct in_addr ip;

	if (!parent)
		return;
	LY_LIST_FOR (lyd_child(parent), value) {
		if (is_named(value, "as2")) {
			typed_add(values, (sub_type << 2) | 0, number16_of(value, "global-admin"),
				  number32_of(value, "local-admin"), 0);
		} else if (is_named(value, "ipv4")) {
			yang_dnode_get_ipv4(&ip, child_of(value, "global-admin"), NULL);
			typed_add(values, (sub_type << 2) | 1, ntohl(ip.s_addr),
				  number16_of(value, "local-admin"), 0);
		} else if (is_named(value, "as4")) {
			typed_add(values, (sub_type << 2) | 2, number32_of(value, "global-admin"),
				  number16_of(value, "local-admin"), 0);
		}
	}
}

static bool ext_community_typed(const struct lyd_node *entry, struct typed_values *values)
{
	const struct lyd_node *value;

	ext_community_set_typed(entry, "route-target", 1, values);
	ext_community_set_typed(entry, "route-origin", 2, values);
	/* a color: kind 3, its Color-Only bits and its value */
	LY_LIST_FOR (lyd_child(entry), value)
		if (is_named(value, "color"))
			typed_add(values, 3 << 2,
				  yang_dnode_get_uint8(child_of(value, "co-bits"), NULL),
				  number32_of(value, "value"), 0);
	return true;
}

struct clist_kind {
	/* the list of the model */
	const char *node;
	/* the values of a standard entry; false: one bgpd does not read */
	bool (*typed)(const struct lyd_node *entry, struct typed_values *values);
};

static const struct clist_kind clist_kinds[] = {
	{ .node = "community-list", .typed = community_typed },
	{ .node = "large-community-list", .typed = large_community_typed },
	{ .node = "extended-community-list", .typed = ext_community_typed },
};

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

/*
 * Why bgpd refuses an entry or leaves it out as one held already, NULL for
 * one it takes.
 */
static const char *clist_entry_bad(const struct clist_kind *kind, const struct lyd_node *entry,
				   bool expanded, struct held_values_head *held)
{
	struct typed_values values = {};
	const void *value;
	size_t size;
	bool reads, repeats;

	if (expanded) {
		value = yang_dnode_get_string(child_of(entry, "regex"), NULL);
		size = strlen(value);
		reads = regex_compiles(value);
	} else {
		/* the values of the value clist_finish() builds */
		reads = clist_entry_typed(kind, entry, &values);
		value = values.at;
		size = values.count * sizeof(*values.at);
	}
	/* the entries in front of it: bgpd leaves a repeated one out */
	repeats = reads && held_before(held, entry, permits(entry), value, size);
	XFREE(MTYPE_TMP, values.at);
	if (!reads)
		return "its value is not one bgpd reads";
	return repeats ? "it repeats an entry in front of it" : NULL;
}

static int clist_validate(const struct clist_kind *kind, const struct lyd_node *list, char *errmsg,
			  size_t errmsg_len)
{
	bool expanded = leaf_is(child_of(list, "type"), "expanded");
	const struct lyd_node *entry;
	struct held_values_head held;
	const char *bad = NULL;

	held_values_init(&held);
	LY_LIST_FOR (lyd_child(list), entry) {
		if (!is_named(entry, "entry"))
			continue;
		bad = clist_entry_bad(kind, entry, expanded, &held);
		if (bad) {
			snprintfrr(errmsg, errmsg_len, "%s %s entry %s: %s", kind->node,
				   yang_dnode_get_string(list, "name"),
				   yang_dnode_get_string(entry, "sequence"), bad);
			break;
		}
	}
	held_values_end(&held);
	return bad ? NB_ERR_VALIDATION : NB_OK;
}

/* What the lists of a kind hold in a tree that bgpd refuses or leaves out. */
static int clists_validate(const struct clist_kind *kind, const struct lyd_node *policy,
			   char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *list;
	int ret = NB_OK;

	LY_LIST_FOR (lyd_child(policy), list) {
		if (is_named(list, kind->node))
			ret = clist_validate(kind, list, errmsg, errmsg_len);
		if (ret != NB_OK)
			break;
	}
	return ret;
}

/*
 * An alias names one community: of the two lists together. Its name never
 * reads as a community (community_alias_name_reads_as_community(), the
 * rule of the classic command too).
 */
static int aliases_validate(const struct lyd_node *policy, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *entry;
	struct held_values_head held;
	const char *alias;
	int ret = NB_OK;

	LY_LIST_FOR (lyd_child(policy), entry) {
		if (!is_named(entry, "community-alias") &&
		    !is_named(entry, "large-community-alias"))
			continue;
		alias = yang_dnode_get_string(child_of(entry, "alias"), NULL);
		if (community_alias_name_reads_as_community(alias)) {
			snprintfrr(errmsg, errmsg_len, COMMUNITY_ALIAS_READS_AS_COMMUNITY, alias);
			return NB_ERR_VALIDATION;
		}
	}

	held_values_init(&held);
	LY_LIST_FOR (lyd_child(policy), entry) {
		if (!is_named(entry, "community-alias"))
			continue;
		alias = yang_dnode_get_string(child_of(entry, "alias"), NULL);
		held_before(&held, entry, true, alias, strlen(alias));
	}
	LY_LIST_FOR (lyd_child(policy), entry) {
		const struct lyd_node *first;

		if (!is_named(entry, "large-community-alias"))
			continue;
		alias = yang_dnode_get_string(child_of(entry, "alias"), NULL);
		first = held_before(&held, entry, true, alias, strlen(alias));
		/* two of one list with one name are refused by the model */
		if (!first || !is_named(first, "community-alias"))
			continue;
		snprintfrr(errmsg, errmsg_len,
			   "The alias %s names a community and a large community", alias);
		ret = NB_ERR_VALIDATION;
		break;
	}
	held_values_end(&held);
	return ret;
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

const struct frr_yang_module_info frr_bgp_policy_cli_info = {
	.name = "frr-bgp-policy",
	.ignore_cfg_cbs = true,
	.validate_candidate = bgp_model_policy_rules,
	.nodes = { { .xpath = NULL } },
};

/*
 * The instances (frr-bgp).
 */

bool bgp_model_written(const struct lyd_node *inst, const char *path)
{
	return inst && yang_dnode_exists(inst, path);
}

bool bgp_model_written_itself(const struct lyd_node *inst, const char *path)
{
	const struct lyd_node *leaf = inst ? yang_dnode_get(inst, path) : NULL;

	return leaf && !CHECK_FLAG(leaf->flags, LYD_DEFAULT);
}

uint32_t bgp_model_leaf_number(const struct lyd_node *inst, const char *path, uint32_t dflt)
{
	if (!bgp_model_written(inst, path))
		return dflt;
	return strtoul(yang_dnode_get_string(inst, "%s", path), NULL, 10);
}

/*
 * bgpd keeps such a setting in each instance and nowhere else, so an
 * instance's own value wins by being the one that is read.
 */
const struct lyd_node *bgp_model_shared(const struct lyd_node *inst, const struct lyd_node *all,
					const char *path)
{
	return bgp_model_written(inst, path) ? inst : all;
}

/* Whether node is an entry of the views below top (/frr-bgp:bgp). */
static bool is_view(const struct lyd_node *top, const struct lyd_node *node)
{
	return node->schema && node->schema->module == top->schema->module &&
	       !strcmp(node->schema->name, "view");
}

const struct lyd_node *bgp_model_next_view(const struct lyd_node *top, const struct lyd_node *at)
{
	const struct lyd_node *node;

	if (!top)
		return NULL;
	for (node = at ? at->next : lyd_child(top); node; node = node->next)
		if (is_view(top, node))
			return node;
	return NULL;
}

int bgp_model_view_refused(const char *name, char *errmsg, size_t errmsg_len)
{
	char text[512];

	strlcpy(text, errmsg, sizeof(text));
	snprintfrr(errmsg, errmsg_len, "view %s: %s", name, text);
	return NB_ERR_VALIDATION;
}

bool bgp_shutdown_message_refused(size_t len, char *text, size_t size)
{
	if (len <= BGP_ADMIN_SHUTDOWN_MSG_LEN)
		return false;
	snprintfrr(text, size, "%% Shutdown message size exceeded %d", BGP_ADMIN_SHUTDOWN_MSG_LEN);
	return true;
}

bool bgp_update_delay_wait_refused(uint16_t update_delay, uint16_t establish_wait, char *text,
				   size_t size)
{
	if (update_delay >= establish_wait)
		return false;
	strlcpy(text, "%Failed: update-delay less than the establish-wait!", size);
	return true;
}

/*
 * The settings of an instance that a view does not have, because a view
 * installs no routes in the RIB: whether routes wait for their install
 * (the classic setter returns at once for a view,
 * bgp_suppress_fib_pending_set()), and how long zebra keeps the routes of
 * the instance after a restart (zebra keeps that per VRF, and the VRF of a
 * view is the default VRF, the one of vrf default). The rules refuse them written in
 * a view, and a view does not take them from all instances.
 */
static const char *const not_of_view[] = {
	"advertise-after-fib-install",
	"advertise-after-fib-install-delay",
	"graceful-restart/rib-stale-time",
};

bool bgp_model_view_has(const char *path)
{
	size_t i;

	for (i = 0; i < array_size(not_of_view); i++)
		if (!strcmp(path, not_of_view[i]))
			return false;
	return true;
}

/*
 * The settings of an instance (a view, the BGP of a vrf entry), outside the
 * neighbors, groups and address families, that the model has and bgpd
 * does not build yet. A tree that writes a leaf below one of them itself
 * is refused, so that no commit succeeds that changes nothing in bgpd. A
 * setting bgpd builds has no row.
 *
 * The neighbors, interface neighbors and groups of the BGP of an
 * vrf entry and the neighbors and groups of a view are checked leaf by leaf against the leaf table
 * (bgp_model_neighbor_leaves), the address families of every instance
 * against the tables of bgpd/bgp_model_af_rules.c. A view's interface
 * neighbors are refused before with their own text (view_validate()).
 */
static const char *const not_built_instance[] = {
	"srv6",
	"best-path/prefer-mpls-over-srv6",
};

/* The first leaf at or below node that the tree writes itself and that is no list key. */
static const struct lyd_node *first_written_below(const struct lyd_node *node)
{
	struct lyd_node *at;

	LYD_TREE_DFS_BEGIN (node, at) {
		if (CHECK_FLAG(at->schema->nodetype, LYS_LEAF | LYS_LEAFLIST) &&
		    !CHECK_FLAG(at->flags, LYD_DEFAULT) && !lysc_is_key(at->schema))
			return at;
		LYD_TREE_DFS_END(node, at);
	}
	return NULL;
}

/*
 * The first leaf that a tree writes itself below a row of rows, from node.
 * entries: the rows are lists whose every entry counts, an entry that
 * writes no leaf but its key as itself.
 */
static const struct lyd_node *not_built_written(const struct lyd_node *node,
						const char *const *rows, size_t count, bool entries)
{
	const struct lyd_node *leaf = NULL;
	struct ly_set *set;
	LY_ERR err;
	uint32_t at;
	size_t i;

	for (i = 0; !leaf && i < count; i++) {
		set = NULL;
		err = lyd_find_xpath(node, rows[i], &set);
		/* a path libyang cannot evaluate is a defect of the table */
		assertf(err == LY_SUCCESS, "no data path: %s", rows[i]);
		for (at = 0; !leaf && at < set->count; at++) {
			leaf = first_written_below(set->dnodes[at]);
			if (!leaf && entries)
				leaf = set->dnodes[at];
		}
		ly_set_free(set, NULL);
	}
	return leaf;
}

/* The refusal of a setting bgpd does not build, by the path of node. */
static int not_built_refused(const struct lyd_node *node, char *errmsg, size_t errmsg_len)
{
	char xpath[XPATH_MAXLEN];

	yang_dnode_get_path(node, xpath, sizeof(xpath));
	snprintfrr(errmsg, errmsg_len, "%s: %s", xpath, BGP_MODEL_NOT_BUILT);
	return NB_ERR_VALIDATION;
}

/* The first entry of a list, or leaf the tree writes itself and that is no key, at or below node. */
static const struct lyd_node *first_set_below(const struct lyd_node *node)
{
	struct lyd_node *at;

	LYD_TREE_DFS_BEGIN (node, at) {
		if (at->schema->nodetype == LYS_LIST)
			return at;
		if (CHECK_FLAG(at->schema->nodetype, LYS_LEAF | LYS_LEAFLIST) &&
		    !CHECK_FLAG(at->flags, LYD_DEFAULT) && !lysc_is_key(at->schema))
			return at;
		LYD_TREE_DFS_END(node, at);
	}
	return NULL;
}

/*
 * The families of the neighbors of inst that it has not (labeled unicast
 * in a view or tenant, the families of vrf default only in a tenant,
 * EVPN outside the underlay's BGP, bgp_model_fam_of_instance()): the
 * first node that a neighbor, interface neighbor, group or the
 * neighbor-defaults of inst sets in such a family is refused as not of
 * the family. The families of the instance itself are its tables'
 * (bgp_model_af_validate()).
 */
static int neighbor_families_of_kind(const struct lyd_node *inst, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *entry, *families, *family, *node;
	char xpath[XPATH_MAXLEN];

	LY_LIST_FOR (lyd_child(inst), entry) {
		if (!is_named(entry, "neighbor") && !is_named(entry, "group") &&
		    !is_named(entry, "neighbor-defaults") &&
		    !bgp_model_is_interface_neighbor(entry))
			continue;
		families = yang_dnode_get(entry, "address-family");
		if (!families)
			continue;
		LY_LIST_FOR (lyd_child(families), family) {
			/* the family table's answer */
			if (bgp_model_fam_of_instance(bgp_model_fam_by_name(family->schema->name),
						      inst))
				continue;
			node = first_set_below(family);
			if (!node)
				continue;
			yang_dnode_get_path(node, xpath, sizeof(xpath));
			snprintfrr(errmsg, errmsg_len, "%s: %s", xpath, BGP_MODEL_NOT_OF_FAMILY);
			return NB_ERR_VALIDATION;
		}
	}
	return NB_OK;
}

/*
 * The service domain of a session in an instance that exchanges no EVPN
 * routes of a domain (a view, the BGP of a vrf entry other than the
 * underlay, bgp_model_is_underlay()): the first neighbor, interface
 * neighbor or group of inst that writes it is refused by the path of the
 * leaf.
 */
static int neighbor_domain_of_kind(const struct lyd_node *inst, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *entry, *item;
	char xpath[XPATH_MAXLEN];

	if (bgp_model_is_underlay(inst))
		return NB_OK;
	LY_LIST_FOR (lyd_child(inst), entry) {
		if (!is_named(entry, "neighbor") && !is_named(entry, "group") &&
		    !bgp_model_is_interface_neighbor(entry))
			continue;
		item = bgp_model_item_next(entry, "domain", NULL);
		if (!item)
			continue;
		yang_dnode_get_path(item, xpath, sizeof(xpath));
		snprintfrr(errmsg, errmsg_len, "%s: %s", xpath, BGP_MODEL_DOMAIN_BASE_ONLY);
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

/*
 * node: an instance (a view, the BGP of a vrf entry), which has the rows of an
 * instance. Its neighbors and groups are checked leaf by leaf
 * (neighbors_validate()). Then the address families of the instance
 * (bgp_model_af_validate()).
 */
static int not_built_validate(const struct lyd_node *node, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *leaf;

	/* a neighbor's family the instance has not, before every not built */
	if (neighbor_families_of_kind(node, errmsg, errmsg_len) != NB_OK)
		return NB_ERR_VALIDATION;
	if (neighbor_domain_of_kind(node, errmsg, errmsg_len) != NB_OK)
		return NB_ERR_VALIDATION;
	leaf = not_built_written(node, not_built_instance, array_size(not_built_instance), false);
	if (leaf)
		return not_built_refused(leaf, errmsg, errmsg_len);
	return bgp_model_af_validate(node, errmsg, errmsg_len);
}

/*
 * The MRT dumps of all (all-instances, NULL: none): a kind that writes an
 * interval or a timestamp resolution without a path would be a commit
 * that dumps nothing, so it is refused.
 */
static int mrt_dump_validate(const struct lyd_node *all, char *errmsg, size_t errmsg_len)
{
	static const char *const kinds[] = { "all-messages", "updates", "routing-table" };
	static const char *const leaves[] = { "interval", "extended-timestamp" };
	char path[64];
	size_t k, l;

	for (k = 0; k < array_size(kinds); k++) {
		snprintfrr(path, sizeof(path), "mrt-dump/%s/path", kinds[k]);
		if (bgp_model_written(all, path))
			continue;
		for (l = 0; l < array_size(leaves); l++) {
			snprintfrr(path, sizeof(path), "mrt-dump/%s/%s", kinds[k], leaves[l]);
			if (!bgp_model_written_itself(all, path))
				continue;
			snprintfrr(errmsg, errmsg_len,
				   "all-instances/mrt-dump/%s: %s without a path: the dump needs a path",
				   kinds[k], leaves[l]);
			return NB_ERR_VALIDATION;
		}
	}
	return NB_OK;
}

/*
 * The neighbors of an instance.
 */

/* The units: the keys that choose the layer, then the other leaves, each to a NULL. */
static const char *const local_as_keys[] = {
	"local-as/as-number",
	NULL,
};

static const char *const local_as_others[] = {
	"local-as/prepend-on-receive",
	"local-as/prepend-instance-as-on-send",
	"local-as/dual-as",
	NULL,
};

static const char *const source_keys[] = {
	"transport/source-address",
	"transport/source-interface",
	NULL,
};

static const char *const ttl_keys[] = {
	"ebgp-multihop",
	"ttl-security-hops",
	NULL,
};

static const char *const no_others[] = {
	NULL,
};

/* The units below a family container: their paths are relative to it. */
static const char *const soo_keys[] = {
	"site-of-origin/as2/global-admin",
	"site-of-origin/as2/local-admin",
	"site-of-origin/ipv4/global-admin",
	"site-of-origin/ipv4/local-admin",
	"site-of-origin/as4/global-admin",
	"site-of-origin/as4/local-admin",
	NULL,
};

/* the YANG lets reuse, suppress and max only beside half-life at one layer */
static const char *const damp_keys[] = {
	"dampening/half-life",
	NULL,
};

static const char *const damp_others[] = {
	"dampening/reuse-threshold",
	"dampening/suppress-threshold",
	"dampening/max-suppress-time",
	NULL,
};

static const char *const prefix_limit_keys[] = {
	"prefix-limit/maximum",
	NULL,
};

static const char *const prefix_limit_others[] = {
	"prefix-limit/warning-threshold",
	"prefix-limit/warning-only",
	"prefix-limit/restart-interval",
	"prefix-limit/count-rejected-routes",
	NULL,
};

/* the YANG lets best-selected-count only beside send best-selected, and the reverse */
static const char *const addpath_keys[] = {
	"addpath/send",
	NULL,
};

static const char *const addpath_others[] = {
	"addpath/best-selected-count",
	NULL,
};

/* the condition goes with the advertise-map of its layer (unit_layers_validate()) */
static const char *const cond_adv_keys[] = {
	"conditional-advertisement/advertise-route-map",
	NULL,
};

static const char *const cond_adv_others[] = {
	"conditional-advertisement/condition",
	"conditional-advertisement/condition-route-map",
	NULL,
};

static const struct {
	const char *const *keys;
	const char *const *others;
	/* the paths are below address-family/F/ of the leaf's own family F */
	bool in_family;
} units[] = {
	[BGP_MODEL_UNIT_LOCAL_AS] = { local_as_keys, local_as_others },
	[BGP_MODEL_UNIT_SOURCE] = { source_keys, no_others },
	[BGP_MODEL_UNIT_TTL] = { ttl_keys, no_others },
	[BGP_MODEL_UNIT_SOO] = { soo_keys, no_others, true },
	[BGP_MODEL_UNIT_DAMPENING] = { damp_keys, damp_others, true },
	[BGP_MODEL_UNIT_PREFIX_LIMIT] = { prefix_limit_keys, prefix_limit_others, true },
	[BGP_MODEL_UNIT_ADDPATH] = { addpath_keys, addpath_others, true },
	[BGP_MODEL_UNIT_COND_ADV] = { cond_adv_keys, cond_adv_others, true },
};

#define AF_PREFIX "address-family/"

/*
 * The length of the family part of path, "address-family/F/", 0 where path
 * is no leaf below a family container.
 */
static size_t family_prefix_len(const char *path)
{
	const char *slash;

	if (strncmp(path, AF_PREFIX, strlen(AF_PREFIX)))
		return 0;
	slash = strchr(path + strlen(AF_PREFIX), '/');
	return slash ? (size_t)(slash - path) + 1 : 0;
}

static const char *const owner_names[] = {
	[BGP_MODEL_PLAIN] = "plain",
	[BGP_MODEL_IDENTITY] = "identity",
	[BGP_MODEL_MEMBERSHIP] = "membership",
	[BGP_MODEL_ADMIN] = "admin",
	[BGP_MODEL_TIMERS] = "timers",
	[BGP_MODEL_SOFT_VERSION] = "software-version",
	[BGP_MODEL_FAMILIES] = "families",
	[BGP_MODEL_TTL] = "ttl",
	[BGP_MODEL_SOURCE] = "source",
	[BGP_MODEL_BFD] = "bfd",
	[BGP_MODEL_PASSWORD] = "password",
	[BGP_MODEL_RTT] = "rtt",
	[BGP_MODEL_GRACEFUL_RESTART] = "graceful-restart",
	[BGP_MODEL_ATTRIBUTES] = "attributes",
	[BGP_MODEL_LOCAL_AS] = "local-as",
	[BGP_MODEL_CAPABILITY_MATCH] = "capability-match",
	[BGP_MODEL_ROLE] = "role",
	[BGP_MODEL_NEXT_HOP] = "next-hop",
	[BGP_MODEL_PRIVATE_AS] = "remove-private-as",
	[BGP_MODEL_ALLOW_OWN_AS] = "allow-own-as",
	[BGP_MODEL_SOO] = "site-of-origin",
	[BGP_MODEL_DAMPENING] = "dampening",
	[BGP_MODEL_PREFIX_LIMIT] = "prefix-limit",
	[BGP_MODEL_ADDPATH] = "addpath",
	[BGP_MODEL_COND_ADV] = "conditional-advertisement",
};

const char *bgp_model_owner_name(enum bgp_model_owner owner)
{
	return owner_names[owner];
}

/* A leaf that resolves alone: its path, whether neighbor-defaults has it, its owner. */
#define LEAF(p, d, o) { .path = (p), .defaults = (d), .owner = (o) }
/* The admin-state of a family that neighbor-defaults has. */
#define FAMILY(name) LEAF("address-family/" name "/admin-state", true, BGP_MODEL_FAMILIES)
/* A leaf of the unit local-as, which the owner of local-as applies. */
#define LOCAL_AS(name)                                                                            \
	{ .path = "local-as/" name, .unit = BGP_MODEL_UNIT_LOCAL_AS, .owner = BGP_MODEL_LOCAL_AS }
/* A leaf of a unit that neighbor-defaults does not have: its path, its unit, its owner. */
#define LEAF_OF_UNIT(p, u, o) { .path = (p), .unit = (u), .owner = (o) }
/*
 * The leaves of a neighbor in its family f (none has a neighbor-defaults
 * leaf), one list per set of families: each leaf is in the families whose
 * node of the classic CLI installs its command (bgp_vty_init()); the
 * session side below.
 */
#define AF_LEAF(f, p, o)    { .path = AF_PREFIX f "/" p, .owner = (o) }
#define AF_UNIT(f, p, u, o) { .path = AF_PREFIX f "/" p, .unit = (u), .owner = (o) }
#define AF_SOO(f, p)	    AF_UNIT(f, "site-of-origin/" p, BGP_MODEL_UNIT_SOO, BGP_MODEL_SOO)
#define AF_COND_ADV(f, p)                                                                         \
	AF_UNIT(f, "conditional-advertisement/" p, BGP_MODEL_UNIT_COND_ADV, BGP_MODEL_COND_ADV)
/* every family of a neighbor */
#define AF_EVERY(f)                                                                               \
	AF_LEAF(f, "route-reflector-client", BGP_MODEL_PLAIN),                                    \
		AF_LEAF(f, "route-server-client", BGP_MODEL_NEXT_HOP),                            \
		AF_LEAF(f, "keep-pre-policy-routes", BGP_MODEL_PLAIN),                            \
		AF_LEAF(f, "send-unchanged/as-path", BGP_MODEL_PLAIN),                            \
		AF_LEAF(f, "send-unchanged/next-hop", BGP_MODEL_NEXT_HOP),                        \
		AF_LEAF(f, "send-unchanged/med", BGP_MODEL_PLAIN),                                \
		AF_LEAF(f, "import-route-map", BGP_MODEL_PLAIN),                                  \
		AF_LEAF(f, "export-route-map", BGP_MODEL_PLAIN)
/* unicast, multicast, labeled unicast, VPN and flowspec */
#define AF_FILTERS(f)                                                                             \
	AF_LEAF(f, "import-as-path-list", BGP_MODEL_PLAIN),                                       \
		AF_LEAF(f, "export-as-path-list", BGP_MODEL_PLAIN)
/*
 * unicast, multicast, labeled unicast and VPN: a prefix-list matches the
 * prefix of a route, which a flowspec route has not (its NLRI is the rule)
 */
#define AF_PREFIX_LISTS(f)                                                                        \
	AF_LEAF(f, "import-prefix-list", BGP_MODEL_PLAIN),                                        \
		AF_LEAF(f, "export-prefix-list", BGP_MODEL_PLAIN)
/* every one but flowspec */
#define AF_ROUTES(f)                                                                              \
	AF_LEAF(f, "next-hop-self/enabled", BGP_MODEL_NEXT_HOP),                                  \
		AF_LEAF(f, "next-hop-self/force", BGP_MODEL_NEXT_HOP),                            \
		AF_LEAF(f, "allow-own-as", BGP_MODEL_ALLOW_OWN_AS),                               \
		AF_LEAF(f, "allow-own-as-route-map", BGP_MODEL_ALLOW_OWN_AS),                     \
		AF_LEAF(f, "allow-own-as-only-consecutive", BGP_MODEL_ALLOW_OWN_AS),              \
		AF_SOO(f, "as2/global-admin"), AF_SOO(f, "as2/local-admin"),                      \
		AF_SOO(f, "ipv4/global-admin"), AF_SOO(f, "ipv4/local-admin"),                    \
		AF_SOO(f, "as4/global-admin"), AF_SOO(f, "as4/local-admin")
/* unicast, multicast, labeled unicast and VPN; conditional advertisement as well */
#define AF_TABLES(f)                                                                              \
	AF_LEAF(f, "remove-private-as", BGP_MODEL_PRIVATE_AS),                                    \
		AF_LEAF(f, "as-override", BGP_MODEL_PLAIN),                                       \
		AF_LEAF(f, "send-community/standard", BGP_MODEL_PLAIN),                           \
		AF_LEAF(f, "send-community/extended", BGP_MODEL_PLAIN),                           \
		AF_LEAF(f, "send-community/large", BGP_MODEL_PLAIN),                              \
		AF_LEAF(f, "send-community/extended-rpki", BGP_MODEL_PLAIN),                      \
		AF_LEAF(f, "weight", BGP_MODEL_PLAIN),                                            \
		AF_LEAF(f, "advertised-prefix-limit", BGP_MODEL_PLAIN),                           \
		AF_LEAF(f, "import-access-list", BGP_MODEL_PLAIN),                                \
		AF_LEAF(f, "export-access-list", BGP_MODEL_PLAIN),                                \
		AF_LEAF(f, "unsuppress-route-map", BGP_MODEL_PLAIN),                              \
		AF_COND_ADV(f, "advertise-route-map"), AF_COND_ADV(f, "condition"),               \
		AF_COND_ADV(f, "condition-route-map")
/* unicast, multicast and labeled unicast */
#define AF_UNICAST(f)                                                                             \
	AF_LEAF(f, "default-originate/enabled", BGP_MODEL_PLAIN),                                 \
		AF_LEAF(f, "default-originate/route-map", BGP_MODEL_PLAIN),                       \
		AF_LEAF(f, "upa", BGP_MODEL_PLAIN),                                               \
		AF_LEAF(f, "orf-prefix-list/send", BGP_MODEL_PLAIN),                              \
		AF_LEAF(f, "orf-prefix-list/receive", BGP_MODEL_PLAIN),                           \
		AF_LEAF(f, "dampening/enabled", BGP_MODEL_DAMPENING),                             \
		AF_UNIT(f, "dampening/half-life", BGP_MODEL_UNIT_DAMPENING, BGP_MODEL_DAMPENING), \
		AF_UNIT(f, "dampening/reuse-threshold", BGP_MODEL_UNIT_DAMPENING,                 \
			BGP_MODEL_DAMPENING),                                                     \
		AF_UNIT(f, "dampening/suppress-threshold", BGP_MODEL_UNIT_DAMPENING,              \
			BGP_MODEL_DAMPENING),                                                     \
		AF_UNIT(f, "dampening/max-suppress-time", BGP_MODEL_UNIT_DAMPENING,               \
			BGP_MODEL_DAMPENING)
/* VPN */
#define AF_VPN(f)	     AF_LEAF(f, "accept-own", BGP_MODEL_PLAIN)
#define AF_UNICAST_FAMILY(f)                                                                      \
	AF_EVERY(f), AF_FILTERS(f), AF_PREFIX_LISTS(f), AF_ROUTES(f), AF_TABLES(f), AF_UNICAST(f)
#define AF_VPN_FAMILY(f)                                                                          \
	AF_EVERY(f), AF_FILTERS(f), AF_PREFIX_LISTS(f), AF_ROUTES(f), AF_TABLES(f), AF_VPN(f)
/*
 * The session side: the families whose node of the classic CLI
 * installs the command. The admin-state of a family neighbor-defaults lacks.
 */
#define FAMILY_ALONE(name) LEAF("address-family/" name "/admin-state", false, BGP_MODEL_FAMILIES)
#define AF_PMAX(f, p)                                                                             \
	AF_UNIT(f, "prefix-limit/" p, BGP_MODEL_UNIT_PREFIX_LIMIT, BGP_MODEL_PREFIX_LIMIT)
/* the prefix limit: unicast, multicast, labeled unicast, VPN, EVPN, unreachability */
#define AF_PREFIX_LIMIT(f)                                                                        \
	AF_PMAX(f, "maximum"), AF_PMAX(f, "warning-threshold"), AF_PMAX(f, "warning-only"),       \
		AF_PMAX(f, "restart-interval"), AF_PMAX(f, "count-rejected-routes")
/* addpath: unicast, multicast, labeled unicast, VPN, EVPN */
#define AF_ADDPATH(f)                                                                             \
	AF_UNIT(f, "addpath/send", BGP_MODEL_UNIT_ADDPATH, BGP_MODEL_ADDPATH),                    \
		AF_UNIT(f, "addpath/best-selected-count", BGP_MODEL_UNIT_ADDPATH,                 \
			BGP_MODEL_ADDPATH),                                                       \
		AF_LEAF(f, "addpath/receive", BGP_MODEL_PLAIN),                                   \
		AF_LEAF(f, "addpath/receive-paths-limit", BGP_MODEL_PLAIN)
#define AF_SESSION(f) AF_PREFIX_LIMIT(f), AF_ADDPATH(f)
/* unreachability: the limits and allow-own-as, its routes are not installed */
#define AF_UNREACH(f)                                                                             \
	AF_PREFIX_LIMIT(f), AF_LEAF(f, "advertised-prefix-limit", BGP_MODEL_PLAIN),               \
		AF_LEAF(f, "allow-own-as", BGP_MODEL_ALLOW_OWN_AS),                               \
		AF_LEAF(f, "allow-own-as-route-map", BGP_MODEL_ALLOW_OWN_AS),                     \
		AF_LEAF(f, "allow-own-as-only-consecutive", BGP_MODEL_ALLOW_OWN_AS)

/*
 * The leaves of a neighbor that bgpd builds, each with whether
 * neighbor-defaults has it and its owner: a leaf an entry writes and the
 * table lacks is refused.
 */
const struct bgp_model_neighbor_leaf bgp_model_neighbor_leaves[] = {
	LEAF("remote-as", false, BGP_MODEL_IDENTITY),
	{ .path = "group", .member_only = true, .owner = BGP_MODEL_MEMBERSHIP },
	LEAF("admin-state", true, BGP_MODEL_ADMIN),
	LEAF("shutdown-message", false, BGP_MODEL_ADMIN),
	LEAF("enforce-first-as", true, BGP_MODEL_PLAIN),
	LEAF("timers/keepalive", true, BGP_MODEL_TIMERS),
	LEAF("timers/holdtime", true, BGP_MODEL_TIMERS),
	LEAF("timers/connect-retry", true, BGP_MODEL_PLAIN),
	LEAF("timers/connect-retry-backoff", true, BGP_MODEL_PLAIN),
	LEAF("capability/dynamic", true, BGP_MODEL_PLAIN),
	LEAF("capability/software-version", true, BGP_MODEL_SOFT_VERSION),
	LEAF("capability/software-version-latest-encoding", true, BGP_MODEL_SOFT_VERSION),
	LEAF("capability/link-local-next-hop", true, BGP_MODEL_PLAIN),
	LEAF("transport/passive-mode", false, BGP_MODEL_PLAIN),
	FAMILY("ipv4-unicast"),
	FAMILY("ipv4-multicast"),
	FAMILY("ipv4-labeled-unicast"),
	FAMILY("ipv6-unicast"),
	FAMILY("ipv6-multicast"),
	FAMILY("ipv6-labeled-unicast"),
	FAMILY("ipv4-vpn"),
	FAMILY("ipv6-vpn"),
	FAMILY("ipv4-flowspec"),
	FAMILY("ipv6-flowspec"),
	FAMILY("l2vpn-evpn"),
	/* transport, TTL, BFD, password: none of them has a neighbor-defaults leaf */
	LEAF_OF_UNIT("ebgp-multihop", BGP_MODEL_UNIT_TTL, BGP_MODEL_TTL),
	LEAF_OF_UNIT("ttl-security-hops", BGP_MODEL_UNIT_TTL, BGP_MODEL_TTL),
	LEAF_OF_UNIT("transport/source-address", BGP_MODEL_UNIT_SOURCE, BGP_MODEL_SOURCE),
	LEAF_OF_UNIT("transport/source-interface", BGP_MODEL_UNIT_SOURCE, BGP_MODEL_SOURCE),
	LEAF("bfd/enabled", false, BGP_MODEL_BFD),
	LEAF("bfd/profile", false, BGP_MODEL_BFD),
	LEAF("bfd/detect-multiplier", false, BGP_MODEL_BFD),
	LEAF("bfd/receive-interval", false, BGP_MODEL_BFD),
	LEAF("bfd/transmit-interval", false, BGP_MODEL_BFD),
	LEAF("bfd/check-control-plane-failure", false, BGP_MODEL_BFD),
	LEAF("bfd/wait-for-bfd-up", false, BGP_MODEL_BFD),
	LEAF("bfd/wait-for-bfd-up-time", false, BGP_MODEL_BFD),
	LEAF("tcp-md5-password", false, BGP_MODEL_PASSWORD),
	LEAF("shutdown-on-high-rtt/threshold", false, BGP_MODEL_RTT),
	LEAF("shutdown-on-high-rtt/count", false, BGP_MODEL_RTT),
	LEAF("transport/remote-port", false, BGP_MODEL_PLAIN),
	LEAF("transport/bind-interface", false, BGP_MODEL_PLAIN),
	LEAF("transport/tcp-mss", false, BGP_MODEL_PLAIN),
	LEAF("transport/ip-transparent", false, BGP_MODEL_PLAIN),
	LEAF("connected-check", false, BGP_MODEL_PLAIN),
	LEAF("timers/delay-open", false, BGP_MODEL_PLAIN),
	LEAF("timers/advertisement-interval", false, BGP_MODEL_PLAIN),
	/* the other session leaves: neighbor-defaults has none of them */
	LEAF("graceful-restart/mode", false, BGP_MODEL_GRACEFUL_RESTART),
	LEAF("discard-attributes", false, BGP_MODEL_ATTRIBUTES),
	LEAF("treat-as-withdraw-attributes", false, BGP_MODEL_ATTRIBUTES),
	LEAF("graceful-shutdown", false, BGP_MODEL_PLAIN),
	LEAF("wait-for-rpki-cache", false, BGP_MODEL_PLAIN),
	LEAF("suppress-routes-with-peer-as", false, BGP_MODEL_PLAIN),
	LEAF("send-next-hop-characteristics", false, BGP_MODEL_PLAIN),
	LEAF("link-bandwidth-encoding", false, BGP_MODEL_PLAIN),
	LEAF("extended-link-bandwidth", false, BGP_MODEL_PLAIN),
	LEAF("link-state-local-link-id", false, BGP_MODEL_PLAIN),
	LEAF("link-state-remote-link-id", false, BGP_MODEL_PLAIN),
	LEAF("advertise-routes-back", false, BGP_MODEL_PLAIN),
	/* capabilities and identity; neighbor-defaults has none of them */
	LEAF("description", false, BGP_MODEL_PLAIN),
	LOCAL_AS("as-number"),
	LOCAL_AS("prepend-on-receive"),
	LOCAL_AS("prepend-instance-as-on-send"),
	LOCAL_AS("dual-as"),
	LEAF("capability/extended-next-hop", false, BGP_MODEL_PLAIN),
	LEAF("capability/hostname", false, BGP_MODEL_PLAIN),
	LEAF("capability/negotiation", false, BGP_MODEL_PLAIN),
	LEAF("capability/ignore-received-capabilities", false, BGP_MODEL_CAPABILITY_MATCH),
	LEAF("capability/strict-match", false, BGP_MODEL_CAPABILITY_MATCH),
	LEAF("open-extended-optional-parameters", false, BGP_MODEL_PLAIN),
	LEAF("local-role", false, BGP_MODEL_ROLE),
	LEAF("local-role-strict-mode", false, BGP_MODEL_ROLE),
	LEAF("one-administrative-domain", false, BGP_MODEL_PLAIN),
	LEAF("aigp", false, BGP_MODEL_PLAIN),
	/*
	 * The service domain whose EVPN routes the session carries. One
	 * domain exists (the services' rules refuse a second) and the
	 * leafref names it, so the leaf changes nothing bgpd holds. Only the
	 * BGP of vrf default has it (neighbor_domain_of_kind()).
	 */
	LEAF("domain", false, BGP_MODEL_PLAIN),
	/* the address an interface neighbor derives: IPv6 link-local only, else IPv4 first */
	{ .path = "ipv6-only",
	  .member_only = true,
	  .interface_only = true,
	  .owner = BGP_MODEL_PLAIN },
	/* the settings in a family: neighbor-defaults has none of them */
	AF_UNICAST_FAMILY("ipv4-unicast"),
	AF_UNICAST_FAMILY("ipv4-multicast"),
	AF_UNICAST_FAMILY("ipv4-labeled-unicast"),
	AF_UNICAST_FAMILY("ipv6-unicast"),
	/* installed in the node of IPv6 unicast only */
	AF_LEAF("ipv6-unicast", "link-local-next-hop-unchanged", BGP_MODEL_PLAIN),
	AF_UNICAST_FAMILY("ipv6-multicast"),
	AF_UNICAST_FAMILY("ipv6-labeled-unicast"),
	AF_VPN_FAMILY("ipv4-vpn"),
	AF_VPN_FAMILY("ipv6-vpn"),
	AF_EVERY("ipv4-flowspec"),
	AF_FILTERS("ipv4-flowspec"),
	AF_EVERY("ipv6-flowspec"),
	AF_FILTERS("ipv6-flowspec"),
	AF_EVERY("l2vpn-evpn"),
	AF_ROUTES("l2vpn-evpn"),
	AF_SESSION("ipv4-unicast"),
	AF_SESSION("ipv4-multicast"),
	AF_SESSION("ipv4-labeled-unicast"),
	AF_SESSION("ipv6-unicast"),
	AF_SESSION("ipv6-multicast"),
	AF_SESSION("ipv6-labeled-unicast"),
	AF_SESSION("ipv4-vpn"),
	AF_SESSION("ipv6-vpn"),
	AF_SESSION("l2vpn-evpn"),
	FAMILY_ALONE("ipv4-unreachability"),
	FAMILY_ALONE("ipv6-unreachability"),
	AF_UNREACH("ipv4-unreachability"),
	AF_UNREACH("ipv6-unreachability"),
	FAMILY_ALONE("link-state"),
};

const size_t bgp_model_neighbor_leaves_count = array_size(bgp_model_neighbor_leaves);

/*
 * The rows by their path, for a binary search: with the families the
 * table has some hundred rows, and each resolved leaf of each
 * neighbor asks for its row. Made at the first lookup; mgmtd and bgpd ask
 * from their main thread only.
 */
static const struct bgp_model_neighbor_leaf **leaves_by_path;

static int row_order(const void *one, const void *other)
{
	const struct bgp_model_neighbor_leaf *const *a = one;
	const struct bgp_model_neighbor_leaf *const *b = other;

	return strcmp((*a)->path, (*b)->path);
}

static int path_order(const void *key, const void *row)
{
	const struct bgp_model_neighbor_leaf *const *leaf = row;

	return strcmp(key, (*leaf)->path);
}

static void leaves_index(void)
{
	static const struct bgp_model_neighbor_leaf *by_path[array_size(bgp_model_neighbor_leaves)];
	size_t i;

	for (i = 0; i < bgp_model_neighbor_leaves_count; i++)
		by_path[i] = &bgp_model_neighbor_leaves[i];
	qsort(by_path, bgp_model_neighbor_leaves_count, sizeof(by_path[0]), row_order);
	leaves_by_path = by_path;
}

const struct bgp_model_neighbor_leaf *bgp_model_neighbor_leaf(const char *path)
{
	const struct bgp_model_neighbor_leaf **found;

	if (!leaves_by_path)
		leaves_index();
	found = bsearch(path, leaves_by_path, bgp_model_neighbor_leaves_count,
			sizeof(leaves_by_path[0]), path_order);
	return found ? *found : NULL;
}

/* Whether path is one of paths, which end at NULL. */
static bool path_among(const char *const *paths, const char *path)
{
	size_t i;

	for (i = 0; paths[i]; i++)
		if (!strcmp(paths[i], path))
			return true;
	return false;
}

bool bgp_model_unit_has(enum bgp_model_unit unit, const char *path)
{
	if (unit == BGP_MODEL_ALONE)
		return false;
	if (units[unit].in_family) {
		if (!family_prefix_len(path))
			return false;
		path += family_prefix_len(path);
	}
	return path_among(units[unit].keys, path) || path_among(units[unit].others, path);
}

const struct lyd_node *bgp_model_peer_group(const struct lyd_node *inst, const char *name)
{
	const struct lysc_node *schema;
	const struct lyd_node *entry;
	struct lyd_node *match = NULL;
	char keys[XPATH_MAXLEN];
	char quote = strchr(name, '\'') ? '"' : '\'';

	if (!inst)
		return NULL;
	/*
	 * An XPath literal cannot hold both quotes: such a name is found by
	 * walking the instance.
	 */
	if (strchr(name, '\'') && strchr(name, '"')) {
		LY_LIST_FOR (lyd_child(inst), entry)
			if (is_named(entry, "group") &&
			    !strcmp(yang_dnode_get_string(entry, "name"), name))
				return entry;
		return NULL;
	}
	schema = lys_find_path(NULL, inst->schema, "group", 0);
	if (!schema)
		return NULL;
	snprintfrr(keys, sizeof(keys), "[name=%c%s%c]", quote, name, quote);
	/* by the hash of the instance's children */
	if (lyd_find_sibling_val(lyd_child(inst), schema, keys, 0, &match) != LY_SUCCESS)
		return NULL;
	return match;
}

void bgp_model_layers_of(const struct lyd_node *entry, struct bgp_model_layers *layers)
{
	const struct lyd_node *inst = lyd_parent(entry);
	const char *group = NULL;

	layers->own = entry;
	layers->group = NULL;
	layers->defaults = inst ? yang_dnode_get(inst, "neighbor-defaults") : NULL;
	/* a group has no group leaf */
	if (!is_named(entry, "group") && bgp_model_written(entry, "group"))
		group = yang_dnode_get_string(entry, "group");
	if (!group)
		return;
	layers->group = bgp_model_peer_group(inst, group);
}

/* Whether layer writes path, or for a unit a key of it. */
static bool layer_writes(const struct lyd_node *layer, enum bgp_model_unit unit, const char *path)
{
	size_t i;

	char key[XPATH_MAXLEN];
	size_t family = units[unit].in_family ? family_prefix_len(path) : 0;

	if (unit == BGP_MODEL_ALONE)
		return bgp_model_written(layer, path);
	for (i = 0; units[unit].keys[i]; i++) {
		/* a key below the family of path */
		snprintfrr(key, sizeof(key), "%.*s%s", (int)family, path, units[unit].keys[i]);
		if (bgp_model_written(layer, key))
			return true;
	}
	return false;
}

const struct lyd_node *bgp_model_resolve(const struct bgp_model_layers *layers, const char *path,
					 enum bgp_model_unit unit, bool defaults)
{
	assertf(unit == BGP_MODEL_ALONE || bgp_model_unit_has(unit, path),
		"%s is no leaf of its unit", path);
	if (layer_writes(layers->own, unit, path))
		return layers->own;
	if (layer_writes(layers->group, unit, path))
		return layers->group;
	if (defaults && layer_writes(layers->defaults, unit, path))
		return layers->defaults;
	return NULL;
}

const struct lyd_node *bgp_model_inherited(const struct bgp_model_layers *layers, const char *path)
{
	const struct bgp_model_neighbor_leaf *row = bgp_model_neighbor_leaf(path);

	assertf(row, "bgpd builds no neighbor leaf %s", path);
	/* a list resolves only the leaves it has, the layers of a range have no own entry */
	assertf(!row->interface_only ||
			(layers->own && bgp_model_is_interface_neighbor(layers->own)),
		"%s is a leaf of an interface neighbor only", path);
	if (row->member_only)
		return bgp_model_written(layers->own, path) ? layers->own : NULL;
	return bgp_model_resolve(layers, path, row->unit, row->defaults);
}

bool bgp_model_inherited_bool(const struct bgp_model_layers *layers, const char *path, bool dflt)
{
	const struct lyd_node *from = bgp_model_inherited(layers, path);

	/* a unit's layer need not write each of its leaves */
	if (!bgp_model_written(from, path))
		return dflt;
	return yang_dnode_get_bool(from, "%s", path);
}

uint32_t bgp_model_inherited_number(const struct bgp_model_layers *layers, const char *path,
				    uint32_t dflt)
{
	return bgp_model_leaf_number(bgp_model_inherited(layers, path), path, dflt);
}

const char *bgp_model_inherited_string(const struct bgp_model_layers *layers, const char *path,
				       const char *dflt)
{
	const struct lyd_node *from = bgp_model_inherited(layers, path);

	if (!bgp_model_written(from, path))
		return dflt;
	return yang_dnode_get_string(from, "%s", path);
}

bool bgp_model_inherited_is(const struct bgp_model_layers *layers, const char *path,
			    const char *name, const char *dflt)
{
	const struct lyd_node *from = bgp_model_inherited(layers, path);
	const struct lysc_node *schema;

	if (bgp_model_written(from, path))
		return bgp_model_value_is(from, path, name);
	/* the layers of a range have the group's entry only */
	schema = lys_find_path(NULL, (layers->own ? layers->own : layers->group)->schema, path, 0);
	assertf(schema && schema_has_value(schema, name) && schema_has_value(schema, dflt),
		"the model has no value %s or %s of %s", name, dflt, path);
	return !strcmp(dflt, name);
}

const struct lyd_node *bgp_model_item_next(const struct lyd_node *layer, const char *path,
					   const struct lyd_node *at)
{
	const struct lyd_node *first = NULL;
	struct ly_set *set = NULL;

	/* libyang keeps the items of one leaf-list next to each other */
	if (at)
		return at->next && at->next->schema == at->schema ? at->next : NULL;
	if (!layer || lyd_find_xpath(layer, path, &set) != LY_SUCCESS)
		return NULL;
	if (set->count)
		first = set->dnodes[0];
	ly_set_free(set, NULL);
	return first;
}

bool bgp_model_remote_as_refused(const char *remote_as, const char *group, char *text, size_t size)
{
	if (remote_as)
		return false;
	if (group)
		snprintfrr(text, size, "remote-as: neither the neighbor nor its group %s sets it",
			   group);
	else
		strlcpy(text, "remote-as: a neighbor needs it, from itself or from its group",
			size);
	return true;
}

bool bgp_model_unicast_labeled_refused(const char *afi, bool unicast, bool labeled, char *text,
				       size_t size)
{
	if (!unicast || !labeled)
		return false;
	snprintfrr(text, size,
		   "address-family/%s-unicast and address-family/%s-labeled-unicast are both enabled: a neighbor is in unicast or in labeled unicast of %s, not in both",
		   afi, afi, !strcmp(afi, "ipv4") ? "IPv4" : "IPv6");
	return true;
}

bool bgp_model_neighbor_address_refused(const char *address, char *text, size_t size)
{
	struct in6_addr in6;
	char ipv4[INET_ADDRSTRLEN];

	if (inet_pton(AF_INET6, address, &in6) != 1 || !IN6_IS_ADDR_V4MAPPED(&in6))
		return false;
	inet_ntop(AF_INET, &in6.s6_addr[12], ipv4, sizeof(ipv4));
	snprintfrr(text, size,
		   "an IPv4 address in IPv6 spelling, which no IPv4 connection finds: write it as %s",
		   ipv4);
	return true;
}

bool bgp_model_group_name_refused(const char *name, char *text, size_t size)
{
	union sockunion su;

	/* as route_match_peer_compile() reads the argument of match peer */
	if (!strcmp(name, "local")) {
		strlcpy(text,
			"a route-map's match peer reads this name as the word local, not as a group",
			size);
		return true;
	}
	if (str2sockunion(name, &su) == 0) {
		strlcpy(text,
			"a route-map's match peer reads this name as an address, not as a group",
			size);
		return true;
	}
	return false;
}

/*
 * The attributes no neighbor may list, then the ones only an external one
 * may list (bgp_neighbor_path_attribute_fixed() and
 * bgp_neighbor_path_attribute_ebgp_only(), bgp_neighbor_cfg.c), with the
 * names bgpd gives them (bgp_path_attribute_type_name()).
 */
static const struct {
	uint8_t code;
	const char *name;
	bool external_only;
} attribute_rows[] = {
	{ 1, "ORIGIN", false },		  { 2, "AS_PATH", false },
	{ 3, "NEXT_HOP", false },	  { 4, "MULTI_EXIT_DISC", false },
	{ 14, "MP_REACH_NLRI", false },	  { 15, "MP_UNREACH_NLRI", false },
	{ 16, "EXT_COMMUNITIES", false }, { 35, "OTC", false },
	{ 5, "LOCAL_PREF", true },	  { 9, "ORIGINATOR_ID", true },
	{ 10, "CLUSTER_LIST", true },
};

bool bgp_model_attribute_refused(const char *list, uint8_t code, const char *not_external,
				 char *text, size_t size)
{
	size_t i;

	for (i = 0; i < array_size(attribute_rows); i++) {
		if (attribute_rows[i].code != code)
			continue;
		if (!attribute_rows[i].external_only) {
			snprintfrr(text, size,
				   "%s: %u (%s) cannot be listed: BGP needs the attribute", list,
				   code, attribute_rows[i].name);
			return true;
		}
		if (!not_external)
			return false;
		snprintfrr(text, size, "%s: %u (%s) is for an external neighbor only: %s", list,
			   code, attribute_rows[i].name, not_external);
		return true;
	}
	return false;
}

bool bgp_model_attribute_both_refused(uint8_t code, bool discard, bool withdraw, char *text,
				      size_t size)
{
	if (!discard || !withdraw)
		return false;
	snprintfrr(text, size,
		   "%u is in discard-attributes and in treat-as-withdraw-attributes: a received attribute is discarded or makes the route withdrawn, not both",
		   code);
	return true;
}

bool bgp_model_password_refused(size_t len, char *text, size_t size)
{
	if (len <= BGP_MODEL_PASSWORD_MAX)
		return false;
	snprintfrr(text, size,
		   "tcp-md5-password has %zu bytes: a TCP MD5 key holds at most %d bytes of UTF-8",
		   len, BGP_MODEL_PASSWORD_MAX);
	return true;
}

bool bgp_model_ip_transparent_refused(bool ip_transparent, bool source, char *text, size_t size)
{
	if (!ip_transparent || source)
		return false;
	strlcpy(text,
		"transport/ip-transparent needs transport/source-address or transport/source-interface",
		size);
	return true;
}

/*
 * The shared rules on the transport and password leaves of a neighbor, on
 * its resolved values: the bytes of the password, IP_TRANSPARENT only
 * with a source. A BFD profile name needs none: its type admits at most
 * 63 ASCII characters, which bgpd holds.
 */
static bool transport_refused(const struct bgp_model_layers *layers, char *text, size_t size)
{
	const char *password = bgp_model_inherited_string(layers, "tcp-md5-password", "");
	/* the unit resolves to the layer that writes either of its keys */
	bool source = bgp_model_inherited(layers, "transport/source-address") != NULL;

	return bgp_model_password_refused(strlen(password), text, size) ||
	       bgp_model_ip_transparent_refused(bgp_model_inherited_bool(layers,
									 "transport/ip-transparent",
									 false),
						source, text, size);
}

bool bgp_model_local_as_options_refused(bool as_number, bool options, char *text, size_t size)
{
	if (as_number || !options)
		return false;
	strlcpy(text,
		"local-as: prepend-on-receive, prepend-instance-as-on-send and dual-as are set only beside as-number",
		size);
	return true;
}

bool bgp_model_local_as_confederation_refused(bool as_number, uint32_t confed_id, char *text,
					      size_t size)
{
	if (!as_number || !confed_id)
		return false;
	snprintfrr(text, size,
		   "local-as/as-number in an instance with confederation/identifier %u: the OPEN would carry the local-as and the AS path start with the identifier, so the neighbor would discard the updates by their first AS",
		   confed_id);
	return true;
}

bool bgp_model_local_as_refused(uint32_t local_as, uint32_t instance_as, char *text, size_t size)
{
	if (!local_as || local_as != instance_as)
		return false;
	snprintfrr(text, size, "local-as/as-number %u is the instance's autonomous-system",
		   local_as);
	return true;
}

bool bgp_model_capability_match_refused(bool ignore, bool strict, char *text, size_t size)
{
	if (!ignore || !strict)
		return false;
	strlcpy(text,
		"capability/ignore-received-capabilities and capability/strict-match are both true: they exclude each other",
		size);
	return true;
}

bool bgp_model_role_strict_refused(bool role, bool strict, char *text, size_t size)
{
	if (role || !strict)
		return false;
	strlcpy(text, "local-role-strict-mode is true without a local-role", size);
	return true;
}

/*
 * peer_calc_sort() for a peer in no group, on the configured values: the
 * local AS is the local-as, else the one peer_local_as_derive() gives the
 * peer (the confederation identifier toward a number outside the
 * confederation, else the instance's AS). A neighbor given as internal is
 * an internal session and one given as external an external one, in a
 * confederation as outside, as peer_calc_sort() holds them until the
 * peer's OPEN. One departure, toward the
 * configuration: external in a confederation with members is not
 * decided, a member can open it (it is sent the member AS, and the OPEN
 * makes it a member session).
 */
enum bgp_model_session bgp_model_session_of(const struct bgp_model_session_in *in)
{
	uint32_t local;

	if (!in->instance_as)
		return BGP_MODEL_SESSION_NO_AS;
	switch (in->remote) {
	case BGP_MODEL_REMOTE_AUTO:
		return BGP_MODEL_SESSION_AUTO;
	case BGP_MODEL_REMOTE_INTERNAL:
		return BGP_MODEL_SESSION_INTERNAL;
	case BGP_MODEL_REMOTE_EXTERNAL:
		return in->confed_id && in->has_members ? BGP_MODEL_SESSION_EXTERNAL_OR_MEMBER
							: BGP_MODEL_SESSION_EXTERNAL;
	case BGP_MODEL_REMOTE_NUMBER:
		break;
	}

	local = in->local_as;
	if (!local)
		local = in->confed_id && !in->remote_is_member && in->remote_as != in->instance_as
				? in->confed_id
				: in->instance_as;
	if (!in->confed_id)
		return local == in->remote_as ? BGP_MODEL_SESSION_INTERNAL
					      : BGP_MODEL_SESSION_EXTERNAL;
	if (local == in->remote_as) {
		if (in->instance_as == in->confed_id)
			return local == in->instance_as ? BGP_MODEL_SESSION_INTERNAL
							: BGP_MODEL_SESSION_EXTERNAL;
		if (in->remote_as == in->confed_id)
			return BGP_MODEL_SESSION_INTERNAL;
		return local == in->confed_id ? BGP_MODEL_SESSION_EXTERNAL
					      : BGP_MODEL_SESSION_INTERNAL;
	}
	if (in->remote_is_member)
		return BGP_MODEL_SESSION_CONFED_MEMBER;
	return BGP_MODEL_SESSION_EXTERNAL;
}

const char *bgp_model_session_not_external(enum bgp_model_session session)
{
	switch (session) {
	case BGP_MODEL_SESSION_NO_AS:
	case BGP_MODEL_SESSION_EXTERNAL:
		return NULL;
	case BGP_MODEL_SESSION_INTERNAL:
		return "this one is internal";
	case BGP_MODEL_SESSION_CONFED_MEMBER:
		return "this one is to a member AS of the confederation";
	case BGP_MODEL_SESSION_AUTO:
		return "remote-as auto leaves the type to the peer's OPEN";
	case BGP_MODEL_SESSION_EXTERNAL_OR_MEMBER:
		return "remote-as external can be a member AS of the confederation";
	}
	return NULL;
}

bool bgp_model_external_only_refused(const char *leaf, enum bgp_model_session session, char *text,
				     size_t size)
{
	const char *why = bgp_model_session_not_external(session);

	if (!why)
		return false;
	snprintfrr(text, size, "%s needs an external session, %s", leaf, why);
	return true;
}

bool bgp_model_is_interface_neighbor(const struct lyd_node *entry)
{
	return !strcmp(entry->schema->name, "interface-neighbor");
}

/*
 * "neighbor ADDRESS", "interface-neighbor INTERFACE" or "group NAME":
 * entry by its list and key, in front of a refusal of it.
 */
static void entry_label(const struct lyd_node *entry, char *buf, size_t size)
{
	const char *key = "address";

	if (is_named(entry, "group"))
		key = "name";
	else if (bgp_model_is_interface_neighbor(entry))
		key = "interface";
	snprintfrr(buf, size, "%s %s", entry->schema->name,
		   yang_dnode_get_string(entry, "%s", key));
}

bool bgp_model_extended_next_hop_unset(bool interface)
{
	return interface;
}

/* The layer the leaf path (of unit) resolves from where that layer writes it, else NULL. */
static const struct lyd_node *interface_rule_layer(const struct bgp_model_layers *layers,
						   const char *path, enum bgp_model_unit unit)
{
	const struct lyd_node *from = bgp_model_resolve(layers, path, unit, false);

	return bgp_model_written(from, path) ? from : NULL;
}

/*
 * The leaves the setters refuse or pass over on a neighbor on an interface,
 * none of which neighbor-defaults has, resolved over the layers as the
 * apply resolves them: the owners call the setters without
 * their checks, so this is where a neighbor on an interface is kept from
 * them.
 */
bool bgp_model_interface_neighbor_refused(const struct lyd_node *inst, const char *name,
					  const struct bgp_model_layers *layers, char *text,
					  size_t size)
{
	const char *source = NULL;
	const struct lyd_node *from;

	if (bgp_model_peer_group(inst, name)) {
		strlcpy(text,
			"a group has the same name: bgpd finds a neighbor on an interface and a group by one name",
			size);
		return true;
	}
	from = interface_rule_layer(layers, "connected-check", BGP_MODEL_ALONE);
	if (from && !yang_dnode_get_bool(from, "connected-check")) {
		strlcpy(text,
			"connected-check false: the peer at the other end of an interface is directly connected",
			size);
		return true;
	}
	if (interface_rule_layer(layers, "ebgp-multihop", BGP_MODEL_UNIT_TTL)) {
		strlcpy(text,
			"ebgp-multihop: the peer at the other end of an interface is one hop away",
			size);
		return true;
	}
	from = interface_rule_layer(layers, "ttl-security-hops", BGP_MODEL_UNIT_TTL);
	if (from && yang_dnode_get_uint8(from, "ttl-security-hops") > 1) {
		snprintfrr(text, size,
			   "ttl-security-hops %u: the peer at the other end of an interface is one hop away, at most 1",
			   yang_dnode_get_uint8(from, "ttl-security-hops"));
		return true;
	}
	if (interface_rule_layer(layers, "transport/source-address", BGP_MODEL_UNIT_SOURCE))
		source = "transport/source-address";
	else if (interface_rule_layer(layers, "transport/source-interface", BGP_MODEL_UNIT_SOURCE))
		source = "transport/source-interface";
	if (source) {
		snprintfrr(text, size,
			   "%s: the session of an interface neighbor uses the address of its interface",
			   source);
		return true;
	}
	/* the value where no layer writes it, as the apply resolves it */
	if (!bgp_model_inherited_bool(layers, "capability/extended-next-hop",
				      bgp_model_extended_next_hop_unset(true))) {
		strlcpy(text,
			"capability/extended-next-hop false: an interface neighbor carries IPv4 routes with an IPv6 next hop (RFC 8950)",
			size);
		return true;
	}
	if (interface_rule_layer(layers, "transport/bind-interface", BGP_MODEL_ALONE)) {
		strlcpy(text,
			"transport/bind-interface: the session of an interface neighbor is bound to its interface",
			size);
		return true;
	}
	return false;
}

/* The data path of node below entry, without keys: "timers/holdtime". */
static void relative_path(const struct lyd_node *entry, const struct lyd_node *node, char *path,
			  size_t size)
{
	char below[XPATH_MAXLEN];
	const struct lyd_node *at;

	path[0] = '\0';
	for (at = node; at && at != entry; at = lyd_parent(at)) {
		strlcpy(below, path, sizeof(below));
		snprintfrr(path, size, "%s%s%s", at->schema->name, below[0] ? "/" : "", below);
	}
}

/*
 * The first leaf that entry (a neighbor or group of the default
 * instance) writes itself and the leaf table lacks: bgpd would not apply
 * it.
 */
static const struct lyd_node *neighbor_not_built(const struct lyd_node *entry)
{
	char path[XPATH_MAXLEN];
	struct lyd_node *at;

	LYD_TREE_DFS_BEGIN (entry, at) {
		if (CHECK_FLAG(at->schema->nodetype, LYS_LEAF | LYS_LEAFLIST) &&
		    !CHECK_FLAG(at->flags, LYD_DEFAULT) && !lysc_is_key(at->schema)) {
			relative_path(entry, at, path, sizeof(path));
			if (!bgp_model_neighbor_leaf(path))
				return at;
		}
		LYD_TREE_DFS_END(entry, at);
	}
	return NULL;
}

/* Whether leaf, which entry writes and bgpd does not build, is a setting another family has. */
static bool neighbor_leaf_not_of_family(const struct lyd_node *entry, const struct lyd_node *leaf)
{
	char path[XPATH_MAXLEN];

	relative_path(entry, leaf, path, sizeof(path));
	return bgp_model_neighbor_not_of_family(path);
}

/* The refusal of a setting bgpd has in other families only, by the path of node. */
static int not_of_family_refused(const struct lyd_node *node, char *errmsg, size_t errmsg_len)
{
	char xpath[XPATH_MAXLEN];

	yang_dnode_get_path(node, xpath, sizeof(xpath));
	snprintfrr(errmsg, errmsg_len, "%s: %s", xpath, BGP_MODEL_NOT_OF_FAMILY);
	return NB_ERR_VALIDATION;
}

/*
 * The families a neighbor is in one at a time: unicast or labeled unicast
 * of one AFI (bgpd refuses the second, peer_activate_af()). Unset
 * everywhere: the YANG defaults of neighbor-defaults, where a tree has no
 * implicit defaults.
 */
static const struct {
	const char *afi;
	const char *unicast_dflt;
} one_of[] = {
	{ "ipv4", "enable" },
	{ "ipv6", "disable" },
};

/* The kind of a resolved remote-as text, and its number for a number. */
static enum bgp_model_remote remote_kind(const char *remote, uint32_t *number)
{
	*number = 0;
	if (!strcmp(remote, "internal"))
		return BGP_MODEL_REMOTE_INTERNAL;
	if (!strcmp(remote, "external"))
		return BGP_MODEL_REMOTE_EXTERNAL;
	if (!strcmp(remote, "auto"))
		return BGP_MODEL_REMOTE_AUTO;
	*number = strtoul(remote, NULL, 10);
	return BGP_MODEL_REMOTE_NUMBER;
}

uint32_t bgp_model_instance_as(const struct lyd_node *inst)
{
	if (bgp_model_written(inst, "autonomous-system"))
		return bgp_model_leaf_number(inst, "autonomous-system", 0);
	if (!inst || bgp_model_instance_kind(inst) != BGP_MODEL_AF_IN_TENANT)
		return 0;
	/* a tenant without its own AS runs with the one of vrf default, in the same tree */
	return bgp_model_leaf_number(bgp_model_base(inst), "autonomous-system", 0);
}

/* The session type of a neighbor of inst with the resolved remote-as remote and local_as. */
static enum bgp_model_session neighbor_session(const struct lyd_node *inst, const char *remote,
					       uint32_t local_as)
{
	const char *members = "confederation/member-as";
	struct bgp_model_session_in in = { .local_as = local_as };
	const struct lyd_node *item;

	/* a tenant's effective AS */
	in.instance_as = bgp_model_instance_as(inst);
	in.confed_id = bgp_model_leaf_number(inst, "confederation/identifier", 0);
	in.remote = remote_kind(remote, &in.remote_as);
	for (item = bgp_model_item_next(inst, members, NULL); item;
	     item = bgp_model_item_next(inst, members, item)) {
		in.has_members = true;
		if (in.remote == BGP_MODEL_REMOTE_NUMBER &&
		    yang_dnode_get_uint32(item, NULL) == in.remote_as)
			in.remote_is_member = true;
	}
	return bgp_model_session_of(&in);
}

enum bgp_model_session bgp_model_neighbor_session(const struct lyd_node *neighbor,
						  const struct bgp_model_layers *layers)
{
	const char *remote = bgp_model_inherited_string(layers, "remote-as", NULL);

	if (!remote)
		return BGP_MODEL_SESSION_NO_AS;
	return neighbor_session(lyd_parent(neighbor), remote,
				bgp_model_inherited_number(layers, "local-as/as-number", 0));
}

/*
 * The rules on the resolved values of a neighbor: local-as not
 * the instance's AS, the capability match, the strict mode of the role,
 * and local-role and one-administrative-domain on an external session
 * only, decided from the configuration.
 */
static bool neighbor_identity_refused(const struct lyd_node *neighbor,
				      const struct bgp_model_layers *layers, char *text,
				      size_t size)
{
	const struct lyd_node *inst = lyd_parent(neighbor);
	enum bgp_model_session session;
	const char *remote, *role;
	uint32_t local_as;
	bool oad;

	local_as = bgp_model_inherited_number(layers, "local-as/as-number", 0);
	/* a tenant's effective AS */
	if (bgp_model_local_as_refused(local_as, bgp_model_instance_as(inst), text, size))
		return true;
	if (bgp_model_capability_match_refused(
		    bgp_model_inherited_bool(layers, "capability/ignore-received-capabilities",
					     false),
		    bgp_model_inherited_bool(layers, "capability/strict-match", false), text, size))
		return true;
	role = bgp_model_inherited_string(layers, "local-role", NULL);
	if (bgp_model_role_strict_refused(role != NULL,
					  bgp_model_inherited_bool(layers,
								   "local-role-strict-mode", false),
					  text, size))
		return true;
	oad = bgp_model_inherited_bool(layers, "one-administrative-domain", false);
	remote = bgp_model_inherited_string(layers, "remote-as", NULL);
	/* without remote-as the neighbor is refused already */
	if ((!role && !oad) || !remote)
		return false;
	session = neighbor_session(inst, remote, local_as);
	if (role && bgp_model_external_only_refused("local-role", session, text, size))
		return true;
	return oad &&
	       bgp_model_external_only_refused("one-administrative-domain", session, text, size);
}

/*
 * The local-as options of each neighbor (of either kind) and group
 * entry, layer by layer, and its as-number in an instance with a
 * confederation identifier.
 */
static int local_as_layers_validate(const struct lyd_node *inst, char *errmsg, size_t errmsg_len)
{
	uint32_t confed_id = bgp_model_leaf_number(inst, "confederation/identifier", 0);
	const struct lyd_node *entry;
	char text[512], label[128];
	bool options, as_number;

	LY_LIST_FOR (lyd_child(inst), entry) {
		if (!is_named(entry, "neighbor") && !is_named(entry, "group") &&
		    !bgp_model_is_interface_neighbor(entry))
			continue;
		as_number = bgp_model_written(entry, "local-as/as-number");
		options = bgp_model_written(entry, "local-as/prepend-on-receive") ||
			  bgp_model_written(entry, "local-as/prepend-instance-as-on-send") ||
			  bgp_model_written(entry, "local-as/dual-as");
		if (!bgp_model_local_as_options_refused(as_number, options, text, sizeof(text)) &&
		    !bgp_model_local_as_confederation_refused(as_number, confed_id, text,
							      sizeof(text)))
			continue;
		entry_label(entry, label, sizeof(label));
		snprintfrr(errmsg, errmsg_len, "%s: %s", label, text);
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

/* The two lists of path attribute codes, as the setters of bgpd hold them. */
static const char *const attribute_lists[] = {
	"discard-attributes",
	"treat-as-withdraw-attributes",
};

/*
 * The shared rules on the resolved attribute lists of neighbor, after
 * remote-as resolved: each list is the one of the nearest layer with an
 * item, a code bgpd passes over is refused, then a code in both.
 */
static bool attributes_refused(const struct lyd_node *neighbor,
			       const struct bgp_model_layers *layers, const char *remote_as,
			       char *text, size_t size)
{
	const struct lyd_node *item;
	bool in[array_size(attribute_lists)][256];
	const char *not_external;
	size_t list;
	unsigned int code;
	uint8_t value;

	/* the session type (bgp_model_session_of()) */
	not_external = bgp_model_session_not_external(
		neighbor_session(lyd_parent(neighbor), remote_as,
				 bgp_model_inherited_number(layers, "local-as/as-number", 0)));

	memset(in, 0, sizeof(in));
	for (list = 0; list < array_size(attribute_lists); list++) {
		const struct lyd_node *from = bgp_model_inherited(layers, attribute_lists[list]);

		for (item = bgp_model_item_next(from, attribute_lists[list], NULL); item;
		     item = bgp_model_item_next(from, attribute_lists[list], item)) {
			value = yang_dnode_get_uint8(item, NULL);
			if (bgp_model_attribute_refused(attribute_lists[list], value, not_external,
							text, size))
				return true;
			in[list][value] = true;
		}
	}
	for (code = 1; code < 256; code++)
		if (bgp_model_attribute_both_refused(code, in[0][code], in[1][code], text, size))
			return true;
	return false;
}

bool bgp_model_entry_has_family(const struct lyd_node *entry, const char *family)
{
	const struct lysc_node *families, *node;

	/* a family of vrf default only, in the schema of every vrf entry */
	if (!bgp_model_fam_of_instance(bgp_model_fam_by_name(family), lyd_parent(entry)))
		return false;
	LY_LIST_FOR (lysc_node_child(entry->schema), families)
		if (!strcmp(families->name, "address-family"))
			break;
	if (!families)
		return false;
	LY_LIST_FOR (lysc_node_child(families), node)
		if (!strcmp(node->name, family))
			return true;
	return false;
}

/*
 * The settings the node of the classic CLI of a family has that bgpd does
 * not build in it: refused as not built. A direct prefix-list of flowspec
 * matches no route, whose prefix is the flowspec rule, not an address.
 */
static const char *const neighbor_af_not_built[] = {
	AF_PREFIX "ipv4-flowspec/import-prefix-list",
	AF_PREFIX "ipv4-flowspec/export-prefix-list",
	AF_PREFIX "ipv6-flowspec/import-prefix-list",
	AF_PREFIX "ipv6-flowspec/export-prefix-list",
	NULL,
};

bool bgp_model_neighbor_not_of_family(const char *path)
{
	size_t family = family_prefix_len(path);
	char other[XPATH_MAXLEN];
	bool of_neighbor_family = false;
	const char *name;
	size_t i;

	if (!family || path_among(neighbor_af_not_built, path))
		return false;
	/* a family of a neighbor in the table of the families */
	for (i = 0; i < BGP_MODEL_FAM_COUNT; i++) {
		name = bgp_model_fam(i)->name;
		if (CHECK_FLAG(bgp_model_fam(i)->lists, BGP_MODEL_FAM_IN_NEIGHBOR) &&
		    strlen(name) == family - strlen(AF_PREFIX) - 1 &&
		    !strncmp(path + strlen(AF_PREFIX), name, strlen(name)))
			of_neighbor_family = true;
	}
	if (!of_neighbor_family || bgp_model_neighbor_leaf(path))
		return false;
	for (i = 0; i < BGP_MODEL_FAM_COUNT; i++) {
		if (!CHECK_FLAG(bgp_model_fam(i)->lists, BGP_MODEL_FAM_IN_NEIGHBOR))
			continue;
		snprintfrr(other, sizeof(other), AF_PREFIX "%s/%s", bgp_model_fam(i)->name,
			   path + family);
		if (bgp_model_neighbor_leaf(other))
			return true;
	}
	return false;
}

const char *bgp_model_session_not_internal(enum bgp_model_session session)
{
	switch (session) {
	case BGP_MODEL_SESSION_NO_AS:
	case BGP_MODEL_SESSION_INTERNAL:
		return NULL;
	case BGP_MODEL_SESSION_EXTERNAL:
	case BGP_MODEL_SESSION_EXTERNAL_OR_MEMBER:
		return "this one is external";
	case BGP_MODEL_SESSION_CONFED_MEMBER:
		return "this one is to a member AS of the confederation";
	case BGP_MODEL_SESSION_AUTO:
		return "remote-as auto leaves the type to the peer's OPEN";
	}
	return NULL;
}

bool bgp_model_internal_only_refused(const char *leaf, enum bgp_model_session session, char *text,
				     size_t size)
{
	const char *why = bgp_model_session_not_internal(session);

	if (!why)
		return false;
	snprintfrr(text, size, "%s needs an internal session, %s", leaf, why);
	return true;
}

bool bgp_model_next_hop_refused(const char *family, bool unchanged, bool self, bool force,
				char *text, size_t size)
{
	if (!unchanged || (!self && !force))
		return false;
	snprintfrr(text, size,
		   AF_PREFIX
		   "%s/send-unchanged/next-hop is true beside next-hop-self/%s true: the next hop is sent as received or as this router's address, not both",
		   family, self ? "enabled" : "force");
	return true;
}

bool bgp_model_next_hop_unchanged(bool written, bool value, bool rs_client, bool evpn, bool self,
				  bool force)
{
	if (written)
		return value;
	return (rs_client || evpn) && !self && !force;
}

bool bgp_model_neighbor_damp_refused(const char *family, unsigned int reuse, unsigned int suppress,
				     char *text, size_t size)
{
	if (suppress >= reuse)
		return false;
	snprintfrr(text, size, AF_PREFIX "%s/dampening: " BGP_MODEL_DAMP_REFUSED, family, suppress,
		   reuse);
	return true;
}

/* Whether path of family resolves true, false where no layer writes it. */
static bool family_leaf_true(const struct bgp_model_layers *layers, const char *family,
			     const char *path)
{
	char full[XPATH_MAXLEN];

	snprintfrr(full, sizeof(full), AF_PREFIX "%s/%s", family, path);
	return bgp_model_neighbor_leaf(full) && bgp_model_inherited_bool(layers, full, false);
}

/* Whether path of family resolves to a value, whatever it is. */
static bool family_leaf_written(const struct bgp_model_layers *layers, const char *family,
				const char *path)
{
	char full[XPATH_MAXLEN];

	snprintfrr(full, sizeof(full), AF_PREFIX "%s/%s", family, path);
	return bgp_model_neighbor_leaf(full) && bgp_model_inherited(layers, full) != NULL;
}

/* The number of path of family, dflt where no layer writes it. */
static uint32_t family_leaf_number(const struct bgp_model_layers *layers, const char *family,
				   const char *path, uint32_t dflt)
{
	char full[XPATH_MAXLEN];

	snprintfrr(full, sizeof(full), AF_PREFIX "%s/%s", family, path);
	if (!bgp_model_neighbor_leaf(full))
		return dflt;
	return bgp_model_inherited_number(layers, full, dflt);
}

/*
 * A prefix-list and an access-list of one direction (import or export)
 * resolve both, from the neighbor or its group: bgpd refuses the second
 * (peer_prefix_list_set(), peer_distribute_set()).
 */
static bool filter_conflict_refused(const struct bgp_model_layers *layers, const char *family,
				    const char *direction, char *text, size_t size)
{
	char plist[32], alist[32];

	snprintfrr(plist, sizeof(plist), "%s-prefix-list", direction);
	snprintfrr(alist, sizeof(alist), "%s-access-list", direction);
	if (!family_leaf_written(layers, family, plist) ||
	    !family_leaf_written(layers, family, alist))
		return false;
	snprintfrr(text, size, AF_PREFIX "%s/%s: %s and %s exclude each other", family, plist,
		   plist, alist);
	return true;
}

/*
 * The rules on the resolved values of a neighbor, family by family, on
 * the final tree, with the session type of the neighbor: the
 * flags bgpd refuses by the sort, set and removal alike
 * (route-reflector-client internal only; as-override and
 * remove-private-as, which bgpd applies toward an external session only,
 * external only), next-hop-unchanged against next-hop-self, a
 * prefix-list against an access-list of the same direction, the
 * route-maps of default-originate and allow-own-as only with
 * default-originate and allow-own-as, allow-own-as-only-consecutive too, and
 * dampening's suppress-threshold not below its reuse-threshold. A family
 * that is disabled counts: bgpd holds its settings all the same.
 */
static bool family_rules_refused(const struct lyd_node *neighbor,
				 const struct bgp_model_layers *layers, const char *remote_as,
				 char *text, size_t size)
{
	enum bgp_model_session session;
	char leaf[XPATH_MAXLEN];
	const char *family;
	unsigned int reuse;
	size_t i;

	/* without remote-as the neighbor is refused already */
	if (!remote_as)
		return false;
	session = neighbor_session(lyd_parent(neighbor), remote_as,
				   bgp_model_inherited_number(layers, "local-as/as-number", 0));
	for (i = 0; i < BGP_MODEL_FAM_COUNT; i++) {
		family = bgp_model_fam(i)->name;
		/* a neighbor of a view has six of them */
		if (!bgp_model_entry_has_family(neighbor, family))
			continue;
		/* a family no layer writes holds the defaults, which every rule takes */
		snprintfrr(leaf, sizeof(leaf), AF_PREFIX "%s", family);
		if (!bgp_model_written(layers->own, leaf) &&
		    !bgp_model_written(layers->group, leaf))
			continue;
		snprintfrr(leaf, sizeof(leaf), AF_PREFIX "%s/route-reflector-client", family);
		if (family_leaf_true(layers, family, "route-reflector-client") &&
		    bgp_model_internal_only_refused(leaf, session, text, size))
			return true;
		snprintfrr(leaf, sizeof(leaf), AF_PREFIX "%s/as-override", family);
		if (family_leaf_true(layers, family, "as-override") &&
		    bgp_model_external_only_refused(leaf, session, text, size))
			return true;
		snprintfrr(leaf, sizeof(leaf), AF_PREFIX "%s/remove-private-as", family);
		if (family_leaf_written(layers, family, "remove-private-as") &&
		    bgp_model_external_only_refused(leaf, session, text, size))
			return true;
		if (bgp_model_next_hop_refused(family,
					       family_leaf_true(layers, family,
								"send-unchanged/next-hop"),
					       family_leaf_true(layers, family,
								"next-hop-self/enabled"),
					       family_leaf_true(layers, family,
								"next-hop-self/force"),
					       text, size))
			return true;
		if (family_leaf_written(layers, family, "default-originate/route-map") &&
		    !family_leaf_true(layers, family, "default-originate/enabled")) {
			snprintfrr(text, size,
				   AF_PREFIX "%s/default-originate/route-map: "
					     "needs default-originate/enabled true",
				   family);
			return true;
		}
		if (family_leaf_written(layers, family, "allow-own-as-route-map") &&
		    !family_leaf_written(layers, family, "allow-own-as")) {
			snprintfrr(text, size,
				   AF_PREFIX "%s/allow-own-as-route-map: needs allow-own-as",
				   family);
			return true;
		}
		if (family_leaf_true(layers, family, "allow-own-as-only-consecutive") &&
		    !family_leaf_written(layers, family, "allow-own-as")) {
			snprintfrr(text, size,
				   AF_PREFIX "%s/allow-own-as-only-consecutive: needs allow-own-as",
				   family);
			return true;
		}
		if (filter_conflict_refused(layers, family, "import", text, size) ||
		    filter_conflict_refused(layers, family, "export", text, size))
			return true;
		/* the parameters count whether dampening is enabled or not: bgpd's rule */
		reuse = family_leaf_number(layers, family, "dampening/reuse-threshold",
					   BGP_MODEL_DAMP_REUSE);
		if (bgp_model_neighbor_damp_refused(family, reuse,
						    family_leaf_number(layers, family,
								       "dampening/suppress-threshold",
								       BGP_MODEL_DAMP_SUPPRESS),
						    text, size))
			return true;
	}
	return false;
}

#define DMED_PATH "best-path/med/deterministic"

bool bgp_model_best_per_as_refused(const char *family, bool best_per_as, bool dmed_written_true,
				   char *text, size_t size)
{
	if (!best_per_as || dmed_written_true)
		return false;
	snprintfrr(text, size,
		   AF_PREFIX
		   "%s/addpath/send best-per-neighbor-as needs " DMED_PATH
		   " written true in the instance: bgpd sends the best path per AS only with deterministic MED",
		   family);
	return true;
}

bool bgp_model_count_rejected_refused(const char *family, bool count_rejected, bool keep,
				      bool has_keep, char *text, size_t size)
{
	if (!count_rejected || keep)
		return false;
	if (has_keep)
		snprintfrr(text, size,
			   AF_PREFIX
			   "%s/prefix-limit/count-rejected-routes needs keep-pre-policy-routes true: bgpd counts the rejected routes it keeps",
			   family);
	else
		snprintfrr(text, size,
			   AF_PREFIX
			   "%s/prefix-limit/count-rejected-routes is true: this family keeps no rejected routes to count",
			   family);
	return true;
}

bool bgp_model_prefix_limit_options_refused(const char *family, bool maximum, bool options,
					    char *text, size_t size)
{
	if (maximum || !options)
		return false;
	snprintfrr(text, size,
		   AF_PREFIX
		   "%s/prefix-limit: warning-threshold, warning-only, restart-interval and count-rejected-routes are set only beside maximum",
		   family);
	return true;
}

/* Whether the table has the leaf path below family (the leaves differ by family). */
static bool family_has_leaf(const char *family, const char *path)
{
	char full[XPATH_MAXLEN];

	snprintfrr(full, sizeof(full), AF_PREFIX "%s/%s", family, path);
	return bgp_model_neighbor_leaf(full) != NULL;
}

/*
 * The session-side rules on the resolved values of a neighbor, family by
 * family, a disabled family included (bgpd holds its settings): send
 * best-per-neighbor-as needs deterministic MED written true in the
 * neighbor's instance (the final tree, in place of bgpd's check of the
 * running instance); count-rejected-routes needs keep-pre-policy-routes.
 */
static bool family_session_rules_refused(const struct lyd_node *neighbor,
					 const struct bgp_model_layers *layers, char *text,
					 size_t size)
{
	const struct lyd_node *inst = lyd_parent(neighbor);
	bool dmed = bgp_model_written_itself(inst, DMED_PATH) &&
		    yang_dnode_get_bool(inst, "%s", DMED_PATH);
	char full[XPATH_MAXLEN];
	const char *family;
	size_t i;

	for (i = 0; i < BGP_MODEL_FAM_COUNT; i++) {
		family = bgp_model_fam(i)->name;
		if (!bgp_model_entry_has_family(neighbor, family))
			continue;
		if (family_has_leaf(family, "addpath/send")) {
			snprintfrr(full, sizeof(full), AF_PREFIX "%s/addpath/send", family);
			if (bgp_model_best_per_as_refused(family,
							  bgp_model_value_is(bgp_model_inherited(layers,
												 full),
									     full,
									     "best-per-neighbor-as"),
							  dmed, text, size))
				return true;
		}
		if (family_has_leaf(family, "prefix-limit/count-rejected-routes") &&
		    bgp_model_count_rejected_refused(family,
						     family_leaf_true(layers, family,
								      "prefix-limit/count-rejected-routes"),
						     family_leaf_true(layers, family,
								      "keep-pre-policy-routes"),
						     family_has_leaf(family,
								     "keep-pre-policy-routes"),
						     text, size))
			return true;
	}
	return false;
}

/* Whether entry writes one of the leaves of paths below family. */
static bool entry_writes_any(const struct lyd_node *entry, const char *family,
			     const char *const *paths)
{
	char path[XPATH_MAXLEN];
	size_t o;

	for (o = 0; paths[o]; o++) {
		snprintfrr(path, sizeof(path), AF_PREFIX "%s/%s", family, paths[o]);
		if (bgp_model_written(entry, path))
			return true;
	}
	return false;
}

static bool cond_adv_alone_refused(const char *family, bool advertise, bool condition, char *text,
				   size_t size)
{
	if (advertise || !condition)
		return false;
	snprintfrr(text, size,
		   AF_PREFIX
		   "%s/conditional-advertisement: condition and condition-route-map are set only beside advertise-route-map",
		   family);
	return true;
}

/*
 * The units of each neighbor (either kind) and group entry of inst,
 * layer by layer, whose other leaves the YANG takes without their key: no
 * option of prefix-limit/ without the maximum it belongs to, no condition
 * of conditional-advertisement/ without its advertise-route-map.
 */
static int unit_layers_validate(const struct lyd_node *inst, char *errmsg, size_t errmsg_len)
{
	char text[512], label[128];
	const struct lyd_node *entry;
	const char *family;
	bool refused;
	size_t i;

	LY_LIST_FOR (lyd_child(inst), entry) {
		if (!is_named(entry, "neighbor") && !is_named(entry, "group") &&
		    !bgp_model_is_interface_neighbor(entry))
			continue;
		for (i = 0; i < BGP_MODEL_FAM_COUNT; i++) {
			family = bgp_model_fam(i)->name;
			if (!bgp_model_entry_has_family(entry, family))
				continue;
			refused = family_has_leaf(family, "prefix-limit/maximum") &&
				  bgp_model_prefix_limit_options_refused(
					  family,
					  entry_writes_any(entry, family, prefix_limit_keys),
					  entry_writes_any(entry, family, prefix_limit_others),
					  text, sizeof(text));
			refused = refused ||
				  (family_has_leaf(family, cond_adv_keys[0]) &&
				   cond_adv_alone_refused(family,
							  entry_writes_any(entry, family,
									   cond_adv_keys),
							  entry_writes_any(entry, family,
									   cond_adv_others),
							  text, sizeof(text)));
			if (!refused)
				continue;
			entry_label(entry, label, sizeof(label));
			snprintfrr(errmsg, errmsg_len, "%s: %s", label, text);
			return NB_ERR_VALIDATION;
		}
	}
	return NB_OK;
}

/*
 * The shared rules on the resolved values of a neighbor over layers: entry
 * is the neighbor's own entry, or for the dynamic neighbors of a range the
 * group they resolve from (layers without an own entry). Its parent
 * is the instance, its schema has the families. The text of a refusal in
 * text, without the label of the neighbor.
 */
static bool resolved_refused(const struct lyd_node *entry, const struct bgp_model_layers *layers,
			     char *text, size_t size)
{
	char path[64];
	const char *remote_as, *group, *message;
	bool refused, unicast, labeled;
	size_t i;

	remote_as = bgp_model_inherited_string(layers, "remote-as", NULL);
	group = bgp_model_inherited_string(layers, "group", NULL);
	refused = bgp_model_remote_as_refused(remote_as, group, text, size);
	/* the YANG counts characters, the message goes out in at most so many bytes */
	message = bgp_model_inherited_string(layers, "shutdown-message", "");
	if (!refused)
		refused = bgp_shutdown_message_refused(strlen(message), text, size);
	for (i = 0; !refused && i < array_size(one_of); i++) {
		snprintfrr(path, sizeof(path), "address-family/%s-unicast/admin-state",
			   one_of[i].afi);
		unicast = bgp_model_inherited_is(layers, path, "enable", one_of[i].unicast_dflt);
		snprintfrr(path, sizeof(path), "address-family/%s-labeled-unicast/admin-state",
			   one_of[i].afi);
		labeled = bgp_model_inherited_is(layers, path, "enable", "disable");
		refused = bgp_model_unicast_labeled_refused(one_of[i].afi, unicast, labeled, text,
							    size);
	}
	if (!refused)
		refused = transport_refused(layers, text, size);
	/* before the attributes: their sort reads local-as, which must not be the instance's AS */
	if (!refused)
		refused = neighbor_identity_refused(entry, layers, text, size);
	if (!refused)
		refused = attributes_refused(entry, layers, remote_as, text, size);
	if (!refused)
		refused = family_rules_refused(entry, layers, remote_as, text, size);
	if (!refused)
		refused = family_session_rules_refused(entry, layers, text, size);
	return refused;
}

/*
 * The rules of a neighbor of an instance, of either kind (the kind is its
 * key): its key, the rules on its resolved values, an interface's own.
 */
static int neighbor_validate(const struct lyd_node *neighbor, char *errmsg, size_t errmsg_len)
{
	char text[512], label[128];
	struct bgp_model_layers layers;
	bool refused;
	bool interface = bgp_model_is_interface_neighbor(neighbor);
	const char *key = yang_dnode_get_string(neighbor, interface ? "interface" : "address");

	bgp_model_layers_of(neighbor, &layers);
	refused = !interface && bgp_model_neighbor_address_refused(key, text, sizeof(text));
	if (!refused)
		refused = resolved_refused(neighbor, &layers, text, sizeof(text));
	if (!refused && interface)
		refused = bgp_model_interface_neighbor_refused(lyd_parent(neighbor), key, &layers,
							       text, sizeof(text));
	if (!refused)
		return NB_OK;
	entry_label(neighbor, label, sizeof(label));
	snprintfrr(errmsg, errmsg_len, "%s: %s", label, text);
	return NB_ERR_VALIDATION;
}

/* The rules of a group of an instance on its own entry. */
static int group_validate(const struct lyd_node *group, char *errmsg, size_t errmsg_len)
{
	const char *name = yang_dnode_get_string(group, "name");
	char text[256];

	if (!bgp_model_group_name_refused(name, text, sizeof(text)))
		return NB_OK;
	snprintfrr(errmsg, errmsg_len, "group %s: %s", name, text);
	return NB_ERR_VALIDATION;
}

/*
 * The neighbors, interface neighbors and groups of inst (the BGP of
 * a vrf entry or a view):
 * first a leaf bgpd does not build, in any of them, then the rules of each
 * group, then those of each neighbor of either kind.
 */
static int neighbors_validate(const struct lyd_node *inst, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *entry, *leaf;
	int ret = NB_OK;

	LY_LIST_FOR (lyd_child(inst), entry) {
		if (!is_named(entry, "neighbor") && !is_named(entry, "group") &&
		    !bgp_model_is_interface_neighbor(entry))
			continue;
		leaf = neighbor_not_built(entry);
		if (leaf && neighbor_leaf_not_of_family(entry, leaf))
			return not_of_family_refused(leaf, errmsg, errmsg_len);
		if (leaf)
			return not_built_refused(leaf, errmsg, errmsg_len);
	}
	ret = local_as_layers_validate(inst, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = unit_layers_validate(inst, errmsg, errmsg_len);
	LY_LIST_FOR (lyd_child(inst), entry)
		if (ret == NB_OK && is_named(entry, "group"))
			ret = group_validate(entry, errmsg, errmsg_len);
	/* both kinds of neighbor */
	LY_LIST_FOR (lyd_child(inst), entry)
		if (ret == NB_OK &&
		    (is_named(entry, "neighbor") || bgp_model_is_interface_neighbor(entry)))
			ret = neighbor_validate(entry, errmsg, errmsg_len);
	return ret;
}

/*
 * The ranges of dynamic neighbors of an instance.
 */

/* "dynamic-neighbors/range[prefix='P']", in front of a refusal of range. */
static void range_label(const struct lyd_node *range, char *buf, size_t size)
{
	snprintfrr(buf, size, "dynamic-neighbors/range[prefix=%pSX]",
		   yang_dnode_get_string(range, "prefix"));
}

/*
 * A range whose addresses no connection comes from: inside fe80::/10
 * (link-local, a session on a link is an interface neighbor) or inside
 * ::ffff:0:0/96 (an IPv4 connection comes with its IPv4 address, as for a
 * neighbor, bgp_model_neighbor_address_refused()). A range that contains
 * such a part (::/0) has other addresses too.
 */
static bool range_prefix_refused(const struct prefix *range, char *text, size_t size)
{
	struct prefix link_local, mapped;

	/* prefix_match() reads the bytes only */
	if (range->family != AF_INET6)
		return false;
	str2prefix("fe80::/10", &link_local);
	str2prefix("::ffff:0:0/96", &mapped);
	if (prefix_match(&link_local, range)) {
		strlcpy(text,
			"lies in fe80::/10: a range takes no link-local addresses, a session on a link is an interface-neighbor",
			size);
		return true;
	}
	if (prefix_match(&mapped, range)) {
		strlcpy(text,
			"lies in ::ffff:0:0/96, IPv4 addresses in IPv6 spelling, which no IPv4 connection finds: write the range as IPv4",
			size);
		return true;
	}
	return false;
}

/*
 * What the dynamic neighbors of the group name need beyond the rules of a
 * neighbor, on layers: a remote-as, which only the group can give them
 * (neighbor-defaults has none); no bind-interface, since the connection
 * comes in on any interface of the instance; a family enabled, without
 * which bgpd accepts none of them (peer_lookup_dynamic_neighbor()).
 */
static bool range_group_refused(const struct lyd_node *group, const struct bgp_model_layers *layers,
				const char *name, char *text, size_t size)
{
	char path[XPATH_MAXLEN];
	size_t i;

	if (!bgp_model_inherited_string(layers, "remote-as", NULL)) {
		snprintfrr(text, size,
			   "group %s sets no remote-as: a dynamic neighbor takes its remote-as from the group of its range",
			   name);
		return true;
	}
	if (bgp_model_inherited(layers, "transport/bind-interface")) {
		snprintfrr(text, size,
			   "group %s resolves transport/bind-interface: a dynamic neighbor's connection comes in on any interface of the instance, so it is bound to none",
			   name);
		return true;
	}
	for (i = 0; i < BGP_MODEL_FAM_COUNT; i++) {
		if (!bgp_model_entry_has_family(group, bgp_model_fam(i)->name))
			continue;
		snprintfrr(path, sizeof(path), "address-family/%s/admin-state",
			   bgp_model_fam(i)->name);
		if (bgp_model_inherited_is(layers, path, "enable",
					   bgp_model_fam(i)->defaults_enable ? "enable"
									     : "disable"))
			return false;
	}
	snprintfrr(text, size,
		   "group %s enables no address family: bgpd accepts no dynamic neighbor without one",
		   name);
	return true;
}

/*
 * The rules of one range of inst: its prefix, what its group needs for
 * dynamic neighbors, then the group as their neighbor. They resolve as a
 * member of the group that sets nothing itself (layers without an own
 * entry), and are refused for what such a member would be.
 */
static int range_validate(const struct lyd_node *inst, const struct lyd_node *range, char *errmsg,
			  size_t errmsg_len)
{
	const char *name = yang_dnode_get_string(range, "group");
	struct bgp_model_layers layers = {
		.group = bgp_model_peer_group(inst, name),
		.defaults = yang_dnode_get(inst, "neighbor-defaults"),
	};
	char text[512], label[XPATH_MAXLEN];
	struct prefix prefix;

	range_label(range, label, sizeof(label));
	yang_dnode_get_prefix(&prefix, range, "prefix");
	apply_mask(&prefix);
	if (range_prefix_refused(&prefix, text, sizeof(text))) {
		snprintfrr(errmsg, errmsg_len, "%s: %s", label, text);
		return NB_ERR_VALIDATION;
	}
	/* the leafref refuses a range of a group the instance has not */
	if (!layers.group)
		return NB_OK;
	if (range_group_refused(layers.group, &layers, name, text, sizeof(text))) {
		snprintfrr(errmsg, errmsg_len, "%s: %s", label, text);
		return NB_ERR_VALIDATION;
	}
	if (!resolved_refused(layers.group, &layers, text, sizeof(text)))
		return NB_OK;
	snprintfrr(errmsg, errmsg_len, "%s: group %s: %s", label, name, text);
	return NB_ERR_VALIDATION;
}

/* A range of an instance, for the rules of overlap. */
struct range_at {
	struct prefix prefix;
	/* 0 for vrf default or the one instance checked, then each view in the order of the tree */
	size_t order;
	/* the name of the view, NULL for a vrf entry */
	const char *view;
	const struct lyd_node *range;
};

/* By family, then address, the shorter prefix first (it contains the longer), then order. */
static int range_at_cmp(const void *a, const void *b)
{
	const struct range_at *x = a, *y = b;
	int cmp;

	if (x->prefix.family != y->prefix.family)
		return x->prefix.family < y->prefix.family ? -1 : 1;
	cmp = memcmp(&x->prefix.u.prefix, &y->prefix.u.prefix, prefix_blen(&x->prefix));
	if (cmp)
		return cmp;
	if (x->prefix.prefixlen != y->prefix.prefixlen)
		return x->prefix.prefixlen < y->prefix.prefixlen ? -1 : 1;
	return (x->order > y->order) - (x->order < y->order);
}

/* The ranges of inst into at from count on; with at NULL only counted. The new count. */
static size_t ranges_of(const struct lyd_node *inst, size_t order, const char *view,
			struct range_at *at, size_t count)
{
	const struct lyd_node *dynamic = yang_dnode_get(inst, "dynamic-neighbors");
	const struct lyd_node *range;

	if (!dynamic)
		return count;
	LY_LIST_FOR (lyd_child(dynamic), range) {
		if (!is_named(range, "range"))
			continue;
		if (at) {
			at[count] =
				(struct range_at){ .order = order, .view = view, .range = range };
			yang_dnode_get_prefix(&at[count].prefix, range, "prefix");
			apply_mask(&at[count].prefix);
		}
		count++;
	}
	return count;
}

/*
 * Sorts the count ranges of all and finds the first that lies in another
 * (in the order of the sort): its index, and in *outer the one it lies in;
 * count where none does. Two prefixes are nested or apart: a range that
 * lies in an earlier one lies in the earlier one that ends last, which is
 * the last that did not lie in another.
 */
static size_t ranges_nested(struct range_at *all, size_t count, size_t *outer)
{
	size_t last = 0, i;

	qsort(all, count, sizeof(*all), range_at_cmp);
	for (i = 1; i < count; i++) {
		/* prefix_match() reads the bytes only */
		if (all[last].prefix.family == all[i].prefix.family &&
		    prefix_match(&all[last].prefix, &all[i].prefix)) {
			*outer = last;
			return i;
		}
		last = i;
	}
	return count;
}

/*
 * The ranges of one instance do not overlap: an address finds one range
 * and with it one group, as classic refuses (bgp_listen_range_set_check()).
 * The same prefix twice is one entry of the list.
 */
static int ranges_overlap_validate(const struct lyd_node *inst, char *errmsg, size_t errmsg_len)
{
	size_t count = ranges_of(inst, 0, NULL, NULL, 0);
	struct range_at *all;
	char label[XPATH_MAXLEN];
	size_t inner, outer = 0;
	int ret = NB_OK;

	if (count < 2)
		return NB_OK;
	all = XCALLOC(MTYPE_TMP, count * sizeof(*all));
	ranges_of(inst, 0, NULL, all, 0);
	inner = ranges_nested(all, count, &outer);
	if (inner < count) {
		range_label(all[inner].range, label, sizeof(label));
		snprintfrr(errmsg, errmsg_len,
			   "%s: lies in the range %s: the ranges of an instance do not overlap, so that an address has one group",
			   label, yang_dnode_get_string(all[outer].range, "prefix"));
		ret = NB_ERR_VALIDATION;
	}
	XFREE(MTYPE_TMP, all);
	return ret;
}

/* The ranges of inst (the BGP of a vrf entry or a view), after its neighbors. */
static int ranges_validate(const struct lyd_node *inst, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *dynamic = yang_dnode_get(inst, "dynamic-neighbors");
	const struct lyd_node *range;

	if (!dynamic)
		return NB_OK;
	LY_LIST_FOR (lyd_child(dynamic), range)
		if (is_named(range, "range") &&
		    range_validate(inst, range, errmsg, errmsg_len) != NB_OK)
			return NB_ERR_VALIDATION;
	return ranges_overlap_validate(inst, errmsg, errmsg_len);
}

/* "vrf default" or "view NAME", for a refusal. */
static void range_owner_label(const struct range_at *entry, char *buf, size_t size)
{
	if (entry->view)
		snprintfrr(buf, size, "view %s", entry->view);
	else
		snprintfrr(buf, size, "vrf %s", BGP_MODEL_VRF_DEFAULT);
}

/*
 * The ranges of vrf default (base, NULL where it has none) and the views
 * (below top) overlap no range of another of them: they share the
 * listening socket of the default VRF and its TCP MD5 key per prefix, and
 * the instance that took a connection would be the first of bgpd's list.
 * After the rules of each instance, so that two ranges that overlap are of
 * two instances. Tenants have their own VRF: their ranges may overlap any.
 */
static int shared_ranges_validate(const struct lyd_node *base, const struct lyd_node *top,
				  char *errmsg, size_t errmsg_len)
{
	char first[128], second[128], label[XPATH_MAXLEN], how[XPATH_MAXLEN];
	const struct lyd_node *view;
	struct range_at *all;
	size_t count, order, inner, outer = 0;
	int ret = NB_OK;

	count = base ? ranges_of(base, 0, NULL, NULL, 0) : 0;
	for (view = bgp_model_next_view(top, NULL); view; view = bgp_model_next_view(top, view))
		count = ranges_of(view, 0, NULL, NULL, count);
	if (count < 2)
		return NB_OK;

	all = XCALLOC(MTYPE_TMP, count * sizeof(*all));
	count = base ? ranges_of(base, 0, NULL, all, 0) : 0;
	order = 1;
	for (view = bgp_model_next_view(top, NULL); view; view = bgp_model_next_view(top, view))
		count = ranges_of(view, order++, yang_dnode_get_string(view, "name"), all, count);
	inner = ranges_nested(all, count, &outer);
	if (inner < count) {
		range_owner_label(&all[inner], first, sizeof(first));
		range_owner_label(&all[outer], second, sizeof(second));
		range_label(all[inner].range, label, sizeof(label));
		if (prefix_same(&all[inner].prefix, &all[outer].prefix))
			snprintfrr(how, sizeof(how), "is a range of %s too", second);
		else
			snprintfrr(how, sizeof(how), "lies in the range %s of %s",
				   yang_dnode_get_string(all[outer].range, "prefix"), second);
		snprintfrr(errmsg, errmsg_len,
			   "%s: %s: %s: vrf default and the views share the listening socket and the TCP MD5 keys of the default VRF, so a range of one of them overlaps no range of another",
			   first, label, how);
		ret = NB_ERR_VALIDATION;
	}
	XFREE(MTYPE_TMP, all);
	return ret;
}

/*
 * The update delay and the wait for the peers, as the YANG checks them
 * within one node, but each leaf read where it comes from: a maximum-delay
 * written in the instance or for all instances, 0 included, bounds the
 * wait written in either (unset: the delay). Without a maximum-delay
 * written anywhere there is nothing to check (false). bgpd makes no wait
 * of a delay of 0 (bgp_model.c, update_delay_want()): the check comes
 * first, so that a written wait is refused and not dropped. The leaves
 * have no YANG default: one of the two writes the delay.
 */
static bool update_delay_bounded(const struct lyd_node *inst, const struct lyd_node *all,
				 uint32_t *delay, uint32_t *wait)
{
	const char *delay_path = "update-delay/maximum-delay";
	const char *wait_path = "update-delay/establish-wait";

	if (!bgp_model_written_itself(inst, delay_path) &&
	    !bgp_model_written_itself(all, delay_path))
		return false;
	*delay = bgp_model_leaf_number(bgp_model_shared(inst, all, delay_path), delay_path, 0);
	*wait = bgp_model_leaf_number(bgp_model_shared(inst, all, wait_path), wait_path, *delay);
	return true;
}

/*
 * What bgpd refuses of an instance (the BGP of a vrf entry or a view) whether
 * it runs or is made by the commit: the rules of the
 * configuration API that read no instance, and the pairs of leaves that
 * the YANG cannot check because the two may come from the instance and
 * from all instances.
 */
static int instance_validate(const struct lyd_node *inst, const struct lyd_node *all, char *errmsg,
			     size_t errmsg_len)
{
	struct in_addr router_id = { .s_addr = INADDR_NONE };
	uint32_t delay = 0, wait = 0;
	size_t message = 0;

	if (bgp_model_written(inst, "router-id"))
		inet_pton(AF_INET, yang_dnode_get_string(inst, "router-id"), &router_id);
	if (router_id.s_addr == INADDR_ANY) {
		snprintfrr(errmsg, errmsg_len,
			   "router-id 0.0.0.0 is no BGP identifier: remove router-id to let zebra choose one");
		return NB_ERR_VALIDATION;
	}
	/* the YANG counts characters, the message goes out in at most so many bytes */
	if (bgp_model_written(inst, "shutdown-message"))
		message = strlen(yang_dnode_get_string(inst, "shutdown-message"));
	if (bgp_shutdown_message_refused(message, errmsg, errmsg_len))
		return NB_ERR_VALIDATION;
	if (update_delay_bounded(inst, all, &delay, &wait) &&
	    bgp_update_delay_wait_refused(delay, wait, errmsg, errmsg_len))
		return NB_ERR_VALIDATION;
	return NB_OK;
}

/*
 * What bgpd refuses of a view of the candidate, whether it runs or is made
 * by the commit: a setting a view does not have, and what the default
 * instance is refused, with the name of the view in front.
 */
static int view_validate(const struct lyd_node *view, const struct lyd_node *all, char *errmsg,
			 size_t errmsg_len)
{
	const char *name = yang_dnode_get_string(view, "name");
	const struct lyd_node *entry;
	char xpath[XPATH_MAXLEN];
	size_t i;

	/* a view has no interface neighbor: refused by its own text before every not built */
	LY_LIST_FOR (lyd_child(view), entry)
		if (bgp_model_is_interface_neighbor(entry)) {
			yang_dnode_get_path(entry, xpath, sizeof(xpath));
			snprintfrr(errmsg, errmsg_len, "view %s: %s: %s", name, xpath,
				   BGP_MODEL_VIEW_INTERFACE_NEIGHBOR);
			return NB_ERR_VALIDATION;
		}
	for (i = 0; i < array_size(not_of_view); i++)
		if (bgp_model_written_itself(view, not_of_view[i])) {
			snprintfrr(errmsg, errmsg_len,
				   "view %s: a view installs no routes in the RIB and has no %s, remove it",
				   name, not_of_view[i]);
			return NB_ERR_VALIDATION;
		}
	if (not_built_validate(view, errmsg, errmsg_len) != NB_OK)
		return bgp_model_view_refused(name, errmsg, errmsg_len);
	/* the rules of its neighbors, as for the BGP of a vrf entry */
	if (neighbors_validate(view, errmsg, errmsg_len) != NB_OK)
		return bgp_model_view_refused(name, errmsg, errmsg_len);
	if (ranges_validate(view, errmsg, errmsg_len) != NB_OK)
		return bgp_model_view_refused(name, errmsg, errmsg_len);
	if (instance_validate(view, all, errmsg, errmsg_len) != NB_OK)
		return bgp_model_view_refused(name, errmsg, errmsg_len);
	return NB_OK;
}

/* An address neighbor of an instance of the default VRF, for the rule across them. */
struct shared_address {
	union sockunion su;
	/* 0 for vrf default, then each view in the order of the tree */
	size_t order;
	/* the name of the view, NULL for vrf default */
	const char *view;
	/* the address as the tree spells it */
	const char *address;
};

static int shared_address_cmp(const void *a, const void *b)
{
	const struct shared_address *x = a, *y = b;
	int cmp = sockunion_cmp(&x->su, &y->su);

	if (cmp)
		return cmp;
	return (x->order > y->order) - (x->order < y->order);
}

/*
 * The address neighbors of inst (vrf default or a view) into at from
 * count on; with at NULL only counted. The new count.
 */
static size_t shared_addresses_of(const struct lyd_node *inst, size_t order, const char *view,
				  struct shared_address *at, size_t count)
{
	const struct lyd_node *entry;
	union sockunion su;
	const char *address;

	LY_LIST_FOR (lyd_child(inst), entry) {
		if (!is_named(entry, "neighbor"))
			continue;
		address = yang_dnode_get_string(entry, "address");
		/* the YANG types it as an address: a key that is none is no neighbor here */
		if (str2sockunion(address, &su) < 0)
			continue;
		if (at)
			at[count] = (struct shared_address){
				.su = su, .order = order, .view = view, .address = address
			};
		count++;
	}
	return count;
}

/* "vrf default" or "view NAME", for a refusal. */
static void shared_label(const struct shared_address *entry, char *buf, size_t size)
{
	if (entry->view)
		snprintfrr(buf, size, "view %s", entry->view);
	else
		snprintfrr(buf, size, "vrf %s", BGP_MODEL_VRF_DEFAULT);
}

/*
 * The BGP of vrf default (base, NULL where it has none) and the views
 * (below top, NULL where the tree has none) share the
 * addresses of the default VRF (one listening socket, one TCP MD5 key per
 * address on it, one instance that takes a connection), so an address is
 * a neighbor of one of them. Two that have it are refused, naming both in
 * the order of the tree, with the address as the first of them spells it;
 * of several such addresses, the lowest. Sorted, so that a tree of many
 * neighbors is checked in n log n.
 */
static int shared_addresses_validate(const struct lyd_node *base, const struct lyd_node *top,
				     char *errmsg, size_t errmsg_len)
{
	struct shared_address *all;
	const struct lyd_node *view;
	char first[128], second[128];
	size_t count, order, i;
	int ret = NB_OK;

	count = base ? shared_addresses_of(base, 0, NULL, NULL, 0) : 0;
	for (view = bgp_model_next_view(top, NULL); view; view = bgp_model_next_view(top, view))
		count = shared_addresses_of(view, 0, NULL, NULL, count);
	if (count < 2)
		return NB_OK;

	all = XCALLOC(MTYPE_TMP, count * sizeof(*all));
	count = base ? shared_addresses_of(base, 0, NULL, all, 0) : 0;
	order = 1;
	for (view = bgp_model_next_view(top, NULL); view; view = bgp_model_next_view(top, view))
		count = shared_addresses_of(view, order++, yang_dnode_get_string(view, "name"),
					    all, count);
	qsort(all, count, sizeof(*all), shared_address_cmp);
	/* an instance has an address once (the key of its list): equal neighbors are of two */
	for (i = 1; i < count; i++) {
		if (sockunion_cmp(&all[i - 1].su, &all[i].su))
			continue;
		shared_label(&all[i - 1], first, sizeof(first));
		shared_label(&all[i], second, sizeof(second));
		snprintfrr(errmsg, errmsg_len, "neighbor %s is in %s and in %s: %s",
			   all[i - 1].address, first, second, BGP_MODEL_SHARED_ADDRESS);
		ret = NB_ERR_VALIDATION;
		break;
	}
	XFREE(MTYPE_TMP, all);
	return ret;
}

const char *bgp_model_tenant_vrf(const struct lyd_node *vrf)
{
	return vrf_model_linux_vrf(vrf, NULL);
}

/* Whether node is an entry of the root list vrf. */
static bool is_vrf_entry(const struct lyd_node *node)
{
	return node->schema->nodetype == LYS_LIST && is_named(node, "vrf") &&
	       !strcmp(node->schema->module->name, "frr-vrf");
}

/* Whether vrf (an entry of the root list) is the default VRF. */
static bool is_vrf_default(const struct lyd_node *vrf)
{
	return !strcmp(yang_dnode_get_string(vrf, "name"), BGP_MODEL_VRF_DEFAULT);
}

unsigned int bgp_model_instance_kind(const struct lyd_node *inst)
{
	const struct lyd_node *vrf;

	if (!strcmp(inst->schema->name, "view"))
		return BGP_MODEL_AF_IN_VIEW;
	vrf = lyd_parent(inst);
	assertf(vrf && is_vrf_entry(vrf), "no instance: %s", inst->schema->name);
	return is_vrf_default(vrf) ? BGP_MODEL_AF_IN_BASE : BGP_MODEL_AF_IN_TENANT;
}

const struct lyd_node *bgp_model_underlay(const struct lyd_node *node)
{
	const struct lyd_node *domain;
	const char *name = BGP_MODEL_VRF_DEFAULT;

	if (!node)
		return NULL;
	domain = yang_dnode_get(node, BGP_MODEL_SERVICES "/domain");
	if (domain && yang_dnode_exists(domain, "underlay-vrf"))
		name = yang_dnode_get_string(domain, "underlay-vrf");
	return bgp_model_vrf_named(node, name);
}

const struct lyd_node *bgp_model_underlay_bgp(const struct lyd_node *node)
{
	const struct lyd_node *vrf = bgp_model_underlay(node);

	return vrf ? bgp_model_tenant_bgp(vrf) : NULL;
}

/* Whether the vrf entry of inst (the BGP of an entry) is of type one or two. */
static bool instance_type_is(const struct lyd_node *inst, const char *one, const char *two)
{
	const struct lyd_node *vrf = lyd_parent(inst);
	const char *type = yang_dnode_exists(vrf, "type") ? yang_dnode_get_string(vrf, "type")
							  : "plain";

	return !strcmp(type, one) || !strcmp(type, two);
}

bool bgp_model_is_underlay(const struct lyd_node *inst)
{
	if (!strcmp(inst->schema->name, "view"))
		return false;
	/*
	 * The model lets a domain name an entry of these types alone, so an
	 * entry of another type has the answer in itself. The domain and the
	 * entry it names are found by a walk over the top level of the tree,
	 * which a tenant must not cost.
	 */
	if (!is_vrf_default(lyd_parent(inst)) && !instance_type_is(inst, "underlay", "shared"))
		return false;
	return lyd_parent(inst) == bgp_model_underlay(inst);
}

bool bgp_model_fam_of_instance(enum bgp_model_fam fam, const struct lyd_node *inst)
{
	if (bgp_model_fam(fam)->underlay_only)
		return bgp_model_is_underlay(inst);
	return bgp_model_fam_of_kind(fam, bgp_model_instance_kind(inst));
}

unsigned int bgp_model_af_rows_kind(enum bgp_model_af af, const struct lyd_node *inst)
{
	if (!bgp_model_fam(bgp_model_fam_of_af(af))->underlay_only)
		return bgp_model_instance_kind(inst);
	return bgp_model_is_underlay(inst) ? BGP_MODEL_AF_IN_BASE : 0;
}

/*
 * The quote a key predicate holds value in: the one value has not. 0 where
 * it has both, an XPath literal cannot hold that.
 */
static char key_quote(const char *value)
{
	if (!strchr(value, '\''))
		return '\'';
	if (!strchr(value, '"'))
		return '"';
	return 0;
}

/*
 * Whether the node at xpath can be made: its keys parse and their types
 * take their values.
 */
static bool instance_xpath_valid(const char *xpath)
{
	struct lyd_node *tree = NULL;
	uint32_t llopts = 0;
	LY_ERR err;

	/* a scratch tree, freed here: no configuration */
	ly_temp_log_options(&llopts);
	err = lyd_new_path(NULL, ly_native_ctx, xpath, NULL, 0, &tree); /* dflt-ok */
	ly_temp_log_options(NULL);
	lyd_free_all(tree);
	return err == LY_SUCCESS;
}

int bgp_model_instance_xpath(unsigned int kind, const char *name, const struct lyd_node *root,
			     char *xpath, size_t size)
{
	const struct lyd_node *vrf, *named = NULL;
	const char *key;
	char quote;
	int len;

	switch (kind) {
	case BGP_MODEL_AF_IN_BASE:
		len = snprintfrr(xpath, size, "%s", BGP_MODEL_BASE);
		break;
	case BGP_MODEL_AF_IN_VIEW:
		quote = key_quote(name);
		if (!quote)
			return -1;
		len = snprintfrr(xpath, size, "%s/view[name=%c%s%c]", BGP_MODEL_TOP, quote, name,
				 quote);
		break;
	case BGP_MODEL_AF_IN_TENANT:
		/* the first vrf entry of the VRF, with or without BGP */
		for (vrf = bgp_model_tenant_next(root, NULL); vrf;
		     vrf = bgp_model_tenant_next(root, vrf)) {
			if (!strcmp(bgp_model_tenant_vrf(vrf), name))
				break;
			if (!strcmp(yang_dnode_get_string(vrf, "name"), name))
				named = vrf;
		}
		/* the name of a vrf entry of another VRF is taken */
		if (!vrf && named)
			return -1;
		key = vrf ? yang_dnode_get_string(vrf, "name") : name;
		quote = key_quote(key);
		if (!quote)
			return -1;
		len = snprintfrr(xpath, size, "%s[name=%c%s%c]/frr-bgp:bgp", BGP_MODEL_VRF, quote,
				 key, quote);
		break;
	default:
		return -1;
	}
	if (len < 0 || (size_t)len >= size)
		return -1;
	/* a name the key's type refuses, as an unmapped VRF's that no vrf entry can have */
	return instance_xpath_valid(xpath) ? 0 : -1;
}

const struct lyd_node *bgp_model_top(const struct lyd_node *root)
{
	return root ? yang_dnode_get(root, BGP_MODEL_TOP) : NULL;
}

const struct lyd_node *bgp_model_base(const struct lyd_node *root)
{
	const struct lyd_node *vrf = root ? bgp_model_vrf_named(root, BGP_MODEL_VRF_DEFAULT) : NULL;

	return vrf ? bgp_model_tenant_bgp(vrf) : NULL;
}

const struct lyd_node *bgp_model_ipvrf_next(const struct lyd_node *vrf, const struct lyd_node *at)
{
	const struct lyd_node *l3vpn;

	if (at) {
		at = at->next;
	} else {
		l3vpn = yang_dnode_get(vrf, "frr-services:l3vpn");
		at = l3vpn ? lyd_child(l3vpn) : NULL;
	}
	for (; at; at = at->next)
		if (is_named(at, "domain"))
			return at;
	return NULL;
}

static const struct lyd_node *evpn_first_bgpd_only(const struct lyd_node *vrf,
						   const struct lyd_node *top);

/*
 * The node by which the domain entry of vrf asks for BGP: its l3vni, else the
 * first setting that only bgpd applies. NULL: an entry without either does nothing.
 */
static const struct lyd_node *ipvrf_asks_bgp(const struct lyd_node *vrf,
					     const struct lyd_node *entry)
{
	const struct lyd_node *l3vni = yang_dnode_get(entry, "evpn/l3vni");

	return l3vni ?: evpn_first_bgpd_only(vrf, entry);
}

/* Whether a domain entry of vrf asks for BGP */
static bool tenant_asks_bgp(const struct lyd_node *vrf)
{
	const struct lyd_node *entry;

	for (entry = bgp_model_ipvrf_next(vrf, NULL); entry;
	     entry = bgp_model_ipvrf_next(vrf, entry))
		if (ipvrf_asks_bgp(vrf, entry))
			return true;
	return false;
}

const struct lyd_node *bgp_model_tenant_bgp(const struct lyd_node *vrf)
{
	const struct lyd_node *bgp = yang_dnode_get(vrf, "frr-bgp:bgp");

	/*
	 * the node with its defaults only is in every vrf entry: no BGP,
	 * unless an IP-VRF of the tenant asks for it
	 */
	return bgp && (first_set_below(bgp) || tenant_asks_bgp(vrf)) ? bgp : NULL;
}

/* The first node of the tree of node (any node of it) at its top level. */
static const struct lyd_node *tree_first(const struct lyd_node *node)
{
	while (lyd_parent(node))
		node = lyd_parent(node);
	return lyd_first_sibling(node);
}

/* For bgp_model_tenant_steps() and bgp_model_tenant_looks(). */
static size_t tenant_steps, tenant_looks;

size_t bgp_model_tenant_steps(void)
{
	return tenant_steps;
}

size_t bgp_model_tenant_looks(void)
{
	return tenant_looks;
}

const struct lyd_node *bgp_model_tenant_next(const struct lyd_node *root, const struct lyd_node *at)
{
	const struct lyd_node *entry;

	if (at)
		entry = at->next;
	else
		entry = root ? tree_first(root) : NULL;
	for (; entry; entry = entry->next)
		if (is_vrf_entry(entry)) {
			tenant_steps++;
			return entry;
		}
	return NULL;
}

const struct lyd_node *bgp_model_vrf_named(const struct lyd_node *node, const char *name)
{
	const struct lyd_node *first = bgp_model_tenant_next(node, NULL);
	struct lyd_node *match = NULL;
	char keys[XPATH_MAXLEN];
	char quote = key_quote(name);

	if (!first || !quote)
		return NULL;
	tenant_looks++;
	snprintfrr(keys, sizeof(keys), "[name=%c%s%c]", quote, name, quote);
	if (lyd_find_sibling_val(first, first->schema, keys, 0, &match) != LY_SUCCESS)
		return NULL;
	return match;
}

/* The vrf entries with BGP other than default, by name (the order of the tree), after at. */
static const struct lyd_node *tenant_next_bgp(const struct lyd_node *root,
					      const struct lyd_node *at)
{
	for (at = bgp_model_tenant_next(root, at); at; at = bgp_model_tenant_next(root, at))
		if (!is_vrf_default(at) && bgp_model_tenant_bgp(at))
			return at;
	return NULL;
}

const struct lyd_node *bgp_model_tenant_next_bgp(const struct lyd_node *root,
						 const struct lyd_node *at)
{
	const struct lyd_node *base;

	if (at)
		return tenant_next_bgp(root, is_vrf_default(at) ? NULL : at);
	/* vrf default first, wherever the tree has it */
	base = bgp_model_base(root);
	return base ? lyd_parent(base) : tenant_next_bgp(root, NULL);
}

const struct lyd_node *bgp_model_tenant_of_vrf(const struct lyd_node *root, const char *vrf)
{
	const struct lyd_node *vrf_entry;

	/* the tenants with BGP */
	for (vrf_entry = bgp_model_tenant_next_bgp(root, NULL); vrf_entry;
	     vrf_entry = bgp_model_tenant_next_bgp(root, vrf_entry))
		if (!strcmp(bgp_model_tenant_vrf(vrf_entry), vrf))
			return vrf_entry;
	return NULL;
}

struct bgp_model_tenant_slot {
	const char *vrf;
	const struct lyd_node *vrf_entry;
	/* the place of the entry in the tree: of two with one VRF the first counts */
	size_t order;
};

struct bgp_model_tenant_index {
	size_t count;
	struct bgp_model_tenant_slot *slots;
};

static int bgp_model_tenant_slot_cmp(const void *a, const void *b)
{
	const struct bgp_model_tenant_slot *x = a, *y = b;
	int c = strcmp(x->vrf, y->vrf);

	if (c)
		return c;
	return x->order < y->order ? -1 : x->order > y->order;
}

struct bgp_model_tenant_index *bgp_model_tenant_index_new(const struct lyd_node *root)
{
	struct bgp_model_tenant_index *idx = XCALLOC(MTYPE_TMP, sizeof(*idx));
	const struct lyd_node *vrf_entry;
	size_t n = 0;

	/* the tenants with BGP */
	for (vrf_entry = bgp_model_tenant_next_bgp(root, NULL); vrf_entry;
	     vrf_entry = bgp_model_tenant_next_bgp(root, vrf_entry))
		n++;
	if (!n)
		return idx;
	idx->slots = XCALLOC(MTYPE_TMP, n * sizeof(*idx->slots));
	for (vrf_entry = bgp_model_tenant_next_bgp(root, NULL); vrf_entry;
	     vrf_entry = bgp_model_tenant_next_bgp(root, vrf_entry)) {
		idx->slots[idx->count].vrf = bgp_model_tenant_vrf(vrf_entry);
		idx->slots[idx->count].vrf_entry = vrf_entry;
		idx->slots[idx->count].order = idx->count;
		idx->count++;
	}
	qsort(idx->slots, idx->count, sizeof(*idx->slots), bgp_model_tenant_slot_cmp);
	return idx;
}

const struct lyd_node *bgp_model_tenant_index_find(const struct bgp_model_tenant_index *idx,
						   const char *vrf)
{
	size_t lo = 0, hi = idx->count, mid;

	/* the first slot whose VRF is not below vrf */
	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		if (strcmp(idx->slots[mid].vrf, vrf) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo < idx->count && !strcmp(idx->slots[lo].vrf, vrf))
		return idx->slots[lo].vrf_entry;
	return NULL;
}

void bgp_model_tenant_index_free(struct bgp_model_tenant_index **idx)
{
	if (!*idx)
		return;
	XFREE(MTYPE_TMP, (*idx)->slots);
	XFREE(MTYPE_TMP, *idx);
}

int bgp_model_tenant_refused(const struct lyd_node *vrf, char *errmsg, size_t errmsg_len)
{
	char text[512];

	strlcpy(text, errmsg, sizeof(text));
	snprintfrr(errmsg, errmsg_len, "vrf %s: %s", yang_dnode_get_string(vrf, "name"), text);
	return NB_ERR_VALIDATION;
}

/*
 * The BGP of each vrf entry (the instances of the VRFs), all: all-instances of
 * the candidate, NULL where it has none. Of every vrf with BGP
 * (bgp_model_tenant_bgp()), in the order of the tree, after "vrf NAME: "
 * where the rule is not one of a path:
 * - What bgpd does not build in it (not_built_validate()): of its families
 *   (bgp_model_af_validate()), srv6, and a family of
 *   a neighbor that its kind has not (labeled unicast, and in a vrf entry
 *   other than default the VPN, flowspec, EVPN, unreachability and
 *   link-state families, which the schema has in every vrf entry). Every other
 *   leaf of the instance is built.
 * - An AS: vrf default its own, every other vrf entry its own or the one of
 *   vrf default.
 * - Its neighbors, interface neighbors and groups (neighbors_validate()),
 *   the rules that ask the session type with the instance's AS
 *   (bgp_model_instance_as()), then its ranges of dynamic neighbors
 *   (ranges_validate()).
 * - The rules of an instance (instance_validate()) with the values the
 *   instance takes from all-instances where it writes none.
 */
static int vrfs_validate(const struct lyd_node *tree, const struct lyd_node *all, char *errmsg,
			 size_t errmsg_len)
{
	const struct lyd_node *base = bgp_model_base(tree);
	bool base_as = base && yang_dnode_exists(base, "autonomous-system");
	const struct lyd_node *vrf, *bgp;

	for (vrf = bgp_model_tenant_next_bgp(tree, NULL); vrf;
	     vrf = bgp_model_tenant_next_bgp(tree, vrf)) {
		bgp = bgp_model_tenant_bgp(vrf);
		/* by the path of the node, without "vrf NAME: " in front */
		if (not_built_validate(bgp, errmsg, errmsg_len) != NB_OK)
			return NB_ERR_VALIDATION;
		if (!yang_dnode_exists(bgp, "autonomous-system") && (bgp == base || !base_as)) {
			strlcpy(errmsg,
				bgp == base ? BGP_MODEL_DEFAULT_NO_AS : BGP_MODEL_TENANT_NO_AS,
				errmsg_len);
			return bgp_model_tenant_refused(vrf, errmsg, errmsg_len);
		}
		/* its neighbors, after its AS so that their rules have it */
		if (neighbors_validate(bgp, errmsg, errmsg_len) != NB_OK)
			return bgp_model_tenant_refused(vrf, errmsg, errmsg_len);
		if (ranges_validate(bgp, errmsg, errmsg_len) != NB_OK)
			return bgp_model_tenant_refused(vrf, errmsg, errmsg_len);
		if (instance_validate(bgp, all, errmsg, errmsg_len) != NB_OK)
			return bgp_model_tenant_refused(vrf, errmsg, errmsg_len);
	}
	return NB_OK;
}

/*
 * The interfaces of all-instances (all, NULL where the tree has none):
 * bgpd keeps their flags by name (bgp_interface_name_flags_set()), and an
 * interface has a name of 1 to IFNAMSIZ - 1 characters (lib finds none by
 * a longer one, if_lookup_by_name_all_vrf()). A name that cannot name an
 * interface would be a commit that changes nothing, so it is refused.
 * l3vpn-multi-domain-switching true is not built: its label swap is not.
 */
static int interfaces_validate(const struct lyd_node *all, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *entry;
	char xpath[XPATH_MAXLEN];
	size_t len;

	if (!all)
		return NB_OK;
	LY_LIST_FOR (lyd_child(all), entry) {
		if (!is_named(entry, "interface"))
			continue;
		len = strlen(yang_dnode_get_string(entry, "name"));
		if (len < 1 || len >= IFNAMSIZ) {
			yang_dnode_get_path(entry, xpath, sizeof(xpath));
			snprintfrr(errmsg, errmsg_len, "%s: " BGP_MODEL_IFNAME_REFUSED, xpath,
				   IFNAMSIZ - 1);
			return NB_ERR_VALIDATION;
		}
		/* the label swap of an interface is not built, false is taken */
		if (yang_dnode_exists(entry, "l3vpn-multi-domain-switching") &&
		    yang_dnode_get_bool(entry, "l3vpn-multi-domain-switching"))
			return not_built_refused(yang_dnode_get(entry,
								"l3vpn-multi-domain-switching"),
						 errmsg, errmsg_len);
	}
	return NB_OK;
}

/* "vrf NAME" for inst (the BGP of a vrf entry). */
static void interface_owner_label(const struct lyd_node *inst, char *buf, size_t size)
{
	snprintfrr(buf, size, "vrf %s", yang_dnode_get_string(lyd_parent(inst), "name"));
}

/* Whether inst has an interface neighbor on the interface name. */
static bool has_interface_neighbor(const struct lyd_node *inst, const char *name)
{
	const struct lyd_node *entry;

	LY_LIST_FOR (lyd_child(inst), entry)
		if (bgp_model_is_interface_neighbor(entry) &&
		    !strcmp(yang_dnode_get_string(entry, "interface"), name))
			return true;
	return false;
}

/* The first of insts from from on (of count) with an interface neighbor on name, else count. */
static size_t interface_owner_next(const struct lyd_node *const *insts, size_t count, size_t from,
				   const char *name)
{
	size_t i;

	for (i = from; i < count; i++)
		if (has_interface_neighbor(insts[i], name))
			return i;
	return count;
}

/*
 * An interface is in one VRF at a time, so it is the
 * interface neighbor of one instance at most, the BGP of one vrf entry (a view
 * has none, view_validate()). The rule reads names
 * only: in which VRF an interface is, now, is kernel state, which bgpd
 * shows for a neighbor whose interface is not in its instance's VRF
 * (show bgp neighbors) and which no rule on the tree can know. Of two
 * instances with one interface, the first in the order of the walk
 * (bgp_model_tenant_next_bgp(): vrf default, then the others) is named first; of several such
 * interfaces, the first of the first instance.
 */
static int interface_neighbors_validate(const struct lyd_node *tree, char *errmsg,
					size_t errmsg_len)
{
	const struct lyd_node *vrf_entry, *entry;
	const struct lyd_node **insts;
	char first[128], second[128];
	size_t count = 0, i, j;
	const char *name;
	int ret = NB_OK;

	/* the vrf entries with BGP */
	for (vrf_entry = bgp_model_tenant_next_bgp(tree, NULL); vrf_entry;
	     vrf_entry = bgp_model_tenant_next_bgp(tree, vrf_entry))
		count++;
	if (count < 2)
		return NB_OK;

	insts = XCALLOC(MTYPE_TMP, count * sizeof(*insts));
	count = 0;
	for (vrf_entry = bgp_model_tenant_next_bgp(tree, NULL); vrf_entry;
	     vrf_entry = bgp_model_tenant_next_bgp(tree, vrf_entry))
		insts[count++] = bgp_model_tenant_bgp(vrf_entry);
	for (i = 0; ret == NB_OK && i < count; i++) {
		LY_LIST_FOR (lyd_child(insts[i]), entry) {
			if (!bgp_model_is_interface_neighbor(entry))
				continue;
			name = yang_dnode_get_string(entry, "interface");
			j = interface_owner_next(insts, count, i + 1, name);
			if (j == count)
				continue;
			interface_owner_label(insts[i], first, sizeof(first));
			interface_owner_label(insts[j], second, sizeof(second));
			snprintfrr(errmsg, errmsg_len,
				   "interface-neighbor %s is in %s and in %s: %s", name, first,
				   second, BGP_MODEL_SHARED_INTERFACE);
			ret = NB_ERR_VALIDATION;
			break;
		}
	}
	XFREE(MTYPE_TMP, insts);
	return ret;
}

bool bgp_model_vpn_rd(const struct lyd_node *vpn, struct bgp_model_rd *rd)
{
	const struct lyd_node *node = vpn ? yang_dnode_get(vpn, "export-route-distinguisher")
					  : NULL;
	const struct lyd_node *kind;
	struct in_addr ip;

	if (!node)
		return false;
	/* the cases of the choice are the children of the container */
	LY_LIST_FOR (lyd_child(node), kind) {
		rd->number = bgp_model_leaf_number(kind, "assigned-number", 0);
		if (is_named(kind, "as2") || is_named(kind, "as4")) {
			rd->type = is_named(kind, "as2") ? BGP_MODEL_RD_AS2 : BGP_MODEL_RD_AS4;
			rd->admin = bgp_model_leaf_number(kind, "administrator", 0);
			return true;
		}
		if (is_named(kind, "ipv4")) {
			yang_dnode_get_ipv4(&ip, kind, "administrator");
			rd->type = BGP_MODEL_RD_IPV4;
			rd->admin = ip.s_addr;
			return true;
		}
	}
	return false;
}

bool bgp_model_vpn_label(const struct lyd_node *vpn, bool *label_auto, uint32_t *label)
{
	const char *value;

	if (!bgp_model_written(vpn, "export-label"))
		return false;
	value = yang_dnode_get_string(vpn, "export-label");
	/*
	 * a union of a number and the value auto: bgp_model_value_is() reads
	 * a leaf of named values only, and no number is spelled auto
	 */
	*label_auto = !strcmp(value, "auto");
	*label = *label_auto ? 0 : strtoul(value, NULL, 10);
	return true;
}

bool bgp_model_vpn_has_rt(const struct lyd_node *vpn, const char *set)
{
	const struct lyd_node *node = vpn ? yang_dnode_get(vpn, set) : NULL;

	return node && lyd_child(node);
}

/* The two families that have vpn-leaking. */
static const char *const vpn_families[] = {
	"ipv4-unicast",
	"ipv6-unicast",
};

/* The vpn-leaking container of family of inst, NULL where the tree has none. */
static const struct lyd_node *vpn_leaking_of(const struct lyd_node *inst, const char *family)
{
	char path[64];

	snprintfrr(path, sizeof(path), "address-family/%s/vpn-leaking", family);
	return yang_dnode_get(inst, path);
}

static bool vpn_on(const struct lyd_node *vpn, const char *leaf)
{
	return bgp_model_written(vpn, leaf) && yang_dnode_get_bool(vpn, "%s", leaf);
}

/*
 * The values of one vpn-leaking container: export-to-vpn true with an RD
 * (VPN export needs a configured RD; there is no automatic RD for VPN
 * export), a route target and a label, in that order; import-from-vpn
 * true with a route target.
 * A label number is 16 or more: the schema refuses 0 to 15 on export-label
 * (reserved, RFC 3032 section 2.1; implicit null stays classic's), so this
 * check never meets one.
 */
static int vpn_leaking_values_validate(const struct lyd_node *vpn, char *errmsg, size_t errmsg_len)
{
	char xpath[XPATH_MAXLEN];
	struct bgp_model_rd rd;
	const char *text = NULL;
	bool label_auto;
	uint32_t label;

	if (vpn_on(vpn, "export-to-vpn")) {
		if (!bgp_model_vpn_rd(vpn, &rd))
			text = BGP_MODEL_VPN_EXPORT_NO_RD;
		else if (!bgp_model_vpn_has_rt(vpn, "export-route-target"))
			text = BGP_MODEL_VPN_EXPORT_NO_RT;
		else if (!bgp_model_vpn_label(vpn, &label_auto, &label))
			text = BGP_MODEL_VPN_EXPORT_NO_LABEL;
	}
	if (!text && vpn_on(vpn, "import-from-vpn") &&
	    !bgp_model_vpn_has_rt(vpn, "import-route-target"))
		text = BGP_MODEL_VPN_IMPORT_NO_RT;
	if (!text)
		return NB_OK;
	yang_dnode_get_path(vpn, xpath, sizeof(xpath));
	snprintfrr(errmsg, errmsg_len, "%s: %s", xpath, text);
	return NB_ERR_VALIDATION;
}

/* An RD or a manual label one family of an instance exports with, compared across instances. */
struct vpn_user {
	const struct lyd_node *inst;
	/* the place of the instance in the walk (bgp_model_tenant_next_bgp()) */
	size_t order;
	struct bgp_model_rd rd;
	uint32_t label;
};

/* The administrator of rd in numeric order: an IPv4 address by its value, not its bytes. */
static uint32_t vpn_rd_admin(const struct bgp_model_rd *rd)
{
	return rd->type == BGP_MODEL_RD_IPV4 ? ntohl(rd->admin) : rd->admin;
}

static int vpn_rd_cmp(const void *a, const void *b)
{
	const struct vpn_user *x = a, *y = b;

	if (x->rd.type != y->rd.type)
		return x->rd.type < y->rd.type ? -1 : 1;
	if (vpn_rd_admin(&x->rd) != vpn_rd_admin(&y->rd))
		return vpn_rd_admin(&x->rd) < vpn_rd_admin(&y->rd) ? -1 : 1;
	if (x->rd.number != y->rd.number)
		return x->rd.number < y->rd.number ? -1 : 1;
	return (x->order > y->order) - (x->order < y->order);
}

static int vpn_label_cmp(const void *a, const void *b)
{
	const struct vpn_user *x = a, *y = b;

	if (x->label != y->label)
		return x->label < y->label ? -1 : 1;
	return (x->order > y->order) - (x->order < y->order);
}

/* An RD as the tree writes it: its case and its two parts ("as2 65000:7"). */
static void vpn_rd_text(const struct bgp_model_rd *rd, char *buf, size_t size)
{
	struct in_addr ip = { .s_addr = rd->admin };

	if (rd->type == BGP_MODEL_RD_IPV4)
		snprintfrr(buf, size, "ipv4 %pI4:%u", &ip, rd->number);
	else
		snprintfrr(buf, size, "%s %u:%u", rd->type == BGP_MODEL_RD_AS2 ? "as2" : "as4",
			   rd->admin, rd->number);
}

/*
 * The first value of users (sorted by cmp, count of them) that two
 * instances share: the index of the second user, 0 where none. The two
 * families of one instance may share a value.
 */
static size_t vpn_shared(struct vpn_user *users, size_t count,
			 int (*cmp)(const void *a, const void *b))
{
	size_t i;

	qsort(users, count, sizeof(*users), cmp);
	for (i = 1; i < count; i++) {
		struct vpn_user one = users[i - 1], other = users[i];

		/* equal but for the place */
		one.order = other.order = 0;
		if (!cmp(&one, &other) && users[i - 1].inst != users[i].inst)
			return i;
	}
	return 0;
}

/*
 * The VPN leaking of the BGP of each vrf of tree, in the order of the
 * walk (bgp_model_tenant_next_bgp(): vrf default, then the others), each
 * family in turn:
 * - A tenant writes a node below vpn-leaking only where vrf default
 *   has BGP with its AS: every leak goes through the VPN table of the
 *   default instance, so that instance cannot go while a tenant leaks.
 * - The values of each container: vpn_leaking_values_validate().
 * Then across them:
 * - An export-route-distinguisher is used by one instance at most (its
 *   two families may share it), compared by its typed parts. Not compared:
 *   the RDs of the static VPN routes of vrf default (test routes) and of
 *   EVPN.
 * - A manual export-label is used by one instance at most (zebra
 *   binds one label to one VRF); its two families may share it.
 * Of several values shared, the lowest is named, with the first two
 * instances in the order of the walk.
 */
static int vpn_leaking_validate(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *base = bgp_model_base(tree);
	bool base_as = base && yang_dnode_exists(base, "autonomous-system");
	char xpath[XPATH_MAXLEN], first[128], second[128], value[64];
	const struct lyd_node *vrf_entry, *vpn;
	struct vpn_user *rds, *labels;
	const struct lyd_node **insts;
	size_t count = 0, nrd = 0, nlabel = 0, i, f;
	bool label_auto;
	uint32_t label;
	int ret = NB_OK;

	/* the vrf entries with BGP */
	for (vrf_entry = bgp_model_tenant_next_bgp(tree, NULL); vrf_entry;
	     vrf_entry = bgp_model_tenant_next_bgp(tree, vrf_entry))
		count++;
	if (!count)
		return NB_OK;

	insts = XCALLOC(MTYPE_TMP, count * sizeof(*insts));
	rds = XCALLOC(MTYPE_TMP, count * array_size(vpn_families) * sizeof(*rds));
	labels = XCALLOC(MTYPE_TMP, count * array_size(vpn_families) * sizeof(*labels));
	count = 0;
	for (vrf_entry = bgp_model_tenant_next_bgp(tree, NULL); vrf_entry;
	     vrf_entry = bgp_model_tenant_next_bgp(tree, vrf_entry))
		insts[count++] = bgp_model_tenant_bgp(vrf_entry);
	for (i = 0; ret == NB_OK && i < count; i++)
		for (f = 0; ret == NB_OK && f < array_size(vpn_families); f++) {
			vpn = vpn_leaking_of(insts[i], vpn_families[f]);
			if (!vpn || !first_set_below(vpn))
				continue;
			if (insts[i] != base && !base_as) {
				yang_dnode_get_path(vpn, xpath, sizeof(xpath));
				snprintfrr(errmsg, errmsg_len, "%s: %s", xpath,
					   BGP_MODEL_VPN_NO_BASE);
				ret = NB_ERR_VALIDATION;
				break;
			}
			ret = vpn_leaking_values_validate(vpn, errmsg, errmsg_len);
			if (bgp_model_vpn_rd(vpn, &rds[nrd].rd)) {
				rds[nrd].inst = insts[i];
				rds[nrd++].order = i;
			}
			if (bgp_model_vpn_label(vpn, &label_auto, &label) && !label_auto) {
				labels[nlabel].inst = insts[i];
				labels[nlabel].label = label;
				labels[nlabel++].order = i;
			}
		}
	if (ret == NB_OK) {
		i = vpn_shared(rds, nrd, vpn_rd_cmp);
		if (i) {
			vpn_rd_text(&rds[i].rd, value, sizeof(value));
			interface_owner_label(rds[i - 1].inst, first, sizeof(first));
			interface_owner_label(rds[i].inst, second, sizeof(second));
			snprintfrr(errmsg, errmsg_len,
				   "export-route-distinguisher %s is in %s and in %s: %s", value,
				   first, second, BGP_MODEL_VPN_SHARED_RD);
			ret = NB_ERR_VALIDATION;
		}
	}
	if (ret == NB_OK) {
		i = vpn_shared(labels, nlabel, vpn_label_cmp);
		if (i) {
			interface_owner_label(labels[i - 1].inst, first, sizeof(first));
			interface_owner_label(labels[i].inst, second, sizeof(second));
			snprintfrr(errmsg, errmsg_len, "export-label %u is in %s and in %s: %s",
				   labels[i].label, first, second, BGP_MODEL_VPN_SHARED_LABEL);
			ret = NB_ERR_VALIDATION;
		}
	}
	XFREE(MTYPE_TMP, labels);
	XFREE(MTYPE_TMP, rds);
	XFREE(MTYPE_TMP, insts);
	return ret;
}

const char *bgp_model_instance_key(const struct lyd_node *inst)
{
	return yang_dnode_get_string(lyd_parent(inst), "name");
}

const char *bgp_model_vpn_import_vrf(const struct lyd_node *entry)
{
	const char *key = yang_dnode_get_string(entry, "instance");
	const struct lyd_node *vrf;

	/* vrf default names the default VRF (bgp_model_tenant_vrf()) */
	vrf = bgp_model_vrf_named(entry, key);
	return vrf && bgp_model_tenant_bgp(vrf) ? bgp_model_tenant_vrf(vrf) : NULL;
}

static const char evpn_nh_leaf[] = "evpn-route-next-hop";

enum bgp_model_evpn_nh bgp_model_vpn_family_evpn_nh(const struct lyd_node *vpn)
{
	return bgp_model_value_is(vpn, evpn_nh_leaf, "direct") ? BGP_MODEL_EVPN_NH_DIRECT
							       : BGP_MODEL_EVPN_NH_SOURCE_INSTANCE;
}

enum bgp_model_evpn_nh bgp_model_vpn_evpn_nh(const struct lyd_node *entry)
{
	/* the entry's own, else the family's (its vpn-leaking) */
	if (!bgp_model_written(entry, evpn_nh_leaf))
		return bgp_model_vpn_family_evpn_nh(lyd_parent(entry));
	return bgp_model_value_is(entry, evpn_nh_leaf, "direct")
		       ? BGP_MODEL_EVPN_NH_DIRECT
		       : BGP_MODEL_EVPN_NH_SOURCE_INSTANCE;
}

struct bgp_model_vpn_sources {
	/* for each family of vpn_families the keys its entries name, sorted (a darr) */
	const char **keys[array_size(vpn_families)];
};

static int vpn_key_cmp(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

struct bgp_model_vpn_sources *bgp_model_vpn_sources_new(const struct lyd_node *root)
{
	struct bgp_model_vpn_sources *sources = XCALLOC(MTYPE_TMP, sizeof(*sources));
	const struct lyd_node *vrf, *bgp, *vpn, *entry;
	const char *key;
	size_t f;

	for (vrf = bgp_model_tenant_next(root, NULL); vrf; vrf = bgp_model_tenant_next(root, vrf)) {
		bgp = bgp_model_tenant_bgp(vrf);
		for (f = 0; bgp && f < array_size(vpn_families); f++) {
			vpn = vpn_leaking_of(bgp, vpn_families[f]);
			if (!vpn)
				continue;
			LY_LIST_FOR (lyd_child(vpn), entry) {
				if (!is_named(entry, "import-from-instance"))
					continue;
				key = yang_dnode_get_string(entry, "instance");
				/* one that names itself is refused, it is no importer of itself */
				if (strcmp(key, bgp_model_instance_key(bgp)))
					*darr_append(sources->keys[f]) = key;
			}
		}
	}
	for (f = 0; f < array_size(vpn_families); f++)
		if (sources->keys[f])
			qsort(sources->keys[f], darr_len(sources->keys[f]),
			      sizeof(*sources->keys[f]), vpn_key_cmp);
	return sources;
}

bool bgp_model_vpn_sources_has(const struct bgp_model_vpn_sources *sources, const char *family,
			       const char *key)
{
	size_t f;

	for (f = 0; f < array_size(vpn_families); f++)
		if (!strcmp(vpn_families[f], family))
			return sources->keys[f] &&
			       bsearch(&key, sources->keys[f], darr_len(sources->keys[f]),
				       sizeof(*sources->keys[f]), vpn_key_cmp);
	return false;
}

void bgp_model_vpn_sources_free(struct bgp_model_vpn_sources **sources)
{
	size_t f;

	if (!*sources)
		return;
	for (f = 0; f < array_size(vpn_families); f++)
		darr_free((*sources)->keys[f]);
	XFREE(MTYPE_TMP, *sources);
}

/*
 * The first node of vpn that leaks with the VPN table: a switch
 * written true, the import route targets, the label, its allocation
 * written itself, the next hop; with export also the RD and the export
 * route targets. NULL where none.
 */
static const struct lyd_node *vpn_leaking_node(const struct lyd_node *vpn, bool with_export)
{
	static const char *const switches[] = { "export-to-vpn", "import-from-vpn" };
	static const char *const leaves[] = { "export-label", "export-next-hop" };
	struct bgp_model_rd rd;
	size_t i;

	for (i = 0; i < array_size(switches); i++)
		if (vpn_on(vpn, switches[i]))
			return yang_dnode_get(vpn, switches[i]);
	if (bgp_model_vpn_has_rt(vpn, "import-route-target"))
		return yang_dnode_get(vpn, "import-route-target");
	for (i = 0; i < array_size(leaves); i++)
		if (bgp_model_written(vpn, leaves[i]))
			return yang_dnode_get(vpn, leaves[i]);
	if (bgp_model_written_itself(vpn, "export-label-allocation"))
		return yang_dnode_get(vpn, "export-label-allocation");
	if (!with_export)
		return NULL;
	if (bgp_model_vpn_rd(vpn, &rd))
		return yang_dnode_get(vpn, "export-route-distinguisher");
	if (bgp_model_vpn_has_rt(vpn, "export-route-target"))
		return yang_dnode_get(vpn, "export-route-target");
	return NULL;
}

/*
 * The import rules on one family of inst (vpn: its vpn-leaking container, NULL
 * where the tree has none), in this order: each entry names another
 * instance with BGP; then, where the family imports or another instance
 * imports it, no node of the leaking with the VPN table (of an importer
 * that is no source the RD and export route targets too, which would leak
 * nothing); then a source has its RD. sources: of the tree of inst.
 */
static int vpn_import_family_validate(const struct bgp_model_vpn_sources *sources,
				      const struct lyd_node *inst, const char *family,
				      char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *vpn = vpn_leaking_of(inst, family);
	const char *key = bgp_model_instance_key(inst);
	const struct lyd_node *entry, *node = NULL;
	char xpath[XPATH_MAXLEN];
	const char *text = NULL;
	bool source = bgp_model_vpn_sources_has(sources, family, key);
	bool imports = false;
	struct bgp_model_rd rd;

	if (vpn)
		LY_LIST_FOR (lyd_child(vpn), entry) {
			if (!is_named(entry, "import-from-instance"))
				continue;
			imports = true;
			if (!strcmp(yang_dnode_get_string(entry, "instance"), key))
				text = BGP_MODEL_VPN_IMPORT_SELF;
			else if (!bgp_model_vpn_import_vrf(entry))
				text = BGP_MODEL_VPN_IMPORT_NO_BGP;
			if (text) {
				node = entry;
				break;
			}
		}
	if (!text && (imports || source) && vpn) {
		node = vpn_leaking_node(vpn, !source);
		if (node)
			text = imports ? BGP_MODEL_VPN_IMPORTER_LEAKS : BGP_MODEL_VPN_SOURCE_LEAKS;
	}
	if (!text && source && !(vpn && bgp_model_vpn_rd(vpn, &rd))) {
		node = vpn;
		text = BGP_MODEL_VPN_SOURCE_NO_RD;
	}
	if (!text)
		return NB_OK;
	if (node) {
		yang_dnode_get_path(node, xpath, sizeof(xpath));
	} else {
		/* a tree without the container (a validated one has it with its defaults) */
		yang_dnode_get_path(inst, xpath, sizeof(xpath));
		strlcat(xpath, "/address-family/", sizeof(xpath));
		strlcat(xpath, family, sizeof(xpath));
		strlcat(xpath, "/vpn-leaking", sizeof(xpath));
	}
	snprintfrr(errmsg, errmsg_len, "%s: %s", xpath, text);
	return NB_ERR_VALIDATION;
}

/*
 * The import rules on the BGP of each vrf of tree, in the order of the
 * walk (bgp_model_tenant_next_bgp()), each family in turn
 * (vpn_import_family_validate()). A view has no import-from-instance (not
 * of its family). That a tenant's entry needs the AS of vrf default is
 * vpn_leaking_validate()'s, and so is the uniqueness of the RDs, those of
 * the sources included.
 */
static int vpn_import_validate(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	struct bgp_model_vpn_sources *sources = bgp_model_vpn_sources_new(tree);
	const struct lyd_node *vrf, *bgp;
	int ret = NB_OK;
	size_t f;

	for (vrf = bgp_model_tenant_next_bgp(tree, NULL); ret == NB_OK && vrf;
	     vrf = bgp_model_tenant_next_bgp(tree, vrf)) {
		bgp = bgp_model_tenant_bgp(vrf);
		for (f = 0; ret == NB_OK && f < array_size(vpn_families); f++)
			ret = vpn_import_family_validate(sources, bgp, vpn_families[f], errmsg,
							 errmsg_len);
	}
	bgp_model_vpn_sources_free(&sources);
	return ret;
}

/*
 * The first node of families (an address-family container, NULL: none)
 * that writes a family of an underlay (underlay_type of its row), NULL
 * where none does.
 */
static const struct lyd_node *underlay_family_written(const struct lyd_node *families)
{
	const struct lyd_node *family, *node;

	if (!families)
		return NULL;
	LY_LIST_FOR (lyd_child(families), family) {
		if (!bgp_model_fam(bgp_model_fam_by_name(family->schema->name))->underlay_type)
			continue;
		node = first_set_below(family);
		if (node)
			return node;
	}
	return NULL;
}

/*
 * What only an underlay runs in inst (the BGP of a vrf entry): the first
 * node that writes a family of an underlay in the instance, then in a
 * neighbor, an interface neighbor, a group or the neighbor-defaults, or a
 * session's domain. NULL where none does.
 */
static const struct lyd_node *underlay_node(const struct lyd_node *inst)
{
	const struct lyd_node *entry, *node;

	node = underlay_family_written(yang_dnode_get(inst, "address-family"));
	if (node)
		return node;
	LY_LIST_FOR (lyd_child(inst), entry) {
		if (!is_named(entry, "neighbor") && !is_named(entry, "group") &&
		    !is_named(entry, "neighbor-defaults") &&
		    !bgp_model_is_interface_neighbor(entry))
			continue;
		node = underlay_family_written(yang_dnode_get(entry, "address-family"));
		if (!node && !is_named(entry, "neighbor-defaults"))
			node = bgp_model_item_next(entry, "domain", NULL);
		if (node)
			return node;
	}
	return NULL;
}

/*
 * The types of the vrf entries of tree, each with BGP in the order of the
 * walk (bgp_model_tenant_next_bgp()), against what its BGP runs. The type
 * gates the rules only: the apply reads no type, so a commit that changes
 * only a type applies nothing, and a type never ends an instance.
 * - What an underlay runs (underlay_node()) needs type underlay or shared.
 * - Leaking with the VPN table (vpn_leaking_node() of either family, the
 *   RD and the export route targets included) needs type tenant or shared.
 * The first node is refused by its path. These rules run after the
 * instances' own rules, which refuse in some instances what any type
 * would allow (the VPN families outside vrf default, EVPN outside the
 * underlay, a tenant's leak without the AS of vrf default), so a tree
 * those refuse is refused for that.
 */
static int types_validate(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *vrf, *inst, *vpn, *node;
	char xpath[XPATH_MAXLEN];
	const char *text = NULL;
	size_t f;

	for (vrf = bgp_model_tenant_next_bgp(tree, NULL); vrf;
	     vrf = bgp_model_tenant_next_bgp(tree, vrf)) {
		inst = bgp_model_tenant_bgp(vrf);
		node = NULL;
		if (!instance_type_is(inst, "underlay", "shared")) {
			node = underlay_node(inst);
			text = BGP_MODEL_TYPE_UNDERLAY;
		}
		for (f = 0; !node && f < array_size(vpn_families); f++) {
			if (instance_type_is(inst, "tenant", "shared"))
				break;
			vpn = vpn_leaking_of(inst, vpn_families[f]);
			node = vpn ? vpn_leaking_node(vpn, true) : NULL;
			text = BGP_MODEL_TYPE_TENANT;
		}
		if (!node)
			continue;
		yang_dnode_get_path(node, xpath, sizeof(xpath));
		snprintfrr(errmsg, errmsg_len, "%s: %s", xpath, text);
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

/*
 * The EVPN settings of frr-services. Which daemon applies a setting is the table
 * of zebra/zebra_services_model.c (zsvc_evpn_rows), which mgmtd, zebra
 * and bgpd compile: one table, so a row that moves to another owner moves
 * here too. These rules run before frr-services' own refusal of a setting
 * that is not built yet (frr-bgp's rules run first in mgmtd), as zebra's
 * rules run before it: a tree that breaks a rule is refused by the rule.
 */

/* The data path of node below services, without keys ("domain/evpn/flooding"). */
static void evpn_row_path(const struct lyd_node *services, const struct lyd_node *node, char *path,
			  size_t size)
{
	char below[XPATH_MAXLEN];
	const struct lyd_node *at;

	path[0] = '\0';
	for (at = node; at && at != services; at = lyd_parent(at)) {
		strlcpy(below, path, sizeof(below));
		snprintfrr(path, size, "%s%s%s", at->schema->name, below[0] ? "/" : "", below);
	}
}

/* Whether the row of node in zebra's table names bgpd as its only owner. */
static bool evpn_bgpd_only(const struct lyd_node *services, const struct lyd_node *node)
{
	const struct zsvc_evpn_row *row;
	char path[XPATH_MAXLEN];

	evpn_row_path(services, node, path, sizeof(path));
	row = zsvc_evpn_row_of(path);
	return row && row->owners == ZSVC_OWNER_BGPD;
}

/*
 * The first node from top on (top included) that the tree writes and only
 * bgpd applies: a leaf the tree writes itself (no default libyang added,
 * no key) first, so that a refusal names the setting; else the first entry
 * of such a list (one that writes nothing but its keys); NULL if none.
 */
static const struct lyd_node *evpn_first_bgpd_only(const struct lyd_node *services,
						   const struct lyd_node *top)
{
	const struct lyd_node *first_entry = NULL;
	struct lyd_node *at;
	bool entry, leaf;

	LYD_TREE_DFS_BEGIN (top, at) {
		entry = at->schema->nodetype == LYS_LIST;
		leaf = CHECK_FLAG(at->schema->nodetype, LYS_LEAF | LYS_LEAFLIST) &&
		       !CHECK_FLAG(at->flags, LYD_DEFAULT) && !lysc_is_key(at->schema);
		if ((leaf || (entry && !first_entry)) &&
		    !CHECK_FLAG(at->schema->flags, LYS_CONFIG_R) && evpn_bgpd_only(services, at)) {
			if (leaf)
				return at;
			first_entry = at;
		}
		LYD_TREE_DFS_END(top, at);
	}
	return first_entry;
}

enum bgp_model_evpn_use bgp_model_evpn_use(const struct zsvc_evpn_row *row,
					   const struct bgp_model_evpn_facts *facts)
{
	bool of_tenant = frrstr_startswith(row->path, "l3vpn/evpn/");
	bool of_ipvrf = frrstr_startswith(row->path, "l3vpn/domain");

	if (row->owners != ZSVC_OWNER_BGPD)
		return BGP_MODEL_EVPN_USE_ZEBRA;
	/* a segment is the node's: its election asks for no domain */
	if (frrstr_startswith(row->path, "ethernet-segment"))
		return BGP_MODEL_EVPN_USE_APPLIED;
	if (of_tenant && !facts->ipvrf)
		return BGP_MODEL_EVPN_USE_REFUSED_NO_IPVRF;
	if (of_ipvrf && !facts->tenant_bgp)
		return BGP_MODEL_EVPN_USE_REFUSED_NO_AS;
	if (!facts->domain)
		return BGP_MODEL_EVPN_USE_WAITS_DOMAIN;
	if (facts->transport_disabled)
		return BGP_MODEL_EVPN_USE_WAITS_TRANSPORT;
	if (!facts->underlay_bgp)
		return BGP_MODEL_EVPN_USE_WAITS_UNDERLAY_BGP;
	if (of_tenant && !facts->tenant_bgp)
		return BGP_MODEL_EVPN_USE_WAITS_TENANT_BGP;
	return BGP_MODEL_EVPN_USE_APPLIED;
}

const char *bgp_model_evpn_waits_for(enum bgp_model_evpn_use use)
{
	switch (use) {
	case BGP_MODEL_EVPN_USE_ZEBRA:
	case BGP_MODEL_EVPN_USE_APPLIED:
	case BGP_MODEL_EVPN_USE_REFUSED_NO_IPVRF:
	case BGP_MODEL_EVPN_USE_REFUSED_NO_AS:
		return NULL;
	case BGP_MODEL_EVPN_USE_WAITS_DOMAIN:
		return "no domain";
	/* these two in the words of evpn_domain_reason_str() */
	case BGP_MODEL_EVPN_USE_WAITS_TRANSPORT:
		return "transport disabled";
	case BGP_MODEL_EVPN_USE_WAITS_UNDERLAY_BGP:
		return "underlay BGP not running";
	case BGP_MODEL_EVPN_USE_WAITS_TENANT_BGP:
		return "tenant BGP not running";
	}
	assert(!"a use without a name");
}

/* The facts of the tenant vrf into facts, beside those of the domain. */
static void evpn_tenant_facts(const struct lyd_node *vrf, struct bgp_model_evpn_facts *facts)
{
	facts->ipvrf = bgp_model_ipvrf_next(vrf, NULL) != NULL;
	facts->tenant_bgp = bgp_model_instance_as(bgp_model_tenant_bgp(vrf)) != 0;
}

void bgp_model_evpn_facts_get(const struct lyd_node *root, const struct lyd_node *vrf,
			      struct bgp_model_evpn_facts *facts)
{
	const struct lyd_node *domain = root ? yang_dnode_get(root, BGP_MODEL_SERVICES "/domain")
					     : NULL;

	memset(facts, 0, sizeof(*facts));
	if (domain) {
		facts->domain = true;
		facts->transport_disabled =
			bgp_model_value_is(domain, "transport/vxlan/admin-state", "disable");
		facts->underlay_bgp = bgp_model_instance_as(bgp_model_underlay_bgp(root)) != 0;
	}
	if (vrf)
		evpn_tenant_facts(vrf, facts);
}

/* Whether the tree writes node itself: a leaf, or an entry with nothing but its keys. */
static bool evpn_written(const struct lyd_node *node)
{
	const struct lyd_node *child;

	if (CHECK_FLAG(node->schema->flags, LYS_CONFIG_R) || CHECK_FLAG(node->flags, LYD_DEFAULT))
		return false;
	if (CHECK_FLAG(node->schema->nodetype, LYS_LEAF | LYS_LEAFLIST))
		return !lysc_is_key(node->schema);
	if (node->schema->nodetype != LYS_LIST)
		return false;
	LY_LIST_FOR (lyd_child(node), child)
		if (!lysc_is_key(child->schema) && !CHECK_FLAG(child->flags, LYD_DEFAULT))
			return false;
	return true;
}

/* bgp_model_evpn_waiting() from top on, whose rows are below above. */
static void evpn_waiting_below(const struct lyd_node *above, const struct lyd_node *top,
			       const struct bgp_model_evpn_facts *facts,
			       void (*each)(const struct lyd_node *setting,
					    enum bgp_model_evpn_use use, void *arg),
			       void *arg)
{
	const struct zsvc_evpn_row *row;
	enum bgp_model_evpn_use use;
	char path[XPATH_MAXLEN];
	struct lyd_node *at;

	LYD_TREE_DFS_BEGIN (top, at) {
		if (evpn_written(at)) {
			evpn_row_path(above, at, path, sizeof(path));
			row = zsvc_evpn_row_of(path);
			use = row ? bgp_model_evpn_use(row, facts) : BGP_MODEL_EVPN_USE_ZEBRA;
			if (bgp_model_evpn_waits_for(use))
				each(at, use, arg);
		}
		LYD_TREE_DFS_END(top, at);
	}
}

/*
 * The EVPN parts of the tree (zsvc_evpn_roots): of services the node's evpn,
 * the domains and the domains of the bridge domains, then of each vrf entry
 * the evpn and the domains of its l3vpn block. A part in which nothing can
 * wait is not walked.
 */
void bgp_model_evpn_waiting(const struct lyd_node *root,
			    void (*each)(const struct lyd_node *setting,
					 enum bgp_model_evpn_use use, void *arg),
			    void *arg)
{
	const struct lyd_node *services = root ? yang_dnode_get(root, BGP_MODEL_SERVICES) : NULL;
	const struct lyd_node *child, *bd, *vrf, *l3vpn;
	struct bgp_model_evpn_facts facts;
	bool runs;

	if (!services)
		return;
	bgp_model_evpn_facts_get(root, NULL, &facts);
	runs = facts.domain && !facts.transport_disabled && facts.underlay_bgp;
	LY_LIST_FOR (runs ? NULL : lyd_child(services), child) {
		if (is_named(child, "evpn") || is_named(child, "domain"))
			evpn_waiting_below(services, child, &facts, each, arg);
		if (!is_named(child, "vpls"))
			continue;
		LY_LIST_FOR (lyd_child(child), bd)
			if (is_named(bd, "domain"))
				evpn_waiting_below(services, bd, &facts, each, arg);
	}
	for (vrf = bgp_model_tenant_next(services, NULL); vrf;
	     vrf = bgp_model_tenant_next(services, vrf)) {
		l3vpn = yang_dnode_get(vrf, "frr-services:l3vpn");
		if (!l3vpn)
			continue;
		evpn_tenant_facts(vrf, &facts);
		if (runs && facts.tenant_bgp)
			continue;
		/* the rows of the l3vpn block are below the vrf entry: "l3vpn/domain/..." */
		LY_LIST_FOR (lyd_child(l3vpn), child)
			evpn_waiting_below(vrf, child, &facts, each, arg);
	}
}

/* A refusal behind the path of node. */
static int evpn_refused_at(const struct lyd_node *node, const char *text, char *errmsg,
			   size_t errmsg_len)
{
	char xpath[XPATH_MAXLEN];

	yang_dnode_get_path(node, xpath, sizeof(xpath));
	snprintfrr(errmsg, errmsg_len, "%s: %s", xpath, text);
	return NB_ERR_VALIDATION;
}

/* The domain entry of vrf (its IP-VRF) in the domain domain, NULL where it has none. */
static const struct lyd_node *evpn_ipvrf_of(const struct lyd_node *vrf, const char *domain)
{
	const struct lyd_node *entry;

	for (entry = bgp_model_ipvrf_next(vrf, NULL); entry;
	     entry = bgp_model_ipvrf_next(vrf, entry))
		if (!strcmp(yang_dnode_get_string(entry, "name"), domain))
			return entry;
	return NULL;
}

/*
 * One family of an IP-VRF (fam: ip-prefix-routes/ipv4 or ipv6): gateway-ip and
 * readvertise-evpn-routes shape the routes that advertise enable sends, so
 * each written (also with its unset value) needs it. export-route-map judges
 * other routes too: evpn_map_waits().
 */
static int evpn_family_validate(const struct lyd_node *fam, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *node = NULL;

	if (bgp_model_value_is(fam, "advertise", "enable"))
		return NB_OK;
	if (bgp_model_written_itself(fam, "gateway-ip"))
		node = yang_dnode_get(fam, "gateway-ip");
	else if (bgp_model_written_itself(fam, "readvertise-evpn-routes"))
		node = yang_dnode_get(fam, "readvertise-evpn-routes");
	if (!node)
		return NB_OK;
	return evpn_refused_at(node, BGP_MODEL_EVPN_NO_ADVERTISE, errmsg, errmsg_len);
}

/* An IP-VRF with an export map that only the subnet of a bridge domain can give a route. */
struct evpn_map_ask {
	const struct lyd_node *ipvrf;
	/* the first such export-route-map of it, and its place in the order of the tree */
	const struct lyd_node *map;
	uint order;
	/* a bridge domain of the tenant advertises its subnet */
	bool answered;
};

/*
 * The export-route-map of the family fam of an IP-VRF, where the family itself has
 * no route for it: neither the routes of the tenant nor a default route. NULL for
 * none and where it has one.
 */
static const struct lyd_node *evpn_map_waits(const struct lyd_node *fam)
{
	if (!fam || !yang_dnode_exists(fam, "export-route-map") ||
	    bgp_model_value_is(fam, "advertise", "enable") ||
	    bgp_model_value_is(fam, "originate-default-route", "enable"))
		return NULL;
	return yang_dnode_get(fam, "export-route-map");
}

static int evpn_map_ask_cmp(const void *a, const void *b)
{
	return numcmp((uintptr_t)((const struct evpn_map_ask *)a)->ipvrf,
		      (uintptr_t)((const struct evpn_map_ask *)b)->ipvrf);
}

/*
 * The asks (a darr) of every IP-VRF of services, in the order of their addresses, so
 * that a bridge domain finds that of its tenant without a walk over all of them.
 */
static struct evpn_map_ask *evpn_map_asks(const struct lyd_node *services)
{
	const struct lyd_node *vrf, *ipvrf, *map;
	struct evpn_map_ask *asks = NULL;

	for (vrf = bgp_model_tenant_next(services, NULL); vrf;
	     vrf = bgp_model_tenant_next(services, vrf))
		for (ipvrf = bgp_model_ipvrf_next(vrf, NULL); ipvrf;
		     ipvrf = bgp_model_ipvrf_next(vrf, ipvrf)) {
			const uint order = darr_len(asks);

			map = evpn_map_waits(yang_dnode_get(ipvrf, "evpn/ip-prefix-routes/ipv4"));
			if (!map)
				map = evpn_map_waits(
					yang_dnode_get(ipvrf, "evpn/ip-prefix-routes/ipv6"));
			if (map)
				*darr_append(asks) = (struct evpn_map_ask){ .ipvrf = ipvrf,
									    .map = map,
									    .order = order };
		}
	if (asks)
		qsort(asks, darr_len(asks), sizeof(*asks), evpn_map_ask_cmp);
	return asks;
}

/* The subnet of a bridge domain is a route of ipvrf. */
static void evpn_map_answer(struct evpn_map_ask *asks, const struct lyd_node *ipvrf)
{
	const struct evpn_map_ask key = { .ipvrf = ipvrf };
	struct evpn_map_ask *ask = NULL;

	if (asks)
		ask = bsearch(&key, asks, darr_len(asks), sizeof(*asks), evpn_map_ask_cmp);
	if (ask)
		ask->answered = true;
}

/* The first map in the tree that nothing gave a route. */
static int evpn_maps_validate(const struct evpn_map_ask *asks, char *errmsg, size_t errmsg_len)
{
	const struct evpn_map_ask *first = NULL;

	for (uint i = 0; i < darr_len(asks); i++)
		if (!asks[i].answered && (!first || asks[i].order < first->order))
			first = &asks[i];
	if (!first)
		return NB_OK;
	return evpn_refused_at(first->map, BGP_MODEL_EVPN_MAP_NO_ROUTE, errmsg, errmsg_len);
}

bool bgp_evpn_primary_ip_usable(const struct ipaddr *ip)
{
	return ipaddr_can_be_vtep(ip);
}

/* The primary address of the IP-VRF of evpn, if written, is one remote VTEPs can use. */
static int evpn_primary_ip_validate(const struct lyd_node *evpn, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *node = yang_dnode_get(evpn, "advertise-primary-ip/address");
	struct ipaddr ip;

	if (!node)
		return NB_OK;
	yang_dnode_get_ip(&ip, node, NULL);
	if (bgp_evpn_primary_ip_usable(&ip))
		return NB_OK;
	return evpn_refused_at(node, BGP_MODEL_EVPN_PIP_ADDRESS, errmsg, errmsg_len);
}

/*
 * The IP-VRF rules of the l3vpn block of vrf (a vrf entry), each of its
 * nodes in turn:
 * - its evpn: a leaf of rt2-irb-model written needs a domain entry in the
 *   block (the IRB model is one of the IP-VRF's routes);
 * - an IP-VRF (domain entry): evpn_family_validate() per family, then
 *   evpn_primary_ip_validate(). Without an l3vni it takes routes and announces
 *   none: what it is to announce is kept and waits for the l3vni.
 */
static int evpn_ipvrf_validate(const struct lyd_node *vrf, char *errmsg, size_t errmsg_len)
{
	static const char *const families[] = { "ipv4", "ipv6" };
	static const char *const irb_model[] = { "rt2-irb-model/send", "rt2-irb-model/receive" };
	const struct lyd_node *l3vpn = yang_dnode_get(vrf, "frr-services:l3vpn");
	const struct lyd_node *sub, *evpn, *node;
	size_t f;
	int ret;

	if (!l3vpn)
		return NB_OK;
	LY_LIST_FOR (lyd_child(l3vpn), sub) {
		if (is_named(sub, "evpn")) {
			for (f = 0; f < array_size(irb_model); f++)
				if (bgp_model_written_itself(sub, irb_model[f]) &&
				    !bgp_model_ipvrf_next(vrf, NULL))
					return evpn_refused_at(yang_dnode_get(sub, irb_model[f]),
							       BGP_MODEL_EVPN_RT2_NO_DOMAIN,
							       errmsg, errmsg_len);
			continue;
		}
		if (!is_named(sub, "domain"))
			continue;
		evpn = yang_dnode_get(sub, "evpn");
		if (!evpn)
			continue;
		for (f = 0; f < array_size(families); f++) {
			node = yang_dnode_getf(evpn, "ip-prefix-routes/%s", families[f]);
			ret = node ? evpn_family_validate(node, errmsg, errmsg_len) : NB_OK;
			if (ret != NB_OK)
				return ret;
		}
		ret = evpn_primary_ip_validate(evpn, errmsg, errmsg_len);
		if (ret != NB_OK)
			return ret;
	}
	return NB_OK;
}

const struct lyd_node *bgp_model_bd_tenant(const struct lyd_node *vpls)
{
	const struct lyd_node *vrf = yang_dnode_get(vpls, "vrf");

	return vrf ? bgp_model_vrf_named(vpls, yang_dnode_get_string(vrf, NULL)) : NULL;
}

/*
 * The IP-VRF rules, of each vrf entry in the order of the tree
 * (evpn_ipvrf_validate()), then of each bridge domain: a domain entry's
 * advertise-subnet-prefix-route enable needs the entry of the same domain of
 * the vrf entry it names (bgp_model_bd_tenant()), whose IP-VRF sends the subnet
 * routes, once it has an l3vni. A bridge domain without a vrf has none. Last the
 * export maps, whose only route can be such a subnet (evpn_maps_validate()).
 */
static int evpn_ipvrfs_validate(const struct lyd_node *services, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *vrf, *vpls, *bd, *ipvrf;
	struct evpn_map_ask *asks;
	int ret;

	for (vrf = bgp_model_tenant_next(services, NULL); vrf;
	     vrf = bgp_model_tenant_next(services, vrf)) {
		ret = evpn_ipvrf_validate(vrf, errmsg, errmsg_len);
		if (ret != NB_OK)
			return ret;
	}
	asks = evpn_map_asks(services);
	LY_LIST_FOR (lyd_child(services), vpls) {
		if (!is_named(vpls, "vpls"))
			continue;
		LY_LIST_FOR (lyd_child(vpls), bd) {
			if (!is_named(bd, "domain") ||
			    !bgp_model_value_is(bd, "evpn/advertise-subnet-prefix-route", "enable"))
				continue;
			vrf = bgp_model_bd_tenant(vpls);
			ipvrf = vrf ? evpn_ipvrf_of(vrf, yang_dnode_get_string(bd, "name")) : NULL;
			if (ipvrf) {
				evpn_map_answer(asks, ipvrf);
				continue;
			}
			darr_free(asks);
			return evpn_refused_at(yang_dnode_get(bd,
							      "evpn/advertise-subnet-prefix-route"),
					       BGP_MODEL_EVPN_SUBNET_NO_DOMAIN, errmsg, errmsg_len);
		}
	}
	ret = evpn_maps_validate(asks, errmsg, errmsg_len);
	darr_free(asks);
	return ret;
}

/* How an EVPN instance of the tree chooses its RD. */
enum evpn_rd_kind {
	/* rd as2, ipv4 or as4 */
	EVPN_RD_CONFIGURED,
	/* rd/auto-index */
	EVPN_RD_AUTO_INDEX,
	/* nothing written: the VNI is the index */
	EVPN_RD_AUTO_VNI,
};

/*
 * The RD of the EVPN instance entry (a bridge domain's or an IP-VRF's
 * domain entry): the configured RD into rd, else the index of the
 * automatic RD into *rd_index (rd/auto-index, else vni).
 */
static enum evpn_rd_kind evpn_rd_of(const struct lyd_node *entry, uint32_t vni,
				    struct bgp_model_rd *rd, uint32_t *rd_index)
{
	const struct lyd_node *node = yang_dnode_get(entry, "evpn/rd");
	const struct lyd_node *kind;
	struct in_addr ip;

	*rd_index = vni;
	if (!node)
		return EVPN_RD_AUTO_VNI;
	/* the cases of the choice are the children of the container */
	LY_LIST_FOR (lyd_child(node), kind) {
		if (is_named(kind, "auto-index")) {
			*rd_index = yang_dnode_get_uint16(kind, NULL);
			return EVPN_RD_AUTO_INDEX;
		}
		rd->number = bgp_model_leaf_number(kind, "assigned-number", 0);
		if (is_named(kind, "as2") || is_named(kind, "as4")) {
			rd->type = is_named(kind, "as2") ? BGP_MODEL_RD_AS2 : BGP_MODEL_RD_AS4;
			rd->admin = bgp_model_leaf_number(kind, "administrator", 0);
			return EVPN_RD_CONFIGURED;
		}
		if (is_named(kind, "ipv4")) {
			yang_dnode_get_ipv4(&ip, kind, "administrator");
			rd->type = BGP_MODEL_RD_IPV4;
			rd->admin = ip.s_addr;
			return EVPN_RD_CONFIGURED;
		}
	}
	return EVPN_RD_AUTO_VNI;
}

/* "vpls B" for a bridge domain's domain entry, "the IP-VRF of vrf T" for a tenant's. */
static void evpn_instance_label(const struct lyd_node *entry, char *buf, size_t size)
{
	const struct lyd_node *parent = lyd_parent(entry);

	if (is_named(parent, "vpls"))
		snprintfrr(buf, size, "vpls %s", yang_dnode_get_string(parent, "name"));
	else
		snprintfrr(buf, size, "the IP-VRF of vrf %s",
			   yang_dnode_get_string(lyd_parent(parent), "name"));
}

/*
 * The EVPN instances of the tree, each with its VNI (vni): the domain
 * entries of the tenants with an l3vni (an IP-VRF without one has no RD),
 * then of the bridge domains (vni mandatory), each in the order of the
 * tree.
 */
static const struct lyd_node **evpn_instances(const struct lyd_node *services, uint32_t **vnis)
{
	const struct lyd_node **insts = NULL;
	const struct lyd_node *vpls, *vrf, *entry;

	for (vrf = bgp_model_tenant_next(services, NULL); vrf;
	     vrf = bgp_model_tenant_next(services, vrf))
		for (entry = bgp_model_ipvrf_next(vrf, NULL); entry;
		     entry = bgp_model_ipvrf_next(vrf, entry)) {
			if (!yang_dnode_exists(entry, "evpn/l3vni"))
				continue;
			*darr_append(insts) = entry;
			*darr_append(*vnis) = yang_dnode_get_uint32(entry, "evpn/l3vni");
		}
	LY_LIST_FOR (lyd_child(services), vpls) {
		if (!is_named(vpls, "vpls"))
			continue;
		LY_LIST_FOR (lyd_child(vpls), entry) {
			if (!is_named(entry, "domain") || !yang_dnode_exists(entry, "evpn/vni"))
				continue;
			*darr_append(insts) = entry;
			*darr_append(*vnis) = yang_dnode_get_uint32(entry, "evpn/vni");
		}
	}
	return insts;
}

/* The steps of the last walk of evpn_rd_taken(), for bgp_model_evpn_rd_walk_steps(). */
static size_t evpn_rd_walk_steps;

size_t bgp_model_evpn_rd_walk_steps(void)
{
	return evpn_rd_walk_steps;
}

/*
 * A configured ipv4 RD of the router-id router_id that is the automatic RD
 * of an index (router-id:index): rds (configured) and indexes (automatic)
 * are sorted (vpn_rd_cmp(), vpn_label_cmp()), so the RDs of the router-id
 * are one run of rds in the order of their numbers, and one walk over that
 * run and indexes finds the lowest such number, with the first instance of
 * that index in the order of the tree. True with its places in *rd_at and
 * *index_at.
 */
static bool evpn_rd_taken(const struct vpn_user *rds, const struct vpn_user *indexes,
			  struct in_addr router_id, size_t *rd_at, size_t *index_at)
{
	size_t i = 0, j = 0;

	evpn_rd_walk_steps = 0;
	/* the run of the router-id's RDs: its first */
	while (i < darr_len(rds) &&
	       (rds[i].rd.type != BGP_MODEL_RD_IPV4 || rds[i].rd.admin != router_id.s_addr)) {
		evpn_rd_walk_steps++;
		i++;
	}
	while (i < darr_len(rds) && j < darr_len(indexes) && rds[i].rd.type == BGP_MODEL_RD_IPV4 &&
	       rds[i].rd.admin == router_id.s_addr) {
		evpn_rd_walk_steps++;
		if (indexes[j].label < rds[i].rd.number) {
			j++;
		} else if (indexes[j].label > rds[i].rd.number) {
			i++;
		} else {
			*rd_at = i;
			*index_at = j;
			return true;
		}
	}
	return false;
}

/* The RD of entry, an entry of a list of l2vpn-evpn/network. */
static void evpn_network_rd(const struct lyd_node *entry, struct bgp_model_rd *rd)
{
	struct in_addr ip;

	rd->number = bgp_model_leaf_number(entry, "assigned-number", 0);
	if (is_named(entry, "rd-ipv4")) {
		yang_dnode_get_ipv4(&ip, entry, "administrator");
		rd->type = BGP_MODEL_RD_IPV4;
		rd->admin = ip.s_addr;
		return;
	}
	rd->type = is_named(entry, "rd-as2") ? BGP_MODEL_RD_AS2 : BGP_MODEL_RD_AS4;
	rd->admin = bgp_model_leaf_number(entry, "administrator", 0);
}

/*
 * The static EVPN routes of the EVPN instance (base) are of no EVPN
 * instance (frr-bgp.yang, evpn-static-routes), so none is under an RD
 * of one: rds holds the configured RDs of the instances, indexes the
 * indexes of their automatic RDs, which are router_id:index where the
 * router-id is written (router_id, else NULL). An instance whose RD
 * bgpd learns at runtime from zebra's router-id keeps its routes apart
 * by their producer (bgp_static_path()).
 */
static int evpn_network_rds_validate(const struct lyd_node *base, const struct vpn_user *rds,
				     const struct vpn_user *indexes,
				     const struct in_addr *router_id, char *errmsg,
				     size_t errmsg_len)
{
	const struct lyd_node *network = yang_dnode_get(base, "address-family/l2vpn-evpn/network");
	const struct lyd_node *entry, *holder;
	char value[64], label[160], xpath[XPATH_MAXLEN];
	struct bgp_model_rd rd;
	size_t i;

	if (!network)
		return NB_OK;
	LY_LIST_FOR (lyd_child(network), entry) {
		evpn_network_rd(entry, &rd);
		holder = NULL;
		for (i = 0; !holder && i < darr_len(rds); i++)
			if (rds[i].rd.type == rd.type && rds[i].rd.admin == rd.admin &&
			    rds[i].rd.number == rd.number)
				holder = rds[i].inst;
		if (router_id && rd.type == BGP_MODEL_RD_IPV4 && rd.admin == router_id->s_addr)
			for (i = 0; !holder && i < darr_len(indexes); i++)
				if (indexes[i].label == rd.number)
					holder = indexes[i].inst;
		if (!holder)
			continue;
		vpn_rd_text(&rd, value, sizeof(value));
		evpn_instance_label(holder, label, sizeof(label));
		yang_dnode_get_path(entry, xpath, sizeof(xpath));
		snprintfrr(errmsg, errmsg_len, "%s: rd %s is the RD of %s: %s", xpath, value,
			   label, BGP_MODEL_EVPN_NETWORK_RD);
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

/*
 * The RDs of the EVPN instances of the tree (MAC-VRFs and IP-VRFs, of the
 * one domain), in this order:
 * - an automatic RD without an index: no rd/auto-index and a VNI above
 *   65535, which does not fit the assigned number of a type 1 RD;
 * - two configured RDs equal, compared by their typed parts;
 * - two automatic indexes equal (rd/auto-index or the VNI): with one
 *   router-id they are one RD;
 * - with a router-id the EVPN instance writes itself (base), an automatic
 *   RD equal to a configured ipv4 RD (router-id:index). With the router-id
 *   that zebra gives, the conflict is bgpd's at runtime, no rule: the
 *   configured RD's instance is in RD conflict while the automatic one
 *   wants the index (bgpd/bgp_model_evpn.c, mevpn_claims()). A rule on
 *   zebra's router-id would refuse a tree that ran, at the next start of
 *   bgpd that hears zebra before mgmtd;
 * - a static EVPN route of base under one of these RDs
 *   (evpn_network_rds_validate()).
 * Of several values shared, the lowest is named, with the first two
 * instances in the order of the tree. A swap of indexes between two
 * instances in one commit is no conflict: the final tree counts. The last
 * check is one walk over the two sorted arrays (evpn_rd_taken()).
 */
static int evpn_rds_validate(const struct lyd_node *services, const struct lyd_node *base,
			     char *errmsg, size_t errmsg_len)
{
	char first[160], second[160], value[64];
	struct vpn_user *rds = NULL, *indexes = NULL, *user = NULL;
	const struct lyd_node **insts;
	struct bgp_model_rd rd = {};
	struct in_addr router_id = {};
	bool rid_written;
	uint32_t *vnis = NULL, rd_index;
	int ret = NB_OK;
	size_t i, j;

	insts = evpn_instances(services, &vnis);
	for (i = 0; i < darr_len(insts); i++) {
		if (evpn_rd_of(insts[i], vnis[i], &rd, &rd_index) == EVPN_RD_CONFIGURED) {
			user = darr_appendz(rds);
			user->rd = rd;
		} else if (rd_index > UINT16_MAX) {
			ret = evpn_refused_at(yang_dnode_get(insts[i],
							     is_named(lyd_parent(insts[i]), "vpls")
								     ? "evpn/vni"
								     : "evpn/l3vni"),
					      BGP_MODEL_EVPN_NO_INDEX, errmsg, errmsg_len);
			break;
		} else {
			user = darr_appendz(indexes);
			user->label = rd_index;
		}
		user->inst = insts[i];
		user->order = i;
	}
	/* vpn_shared() sorts: never on an empty array, which darr keeps as NULL */
	if (ret == NB_OK && darr_len(rds) > 1) {
		i = vpn_shared(rds, darr_len(rds), vpn_rd_cmp);
		if (i) {
			vpn_rd_text(&rds[i].rd, value, sizeof(value));
			evpn_instance_label(rds[i - 1].inst, first, sizeof(first));
			evpn_instance_label(rds[i].inst, second, sizeof(second));
			snprintfrr(errmsg, errmsg_len, "rd %s is in %s and in %s: %s", value,
				   first, second, BGP_MODEL_EVPN_SHARED_RD);
			ret = NB_ERR_VALIDATION;
		}
	}
	if (ret == NB_OK && darr_len(indexes) > 1) {
		i = vpn_shared(indexes, darr_len(indexes), vpn_label_cmp);
		if (i) {
			evpn_instance_label(indexes[i - 1].inst, first, sizeof(first));
			evpn_instance_label(indexes[i].inst, second, sizeof(second));
			snprintfrr(errmsg, errmsg_len,
				   "automatic RD index %u is in %s and in %s: %s",
				   indexes[i].label, first, second, BGP_MODEL_EVPN_SHARED_INDEX);
			ret = NB_ERR_VALIDATION;
		}
	}
	rid_written = bgp_model_written_itself(base, "router-id");
	if (rid_written)
		yang_dnode_get_ipv4(&router_id, base, "router-id");
	if (ret == NB_OK && rid_written) {
		if (evpn_rd_taken(rds, indexes, router_id, &i, &j)) {
			vpn_rd_text(&rds[i].rd, value, sizeof(value));
			evpn_instance_label(rds[i].inst, first, sizeof(first));
			evpn_instance_label(indexes[j].inst, second, sizeof(second));
			snprintfrr(errmsg, errmsg_len, "rd %s of %s is the automatic RD of %s: %s",
				   value, first, second, BGP_MODEL_EVPN_AUTO_RD_TAKEN);
			ret = NB_ERR_VALIDATION;
		}
	}
	if (ret == NB_OK)
		ret = evpn_network_rds_validate(base, rds, indexes, rid_written ? &router_id : NULL,
						errmsg, errmsg_len);
	darr_free(rds);
	darr_free(indexes);
	darr_free(vnis);
	darr_free(insts);
	return ret;
}

/*
 * With an underlay vrf other than default, the first IP-VRF of that vrf and
 * vrf default that asks for BGP is refused: neither runs one beside the
 * underlay VRF.
 */
static int evpn_underlay_validate(const struct lyd_node *services, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *underlay = bgp_model_underlay(services);
	const struct lyd_node *vrf, *entry, *node;

	if (!underlay || is_vrf_default(underlay))
		return NB_OK;
	for (vrf = bgp_model_tenant_next(services, NULL); vrf;
	     vrf = bgp_model_tenant_next(services, vrf)) {
		if (vrf != underlay && !is_vrf_default(vrf))
			continue;
		for (entry = bgp_model_ipvrf_next(vrf, NULL); entry;
		     entry = bgp_model_ipvrf_next(vrf, entry)) {
			node = ipvrf_asks_bgp(vrf, entry);
			if (node)
				return evpn_refused_at(node, BGP_MODEL_EVPN_UNDERLAY_L3VNI, errmsg,
						       errmsg_len);
		}
	}
	return NB_OK;
}

/*
 * The EVPN rules of frr-services on the final tree (tree: the candidate):
 * the underlay's IP-VRFs, the IP-VRFs, then the RDs where the BGP of the underlay vrf (the EVPN instance,
 * bgp_model_underlay_bgp()) has an AS. That a vrf entry with BGP has an AS
 * is checked with the vrf entries (vrfs_validate()), which count a vrf entry
 * whose IP-VRF asks for it as one with BGP. A leaf that only bgpd applies
 * is taken without that BGP and waits (bgp_model_evpn_use()).
 */
static int bgp_model_evpn_rules(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *services = tree ? yang_dnode_get(tree, BGP_MODEL_SERVICES) : NULL;
	const struct lyd_node *evpn_inst;
	int ret;

	if (!services)
		return NB_OK;
	evpn_inst = bgp_model_underlay_bgp(services);
	ret = evpn_underlay_validate(services, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = evpn_ipvrfs_validate(services, errmsg, errmsg_len);
	/*
	 * The RDs only where bgpd's EVPN exists on the tree (the EVPN instance
	 * with an AS): without it bgpd derives no RD, and a bridge domain zebra
	 * runs for a classic bgpd (VNI 100100, say) is no conflict.
	 */
	if (ret == NB_OK && evpn_inst && bgp_model_instance_as(evpn_inst))
		ret = evpn_rds_validate(services, evpn_inst, errmsg, errmsg_len);
	return ret;
}

/* The modules of the policy objects a binding names, in bgp_model_validate_on. */
static const char *const policy_modules[] = {
	"frr-route-map",
	"frr-filter",
	"frr-bgp-policy",
};

/*
 * Whether every change of changes (NULL: unknown) is of a policy object:
 * the rules of the instances read no policy object, so on such a commit
 * only the references of the bound maps can change their result.
 */
static bool policy_changes_only(const struct nb_config_cbs *changes)
{
	struct nb_config_cb *cb;
	const char *module;
	size_t at;

	if (!changes || RB_EMPTY(nb_config_cbs, changes))
		return false;
	RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes) {
		module = lyd_owner_module(cb->dnode)->name;
		for (at = 0; at < array_size(policy_modules); at++)
			if (!strcmp(module, policy_modules[at]))
				break;
		if (at == array_size(policy_modules))
			return false;
	}
	return true;
}

/*
 * The references of the maps the bindings name first
 * (bgp_model_policy_refs_validate()), alone on a commit that changes
 * policy objects only. Then /frr-bgp:bgp: what bgpd does not build of
 * all-instances, its interfaces, each view. Then the BGP of each vrf entry
 * (vrfs_validate()), the addresses and the ranges that vrf default and
 * the views share, the interface
 * neighbors across the instances, the VPN leaking and the imports between
 * the instances, the types of the vrf entries (types_validate()), the EVPN
 * settings of frr-services, the domain ids of the tenants
 * (bgp_model_dpath_rules()). Last the ranges of dynamic neighbors as not
 * built.
 */
int bgp_model_instance_rules(const struct nb_config *candidate,
			     const struct nb_config_cbs *changes, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *tree = candidate->dnode;
	const struct lyd_node *top = bgp_model_top(tree);
	const struct lyd_node *base = bgp_model_base(tree);
	const struct lyd_node *all = top ? yang_dnode_get(top, "all-instances") : NULL;
	const struct lyd_node *view;
	int ret;

	/* a binding not built yet is refused by its path after its map is found sound */
	ret = bgp_model_policy_refs_validate(tree, errmsg, errmsg_len);
	if (ret != NB_OK || policy_changes_only(changes))
		return ret;
	if (top) {
		ret = mrt_dump_validate(all, errmsg, errmsg_len);
		if (ret == NB_OK)
			ret = interfaces_validate(all, errmsg, errmsg_len);
		for (view = bgp_model_next_view(top, NULL); ret == NB_OK && view;
		     view = bgp_model_next_view(top, view))
			ret = view_validate(view, all, errmsg, errmsg_len);
	}
	if (ret == NB_OK)
		ret = vrfs_validate(tree, all, errmsg, errmsg_len);
	/* after the rules of each instance */
	if (ret == NB_OK)
		ret = shared_addresses_validate(base, top, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = shared_ranges_validate(base, top, errmsg, errmsg_len);
	/* an interface neighbor of one instance, after the rules of each instance */
	if (ret == NB_OK)
		ret = interface_neighbors_validate(tree, errmsg, errmsg_len);
	/* the leaking of every instance, after the tables refused what is not built */
	if (ret == NB_OK)
		ret = vpn_leaking_validate(tree, errmsg, errmsg_len);
	/* the imports between instances, after the AS of vrf default and the RDs */
	if (ret == NB_OK)
		ret = vpn_import_validate(tree, errmsg, errmsg_len);
	/* the types of the vrf entries, after every rule of the instances */
	if (ret == NB_OK)
		ret = types_validate(tree, errmsg, errmsg_len);
	/* the EVPN settings of frr-services, after the instances */
	if (ret == NB_OK)
		ret = bgp_model_evpn_rules(tree, errmsg, errmsg_len);
	/* the domain ids of the tenants, after the imports they are held against */
	if (ret == NB_OK)
		ret = bgp_model_dpath_rules(tree, errmsg, errmsg_len);
	return ret;
}

/*
 * The vrf entries name the instances: their linux-vrf, type and vrf entry
 * block are below them (an entry matches its descendants).
 */
const char *const bgp_model_validate_on[] = {
	BGP_MODEL_VRF,
	/* the EVPN rules (bgp_model_evpn_rules()) read the node's evpn, the domains and the vpls */
	BGP_MODEL_SERVICES "/evpn",
	BGP_MODEL_SERVICES "/domain",
	BGP_MODEL_SERVICES "/vpls",
	/* the maps and lists a binding names (bgp_model_policy_refs_validate()) */
	"/frr-route-map:lib",
	"/frr-filter:lib",
	"/frr-bgp-policy:bgp-policy",
	NULL,
};

const struct frr_yang_module_info frr_bgp_cli_info = {
	.name = "frr-bgp",
	.ignore_cfg_cbs = true,
	.validate_candidate = bgp_model_instance_rules,
	.validate_on = bgp_model_validate_on,
	.nodes = { { .xpath = NULL } },
};
