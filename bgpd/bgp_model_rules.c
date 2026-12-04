// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of the BGP models that read nothing but the candidate tree: of
 * the match lists (frr-bgp-policy) and of the instances (frr-bgp).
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

/*
 * The instances (frr-bgp).
 */

#define BGP_BASE "/frr-bgp:bgp"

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

/* Whether node is an entry of the views below base (/frr-bgp:bgp). */
static bool is_view(const struct lyd_node *base, const struct lyd_node *node)
{
	return node->schema && node->schema->module == base->schema->module &&
	       !strcmp(node->schema->name, "view");
}

const struct lyd_node *bgp_model_next_view(const struct lyd_node *base, const struct lyd_node *at)
{
	const struct lyd_node *node;

	if (!base)
		return NULL;
	for (node = at ? at->next : lyd_child(base); node; node = node->next)
		if (is_view(base, node))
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
 * view is the one of the base instance). The rules refuse them written in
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
 * The settings below /frr-bgp:bgp, outside the neighbors, peer-groups,
 * address families and dynamic neighbors, that the model has and bgpd does
 * not build yet. A tree that writes a leaf below one of them itself is
 * refused, so that no commit succeeds that changes nothing in bgpd. The
 * rows of an instance are the ones of not_built_instance, which a view has
 * too.
 */
static const char *const not_built_instance[] = {
	"srv6",
};

static const char *const not_built[] = {
	"all-instances/snmp",
	"all-instances/mrt-dump",
	"all-instances/interface/mpls-forwarding",
	"all-instances/interface/l3vpn-multi-domain-switching",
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

/* The first leaf that a tree writes itself below a row of rows, from node. */
static const struct lyd_node *not_built_written(const struct lyd_node *node,
						const char *const *rows, size_t count)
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
		for (at = 0; !leaf && at < set->count; at++)
			leaf = first_written_below(set->dnodes[at]);
		ly_set_free(set, NULL);
	}
	return leaf;
}

/* node: the base (/frr-bgp:bgp) or a view, which has the rows of an instance only. */
static int not_built_validate(const struct lyd_node *node, bool base, char *errmsg,
			      size_t errmsg_len)
{
	const struct lyd_node *leaf;
	char xpath[XPATH_MAXLEN];

	leaf = not_built_written(node, not_built_instance, array_size(not_built_instance));
	if (!leaf && base)
		leaf = not_built_written(node, not_built, array_size(not_built));
	if (!leaf)
		return NB_OK;
	yang_dnode_get_path(leaf, xpath, sizeof(xpath));
	snprintfrr(errmsg, errmsg_len,
		   "%s: this setting is not built yet in bgpd, remove it from the configuration",
		   xpath);
	return NB_ERR_VALIDATION;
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
 * What bgpd refuses of an instance (the base instance or a view) whether
 * it runs, is made by the commit or has no AS yet: the rules of the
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
 * by the commit: a setting a view does not have, and what the base
 * instance is refused, with the name of the view in front.
 */
static int view_validate(const struct lyd_node *view, const struct lyd_node *all, char *errmsg,
			 size_t errmsg_len)
{
	const char *name = yang_dnode_get_string(view, "name");
	size_t i;

	for (i = 0; i < array_size(not_of_view); i++)
		if (bgp_model_written_itself(view, not_of_view[i])) {
			snprintfrr(errmsg, errmsg_len,
				   "view %s: a view installs no routes in the RIB and has no %s, remove it",
				   name, not_of_view[i]);
			return NB_ERR_VALIDATION;
		}
	if (not_built_validate(view, false, errmsg, errmsg_len) != NB_OK)
		return bgp_model_view_refused(name, errmsg, errmsg_len);
	if (instance_validate(view, all, errmsg, errmsg_len) != NB_OK)
		return bgp_model_view_refused(name, errmsg, errmsg_len);
	return NB_OK;
}

/*
 * The base instance is checked also without an AS: its leaves are what the
 * instance runs with once a commit gives it one, and that commit is not
 * the place to refuse what an earlier one took. Then each view.
 */
int bgp_model_instance_rules(const struct nb_config *candidate,
			     const struct nb_config_cbs *changes, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *base, *all, *view;
	int ret;

	base = candidate->dnode ? yang_dnode_get(candidate->dnode, BGP_BASE) : NULL;
	if (!base)
		return NB_OK;
	all = yang_dnode_get(base, "all-instances");
	ret = not_built_validate(base, true, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = instance_validate(base, all, errmsg, errmsg_len);
	for (view = bgp_model_next_view(base, NULL); ret == NB_OK && view;
	     view = bgp_model_next_view(base, view))
		ret = view_validate(view, all, errmsg, errmsg_len);
	return ret;
}

const struct frr_yang_module_info frr_bgp_cli_info = {
	.name = "frr-bgp",
	.ignore_cfg_cbs = true,
	.validate_candidate = bgp_model_instance_rules,
	.nodes = { { .xpath = NULL } },
};
