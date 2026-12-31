// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * From the tree of /policy to the contents of its names.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "ipaddr.h"
#include "log.h"
#include "memory.h"
#include "northbound.h"
#include "policy_change.h"
#include "policy_check.h"
#include "policy_community_set.h"
#include "policy_number_set.h"
#include "policy_prefix_set.h"
#include "policy_release.h"
#include "policy_render.h"
#include "policy_value_set.h"
#include "vrf.h"

#define POLICY_MODULE "frr-policy"
/* the longest path below an entry, and how deep it is */
#define POLICY_PATH_MAX	  128
#define POLICY_PATH_DEPTH 8

struct policy_render {
	const struct policy_daemon *daemon;
	/* what is made: a statement, what it names, and the entry, NULL for the default action */
	const char *statement;
	const char *entry;
	struct policy_builder *builder;
	struct policy_object **names;
	/* what policy_render_cannot() said last */
	char why[128];
};

/* The leaves of a container of clauses, one after the other. */
struct clause_walk {
	struct policy_render *render;
	/* below "from", else below "action" or "default-action" */
	bool from;
	const struct lyd_node *container;
	char path[POLICY_PATH_MAX];
	const struct lyd_node *nodes[POLICY_PATH_DEPTH];
	unsigned int depth;
	/* the rows that are made, one bit each */
	uint64_t made[2];
	/* a clause without a row, or one that cannot run */
	bool broken;
};

static const char *row_name(const struct policy_render_row *row)
{
	return row->condition ? row->condition->name : row->action->name;
}

/* path is the word itself or stands below it. */
static bool is_below(const char *path, const char *word, size_t length)
{
	return !strncmp(path, word, length) && (path[length] == '\0' || path[length] == '/');
}

static bool row_has(const struct policy_render_row *row, const char *path)
{
	const char *name = row_name(row), *leaf;
	size_t length = strlen(name);

	if (!is_below(path, name, length))
		return false;
	if (!row->leaves)
		return path[length] == '\0';
	path += length;
	if (*path++ != '/')
		return false;
	for (leaf = row->leaves; *leaf; leaf += strspn(leaf, " ")) {
		length = strcspn(leaf, " ");
		if (is_below(path, leaf, length))
			return true;
		leaf += length;
	}
	return false;
}

const struct policy_render_row *policy_render_row_of(const struct policy_render_row *rows,
						     bool from, const char *path)
{
	for (; rows->condition || rows->action; rows++)
		if (from == (rows->condition != NULL) && row_has(rows, path))
			return rows;
	return NULL;
}

/* What the operator wrote, no default that the tree adds. */
static bool has_data(const struct lyd_node *node)
{
	const struct lyd_node *child;

	if (node->schema->nodetype != LYS_CONTAINER ||
	    CHECK_FLAG(node->schema->flags, LYS_PRESENCE))
		return !CHECK_FLAG(node->flags, LYD_DEFAULT);
	LY_LIST_FOR (lyd_child(node), child)
		if (has_data(child))
			return true;
	return false;
}

const struct lyd_node *policy_render_child(const struct lyd_node *node, const char *name)
{
	const struct lyd_node *child;

	LY_LIST_FOR (lyd_child(node), child)
		if (strmatch(child->schema->name, name))
			break;
	if (child && child->schema->nodetype == LYS_CONTAINER && !has_data(child))
		return NULL;
	return child;
}

const char *policy_render_leaf(const struct lyd_node *node, const char *name)
{
	const struct lyd_node *child = policy_render_child(node, name);

	return child ? lyd_get_value(child) : NULL;
}

static uint32_t leaf_number(const struct lyd_node *node, const char *name)
{
	const char *value = policy_render_leaf(node, name);

	return value ? strtoul(value, NULL, 10) : 0;
}

void *policy_render_value(struct policy_render *render, size_t size)
{
	return render->daemon->value_new(size);
}

void policy_render_held(struct policy_render *render, struct policy_object *obj)
{
	*darr_append(render->names) = obj;
}

void policy_render_cannot(struct policy_render *render, const struct lyd_node *node,
			  const char *why)
{
	snprintfrr(render->why, sizeof(render->why), "%s %s", node->schema->name, why);
	if (render->entry)
		zlog_err("policy: policy-statement %s, entry %s never matches: %s",
			 render->statement, render->entry, render->why);
	else
		zlog_err("policy: policy-statement %s has no default-action: %s",
			 render->statement, render->why);
}

struct policy_config *policy_render_name(struct policy_render *render, enum policy_kind kind,
					 const char *name)
{
	struct policy_object *obj = policy_object_hold_name(kind, 0, POLICY_SPACE_CONFIG, name);

	policy_render_held(render, obj);
	return policy_config_of(obj);
}

bool policy_make_none(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return true;
}

bool policy_make_uint32(struct policy_render *render, const struct lyd_node *node, void **value)
{
	const char *text = lyd_get_value(node);

	if (!isdigit((unsigned char)*text))
		return false;
	*value = policy_render_value(render, sizeof(uint32_t));
	*(uint32_t *)*value = strtoul(text, NULL, 10);
	return true;
}

bool policy_make_metric_type(struct policy_render *render, const struct lyd_node *node,
			     void **value)
{
	*value = policy_render_value(render, sizeof(uint32_t));
	*(uint32_t *)*value = strmatch(lyd_get_value(node), "type-1") ? 1 : 2;
	return true;
}

bool policy_make_protocol(struct policy_render *render, const struct lyd_node *node, void **value)
{
	const int type = proto_name2num(lyd_get_value(node));

	if (type < 0)
		return false;
	*value = policy_render_value(render, sizeof(uint32_t));
	*(uint32_t *)*value = type;
	return true;
}

bool policy_make_text(struct policy_render *render, const struct lyd_node *node, void **value)
{
	const char *text = lyd_get_value(node);

	*value = policy_render_value(render, strlen(text) + 1);
	memcpy(*value, text, strlen(text));
	return true;
}

bool policy_make_address(struct policy_render *render, const struct lyd_node *node, void **value)
{
	struct ipaddr address;

	if (str2ipaddr(lyd_get_value(node), &address))
		return false;
	*value = policy_render_value(render, sizeof(address));
	*(struct ipaddr *)*value = address;
	return true;
}

bool policy_make_prefix_list(struct policy_render *render, const struct lyd_node *node,
			     void **value)
{
	*value = &policy_render_name(render, POLICY_PREFIXES, lyd_get_value(node))->prefixes;
	return true;
}

bool policy_make_mac_list(struct policy_render *render, const struct lyd_node *node, void **value)
{
	*value = &policy_render_name(render, POLICY_MACS, lyd_get_value(node))->values;
	return true;
}

bool policy_make_community_alias(struct policy_render *render, const struct lyd_node *node,
				 void **value)
{
	*value = &policy_render_name(render, POLICY_COMMUNITY_NAMED, lyd_get_value(node))->values;
	return true;
}

bool policy_make_large_community_alias(struct policy_render *render, const struct lyd_node *node,
				       void **value)
{
	*value = &policy_render_name(render, POLICY_LARGE_COMMUNITY_NAMED, lyd_get_value(node))
			  ->values;
	return true;
}

bool policy_make_vrf(struct policy_render *render, const struct lyd_node *node, void **value)
{
	/* policy_render_commit() gives it the name in Linux */
	*value = &policy_render_name(render, POLICY_VRF, lyd_get_value(node))->vrf;
	return true;
}

static void communities_add(struct policy_value_builder *builder, const struct lyd_node *node)
{
	const struct lyd_node *child;

	LY_LIST_FOR (lyd_child(node), child) {
		if (strmatch(child->schema->name, "community"))
			policy_community_add(builder, leaf_number(child, "global-admin"),
					     leaf_number(child, "local-admin"));
		else if (strmatch(child->schema->name, "well-known") &&
			 !policy_community_add_well_known(builder, lyd_get_value(child)))
			zlog_err("policy: %s is no community that is known", lyd_get_value(child));
	}
}

static void large_communities_add(struct policy_value_builder *builder, const struct lyd_node *node)
{
	const struct lyd_node *child;

	LY_LIST_FOR (lyd_child(node), child)
		if (strmatch(child->schema->name, "large-community"))
			policy_large_community_add(builder, leaf_number(child, "global-admin"),
						   leaf_number(child, "local-data-1"),
						   leaf_number(child, "local-data-2"));
}

/* route-target and route-origin: a list for each form */
static void typed_values_add(struct policy_value_builder *builder, enum policy_ext_subtype subtype,
			     const struct lyd_node *node)
{
	const struct lyd_node *child;
	struct in_addr address = {};
	uint32_t local;

	LY_LIST_FOR (lyd_child(node), child) {
		local = leaf_number(child, "local-admin");
		if (strmatch(child->schema->name, "as2")) {
			policy_ext_community_add_as2(builder, subtype,
						     leaf_number(child, "global-admin"), local);
		} else if (strmatch(child->schema->name, "as4")) {
			policy_ext_community_add_as4(builder, subtype,
						     leaf_number(child, "global-admin"), local);
		} else if (strmatch(child->schema->name, "ipv4")) {
			(void)inet_pton(AF_INET, policy_render_leaf(child, "global-admin"),
					&address);
			policy_ext_community_add_ipv4(builder, subtype, address, local);
		}
	}
}

/* Without a value every one of the type and subtype. */
static void raw_add(struct policy_value_builder *builder, const struct lyd_node *raw)
{
	const uint8_t type = strtoul(policy_render_leaf(raw, "type"), NULL, 16);
	const uint8_t subtype = strtoul(policy_render_leaf(raw, "sub-type"), NULL, 16);
	const struct lyd_node *child;
	uint8_t octets[6];
	uint64_t value;
	bool open = true;

	LY_LIST_FOR (lyd_child(raw), child) {
		if (!strmatch(child->schema->name, "value"))
			continue;
		value = strtoull(lyd_get_value(child), NULL, 16);
		for (size_t i = 0; i < sizeof(octets); i++)
			octets[i] = value >> (8 * (sizeof(octets) - 1 - i));
		policy_ext_community_add_raw(builder, type, subtype, octets);
		open = false;
	}
	if (open)
		policy_ext_community_add_raw(builder, type, subtype, NULL);
}

static void ext_communities_add(struct policy_value_builder *builder, const struct lyd_node *node)
{
	const struct lyd_node *child, *target;
	struct in_addr router_id;

	LY_LIST_FOR (lyd_child(node), child) {
		if (strmatch(child->schema->name, "route-target")) {
			typed_values_add(builder, POLICY_EXT_ROUTE_TARGET, child);
		} else if (strmatch(child->schema->name, "route-origin")) {
			typed_values_add(builder, POLICY_EXT_ROUTE_ORIGIN, child);
		} else if (strmatch(child->schema->name, "node-target")) {
			LY_LIST_FOR (lyd_child(child), target)
				if (inet_pton(AF_INET, lyd_get_value(target), &router_id) == 1)
					policy_ext_community_add_node_target(builder, router_id);
		} else if (strmatch(child->schema->name, "color")) {
			policy_ext_community_add_color(builder,
						       strtoul(lyd_get_value(child), NULL, 10));
		} else if (strmatch(child->schema->name, "raw")) {
			raw_add(builder, child);
		}
	}
}

struct policy_value_set *policy_render_communities(const struct lyd_node *node,
						   enum policy_kind kind)
{
	struct policy_value_builder *builder;
	struct policy_value_set *set;

	if (kind == POLICY_COMMUNITIES) {
		builder = policy_community_builder_new();
		communities_add(builder, node);
	} else if (kind == POLICY_LARGE_COMMUNITIES) {
		builder = policy_large_community_builder_new();
		large_communities_add(builder, node);
	} else {
		builder = policy_ext_community_builder_new();
		ext_communities_add(builder, node);
	}
	set = policy_value_builder_finish(builder);
	if (policy_value_set_count(set))
		return set;
	policy_value_set_free(set);
	return NULL;
}

struct policy_number_set *policy_render_as_numbers(const struct lyd_node *node)
{
	struct policy_number_builder *builder = policy_number_builder_new();
	const struct lyd_node *child;
	struct policy_number_set *set;
	uint32_t number;
	bool taken;

	LY_LIST_FOR (lyd_child(node), child) {
		if (strmatch(child->schema->name, "as-number")) {
			number = strtoul(lyd_get_value(child), NULL, 10);
			taken = policy_number_builder_add(builder, number, number);
		} else if (strmatch(child->schema->name, "range")) {
			taken = policy_number_builder_add(builder, leaf_number(child, "first"),
							  leaf_number(child, "last"));
		} else if (strmatch(child->schema->name, "well-known")) {
			taken = policy_number_builder_add_well_known_as(builder,
									lyd_get_value(child));
		} else {
			continue;
		}
		if (!taken)
			zlog_err("policy: %s %s: %s takes no AS", node->schema->name,
				 policy_render_leaf(node, "name") ?: "", child->schema->name);
	}
	set = policy_number_builder_finish(builder);
	if (policy_number_set_count(set))
		return set;
	policy_number_set_release(set);
	return NULL;
}

static void prefixes_build(struct policy_config *config, const struct lyd_node *list)
{
	static const char *const types[] = {
		[POLICY_PREFIX_EXACT] = "exact",   [POLICY_PREFIX_ORLONGER] = "orlonger",
		[POLICY_PREFIX_LONGER] = "longer", [POLICY_PREFIX_THROUGH] = "through",
		[POLICY_PREFIX_RANGE] = "range",
	};
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	const struct lyd_node *entry;
	const char *text, *word;
	struct prefix prefix;
	size_t type;

	LY_LIST_FOR (lyd_child(list), entry) {
		if (!strmatch(entry->schema->name, "prefix"))
			continue;
		text = policy_render_leaf(entry, "ip-prefix");
		word = policy_render_leaf(entry, "type");
		for (type = 0; type < array_size(types) - 1; type++)
			if (strmatch(types[type], word))
				break;
		if (!str2prefix(text, &prefix) ||
		    !policy_prefix_builder_add(builder, &prefix, type,
					       leaf_number(entry, "min-length"),
					       leaf_number(entry, "max-length")))
			zlog_err("policy: prefix-list %s: %s %s takes no prefix", config->obj.name,
				 text, word);
	}
	policy_config_prefixes_set(config,
				   policy_prefix_builder_finish(builder, config->prefixes.set));
}

static void macs_build(struct policy_config *config, const struct lyd_node *list)
{
	struct policy_value_builder *builder = policy_mac_builder_new();
	const struct lyd_node *entry;
	struct ethaddr mac;

	LY_LIST_FOR (lyd_child(list), entry)
		if (strmatch(entry->schema->name, "mac") &&
		    prefix_str2mac(policy_render_leaf(entry, "address"), &mac))
			policy_value_builder_add(builder, &mac);
	policy_config_values_set(config, policy_value_builder_finish(builder));
}

static void patterns_build(struct policy_config *config, const struct lyd_node *list)
{
	struct policy_pattern_set *set;
	const struct lyd_node *entry;
	const char **patterns = NULL;
	size_t bad = 0;

	LY_LIST_FOR (lyd_child(list), entry)
		if (strmatch(entry->schema->name, "regular-expression"))
			*darr_append(patterns) = lyd_get_value(entry);
	set = policy_pattern_set_new(patterns, darr_len(patterns), &bad);
	if (!set)
		zlog_err("policy: %s %s: %s is no regular expression", list->schema->name,
			 config->obj.name, patterns ? patterns[bad] : "nothing");
	policy_config_patterns_set(config, set);
	darr_free(patterns);
}

static void communities_build(struct policy_config *config, const struct lyd_node *list)
{
	policy_config_values_set(config, policy_render_communities(list, POLICY_COMMUNITIES));
}

static void large_communities_build(struct policy_config *config, const struct lyd_node *list)
{
	policy_config_values_set(config, policy_render_communities(list, POLICY_LARGE_COMMUNITIES));
}

static void ext_communities_build(struct policy_config *config, const struct lyd_node *list)
{
	policy_config_values_set(config, policy_render_communities(list, POLICY_EXT_COMMUNITIES));
}

static void as_numbers_build(struct policy_config *config, const struct lyd_node *list)
{
	policy_config_numbers_set(config, policy_render_as_numbers(list));
}

static void community_named_build(struct policy_config *config, const struct lyd_node *alias)
{
	communities_build(config, policy_render_child(alias, "value"));
}

static void large_community_named_build(struct policy_config *config, const struct lyd_node *alias)
{
	large_communities_build(config, policy_render_child(alias, "value"));
}

static uint32_t family_of(const char *name)
{
	for (enum policy_family family = 0; family < POLICY_FAMILY_END; family++)
		if (strmatch(policy_family_name(family), name))
			return 1U << family;
	return 0;
}

static enum policy_type type_of(const char *name)
{
	if (strmatch(name, "accept"))
		return POLICY_ACCEPT;
	if (strmatch(name, "next-entry"))
		return POLICY_NEXT_ENTRY;
	if (strmatch(name, "next-policy"))
		return POLICY_NEXT_POLICY;
	return POLICY_REJECT;
}

/* ---- what a show says of an entry ---- */

/* One more instance of the leaf-list or the list of the node before it. */
static bool is_repeated(const struct lyd_node *node)
{
	return node->prev->next && node->prev->schema == node->schema;
}

/* text is a darr. An empty word is that of a leaf that says all by being there. */
static void text_add(char **text, const char *word)
{
	if (*text && **text && *word)
		darr_in_strcat(*text, " ");
	darr_in_strcat(*text, word);
}

/* The keys of an instance of a list, and the first node behind them. */
static const struct lyd_node *text_add_keys(char **text, const struct lyd_node *instance)
{
	const struct lyd_node *child;

	LY_LIST_FOR (lyd_child(instance), child) {
		if (!lysc_is_key(child->schema))
			break;
		if (child == lyd_child(instance)) {
			text_add(text, lyd_get_value(child));
			continue;
		}
		darr_in_strcat(*text, ":");
		darr_in_strcat(*text, lyd_get_value(child));
	}
	return child;
}

/*
 * The node and those behind it, each its name and what stands in it. Of a list
 * whose name is known the instances stand alone.
 */
static void text_add_nodes(char **text, const struct lyd_node *node, const char *known)
{
	for (; node; node = node->next) {
		if (CHECK_FLAG(node->flags, LYD_DEFAULT))
			continue;
		if (!is_repeated(node) &&
		    !(known && node->schema->nodetype == LYS_LIST &&
		      is_below(known, LYD_NAME(node), strlen(LYD_NAME(node)))))
			text_add(text, LYD_NAME(node));
		if (CHECK_FLAG(node->schema->nodetype, LYD_NODE_TERM))
			text_add(text, lyd_get_value(node));
		else if (node->schema->nodetype == LYS_LIST)
			text_add_nodes(text, text_add_keys(text, node), NULL);
		else
			text_add_nodes(text, lyd_child(node), NULL);
	}
}

/* Say the clause at path: the values of a leaf or a leaf-list, or all that a container has. */
static void clause_say(struct policy_render *render, bool from, const char *path,
		       const struct lyd_node *node)
{
	const struct lysc_node *schema = node->schema;
	char *text = darr_strdup("");

	if (!CHECK_FLAG(schema->nodetype, LYD_NODE_TERM))
		text_add_nodes(&text, lyd_child(node), path);
	else
		for (; node && node->schema == schema; node = node->next)
			text_add(&text, lyd_get_value(node));
	policy_builder_note(render->builder, from ? POLICY_NOTE_FROM : POLICY_NOTE_ACTION, path,
			    text);
	darr_free(text);
}

/* A leaf without a row, said once for all instances of the lists that it stands in. */
static void unknown_say(const struct clause_walk *walk, const struct lyd_node *leaf)
{
	for (; leaf && leaf->parent; leaf = lyd_parent(leaf)) {
		/* the entry itself has instances too */
		if (leaf == walk->container)
			break;
		if (is_repeated(leaf))
			return;
	}
	policy_builder_note(walk->render->builder, POLICY_NOTE_BROKEN, walk->path,
			    "not applied by this daemon");
}

/* The leaf at walk->path is there: make the value of its row, once for a row. */
static void clause_make(struct clause_walk *walk, const struct lyd_node *leaf)
{
	const struct policy_daemon *daemon = walk->render->daemon;
	const struct policy_render_row *row;
	const struct lyd_node *node;
	unsigned int depth = 0;
	void *value = NULL;
	const char *slash;
	size_t number;

	row = policy_render_row_of(daemon->rows, walk->from, walk->path);
	if (!row) {
		unknown_say(walk, leaf);
		walk->broken = true;
		return;
	}
	number = row - daemon->rows;
	assert(number < 8 * sizeof(walk->made));
	if (CHECK_FLAG(walk->made[number / 64], UINT64_C(1) << number % 64))
		return;
	SET_FLAG(walk->made[number / 64], UINT64_C(1) << number % 64);

	for (slash = strchr(row_name(row), '/'); slash; slash = strchr(slash + 1, '/'))
		depth++;
	node = walk->nodes[depth];
	walk->render->why[0] = '\0';
	if (!row->make(walk->render, node, &value)) {
		policy_builder_note(walk->render->builder, POLICY_NOTE_BROKEN, row_name(row),
				    walk->render->why[0] ? walk->render->why
							 : "its value is not one for this daemon");
		walk->broken = true;
		return;
	}
	clause_say(walk->render, walk->from, row_name(row), node);
	if (row->action)
		(void)policy_builder_action(walk->render->builder, row->action, value);
	else if (strmatch(row->condition->name, "prefix-list"))
		policy_builder_prefix_list(walk->render->builder, row->condition, value);
	else
		policy_builder_condition(walk->render->builder, row->condition, value);
}

static void clauses_walk(struct clause_walk *walk, const struct lyd_node *parent)
{
	const size_t length = strlen(walk->path);
	const struct lyd_node *child;

	assert(walk->depth < POLICY_PATH_DEPTH);
	LY_LIST_FOR (lyd_child(parent), child) {
		if (CHECK_FLAG(child->flags, LYD_DEFAULT))
			continue;
		snprintfrr(walk->path + length, sizeof(walk->path) - length, "%s%s",
			   length ? "/" : "", child->schema->name);
		walk->nodes[walk->depth] = child;
		if (CHECK_FLAG(child->schema->nodetype, LYD_NODE_TERM)) {
			clause_make(walk, child);
		} else {
			walk->depth++;
			clauses_walk(walk, child);
			walk->depth--;
		}
	}
	walk->path[length] = '\0';
}

/* What the engine applies itself, and the clauses. */
static void container_make(struct policy_render *render, const struct lyd_node *container,
			   bool from)
{
	struct clause_walk walk = {
		.render = render, .from = from, .container = container, .depth = 1
	};
	const struct lyd_node *child;
	uint32_t families = 0;
	const char *name;

	LY_LIST_FOR (lyd_child(container), child) {
		if (CHECK_FLAG(child->flags, LYD_DEFAULT))
			continue;
		name = child->schema->name;
		if (from && strmatch(name, "family")) {
			families |= family_of(lyd_get_value(child));
			if (!is_repeated(child))
				clause_say(render, from, name, child);
			continue;
		}
		if (from && strmatch(name, "policy")) {
			policy_builder_call(render->builder,
					    policy_render_name(render, POLICY_STATEMENT,
							       lyd_get_value(child))
						    ->statement);
			clause_say(render, from, name, child);
			continue;
		}
		if (!from && strmatch(name, "type"))
			continue;
		strlcpy(walk.path, name, sizeof(walk.path));
		walk.nodes[0] = child;
		if (CHECK_FLAG(child->schema->nodetype, LYD_NODE_TERM))
			clause_make(&walk, child);
		else
			clauses_walk(&walk, child);
	}
	if (families)
		policy_builder_families(render->builder, families);
	if (walk.broken)
		policy_builder_broken(render->builder);
}

static void statement_build(struct policy_render *render, struct policy_config *config,
			    const struct lyd_node *statement)
{
	const struct lyd_node *child, *action, *from;

	render->statement = config->obj.name;
	render->builder = policy_builder_new();
	render->names = NULL;
	LY_LIST_FOR (lyd_child(statement), child) {
		if (strmatch(child->schema->name, "entry")) {
			action = policy_render_child(child, "action");
			from = policy_render_child(child, "from");
			render->entry = policy_render_leaf(child, "name");
			policy_builder_entry(render->builder, render->entry,
					     type_of(policy_render_leaf(action, "type")));
			if (from)
				container_make(render, from, true);
		} else if (strmatch(child->schema->name, "default-action")) {
			action = policy_render_child(statement, "default-action");
			if (!action)
				continue;
			render->entry = NULL;
			(void)policy_builder_default(render->builder,
						     type_of(policy_render_leaf(action, "type")));
		} else {
			continue;
		}
		container_make(render, action, false);
	}
	policy_config_statement_set(config, policy_builder_finish(render->builder), render->names);
}

/* The lists of the module, in the order they are built: a statement behind all that it names. */
static const struct {
	const char *list;
	enum policy_kind kind;
	void (*build)(struct policy_config *config, const struct lyd_node *list);
} lists[] = {
	{ "prefix-list", POLICY_PREFIXES, prefixes_build },
	{ "mac-list", POLICY_MACS, macs_build },
	{ "community-list", POLICY_COMMUNITIES, communities_build },
	{ "community-regex-list", POLICY_COMMUNITY_PATTERNS, patterns_build },
	{ "large-community-list", POLICY_LARGE_COMMUNITIES, large_communities_build },
	{ "large-community-regex-list", POLICY_LARGE_COMMUNITY_PATTERNS, patterns_build },
	{ "extended-community-list", POLICY_EXT_COMMUNITIES, ext_communities_build },
	{ "extended-community-regex-list", POLICY_EXT_COMMUNITY_PATTERNS, patterns_build },
	{ "as-number-list", POLICY_AS_NUMBERS, as_numbers_build },
	{ "community-alias", POLICY_COMMUNITY_NAMED, community_named_build },
	{ "large-community-alias", POLICY_LARGE_COMMUNITY_NAMED, large_community_named_build },
};

static void change_apply(struct policy_render *render, const struct policy_change *change,
			 bool statements)
{
	const char *list = change->policy->schema->name;
	const char *name = policy_render_leaf(change->policy, "name");

	if (strmatch(list, "policy-statement")) {
		if (!statements)
			return;
		if (change->gone)
			policy_config_undefine(policy_config_find(POLICY_STATEMENT, name));
		else
			statement_build(render, policy_config_define(POLICY_STATEMENT, name),
					change->policy);
		return;
	}
	if (statements)
		return;
	if (strmatch(list, "as-path-list")) {
		if (render->daemon->as_path_list_set)
			render->daemon->as_path_list_set(name,
							 change->gone ? NULL : change->policy);
		return;
	}
	for (size_t i = 0; i < array_size(lists); i++) {
		if (!strmatch(list, lists[i].list))
			continue;
		if (change->gone)
			policy_config_undefine(policy_config_find(lists[i].kind, name));
		else
			lists[i].build(policy_config_define(lists[i].kind, name), change->policy);
	}
}

/* The VRFs that a statement asks for. Whether one of them has another name now. */
static bool vrfs_changed(const struct lyd_node *tree)
{
	const struct lyd_node *vrf;
	struct policy_object *obj;
	bool changed = false;

	for (obj = policy_object_next(POLICY_VRF, 0, POLICY_SPACE_CONFIG, NULL); obj;
	     obj = policy_object_next(POLICY_VRF, 0, POLICY_SPACE_CONFIG, obj)) {
		vrf = tree ? yang_dnode_getf(tree, "/frr-vrf:vrf[name=%pSX]", obj->name) : NULL;
		if (policy_config_vrf_set(policy_config_of(obj),
					  vrf ? vrf_model_linux_vrf(vrf, NULL) : NULL))
			changed = true;
	}
	return changed;
}

void policy_render_commit(const struct policy_daemon *daemon, const struct nb_config_cbs *changes,
			  const struct lyd_node *tree)
{
	struct policy_render render = { .daemon = daemon };
	struct policy_change *all = policy_names_gather(changes, tree, POLICY_MODULE), *change;

	assert(policy_commit_open());
	darr_foreach_p (all, change)
		change_apply(&render, change, false);
	darr_foreach_p (all, change)
		change_apply(&render, change, true);
	if (vrfs_changed(tree) || all)
		policy_config_settle();
	darr_free(all);
}
