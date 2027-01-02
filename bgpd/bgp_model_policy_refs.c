// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policy references of the BGP model, decided on the candidate by
 * mgmtd and by bgpd --model alike (bgp_model_instance_rules()).
 *
 * A route-map that a binding of the model names (a leaf of frr-bgp whose
 * type is a reference to a route-map, or the export map of the IP prefix
 * routes of an IP-VRF in frr-services) is strict, together with every map
 * it calls:
 * - every list a clause names exists, of the kind and the family of the
 *   clause (lib/routemap_clauses.h);
 * - every map an entry calls exists, no call leads back to a map on the
 *   way, and no call nests deeper than the library applies
 *   (RMAP_RECURSION_LIMIT);
 * - every set clause is one the binding's context applies: a set clause
 *   another daemon applies, or any set in a map that only decides, is
 *   refused.
 * The binding names an existing map (a leafref). A map that no
 * binding of the model reaches is not checked: a binding of a daemon's
 * own text names its map late and by name.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "northbound.h"
#include "printfrr.h"
#include "routemap.h"
#include "routemap_clauses.h"
#include "yang.h"

#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_policy_refs.h"

/*
 * The bindings: the leaf, the node it is in (NULL: any), its module
 * (NULL: frr-bgp) and the context its map is applied in. The first row
 * that fits is taken.
 */
static const struct {
	const char *leaf;
	const char *parent;
	const char *module;
	enum routemap_context context;
} bindings[] = {
	/* ip-prefix-routes/<family> of an IP-VRF */
	{ "export-route-map", NULL, "frr-services", ROUTEMAP_CTX_BGP_EVPN_EXPORT },
	{ "import-route-map", "vpn-leaking", NULL, ROUTEMAP_CTX_BGP_LEAK },
	{ "export-route-map", "vpn-leaking", NULL, ROUTEMAP_CTX_BGP_LEAK },
	{ "import-route-map", NULL, NULL, ROUTEMAP_CTX_BGP_IMPORT },
	{ "export-route-map", NULL, NULL, ROUTEMAP_CTX_BGP_EXPORT },
	{ "unsuppress-route-map", NULL, NULL, ROUTEMAP_CTX_BGP_UNSUPPRESS },
	{ "allow-own-as-route-map", NULL, NULL, ROUTEMAP_CTX_BGP_ALLOW_OWN_AS },
	{ "advertise-route-map", NULL, NULL, ROUTEMAP_CTX_BGP_ADVERTISE },
	{ "condition-route-map", NULL, NULL, ROUTEMAP_CTX_BGP_CONDITION },
	{ "rib-route-map", NULL, NULL, ROUTEMAP_CTX_BGP_RIB },
	{ "suppress-route-map", NULL, NULL, ROUTEMAP_CTX_BGP_SUPPRESS },
	{ "route-map", "default-originate", NULL, ROUTEMAP_CTX_BGP_DEFAULT_ORIGINATE },
	{ "route-map", "network", NULL, ROUTEMAP_CTX_BGP_NETWORK },
	{ "route-map", "rd-as2", NULL, ROUTEMAP_CTX_BGP_NETWORK },
	{ "route-map", "rd-ipv4", NULL, ROUTEMAP_CTX_BGP_NETWORK },
	{ "route-map", "rd-as4", NULL, ROUTEMAP_CTX_BGP_NETWORK },
	{ "route-map", "aggregate", NULL, ROUTEMAP_CTX_BGP_AGGREGATE },
	{ "route-map", "redistribute", NULL, ROUTEMAP_CTX_BGP_REDISTRIBUTE },
	{ "route-map", "redistribute-ospf-instance", NULL, ROUTEMAP_CTX_BGP_REDISTRIBUTE },
	{ "route-map", "redistribute-table", NULL, ROUTEMAP_CTX_BGP_REDISTRIBUTE },
	{ "route-map", "redistribute-table-direct", NULL, ROUTEMAP_CTX_BGP_REDISTRIBUTE },
	/* which paths get the SID: no context describes what its sets do */
	{ "route-map", "srv6-sid-export", NULL, ROUTEMAP_CTX_END },
};

/* The maps of one call path, from the binding's map down. */
#define CALL_PATH_MAX (RMAP_RECURSION_LIMIT + 1)

struct refs_walk {
	const struct lyd_node *tree;
	enum routemap_context context;
	const char *path[CALL_PATH_MAX];
	unsigned int depth;
	/* the maps checked whole without a finding, per context */
	struct ly_set done[ROUTEMAP_CTX_END + 1];
	char *errmsg;
	size_t errmsg_len;
};

bool bgp_model_policy_binding_is(const struct lysc_node *snode)
{
	const struct lysc_node *target;

	if (!snode || snode->nodetype != LYS_LEAF ||
	    ((const struct lysc_node_leaf *)snode)->type->basetype != LY_TYPE_LEAFREF ||
	    (strcmp(snode->module->name, "frr-bgp") && strcmp(snode->module->name, "frr-services")))
		return false;
	target = lysc_node_lref_target(snode);
	return target && !strcmp(target->name, "name") && target->parent &&
	       !strcmp(target->parent->name, "route-map") &&
	       !strcmp(target->module->name, "frr-route-map");
}

bool bgp_model_policy_binding_context(const struct lysc_node *snode, enum routemap_context *context)
{
	const struct lysc_node *parent = lysc_data_parent(snode);
	size_t at;

	for (at = 0; at < array_size(bindings); at++) {
		if (strcmp(snode->name, bindings[at].leaf))
			continue;
		if (bindings[at].parent && (!parent || strcmp(parent->name, bindings[at].parent)))
			continue;
		if (strcmp(snode->module->name, bindings[at].module ?: "frr-bgp"))
			continue;
		*context = bindings[at].context;
		return true;
	}
	return false;
}

/* The kind of list a clause names, as frr-filter and frr-bgp-policy call it. */
static const char *list_kind_name(enum routemap_list_kind kind)
{
	switch (kind) {
	case ROUTEMAP_LIST_ACCESS:
		return "access-list";
	case ROUTEMAP_LIST_PREFIX:
		return "prefix-list";
	case ROUTEMAP_LIST_AS_PATH:
		return "as-path-list";
	case ROUTEMAP_LIST_COMMUNITY:
		return "community-list";
	case ROUTEMAP_LIST_LARGE_COMMUNITY:
		return "large-community-list";
	case ROUTEMAP_LIST_EXTCOMMUNITY:
		return "extended-community-list";
	case ROUTEMAP_LIST_NONE:
	case ROUTEMAP_LIST_COMMUNITY_ALIAS:
		break;
	}
	return NULL;
}

/* The key type of an access- or prefix-list of frr-filter. */
static const char *list_type_name(enum routemap_list_type type)
{
	switch (type) {
	case ROUTEMAP_LIST_TYPE_IPV4:
		return "ipv4";
	case ROUTEMAP_LIST_TYPE_IPV6:
		return "ipv6";
	case ROUTEMAP_LIST_TYPE_MAC:
		return "mac";
	case ROUTEMAP_LIST_TYPE_NONE:
		break;
	}
	return NULL;
}

/* Whether the list name of the kind and the type of row is in tree. */
static bool list_exists(const struct lyd_node *tree, const struct routemap_clause *row,
			const char *name)
{
	const char *kind = list_kind_name(row->list);

	if (row->list == ROUTEMAP_LIST_ACCESS || row->list == ROUTEMAP_LIST_PREFIX)
		return yang_dnode_existsf(tree, "/frr-filter:lib/%s[type='%s'][name='%s']", kind,
					  list_type_name(row->list_type), name);
	return yang_dnode_existsf(tree, "/frr-bgp-policy:bgp-policy/%s[name='%s']", kind, name);
}

/*
 * The name of the list clause names: the value of the first operand of
 * row (the leaf of the list's name), past "as-path-access-list" for a
 * row that names its list in that form only, into buf. NULL where the
 * clause names no list.
 */
static const char *clause_list_name(const struct lyd_node *clause,
				    const struct routemap_clause *row, char *buf, size_t size)
{
	static const char form[] = "as-path-access-list";
	const struct lyd_node *leaf;
	char path[XPATH_MAXLEN];
	const char *value;
	size_t len;

	len = strcspn(row->operands, " |");
	if (len >= sizeof(path))
		return NULL;
	memcpy(path, row->operands, len);
	path[len] = '\0';
	leaf = routemap_clause_dnode_find(clause, path);
	if (!leaf)
		return NULL;
	value = lyd_get_value(leaf);
	if (CHECK_FLAG(row->flags, ROUTEMAP_CLAUSE_F_LIST_FORM)) {
		if (strncmp(value, form, strlen(form)) || value[strlen(form)] != ' ')
			return NULL;
		value += strlen(form);
		value += strspn(value, " ");
	}
	len = strcspn(value, " ");
	if (!len)
		return NULL;
	snprintfrr(buf, size, "%.*s", (int)len, value);
	return buf;
}

/* One clause of an entry: the list it names exists, a set clause applies. */
static int clause_validate(struct refs_walk *walk, const char *map, uint16_t sequence,
			   const struct lyd_node *clause, bool set)
{
	const struct routemap_clause *row;
	char type[16] = "", name[XPATH_MAXLEN];
	const char *list;

	row = routemap_clause_by_value(yang_dnode_get_string(clause, set ? "action" : "condition"));
	if (!row)
		return NB_OK;
	if (set && walk->context != ROUTEMAP_CTX_END &&
	    !routemap_clause_honoured(row, walk->context)) {
		snprintfrr(walk->errmsg, walk->errmsg_len,
			   "route-map %s entry %u: %s:%s is never applied in a %s map", map,
			   sequence, row->module, row->identity,
			   routemap_contexts[walk->context].name);
		return NB_ERR_VALIDATION;
	}
	if (!list_kind_name(row->list))
		return NB_OK;
	list = clause_list_name(clause, row, name, sizeof(name));
	if (!list || list_exists(walk->tree, row, list))
		return NB_OK;
	if (list_type_name(row->list_type))
		snprintfrr(type, sizeof(type), "%s ", list_type_name(row->list_type));
	snprintfrr(walk->errmsg, walk->errmsg_len,
		   "route-map %s entry %u names %s%s %s, which does not exist", map, sequence,
		   type, list_kind_name(row->list), list);
	return NB_ERR_VALIDATION;
}

static int map_validate(struct refs_walk *walk, const struct lyd_node *map);

/* The call of an entry: the called map exists, is not on the path and not too deep. */
static int call_validate(struct refs_walk *walk, const char *map, uint16_t sequence,
			 const char *called)
{
	const struct lyd_node *node;
	unsigned int at;

	for (at = 0; at < walk->depth; at++) {
		if (strcmp(walk->path[at], called))
			continue;
		snprintfrr(walk->errmsg, walk->errmsg_len,
			   "route-map %s entry %u calls route-map %s, a call cycle", map, sequence,
			   called);
		return NB_ERR_VALIDATION;
	}
	node = yang_dnode_getf(walk->tree, "/frr-route-map:lib/route-map[name='%s']", called);
	if (!node) {
		snprintfrr(walk->errmsg, walk->errmsg_len,
			   "route-map %s entry %u calls route-map %s, which does not exist", map,
			   sequence, called);
		return NB_ERR_VALIDATION;
	}
	/* the called map would be nested depth calls below the bound one */
	if (walk->depth > RMAP_RECURSION_LIMIT) {
		snprintfrr(walk->errmsg, walk->errmsg_len,
			   "route-map %s entry %u calls route-map %s, deeper than the %d nested calls a route-map applies",
			   map, sequence, called, RMAP_RECURSION_LIMIT);
		return NB_ERR_VALIDATION;
	}
	return map_validate(walk, node);
}

/* One entry of map: its clauses, then the map it calls. */
static int entry_validate(struct refs_walk *walk, const char *map, const struct lyd_node *entry)
{
	uint16_t sequence = yang_dnode_get_uint16(entry, "sequence");
	const struct lyd_node *child;
	int ret = NB_OK;

	LY_LIST_FOR (lyd_child(entry), child) {
		if (!strcmp(child->schema->name, "match-condition"))
			ret = clause_validate(walk, map, sequence, child, false);
		else if (!strcmp(child->schema->name, "set-action"))
			ret = clause_validate(walk, map, sequence, child, true);
		if (ret != NB_OK)
			return ret;
	}
	if (!yang_dnode_exists(entry, "call"))
		return NB_OK;
	return call_validate(walk, map, sequence, yang_dnode_get_string(entry, "call"));
}

/* The map node, on the call path of walk, and the maps it calls. */
static int map_validate(struct refs_walk *walk, const struct lyd_node *map)
{
	struct ly_set *done = &walk->done[walk->context];
	const struct lyd_node *entry;
	const char *name;
	int ret = NB_OK;

	if (ly_set_contains(done, map, NULL))
		return NB_OK;
	name = yang_dnode_get_string(map, "name");
	walk->path[walk->depth++] = name;
	LY_LIST_FOR (lyd_child(map), entry) {
		if (strcmp(entry->schema->name, "entry"))
			continue;
		ret = entry_validate(walk, name, entry);
		if (ret != NB_OK)
			break;
	}
	walk->depth--;
	/* every map below it is checked too: another path to it needs nothing more */
	if (ret == NB_OK)
		ly_set_add(done, map, true, NULL);
	return ret;
}

/* The bindings below root (NULL for none) and their maps. */
static int bindings_validate(struct refs_walk *walk, const struct lyd_node *root)
{
	const struct lyd_node *node, *map;
	enum routemap_context context;
	int ret = NB_OK;

	if (!root)
		return NB_OK;
	LYD_TREE_DFS_BEGIN (root, node) {
		if (bgp_model_policy_binding_is(node->schema)) {
			if (!bgp_model_policy_binding_context(node->schema, &context))
				context = ROUTEMAP_CTX_END;
			map = yang_dnode_getf(walk->tree, "/frr-route-map:lib/route-map[name='%s']",
					      lyd_get_value(node));
			if (map) {
				walk->context = context;
				walk->depth = 0;
				ret = map_validate(walk, map);
				if (ret != NB_OK)
					return ret;
			}
		}
		LYD_TREE_DFS_END(root, node);
	}
	return ret;
}

int bgp_model_policy_refs_validate(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	struct refs_walk walk = { .tree = tree, .errmsg = errmsg, .errmsg_len = errmsg_len };
	const struct lyd_node *l3vpn, *domain;
	size_t at;
	int ret;

	if (!tree)
		return NB_OK;
	ret = bindings_validate(&walk, bgp_model_top(tree));
	for (l3vpn = bgp_model_tenant_next(tree, NULL); ret == NB_OK && l3vpn;
	     l3vpn = bgp_model_tenant_next(tree, l3vpn)) {
		ret = bindings_validate(&walk, yang_dnode_get(l3vpn, "frr-bgp:bgp"));
		/* the IP-VRF of the tenant in each domain */
		LY_LIST_FOR (lyd_child(l3vpn), domain) {
			if (ret != NB_OK)
				break;
			if (!strcmp(domain->schema->name, "domain"))
				ret = bindings_validate(&walk, domain);
		}
	}
	for (at = 0; at < array_size(walk.done); at++)
		ly_set_erase(&walk.done[at], NULL);
	return ret;
}
