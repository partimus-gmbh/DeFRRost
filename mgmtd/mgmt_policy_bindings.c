// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies that a configuration binds, see mgmt_policy_bindings.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "frrstr.h"
#include "jhash.h"
#include "memory.h"
#include "policy_number_set.h"
#include "policy_render.h"
#include "typesafe.h"

#include "bgpd/bgp_model.h"
#include "mgmtd/mgmt_memory.h"
#include "mgmtd/mgmt_policy_bindings.h"

DEFINE_MTYPE_STATIC(MGMTD, POLICY_CHAIN_SEEN, "Checked policy chain");

/*
 * The leaves that bind: the module, the name, a node above it (NULL: any) and
 * the place. The first row that fits is taken.
 */
static const struct {
	const char *module;
	const char *leaf;
	const char *below;
	enum policy_place place;
} rows[] = {
	{ "frr-bgp", "import-policy", "vpn-leaking", POLICY_PLACE_LEAK_IMPORT },
	{ "frr-bgp", "export-policy", "vpn-leaking", POLICY_PLACE_LEAK_EXPORT },
	{ "frr-bgp", "import-policy", NULL, POLICY_PLACE_IMPORT },
	{ "frr-bgp", "export-policy", NULL, POLICY_PLACE_EXPORT },
	{ "frr-bgp", "unsuppress-policy", NULL, POLICY_PLACE_UNSUPPRESS },
	{ "frr-bgp", "allow-own-as-policy", NULL, POLICY_PLACE_ALLOW_OWN_AS },
	{ "frr-bgp", "advertise-policy", NULL, POLICY_PLACE_ADVERTISE },
	{ "frr-bgp", "condition-policy", NULL, POLICY_PLACE_CONDITION },
	{ "frr-bgp", "rib-policy", NULL, POLICY_PLACE_RIB },
	{ "frr-bgp", "suppress-policy", NULL, POLICY_PLACE_SUPPRESS },
	{ "frr-bgp", "policy", "default-originate", POLICY_PLACE_DEFAULT_ORIGINATE },
	{ "frr-bgp", "policy", "rd-as2", POLICY_PLACE_VPN_STATIC },
	{ "frr-bgp", "policy", "rd-ipv4", POLICY_PLACE_VPN_STATIC },
	{ "frr-bgp", "policy", "rd-as4", POLICY_PLACE_VPN_STATIC },
	{ "frr-bgp", "policy", "network", POLICY_PLACE_NETWORK },
	{ "frr-bgp", "policy", "aggregate", POLICY_PLACE_AGGREGATE },
	{ "frr-bgp", "policy", "redistribute", POLICY_PLACE_REDISTRIBUTE },
	{ "frr-bgp", "policy", "redistribute-ospf-instance", POLICY_PLACE_REDISTRIBUTE },
	{ "frr-bgp", "policy", "redistribute-table", POLICY_PLACE_REDISTRIBUTE },
	{ "frr-bgp", "policy", "redistribute-table-direct", POLICY_PLACE_REDISTRIBUTE },
	{ "frr-bgp", "policy", "srv6-sid-export", POLICY_PLACE_SRV6_SID },
	{ "frr-services", "export-policy", "ip-prefix-routes", POLICY_PLACE_TENANT_EXPORT },
	{ "frr-router", "all-protocols", "install-filter", POLICY_PLACE_INSTALL_FILTER },
	{ "frr-router", "policy", "install-filter", POLICY_PLACE_INSTALL_FILTER },
	{ "frr-router", "all-protocols", "next-hop-tracking", POLICY_PLACE_NEXT_HOP_FILTER },
	{ "frr-router", "policy", "next-hop-tracking", POLICY_PLACE_NEXT_HOP_FILTER },
	{ "frr-router", "policy", "kernel-table-import", POLICY_PLACE_KERNEL_IMPORT },
	{ "frr-isisd", "policy", NULL, POLICY_PLACE_ISIS_REDISTRIBUTE },
};

/* The bindings of a neighbor below its address family. */
static const char *const neighbor_leaves[] = {
	"import-policy",
	"export-policy",
	"unsuppress-policy",
	"allow-own-as-policy",
	"conditional-advertisement/advertise-policy",
	"conditional-advertisement/condition-policy",
	"default-originate/policy",
};

static bool is_below(const struct lysc_node *snode, const char *name)
{
	while ((snode = lysc_data_parent(snode)))
		if (strmatch(snode->name, name))
			return true;
	return false;
}

/* The row of snode, -1 for a node that binds nothing. */
static int row_of(const struct lysc_node *snode)
{
	if (!snode || !CHECK_FLAG(snode->nodetype, LYS_LEAF | LYS_LEAFLIST))
		return -1;
	for (size_t at = 0; at < array_size(rows); at++)
		if (strmatch(snode->name, rows[at].leaf) &&
		    strmatch(snode->module->name, rows[at].module) &&
		    (!rows[at].below || is_below(snode, rows[at].below)))
			return at;
	return -1;
}

bool mgmt_policy_is_binding(const struct lysc_node *snode)
{
	return row_of(snode) >= 0;
}

static bool family_by_name(const char *name, enum policy_family *family)
{
	for (*family = 0; *family < POLICY_FAMILY_END; (*family)++)
		if (strmatch(policy_family_name(*family), name))
			return true;
	return false;
}

/* The family of the binding snode, by the next node above it that has one. */
static bool family_of(const struct lysc_node *snode, enum policy_family *family)
{
	const struct lysc_node *parent;

	for (snode = lysc_data_parent(snode); snode; snode = parent) {
		parent = lysc_data_parent(snode);
		if (parent && strmatch(parent->name, "address-family"))
			return family_by_name(snode->name, family);
		if (strmatch(snode->name, "ipv4") || strmatch(snode->name, "ipv4-filter") ||
		    strmatch(snode->name, "kernel-table-import")) {
			*family = POLICY_FAMILY_IPV4_UNICAST;
			return true;
		}
		if (strmatch(snode->name, "ipv6") || strmatch(snode->name, "ipv6-filter")) {
			*family = POLICY_FAMILY_IPV6_UNICAST;
			return true;
		}
	}
	return false;
}

bool mgmt_policy_site_of(const struct lysc_node *snode, struct policy_binding *binding)
{
	int row = row_of(snode);

	if (row < 0)
		return false;
	*binding = (struct policy_binding){ .place = rows[row].place, .name = snode->name };
	return family_of(snode, &binding->family) &&
	       policy_place_has_family(binding->place, binding->family);
}

bool mgmt_policy_binding_of(const struct lyd_node *node, struct policy_binding *binding,
			    const char **why)
{
	const char *rib;

	if (!mgmt_policy_site_of(node->schema, binding)) {
		*why = "A policy is not asked about the routes of this address family.";
		return false;
	}
	if (binding->place == POLICY_PLACE_KERNEL_IMPORT) {
		/* the multicast RIB of a family takes the same routes of the kernel */
		rib = yang_dnode_get_string(node, "../afi-safi");
		if (strmatch(rib, "ipv6-unicast") || strmatch(rib, "ipv6-multicast"))
			binding->family = POLICY_FAMILY_IPV6_UNICAST;
	}
	return true;
}

/* A chain that was found right, for what decides that: its names and how it is bound. */
PREDECL_HASH(seen_chains);
struct seen_chain {
	struct seen_chains_item item;
	char *key;
};

static int seen_cmp(const struct seen_chain *a, const struct seen_chain *b)
{
	return strcmp(a->key, b->key);
}

static uint32_t seen_hash(const struct seen_chain *seen)
{
	return jhash(seen->key, strlen(seen->key), 0x706f6c69);
}

DECLARE_HASH(seen_chains, struct seen_chain, item, seen_cmp, seen_hash);

struct walk {
	const struct lyd_node *tree;
	struct seen_chains_head seen;
	char *errmsg;
	size_t errmsg_len;
};

/* The path of the leaf-list of node, without the one name that node is. */
static void binding_path(const struct lyd_node *node, char *path, size_t len)
{
	if (!lyd_path(lyd_parent(node), LYD_PATH_STD, path, len))
		path[0] = '\0';
	strlcat(path, "/", len);
	strlcat(path, LYD_NAME(node), len);
}

/* A name that a daemon with a file of its own can define, or nobody does yet. */
static bool may_miss(const struct lysc_node *snode)
{
	const struct lysc_type *type = snode->nodetype == LYS_LEAFLIST
					       ? ((const struct lysc_node_leaflist *)snode)->type
					       : ((const struct lysc_node_leaf *)snode)->type;

	return type->basetype == LY_TYPE_LEAFREF &&
	       !((const struct lysc_type_leafref *)type)->require_instance;
}

/* The AS of the instance that node stands in, 0 for none. */
static uint32_t instance_as_of(const struct lyd_node *node)
{
	for (; node && lyd_parent(node); node = lyd_parent(node))
		if (strmatch(LYD_NAME(node), "bgp") || strmatch(LYD_NAME(node), "view"))
			return bgp_model_instance_as(node);
	/* below the settings for every instance */
	return 0;
}

/*
 * An EVPN route is imported into a VRF by its own AS where that is not the AS of
 * the instance with the neighbor, and no setting of the neighbor is about it: a
 * list that names it is refused, whatever the action allows. binding is the one of
 * allow-own-as-policy in l2vpn-evpn, as the AS of its instance.
 */
static bool tenants_check(const struct walk *walk, const struct policy_binding *binding,
			  const char *const *chain, size_t count, uint32_t as)
{
	struct policy_own_as_list *lists, *named;
	const struct lyd_node *vrf, *node;
	struct policy_number_set *numbers;
	uint32_t vrf_as;
	bool ok = true;

	lists = policy_check_own_as_lists(walk->tree, binding, chain, count);
	darr_foreach_p (lists, named) {
		node = yang_dnode_getf(walk->tree, "/frr-policy:policy/as-number-list[name=%pSX]",
				       named->list);
		numbers = node ? policy_render_as_numbers(node) : NULL;
		for (vrf = bgp_model_tenant_next_bgp(walk->tree, NULL); vrf && ok;
		     vrf = bgp_model_tenant_next_bgp(walk->tree, vrf)) {
			vrf_as = bgp_model_instance_as(bgp_model_tenant_bgp(vrf));
			if (vrf_as == as || !policy_number_set_has(numbers, vrf_as))
				continue;
			snprintfrr(walk->errmsg, walk->errmsg_len,
				   "%s: AS %u is the AS of vrf \"%s\", and as-number-list \"%s\" of policy \"%s\" names it for l2vpn-evpn. Name the AS of the fabric alone, or leave out as-number-list: the action then holds for the AS of the fabric.",
				   binding->name, vrf_as, yang_dnode_get_string(vrf, "name"),
				   named->list, named->statement);
			ok = false;
		}
		policy_number_set_release(numbers);
		if (!ok)
			break;
	}
	darr_free(lists);
	return ok;
}

/* Check the chain whose first name is node. */
static bool chain_check(struct walk *walk, const struct lyd_node *node, bool external)
{
	struct seen_chain *seen, lookup = {};
	struct policy_binding binding;
	const struct lyd_node *item;
	char path[XPATH_MAXLEN];
	const char **chain = NULL;
	const char *why;
	uint32_t as = 0;
	bool tenants, ok;

	if (!mgmt_policy_binding_of(node, &binding, &why)) {
		binding_path(node, path, sizeof(path));
		snprintfrr(walk->errmsg, walk->errmsg_len, "%s: %s", path, why);
		return false;
	}
	tenants = binding.place == POLICY_PLACE_ALLOW_OWN_AS &&
		  binding.family == POLICY_FAMILY_EVPN;
	if (tenants)
		as = instance_as_of(node);
	darr_in_sprintf(lookup.key, "%d %d %d %u", binding.place, binding.family, external, as);
	for (item = node; item; item = item->next) {
		if (item->schema != node->schema)
			continue;
		if (may_miss(item->schema) &&
		    !yang_dnode_existsf(walk->tree,
					"/frr-policy:policy/policy-statement[name=%pSX]",
					lyd_get_value(item)))
			continue;
		*darr_append(chain) = lyd_get_value(item);
		/* a name has no space */
		darr_in_strcatf(lookup.key, " %s", lyd_get_value(item));
	}
	ok = seen_chains_find(&walk->seen, &lookup) != NULL;
	if (!ok) {
		binding_path(node, path, sizeof(path));
		binding.name = path;
		binding.external = external;
		ok = policy_check_chain(walk->tree, &binding, chain, darr_len(chain), walk->errmsg,
					walk->errmsg_len) &&
		     (!tenants || tenants_check(walk, &binding, chain, darr_len(chain), as));
		if (ok) {
			seen = XCALLOC(MTYPE_POLICY_CHAIN_SEEN, sizeof(*seen));
			seen->key = lookup.key;
			lookup.key = NULL;
			seen_chains_add(&walk->seen, seen);
		}
	}
	darr_free(lookup.key);
	darr_free(chain);
	return ok;
}

/* The first instance at path below node, by the names on the way. */
static const struct lyd_node *first_below(const struct lyd_node *node, const char *path)
{
	const struct lyd_node *child = NULL;
	size_t len;

	for (; node && *path; node = child) {
		len = strcspn(path, "/");
		LY_LIST_FOR (lyd_child(node), child)
			if (!strncmp(LYD_NAME(child), path, len) && !LYD_NAME(child)[len])
				break;
		path += len + (path[len] == '/');
	}
	return node;
}

/* The chains of one layer of a neighbor that it takes from there, for a neighbor outside. */
static bool layer_check(struct walk *walk, const struct bgp_model_layers *layers,
			const struct lyd_node *layer)
{
	const struct lyd_node *families, *family, *node;
	char path[XPATH_MAXLEN];

	families = layer ? yang_dnode_get(layer, "address-family") : NULL;
	if (!families)
		return true;
	LY_LIST_FOR (lyd_child(families), family) {
		for (size_t at = 0; at < array_size(neighbor_leaves); at++) {
			/* a layer binds little, so its binding is looked for first */
			node = first_below(family, neighbor_leaves[at]);
			if (!node)
				continue;
			snprintfrr(path, sizeof(path), "address-family/%s/%s", LYD_NAME(family),
				   neighbor_leaves[at]);
			if (bgp_model_resolve(layers, path, BGP_MODEL_ALONE, true) != layer)
				continue;
			if (!chain_check(walk, node, true))
				return false;
		}
	}
	return true;
}

static bool neighbor_check(struct walk *walk, const struct lyd_node *neighbor)
{
	struct bgp_model_layers layers;

	bgp_model_layers_of(neighbor, &layers);
	if (bgp_model_neighbor_session(neighbor, &layers) != BGP_MODEL_SESSION_EXTERNAL)
		return true;
	return layer_check(walk, &layers, layers.own) && layer_check(walk, &layers, layers.group);
}

static bool is_neighbor(const struct lyd_node *node)
{
	return node->schema && node->schema->nodetype == LYS_LIST &&
	       strmatch(node->schema->module->name, "frr-bgp") &&
	       (strmatch(LYD_NAME(node), "neighbor") ||
		strmatch(LYD_NAME(node), "interface-neighbor"));
}

/* node is a binding, and no name of the same chain stands in front of it. */
static bool starts_chain(const struct lyd_node *node)
{
	/* the first of all siblings has the last one as its prev */
	return mgmt_policy_is_binding(node->schema) &&
	       (!node->prev->next || node->prev->schema != node->schema);
}

bool mgmt_policy_bindings_check(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	struct walk walk = { .tree = tree, .errmsg = errmsg, .errmsg_len = errmsg_len };
	const struct lyd_node *root, *node;
	struct seen_chain *seen;
	bool ok = true;

	seen_chains_init(&walk.seen);
	LY_LIST_FOR (tree, root) {
		LYD_TREE_DFS_BEGIN (root, node) {
			if (starts_chain(node))
				ok = chain_check(&walk, node, false);
			else if (is_neighbor(node))
				ok = neighbor_check(&walk, node);
			if (!ok)
				break;
			LYD_TREE_DFS_END(root, node);
		}
		if (!ok)
			break;
	}
	while ((seen = seen_chains_pop(&walk.seen))) {
		darr_free(seen->key);
		XFREE(MTYPE_POLICY_CHAIN_SEEN, seen);
	}
	seen_chains_fini(&walk.seen);
	return ok;
}
