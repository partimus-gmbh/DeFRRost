// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one client of mgmtd of a daemon's process, see mgmt_be_daemon.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "lib_errors.h"
#include "lib/mgmt_backends.h"
#include "mgmt_be_client.h"
#include "mgmt_be_daemon.h"
#include "printfrr.h"
#include "yang.h"

struct client_root {
	const char *module;
	const char *xpath;
};

/*
 * The roots every client takes from mgmtd where its process loaded their
 * module, and its RPCs (python/mgmt_backends.py). Host and logging are in
 * every process (nb_init()), so is the profile of defaults
 * (defaults_nb.h): a daemon that outlives mgmtd takes the profile of the
 * new mgmtd, also when it is unset there.
 */
static const struct client_root client_config[] = { MGMT_CLIENT_CONFIG };
static const struct client_root client_rpc[] = { MGMT_CLIENT_RPC };

/* The description of a daemon with no paths of its own */
static const struct mgmt_be_client_cbs no_own_paths = {
	.config_first = true,
	/* the daemon's own modules are not in mgmtd's schema */
	.no_notifications = true,
};

static struct mgmt_be_client *daemon_client;
/* the client's RPC paths when the library adds some, it keeps no copy */
static const char **daemon_rpcs;

static bool config_xpath_has(const char **xpaths, const char *xpath)
{
	const char **have;

	darr_foreach_p (xpaths, have)
		if (!strcmp(*have, xpath))
			return true;
	return false;
}

/* Append those of add that xpaths does not hold yet. */
static void xpaths_add(const char ***xpaths, const char *const *add, uint nadd)
{
	for (uint i = 0; i < nadd; i++)
		if (!config_xpath_has(*xpaths, add[i]))
			darr_push(*xpaths, add[i]);
}

/* Append the roots of the table whose module the process loaded. */
static void roots_add(const char ***xpaths, const struct client_root *roots, uint nroots)
{
	for (uint i = 0; i < nroots; i++)
		if (yang_module_find(roots[i].module))
			darr_push(*xpaths, roots[i].xpath);
}

/*
 * Whether mgmtd sends target with roots: it is one of them or below one,
 * or it is a key of a list above one. mgmtd sends the entries above a
 * path with their keys, it sends no other node beside the path.
 */
static bool roots_hold(const struct lysc_node *const *roots, uint nroots,
		       const struct lysc_node *target)
{
	for (const struct lysc_node *node = target; node; node = node->parent)
		for (uint i = 0; i < nroots; i++)
			if (roots[i] == node)
				return true;
	if (!lysc_is_key(target))
		return false;
	for (uint i = 0; i < nroots; i++)
		for (const struct lysc_node *node = roots[i]->parent; node; node = node->parent)
			if (node == target->parent)
				return true;
	return false;
}

/* Whether the type of a leaf or leaf-list requires the instance it refers to. */
static bool type_requires_instance(const struct lysc_type *type)
{
	const struct lysc_type_union *uni;

	if (type->basetype == LY_TYPE_LEAFREF)
		return ((const struct lysc_type_leafref *)type)->require_instance;
	if (type->basetype != LY_TYPE_UNION)
		return false;
	uni = (const struct lysc_type_union *)type;
	for (LYA_COUNT_T i = 0; i < LYA_COUNT(uni->types); i++)
		if (type_requires_instance(uni->types[i]))
			return true;
	return false;
}

/* The targets of from outside roots, each told to missing. Returns their number. */
static uint lref_unreached(const struct lysc_node *const *roots, uint nroots,
			   const struct lysc_node *from, mgmt_be_unreached_cb missing, void *arg)
{
	struct ly_set *targets = NULL;
	char from_path[XPATH_MAXLEN], target_path[XPATH_MAXLEN];
	uint count = 0;

	if (!type_requires_instance(((const struct lysc_node_leaf *)from)->type))
		return 0;
	if (lysc_node_lref_targets(from, &targets) != LY_SUCCESS)
		return 0;
	for (uint32_t i = 0; i < targets->count; i++) {
		if (roots_hold(roots, nroots, targets->snodes[i]))
			continue;
		count++;
		lysc_path(from, LYSC_PATH_DATA, from_path, sizeof(from_path));
		lysc_path(targets->snodes[i], LYSC_PATH_DATA, target_path, sizeof(target_path));
		missing(from_path, target_path, arg);
	}
	ly_set_free(targets, NULL);
	return count;
}

/*
 * Whether mgmtd sends what a must or a when reads: a node it sends with
 * roots, or a list or container above one of them, whose entries come
 * with it.
 */
static bool roots_hold_atom(const struct lysc_node *const *roots, uint nroots,
			    const struct lysc_node *atom)
{
	if (roots_hold(roots, nroots, atom))
		return true;
	for (uint i = 0; i < nroots; i++)
		for (const struct lysc_node *node = roots[i]->parent; node; node = node->parent)
			if (node == atom)
				return true;
	return false;
}

/* The configuration nodes expr reads outside roots, each told to missing. */
static uint expr_unreached(const struct lysc_node *const *roots, uint nroots,
			   const struct lysc_node *from, const struct lysc_node *ctx_node,
			   const struct lyxp_expr *expr, const struct lysc_prefix *prefixes,
			   mgmt_be_unreached_cb missing, void *arg)
{
	struct ly_set *atoms = NULL;
	char from_path[XPATH_MAXLEN], atom_path[XPATH_MAXLEN];
	uint count = 0;

	/* What it reads is not known: it cannot be shown to be sent. */
	if (lys_find_expr_atoms(ctx_node, from->module, expr, prefixes, LYS_FIND_XP_SCHEMA,
				&atoms) != LY_SUCCESS) {
		lysc_path(from, LYSC_PATH_DATA, from_path, sizeof(from_path));
		missing(from_path, "the nodes of an expression libyang cannot resolve", arg);
		return 1;
	}
	for (uint32_t i = 0; i < atoms->count; i++) {
		const struct lysc_node *atom = atoms->snodes[i];

		if (CHECK_FLAG(atom->flags, LYS_CONFIG_R) || roots_hold_atom(roots, nroots, atom))
			continue;
		count++;
		lysc_path(from, LYSC_PATH_DATA, from_path, sizeof(from_path));
		lysc_path(atom, LYSC_PATH_DATA, atom_path, sizeof(atom_path));
		missing(from_path, atom_path, arg);
	}
	ly_set_free(atoms, NULL);
	return count;
}

/* What the musts and whens of node read outside roots. */
static uint exprs_unreached(const struct lysc_node *const *roots, uint nroots,
			    const struct lysc_node *node, mgmt_be_unreached_cb missing, void *arg)
{
	const struct lysc_must *musts = lysc_node_musts(node);
	struct lysc_when **whens = lysc_node_when(node);
	uint count = 0;

	for (LYA_COUNT_T i = 0; i < LYA_COUNT(musts); i++)
		count += expr_unreached(roots, nroots, node, node, musts[i].cond,
					musts[i].prefixes, missing, arg);
	for (LYA_COUNT_T i = 0; i < LYA_COUNT(whens); i++)
		count += expr_unreached(roots, nroots, node, whens[i]->context, whens[i]->cond,
					whens[i]->prefixes, missing, arg);
	return count;
}

/* Whether node is a root or below one: the walk of that root's subtree visits it. */
static bool roots_walk(const struct lysc_node *const *roots, uint nroots,
		       const struct lysc_node *node)
{
	for (; node; node = node->parent)
		for (uint i = 0; i < nroots; i++)
			if (roots[i] == node)
				return true;
	return false;
}

/*
 * What the nodes above a root read outside roots: mgmtd sends the entries
 * above it with their keys, and the process validates them, their musts
 * and whens, and the references of their keys. Each such node once, when
 * no root's walk visits it.
 */
static uint above_unreached(const struct lysc_node *const *roots, uint nroots,
			    const struct lysc_node *root, const struct lysc_node ***seen,
			    mgmt_be_unreached_cb missing, void *arg)
{
	const struct lysc_node *node, *key, **have;
	uint count = 0;
	bool known;

	for (node = root->parent; node; node = node->parent) {
		if (roots_walk(roots, nroots, node))
			break;
		known = false;
		darr_foreach_p (*seen, have)
			if (*have == node)
				known = true;
		if (known)
			break;
		darr_push(*seen, node);
		count += exprs_unreached(roots, nroots, node, missing, arg);
		if (node->nodetype != LYS_LIST)
			continue;
		for (key = lysc_node_child(node); key && lysc_is_key(key); key = key->next) {
			count += exprs_unreached(roots, nroots, key, missing, arg);
			count += lref_unreached(roots, nroots, key, missing, arg);
		}
	}
	return count;
}

uint mgmt_be_roots_unreached(const char *const *xpaths, uint nxpaths, mgmt_be_unreached_cb missing,
			     void *arg)
{
	const struct lysc_node **roots = NULL, **seen = NULL;
	struct lysc_node *root, *node;
	uint count = 0;

	for (uint i = 0; i < nxpaths; i++) {
		root = yang_find_snode(ly_native_ctx, xpaths[i], 0);
		if (root)
			darr_push(roots, root);
	}
	for (uint i = 0; i < darr_len(roots); i++) {
		root = (struct lysc_node *)roots[i];
		LYSC_TREE_DFS_BEGIN(root, node)
		{
			if (CHECK_FLAG(node->flags, LYS_CONFIG_R)) {
				LYSC_TREE_DFS_continue = 1;
			} else {
				count += exprs_unreached(roots, darr_len(roots), node, missing,
							 arg);
				if (CHECK_FLAG(node->nodetype, LYS_LEAF | LYS_LEAFLIST))
					count += lref_unreached(roots, darr_len(roots), node,
								missing, arg);
			}
			LYSC_TREE_DFS_END(root, node);
		}
		count += above_unreached(roots, darr_len(roots), root, &seen, missing, arg);
	}
	darr_free(seen);
	darr_free(roots);
	return count;
}

static void unreached_log(const char *from, const char *target, void *arg)
{
	flog_err(EC_LIB_DEVELOPMENT,
		 "%s: %s refers to %s, which is below no configuration path the process takes from mgmtd",
		 (const char *)arg, from, target);
}

struct mgmt_be_client *mgmt_be_daemon_client_create(struct event_loop *loop, const char *daemon,
						    unsigned short instance,
						    const struct mgmt_be_client_cbs *own)
{
	struct mgmt_be_client_cbs cbs = own ? *own : no_own_paths;
	/* the roots of the table whose module the process loaded, then own's */
	const char **xpaths = NULL;
	char name[64];

	if (daemon_client)
		return NULL;

	/*
	 * A process that applies no route-map does not load frr-route-map: it
	 * subscribes to the lists alone, as it could not hold a route-map. One
	 * that uses no key chain does not load frr-key-chain.
	 */
	roots_add(&xpaths, client_config, array_size(client_config));
	xpaths_add(&xpaths, cbs.config_xpaths, cbs.nconfig_xpaths);
	cbs.config_xpaths = xpaths;
	cbs.nconfig_xpaths = darr_len(xpaths);
	/*
	 * A reference that must find its target finds it in what mgmtd
	 * sends, else the process refuses every configuration that uses it.
	 */
	if (mgmt_be_roots_unreached(xpaths, darr_len(xpaths), unreached_log, (void *)daemon)) {
		flog_err(EC_LIB_DEVELOPMENT,
			 "%s: the configuration paths it takes from mgmtd are not closed under their references, musts and whens",
			 daemon);
		exit(1);
	}
	roots_add(&daemon_rpcs, client_rpc, array_size(client_rpc));
	xpaths_add(&daemon_rpcs, cbs.rpc_xpaths, cbs.nrpc_xpaths);
	cbs.rpc_xpaths = daemon_rpcs;
	cbs.nrpc_xpaths = darr_len(daemon_rpcs);
	/* vtysh sends the client's debug command to it (VTYSH_MGMT_CLIENT) */
	mgmt_be_client_lib_vty_init();

	if (instance)
		snprintfrr(name, sizeof(name), "%s-%u", daemon, instance);
	else
		snprintfrr(name, sizeof(name), "%s", daemon);
	/* the client keeps a copy of the config paths */
	daemon_client = mgmt_be_client_create(name, &cbs, 0, loop);
	darr_free(xpaths);
	return daemon_client;
}

void mgmt_be_daemon_client_destroy(void)
{
	if (!daemon_client)
		return;
	mgmt_be_client_destroy(daemon_client);
	daemon_client = NULL;
	darr_free(daemon_rpcs);
}
