// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-key-chain, the key chains of the MD-CLI.
 *
 * One model at a time: the key chains are frr-key-chain's or
 * ietf-key-chain's, a tree where both hold a chain is refused. The rule
 * runs for a change of frr-key-chain and, through validate_on, for a
 * change of ietf-key-chain alone. mgmtd runs it before any daemon sees the
 * change, with the check of the lifetimes, which the schema cannot make:
 * an end before its start.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "keychain.h"
#include "linklist.h"
#include "northbound.h"
#include "printfrr.h"
#include "yang.h"

#define KEY_CHAIN_TOP "/frr-key-chain:key-chains"

/* A lifetime of key whose end-time comes before its start: refused. */
static int key_lifetime_check(const struct lyd_node *key, const char *lifetime, char *errmsg,
			      size_t errmsg_len)
{
	const struct lyd_node *span = yang_dnode_get(key, lifetime);

	if (!span || !yang_dnode_exists(span, "start") || !yang_dnode_exists(span, "end-time"))
		return NB_OK;
	if (yang_dnode_get_date_and_time(span, "end-time") >=
	    yang_dnode_get_date_and_time(span, "start"))
		return NB_OK;
	snprintfrr(errmsg, errmsg_len, "The %s of key %u of key chain %s ends before it starts",
		   lifetime, yang_dnode_get_uint8(key, "id"),
		   yang_dnode_get_string(lyd_parent(key), "name"));
	return NB_ERR_VALIDATION;
}

static int key_chain_validate_candidate(const struct nb_config *candidate,
					const struct nb_config_cbs *changes, char *errmsg,
					size_t errmsg_len)
{
	const struct lyd_node *root = candidate->dnode;
	const struct lyd_node *chains = yang_dnode_get(root, KEY_CHAIN_TOP);
	const struct lyd_node *chain, *key;

	if (nb_one_model_check(yang_dnode_first_set(chains), "frr-key-chain",
			       yang_dnode_first_set(
				       yang_dnode_get(root, "/ietf-key-chain:key-chains")),
			       "ietf-key-chain", "key chains", errmsg, errmsg_len) != NB_OK)
		return NB_ERR_VALIDATION;

	LY_LIST_FOR (chains ? lyd_child(chains) : NULL, chain) {
		LY_LIST_FOR (lyd_child(chain), key) {
			if (strcmp(key->schema->name, "key"))
				continue;
			if (key_lifetime_check(key, "send-lifetime", errmsg, errmsg_len) != NB_OK ||
			    key_lifetime_check(key, "accept-lifetime", errmsg, errmsg_len) != NB_OK)
				return NB_ERR_VALIDATION;
		}
	}
	return NB_OK;
}

/* The algorithm of the schema's name: the names are lib's own. */
static enum keychain_hash_algo key_algorithm(const char *name)
{
	for (int algo = KEYCHAIN_ALGO_CLEARTEXT; algo < KEYCHAIN_ALGO_MAX; algo++)
		if (!strcmp(algo_info[algo].name, name))
			return algo;
	return KEYCHAIN_ALGO_NULL;
}

/*
 * The span of a lifetime container: an unset start has always started,
 * an unset end never comes, a duration of n seconds holds n seconds from
 * the start on.
 */
static void key_range_read(const struct lyd_node *key, const char *lifetime,
			   struct key_range *range)
{
	const struct lyd_node *span = yang_dnode_get(key, lifetime);

	range->start = 0;
	range->end = -1;
	if (!span)
		return;
	if (yang_dnode_exists(span, "start"))
		range->start = yang_dnode_get_date_and_time(span, "start");
	if (yang_dnode_exists(span, "end-time"))
		range->end = yang_dnode_get_date_and_time(span, "end-time");
	else if (yang_dnode_exists(span, "duration"))
		range->end = range->start + yang_dnode_get_uint32(span, "duration") - 1;
}

/* The key of lib as the tree's key says. */
static void key_read(struct key *key, const struct lyd_node *dnode)
{
	key->hash_algo = key_algorithm(yang_dnode_get_string(dnode, "algorithm"));
	XFREE(MTYPE_KEY, key->string);
	key->string = XSTRDUP(MTYPE_KEY, yang_dnode_get_string(dnode, "key-string"));
	key_range_read(dnode, "send-lifetime", &key->send);
	key_range_read(dnode, "accept-lifetime", &key->accept);
}

/*
 * XPath: /frr-key-chain:key-chains/key-chain
 *
 * A chain is one object: its keys, their algorithms, strings and
 * lifetimes are applied together, then its users hear of it once
 * (keychain_updated), so none of them sees a key with its string and
 * without its algorithm. A chain that goes is removed (keychain_removed),
 * a renamed one is another chain. lib's chain object stays for as long as
 * the chain does: users hold on to it.
 */
static void key_chain_apply_finish(struct nb_cb_apply_finish_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct keychain *keychain;
	const struct lyd_node *child;
	struct listnode *node, *nnode;
	struct key *key;

	if (args->deleted) {
		keychain = keychain_lookup(name);
		if (keychain)
			keychain_delete(keychain);
		return;
	}

	keychain = keychain_get(name);
	XFREE(MTYPE_KEYCHAIN_DESC, keychain->desc);
	if (yang_dnode_exists(args->dnode, "description"))
		keychain->desc = XSTRDUP(MTYPE_KEYCHAIN_DESC,
					 yang_dnode_get_string(args->dnode, "description"));
	for (ALL_LIST_ELEMENTS(keychain->key, node, nnode, key))
		if (!yang_dnode_existsf(args->dnode, "key[id='%u']", key->index))
			key_delete(keychain, key);
	LY_LIST_FOR (lyd_child(args->dnode), child) {
		if (strcmp(child->schema->name, "key"))
			continue;
		key_read(key_get(keychain, yang_dnode_get_uint8(child, "id")), child);
	}
	keychain->last_touch = time(NULL);
	keychain_updated_notify(keychain->name);
}

/* ietf-key-chain's tree: a change of it alone runs the rule */
static const char *const key_chain_validate_on[] = {
	"/ietf-key-chain:key-chains",
	NULL,
};

/* the algorithms beyond HMAC-SHA-256 need OpenSSL */
static const char *const key_chain_features[] = {
#ifdef CRYPTO_OPENSSL
	"openssl-algorithms",
#endif
	NULL,
};

const struct frr_yang_module_info frr_key_chain_nb_info = {
	.name = "frr-key-chain",
	.features = (const char **)key_chain_features,
	.validate_candidate = key_chain_validate_candidate,
	.validate_on = key_chain_validate_on,
	.nodes = {
		{
			.xpath = "/frr-key-chain:key-chains/key-chain",
			.cbs = {
				.flags = F_NB_CB_FINISH_OBJECT,
				.apply_finish = key_chain_apply_finish,
				.get_next = key_chains_key_chain_get_next,
				.get_keys = key_chains_key_chain_get_keys,
				.lookup_entry = key_chains_key_chain_lookup_entry,
			},
		},
		{
			.xpath = "/frr-key-chain:key-chains/key-chain/key",
			.cbs = {
				.get_next = key_chains_key_chain_key_get_next,
				.get_keys = key_chains_key_chain_key_get_keys,
				.lookup_entry = key_chains_key_chain_key_lookup_entry,
			},
		},
		{
			.xpath = "/frr-key-chain:key-chains/key-chain/key/send-active",
			.cbs.get_elem = key_chains_key_chain_key_send_lifetime_active_get_elem,
		},
		{
			.xpath = "/frr-key-chain:key-chains/key-chain/key/accept-active",
			.cbs.get_elem = key_chains_key_chain_key_accept_lifetime_active_get_elem,
		},
		{
			.xpath = NULL,
		},
	},
};

/*
 * frr-key-chain in a process that applies no chain and validates what
 * names one (bgpd: a BFD profile's chain): the same schema and rules,
 * no chain applied.
 */
const struct frr_yang_module_info frr_key_chain_validate_info = {
	.name = "frr-key-chain",
	.features = (const char **)key_chain_features,
	.ignore_cfg_cbs = true,
	.validate_candidate = key_chain_validate_candidate,
	.validate_on = key_chain_validate_on,
	.nodes = { { .xpath = NULL } },
};
