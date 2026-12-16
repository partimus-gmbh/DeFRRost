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
	.ignore_cfg_cbs = true,
	.features = (const char **)key_chain_features,
	.validate_candidate = key_chain_validate_candidate,
	.validate_on = key_chain_validate_on,
	.nodes = { { .xpath = NULL } },
};
