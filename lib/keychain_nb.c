// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * February 22 2024, Christian Hopps <chopps@labn.net>
 *
 * Copyright (C) 2024 LabN Consulting, L.L.C.
 */
#include <zebra.h>
#include "lib_errors.h"
#include "northbound.h"
#include "keychain.h"
#include "keychain_time.h"

DEFINE_HOOK(keychain_updated, (const char *keychain_name), (keychain_name));

void keychain_updated_notify(const char *keychain_name)
{
	hook_call(keychain_updated, keychain_name);
}

/*
 * XPath: /frr-key-chain:key-chains/key-chain, the operational walk
 */
const void *key_chains_key_chain_get_next(struct nb_cb_get_next_args *args)
{
	const struct listnode *prev = args->list_entry;

	return prev ? prev->next : keychain_list->head;
}

int key_chains_key_chain_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct listnode *node = args->list_entry;
	const struct keychain *keychain = node->data;

	args->keys->num = 1;
	strlcpy(args->keys->key[0], keychain->name, sizeof(args->keys->key[0]));
	return NB_OK;
}

const void *key_chains_key_chain_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	const char *name = args->keys->key[0];
	struct keychain *keychain;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(keychain_list, node, keychain)) {
		if (strcmp(keychain->name, name) == 0)
			return node;
	}
	return NULL;
}

/*
 * XPath: /frr-key-chain:key-chains/key-chain/key
 */
const void *key_chains_key_chain_key_get_next(struct nb_cb_get_next_args *args)
{
	const struct listnode *kcnode = args->parent_list_entry;
	const struct keychain *keychain = kcnode->data;
	const struct listnode *prev = args->list_entry;

	return prev ? prev->next : keychain->key->head;
}

int key_chains_key_chain_key_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct listnode *node = args->list_entry;
	const struct key *key = node->data;

	args->keys->num = 1;
	snprintf(args->keys->key[0], sizeof(args->keys->key[0]), "%" PRIu32,
		 key->index);

	return NB_OK;
}

const void *key_chains_key_chain_key_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	const struct listnode *kcnode = args->parent_list_entry;
	const struct keychain *keychain = kcnode->data;
	struct listnode *node;
	struct key *key;
	uint32_t index;

	index = strtoul(args->keys->key[0], NULL, 0);
	for (ALL_LIST_ELEMENTS_RO(keychain->key, node, key))
		if (key->index == index)
			return node;
	return NULL;
}

/*
 * XPath: /frr-key-chain:key-chains/key-chain/key/send-active
 */
struct yang_data *
key_chains_key_chain_key_send_lifetime_active_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct listnode *node = args->list_entry;
	const struct key *key = node->data;

	return yang_data_new_bool(args->xpath, key_range_holds(&key->send, time(NULL)));
}

/*
 * XPath: /frr-key-chain:key-chains/key-chain/key/accept-active
 */
struct yang_data *
key_chains_key_chain_key_accept_lifetime_active_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct listnode *node = args->list_entry;
	const struct key *key = node->data;

	return yang_data_new_bool(args->xpath, key_range_holds(&key->accept, time(NULL)));
}
