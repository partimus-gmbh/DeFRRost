// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-key-chain applied by lib, commit by commit: what lib's chains hold
 * after each commit and what their users hear of it. A chain made, a key
 * string changed, an algorithm changed, a key removed, a key added, two
 * chains changed in one commit, a chain renamed and a chain deleted: each
 * commit tells the users of each chain it changed once (keychain_updated),
 * and of each chain that went once (keychain_removed). The chain and key
 * objects a user holds stay while their chain and key do. A chain of
 * frr-key-chain is the same lib object as one of ietf-key-chain with the
 * same keys.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "keychain.h"
#include "lib_vty.h"
#include "linklist.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_key_chain_nb_info,
	&ietf_key_chain_info,
	&ietf_key_chain_deviation_info,
};

static int failed;
static unsigned int updated, removed;
static char last_updated[64], last_removed[64];

static int on_updated(const char *name)
{
	updated++;
	strlcpy(last_updated, name, sizeof(last_updated));
	return 0;
}

static int on_removed(const char *name)
{
	removed++;
	strlcpy(last_removed, name, sizeof(last_removed));
	return 0;
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* Commit json as the whole configuration, the hooks counted from zero. */
static void commit(const char *json)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	struct lyd_node *dnode = NULL;
	struct nb_config *candidate;
	char errmsg[BUFSIZ] = {};
	int ret;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("   libyang refuses %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	candidate = nb_config_new(dnode);
	updated = removed = 0;
	last_updated[0] = last_removed[0] = '\0';
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	if (ret != NB_OK && ret != NB_ERR_NO_CHANGES)
		printf("   refused: %s %s\n", nb_err_name(ret), errmsg);
	nb_config_free(candidate);
}

static unsigned int nkeys(const struct keychain *keychain)
{
	return keychain ? listcount(keychain->key) : 0;
}

#define CHAINS(chains) "{\"frr-key-chain:key-chains\": {\"key-chain\": [" chains "]}}"
#define KEY1(string)   "{\"id\": 1, \"algorithm\": \"md5\", \"key-string\": \"" string "\"}"
#define KEY2(algo)                                                                                \
	"{\"id\": 2, \"algorithm\": \"" algo "\", \"key-string\": \"b\", "                        \
	"\"send-lifetime\": {\"start\": \"2035-01-01T00:00:00Z\", "                               \
	"\"end-time\": \"2035-02-01T00:00:00Z\"}}"
#define KEY3                                                                                      \
	"{\"id\": 3, \"algorithm\": \"cleartext\", \"key-string\": \"c\", "                       \
	"\"accept-lifetime\": {\"start\": \"2035-01-01T00:00:00Z\", \"duration\": 60}}"

int main(int argc, char **argv)
{
	struct keychain *kc1, *kc;
	struct key *key1, *key;
	struct key same;
	char same_string[16] = "";

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	keychain_init();
	hook_register(keychain_updated, on_updated);
	hook_register(keychain_removed, on_removed);

	commit(CHAINS("{\"name\": \"kc1\", \"key\": [" KEY1("a") ", " KEY2("hmac-sha-256") "]}"));
	kc1 = keychain_lookup("kc1");
	key1 = kc1 ? key_lookup(kc1, 1) : NULL;
	key = kc1 ? key_lookup(kc1, 2) : NULL;
	check("a chain made: one update",
	      updated == 1 && removed == 0 && !strcmp(last_updated, "kc1"));
	check("a chain made: its keys, algorithms and strings",
	      nkeys(kc1) == 2 && key1 && key1->hash_algo == KEYCHAIN_ALGO_MD5 && key1->string &&
		      !strcmp(key1->string, "a") && key &&
		      key->hash_algo == KEYCHAIN_ALGO_HMAC_SHA256);
	check("a chain made: a key without lifetime always signs and verifies",
	      key1 && key1->send.start == 0 && key1->send.end == -1 && key1->accept.start == 0 &&
		      key1->accept.end == -1);
	check("a chain made: a send lifetime with an end time",
	      key && key->send.start == 2051222400 && key->send.end == 2053900800 &&
		      key->accept.start == 0 && key->accept.end == -1);

	commit(CHAINS("{\"name\": \"kc1\", \"key\": [" KEY1("x") ", " KEY2("hmac-sha-256") "]}"));
	check("a key string changed: one update, the same objects",
	      updated == 1 && removed == 0 && keychain_lookup("kc1") == kc1 &&
		      key_lookup(kc1, 1) == key1 && !strcmp(key1->string, "x"));

	commit(CHAINS("{\"name\": \"kc1\", \"key\": [" KEY1("x") ", " KEY2("md5") "]}"));
	key = key_lookup(kc1, 2);
	check("an algorithm changed: one update",
	      updated == 1 && removed == 0 && key && key->hash_algo == KEYCHAIN_ALGO_MD5);

	commit(CHAINS("{\"name\": \"kc1\", \"key\": [" KEY1("x") "]}"));
	check("a key removed: one update", updated == 1 && removed == 0 && nkeys(kc1) == 1 &&
						   !key_lookup(kc1, 2) &&
						   key_lookup(kc1, 1) == key1);

	commit(CHAINS("{\"name\": \"kc1\", \"key\": [" KEY1("x") ", " KEY3 "]}"));
	key = key_lookup(kc1, 3);
	check("a key added with a duration: one update, the duration's seconds",
	      updated == 1 && nkeys(kc1) == 2 && key && key->accept.start == 2051222400 &&
		      key->accept.end == 2051222400 + 59 && key->send.start == 0 &&
		      key->send.end == -1);

	commit(CHAINS("{\"name\": \"kc1\", \"description\": \"d\", \"key\": [" KEY1(
		"x") ", " KEY3 "]}, {\"name\": \"kc2\", \"key\": [" KEY1("y") "]}"));
	check("two chains changed in one commit: one update each",
	      updated == 2 && removed == 0 && kc1->desc && !strcmp(kc1->desc, "d") &&
		      nkeys(keychain_lookup("kc2")) == 1);

	commit(CHAINS("{\"name\": \"kc1\", \"description\": \"d\", \"key\": [" KEY1(
		"x") ", " KEY3 "]}, {\"name\": \"kc3\", \"key\": [" KEY1("y") "]}"));
	check("a chain renamed: the old one removed, the new one updated",
	      updated == 1 && removed == 1 && !strcmp(last_removed, "kc2") &&
		      !strcmp(last_updated, "kc3") && !keychain_lookup("kc2") &&
		      nkeys(keychain_lookup("kc3")) == 1);

	commit(CHAINS("{\"name\": \"kc3\", \"key\": [" KEY1("y") "]}"));
	check("a chain deleted: one removal, no update", updated == 0 && removed == 1 &&
								 !strcmp(last_removed, "kc1") &&
								 !keychain_lookup("kc1"));

	commit("{}");
	check("all chains deleted: one removal", removed == 1 && listcount(keychain_list) == 0);

	/* the same chain in ietf-key-chain, then in frr-key-chain */
	commit("{\"ietf-key-chain:key-chains\": {\"key-chain\": [{\"name\": \"same\", \"key\": [{"
	       "\"key-id\": \"1\", \"crypto-algorithm\": \"md5\", \"key-string\": {"
	       "\"keystring\": \"s\"}, \"lifetime\": {\"send-accept-lifetime\": {"
	       "\"start-date-time\": \"2035-01-01T00:00:00Z\", \"end-date-time\": \"2035-02-01T00:00:00Z\"}}}]}]}}");
	kc = keychain_lookup("same");
	key = kc ? key_lookup(kc, 1) : NULL;
	memset(&same, 0, sizeof(same));
	if (key) {
		same = *key;
		strlcpy(same_string, key->string ? key->string : "", sizeof(same_string));
	}
	commit("{}");
	commit(CHAINS(
		"{\"name\": \"same\", \"key\": [{"
		"\"id\": 1, \"algorithm\": \"md5\", \"key-string\": \"s\", \"send-lifetime\": {"
		"\"start\": \"2035-01-01T00:00:00Z\", \"end-time\": \"2035-02-01T00:00:00Z\"}, \"accept-lifetime\": {"
		"\"start\": \"2035-01-01T00:00:00Z\", \"end-time\": \"2035-02-01T00:00:00Z\"}}]}"));
	kc = keychain_lookup("same");
	key = kc ? key_lookup(kc, 1) : NULL;
	check("the same chain in either model: the same lib key",
	      same_string[0] && key && key->hash_algo == same.hash_algo &&
		      !strcmp(key->string, same_string) && key->send.start == same.send.start &&
		      key->send.end == same.send.end && key->accept.start == same.accept.start &&
		      key->accept.end == same.accept.end);
	commit("{}");

	printf("end.\n");

	keychain_terminate();
	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
