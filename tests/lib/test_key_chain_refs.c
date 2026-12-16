// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The key chains that frr-bfd and frr-isisd name, as mgmtd checks a commit
 * that holds them, on trees of the real modules:
 * - frr-bfd's authentication key-chain (profile, single hop, multi hop:
 *   S-BFD sessions take no authentication) names a chain of frr-key-chain
 *   that exists: a chain that does not exist is refused, and so is a
 *   chain of ietf-key-chain. A chain in use is not deleted, in one commit
 *   or across two. The chain and its user go together, a user moved to
 *   another chain lets the first go.
 * - frr-isisd's key-chain (area, domain, circuit) names a chain of
 *   frr-key-chain by its name alone: a chain that does not exist, or one
 *   in use deleted, is taken (isisd has no key to sign with then). It may
 *   be the name of a chain of ietf-key-chain.
 * - One model at a time holds beside both: frr-key-chain's and
 *   ietf-key-chain's chains are not held at once, and a change that moves
 *   the chains and their users to frr-key-chain in one commit is taken.
 *
 * A case runs as a commit runs: the candidate as libyang validates it,
 * then the rules of the modules (nb_candidate_validate_modules()) on the
 * changes from running to the candidate.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "keychain.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* frr-bfd and frr-isisd as mgmtd holds them: their trees, not their apply */
static const struct frr_yang_module_info bfd_info = {
	.name = "frr-bfd",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info isisd_info = {
	.name = "frr-isisd",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_key_chain_nb_info,
	&ietf_key_chain_cli_info,
	&ietf_key_chain_deviation_info,
	&bfd_info,
	&isisd_info,
};

static int failed;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/*
 * json as a validated tree into dnode. False where libyang refuses it, its
 * text in errmsg.
 */
static bool parsed(const char *json, struct lyd_node **dnode, char *errmsg, size_t size)
{
	*dnode = NULL;
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, dnode)) {
		const char *why = ly_errmsg(ly_native_ctx);

		snprintfrr(errmsg, size, "%s", why && *why ? why : ly_last_errmsg());
		lyd_free_all(*dnode);
		*dnode = NULL;
		return false;
	}
	return true;
}

/*
 * The commit from running to candidate: NB_OK where it is taken, else
 * NB_ERR_VALIDATION with the text in errmsg. A running tree libyang
 * refuses is NB_ERR: the case itself is wrong.
 */
static int commit_of(const char *running, const char *candidate, char *errmsg, size_t size)
{
	struct lyd_node *rdnode, *cdnode;
	struct nb_config *rconfig, *cconfig;
	struct nb_config_cbs changes;
	int ret;

	errmsg[0] = '\0';
	if (!parsed(running, &rdnode, errmsg, size))
		return NB_ERR;
	if (!parsed(candidate, &cdnode, errmsg, size)) {
		lyd_free_all(rdnode);
		return NB_ERR_VALIDATION;
	}
	rconfig = nb_config_new(rdnode);
	cconfig = nb_config_new(cdnode);
	RB_INIT(nb_config_cbs, &changes);
	nb_config_diff(rconfig, cconfig, &changes);
	ret = nb_candidate_validate_modules(NULL, cconfig, &changes, errmsg, size);
	nb_config_diff_del_changes(&changes);
	nb_config_free(rconfig);
	nb_config_free(cconfig);
	return ret;
}

/* The commit from running to candidate is taken. */
static void taken(const char *name, const char *running, const char *candidate)
{
	char errmsg[1024];
	int ret = commit_of(running, candidate, errmsg, sizeof(errmsg));

	if (ret != NB_OK)
		printf("got %d '%s' where the commit was to pass\n", ret, errmsg);
	check(name, ret == NB_OK);
}

/* The commit from running to candidate is refused with a text holding want. */
static void refused(const char *name, const char *running, const char *candidate, const char *want)
{
	char errmsg[1024];
	int ret = commit_of(running, candidate, errmsg, sizeof(errmsg));
	bool ok = ret == NB_ERR_VALIDATION && strstr(errmsg, want);

	if (ret != NB_ERR_VALIDATION)
		printf("got %d '%s' where a refusal was due\n", ret, errmsg);
	else if (!ok)
		printf("got '%s' without '%s'\n", errmsg, want);
	check(name, ok);
}

#define EMPTY "{}"

/* the chains of either model */
#define FRR_CHAIN(name)                                                                           \
	"{\"name\": \"" name "\", \"key\": [{\"id\": 1, \"algorithm\": \"cleartext\", "           \
	"\"key-string\": \"secret\"}]}"
#define FRR_CHAINS(chains) "\"frr-key-chain:key-chains\": {\"key-chain\": [" chains "]}"
#define IETF_CHAINS(name)                                                                         \
	"\"ietf-key-chain:key-chains\": {\"key-chain\": [{\"name\": \"" name "\", \"key\": "      \
	"[{\"key-id\": \"1\", \"crypto-algorithm\": \"ietf-key-chain:md5\", "                     \
	"\"key-string\": {\"keystring\": \"secret\"}}]}]}"

/* frr-bfd: each place of authentication key-chain */
#define AUTH(chain)	   "\"authentication\": {\"key-chain\": \"" chain "\"}"
#define BFD_PROFILE(chain) "\"frr-bfd:bfd\": {\"profile\": [{\"name\": \"P\", " AUTH(chain) "}]}"
#define L3VPN_BFD(body)                                                                           \
	"\"frr-services:services\": {\"l3vpn\": [{\"name\": \"default\", "                        \
	"\"frr-bfd:bfd\": {" body "}}]}"
#define BFD_SINGLE_HOP(chain)                                                                     \
	L3VPN_BFD("\"single-hop\": [{\"address\": \"192.0.2.2\", \"interface\": \"eth0\", " AUTH( \
		chain) "}]")
#define BFD_MULTI_HOP(chain)                                                                      \
	L3VPN_BFD("\"multi-hop\": [{\"address\": \"192.0.2.2\", "                                 \
		  "\"source-address\": \"192.0.2.1\", " AUTH(chain) "}]")

/* frr-isisd: each place of key-chain */
#define ISIS_AREA(chain)                                                                          \
	"\"frr-isisd:isis\": {\"instance\": [{\"area-tag\": \"1\", \"vrf\": \"default\", "        \
	"\"area-password\": {\"key-chain\": \"" chain "\"}}]}"
#define ISIS_DOMAIN(chain)                                                                        \
	"\"frr-isisd:isis\": {\"instance\": [{\"area-tag\": \"1\", \"vrf\": \"default\", "        \
	"\"domain-password\": {\"key-chain\": \"" chain "\"}}]}"
#define ISIS_CIRCUIT(chain)                                                                       \
	"\"frr-interface:lib\": {\"interface\": [{\"name\": \"eth0\", \"frr-isisd:isis\": "       \
	"{\"area-tag\": \"1\", \"password\": {\"key-chain\": \"" chain "\"}}}]}"

/* one place of a reference: its name and its tree naming a chain */
struct place {
	const char *name;
	const char *with_kc;	/* names KC */
	const char *with_other; /* names OTHER */
};

#define PLACE(name, macro) { name, macro("KC"), macro("OTHER") }

static const struct place bfd_places[] = {
	PLACE("frr-bfd profile", BFD_PROFILE),
	PLACE("frr-bfd single hop", BFD_SINGLE_HOP),
	PLACE("frr-bfd multi hop", BFD_MULTI_HOP),
};

static const struct place isis_places[] = {
	PLACE("frr-isisd area", ISIS_AREA),
	PLACE("frr-isisd domain", ISIS_DOMAIN),
	PLACE("frr-isisd circuit", ISIS_CIRCUIT),
};

#define MISSING "no target instance"
#define BOTH	"frr-key-chain and ietf-key-chain both hold key chains"

#define TREE_SIZE 4096

/* part appended to the members of the tree in out, its length len */
static size_t tree_add(char *out, size_t len, const char *part)
{
	if (!part)
		return len;
	return len + snprintfrr(out + len, TREE_SIZE - len, "%s%s", len > 1 ? ", " : "", part);
}

/* A tree of up to three parts, NULL ones left out. */
static char *tree(const char *a, const char *b, const char *c)
{
	char *out = XCALLOC(MTYPE_TMP, TREE_SIZE);
	size_t len = snprintfrr(out, TREE_SIZE, "{");

	len = tree_add(out, len, a);
	len = tree_add(out, len, b);
	len = tree_add(out, len, c);
	snprintfrr(out + len, TREE_SIZE - len, "}");
	return out;
}

/* The trees of the cases of one place. */
struct trees {
	char *kc;	   /* the chain KC alone */
	char *user;	   /* the user of KC alone */
	char *in_use;	   /* KC and its user */
	char *moved;	   /* KC, OTHER and a user of OTHER */
	char *moved_alone; /* OTHER and a user of OTHER */
	char *ietf;	   /* a classic chain KC alone */
	char *ietf_named;  /* a classic chain KC and the user of KC */
	char *ietf_and_kc; /* a classic and a chain of frr-key-chain KC, the user of KC */
};

static void trees_make(struct trees *t, const struct place *place)
{
	const char *kc = FRR_CHAINS(FRR_CHAIN("KC"));
	const char *other = FRR_CHAINS(FRR_CHAIN("OTHER"));

	t->kc = tree(kc, NULL, NULL);
	t->user = tree(place->with_kc, NULL, NULL);
	t->in_use = tree(kc, place->with_kc, NULL);
	t->moved = tree(FRR_CHAINS(FRR_CHAIN("KC") ", " FRR_CHAIN("OTHER")), place->with_other,
			NULL);
	t->moved_alone = tree(other, place->with_other, NULL);
	t->ietf = tree(IETF_CHAINS("KC"), NULL, NULL);
	t->ietf_named = tree(IETF_CHAINS("KC"), place->with_kc, NULL);
	t->ietf_and_kc = tree(IETF_CHAINS("KC"), kc, place->with_kc);
}

static void trees_free(struct trees *t)
{
	XFREE(MTYPE_TMP, t->kc);
	XFREE(MTYPE_TMP, t->user);
	XFREE(MTYPE_TMP, t->in_use);
	XFREE(MTYPE_TMP, t->moved);
	XFREE(MTYPE_TMP, t->moved_alone);
	XFREE(MTYPE_TMP, t->ietf);
	XFREE(MTYPE_TMP, t->ietf_named);
	XFREE(MTYPE_TMP, t->ietf_and_kc);
}

static void case_name(char *buf, size_t size, const struct place *place, const char *what)
{
	snprintfrr(buf, size, "%s: %s", place->name, what);
}

/* frr-bfd requires the chain: it exists in frr-key-chain whenever named */
static void bfd_cases(const struct place *place)
{
	struct trees t;
	char name[256];

	trees_make(&t, place);
	case_name(name, sizeof(name), place, "a chain of frr-key-chain that exists");
	taken(name, EMPTY, t.in_use);
	case_name(name, sizeof(name), place, "a chain that does not exist");
	refused(name, EMPTY, t.user, MISSING);
	case_name(name, sizeof(name), place, "a chain deleted as its user is added");
	refused(name, t.kc, t.user, MISSING);
	case_name(name, sizeof(name), place, "a chain in use deleted in a later commit");
	refused(name, t.in_use, t.user, MISSING);
	case_name(name, sizeof(name), place, "a chain deleted with its user");
	taken(name, t.in_use, EMPTY);
	case_name(name, sizeof(name), place, "a user moved to another chain, the first deleted");
	taken(name, t.in_use, t.moved_alone);
	case_name(name, sizeof(name), place, "the first chain deleted once the user moved");
	taken(name, t.moved, t.moved_alone);
	case_name(name, sizeof(name), place, "a chain of ietf-key-chain");
	refused(name, t.ietf, t.ietf_named, MISSING);
	case_name(name, sizeof(name), place, "a chain of each model");
	refused(name, t.ietf, t.ietf_and_kc, BOTH);
	case_name(name, sizeof(name), place,
		  "a classic chain and its user moved to frr-key-chain in one commit");
	taken(name, t.ietf, t.in_use);
	trees_free(&t);
}

/* frr-isisd names a chain: one that does not exist is taken */
static void isis_cases(const struct place *place)
{
	struct trees t;
	char name[256];

	trees_make(&t, place);
	case_name(name, sizeof(name), place, "a chain of frr-key-chain that exists");
	taken(name, EMPTY, t.in_use);
	case_name(name, sizeof(name), place, "a chain that does not exist");
	taken(name, EMPTY, t.user);
	case_name(name, sizeof(name), place, "a chain deleted as its user is added");
	taken(name, t.kc, t.user);
	case_name(name, sizeof(name), place, "a chain in use deleted in a later commit");
	taken(name, t.in_use, t.user);
	case_name(name, sizeof(name), place, "a chain of ietf-key-chain");
	taken(name, t.ietf, t.ietf_named);
	case_name(name, sizeof(name), place, "a chain of each model");
	refused(name, t.ietf_named, t.ietf_and_kc, BOTH);
	case_name(name, sizeof(name), place,
		  "a classic chain and its user moved to frr-key-chain in one commit");
	taken(name, t.ietf_named, t.in_use);
	trees_free(&t);
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	for (size_t i = 0; i < array_size(bfd_places); i++)
		bfd_cases(&bfd_places[i]);
	for (size_t i = 0; i < array_size(isis_places); i++)
		isis_cases(&isis_places[i]);

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
