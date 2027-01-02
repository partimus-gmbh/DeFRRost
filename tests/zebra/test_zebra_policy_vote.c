// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra refuses of the source addresses that policies give, in commits of
 * a process that has the policies as zebra has them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frrevent.h"

#include "zebra/zebra_policy_clauses.h"
#include "zebra/zebra_policy_vote.h"

#include "tests/lib/policy_render_test.h"

DEFINE_MGROUP(ZEBRA, "zebra");

static struct event_loop *master;
static int failed;

#define ALLOW(value) "\"frr-system:system\": {\"allow-reserved-ranges\": " value "}, "
#define POLICIES(list)                                                                            \
	"\"frr-policy:policy\": {\"policy-statement\": [{\"name\": \"FIRST\", \"entry\": ["       \
	"{\"name\": \"a\", \"action\": {\"type\": \"reject\"}}]}, " list "]}"
/* the second entry of the second policy gives the address */
#define ENTRY(address)                                                                                 \
	POLICIES("{\"name\": \"SOURCE\", \"entry\": ["                                                 \
		 "{\"name\": \"a\", \"action\": {\"type\": \"next-entry\"}}, "                         \
		 "{\"name\": \"b\", \"action\": {\"type\": \"accept\", \"source-address\": \"" address \
		 "\"}}]}")
#define DEFAULT(address)                                                                          \
	POLICIES("{\"name\": \"SOURCE\", \"default-action\": {\"type\": \"accept\", "             \
		 "\"source-address\": \"" address "\"}}")

/* The answer to the whole configuration json: empty for a commit that is taken. */
static void answer(const char *name, bool snapshot, const char *json, const char *want)
{
	struct nb_context context = { .client = NB_CLIENT_NONE, .snapshot = snapshot };
	struct nb_config *candidate = nb_config_new(NULL);
	char errmsg[BUFSIZ] = "";
	int ret;

	lyd_free_all(candidate->dnode);
	candidate->dnode = NULL;
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &candidate->dnode)) {
		printf("   %s\n", ly_last_errmsg());
		failed = 1;
	}
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	nb_config_free(candidate);
	if (ret == NB_OK || ret == NB_ERR_NO_CHANGES)
		errmsg[0] = '\0';
	printf("%s: %s\n", name, strmatch(errmsg, want) ? "OK" : "failed");
	if (strmatch(errmsg, want))
		return;
	printf("   said: %s\n   due: %s\n", errmsg, want);
	failed = 1;
}

#define REFUSED(where, address)                                                                   \
	"policy \"SOURCE\", " where ": no packet can have the source address " address            \
	". Give another one, or set system allow-reserved-ranges true."

int main(void)
{
	master = event_master_create("test zebra policy vote");
	render_begin(master, &zebra_policy_daemon, NULL);
	policy_module_start(&zebra_policy_daemon, zebra_policy_vote);

	answer("an address of a host in an entry is taken", false, "{" ENTRY("192.0.2.1") "}", "");
	answer("one of IPv6 too", false, "{" ENTRY("2001:db8::1") "}", "");
	answer("one of 240.0.0.0/4 too", false, "{" ENTRY("240.0.0.1") "}", "");
	answer("one of 127.0.0.0/8 is refused", false, "{" ENTRY("127.0.0.1") "}",
	       REFUSED("entry \"b\"", "127.0.0.1"));
	answer("one of 224.0.0.0/4 is refused", false, "{" ENTRY("239.1.1.1") "}",
	       REFUSED("entry \"b\"", "239.1.1.1"));
	answer("in the default action too", false, "{" DEFAULT("127.1.1.1") "}",
	       REFUSED("default-action", "127.1.1.1"));
	answer("with the setting false it is refused", false,
	       "{" ALLOW("false") ENTRY("127.0.0.1") "}", REFUSED("entry \"b\"", "127.0.0.1"));
	answer("with the setting true it is taken", false,
	       "{" ALLOW("true") ENTRY("127.0.0.1") "}", "");
	answer("and in the default action, of the other range", false,
	       "{" ALLOW("true") DEFAULT("239.1.1.1") "}", "");
	answer("the setting alone does not go while a policy needs it", false,
	       "{" DEFAULT("239.1.1.1") "}", REFUSED("default-action", "239.1.1.1"));
	answer("without the setting another one is refused again", false,
	       "{" DEFAULT("239.1.1.2") "}", REFUSED("default-action", "239.1.1.2"));
	answer("what is committed already is taken by a zebra that comes back", true,
	       "{" ENTRY("127.0.0.2") "}", "");
	answer("a source that an entry asks for is none that it gives", false,
	       "{" POLICIES("{\"name\": \"SOURCE\", \"entry\": [{\"name\": \"b\", \"from\": "
			    "{\"multicast\": {\"source-address\": \"127.0.0.1\"}}, "
			    "\"action\": {\"type\": \"accept\"}}]}") "}",
	       "");

	render_end();
	event_master_free(master);
	return failed;
}
