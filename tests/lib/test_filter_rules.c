// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The tree-only rules of frr-filter (lib/filter_rules.[ch]) on hand-made
 * trees, and the validation of a commit in lib/filter_nb.c that calls them:
 * - duplicates of an access-list entry, zebra and cisco style, ipv4,
 *   ipv6 and mac, found with the other entry's sequence, whatever the
 *   order the entries were made in; another action is no duplicate;
 * - an ipv6 cisco-style entry is not compared with the ipv4 list of its
 *   name (lib/filter_nb.c refused it when that list had an entry with the
 *   same action);
 * - the check of a whole tree counts what the validation refuses;
 * - the validation refuses a candidate with the finding of its list;
 * - it takes lists of thousands of entries in a time that grows with their
 *   size and not with its square;
 * - two entries that differ in a value only one of them has are no
 *   duplicates, and a list name with a quote is refused;
 * - a candidate whose lists cannot be noted for lack of memory is refused.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dlfcn.h>
#include <time.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "filter_rules.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,
};

static int failed;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

#define ACL(type, name) "/frr-filter:lib/access-list[type='" type "'][name='" name "']"
/* a name with an apostrophe, quoted the other way */
#define QUOTED_ACL "/frr-filter:lib/access-list[type='ipv4'][name=\"O'Brien\"]"

/* Set the leaf at list/entry[seq]/leaf in config, value NULL for an empty leaf. */
static void put(struct nb_config *config, const char *list, unsigned int seq, const char *leaf,
		const char *value)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath), "%s/entry[sequence='%u']/%s", list, seq, leaf);
	if (nb_candidate_edit_config_change(config, value ? NB_OP_MODIFY : NB_OP_CREATE, xpath,
					    value, false) != NB_CHANGE_OK)
		printf("   the edit of %s fails\n", xpath);
}

/* The last finding of a list, and how many there are. */
struct found {
	unsigned int count;
	uint32_t sequence;
	char finding[128];
};

static void note_finding(const struct lyd_node *entry, const char *finding, void *arg)
{
	struct found *found = arg;

	found->count++;
	found->sequence = yang_dnode_get_uint32(entry, "sequence");
	strlcpy(found->finding, finding, sizeof(found->finding));
}

/* The one finding of list: the entry sequence repeats the entry of. */
static bool one_repeat(const struct nb_config *config, const char *list, uint32_t sequence,
		       uint32_t of)
{
	struct found found = {};
	char want[128];

	snprintfrr(want, sizeof(want), "duplicated access list value: the entry of sequence %u",
		   of);
	filter_rules_check_list(yang_dnode_get(config->dnode, list), note_finding, &found);
	return found.count == 1 && found.sequence == sequence && !strcmp(found.finding, want);
}

static void acl_cases(void)
{
	struct nb_config *config = nb_config_new(NULL);
	bool zebra, cisco, v6;

	/* made from the highest sequence down: the order of the tree is not the order of edits */
	put(config, ACL("ipv4", "A"), 15, "action", "deny");
	put(config, ACL("ipv4", "A"), 15, "ipv4-prefix", "10.0.0.0/8");
	put(config, ACL("ipv4", "A"), 10, "action", "permit");
	put(config, ACL("ipv4", "A"), 10, "ipv4-prefix", "10.0.0.0/8");
	put(config, ACL("ipv4", "A"), 5, "action", "permit");
	put(config, ACL("ipv4", "A"), 5, "ipv4-prefix", "10.0.0.0/8");
	zebra = one_repeat(config, ACL("ipv4", "A"), 10, 5);

	put(config, ACL("ipv4", "C"), 20, "action", "permit");
	put(config, ACL("ipv4", "C"), 20, "network/address", "1.1.1.0");
	put(config, ACL("ipv4", "C"), 20, "network/mask", "0.0.0.255");
	put(config, ACL("ipv4", "C"), 20, "destination-any", NULL);
	put(config, ACL("ipv4", "C"), 10, "action", "permit");
	put(config, ACL("ipv4", "C"), 10, "host", "1.1.1.1");
	put(config, ACL("ipv4", "C"), 10, "destination-any", NULL);
	put(config, ACL("ipv4", "C"), 5, "action", "permit");
	put(config, ACL("ipv4", "C"), 5, "host", "1.1.1.1");
	put(config, ACL("ipv4", "C"), 5, "destination-any", NULL);
	cisco = one_repeat(config, ACL("ipv4", "C"), 10, 5);


	/* an ipv6 cisco-style entry beside an ipv4 list of its name */
	put(config, ACL("ipv6", "C"), 5, "action", "permit");
	put(config, ACL("ipv6", "C"), 5, "ipv6-host", "2001:db8::1");
	put(config, ACL("ipv6", "C"), 5, "ipv6-destination-any", NULL);
	put(config, ACL("ipv6", "C"), 10, "action", "permit");
	put(config, ACL("ipv6", "C"), 10, "ipv6-host", "2001:db8::2");
	put(config, ACL("ipv6", "C"), 10, "ipv6-destination-any", NULL);
	put(config, ACL("ipv6", "C"), 15, "action", "permit");
	put(config, ACL("ipv6", "C"), 15, "ipv6-host", "2001:db8::2");
	put(config, ACL("ipv6", "C"), 15, "ipv6-destination-any", NULL);
	v6 = one_repeat(config, ACL("ipv6", "C"), 15, 10);

	check("acl: a zebra-style duplicate is found, another action is none", zebra);
	check("acl: a cisco-style duplicate is found, other values are none", cisco);
	check("acl: an ipv6 cisco-style entry is compared with its own list only", v6);
	nb_config_free(config);
}

static void print_finding(const struct lyd_node *entry, const char *finding, void *arg)
{
	printf("   %s\n", finding);
}

static void tree_cases(void)
{
	struct nb_config *config = nb_config_new(NULL);
	unsigned int findings;

	/* one zebra pair, the second a finding, and a good one */
	put(config, ACL("ipv4", "A"), 5, "action", "permit");
	put(config, ACL("ipv4", "A"), 5, "ipv4-prefix", "10.0.0.0/8");
	put(config, ACL("ipv4", "A"), 10, "action", "permit");
	put(config, ACL("ipv4", "A"), 10, "ipv4-prefix", "10.0.0.0/8");
	put(config, ACL("ipv4", "A"), 15, "action", "permit");
	put(config, ACL("ipv4", "A"), 15, "any", NULL);
	findings = filter_rules_check(config->dnode, print_finding, NULL);
	check("tree: the check of a whole tree finds the duplicate, nothing else",
	      findings == 1 && filter_rules_check(running_config->dnode, NULL, NULL) == 0);
	nb_config_free(config);
}

/* the node that no set of this library has memory for, those of libyang do */
static const void *no_memory_for;

static bool from_libfrr(void *caller)
{
	Dl_info info;

	return dladdr(caller, &info) && info.dli_fname && strstr(info.dli_fname, "libfrr");
}

LY_ERR ly_set_add(struct ly_set *set, const void *object, ly_bool list, uint32_t *index_p)
{
	static LY_ERR (*real)(struct ly_set *, const void *, ly_bool, uint32_t *);

	if (!real)
		real = dlsym(RTLD_NEXT, "ly_set_add");
	if (object && object == no_memory_for && from_libfrr(__builtin_return_address(0)))
		return LY_EMEM;
	return real(set, object, list, index_p);
}

/* What the validation says of a candidate built by build. */
static int validate_built(void (*build)(struct nb_config *config), char *errmsg, size_t errmsg_len)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	struct nb_context context = { .client = NB_CLIENT_NONE };
	int ret;

	build(candidate);
	errmsg[0] = '\0';
	ret = nb_candidate_validate(&context, candidate, errmsg, errmsg_len);
	printf("   %d %s\n", ret, errmsg);
	nb_config_free(candidate);
	return ret;
}

static void build_acl_dup(struct nb_config *config)
{
	put(config, ACL("ipv4", "A"), 5, "action", "permit");
	put(config, ACL("ipv4", "A"), 5, "ipv4-prefix", "10.0.0.0/8");
	put(config, ACL("ipv4", "A"), 10, "action", "permit");
	put(config, ACL("ipv4", "A"), 10, "ipv4-prefix", "10.0.0.0/8");
}

static void build_v6_beside_v4(struct nb_config *config)
{
	put(config, ACL("ipv4", "X"), 5, "action", "permit");
	put(config, ACL("ipv4", "X"), 5, "host", "1.1.1.1");
	put(config, ACL("ipv4", "X"), 5, "destination-any", NULL);
	put(config, ACL("ipv6", "X"), 5, "action", "permit");
	put(config, ACL("ipv6", "X"), 5, "ipv6-host", "2001:db8::1");
	put(config, ACL("ipv6", "X"), 5, "ipv6-destination-any", NULL);
}

static void build_good(struct nb_config *config)
{
	put(config, ACL("ipv4", "A"), 5, "action", "permit");
	put(config, ACL("ipv4", "A"), 5, "ipv4-prefix", "10.0.0.0/8");
}

static void callback_cases(void)
{
	char errmsg[BUFSIZ];
	bool dup, v6, good;

	dup = validate_built(build_acl_dup, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION &&
	      strstr(errmsg, "duplicated access list value: the entry of sequence 5");
	v6 = validate_built(build_v6_beside_v4, errmsg, sizeof(errmsg)) == NB_OK;
	good = validate_built(build_good, errmsg, sizeof(errmsg)) == NB_OK;
	check("callbacks: a duplicate is refused with its text, a good tree taken", dup && good);
	check("callbacks: an ipv6 cisco-style entry beside the ipv4 list of its name is taken", v6);
}

static void build_no_memory(struct nb_config *config)
{
	build_good(config);
	no_memory_for = yang_dnode_get(config->dnode, ACL("ipv4", "A"));
}

static void memory_case(void)
{
	char errmsg[BUFSIZ];

	check("callbacks: a list that cannot be noted for lack of memory is refused",
	      validate_built(build_no_memory, errmsg, sizeof(errmsg)) != NB_OK && no_memory_for &&
		      strstr(errmsg, "memory"));
	no_memory_for = NULL;
}

/* An access list of thousands of entries. */
#define MANY 20000
/* the processor time their check may take on a slow host, in seconds */
#define MANY_LIMIT 10.0

static void long_list_case(void)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	struct nb_config *candidate;
	struct lyd_node *dnode = NULL;
	char errmsg[BUFSIZ] = "";
	double seconds;
	clock_t start;
	char *json;
	size_t size;
	FILE *out;
	int ret;

	out = open_memstream(&json, &size);
	assert(out);
	fputs("{\"frr-filter:lib\":{\"access-list\":[{\"type\":\"ipv4\",\"name\":\"L\",\"entry\":[",
	      out);
	for (unsigned int n = 0; n < MANY; n++)
		fprintf(out,
			"%s{\"sequence\":%u,\"action\":\"permit\",\"ipv4-prefix\":\"10.%u.%u.0/24\"}",
			n ? "," : "", n + 1, n / 256, n % 256);
	fputs("]}]}}", out);
	fclose(out);
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse: %s\n", ly_last_errmsg());
		exit(2);
	}
	free(json);
	candidate = nb_config_new(dnode);
	start = clock();
	ret = nb_candidate_validate(&context, candidate, errmsg, sizeof(errmsg));
	seconds = (double)(clock() - start) / CLOCKS_PER_SEC;
	printf("   %u entries: %d %s %.3f s\n", MANY, ret, errmsg, seconds);
	check("callbacks: a list of thousands of entries is taken in time",
	      ret == NB_OK && seconds < MANY_LIMIT);
	nb_config_free(candidate);
}

static void build_narrower(struct nb_config *config)
{
	put(config, ACL("ipv4", "W"), 5, "action", "permit");
	put(config, ACL("ipv4", "W"), 5, "host", "1.1.1.1");
	put(config, ACL("ipv4", "W"), 10, "action", "permit");
	put(config, ACL("ipv4", "W"), 10, "host", "1.1.1.1");
	put(config, ACL("ipv4", "W"), 10, "destination-host", "2.2.2.2");
}

static void build_quoted(struct nb_config *config)
{
	put(config, QUOTED_ACL, 5, "action", "permit");
	put(config, QUOTED_ACL, 5, "host", "1.1.1.1");
}

/* entries that differ in a value only one of them has, a name with a quote */
static void distinct_cases(void)
{
	char errmsg[BUFSIZ];

	check("callbacks: two entries that differ in a value one of them has are taken",
	      validate_built(build_narrower, errmsg, sizeof(errmsg)) == NB_OK);
	check("callbacks: an access-list whose name holds a quote is refused",
	      validate_built(build_quoted, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION &&
		      strstr(errmsg, "key name is O'Brien, a list key cannot hold a quote"));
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

	acl_cases();
	tree_cases();
	callback_cases();
	distinct_cases();
	memory_case();
	long_list_case();
	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
