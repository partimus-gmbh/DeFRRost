// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Community attribute unit tests.
 */
#include <zebra.h>

#include "vty.h"
#include "stream.h"
#include "privs.h"
#include "memory.h"
#include "filter.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_lcommunity.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;

/*
 * set_community_string() pre-computes the size of the cached com->str buffer.
 * A large set of numeric communities must not cause the rendered string to be
 * truncated, otherwise consumers that match against the string (e.g. expanded
 * community-lists, which run a regex over com->str) silently miss communities
 * that fall past the truncation point. A BGP peer could then hide a filtered
 * community (e.g. no-export) behind enough numerically-smaller padding
 * communities to evade a route-map match.
 */
static void test_large_community_not_truncated(void)
{
	const int npad = 800;
	struct community *com;
	char *input;
	size_t cap = (size_t)npad * 16 + 32;
	size_t off = 0;
	char *str;

	printf("large-community-not-truncated\n");

	input = XMALLOC(MTYPE_TMP, cap);

	/*
	 * 800 unique communities that each render as an 11-char token and sort
	 * numerically before no-export (0xFFFFFF01). 800 * 12 bytes well
	 * exceeds the historic BUFSIZ (8192) cap.
	 */
	for (int i = 0; i < npad; i++)
		off += snprintf(input + off, cap - off, "65534:%u ",
				(unsigned int)(10000 + i));

	/* The community an operator would filter on - sorts last. */
	snprintf(input + off, cap - off, "no-export");

	com = community_str2com(input);
	assert(com);

	str = community_str(com, false);

	printf("rendered string length: %zu (%d communities)\n", strlen(str),
	       com->size);

	if (strstr(str, "no-export") != NULL) {
		printf("OK\n");
	} else {
		printf("failed: no-export was truncated from the community string\n");
		failed++;
	}

	community_free(&com);
	XFREE(MTYPE_TMP, input);
}

/*
 * Whether name is the text the attribute of one community or one large
 * community spells it with: what `match alias` compares an alias name with
 * where that value has no alias (route_match_alias()).
 */
static bool spelled_by_one_community(const char *name)
{
	struct community *com = community_str2com(name);
	struct lcommunity *lcom;
	bool spelled = false;

	if (com) {
		spelled = com->size == 1 && !strcmp(community_str(com, false), name);
		community_free(&com);
	}
	if (spelled)
		return true;
	lcom = lcommunity_str2com(name);
	if (lcom) {
		spelled = lcom->size == 1 && !strcmp(lcommunity_str(lcom, false), name);
		lcommunity_free(&lcom);
	}
	return spelled;
}

/*
 * The names community_alias_name_reads_as_community() refuses are exactly
 * the texts a community or large community spells itself with: each name
 * has the answer the table gives, and the answer is the one of the
 * attribute's own texts.
 */
static void test_alias_name_rule(void)
{
	static const struct {
		const char *name;
		bool reads;
	} cases[] = {
		{ "1:12", true },
		{ "0:0", true },
		{ "65535:65535", true },
		{ "65001:1:1", true },
		{ "0:0:0", true },
		{ "4294967295:4294967295:4294967295", true },
		{ "no-export", true },
		{ "local-AS", true },
		{ "graceful-shutdown", true },
		{ "blackhole", true },
		/* well-known: the attribute spells them by their keyword */
		{ "65535:65281", false },
		{ "65535:666", false },
		{ "65535:0", false },
		/* no "%u" */
		{ "01:12", false },
		{ "1:012", false },
		{ "+1:12", false },
		{ " 1:12", false },
		{ "1:12 ", false },
		{ ":12", false },
		{ "1:", false },
		{ "1::2", false },
		/* out of range */
		{ "65536:1", false },
		{ "1:65536", false },
		{ "4294967296:1:1", false },
		{ "99999999999:1:1", false },
		/* no community at all */
		{ "1:2:3:4", false },
		{ "12", false },
		{ "", false },
		{ "A1:12", false },
		{ "internet", false },
		{ "NO-EXPORT", false },
		{ "no-export2", false },
	};
	bool reads, spelled;
	int errors = 0;

	printf("alias-name-rule\n");

	for (size_t i = 0; i < array_size(cases); i++) {
		reads = community_alias_name_reads_as_community(cases[i].name);
		spelled = spelled_by_one_community(cases[i].name);
		if (reads != cases[i].reads || spelled != cases[i].reads) {
			printf("failed: '%s' reads as a community: %d, spelled by one: %d, due: %d\n",
			       cases[i].name, reads, spelled, cases[i].reads);
			errors++;
		}
	}

	if (errors)
		failed++;
	else
		printf("OK\n");
}

/* A large community is three numbers of digits alone: any other text is refused. */
static void test_large_community_text(void)
{
	static const struct {
		const char *text;
		bool taken;
	} cases[] = {
		{ "1:2:3", true },
		{ "0:0:0", true },
		{ "4294967295:4294967295:4294967295", true },
		{ "1:2:3 4:5:6", true },
		{ "+1:2:3", false },
		{ "1:+2:3", false },
		{ "1:2:+3", false },
		{ "4:5:6 +1:2:3", false },
		{ "-1:2:3", false },
		{ "1:\t2:3", false },
		{ "1:2:3x", false },
		{ "x:2:3", false },
		{ "1::3", false },
		{ "1:2", false },
		{ "1:2:3:4", false },
		{ "4294967296:2:3", false },
		{ "", false },
	};
	struct lcommunity *lcom;
	int errors = 0;

	printf("large-community-text\n");
	fflush(stdout);

	for (size_t i = 0; i < array_size(cases); i++) {
		lcom = lcommunity_str2com(cases[i].text);
		if (!lcom != !cases[i].taken) {
			printf("failed: '%s' is taken: %d\n", cases[i].text, !!lcom);
			errors++;
		}
		if (lcom)
			lcommunity_free(&lcom);
	}

	if (errors)
		failed++;
	else
		printf("OK\n");
}

int main(void)
{
	test_large_community_not_truncated();
	test_alias_name_rule();
	test_large_community_text();

	printf("failures: %d\n", failed);
	return failed;
}
