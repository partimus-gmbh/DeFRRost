// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which configuration file has a routing policy in the format before /policy
 * (lib/policy_file.h). With arguments: the answer for each file, for the test
 * beside this one, which has all stored files.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_file.h"
#include "printfrr.h"

#define SECTION "yang-config json\n"
#define OLD	"{\"frr-route-map:lib\": {\"route-map\": [{\"name\": \"A\"}]}}\n"
#define NEW	"{\"frr-policy:policy\": {\"policy-statement\": [{\"name\": \"A\"}]}}\n"
#define BGP(leaf)                                                                                 \
	"{\"frr-vrf:vrf\": [{\"name\": \"default\", \"frr-bgp:bgp\": {\"neighbor\": [{"           \
	"\"address\": \"192.0.2.1\",\n \"address-family\": {\"ipv4-unicast\": {" leaf             \
	"}}}]}}]}\n"
#define FILTER(family, value)                                                                     \
	"{\"frr-vrf:vrf\": [{\"frr-zebra:zebra\": {\"install-filter\": {\"" family                \
	"\": {\"all-protocols\": " value "}}}}]}\n"

#define L4(in)	 "{\"l1\": {\"l2\": [{\"l3\": " in "}]}}"
#define DEEP(in) "{\"a\": " L4(L4(L4(L4(L4(L4(L4(L4("{" in "}")))))))) "}\n"
#define LONG_LINE                                                                                 \
	"                                                                                "        \
	"                                                                                "        \
	"                                                                                x"

struct file_case {
	const char *what;
	const char *text;
	enum policy_file_answer answer;
	/* of the first old member */
	const char *name;
	unsigned int line;
};

static const struct file_case cases[] = {
	{ "no file", NULL, POLICY_FILE_NOT_THERE },
	{ "an empty file", "", POLICY_FILE_READ },
	{ "one line without its end", "hostname r1", POLICY_FILE_READ },
	{ "no section", "hostname r1\nrouter ospf\n redistribute static route-map A\n",
	  POLICY_FILE_READ },
	{ "an empty section", SECTION, POLICY_FILE_READ },
	{ "a section with the divider at the end", "hostname r1\nyang-config json",
	  POLICY_FILE_READ },
	{ "a section without a policy", SECTION "{\"frr-interface:lib\": {}}\n", POLICY_FILE_READ },

	{ "route-maps", "hostname r1\n!\n" SECTION OLD, POLICY_FILE_OLD_FORMAT,
	  "frr-route-map:lib", 4 },
	{ "behind the divider of a reload", "yang-config json replace\n" OLD,
	  POLICY_FILE_OLD_FORMAT, "frr-route-map:lib", 2 },
	{ "lines of another system", "hostname r1\r\nyang-config json\r\n" OLD,
	  POLICY_FILE_OLD_FORMAT, "frr-route-map:lib", 3 },
	{ "a policy", SECTION NEW, POLICY_FILE_READ },
	{ "both, the old one behind",
	  SECTION "{\"frr-policy:policy\": {},\n\"frr-route-map:lib\": {}}",
	  POLICY_FILE_OLD_FORMAT, "frr-route-map:lib", 3 },
	{ "both, the old one in front",
	  SECTION "{\"frr-route-map:lib\": {},\n\"frr-policy:policy\": {}}",
	  POLICY_FILE_OLD_FORMAT, "frr-route-map:lib", 2 },
	{ "lists of BGP", SECTION "{\"frr-bgp-policy:bgp-policy\": {}}", POLICY_FILE_OLD_FORMAT,
	  "frr-bgp-policy:bgp-policy", 2 },
	{ "prefix lists",
	  SECTION "{\"frr-filter:lib\": {\n\"access-list\": [],\n\"prefix-list\": []}}",
	  POLICY_FILE_OLD_FORMAT, "prefix-list", 4 },
	{ "prefix lists of a policy", SECTION "{\"frr-policy:policy\": {\"prefix-list\": []}}",
	  POLICY_FILE_READ },
	{ "a condition on a prefix list",
	  SECTION
	  "{\"frr-policy:policy\": {\"policy-statement\": [{\"entry\": [{\"from\": {\"prefix-list\": \"L\"}}]}]}}",
	  POLICY_FILE_READ },
	{ "an access list",
	  SECTION
	  "{\"frr-filter:lib\": {\"access-list\": [{\"type\": \"ipv4\", \"name\": \"mac\"}]}}",
	  POLICY_FILE_READ },
	{ "an access list of MAC addresses",
	  SECTION
	  "{\"frr-filter:lib\": {\"access-list\": [{\n\"type\": \"mac\", \"name\": \"L\"}]}}",
	  POLICY_FILE_OLD_FORMAT, "type", 3 },

	{ "a binding", SECTION BGP("\"import-route-map\": \"A\""), POLICY_FILE_OLD_FORMAT,
	  "import-route-map", 3 },
	{ "a binding with its module", SECTION BGP("\"frr-bgp:import-route-map\": \"A\""),
	  POLICY_FILE_OLD_FORMAT, "frr-bgp:import-route-map", 3 },
	{ "a binding of the name route-map",
	  SECTION BGP("\"redistribute\": [{\"route-map\": \"A\"}]"), POLICY_FILE_OLD_FORMAT,
	  "route-map", 3 },
	{ "a binding of a policy", SECTION BGP("\"import-policy\": [\"A\"]"), POLICY_FILE_READ },
	{ "a prefix list of a neighbor", SECTION BGP("\"import-prefix-list\": \"L\""),
	  POLICY_FILE_READ },
	{ "one map for all protocols", SECTION FILTER("ipv4", "\"A\""), POLICY_FILE_OLD_FORMAT,
	  "all-protocols", 2 },
	{ "a list for all protocols", SECTION FILTER("ipv6", "[\"A\"]"), POLICY_FILE_READ },
	{ "a member behind that list",
	  SECTION "{\"a\": {\"all-protocols\": [\"A\", \"B\"], \"other\": \"C\"}}",
	  POLICY_FILE_READ },

	{ "names in values",
	  SECTION
	  "{\"frr-policy:policy\": {\"policy-statement\": [{\"name\": \"route-map\", \"description\": \"\\\"frr-route-map:lib\\\": {} \\\\\"}]}}",
	  POLICY_FILE_READ },
	{ "names with another begin or end",
	  SECTION "{\"a\": {\"xroute-map\": 1, \"route-map-x\": 1, \"route\": 1}}",
	  POLICY_FILE_READ },
	{ "another place of a container", SECTION "{\"a\": {\"frr-route-map:lib\": {}}}",
	  POLICY_FILE_READ },
	{ "no divider: a line that goes on", "yang-config jsonx\n" OLD, POLICY_FILE_READ },

	{ "that binding with its module", SECTION "{\"a\": {\"frr-bgp:route-map\": \"A\"}}",
	  POLICY_FILE_OLD_FORMAT, "frr-bgp:route-map", 2 },
	{ "a prefix list further inside",
	  SECTION "{\"frr-filter:lib\": {\"access-list\": [{\"prefix-list\": 1}]}}",
	  POLICY_FILE_READ },
	{ "another type", SECTION "{\"a\": {\"type\": \"mac\"}}", POLICY_FILE_READ },
	{ "a type behind the access lists", SECTION "{\"frr-filter:lib\": {}, \"type\": \"mac\"}",
	  POLICY_FILE_READ },
	{ "a bracket too many in front", SECTION "]" OLD, POLICY_FILE_OLD_FORMAT,
	  "frr-route-map:lib", 2 },
	{ "many levels", SECTION DEEP("\"a\": 1"), POLICY_FILE_READ },
	{ "a binding below many levels", SECTION DEEP("\"route-map\": \"A\""),
	  POLICY_FILE_OLD_FORMAT, "route-map", 2 },
	{ "a long line in front", LONG_LINE "\n" SECTION OLD, POLICY_FILE_OLD_FORMAT,
	  "frr-route-map:lib", 3 },
	{ "a long line that begins like the divider", "yang-config json" LONG_LINE "\n" OLD,
	  POLICY_FILE_READ },

	{ "cut behind the old name", SECTION "{\"frr-route-map:lib\":", POLICY_FILE_OLD_FORMAT,
	  "frr-route-map:lib", 2 },
	{ "cut in the old name", SECTION "{\"frr-route-map:li", POLICY_FILE_READ },
	{ "cut in a policy", SECTION "{\"frr-policy:policy\": {\"policy-statement\": [{\"na",
	  POLICY_FILE_READ },
	{ "cut behind a backslash", SECTION "{\"frr-policy:policy\": {\"a\": \"b\\",
	  POLICY_FILE_READ },
	{ "a syntax error in front of the old name",
	  SECTION "{\"a\": tru, ]\n}} {\"b-route-map\": 1}", POLICY_FILE_OLD_FORMAT, "b-route-map",
	  3 },
};

static bool case_holds(const struct file_case *one)
{
	struct policy_file_old old = { .name = "nothing" };
	const size_t len = one->text ? strlen(one->text) : 0;
	/* without the NUL behind it, a sanitizer sees a read behind the end */
	char *text = one->text ? malloc(len ?: 1) : NULL;
	enum policy_file_answer answer;
	bool ok;

	if (text)
		memcpy(text, one->text, len);
	answer = policy_file_ask(text, len, &old);
	ok = answer == one->answer && policy_file_ask(text, len, NULL) == answer;
	if (one->answer == POLICY_FILE_OLD_FORMAT)
		ok = ok && strmatch(old.name, one->name) && old.line == one->line;
	else
		ok = ok && strmatch(old.name, "nothing");
	if (!ok)
		printf("   %s: answer %d, \"%s\" in line %u\n", one->what, answer, old.name,
		       old.line);
	free(text);
	return ok;
}

/* Cut at each byte: once the old name is there the answer stays, and it is right at the end. */
static bool every_cut(void)
{
	static const char text[] =
		"hostname r1\n" SECTION
		"{\"frr-interface:lib\": {\"a\": \"b\\\"\"},\n" FILTER("ipv4", "\"A\"");
	enum policy_file_answer answer = POLICY_FILE_READ, before;
	bool ok = true;
	char *cut;

	for (size_t len = 0; len < sizeof(text); len++) {
		cut = malloc(len ?: 1);
		memcpy(cut, text, len);
		before = answer;
		answer = policy_file_ask(cut, len, NULL);
		ok &= answer == before || before == POLICY_FILE_READ;
		free(cut);
	}
	return ok && answer == POLICY_FILE_OLD_FORMAT;
}

static bool long_name(void)
{
	char text[512], name[300];
	struct policy_file_old old;

	memset(name, 'x', sizeof(name));
	strlcpy(name + 40, "\": 1, \"b-route-map\": \"A\"}\n", sizeof(name) - 40);
	snprintfrr(text, sizeof(text), SECTION "{\"%s", name);
	if (policy_file_ask(text, strlen(text), &old) != POLICY_FILE_OLD_FORMAT)
		return false;
	memset(name, 'x', sizeof(name));
	strlcpy(name + 200, "\": \"A\"}\n", sizeof(name) - 200);
	snprintfrr(text, sizeof(text), SECTION "{\"%s", name);
	return policy_file_ask(text, strlen(text), &old) == POLICY_FILE_READ;
}

static bool message(void)
{
	const struct policy_file_old old = { .name = "frr-route-map:lib", .line = 12 };
	char buf[512];

	policy_file_say(buf, sizeof(buf), "/etc/frr/frr.conf", &old);
	return strmatch(buf,
			"/etc/frr/frr.conf: routing policy in the format before /policy (\"frr-route-map:lib\" in line 12). Nothing of this file was loaded.\n"
			"Convert it with: policy-migrate /etc/frr/frr.conf\n");
}

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

static int files(int count, char **paths)
{
	static const char *const words[] = { "read", "not there", "old format" };
	struct policy_file_old old = {};
	enum policy_file_answer answer;
	char *text;
	long len;
	FILE *fp;

	for (int i = 0; i < count; i++) {
		text = NULL;
		len = 0;
		fp = fopen(paths[i], "r");
		if (fp) {
			assert(!fseek(fp, 0, SEEK_END));
			len = ftell(fp);
			rewind(fp);
			text = malloc(len + 1);
			assert(fread(text, 1, len, fp) == (size_t)len);
			fclose(fp);
		}
		answer = policy_file_ask(text, len, &old);
		printf("%s\n", words[answer]);
		free(text);
	}
	return 0;
}

int main(int argc, char **argv)
{
	bool ok = true;

	if (argc > 1)
		return files(argc - 1, argv + 1);
	for (size_t i = 0; i < array_size(cases); i++)
		ok &= case_holds(&cases[i]);
	check("every file has its answer", ok);
	check("a cut file is old from the old name on", every_cut());
	check("a long name is none of them", long_name());
	check("the message names the file and the place", message());
	return failed;
}
