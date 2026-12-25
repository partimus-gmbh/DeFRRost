// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of the policy lists of the BGP model, as mgmtd and bgpd check
 * them at every commit (bgp_model_policy_rules()), on trees of the real
 * schema: AS path lists, community lists of each kind, and the aliases.
 * - an entry that repeats a value in front of it with the same action is
 *   refused, however the value is written; with the other action, or in
 *   another list, it is none;
 * - of several bad entries the first one is named;
 * - lists of thousands of entries are checked in a time that grows with their
 *   size and not with its square.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <time.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgp_model.h"

/* a long list, and the processor time its check may take on a slow host */
#define MANY	    5000
#define MANY_LIMIT  3.0
#define SEQUENCE(n) (((n) + 1) * 10)

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_policy_cli_info,
};

static int failed;

static void check(const char *kind, const char *name, bool ok)
{
	printf("%s: %s: %s\n", kind, name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The values number n of a kind of list: the members of an entry. */

static void regex_value(FILE *out, unsigned int n)
{
	fprintf(out, "\"regex\":\"^%u_\"", n + 1);
}

static void community_value(FILE *out, unsigned int n)
{
	fprintf(out, "\"community\":[{\"global-admin\":%u,\"local-admin\":%u}]", n / 1000 + 1,
		n % 1000);
}

static void large_community_value(FILE *out, unsigned int n)
{
	fputs("\"large-community\":[{\"global-admin\":65001,\"local-data-1\":1,", out);
	fprintf(out, "\"local-data-2\":%u}]", n);
}

static void ext_community_value(FILE *out, unsigned int n)
{
	fprintf(out, "\"route-target\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":%u}]}", n);
}

struct kind {
	const char *name;
	const char *list;
	/* NULL for a list without one */
	const char *type;
	void (*value)(FILE *out, unsigned int n);
	/* one value written in two ways, NULL where there is only one */
	const char *written[2];
	/* an entry bgpd refuses for itself, and why */
	const char *refused;
	const char *refusal;
};

/* 65535:65281 is no-export */
#define COMMUNITY(global, local) "{\"global-admin\":" #global ",\"local-admin\":" #local "}"
#define NO_EXPORT		 "\"well-known\":[\"no-export\"]"

static const struct kind kinds[] = {
	{ .name = "as-path-list",
	  .list = "as-path-list",
	  .value = regex_value,
	  .refused = "\"regex\":\"(\"",
	  .refusal = " (" },
	{ .name = "expanded community-list",
	  .list = "community-list",
	  .type = "expanded",
	  .value = regex_value,
	  .refused = "\"regex\":\"(\"",
	  .refusal = "entry 20: its value is not one bgpd reads" },
	{ .name = "standard community-list",
	  .list = "community-list",
	  .type = "standard",
	  .value = community_value,
	  .written = { "\"community\":[" COMMUNITY(65535, 65281) "," COMMUNITY(65001, 1) "]",
		       NO_EXPORT ",\"community\":[" COMMUNITY(65001, 1) "]" },
	  .refused = "",
	  .refusal = "entry 20: its value is not one bgpd reads" },
	{ .name = "standard large-community-list",
	  .list = "large-community-list",
	  .type = "standard",
	  .value = large_community_value,
	  .refused = "",
	  .refusal = "entry 20: its value is not one bgpd reads" },
	{ .name = "standard extended-community-list",
	  .list = "extended-community-list",
	  .type = "standard",
	  .value = ext_community_value,
	  .refused = "",
	  .refusal = "entry 20: its value is not one bgpd reads" },
};

/* A tree as it is written, up to its check. */
struct text {
	FILE *out;
	char *json;
	size_t size;
	const char *between;
};

static void text_start(struct text *text)
{
	text->out = open_memstream(&text->json, &text->size);
	assert(text->out);
	text->between = "";
	fputs("{\"frr-bgp-policy:bgp-policy\":{", text->out);
}

static void list_start(struct text *text, const struct kind *kind, const char *name)
{
	fprintf(text->out, "%s{\"name\":\"%s\",", text->between, name);
	if (kind->type)
		fprintf(text->out, "\"type\":\"%s\",", kind->type);
	fputs("\"entry\":[", text->out);
	text->between = "";
}

static void list_end(struct text *text)
{
	fputs("]}", text->out);
	text->between = ",";
}

/* The entry with what value writes, or with the members given. */
static void entry(struct text *text, unsigned int sequence, const char *action,
		  const struct kind *kind, unsigned int n, const char *members)
{
	fprintf(text->out, "%s{\"sequence\":%u,\"action\":\"%s\"", text->between, sequence, action);
	if (!members) {
		fputs(",", text->out);
		kind->value(text->out, n);
	} else if (*members) {
		fprintf(text->out, ",%s", members);
	}
	fputs("}", text->out);
	text->between = ",";
}

/* What the rules say of the tree, and the processor time of it in seconds. */
static int ruled(struct text *text, char *errmsg, size_t errmsg_len, double *seconds)
{
	struct nb_config *config;
	struct lyd_node *dnode = NULL;
	clock_t start;
	int ret;

	fputs("}}", text->out);
	fclose(text->out);
	/* the rules alone, not those of the schema */
	if (lyd_parse_data_mem(ly_native_ctx, text->json, LYD_JSON,
			       LYD_PARSE_STRICT | LYD_PARSE_ONLY, 0, &dnode)) {
		printf("cannot parse: %s\n", ly_last_errmsg());
		exit(2);
	}
	free(text->json);
	config = nb_config_new(dnode);
	errmsg[0] = '\0';
	start = clock();
	ret = bgp_model_policy_rules(config, NULL, errmsg, errmsg_len);
	if (seconds)
		*seconds = (double)(clock() - start) / CLOCKS_PER_SEC;
	nb_config_free(config);
	if (ret != NB_OK)
		printf("   %s\n", errmsg);
	return ret;
}

static void kind_cases(const struct kind *kind)
{
	char errmsg[256], want[256];
	struct text text;
	double seconds;
	int ret;

	text_start(&text);
	fprintf(text.out, "\"%s\":[", kind->list);
	list_start(&text, kind, "L");
	for (unsigned int n = 0; n < MANY; n++)
		entry(&text, SEQUENCE(n), "permit", kind, n, NULL);
	list_end(&text);
	fputs("]", text.out);
	ret = ruled(&text, errmsg, sizeof(errmsg), &seconds);
	printf("   %u entries: %.3f s\n", MANY, seconds);
	check(kind->name, "thousands of entries are taken in time",
	      ret == NB_OK && seconds < MANY_LIMIT);

	/* the last entry repeats the second one, which the last but one repeats too */
	text_start(&text);
	fprintf(text.out, "\"%s\":[", kind->list);
	list_start(&text, kind, "L");
	for (unsigned int n = 0; n < 100; n++)
		entry(&text, SEQUENCE(n), "permit", kind, n, NULL);
	entry(&text, SEQUENCE(100), "permit", kind, 1, NULL);
	entry(&text, SEQUENCE(101), "permit", kind, 1, NULL);
	list_end(&text);
	fputs("]", text.out);
	ret = ruled(&text, errmsg, sizeof(errmsg), NULL);
	if (!strcmp(kind->list, "as-path-list"))
		snprintfrr(want, sizeof(want), "as-path-list L: entry 1010 repeats entry 20");
	else
		snprintfrr(want, sizeof(want),
			   "%s L entry 1010: it repeats an entry in front of it", kind->list);
	check(kind->name, "the first repeated entry is named",
	      ret == NB_ERR_VALIDATION && !strcmp(errmsg, want));

	text_start(&text);
	fprintf(text.out, "\"%s\":[", kind->list);
	list_start(&text, kind, "L");
	entry(&text, 10, "permit", kind, 1, NULL);
	entry(&text, 20, "deny", kind, 1, NULL);
	list_end(&text);
	list_start(&text, kind, "M");
	entry(&text, 10, "permit", kind, 1, NULL);
	list_end(&text);
	fputs("]", text.out);
	check(kind->name, "another action and another list repeat nothing",
	      ruled(&text, errmsg, sizeof(errmsg), NULL) == NB_OK);

	text_start(&text);
	fprintf(text.out, "\"%s\":[", kind->list);
	list_start(&text, kind, "L");
	entry(&text, 10, "permit", kind, 1, NULL);
	entry(&text, 20, "permit", kind, 0, kind->refused);
	entry(&text, 30, "permit", kind, 1, NULL);
	list_end(&text);
	fputs("]", text.out);
	ret = ruled(&text, errmsg, sizeof(errmsg), NULL);
	check(kind->name, "an entry bgpd does not read is named before a later repeat",
	      ret == NB_ERR_VALIDATION && strstr(errmsg, kind->refusal));

	if (!kind->written[0])
		return;
	text_start(&text);
	fprintf(text.out, "\"%s\":[", kind->list);
	list_start(&text, kind, "L");
	entry(&text, 10, "permit", kind, 0, kind->written[0]);
	entry(&text, 20, "permit", kind, 0, kind->written[1]);
	list_end(&text);
	fputs("]", text.out);
	ret = ruled(&text, errmsg, sizeof(errmsg), NULL);
	check(kind->name, "a value written in another way is a repeat",
	      ret == NB_ERR_VALIDATION && strstr(errmsg, "entry 20: it repeats"));
}

/* count aliases of each list, the names of the large communities start at number from. */
static int aliases_ruled(unsigned int count, unsigned int from, char *errmsg, size_t errmsg_len,
			 double *seconds)
{
	struct text text;

	text_start(&text);
	fputs("\"community-alias\":[", text.out);
	for (unsigned int n = 0; n < count; n++)
		fprintf(text.out,
			"%s{\"global-admin\":%u,\"local-admin\":%u,\"alias\":\"name-%u\"}",
			n ? "," : "", n / 1000 + 1, n % 1000, n);
	fputs("],\"large-community-alias\":[", text.out);
	for (unsigned int n = 0; n < count; n++) {
		fprintf(text.out, "%s{\"global-admin\":1,\"local-data-1\":1,", n ? "," : "");
		fprintf(text.out, "\"local-data-2\":%u,\"alias\":\"name-%u\"}", n, from + n);
	}
	fputs("]", text.out);
	return ruled(&text, errmsg, errmsg_len, seconds);
}

static void alias_cases(void)
{
	char errmsg[256];
	double seconds;
	int ret;

	ret = aliases_ruled(MANY, MANY, errmsg, sizeof(errmsg), &seconds);
	printf("   %u aliases of each: %.3f s\n", MANY, seconds);
	check("aliases", "thousands of each are taken in time",
	      ret == NB_OK && seconds < MANY_LIMIT);
	ret = aliases_ruled(100, 98, errmsg, sizeof(errmsg), NULL);
	check("aliases", "the first name of both lists is refused",
	      ret == NB_ERR_VALIDATION &&
		      !strcmp(errmsg, "The alias name-98 names a community and a large community"));
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	for (size_t i = 0; i < array_size(kinds); i++)
		kind_cases(&kinds[i]);
	alias_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
