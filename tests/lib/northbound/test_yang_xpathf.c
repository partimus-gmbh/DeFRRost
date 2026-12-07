// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The XPath of the yang_dnode_*f() lookups is formatted with printfrr: a
 * key given as %pFX (a prefix) or %pI4 (an address) finds its list entry.
 *
 * Each case prints the XPath as the caller's format makes it and what each
 * lookup answers for it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "log.h"
#include "memory.h"
#include "northbound.h"
#include "prefix.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* The test module, one line of YANG each. */
static const char *const test_module[] = {
	"module frr-test-xpathf {",
	"  yang-version 1.1;",
	"  namespace \"urn:frr-test-xpathf\";",
	"  prefix x;",
	"  import ietf-inet-types {",
	"    prefix inet;",
	"  }",
	"  container c {",
	"    list network {",
	"      key \"prefix\";",
	"      leaf prefix {",
	"        type inet:ip-prefix;",
	"      }",
	"      leaf label {",
	"        type uint32;",
	"      }",
	"    }",
	"    list rd-ipv4 {",
	"      key \"administrator assigned-number prefix\";",
	"      leaf administrator {",
	"        type inet:ipv4-address;",
	"      }",
	"      leaf assigned-number {",
	"        type uint16;",
	"      }",
	"      leaf prefix {",
	"        type inet:ip-prefix;",
	"      }",
	"      leaf label {",
	"        type uint32;",
	"      }",
	"    }",
	"  }",
	"}",
};

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-xpathf",
	.format = LYS_IN_YANG,
};

static const struct frr_yang_module_info frr_test_xpathf_info = {
	.name = "frr-test-xpathf",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_xpathf_info,
};

/* The configuration, in pieces of JSON. */
static const char *const config_json[] = {
	"{\"frr-test-xpathf:c\":{",
	"\"network\":[",
	"{\"prefix\":\"10.1.0.0/24\",\"label\":7},",
	"{\"prefix\":\"2001:db8::/64\",\"label\":8}],",
	"\"rd-ipv4\":[",
	"{\"administrator\":\"192.0.2.1\",\"assigned-number\":5,",
	"\"prefix\":\"10.9.0.0/16\",\"label\":9}]",
	"}}",
};

/* The lines of text, each followed by sep, in one string to free. */
static char *joined(const char *const *lines, size_t count, const char *sep)
{
	size_t size = 1, i;
	char *out;

	for (i = 0; i < count; i++)
		size += strlen(lines[i]) + strlen(sep);
	out = XCALLOC(MTYPE_TMP, size);
	for (i = 0; i < count; i++) {
		strlcat(out, lines[i], size);
		strlcat(out, sep, size);
	}
	return out;
}

static struct lyd_node *config_parse(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		fprintf(stderr, "cannot parse %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	return dnode;
}

static const char *yes_no(bool yes)
{
	return yes ? "yes" : "no";
}

/* A network entry of the prefix text p: the lookups by %pFX. */
static void check_network(const struct lyd_node *c, const char *text)
{
	struct prefix p;
	const struct lyd_node *entry;
	char xpath[XPATH_MAXLEN];

	if (!str2prefix(text, &p)) {
		printf("cannot parse %s\n", text);
		exit(1);
	}
	snprintfrr(xpath, sizeof(xpath), "network[prefix='%pFX']", &p);
	printf("== network %s: %s\n", text, xpath);

	entry = yang_dnode_getf(c, "network[prefix='%pFX']", &p);
	printf("   getf finds it: %s\n", yes_no(entry));
	printf("   existsf: %s\n", yes_no(yang_dnode_existsf(c, "network[prefix='%pFX']", &p)));
	printf("   count: %u\n", yang_dnode_count(c, "network[prefix='%pFX']", &p));
	if (yang_dnode_existsf(c, "network[prefix='%pFX']/label", &p))
		printf("   label: %u\n",
		       yang_dnode_get_uint32(c, "network[prefix='%pFX']/label", &p));
	else
		printf("   label: none\n");
}

/* An rd-ipv4 entry: the lookups by %pI4 and %pFX in one XPath. */
static void check_rd_ipv4(const struct lyd_node *c, const char *admin, unsigned int number,
			  const char *text)
{
	struct in_addr ip;
	struct prefix p;
	const struct lyd_node *entry;

	if (inet_pton(AF_INET, admin, &ip) != 1 || !str2prefix(text, &p)) {
		printf("cannot parse %s %s\n", admin, text);
		exit(1);
	}
	printf("== rd-ipv4 %s:%u %s\n", admin, number, text);

	entry = yang_dnode_getf(c,
				"rd-ipv4[administrator='%pI4'][assigned-number='%u'][prefix='%pFX']",
				&ip, number, &p);
	printf("   getf finds it: %s\n", yes_no(entry));
	printf("   existsf: %s\n",
	       yes_no(yang_dnode_existsf(c,
					 "rd-ipv4[administrator='%pI4'][assigned-number='%u'][prefix='%pFX']",
					 &ip, number, &p)));
}

int main(int argc, char **argv)
{
	char *module = joined(test_module, array_size(test_module), "\n");
	char *json = joined(config_json, array_size(config_json), "");
	struct lyd_node *config;
	const struct lyd_node *c;

	test_embed.data = module;
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, array_size(modules), false);

	config = config_parse(json);
	XFREE(MTYPE_TMP, json);
	c = yang_dnode_get(config, "/frr-test-xpathf:c");
	if (!c) {
		printf("no container\n");
		return 1;
	}

	check_network(c, "10.1.0.0/24");
	check_network(c, "2001:db8::/64");
	check_network(c, "10.2.0.0/24");
	check_rd_ipv4(c, "192.0.2.1", 5, "10.9.0.0/16");
	check_rd_ipv4(c, "192.0.2.2", 5, "10.9.0.0/16");

	printf("end.\n");

	yang_dnode_free(config);
	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	XFREE(MTYPE_TMP, module);
	event_master_free(master);
	return 0;
}
