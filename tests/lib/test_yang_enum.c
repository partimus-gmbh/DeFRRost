// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * The number getters of an enumeration. An enum without a value statement
 * has libyang's count as its number, which no C constant can be relied on to
 * match: every getter refuses such a type (it aborts, a child process here
 * shows it) and returns the value statement's number otherwise. Then every
 * enumeration of the fork's models is checked: its kind of number is known.
 */
#include <zebra.h>

#include <sys/wait.h>

#include "northbound.h"
#include "yang.h"
#include "yang_enum.h"
#include "yang_wrappers.h"

/* clang-format off */
static const char test_module[] =
	"module frr-test-enum {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr:test-enum\";\n"
	"  prefix te;\n"
	"  typedef counted { type enumeration { enum zero; enum one; enum two; } }\n"
	"  typedef valued {\n"
	"    type enumeration { enum up { value 1; } enum down { value 2; } }\n"
	"  }\n"
	"  typedef partly { type enumeration { enum a { value 5; } enum b; } }\n"
	"  typedef valued-again { type valued; }\n"
	"  container c {\n"
	"    leaf typedef-counted { type counted; }\n"
	"    leaf typedef-valued { type valued; }\n"
	"    leaf typedef-derived { type valued-again; }\n"
	"    leaf typedef-partly { type partly; }\n"
	"    leaf inline-counted {\n"
	"      type enumeration { enum red; enum green; }\n"
	"      default green;\n"
	"    }\n"
	"    leaf inline-valued {\n"
	"      type enumeration { enum low { value 10; } enum high { value 20; } }\n"
	"      default high;\n"
	"    }\n"
	"    leaf union-counted {\n"
	"      type union { type uint8; type enumeration { enum auto; enum manual; } }\n"
	"    }\n"
	"    leaf union-valued { type union { type uint8; type valued; } }\n"
	"  }\n"
	"  container twin-counted {\n"
	"    leaf mode { type enumeration { enum off; enum on; } }\n"
	"  }\n"
	"  container twin-valued {\n"
	"    leaf mode {\n"
	"      type enumeration { enum off { value 0; } enum on { value 1; } }\n"
	"    }\n"
	"  }\n"
	"}\n";
/* clang-format on */

static struct lyd_node *tree;
static int fail;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		fail = 1;
}

static void set(const char *path, const char *value)
{
	/* the first one makes the tree; the test module has no leaf-list */
	if (lyd_new_path(tree, ly_native_ctx, path, value, 0, tree ? NULL : &tree)) { /* dflt-ok */
		printf("cannot write %s to %s: %s\n", value, path, ly_errmsg(ly_native_ctx));
		exit(1);
	}
}

static int get(const char *path)
{
	return yang_dnode_get_enum(tree, "%s", path);
}

static int str2enum(const char *path)
{
	const struct lyd_node *dnode = yang_dnode_get(tree, path);

	return yang_str2enum(path, yang_dnode_get_string(dnode, NULL));
}

static int data_new(const char *path)
{
	struct yang_data *data = yang_data_new_enum(path, 1);

	yang_data_free(data);
	return 0;
}

static int get_default(const char *path)
{
	return yang_get_default_enum("%s", path);
}

/* run one getter in a child: it ends by SIGABRT when it refuses */
static void refused(const char *name, int (*fn)(const char *path), const char *path)
{
	int status;
	pid_t pid;

	fflush(stdout);
	pid = fork();
	if (pid < 0) {
		perror("fork");
		exit(1);
	}
	if (pid == 0) {
		int got;

		/* the refusal's log and backtrace go to the child's stderr */
		got = fn(path);
		printf("   %s returned %d\n", path, got);
		fflush(stdout);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid) {
		perror("waitpid");
		exit(1);
	}
	result(name, WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
}

static void value(const char *name, int got, int want)
{
	if (got != want)
		printf("   got %d, want %d\n", got, want);
	result(name, got == want);
}

/* every module the daemons embed, ietf-syslog-types first for frr-logging */
static const char *const models[] = {
	"ietf-syslog-types",
	"frr-affinity-map",
	"frr-backend",
	"frr-bfd",
	"frr-bfdd",
	"frr-bgp",
	"frr-bgp-bmp",
	"frr-bgp-filter",
	"frr-bgp-policy",
	"frr-bgp-route-map",
	"frr-bgp-rpki",
	"frr-bgp-types",
	"frr-cli",
	"frr-defaults",
	"frr-filter",
	"frr-gmp",
	"frr-host",
	"frr-interface",
	"frr-isisd",
	"frr-logging",
	"frr-nexthop",
	"frr-ospf-route-map",
	"frr-ospf6-route-map",
	"frr-pathd",
	"frr-pim",
	"frr-pim-candidate",
	"frr-pim-route-map",
	"frr-pim-rp",
	"frr-route-map",
	"frr-route-types",
	"frr-routing",
	"frr-services",
	"frr-staticd",
	"frr-vpn-types",
	"frr-vrf",
	"frr-vrrpd",
	"frr-zebra",
	"frr-zebra-route-map",
	"ietf-bgp-types",
	"ietf-interfaces",
	"ietf-key-chain",
	"ietf-netconf",
	"ietf-netconf-acm",
	"ietf-netconf-with-defaults",
	"ietf-routing-types",
	"ietf-srv6-types",
};

static void report(const struct lysc_node *leaf, const struct lysc_type *type,
		   enum yang_enum_numbers numbers, void *arg)
{
	char path[XPATH_MAXLEN];

	lysc_path(leaf, LYSC_PATH_DATA, path, sizeof(path));
	printf("   %s: %s\n", yang_enum_numbers_name(numbers), path);
}

/* the enumerations without values of all models, none unknown */
static void check_models(void)
{
	static const char *const all_features[] = { "*", NULL };
	unsigned int unknown;

	yang_init(true, false, false);
	for (size_t i = 0; i < array_size(models); i++)
		yang_module_load(models[i], (const char **)all_features);
	unknown = yang_enum_check(ly_native_ctx, report, NULL);
	result("check: the kind of number of every enumeration of the models is known",
	       unknown == 0);
	yang_terminate();
}

int main(int argc, char **argv)
{
	yang_init(true, false, false);
	if (lys_parse_mem(ly_native_ctx, test_module, LYS_IN_YANG, NULL)) {
		printf("cannot load the test module: %s\n", ly_errmsg(ly_native_ctx));
		return 1;
	}
	set("/frr-test-enum:c/typedef-counted", "one");
	set("/frr-test-enum:c/typedef-valued", "down");
	set("/frr-test-enum:c/typedef-derived", "up");
	set("/frr-test-enum:c/typedef-partly", "b");
	set("/frr-test-enum:c/inline-counted", "green");
	set("/frr-test-enum:c/inline-valued", "high");
	set("/frr-test-enum:c/union-counted", "manual");
	set("/frr-test-enum:c/union-valued", "up");
	set("/frr-test-enum:twin-counted/mode", "on");
	set("/frr-test-enum:twin-valued/mode", "on");

	value("get: a typedef with values gives the value", get("/frr-test-enum:c/typedef-valued"),
	      2);
	value("get: a typedef of a typedef with values gives the value",
	      get("/frr-test-enum:c/typedef-derived"), 1);
	value("get: an inline type with values gives the value",
	      get("/frr-test-enum:c/inline-valued"), 20);
	value("get: a union member with values gives the value",
	      get("/frr-test-enum:c/union-valued"), 1);
	refused("get: a typedef without values is refused", get,
		"/frr-test-enum:c/typedef-counted");
	refused("get: a typedef with a value on some enums is refused", get,
		"/frr-test-enum:c/typedef-partly");
	refused("get: an inline type without values is refused", get,
		"/frr-test-enum:c/inline-counted");
	refused("get: a union member without values is refused", get,
		"/frr-test-enum:c/union-counted");
	refused("get: a type that cannot be told from one without values is refused", get,
		"/frr-test-enum:twin-valued/mode");
	refused("get: its twin without values is refused", get, "/frr-test-enum:twin-counted/mode");

	value("str2enum: a type with values gives the value",
	      str2enum("/frr-test-enum:c/inline-valued"), 20);
	refused("str2enum: a type without values is refused", str2enum,
		"/frr-test-enum:c/inline-counted");
	refused("data_new_enum: a type without values is refused", data_new,
		"/frr-test-enum:c/inline-counted");
	value("default: a type with values gives the value",
	      get_default("/frr-test-enum:c/inline-valued"), 20);
	refused("default: a type without values is refused", get_default,
		"/frr-test-enum:c/inline-counted");

	result("check: the twins of the test module are not known",
	       yang_enum_check(ly_native_ctx, NULL, NULL) == 2);

	lyd_free_all(tree);
	yang_terminate();

	check_models();
	return fail;
}
