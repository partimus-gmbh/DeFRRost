// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * The YANG documents of the root list vrf, the flat vpls and their rules,
 * as a configuration file's YANG section holds them. Every document under
 * valid/ is taken by the modules, every one under invalid/ is refused with
 * the message of the rule it breaks. Each invalid document is a valid one
 * with one change, so the rule and not another part refuses it. A document
 * of the directories without a case here is a failure: none goes untested.
 */
#include <zebra.h>

#include <dirent.h>

#include "yang.h"

#ifndef VRF_MODEL_DATA
#error "VRF_MODEL_DATA names the directory of the documents"
#endif

/* the modules of the vrf list, of what it holds and of what names it */
static const char *const models[] = {
	"frr-vrf",	"frr-services", "frr-bgp",    "frr-bgp-bmp",
	"frr-bgp-rpki", "frr-static",	"frr-router", "frr-bfd",
};

struct data_case {
	const char *name;
	/* a message of the refusal, NULL: the document is valid */
	const char *refusal;
};

static const struct data_case valid_cases[] = {
	/* the examples of the model's proposal, in the parts the model has */
	{ "ex01-plain-core" },
	{ "ex02-dc-leaf" },
	{ "ex03-global-table-evpn" },
	{ "ex04-isolated-underlay" },
	{ "ex05-steering" },
	{ "ex06-dc-gateway" },
	{ "ex07-option-a" },
	{ "ex08-option-b" },
	{ "ex09-option-c" },
	{ "ex10-shared-nested" },
	/* the valid side of the rules the examples do not show */
	{ "bgp-import-from-instance" },
	{ "bmp-monitor-other" },
	{ "rt2-irb-model-in-tenant" },
	{ "rt2-irb-model-receive-in-tenant" },
	{ "static-gateway-vrf" },
	{ "static-table-in-default" },
	{ "subnet-route-disabled-without-vrf" },
	{ "subnet-route-in-default" },
	{ "view-name-free" },
	{ "vpls-shared-vrf" },
	{ "vrf-key-only" },
	{ "vrf-long-name-with-linux-vrf" },
};

static const struct data_case invalid_cases[] = {
	{ "bgp-import-from-instance-missing", "Invalid leafref value \"blue\"" },
	{ "bmp-monitor-missing", "Invalid leafref value \"blue\"" },
	{ "bmp-monitor-own", "monitor-instance names the vrf that holds the station-group" },
	{ "default-with-linux-vrf",
	  "The vrf named 'default' is the default VRF and takes no linux-vrf" },
	{ "domain-underlay-missing", "Invalid leafref value \"nowhere\"" },
	{ "domain-underlay-plain",
	  "The underlay-vrf of a domain is a vrf of type underlay or shared" },
	{ "domain-underlay-tenant",
	  "The underlay-vrf of a domain is a vrf of type underlay or shared" },
	{ "domain-without-underlay-vrf", "Mandatory node \"underlay-vrf\"" },
	{ "irb-without-vrf", "irb needs vrf" },
	{ "l3vpn-domain-in-plain", "The l3vpn block is of a vrf of type tenant or shared" },
	{ "l3vpn-domain-in-underlay", "The l3vpn block is of a vrf of type tenant or shared" },
	{ "l3vpn-domain-missing", "Invalid leafref value \"lab\"" },
	{ "linux-vrf-default", "The default VRF is the vrf named 'default'" },
	{ "rt2-irb-model-in-plain", "The l3vpn block is of a vrf of type tenant or shared" },
	{ "rt2-irb-model-receive-in-plain",
	  "The l3vpn block is of a vrf of type tenant or shared" },
	{ "static-gateway-vrf-missing", "Invalid leafref value \"blue\"" },
	{ "static-table-in-other-vrf",
	  "Routes of a kernel table belong to the vrf named 'default'" },
	{ "subnet-route-without-vrf", "advertise-subnet-prefix-route needs vrf" },
	{ "view-named-like-linux-vrf", "The name of a vrf or of its Linux VRF is no view name" },
	{ "view-named-like-vrf", "The name of a vrf or of its Linux VRF is no view name" },
	{ "vpls-domain-missing", "Invalid leafref value \"lab\"" },
	{ "vpls-vrf-missing", "Invalid leafref value \"tenant-blue\"" },
	{ "vpls-vrf-plain", "The vrf of a vpls is a vrf of type tenant or shared" },
	{ "vpls-vrf-underlay", "The vrf of a vpls is a vrf of type tenant or shared" },
	{ "vrf-long-name", "The vrf name is longer than 15 characters: set linux-vrf" },
	{ "vrf-type-unknown", "Invalid enumeration value \"transit\"" },
};

static int fail;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		fail = 1;
}

/* whether one of the errors libyang stored says refusal */
static bool errors_say(const char *refusal)
{
	const struct ly_err_item *e;

	for (e = ly_err_first(ly_native_ctx); e; e = e->next)
		if (e->msg && strstr(e->msg, refusal))
			return true;
	return false;
}

static void print_errors(void)
{
	const struct ly_err_item *e;

	for (e = ly_err_first(ly_native_ctx); e; e = e->next)
		printf("   %s (%s)\n", e->msg ? e->msg : "?", e->data_path ? e->data_path : "");
}

/* parse and validate the document as configuration */
static bool load(const char *dir, const char *name)
{
	char path[PATH_MAX];
	struct lyd_node *tree = NULL;
	LY_ERR err;

	snprintfrr(path, sizeof(path), "%s/%s/%s.json", VRF_MODEL_DATA, dir, name);
	ly_err_clean(ly_native_ctx, NULL);
	err = lyd_parse_data_path(ly_native_ctx, path, LYD_JSON,
				  LYD_PARSE_STRICT | LYD_PARSE_NO_STATE,
				  LYD_VALIDATE_NO_STATE | LYD_VALIDATE_MULTI_ERROR, &tree);
	lyd_free_all(tree);
	return err == LY_SUCCESS;
}

static void run_case(const char *dir, const struct data_case *c)
{
	char name[256];
	bool ok = load(dir, c->name);

	snprintfrr(name, sizeof(name), "%s: %s", dir, c->name);
	if (!c->refusal) {
		if (!ok)
			print_errors();
		result(name, ok);
		return;
	}
	if (ok)
		printf("   taken, want refused with \"%s\"\n", c->refusal);
	else if (!errors_say(c->refusal)) {
		printf("   refused, but not with \"%s\":\n", c->refusal);
		print_errors();
	}
	result(name, !ok && errors_say(c->refusal));
}

static bool has_case(const struct data_case *cases, size_t n, const char *file)
{
	size_t len = strlen(file);

	if (len < 6 || strcmp(file + len - 5, ".json"))
		return false;
	for (size_t i = 0; i < n; i++)
		if (strlen(cases[i].name) == len - 5 && !strncmp(cases[i].name, file, len - 5))
			return true;
	return false;
}

/* every document of dir has a case */
static void check_files(const char *dir, const struct data_case *cases, size_t n)
{
	char path[PATH_MAX], name[256];
	struct dirent *de;
	unsigned int files = 0;
	bool ok = true;
	DIR *d;

	snprintfrr(path, sizeof(path), "%s/%s", VRF_MODEL_DATA, dir);
	d = opendir(path);
	if (!d) {
		printf("   cannot open %s\n", path);
		ok = false;
	}
	while (d && (de = readdir(d))) {
		if (de->d_name[0] == '.')
			continue;
		files++;
		if (!has_case(cases, n, de->d_name)) {
			printf("   %s/%s has no case\n", dir, de->d_name);
			ok = false;
		}
	}
	if (d)
		closedir(d);
	if (files != n) {
		printf("   %u documents, %zu cases\n", files, n);
		ok = false;
	}
	snprintfrr(name, sizeof(name), "files: every document of %s has a case", dir);
	result(name, ok);
}

int main(int argc, char **argv)
{
	static const char *const all_features[] = { "*", NULL };

	yang_init(true, false, false);
	for (size_t i = 0; i < array_size(models); i++)
		yang_module_load(models[i], (const char **)all_features);

	check_files("valid", valid_cases, array_size(valid_cases));
	check_files("invalid", invalid_cases, array_size(invalid_cases));
	for (size_t i = 0; i < array_size(valid_cases); i++)
		run_case("valid", &valid_cases[i]);
	for (size_t i = 0; i < array_size(invalid_cases); i++)
		run_case("invalid", &invalid_cases[i]);

	yang_terminate();
	return fail;
}
