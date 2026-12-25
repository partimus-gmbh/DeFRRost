// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * The Linux VRF names of the entries of the root list vrf: an entry's name
 * is linux-vrf, else the entry's name. Two entries with one name, and a name
 * longer than 15 characters, are refused. Named cases first, then every
 * set of up to three entries over a small alphabet against a check written
 * out pair by pair, then the candidate validation of the list, which
 * names the entries in its message.
 */
#include <zebra.h>

#include "northbound.h"
#include "vrf.h"
#include "yang.h"

static int fail;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		fail = 1;
}

static bool is(struct vrf_model_names_check got, enum vrf_model_names_verdict verdict,
	       size_t first, size_t second)
{
	if (got.verdict != verdict)
		return false;
	if (verdict == VRF_MODEL_NAMES_OK)
		return true;
	if (got.first != first)
		return false;
	return verdict != VRF_MODEL_NAMES_SHARED || got.second == second;
}

static void named_cases(void)
{
	static const struct vrf_model_name none[] = { { "x", NULL } };
	static const struct vrf_model_name fifteen[] = { { "abcdefghijklmno", NULL } };
	static const struct vrf_model_name sixteen[] = { { "abcdefghijklmnop", NULL } };
	static const struct vrf_model_name sixteen_set[] = {
		{ "abcdefghijklmnop", "short" },
	};
	static const struct vrf_model_name long_set[] = {
		{ "red", "abcdefghijklmnop" },
	};
	static const struct vrf_model_name name_and_set[] = {
		{ "red", NULL },
		{ "tenant", "red" },
	};
	static const struct vrf_model_name set_and_name[] = {
		{ "tenant", "red" },
		{ "red", NULL },
	};
	static const struct vrf_model_name both_set[] = {
		{ "b", "dev" },
		{ "a", "dev" },
	};
	static const struct vrf_model_name swapped[] = {
		{ "red", "blue" },
		{ "blue", "red" },
	};
	static const struct vrf_model_name default_and_other[] = {
		{ "default", NULL },
		{ "red", NULL },
	};
	struct vrf_model_name lone = { "blue", NULL };
	struct vrf_model_name lone_set = { "blue", "blue-dev" };

	result("name: unset linux-vrf gives the name",
	       !strcmp(vrf_model_linux_name(&lone), "blue"));
	result("name: linux-vrf wins over the name",
	       !strcmp(vrf_model_linux_name(&lone_set), "blue-dev"));
	result("check: no entry is taken",
	       is(vrf_model_names_check(NULL, 0), VRF_MODEL_NAMES_OK, 0, 0));
	result("check: one entry is taken",
	       is(vrf_model_names_check(none, array_size(none)), VRF_MODEL_NAMES_OK, 0, 0));
	result("check: a name of 15 characters is taken",
	       is(vrf_model_names_check(fifteen, array_size(fifteen)), VRF_MODEL_NAMES_OK, 0, 0));
	result("check: a name of 16 characters without linux-vrf is refused",
	       is(vrf_model_names_check(sixteen, array_size(sixteen)), VRF_MODEL_NAMES_TOO_LONG, 0,
		  0));
	result("check: a name of 16 characters with linux-vrf is taken",
	       is(vrf_model_names_check(sixteen_set, array_size(sixteen_set)), VRF_MODEL_NAMES_OK,
		  0, 0));
	result("check: a linux-vrf of 16 characters is refused",
	       is(vrf_model_names_check(long_set, array_size(long_set)), VRF_MODEL_NAMES_TOO_LONG,
		  0, 0));
	result("check: a name that is another entry's linux-vrf is refused",
	       is(vrf_model_names_check(name_and_set, array_size(name_and_set)),
		  VRF_MODEL_NAMES_SHARED, 0, 1));
	result("check: the pair is named in the order of the entries' names",
	       is(vrf_model_names_check(set_and_name, array_size(set_and_name)),
		  VRF_MODEL_NAMES_SHARED, 1, 0));
	result("check: two entries with one linux-vrf are refused",
	       is(vrf_model_names_check(both_set, array_size(both_set)), VRF_MODEL_NAMES_SHARED, 1,
		  0));
	result("check: two entries that swap names are taken",
	       is(vrf_model_names_check(swapped, array_size(swapped)), VRF_MODEL_NAMES_OK, 0, 0));
	result("check: the default VRF beside another is taken",
	       is(vrf_model_names_check(default_and_other, array_size(default_and_other)),
		  VRF_MODEL_NAMES_OK, 0, 0));
}

/*
 * Every set of up to three entries with the distinct names a, b, c in every
 * order, each with linux-vrf unset, a, b, c or a name of 16 characters. The
 * reference: a name too long refuses the set (the first such entry in the
 * input), else two entries with one Linux name refuse it, and of those
 * pairs the one with the least Linux name, then the least entry names, is
 * named, the entry with the lesser name first.
 */
static const char *const names[] = { "a", "b", "c" };
static const char *const sets[] = { NULL, "a", "b", "c", "abcdefghijklmnop" };

static const char *linux_name(const struct vrf_model_name *e)
{
	return e->linux_vrf ? e->linux_vrf : e->name;
}

static struct vrf_model_names_check reference(const struct vrf_model_name *e, size_t n)
{
	struct vrf_model_names_check want = { .verdict = VRF_MODEL_NAMES_OK };
	size_t i, j;

	for (i = 0; i < n; i++)
		if (strlen(linux_name(&e[i])) > 15) {
			want.verdict = VRF_MODEL_NAMES_TOO_LONG;
			want.first = i;
			return want;
		}
	for (i = 0; i < n; i++)
		for (j = 0; j < n; j++) {
			size_t lo, hi;
			int c;

			if (i == j || strcmp(linux_name(&e[i]), linux_name(&e[j])))
				continue;
			lo = strcmp(e[i].name, e[j].name) < 0 ? i : j;
			hi = lo == i ? j : i;
			if (want.verdict == VRF_MODEL_NAMES_SHARED) {
				c = strcmp(linux_name(&e[lo]), linux_name(&e[want.first]));
				if (!c)
					c = strcmp(e[lo].name, e[want.first].name);
				if (!c)
					c = strcmp(e[hi].name, e[want.second].name);
				if (c >= 0)
					continue;
			}
			want.verdict = VRF_MODEL_NAMES_SHARED;
			want.first = lo;
			want.second = hi;
		}
	return want;
}

static void all_sets(void)
{
	static const size_t orders[][3] = {
		{ 0, 1, 2 }, { 0, 2, 1 }, { 1, 0, 2 }, { 1, 2, 0 }, { 2, 0, 1 }, { 2, 1, 0 },
	};
	struct vrf_model_name e[3];
	unsigned int sets_checked = 0, wrong = 0;

	for (size_t n = 1; n <= 3; n++)
		for (size_t o = 0; o < array_size(orders); o++)
			for (size_t code = 0; code < 5 * 5 * 5; code++) {
				struct vrf_model_names_check got, want;
				size_t c = code;

				for (size_t i = 0; i < n; i++) {
					e[i].name = names[orders[o][i]];
					e[i].linux_vrf = sets[c % 5];
					c /= 5;
				}
				if (c)
					continue;
				got = vrf_model_names_check(e, n);
				want = reference(e, n);
				sets_checked++;
				if (is(got, want.verdict, want.first, want.second))
					continue;
				if (wrong++ < 5)
					printf("   n %zu order %zu code %zu: got %d %zu %zu, want %d %zu %zu\n",
					       n, o, code, got.verdict, got.first, got.second,
					       want.verdict, want.first, want.second);
			}
	printf("   %u sets\n", sets_checked);
	result("check: every set of up to three entries as the reference", wrong == 0);
}

/* a node of a candidate: its path and value */
struct node {
	const char *xpath;
	const char *value;
};

/* the candidate validation of the list, on a tree of the nodes given */
static int validate(const struct node *nodes, char *errmsg, size_t len)
{
	struct nb_config candidate = {};
	struct lyd_node **tree = &candidate.dnode;
	int ret;

	errmsg[0] = '\0';
	for (const struct node *n = nodes; n->xpath; n++) {
		/* the first one makes the tree */
		LY_ERR err = lyd_new_path(*tree, ly_native_ctx, n->xpath, n->value, 0, /* dflt-ok */
					  *tree ? NULL : tree);

		if (err) {
			printf("   cannot make %s\n", n->xpath);
			lyd_free_all(candidate.dnode);
			return -1;
		}
	}
	ret = vrf_model_validate_candidate(&candidate, NULL, errmsg, len);
	lyd_free_all(candidate.dnode);
	return ret;
}

static void candidate_cases(void)
{
	static const struct node distinct[] = {
		{ "/frr-vrf:vrf[name='red']" },
		{ "/frr-vrf:vrf[name='blue']/linux-vrf", "blue-dev" },
		{},
	};
	static const struct node shared[] = {
		{ "/frr-vrf:vrf[name='red']" },
		{ "/frr-vrf:vrf[name='tenant']/linux-vrf", "red" },
		{},
	};
	static const char shared_msg[] = "Linux VRF red is the VRF of vrf red and of vrf tenant";
	static const struct node too_long[] = {
		{ "/frr-vrf:vrf[name='abcdefghijklmnop']" },
		{},
	};
	static const char too_long_msg[] =
		"vrf abcdefghijklmnop: the Linux VRF name abcdefghijklmnop is longer than 15 characters, set linux-vrf";
	static const struct node classic[] = {
		{ "/frr-vrf:lib/vrf[name='red']" },
		{ "/frr-vrf:vrf[name='red']" },
		{},
	};
	static const struct node classic_only[] = {
		{ "/frr-vrf:lib/vrf[name='red']" },
		{},
	};
	char errmsg[512];
	int ret;

	yang_init(true, false, false);
	yang_module_load("frr-vrf", NULL);

	ret = validate(distinct, errmsg, sizeof(errmsg));
	result("validate: distinct Linux names are taken", ret == NB_OK);

	ret = validate(shared, errmsg, sizeof(errmsg));
	printf("   %s\n", errmsg);
	result("validate: one Linux name of two entries is refused, both named",
	       ret == NB_ERR_VALIDATION && !strcmp(errmsg, shared_msg));

	ret = validate(too_long, errmsg, sizeof(errmsg));
	printf("   %s\n", errmsg);
	result("validate: a Linux name longer than 15 characters is refused",
	       ret == NB_ERR_VALIDATION && !strcmp(errmsg, too_long_msg));

	ret = validate(classic, errmsg, sizeof(errmsg));
	result("validate: a classic VRF of the same name is not compared", ret == NB_OK);

	ret = validate(classic_only, errmsg, sizeof(errmsg));
	result("validate: a tree without the list is taken", ret == NB_OK);

	yang_terminate();

	result("validate: mgmtd's table of frr-vrf runs the rule",
	       frr_vrf_cli_info.validate_candidate == vrf_model_validate_candidate);
}

int main(int argc, char **argv)
{
	named_cases();
	all_sets();
	candidate_cases();
	return fail;
}
