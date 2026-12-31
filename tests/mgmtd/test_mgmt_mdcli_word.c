// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Values of several parts as one word (mgmtd/mgmt_mdcli_word.c), on every
 * node of FRR's schemas that has a compact form (frr-cli:compact-form):
 *
 * - The form fits the schema, and no part can hold a colon or a space.
 * - From the parts to the word and back: every combination of the limits of
 *   each part, one below, one above and a few between them, for each type
 *   that the node takes. What is printed reads back to the same value.
 * - From the word to the parts and back: every pair of such numbers,
 *   addresses and stars, those that are no value included. The type is the
 *   one that a table of its own says, and what is taken prints as the word.
 * - Words with a part missing, one too many or written in another way than
 *   it is shown are refused.
 * - The beginning of a word is one: every word is offered a form from its
 *   first character on.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "printfrr.h"
#include "yang.h"

#include "mgmtd/mgmt_mdcli_word.h"

static struct ly_ctx *ctx;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static const char *const modules[] = { "frr-policy", "frr-vrf", "frr-router", "frr-services",
				       "frr-bgp" };

static bool schema_load(void)
{
	const char *yang = getenv("POLICY_YANG_DIR") ?: "yang";
	char dirs[MAXPATHLEN];

	snprintfrr(dirs, sizeof(dirs), "%s:%s/ietf:%s", yang, yang, ly_yang_module_dir());
	if (ly_ctx_new(dirs, LY_CTX_NO_YANGLIBRARY | LY_CTX_DISABLE_SEARCHDIR_CWD, &ctx) !=
	    LY_SUCCESS) {
		printf("  no context on %s\n", dirs);
		return false;
	}
	for (size_t i = 0; i < array_size(modules); i++)
		if (!ly_ctx_load_module(ctx, modules[i], NULL, NULL)) {
			printf("  %s: %s\n", modules[i], ly_errmsg(ctx) ?: "not found");
			return false;
		}
	return true;
}

/* The nodes with words, a darr, and whether every compact form of the schemas fits. */
static const struct lysc_node **nodes;
static bool forms_fit = true;

static LY_ERR add_node(struct lysc_node *snode, void *data, ly_bool *dfs_continue)
{
	struct mdcli_form form;

	if (mdcli_form_broken(snode)) {
		printf("   %s:%s has a form that does not fit\n", snode->module->name, snode->name);
		forms_fit = false;
	}
	if (mdcli_form_at(snode, 0, &form))
		*darr_append(nodes) = snode;
	return LY_SUCCESS;
}

static const struct lysc_type *type_of(const struct lysc_node *leaf)
{
	return ((const struct lysc_node_leaf *)leaf)->type;
}

static const char *const addresses[] = { "0.0.0.0", "10.0.0.1", "192.0.2.1", "255.255.255.255" };
static const uint64_t numbers[] = { 0,	   1,	  9,	 10,	 100,	     255,
				    256,   6553,  64500, 65534,	 65535,	     65536,
				    65537, 70000, 99999, 100000, 4294967294, 4294967295 };

/* The values to try for a part, a darr of texts: those that its leaf takes. */
static const char **part_values(const struct lysc_node *leaf)
{
	const char **vals = NULL;
	uint64_t max;

	if (!leaf) {
		*darr_append(vals) = strdup("*");
		return vals;
	}
	if (type_of(leaf)->basetype == LY_TYPE_STRING) {
		for (size_t i = 0; i < array_size(addresses); i++)
			*darr_append(vals) = strdup(addresses[i]);
		return vals;
	}
	max = type_of(leaf)->basetype == LY_TYPE_UINT16 ? UINT16_MAX : UINT32_MAX;
	for (size_t i = 0; i < array_size(numbers); i++) {
		char text[32];

		if (numbers[i] > max)
			continue;
		snprintf(text, sizeof(text), "%" PRIu64, numbers[i]);
		*darr_append(vals) = strdup(text);
	}
	return vals;
}

static void values_free(const char **vals)
{
	for (uint32_t i = 0; i < darr_len(vals); i++)
		free((char *)vals[i]);
	darr_free(vals);
}

static bool same_value(const struct mdcli_value *a, const struct mdcli_value *b)
{
	if (a->form.snode != b->form.snode || a->form.n != b->form.n)
		return false;
	for (int i = 0; i < a->form.n; i++)
		if (strcmp(a->part[i], b->part[i]))
			return false;
	return true;
}

/* What is typed at at, the word alone or behind the name of its type. */
static bool read_text(const struct lysc_node *at, const char *text, struct mdcli_value *value)
{
	const char *space = strchr(text, ' ');
	const struct lysc_node *c = NULL;

	if (!space)
		return mdcli_word_parse(at, text, value);
	while ((c = lys_getnext(c, at, NULL, 0)))
		if (strlen(c->name) == (size_t)(space - text) &&
		    !strncmp(c->name, text, space - text))
			return mdcli_word_parse(c, space + 1, value);
	return false;
}

/* Whether a form is offered from the first character of word to its last. */
static bool begins(const struct lysc_node *at, const char *word)
{
	char part[MDCLI_VALUE_LEN];
	struct mdcli_form form;

	for (size_t len = 0; len <= strlen(word); len++) {
		bool any = false;

		snprintf(part, sizeof(part), "%.*s", (int)len, word);
		for (unsigned int k = 0; mdcli_form_at(at, k, &form); k++)
			any = any || mdcli_form_begins(&form, part);
		if (!any) {
			printf("   %s: no form for \"%s\" of %s\n", at->name, part, word);
			return false;
		}
	}
	return true;
}

static unsigned int tried;

/* Every combination of the parts from the i-th on: print, read, compare. */
static bool parts_and_back(const struct lysc_node *at, struct mdcli_value *value, int i)
{
	struct mdcli_value again;
	char text[MDCLI_VALUE_LEN];
	const char **vals;
	bool ok = true;

	if (i == value->form.n) {
		tried++;
		if (!mdcli_word_print(at, value, text, sizeof(text)) ||
		    !read_text(at, text, &again) || !same_value(value, &again)) {
			printf("   %s: %s:%s of %s does not read back\n", at->name, value->part[0],
			       value->part[1], value->form.snode->name);
			return false;
		}
		return strchr(text, ' ') || begins(at, text);
	}
	vals = part_values(value->form.leaf[i]);
	for (uint32_t k = 0; k < darr_len(vals); k++) {
		strlcpy(value->part[i], vals[k], MDCLI_PART_LEN);
		ok = parts_and_back(at, value, i + 1) && ok;
	}
	values_free(vals);
	return ok;
}

static bool number(const char *text, uint64_t max)
{
	return isdigit((unsigned char)text[0]) && !strchr(text, '.') &&
	       strtoull(text, NULL, 10) <= max;
}

/* The type of the word a:b where as2, ipv4 and as4 are taken, NULL for none. */
static const char *expected_type(const char *a, const char *b, bool any)
{
	if (!strcmp(a, "*"))
		return any && number(b, UINT32_MAX) ? "any-global-admin" : NULL;
	if (strchr(a, '.'))
		return number(b, UINT16_MAX) ? "ipv4" : NULL;
	if (number(a, UINT16_MAX) && number(b, UINT32_MAX))
		return "as2";
	if (number(a, UINT32_MAX) && number(b, UINT16_MAX))
		return "as4";
	return NULL;
}

/* Every pair of texts as a word at a node that takes several types. */
static bool words_and_back(const struct lysc_node *at)
{
	const char **texts = NULL, *want;
	char word[128], text[MDCLI_VALUE_LEN];
	struct mdcli_value value;
	struct mdcli_form form;
	bool ok = true, taken, any = mdcli_form_at(at, 3, &form);

	for (size_t i = 0; i < array_size(numbers); i++) {
		snprintf(text, sizeof(text), "%" PRIu64, numbers[i]);
		*darr_append(texts) = strdup(text);
	}
	*darr_append(texts) = strdup("4294967296");
	*darr_append(texts) = strdup("18446744073709551616");
	*darr_append(texts) = strdup("*");
	for (size_t i = 0; i < array_size(addresses); i++)
		*darr_append(texts) = strdup(addresses[i]);

	for (uint32_t i = 0; i < darr_len(texts); i++)
		for (uint32_t k = 0; k < darr_len(texts); k++) {
			tried++;
			want = expected_type(texts[i], texts[k], any);
			snprintf(word, sizeof(word), "%s:%s", texts[i], texts[k]);
			taken = mdcli_word_parse(at, word, &value);
			if (taken != !!want || (taken && strcmp(value.form.snode->name, want)) ||
			    (taken && (!mdcli_word_print(at, &value, text, sizeof(text)) ||
				       strcmp(text, word)))) {
				printf("   %s: %s is %s, not %s\n", at->name, word,
				       taken ? value.form.snode->name : "refused",
				       want ?: "refused");
				ok = false;
			}
		}
	values_free(texts);
	return ok;
}

/* No node takes these. */
static const char *const no_words[] = {
	"",
	":",
	"::",
	"1",
	"1:",
	":1",
	"1::1",
	"1:1:",
	":1:1",
	"1:1:1:1",
	"01:1",
	"1:01",
	"00:1",
	"+1:1",
	"1:+1",
	"-1:1",
	"1:-1",
	" 1:1",
	"1:1 ",
	"1 :1",
	"1: 1",
	"0x1:1",
	"1:0x1",
	"1.10:1",
	"192.0.2:1",
	"192.0.2.01:1",
	"192.0.2.1",
	"192.0.2.256:1",
	"192.0.2.1:",
	"192.0.2.1:65536",
	"4294967296:1",
	"1:4294967296",
	"*",
	"**:1",
	"*:*",
	"1:*",
	"as2:1",
	"1,1",
	"no-export",
	"00000000000000000000000000000000000000000000000000000000000000000000000000000000001:1",
};

static const struct lysc_node *node_named(const char *path)
{
	const struct lysc_node *snode = lys_find_path(ctx, NULL, path, 0);

	if (!snode)
		printf("   no node %s\n", path);
	return snode;
}

static const struct form_case {
	const char *path;
	const char *forms;
} form_cases[] = {
	{ "/frr-policy:policy/community-list/community", "<0-65535>:<0-65535>" },
	{ "/frr-policy:policy/large-community-list/large-community",
	  "<0-4294967295>:<0-4294967295>:<0-4294967295>" },
	{ "/frr-policy:policy/extended-community-list/route-target",
	  "<0-65535>:<0-4294967295> <ipv4-address-no-zone>:<0-65535> <0-4294967295>:<0-65535>" },
	{ "/frr-services:services/vpls/domain/evpn/route-target/import",
	  "<0-65535>:<0-4294967295> <ipv4-address-no-zone>:<0-65535> <0-4294967295>:<0-65535> *:<0-4294967295>" },
	{ "/frr-services:services/vpls/domain/evpn/rd",
	  "<0-65535>:<0-4294967295> <ipv4-address-no-zone>:<0-65535> <0-4294967295>:<0-65535>" },
	{ "/frr-vrf:vrf/frr-services:l3vpn/domain/domain-path-id", "<0-4294967295>:<0-65535>" },
};

static bool form_texts(void)
{
	char all[MDCLI_FORM_LEN * 2], text[MDCLI_FORM_LEN];
	struct mdcli_form form;
	bool ok = true;

	for (size_t i = 0; i < array_size(form_cases); i++) {
		const struct lysc_node *at = node_named(form_cases[i].path);

		all[0] = '\0';
		for (unsigned int k = 0; at && mdcli_form_at(at, k, &form); k++) {
			mdcli_form_text(&form, text, sizeof(text));
			if (k)
				strlcat(all, " ", sizeof(all));
			strlcat(all, text, sizeof(all));
		}
		if (strcmp(all, form_cases[i].forms)) {
			printf("   %s: \"%s\"\n", form_cases[i].path, all);
			ok = false;
		}
	}
	return ok;
}

static const struct begin_case {
	const char *path;
	const char *text;
	unsigned int forms; /* a bit for each form, in their order */
} begin_cases[] = {
	{ "/frr-policy:policy/community-list/community", "", 1 },
	{ "/frr-policy:policy/community-list/community", "645", 1 },
	{ "/frr-policy:policy/community-list/community", "64500:", 1 },
	{ "/frr-policy:policy/community-list/community", "64500:100", 1 },
	{ "/frr-policy:policy/community-list/community", "65536", 0 },
	{ "/frr-policy:policy/community-list/community", "0", 1 },
	{ "/frr-policy:policy/community-list/community", "01", 0 },
	{ "/frr-policy:policy/community-list/community", "70000:", 0 },
	{ "/frr-policy:policy/community-list/community", ":", 0 },
	{ "/frr-policy:policy/community-list/community", "1:1:", 0 },
	{ "/frr-policy:policy/community-list/community", "x", 0 },
	/* an address can begin with any text, the type says no more */
	{ "/frr-policy:policy/extended-community-list/route-target", "", 7 },
	{ "/frr-policy:policy/extended-community-list/route-target", "70000", 6 },
	{ "/frr-policy:policy/extended-community-list/route-target", "70000:", 4 },
	{ "/frr-policy:policy/extended-community-list/route-target", "64500:", 5 },
	{ "/frr-policy:policy/extended-community-list/route-target", "64500:70000", 1 },
	{ "/frr-policy:policy/extended-community-list/route-target", "192.0.2.1:", 2 },
	{ "/frr-services:services/vpls/domain/evpn/route-target/import", "*", 10 },
	{ "/frr-services:services/vpls/domain/evpn/route-target/import", "*:", 8 },
};

static bool half_words(void)
{
	struct mdcli_form form;
	bool ok = true;

	for (size_t i = 0; i < array_size(begin_cases); i++) {
		const struct begin_case *c = &begin_cases[i];
		const struct lysc_node *at = node_named(c->path);
		unsigned int got = 0;

		for (unsigned int k = 0; at && mdcli_form_at(at, k, &form); k++)
			got |= mdcli_form_begins(&form, c->text) ? 1U << k : 0;
		if (!at || got != c->forms) {
			printf("   %s \"%s\": forms %#x, not %#x\n", c->path, c->text, got,
			       c->forms);
			ok = false;
		}
	}
	return ok;
}

static bool part_type_fits(const struct lysc_node *leaf)
{
	LY_DATA_TYPE base = type_of(leaf)->basetype;

	return base == LY_TYPE_UINT16 || base == LY_TYPE_UINT32 ||
	       (base == LY_TYPE_STRING && type_of(leaf)->name &&
		!strcmp(type_of(leaf)->name, "ipv4-address-no-zone"));
}

int main(int argc, char **argv)
{
	bool types = true, parts = true, words = true, refused = true;
	unsigned int several = 0;
	struct mdcli_value value;
	const struct lys_module *module;
	uint32_t idx = 0;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (!schema_load()) {
		check("the schemas load", false);
		return 1;
	}
	while ((module = ly_ctx_get_module_iter(ctx, &idx)))
		if (module->implemented && module->compiled)
			lysc_module_dfs_full(module, add_node, NULL);
	printf("%u nodes\n", darr_len(nodes));
	check("every compact form fits its nodes", forms_fit && darr_len(nodes) > 20);

	for (uint32_t i = 0; i < darr_len(nodes); i++) {
		const struct lysc_node *at = nodes[i];
		struct mdcli_form form;
		unsigned int k;

		for (k = 0; mdcli_form_at(at, k, &form); k++) {
			for (int p = 0; p < form.n; p++)
				if (form.leaf[p] && !part_type_fits(form.leaf[p])) {
					printf("   %s: the type of %s\n", at->name,
					       form.leaf[p]->name);
					types = false;
				}
			value.form = form;
			parts = parts_and_back(at, &value, 0) && parts;
		}
		if (k > 1) {
			several++;
			words = words_and_back(at) && words;
		}
		for (size_t n = 0; n < array_size(no_words); n++)
			if (mdcli_word_parse(at, no_words[n], &value)) {
				printf("   %s takes \"%s\"\n", at->name, no_words[n]);
				refused = false;
			}
	}
	printf("%u values\n", tried);
	check("the parts have types without a colon or a space", types);
	check("every value prints as what reads back to it", parts);
	check("every word is of its type and prints as itself", words && several > 5);
	check("what is no word is refused", refused);
	check("the text of each form", form_texts());
	check("half words and the forms that they can become", half_words());
	darr_free(nodes);
	ly_ctx_destroy(ctx);
	return failed;
}
