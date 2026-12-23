// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * The L2VNI of a bridge domain and the L3VNI of a tenant are for a domain
 * whose transport is VXLAN. What the modules take and what they refuse: a
 * document read as a whole, for every state of the domain an entry names,
 * and an accepted configuration that one commit edits.
 */
#include <zebra.h>

#include "memory.h"
#include "yang.h"

/* the domain "dc", which the entries name, as a document has it */
enum named { VXLAN, NO_TRANSPORT, MISSING };

#define DOMAIN(name, transport) "{\"name\":\"" name "\",\"underlay-vrf\":\"default\"" transport "}"
#define VXLAN_TRANSPORT		",\"transport\":{\"vxlan\":{}}"

/* a second domain with a transport is always there, no entry names it */
static const char *const domains[] = {
	[VXLAN] = DOMAIN("other", VXLAN_TRANSPORT) "," DOMAIN("dc", VXLAN_TRANSPORT),
	[NO_TRANSPORT] = DOMAIN("other", VXLAN_TRANSPORT) "," DOMAIN("dc", ""),
	[MISSING] = DOMAIN("other", VXLAN_TRANSPORT),
};

#define ENTRY(evpn) "\"domain\":[{\"name\":\"dc\",\"evpn\":{" evpn "}}]"
#define VPLS(evpn)  ",\"vpls\":[{\"name\":\"b1\"," ENTRY(evpn) "}]"
#define L3VPN(evpn) ",\"frr-services:l3vpn\":{" ENTRY(evpn) "}"

#define DOCUMENT                                                                                  \
	"{\"frr-services:services\":{\"domain\":[%s]%s},"                                         \
	"\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"},"                            \
	"{\"name\":\"red\",\"type\":\"tenant\"%s}]}"

#define DC	 "/frr-services:services/domain[name='dc']"
#define VPLS_DC	 "/frr-services:services/vpls[name='b1']/domain[name='dc']"
#define L3VPN_DC "/frr-vrf:vrf[name='red']/frr-services:l3vpn/domain[name='dc']"

#define NO_SUCH_DOMAIN "Invalid leafref value \"dc\""
#define NO_KIND	       "Mandatory choice \"kind\""
#define NO_VNI	       "Mandatory node \"vni\""
#define NOT_VXLAN      "When condition"

struct doc_case {
	const char *name;
	enum named named;
	const char *vpls, *l3vpn;
	/* the messages of the refusal, none: the document is valid */
	const char *refusals[2];
};

static const struct doc_case doc_cases[] = {
	{ "vni, vxlan", VXLAN, VPLS("\"vni\":100"), "" },
	{ "vni, no transport", NO_TRANSPORT, VPLS("\"vni\":100"), "", { NOT_VXLAN, NO_KIND } },
	{ "vni, no such domain", MISSING, VPLS("\"vni\":100"), "", { NOT_VXLAN, NO_SUCH_DOMAIN } },
	{ "no vni, vxlan", VXLAN, VPLS(""), "", { NO_VNI } },
	{ "no vni, no transport", NO_TRANSPORT, VPLS(""), "", { NO_KIND } },
	{ "no vni, no such domain", MISSING, VPLS(""), "", { NO_SUCH_DOMAIN } },
	{ "l3vni, vxlan", VXLAN, "", L3VPN("\"l3vni\":100") },
	{ "l3vni, no transport", NO_TRANSPORT, "", L3VPN("\"l3vni\":100"), { NOT_VXLAN, NO_KIND } },
	{ "l3vni, no such domain",
	  MISSING,
	  "",
	  L3VPN("\"l3vni\":100"),
	  { NOT_VXLAN, NO_SUCH_DOMAIN } },
	{ "no l3vni, vxlan", VXLAN, "", L3VPN("") },
	{ "no l3vni, no transport", NO_TRANSPORT, "", L3VPN(""), { NO_KIND } },
	{ "no l3vni, no such domain", MISSING, "", L3VPN(""), { NO_SUCH_DOMAIN } },
};

/* one commit on the document with a vni and an l3vni in "dc": what it takes away, then sets */
struct edit_case {
	const char *name;
	const char *removed[3];
	const char *set[4][2];
	const char *refusal;
};

static const struct edit_case edit_cases[] = {
	{ "the domain goes", { DC }, {}, NO_SUCH_DOMAIN },
	{ "the transport goes", { DC "/transport" }, {}, NO_KIND },
	{ "the kind of the transport goes", { DC "/transport/vxlan" }, {}, NO_KIND },
	{ "the domain goes with its entries", { DC, VPLS_DC, L3VPN_DC } },
	{ "the domain is made again",
	  { DC },
	  { { DC "/underlay-vrf", "default" }, { DC "/transport/vxlan", NULL } } },
	{ "the domain is made again without a transport",
	  { DC },
	  { { DC "/underlay-vrf", "default" } },
	  NO_KIND },
	{ "the transport is made again", { DC "/transport" }, { { DC "/transport/vxlan", NULL } } },
	{ "an entry comes before its domain",
	  {},
	  { { "/frr-services:services/vpls[name='b1']/domain[name='new']/evpn/vni", "200" },
	    { "/frr-vrf:vrf[name='red']/frr-services:l3vpn/domain[name='new']/evpn/l3vni", "300" },
	    { "/frr-services:services/domain[name='new']/underlay-vrf", "default" },
	    { "/frr-services:services/domain[name='new']/transport/vxlan", NULL } } },
	{ "an entry comes with a domain without a transport",
	  {},
	  { { "/frr-services:services/vpls[name='b1']/domain[name='new']/evpn/vni", "200" },
	    { "/frr-services:services/domain[name='new']/underlay-vrf", "default" } },
	  NOT_VXLAN },
};

static int fail;

static void result(const char *kind, const char *name, bool ok)
{
	printf("%s: %s: %s\n", kind, name, ok ? "OK" : "failed");
	if (!ok)
		fail = 1;
}

static struct lyd_node *tree_of(const char *json)
{
	struct lyd_node *tree = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON,
			       LYD_PARSE_STRICT | LYD_PARSE_NO_STATE | LYD_PARSE_ONLY, 0, &tree)) {
		printf("   not taken by the parser: %s\n", ly_last_logmsg());
		exit(1);
	}
	return tree;
}

static struct lyd_node *document(enum named named, const char *vpls, const char *l3vpn)
{
	char *json = asprintfrr(MTYPE_TMP, DOCUMENT, domains[named], vpls, l3vpn);
	struct lyd_node *tree = tree_of(json);

	XFREE(MTYPE_TMP, json);
	return tree;
}

/* validate as a commit does */
static bool valid(struct lyd_node **tree)
{
	ly_err_clean(ly_native_ctx, NULL);
	return !lyd_validate_all(tree, ly_native_ctx,
				 LYD_VALIDATE_NO_STATE | LYD_VALIDATE_MULTI_ERROR, NULL);
}

/* whether one of the errors libyang stored says refusal */
static bool errors_say(const char *refusal)
{
	const struct ly_err_item *e;

	for (e = ly_err_first(ly_native_ctx); e; e = e->next)
		if (e->msg && strstr(e->msg, refusal))
			return true;
	printf("   no error says \"%s\"\n", refusal);
	return false;
}

static void run_document(const struct doc_case *c)
{
	struct lyd_node *tree = document(c->named, c->vpls, c->l3vpn);
	bool ok = valid(&tree) == !c->refusals[0];

	for (size_t i = 0; i < array_size(c->refusals); i++)
		if (c->refusals[i] && !errors_say(c->refusals[i]))
			ok = false;
	result("document", c->name, ok);
	lyd_free_all(tree);
}

static void run_edit(const struct edit_case *c)
{
	struct lyd_node *tree = document(VXLAN, VPLS("\"vni\":100"), L3VPN("\"l3vni\":100"));
	struct lyd_node *node;
	bool ok = valid(&tree);

	for (size_t i = 0; i < array_size(c->removed) && c->removed[i]; i++) {
		node = NULL;
		if (lyd_find_path(tree, c->removed[i], 0, &node) || !node)
			ok = false;
		lyd_free_tree(node);
	}
	for (size_t i = 0; i < array_size(c->set) && c->set[i][0]; i++)
		if (lyd_new_path(tree, ly_native_ctx, c->set[i][0], c->set[i][1], 0, /* dflt-ok */
				 NULL))
			ok = false;
	if (valid(&tree) != !c->refusal || (c->refusal && !errors_say(c->refusal)))
		ok = false;
	result("edit", c->name, ok);
	lyd_free_all(tree);
}

int main(int argc, char **argv)
{
	yang_init(true, false, false);
	yang_module_load("frr-vrf", NULL);
	yang_module_load("frr-services", NULL);

	for (size_t i = 0; i < array_size(doc_cases); i++)
		run_document(&doc_cases[i]);
	for (size_t i = 0; i < array_size(edit_cases); i++)
		run_edit(&edit_cases[i]);

	yang_terminate();
	return fail;
}
