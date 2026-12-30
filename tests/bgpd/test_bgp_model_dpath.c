// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The domain ids of D-PATH in a tree (bgpd/bgp_model_dpath.c), on trees of the real
 * schema: what the schema takes as an id, the id that a tenant has, and what a commit
 * refuses. Two tenants in every arrangement of ids, imports and leaking with the VPN
 * table, one of them vrf default in half of them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_dpath.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The ways in which a tenant can have an id */
enum has {
	/* no entry in the domain */
	HAS_NO_ENTRY,
	/* an entry that says nothing */
	HAS_ENTRY,
	HAS_L3VNI,
	HAS_WRITTEN_A,
	HAS_WRITTEN_B,
	HAS_WRITTEN_A_AND_L3VNI,
	/* written, and what the domain makes from the l3vni of the first tenant */
	HAS_WRITTEN_AS_MADE,
	HAS_KINDS,
};

static const struct bgp_dpath_id id_a = { 65000, 101 }, id_b = { 65000, 102 }, id_made = { 101, 1 };

/* What the tree of one case says */
struct tree {
	/* the first tenant is vrf default */
	bool with_default;
	enum has has[2];
	/* the domain makes ids, with 1 */
	bool makes;
	/* tenant n imports from the other one */
	bool imports[2];
	/* tenant n leaks with the VPN table */
	bool vpn[2];
};

static const char *name_of(const struct tree *t, unsigned int n)
{
	if (n)
		return "t";
	return t->with_default ? "default" : "s";
}

static void entry_json(enum has has, unsigned int n, char *text, size_t size)
{
	const unsigned int l3vni = 101 + n;
	const struct bgp_dpath_id *id = NULL;

	text[0] = '\0';
	switch (has) {
	case HAS_NO_ENTRY:
	case HAS_KINDS:
		return;
	case HAS_ENTRY:
	case HAS_L3VNI:
		break;
	case HAS_WRITTEN_A:
	case HAS_WRITTEN_A_AND_L3VNI:
		id = &id_a;
		break;
	case HAS_WRITTEN_B:
		id = &id_b;
		break;
	case HAS_WRITTEN_AS_MADE:
		id = &id_made;
		break;
	}
	snprintfrr(text, size, ",'frr-services:l3vpn':{'domain':[{'name':'dc'");
	if (id)
		snprintfrr(text + strlen(text), size - strlen(text),
			   ",'domain-path-id':{'global-admin':%u,'local-admin':%u}",
			   id->global_admin, id->local_admin);
	if (has == HAS_L3VNI || has == HAS_WRITTEN_A_AND_L3VNI)
		snprintfrr(text + strlen(text), size - strlen(text), ",'evpn':{'l3vni':%u}", l3vni);
	snprintfrr(text + strlen(text), size - strlen(text), "}]}");
}

/* The first tenant imports for IPv4 and gives to the VPN table, the second the other way */
static void bgp_json(const struct tree *t, unsigned int n, char *text, size_t size)
{
	char import[96] = "";

	if (t->imports[n])
		snprintfrr(import, sizeof(import), "'import-from-instance':[{'instance':'%s'}]",
			   name_of(t, !n));
	snprintfrr(text, size,
		   ",'frr-bgp:bgp':{'autonomous-system':65001,'address-family':{"
		   "'%s':{'vpn-leaking':{%s%s%s}}}}",
		   n ? "ipv6-unicast" : "ipv4-unicast", import,
		   t->imports[n] && t->vpn[n] ? "," : "",
		   !t->vpn[n] ? ""
		   : n	      ? "'import-from-vpn':true"
			      : "'export-to-vpn':true");
}

static struct lyd_node *parsed(char *json)
{
	struct lyd_node *dnode = NULL;

	for (char *at = json; *at; at++)
		if (*at == '\'')
			*at = '"';
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		lyd_free_all(dnode);
		return NULL;
	}
	return dnode;
}

static struct lyd_node *tree_of(const struct tree *t)
{
	char json[4096], entry[2][256], bgp[2][512];

	for (unsigned int n = 0; n < 2; n++) {
		entry_json(t->has[n], n, entry[n], sizeof(entry[n]));
		bgp_json(t, n, bgp[n], sizeof(bgp[n]));
	}
	snprintfrr(json, sizeof(json),
		   "{'frr-services:services':{'domain':[{"
		   "'name':'dc','underlay-vrf':'default','transport':{'vxlan':{}}%s}]},'frr-vrf:vrf':[{"
		   "'name':'default','type':'shared'%s%s}%s%s%s%s,{"
		   "'name':'t','type':'tenant'%s%s}]}",
		   t->makes ? ",'auto-domain-path-id':{'from-l3vni':{'local-admin':1}}" : "",
		   t->with_default ? entry[0] : "", t->with_default ? bgp[0] : "",
		   t->with_default ? "" : ",{'name':'s','type':'tenant'",
		   t->with_default ? "" : entry[0], t->with_default ? "" : bgp[0],
		   t->with_default ? "" : "}", entry[1], bgp[1]);
	return parsed(json);
}

static bool same(const struct bgp_dpath_id *a, const struct bgp_dpath_id *b)
{
	return a->global_admin == b->global_admin && a->local_admin == b->local_admin;
}

/* The id that tenant n has in t, by the words of the schema */
static enum bgp_model_dpath_source due(const struct tree *t, unsigned int n,
				       struct bgp_dpath_id *id)
{
	switch (t->has[n]) {
	case HAS_NO_ENTRY:
	case HAS_ENTRY:
	case HAS_KINDS:
		break;
	case HAS_L3VNI:
		if (!t->makes)
			break;
		*id = (struct bgp_dpath_id){ 101 + n, 1 };
		return BGP_MODEL_DPATH_FROM_L3VNI;
	case HAS_WRITTEN_A:
	case HAS_WRITTEN_A_AND_L3VNI:
		*id = id_a;
		return BGP_MODEL_DPATH_WRITTEN;
	case HAS_WRITTEN_B:
		*id = id_b;
		return BGP_MODEL_DPATH_WRITTEN;
	case HAS_WRITTEN_AS_MADE:
		*id = id_made;
		return BGP_MODEL_DPATH_WRITTEN;
	}
	return BGP_MODEL_DPATH_NONE;
}

struct counts {
	unsigned int trees, wrong_id, wrong, accepted, twice, one_side, vpn;
};

static void one_tree(const struct tree *t, struct counts *counts)
{
	struct lyd_node *tree = tree_of(t);
	enum bgp_model_dpath_source source[2];
	struct bgp_dpath_id id[2] = {};
	char errmsg[1024] = "";
	bool twice, one_side, vpn, refused, by_right = false;

	assert(tree);
	counts->trees++;
	for (unsigned int n = 0; n < 2; n++) {
		const struct lyd_node *vrf = bgp_model_vrf_named(tree, name_of(t, n));
		struct bgp_dpath_tenant tenant;

		source[n] = due(t, n, &id[n]);
		if (bgp_model_dpath_tenant(vrf, &tenant) != source[n] ||
		    tenant.has_id != (source[n] != BGP_MODEL_DPATH_NONE) ||
		    !same(&tenant.id, &id[n]))
			counts->wrong_id++;
	}
	twice = source[0] && source[1] && same(&id[0], &id[1]);
	/* vrf default is a tenant once it has an id. Without one a leak with it is taken. */
	one_side = !source[0] != !source[1] && (t->imports[0] || t->imports[1]) &&
		   !(t->with_default && !source[0]);
	vpn = (source[0] && t->vpn[0]) || (source[1] && t->vpn[1]);

	refused = bgp_model_dpath_rules(tree, errmsg, sizeof(errmsg)) != NB_OK;
	if (strstr(errmsg, BGP_MODEL_DPATH_TWICE))
		by_right = twice;
	else if (strstr(errmsg, BGP_MODEL_DPATH_ONE_SIDE))
		by_right = one_side;
	else if (strstr(errmsg, BGP_MODEL_DPATH_VPN))
		by_right = vpn;
	if (refused != (twice || one_side || vpn) || (refused && !by_right)) {
		if (!counts->wrong++)
			printf("%s and t, ids %u and %u, makes %u, imports %u %u, vpn %u %u: '%s'\n",
			       name_of(t, 0), t->has[0], t->has[1], t->makes, t->imports[0],
			       t->imports[1], t->vpn[0], t->vpn[1], errmsg);
	}
	counts->accepted += !refused;
	counts->twice += refused && twice;
	counts->one_side += refused && one_side && !twice && !vpn;
	counts->vpn += refused && vpn && !twice && !one_side;
	lyd_free_all(tree);
}

static void every_tree(void)
{
	struct counts counts = {};

	for (unsigned int bits = 0; bits < 64; bits++)
		for (enum has s = 0; s < HAS_KINDS; s++)
			for (enum has u = 0; u < HAS_KINDS; u++) {
				const struct tree t = {
					.with_default = bits & 1,
					.makes = bits & 2,
					.has = { s, u },
					.imports = { bits & 4, bits & 8 },
					.vpn = { bits & 16, bits & 32 },
				};

				one_tree(&t, &counts);
			}
	printf("%u trees: %u taken, refused for one id twice %u, for one side alone %u, for the VPN table alone %u\n",
	       counts.trees, counts.accepted, counts.twice, counts.one_side, counts.vpn);
	check("every tree: the id of each tenant", counts.trees && !counts.wrong_id);
	check("every tree: what is refused, and for what",
	      !counts.wrong && counts.accepted && counts.twice && counts.one_side && counts.vpn);
}

/* vrf default and t import from each other in one address family, each with an id or none */
static void default_pairs(void)
{
	static const char *const family[] = { "ipv4-unicast", "ipv6-unicast" };

	for (unsigned int pair = 0; pair < 4; pair++) {
		const bool of_default = pair & 1, of_t = pair & 2;
		bool good = true;
		char name[80];

		for (unsigned int way = 0; way < 4; way++) {
			const bool to_t = way & 1;
			char json[2048], import[256], errmsg[512] = "";
			struct lyd_node *tree;
			bool refused;

			snprintfrr(import, sizeof(import),
				   ",'frr-bgp:bgp':{'autonomous-system':65001,'address-family':{'%s':{"
				   "'vpn-leaking':{'import-from-instance':[{'instance':'%s'}]}}}}",
				   family[way / 2], to_t ? "default" : "t");
			snprintfrr(json, sizeof(json),
				   "{'frr-services:services':{'domain':[{'name':'dc','underlay-vrf':'default',"
				   "'transport':{'vxlan':{}}}]},'frr-vrf:vrf':[{'name':'default','type':'shared'%s%s},"
				   "{'name':'t','type':'tenant'%s%s}]}",
				   of_default
					   ? ",'frr-services:l3vpn':{'domain':[{'name':'dc','domain-path-id':{'global-admin':65000,'local-admin':1}}]}"
					   : "",
				   to_t ? "" : import,
				   of_t ? ",'frr-services:l3vpn':{'domain':[{'name':'dc','domain-path-id':{'global-admin':65000,'local-admin':2}}]}"
					: "",
				   to_t ? import : "");
			tree = parsed(json);
			assert(tree);
			refused = bgp_model_dpath_rules(tree, errmsg, sizeof(errmsg)) != NB_OK;
			good &= refused == (of_default && !of_t) &&
				(!refused || strstr(errmsg, BGP_MODEL_DPATH_ONE_SIDE));
			lyd_free_all(tree);
		}
		snprintfrr(name, sizeof(name), "vrf default with%s id, t with%s",
			   of_default ? " an" : "out", of_t ? " one" : "out");
		check(name, good);
	}
}

/* What the schema says about ids: a tenant with id, or a domain that makes them with local */
static void schema_case(const char *name, const char *id, const char *local, bool taken)
{
	char json[1024];
	struct lyd_node *tree;

	snprintfrr(json, sizeof(json),
		   "{'frr-services:services':{'domain':[{"
		   "'name':'dc','underlay-vrf':'default','transport':{'vxlan':{}},'auto-domain-path-id':{"
		   "'from-l3vni':{%s}}}]},'frr-vrf:vrf':[{"
		   "'name':'default','type':'shared'},{"
		   "'name':'s','type':'tenant','frr-services:l3vpn':{"
		   "'domain':[{'name':'dc','domain-path-id':{%s}}]}}]}",
		   local, id);
	tree = parsed(json);
	check(name, !tree == !taken);
	lyd_free_all(tree);
}

static void schema_cases(void)
{
	schema_case("schema: 65000:101", "'global-admin':65000,'local-admin':101", "", true);
	schema_case("schema: the highest id", "'global-admin':4294967295,'local-admin':65535", "",
		    true);
	schema_case("schema: 0:1", "'global-admin':0,'local-admin':1", "", true);
	schema_case("schema: 1:0", "'global-admin':1,'local-admin':0", "", true);
	schema_case("schema: 0:0", "'global-admin':0,'local-admin':0", "", false);
	schema_case("schema: the first number alone", "'global-admin':65000", "", false);
	schema_case("schema: the second number alone", "'local-admin':101", "", false);
	schema_case("schema: 65000:65536", "'global-admin':65000,'local-admin':65536", "", false);
	schema_case("schema: made ids with 0", "", "'local-admin':0", true);
	schema_case("schema: made ids with 65535", "", "'local-admin':65535", true);
	schema_case("schema: made ids with 65536", "", "'local-admin':65536", false);
}

static void words_case(const char *name, const struct tree *t, const char *want)
{
	struct lyd_node *tree = tree_of(t);
	char errmsg[1024] = "";
	int ret = bgp_model_dpath_rules(tree, errmsg, sizeof(errmsg));

	if (ret != NB_ERR_VALIDATION || strcmp(errmsg, want))
		printf("got '%s'\nfor '%s'\n", errmsg, want);
	check(name, ret == NB_ERR_VALIDATION && !strcmp(errmsg, want));
	lyd_free_all(tree);
}

#define X_BGP(vrf)   "/frr-vrf:vrf[name='" vrf "']/frr-bgp:bgp/address-family/"
#define X_S	     X_BGP("s") "ipv4-unicast/vpn-leaking/"
#define X_T	     X_BGP("t") "ipv6-unicast/vpn-leaking/"
#define X_S_FROM_T   X_S "import-from-instance[instance='t']: "
#define X_T_FROM_S   X_T "import-from-instance[instance='s']: "
#define T_ALONE	     "vrf t has the domain-path-id 65000:102 and vrf s has none: "
#define T_ALONE_MADE "vrf t has the domain-path-id 102:1 (from its l3vni) and vrf s has none: "

static void words_cases(void)
{
	words_case("words: one id written twice",
		   &(struct tree){ .has = { HAS_WRITTEN_A, HAS_WRITTEN_A } },
		   "domain-path-id 65000:101 is in vrf s and in vrf t: " BGP_MODEL_DPATH_TWICE);
	words_case("words: a written id and a made one",
		   &(struct tree){ .has = { HAS_L3VNI, HAS_WRITTEN_AS_MADE }, .makes = true },
		   "domain-path-id 101:1 is in vrf s (from its l3vni) and in vrf t: " BGP_MODEL_DPATH_TWICE);
	words_case("words: the importer has none",
		   &(struct tree){ .has = { HAS_ENTRY, HAS_WRITTEN_B }, .imports = { true } },
		   X_S_FROM_T T_ALONE BGP_MODEL_DPATH_ONE_SIDE);
	words_case("words: the source has none",
		   &(struct tree){ .has = { HAS_NO_ENTRY, HAS_L3VNI },
				   .makes = true,
				   .imports = { false, true } },
		   X_T_FROM_S T_ALONE_MADE BGP_MODEL_DPATH_ONE_SIDE);
	words_case("words: a tenant with an id gives to the VPN table",
		   &(struct tree){ .has = { HAS_WRITTEN_A, HAS_WRITTEN_B }, .vpn = { true } },
		   X_S
		   "export-to-vpn: vrf s has the domain-path-id 65000:101: " BGP_MODEL_DPATH_VPN);
	words_case("words: a tenant with an id takes from the VPN table",
		   &(struct tree){ .has = { HAS_ENTRY, HAS_WRITTEN_B }, .vpn = { true, true } },
		   X_T
		   "import-from-vpn: vrf t has the domain-path-id 65000:102: " BGP_MODEL_DPATH_VPN);
}

/* The rules of a commit ask these ones */
static void commit_cases(void)
{
	const struct tree t = { .has = { HAS_WRITTEN_A, HAS_WRITTEN_A } };
	const struct tree sound = { .has = { HAS_WRITTEN_A, HAS_WRITTEN_B } };
	struct nb_config *config;
	char errmsg[1024] = "";
	int ret;

	config = nb_config_new(tree_of(&t));
	ret = bgp_model_instance_rules(config, NULL, errmsg, sizeof(errmsg));
	check("commit: one id twice is refused",
	      ret == NB_ERR_VALIDATION && strstr(errmsg, BGP_MODEL_DPATH_TWICE));
	nb_config_free(config);
	config = nb_config_new(tree_of(&sound));
	errmsg[0] = '\0';
	ret = bgp_model_instance_rules(config, NULL, errmsg, sizeof(errmsg));
	if (ret != NB_OK)
		printf("got '%s'\n", errmsg);
	check("commit: an id each is taken", ret == NB_OK);
	nb_config_free(config);
	check("commit: no tree", bgp_model_dpath_rules(NULL, errmsg, sizeof(errmsg)) == NB_OK);
}

/* Tenants that all import from the first one: one walk over them, and no search by name */
static void cost_case(unsigned int tenants)
{
	const size_t size = 512 + 512 * (size_t)tenants;
	char *json = calloc(1, size), name[64], errmsg[1024] = "";
	size_t at, steps, looks;
	struct lyd_node *tree;
	int ret;

	at = snprintfrr(json, size,
			"{'frr-services:services':{'domain':[{"
			"'name':'dc','underlay-vrf':'default','transport':{'vxlan':{}},'auto-domain-path-id':{"
			"'from-l3vni':{'local-admin':1}}}]},'frr-vrf:vrf':[{"
			"'name':'default','type':'shared'}");
	for (unsigned int n = 0; n < tenants; n++)
		at += snprintfrr(json + at, size - at,
				 ",{'name':'t%u','type':'tenant','frr-services:l3vpn':{'domain':[{"
				 "'name':'dc','evpn':{'l3vni':%u}}]},'frr-bgp:bgp':{'address-family':{"
				 "'ipv4-unicast':{'vpn-leaking':{'import-from-instance':[{"
				 "'instance':'t%u'}]}}}}}",
				 n, 1000 + n, n ? 0 : 1);
	snprintfrr(json + at, size - at, "]}");
	tree = parsed(json);
	steps = bgp_model_tenant_steps();
	looks = bgp_model_tenant_looks();
	ret = tree ? bgp_model_dpath_rules(tree, errmsg, sizeof(errmsg)) : NB_ERR;
	snprintfrr(name, sizeof(name), "cost: %u tenants", tenants);
	check(name, ret == NB_OK && bgp_model_tenant_steps() - steps <= tenants + 2 &&
			    bgp_model_tenant_steps() - steps >= tenants &&
			    bgp_model_tenant_looks() == looks);
	lyd_free_all(tree);
	free(json);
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

	schema_cases();
	every_tree();
	default_pairs();
	words_cases();
	commit_cases();
	cost_case(3);
	cost_case(300);

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
