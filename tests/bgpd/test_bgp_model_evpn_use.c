// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What becomes of an EVPN setting of frr-services in bgpd
 * (bgp_model_evpn_use(), bgpd/bgp_model_rules.c):
 * - every row of zsvc_evpn_rows with every value of the facts, 32 of them for
 *   each: waits, refused, applied, or zebra's, with the reason that is due;
 * - every setting of bgpd alone (test_bgp_model_evpn_settings.h) on 36 trees:
 *   the BGP of vrf default there or not, the domain absent, on and with its
 *   transport disabled, RED with and without a BGP, its IP-VRF with an L3VNI,
 *   without one and absent. A setting that is refused is refused by the rules
 *   of the commit in their words, every other one is taken, and the list of
 *   those that wait names exactly the ones that do.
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

#include "bgpd/bgp_evpn_domain_status.h"
#include "bgpd/bgp_model.h"

#include "tests/bgpd/test_bgp_model_evpn_settings.h"

#include "zebra/zebra_services.h"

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

static bool begins(const char *path, const char *with)
{
	return !strncmp(path, with, strlen(with));
}

/* The row whose own path is path: one that stands for what is below it too. */
static const struct zsvc_evpn_row *row_named(const char *path)
{
	const struct zsvc_evpn_row *row;

	for (row = zsvc_evpn_rows; row->path; row++)
		if (!strcmp(row->path, path))
			return row;
	return NULL;
}

/* The use that is due, by a list of the reasons in their order. */
static enum bgp_model_evpn_use due(const struct zsvc_evpn_row *row,
				   const struct bgp_model_evpn_facts *f)
{
	bool node = begins(row->path, "evpn/"), tenant = begins(row->path, "l3vpn/evpn/");
	bool ipvrf = begins(row->path, "l3vpn/domain"), bd = begins(row->path, "vpls/domain");
	bool of_domain = node || tenant || ipvrf || bd || begins(row->path, "domain");
	const struct {
		bool holds;
		enum bgp_model_evpn_use use;
	} order[] = {
		{ row->owners != ZSVC_OWNER_BGPD, BGP_MODEL_EVPN_USE_ZEBRA },
		{ tenant && !f->ipvrf, BGP_MODEL_EVPN_USE_REFUSED_NO_IPVRF },
		{ ipvrf && !f->tenant_bgp, BGP_MODEL_EVPN_USE_REFUSED_NO_AS },
		{ of_domain && !f->domain, BGP_MODEL_EVPN_USE_WAITS_DOMAIN },
		{ of_domain && f->transport_disabled, BGP_MODEL_EVPN_USE_WAITS_TRANSPORT },
		{ of_domain && !f->underlay_bgp, BGP_MODEL_EVPN_USE_WAITS_UNDERLAY_BGP },
		{ tenant && !f->tenant_bgp, BGP_MODEL_EVPN_USE_WAITS_TENANT_BGP },
	};
	unsigned int i;

	for (i = 0; i < array_size(order); i++)
		if (order[i].holds)
			return order[i].use;
	return BGP_MODEL_EVPN_USE_APPLIED;
}

static void row_cases(void)
{
	const struct zsvc_evpn_row *row;
	struct bgp_model_evpn_facts f;
	enum bgp_model_evpn_use use;
	unsigned int bits, i, rows = 0;
	bool as_due = true, waits = true, known = true, every = true;

	for (row = zsvc_evpn_rows; row->path; row++) {
		rows++;
		for (bits = 0; bits < 32; bits++) {
			f = (struct bgp_model_evpn_facts){
				.domain = bits & 1,
				.transport_disabled = bits & 2,
				.underlay_bgp = bits & 4,
				.ipvrf = bits & 8,
				.tenant_bgp = bits & 16,
			};
			use = bgp_model_evpn_use(row, &f);
			if (use != due(row, &f)) {
				printf("%s with %u: %d\n", row->path, bits, use);
				as_due = false;
			}
			if ((use >= BGP_MODEL_EVPN_USE_WAITS_DOMAIN &&
			     use <= BGP_MODEL_EVPN_USE_WAITS_TENANT_BGP) !=
			    !!bgp_model_evpn_waits_for(use))
				waits = false;
		}
		if (row->owners != ZSVC_OWNER_BGPD || begins(row->path, "ethernet-segment"))
			continue;
		for (i = 0; i < array_size(settings); i++)
			if (!strcmp(settings[i].row, row->path))
				break;
		if (i == array_size(settings)) {
			printf("no setting of the row %s\n", row->path);
			every = false;
		}
	}
	for (i = 0; i < array_size(settings); i++) {
		row = row_named(settings[i].row);
		if (row && row->owners == ZSVC_OWNER_BGPD)
			continue;
		printf("%s is no row of bgpd alone\n", settings[i].row);
		known = false;
	}
	printf("%u rows\n", rows);
	check("every row with every fact has the use that is due", as_due && rows);
	check("what waits has a reason, nothing else has one", waits);
	check("the settings of this program are of rows of bgpd alone", known);
	check("every row of bgpd alone but a segment's has a setting here", every);
	check("a disabled transport has the domain's words",
	      !strcmp(bgp_model_evpn_waits_for(BGP_MODEL_EVPN_USE_WAITS_TRANSPORT),
		      evpn_domain_reason_str(EVPN_DOMAIN_REASON_TRANSPORT_DISABLED)));
	check("an underlay without BGP has the domain's words",
	      !strcmp(bgp_model_evpn_waits_for(BGP_MODEL_EVPN_USE_WAITS_UNDERLAY_BGP),
		      evpn_domain_reason_str(EVPN_DOMAIN_REASON_NO_UNDERLAY_BGP)));
}

/* What the list of the settings that wait told. */
struct told {
	unsigned int count;
	enum bgp_model_evpn_use use;
	bool one_use;
};

static void tell(const struct lyd_node *setting, enum bgp_model_evpn_use use, void *arg)
{
	struct told *told = arg;

	if (!told->count++)
		told->use = use;
	else if (told->use != use)
		told->one_use = false;
}

/* What went wrong on the trees */
struct wrong {
	unsigned int parse, refused, taken, listed;
};

static void tree_case(const struct tree *t, struct wrong *wrong)
{
	const struct zsvc_evpn_row *row = row_named(t->set->row);
	bool written = tree_writes(t), refused;
	struct told told = { .one_use = true };
	const struct lyd_node *red;
	struct bgp_model_evpn_facts facts;
	enum bgp_model_evpn_use use;
	struct lyd_node *dnode = NULL;
	struct nb_config *config;
	const char *text = NULL;
	char json[8192], errmsg[1024] = "";

	tree_json(t, json, sizeof(json));
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("%s does not parse: %s\n", json, ly_last_errmsg());
		lyd_free_all(dnode);
		wrong->parse++;
		return;
	}
	red = bgp_model_vrf_named(dnode, "RED");
	bgp_model_evpn_facts_get(dnode, red, &facts);
	use = bgp_model_evpn_use(row, &facts);
	if (written && use == BGP_MODEL_EVPN_USE_REFUSED_NO_IPVRF)
		text = BGP_MODEL_EVPN_RT2_NO_DOMAIN;
	else if (written && use == BGP_MODEL_EVPN_USE_REFUSED_NO_AS)
		text = "vrf RED: " BGP_MODEL_TENANT_NO_AS;
	/* the L3VNI of the entry gives RED its BGP by itself */
	else if (t->domain != DOMAIN_NONE && t->entry == ENTRY_L3VNI && !facts.tenant_bgp)
		text = "vrf RED: " BGP_MODEL_TENANT_NO_AS;
	config = nb_config_new(dnode);
	refused = bgp_model_instance_rules(config, NULL, errmsg, sizeof(errmsg)) != NB_OK;
	if (text && (!refused || !strstr(errmsg, text)) && !wrong->refused++)
		printf("%s: got '%s' where '%s' was due\n", json, errmsg, text);
	if (!text && refused && !wrong->taken++)
		printf("%s: refused: %s\n", json, errmsg);
	bgp_model_evpn_waiting(config->dnode, tell, &told);
	if (told.count != (written && bgp_model_evpn_waits_for(use) ? t->set->nodes : 0) ||
	    !told.one_use || (told.count && told.use != use)) {
		if (!wrong->listed++)
			printf("%s: %u wait with %d, the setting has %d\n", json, told.count,
			       told.use, use);
	}
	nb_config_free(config);
}

static void tree_cases(void)
{
	struct wrong wrong = {};
	unsigned int i, n, trees = 0;
	struct tree t;

	for (i = 0; i < array_size(settings); i++)
		for (n = 0; n < 2 * 3 * 2 * 3; n++) {
			t = (struct tree){
				.as = n % 2 ? 65001 : 0,
				.domain = n / 2 % 3,
				.red_as = n / 6 % 2 ? 65010 : 0,
				.entry = n / 12,
				.set = &settings[i],
			};
			tree_case(&t, &wrong);
			trees++;
		}
	printf("%u trees\n", trees);
	check("every tree is one of the schema", !wrong.parse);
	check("a refused setting is refused by the rules, in their words", !wrong.refused);
	check("every other setting is taken", !wrong.taken);
	check("the list names what waits and nothing else", !wrong.listed);
	bgp_model_evpn_waiting(NULL, tell, NULL);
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

	row_cases();
	tree_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
