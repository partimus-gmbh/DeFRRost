// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The vrrp sets of a bridge domain from its entry in the running
 * configuration to the one of a commit (vrrp_services_vpls_sets()), on
 * trees of vrrpd's schema: a set whose configuration is unchanged is left
 * alone, a changed one applied again in place, a bridge domain that
 * changes its tenant renews every set (it is a new bridge domain), a
 * deleted one unconfigures them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "darr.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "memory.h"
#include "northbound.h"
#include "printfrr.h"
#include "yang.h"
#include "zclient.h"

#include "vrrpd/vrrp.h"
#include "vrrpd/vrrp_backend.h"

/* what vrrpd/vrrp_main.c has for the rest of vrrpd */
DEFINE_MGROUP(VRRPD, "vrrpd");
struct zebra_privs_t vrrp_privs;
struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = { VRRP_YANG_MODULES };

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* the entries default, T and U, and the bridge domain bd with the members vpls */
#define TREE(vpls)                                                                                \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"},"                           \
	"{\"name\":\"T\",\"type\":\"tenant\"},{\"name\":\"U\",\"type\":\"tenant\"}],"             \
	"\"frr-services:services\":{\"vpls\":[{\"name\":\"bd\"" vpls "}]}}"
#define IRB(prio)                                                                                 \
	",\"irb\":{\"dataplane\":{\"linux\":{\"unique-on-interface\":\"svi\"}},"                  \
	"\"unique\":{\"ipv4\":{\"address\":[\"10.0.0.2/24\"]}},"                                  \
	"\"anycast\":[{\"name\":\"gw\",\"redundancy-mode\":\"vrrp\",\"vrrp\":{\"group-id\":2,"    \
	"\"priority\":" prio "},\"ipv4\":[\"10.0.0.1\"]}]}"
#define ON_T(prio)	 TREE(",\"vrf\":\"T\"" IRB(prio))
#define ON_U(prio)	 TREE(",\"vrf\":\"U\"" IRB(prio))
#define ON_DEFAULT(prio) TREE(",\"vrf\":\"default\"" IRB(prio))

static struct lyd_node *parsed(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		fprintf(stderr, "cannot parse: %s\n", ly_last_errmsg());
		lyd_free_all(dnode);
		return NULL;
	}
	return dnode;
}

static const struct lyd_node *bd_of(const struct lyd_node *tree)
{
	return tree ? yang_dnode_get(tree, "/frr-services:services/vpls[name='bd']") : NULL;
}

/*
 * The commit from the tree of from (NULL: no entry) to the tree of to
 * (NULL: deleted): how many times the set gw is among the changed sets,
 * and whether it is configured after.
 */
static void commit(const char *name, const char *from, const char *to, unsigned int want_times,
		   bool want_configured)
{
	struct lyd_node *a = from ? parsed(from) : NULL, *b = to ? parsed(to) : NULL;
	struct vrrp_svc_set **changed = NULL, **i;
	unsigned int times = 0;
	bool configured = false, ok;

	/* the running configuration's sets first: none, then those of from */
	vrrp_services_vpls_sets("bd", NULL, NULL, &changed);
	vrrp_services_vpls_sets("bd", NULL, bd_of(a), &changed);
	darr_reset(changed);

	vrrp_services_vpls_sets("bd", bd_of(a), bd_of(b), &changed);
	darr_foreach_p (changed, i) {
		const struct zapi_svc_vrrp_key *key = vrrp_svc_set_key(*i);

		if (!strcmp(key->vpls, "bd") && !strcmp(key->set, "gw")) {
			times++;
			configured = vrrp_svc_set_configured(*i);
		}
	}
	ok = (!from || a) && (!to || b) && times == want_times &&
	     (!times || configured == want_configured);
	if (!ok)
		fprintf(stderr, "%s: %u times, configured %d\n", name, times, configured);
	check(name, ok);
	darr_free(changed);
	lyd_free_all(a);
	lyd_free_all(b);
}

int main(int argc, char **argv)
{
	master = event_master_create("test");
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_load_modules(modules, array_size(modules), false);

	commit("a new bridge domain configures its set", NULL, ON_T("100"), 1, true);
	commit("the same configuration changes nothing", ON_T("100"), ON_T("100"), 0, false);
	commit("a changed priority applies the set again", ON_T("100"), ON_T("200"), 1, true);
	commit("a tenant change renews the set", ON_T("100"), ON_U("100"), 2, true);
	commit("the default VRF as tenant changed to T renews the set", ON_DEFAULT("100"),
	       ON_T("100"), 2, true);
	commit("the tenant and the irb removed unconfigure the set", ON_T("100"), TREE(""), 1,
	       false);
	commit("the irb removed unconfigures the set", ON_T("100"), TREE(",\"vrf\":\"T\""), 1,
	       false);
	commit("the bridge domain deleted unconfigures the set", ON_T("100"), NULL, 1, false);

	vrrp_services_fini();
	printf("end.\n");
	return failed;
}
