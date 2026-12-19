// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The vrrp sets of a bridge domain from its entry in the running
 * configuration to the one of a commit (vrrp_services_vpls_sets()), on
 * trees of vrrpd's schema: a set whose configuration is unchanged is left
 * alone, a changed one applied again in place, a bridge domain that
 * changes its tenant has other sets (it is a new bridge domain), a deleted
 * one unconfigures them.
 *
 * Then the commits and zebra's bindings (vrrp_services_binding()) in every
 * order: a tenant change, the tenant and the irb removed, an irb added,
 * the bridge domain deleted and created again, the tenant's entry made
 * again (zebra binds anew, the bridge domain is unchanged). After every
 * event a set runs only on a binding zebra sent for it, of its own tenant,
 * and only the set of the tenant vrrpd has configured runs.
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
 * (NULL: deleted): how many times tenant's set gw is among the changed
 * sets, and whether it is configured after.
 */
static void commit(const char *name, const char *from, const char *to, const char *tenant,
		   unsigned int want_times, bool want_configured)
{
	struct lyd_node *a = from ? parsed(from) : NULL, *b = to ? parsed(to) : NULL;
	struct vrrp_svc_set **changed = NULL, **i;
	unsigned int times = 0;
	bool configured = false, ok;

	/* the running configuration's sets first: none, then those of from */
	vrrp_services_vpls_sets("bd", NULL, &changed);
	vrrp_services_vpls_sets("bd", bd_of(a), &changed);
	darr_reset(changed);

	vrrp_services_vpls_sets("bd", bd_of(b), &changed);
	darr_foreach_p (changed, i) {
		const struct zapi_svc_vrrp_key *key = vrrp_svc_set_key(*i);

		if (!strcmp(key->vpls, "bd") && !strcmp(key->tenant, tenant) &&
		    !strcmp(key->set, "gw")) {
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

/* ------------------------------------------------------------------ */
/* the configuration and zebra's bindings in every order               */
/* ------------------------------------------------------------------ */

/*
 * An event vrrpd receives: a commit of the bridge domain's entry (tree,
 * NULL for its deletion) or a binding of zebra for the set gw of a tenant,
 * bound to dev on SVI 10 (dev 0: not bound).
 */
struct event_in {
	const char *tree; /* a commit when tenant is NULL */
	const char *tenant;
	uint32_t gen;
	ifindex_t dev;
};

#define COMMIT(t)     { .tree = (t) }
#define BIND(t, g, d) { .tenant = (t), .gen = (g), .dev = (d) }
#define MAX_EVENTS    4

static const char *const tenants[] = { "T", "U", "" };
/* the tenant of the bridge domain as vrrpd has it configured, NULL for no set */
static const char *configured_tenant;

static const char *tenant_of_tree(const char *tree)
{
	if (!tree || !strstr(tree, "\"anycast\""))
		return NULL;
	return strstr(tree, "\"vrf\":\"U\"") ? "U" : "T";
}

static void deliver(const struct event_in *e)
{
	if (!e->tenant) {
		struct lyd_node *t = e->tree ? parsed(e->tree) : NULL;

		vrrp_services_vpls_apply("bd", bd_of(t));
		lyd_free_all(t);
		configured_tenant = tenant_of_tree(e->tree);
		return;
	}

	struct zapi_svc_vrrp_binding b = { .generation = e->gen, .bound = e->dev != 0 };

	strlcpy(b.key.vpls, "bd", sizeof(b.key.vpls));
	strlcpy(b.key.tenant, e->tenant, sizeof(b.key.tenant));
	strlcpy(b.key.set, "gw", sizeof(b.key.set));
	b.key.family = AF_INET;
	if (b.bound) {
		b.parent = 10;
		b.device = e->dev;
	}
	vrrp_services_binding(&b);
}

/*
 * After each event: a set runs only on the binding zebra sent for it, of
 * its own tenant, and only the set of the tenant vrrpd has configured for
 * the bridge domain runs.
 */
static bool consistent(void)
{
	for (unsigned int t = 0; t < array_size(tenants); t++) {
		const struct vrrp_svc_set *s = vrrp_services_set_find("bd", tenants[t], "gw");
		const struct zapi_svc_vrrp_binding *b = s ? vrrp_services_runs_on(s, 0) : NULL;

		if (!b)
			continue;
		if (strcmp(b->key.tenant, tenants[t]) || !vrrp_svc_set_configured(s) ||
		    !configured_tenant || strcmp(configured_tenant, tenants[t]))
			return false;
	}
	return true;
}

/* At the end: the configured tenant's set runs on want (0: it does not run), no other set is left. */
static bool settled(uint32_t want)
{
	for (unsigned int t = 0; t < array_size(tenants); t++) {
		const struct vrrp_svc_set *s = vrrp_services_set_find("bd", tenants[t], "gw");
		const struct zapi_svc_vrrp_binding *b = s ? vrrp_services_runs_on(s, 0) : NULL;
		bool mine = configured_tenant && !strcmp(configured_tenant, tenants[t]);

		if (mine && (b ? b->generation : 0) != want)
			return false;
		if (!mine && s)
			return false;
	}
	return true;
}

/* nothing left: the entry deleted, every binding withdrawn */
static void clean(void)
{
	static const struct event_in gone[] = {
		COMMIT(NULL),
		BIND("T", 99, 0),
		BIND("U", 99, 0),
		BIND("", 99, 0),
	};

	for (unsigned int i = 0; i < array_size(gone); i++)
		deliver(&gone[i]);
}

/*
 * From the start events, every interleaving of the commits cfg and the
 * bindings zb, each in its own order: consistent after every event,
 * settled on want at the end.
 */
static void every_order(const char *name, const struct event_in *start, unsigned int n_start,
			const struct event_in *cfg, unsigned int n_cfg, const struct event_in *zb,
			unsigned int n_zb, uint32_t want)
{
	unsigned int n = n_cfg + n_zb, runs = 0, bad = 0;

	assert(n <= MAX_EVENTS);
	/* bit i of mask set: the i-th event is the next commit */
	for (unsigned int mask = 0; mask < (1u << n); mask++) {
		unsigned int ci = 0, zi = 0;
		bool ok = true;

		if ((unsigned int)__builtin_popcount(mask) != n_cfg)
			continue;
		runs++;
		clean();
		for (unsigned int i = 0; i < n_start; i++)
			deliver(&start[i]);
		for (unsigned int i = 0; i < n; i++) {
			deliver(mask & (1u << i) ? &cfg[ci++] : &zb[zi++]);
			ok = ok && consistent();
		}
		ok = ok && settled(want);
		if (!ok) {
			bad++;
			fprintf(stderr, "%s: order %#x\n", name, mask);
		}
	}
	clean();
	if (bad)
		fprintf(stderr, "%s: %u of %u orders failed\n", name, bad, runs);
	check(name, !bad && runs);
}

static void sequences(void)
{
	const struct event_in on_t[] = { COMMIT(ON_T("100")), BIND("T", 1, 11) };
	const struct event_in no_irb[] = { COMMIT(TREE("")) };

	/* zebra sends the new set's binding, then withdraws the old one */
	every_order("tenant T to U, the configuration and the bindings in every order", on_t, 2,
		    (struct event_in[]){ COMMIT(ON_U("100")) }, 1,
		    (struct event_in[]){ BIND("U", 2, 21), BIND("T", 3, 0) }, 2, 2);
	every_order("tenant T to U on the same devices", on_t, 2,
		    (struct event_in[]){ COMMIT(ON_U("100")) }, 1,
		    (struct event_in[]){ BIND("U", 2, 11), BIND("T", 3, 0) }, 2, 2);
	every_order("tenant T to U, the old binding withdrawn first", on_t, 2,
		    (struct event_in[]){ COMMIT(ON_U("100")) }, 1,
		    (struct event_in[]){ BIND("T", 2, 0), BIND("U", 3, 11) }, 2, 3);
	every_order("tenant T to U before zebra binds U", on_t, 2,
		    (struct event_in[]){ COMMIT(ON_U("100")) }, 1,
		    (struct event_in[]){ BIND("T", 2, 0) }, 1, 0);
	every_order("tenant T and the irb removed", on_t, 2,
		    (struct event_in[]){ COMMIT(TREE("")) }, 1,
		    (struct event_in[]){ BIND("T", 2, 0) }, 1, 0);
	every_order("an irb in tenant T added", no_irb, 1,
		    (struct event_in[]){ COMMIT(ON_T("100")) }, 1,
		    (struct event_in[]){ BIND("T", 1, 11) }, 1, 1);
	every_order("the bridge domain deleted and created again in two commits", on_t, 2,
		    (struct event_in[]){ COMMIT(NULL), COMMIT(ON_T("100")) }, 2,
		    (struct event_in[]){ BIND("T", 2, 0), BIND("T", 3, 11) }, 2, 3);
	every_order("the bridge domain committed again unchanged", on_t, 2,
		    (struct event_in[]){ COMMIT(ON_T("100")) }, 1, NULL, 0, 1);
	every_order("the tenant's entry made again: zebra binds anew", on_t, 2, NULL, 0,
		    (struct event_in[]){ BIND("T", 2, 12) }, 1, 2);
	every_order("tenant T to U and back before zebra's pass", on_t, 2,
		    (struct event_in[]){ COMMIT(ON_U("100")), COMMIT(ON_T("100")) }, 2, NULL, 0, 1);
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

	commit("a new bridge domain configures its set", NULL, ON_T("100"), "T", 1, true);
	commit("the same configuration changes nothing", ON_T("100"), ON_T("100"), "T", 0, false);
	commit("a changed priority applies the set again", ON_T("100"), ON_T("200"), "T", 1, true);
	commit("a tenant change configures the new tenant's set", ON_T("100"), ON_U("100"), "U", 1,
	       true);
	commit("a tenant change unconfigures the old tenant's set", ON_T("100"), ON_U("100"), "T",
	       1, false);
	commit("the default VRF as tenant changed to T configures T's set", ON_DEFAULT("100"),
	       ON_T("100"), "T", 1, true);
	commit("the default VRF as tenant changed to T unconfigures its set", ON_DEFAULT("100"),
	       ON_T("100"), "default", 1, false);
	commit("the tenant and the irb removed unconfigure the set", ON_T("100"), TREE(""), "T", 1,
	       false);
	commit("the irb removed unconfigures the set", ON_T("100"), TREE(",\"vrf\":\"T\""), "T", 1,
	       false);
	commit("the bridge domain deleted unconfigures the set", ON_T("100"), NULL, "T", 1, false);
	vrrp_services_vpls_apply("bd", NULL);
	sequences();

	vrrp_services_fini();
	printf("end.\n");
	return failed;
}
