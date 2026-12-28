// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The registry of the EVPN domains (bgpd/bgp_evpn_domain.c) as the apply of
 * a model bgpd (bgpd/bgp_model_evpn.c) keeps it, through the passes of one
 * commit as bgp_model.c runs them (reserve, release, apply, requests) on
 * trees of the real schema, with vrf default an underlay with an instance
 * of AS 65001, vrf UL an underlay with or without its BGP, and no zebra.
 * Each row reads the domain's values after the tree of its commit is freed:
 * - declared: one object with its values, EVPN on;
 * - undeclared: none;
 * - a query longer than the longest legal name finds no domain;
 * - renamed: the old name freed, the new one made;
 * - its transport disabled, or its underlay without BGP: the same object
 *   with its values while EVPN is off;
 * - an explicit default: the same values as the default unset;
 * - each held value changed: the underlay, the VNI of a bridge domain on
 *   the same vpls, a bridge domain's tenant and its Linux VRF, a link's
 *   L3VNI;
 * - one apply walks the tree once for its bridge domains and once for its
 *   IP-VRFs, with EVPN on, with its transport disabled and with its
 *   underlay without BGP;
 * - the state of a domain while the instance of its underlay ends (vrf
 *   default's with EVPN on, vrf UL's without it): off, its underlay BGP
 *   not running, no instance; on again, in it, once it no longer ends;
 * - terminate: no domain left (and nothing leaked, under ASAN).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "debug.h"
#include "lib_vty.h"
#include "command.h"
#include "darr.h"
#include "frr_pthread.h"
#include "frrevent.h"
#include "linklist.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_domain.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_network.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

static struct bgp *base;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The tree of one commit. */
struct tree {
	/* the domain's name, NULL for none */
	const char *domain;
	/* its underlay-vrf: default or UL */
	const char *underlay;
	/* transport/vxlan/admin-state, NULL for unset */
	const char *admin;
	/* vrf UL has its BGP */
	bool ul_bgp;
	/* the VNI of vpls bd100 */
	vni_t vni;
	/* bd100 is routed in vrf T1 (tenant), with this linux-vrf (NULL: none) */
	bool tenant;
	const char *linux_vrf;
	/* the L3VNI of T1 in the domain, 0 for none */
	vni_t l3vni;
};

static struct lyd_node *parsed(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		failed = 1;
		lyd_free_all(dnode);
		return NULL;
	}
	return dnode;
}

/* What the registry must hold, as holds() renders it. */
static const char dc_vni_100[] =
	"dc underlay default/default enabled bds [100 bd100 '' default] links";
static const char dc_disabled[] =
	"dc underlay default/default disabled bds [100 bd100 '' default] links";
static const char dc_vni_101[] =
	"dc underlay default/default enabled bds [101 bd100 '' default] links";
static const char dc_tenant[] =
	"dc underlay default/default enabled bds [100 bd100 'T1' vrf-t1] links";
static const char dc_l3vni_1000[] =
	"dc underlay default/default enabled bds [100 bd100 'T1' vrf-t1] links [1000 'T1' vrf-t1]";
static const char dc_l3vni_1001[] =
	"dc underlay default/default enabled bds [100 bd100 'T1' vrf-t1] links [1001 'T1' vrf-t1]";
static const char dc2_vni_100[] =
	"dc2 underlay default/default enabled bds [100 bd100 '' default] links";

static struct lyd_node *tree_node(const struct tree *t)
{
	char json[4096], services[1024] = "", admin[64] = "", ul_bgp[256] = "";
	char t1[512] = "", linux_vrf[64] = "", l3vpn[256] = "", vpls_vrf[32] = "";

	if (t->admin)
		snprintfrr(admin, sizeof(admin), "\"admin-state\":\"%s\"", t->admin);
	if (t->tenant)
		snprintfrr(vpls_vrf, sizeof(vpls_vrf), "\"vrf\":\"T1\",");
	if (t->domain)
		snprintfrr(services, sizeof(services),
			   "\"domain\":[{\"name\":\"%s\",\"underlay-vrf\":\"%s\",\n"
			   "\"transport\":{\"vxlan\":{%s}}}],\n"
			   "\"vpls\":[{\"name\":\"bd100\",%s\"domain\":[{\"name\":\"%s\",\n"
			   "\"evpn\":{\"vni\":%u}}]}]",
			   t->domain, t->underlay, admin, vpls_vrf, t->domain, t->vni);
	if (t->ul_bgp)
		snprintfrr(ul_bgp, sizeof(ul_bgp),
			   ",\"frr-bgp:bgp\":{\"autonomous-system\":65001,\n"
			   "\"router-id\":\"10.0.0.2\"}");
	if (t->linux_vrf)
		snprintfrr(linux_vrf, sizeof(linux_vrf), ",\"linux-vrf\":\"%s\"", t->linux_vrf);
	if (t->domain && t->l3vni)
		snprintfrr(l3vpn, sizeof(l3vpn),
			   ",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"%s\",\n"
			   "\"evpn\":{\"l3vni\":%u}}]}",
			   t->domain, t->l3vni);
	if (t->tenant || t->l3vni)
		snprintfrr(t1, sizeof(t1), ",{\"name\":\"T1\",\"type\":\"tenant\"%s%s}", linux_vrf,
			   l3vpn);
	snprintfrr(json, sizeof(json),
		   "{\"frr-services:services\":{%s},\"frr-vrf:vrf\":[{\n"
		   "\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{\n"
		   "\"autonomous-system\":65001,\"router-id\":\"10.0.0.1\"}},{\n"
		   "\"name\":\"UL\",\"type\":\"underlay\"%s}%s]}",
		   services, ul_bgp, t1);
	return parsed(json);
}

/* One commit of t through the passes bgp_model.c runs; its tree is freed after it. */
static void commit(const struct tree *t)
{
	struct lyd_node *dnode = tree_node(t);

	if (!dnode)
		return;
	bgp_commit_hold_take();
	bgp_model_evpn_apply_begin();
	bgp_model_evpn_release(dnode, NULL);
	bgp_model_evpn_apply(dnode);
	bgp_commit_hold_release();
	bgp_model_evpn_requests();
	lyd_free_all(dnode);
}

/*
 * One commit of t as commit() runs it, whose apply pass alone walks the
 * tree bds times for its bridge domains and ipvrfs times for its IP-VRFs.
 */
static void commit_walks(const struct tree *t, size_t *bds, size_t *ipvrfs)
{
	struct lyd_node *dnode = tree_node(t);
	size_t bds_before, ipvrfs_before;

	*bds = *ipvrfs = 0;
	if (!dnode)
		return;
	bgp_commit_hold_take();
	bgp_model_evpn_apply_begin();
	bgp_model_evpn_release(dnode, NULL);
	bgp_model_evpn_decl_walks(&bds_before, &ipvrfs_before);
	bgp_model_evpn_apply(dnode);
	bgp_model_evpn_decl_walks(bds, ipvrfs);
	*bds -= bds_before;
	*ipvrfs -= ipvrfs_before;
	bgp_commit_hold_release();
	bgp_model_evpn_requests();
	lyd_free_all(dnode);
}

/* The apply of t walks the tree once for each kind of declaration. */
static bool walks_once(const struct tree *t)
{
	size_t bds, ipvrfs;

	commit_walks(t, &bds, &ipvrfs);
	if (bds != 1 || ipvrfs != 1)
		printf("  walks for the bridge domains %zu, for the IP-VRFs %zu\n", bds, ipvrfs);
	return bds == 1 && ipvrfs == 1;
}

/*
 * The state of name is on in instance (on), or off for reason without an
 * instance.
 */
static bool state_is(const char *name, bool on, enum evpn_domain_reason reason,
		     const struct bgp *instance)
{
	const struct bgp_evpn_domain *dom = bgp_evpn_domain_find(name);
	const struct bgp *is = NULL;
	struct evpn_domain_status st;

	if (!dom) {
		printf("  %s: no domain\n", name);
		return false;
	}
	st = bgp_model_evpn_domain_status(dom, &is);
	if (st.on != on || st.reason != reason || is != instance)
		printf("  %s: on %d reason %s instance %s\n", name, st.on,
		       evpn_domain_reason_str(st.reason), is ? is->name_pretty : "none");
	return st.on == on && st.reason == reason && is == instance;
}

/* The values the registry holds for name, as one line ("none" without the domain). */
static const char *values(const char *name)
{
	static char buf[1024];
	struct bgp_evpn_domain *dom = bgp_evpn_domain_find(name);
	const struct bgp_evpn_domain_bd *bd;
	const struct bgp_evpn_domain_link *link;
	size_t len;

	if (!dom)
		return "none";
	len = snprintfrr(buf, sizeof(buf), "%s underlay %s/%s %s bds", dom->name, dom->underlay,
			 dom->underlay_vrf, dom->transport_disabled ? "disabled" : "enabled");
	darr_foreach_p (dom->bds, bd)
		len += snprintfrr(buf + len, sizeof(buf) - len, " [%u %s '%s' %s]", bd->vni,
				  bd->vpls, bd->tenant, bd->vrf);
	len += snprintfrr(buf + len, sizeof(buf) - len, " links");
	darr_foreach_p (dom->links, link)
		len += snprintfrr(buf + len, sizeof(buf) - len, " [%u '%s' %s]", link->l3vni,
				  link->tenant, link->vrf);
	return buf;
}

/* The registry holds want for name. */
static bool holds(const char *name, const char *want)
{
	const char *is = values(name);

	if (strcmp(is, want))
		printf("  %s: %s\n  wanted: %s\n", name, is, want);
	return !strcmp(is, want);
}

static unsigned int count(void)
{
	const struct bgp_evpn_domain *dom;
	unsigned int n = 0;

	for (dom = bgp_evpn_domain_first(); dom; dom = bgp_evpn_domain_next(dom))
		n++;
	return n;
}

static void cases(void)
{
	const struct tree on = { .domain = "dc", .underlay = "default", .vni = 100 };
	struct tree t;
	struct bgp_evpn_domain *dom;
	struct bgp *ul = NULL;
	as_t asn = 65001;
	char longer[66];

	commit(&on);
	check("declared: one object with its values", count() == 1 && holds("dc", dc_vni_100));
	check("declared: EVPN on", bgp_evpn_enabled(base));
	dom = bgp_evpn_domain_find("dc");

	t = on;
	t.admin = "enable";
	commit(&t);
	check("an explicit default: the same object with the same values",
	      bgp_evpn_domain_find("dc") == dom && holds("dc", dc_vni_100));

	t = on;
	t.admin = "disable";
	commit(&t);
	check("its transport disabled: the same object with its values, EVPN off",
	      bgp_evpn_domain_find("dc") == dom && !bgp_evpn_enabled(base) &&
		      holds("dc", dc_disabled));

	t = on;
	t.underlay = "UL";
	commit(&t);
	check("its underlay without BGP: the same object with its values, EVPN off",
	      bgp_evpn_domain_find("dc") == dom && !bgp_evpn_enabled(base) &&
		      holds("dc", "dc underlay UL/UL enabled bds [100 bd100 '' default] links"));

	commit(&on);
	t = on;
	t.vni = 101;
	commit(&t);
	check("the VNI of a bridge domain changed on the same vpls: the new one held",
	      bgp_evpn_domain_find("dc") == dom && holds("dc", dc_vni_101));

	t = on;
	t.tenant = true;
	commit(&t);
	check("a bridge domain routed in a tenant: its vrf entry and Linux VRF held",
	      holds("dc", "dc underlay default/default enabled bds [100 bd100 'T1' T1] links"));
	t.linux_vrf = "vrf-t1";
	commit(&t);
	check("the tenant's Linux VRF changed: the new one held", holds("dc", dc_tenant));
	t.l3vni = 1000;
	commit(&t);
	check("a link declared: its vrf entry, Linux VRF and L3VNI held",
	      holds("dc", dc_l3vni_1000));
	t.l3vni = 1001;
	commit(&t);
	check("the L3VNI of a link changed: the new one held", holds("dc", dc_l3vni_1001));

	/* a name of 64 characters, the longest legal one, and a query one longer */
	memset(longer, 'x', 65);
	longer[64] = '\0';
	t = on;
	t.domain = longer;
	commit(&t);
	dom = bgp_evpn_domain_find(longer);
	longer[64] = 'y';
	longer[65] = '\0';
	check("a query longer than a legal name does not find one by its first characters",
	      dom && !bgp_evpn_domain_find(longer));

	commit(&on);
	t = on;
	t.domain = "dc2";
	commit(&t);
	check("renamed: the old name freed, the new one made",
	      count() == 1 && holds("dc", "none") && holds("dc2", dc2_vni_100));
	check("renamed: the new one runs over the same instance",
	      bgp_evpn_enabled(base) && state_is("dc2", true, EVPN_DOMAIN_REASON_NONE, base));

	t = on;
	t.domain = NULL;
	commit(&t);
	check("undeclared: no domain", count() == 0 && holds("dc2", "none"));

	t = on;
	t.tenant = true;
	t.linux_vrf = "vrf-t1";
	t.l3vni = 1000;
	check("EVPN on: the apply walks the tree once for each kind of declaration",
	      walks_once(&t) && bgp_evpn_enabled(base) && holds("dc", dc_l3vni_1000));
	t.admin = "disable";
	check("its transport disabled: the apply walks the tree once for each kind",
	      walks_once(&t) && !bgp_evpn_enabled(base));
	t.admin = NULL;
	t.underlay = "UL";
	check("its underlay without BGP: the apply walks the tree once for each kind",
	      walks_once(&t) && !bgp_evpn_enabled(base));

	commit(&on);
	check("its default underlay instance running: on, in it",
	      state_is("dc", true, EVPN_DOMAIN_REASON_NONE, base));
	SET_FLAG(base->flags, BGP_FLAG_DELETE_IN_PROGRESS);
	check("its default underlay instance ending: off, its underlay BGP not running",
	      state_is("dc", false, EVPN_DOMAIN_REASON_NO_UNDERLAY_BGP, NULL));
	UNSET_FLAG(base->flags, BGP_FLAG_DELETE_IN_PROGRESS);
	check("its default underlay instance no longer ending: on, in it",
	      state_is("dc", true, EVPN_DOMAIN_REASON_NONE, base));
	t = on;
	t.underlay = "UL";
	commit(&t);
	if (bgp_get(&ul, &asn, "UL", BGP_INSTANCE_TYPE_VRF, NULL, ASNOTATION_PLAIN) < 0 || !ul) {
		printf("no instance UL\n");
		failed = 1;
	} else {
		check("its underlay instance of vrf UL running: off, not on in it",
		      state_is("dc", false, EVPN_DOMAIN_REASON_NOT_ON_IN_BGP, NULL));
		SET_FLAG(ul->flags, BGP_FLAG_DELETE_IN_PROGRESS);
		check("its underlay instance of vrf UL ending: off, its underlay BGP not running",
		      state_is("dc", false, EVPN_DOMAIN_REASON_NO_UNDERLAY_BGP, NULL));
		UNSET_FLAG(ul->flags, BGP_FLAG_DELETE_IN_PROGRESS);
		bgp_delete(ul);
	}

	commit(&on);
	bm->terminating = true;
	bgp_model_evpn_terminate();
	check("terminate: no domain left", count() == 0 && holds("dc", "none"));
}

int main(int argc, char **argv)
{
	as_t asn = 65001;
	struct in_addr router_id;

	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	zprivs_preinit(&bgpd_privs);
	zprivs_init(&bgpd_privs);
	master = event_master_create(NULL);
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();

	if (bgp_get(&base, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0) {
		printf("no instance\n");
		return 1;
	}
	inet_pton(AF_INET, "10.0.0.1", &router_id);
	bgp_router_id_static_set(base, router_id);

	cases();

	printf("end.\n");
	bgp_delete(base);
	bgp_pthreads_finish();
	zprivs_terminate(&bgpd_privs);
	return failed;
}
