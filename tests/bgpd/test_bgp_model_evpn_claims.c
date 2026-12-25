// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The RD index claims of the bridge domain objects of a model bgpd
 * (bgpd/bgp_model_evpn.c), driven through the passes of one commit as
 * bgp_model.c runs them (reserve, release, apply, requests) on trees of the
 * real schema, with vrf default 65001 and router-id 10.0.0.1 and no
 * zebra:
 * - two bridge domains swap their rd auto-index in one commit: both claims
 *   hold, each VNI derives its RD from the other's old index;
 * - an index a dynamic holder (an ES fragment) has blocks the object that
 *   wants it: no claim, the reason RD conflict naming the RD and the holder;
 * - the holder releases the index: the object claims it and derives its
 *   RD, without another commit (the release hook's event, run at once
 *   here);
 * - a configured RD that is router-id:index of the automatic RD of the
 *   other bridge domain: the automatic RD holds the index and the
 *   configured one is in RD conflict, in one commit with either one on the
 *   lower VNI, and also where the configured RD held the index first. The
 *   configured RD gets it once the automatic RD moves to another index.
 * - the tenant of a bridge domain (the vpls's vrf) is a fixed value: a
 *   change of it, or of the tenant's Linux VRF, retires the object and
 *   makes it again; a change of the tenant's type alone keeps it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "debug.h"
#include "lib_vty.h"
#include "command.h"
#include "frr_pthread.h"
#include "frrevent.h"
#include "json.h"
#include "linklist.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_rd_index.h"

#include "tests/bgpd/test_bgp_model_evpn_claims.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

static struct bgp *base;
static int failed;

/*
 * Stand-in for _event_add_event (--wrap): while run_now is set the event
 * runs at once, else it is scheduled as usual.
 */
static bool run_now;

void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
			     void (*fn)(struct event *), void *arg, int val, struct event **tref)
{
	struct event ev = {};

	if (!run_now) {
		__real__event_add_event(xref, m, fn, arg, val, tref);
		return;
	}
	ev.master = m;
	ev.func = fn;
	ev.arg = arg;
	ev.u.val = val;
	/* one scheduled before (a release while run_now was off) is this one */
	if (tref)
		event_cancel(tref);
	fn(&ev);
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The rd of a bridge domain with rd auto-index index. */
#define AUTO_RD "\"rd\":{\"auto-index\":%u}"
/* The rd of a bridge domain with the configured RD 10.0.0.1:number. */
#define IPV4_RD "\"rd\":{\"ipv4\":{\"administrator\":\"10.0.0.1\",\"assigned-number\":%u}}"

/*
 * One commit of the tree with bd100 and bd200, whose rd containers are
 * rd100 and rd200 (AUTO_RD or IPV4_RD formatted).
 */
static void commit_json(const char *json);

static void commit_rds(const char *rd100, const char *rd200)
{
	char json[1024];

	snprintfrr(json, sizeof(json),
		   "{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}],"
		   "\"vpls\":["
		   "{\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100,%s}}]},"
		   "{\"name\":\"bd200\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":200,%s}}]}"
		   "]},\"frr-vrf:vrf\":[{"
		   "\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001,\"router-id\":\"10.0.0.1\"}},{"
		   "\"name\":\"RED\",\"type\":\"tenant\"}]}",
		   rd100, rd200);
	commit_json(json);
}

/* The tree of json, NULL (and the run failed) where libyang refuses it. */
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

/* One commit of the tree of json, through the passes bgp_model.c runs. */
static void commit_json(const char *json)
{
	struct lyd_node *dnode = parsed(json);

	if (!dnode)
		return;
	bgp_model_evpn_reserve(dnode);
	bgp_model_evpn_release(dnode, NULL);
	bgp_model_evpn_apply(dnode);
	bgp_model_evpn_requests();
	lyd_free_all(dnode);
}

/* One commit with bd100 at rd auto-index a and bd200 at rd auto-index b. */
static void commit(unsigned int a, unsigned int b)
{
	char rd100[128], rd200[128];

	snprintfrr(rd100, sizeof(rd100), AUTO_RD, a);
	snprintfrr(rd200, sizeof(rd200), AUTO_RD, b);
	commit_rds(rd100, rd200);
}

/* One commit with bd100 at rd auto-index a and bd200 at 10.0.0.1:number. */
static void commit_auto_ipv4(unsigned int a, unsigned int number)
{
	char rd100[128], rd200[128];

	snprintfrr(rd100, sizeof(rd100), AUTO_RD, a);
	snprintfrr(rd200, sizeof(rd200), IPV4_RD, number);
	commit_rds(rd100, rd200);
}

/* One commit with bd100 at 10.0.0.1:number and bd200 at rd auto-index b. */
static void commit_ipv4_auto(unsigned int number, unsigned int b)
{
	char rd100[128], rd200[128];

	snprintfrr(rd100, sizeof(rd100), IPV4_RD, number);
	snprintfrr(rd200, sizeof(rd200), AUTO_RD, b);
	commit_rds(rd100, rd200);
}

/*
 * vni holds index (its rd_id, the index held for an object of the tree)
 * and derived the RD router-id:index; reason is the model's reason as the
 * show json has it. Prints what it found where it differs.
 */
static bool vni_is(vni_t vni, uint16_t index, const char *reason)
{
	struct evpn_bd *vpn = evpn_bd_lookup(base, vni);
	const struct bgp_rd_index_holder *holder = bgp_rd_index_holder(index);
	json_object *json = json_object_new_object();
	json_object *field;
	char rd[RD_ADDRSTRLEN], want_rd[RD_ADDRSTRLEN];
	const char *got_reason = "";
	bool ok;

	bgp_model_evpn_vni_json(vni, json);
	if (json_object_object_get_ex(json, "modelReason", &field))
		got_reason = json_object_get_string(field);
	rd[0] = '\0';
	if (vpn)
		prefix_rd2str(&vpn->evi->prd, rd, sizeof(rd), ASNOTATION_PLAIN);
	snprintfrr(want_rd, sizeof(want_rd), "10.0.0.1:%u", index);
	ok = vpn && vpn->evi->rd_id == index && !strcmp(got_reason, reason);
	if (ok && index)
		ok = holder && holder->kind == BGP_RD_INDEX_TREE && !strcmp(rd, want_rd);
	if (!ok)
		printf("VNI %u: rd_id %u, RD %s, holder kind %d, reason %s\n", vni,
		       vpn ? vpn->evi->rd_id : 0, rd, holder ? (int)holder->kind : 0, got_reason);
	json_object_free(json);
	return ok;
}

/* The conflict vni shows: the RD and its holder. */
static bool conflict_is(vni_t vni, const char *rd, const char *held_by)
{
	json_object *json = json_object_new_object();
	json_object *conflict, *field;
	const char *got_rd = "", *got_holder = "";
	bool ok;

	bgp_model_evpn_vni_json(vni, json);
	if (json_object_object_get_ex(json, "rdConflict", &conflict)) {
		if (json_object_object_get_ex(conflict, "rd", &field))
			got_rd = json_object_get_string(field);
		if (json_object_object_get_ex(conflict, "heldBy", &field))
			got_holder = json_object_get_string(field);
	}
	ok = !strcmp(got_rd, rd) && !strcmp(got_holder, held_by);
	if (!ok)
		printf("VNI %u: rdConflict %s held by %s\n", vni, got_rd, got_holder);
	json_object_free(json);
	return ok;
}

static void claim_cases(void)
{
	static int frag = 1;
	char rd[RD_ADDRSTRLEN];
	uint16_t index = 0;
	bool ok;

	commit(10, 20);
	check("two bridge domains claim their auto indexes",
	      vni_is(100, 10, "none") && vni_is(200, 20, "none"));

	commit(20, 10);
	check("a swap of two auto indexes in one commit: both claims hold",
	      vni_is(100, 20, "none") && vni_is(200, 10, "none"));

	/* an ES fragment takes the lowest free index, then bd200 wants it */
	ok = bgp_rd_index_alloc(&index, BGP_RD_INDEX_ES_FRAG, &frag) && index != 0;
	check("a dynamic holder gets an index", ok);
	commit(20, index);
	snprintfrr(rd, sizeof(rd), "10.0.0.1:%u", index);
	check("an index another holder has blocks the claim",
	      vni_is(100, 20, "none") && vni_is(200, 0, "RD conflict") &&
		      conflict_is(200, rd, "an ES fragment") && bgp_rd_index_holder(10) == NULL);

	run_now = true;
	bgp_rd_index_release(index, &frag);
	run_now = false;
	check("the holder releases the index: the blocked object claims it",
	      vni_is(200, index, "none") && vni_is(100, 20, "none"));
}

/*
 * vni has its configured RD 10.0.0.1:300 and the model's reason, and index
 * 300 is held for an object of the tree (vni's own where reason is none).
 * Prints what it found where it differs.
 */
static bool configured_is(vni_t vni, const char *reason)
{
	struct evpn_bd *vpn = evpn_bd_lookup(base, vni);
	const struct bgp_rd_index_holder *holder = bgp_rd_index_holder(300);
	json_object *json = json_object_new_object();
	json_object *field;
	char rd[RD_ADDRSTRLEN];
	const char *got_reason = "";
	bool ok;

	bgp_model_evpn_vni_json(vni, json);
	if (json_object_object_get_ex(json, "modelReason", &field))
		got_reason = json_object_get_string(field);
	rd[0] = '\0';
	if (vpn)
		prefix_rd2str(&vpn->evi->prd, rd, sizeof(rd), ASNOTATION_PLAIN);
	ok = vpn && evpn_bd_is_rd_configured(vpn) && !strcmp(rd, "10.0.0.1:300") &&
	     !strcmp(got_reason, reason) && holder && holder->kind == BGP_RD_INDEX_TREE;
	if (!ok)
		printf("VNI %u: RD %s, configured %d, holder kind %d, reason %s\n", vni, rd,
		       vpn ? !!evpn_bd_is_rd_configured(vpn) : 0, holder ? (int)holder->kind : 0,
		       got_reason);
	json_object_free(json);
	return ok;
}

/*
 * A configured RD and an automatic RD of one index (300) in the tree of
 * bd100 and bd200, the configured RD 10.0.0.1:300 of the router-id.
 */
static void configured_rd_cases(void)
{
	commit_auto_ipv4(300, 300);
	check("one commit, the configured RD on the higher VNI: the automatic RD holds the index",
	      vni_is(100, 300, "none") && configured_is(200, "RD conflict") &&
		      conflict_is(200, "10.0.0.1:300", "vpls bd100"));

	commit_ipv4_auto(300, 300);
	check("one commit, the configured RD on the lower VNI: the automatic RD holds the index",
	      vni_is(200, 300, "none") && configured_is(100, "RD conflict") &&
		      conflict_is(100, "10.0.0.1:300", "vpls bd200"));

	commit_ipv4_auto(300, 20);
	check("a configured RD alone holds the index of its RD",
	      configured_is(100, "none") && vni_is(200, 20, "none"));

	commit_ipv4_auto(300, 300);
	check("an automatic RD takes its index from the configured RD that held it",
	      vni_is(200, 300, "none") && configured_is(100, "RD conflict") &&
		      conflict_is(100, "10.0.0.1:300", "vpls bd200"));

	commit_ipv4_auto(300, 20);
	check("the automatic RD moves on: the configured RD holds the index again",
	      configured_is(100, "none") && vni_is(200, 20, "none"));
}

/*
 * The tree of bd100 (rd auto-index 10) with the tenant vrf100 ("" for
 * none) and bd200 (rd auto-index 20) of RED, RED of type red_type with
 * the linux-vrf red_linux ("" for none), and BLUE.
 */
static void tenant_json(char *json, size_t size, const char *vrf100, const char *red_type,
			const char *red_linux)
{
	snprintfrr(json, size,
		   "{\"frr-services:services\":{\"domain\":[{"
		   "\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{"
		   "\"vxlan\":{}}}],\"vpls\":[{"
		   "\"name\":\"bd100\"%s%s%s,\"domain\":[{"
		   "\"name\":\"dc\",\"evpn\":{"
		   "\"vni\":100,\"rd\":{\"auto-index\":10}}}]},{"
		   "\"name\":\"bd200\",\"vrf\":\"RED\",\"domain\":[{"
		   "\"name\":\"dc\",\"evpn\":{"
		   "\"vni\":200,\"rd\":{\"auto-index\":20}}}]}]},\"frr-vrf:vrf\":[{"
		   "\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001,\"router-id\":\"10.0.0.1\"}},{"
		   "\"name\":\"RED\",\"type\":\"%s\"%s%s%s},{"
		   "\"name\":\"BLUE\",\"type\":\"tenant\"}]}",
		   vrf100[0] ? ",\"vrf\":\"" : "", vrf100, vrf100[0] ? "\"" : "", red_type,
		   red_linux[0] ? ",\"linux-vrf\":\"" : "", red_linux, red_linux[0] ? "\"" : "");
}

/* Whether the object of VNI 100 stays from the first tree to the second. */
static bool kept(const char *vrf_a, const char *type_a, const char *linux_a, const char *vrf_b,
		 const char *type_b, const char *linux_b)
{
	char json[2048];
	struct lyd_node *a, *b;
	bool ok;

	tenant_json(json, sizeof(json), vrf_a, type_a, linux_a);
	a = parsed(json);
	tenant_json(json, sizeof(json), vrf_b, type_b, linux_b);
	b = parsed(json);
	ok = a && b && bgp_model_evpn_bd_kept(a, b, 100);
	lyd_free_all(a);
	lyd_free_all(b);
	return ok;
}

/* VNI 100 shows the named tenant and holds its index 10. */
static bool tenant_is(const char *tenant)
{
	json_object *json = json_object_new_object();
	json_object *field;
	const char *got = "(none)";
	bool ok;

	bgp_model_evpn_vni_json(100, json);
	if (json_object_object_get_ex(json, "modelL3vpn", &field))
		got = json_object_get_string(field);
	ok = !strcmp(got, tenant) && vni_is(100, 10, "none");
	if (!ok)
		printf("VNI 100: tenant '%s'\n", got);
	json_object_free(json);
	return ok;
}

/* One commit of tenant_json() with RED a tenant without linux-vrf. */
static void commit_tenant(const char *vrf100)
{
	char json[2048];

	tenant_json(json, sizeof(json), vrf100, "tenant", "");
	commit_json(json);
}

/*
 * The tenant of a bridge domain is a fixed value of it, as its VNI is: a
 * change of the vpls's vrf, or of the tenant's Linux VRF, retires the
 * object and makes it again; a change of the tenant's type alone, which
 * gates the rules only, keeps it.
 */
static void tenant_cases(void)
{
	check("tenant: the same tree keeps the bridge domain",
	      kept("RED", "tenant", "", "RED", "tenant", ""));
	check("tenant: a change of only the type of its tenant keeps the bridge domain",
	      kept("RED", "tenant", "", "RED", "shared", ""));
	check("tenant: another tenant is a new owner",
	      !kept("RED", "tenant", "", "BLUE", "tenant", ""));
	check("tenant: a tenant set on a pure layer 2 bridge domain is a new owner",
	      !kept("", "tenant", "", "RED", "tenant", ""));
	check("tenant: a tenant unset is a new owner",
	      !kept("RED", "tenant", "", "", "tenant", ""));
	check("tenant: a pure layer 2 bridge domain stays one",
	      kept("", "tenant", "", "", "shared", ""));
	check("tenant: a new Linux VRF of its tenant is a new owner",
	      !kept("RED", "tenant", "", "RED", "tenant", "red1"));
	check("tenant: a Linux VRF of another tenant is no change of it",
	      kept("", "tenant", "", "", "tenant", "red1"));

	commit_tenant("RED");
	check("tenant: a commit makes bd100 with its tenant RED", tenant_is("RED"));
	commit_tenant("BLUE");
	check("tenant: a commit that moves bd100 to BLUE makes it again with BLUE",
	      tenant_is("BLUE"));
	commit_tenant("");
	check("tenant: a commit that unsets its tenant makes it again without one", tenant_is(""));
	commit_tenant("RED");
	check("tenant: a commit that sets its tenant again makes it again with RED",
	      tenant_is("RED"));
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
		printf("no default instance\n");
		return 1;
	}
	inet_pton(AF_INET, "10.0.0.1", &router_id);
	bgp_router_id_static_set(base, router_id);

	claim_cases();
	configured_rd_cases();
	tenant_cases();

	printf("end.\n");
	bgp_model_evpn_terminate();
	bgp_delete(base);
	bgp_pthreads_finish();
	zprivs_terminate(&bgpd_privs);
	return failed;
}
