// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What one commit of frr-services makes zebra do for the whole node, through
 * the lib's transaction and with the callbacks of zebra/main.c:
 * - the EVPN instances follow the settings once per commit, however many
 *   bridge domains it declares, changes or removes;
 * - they follow behind the declaration, and they see every bridge domain of
 *   the commit;
 * - a VNI that changes its bridge domain keeps a setting both have;
 * - a commit that touches no service looks at none;
 * - every VRF zebra has holds what the routers of the vrf entries want after
 *   one look for the commit, however many entries it makes, changes and
 *   deletes, and a commit that is refused changes nothing;
 * - how the port of a segment is held is its own setting, else that of the node;
 * - the end of a tenant is no reason to read the bridge domains of the others,
 *   and one that is left on it is told.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/darr.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/lib_vty.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/wheel.h"
#include "lib/yang.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/router-id.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_bd_tenant.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_es_conf.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_policy_bind.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_router_model.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vrf_settings.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

#define MANY 40

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

static int failed;

/* One case, on what is there as text */
static void check(const char *name, const char *got, const char *want)
{
	bool ok = strmatch(got, want);

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s\n  want: %s\n", got, want);
		failed = 1;
	}
}

/* what the commit did for all instances, in its order */
static char trace[4096];
/* the bridge domains whose VNIs a look reads: 1 to looked_at */
static unsigned int looked_at;

PRINTFRR(1, 2) static void did(const char *fmt, ...)
{
	size_t used = strlen(trace);
	va_list ap;

	if (used)
		used += snprintfrr(trace + used, sizeof(trace) - used, ", ");
	va_start(ap, fmt);
	vsnprintfrr(trace + used, sizeof(trace) - used, fmt, ap);
	va_end(ap);
}

__typeof__(zebra_evpn_services_declare) __real_zebra_evpn_services_declare;
__typeof__(zebra_evpn_services_declare) __wrap_zebra_evpn_services_declare;
__typeof__(zebra_evpn_rcv_settings_reconcile) __real_zebra_evpn_rcv_settings_reconcile;
__typeof__(zebra_evpn_rcv_settings_reconcile) __wrap_zebra_evpn_rcv_settings_reconcile;
__typeof__(zebra_evpn_neigh_arp_nd_reconcile) __real_zebra_evpn_neigh_arp_nd_reconcile;
__typeof__(zebra_evpn_neigh_arp_nd_reconcile) __wrap_zebra_evpn_neigh_arp_nd_reconcile;

void __wrap_zebra_evpn_services_declare(struct zebra_evpn_decl *decl)
{
	did("declared");
	__real_zebra_evpn_services_declare(decl);
}

/* The look at what the instances receive: how many VNIs have the setting "as-static" now */
void __wrap_zebra_evpn_rcv_settings_reconcile(void)
{
	unsigned int n = 0;

	for (unsigned int i = 1; i <= looked_at; i++)
		n += zsvc_vni_default_gateway_as_static(100 + i);
	did("received %u", n);
	__real_zebra_evpn_rcv_settings_reconcile();
}

/* The look at what they send: how many VNIs' hosts have the community */
void __wrap_zebra_evpn_neigh_arp_nd_reconcile(void)
{
	unsigned int n = 0;

	for (unsigned int i = 1; i <= looked_at; i++)
		n += zsvc_vni_arp_nd_hosts(100 + i);
	did("sent %u", n);
	__real_zebra_evpn_neigh_arp_nd_reconcile();
}

__typeof__(zvs_plan) __real_zvs_plan;
__typeof__(zvs_plan) __wrap_zvs_plan;
/* the looks of the commit at the settings of all VRFs */
static unsigned int vrf_looks;

void __wrap_zvs_plan(const struct zvs_setting *wanted, const struct zvs_vrf *vrfs,
		     const struct zvs_setting *applied, struct zvs_op **ops)
{
	vrf_looks++;
	__real_zvs_plan(wanted, vrfs, applied, ops);
}

__typeof__(yang_dnode_exists) __real_yang_dnode_exists;
__typeof__(yang_dnode_exists) __wrap_yang_dnode_exists;
/* how often the commit read whether a bridge domain names a tenant */
static unsigned int tenant_reads;

bool __wrap_yang_dnode_exists(const struct lyd_node *dnode, const char *xpath)
{
	tenant_reads += strmatch(dnode->schema->name, "vpls") && strmatch(xpath, "vrf");
	return __real_yang_dnode_exists(dnode, xpath);
}

__typeof__(zsvc_bd_tenant_step) __real_zsvc_bd_tenant_step;
__typeof__(zsvc_bd_tenant_step) __wrap_zsvc_bd_tenant_step;
/* the bridge domains the commit left on a tenant that is not configured */
static unsigned int tenants_missing;

struct zsvc_bd_step __wrap_zsvc_bd_tenant_step(struct zsvc_bd_state state,
					       struct zsvc_bd_event event)
{
	struct zsvc_bd_step step = __real_zsvc_bd_tenant_step(state, event);

	tenants_missing += !!(step.actions & ZSVC_BD_FAIL);
	return step;
}

/* json as a candidate, as it is or validated, and what the last commit did is forgotten */
static struct nb_config *candidate_of(const char *json, bool as_is)
{
	struct lyd_node *dnode = NULL;

	trace[0] = '\0';
	vrf_looks = tenant_reads = tenants_missing = 0;
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON,
			       LYD_PARSE_STRICT | (as_is ? LYD_PARSE_ONLY : 0),
			       as_is ? 0 : LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("libyang refuses %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	/* what the validation adds */
	if (as_is)
		lyd_new_implicit_all(&dnode, NULL, LYD_IMPLICIT_NO_STATE, NULL);
	return nb_config_new(dnode);
}

/* Commit json as the whole configuration. */
static void commit(const char *json)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	struct nb_config *candidate = candidate_of(json, false);
	char errmsg[BUFSIZ] = {};
	int ret;

	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	if (ret != NB_OK) {
		printf("refused: %s %s\n", nb_err_name(ret), errmsg);
		exit(1);
	}
	nb_config_free(candidate);
}

#define AS_STATIC ",\"default-gateway-community\":{\"receive\":\"as-static\"}"
#define NO_COMM	  ",\"arp-nd-community\":{\"send\":\"none\"}"
/* the same of the domain */
#define AS_STATIC_DOMAIN ",\"evpn\":{\"default-gateway-community\":{\"receive\":\"as-static\"}}"
#define NO_COMM_DOMAIN	 ",\"evpn\":{\"arp-nd-community\":{\"send\":\"none\"}}"

/* of the domain, also where the bridge domains name it */
static const char *domain_name = "dc";

/*
 * n tenants and n bridge domains prefix1 to prefixN with the VNIs 101 to
 * 100 + n, evpn: further leaves of the EVPN block of each, domain: those of
 * the domain. n 0: no domain either.
 */
static void commit_domains(const char *prefix, unsigned int n, const char *evpn, const char *domain)
{
	static char json[1 << 16];
	struct fbuf fb = { .buf = json, .pos = json, .len = sizeof(json) - 1 };

	bprintfrr(&fb, "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"}");
	for (unsigned int i = 1; i <= n; i++)
		bprintfrr(&fb, ",{\"name\":\"t%u\",\"type\":\"tenant\"}", i);
	bprintfrr(&fb, "]");
	if (n)
		bprintfrr(&fb,
			  ",\"frr-services:services\":{\"domain\":[{\"name\":\"%s\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}%s}],\"vpls\":[",
			  domain_name, domain);
	for (unsigned int i = 1; i <= n; i++)
		bprintfrr(&fb,
			  "%s{\"name\":\"%s%u\",\"vrf\":\"t%u\",\"domain\":[{\"name\":\"%s\",\"evpn\":{\"vni\":%u%s}}]}",
			  i > 1 ? "," : "", prefix, i, i, domain_name, 100 + i, evpn);
	bprintfrr(&fb, n ? "]}}" : "}");
	assert(fb.pos < fb.buf + fb.len);
	*fb.pos = '\0';
	looked_at = MAX(looked_at, n);
	commit(json);
}

static void rows(void)
{
	char looks[16];

	commit_domains("bd", 1, "", "");
	check("one bridge domain", trace, "declared, received 0, sent 1");
	looked_at = 0;
	commit_domains("bd", MANY, AS_STATIC, "");
	check("many bridge domains: one look, behind the declaration, at all of them", trace,
	      "declared, received 40, sent 40");
	snprintfrr(looks, sizeof(looks), "%u", vrf_looks);
	check("many tenants: one look at the settings of the VRFs", looks, "1");
	commit_domains("bd", MANY, AS_STATIC NO_COMM, "");
	check("many changed: one look at all of them", trace, "declared, received 40, sent 0");
	commit_domains("other", MANY, AS_STATIC NO_COMM, "");
	check("each VNI in another bridge domain: no look without its setting", trace,
	      "declared, received 40, sent 0");
	commit_domains("other", MANY + 1, AS_STATIC NO_COMM, "");
	check("one more", trace, "declared, received 41, sent 0");
	commit_domains("other", MANY + 1, "", "");
	check("the settings go: one look", trace, "declared, received 0, sent 41");
	commit_domains("other", 0, "", "");
	check("all go, the domain too: one look", trace, "declared, received 0, sent 41");
}

static void rows_domain(void)
{
	looked_at = 0;
	commit_domains("bd", MANY, "", "");
	commit_domains("bd", MANY, "",
		       ",\"evpn\":{\"default-gateway-community\":{\"receive\":\"as-static\"}}");
	check("the domain's setting: one look", trace, "declared, received 40, sent 40");
	commit_domains("other", MANY - 1, NO_COMM, "");
	check("the domain's setting goes with a bridge domain: one look", trace,
	      "declared, received 0, sent 1");
	commit_domains("bd", MANY, "", AS_STATIC_DOMAIN);
	domain_name = "dc2";
	commit_domains("bd", MANY, "", NO_COMM_DOMAIN);
	check("a domain for another in one commit: its setting, not the other's", trace,
	      "declared, received 0, sent 0");
	domain_name = "dc";
	commit_domains("bd", MANY, "", AS_STATIC_DOMAIN);
	check("and back: one look", trace, "declared, received 40, sent 40");
	commit_domains("bd", 0, "", "");
	commit_domains("bd", MANY, "", "");
	check("the domain goes and comes without the setting: one look", trace,
	      "declared, received 0, sent 40");
}

/* A commit beside the services */
static void rows_other(void)
{
	commit_domains("bd", 0, "", "");
	commit("{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"}],\"frr-interface:lib\":{\"interface\":[{\"name\":\"eth0\",\"description\":\"d\"}]}}");
	check("no service in the commit: no look", trace, "");
}

/* The looks of the last commit, and the router ID each of the VRFs v1 to v4 has */
static const char *routers(void)
{
	static char text[256];
	int used = snprintfrr(text, sizeof(text), "looks %u:", vrf_looks);

	for (unsigned int i = 1; i <= 4; i++) {
		char name[VRF_NAMSIZ];
		struct prefix p = {};

		snprintfrr(name, sizeof(name), "v%u", i);
		router_id_get(AFI_IP, &p, vrf_lookup_by_name(name)->info);
		used += snprintfrr(text + used, sizeof(text) - used, " %pI4", &p.u.prefix4);
	}
	return text;
}

/* The commit that is prepared and then given up, as when another daemon refuses it */
static void commit_given_up(const char *json)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	struct nb_config *candidate = candidate_of(json, false);
	struct nb_transaction *transaction = NULL;
	char errmsg[BUFSIZ] = {};
	int ret;

	ret = nb_candidate_commit_prepare(context, candidate, &transaction, false, false, errmsg,
					  sizeof(errmsg));
	if (ret != NB_OK) {
		printf("not prepared: %s %s\n", nb_err_name(ret), errmsg);
		exit(1);
	}
	nb_candidate_commit_abort(transaction, errmsg, sizeof(errmsg));
	nb_config_free(candidate);
}

/*
 * The tenants from first to last go, of MANY with a bridge domain each, and
 * their bridge domains with them. dangling: the bridge domains stay, which no
 * validation lets through.
 */
static void commit_tenants_gone(unsigned int first, unsigned int last, bool dangling)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	struct nb_transaction *transaction = NULL;
	static char json[1 << 16];
	struct fbuf fb = { .buf = json, .pos = json, .len = sizeof(json) - 1 };
	char errmsg[BUFSIZ] = {};
	struct nb_config *candidate;
	const char *sep = "";
	int ret;

	bprintfrr(&fb, "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"}");
	for (unsigned int i = 1; i <= MANY; i++)
		if (i < first || i > last)
			bprintfrr(&fb, ",{\"name\":\"t%u\",\"type\":\"tenant\"}", i);
	bprintfrr(&fb,
		  "],\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}],\"vpls\":[");
	for (unsigned int i = 1; i <= MANY; i++) {
		if (!dangling && i >= first && i <= last)
			continue;
		bprintfrr(&fb,
			  "%s{\"name\":\"bd%u\",\"vrf\":\"t%u\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":%u}}]}",
			  sep, i, i, 100 + i);
		sep = ",";
	}
	bprintfrr(&fb, "]}}");
	assert(fb.pos < fb.buf + fb.len);
	*fb.pos = '\0';
	candidate = candidate_of(json, dangling);
	ret = nb_candidate_commit_prepare(context, candidate, &transaction, dangling, false,
					  errmsg, sizeof(errmsg));
	if (ret != NB_OK) {
		printf("not prepared: %s %s\n", nb_err_name(ret), errmsg);
		exit(1);
	}
	/* the validation reads each */
	tenant_reads = 0;
	nb_candidate_commit_apply(transaction, errmsg, sizeof(errmsg));
	nb_config_free(candidate);
}

/* What the end of tenants reads, and what it says of bridge domains left on them */
static const char *tenants(void)
{
	static char text[64];

	snprintfrr(text, sizeof(text), "%s, %u without their tenant",
		   tenant_reads <= 2 * MANY ? "read for the commit" : "read for each tenant",
		   tenants_missing);
	return text;
}

/* Every setting a vrf entry's router holds, as zebra reads it */
static void rows_settings(void)
{
	struct zvs_setting *wanted = NULL, *at;
	struct nb_config *candidate;
	char **texts = NULL;
	char text[1024] = {};
	size_t used = 0;

	/* as it is: the policies are not there */
	candidate = candidate_of(
		"{\"frr-vrf:vrf\":[{\"name\":\"none\"},{\"name\":\"all\",\"linux-vrf\":\"v1\",\"frr-router:router\":{"
		"\"router-id\":\"1.1.1.1\",\"ipv6-router-id\":\"1::1\",\"next-hop-tracking\":{"
		"\"ipv4-resolve-via-default\":true,\"ipv6-resolve-via-default\":false,"
		"\"ipv4-filter\":{\"all-protocols\":[\"a\",\"b\"],\"protocol\":[{\"name\":\"bgp\",\"policy\":[\"b\"]}]},"
		"\"ipv6-filter\":{\"protocol\":[{\"name\":\"static\",\"policy\":[\"c\"]}]}},"
		"\"install-filter\":{\"ipv4\":{\"protocol\":[{\"name\":\"bgp\",\"policy\":[\"d\"]},{\"name\":\"static\",\"policy\":[\"e\"]}]},"
		"\"ipv6\":{\"all-protocols\":[\"f\"]}},\"mpls-fec-nexthop-resolution\":true}},"
		"{\"name\":\"v2\",\"frr-router:router\":{\"router-id\":\"2.2.2.2\"}}]}",
		true);
	zebra_router_wanted(candidate->dnode, &wanted, &texts);
	darr_foreach_p (wanted, at)
		used += snprintfrr(text + used, sizeof(text) - used, "%s%s %d %s%s%s %s",
				   used ? ", " : "", at->vrf, at->kind, at->ipv6 ? "6" : "4",
				   at->protocol[0] ? " " : "", at->protocol, at->value);
	zebra_router_wanted_free(&wanted, &texts);
	nb_config_free(candidate);
	check("every setting of a router, on its entry's Linux VRF", text,
	      "v1 0 4 1.1.1.1, v1 0 6 1::1, v1 1 4 true, v1 1 6 false, v1 2 4 any a b, v1 2 4 bgp b, v1 2 6 static c, v1 3 4 static e, v1 3 4 bgp d, v1 3 6 any f, v1 4 4 true, v2 0 4 2.2.2.2");
}

/* How each segment's port is held, and what the commit made of the rest */
static void check_holds(const char *name, const char *node, const char *segment, const char *want)
{
	static const char *const methods[] = { "out-of-sync", "down", "none" };
	const struct zebra_es_conf *entries;
	char json[1024], text[256] = {};
	size_t used = 0, n;

	snprintfrr(json, sizeof(json),
		   "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"}],\"frr-services:services\":{%s\"ethernet-segment\":[{\"name\":\"one\",\"esi\":\"00:11:22:33:44:55:66:77:88:01\"%s},{\"name\":\"two\",\"esi\":\"00:11:22:33:44:55:66:77:88:02\"}]}}",
		   node, segment);
	commit(json);
	n = zebra_evpn_es_conf_entries(&entries);
	for (size_t i = 0; i < n; i++)
		used += snprintfrr(text + used, sizeof(text) - used, "%s%s %s", i ? ", " : "",
				   entries[i].name, methods[entries[i].link_hold]);
	check(name, text, want);
}

#define NODE_HOLD(value) "\"evpn\":{\"multihoming\":{\"link-hold\":\"" value "\"}},"
#define ES_HOLD(value)	 ",\"link-hold\":\"" value "\""

static void rows_holds(void)
{
	check_holds("hold: neither the node nor the segment sets it", "", "",
		    "one out-of-sync, two out-of-sync");
	check_holds("hold: the node alone", NODE_HOLD("none"), "", "one none, two none");
	check("hold: no other setting is looked at", trace, "");
	check_holds("hold: the node's is another one", NODE_HOLD("admin-down"), "",
		    "one down, two down");
	check_holds("hold: a segment has its own", NODE_HOLD("admin-down"),
		    ES_HOLD("lacp-out-of-sync"), "one out-of-sync, two down");
	check_holds("hold: the node's goes, the segment's stays", "", ES_HOLD("none"),
		    "one none, two out-of-sync");
	check_holds("hold: the segment alone", "", ES_HOLD("admin-down"),
		    "one down, two out-of-sync");
	check_holds("hold: the node takes what the segment gives up", NODE_HOLD("none"), "",
		    "one none, two none");
	check_holds("hold: both go", "", "", "one out-of-sync, two out-of-sync");
	commit_domains("bd", 0, "", "");
}

static void check_unanswered(const char *name, const char *multihoming, const char *want)
{
	char json[256], text[16];

	snprintfrr(json, sizeof(json),
		   "{\"frr-services:services\":{\"evpn\":{\"multihoming\":{%s}}}}", multihoming);
	commit(json);
	snprintfrr(text, sizeof(text), "%u", zmh_info->unanswered_hold_time);
	check(name, text, want);
}

static void rows_unanswered(void)
{
	check_unanswered("unanswered-hold: not set", "", "10");
	check_unanswered("unanswered-hold: set", "\"unanswered-hold\":60", "60");
	check_unanswered("unanswered-hold: another value", "\"unanswered-hold\":5", "5");
	check_unanswered("unanswered-hold: only its neighbor is set", "\"link-hold\":\"none\"",
			 "10");
	commit_domains("bd", 0, "", "");
}

static void rows_tenants(void)
{
	commit_domains("bd", MANY, "", "");
	commit_tenants_gone(MANY / 2 + 1, MANY, false);
	check("half the tenants go with their bridge domains: the others are read for the commit",
	      tenants(), "read for the commit, 0 without their tenant");
	commit_domains("bd", MANY, "", "");
	commit_tenants_gone(MANY - 2, MANY, true);
	check("three tenants go, their bridge domains stay: each is told", tenants(),
	      "read for the commit, 3 without their tenant");
	commit_tenants_gone(MANY - 3, MANY, true);
	check("one more goes: the others were told when theirs went", tenants(),
	      "read for the commit, 1 without their tenant");
	commit_domains("bd", 0, "", "");
}

/* The settings of the vrf entries' routers on the VRFs zebra has, step by step */
static const struct {
	const char *name;
	/* the vrf entries, each with its Linux VRF and the last byte of its router ID, 0 for no router */
	struct {
		const char *name, *linux_vrf;
		unsigned int id;
	} vrfs[4];
	const char *want;
	const char *description; /* of an interface */
	bool give_up;
} router_steps[] = {
	{ .name = "vrf entries without a router: one look",
	  .vrfs = { { "a", "v1", 0 }, { "b", "v2", 0 }, { "c", "v3", 0 } },
	  .want = "looks 1: 0.0.0.0 0.0.0.0 0.0.0.0 0.0.0.0" },
	{ .name = "the routers of all entries: one look",
	  .vrfs = { { "a", "v1", 1 }, { "b", "v2", 2 }, { "c", "v3", 3 } },
	  .want = "looks 1: 1.1.1.1 1.1.1.2 1.1.1.3 0.0.0.0" },
	{ .name = "two of three change: one look",
	  .vrfs = { { "a", "v1", 11 }, { "b", "v2", 2 }, { "c", "v3", 13 } },
	  .want = "looks 1: 1.1.1.11 1.1.1.2 1.1.1.13 0.0.0.0" },
	{ .name = "one goes, one takes its VRF, one changes, two come: one look",
	  .vrfs = { { "b", "v1", 2 }, { "c", "v3", 33 }, { "d", "v2", 4 }, { "e", "v4", 5 } },
	  .want = "looks 1: 1.1.1.2 1.1.1.4 1.1.1.33 1.1.1.5" },
	{ .name = "two exchange their VRFs, a router goes: one look",
	  .vrfs = { { "b", "v2", 2 }, { "c", "v3", 33 }, { "d", "v1", 4 }, { "e", "v4", 0 } },
	  .want = "looks 1: 1.1.1.4 1.1.1.2 1.1.1.33 0.0.0.0" },
	{ .name = "a commit that is given up: no look, nothing changes",
	  .vrfs = { { "b", "v2", 99 } },
	  .give_up = true,
	  .want = "looks 0: 1.1.1.4 1.1.1.2 1.1.1.33 0.0.0.0" },
	{ .name = "the next commit leaves the vrf entries alone: no look",
	  .vrfs = { { "b", "v2", 2 }, { "c", "v3", 33 }, { "d", "v1", 4 }, { "e", "v4", 0 } },
	  .description = "e",
	  .want = "looks 0: 1.1.1.4 1.1.1.2 1.1.1.33 0.0.0.0" },
	{ .name = "two of three routers go with their entries: one look",
	  .vrfs = { { "b", "v2", 2 } },
	  .description = "e",
	  .want = "looks 1: 0.0.0.0 1.1.1.2 0.0.0.0 0.0.0.0" },
	{ .name = "the last entry goes: one look",
	  .want = "looks 1: 0.0.0.0 0.0.0.0 0.0.0.0 0.0.0.0" },
};

static void rows_routers(void)
{
	for (unsigned int i = 1; i <= 4; i++) {
		char name[VRF_NAMSIZ];

		snprintfrr(name, sizeof(name), "v%u", i);
		vrf_get(100 + i, name);
	}

	for (unsigned int i = 0; i < array_size(router_steps); i++) {
		__typeof__(&router_steps[0]) step = &router_steps[i];
		char json[2048] = {};
		struct fbuf fb = { .buf = json, .pos = json, .len = sizeof(json) - 1 };

		bprintfrr(&fb, "{");
		for (unsigned int j = 0; j < array_size(step->vrfs) && step->vrfs[j].name; j++) {
			bprintfrr(&fb, "%s{\"name\":\"%s\",\"linux-vrf\":\"%s\"",
				  j ? "," : "\"frr-vrf:vrf\":[", step->vrfs[j].name,
				  step->vrfs[j].linux_vrf);
			if (step->vrfs[j].id)
				bprintfrr(&fb,
					  ",\"frr-router:router\":{\"router-id\":\"1.1.1.%u\"}",
					  step->vrfs[j].id);
			bprintfrr(&fb, "}");
		}
		if (step->vrfs[0].name)
			bprintfrr(&fb, "]");
		if (step->description)
			bprintfrr(&fb,
				  ",\"frr-interface:lib\":{\"interface\":[{\"name\":\"eth0\",\"description\":\"%s\"}]}",
				  step->description);
		bprintfrr(&fb, "}");
		if (step->give_up)
			commit_given_up(json);
		else
			commit(json);
		check(step->name, routers(), step->want);
	}
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

/* the router advertisement wheel an interface's down stops, never run */
static unsigned int ra_key(const void *arg)
{
	return 0;
}

static void ra_run(void *arg)
{
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	struct vrf *vrf;

	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	zebra_policy_bind_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	zebra_dplane_init(no_results);
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zebra_rib_init();
	zebra_evpn_init();
	zebra_vxlan_init();
	zebra_vty_init();
	zebra_neigh_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	table_manager_enable(zebra_vrf_alloc(vrf));
	vrf_enable(vrf);
	zebra_vrf_init();
	zebra_services_init();
	zrouter.mgmt_config_ready = true;
	zebra_evpn_start();

	rows();
	rows_domain();
	rows_other();
	rows_tenants();
	rows_routers();
	rows_settings();
	rows_holds();
	rows_unanswered();
	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
