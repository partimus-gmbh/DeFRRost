// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What one commit of frr-services makes zebra do for the whole node, through
 * the lib's transaction and with the callbacks of zebra/main.c:
 * - the EVPN instances follow the settings once per commit, however many
 *   bridge domains it declares, changes or removes;
 * - they follow behind the declaration, and they see every bridge domain of
 *   the commit;
 * - a VNI that changes its bridge domain keeps a setting both have;
 * - a commit that touches no service looks at none.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/command.h"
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
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrf.h"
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

/* Commit json as the whole configuration. */
static void commit(const char *json)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	struct lyd_node *dnode = NULL;
	struct nb_config *candidate;
	char errmsg[BUFSIZ] = {};
	int ret;

	trace[0] = '\0';
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("libyang refuses %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	candidate = nb_config_new(dnode);
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	if (ret != NB_OK) {
		printf("refused: %s %s\n", nb_err_name(ret), errmsg);
		exit(1);
	}
	nb_config_free(candidate);
}

#define AS_STATIC ",\"default-gateway-community\":{\"receive\":\"as-static\"}"
#define NO_COMM	  ",\"arp-nd-community\":{\"send\":\"none\"}"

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
			  ",\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}%s}],\"vpls\":[",
			  domain);
	for (unsigned int i = 1; i <= n; i++)
		bprintfrr(&fb,
			  "%s{\"name\":\"%s%u\",\"vrf\":\"t%u\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":%u%s}}]}",
			  i > 1 ? "," : "", prefix, i, i, 100 + i, evpn);
	bprintfrr(&fb, n ? "]}}" : "}");
	assert(fb.pos < fb.buf + fb.len);
	*fb.pos = '\0';
	looked_at = MAX(looked_at, n);
	commit(json);
}

static void rows(void)
{
	commit_domains("bd", 1, "", "");
	check("one bridge domain", trace, "declared, received 0, sent 1");
	looked_at = 0;
	commit_domains("bd", MANY, AS_STATIC, "");
	check("many bridge domains: one look, behind the declaration, at all of them", trace,
	      "declared, received 40, sent 40");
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
}

/* A commit beside the services */
static void rows_other(void)
{
	commit_domains("bd", 0, "", "");
	commit("{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"}],\"frr-interface:lib\":{\"interface\":[{\"name\":\"eth0\",\"description\":\"d\"}]}}");
	check("no service in the commit: no look", trace, "");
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
	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
