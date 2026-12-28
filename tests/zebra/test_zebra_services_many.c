// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the gateway sets of a node cost, with many of them.
 *
 * Each bridge domain has a vrrp set. Whatever happens to all of them, a start,
 * an election, a link that goes and comes, an answer of the kernel for each
 * object, may cost zebra a fixed amount for each set. It may not look through
 * the sets, the deliveries or the kernel objects of all others for one.
 *
 * The work is counted, not timed: the compiler calls a counter in each basic
 * block of zebra_services.c, so any way to look something up counts for what it
 * does. Each event is counted with N and with 2 N sets.
 *
 * The kernel, bgpd and vrrpd are stand-ins, the interfaces are zebra's.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

/* the basic blocks of zebra_services.c that ran */
static unsigned long blocks;

__typeof__(void(void)) __sanitizer_cov_trace_pc;
__attribute__((no_sanitize_coverage)) void __sanitizer_cov_trace_pc(void)
{
	blocks++;
}

#include "zebra/zebra_services.c"

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/lib_vty.h"
#include "lib/printfrr.h"
#include "lib/vty.h"

#include "zebra/zebra_backend.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_vxlan_if.h"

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

__typeof__(zebra_tc_filters_known) __wrap_zebra_tc_filters_known;
__typeof__(zebra_tc_filters_known_on) __wrap_zebra_tc_filters_known_on;
__typeof__(dplane_tc_qdisc_install) __wrap_dplane_tc_qdisc_install;
__typeof__(dplane_tc_filter_add) __wrap_dplane_tc_filter_add;
__typeof__(dplane_tc_filter_delete) __wrap_dplane_tc_filter_delete;
__typeof__(dplane_intf_addr_request) __wrap_dplane_intf_addr_request;
__typeof__(dplane_ctx_get_req_id) __wrap_dplane_ctx_get_req_id;
__typeof__(zebra_if_pd_set) __wrap_zebra_if_pd_set;
__typeof__(zfdb_gw_ask) __wrap_zfdb_gw_ask;
__typeof__(zfdb_gw_find) __wrap_zfdb_gw_find;
__typeof__(zfdb_gw_pass_ends) __wrap_zfdb_gw_pass_ends;
__typeof__(zebra_evpn_adv_vni_ready) __wrap_zebra_evpn_adv_vni_ready;
__typeof__(zserv_find_client) __wrap_zserv_find_client;
__typeof__(zserv_send_message) __wrap_zserv_send_message;
__typeof__(zebra_dplane_get_work_limit) __wrap_zebra_dplane_get_work_limit;
__typeof__(zebra_rib_dplane_results_count) __wrap_zebra_rib_dplane_results_count;

#define SETS_SMALL 500
#define SETS	   (2 * SETS_SMALL)
/* what an event of all sets may cost for each of them */
#define BLOCKS_PER_SET 6000UL
/* twice the sets are twice the work, and a little for the depth of an index */
#define GROWTH_PERCENT 240UL

static int failed;

static void say(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

/* ---- the kernel ---- */

struct request {
	enum dplane_op_e op;
	uint32_t id;
	ifindex_t ifindex;
	uint32_t handle;
	struct prefix addr;
};

/* what zebra has asked and has no answer to */
static struct request requests[4 * SETS];
static unsigned int n_requests;
/* the request whose answer is on its way */
static uint32_t answered;

static enum zebra_dplane_result ask(struct request r)
{
	assert(n_requests < array_size(requests));
	requests[n_requests++] = r;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

bool __wrap_zebra_tc_filters_known(void)
{
	return true;
}

bool __wrap_zebra_tc_filters_known_on(ifindex_t ifindex)
{
	return true;
}

enum zebra_dplane_result __wrap_dplane_tc_qdisc_install(struct zebra_tc_qdisc *qdisc)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_tc_filter_add(struct zebra_tc_filter *f)
{
	return ask((struct request){ .op = DPLANE_OP_TC_FILTER_ADD,
				     .id = f->req_id,
				     .ifindex = f->filter.ifindex,
				     .handle = f->filter.handle });
}

enum zebra_dplane_result __wrap_dplane_tc_filter_delete(struct zebra_tc_filter *f)
{
	return ask((struct request){ .op = DPLANE_OP_TC_FILTER_DELETE,
				     .id = f->req_id,
				     .ifindex = f->filter.ifindex,
				     .handle = f->filter.handle });
}

enum zebra_dplane_result __wrap_dplane_intf_addr_request(const struct interface *ifp,
							 const struct connected *ifc, bool install,
							 bool nodad, uint32_t req_id,
							 struct zreq_track *track)
{
	return ask((struct request){ .op = install ? DPLANE_OP_ADDR_INSTALL
						   : DPLANE_OP_ADDR_UNINSTALL,
				     .id = req_id,
				     .ifindex = ifp->ifindex,
				     .addr = *ifc->address });
}

uint32_t __wrap_dplane_ctx_get_req_id(const struct zebra_dplane_ctx *ctx)
{
	return answered;
}

void __wrap_zebra_if_pd_set(struct interface *ifp, enum zebra_pd_set set)
{
	struct zebra_if *zif = ifp->info;

	if (set == ZEBRA_PD_SET_HOLD)
		SET_FLAG(zif->flags, ZIF_FLAG_PROTODOWN);
	else if (set != ZEBRA_PD_SET_KEEP)
		UNSET_FLAG(zif->flags, ZIF_FLAG_PROTODOWN);
}

/* The bridge's own entries, by the bridge: the kernel does what is asked at once */
static struct zfdb_gw entries[8 * SETS];

bool __wrap_zfdb_gw_ask(ifindex_t bridge, vlanid_t vlan, const struct ethaddr *mac,
			enum zfdb_gw_event_kind word)
{
	struct zfdb_gw *e = &entries[bridge];

	e->there = true;
	if (word == ZFDB_GW_EV_ON || word == ZFDB_GW_EV_OFF) {
		e->word = word == ZFDB_GW_EV_ON ? ZFDB_GW_ON : ZFDB_GW_OFF;
		e->known = word == ZFDB_GW_EV_ON ? ZFDB_GW_IN : ZFDB_GW_OUT;
	}
	return word != ZFDB_GW_EV_WAIT;
}

const struct zfdb_gw *__wrap_zfdb_gw_find(ifindex_t bridge, vlanid_t vlan,
					  const struct ethaddr *mac)
{
	return entries[bridge].there ? &entries[bridge] : NULL;
}

/* the passes over the sets that ran to their end */
static unsigned int passes;

void __wrap_zfdb_gw_pass_ends(void)
{
	passes++;
}

/* ---- the clients, and EVPN ---- */

static struct zserv client;

bool __wrap_zebra_evpn_adv_vni_ready(vni_t vni)
{
	return true;
}

struct zserv *__wrap_zserv_find_client(uint8_t proto, unsigned short instance)
{
	return &client;
}

int __wrap_zserv_send_message(struct zserv *to, struct stream *msg)
{
	stream_free(msg);
	return 0;
}

/* ---- the bridge domains ---- */

struct bd {
	struct zsvc_vpls *vpls;
	struct interface *svi, *dev;
	/* the set's address on dev: there while it is real */
	struct connected *addr;
};

static struct bd bds[SETS];
/* those that are configured, the first ones */
static unsigned int n_bds;
/* the device with an ifindex */
static struct bd *bd_of_dev[8 * SETS];

static struct interface *dev_new(const char *kind, unsigned int i, enum zebra_iftype type,
				 struct interface *link)
{
	static ifindex_t next_index = 20;
	struct zebra_if *zif;
	struct interface *ifp;
	char name[IFNAMSIZ];

	snprintfrr(name, sizeof(name), "%s%u", kind, i);
	ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	zif = ifp->info;
	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	zif->link = link;
	zif->link_ifindex = link ? link->ifindex : IFINDEX_INTERNAL;
	zebra_l2_upper_set(zif);
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	ifp->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	return ifp;
}

static const struct ethaddr set_mac = { { 0x00, 0x00, 0x5e, 0x00, 0x01, 0x02 } };

/* A bridge domain on a bridge of its own. All have the same address, as tenants do */
static void bd_new(unsigned int i)
{
	struct prefix p = { .family = AF_INET, .prefixlen = 24 };
	struct interface *vxlan = dev_new("vx", i, ZEBRA_IF_VXLAN, NULL);
	struct zsvc_vpls *vpls = XCALLOC(MTYPE_ZSVC_VPLS, sizeof(*vpls));
	struct zebra_if *zif = vxlan->info;
	struct bd *bd = &bds[i];
	struct zsvc_anycast *set;

	bd->vpls = vpls;
	bd->svi = dev_new("br", i, ZEBRA_IF_BRIDGE, NULL);
	bd->dev = dev_new("gw", i, ZEBRA_IF_MACVLAN, bd->svi);
	bd->dev->hw_addr_len = ETH_ALEN;
	memcpy(bd->dev->hw_addr, &set_mac, ETH_ALEN);
	bd_of_dev[bd->dev->ifindex] = bd;
	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = 1000 + i;
	zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = bd->svi->ifindex;
	zif->brslave_info.br_if = bd->svi;

	inet_pton(AF_INET, "10.0.0.2", &p.u.prefix4);
	SET_FLAG(connected_add_by_prefix(bd->svi, &p, NULL)->conf, ZEBRA_IFC_REAL);
	inet_pton(AF_INET, "10.0.0.1", &p.u.prefix4);
	bd->addr = connected_add_by_prefix(bd->dev, &p, NULL);

	snprintfrr(vpls->name, sizeof(vpls->name), "bd%05u", i);
	vpls->has_irb = true;
	vpls->svi_anycast = -1;
	strlcpy(darr_appendz(vpls->domains)->name, "fabric", sizeof(vpls->domains[0].name));
	vpls->domains[0].vni = 1000 + i;
	set = darr_appendz(vpls->anycasts);
	set->vpls = vpls;
	strlcpy(set->name, "gw", sizeof(set->name));
	set->redundancy = ZSVC_VRRP;
	set->vrrp_vrid = 2;
	set->has4 = true;
	set->mac4 = set_mac;
	*darr_append(set->addr4) = p.u.prefix4;
	vpls->vrrp_sets = 1;
	zsvc_vrrp_count++;
	zsvc_vni_ref(1000 + i, vpls);
	zsvc_vplss_add(&zsvc_vplss, vpls);
}

/* ---- what happens to all of them ---- */

static void pass(void)
{
	zsvc_irb_devices_run(NULL);
}

static void svis(bool up)
{
	for (unsigned int i = 0; i < n_bds; i++)
		if (up)
			SET_FLAG(bds[i].svi->flags, IFF_UP | IFF_RUNNING);
		else
			UNSET_FLAG(bds[i].svi->flags, IFF_UP | IFF_RUNNING);
	pass();
}

static void svis_down(void)
{
	svis(false);
}

static void svis_up(void)
{
	svis(true);
}

/* vrrpd tells what each instance is, of the binding it has */
static void elected(bool master)
{
	for (unsigned int i = 0; i < n_bds; i++) {
		struct zapi_svc_vrrp_state st = {
			.state = master ? ZAPI_SVC_VRRP_MASTER : ZAPI_SVC_VRRP_BACKUP,
		};
		const struct zsvc_vrrp_inst *inst;

		zsvc_vrrp_key(&st.key, &bds[i].vpls->anycasts[0], AF_INET);
		inst = zsvc_vrrp_inst_find(&st.key);
		if (!inst)
			return;
		st.generation = inst->bind.generation;
		zsvc_vrrp_state_report(&client, &st);
	}
	pass();
}

static void become_master(void)
{
	elected(true);
}

static void become_backup(void)
{
	elected(false);
}

/* The kernel does each thing that zebra has asked, answers and tells of an address */
static void answers(void)
{
	static struct request now[array_size(requests)];
	unsigned int n = n_requests;

	memcpy(now, requests, n * sizeof(now[0]));
	n_requests = 0;
	for (unsigned int i = 0; i < n; i++) {
		const struct request *r = &now[i];
		bool in = r->op == DPLANE_OP_ADDR_INSTALL;
		struct interface *ifp;

		answered = r->id;
		if (r->op == DPLANE_OP_TC_FILTER_ADD || r->op == DPLANE_OP_TC_FILTER_DELETE) {
			struct tc_filter f = { .ifindex = r->ifindex, .handle = r->handle };
			struct zebra_tc_result res = {
				.op = r->op,
				.sock = ZEBRA_TC_OWNER_ZEBRA,
				.req_id = r->id,
				.done = true,
				.ifindex = r->ifindex,
				.filter = &f,
			};

			(void)zsvc_tc_result(&res);
			continue;
		}
		struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

		dplane_ctx_set_op(ctx, r->op);
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_SUCCESS);
		dplane_ctx_set_ifindex(ctx, r->ifindex);
		dplane_ctx_set_intf_addr(ctx, &r->addr);
		zebra_services_addr_result(ctx);
		dplane_ctx_fini(&ctx);

		ifp = zsvc_if_lookup(r->ifindex);
		if (in)
			SET_FLAG(bd_of_dev[r->ifindex]->addr->conf, ZEBRA_IFC_REAL);
		else
			UNSET_FLAG(bd_of_dev[r->ifindex]->addr->conf, ZEBRA_IFC_REAL);
		zebra_services_addr_seen(ifp, &r->addr, in, 0);
	}
	pass();
}

/* The kernel tells of each address of the set's devices, the facts are asked for */
static void addresses_told(void)
{
	bool all = true;

	for (unsigned int i = 0; i < n_bds; i++)
		all = zebra_services_has_addr(bds[i].dev, bds[i].addr->address) && all;
	say("  each address is one of its set", all);
}

static void devices_renamed(void)
{
	for (unsigned int i = 0; i < n_bds; i++)
		zebra_services_if_renamed(bds[i].dev);
	pass();
}

static void sets_text(void)
{
	char buf[640];

	for (unsigned int i = 0; i < n_bds; i++) {
		const struct zsvc_anycast *set = &bds[i].vpls->anycasts[0];

		(void)zsvc_delivery_detail(bds[i].vpls, set, buf, sizeof(buf));
		(void)zsvc_vrrp_foreign_addr(bds[i].vpls, set, buf, sizeof(buf));
	}
}

/* The sets leave the configuration, the bridge domains stay */
static void sets_leave(void)
{
	for (unsigned int i = 0; i < n_bds; i++)
		bds[i].vpls->vrrp_sets = bds[i].vpls->anycasts[0].redundancy = 0;
	pass();
}

static void sets_come(void)
{
	for (unsigned int i = 0; i < n_bds; i++) {
		bds[i].vpls->anycasts[0].redundancy = ZSVC_VRRP;
		bds[i].vpls->vrrp_sets = 1;
	}
	pass();
}

static void devices_gone(void)
{
	for (unsigned int i = 0; i < n_bds; i++)
		zebra_services_if_gone(bds[i].dev);
}

static bool serving(bool want)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < n_bds; i++)
		n += CHECK_FLAG(bds[i].addr->conf, ZEBRA_IFC_REAL) != 0 &&
		     !ZEBRA_IF_IS_PROTODOWN((struct zebra_if *)bds[i].dev->info) &&
		     zsvc_delivery_lookup(bds[i].vpls, &set_mac) == ZSVC_MAC_READY;
	return n == (want ? n_bds : 0);
}

static const struct event_of_all {
	const char *name;
	void (*happens)(void);
	/* behind it: 1 all serve, 0 none does, -1 not looked at */
	int serve;
} events_of_all[] = {
	{ "a start", pass, 0 },
	{ "the answers to the start", answers, 0 },
	{ "a pass with nothing new", pass, 0 },
	{ "each becomes master", become_master, 0 },
	{ "the addresses are in", answers, -1 },
	{ "the filters are out", answers, 1 },
	{ "a pass with nothing new, all serve", pass, 1 },
	{ "a message for each address", addresses_told, 1 },
	{ "the text of each set", sets_text, 1 },
	{ "each device has another name", devices_renamed, -1 },
	{ "each becomes master again", become_master, -1 },
	{ "what followed from the names", answers, -1 },
	{ "and is answered", answers, -1 },
	{ "each SVI goes down", svis_down, 0 },
	{ "the answers to that", answers, 0 },
	{ "each SVI comes up", svis_up, 0 },
	{ "each becomes master behind it", become_master, 0 },
	{ "the addresses are in once more", answers, -1 },
	{ "the filters are out once more", answers, -1 },
	{ "a pass behind it", answers, 1 },
	{ "each becomes backup", become_backup, 0 },
	{ "the answers to the backup", answers, 0 },
	{ "each set leaves", sets_leave, 0 },
	{ "the answers to the end", answers, 0 },
	{ "each set comes back", sets_come, 0 },
	{ "each device goes", devices_gone, 0 },
};

static unsigned long cost[2][array_size(events_of_all)];

static void run(unsigned int size)
{
	for (unsigned int i = 0; i < array_size(events_of_all); i++) {
		const struct event_of_all *ev = &events_of_all[i];

		blocks = 0;
		ev->happens();
		cost[size][i] = blocks;
		if (ev->serve >= 0 && !serving(ev->serve)) {
			printf("  %u sets, %s: not all are as they should be\n", n_bds, ev->name);
			failed = 1;
		}
	}
}

/* ---- the results of the dataplane, a pass behind them ---- */

#define RESULTS_AT_ONCE 100

/* how many wait, and how many more come while they are read */
static uint32_t results_wait, results_come;
/* the passes that ran before the last result was read, and the results read before the first */
static unsigned int passes_between, results_before;
static struct event *t_results;

uint32_t __wrap_zebra_dplane_get_work_limit(void)
{
	return RESULTS_AT_ONCE;
}

uint32_t __wrap_zebra_rib_dplane_results_count(void)
{
	return results_wait;
}

/* As rib_process_dplane_results(): a number of results, each about a device, then the others */
static void results_read(struct event *ev)
{
	uint32_t n = MIN(results_wait, RESULTS_AT_ONCE), more = MIN(results_come, n);

	passes_between = passes;
	if (!passes)
		results_before += n;
	results_wait = results_wait - n + more;
	results_come -= more;
	while (n--)
		zsvc_irb_devices_schedule();
	if (results_wait)
		event_add_event(zrouter.master, results_read, NULL, 0, &t_results);
}

/* The dataplane has results, and what is due runs until none waits and no pass is due */
static void results_arrive(uint32_t n, uint32_t more)
{
	struct event ev;

	results_wait = n;
	results_come = more;
	passes = passes_between = results_before = 0;
	if (n)
		event_add_event(zrouter.master, results_read, NULL, 0, &t_results);
	while ((t_results || zsvc_irb_devices_ev) && event_fetch(zrouter.master, &ev))
		event_call(&ev);
}

static void bursts(void)
{
	/* ten for each set, a half of them there already */
	results_arrive(5 * n_bds, 5 * n_bds);
	printf("  %u results, %u sets: %u passes\n", 10 * n_bds, n_bds, passes);
	say("a pass for a set's worth of results at most", passes && passes <= 10 + 1);
	say("the last result is seen by a pass", passes > passes_between);

	results_arrive(200, 40 * n_bds);
	printf("  the first pass after %u results\n", results_before);
	say("a pass has its turn while more results come",
	    passes_between && results_before <= n_bds + 2 * RESULTS_AT_ONCE);

	results_arrive(1, 0);
	say("one result, one pass", passes == 1);

	/* vrrpd's word does not wait for what the dataplane has */
	passes = 0;
	zsvc_vpls_schedule(bds[0].vpls);
	results_arrive(5 * n_bds, 0);
	say("a commit and vrrpd do not wait for results", results_before <= RESULTS_AT_ONCE);
}

/* zebra as it was before the first pass */
static void forget(void)
{
	zsvc_delivery_terminate();
	for (unsigned int i = 0; i < n_bds; i++)
		zsvc_vplss_del(&zsvc_vplss, bds[i].vpls);
	zsvc_irb_devices_run(NULL);
	for (unsigned int i = 0; i < n_bds; i++) {
		zsvc_vplss_add(&zsvc_vplss, bds[i].vpls);
		bds[i].vpls->anycasts[0].redundancy = ZSVC_VRRP;
		bds[i].vpls->vrrp_sets = 1;
		UNSET_FLAG(bds[i].addr->conf, ZEBRA_IFC_REAL);
	}
	n_requests = 0;
	memset(entries, 0, sizeof(entries));
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

/* the domain of the bridge domains, as a commit declares it */
static void domain_declare(void)
{
	const struct zsvc_settings settings = {};
	struct lyd_node *tree = NULL;

	if (lyd_parse_data_mem(ly_native_ctx,
			       "{\"frr-services:services\":{\"domain\":[{\"name\":\"fabric\"}]}}",
			       LYD_JSON, LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0, &tree) ||
	    lyd_new_implicit_all(&tree, NULL, LYD_IMPLICIT_NO_STATE, NULL))
		exit(1);
	zevpn_domain_declare(tree, yang_dnode_get(tree, "/frr-services:services/domain"), true,
			     &settings);
	yang_dnode_free(tree);
}

int main(int argc, char **argv)
{
	struct vrf *vrf;

	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	(void)zebra_vrf_alloc(vrf);
	domain_declare();
	zsvc_vrrp_client = &client;
	zrouter.mgmt_config_ready = true;

	while (n_bds < SETS_SMALL)
		bd_new(n_bds++);
	run(0);
	forget();
	while (n_bds < SETS)
		bd_new(n_bds++);
	run(1);
	say("the sets serve and stand by", !failed);
	sets_come();
	bursts();

	for (unsigned int i = 0; i < array_size(events_of_all); i++) {
		unsigned long small = cost[0][i], large = cost[1][i];
		bool ok = large <= BLOCKS_PER_SET * SETS && large * 100 <= small * GROWTH_PERCENT;

		printf("  %u sets: %lu blocks, %u sets: %lu, %lu for a set\n", SETS_SMALL, small,
		       SETS, large, large / SETS);
		say(events_of_all[i].name, ok);
	}
	/* the interfaces and what the services queued stay */
	_exit(failed);
}
