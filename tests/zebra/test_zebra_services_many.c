// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the gateway sets of a node cost, with many of them.
 *
 * Each bridge domain has a vrrp set. Whatever happens to all of them, a start,
 * an election, a link that goes and comes, an answer of the kernel for each
 * object, may cost zebra a fixed amount for each set. It may not look through
 * the sets, the deliveries or the kernel objects of all others for one. The
 * same holds for the virtual routers on interfaces, the groups of frr-vrrp,
 * each with both families and router advertisements.
 *
 * The work is counted, not timed: the compiler calls a counter in each basic
 * block of zebra_services.c, of zebra_vown_wire.c, the owner of the sets'
 * devices, and of the files about groups, so any way to look something up counts for what it does. Each event
 * is counted with N and with 2 N sets.
 *
 * The kernel, bgpd and vrrpd are stand-ins, the interfaces are zebra's.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <fcntl.h>
#include <sys/syscall.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>

/* the basic blocks of these files that ran */
static unsigned long blocks;

__typeof__(void(void)) __sanitizer_cov_trace_pc;
__attribute__((no_sanitize_coverage)) void __sanitizer_cov_trace_pc(void)
{
	blocks++;
}

#include "zebra/zebra_services.c"
#include "zebra/zebra_vown_wire.c"
#include "zebra/zebra_vrrp_group.c"
#include "zebra/zebra_vrrp_ra.c"
#include "zebra/zebra_vrrp_serve.c"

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
__typeof__(dplane_intf_protodown_bits) __wrap_dplane_intf_protodown_bits;
__typeof__(dplane_intf_protodown_read) __wrap_dplane_intf_protodown_read;
__typeof__(dplane_ctx_get_req_id) __wrap_dplane_ctx_get_req_id;
__typeof__(dplane_ctx_get_intf_pd_seq) __wrap_dplane_ctx_get_intf_pd_seq;
__typeof__(zvown_file_write) __wrap_zvown_file_write;
__typeof__(zvown_file_each) __wrap_zvown_file_each;
__typeof__(zvown_sysctl_get) __wrap_zvown_sysctl_get;
__typeof__(zvown_sysctl_set) __wrap_zvown_sysctl_set;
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
/* what an event of all sets may cost for each of them, a dozen passes over it with their answers */
#define BLOCKS_PER_SET 8500UL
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
	struct ethaddr mac;
	struct prefix addr;
	/* of a hold */
	bool down;
	uint32_t mask, value;
};

/* what zebra has asked and has no answer to */
static struct request requests[8 * SETS];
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

uint32_t __wrap_dplane_ctx_get_intf_pd_seq(const struct zebra_dplane_ctx *ctx)
{
	return answered;
}

enum zebra_dplane_result __wrap_dplane_intf_protodown_bits(const struct interface *ifp, bool down,
							   uint32_t mask, uint32_t value,
							   uint32_t seq)
{
	return ask((struct request){ .op = DPLANE_OP_INTF_UPDATE,
				     .ifindex = ifp->ifindex,
				     .down = down,
				     .mask = mask,
				     .value = value });
}

enum zebra_dplane_result __wrap_dplane_intf_protodown_read(const struct interface *ifp,
							   uint32_t number)
{
	return ask((struct request){
		.op = DPLANE_OP_INTF_INSTALL, .id = number, .ifindex = ifp->ifindex });
}

/* The files are test_vown_wire's */
int __wrap_zvown_file_write(ifindex_t parent, const char *text)
{
	return 0;
}

void __wrap_zvown_file_each(void (*cb)(const struct zvown_file *file))
{
}

/* Each device has the settings that zebra asks for, and lets it change them */
int __wrap_zvown_sysctl_get(const char *ifname, const char *knob, int *value)
{
	*value = strmatch(knob, "arp_ignore");
	return 0;
}

int __wrap_zvown_sysctl_set(const char *ifname, const char *knob, int value)
{
	return 0;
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

/* what vrrpd was told to end */
static struct {
	ifindex_t parent;
	uint32_t run;
} ends[4 * SETS];
static unsigned int n_ends;

static int word_said(const struct zvown_word *w)
{
	if (w->ends && (w->type == VOWN_ACT_HELD || w->type == VOWN_ACT_SHUT)) {
		assert(n_ends < array_size(ends));
		ends[n_ends].parent = w->parent;
		ends[n_ends++].run = w->run;
	}
	return 0;
}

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
	/* the protodown of dev */
	bool down;
	uint32_t reasons;
};

static struct bd bds[SETS];
/* those that are configured, the first ones */
static unsigned int n_bds;
/* the device with an ifindex */
static struct bd *bd_of_dev[16 * SETS];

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
	zvown_link_told(bd->dev->ifindex);

	snprintfrr(vpls->name, sizeof(vpls->name), "bd%05u", i);
	vpls->has_irb = true;
	vpls->svi_anycast = -1;
	strlcpy(darr_appendz(vpls->domains)->name, "fabric", sizeof(vpls->domains[0].name));
	vpls->domains[0].vni = 1000 + i;
	set = darr_appendz(vpls->anycasts);
	set->vpls = vpls;
	strlcpy(set->name, "gw", sizeof(set->name));
	set->redundancy = ZSVC_VRRP;
	set->vrrp_enabled = true;
	set->vrrp_vrid = 2;
	set->vrrp_priority = set->vrrp_interval = 100;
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

/* vrrpd tells what each election is that it runs */
static void elected(bool master)
{
	for (unsigned int i = 0; i < n_bds; i++) {
		const struct vown_elect *e;
		char name[ZVOWN_NAMSIZ];

		(void)zsvc_vrrp_name(&bds[i].vpls->anycasts[0], AF_INET, name, sizeof(name));
		e = zvown_elect(bds[i].svi->ifindex, name);
		if (!e || !e->run)
			continue;
		zsvc_vrrp_report(&client, &(struct zapi_vrrp_report){
						  .kind = ZAPI_VRRP_ROLE,
						  .parent = bds[i].svi->ifindex,
						  .run = e->run,
						  .role = master ? ZAPI_SVC_VRRP_MASTER
								 : ZAPI_SVC_VRRP_BACKUP,
					  });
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

/* The kernel tells of a device's protodown */
static struct zebra_dplane_ctx *hold_reading(const struct bd *bd)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_ifindex(ctx, bd->dev->ifindex);
	dplane_ctx_set_ifp_protodown_set(ctx, true);
	dplane_ctx_set_ifp_protodown(ctx, bd->down);
	dplane_ctx_set_ifp_rc_bitfield(ctx, bd->reasons);
	dplane_ctx_set_ifp_flags(ctx, IFF_UP | (bd->down ? 0 : IFF_LOWER_UP));
	return ctx;
}

static void answer(const struct request *r)
{
	struct bd *bd = bd_of_dev[r->ifindex];
	struct zebra_dplane_ctx *ctx;
	bool in;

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
		(void)zvown_filter_answer(&res);
		return;
	}
	if (r->op == DPLANE_OP_INTF_UPDATE) {
		bd->reasons = (bd->reasons & ~r->mask) | (r->value & r->mask);
		bd->down = r->down || bd->reasons;
		if (bd->down)
			UNSET_FLAG(bd->dev->flags, IFF_LOWER_UP | IFF_RUNNING);
		else
			SET_FLAG(bd->dev->flags, IFF_LOWER_UP | IFF_RUNNING);
		ctx = hold_reading(bd);
		zvown_link_told(r->ifindex);
		zvown_hold_told(ctx);
		dplane_ctx_fini(&ctx);
		return;
	}
	if (r->op == DPLANE_OP_INTF_INSTALL) {
		ctx = hold_reading(bd);
		(void)zvown_look_answer(ctx);
		dplane_ctx_fini(&ctx);
		return;
	}
	in = r->op == DPLANE_OP_ADDR_INSTALL;
	if (in)
		SET_FLAG(bd->addr->conf, ZEBRA_IFC_REAL);
	else
		UNSET_FLAG(bd->addr->conf, ZEBRA_IFC_REAL);
	zvown_addr_told(r->ifindex, &r->addr, in, bd->addr->flags);
	ctx = dplane_ctx_alloc();
	dplane_ctx_set_op(ctx, r->op);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_SUCCESS);
	dplane_ctx_set_ifindex(ctx, r->ifindex);
	dplane_ctx_set_intf_addr(ctx, &r->addr);
	(void)zvown_addr_answer(ctx);
	dplane_ctx_fini(&ctx);
}

/* The kernel does each thing that zebra has asked, and what follows, until nothing does */
static void answers(void)
{
	static struct request now[array_size(requests)];
	unsigned int quiet = 0;

	for (unsigned int round = 0; round < 20 && quiet < 3; round++) {
		unsigned int n = n_requests;

		memcpy(now, requests, n * sizeof(now[0]));
		n_requests = 0;
		for (unsigned int i = 0; i < n; i++)
			answer(&now[i]);
		pass();
		quiet = n_requests ? 0 : quiet + 1;
	}
	say("  nothing is left to answer", quiet == 3);
}

/* vrrpd has ended each run that it was told to */
static void runs_ended(void)
{
	for (unsigned int i = 0; i < n_ends; i++)
		zvown_ended(ends[i].parent, ends[i].run);
	n_ends = 0;
	answers();
}

/* The kernel tells of each address of the set's devices, the facts are asked for */
static void addresses_told(void)
{
	bool all = true;

	for (unsigned int i = 0; i < n_bds; i++)
		all = zvown_has_addr(bds[i].dev->ifindex, bds[i].addr->address) && all;
	say("  each address is one of its set", all);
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
	for (unsigned int i = 0; i < n_bds; i++)
		UNSET_FLAG(bds[i].dev->status, ZEBRA_INTERFACE_ACTIVE);
	for (unsigned int i = 0; i < n_bds; i++)
		zvown_link_told(bds[i].dev->ifindex);
	for (unsigned int i = 0; i < n_bds; i++)
		SET_FLAG(bds[i].dev->status, ZEBRA_INTERFACE_ACTIVE);
}

static bool serving(bool want)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < n_bds; i++)
		n += CHECK_FLAG(bds[i].addr->conf, ZEBRA_IFC_REAL) != 0 && !bds[i].down &&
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
	{ "each device is let go", answers, 1 },
	{ "a pass with nothing new, all serve", pass, 1 },
	{ "a message for each address", addresses_told, 1 },
	{ "the text of each set", sets_text, 1 },
	{ "each SVI goes down", svis_down, -1 },
	{ "the answers to that", answers, 0 },
	{ "each run ends", runs_ended, 0 },
	{ "each SVI comes up", svis_up, 0 },
	{ "the answers behind it", answers, 0 },
	{ "each becomes master behind it", become_master, 0 },
	{ "each device is let go once more", answers, 1 },
	{ "each becomes backup", become_backup, 0 },
	{ "the answers to the backup", answers, 0 },
	{ "each set leaves", sets_leave, 0 },
	{ "the answers to the end", answers, 0 },
	{ "each run ends for good", runs_ended, 0 },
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
	zvown_terminate();
	zvown_init();
	zvown_start();
	for (unsigned int i = 0; i < n_bds; i++)
		zsvc_vplss_del(&zsvc_vplss, bds[i].vpls);
	zsvc_irb_devices_run(NULL);
	for (unsigned int i = 0; i < n_bds; i++) {
		zsvc_vplss_add(&zsvc_vplss, bds[i].vpls);
		bds[i].vpls->anycasts[0].redundancy = ZSVC_VRRP;
		bds[i].vpls->vrrp_sets = 1;
		UNSET_FLAG(bds[i].addr->conf, ZEBRA_IFC_REAL);
		bds[i].down = false;
		bds[i].reasons = 0;
		SET_FLAG(bds[i].dev->flags, IFF_LOWER_UP | IFF_RUNNING);
		zvown_link_told(bds[i].dev->ifindex);
	}
	n_requests = n_ends = 0;
	zvown_session();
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

/* ---- the groups on interfaces ---- */

#define GROUPS_PER_LINK 10

/*
 * What an event of all groups may cost for each of them, and a pass or a commit without
 * news. The owner of the devices looks at all of an interface at each answer for one of
 * them: so what an event costs a group grows with those that it shares the interface with.
 */
static const struct {
	const char *name;
	unsigned long event, no_news;
} group_kinds[] = {
	{ "one on an interface", 27000, 3000 },
	{ "ten on an interface", 200000, 4700 },
};

/* the socket of the router advertisements. Its timers do not run here, nothing is sent */
static int ra_sock;

int setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{
	return fd == ra_sock ? 0 : syscall(SYS_setsockopt, fd, level, name, value, len);
}

static const struct ethaddr group_macs[2] = {
	{ { 0x00, 0x00, 0x5e, 0x00, 0x01, 0x00 } },
	{ { 0x00, 0x00, 0x5e, 0x00, 0x02, 0x00 } },
};

static struct group {
	struct interface *ifp;
	uint8_t number;
	struct bd devs[2]; /* of IPv4 and of IPv6, an operator's */
} groups_is[2][SETS];
/* of the kind that is looked at */
static struct group *grs;
static unsigned int n_grs;
/* the tree of a commit with all of them */
static struct lyd_node *groups_tree;

static struct connected *has_address(struct interface *ifp, const char *a, bool real)
{
	struct connected *c;
	struct prefix p;

	(void)str2prefix(a, &p);
	c = connected_add_by_prefix(ifp, &p, NULL);
	if (real)
		SET_FLAG(c->conf, ZEBRA_IFC_REAL);
	return c;
}

static void group_new(unsigned int kind, unsigned int i)
{
	struct group *g = &grs[i];
	const unsigned int in_link = kind ? i % GROUPS_PER_LINK : 0;

	g->number = 1 + in_link;
	if (in_link) {
		g->ifp = grs[i - 1].ifp;
	} else {
		g->ifp = dev_new(kind ? "ten" : "one", i, ZEBRA_IF_OTHER, NULL);
		(void)has_address(g->ifp, "10.0.0.254/16", true);
		(void)has_address(g->ifp, "fe80::ffff/64", true);
		(void)has_address(g->ifp, "2001:db8::ffff/64", true);
	}
	for (unsigned int l = 0; l < 2; l++) {
		struct bd *d = &g->devs[l];
		char a[INET6_ADDRSTRLEN + 4];

		d->dev = dev_new(kind ? (l ? "m6-" : "m4-") : (l ? "o6-" : "o4-"), i,
				 ZEBRA_IF_MACVLAN, g->ifp);
		d->dev->hw_addr_len = ETH_ALEN;
		memcpy(d->dev->hw_addr, &group_macs[l], ETH_ALEN);
		d->dev->hw_addr[5] = g->number;
		assert(d->dev->ifindex < (ifindex_t)array_size(bd_of_dev));
		bd_of_dev[d->dev->ifindex] = d;
		if (l)
			snprintfrr(a, sizeof(a), "fe80::%x/64", g->number);
		else
			snprintfrr(a, sizeof(a), "10.0.0.%u/16", g->number);
		d->addr = has_address(d->dev, a, false);
		d->addr->flags = l ? ZEBRA_IFA_NODAD : 0;
		zvown_link_told(d->dev->ifindex);
	}
}

static void groups_read(void)
{
	static const char format[] =
		"%s{\"interface\":\"%s\",\"group-id\":%u,\"ipv4\":{\"address\":[{\"ip\":\"10.0.0.%u\"}]},\"ipv6\":{\"link-local\":\"fe80::%x\",\"router-advertisement\":{}}}";
	char *text = NULL;

	darr_in_strcat(text, "{\"frr-vrrp:vrrp\":{\"group\":[");
	for (unsigned int i = 0; i < n_grs; i++)
		darr_in_strcatf(text, format, i ? "," : "", grs[i].ifp->name, grs[i].number,
				grs[i].number, grs[i].number);
	darr_in_strcat(text, "]}}");
	lyd_free_all(groups_tree);
	groups_tree = NULL;
	if (lyd_parse_data_mem(ly_native_ctx, text, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &groups_tree) != LY_SUCCESS)
		exit(1);
	darr_free(text);
}

static void groups_commit(void)
{
	zvgrps_config(groups_tree);
	pass();
}

static void groups_leave(void)
{
	zvgrps_config(NULL);
	pass();
}

static void groups_elected(bool master)
{
	for (unsigned int i = 0; i < 2 * n_grs; i++) {
		const struct group *g = &grs[i / 2];
		const struct vown_elect *e;
		char name[ZVOWN_NAMSIZ];

		snprintfrr(name, sizeof(name), "/%s/%u/ipv%u", g->ifp->name, g->number,
			   i % 2 ? 6 : 4);
		e = zvown_elect(g->ifp->ifindex, name);
		if (!e || !e->run)
			continue;
		zsvc_vrrp_report(&client, &(struct zapi_vrrp_report){
						  .kind = ZAPI_VRRP_ROLE,
						  .parent = g->ifp->ifindex,
						  .run = e->run,
						  .role = master ? ZAPI_SVC_VRRP_MASTER
								 : ZAPI_SVC_VRRP_BACKUP,
					  });
	}
	pass();
}

static void groups_master(void)
{
	groups_elected(true);
	answers();
}

static void groups_backup(void)
{
	groups_elected(false);
	answers();
}

static bool groups_serve(bool want)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < n_grs; i++) {
		const struct bd *d = grs[i].devs;
		const struct zebra_if *zif = d[1].dev->info;

		n += CHECK_FLAG(d[0].addr->conf, ZEBRA_IFC_REAL) && !d[0].down &&
		     CHECK_FLAG(d[1].addr->conf, ZEBRA_IFC_REAL) && !d[1].down && zif->ra_sender &&
		     zif->ra_sender->t_send;
	}
	return n == (want ? n_grs : 0);
}

static const struct group_event {
	const char *name;
	void (*happens)(void);
	int serve;
	bool news;
} group_events[] = {
	{ "a commit with new groups", groups_commit, 0, true },
	{ "the answers to it", answers, 0, true },
	{ "a pass with nothing new, all wait", pass, 0, false },
	{ "each group becomes master", groups_master, 1, true },
	{ "a pass with nothing new, all groups serve", pass, 1, false },
	{ "a commit that changes no group", groups_commit, 1, false },
	{ "each group becomes backup", groups_backup, 0, true },
	{ "a commit without groups", groups_leave, 0, true },
	{ "the answers to the last commit", answers, 0, true },
	{ "each run of a group ends", runs_ended, 0, true },
};

static void groups_run(unsigned int kind)
{
	unsigned long small[array_size(group_events)] = {};

	grs = groups_is[kind];
	n_grs = 0;
	for (unsigned int n = SETS_SMALL; n <= SETS; n += SETS_SMALL) {
		while (n_grs < n)
			group_new(kind, n_grs++);
		groups_read();
		for (unsigned int i = 0; i < array_size(group_events); i++) {
			const struct group_event *ev = &group_events[i];
			struct timeval begin;
			char name[128];
			bool ok;

			monotime(&begin);
			blocks = 0;
			ev->happens();
			ok = groups_serve(ev->serve);
			printf("  %u groups, %s: %lu blocks for each, %lu ms\n", n, ev->name,
			       blocks / n, (unsigned long)monotime_since(&begin, NULL) / 1000);
			if (!ok)
				printf("  not all are as they should be\n");
			failed |= !ok;
			if (n == SETS_SMALL) {
				small[i] = blocks;
				continue;
			}
			snprintfrr(name, sizeof(name), "%s: %s", group_kinds[kind].name, ev->name);
			say(name, ok &&
					  blocks <= n * (ev->news ? group_kinds[kind].event
								  : group_kinds[kind].no_news) &&
					  blocks * 100 <= small[i] * GROWTH_PERCENT);
		}
	}
	lyd_free_all(groups_tree);
	groups_tree = NULL;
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
	((struct zebra_vrf *)zebra_vrf_alloc(vrf))->rtadv.sock = ra_sock = open("/dev/null",
										O_RDONLY);
	domain_declare();
	hook_register(zvown_word, word_said);
	hook_register(zvown_word, zsvc_vrrp_word);
	client.proto = ZEBRA_ROUTE_VRRP;
	zvown_init();
	zvown_start();
	zsvc_vrrp_subscribe(&client);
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

	for (unsigned int i = 0; i < n_bds; i++)
		zsvc_vplss_del(&zsvc_vplss, bds[i].vpls);
	n_bds = 0;
	forget();
	groups_run(0);
	groups_run(1);
	/* the interfaces and what the services queued stay */
	_exit(failed);
}
