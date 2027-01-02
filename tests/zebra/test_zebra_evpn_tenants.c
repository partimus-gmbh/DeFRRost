// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra looks at when the VRFs of many tenants with an L3VNI go or
 * come, one message behind the other, and when it ends: as much for each
 * tenant of a hundred as for each of ten. What it tells bgpd of them, in
 * which order.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/mman.h>
#include <sys/wait.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/lib_vty.h"
#include "lib/memory.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/typerb.h"
#include "lib/wheel.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/router-id.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_place.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_evpn_bgpd.h"
#include "tests/helpers/c/fork_alone.h"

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

static void check(const char *name, const char *got, const char *want)
{
	bool ok = strmatch(got, want);

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		fprintf(stderr, "%s\n  got:  %s\n  want: %s\n", name, got, want);
		failed = 1;
	}
}

/* ---- what zebra looks at ---- */

/*
 * Names compared, steps from one to the next in a sorted table, decisions where
 * an L3VNI stands. Not the steps of the two walks at the ends of a message that
 * look for marked instances: they decide nothing.
 */
static unsigned int work;
static bool walking;

__typeof__(typed_rb_next) __real_typed_rb_next, __wrap_typed_rb_next;
__typeof__(zevpn_place_decide) __real_zevpn_place_decide, __wrap_zevpn_place_decide;
__typeof__(strcmp) __real_strcmp, __wrap_strcmp;

struct typed_rb_entry *__wrap_typed_rb_next(const struct typed_rb_entry *entry)
{
	work += !walking;
	return __real_typed_rb_next(entry);
}

__typeof__(zevpn_touched) __real_zevpn_touched, __wrap_zevpn_touched;
__typeof__(zevpn_look_due) __real_zevpn_look_due, __wrap_zevpn_look_due;

void __wrap_zevpn_touched(ifindex_t ifindex)
{
	walking = true;
	__real_zevpn_touched(ifindex);
	walking = false;
}

void __wrap_zevpn_look_due(void)
{
	walking = true;
	__real_zevpn_look_due();
	walking = false;
}

struct zevpn_place __wrap_zevpn_place_decide(const struct zevpn_place_facts *facts)
{
	work++;
	return __real_zevpn_place_decide(facts);
}

int __wrap_strcmp(const char *a, const char *b)
{
	work++;
	return __real_strcmp(a, b);
}

/* ---- the tenants ---- */

#define TENANTS 100
/* tenant i, from 1 on: its VRF "v<i>" with the id and the table 1000 + i, its L3VNI 10000 + i */
#define VRF_OF(i)   (1000 + (i))
#define L3VNI_OF(i) (10000 + (i))
#define BR_OF(i)    (2000 + (i))
#define VX_OF(i)    (3000 + (i))
#define UNDERLAY    500

static const char *named(const char *kind, unsigned int i)
{
	static char name[IFNAMSIZ];

	snprintfrr(name, sizeof(name), "%s%u", kind, i);
	return name;
}

/* A message of the kernel about the VRF device */
static void vrf_says(const char *name, vrf_id_t id, bool gone)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	uint8_t mac[ETH_ALEN] = { 0x02, 1, 0, 0, id >> 8, id };

	dplane_ctx_set_op(ctx, gone ? DPLANE_OP_INTF_DELETE : DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, name);
	dplane_ctx_set_ifindex(ctx, id);
	dplane_ctx_set_ifp_vrf_id(ctx, id);
	dplane_ctx_set_ifp_table_id(ctx, id);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_hw_addr(ctx, ETH_ALEN, mac);
	dplane_ctx_set_ifp_flags(ctx, IFF_UP | IFF_RUNNING | IFF_LOWER_UP);
	dplane_ctx_set_ifp_zif_type(ctx, ZEBRA_IF_VRF);
	dplane_ctx_set_ifp_zif_slave_type(ctx, ZEBRA_IF_SLAVE_NONE);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* The SVI of the tenant, a bridge without VLANs: in the tenant's VRF or in none */
static void svi_says(unsigned int i, bool in_vrf)
{
	struct link_says br = {
		.name = named("br", i),
		.ifindex = BR_OF(i),
		.vrf_id = in_vrf ? VRF_OF(i) : VRF_DEFAULT,
	};

	link_message(&br);
}

static void vxlan_says(unsigned int i, bool gone)
{
	struct link_says vx = {
		.name = named("vx", i),
		.ifindex = VX_OF(i),
		.vni = L3VNI_OF(i),
		.source = "192.0.2.1",
		.in = BR_OF(i),
		.link_read = true,
		.gone = gone,
	};

	link_message(&vx);
}

/* The kernel takes the bridge out of the VRF in front of the VRF's end */
static void vrf_goes(unsigned int i)
{
	svi_says(i, false);
	vrf_says(named("v", i), VRF_OF(i), true);
}

static void vrf_comes(unsigned int i)
{
	vrf_says(named("v", i), VRF_OF(i), false);
	svi_says(i, true);
}

/* The configuration has the tenants first to last over the VRF underlay */
static void declared(const char *underlay, unsigned int first, unsigned int last)
{
	const struct nb_node *node = nb_node_find("/frr-services:services/evpn");
	struct nb_cb_apply_finish_args args = { .deleted = true };
	size_t size = 1024 + 200 * TENANTS, n;
	char *json = XCALLOC(MTYPE_TMP, size);
	struct lyd_node *tree = NULL;

	n = snprintfrr(json, size, "{\"frr-vrf:vrf\":[{\"name\":\"%s\",\"type\":\"shared\"}",
		       underlay);
	for (unsigned int i = first; i <= last; i++)
		n += snprintfrr(json + n, size - n,
				",{\"name\":\"v%u\",\"type\":\"tenant\",\"frr-services:l3vpn\":{"
				"\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":%u}}]}}",
				i, L3VNI_OF(i));
	n += snprintfrr(json + n, size - n, "],\"frr-services:services\":{\"domain\":[");
	n += snprintfrr(json + n, size - n, "{\"name\":\"dc\",\"underlay-vrf\":\"%s\",", underlay);
	n += snprintfrr(json + n, size - n, "\"transport\":{\"vxlan\":{}}}]}}");
	assert(n < size);
	assert(!lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON,
				   LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0, &tree));
	assert(!lyd_new_implicit_all(&tree, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL));
	args.tree = tree;
	node->cbs.apply_finish(&args);
	lyd_free_all(tree);
	XFREE(MTYPE_TMP, json);
	kernel_reads_end();
}

static unsigned int serving(unsigned int n)
{
	unsigned int count = 0;

	for (unsigned int i = 1; i <= n; i++) {
		const struct zebra_l3vni *zl3vni = zl3vni_lookup(L3VNI_OF(i));

		count += zl3vni && zl3vni_oper_up(zl3vni);
	}
	return count;
}

static void tenants(unsigned int n)
{
	for (unsigned int i = 1; i <= n; i++) {
		vrf_comes(i);
		vxlan_says(i, false);
	}
	declared(VRF_DEFAULT_NAME, 1, n);
	zebra_settle();
	assert(serving(n) == n);
}

/* ---- as much for each, however many there are ---- */

static void vrfs_go(unsigned int n)
{
	for (unsigned int i = 1; i <= n; i++)
		vrf_goes(i);
	zebra_settle();
	assert(!serving(n));
}

static void vrfs_come(unsigned int n)
{
	for (unsigned int i = 1; i <= n; i++)
		vrf_goes(i);
	zebra_settle();
	work = 0;
	for (unsigned int i = 1; i <= n; i++)
		vrf_comes(i);
	zebra_settle();
	assert(serving(n) == n);
}

/* Two messages about one device of one tenant */
static void svi_down_and_up(unsigned int n)
{
	struct link_says br = {
		.name = "br1",
		.ifindex = BR_OF(1),
		.vrf_id = VRF_OF(1),
		.down = true,
	};

	link_message(&br);
	br.down = false;
	link_message(&br);
	assert(serving(n) == n);
}

static void vxlan_goes_and_comes(unsigned int n)
{
	vxlan_says(1, true);
	vxlan_says(1, false);
	assert(serving(n) == n);
}

static void zebra_stops(unsigned int n)
{
	atomic_store_explicit(&zrouter.in_shutdown, true, memory_order_relaxed);
	vrf_iterate(vrf_disable);
	assert(!serving(n));
}

/* ---- the same with a queue that is full ---- */

/* What the ends of VRFs look at in the queue: each time all that is in it */
__typeof__(meta_queue_free) __real_meta_queue_free, __wrap_meta_queue_free;

static bool queue_counts;

void __wrap_meta_queue_free(struct meta_queue *mq, struct zebra_vrf *zvrf)
{
	if (queue_counts)
		work += mq->size;
	__real_meta_queue_free(mq, zvrf);
}

#define QUEUED_OF_EACH 4

/* Route k of tenant i, with nowhere to go: it needs no device */
static void route_said(unsigned int i, unsigned int k)
{
	struct nexthop nh = { .vrf_id = VRF_OF(i),
			      .type = NEXTHOP_TYPE_BLACKHOLE,
			      .bh_type = BLACKHOLE_NULL };
	struct prefix p = { .family = AF_INET, .prefixlen = 32 };

	p.u.prefix4.s_addr = htonl(0x0a000000 + (i << 8) + k);
	rib_add(AFI_IP, SAFI_UNICAST, VRF_OF(i), ZEBRA_ROUTE_KERNEL, 0, 0, &p, NULL, &nh, 0,
		VRF_OF(i), 0, 0, 0, 0, false, false);
}

/*
 * Of each tenant in the queue: routes that are to be decided, routes nobody has
 * read yet and MACs that bgpd takes back. No VRF has these, they name the instance.
 */
static void queue_is_filled(unsigned int n)
{
	const struct ethaddr mac = { { 2, 0, 0, 0, 0, 1 } };
	const struct zserv client = { .proto = ZEBRA_ROUTE_BGP };
	const struct ipaddr none = {};
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };

	zrouter.nhgs = hash_create_size(8, zebra_nhg_hash_key, zebra_nhg_hash_equal, "groups");
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "groups by number");
	queue_counts = true;
	/* no pthread takes what goes to the dataplane, and the queue waits for that */
	dplane_set_in_queue_limit(UINT32_MAX, true);
	while (zebra_rib_meta_queue_size())
		zrouter.ribq->spec.workfunc(zrouter.ribq, zrouter.mq);
	vtep.ipaddr_v4.s_addr = htonl(0xc0000202);
	for (unsigned int i = 1; i <= n; i++)
		for (unsigned int k = 0; k < QUEUED_OF_EACH; k++)
			route_said(i, k);
	for (unsigned int left = n * QUEUED_OF_EACH; left; left--)
		zrouter.ribq->spec.workfunc(zrouter.ribq, zrouter.mq);
	assert(zebra_rib_meta_queue_size() == n * QUEUED_OF_EACH);
	for (unsigned int i = 1; i <= n; i++) {
		for (unsigned int k = 0; k < QUEUED_OF_EACH; k++) {
			route_said(i, QUEUED_OF_EACH + k);
			zebra_rib_queue_evpn_rem_macip_del(L3VNI_OF(i), 1, &mac, &none, &vtep,
							   &client);
		}
	}
	assert(zebra_rib_meta_queue_size() == 3 * n * QUEUED_OF_EACH);
}

static void queue_full_and_zebra_stops(unsigned int n)
{
	queue_is_filled(n);
	work = 0;
	zebra_stops(n);
}

/* The VRFs keep their routes: their tables end behind the dataplane, with their records */
static void queue_full_and_zebra_stops_retained(unsigned int n)
{
	struct zebra_vrf *zvrf;
	struct vrf *vrf;

	queue_is_filled(n);
	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		zvrf = vrf->info;
		SET_FLAG(zvrf->flags, ZEBRA_VRF_RETAIN);
	}
	work = 0;
	zebra_stops(n);
	/* what waits is done as long as the dataplane has work */
	assert(zebra_rib_meta_queue_size() == 3 * n * QUEUED_OF_EACH);
	/* zebra_vrf_new() did it for the others */
	router_id_init(zebra_vrf_lookup_by_id(VRF_DEFAULT));
	vrf_terminate();
}

/* The work of the event with n tenants, in a child of its own; 0: it failed */
static unsigned int work_with(void (*event)(unsigned int n), unsigned int n)
{
	unsigned int *shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
				    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	unsigned int result;
	int status = 0;
	pid_t pid;

	assert(shared != MAP_FAILED);
	fflush(NULL);
	pid = fork_alone();
	assert(pid >= 0);
	if (!pid) {
		tenants(n);
		work = 0;
		event(n);
		*shared = work;
		fflush(NULL);
		_exit(0);
	}
	waitpid(pid, &status, 0);
	result = WIFEXITED(status) && !WEXITSTATUS(status) ? *shared : 0;
	munmap(shared, sizeof(*shared));
	return result;
}

/* each: the event is about every tenant, else about the first one */
static void check_work(const char *name, void (*event)(unsigned int n), bool each)
{
	unsigned int one = work_with(event, 1), ten = work_with(event, 10),
		     hundred = work_with(event, 100);
	const char *want = each ? "as much for each" : "as much as with ten";
	char got[128];
	bool good;

	if (each) {
		good = hundred / 100 <= 2 * (ten / 10 + 1);
		snprintfrr(got, sizeof(got), "%u for one, %u for each of 10, %u for each of 100",
			   one, ten / 10, hundred / 100);
	} else {
		good = hundred <= 2 * ten;
		snprintfrr(got, sizeof(got), "%u with one, %u with 10, %u with 100", one, ten,
			   hundred);
	}
	printf("  %s\n", got);
	check(name, one && ten && hundred && good ? want : got, want);
}

/* ---- what bgpd is told ---- */

static void in_child(const char *name, void (*rows)(void))
{
	int status = 0;
	pid_t pid;

	fflush(NULL);
	pid = fork_alone();
	assert(pid >= 0);
	if (!pid) {
		rows();
		fflush(NULL);
		/* a status of its own for failed cases: a sanitizer's end has 1 */
		_exit(failed ? 3 : 0);
	}
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		failed = 1;
	check(name, WIFEXITED(status) && WEXITSTATUS(status) != 1 ? "ended" : "died", "ended");
}

static unsigned int told_from;

static void start_over(void)
{
	zebra_settle();
	told_from = sent_count();
}

static void check_told(const char *name, const char *want)
{
	char got[1024];

	sent_text(told_from, got, sizeof(got));
	check(name, got, want);
}

static void three_with_bgpd(void)
{
	bgpd_connect();
	tenants(3);
	start_over();
}

/* Each end is told while its VRF is there for bgpd, in the turn of the message */
static void told_of_the_ends(void)
{
	three_with_bgpd();
	vrf_goes(1);
	check_told("VRFs go: the end is told in front of the VRF's, at once",
		   "L3VNI_DEL vrf 1001 vni 10001; VRF_DELETE vrf 1001");
	vrf_goes(2);
	zebra_settle();
	check_told("VRFs go: nothing of the third one",
		   "L3VNI_DEL vrf 1001 vni 10001; VRF_DELETE vrf 1001; "
		   "L3VNI_DEL vrf 1002 vni 10002; VRF_DELETE vrf 1002");
	start_over();
	vrf_comes(2);
	vrf_comes(1);
	zebra_settle();
	check("VRFs go: they come back and all serve", serving(3) == 3 ? "3" : "not 3", "3");
}

/* The VRF goes and comes within one turn, with another number */
static void back_within_a_turn(void)
{
	three_with_bgpd();
	vrf_goes(2);
	vrf_says("v2", 1200, false);
	link_message(&(struct link_says){ .name = "br2", .ifindex = BR_OF(2), .vrf_id = 1200 });
	zebra_settle();
	check("back within a turn: it serves in the new VRF",
	      zl3vni_lookup(L3VNI_OF(2))->vrf_id == 1200 && serving(3) == 3 ? "yes" : "no", "yes");
	start_over();
	vrf_says("v2", 1200, false);
	zebra_settle();
	check_told("back within a turn: a message without a change tells nothing", "");
}

/* The VRF under the domain goes: every instance ends with it, and comes back with it */
static void underlay_goes(void)
{
	three_with_bgpd();
	vrf_says("under", UNDERLAY, false);
	declared("under", 1, 3);
	zebra_settle();
	check("underlay: they serve over it", serving(3) == 3 ? "3" : "not 3", "3");
	start_over();
	vrf_says("under", UNDERLAY, true);
	check("underlay: all end in the turn it goes", serving(3) ? "some serve" : "none", "none");
	vrf_says("under", UNDERLAY, false);
	zebra_settle();
	kernel_reads_end();
	zebra_settle();
	check("underlay: all are back with it", serving(3) == 3 ? "3" : "not 3", "3");
}

/* zebra ends: no VRF's end is in front of its L3VNI's */
static void told_at_the_stop(void)
{
	three_with_bgpd();
	atomic_store_explicit(&zrouter.in_shutdown, true, memory_order_relaxed);
	vrf_iterate(vrf_disable);
	check_told("stop: every L3VNI ends in front of the first VRF",
		   "L3VNI_DEL vrf 1001 vni 10001; L3VNI_DEL vrf 1002 vni 10002; "
		   "L3VNI_DEL vrf 1003 vni 10003; VRF_DELETE vrf 1001; VRF_DELETE vrf 1002; "
		   "VRF_DELETE vrf 1003");
}

static void check_queued(const char *name, unsigned int want)
{
	char got[32], wanted[32];

	snprintfrr(got, sizeof(got), "%u left", zebra_rib_meta_queue_size());
	snprintfrr(wanted, sizeof(wanted), "%u left", want);
	check(name, got, wanted);
}

/*
 * A VRF that ends alone takes its routes out of the queue, bgpd's words wait for
 * their turn. One more comes: a look at the routes that name the VRF.
 */
static void queue_when_one_ends(void)
{
	tenants(3);
	queue_is_filled(3);
	vrf_disable(vrf_lookup_by_id(VRF_OF(2)));
	check_queued("queue: a VRF that ends alone takes its own", 7 * QUEUED_OF_EACH + 1);
}

/*
 * All of them end. The words are for instances that ended in front of the VRFs,
 * the routes for tables that end. What a client left behind is no VRF's.
 */
static void queue_when_zebra_ends(void)
{
	tenants(3);
	queue_is_filled(3);
	rib_queue_nhg_settle();
	rib_add_gr_run(AFI_IP, VRF_DEFAULT, ZEBRA_ROUTE_BGP, 0, 1, 1);
	rib_add_gr_run(AFI_IP, VRF_OF(3), ZEBRA_ROUTE_BGP, 0, 1, 0);
	atomic_store_explicit(&zrouter.in_shutdown, true, memory_order_relaxed);
	vrf_disable(vrf_lookup_by_id(VRF_OF(1)));
	check_queued("queue: the first VRF takes all of it when zebra ends", 2);
	vrf_iterate(vrf_disable);
	check_queued("queue: what a client left behind stays", 2);
}

/* ---- no order of events leaves work for a look at every tenant ---- */

/* The kernel's VRF devices of the sequences: their numbers, 0 where there is none */
struct kernel {
	vrf_id_t first, second, under;
	/* the first one's device is named "other" */
	bool renamed;
	/* no change of a VRF behind a new name so far: nothing follows that by itself */
	bool pending;
};

enum event_kind {
	FIRST_GOES,
	FIRST_COMES,
	FIRST_COMES_AS_ANOTHER,
	FIRST_RENAMED,
	SECOND_GOES,
	SECOND_COMES,
	SECOND_LOSES_ITS_SVI,
	UNDERLAY_GOES,
	UNDERLAY_COMES,
	EVENTS,
};

static void svi_in(unsigned int i, vrf_id_t vrf_id)
{
	link_message(&(struct link_says){
		.name = named("br", i),
		.ifindex = BR_OF(i),
		.vrf_id = vrf_id,
	});
}

static void sequence_event(struct kernel *k, enum event_kind kind)
{
	switch (kind) {
	case FIRST_GOES:
		if (!k->first)
			return;
		svi_in(1, VRF_DEFAULT);
		vrf_says(k->renamed ? "other" : "v1", k->first, true);
		k->first = 0;
		k->renamed = false;
		break;
	case FIRST_COMES:
	case FIRST_COMES_AS_ANOTHER:
		if (k->first)
			return;
		k->first = kind == FIRST_COMES ? VRF_OF(1) : 1200;
		vrf_says("v1", k->first, false);
		svi_in(1, k->first);
		break;
	case FIRST_RENAMED:
		if (!k->first)
			return;
		k->renamed = !k->renamed;
		vrf_says(k->renamed ? "other" : "v1", k->first, false);
		k->pending = true;
		return;
	case SECOND_GOES:
		if (!k->second)
			return;
		svi_in(2, VRF_DEFAULT);
		vrf_says("v2", k->second, true);
		k->second = 0;
		break;
	case SECOND_COMES:
		if (k->second)
			return;
		k->second = VRF_OF(2);
		vrf_says("v2", k->second, false);
		svi_in(2, k->second);
		break;
	case SECOND_LOSES_ITS_SVI:
		svi_in(2, VRF_DEFAULT);
		return;
	case UNDERLAY_GOES:
		if (!k->under)
			return;
		vrf_says("under", k->under, true);
		k->under = 0;
		break;
	case UNDERLAY_COMES:
		if (k->under)
			return;
		k->under = UNDERLAY;
		vrf_says("under", k->under, false);
		break;
	case EVENTS:
		assert(0);
	}
	k->pending = false;
}

/* What a commit without a change tells behind the events, which is a look at every tenant */
static bool sequence_leaves_nothing(const enum event_kind *events, unsigned int n)
{
	struct kernel k = { VRF_OF(1), VRF_OF(2), UNDERLAY };
	unsigned int from;
	char left[512];

	for (unsigned int i = 0; i < n; i++) {
		sequence_event(&k, events[i]);
		zebra_settle();
		kernel_reads_end();
	}
	if (k.pending)
		return true;
	zebra_settle();
	from = sent_count();
	declared("under", 1, 2);
	zebra_settle();
	sent_text(from, left, sizeof(left));
	if (!*left)
		return true;
	printf("  events");
	for (unsigned int i = 0; i < n; i++)
		printf(" %u", events[i]);
	printf(": %s\n", left);
	return false;
}

static void every_sequence(void)
{
	enum event_kind events[3];
	unsigned int bad = 0, count = 0;
	int status;
	pid_t pid;

	bgpd_connect();
	tenants(2);
	vrf_says("under", UNDERLAY, false);
	declared("under", 1, 2);
	zebra_settle();
	kernel_reads_end();
	zebra_settle();
	assert(serving(2) == 2);
	for (unsigned int s = 0; s < EVENTS * EVENTS * EVENTS; s++) {
		events[0] = s / EVENTS / EVENTS;
		events[1] = s / EVENTS % EVENTS;
		events[2] = s % EVENTS;
		fflush(NULL);
		pid = fork_alone();
		assert(pid >= 0);
		if (!pid)
			_exit(!sequence_leaves_nothing(events, 3));
		waitpid(pid, &status, 0);
		count++;
		bad += !WIFEXITED(status) || WEXITSTATUS(status);
	}
	printf("  %u sequences, %u leave something\n", count, bad);
	check("every three events: a look at every tenant finds nothing left",
	      bad ? "something" : "nothing", "nothing");
}

/* ---- zebra ---- */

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
	zebra_neigh_init();
	{
		struct vrf *vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);

		table_manager_enable(zebra_vrf_alloc(vrf));
		vrf_enable(vrf);
		zebra_vrf_init();
	}
	zebra_vty_init();
	zebra_vxlan_evpn_declared_set(false, VRF_DEFAULT_NAME);
	zrouter.mgmt_config_ready = true;

	check_work("the VRFs of many tenants go", vrfs_go, true);
	check_work("the VRFs of many tenants come", vrfs_come, true);
	check_work("zebra ends with many tenants", zebra_stops, true);
	check_work("the SVI of one of many tenants goes down and up", svi_down_and_up, false);
	check_work("the VXLAN device of one of many tenants goes and comes", vxlan_goes_and_comes,
		   false);
	check_work("zebra ends with many tenants and a full queue", queue_full_and_zebra_stops,
		   true);
	check_work("zebra ends with a full queue and keeps the routes",
		   queue_full_and_zebra_stops_retained, true);
	in_child("queue: one VRF: the case ran to its end", queue_when_one_ends);
	in_child("queue: all VRFs: the case ran to its end", queue_when_zebra_ends);
	in_child("VRFs go: the case ran to its end", told_of_the_ends);
	in_child("back within a turn: the case ran to its end", back_within_a_turn);
	in_child("underlay: the case ran to its end", underlay_goes);
	in_child("stop: the case ran to its end", told_at_the_stop);
	in_child("every three events: the case ran to its end", every_sequence);

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
