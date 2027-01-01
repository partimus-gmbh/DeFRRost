// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The route that an earlier zebra left in the kernel, while others want its
 * prefix and the kernel takes their routes or refuses them. Once zebra swept,
 * the kernel has it no more, and the sweep took no route of a client.
 *
 * The model has one place for a prefix, for zebra installs all its routes with
 * one metric: an install takes the place from any other route, a delete ends
 * the route that is there if it is of the protocol that the delete names, and
 * the kernel knows no instance of a protocol.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/hash.h"
#include "lib/if.h"
#include "lib/lib_vty.h"
#include "lib/nexthop.h"
#include "lib/nexthop_group.h"
#include "lib/northbound.h"
#include "lib/privs.h"
#include "lib/srcdest_table.h"
#include "lib/vrf.h"
#include "lib/wheel.h"

#include "zebra/connected.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/router-id.h"
#include "zebra/rt.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_rib_sweep.h"

/* as zebra/main.c has it, which a test program cannot link */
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

/* the one of the system's route stays */
enum device { UP, DOWN, STEADY, DEVICES };
#define IFINDEX(device) ((ifindex_t)(device) + 10)
#define DEVICE_UP	(IFF_UP | IFF_RUNNING | IFF_LOWER_UP)

static struct interface *devices[DEVICES];

/* who wants the prefix */
enum sender { BETTER, BEST, WORSE, OTHER, SYSTEM, AGAIN, RESTORED, SENDERS };

static const struct {
	const char *name;
	int type;
	unsigned short instance;
	uint8_t distance;
} senders[SENDERS] = {
	[BETTER] = { "a better one", ZEBRA_ROUTE_OSPF, 1, 100 },
	[BEST] = { "the best one", ZEBRA_ROUTE_OSPF, 2, 90 },
	[WORSE] = { "a worse one", ZEBRA_ROUTE_OSPF, 3, 130 },
	[OTHER] = { "one of another protocol", ZEBRA_ROUTE_STATIC, 0, 1 },
	[SYSTEM] = { "the system's", ZEBRA_ROUTE_KERNEL, 0, 0 },
	/* the client of the restored route sends it */
	[AGAIN] = { "its own client's", ZEBRA_ROUTE_OSPF, 0, 110 },
	[RESTORED] = { "the restored one", ZEBRA_ROUTE_OSPF, 0, 0 },
};

struct request {
	struct zebra_dplane_ctx *ctx;
	uint64_t seq, old_seq;
	int old_type;
	/* it is for the entry that zebra read from the kernel */
	bool restored;
	/* its nexthops went before the kernel came to it */
	bool lost;
	/* the clients that wanted their route when zebra asked */
	bool wanted[SENDERS];
};

#define QUEUE 64

struct queue {
	struct request of[QUEUE];
	size_t first, end;
};

static struct {
	struct {
		bool there, restored;
		int type;
		unsigned short instance;
	} route;
	struct queue requests, told;
	/* a delete for the restored route ended another one */
	bool took_another;
	/* zebra asked for the end of a route that it knew to be gone */
	bool asked_for_none;
	bool refused;
} kernel;

/* the clients whose route zebra has */
static bool sent[SENDERS];

static struct request answer;
static int (*results)(struct dplane_ctx_list_head *ctxs);

uint64_t __wrap_dplane_ctx_get_seq(const struct zebra_dplane_ctx *ctx)
{
	return answer.seq;
}

uint64_t __wrap_dplane_ctx_get_old_seq(const struct zebra_dplane_ctx *ctx)
{
	return answer.old_seq;
}

int __wrap_dplane_ctx_get_old_type(const struct zebra_dplane_ctx *ctx)
{
	return answer.old_type;
}

void __wrap_zebra_dplane_init(int (*results_fp)(struct dplane_ctx_list_head *))
{
	__real_zebra_dplane_init(results_fp);
	results = results_fp;
}

static void put(struct queue *queue, const struct request *request)
{
	assert(queue->end < QUEUE);
	queue->of[queue->end++] = *request;
}

static bool waits(const struct queue *queue)
{
	return queue->first < queue->end;
}

static bool is_route(const struct request *request)
{
	return dplane_ctx_get_op(request->ctx) != DPLANE_OP_NH_INSTALL;
}

enum zebra_dplane_result __wrap_dplane_nexthop_add(struct nhg_hash_entry *nhe)
{
	struct request request = { .ctx = dplane_ctx_alloc() };

	assert(dplane_ctx_nexthop_init(request.ctx, DPLANE_OP_NH_INSTALL, nhe) == 0);
	put(&kernel.requests, &request);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* the ends of nexthop objects, and the speed of a device, are of no interest */
enum zebra_dplane_result __wrap_dplane_nexthop_delete(struct nhg_hash_entry *nhe)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_intf_speed_get(const struct interface *ifp)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

static bool is_restored(const struct route_entry *re)
{
	return CHECK_FLAG(re->flags, ZEBRA_FLAG_SELFROUTE) && re->session == RIB_SESSION_KERNEL;
}

/* as dplane_route_update_internal() */
static enum zebra_dplane_result route_request(enum dplane_op_e op, struct route_node *rn,
					      struct route_entry *re, struct route_entry *old_re)
{
	struct request request = { .ctx = dplane_ctx_alloc(), .restored = is_restored(re) };
	bool knows_all = !waits(&kernel.requests) && !waits(&kernel.told);

	/* one in the FIB goes as every entry does: rib_process() asks, whatever became of it */
	if (op == DPLANE_OP_ROUTE_DELETE && request.restored && knows_all && !kernel.route.there &&
	    !(CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED) &&
	      rib_dest_from_rnode(rn)->selected_fib == re))
		kernel.asked_for_none = true;
	assert(dplane_ctx_route_init(request.ctx, op, rn, re) == 0);
	re->dplane_sequence = request.seq = zebra_router_get_next_sequence();
	if (old_re && old_re != re) {
		old_re->dplane_sequence = request.old_seq = zebra_router_get_next_sequence();
		request.old_type = old_re->type;
	} else {
		request.old_type = re->type;
	}
	memcpy(request.wanted, sent, sizeof(sent));
	put(&kernel.requests, &request);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_route_add(struct route_node *rn, struct route_entry *re)
{
	return route_request(DPLANE_OP_ROUTE_INSTALL, rn, re, NULL);
}

enum zebra_dplane_result __wrap_dplane_route_update(struct route_node *rn, struct route_entry *re,
						    struct route_entry *old_re)
{
	return route_request(DPLANE_OP_ROUTE_UPDATE, rn, re, old_re);
}

enum zebra_dplane_result __wrap_dplane_route_delete(struct route_node *rn, struct route_entry *re)
{
	return route_request(DPLANE_OP_ROUTE_DELETE, rn, re, NULL);
}

/* the route in the kernel is one that its client wanted all the time since */
static bool was_wanted(const struct request *request)
{
	enum sender sender;

	for (sender = 0; sender < RESTORED; sender++)
		if (request->wanted[sender] && sent[sender] &&
		    senders[sender].type == kernel.route.type &&
		    senders[sender].instance == kernel.route.instance)
			return true;
	return false;
}

static void kernel_ends(int type, const struct request *request)
{
	if (!kernel.route.there || kernel.route.type != type)
		return;
	if (request->restored && !kernel.route.restored && was_wanted(request))
		kernel.took_another = true;
	kernel.route.there = false;
}

/* as netlink_put_route_update_msg(): a route of the system is there already */
static void kernel_takes(const struct request *request)
{
	int type = dplane_ctx_get_type(request->ctx);

	if (dplane_ctx_get_op(request->ctx) == DPLANE_OP_ROUTE_DELETE) {
		kernel_ends(type, request);
	} else if (type == ZEBRA_ROUTE_KERNEL) {
		if (request->old_type != ZEBRA_ROUTE_KERNEL)
			kernel_ends(request->old_type, request);
	} else {
		kernel.route.there = true;
		kernel.route.restored = request->restored;
		kernel.route.type = type;
		kernel.route.instance = dplane_ctx_get_instance(request->ctx);
	}
}

/* without nexthop objects an IPv6 route takes a place by a delete and an add */
static bool ends_the_old_first(const struct request *request)
{
	return dplane_ctx_get_afi(request->ctx) == AFI_IP6 && !zrouter.zav.supports_nhgs &&
	       dplane_ctx_get_op(request->ctx) == DPLANE_OP_ROUTE_UPDATE &&
	       request->old_type != ZEBRA_ROUTE_KERNEL;
}

/* the kernel comes to the next request for a route */
static void kernel_answers(bool takes)
{
	struct request *request;

	do {
		request = &kernel.requests.of[kernel.requests.first++];
		takes = takes && !request->lost;
		if (takes && is_route(request))
			kernel_takes(request);
		else if (is_route(request) && ends_the_old_first(request))
			kernel_ends(request->old_type, request);
		kernel.refused = kernel.refused || (!takes && is_route(request));
		dplane_ctx_set_status(request->ctx, takes || !is_route(request)
							    ? ZEBRA_DPLANE_REQUEST_SUCCESS
							    : ZEBRA_DPLANE_REQUEST_FAILURE);
		put(&kernel.told, request);
	} while (!is_route(request) && waits(&kernel.requests));
}

/* what the kernel can refuse: not a delete, nor the route that it has already */
static bool refusable(void)
{
	const struct request *next;
	size_t i;

	for (i = kernel.requests.first; i < kernel.requests.end; i++) {
		next = &kernel.requests.of[i];
		if (is_route(next))
			return dplane_ctx_get_op(next->ctx) != DPLANE_OP_ROUTE_DELETE &&
			       dplane_ctx_get_type(next->ctx) != ZEBRA_ROUTE_KERNEL;
	}
	return false;
}

static void turn_over(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* zebra does what it has to do before the next thing happens */
static void settle(void)
{
	struct event ev;
	unsigned int i;
	bool over;

	/* an event can ask for one more, twice is enough */
	for (i = 0; i < 2; i++) {
		over = false;
		event_add_event(zrouter.master, turn_over, &over, 0, NULL);
		while ((!over || zrouter.mq->size) && event_fetch(zrouter.master, &ev))
			event_call(&ev);
	}
}

/* zebra hears the next answer for a route */
static void zebra_hears(void)
{
	struct dplane_ctx_list_head ctxs;
	bool route;

	do {
		answer = kernel.told.of[kernel.told.first++];
		route = is_route(&answer);
		dplane_ctx_q_init(&ctxs);
		dplane_ctx_enqueue_tail(&ctxs, answer.ctx);
		results(&ctxs);
	} while (!route && waits(&kernel.told));
	settle();
}

static bool rest(void)
{
	unsigned int steps = 0;

	while (waits(&kernel.requests) || waits(&kernel.told)) {
		if (++steps > QUEUE)
			return false;
		if (waits(&kernel.requests))
			kernel_answers(true);
		else
			zebra_hears();
	}
	kernel.requests.first = kernel.requests.end = 0;
	kernel.told.first = kernel.told.end = 0;
	return true;
}

static afi_t afi;
static struct prefix prefix;

static struct route_table *table(void)
{
	return zebra_vrf_table(afi, SAFI_UNICAST, VRF_DEFAULT);
}

static void next_prefix(void)
{
	static uint32_t n = 0x0a000000;

	n++;
	memset(&prefix, 0, sizeof(prefix));
	prefix.family = afi2family(afi);
	if (afi == AFI_IP) {
		prefix.prefixlen = 32;
		prefix.u.prefix4.s_addr = htonl(n);
		return;
	}
	prefix.prefixlen = 128;
	prefix.u.prefix6.s6_addr32[0] = htonl(0x20010db8);
	prefix.u.prefix6.s6_addr32[3] = htonl(n);
}

static enum device device_of(enum sender sender)
{
	return sender == SYSTEM ? STEADY : UP;
}

static void sends(enum sender sender, enum device device)
{
	bool restored = sender == RESTORED;
	struct nexthop_group *nhg = nexthop_group_new();
	struct route_entry *re;

	re = zebra_rib_route_entry_new(VRF_DEFAULT, senders[sender].type, senders[sender].instance,
				       restored ? ZEBRA_FLAG_SELFROUTE : 0, 0, RT_TABLE_MAIN,
				       restored ? ROUTE_INSTALLATION_METRIC : 0, 0,
				       senders[sender].distance, 0);
	re->session = restored || sender == SYSTEM ? RIB_SESSION_KERNEL : 1;
	nexthop_group_add_sorted(nhg, nexthop_from_ifindex(IFINDEX(device), VRF_DEFAULT));
	rib_add_multipath(afi, SAFI_UNICAST, &prefix, NULL, re, nhg, restored, false);
	nexthop_group_delete(&nhg);
	sent[sender] = true;
	settle();
}

static void withdraws(enum sender sender)
{
	enum device device = device_of(sender);
	struct nexthop *nh = nexthop_from_ifindex(IFINDEX(device), VRF_DEFAULT);

	rib_delete(afi, SAFI_UNICAST, VRF_DEFAULT, senders[sender].type, senders[sender].instance,
		   0, &prefix, NULL, nh, 0, RT_TABLE_MAIN, 0, senders[sender].distance,
		   sender == SYSTEM);
	nexthop_free(nh);
	sent[sender] = false;
	settle();
}

static void requests_lose_nexthops(void)
{
	struct request *request;
	size_t i;

	for (i = kernel.requests.first; i < kernel.requests.end; i++) {
		request = &kernel.requests.of[i];
		if (is_route(request) &&
		    dplane_ctx_get_op(request->ctx) != DPLANE_OP_ROUTE_DELETE &&
		    dplane_ctx_get_type(request->ctx) != ZEBRA_ROUTE_KERNEL)
			request->lost = true;
	}
}

/*
 * The device goes and comes back. What goes by it leaves the kernel in silence,
 * and what was on its way there is refused. Zebra hears of the device ahead of
 * the answers that wait.
 */
static void device_flaps(enum device mode_device)
{
	struct interface *ifp = devices[UP];

	/* the earlier zebra's route by a device that is down the kernel has anyway */
	if (mode_device == UP || !kernel.route.restored)
		kernel.route.there = false;
	requests_lose_nexthops();
	UNSET_FLAG(ifp->flags, DEVICE_UP);
	if_down(ifp);
	settle();
	SET_FLAG(ifp->flags, DEVICE_UP);
	if_up(ifp, true);
	settle();
}

/* what can happen next */
enum happens {
	SENDS,			       /* the first of them sends its route */
	WITHDRAWS = SENDS + RESTORED,  /* it withdraws that */
	KERNEL = WITHDRAWS + RESTORED, /* the kernel takes the next request */
	REFUSES,		       /* it refuses that */
	ZEBRA,			       /* zebra hears the next answer */
	SWEEP,			       /* the sweep of zebra's start */
	COMPLETE,		       /* the client of the restored route is complete */
	FLAPS,			       /* the device of the clients' routes goes and comes */
	HAPPENS,
};

/* what there is before the rows of a mode */
enum before {
	READ,	   /* zebra read the route, and asks for it again if its device is up */
	INSTALLED, /* it has that again */
	REPLACED,  /* a better one is in its place */
};

static const struct mode {
	const char *name;
	afi_t afi;
	enum device device;
	enum before before;
	/* zebra asks the kernel for no nexthop objects */
	bool no_objects;
} modes[] = {
	{ "IPv4", AFI_IP, UP, READ },
	{ "IPv4, installed again", AFI_IP, UP, INSTALLED },
	{ "IPv4, replaced", AFI_IP, UP, REPLACED },
	{ "IPv4, the device is down", AFI_IP, DOWN, READ },
	{ "IPv4, the device is down, replaced", AFI_IP, DOWN, REPLACED },
	{ "IPv6", AFI_IP6, UP, READ },
	{ "IPv6, replaced", AFI_IP6, UP, REPLACED },
	{ "IPv6, no nexthop objects", AFI_IP6, UP, INSTALLED, true },
};

enum promise {
	PROMISE_REST,
	PROMISE_SWEPT,
	PROMISE_OTHERS,
	PROMISE_GONE,
	PROMISE_BEST,
	PROMISE_TRUE,
	PROMISE_NODE,
	PROMISES,
};

static const char *const promise_names[PROMISES] = {
	[PROMISE_REST] = "the requests come to an end",
	[PROMISE_SWEPT] = "behind the sweep the kernel has no route of the earlier zebra",
	[PROMISE_OTHERS] = "the sweep takes no route of a client from the kernel",
	[PROMISE_GONE] = "the sweep asks for no end of a route that zebra knows to be gone",
	[PROMISE_BEST] = "the kernel has the best route of the clients when it refused none",
	[PROMISE_TRUE] = "zebra says installed of what the kernel has and of nothing else",
	[PROMISE_NODE] = "no entry waits for anything in the end",
};

static bool broken[array_size(modes)][PROMISES];

static bool swept, claimed, flapped;

/* false: it cannot happen now */
static bool happens(enum happens what, enum device device)
{
	const struct rib_sweep complete = {
		.proto = ZEBRA_ROUTE_OSPF,
		.cut = RIB_CUT_ZEBRA_START,
		.afi = afi,
		.safis = RIB_SWEEP_UNICAST,
	};

	if (what < WITHDRAWS) {
		if (sent[what])
			return false;
		claimed = claimed || what == (enum happens)AGAIN;
		sends((enum sender)what, device_of((enum sender)what));
		return true;
	}
	if (what < KERNEL) {
		if (!sent[what - WITHDRAWS])
			return false;
		withdraws((enum sender)(what - WITHDRAWS));
		return true;
	}
	switch (what) {
	case KERNEL:
		if (!waits(&kernel.requests))
			return false;
		kernel_answers(true);
		return true;
	case REFUSES:
		if (!refusable())
			return false;
		kernel_answers(false);
		return true;
	case ZEBRA:
		if (!waits(&kernel.told))
			return false;
		zebra_hears();
		return true;
	case SWEEP:
	case COMPLETE:
		if (swept)
			return false;
		swept = true;
		if (what == SWEEP)
			rib_sweep_table(table());
		else
			rib_sweep_client(&complete, 0);
		settle();
		return true;
	case FLAPS:
		if (flapped)
			return false;
		flapped = true;
		device_flaps(device);
		return true;
	case SENDS:
	case WITHDRAWS:
	case HAPPENS:
		break;
	}
	return false;
}

static void row_told(const char *why, size_t mode, const enum happens *row, size_t count)
{
	static const char *const names[] = { "taken", "refused",  "heard",
					     "sweep", "complete", "flap" };
	size_t i;

	fprintf(stderr, "%s: not so: %s:", modes[mode].name, why);
	for (i = 0; i < count; i++) {
		if (row[i] >= KERNEL)
			fprintf(stderr, " %s,", names[row[i] - KERNEL]);
		else
			fprintf(stderr, " %s%s,", senders[row[i] % RESTORED].name,
				row[i] >= WITHDRAWS ? " goes" : "");
	}
	fprintf(stderr, "\n");
}

static void breaks(size_t mode, enum promise promise, const enum happens *row, size_t count)
{
	if (!broken[mode][promise])
		row_told(promise_names[promise], mode, row, count);
	broken[mode][promise] = true;
}

static bool kernel_has_the_best(void)
{
	enum sender sender, best = RESTORED;

	for (sender = 0; sender < RESTORED; sender++)
		if (sent[sender] &&
		    (best == RESTORED || senders[sender].distance < senders[best].distance))
			best = sender;
	/*
	 * Zebra leaves the system's route alone, and asks for none of its own beside
	 * it. What a client sent again is not swept, chosen or not.
	 */
	if (best == RESTORED || best == SYSTEM)
		return !kernel.route.there || (claimed && kernel.route.restored);
	return kernel.route.there && kernel.route.type == senders[best].type &&
	       kernel.route.instance == senders[best].instance;
}

static void check_row(size_t mode, const enum happens *row, size_t count)
{
	struct route_node *rn = srcdest_rnode_lookup(table(), &prefix, NULL);
	bool has_one = false, is_true = true;
	struct route_entry *re;

	/* what its client sent again is not the earlier zebra's any more */
	if (kernel.route.there && kernel.route.restored && !claimed)
		breaks(mode, PROMISE_SWEPT, row, count);
	if (kernel.took_another)
		breaks(mode, PROMISE_OTHERS, row, count);
	if (kernel.asked_for_none)
		breaks(mode, PROMISE_GONE, row, count);
	if (!kernel.refused && !kernel_has_the_best())
		breaks(mode, PROMISE_BEST, row, count);
	if (!rn)
		return;
	RNODE_FOREACH_RE (rn, re) {
		if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED) || is_restored(re))
			breaks(mode, PROMISE_NODE, row, count);
		if (re->type == ZEBRA_ROUTE_KERNEL ||
		    !CHECK_FLAG(re->status, ROUTE_ENTRY_INSTALLED))
			continue;
		is_true = is_true && !has_one && kernel.route.there &&
			  re->type == kernel.route.type && re->instance == kernel.route.instance;
		has_one = true;
	}
	if (!is_true)
		breaks(mode, PROMISE_TRUE, row, count);
	route_unlock_node(rn);
}

/* false: the last of the row cannot happen */
static bool run_row(size_t mode, const enum happens *row, size_t count)
{
	bool possible = true, rests;
	size_t i;

	afi = modes[mode].afi;
	next_prefix();
	memset(sent, 0, sizeof(sent));
	swept = claimed = flapped = false;
	kernel.took_another = kernel.asked_for_none = kernel.refused = false;
	kernel.route.there = kernel.route.restored = true;
	kernel.route.type = senders[RESTORED].type;
	kernel.route.instance = senders[RESTORED].instance;
	sends(RESTORED, modes[mode].device);
	if (modes[mode].before == REPLACED)
		sends(BETTER, UP);
	if (modes[mode].before != READ)
		assert(rest());

	for (i = 0; i < count && possible; i++)
		possible = happens(row[i], modes[mode].device);

	if (possible && !swept)
		happens(SWEEP, modes[mode].device);
	rests = rest();
	if (possible && !rests)
		breaks(mode, PROMISE_REST, row, count);
	if (possible)
		check_row(mode, row, count);

	if (!swept)
		happens(SWEEP, modes[mode].device);
	for (i = 0; i < RESTORED; i++)
		if (sent[i])
			withdraws(i);
	assert(rest());
	return possible;
}

static unsigned long every_row(size_t mode, enum happens *row, size_t count, size_t most)
{
	unsigned long rows = 0;
	enum happens what;

	for (what = 0; what < HAPPENS; what++) {
		row[count] = what;
		if (!run_row(mode, row, count + 1))
			continue;
		rows++;
		if (count + 1 < most)
			rows += every_row(mode, row, count + 1, most);
	}
	return rows;
}

static unsigned int ra_key(const void *arg)
{
	return 0;
}

static void ra_run(void *arg)
{
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

static void setup(void)
{
	static const char *const names[DEVICES] = { "up", "down", "steady" };
	struct zebra_vrf *zvrf;
	enum device device;
	struct vrf *def;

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
	zrouter.nhgs = hash_create_size(8, zebra_nhg_hash_key, zebra_nhg_hash_equal,
					"test next-hop groups");
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "test next-hop groups by id");
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zebra_rib_init();
	zebra_evpn_init();
	zebra_vxlan_init();
	zebra_neigh_init();
	/* before zebra's callbacks are there: they open a socket for it */
	def = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	table_manager_enable(zebra_vrf_alloc(def));
	vrf_enable(def);
	zebra_vrf_init();
	router_id_init(def->info);
	zvrf = def->info;
	zvrf->table_id = RT_TABLE_MAIN;
	for (afi = AFI_IP; afi <= AFI_IP6; afi++)
		zvrf->table[afi][SAFI_UNICAST] = zebra_router_get_table(zvrf, RT_TABLE_MAIN, afi,
									SAFI_UNICAST);
	/* nothing else takes the requests, the route queue is not to wait for that */
	dplane_set_in_queue_limit(UINT32_MAX, true);
	zrouter.ribq->spec.hold = 0;

	for (device = 0; device < DEVICES; device++) {
		devices[device] = if_get_by_name(names[device], VRF_DEFAULT, VRF_DEFAULT_NAME);
		if_set_index(devices[device], IFINDEX(device));
		SET_FLAG(devices[device]->status, ZEBRA_INTERFACE_ACTIVE);
		if (device != DOWN)
			SET_FLAG(devices[device]->flags, DEVICE_UP);
	}
}

int main(int argc, char **argv)
{
	size_t most = argc > 1 ? strtoul(argv[1], NULL, 10) : 4;
	enum happens row[16];
	enum promise promise;
	int failed = 0;
	size_t mode;

	assert(most && most <= array_size(row));
	setvbuf(stdout, NULL, _IOLBF, 0);
	setup();

	for (mode = 0; mode < array_size(modes); mode++) {
		zebra_router_set_supports_nhgs(!modes[mode].no_objects);
		zebra_nhg_enable_kernel_nexthops(!modes[mode].no_objects);
		fprintf(stderr, "%s: %lu rows\n", modes[mode].name, every_row(mode, row, 0, most));
		for (promise = 0; promise < PROMISES; promise++) {
			printf("%s: %s: %s\n", modes[mode].name, promise_names[promise],
			       broken[mode][promise] ? "failed" : "OK");
			failed |= broken[mode][promise];
		}
	}
	printf("end.\n");
	/* the dataplane's provider stays: no thread runs it */
	_exit(failed);
}
