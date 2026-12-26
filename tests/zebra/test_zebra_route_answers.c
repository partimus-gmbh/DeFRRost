// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The routes of a daemon that is gone, while devices flap and requests are on
 * their way: the kernel comes to a request before or after a device changes,
 * and zebra hears of the change before or after the answer. In the end zebra
 * says installed of what the kernel has, and the kernel has each route that
 * can go out, by each device it can go out of.
 *
 * The model takes the requests in their order, and a device's loss drops what
 * goes by it, in silence (net/ipv4/nexthop.c, net/ipv4/fib_semantics.c). A
 * gateway counts only while its device has the address of its subnet. A group
 * never gets a member back by itself. Zebra hears of all in the order it
 * happened in, but the answers can wait behind a slow dataplane, and what a
 * device does cannot.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/nexthop.h>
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
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_nhg_private.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_route_answers.h"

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

enum device { A, B, DEVICES };
#define IFINDEX(device) (10 + (int)(device))
#define DEVICE_UP	(IFF_UP | IFF_RUNNING | IFF_LOWER_UP)

/* the address of each device, its gateway is the next one */
static const uint32_t subnets[DEVICES] = { 0xc0000201, 0xc6336401 };

static struct interface *devices[DEVICES];

enum { OVER_A, OVER_BOTH, OF_TWO, BY_METRIC, RESOLVED, ROUTES };
static const char *const route_names[ROUTES] = {
	[OVER_A] = "over a",
	[OVER_BOTH] = "over both",
	[OF_TWO] = "over a of one daemon, over b of another",
	[BY_METRIC] = "over a of one daemon, over b with a worse metric of another",
	[RESOLVED] = "of one daemon by a gateway that is found over a, over b of another",
};
#define HAS_WORSE(route)    ((route) >= OF_TWO)
#define USES(route, device) ((route) != OVER_A || (device) == A)
#define ROUTE_PREFIX(route) (0xcb007100U | (uint32_t)(route)) /* 203.0.113.route */

static struct route_entry *routes[ROUTES];
/* the entry over b of a route of two daemons, the worse one */
static struct route_entry *worse[ROUTES];
static struct route_node *nodes[ROUTES];

/* a nexthop, or a group of them, as a set of devices */
typedef uint8_t devices_t;
#define DEVICE_BIT(device) ((devices_t)(1 << (device)))

#define OBJECTS 32
#define QUEUE	512

struct request {
	struct zebra_dplane_ctx *ctx;
	uint64_t seq, old_seq;
	/* what is told is not an answer: the device's state */
	bool is_device, is_address, up;
	enum device device;
};

struct queue {
	struct request of[QUEUE];
	size_t first, end;
};

static struct {
	bool objects;	/* routes go by objects */
	bool addresses; /* an address stays when its device goes down */
	bool up[DEVICES], address[DEVICES];
	struct {
		uint32_t id;
		devices_t by; /* 0: it is not there */
	} object[OBJECTS];
	struct {
		bool there;
		uint32_t object;
		devices_t by, dead; /* it carries its nexthops itself */
	} route[ROUTES];
	struct queue requests, told;
} kernel;

/* the numbers of the answer zebra is at */
static uint64_t answer_seq, answer_old_seq;
static int (*results)(struct dplane_ctx_list_head *ctxs);

__typeof__(dplane_ctx_get_seq(NULL)) __wrap_dplane_ctx_get_seq(const struct zebra_dplane_ctx *ctx)
{
	return answer_seq;
}

__typeof__(dplane_ctx_get_old_seq(NULL))
__wrap_dplane_ctx_get_old_seq(const struct zebra_dplane_ctx *ctx)
{
	return answer_old_seq;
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

static devices_t *object_by(uint32_t id)
{
	size_t i, unused = OBJECTS;

	for (i = 0; i < OBJECTS; i++) {
		if (kernel.object[i].by && kernel.object[i].id == id)
			return &kernel.object[i].by;
		if (!kernel.object[i].by)
			unused = i;
	}
	assert(unused < OBJECTS);
	kernel.object[unused].id = id;
	return &kernel.object[unused].by;
}

static bool reachable(enum device device)
{
	return kernel.up[device] && kernel.address[device];
}

static bool all_reachable(devices_t by)
{
	enum device device;

	for (device = 0; device < DEVICES; device++)
		if (CHECK_FLAG(by, DEVICE_BIT(device)) && !reachable(device))
			return false;
	return true;
}

static void kernel_loses(enum device device)
{
	size_t i;

	kernel.up[device] = false;
	for (i = 0; i < OBJECTS; i++)
		UNSET_FLAG(kernel.object[i].by, DEVICE_BIT(device));
	for (i = 0; i < ROUTES; i++) {
		if (!kernel.route[i].there)
			continue;
		if (kernel.objects) {
			kernel.route[i].there = *object_by(kernel.route[i].object);
			continue;
		}
		SET_FLAG(kernel.route[i].dead, DEVICE_BIT(device) & kernel.route[i].by);
		kernel.route[i].there = kernel.route[i].dead != kernel.route[i].by;
	}
}

static devices_t devices_of(const struct nexthop_group *nhg)
{
	const struct nexthop *nexthop;
	devices_t by = 0;

	for (ALL_NEXTHOPS_PTR(nhg, nexthop))
		if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_ACTIVE) &&
		    !CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_RECURSIVE))
			SET_FLAG(by, DEVICE_BIT(nexthop->ifindex - IFINDEX(0)));
	return by;
}

static bool takes_object(const struct zebra_dplane_ctx *ctx)
{
	uint16_t count = dplane_ctx_get_nhe_nh_grp_count(ctx), i;
	const struct nh_grp *grp = dplane_ctx_get_nhe_nh_grp(ctx);
	devices_t by = 0;

	if (!kernel.objects || dplane_ctx_is_skip_kernel(ctx))
		return true;
	if (!count) {
		by = DEVICE_BIT(dplane_ctx_get_nhe_ng(ctx)->nexthop->ifindex - IFINDEX(0));
		if (!all_reachable(by))
			return false;
	}
	for (i = 0; i < count; i++) {
		devices_t member = *object_by(grp[i].id);

		if (!member)
			return false;
		SET_FLAG(by, member);
	}
	*object_by(dplane_ctx_get_nhe_id(ctx)) = by;
	return true;
}

static bool takes_route(const struct zebra_dplane_ctx *ctx)
{
	size_t route = ntohl(dplane_ctx_get_dest(ctx)->u.prefix4.s_addr) - ROUTE_PREFIX(0);
	devices_t by;

	/* those of the addresses are of no interest */
	if (route >= ROUTES)
		return true;
	if (dplane_ctx_get_op(ctx) == DPLANE_OP_ROUTE_DELETE) {
		kernel.route[route].there = false;
		return true;
	}
	if (kernel.objects) {
		if (!*object_by(dplane_ctx_get_nhe_id(ctx)))
			return false;
		kernel.route[route].object = dplane_ctx_get_nhe_id(ctx);
	} else {
		by = devices_of(dplane_ctx_get_ng(ctx));
		if (!by || !all_reachable(by))
			return false;
		kernel.route[route].by = by;
		kernel.route[route].dead = 0;
	}
	kernel.route[route].there = true;
	return true;
}

static void kernel_takes_one(void)
{
	struct request *request = &kernel.requests.of[kernel.requests.first++];
	enum dplane_op_e op = dplane_ctx_get_op(request->ctx);
	bool taken = op == DPLANE_OP_NH_INSTALL ? takes_object(request->ctx)
						: takes_route(request->ctx);

	dplane_ctx_set_status(request->ctx,
			      taken ? ZEBRA_DPLANE_REQUEST_SUCCESS : ZEBRA_DPLANE_REQUEST_FAILURE);
	put(&kernel.told, request);
}

enum zebra_dplane_result __wrap_dplane_nexthop_add(struct nhg_hash_entry *nhe)
{
	struct request request = { .ctx = dplane_ctx_alloc() };

	assert(dplane_ctx_nexthop_init(request.ctx, DPLANE_OP_NH_INSTALL, nhe) == 0);
	put(&kernel.requests, &request);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* the objects of routes that are gone, and the speed of a device, are of no interest */
enum zebra_dplane_result __wrap_dplane_nexthop_delete(struct nhg_hash_entry *nhe)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_intf_speed_get(const struct interface *ifp)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* as dplane_route_update_internal() */
static enum zebra_dplane_result route_request(enum dplane_op_e op, struct route_node *rn,
					      struct route_entry *re, struct route_entry *old_re)
{
	struct request request = { .ctx = dplane_ctx_alloc() };

	if (dplane_ctx_route_init(request.ctx, op, rn, re) != 0) {
		dplane_ctx_fini(&request.ctx);
		return ZEBRA_DPLANE_REQUEST_FAILURE;
	}
	re->dplane_sequence = request.seq = zebra_router_get_next_sequence();
	if (old_re && old_re != re)
		old_re->dplane_sequence = request.old_seq = zebra_router_get_next_sequence();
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

static void turn_over(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* zebra does what it has to do before it hears of the next thing */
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

static void address(enum device device, bool comes)
{
	struct in_addr addr = { .s_addr = htonl(subnets[device]) };

	if (comes)
		connected_add_ipv4(devices[device], 0, &addr, 24, NULL, NULL, 0);
	else
		connected_delete_ipv4(devices[device], 0, &addr, 24, NULL);
}

static void zebra_hears(struct request *what)
{
	struct dplane_ctx_list_head ctxs;

	if (what->is_address) {
		address(what->device, what->up);
	} else if (what->is_device) {
		struct interface *ifp = devices[what->device];

		if (what->up) {
			SET_FLAG(ifp->flags, DEVICE_UP);
			if_up(ifp, true);
		} else {
			UNSET_FLAG(ifp->flags, DEVICE_UP);
			if_down(ifp);
		}
	} else {
		answer_seq = what->seq;
		answer_old_seq = what->old_seq;
		dplane_ctx_q_init(&ctxs);
		dplane_ctx_enqueue_tail(&ctxs, what->ctx);
		results(&ctxs);
	}
	settle();
}

static void device_tells(enum device device, bool is_address, bool up)
{
	put(&kernel.told, &(struct request){ .is_device = !is_address,
					     .is_address = is_address,
					     .device = device,
					     .up = up });
}

/* what can happen next */
enum happens {
	KERNEL,	    /* the kernel comes to the next request */
	ZEBRA,	    /* zebra hears of the next thing */
	ZEBRA_LATE, /* zebra hears of a device ahead of the answers */
	A_LINK,	    /* a goes down, or up */
	B_LINK,	    /* b does */
	A_ADDRESS,  /* the address of a comes back after the link */
	AGAIN,	    /* the routes are sent again */
	REST,	    /* the kernel and zebra come to rest */
	HAPPENS,
};

static const char *const happenings[HAPPENS] = {
	[KERNEL] = "the kernel takes one",
	[ZEBRA] = "zebra hears",
	[ZEBRA_LATE] = "zebra hears of a device first",
	[A_LINK] = "a",
	[B_LINK] = "b",
	[A_ADDRESS] = "the address of a",
	[AGAIN] = "sent again",
	[REST] = "rest",
};

/* where the next thing a device did stands behind an answer */
static size_t device_behind_an_answer(void)
{
	size_t i;

	for (i = kernel.told.first; i < kernel.told.end; i++)
		if (kernel.told.of[i].is_device || kernel.told.of[i].is_address)
			break;
	return i < kernel.told.end && i > kernel.told.first ? i : 0;
}

static bool rest(void)
{
	unsigned int steps = 0;

	while (waits(&kernel.requests) || waits(&kernel.told)) {
		if (++steps > 200)
			return false;
		if (waits(&kernel.requests))
			kernel_takes_one();
		else
			zebra_hears(&kernel.told.of[kernel.told.first++]);
	}
	kernel.requests.first = kernel.requests.end = 0;
	kernel.told.first = kernel.told.end = 0;
	return true;
}

static void device_flips(enum device device)
{
	if (kernel.up[device]) {
		kernel_loses(device);
		device_tells(device, false, false);
		if (!kernel.addresses) {
			kernel.address[device] = false;
			device_tells(device, true, false);
		}
		return;
	}
	kernel.up[device] = true;
	for (size_t i = 0; i < ROUTES; i++)
		UNSET_FLAG(kernel.route[i].dead, DEVICE_BIT(device));
	device_tells(device, false, true);
}

static void address_comes(enum device device)
{
	kernel.address[device] = true;
	device_tells(device, true, true);
}

/* false: it cannot happen now */
static bool happens(enum happens what, bool *rests)
{
	size_t i;

	switch (what) {
	case KERNEL:
		if (!waits(&kernel.requests))
			return false;
		kernel_takes_one();
		return true;
	case ZEBRA:
		if (!waits(&kernel.told))
			return false;
		zebra_hears(&kernel.told.of[kernel.told.first++]);
		return true;
	case ZEBRA_LATE: {
		struct request device;

		i = device_behind_an_answer();
		if (!i)
			return false;
		device = kernel.told.of[i];
		for (; i > kernel.told.first; i--)
			kernel.told.of[i] = kernel.told.of[i - 1];
		kernel.told.first++;
		zebra_hears(&device);
		return true;
	}
	case A_LINK:
	case B_LINK:
		device_flips(what == A_LINK ? A : B);
		return true;
	case A_ADDRESS:
		if (!kernel.up[A] || kernel.address[A])
			return false;
		address_comes(A);
		return true;
	case AGAIN:
		if (waits(&kernel.requests))
			return false;
		for (i = 0; i < OF_TWO; i++)
			rib_install_kernel(nodes[i], routes[i], routes[i]);
		return true;
	case REST:
		if (!waits(&kernel.requests) && !waits(&kernel.told))
			return false;
		*rests = *rests && rest();
		return true;
	case HAPPENS:
		break;
	}
	return false;
}

enum promise { PROMISE_REST, PROMISE_TRUE, PROMISE_BACK, PROMISE_WHOLE, PROMISES };

static const char *const promise_names[PROMISES] = {
	[PROMISE_REST] = "the requests come to an end",
	[PROMISE_TRUE] = "zebra says installed of what the kernel has and of nothing else",
	[PROMISE_BACK] = "a route is in the kernel when one of its gateways is reachable",
	[PROMISE_WHOLE] = "it goes by each of its gateways that is reachable",
};

static const struct mode {
	const char *name;
	bool objects, addresses;
} modes[] = {
	{ "objects", true, true },
	{ "objects, the address comes later than the link", true, false },
	{ "nexthops in the routes", false, true },
};

static bool broken[array_size(modes)][PROMISES];

static void breaks(size_t mode, enum promise promise, const char *route, const enum happens *row,
		   size_t count)
{
	size_t i;

	/* the first one tells enough */
	if (broken[mode][promise])
		return;
	broken[mode][promise] = true;
	fprintf(stderr, "  not so: %s: %s: the route %s after:", modes[mode].name,
		promise_names[promise], route);
	for (i = 0; i < count; i++)
		fprintf(stderr, "%s %s", i ? "," : "", happenings[row[i]]);
	fprintf(stderr, "\n");
}

/* all is up again and zebra and the kernel have every route by all its devices */
static void start(const struct mode *mode)
{
	enum device device;
	bool rests = true;
	size_t i;

	kernel.addresses = mode->addresses;
	for (device = 0; device < DEVICES; device++) {
		if (!kernel.up[device])
			device_flips(device);
		if (!kernel.address[device])
			address_comes(device);
		rests = rests && rest();
	}
	for (i = 0; i < ROUTES; i++) {
		struct route_entry *fib = rib_dest_from_rnode(nodes[i])->selected_fib;

		SET_FLAG(routes[i]->flags, ZEBRA_FLAG_SELECTED);
		rib_install_kernel(nodes[i], routes[i], fib);
		if (worse[i])
			UNSET_FLAG(worse[i]->flags, ZEBRA_FLAG_SELECTED);
	}
	assert(rests && rest());
	for (i = 0; i < ROUTES; i++)
		assert(CHECK_FLAG(routes[i]->status, ROUTE_ENTRY_INSTALLED) &&
		       kernel.route[i].there);
}

static void check_row(size_t mode, const enum happens *row, size_t count, bool rests)
{
	enum device device;
	size_t i;

	if (!rests || !rest()) {
		breaks(mode, PROMISE_REST, "", row, count);
		exit(1);
	}
	for (i = 0; i < ROUTES; i++) {
		devices_t can = 0, by, installed;

		/*
		 * A route with nexthops of its own is not written again for
		 * one that comes back, zebra does not know by which it goes.
		 */
		if (i == OVER_BOTH && !kernel.objects)
			continue;

		for (device = 0; device < DEVICES; device++)
			if (USES(i, device) && reachable(device))
				SET_FLAG(can, DEVICE_BIT(device));
		by = kernel.objects ? *object_by(kernel.route[i].object)
				    : kernel.route[i].by & ~kernel.route[i].dead;
		if (HAS_WORSE(i)) {
			/* the better one goes first */
			if (CHECK_FLAG(can, DEVICE_BIT(A)))
				can = DEVICE_BIT(A);
			installed = CHECK_FLAG(routes[i]->status, ROUTE_ENTRY_INSTALLED)
					    ? DEVICE_BIT(A)
					    : 0;
			if (CHECK_FLAG(worse[i]->status, ROUTE_ENTRY_INSTALLED))
				SET_FLAG(installed, DEVICE_BIT(B));
			if (installed != (kernel.route[i].there ? by : 0))
				breaks(mode, PROMISE_TRUE, route_names[i], row, count);
		} else if (!!CHECK_FLAG(routes[i]->status, ROUTE_ENTRY_INSTALLED) !=
			   kernel.route[i].there) {
			breaks(mode, PROMISE_TRUE, route_names[i], row, count);
		}
		/* zebra does not turn to the worse one while the kernel refuses the better */
		if (HAS_WORSE(i) && kernel.up[A] && !kernel.address[A])
			continue;
		/* nor before the gateway is looked for again, which is up to the daemon */
		if (i == RESOLVED && !kernel.up[A])
			continue;
		if (can && !kernel.route[i].there)
			breaks(mode, PROMISE_BACK, route_names[i], row, count);
		if (kernel.route[i].there && (by & can) != can)
			breaks(mode, PROMISE_WHOLE, route_names[i], row, count);
	}
}

#define IN_A_ROW 6

static bool all_broken(size_t mode)
{
	enum promise promise;

	for (promise = PROMISE_TRUE; promise < PROMISES; promise++)
		if (!broken[mode][promise])
			return false;
	return true;
}

static void every_row(size_t mode)
{
	enum happens row[IN_A_ROW] = {};
	size_t at, count;

	while (!all_broken(mode)) {
		bool rests = true;

		start(&modes[mode]);
		for (at = 0; at < IN_A_ROW; at++)
			if (!happens(row[at], &rests))
				break;
		count = at;
		/* a row that ends early is the end of a shorter one too, looked at there */
		if (count == IN_A_ROW)
			check_row(mode, row, count, rests);
		else
			rest();

		/* the next one that begins otherwise at the place that did not go on */
		if (count == IN_A_ROW)
			at = IN_A_ROW - 1;
		for (size_t i = at + 1; i < IN_A_ROW; i++)
			row[i] = 0;
		while (++row[at] == HAPPENS) {
			row[at] = 0;
			if (!at)
				return;
			at--;
		}
	}
}

/*
 * A daemon sent the route over a again, over b now. The entry of the first one
 * is gone, the kernel has its group still, and a goes before the kernel comes to
 * the new request: the walk has to ask the group that the kernel has.
 */
static bool goes_while_a_request_is_out(const struct mode *mode)
{
	struct route_node *rn = nodes[OF_TWO];
	rib_dest_t *dest = rib_dest_from_rnode(rn);
	struct route_entry *had = routes[OF_TWO];
	bool before, after;

	start(mode);
	rib_install_kernel(rn, worse[OF_TWO], had);
	re_list_del(&dest->routes, had);
	before = dest->selected_fib == worse[OF_TWO] && dest->kernel.has &&
		 dest->kernel_nhe_id == had->nhe->id;

	device_flips(A);
	zebra_hears(&kernel.told.of[kernel.told.first++]);
	after = !dest->kernel.has && dest->kernel.lost;

	re_list_add_head(&dest->routes, had);
	return rest() && before && after;
}

/* the nexthop is found for a gateway that is somewhere behind it */
static struct nexthop *resolved_by(struct nexthop *found)
{
	struct in_addr gateway = { .s_addr = htonl(0xc6120001) }; /* 198.18.0.1 */
	struct nexthop *nexthop = nexthop_from_ipv4(&gateway, NULL, VRF_DEFAULT);

	SET_FLAG(nexthop->flags, NEXTHOP_FLAG_ACTIVE | NEXTHOP_FLAG_RECURSIVE);
	nexthop->resolved = found;
	found->rparent = nexthop;
	return nexthop;
}

static struct route_entry *entry_by(devices_t by, bool resolved, int type, uint8_t distance,
				    uint32_t metric)
{
	struct nexthop_group *nhg = nexthop_group_new();
	struct nhg_hash_entry lookup, *nhe;
	struct route_entry *re;
	enum device device;
	struct nexthop *nh;

	for (device = 0; device < DEVICES; device++) {
		struct in_addr gateway = { .s_addr = htonl(subnets[device] + 1) };

		if (!CHECK_FLAG(by, DEVICE_BIT(device)))
			continue;
		nh = nexthop_from_ipv4_ifindex(&gateway, NULL, IFINDEX(device), VRF_DEFAULT);
		SET_FLAG(nh->flags, NEXTHOP_FLAG_ACTIVE);
		nexthop_group_add_sorted(nhg, resolved ? resolved_by(nh) : nh);
	}
	zebra_nhe_init(&lookup, AFI_IP, nhg->nexthop);
	lookup.type = ZEBRA_ROUTE_NHG;
	lookup.nhg.nexthop = nhg->nexthop;
	nhe = zebra_nhg_rib_find_nhe(&lookup, AFI_IP);
	assert(nhe);
	nexthop_group_delete(&nhg);

	re = zebra_rib_route_entry_new(VRF_DEFAULT, type, 0, 0, 0, RT_TABLE_MAIN, metric, 0,
				       distance, 0);
	route_entry_update_nhe(re, nhe);
	return re;
}

static void route_sent(size_t route)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	struct prefix p = { .family = AF_INET, .prefixlen = 32 };
	rib_dest_t *dest;

	routes[route] = entry_by(DEVICE_BIT(A) | (route == OVER_BOTH ? DEVICE_BIT(B) : 0),
				 route == RESOLVED, ZEBRA_ROUTE_BGP, 20, 10);
	p.u.prefix4.s_addr = htonl(ROUTE_PREFIX(route));
	nodes[route] = srcdest_rnode_get(zvrf->table[AFI_IP][SAFI_UNICAST], &p, NULL);
	dest = zebra_rib_create_dest(nodes[route]);
	re_list_add_head(&dest->routes, routes[route]);
	if (HAS_WORSE(route)) {
		worse[route] = entry_by(DEVICE_BIT(B), false, ZEBRA_ROUTE_OSPF,
					route == BY_METRIC ? 20 : 110, 20);
		re_list_add_tail(&dest->routes, worse[route]);
	}
	dest->selected_fib = routes[route];
}

static void start_devices(void)
{
	enum device device;

	for (device = 0; device < DEVICES; device++) {
		device_flips(device);
		address_comes(device);
	}
	assert(rest());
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
	static const char *const names[DEVICES] = { "a", "b" };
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
	zvrf->table[AFI_IP][SAFI_UNICAST] = zebra_router_get_table(zvrf, RT_TABLE_MAIN, AFI_IP,
								   SAFI_UNICAST);
	/* nothing else takes the requests, the route queue is not to wait for that */
	dplane_set_in_queue_limit(UINT32_MAX, true);
	zrouter.ribq->spec.hold = 0;

	for (device = 0; device < DEVICES; device++) {
		devices[device] = if_get_by_name(names[device], VRF_DEFAULT, VRF_DEFAULT_NAME);
		if_set_index(devices[device], IFINDEX(device));
		SET_FLAG(devices[device]->status, ZEBRA_INTERFACE_ACTIVE);
	}
}

int main(int argc, char **argv)
{
	enum promise promise;
	int failed = 0;
	size_t mode, i;
	bool goes;

	setvbuf(stdout, NULL, _IOLBF, 0);
	setup();

	for (mode = 0; mode < array_size(modes); mode++) {
		kernel.objects = modes[mode].objects;
		zebra_router_set_supports_nhgs(modes[mode].objects);
		zebra_nhg_enable_kernel_nexthops(modes[mode].objects);
		if (!mode) {
			start_devices();
			for (i = 0; i < ROUTES; i++)
				route_sent(i);
		}
		goes = goes_while_a_request_is_out(&modes[mode]);
		every_row(mode);
		for (promise = 0; promise < PROMISES; promise++) {
			printf("%s: %s: %s\n", modes[mode].name, promise_names[promise],
			       broken[mode][promise] ? "failed" : "OK");
			failed |= broken[mode][promise];
		}
		printf("%s: a route goes with its device while a newer request is out: %s\n",
		       modes[mode].name, goes ? "OK" : "failed");
		failed |= !goes;
	}
	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
