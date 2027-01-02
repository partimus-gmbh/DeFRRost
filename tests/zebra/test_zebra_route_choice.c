// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which next hops of a route are active and which entry of a prefix is in the
 * kernel is what the processing of the prefix decides. What devices, addresses
 * and answers of the dataplane do in between never says it another way:
 *
 * - A next hop that a route map denies stays denied when its device or an
 *   address of that comes back.
 * - A device that is new and up already, or moves to another VRF while it is up,
 *   brings back what waits for it as one does whose link comes up. One that is held
 *   protodown, or is down in the other VRF, does not.
 * - An answer has a prefix looked at only when that changes something, for
 *   every pair of entries.
 * - The kernel's own route is there when the kernel has it, also where the last
 *   address of its device is back, or the route is, before zebra looks.
 * - A daemon that gives its group a new content under the same id changes
 *   nothing in what is known of the routes that go by it.
 * - The numbers that say what came first go on past 32 bits.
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
#include "zebra/redistribute.h"
#include "zebra/rib.h"
#include "zebra/router-id.h"
#include "zebra/rt.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_neigh_wire.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_nhg_private.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_pw.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_consumer_wire.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_route_choice.h"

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

/* a set of devices */
typedef uint8_t devices_t;
#define DEVICE_BIT(device) ((devices_t)(1 << (device)))
#define BOTH		   (DEVICE_BIT(A) | DEVICE_BIT(B))

static struct interface *devices[DEVICES];

/*
 * The tenant RED takes routes without an L3VNI: they go to one of two VTEPs over the
 * one of two single VXLAN devices that is its own now. The bits of such a way stand
 * behind those of the devices.
 */
enum single { SINGLE_X, SINGLE_Y, SINGLES };
enum vtep { VTEP_1, VTEP_2, VTEPS };
#define WAYS		       (DEVICES + SINGLES * VTEPS)
#define SINGLE_IFINDEX(single) (20 + (int)(single))
#define WAY_BIT(single, vtep)  DEVICE_BIT(DEVICES + (single) * VTEPS + (vtep))
#define WAYS_OF(single)	       (WAY_BIT(single, VTEP_1) | WAY_BIT(single, VTEP_2))
#define WAYS_TO(vtep)	       (WAY_BIT(SINGLE_X, vtep) | WAY_BIT(SINGLE_Y, vtep))
static const char *const vteps[VTEPS] = { "198.18.0.1", "198.18.0.2" };
static const char *const single_names[SINGLES] = { "x", "y" };
static const char *const single_sources[SINGLES] = { "198.18.1.1", "198.18.1.2" };

/* the address of zebra on each device, the gateways are one above */
static const char *const addresses[2][DEVICES] = {
	{ "192.0.2.1", "198.51.100.1" },
	{ "2001:db8:a::1", "2001:db8:b::1" },
};
/* one more, in a subnet of its own */
static const char *const more_addresses[2] = { "192.0.2.129", "2001:db8:c::1" };

/* The subnets of the first, a protocol has a route for them too. */
static const char *const subnets[2] = { "192.0.2.0/25", "2001:db8:a::/64" };

/* the prefix every case is about */
static const char *const subjects[2] = { "203.0.113.7/32", "2001:db8:7::7/128" };
static afi_t afi;
static struct prefix subject;
#define V6 (afi == AFI_IP6)

/* a second VRF, its device has the same number, as its table has */
#define RED 100
/* where the route of the subject is */
static vrf_id_t subject_vrf = VRF_DEFAULT;
#define SUBJECT_TABLE (subject_vrf == VRF_DEFAULT ? RT_TABLE_MAIN : RED)

/* what the route map of the protocol denies */
static devices_t denied;

/* the group a daemon has */
#define GROUP_ID (ZEBRA_NHG_PROTO_LOWER + 1)
static uint32_t group_id = GROUP_ID;
/* the objects at one time */
#define OBJECTS (1 << 14)
#define QUEUE	(1 << 16)
/* so many are never needed */
#define ROUNDS (1 << 16)

/* the route of the subject as the kernel has it: over these devices, none is no route */
struct fact {
	devices_t by;
	bool source; /* it was sent as one that may lead to a gateway */
};

struct request {
	struct zebra_dplane_ctx *ctx;
	bool taken;
	uint64_t seq, old_seq;
	struct fact then; /* taken: what the kernel had behind it */
};

struct object {
	uint32_t id;
	devices_t by;
	uint32_t member[WAYS]; /* of a group: the objects by each device or way */
};

static struct {
	bool objects;	    /* routes go by objects */
	bool refuses_route; /* that of the subject */
	bool refuses_group; /* the daemon's */
	bool refuses_all;
	/* it does not let the route go at a delete, and answers so, or as if it was gone */
	bool keeps_route, says_so;
	devices_t neighbors; /* the ways whose VTEP has its row on the device */
	/* that row's delete was sent, the kernel gets it behind this request */
	const struct request *row_behind[WAYS];
	struct object object[OBJECTS];
	size_t count;
	struct {
		bool there;
		uint32_t object;
		devices_t by, dead; /* it carries its next hops itself */
		unsigned int requests;
		bool source;
	} route;
	struct request request[QUEUE];
	size_t first, end;
} kernel;

/* the numbers of the answers, which zebra can have several of at a time */
static struct {
	const struct zebra_dplane_ctx *ctx;
	uint64_t seq, old_seq;
} heard[QUEUE];
static size_t heard_count;
/* of these zebra was not given the time to look at yet */
static size_t heard_since;

static size_t heard_at(const struct zebra_dplane_ctx *ctx)
{
	size_t back;

	for (back = 1; back <= MIN(heard_count, (size_t)QUEUE); back++)
		if (heard[(heard_count - back) % QUEUE].ctx == ctx)
			break;
	return (heard_count - back) % QUEUE;
}
static int (*results)(struct dplane_ctx_list_head *ctxs);

__typeof__(dplane_ctx_get_seq(NULL)) __wrap_dplane_ctx_get_seq(const struct zebra_dplane_ctx *ctx)
{
	return heard[heard_at(ctx)].seq;
}

__typeof__(dplane_ctx_get_old_seq(NULL))
__wrap_dplane_ctx_get_old_seq(const struct zebra_dplane_ctx *ctx)
{
	return heard[heard_at(ctx)].old_seq;
}

void __wrap_zebra_dplane_init(int (*results_fp)(struct dplane_ctx_list_head *))
{
	__real_zebra_dplane_init(results_fp);
	results = results_fp;
}

/* how often zebra looked for the next hops of the daemon's route */
static unsigned int decisions;
/* how often a walk came to it while it waited for a next hop */
static unsigned int walks;

bool __wrap_zebra_nhg_way_may_be_back(struct nhg_walk *walk, const struct nhg_hash_entry *nhe,
				      uint64_t since)
{
	walks++;
	return __real_zebra_nhg_way_may_be_back(walk, nhe, since);
}

int __wrap_nexthop_active_update(struct route_node *rn, struct route_entry *re,
				 struct route_entry *old_re)
{
	if (re->type == ZEBRA_ROUTE_BGP && prefix_same(&rn->p, &subject))
		decisions++;
	return __real_nexthop_active_update(rn, re, old_re);
}

bool __wrap_zebra_policy_install_ask(const struct zebra_vrf *zvrf, afi_t family,
				     const struct route_entry *re, const struct prefix *p,
				     const struct nexthop *nexthop, union g_addr *src)
{
	/* the device of a gateway alone is not known while there is no way to it */
	if (!nexthop->ifindex)
		return true;
	return !CHECK_FLAG(denied, DEVICE_BIT(nexthop->ifindex - IFINDEX(0)));
}

static struct object *object_find(uint32_t id)
{
	for (size_t i = 0; i < kernel.count; i++)
		if (kernel.object[i].id == id)
			return &kernel.object[i];
	return NULL;
}

/* The bit of what a next hop goes over */
static devices_t hop_bit(const struct nexthop *nexthop)
{
	struct ipaddr vtep;

	if (nexthop->ifindex < SINGLE_IFINDEX(0))
		return DEVICE_BIT(nexthop->ifindex - IFINDEX(0));
	assert(str2ipaddr(vteps[VTEP_1], &vtep) == 0);
	return WAY_BIT(nexthop->ifindex - SINGLE_IFINDEX(0),
		       nexthop->gate.ipv4.s_addr == vtep.ipaddr_v4.s_addr ? VTEP_1 : VTEP_2);
}

/* The devices that an object goes by, 0: there is none */
static devices_t object_by(uint32_t id)
{
	const struct object *object = object_find(id);

	return object ? object->by : 0;
}

/* An object that goes by nothing is none */
static void objects_clean(void)
{
	size_t to = 0;

	for (size_t i = 0; i < kernel.count; i++)
		if (kernel.object[i].by)
			kernel.object[to++] = kernel.object[i];
	kernel.count = to;
}

static void object_set(uint32_t id, devices_t by, const struct nh_grp *grp, uint16_t members)
{
	struct object *object = object_find(id);
	unsigned int device;

	if (!object) {
		assert(kernel.count < OBJECTS);
		object = &kernel.object[kernel.count++];
	}
	*object = (struct object){ .id = id, .by = by };
	for (uint16_t i = 0; i < members; i++)
		for (device = 0; device < WAYS; device++)
			if (CHECK_FLAG(object_by(grp[i].id), DEVICE_BIT(device)))
				object->member[device] = grp[i].id;
	objects_clean();
}


static devices_t active_devices(const struct nexthop_group *nhg)
{
	const struct nexthop *nexthop;
	devices_t by = 0;

	for (ALL_NEXTHOPS_PTR(nhg, nexthop))
		if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_ACTIVE))
			SET_FLAG(by, hop_bit(nexthop));
	return by;
}

/* what the kernel has the route of the subject go by */
static devices_t kernel_goes_by(void)
{
	if (!kernel.route.there)
		return 0;
	return kernel.objects ? object_by(kernel.route.object)
			      : kernel.route.by & ~kernel.route.dead;
}

static struct fact kernel_fact(void)
{
	struct fact fact = { .by = kernel_goes_by() };

	fact.source = fact.by && kernel.route.source;
	return fact;
}

/* The groups that it is in go on without it, and end with their last member */
static void object_deleted(uint32_t id)
{
	unsigned int device;

	for (size_t i = 0; i < kernel.count; i++) {
		struct object *object = &kernel.object[i];

		if (object->id == id)
			object->by = 0;
		for (device = 0; device < WAYS; device++)
			if (object->member[device] == id)
				UNSET_FLAG(object->by, DEVICE_BIT(device));
	}
	objects_clean();
	kernel.route.there = kernel_goes_by();
}

static void kernel_loses_ways(devices_t by)
{
	size_t i;

	for (i = 0; kernel.objects && i < kernel.count; i++)
		UNSET_FLAG(kernel.object[i].by, by);
	objects_clean();
	SET_FLAG(kernel.route.dead, by);
	UNSET_FLAG(kernel.neighbors, by);
	kernel.route.there = kernel_goes_by();
}

static void kernel_loses(enum device device)
{
	kernel_loses_ways(DEVICE_BIT(device));
}

static struct interface *singles[SINGLES];

static devices_t up_of(devices_t by)
{
	enum device device;

	for (unsigned int i = 0; i < SINGLES; i++)
		if (!singles[i] || !if_is_operative(singles[i]))
			UNSET_FLAG(by, WAYS_OF(i));
	for (device = 0; device < DEVICES; device++)
		if (!devices[device] || !if_is_operative(devices[device]))
			UNSET_FLAG(by, DEVICE_BIT(device));
	return by;
}

static bool takes_object(const struct zebra_dplane_ctx *ctx)
{
	uint16_t count = dplane_ctx_get_nhe_nh_grp_count(ctx), i;
	const struct nh_grp *grp = dplane_ctx_get_nhe_nh_grp(ctx);
	devices_t by = 0;

	if (!kernel.objects || dplane_ctx_is_skip_kernel(ctx))
		return true;
	if (kernel.refuses_all || (kernel.refuses_group && dplane_ctx_get_nhe_id(ctx) == group_id))
		return false;
	if (!count)
		by = up_of(hop_bit(dplane_ctx_get_nhe_ng(ctx)->nexthop));
	for (i = 0; i < count; i++) {
		if (!object_by(grp[i].id))
			return false;
		SET_FLAG(by, object_by(grp[i].id));
	}
	if (!by)
		return false;
	object_set(dplane_ctx_get_nhe_id(ctx), by, grp, count);
	return true;
}

static bool takes_route(const struct zebra_dplane_ctx *ctx)
{
	devices_t by;

	if (!prefix_same(dplane_ctx_get_dest(ctx), &subject))
		return true;
	if (dplane_ctx_get_op(ctx) == DPLANE_OP_ROUTE_DELETE) {
		if (kernel.keeps_route)
			return !kernel.says_so;
		kernel.route.there = false;
		return true;
	}
	if (kernel.refuses_all || kernel.refuses_route)
		return false;
	/* what it refuses changes nothing of what it has */
	by = active_devices(dplane_ctx_get_ng(ctx));
	if (kernel.objects ? !object_by(dplane_ctx_get_nhe_id(ctx)) : !by || up_of(by) != by)
		return false;
	kernel.route.object = dplane_ctx_get_nhe_id(ctx);
	kernel.route.by = by;
	kernel.route.dead = 0;
	kernel.route.source = CHECK_FLAG(dplane_ctx_get_flags(ctx), ZEBRA_FLAG_GATEWAY_SOURCE);
	kernel.route.there = true;
	return true;
}

static void put(struct zebra_dplane_ctx *ctx, uint64_t seq, uint64_t old_seq)
{
	assert(kernel.end < QUEUE);
	kernel.request[kernel.end++] =
		(struct request){ .ctx = ctx, .seq = seq, .old_seq = old_seq };
}

static void kernel_takes_one(struct request *request)
{
	struct zebra_dplane_ctx *ctx = request->ctx;
	bool good;

	if (request->taken)
		return;
	request->taken = true;
	if (dplane_ctx_get_op(ctx) == DPLANE_OP_NH_INSTALL) {
		good = takes_object(ctx);
	} else if (dplane_ctx_get_op(ctx) == DPLANE_OP_NH_DELETE) {
		object_deleted(dplane_ctx_get_nhe_id(ctx));
		good = true;
	} else {
		good = takes_route(ctx);
	}
	dplane_ctx_set_status(ctx,
			      good ? ZEBRA_DPLANE_REQUEST_SUCCESS : ZEBRA_DPLANE_REQUEST_FAILURE);
	for (unsigned int way = 0; way < WAYS; way++) {
		if (kernel.row_behind[way] != request)
			continue;
		kernel.row_behind[way] = NULL;
		UNSET_FLAG(kernel.neighbors, DEVICE_BIT(way));
	}
	request->then = kernel_fact();
}

static void kernel_takes(void)
{
	kernel_takes_one(&kernel.request[kernel.first]);
}

static void zebra_hears(void)
{
	struct request request = kernel.request[kernel.first++];
	struct dplane_ctx_list_head ctxs;

	heard[heard_count % QUEUE].ctx = request.ctx;
	heard[heard_count % QUEUE].seq = request.seq;
	heard[heard_count++ % QUEUE].old_seq = request.old_seq;
	heard_since++;
	dplane_ctx_q_init(&ctxs);
	dplane_ctx_enqueue_tail(&ctxs, request.ctx);
	if (kernel.first == kernel.end)
		kernel.first = kernel.end = 0;
	results(&ctxs);
}

enum zebra_dplane_result __wrap_dplane_nexthop_add(struct nhg_hash_entry *nhe)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	assert(dplane_ctx_nexthop_init(ctx, DPLANE_OP_NH_INSTALL, nhe) == 0);
	put(ctx, 0, 0);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* the objects of routes that are gone, and the speed of a device, are of no interest */
enum zebra_dplane_result __wrap_dplane_nexthop_delete(struct nhg_hash_entry *nhe)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	assert(dplane_ctx_nexthop_init(ctx, DPLANE_OP_NH_DELETE, nhe) == 0);
	put(ctx, 0, 0);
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
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	if (dplane_ctx_route_init(ctx, op, rn, re) != 0) {
		dplane_ctx_fini(&ctx);
		return ZEBRA_DPLANE_REQUEST_FAILURE;
	}
	re->dplane_sequence = zebra_router_get_next_sequence();
	if (old_re && old_re != re)
		old_re->dplane_sequence = zebra_router_get_next_sequence();
	else
		old_re = NULL;
	kernel.route.requests += prefix_same(&rn->p, &subject);
	put(ctx, re->dplane_sequence, old_re ? old_re->dplane_sequence : 0);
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
	unsigned int i, turns = heard_since / zebra_dplane_get_work_limit();
	bool over;

	heard_since = 0;
	/* an event can ask for one more, twice is enough behind the last results */
	for (i = 0; i < turns + 2; i++) {
		over = false;
		event_add_event(zrouter.master, turn_over, &over, 0, NULL);
		while ((!over || zrouter.mq->size) && event_fetch(zrouter.master, &ev))
			event_call(&ev);
	}
}

/* the kernel takes all there is and zebra hears of it, false: it does not end */
static bool rest(void)
{
	unsigned int rounds;

	settle();
	for (rounds = 0; kernel.first != kernel.end; rounds++) {
		if (rounds == ROUNDS)
			return false;
		kernel_takes();
		zebra_hears();
		settle();
	}
	return true;
}

/*
 * The clock of zebra, and the timers it has for things that nobody uses any more: the
 * entries of next hop groups, and the neighbors on single VXLAN devices.
 */
struct planned {
	struct event **ref;
	int64_t at;
};

static struct {
	/* in microseconds, before the clock of the machine */
	int64_t ahead;
	struct planned *planned;
} zebra_time;

int __wrap_clock_gettime(clockid_t which, struct timespec *now)
{
	const int ret = __real_clock_gettime(which, now);
	const int64_t nsec = now->tv_nsec + zebra_time.ahead % 1000000 * 1000;

	now->tv_sec += zebra_time.ahead / 1000000 + nsec / 1000000000;
	now->tv_nsec = nsec % 1000000000;
	return ret;
}

static int64_t zebra_now(void)
{
	struct timespec now;

	__wrap_clock_gettime(CLOCK_MONOTONIC, &now);
	return (int64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
}

static void unplan(struct event **ref)
{
	for (unsigned int i = 0; i < darr_len(zebra_time.planned); i++)
		if (zebra_time.planned[i].ref == ref) {
			darr_remove(zebra_time.planned, i);
			return;
		}
}

static void plan(const struct xref_eventsched *xref, struct event **ref, int64_t usec)
{
	if (!usec || (strcmp(xref->funcname, "zebra_nhg_timer") != 0 &&
		      strcmp(xref->funcname, "svd_nh_time") != 0))
		return;
	unplan(ref);
	*darr_append(zebra_time.planned) = (struct planned){ .ref = ref, .at = zebra_now() + usec };
}

void __wrap__event_add_timer(const struct xref_eventsched *xref, struct event_loop *master,
			     void (*fn)(struct event *), void *arg, long t, struct event **ref)
{
	plan(xref, ref, t * 1000000LL);
	__real__event_add_timer(xref, master, fn, arg, t, ref);
}

void __wrap__event_add_timer_msec(const struct xref_eventsched *xref, struct event_loop *master,
				  void (*fn)(struct event *), void *arg, long t, struct event **ref)
{
	plan(xref, ref, t * 1000LL);
	__real__event_add_timer_msec(xref, master, fn, arg, t, ref);
}

void __wrap_event_cancel(struct event **ref)
{
	unplan(ref);
	__real_event_cancel(ref);
}

/* The time of the next one of them comes. False: there is none */
static bool time_passes(void)
{
	struct planned next = { .at = INT64_MAX };
	const struct planned *one;

	darr_foreach_p (zebra_time.planned, one)
		if (one->at < next.at)
			next = *one;
	if (!next.ref)
		return false;
	unplan(next.ref);
	if (!*next.ref)
		return true;
	zebra_time.ahead += MAX(next.at - zebra_now(), 0);
	event_execute(zrouter.master, (*next.ref)->func, EVENT_ARG(*next.ref), 0, next.ref);
	return true;
}

static void address(enum device device, const char *text, bool comes)
{
	struct ipaddr addr;

	assert(str2ipaddr(text, &addr) == 0);
	if (V6 && comes)
		connected_add_ipv6(devices[device], 0, &addr.ipaddr_v6, NULL, 64, NULL, 0);
	else if (V6)
		connected_delete_ipv6(devices[device], &addr.ipaddr_v6, NULL, 64);
	else if (comes)
		connected_add_ipv4(devices[device], 0, &addr.ipaddr_v4, 25, NULL, NULL, 0);
	else
		connected_delete_ipv4(devices[device], 0, &addr.ipaddr_v4, 25, NULL);
}

static void link_changes(enum device device, bool up)
{
	if (up) {
		UNSET_FLAG(kernel.route.dead, DEVICE_BIT(device));
		SET_FLAG(devices[device]->flags, DEVICE_UP);
		if_up(devices[device], true);
	} else {
		kernel_loses(device);
		UNSET_FLAG(devices[device]->flags, DEVICE_UP);
		if_down(devices[device]);
	}
}

/* the daemon names the gateways alone, the device is that of their subnet */
static bool gateways_alone;

static struct nexthop *gateway_on(enum device device)
{
	struct nexthop *nexthop;
	struct ipaddr addr;

	assert(str2ipaddr(addresses[V6][device], &addr) == 0);
	if (V6) {
		addr.ipaddr_v6.s6_addr[15]++;
		nexthop = nexthop_from_ipv6(&addr.ipaddr_v6, subject_vrf);
	} else {
		addr.ipaddr_v4.s_addr = htonl(ntohl(addr.ipaddr_v4.s_addr) + 1);
		nexthop = nexthop_from_ipv4(&addr.ipaddr_v4, NULL, subject_vrf);
	}
	if (!gateways_alone) {
		nexthop->type = V6 ? NEXTHOP_TYPE_IPV6_IFINDEX : NEXTHOP_TYPE_IPV4_IFINDEX;
		nexthop->ifindex = IFINDEX(device);
	}
	return nexthop;
}

static void gateways_on(struct nexthop_group *nhg, devices_t by)
{
	enum device device;

	for (device = 0; device < DEVICES; device++)
		if (CHECK_FLAG(by, DEVICE_BIT(device)))
			nexthop_group_add_sorted(nhg, gateway_on(device));
}

static struct route_node *node(void)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(subject_vrf);
	struct route_node *rn;

	rn = srcdest_rnode_lookup(zvrf->table[afi][SAFI_UNICAST], &subject, NULL);
	if (rn)
		route_unlock_node(rn);
	return rn;
}

/* the first entry of the prefix, NULL: there is none */
static struct route_entry *entry(void)
{
	struct route_node *rn = node();
	rib_dest_t *dest = rn ? rib_dest_from_rnode(rn) : NULL;

	return dest ? re_list_first(&dest->routes) : NULL;
}

/* a daemon sends the route, with its next hops or by its group */
static void daemon_sends(devices_t by, uint32_t group)
{
	struct nexthop_group nhg = {};
	struct route_entry *re;

	re = zebra_rib_route_entry_new(subject_vrf, ZEBRA_ROUTE_BGP, 0, 0, group, SUBJECT_TABLE, 0,
				       0, 20, 0);
	gateways_on(&nhg, by);
	rib_add_multipath(afi, SAFI_UNICAST, &subject, NULL, re, &nhg, false, false);
	nexthops_free(nhg.nexthop);
}

static void daemon_has_group(devices_t by)
{
	struct nexthop_group nhg = {};

	gateways_on(&nhg, by);
	assert(zebra_nhg_proto_add(group_id, ZEBRA_ROUTE_BGP, 0, 0, 0, &nhg, afi));
	nexthops_free(nhg.nexthop);
}

static void route_goes(int type)
{
	unsigned int times;

	/* one that zebra keeps wrongly can stand beside the one given again */
	for (times = 0; entry() && times < 10; times++) {
		rib_delete(afi, SAFI_UNICAST, subject_vrf, type, 0, 0, &subject, NULL, NULL, 0,
			   SUBJECT_TABLE, 0, 0, type == ZEBRA_ROUTE_KERNEL);
		assert(rest());
	}
	assert(!entry());
	kernel.route.there = false;
}

/* What zebra has and what the kernel has go by these devices and no other. */
static bool goes_by(devices_t by)
{
	const struct route_entry *re = entry();
	devices_t active = re ? active_devices(&re->nhe->nhg) : 0;
	bool installed = re && CHECK_FLAG(re->status, ROUTE_ENTRY_INSTALLED);

	if (re && active == by && kernel_goes_by() == by && installed == !!by)
		return true;
	printf("  to go by 0x%x, active 0x%x, %sinstalled, in the kernel by 0x%x\n", by, active,
	       installed ? "" : "not ", kernel_goes_by());
	return false;
}

/* What brings a next hop back. */
enum comes { ONE_MORE_ADDRESS, ON_LINK_ROUTE, LINK, COMES };
static const char *const comes_names[COMES] = { "an address", "a route on link", "the link" };

static void something_comes(enum comes what)
{
	struct nexthop on_link = { .type = NEXTHOP_TYPE_IFINDEX, .ifindex = IFINDEX(A) };
	struct prefix subnet;

	switch (what) {
	case ONE_MORE_ADDRESS:
		address(A, more_addresses[V6], true);
		break;
	case ON_LINK_ROUTE:
		assert(str2prefix(V6 ? "2001:db8:d::/64" : "198.18.0.0/24", &subnet));
		connected_kernel_route_comes(VRF_DEFAULT, RT_TABLE_MAIN, &subnet, &on_link);
		break;
	case LINK:
		link_changes(A, false);
		assert(rest());
		link_changes(A, true);
		break;
	case COMES:
		break;
	}
	assert(rest());
}

static void nothing_came(enum comes what)
{
	if (what == ONE_MORE_ADDRESS)
		address(A, more_addresses[V6], false);
	assert(rest());
}

static bool denied_stays_denied(enum comes what, devices_t by)
{
	bool good;

	denied = DEVICE_BIT(A);
	daemon_sends(by, 0);
	assert(rest() && goes_by(by & ~denied));
	something_comes(what);
	good = goes_by(by & ~denied);
	/* and it is the map alone that holds it */
	denied = 0;
	rib_update(RIB_UPDATE_RMAP_CHANGE, ZEBRA_ROUTE_BGP);
	assert(rest());
	good = good && goes_by(by);
	nothing_came(what);
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* the route comes while the link is down, and has next hops there and elsewhere */
static bool sent_while_down(devices_t denies)
{
	bool good;

	denied = denies;
	link_changes(A, false);
	daemon_sends(BOTH, 0);
	assert(rest());
	good = goes_by(DEVICE_BIT(B));
	link_changes(A, true);
	good = rest() && good && goes_by(BOTH & ~denies);
	denied = 0;
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* the map changes its mind on a next hop whose link is down */
static bool denied_while_down(void)
{
	bool good;

	daemon_sends(BOTH, 0);
	assert(rest() && goes_by(BOTH));
	link_changes(A, false);
	assert(rest());
	denied = DEVICE_BIT(A);
	rib_update(RIB_UPDATE_RMAP_CHANGE, ZEBRA_ROUTE_BGP);
	assert(rest());
	link_changes(A, true);
	good = rest() && goes_by(DEVICE_BIT(B));
	denied = 0;
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/*
 * The kernel had the route by the other device alone. That goes, and the one of
 * the next hop that is denied is there, without a carrier.
 */
static bool denied_without_a_carrier(void)
{
	bool good;

	denied = DEVICE_BIT(A);
	daemon_sends(BOTH, 0);
	assert(rest() && goes_by(DEVICE_BIT(B)));
	SET_FLAG(devices[A]->status, ZEBRA_INTERFACE_LINKDETECTION);
	UNSET_FLAG(devices[A]->flags, IFF_RUNNING | IFF_LOWER_UP);
	if_down(devices[A]);
	assert(rest());
	link_changes(B, false);
	good = rest() && !CHECK_FLAG(entry()->status, ROUTE_ENTRY_INSTALLED);
	link_changes(B, true);
	good = rest() && good && goes_by(DEVICE_BIT(B));
	link_changes(A, true);
	UNSET_FLAG(devices[A]->status, ZEBRA_INTERFACE_LINKDETECTION);
	good = rest() && good && goes_by(DEVICE_BIT(B));
	denied = 0;
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* The daemon sends the route again while the link of a next hop is down. */
static bool sent_again_while_down(void)
{
	bool good;

	daemon_sends(BOTH, 0);
	assert(rest() && goes_by(BOTH));
	link_changes(A, false);
	assert(rest());
	daemon_sends(BOTH, 0);
	good = rest() && goes_by(DEVICE_BIT(B));
	link_changes(A, true);
	good = rest() && good && goes_by(BOTH);
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* It sends the route again without the next hop whose link is down. */
static bool taken_back_while_down(void)
{
	bool good;

	daemon_sends(BOTH, 0);
	assert(rest() && goes_by(BOTH));
	link_changes(A, false);
	assert(rest());
	daemon_sends(DEVICE_BIT(B), 0);
	good = rest() && goes_by(DEVICE_BIT(B));
	link_changes(A, true);
	good = rest() && good && goes_by(DEVICE_BIT(B));
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* It sends the route again without the next hop that the map denied, the map then permits it. */
static bool taken_back_while_denied(void)
{
	bool good;

	denied = DEVICE_BIT(A);
	daemon_sends(BOTH, 0);
	assert(rest() && goes_by(DEVICE_BIT(B)));
	daemon_sends(DEVICE_BIT(B), 0);
	good = rest() && goes_by(DEVICE_BIT(B));
	denied = 0;
	rib_update(RIB_UPDATE_RMAP_CHANGE, ZEBRA_ROUTE_BGP);
	good = rest() && good && goes_by(DEVICE_BIT(B));
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/*
 * The route is for a subnet that is connected, by a gateway in it. The other
 * device that comes does not make it a way to its own gateway.
 */
static bool own_subnet_waits_for_nothing(void)
{
	bool good;

	assert(str2prefix(subnets[V6], &subject));
	daemon_sends(DEVICE_BIT(A), 0);
	assert(rest() && decisions);
	link_changes(B, false);
	assert(rest());
	decisions = 0;
	link_changes(B, true);
	good = rest() && !decisions;
	if (!good)
		printf("  decided %u times\n", decisions);
	rib_delete(afi, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_BGP, 0, 0, &subject, NULL, NULL, 0,
		   RT_TABLE_MAIN, 0, 0, false);
	assert(rest());
	assert(str2prefix(subjects[V6], &subject));
	return good;
}

/* Where a gateway of the own subnet of its route, that of the first device, is found. */
enum own_gateway { ON_LINK, IN_A_WIDER_SUBNET, IN_ONE_ADDED, NOWHERE, OWN_GATEWAYS };
static const char *const own_gateways[OWN_GATEWAYS] = {
	"on link over a device that comes",
	"in a wider subnet of a device that comes",
	"in a wider subnet that is added to its own device",
	"nowhere else",
};

static void wider_subnet(enum device device, bool comes)
{
	struct ipaddr addr;

	assert(str2ipaddr(V6 ? "2001:db8::1" : "192.0.0.1", &addr) == 0);
	if (V6 && comes)
		connected_add_ipv6(devices[device], 0, &addr.ipaddr_v6, NULL, 32, NULL, 0);
	else if (V6)
		connected_delete_ipv6(devices[device], &addr.ipaddr_v6, NULL, 32);
	else if (comes)
		connected_add_ipv4(devices[device], 0, &addr.ipaddr_v4, 16, NULL, NULL, 0);
	else
		connected_delete_ipv4(devices[device], 0, &addr.ipaddr_v4, 16, NULL);
}

/*
 * The route is for a subnet that is connected, by a gateway in it that zebra
 * finds no way to but by that subnet. Then a way comes, and after it the subnet
 * goes: the route takes its place.
 */
static bool own_subnet_goes(enum own_gateway where)
{
	enum device over = where == IN_ONE_ADDED ? A : B;
	struct nexthop_group nhg = {};
	struct route_entry *re;
	struct nexthop *nexthop;
	bool good;

	assert(str2prefix(subnets[V6], &subject));
	if (over == B)
		link_changes(B, false);
	assert(rest());

	nexthop = gateway_on(A);
	nexthop->type = V6 ? NEXTHOP_TYPE_IPV6_IFINDEX : NEXTHOP_TYPE_IPV4_IFINDEX;
	nexthop->ifindex = IFINDEX(over);
	if (where == ON_LINK)
		SET_FLAG(nexthop->flags, NEXTHOP_FLAG_ONLINK);
	nexthop_group_add_sorted(&nhg, nexthop);
	re = zebra_rib_route_entry_new(VRF_DEFAULT, ZEBRA_ROUTE_BGP, 0, 0, 0, RT_TABLE_MAIN, 0, 0,
				       20, 0);
	rib_add_multipath(afi, SAFI_UNICAST, &subject, NULL, re, &nhg, false, false);
	nexthops_free(nhg.nexthop);
	assert(rest());

	if (where == IN_A_WIDER_SUBNET || where == IN_ONE_ADDED)
		wider_subnet(over, true);
	if (over == B)
		link_changes(B, true);
	assert(rest());
	address(A, addresses[V6][A], false);
	good = rest() && goes_by(where == NOWHERE ? 0 : DEVICE_BIT(over));

	address(A, addresses[V6][A], true);
	if (where == IN_A_WIDER_SUBNET || where == IN_ONE_ADDED)
		wider_subnet(over, false);
	rib_delete(afi, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_BGP, 0, 0, &subject, NULL, NULL, 0,
		   RT_TABLE_MAIN, 0, 0, false);
	assert(rest());
	kernel.route.there = false;
	assert(str2prefix(subjects[V6], &subject));
	return good;
}

/* It sends the route again after the map changed, zebra has not looked at the old one since. */
/* what the kernel holds protodown, it can say all the same that it is up */
static devices_t held_down;

/* The kernel says something of a device. */
static void kernel_says(enum dplane_op_e op, const char *name, ifindex_t ifindex,
			enum zebra_iftype type, vrf_id_t vrf_id, uint64_t flags)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	uint8_t mac[ETH_ALEN] = { 0x02, 0, 0, 0, ifindex >> 8, ifindex };

	dplane_ctx_set_op(ctx, op);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, name);
	dplane_ctx_set_ifindex(ctx, ifindex);
	dplane_ctx_set_ifp_vrf_id(ctx, vrf_id);
	if (type == ZEBRA_IF_VRF)
		dplane_ctx_set_ifp_table_id(ctx, vrf_id);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_hw_addr(ctx, ETH_ALEN, mac);
	dplane_ctx_set_ifp_flags(ctx, flags);
	dplane_ctx_set_ifp_zif_type(ctx, type);
	if (type == ZEBRA_IF_VXLAN) {
		struct zebra_l2info_vxlan single = {
			.vni_info.iftype = ZEBRA_VXLAN_IF_SVD,
		};

		dplane_ctx_set_ifp_vxlan_info(ctx, &single);
	}
	dplane_ctx_set_ifp_zif_slave_type(ctx, vrf_id != VRF_DEFAULT && type != ZEBRA_IF_VRF
						       ? ZEBRA_IF_SLAVE_VRF
						       : ZEBRA_IF_SLAVE_NONE);
	dplane_ctx_set_ifp_protodown_set(ctx, true);
	dplane_ctx_set_ifp_protodown(ctx, ifindex == IFINDEX(B) &&
						  CHECK_FLAG(held_down, DEVICE_BIT(B)));
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

static const char *const device_names[DEVICES] = { "a", "b" };

static void device_says(enum device device, vrf_id_t vrf_id, bool up)
{
	if (up)
		UNSET_FLAG(kernel.route.dead, DEVICE_BIT(device));
	else
		kernel_loses(device);
	kernel_says(DPLANE_OP_INTF_INSTALL, device_names[device], IFINDEX(device), ZEBRA_IF_DUMMY,
		    vrf_id, up ? DEVICE_UP : 0);
	devices[device] = if_lookup_by_index(IFINDEX(device), vrf_id);
	assert(devices[device]);
}

static void device_goes(enum device device)
{
	kernel_loses(device);
	kernel_says(DPLANE_OP_INTF_DELETE, device_names[device], IFINDEX(device), ZEBRA_IF_DUMMY,
		    VRF_DEFAULT, 0);
	devices[device] = NULL;
}

/* A daemon sends the route once, over B and by a gateway that is on link there. */
static void daemon_sends_on_link(void)
{
	struct nexthop_group nhg = {};
	struct nexthop *nexthop = gateway_on(B);
	struct route_entry *re;

	SET_FLAG(nexthop->flags, NEXTHOP_FLAG_ONLINK);
	nexthop_group_add_sorted(&nhg, nexthop);
	re = zebra_rib_route_entry_new(subject_vrf, ZEBRA_ROUTE_BGP, 0, 0, 0, SUBJECT_TABLE, 0, 0,
				       20, 0);
	rib_add_multipath(afi, SAFI_UNICAST, &subject, NULL, re, &nhg, false, false);
	nexthops_free(nhg.nexthop);
	assert(rest());
}

/* How a new device comes, and what happens then */
enum arrives { UP_ALONE, UP_THEN_A_LINK, UP_THEN_ADDRESS, DOWN_THEN_UP, ARRIVES };
static const char *const arrives_names[ARRIVES] = {
	"up already",
	"up already, then another link flaps",
	"up already, then it gets an address",
	"down, then its link comes",
};

static void device_arrives(enum arrives how)
{
	device_says(B, VRF_DEFAULT, how != DOWN_THEN_UP);
	assert(rest());
	switch (how) {
	case UP_THEN_A_LINK:
		link_changes(A, false);
		assert(rest());
		link_changes(A, true);
		break;
	case UP_THEN_ADDRESS:
		address(B, addresses[V6][B], true);
		break;
	case DOWN_THEN_UP:
		device_says(B, VRF_DEFAULT, true);
		break;
	case UP_ALONE:
	case ARRIVES:
		break;
	}
	assert(rest());
}

/* the addresses of B in both families, a case begins without them and ends with them */
static void device_addressed(bool comes)
{
	afi_t family = afi;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++)
		address(B, addresses[V6][B], comes);
	afi = family;
	assert(rest());
}

/*
 * The device is gone and another one has its index and its name. configured:
 * zebra keeps the interface for its configuration, and the route was there in
 * front of that. Otherwise it is sent while there is no device.
 */
static bool device_is_new(enum arrives how, bool configured)
{
	bool good;

	device_addressed(false);
	devices[B]->configured = configured;
	if (configured) {
		daemon_sends_on_link();
		assert(goes_by(DEVICE_BIT(B)));
	}
	device_goes(B);
	assert(rest());
	if (!configured)
		daemon_sends_on_link();
	assert(goes_by(0));
	device_arrives(how);
	good = goes_by(DEVICE_BIT(B));

	route_goes(ZEBRA_ROUTE_BGP);
	devices[B]->configured = false;
	if (how == UP_THEN_ADDRESS)
		address(B, addresses[V6][B], false);
	device_addressed(true);
	return good;
}

/*
 * The device comes up in the default VRF and moves to that of the route then:
 * its link brings back the next hops of its own VRF only. kernels: the device
 * goes down and comes up in the new VRF, as the kernel does with it, else it is
 * up all the time.
 */
static bool device_moves(bool by_group, bool kernels)
{
	bool good;

	device_addressed(false);
	subject_vrf = RED;
	if (by_group) {
		daemon_has_group(DEVICE_BIT(B));
		daemon_sends(DEVICE_BIT(B), GROUP_ID);
	} else
		daemon_sends_on_link();
	assert(rest() && goes_by(DEVICE_BIT(B)));
	device_says(B, VRF_DEFAULT, false);
	assert(rest() && goes_by(0));
	device_says(B, VRF_DEFAULT, true);
	assert(rest());
	device_says(B, RED, true);
	if (kernels) {
		device_says(B, RED, false);
		device_says(B, RED, true);
	}
	good = rest() && goes_by(DEVICE_BIT(B));

	route_goes(ZEBRA_ROUTE_BGP);
	if (by_group)
		zebra_nhg_proto_del(GROUP_ID, ZEBRA_ROUTE_BGP);
	subject_vrf = VRF_DEFAULT;
	device_says(B, VRF_DEFAULT, true);
	device_addressed(true);
	return good;
}

/*
 * The kernel says that the device is up and that it is held protodown. There is
 * no way over it before that ends, whatever else comes. is_new: this is its first
 * message, else it is there without a carrier and gets one, and an address.
 */
static bool device_is_held(bool is_new)
{
	bool good;

	device_addressed(false);
	SET_FLAG(held_down, DEVICE_BIT(B));
	if (is_new)
		device_goes(B);
	else
		device_says(B, VRF_DEFAULT, false);
	assert(rest());
	daemon_sends_on_link();
	assert(goes_by(0));
	device_says(B, VRF_DEFAULT, true);
	good = rest() && goes_by(0);
	if (!is_new) {
		device_addressed(true);
		good = goes_by(0) && good;
	}
	UNSET_FLAG(held_down, DEVICE_BIT(B));
	device_says(B, VRF_DEFAULT, true);
	good = rest() && goes_by(DEVICE_BIT(B)) && good;

	route_goes(ZEBRA_ROUTE_BGP);
	if (is_new)
		device_addressed(true);
	return good;
}

/*
 * The message that the device is in the VRF of the route now says as well that it
 * is down, those in between are lost.
 */
static bool device_moves_down(void)
{
	bool good;

	device_addressed(false);
	subject_vrf = RED;
	daemon_sends_on_link();
	assert(goes_by(DEVICE_BIT(B)));
	device_says(B, VRF_DEFAULT, false);
	assert(rest());
	device_says(B, VRF_DEFAULT, true);
	assert(rest() && goes_by(0));
	device_says(B, RED, false);
	good = rest() && goes_by(0);
	device_says(B, RED, true);
	good = rest() && goes_by(DEVICE_BIT(B)) && good;

	route_goes(ZEBRA_ROUTE_BGP);
	subject_vrf = VRF_DEFAULT;
	device_says(B, VRF_DEFAULT, true);
	device_addressed(true);
	return good;
}

/*
 * Many devices are new and up, as when zebra reads what is there: the routes
 * are walked for all of them at once, and none is decided that waits for
 * another device.
 */
#define MANY 4000
static bool many_devices_are_new(void)
{
	unsigned int i;
	char name[16];
	bool good;

	device_addressed(false);
	device_goes(B);
	assert(rest());
	daemon_sends_on_link();
	decisions = walks = 0;
	for (i = 0; i < MANY; i++) {
		snprintfrr(name, sizeof(name), "many%u", i);
		kernel_says(DPLANE_OP_INTF_INSTALL, name, 1000 + i, ZEBRA_IF_DUMMY, VRF_DEFAULT,
			    DEVICE_UP);
	}
	assert(rest());
	good = walks == 1 && !decisions;
	if (!good)
		printf("  %u walks, decided %u times\n", walks, decisions);
	for (i = 0; i < MANY; i++) {
		snprintfrr(name, sizeof(name), "many%u", i);
		kernel_says(DPLANE_OP_INTF_DELETE, name, 1000 + i, ZEBRA_IF_DUMMY, VRF_DEFAULT, 0);
	}
	assert(rest());
	route_goes(ZEBRA_ROUTE_BGP);
	device_says(B, VRF_DEFAULT, true);
	device_addressed(true);
	return good;
}

static bool sent_again_when_denied(void)
{
	bool good;

	daemon_sends(BOTH, 0);
	assert(rest() && goes_by(BOTH));
	denied = DEVICE_BIT(A);
	daemon_sends(BOTH, 0);
	good = rest() && goes_by(DEVICE_BIT(B));
	denied = 0;
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* The same while the link of that next hop is down. */
static bool denied_and_sent_again_while_down(void)
{
	bool good;

	daemon_sends(BOTH, 0);
	assert(rest() && goes_by(BOTH));
	link_changes(A, false);
	assert(rest());
	denied = DEVICE_BIT(A);
	daemon_sends(BOTH, 0);
	good = rest() && goes_by(DEVICE_BIT(B));
	link_changes(A, true);
	good = rest() && good && goes_by(DEVICE_BIT(B));
	denied = 0;
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

static bool comes_back_with_the_link(devices_t by)
{
	bool good;

	daemon_sends(by, 0);
	assert(rest() && goes_by(by));
	link_changes(A, false);
	assert(rest());
	good = kernel_goes_by() == (by & ~DEVICE_BIT(A));
	link_changes(A, true);
	good = rest() && good && goes_by(by);
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* Another program's objects: the kernel drops them with the link, zebra puts them back. */
static bool objects_of_others(void)
{
	struct nh_grp group[DEVICES] = { { .id = 5000 + A }, { .id = 5000 + B } };
	enum device device;
	bool good;

	for (device = 0; device < DEVICES; device++) {
		object_set(group[device].id, DEVICE_BIT(device), NULL, 0);
		zebra_nhg_kernel_find(group[device].id, gateway_on(device), NULL, 0, VRF_DEFAULT,
				      afi, ZEBRA_ROUTE_KERNEL, true, NULL);
	}
	object_set(6000, BOTH, group, DEVICES);
	zebra_nhg_kernel_find(6000, NULL, group, DEVICES, VRF_DEFAULT, afi, ZEBRA_ROUTE_KERNEL,
			      true, NULL);
	assert(rest());
	link_changes(A, false);
	good = rest() && object_by(6000) == DEVICE_BIT(B);
	link_changes(A, true);
	good = rest() && good && object_by(6000) == BOTH && object_by(group[A].id) == DEVICE_BIT(A);
	if (!good)
		printf("  the group by 0x%x, its member by 0x%x\n", object_by(6000),
		       object_by(group[A].id));
	zebra_nhg_kernel_del(6000, VRF_DEFAULT);
	for (device = 0; device < DEVICES; device++)
		zebra_nhg_kernel_del(group[device].id, VRF_DEFAULT);
	assert(rest());
	return good;
}

/* What happens to a route of the kernel's own before zebra looks at it. */
enum kernel_event {
	A_ADDRESS, /* goes or comes back, so do the next two */
	B_ADDRESS,
	A_LINK,
	GIVEN_AGAIN,
	ZEBRA_LOOKS,
	KERNEL_EVENTS,
};
#define KERNEL_EVENTS_IN_A_ROW 6

static void kernel_gives(devices_t by)
{
	struct nexthop_group nhg = {};
	struct route_entry *re;
	enum device device;
	struct nexthop *nh;

	re = zebra_rib_route_entry_new(VRF_DEFAULT, ZEBRA_ROUTE_KERNEL, 0, 0, 0, RT_TABLE_MAIN, 0,
				       0, 0, 0);
	for (device = 0; device < DEVICES; device++) {
		if (!CHECK_FLAG(by, DEVICE_BIT(device)))
			continue;
		nh = nexthop_from_ifindex(IFINDEX(device), VRF_DEFAULT);
		nexthop_group_add_sorted(&nhg, nh);
	}
	rib_add_multipath(afi, SAFI_UNICAST, &subject, NULL, re, &nhg, false, false);
	nexthops_free(nhg.nexthop);
}

/*
 * The kernel's side of it (net/ipv4/fib_frontend.c, fib_semantics.c): a next
 * hop dies with the last address and with the link, lives with an address and
 * with the link, and the route goes when none is alive.
 */
static bool own_route_after(devices_t by, const enum kernel_event *row)
{
	bool address_there[DEVICES] = { true, true }, up = true, there = true, good;
	devices_t dead = 0;
	size_t i;

	kernel_gives(by);
	assert(rest() && entry());
	for (i = 0; i < KERNEL_EVENTS_IN_A_ROW; i++) {
		enum device device = row[i] == B_ADDRESS ? B : A;

		switch (row[i]) {
		case A_ADDRESS:
		case B_ADDRESS:
			address_there[device] = !address_there[device];
			if (device == B || up)
				COND_FLAG(dead, DEVICE_BIT(device), !address_there[device]);
			there = there && (by & ~dead);
			address(device, addresses[V6][device], address_there[device]);
			break;
		case A_LINK:
			up = !up;
			COND_FLAG(dead, DEVICE_BIT(A), !up);
			there = there && (by & ~dead);
			link_changes(A, up);
			break;
		case GIVEN_AGAIN:
			if (there || !up)
				break;
			there = true;
			dead = 0;
			kernel_gives(by);
			break;
		case ZEBRA_LOOKS:
			assert(rest());
			break;
		case KERNEL_EVENTS:
			break;
		}
	}
	good = rest() && !entry() == !there;

	if (!up)
		link_changes(A, true);
	for (i = 0; i < DEVICES; i++)
		if (!address_there[i])
			address(i, addresses[V6][i], true);
	assert(rest());
	if (entry())
		route_goes(ZEBRA_ROUTE_KERNEL);
	return good;
}

static void addresses_are_configured(bool configured)
{
	struct connected *ifc;
	enum device device;

	for (device = 0; device < DEVICES; device++)
		frr_each (if_connected, devices[device]->connected, ifc)
			COND_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED, configured);
}

static bool own_routes(devices_t by)
{
	static const char *const names[KERNEL_EVENTS] = { "address of a", "address of b",
							  "link of a", "given again",
							  "zebra looks" };
	enum kernel_event row[KERNEL_EVENTS_IN_A_ROW] = {};
	unsigned int bad = 0;
	size_t i;

	do {
		if (!own_route_after(by, row) && !bad++) {
			printf("  not so after:");
			for (i = 0; i < array_size(row); i++)
				printf(" %s,", names[row[i]]);
			printf("\n");
		}
		for (i = 0; i < array_size(row); i++) {
			row[i] = (row[i] + 1) % KERNEL_EVENTS;
			if (row[i])
				break;
		}
	} while (i < array_size(row));
	if (bad)
		printf("  %u rows\n", bad);
	return !bad;
}

/*
 * The kernel took the route by the daemon's group and lost it with the link of
 * the group's only member. The daemon gives the group a member elsewhere
 * before zebra hears that the route was taken.
 */
static bool group_replaced_before_the_answer(void)
{
	bool good;

	daemon_has_group(DEVICE_BIT(A));
	assert(rest());
	daemon_sends(0, GROUP_ID);
	settle();
	assert(kernel.end - kernel.first == 1);
	kernel_takes();
	assert(kernel_goes_by() == DEVICE_BIT(A));
	link_changes(A, false);
	daemon_has_group(DEVICE_BIT(B));
	good = rest() && goes_by(DEVICE_BIT(B));
	link_changes(A, true);
	good = rest() && good && goes_by(DEVICE_BIT(B));
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* the kernel refused the route, and takes the group with its new content */
static bool group_replaced_after_a_refusal(void)
{
	bool good;

	daemon_has_group(DEVICE_BIT(A));
	assert(rest());
	kernel.refuses_route = true;
	daemon_sends(0, GROUP_ID);
	assert(rest() && !kernel_goes_by());
	kernel.refuses_route = false;
	daemon_has_group(DEVICE_BIT(B));
	good = rest() && goes_by(DEVICE_BIT(B));
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* the group gets a member more while the kernel has the route by the old one */
static bool group_replaced_and_a_member_lost(void)
{
	bool good;

	daemon_has_group(DEVICE_BIT(B));
	daemon_sends(0, GROUP_ID);
	assert(rest() && goes_by(DEVICE_BIT(B)));
	kernel.route.requests = 0;
	daemon_has_group(BOTH);
	link_changes(A, false);
	good = rest() && goes_by(DEVICE_BIT(B)) && !kernel.route.requests;
	link_changes(A, true);
	good = rest() && good && goes_by(BOTH);
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* A client that tracks the subject, and how often zebra answered it */
static struct zserv tracker = { .proto = ZEBRA_ROUTE_BGP };
static unsigned int answers;
static struct zapi_nht_answer last_answer;
/* the devices that the answer goes over, 0: there is no route */
static devices_t answer_by;
/* never set back */
static unsigned long answers_ever;

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	struct zapi_route route;
	struct prefix match;

	if (client == &tracker) {
		answers++;
		answers_ever++;
		stream_set_getp(msg, ZEBRA_HEADER_SIZE);
		assert(zapi_nexthop_update_decode(msg, &match, &route, &last_answer));
		answer_by = 0;
		for (unsigned int i = 0; i < route.nexthop_num; i++)
			SET_FLAG(answer_by, DEVICE_BIT(route.nexthops[i].ifindex - IFINDEX(0)));
	}
	stream_free(msg);
	return 0;
}

static struct rnh *tracked(void)
{
	return zebra_lookup_rnh(&subject, subject_vrf, SAFI_UNICAST, &tracker, false, false);
}

static void tracking_starts(void)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(subject_vrf);
	struct prefix all = { .family = V6 ? AF_INET6 : AF_INET };
	struct route_node *top;

	/* the VRF was enabled before zebra had its callbacks */
	if (!zvrf->rnh_table[afi])
		zvrf->rnh_table[afi] = route_table_init();
	/* who has no route waits at the default prefix, which each VRF has */
	top = srcdest_rnode_get(zvrf->table[afi][SAFI_UNICAST], &all, NULL);
	if (!top->info)
		zebra_rib_create_dest(top);
	assert(zebra_add_rnh(&subject, subject_vrf, SAFI_UNICAST, &tracker, false, false));
	zebra_evaluate_rnh(zvrf, afi, 1, &subject, SAFI_UNICAST);
	answers = 0;
}

/* the subject is answered by these devices */
static bool answered_by(devices_t by, const char *when)
{
	const struct route_entry *state = tracked()->state;
	devices_t active = state ? active_devices(&state->nhe->nhg) : 0;

	if (active == by)
		return true;
	printf("  %s: to be answered by 0x%x, is by 0x%x\n", when, by, active);
	return false;
}

/*
 * The route stays on the daemon's group while its members change. Who tracks
 * the subject hears of them when the kernel has them, not before.
 */
static bool tracked_over_a_group(void)
{
	bool good;

	daemon_has_group(DEVICE_BIT(A));
	daemon_sends(0, GROUP_ID);
	assert(rest() && goes_by(DEVICE_BIT(A)));
	tracking_starts();
	good = answered_by(DEVICE_BIT(A), "at the start");
	daemon_has_group(DEVICE_BIT(B));
	settle();
	good = answered_by(DEVICE_BIT(A), "before the kernel has them") && !answers && good;
	good = rest() && good && goes_by(DEVICE_BIT(B)) &&
	       answered_by(DEVICE_BIT(B), "with the kernel's word") && answers == 1;
	/* the same once more is no news */
	daemon_has_group(DEVICE_BIT(B));
	good = rest() && good && answers == 1;
	zebra_remove_rnh_client(tracked(), &tracker);
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* The kernel refuses the members: it goes by the ones it has, and they are the answer. */
static bool tracked_over_a_refused_group(void)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(subject_vrf);
	uint32_t change;
	bool good;

	daemon_has_group(DEVICE_BIT(A));
	daemon_sends(0, GROUP_ID);
	assert(rest() && goes_by(DEVICE_BIT(A)));
	tracking_starts();
	change = tracked()->change;
	kernel.refuses_group = true;
	daemon_has_group(DEVICE_BIT(B));
	good = rest() && kernel_goes_by() == DEVICE_BIT(A) &&
	       answered_by(DEVICE_BIT(A), "refused") && !answers;
	/* also for somebody who asks only now */
	zebra_evaluate_rnh(zvrf, afi, 1, &subject, SAFI_UNICAST);
	good = answered_by(DEVICE_BIT(A), "asked again") && answers == 1 &&
	       tracked()->change == change && good;
	kernel.refuses_group = false;
	daemon_has_group(BOTH);
	good = rest() && good && goes_by(BOTH) && answered_by(BOTH, "taken") && answers == 2 &&
	       tracked()->change != change;
	zebra_remove_rnh_client(tracked(), &tracker);
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* A client that asks while the kernel has the old members and is to take others */
static bool tracked_from_an_exchange_on(void)
{
	bool good;

	daemon_has_group(BOTH);
	daemon_sends(0, GROUP_ID);
	assert(rest() && goes_by(BOTH));
	daemon_has_group(DEVICE_BIT(A));
	settle();
	tracking_starts();
	good = answered_by(BOTH, "asked on the way");
	zebra_evaluate_rnh(zebra_vrf_lookup_by_id(subject_vrf), afi, 1, &subject, SAFI_UNICAST);
	good = answered_by(BOTH, "asked again on the way") && good;
	good = rest() && good && answered_by(DEVICE_BIT(A), "taken");
	zebra_remove_rnh_client(tracked(), &tracker);
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/*
 * The kernel refuses the route that is to take the place of the one it has. It
 * goes on by that one, and so does the answer. Who asks only then is told that
 * there is no route: zebra has none that it could say.
 */
static bool tracked_over_a_refused_route(void)
{
	uint32_t keep = zrouter.nhg_keep;
	bool good;

	/* zebra has no use for the object of the first route, and leaves it there */
	zrouter.nhg_keep = ZEBRA_DEFAULT_NHG_KEEP_TIMER;
	zrouter.zav.v6_rr_semantics = true;
	daemon_sends(DEVICE_BIT(A), 0);
	assert(rest() && goes_by(DEVICE_BIT(A)));
	tracking_starts();
	kernel.refuses_route = true;
	daemon_sends(DEVICE_BIT(B), 0);
	good = rest() && kernel_goes_by() == DEVICE_BIT(A) &&
	       answered_by(DEVICE_BIT(A), "refused") && !answers;
	zebra_evaluate_rnh(zebra_vrf_lookup_by_id(subject_vrf), afi, 1, &subject, SAFI_UNICAST);
	good = answered_by(DEVICE_BIT(A), "asked again") && answers == 1 && good;
	zebra_remove_rnh_client(tracked(), &tracker);
	tracking_starts();
	good = answered_by(0, "asked for the first time") && good;
	kernel.refuses_route = false;
	daemon_sends(DEVICE_BIT(B), 0);
	good = rest() && good && goes_by(DEVICE_BIT(B)) && answered_by(DEVICE_BIT(B), "taken");
	zebra_remove_rnh_client(tracked(), &tracker);
	/* no object is left for the cases behind this one, each goes with its route */
	zrouter.nhg_keep = keep;
	daemon_sends(DEVICE_BIT(A), 0);
	assert(rest());
	route_goes(ZEBRA_ROUTE_BGP);
	zrouter.zav.v6_rr_semantics = false;
	return good;
}

/* the pseudowires that hear of their next hop */
static unsigned int pseudowires_told;

void __wrap_zebra_pw_update(struct zebra_pw *pw)
{
	pseudowires_told++;
}

/* Two pseudowires ask about the subject, the second one while its route was refused */
static bool pseudowire_asks_behind_a_refusal(void)
{
	struct zebra_pw first = { .af = V6 ? AF_INET6 : AF_INET }, second;
	uint32_t keep = zrouter.nhg_keep;
	bool exists, good;

	zrouter.nhg_keep = ZEBRA_DEFAULT_NHG_KEEP_TIMER;
	zrouter.zav.v6_rr_semantics = true;
	if (V6)
		first.nexthop.ipv6 = subject.u.prefix6;
	else
		first.nexthop.ipv4 = subject.u.prefix4;
	second = first;
	daemon_sends(DEVICE_BIT(A), 0);
	assert(rest());
	tracking_starts();
	zebra_register_rnh_pseudowire(subject_vrf, &first, &exists);
	kernel.refuses_route = true;
	daemon_sends(DEVICE_BIT(B), 0);
	assert(rest());
	kernel.refuses_route = false;
	pseudowires_told = 0;
	zebra_register_rnh_pseudowire(subject_vrf, &second, &exists);
	good = exists || pseudowires_told;
	zebra_deregister_rnh_pseudowire(subject_vrf, &first);
	zebra_deregister_rnh_pseudowire(subject_vrf, &second);
	zebra_remove_rnh_client(tracked(), &tracker);
	zrouter.nhg_keep = keep;
	daemon_sends(DEVICE_BIT(A), 0);
	assert(rest());
	route_goes(ZEBRA_ROUTE_BGP);
	zrouter.zav.v6_rr_semantics = false;
	return good;
}

/* The kernel drops the route that it kept with the object that zebra takes back */
static bool tracked_until_the_kept_route_goes(void)
{
	bool good;

	zrouter.zav.v6_rr_semantics = true;
	daemon_sends(DEVICE_BIT(A), 0);
	assert(rest() && goes_by(DEVICE_BIT(A)));
	tracking_starts();
	kernel.refuses_route = true;
	daemon_sends(DEVICE_BIT(B), 0);
	good = rest() && rest() && answered_by(0, "without the object") && answers == 1;
	kernel.refuses_route = false;
	zebra_remove_rnh_client(tracked(), &tracker);
	route_goes(ZEBRA_ROUTE_BGP);
	zrouter.zav.v6_rr_semantics = false;
	return good;
}

/* the daemon's route with a word on whether it may lead to a gateway */
/* the kernel's object of the daemon's group by A, 0: the group has none */
static uint32_t member_by_a(void)
{
	const struct object *group = object_find(GROUP_ID);

	return group && CHECK_FLAG(group->by, DEVICE_BIT(A)) ? group->member[A] : 0;
}

/* Somebody gives it its own next hop: the groups that it is in have it as before */
static void member_replaced(void)
{
	zebra_nhg_kernel_find(member_by_a(), gateway_on(A), NULL, 0, VRF_DEFAULT, afi,
			      ZEBRA_ROUTE_KERNEL, false, NULL);
}

/* The kernel says it of the member first, then of the group that is without it */
static void member_deleted(void)
{
	uint32_t id = member_by_a();
	const struct object *group;
	struct nh_grp left[DEVICES] = {};
	uint8_t count = 0;

	object_deleted(id);
	zebra_nhg_kernel_del(id, VRF_DEFAULT);
	group = object_find(GROUP_ID);
	if (!group) {
		zebra_nhg_kernel_del(GROUP_ID, VRF_DEFAULT);
		return;
	}
	for (enum device device = 0; device < DEVICES; device++)
		if (CHECK_FLAG(group->by, DEVICE_BIT(device)))
			left[count++].id = group->member[device];
	zebra_nhg_kernel_find(GROUP_ID, NULL, left, count, VRF_DEFAULT, afi, ZEBRA_ROUTE_BGP,
			      false, NULL);
}

/*
 * The kernel took a group, then somebody replaces its member, and zebra hears of that
 * first: it asks for the member again. The group did not lose it.
 */
static bool member_replaced_before_the_answer(void)
{
	bool good;

	daemon_has_group(DEVICE_BIT(B));
	daemon_sends(0, GROUP_ID);
	assert(rest() && goes_by(DEVICE_BIT(B)));
	tracking_starts();
	daemon_has_group(DEVICE_BIT(A));
	settle();
	for (size_t i = kernel.first; i < kernel.end; i++)
		kernel_takes_one(&kernel.request[i]);
	assert(kernel_goes_by() == DEVICE_BIT(A));
	member_replaced();
	settle();
	while (kernel.first != kernel.end && kernel.request[kernel.first].taken) {
		zebra_hears();
		settle();
	}
	good = answered_by(DEVICE_BIT(A), "with the answer") && goes_by(DEVICE_BIT(A)) &&
	       answers == 1;
	good = rest() && good && answered_by(DEVICE_BIT(A), "at rest") && answers == 1;
	zebra_remove_rnh_client(tracked(), &tracker);
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/*
 * The kernel has the daemon's group from before zebra started, and refuses the first
 * one that the daemon has for it then: its member stays as long as it does.
 */
static bool group_from_before_zebra(void)
{
	struct nh_grp group = { .id = 5000 };
	bool good;

	/* one that no case had before */
	group_id = GROUP_ID + 1 + V6;
	object_set(group.id, DEVICE_BIT(A), NULL, 0);
	object_set(group_id, DEVICE_BIT(A), &group, 1);
	zebra_nhg_kernel_find(group.id, gateway_on(A), NULL, 0, VRF_DEFAULT, afi, ZEBRA_ROUTE_NHG,
			      true, NULL);
	zebra_nhg_kernel_find(group_id, NULL, &group, 1, VRF_DEFAULT, afi, ZEBRA_ROUTE_BGP, true,
			      NULL);
	daemon_sends(0, group_id);
	assert(rest() && goes_by(DEVICE_BIT(A)));
	tracking_starts();
	daemon_has_group(DEVICE_BIT(B));
	kernel.refuses_group = true;
	good = rest() && kernel_goes_by() == DEVICE_BIT(A) && zebra_nhg_lookup_id(group.id) &&
	       answered_by(DEVICE_BIT(A), "refused");
	kernel.refuses_group = false;
	if (!good)
		printf("  the kernel goes by 0x%x, the member of before is %s\n", kernel_goes_by(),
		       zebra_nhg_lookup_id(group.id) ? "there" : "gone");
	daemon_has_group(BOTH);
	good = rest() && good && goes_by(BOTH) && answered_by(BOTH, "taken");
	zebra_remove_rnh_client(tracked(), &tracker);
	route_goes(ZEBRA_ROUTE_BGP);
	group_id = GROUP_ID;
	return good;
}

static void daemon_marks(devices_t by, uint32_t session, uint32_t flags)
{
	struct nexthop_group nhg = {};
	struct route_entry *re;

	re = zebra_rib_route_entry_new(subject_vrf, ZEBRA_ROUTE_BGP, 0, flags, 0, SUBJECT_TABLE, 0,
				       0, 20, 0);
	re->session = session;
	gateways_on(&nhg, by);
	rib_add_multipath(afi, SAFI_UNICAST, &subject, NULL, re, &nhg, false, false);
	nexthops_free(nhg.nexthop);
}

static bool told_is(enum zapi_nht_source want, const char *when)
{
	if (last_answer.source == want)
		return true;
	printf("  %s: source is to be %u, is %u\n", when, want, last_answer.source);
	return false;
}

/* The mark of the route that the kernel has goes with each answer, also when it changes alone */
static bool mark_is_told(void)
{
	bool good;

	daemon_marks(DEVICE_BIT(A), 1, ZEBRA_FLAG_GATEWAY_SOURCE);
	assert(rest());
	tracking_starts();
	good = told_is(ZAPI_NHT_SOURCE_YES, "marked");
	daemon_marks(DEVICE_BIT(A), 1, 0);
	good = rest() && good && answers == 1 && told_is(ZAPI_NHT_SOURCE_NO, "not marked");
	daemon_marks(DEVICE_BIT(A), 1, ZEBRA_FLAG_GATEWAY_SOURCE);
	good = rest() && good && answers == 2 && told_is(ZAPI_NHT_SOURCE_YES, "marked again");
	/* the next hops did not change */
	good = good && tracked()->change == last_answer.change;
	route_goes(ZEBRA_ROUTE_BGP);
	good = good && told_is(ZAPI_NHT_SOURCE_NO, "no route");
	/* what the kernel has at zebra's start */
	daemon_marks(DEVICE_BIT(A), RIB_SESSION_KERNEL, 0);
	good = rest() && good && told_is(ZAPI_NHT_SOURCE_UNKNOWN, "read from the kernel");
	zebra_remove_rnh_client(tracked(), &tracker);
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* the entry that the kernel's echo of a route by these devices leaves */
static enum zapi_nht_source mark_behind_an_echo(devices_t by)
{
	enum zapi_nht_source source;

	zrouter.zav.asic_offloaded = true;
	daemon_marks(by, RIB_SESSION_KERNEL, ZEBRA_FLAG_SELFROUTE | ZEBRA_FLAG_OFFLOADED);
	assert(rest() && entry());
	zrouter.zav.asic_offloaded = false;
	source = zebra_rnh_source(node(), entry());
	route_goes(ZEBRA_ROUTE_BGP);
	return source;
}

/*
 * An echo takes the place of an entry. It says nothing of a mark: that is the
 * one of the route that the kernel took last, of whichever route the echo is.
 */
static bool mark_of_an_echo(void)
{
	bool good;

	daemon_marks(DEVICE_BIT(A), 1, ZEBRA_FLAG_GATEWAY_SOURCE);
	assert(rest());
	good = mark_behind_an_echo(DEVICE_BIT(A)) == ZAPI_NHT_SOURCE_YES;
	daemon_marks(DEVICE_BIT(A), 1, 0);
	assert(rest());
	good = mark_behind_an_echo(DEVICE_BIT(A)) == ZAPI_NHT_SOURCE_NO && good;
	daemon_marks(DEVICE_BIT(B), 1, ZEBRA_FLAG_GATEWAY_SOURCE);
	assert(rest());
	return mark_behind_an_echo(DEVICE_BIT(A)) == ZAPI_NHT_SOURCE_YES && good;
}

/* The copy that an imported table makes of a route is no source, in no VRF */
static bool mark_stays_out_of_a_copy(void)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(subject_vrf);
	struct zebra_table_import import = { .safi = SAFI_UNICAST };
	struct route_entry *re;
	bool good = false;

	daemon_marks(DEVICE_BIT(A), 1, ZEBRA_FLAG_GATEWAY_SOURCE);
	assert(rest());
	import.afi = family2afi(node()->p.family);
	import.table_id = entry()->table;
	zebra_table_imports_add(&zvrf->table_imports, &import);
	assert(!zebra_add_import_table_entry(zvrf, SAFI_UNICAST, node(), entry()));
	zebra_table_imports_del(&zvrf->table_imports, &import);
	assert(rest());
	RNODE_FOREACH_RE (node(), re)
		if (re->type == ZEBRA_ROUTE_TABLE)
			good = !CHECK_FLAG(re->flags, ZEBRA_FLAG_GATEWAY_SOURCE);
	RNODE_FOREACH_RE (node(), re)
		if (re->type == ZEBRA_ROUTE_TABLE)
			SET_FLAG(re->status, ROUTE_ENTRY_REMOVED);
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* another entry of the prefix, beside the daemon's */
/* the bridge domain of every device */
static struct zapi_nht_place place_there;

__typeof__(zneigh_place_of) __wrap_zneigh_place_of;

void __wrap_zneigh_place_of(const struct interface *ifp, struct zapi_nht_place *place)
{
	*place = place_there;
}

static void subnet_comes(void)
{
	struct nexthop_group nhg = {};
	struct route_entry *re;

	re = zebra_rib_route_entry_new(subject_vrf, ZEBRA_ROUTE_CONNECT, 0, 0, 0, SUBJECT_TABLE, 0,
				       0, 0, 0);
	nhg.nexthop = nexthop_from_ifindex(IFINDEX(A), VRF_DEFAULT);
	rib_add_multipath(afi, SAFI_UNICAST, &subject, NULL, re, &nhg, false, false);
	nexthops_free(nhg.nexthop);
}

#define PLACES 4
static const int place_routes[] = { ZEBRA_ROUTE_MAX, ZEBRA_ROUTE_BGP, ZEBRA_ROUTE_CONNECT };

/* The subject has the route of n, and its device is in the bridge domain of n */
static void place_is(unsigned int n, unsigned int before)
{
	const int type = place_routes[n / PLACES], was = place_routes[before / PLACES];
	static const enum zapi_nht_place_kind kinds[PLACES] = {
		ZAPI_NHT_PLACE_NONE,
		ZAPI_NHT_PLACE_BD,
		ZAPI_NHT_PLACE_BD,
		ZAPI_NHT_PLACE_UNKNOWN,
	};

	place_there = (struct zapi_nht_place){ .kind = kinds[n % PLACES] };
	if (place_there.kind == ZAPI_NHT_PLACE_BD)
		zapi_evpn_name_l2(&place_there.bd, "dc", "bd100", "RED", 100 + n % PLACES);
	if (type != was && was != ZEBRA_ROUTE_MAX)
		route_goes(was);
	if (type != was && type == ZEBRA_ROUTE_BGP)
		daemon_sends(DEVICE_BIT(A), 0);
	else if (type != was && type == ZEBRA_ROUTE_CONNECT)
		subnet_comes();
	zebra_rib_queue_nht_look();
	assert(rest());
}

/*
 * From each route and each bridge domain to each other: a connected route is told
 * with the bridge domain, once when that changes alone, and never when nothing does.
 */
static bool place_is_told(void)
{
	const unsigned int all = PLACES * array_size(place_routes);
	const struct zapi_nht_place none = {};
	unsigned int at = 0, broken = 0;

	place_there = none;
	tracking_starts();
	for (unsigned int from = 0; from < all; from++) {
		for (unsigned int to = 0; to < all; to++) {
			const bool connected = place_routes[to / PLACES] == ZEBRA_ROUTE_CONNECT;
			struct zapi_nht_answer before;
			bool good;

			place_is(from, at);
			before = last_answer;
			answers = 0;
			place_is(to, from);
			at = to;
			good = zapi_nht_place_same(&last_answer.place,
						   connected ? &place_there : &none);
			if (from / PLACES == to / PLACES)
				good = good && answers == (connected && from != to) &&
				       last_answer.change == before.change;
			if (good)
				continue;
			broken++;
			printf("  from %u to %u: %u answers, place %u\n", from, to, answers,
			       last_answer.place.kind);
		}
	}
	zebra_remove_rnh_client(tracked(), &tracker);
	place_is(0, at);
	return !broken;
}

static void entry_comes(int type, uint32_t flags, uint8_t distance)
{
	struct nexthop_group nhg = {};
	struct route_entry *re;

	re = zebra_rib_route_entry_new(VRF_DEFAULT, type, 0, flags, 0, RT_TABLE_MAIN, 0, 0,
				       distance, 0);
	gateways_on(&nhg, DEVICE_BIT(B));
	rib_add_multipath(afi, SAFI_UNICAST, &subject, NULL, re, &nhg, false, false);
	nexthops_free(nhg.nexthop);
}

static void entry_goes(int type)
{
	rib_delete(afi, SAFI_UNICAST, VRF_DEFAULT, type, 0, 0, &subject, NULL, NULL, 0,
		   RT_TABLE_MAIN, 0, 0, false);
}

/* somebody else deletes the route in the kernel, with these next hops or with any */
static void kernel_deletes_route(int type, const struct nexthop *nexthops)
{
	assert(kernel.first == kernel.end);
	kernel.route.there = false;
	rib_delete(afi, SAFI_UNICAST, VRF_DEFAULT, type, 0, ZEBRA_FLAG_SELFROUTE, &subject, NULL,
		   nexthops, 0, RT_TABLE_MAIN, 0, 0, true);
}

/* and zebra asks for it again */
static void route_deleted_in_the_kernel(int type)
{
	kernel_deletes_route(type, NULL);
	settle();
	assert(kernel.end - kernel.first == 1);
}

/* The entry of the type says of the loss when its answer is there, no other one. */
static bool loss_is_told_by(int type)
{
	struct route_node *rn = node();
	struct route_entry *re;
	bool good = true, told = false;

	RNODE_FOREACH_RE (rn, re) {
		bool tells = CHECK_FLAG(re->status, ROUTE_ENTRY_SEND_NHT_REMOVAL);

		told |= tells;
		good = good && tells == (re->type == type);
	}
	return good && told == (type != ZEBRA_ROUTE_ALL);
}

/* the answers come, and nobody has anything left to say */
static bool loss_ends(void)
{
	static const int types[] = { ZEBRA_ROUTE_BGP, ZEBRA_ROUTE_STATIC, ZEBRA_ROUTE_SHARP,
				     ZEBRA_ROUTE_PBR };
	bool good = rest() && loss_is_told_by(ZEBRA_ROUTE_ALL);

	for (size_t i = 0; i < array_size(types); i++)
		entry_goes(types[i]);
	assert(rest() && !entry());
	kernel.route.there = false;
	return good;
}

/*
 * The kernel lost the daemon's route. Before the answer to zebra's request a
 * better one is there and, first, last or not at all, one for the FIB alone.
 */
static bool lost_and_replaced(unsigned int override)
{
	bool good;

	daemon_sends(DEVICE_BIT(A), 0);
	assert(rest());
	route_deleted_in_the_kernel(ZEBRA_ROUTE_BGP);
	good = loss_is_told_by(ZEBRA_ROUTE_BGP);
	if (override == 1) {
		entry_comes(ZEBRA_ROUTE_SHARP, ZEBRA_FLAG_FIB_OVERRIDE, 10);
		settle();
	}
	entry_comes(ZEBRA_ROUTE_STATIC, 0, 1);
	if (override == 2) {
		settle();
		good = good && loss_is_told_by(ZEBRA_ROUTE_STATIC);
	}
	if (override >= 2)
		entry_comes(ZEBRA_ROUTE_SHARP, ZEBRA_FLAG_FIB_OVERRIDE, 10);
	settle();
	good = good && loss_is_told_by(override ? ZEBRA_ROUTE_SHARP : ZEBRA_ROUTE_STATIC);
	return loss_ends() && good;
}

/* The kernel lost the entry that is there for the FIB alone, the selected one stays. */
static bool override_lost_and_replaced(bool by_another)
{
	bool good;

	entry_comes(ZEBRA_ROUTE_STATIC, 0, 1);
	entry_comes(ZEBRA_ROUTE_SHARP, ZEBRA_FLAG_FIB_OVERRIDE, 10);
	assert(rest());
	route_deleted_in_the_kernel(ZEBRA_ROUTE_SHARP);
	good = loss_is_told_by(ZEBRA_ROUTE_SHARP);
	if (by_another)
		entry_comes(ZEBRA_ROUTE_PBR, ZEBRA_FLAG_FIB_OVERRIDE, 5);
	else
		entry_goes(ZEBRA_ROUTE_SHARP);
	settle();
	good = good && loss_is_told_by(by_another ? ZEBRA_ROUTE_PBR : ZEBRA_ROUTE_STATIC);
	return loss_ends() && good;
}

/* so many things happen that the number of the next one is this */
static void numbers_go_on(uint64_t number)
{
	atomic_store_explicit(&zrouter.sequence_num, number, memory_order_relaxed);
}

static bool long_lived(uint64_t later)
{
	bool good;

	/* the kernel's own route, and the address of its device after long */
	kernel_gives(DEVICE_BIT(A));
	assert(rest() && entry());
	numbers_go_on(later);
	address(A, addresses[V6][A], false);
	good = rest() && !entry();
	address(A, addresses[V6][A], true);
	assert(rest());
	if (!good)
		route_goes(ZEBRA_ROUTE_KERNEL);

	/* the request for a daemon's route, and the link after long */
	numbers_go_on(1000);
	daemon_sends(DEVICE_BIT(A), 0);
	settle();
	while (kernel.end - kernel.first > 1) {
		kernel_takes();
		zebra_hears();
		settle();
	}
	kernel_takes();
	assert(kernel_goes_by());
	numbers_go_on(later);
	link_changes(A, false);
	good = rest() && good && !CHECK_FLAG(entry()->status, ROUTE_ENTRY_INSTALLED);
	link_changes(A, true);
	good = rest() && good && goes_by(DEVICE_BIT(A));
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/* An entry of a prefix as far as it counts for which one is in the kernel. */
struct shape {
	int type;
	uint8_t distance;
	bool override, active;
	uint32_t status;
};

static struct nhg_hash_entry *group_on(enum device device, bool active)
{
	static struct nhg_hash_entry *held[DEVICES][2];
	struct nexthop_group nhg = {};
	struct nhg_hash_entry lookup, *nhe;

	if (held[device][active])
		return held[device][active];

	gateways_on(&nhg, DEVICE_BIT(device));
	COND_FLAG(nhg.nexthop->flags, NEXTHOP_FLAG_ACTIVE, active);
	zebra_nhe_init(&lookup, afi, nhg.nexthop);
	lookup.type = ZEBRA_ROUTE_NHG;
	lookup.nhg.nexthop = nhg.nexthop;
	nhe = zebra_nhg_rib_find_nhe(&lookup, afi);
	assert(nhe);
	nexthops_free(nhg.nexthop);
	zebra_nhg_increment_ref(nhe);
	held[device][active] = nhe;
	return nhe;
}

static struct route_entry *entry_of(const struct shape *shape, enum device device)
{
	struct route_entry *re;

	re = zebra_rib_route_entry_new(VRF_DEFAULT, shape->type, 0,
				       shape->override ? ZEBRA_FLAG_FIB_OVERRIDE : 0, 0,
				       RT_TABLE_MAIN, 0, 0, shape->distance, 0);
	route_entry_update_nhe(re, group_on(device, true));
	zebra_nhg_install_kernel(re->nhe, ZEBRA_ROUTE_MAX);
	re->status = shape->status;
	return re;
}

enum pair_promise { ASKS_FOR_A_CHANGE, ASKS_FOR_THE_WINNER, ENDS, PAIR_PROMISES };
static const char *const pair_promises[PAIR_PROMISES] = {
	"an answer has a prefix looked at only for a change",
	"the prefix is looked at when another entry is to take over",
	"refused again and again it comes to an end",
};
static unsigned int pairs_broken[PAIR_PROMISES][2];

static void pair_breaks(enum pair_promise promise, const struct shape *asked,
			const struct shape *other, const char *fib, bool taken)
{
	const struct shape *shapes[] = { asked, other };
	size_t i;

	if (pairs_broken[promise][taken]++)
		return;
	printf("  not so: %s was in the FIB, the request was %s;", fib,
	       taken ? "taken" : "refused");
	for (i = 0; i < 2; i++)
		printf(" %s, distance %u,%s%s status 0x%x;", zebra_route_string(shapes[i]->type),
		       shapes[i]->distance, shapes[i]->override ? " override," : "",
		       shapes[i]->active ? "" : " inactive,", shapes[i]->status);
	printf("\n");
}

/* The answer to a request for one entry comes while another is there. */
static void pair(const struct shape *asked, const struct shape *other, size_t fib, bool taken)
{
	static const char *const fibs[] = { "nothing", "the entry asked for", "the other" };
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	struct route_entry *first, *second, *before, *re;
	struct route_node *rn;
	uint32_t first_was, second_was, there;
	unsigned int requests;
	struct event ev;
	rib_dest_t *dest;
	bool looks;

	rn = srcdest_rnode_get(zvrf->table[afi][SAFI_UNICAST], &subject, NULL);
	dest = zebra_rib_create_dest(rn);
	first = entry_of(asked, A);
	second = entry_of(other, B);
	re_list_add_head(&dest->routes, first);
	re_list_add_tail(&dest->routes, second);
	rib_table_entry_comes(rn, first);
	rib_table_entry_comes(rn, second);
	while (kernel.first != kernel.end) {
		kernel_takes();
		zebra_hears();
	}
	before = dest->selected_fib = fib == 0 ? NULL : fib == 1 ? first : second;

	assert(dplane_ctx_route_init(ctx, DPLANE_OP_ROUTE_INSTALL, rn, first) == 0);
	dplane_ctx_set_status(ctx,
			      taken ? ZEBRA_DPLANE_REQUEST_SUCCESS : ZEBRA_DPLANE_REQUEST_FAILURE);
	/* since then */
	if (!asked->active)
		route_entry_update_nhe(first, group_on(A, false));
	if (!other->active)
		route_entry_update_nhe(second, group_on(B, false));
	first->dplane_sequence = zebra_router_get_next_sequence();
	put(ctx, first->dplane_sequence, 0);
	zebra_hears();
	/* the answer waits for its event, what it asks for is an event behind that */
	while (CHECK_FLAG(first->status, ROUTE_ENTRY_QUEUED) && event_fetch(zrouter.master, &ev))
		event_call(&ev);

	first_was = first->status;
	second_was = second->status;
	looks = CHECK_FLAG(dest->flags, MQ_BIT_MASK);
	requests = kernel.route.requests;
	if (!looks)
		rib_queue_add(rn);
	settle();
	requests = kernel.route.requests - requests;
	/* the prefix can be gone with its last entry */
	dest = rib_dest_from_rnode(rn);
	if (looks && !requests)
		pair_breaks(ASKS_FOR_A_CHANGE, asked, other, fibs[fib], taken);
	/* the kernel had it, or was to have it, and zebra's request for it is one more */
	there = ROUTE_ENTRY_INSTALLED | ROUTE_ENTRY_QUEUED;
	if (!looks && requests && dest && dest->selected_fib && dest->selected_fib != before &&
	    !RIB_SYSTEM_ROUTE(dest->selected_fib) &&
	    !CHECK_FLAG(dest->selected_fib == first ? first_was : second_was, there))
		pair_breaks(ASKS_FOR_THE_WINNER, asked, other, fibs[fib], taken);
	kernel.refuses_route = !taken;
	if (!rest())
		pair_breaks(ENDS, asked, other, fibs[fib], taken);
	kernel.refuses_route = false;
	while (kernel.first != kernel.end) {
		kernel_takes();
		zebra_hears();
	}

	while ((dest = rib_dest_from_rnode(rn)) && (re = re_list_first(&dest->routes)))
		rib_unlink(rn, re);
	assert(rest());
	/* the next pair makes one of its own, none may be left on the list of a group */
	if (rn->info) {
		zebra_node_info_cleanup(rn);
		rn->info = NULL;
		route_unlock_node(rn);
	}
	route_unlock_node(rn);
}

static void every_pair(void)
{
	static const uint32_t states[] = { 0, ROUTE_ENTRY_INSTALLED, ROUTE_ENTRY_QUEUED,
					   ROUTE_ENTRY_FAILED, ROUTE_ENTRY_REMOVED };
	static const uint32_t asked_states[] = { ROUTE_ENTRY_QUEUED,
						 ROUTE_ENTRY_QUEUED | ROUTE_ENTRY_REMOVED };
	static const uint8_t distances[] = { 0, 1, 254, 255 };
	static const int types[] = { ZEBRA_ROUTE_OSPF, ZEBRA_ROUTE_KERNEL, ZEBRA_ROUTE_CONNECT };
	enum { D1, O1, A1, S1, T2, D2, O2, A2, S2, FIB, TAKEN, FIELDS };
	static const size_t values[FIELDS] = {
		[D1] = array_size(distances),
		[O1] = 2,
		[A1] = 2,
		[S1] = array_size(asked_states),
		[T2] = array_size(types),
		[D2] = array_size(distances),
		[O2] = 2,
		[A2] = 2,
		[S2] = array_size(states),
		[FIB] = 3,
		[TAKEN] = 2,
	};
	size_t at[FIELDS] = {}, i;

	do {
		struct shape asked = { ZEBRA_ROUTE_BGP, distances[at[D1]], at[O1], !at[A1],
				       asked_states[at[S1]] };
		struct shape other = { types[at[T2]], distances[at[D2]], at[O2], !at[A2],
				       states[at[S2]] };

		pair(&asked, &other, at[FIB], at[TAKEN]);
		for (i = 0; i < FIELDS; i++) {
			at[i] = (at[i] + 1) % values[i];
			if (at[i])
				break;
		}
	} while (i < FIELDS);
}

static int failed;

/*
 * The map of the daemon's protocol changes while the prefix waits its turn for
 * another reason, another entry of it here: the change is not lost.
 */
static bool map_changes_while_queued(int waits_for)
{
	bool good;

	denied = DEVICE_BIT(A);
	daemon_sends(BOTH, 0);
	entry_comes(waits_for, 0, 0);
	assert(rest());
	denied = 0;
	rib_update(RIB_UPDATE_RMAP_CHANGE, ZEBRA_ROUTE_BGP);
	/* the walk of the change comes in front of the queue */
	rib_queue_add(node());
	assert(rest());
	entry_goes(waits_for);
	assert(rest());
	good = goes_by(BOTH);
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

/*
 * The daemon has sent its route anew, and the prefix waits its turn, when
 * somebody else deletes the old one in the kernel: zebra asks for the new one,
 * and not for the old one before.
 */
static bool lost_while_queued(void)
{
	struct nexthop_group old = {};
	bool good;

	daemon_sends(DEVICE_BIT(A), 0);
	assert(rest());
	kernel.route.requests = 0;
	daemon_sends(DEVICE_BIT(B), 0);
	gateways_on(&old, DEVICE_BIT(A));
	kernel_deletes_route(ZEBRA_ROUTE_BGP, old.nexthop);
	nexthops_free(old.nexthop);
	assert(rest());
	good = goes_by(DEVICE_BIT(B));
	if (kernel.route.requests != 1) {
		printf("  %u requests\n", kernel.route.requests);
		good = false;
	}
	route_goes(ZEBRA_ROUTE_BGP);
	return good;
}

static void says(const char *mode, const char *what, bool good);

/*
 * The route of the subject goes by the daemon's group, and a client tracks it. In
 * a kernel without objects it has its next hops itself, and is sent with others.
 * Everything that can happen to the two, in every order to a depth and in long
 * random orders: other members, the kernel that takes or refuses and an answer
 * that comes late, devices, a group that somebody deletes, another word on the
 * route, the kernel's echoes, a client that asks anew, the route that goes.
 *
 * One rule: the client is told what the kernel has by its last answer, less
 * what the kernel lost since. While a request for the route itself is on its
 * way the client may keep what was true when that was sent. It can be told that
 * there is no route where zebra has none that it could name. It is never told
 * what the kernel did not take. A member of zebra's that somebody deletes can be
 * told until the kernel answered what zebra asks for then.
 */
enum order_event {
	GETS_A,
	GETS_B,
	GETS_BOTH,
	TAKES,	 /* the kernel, up to the next request that is about the subject */
	REFUSES, /* it takes the ones before that */
	HEARS,	 /* zebra, the answer to that */
	FLAPS_A, /* down or up */
	FLAPS_B,
	IS_DELETED,
	A_IS_REPLACED, /* the member by A, by somebody and with the same */
	A_IS_DELETED,
	IS_SENT,       /* the route, with the same word */
	IS_SENT_OTHER, /* with the other one */
	ECHO_LAST,     /* of the route that the kernel took last */
	ECHO_BEFORE,   /* of the one before that */
	ASKS_ANEW,
	GOES,
	ORDER_EVENTS,
};

static const char *const order_names[ORDER_EVENTS] = {
	"A",	 "B",	 "AB",	 "takes",     "refuses", "hears",      "flapA", "flapB", "deleted",
	"replA", "delA", "sent", "sentOther", "echo",	 "echoBefore", "asks",	"goes",
};

enum order_promise {
	TOLD_WHAT_IS_THERE, /* after each event */
	TOLD_WHAT_IS_THERE_AT_REST,
	WORD_IS_OF_THE_ROUTE,
	ANSWERED_WHEN_ASKED,
	ORDER_ENDS,
	ORDER_PROMISES,
};

static const char *const order_promises[ORDER_PROMISES] = {
	"told what the kernel has or had, at every moment",
	"told what the kernel has when it is at rest",
	"the word on a gateway is that of the route the kernel has",
	"who asks anew has an answer",
	"it comes to an end",
};

#define ORDER_LONGEST 400
#define FACT_BIT(f)   (1u << ((f).by << 1 | (f).source))

static struct {
	enum order_event row[ORDER_LONGEST];
	unsigned int length;
	unsigned int broken[ORDER_PROMISES], shown[ORDER_PROMISES];
	unsigned long orders, events, without_a_route;
	bool offload;

	/* of the order that runs: */
	bool source, tracked, sent;
	struct fact known;	  /* by the last answer that zebra heard */
	unsigned int may_be;	  /* the facts the client can have been left with */
	struct fact last, before; /* the routes that the kernel took */
	bool refused;		  /* the last answer about the route or the group was no */
	unsigned long asked_at;	  /* the answers before the client asked last */
	devices_t by;		  /* what the daemon has for the route */
	bool echo_owed;		  /* offload: the hardware is to say that it has the route */
	bool deleted;		  /* the group, by somebody */
	/* the facts before somebody deleted a member, until all zebra asked for is answered */
	unsigned int member_was_there;
} order;

static bool about_object(const struct zebra_dplane_ctx *ctx)
{
	return dplane_ctx_get_op(ctx) == DPLANE_OP_NH_INSTALL ||
	       dplane_ctx_get_op(ctx) == DPLANE_OP_NH_DELETE;
}

static bool about_subject(const struct zebra_dplane_ctx *ctx)
{
	if (about_object(ctx))
		return dplane_ctx_get_nhe_id(ctx) == GROUP_ID;
	return prefix_same(dplane_ctx_get_dest(ctx), &subject);
}

static bool about_route(const struct zebra_dplane_ctx *ctx)
{
	return !about_object(ctx) && prefix_same(dplane_ctx_get_dest(ctx), &subject);
}

static void order_breaks(enum order_promise promise, const char *what)
{
	order.broken[promise]++;
	if (order.shown[promise]++ >= 6)
		return;
	printf("  %s%s: %s, kernel said %x%s has %x, told %x word %u, after",
	       order.offload ? "offload " : "", order_promises[promise], what, order.known.by,
	       order.known.source ? "s" : "", kernel_goes_by(), answer_by, last_answer.source);
	for (unsigned int i = order.length > 24 ? order.length - 24 : 0; i < order.length; i++)
		printf(" %s", order_names[order.row[i]]);
	printf("\n");
}

static void fact_loses(struct fact *fact, devices_t by)
{
	UNSET_FLAG(fact->by, by);
	if (!fact->by)
		fact->source = false;
}

/* The client is not to keep them, whatever is on its way */
static void may_be_loses(devices_t by)
{
	unsigned int facts = 0;
	struct fact fact;

	for (unsigned int bit = 0; bit < 2 * (BOTH + 1); bit++) {
		if (!CHECK_FLAG(order.may_be, 1u << bit))
			continue;
		fact = (struct fact){ .by = bit >> 1, .source = bit & 1 };
		fact_loses(&fact, by);
		SET_FLAG(facts, FACT_BIT(fact));
	}
	order.may_be = facts;
}

/* the kernel lost these devices, and said so: also of what it did and zebra did not hear */
static void order_loses(devices_t by)
{
	fact_loses(&order.known, by);
	may_be_loses(by);
	for (size_t i = kernel.first; i < kernel.end; i++)
		if (kernel.request[i].taken)
			fact_loses(&kernel.request[i].then, by);
}

static void order_takes(bool refuses)
{
	struct request *request;
	bool about = false;

	for (size_t i = kernel.first; i < kernel.end && !about; i++) {
		request = &kernel.request[i];
		if (request->taken)
			continue;
		about = about_subject(request->ctx);
		kernel.refuses_group = kernel.refuses_route = refuses && about;
		kernel_takes_one(request);
		if (about_route(request->ctx) && request->then.by && !refuses) {
			order.before = order.last;
			order.last = request->then;
			/* what the echo itself has zebra send is with the hardware */
			order.echo_owed = order.offload &&
					  !CHECK_FLAG(dplane_ctx_get_flags(request->ctx),
						      ZEBRA_FLAG_OFFLOADED);
		}
	}
	kernel.refuses_group = kernel.refuses_route = false;
}

static bool order_hears(void)
{
	bool about = false;

	while (kernel.first != kernel.end && kernel.request[kernel.first].taken && !about) {
		about = about_subject(kernel.request[kernel.first].ctx);
		order.known = kernel.request[kernel.first].then;
		if (about)
			order.refused = dplane_ctx_get_status(kernel.request[kernel.first].ctx) !=
					ZEBRA_DPLANE_REQUEST_SUCCESS;
		zebra_hears();
	}
	return about;
}

static void order_sends(uint32_t session, uint32_t flags, devices_t by)
{
	struct nexthop_group nhg = {};
	struct route_entry *re;

	re = zebra_rib_route_entry_new(subject_vrf, ZEBRA_ROUTE_BGP, 0, flags,
				       kernel.objects ? GROUP_ID : 0, SUBJECT_TABLE, 0, 0, 20, 0);
	re->session = session;
	if (!kernel.objects)
		gateways_on(&nhg, by);
	rib_add_multipath(afi, SAFI_UNICAST, &subject, NULL, re, kernel.objects ? NULL : &nhg,
			  false, false);
	nexthops_free(nhg.nexthop);
}

static void order_is_sent(void)
{
	order_sends(1, order.source ? ZEBRA_FLAG_GATEWAY_SOURCE : 0, order.by);
	order.sent = true;
}

/* The daemon has other next hops for its route */
static void order_gets(devices_t by)
{
	order.by = by;
	if (kernel.objects)
		daemon_has_group(by);
	else if (order.sent)
		order_is_sent();
}

/* the echo has the group's number, and the kernel knows of no word */
static void order_echo(const struct fact *fact)
{
	if (order.offload && fact->by && order.sent)
		order_sends(RIB_SESSION_KERNEL, ZEBRA_FLAG_SELFROUTE | ZEBRA_FLAG_OFFLOADED,
			    fact->by);
}

static void order_flaps(enum device device)
{
	bool up = if_is_operative(devices[device]);

	link_changes(device, !up);
	if (up)
		order_loses(DEVICE_BIT(device));
}

static void order_asks(void)
{
	if (order.tracked)
		zebra_remove_rnh_client(tracked(), &tracker);
	order.tracked = true;
	order.asked_at = answers_ever;
	answer_by = 0;
	tracking_starts();
	/* what it was told before is no longer what it goes by */
	order.may_be = FACT_BIT(order.known);
}

/* false: the order without this event is the same one */
static bool order_can(enum order_event event)
{
	const struct request *first = &kernel.request[kernel.first], *last;

	last = kernel.first == kernel.end ? NULL : &kernel.request[kernel.end - 1];
	switch (event) {
	case TAKES:
	case REFUSES:
		return last && !last->taken;
	case HEARS:
		return last && first->taken;
	case ECHO_LAST:
		return order.offload && order.sent && order.last.by;
	case ECHO_BEFORE:
		return order.offload && order.sent && order.before.by;
	case GOES:
		return order.sent;
	case IS_DELETED:
		return kernel.objects;
	case A_IS_REPLACED:
	case A_IS_DELETED:
		return kernel.objects && member_by_a();
	case GETS_A:
	case GETS_B:
	case GETS_BOTH:
		return kernel.objects || order.sent;
	case FLAPS_A:
	case FLAPS_B:
	case IS_SENT:
	case IS_SENT_OTHER:
	case ASKS_ANEW:
	case ORDER_EVENTS:
		break;
	}
	return true;
}

static void order_does(enum order_event event)
{
	switch (event) {
	case GETS_A:
		order_gets(DEVICE_BIT(A));
		break;
	case GETS_B:
		order_gets(DEVICE_BIT(B));
		break;
	case GETS_BOTH:
		order_gets(BOTH);
		break;
	case TAKES:
	case REFUSES:
		order_takes(event == REFUSES);
		break;
	case HEARS:
		order_hears();
		break;
	case FLAPS_A:
	case FLAPS_B:
		order_flaps(event == FLAPS_A ? A : B);
		break;
	case IS_DELETED:
		object_deleted(GROUP_ID);
		order.deleted = true;
		order_loses(BOTH);
		zebra_nhg_kernel_del(GROUP_ID, VRF_DEFAULT);
		break;
	case A_IS_REPLACED:
		member_replaced();
		break;
	case A_IS_DELETED:
		order.member_was_there |= order.may_be;
		order_loses(DEVICE_BIT(A));
		member_deleted();
		order.deleted = order.deleted || !object_find(GROUP_ID);
		break;
	case IS_SENT_OTHER:
		order.source = !order.source;
		fallthrough;
	case IS_SENT:
		order_is_sent();
		break;
	case ECHO_LAST:
		order_echo(&order.last);
		order.echo_owed = false;
		break;
	case ECHO_BEFORE:
		order_echo(&order.before);
		break;
	case ASKS_ANEW:
		order_asks();
		break;
	case GOES:
		rib_delete(afi, SAFI_UNICAST, subject_vrf, ZEBRA_ROUTE_BGP, 0, 0, &subject, NULL,
			   NULL, 0, SUBJECT_TABLE, 0, 0, false);
		order.sent = order.echo_owed = false;
		break;
	case ORDER_EVENTS:
		assert(!"no event");
	}
}

/* The facts that are left once the kernel took what zebra has it delete: without those members */
static unsigned int order_going(void)
{
	const struct request *request;
	devices_t going = 0;
	unsigned int facts = 0;
	struct fact fact;

	for (size_t i = kernel.first; i < kernel.end; i++) {
		request = &kernel.request[i];
		if (dplane_ctx_get_op(request->ctx) == DPLANE_OP_NH_DELETE)
			SET_FLAG(going,
				 DEVICE_BIT(dplane_ctx_get_nhe_ng(request->ctx)->nexthop->ifindex -
					    IFINDEX(0)));
	}
	for (unsigned int bit = 0; bit < 2 * (BOTH + 1); bit++) {
		if (!CHECK_FLAG(order.may_be, 1u << bit))
			continue;
		fact = (struct fact){ .by = (bit >> 1) & ~going, .source = bit & 1 };
		if (fact.by)
			SET_FLAG(facts, FACT_BIT(fact));
	}
	return facts;
}

/*
 * The kernel has a route over members that the daemon took back, and of those that
 * it has now none works: zebra has no route that it could name.
 */
static bool order_left_behind(void)
{
	return (order.deleted || !kernel.objects) && !up_of(order.by);
}

/* what the client was told, against what zebra can know of the kernel */
static void order_looks(bool at_rest)
{
	struct fact told = { .by = answer_by, .source = last_answer.source == ZAPI_NHT_SOURCE_YES };
	bool waits = order.echo_owed && order.known.by;
	unsigned int may_be;

	for (size_t i = kernel.first; i < kernel.end; i++)
		waits = waits || about_route(kernel.request[i].ctx);
	order.may_be = (waits ? order.may_be : 0) | FACT_BIT(order.known);
	if (kernel.first == kernel.end)
		order.member_was_there = 0;
	if (!waits && answers_ever == order.asked_at)
		order_breaks(ANSWERED_WHEN_ASKED, "");

	if (!told.by) {
		order.without_a_route += order.known.by != 0;
		if (at_rest && order.known.by && !order.refused && !order_left_behind())
			order_breaks(TOLD_WHAT_IS_THERE_AT_REST, "no route");
		return;
	}
	if (at_rest && told.by != order.known.by)
		order_breaks(TOLD_WHAT_IS_THERE_AT_REST, "others");
	may_be = order.may_be | order_going() | order.member_was_there;
	if (!(may_be & (FACT_BIT(told) | 1u << (told.by << 1 | !told.source))))
		order_breaks(TOLD_WHAT_IS_THERE, "others");
	else if (!(may_be & FACT_BIT(told)) || last_answer.source == ZAPI_NHT_SOURCE_UNKNOWN)
		order_breaks(WORD_IS_OF_THE_ROUTE, at_rest ? "at rest" : "on the way");
}

/* the kernel takes and says everything */
static bool order_rests(void)
{
	unsigned int rounds;

	settle();
	for (rounds = 0; kernel.first != kernel.end || (order.echo_owed && kernel_goes_by());
	     rounds++) {
		if (rounds == ROUNDS)
			return false;
		if (kernel.first == kernel.end) {
			order_does(ECHO_LAST);
		} else {
			order_takes(false);
			order_hears();
		}
		settle();
	}
	return true;
}

static void order_starts(void)
{
	order.source = true;
	order.sent = order.tracked = false;
	order.refused = order.echo_owed = order.deleted = false;
	order.member_was_there = 0;
	order.last = order.before = order.known = (struct fact){};
	order_gets(DEVICE_BIT(A));
	order_does(IS_SENT);
	if (!order_rests())
		order_breaks(ORDER_ENDS, "at the start");
	order_asks();
	settle();
	order_looks(true);
}

static void order_ends(void)
{
	enum device device;

	if (!order_rests())
		order_breaks(ORDER_ENDS, "at rest");
	order_looks(true);
	order.length = 0;
	zebra_remove_rnh_client(tracked(), &tracker);
	for (device = 0; device < DEVICES; device++)
		if (!if_is_operative(devices[device]))
			link_changes(device, true);
	assert(rest());
	route_goes(ZEBRA_ROUTE_BGP);
}

static void order_goes_on(enum order_event event)
{
	order.row[order.length++] = event;
	order.events++;
	order_does(event);
	settle();
	order_looks(false);
}

/* every order of this many events */
static void every_order(unsigned int depth)
{
	unsigned long places[8] = { 1 }, n;
	unsigned int i;

	assert(depth < array_size(places));
	for (i = 1; i <= depth; i++)
		places[i] = places[i - 1] * ORDER_EVENTS;
	for (n = 0; n < places[depth]; n++) {
		order_starts();
		for (i = depth; i > 0; i--) {
			enum order_event event = n / places[i - 1] % ORDER_EVENTS;

			if (!order_can(event))
				break;
			order_goes_on(event);
		}
		order_ends();
		/* all that begin like this one are shorter ones */
		if (i)
			n += places[i - 1] - 1 - n % places[i - 1];
		else
			order.orders++;
	}
}

static void random_orders(unsigned int count, uint32_t seed)
{
	while (count--) {
		order.orders++;
		order_starts();
		while (order.length < ORDER_LONGEST) {
			seed ^= seed << 13;
			seed ^= seed >> 17;
			seed ^= seed << 5;
			if (order_can(seed % ORDER_EVENTS))
				order_goes_on(seed % ORDER_EVENTS);
		}
		order_ends();
	}
}

static void orders_say(const char *what)
{
	enum order_promise promise;

	printf("  %s: %lu orders, %lu events, %lu times no route beside one that is there\n", what,
	       order.orders, order.events, order.without_a_route);
	for (promise = 0; promise < ORDER_PROMISES; promise++) {
		if (order.broken[promise])
			printf("  %u times\n", order.broken[promise]);
		says(what, order_promises[promise], !order.broken[promise]);
	}
	memset(&order, 0, sizeof(order));
}

static void says(const char *mode, const char *what, bool good)
{
	printf("%s: %s: %s\n", mode, what, good ? "OK" : "failed");
	failed |= !good;
}

static void every_case(const char *mode)
{
	enum own_gateway where;
	enum arrives arrives;
	enum comes comes;
	char what[128];

	for (comes = 0; comes < COMES; comes++) {
		snprintfrr(what, sizeof(what), "denied in a group, back comes %s",
			   comes_names[comes]);
		says(mode, what, denied_stays_denied(comes, BOTH));
		snprintfrr(what, sizeof(what), "denied alone, back comes %s", comes_names[comes]);
		says(mode, what, denied_stays_denied(comes, DEVICE_BIT(A)));
	}
	says(mode, "permitted in a group, the link flaps", comes_back_with_the_link(BOTH));
	says(mode, "permitted alone, the link flaps", comes_back_with_the_link(DEVICE_BIT(A)));
	says(mode, "permitted, sent while the link is down", sent_while_down(0));
	says(mode, "denied, sent while the link is down", sent_while_down(DEVICE_BIT(A)));
	says(mode, "denied while the link is down", denied_while_down());
	says(mode, "denied on a device without a carrier", denied_without_a_carrier());
	says(mode, "sent again while the link is down", sent_again_while_down());
	gateways_alone = true;
	says(mode, "by the gateways alone, the link flaps", comes_back_with_the_link(BOTH));
	says(mode, "by the gateways alone, sent while the link is down", sent_while_down(0));
	says(mode, "by the gateways alone, sent again while the link is down",
	     sent_again_while_down());
	gateways_alone = false;
	says(mode, "sent again while the link is down, now one is denied",
	     denied_and_sent_again_while_down());
	says(mode, "sent again, now one is denied", sent_again_when_denied());
	says(mode, "sent again without the one whose link is down", taken_back_while_down());
	says(mode, "sent again without the denied one", taken_back_while_denied());
	says(mode, "for the gateway's own subnet, another link flaps",
	     own_subnet_waits_for_nothing());
	for (where = 0; where < OWN_GATEWAYS; where++) {
		snprintfrr(what, sizeof(what), "the gateway's own subnet goes, it is %s",
			   own_gateways[where]);
		says(mode, what, own_subnet_goes(where));
	}
	for (arrives = 0; arrives < ARRIVES; arrives++) {
		snprintfrr(what, sizeof(what), "its device is new, %s", arrives_names[arrives]);
		says(mode, what, device_is_new(arrives, false));
		snprintfrr(what, sizeof(what), "its device is new and configured, %s",
			   arrives_names[arrives]);
		says(mode, what, device_is_new(arrives, true));
	}
	says(mode, "its device moves to its VRF, up all the time", device_moves(false, false));
	says(mode, "its device moves to its VRF, down and up", device_moves(false, true));
	says(mode, "its device moves to its VRF and is down there", device_moves_down());
	says(mode, "its device is new and held protodown", device_is_held(true));
	says(mode, "its device is held protodown and gets an address", device_is_held(false));
	says(mode, "many devices are new, one walk", many_devices_are_new());
	says(mode, "lost in the kernel, then a better one", lost_and_replaced(0));
	says(mode, "lost in the kernel, then one for the FIB and a better one",
	     lost_and_replaced(1));
	says(mode, "lost in the kernel, then a better one and one for the FIB",
	     lost_and_replaced(2));
	says(mode, "lost in the kernel, then both at once", lost_and_replaced(3));
	says(mode, "the one for the FIB lost, then another one for it",
	     override_lost_and_replaced(true));
	says(mode, "the one for the FIB lost, then it goes", override_lost_and_replaced(false));
	says(mode, "the map changes while a kernel's route waits",
	     map_changes_while_queued(ZEBRA_ROUTE_KERNEL));
	says(mode, "the map changes while a static route waits",
	     map_changes_while_queued(ZEBRA_ROUTE_STATIC));
	says(mode, "lost in the kernel while a new one waits", lost_while_queued());
	says(mode, "a refused replacement for who tracks it", tracked_over_a_refused_route());
	says(mode, "a refused replacement for a pseudowire that asks behind it",
	     pseudowire_asks_behind_a_refusal());
	says(mode, "a source of a gateway for who tracks it", mark_is_told());
	says(mode, "a subnet and its bridge domain for who tracks it", place_is_told());
	says(mode, "a source of a gateway, echoed by the kernel", mark_of_an_echo());
	says(mode, "a source of a gateway, copied by an imported table",
	     mark_stays_out_of_a_copy());
	/* a daemon's group is an object */
	if (!kernel.objects)
		return;
	says(mode, "the device of its group moves to its VRF, up all the time",
	     device_moves(true, false));
	says(mode, "the device of its group moves to its VRF, down and up",
	     device_moves(true, true));
	says(mode, "objects of another program, the link flaps", objects_of_others());
	says(mode, "a group replaced before the answer", group_replaced_before_the_answer());
	says(mode, "a group replaced after a refusal", group_replaced_after_a_refusal());
	says(mode, "a group replaced, its new member lost", group_replaced_and_a_member_lost());
	says(mode, "a group's members for who tracks its route", tracked_over_a_group());
	says(mode, "a refused group for who tracks its route", tracked_over_a_refused_group());
	says(mode, "a group's old members for who asks while they are there",
	     tracked_from_an_exchange_on());
	says(mode, "a refused replacement, and the route that was kept goes",
	     tracked_until_the_kept_route_goes());
	says(mode, "a member replaced by somebody before the group's answer",
	     member_replaced_before_the_answer());
	says(mode, "a daemon's group from before zebra started", group_from_before_zebra());
}

/* The tenant without an L3VNI */

static struct {
	/* the device that its entry names, and whether there is such an entry */
	enum single on;
	bool declared;
	/* the VTEPs of the daemon's route */
	devices_t to;
} tenant;

const struct zevpn_inst_entry *__wrap_zevpn_inventory_applied(bool *transport)
{
	static struct zevpn_inst_entry *inventory;

	if (!tenant.declared)
		return __real_zevpn_inventory_applied(transport);
	if (!inventory)
		darr_append(inventory);
	inventory[0] = (struct zevpn_inst_entry){ .key.kind = ZEVPN_INST_CONSUMER,
						  .linux_vrf = "red",
						  .endpoint.udp_port = 4789 };
	assert(str2ipaddr(single_sources[tenant.on], &inventory[0].endpoint.source) == 0);
	*transport = true;
	return inventory;
}

bool __wrap_zebra_evpn_on(void)
{
	return tenant.declared || __real_zebra_evpn_on();
}

static bool is_single(ifindex_t ifindex)
{
	return ifindex >= SINGLE_IFINDEX(0) && ifindex < SINGLE_IFINDEX(SINGLES);
}

int64_t __wrap_zevpn_dev_live_incarnation(ifindex_t ifindex)
{
	return is_single(ifindex) ? ifindex : __real_zevpn_dev_live_incarnation(ifindex);
}

const struct zevpn_dev_record *__wrap_zevpn_dev_record_of(ifindex_t ifindex)
{
	static struct zevpn_dev_record record;

	if (!is_single(ifindex))
		return __real_zevpn_dev_record_of(ifindex);
	record = (struct zevpn_dev_record){ .ifindex = ifindex,
					    .incarnation = ifindex,
					    .facts.source_fact = ZEVPN_FACT_VALUE,
					    .facts.udp_port_fact = ZEVPN_FACT_VALUE,
					    .facts.udp_port = 4789 };
	assert(str2ipaddr(single_sources[ifindex - SINGLE_IFINDEX(0)], &record.facts.source) == 0);
	return &record;
}

/*
 * What zebra wants of the row there now. A delete is behind the requests that zebra
 * sent before, as the dataplane has one queue. An add counts at once: a packet that
 * comes earlier waits for it.
 */
static void row_wanted(unsigned int way, bool there)
{
	const struct request *last = kernel.first == kernel.end ? NULL
								: &kernel.request[kernel.end - 1];

	kernel.row_behind[way] = NULL;
	if (there)
		SET_FLAG(kernel.neighbors, DEVICE_BIT(way));
	else if (last && !last->taken && CHECK_FLAG(kernel.neighbors, DEVICE_BIT(way)))
		kernel.row_behind[way] = last;
	else
		UNSET_FLAG(kernel.neighbors, DEVICE_BIT(way));
}

void __wrap_zneigh_kick_on(const struct interface *svi, const struct ipaddr *ip)
{
	struct ipaddr vtep;

	for (unsigned int i = 0; svi && is_single(svi->ifindex) && i < VTEPS; i++) {
		assert(str2ipaddr(vteps[i], &vtep) == 0);
		if (ipaddr_is_same(&vtep, ip))
			row_wanted(DEVICES + (svi->ifindex - SINGLE_IFINDEX(0)) * VTEPS + i,
				   if_is_operative(svi) && zebra_vxlan_svd_nh_mac(svi, ip));
	}
}

/*
 * What becomes of the neighbors of the tenant's next hops, in every order: the route
 * gets other VTEPs, the tenant another device, a device goes or comes, the kernel
 * takes or refuses the next request, zebra hears an answer, the route goes, the time
 * comes for something that nobody uses.
 */
enum tenant_event {
	VIA_1,
	VIA_2,
	VIA_BOTH,
	OTHER_DEVICE,
	X_FLAPS,
	Y_FLAPS,
	TAKES_ONE,
	REFUSES_ONE,
	HEARS_ONE,
	ROUTE_GOES,
	TIME_PASSES,
	TENANT_EVENTS,
};

static const char *const tenant_names[TENANT_EVENTS] = {
	"1", "2", "12", "device", "flapX", "flapY", "takes", "refuses", "hears", "goes", "time",
};

enum tenant_promise {
	FORWARDS_WITH_A_NEIGHBOR,
	NO_NEIGHBOR_FOR_NOBODY,
	TENANT_PROMISES,
};

static const char *const tenant_promises[TENANT_PROMISES] = {
	"what a route forwards by has its neighbor, at every moment",
	"a neighbor that nobody needs goes in time",
};

static struct {
	enum tenant_event row[ORDER_LONGEST];
	unsigned int length;
	/* what goes by a device that was down in this order */
	devices_t flapped;
	unsigned int broken[TENANT_PROMISES];
	unsigned long orders, events;
} walk;

static void tenant_breaks(enum tenant_promise promise)
{
	if (walk.broken[promise]++ >= 6)
		return;
	printf("  %s: the kernel goes by %x, the neighbors are %x, the tenant on %u, after",
	       tenant_promises[promise], kernel_goes_by(), kernel.neighbors, tenant.on);
	for (unsigned int i = walk.length > 24 ? walk.length - 24 : 0; i < walk.length; i++)
		printf(" %s", tenant_names[walk.row[i]]);
	printf("\n");
}

/* The last word on the route is its delete, and the kernel does not have that yet */
static bool delete_waits(void)
{
	bool waits = false;

	for (size_t i = kernel.first; i < kernel.end; i++) {
		const enum dplane_op_e op = dplane_ctx_get_op(kernel.request[i].ctx);

		if (op != DPLANE_OP_NH_INSTALL && op != DPLANE_OP_NH_DELETE)
			waits = op == DPLANE_OP_ROUTE_DELETE && !kernel.request[i].taken;
	}
	return waits;
}

/* No request is out, and no route that zebra has let go stays for ever: it has no object */
static bool time_can_pass(void)
{
	return kernel.objects || (kernel.first == kernel.end &&
				  !(kernel_goes_by() & ~(tenant.to & WAYS_OF(tenant.on))));
}

/* All that waits for its time has had it, and zebra has done what follows */
static void all_time_passes(void)
{
	while (time_passes())
		assert(rest());
}

static void tenant_looks(bool at_rest)
{
	devices_t by = kernel_goes_by();
	/*
	 * The kernel took a request that zebra has not heard of yet, and zebra asked for
	 * something else since: that is on its way behind it. Or the route is to go, and
	 * its delete is on its way: one that comes back since is to stay.
	 */
	const bool unknown = (kernel.first != kernel.end && kernel.request[kernel.first].taken) ||
			     delete_waits();

	/*
	 * Without objects the kernel can take a route by a device that went down since zebra
	 * asked for it, and is up again. It goes by that until it takes the next request.
	 */
	if (!kernel.objects && kernel.first != kernel.end)
		by &= ~walk.flapped;
	if (!unknown && (by & ~kernel.neighbors))
		tenant_breaks(FORWARDS_WITH_A_NEIGHBOR);
	if (!at_rest || !time_can_pass())
		return;
	all_time_passes();
	by = kernel_goes_by();
	if (by & ~kernel.neighbors)
		tenant_breaks(FORWARDS_WITH_A_NEIGHBOR);
	if (kernel.neighbors & ~(by | (tenant.to & WAYS_OF(tenant.on))))
		tenant_breaks(NO_NEIGHBOR_FOR_NOBODY);
}

static void tenant_sends(devices_t to)
{
	struct nexthop_group nhg = {};
	struct nexthop *nexthop;
	struct route_entry *re;
	struct ipaddr vtep;
	mpls_label_t label;

	tenant.to = to;
	for (unsigned int i = 0; i < VTEPS; i++) {
		if (!CHECK_FLAG(to, WAYS_TO(i)))
			continue;
		assert(str2ipaddr(vteps[i], &vtep) == 0);
		nexthop = nexthop_from_ipv4_ifindex(&vtep.ipaddr_v4, NULL, 0, RED);
		SET_FLAG(nexthop->flags,
			 NEXTHOP_FLAG_ONLINK | NEXTHOP_FLAG_EVPN | NEXTHOP_FLAG_EVPN_NAMED);
		nexthop->named_vrf_id = RED;
		nexthop->rmac = (struct ethaddr){ .octet = { 0x02, 0, 0, 0, 0, i + 1 } };
		vni2label(5000 + i, &label);
		nexthop_add_labels(nexthop, ZEBRA_LSP_EVPN, 1, &label);
		nexthop_group_add_sorted(&nhg, nexthop);
	}
	re = zebra_rib_route_entry_new(RED, ZEBRA_ROUTE_BGP, 0, 0, 0, SUBJECT_TABLE, 0, 0, 20, 0);
	rib_add_multipath(afi, SAFI_UNICAST, &subject, NULL, re, &nhg, false, false);
	nexthops_free(nhg.nexthop);
}

static void tenant_is_looked_at(void)
{
	zevpn_consumers_due();
	zevpn_look_due();
}

static void single_changes(enum single single, bool up)
{
	if (up) {
		UNSET_FLAG(kernel.route.dead, WAYS_OF(single));
		SET_FLAG(singles[single]->flags, DEVICE_UP);
		if_up(singles[single], true);
	} else {
		kernel_loses_ways(WAYS_OF(single));
		SET_FLAG(walk.flapped, WAYS_OF(single));
		UNSET_FLAG(singles[single]->flags, DEVICE_UP);
		if_down(singles[single]);
	}
	tenant_is_looked_at();
}

static bool tenant_can(enum tenant_event event)
{
	switch (event) {
	case TAKES_ONE:
	case REFUSES_ONE:
		return kernel.first != kernel.end && !kernel.request[kernel.end - 1].taken;
	case HEARS_ONE:
		return kernel.first != kernel.end && kernel.request[kernel.first].taken;
	case ROUTE_GOES:
		return tenant.to;
	case TIME_PASSES:
		return time_can_pass();
	case VIA_1:
	case VIA_2:
	case VIA_BOTH:
	case OTHER_DEVICE:
	case X_FLAPS:
	case Y_FLAPS:
	case TENANT_EVENTS:
		break;
	}
	return true;
}

static void tenant_does(enum tenant_event event)
{
	size_t next = kernel.first;

	switch (event) {
	case VIA_1:
		tenant_sends(WAYS_TO(VTEP_1));
		break;
	case VIA_2:
		tenant_sends(WAYS_TO(VTEP_2));
		break;
	case VIA_BOTH:
		tenant_sends(WAYS_TO(VTEP_1) | WAYS_TO(VTEP_2));
		break;
	case OTHER_DEVICE:
		tenant.on = !tenant.on;
		tenant_is_looked_at();
		break;
	case X_FLAPS:
		single_changes(SINGLE_X, !if_is_operative(singles[SINGLE_X]));
		break;
	case Y_FLAPS:
		single_changes(SINGLE_Y, !if_is_operative(singles[SINGLE_Y]));
		break;
	case TAKES_ONE:
	case REFUSES_ONE:
		while (kernel.request[next].taken)
			next++;
		kernel.refuses_all = event == REFUSES_ONE;
		kernel_takes_one(&kernel.request[next]);
		kernel.refuses_all = false;
		break;
	case HEARS_ONE:
		zebra_hears();
		break;
	case ROUTE_GOES:
		rib_delete(afi, SAFI_UNICAST, RED, ZEBRA_ROUTE_BGP, 0, 0, &subject, NULL, NULL, 0,
			   SUBJECT_TABLE, 0, 0, false);
		tenant.to = 0;
		break;
	case TIME_PASSES:
		(void)time_passes();
		break;
	case TENANT_EVENTS:
		assert(!"no event");
	}
	/* not only when zebra has done all of it. An answer is heard with its next turn */
	if (event != HEARS_ONE)
		tenant_looks(false);
}

static void tenant_goes_on(enum tenant_event event)
{
	walk.row[walk.length++] = event;
	walk.events++;
	tenant_does(event);
	settle();
	tenant_looks(false);
}

static void tenant_starts(void)
{
	tenant_does(VIA_1);
	assert(rest() && kernel_goes_by() == WAY_BIT(tenant.on, VTEP_1));
	tenant_looks(true);
}

static void tenant_ends(void)
{
	assert(rest());
	tenant_looks(true);
	for (unsigned int i = 0; i < SINGLES; i++)
		if (!if_is_operative(singles[i]))
			single_changes(i, true);
	assert(rest());
	tenant_looks(true);
	if (tenant.to)
		tenant_does(ROUTE_GOES);
	assert(rest() && !kernel_goes_by());
	tenant_looks(true);
	if (tenant.on != SINGLE_X)
		tenant_does(OTHER_DEVICE);
	assert(rest() && !entry());
	kernel.neighbors = 0;
	walk.length = 0;
	walk.flapped = 0;
}

static void tenant_every_order(unsigned int depth)
{
	unsigned long places[8] = { 1 }, n;
	unsigned int i;

	assert(depth < array_size(places));
	for (i = 1; i <= depth; i++)
		places[i] = places[i - 1] * TENANT_EVENTS;
	for (n = 0; n < places[depth]; n++) {
		tenant_starts();
		for (i = depth; i > 0; i--) {
			enum tenant_event event = n / places[i - 1] % TENANT_EVENTS;

			if (!tenant_can(event))
				break;
			tenant_goes_on(event);
		}
		tenant_ends();
		if (i)
			n += places[i - 1] - 1 - n % places[i - 1];
		else
			walk.orders++;
	}
}

static void tenant_random_orders(unsigned int count, uint32_t seed)
{
	while (count--) {
		walk.orders++;
		tenant_starts();
		while (walk.length < ORDER_LONGEST) {
			seed ^= seed << 13;
			seed ^= seed >> 17;
			seed ^= seed << 5;
			if (tenant_can(seed % TENANT_EVENTS))
				tenant_goes_on(seed % TENANT_EVENTS);
		}
		tenant_ends();
	}
}

/* The kernel does not let the last route go: that ends with its object, then the neighbor goes */
static bool last_delete_refused(bool says_so)
{
	/* the object ends at once, or stays for the timer */
	const devices_t stays = zrouter.nhg_keep ? WAY_BIT(SINGLE_X, VTEP_1) : 0;
	bool good;

	tenant_starts();
	kernel.keeps_route = true;
	kernel.says_so = says_so;
	tenant_does(ROUTE_GOES);
	good = rest() && kernel_goes_by() == stays && (kernel.neighbors & stays) == stays;
	kernel.keeps_route = false;
	while (time_passes()) {
		assert(rest());
		good = good && !(kernel_goes_by() & ~kernel.neighbors);
	}
	good = good && !kernel_goes_by() && !kernel.neighbors;
	if (!good)
		printf("  the kernel goes by %x, the neighbors are %x\n", kernel_goes_by(),
		       kernel.neighbors);
	tenant_ends();
	return good;
}

/* The first configuration can be said to be read when a route has come and gone already */
static bool configured_behind_the_last_route(void)
{
	bool good;

	tenant_starts();
	/* zebra runs longer by now than a neighbor stays */
	zebra_time.ahead += 1000 * 1000000LL;
	tenant_does(ROUTE_GOES);
	good = rest() && kernel.neighbors == WAY_BIT(SINGLE_X, VTEP_1);
	zebra_vxlan_svd_nh_config_read();
	good = rest() && good && kernel.neighbors == WAY_BIT(SINGLE_X, VTEP_1);
	tenant_ends();
	return good;
}

/* The device of a tenant is another one, and the kernel refuses the route over that. */
static bool tenant_moves_and_is_refused(void)
{
	/* the object of the route that zebra let go of ends at once, or stays for the timer */
	const devices_t stays = zrouter.nhg_keep ? WAY_BIT(SINGLE_X, VTEP_1) : 0;
	bool good;

	tenant_starts();
	tenant_does(OTHER_DEVICE);
	good = kernel_goes_by() == WAY_BIT(SINGLE_X, VTEP_1) &&
	       CHECK_FLAG(kernel.neighbors, kernel_goes_by());
	kernel.refuses_all = true;
	good = rest() && good && kernel_goes_by() == stays && (kernel.neighbors & stays) == stays;
	kernel.refuses_all = false;
	tenant_sends(tenant.to);
	good = rest() && good && kernel_goes_by() == WAY_BIT(SINGLE_Y, VTEP_1);
	all_time_passes();
	good = good && kernel.neighbors == kernel_goes_by();
	if (!good)
		printf("  the kernel goes by %x, the neighbors are %x\n", kernel_goes_by(),
		       kernel.neighbors);
	tenant_ends();
	return good;
}

static void start_devices(void)
{
	enum device device;

	for (device = 0; device < DEVICES; device++) {
		link_changes(device, true);
		for (afi = AFI_IP; afi <= AFI_IP6; afi++)
			address(device, addresses[V6][device], true);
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
	zrouter.zav.multipath_num = MULTIPATH_NUM;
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

	for (device = 0; device < DEVICES; device++)
		device_says(device, VRF_DEFAULT, false);
}

static const struct mode {
	const char *name;
	afi_t afi;
	bool objects;
} modes[] = {
	{ "IPv4, objects", AFI_IP, true },
	{ "IPv6, objects", AFI_IP6, true },
	{ "IPv4, next hops in the routes", AFI_IP, false },
	{ "IPv6, next hops in the routes", AFI_IP6, false },
};

static void look_at(const struct mode *mode)
{
	afi = mode->afi;
	assert(str2prefix(subjects[V6], &subject));
	kernel.objects = mode->objects;
	zebra_router_set_supports_nhgs(mode->objects);
	zebra_nhg_enable_kernel_nexthops(mode->objects);
}

/* The route goes, and it is back before the kernel or zebra have done anything about that. */
static bool tenant_is_back(enum tenant_event back)
{
	const unsigned int broken = walk.broken[FORWARDS_WITH_A_NEIGHBOR];

	tenant_starts();
	tenant_goes_on(ROUTE_GOES);
	tenant_goes_on(back);
	while (kernel.first != kernel.end)
		tenant_goes_on(tenant_can(HEARS_ONE) ? HEARS_ONE : TAKES_ONE);
	tenant_ends();
	return walk.broken[FORWARDS_WITH_A_NEIGHBOR] == broken;
}

static void tenant_orders(void)
{
	static const char *const names[2][2] = {
		{ "a tenant without an L3VNI",
		  "a tenant without an L3VNI, next hops in the routes" },
		{ "a tenant without an L3VNI, entries that stay",
		  "a tenant without an L3VNI, next hops in the routes, entries that stay" },
	};
	const char *const *what = names[!!zrouter.nhg_keep];
	enum tenant_promise promise;

	for (unsigned int i = 0; i < SINGLES; i++) {
		kernel_says(DPLANE_OP_INTF_INSTALL, single_names[i], SINGLE_IFINDEX(i),
			    ZEBRA_IF_VXLAN, VRF_DEFAULT, DEVICE_UP);
		singles[i] = if_lookup_by_index(SINGLE_IFINDEX(i), VRF_DEFAULT);
		assert(singles[i]);
	}
	subject_vrf = RED;
	tenant.declared = true;
	for (size_t mode = 0; mode < array_size(names[0]); mode++) {
		look_at(&modes[2 * mode]);
		tenant_is_looked_at();
		assert(rest());
		if (kernel.objects) {
			says(what[mode], "the kernel refuses its route over another device",
			     tenant_moves_and_is_refused());
			says(what[mode], "the kernel refuses the delete of its last route",
			     last_delete_refused(true));
			says(what[mode], "the kernel does not find its last route to delete it",
			     last_delete_refused(false));
		}
		says(what[mode], "its last route goes before the configuration is read",
		     configured_behind_the_last_route());
		says(what[mode],
		     "its route goes and is back by the same VTEP before the kernel hears of it",
		     tenant_is_back(VIA_1));
		says(what[mode],
		     "its route goes and is back by another VTEP before the kernel hears of it",
		     tenant_is_back(VIA_2));
		for (unsigned int depth = 1; depth <= 4; depth++)
			tenant_every_order(depth);
		tenant_random_orders(50, 362436069u + mode);
		printf("  %s: %lu orders, %lu events\n", what[mode], walk.orders, walk.events);
		for (promise = 0; promise < TENANT_PROMISES; promise++)
			says(what[mode], tenant_promises[promise], !walk.broken[promise]);
		memset(&walk, 0, sizeof(walk));
	}
	tenant.declared = false;
	tenant_is_looked_at();
	assert(rest());
	subject_vrf = VRF_DEFAULT;
	look_at(&modes[0]);
}

static void all_orders(void)
{
	static const char *const names[] = { "every order", "every order, offload" };
	static const char *const long_names[] = { "long orders", "long orders, offload" };

	/* one request takes the place of an IPv6 route */
	zrouter.zav.v6_rr_semantics = true;
	for (int offload = 0; offload < 2; offload++) {
		order.offload = zrouter.zav.asic_offloaded = offload;
		for (unsigned int depth = 1; depth <= 4; depth++)
			every_order(depth);
		orders_say(names[offload]);
		order.offload = offload;
		random_orders(100, 2463534242u + offload);
		orders_say(long_names[offload]);
	}
	zrouter.zav.asic_offloaded = false;

	/* and shorter where the rest of zebra has another part in it */
	for (size_t mode = 0; mode < array_size(modes) && modes[mode].objects; mode++) {
		look_at(&modes[mode]);
		for (unsigned int depth = 1; depth <= 3; depth++)
			every_order(depth);
		random_orders(20, 88675123u + mode);
		orders_say(modes[mode].name);
	}
	look_at(&modes[0]);
	zrouter.zav.v6_rr_semantics = false;
}

/* The entries of members that nobody uses stay, as they do in a running zebra */
static void orders_with_leftovers(void)
{
	static const char *const leftover_names[] = {
		"entries that stay, IPv4",
		"entries that stay, IPv6",
		"entries that stay, IPv4, no objects",
		"entries that stay, IPv6, no objects",
	};

	zrouter.nhg_keep = ZEBRA_DEFAULT_NHG_KEEP_TIMER;
	zrouter.zav.v6_rr_semantics = true;
	for (size_t mode = 0; mode < array_size(modes); mode++) {
		look_at(&modes[mode]);
		for (unsigned int depth = 1; depth <= (modes[mode].objects ? 2 : 3); depth++)
			every_order(depth);
		random_orders(20, 5783321u + mode);
		orders_say(leftover_names[mode]);
	}
}

int main(int argc, char **argv)
{
	enum pair_promise promise;
	size_t mode;

	setvbuf(stdout, NULL, _IOLBF, 0);
	setup();
	start_devices();
	kernel_says(DPLANE_OP_INTF_INSTALL, "red", RED, ZEBRA_IF_VRF, RED, DEVICE_UP);
	assert(rest());
	rib_lost_check_set(true);

	for (mode = 0; mode < array_size(modes); mode++) {
		look_at(&modes[mode]);
		every_case(modes[mode].name);
	}

	/* they carry their next hops themselves */
	look_at(&modes[2]);
	says("the kernel's own", "by one device", own_routes(DEVICE_BIT(A)));
	says("the kernel's own", "by two devices", own_routes(BOTH));
	addresses_are_configured(true);
	says("the kernel's own", "by one device, with a configured address",
	     own_routes(DEVICE_BIT(A)));
	says("the kernel's own", "by two devices, with configured addresses", own_routes(BOTH));
	addresses_are_configured(false);
	look_at(&modes[0]);

	every_pair();
	for (promise = 0; promise < PAIR_PROMISES; promise++) {
		const unsigned int *broken = pairs_broken[promise];

		if (broken[false] || broken[true])
			printf("  %u pairs refused, %u taken\n", broken[false], broken[true]);
		says("every pair of entries", pair_promises[promise],
		     !broken[false] && !broken[true]);
	}

	all_orders();
	says("long lived", "2^31 numbers later", long_lived(1ULL << 31 | 1ULL << 16));
	says("long lived", "2^32 numbers later", long_lived(1ULL << 32 | 1ULL << 8));
	tenant_orders();
	orders_with_leftovers();
	tenant_orders();
	says("over all of this", "what a walk over all routes finds is found from the device",
	     rib_lost_check_get().looks && !rib_lost_check_get().missed);
	says("over all of this", "each route is on the list of its group", !rib_lists_wrong());
	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
