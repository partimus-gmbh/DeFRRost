// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The routes over a device that goes down and comes back, of a daemon that
 * does not send them again, over a model of the kernel: what zebra says of a
 * route is so, a route comes back with its device, and one the kernel has kept
 * is not written again. A walk over the routes looks up each device once,
 * however many routes go over it.
 *
 * The kernel of the model does what net/ipv4 does as far as it matters here:
 * a route goes with the last of its next hops, without a message. A next hop
 * goes when its device is set down. One that is an object goes with the
 * carrier as well, one that the route carries itself does not.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/frrevent.h"
#include "lib/hash.h"
#include "lib/if.h"
#include "lib/nexthop.h"
#include "lib/nexthop_group.h"
#include "lib/privs.h"
#include "lib/srcdest_table.h"
#include "lib/vrf.h"
#include "lib/workqueue.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_nhg_private.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"

#include "tests/zebra/test_zebra_route_device.h"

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

enum device { DEVICE_A, DEVICE_B, DEVICES };

/* the routes by the devices of their next hops */
enum route { ROUTE_A, ROUTE_B, ROUTE_BOTH, ROUTE_RECURSIVE, ROUTE_BLACKHOLE, ROUTES };

static const char *const route_names[ROUTES] = {
	[ROUTE_A] = "over a",
	[ROUTE_B] = "over b",
	[ROUTE_BOTH] = "over both",
	[ROUTE_RECURSIVE] = "over a gateway behind a",
	[ROUTE_BLACKHOLE] = "blackhole",
};

#define IFINDEX(device) (10 + (int)(device))
#define DEVICE_UP	(IFF_UP | IFF_RUNNING | IFF_LOWER_UP)
#define NO_CARRIER	(DEVICE_UP & ~(IFF_RUNNING | IFF_LOWER_UP))
/* how a device comes up: the kernel has its next hops before it is operative */
#define NOT_RUNNING (IFF_UP | IFF_LOWER_UP)

static struct interface *devices[DEVICES];
static struct zebra_if zifs[DEVICES];
static struct zebra_vrf zvrf_default;

#define REQUESTS 64

static struct {
	bool objects;		 /* the next hops are objects */
	uint64_t flags[DEVICES]; /* of each device, IFF_* */
	bool in_group[DEVICES];	 /* the next hops of the group over both */
	bool has[ROUTES];
	unsigned int writes[ROUTES];
	bool early[ROUTES]; /* sent without its group */
	bool refuses[ROUTES];
	struct zebra_dplane_ctx *requests[REQUESTS];
	size_t waiting;
} kernel;

static struct route_entry *routes[ROUTES];

static unsigned int lookups[DEVICES];

struct interface *__wrap_if_lookup_by_index(ifindex_t ifindex, vrf_id_t vrf_id)
{
	enum device device;

	for (device = 0; device < DEVICES; device++)
		if (ifindex == IFINDEX(device))
			lookups[device]++;
	return __real_if_lookup_by_index(ifindex, vrf_id);
}

static bool route_uses(enum route route, enum device device)
{
	return route == ROUTE_BOTH || (int)route == (int)device ||
	       (route == ROUTE_RECURSIVE && device == DEVICE_A);
}

static bool kernel_has_next_hops_of(enum device device)
{
	return CHECK_FLAG(kernel.flags[device], IFF_UP) &&
	       (!kernel.objects || CHECK_FLAG(kernel.flags[device], IFF_LOWER_UP));
}

static bool kernel_can_have(enum route route)
{
	enum device device;

	for (device = 0; device < DEVICES; device++)
		if (route_uses(route, device) && kernel_has_next_hops_of(device) &&
		    (route != ROUTE_BOTH || !kernel.objects || kernel.in_group[device]))
			return true;
	return route == ROUTE_BLACKHOLE;
}

/* the members of the group over both are the ones named last */
static void kernel_takes_group(const struct zebra_dplane_ctx *ctx)
{
	const struct nh_grp *grp = dplane_ctx_get_nhe_nh_grp(ctx);
	uint16_t count = dplane_ctx_get_nhe_nh_grp_count(ctx), i;
	enum device device;

	if (!routes[ROUTE_BOTH] || dplane_ctx_is_skip_kernel(ctx) ||
	    dplane_ctx_get_nhe_id(ctx) != routes[ROUTE_BOTH]->nhe->id)
		return;
	for (device = 0; device < DEVICES; device++) {
		kernel.in_group[device] = false;
		for (i = 0; i < count; i++)
			if (zebra_nhg_lookup_id(grp[i].id)->ifp == devices[device])
				kernel.in_group[device] = true;
	}
}

/* the kernel takes groups at any time, the test is about the routes */
enum zebra_dplane_result __wrap_dplane_nexthop_add(struct nhg_hash_entry *nhe)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	assert(dplane_ctx_nexthop_init(ctx, DPLANE_OP_NH_INSTALL, nhe) == 0);
	kernel_takes_group(ctx);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_SUCCESS);
	assert(kernel.waiting < REQUESTS);
	kernel.requests[kernel.waiting++] = ctx;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

static enum route route_of(const struct route_entry *re)
{
	enum route route;

	for (route = 0; route < ROUTES; route++)
		if (routes[route] == re)
			break;
	assert(route < ROUTES);
	return route;
}

/*
 * What the kernel says to a route and zebra makes of its answer. As in
 * dplane_ctx_route_init() a route does not leave without its group.
 */
static enum zebra_dplane_result kernel_write(struct route_entry *re)
{
	const struct nhg_hash_entry *nhe = zebra_nhg_resolve(re->nhe);
	enum route route = route_of(re);

	re->dplane_sequence = zebra_router_get_next_sequence();
	kernel.writes[route]++;
	if (kernel.objects &&
	    !CHECK_FLAG(nhe->flags, NEXTHOP_GROUP_INSTALLED | NEXTHOP_GROUP_QUEUED)) {
		kernel.early[route] = true;
		return ZEBRA_DPLANE_REQUEST_FAILURE;
	}
	kernel.has[route] = kernel_can_have(route) && !kernel.refuses[route];
	COND_FLAG(re->status, ROUTE_ENTRY_INSTALLED, kernel.has[route]);
	COND_FLAG(re->status, ROUTE_ENTRY_FAILED, !kernel.has[route]);
	return ZEBRA_DPLANE_REQUEST_SUCCESS;
}

enum zebra_dplane_result __wrap_dplane_route_add(struct route_node *rn, struct route_entry *re)
{
	return kernel_write(re);
}

enum zebra_dplane_result __wrap_dplane_route_update(struct route_node *rn, struct route_entry *re,
						    struct route_entry *old_re)
{
	return kernel_write(re);
}

enum zebra_dplane_result __wrap_dplane_route_delete(struct route_node *rn, struct route_entry *re)
{
	kernel.has[route_of(re)] = false;
	UNSET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
	return ZEBRA_DPLANE_REQUEST_SUCCESS;
}

static void kernel_answers(void)
{
	size_t i;

	/* an answer can bring a request */
	for (i = 0; i < kernel.waiting; i++) {
		zebra_nhg_dplane_result(kernel.requests[i]);
		dplane_ctx_fini(&kernel.requests[i]);
	}
	kernel.waiting = 0;
}

static void walk_over(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

static void give_up(struct event *event)
{
	fprintf(stderr, "  not so: zebra comes to rest\n");
	exit(1);
}

/* zebra's walk over its tables is an event, its queue of routes runs after it */
static void zebra_settles(void)
{
	struct event *t_give_up = NULL;
	struct event ev;
	bool walked = false;

	event_add_timer(zrouter.master, give_up, NULL, 5, &t_give_up);

	event_add_event(zrouter.master, walk_over, &walked, 0, NULL);
	while ((!walked || zrouter.mq->size) && event_fetch(zrouter.master, &ev)) {
		event_call(&ev);
		kernel_answers();
	}
	event_cancel(&t_give_up);
	kernel_answers();
}

/* The kernel's device gets the flags and zebra hears of it, as if_down() and if_up() do */
static void device_changes(enum device device, uint64_t flags)
{
	struct interface *ifp = devices[device];
	struct nhg_connected *dep;
	enum route route;

	kernel.flags[device] = flags;
	if (!kernel_has_next_hops_of(device))
		kernel.in_group[device] = false;
	for (route = 0; route < ROUTES; route++)
		if (!kernel_can_have(route))
			kernel.has[route] = false;

	ifp->flags = flags;
	if (!if_is_operative(ifp)) {
		frr_each (nhg_connected_tree, &zifs[device].nhg_dependents, dep)
			zebra_nhg_check_valid(dep->nhe);
		rib_look_for_lost(ifp, RIB_UPDATE_INTERFACE_DOWN);
	} else {
		zebra_interface_nhg_reinstall(ifp);
		rib_update(RIB_UPDATE_KERNEL, ZEBRA_ROUTE_KERNEL);
	}
}

/* the group of the route, as nexthop_active_update() finds it with both devices up */
static struct nhg_hash_entry *group_of(enum route route)
{
	static const char *const gateways[DEVICES] = { "192.0.2.1", "198.51.100.1" };
	struct nexthop_group *nhg = nexthop_group_new();
	struct nhg_hash_entry lookup, *nhe;
	enum device device;
	struct nexthop *nh;

	for (device = 0; device < DEVICES; device++) {
		struct in_addr addr;

		if (!route_uses(route, device))
			continue;
		assert(inet_pton(AF_INET, gateways[device], &addr) == 1);
		nexthop_group_add_sorted(nhg,
					 nexthop_from_ipv4_ifindex(&addr, NULL, IFINDEX(device),
								   VRF_DEFAULT));
	}
	if (route == ROUTE_RECURSIVE) {
		struct in_addr addr = { .s_addr = htonl(0x0a000001) }; /* 10.0.0.1 */
		struct nexthop *resolved = nhg->nexthop;

		nhg->nexthop = nexthop_from_ipv4(&addr, NULL, VRF_DEFAULT);
		SET_FLAG(nhg->nexthop->flags, NEXTHOP_FLAG_RECURSIVE);
		nhg->nexthop->resolved = resolved;
		resolved->rparent = nhg->nexthop;
	}
	if (route == ROUTE_BLACKHOLE)
		nexthop_group_add_sorted(nhg, nexthop_from_blackhole(BLACKHOLE_NULL, VRF_DEFAULT));
	for (ALL_NEXTHOPS_PTR(nhg, nh))
		SET_FLAG(nh->flags, NEXTHOP_FLAG_ACTIVE);

	zebra_nhe_init(&lookup, AFI_IP, nhg->nexthop);
	lookup.type = ZEBRA_ROUTE_NHG;
	lookup.nhg.nexthop = nhg->nexthop;
	nhe = zebra_nhg_rib_find_nhe(&lookup, AFI_IP);
	nexthop_group_delete(&nhg);
	assert(nhe);
	return nhe;
}

/* a daemon sent the route n and is gone, zebra and the kernel have it */
static void route_sent(enum route route)
{
	struct prefix p = { .family = AF_INET, .prefixlen = 32 };
	struct route_entry *re;
	struct route_node *rn;
	rib_dest_t *dest;

	re = zebra_rib_route_entry_new(VRF_DEFAULT, ZEBRA_ROUTE_BGP, 0, ZEBRA_FLAG_SELECTED, 0,
				       RT_TABLE_MAIN, 0, 0, 0, 0);
	route_entry_update_nhe(re, group_of(route));
	zebra_nhg_install_kernel(re->nhe, re->type);
	SET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);

	p.u.prefix4.s_addr = htonl(0xcb007100 | route); /* 203.0.113.route */
	rn = srcdest_rnode_get(zvrf_default.table[AFI_IP][SAFI_UNICAST], &p, NULL);
	dest = zebra_rib_create_dest(rn);
	re_list_add_head(&dest->routes, re);
	rib_table_entry_comes(rn, re);
	dest->selected_fib = re;
	routes[route] = re;
}

static void start(bool objects)
{
	enum device device;
	enum route route;

	/* what the sequence before left down or refused comes back */
	for (device = 0; device < DEVICES; device++) {
		device_changes(device, DEVICE_UP);
		zebra_settles();
	}
	kernel.objects = objects;
	zebra_router_set_supports_nhgs(objects);
	zebra_nhg_enable_kernel_nexthops(objects);
	for (device = 0; device < DEVICES; device++)
		kernel.in_group[device] = true;
	for (route = 0; route < ROUTES; route++) {
		kernel.has[route] = true;
		kernel.refuses[route] = false;
		kernel.writes[route] = 0;
		SET_FLAG(routes[route]->status, ROUTE_ENTRY_INSTALLED);
		routes[route]->dplane_sequence = zebra_router_get_next_sequence();
	}
}

/* what happens to a device: each of its states can come after another */
static const struct {
	enum device device;
	uint64_t flags;
	const char *name;
} changes[] = {
	{ DEVICE_A, 0, "a down" },
	{ DEVICE_B, 0, "b down" },
	{ DEVICE_A, NO_CARRIER, "a without a carrier" },
	{ DEVICE_B, NO_CARRIER, "b without a carrier" },
	{ DEVICE_A, NOT_RUNNING, "a not running" },
	{ DEVICE_B, NOT_RUNNING, "b not running" },
	{ DEVICE_A, DEVICE_UP, "a up" },
	{ DEVICE_B, DEVICE_UP, "b up" },
};

#define DEPTH 4

enum promise { PROMISE_TRUE, PROMISE_BACK, PROMISE_ONCE, PROMISE_READY, PROMISES };

static const char *const promise_names[PROMISES] = {
	[PROMISE_TRUE] = "zebra says installed of what the kernel has and of nothing else",
	[PROMISE_BACK] = "a route is in the kernel when one of its devices is up",
	[PROMISE_ONCE] = "a route is written only if the kernel lacks it and a device is up",
	[PROMISE_READY] = "a route is not sent before its group",
};

static bool broken[2][PROMISES];

static void breaks(bool objects, enum promise promise, enum route route, const size_t *order,
		   size_t depth)
{
	size_t i;

	/* the first one tells enough */
	if (broken[objects][promise])
		return;
	broken[objects][promise] = true;
	fprintf(stderr, "  not so: %s: the route %s after", promise_names[promise],
		route_names[route]);
	for (i = 0; i < depth; i++)
		fprintf(stderr, "%s %s", i ? "," : "", changes[order[i]].name);
	fprintf(stderr, "\n");
}

static void one_order(bool objects, const size_t *order, size_t depth)
{
	enum device device;
	enum route route;
	size_t i;

	start(objects);
	for (i = 0; i < depth; i++) {
		bool had[ROUTES];

		device_changes(changes[order[i]].device, changes[order[i]].flags);
		memcpy(had, kernel.has, sizeof(had));
		for (route = 0; route < ROUTES; route++) {
			kernel.writes[route] = 0;
			kernel.early[route] = false;
		}
		zebra_settles();
		for (route = 0; route < ROUTES; route++) {
			bool up = route == ROUTE_BLACKHOLE;

			for (device = 0; device < DEVICES; device++)
				if (route_uses(route, device) && if_is_operative(devices[device]))
					up = true;
			if (!!CHECK_FLAG(routes[route]->status, ROUTE_ENTRY_INSTALLED) !=
			    kernel.has[route])
				breaks(objects, PROMISE_TRUE, route, order, i + 1);
			if (up && !kernel.has[route])
				breaks(objects, PROMISE_BACK, route, order, i + 1);
			if (kernel.writes[route] > (!had[route] && up))
				breaks(objects, PROMISE_ONCE, route, order, i + 1);
			if (kernel.early[route])
				breaks(objects, PROMISE_READY, route, order, i + 1);
		}
	}
}

static void every_order(bool objects)
{
	size_t order[DEPTH], n, rest, i, all = 1;

	for (i = 0; i < DEPTH; i++)
		all *= array_size(changes);
	for (n = 0; n < all; n++) {
		for (i = 0, rest = n; i < DEPTH; i++, rest /= array_size(changes))
			order[i] = rest % array_size(changes);
		one_order(objects, order, DEPTH);
	}
}

/* The kernel refused the route, for a reason that can be over by now */
static void refused_before(enum route route)
{
	kernel.has[route] = false;
	kernel.writes[route] = 0;
	UNSET_FLAG(routes[route]->status, ROUTE_ENTRY_INSTALLED);
	SET_FLAG(routes[route]->status, ROUTE_ENTRY_FAILED);
}

static bool is_tried_once(enum route route, bool taken)
{
	return kernel.writes[route] == 1 && kernel.has[route] == taken &&
	       !!CHECK_FLAG(routes[route]->status, ROUTE_ENTRY_INSTALLED) == taken;
}

static bool says(const char *mode, const char *name, bool good)
{
	printf("%s: %s: %s\n", mode, name, good ? "OK" : "failed");
	return !good;
}

/* A route that the kernel refused is tried with each change of a device of its own */
static bool refused_ones(bool objects, const char *mode)
{
	bool down = true, again = true, up = true, others = true;

	for (size_t i = 0; i < array_size(changes); i++) {
		const enum device device = changes[i].device;

		if (changes[i].flags == DEVICE_UP)
			continue;
		for (int refuses = 0; refuses < 2; refuses++) {
			start(objects);
			refused_before(ROUTE_BOTH);
			refused_before(device == DEVICE_A ? ROUTE_B : ROUTE_A);
			kernel.refuses[ROUTE_BOTH] = refuses;
			device_changes(device, changes[i].flags);
			zebra_settles();
			if (refuses)
				again = again && is_tried_once(ROUTE_BOTH, false);
			else
				down = down && is_tried_once(ROUTE_BOTH, true);
			others = others && !kernel.writes[device == DEVICE_A ? ROUTE_B : ROUTE_A];
		}
		refused_before(ROUTE_BOTH);
		kernel.refuses[ROUTE_BOTH] = false;
		device_changes(device, DEVICE_UP);
		zebra_settles();
		up = up && is_tried_once(ROUTE_BOTH, true);
	}
	return says(mode, "a refused route is tried when a device of its goes", down) |
	       says(mode, "a refused route is refused again, and tried once", again) |
	       says(mode, "a refused route is tried when a device of its comes", up) |
	       says(mode, "a refused route is left alone when another device goes", others);
}

/* the most lookups of one device in a walk over the tables */
static unsigned int lookups_of_walk(enum rib_update_event event)
{
	enum device device;
	unsigned int most = 0;

	memset(lookups, 0, sizeof(lookups));
	if (event == RIB_UPDATE_KERNEL)
		rib_update_handle_vrf_all(event, ZEBRA_ROUTE_KERNEL);
	else
		rib_look_for_lost(devices[DEVICE_A], event);
	for (device = 0; device < DEVICES; device++)
		most = MAX(most, lookups[device]);
	return most;
}

/* Several routes go over each device, and one over both. */
static int one_lookup_each(void)
{
	struct {
		const char *name;
		unsigned int most;
	} walks[] = {
		{ "at a device's loss" },
		{ "at a device's return" },
		{ "for the kernel's own routes" },
	};
	enum route route;
	int failed = 0;
	size_t i;

	/* only next hops that are no objects are asked for their devices there */
	start(false);
	device_changes(DEVICE_A, 0);
	for (route = 0; route < ROUTES; route++)
		SET_FLAG(routes[route]->status, ROUTE_ENTRY_INSTALLED);
	walks[0].most = lookups_of_walk(RIB_UPDATE_INTERFACE_DOWN);

	start(true);
	for (route = 0; route < ROUTES; route++)
		UNSET_FLAG(routes[route]->status, ROUTE_ENTRY_INSTALLED);
	walks[1].most = lookups_of_walk(RIB_UPDATE_KERNEL);
	zebra_settles();

	for (route = 0; route < ROUTES; route++)
		routes[route]->type = ZEBRA_ROUTE_KERNEL;
	walks[2].most = lookups_of_walk(RIB_UPDATE_INTERFACE_DOWN);
	for (route = 0; route < ROUTES; route++)
		routes[route]->type = ZEBRA_ROUTE_BGP;

	for (i = 0; i < array_size(walks); i++) {
		printf("a walk %s looks up each device once: %s\n", walks[i].name,
		       walks[i].most == 1 ? "OK" : "failed");
		if (walks[i].most != 1) {
			fprintf(stderr, "  not so: %u times\n", walks[i].most);
			failed = 1;
		}
	}
	return failed;
}

static void setup(void)
{
	static const char *const names[DEVICES] = { "a", "b" };
	enum device device;
	struct connected *ifc;
	enum route route;
	struct vrf *vrf;

	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	zrouter.nhgs = hash_create_size(8, zebra_nhg_hash_key, zebra_nhg_hash_equal, "groups");
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "groups by id");
	zrouter.nhg_keep = ZEBRA_DEFAULT_NHG_KEEP_TIMER;
	cmd_init(0);
	zebra_rib_init();
	zrouter.ribq->spec.hold = 0;

	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	zvrf_default.vrf = vrf;
	zvrf_default.table_id = RT_TABLE_MAIN;
	vrf->info = &zvrf_default;
	zvrf_default.table[AFI_IP][SAFI_UNICAST] =
		zebra_router_get_table(&zvrf_default, RT_TABLE_MAIN, AFI_IP, SAFI_UNICAST);

	for (device = 0; device < DEVICES; device++) {
		devices[device] = if_get_by_name(names[device], VRF_DEFAULT, VRF_DEFAULT_NAME);
		if_set_index(devices[device], IFINDEX(device));
		devices[device]->info = &zifs[device];
		devices[device]->flags = DEVICE_UP;
		kernel.flags[device] = DEVICE_UP;
		zifs[device].ifp = devices[device];
		nhg_connected_tree_init(&zifs[device].nhg_dependents);

		/* the kernel keeps its own routes of a device with an address */
		ifc = connected_new();
		ifc->ifp = devices[device];
		ifc->address = prefix_new();
		ifc->address->family = AF_INET;
		ifc->address->prefixlen = 24;
		ifc->address->u.prefix4.s_addr = htonl(0xc0000202 + (device << 8));
		if_connected_add_tail(devices[device]->connected, ifc);
	}
	for (route = 0; route < ROUTES; route++)
		route_sent(route);
	zebra_settles();
}

int main(int argc, char **argv)
{
	static const char *const modes[] = { "next hops in the routes", "next hops as objects" };
	struct rib_lost_check check;
	enum promise promise;
	int failed = 0;
	size_t mode;

	setvbuf(stdout, NULL, _IOLBF, 0);
	setup();
	rib_lost_check_set(true);

	for (mode = 0; mode < array_size(modes); mode++) {
		every_order(mode);
		for (promise = 0; promise < PROMISES; promise++) {
			printf("%s: %s: %s\n", modes[mode], promise_names[promise],
			       broken[mode][promise] ? "failed" : "OK");
			failed |= broken[mode][promise];
		}
		failed |= refused_ones(mode, modes[mode]);
	}
	failed |= one_lookup_each();
	check = rib_lost_check_get();
	printf("what a walk over all routes finds is found from the device: %s\n",
	       check.looks && !check.missed ? "OK" : "failed");
	printf("each route is on the list of its group: %s\n", rib_lists_wrong() ? "failed" : "OK");
	failed |= !check.looks || check.missed || rib_lists_wrong();
	printf("end.\n");
	return failed;
}
