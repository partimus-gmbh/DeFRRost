// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The connected routes in zebra's RIB for a subnet the kernel has routes of
 * its own for, one for each metric. An address without a prefix route leaves
 * the subnet to them, any other address of it asks for the one connected
 * route. Kernel routes and addresses come and go in every order, for IPv4 and
 * IPv6, through the RIB itself. A second interface has addresses of the subnet
 * too, and the kernel has routes over both.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/lib_vty.h"
#include "lib/nexthop_group.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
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
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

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

static void check(const char *family, const char *name, bool ok)
{
	printf("%s: %s: %s\n", family, name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

#define IFINDEX 7
#define ANOTHER 8
/* ids of the nexthop objects somebody gave the kernel */
#define OBJECTS 5000

static struct interface *ifp, *another;

/* of a family: a subnet, an address that leaves it to the kernel, one that asks */
struct family {
	const char *name, *subnet, *quiet, *asks;
	int af;
};

static const struct family families[] = {
	{ "IPv4", "192.0.2.0/24", "192.0.2.1", "192.0.2.2", AF_INET },
	{ "IPv6", "2001:db8::/64", "2001:db8::1", "2001:db8::2", AF_INET6 },
};

/* the metrics of the kernel's routes, and of the address that asks */
enum { LOW = 100, HIGH = 200, ASKED = 300 };

static void settle(void)
{
	struct event ev;
	unsigned int i;

	for (i = 0; i < 1000 && zrouter.mq->size; i++)
		if (event_fetch(zrouter.master, &ev))
			event_call(&ev);
	assert(!zrouter.mq->size);
}

static void turn_over(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* What is asked for so far is done, as before zebra hears of the next thing. */
static void idle(void)
{
	struct event ev;
	bool over = false;

	event_add_event(zrouter.master, turn_over, &over, 0, NULL);
	while (!over && event_fetch(zrouter.master, &ev))
		event_call(&ev);
	settle();
}

/* An address of the interface came or went: with the last IPv4 address a walk is asked for. */
static void address_done(struct interface *on, bool ipv4_goes)
{
	if (ipv4_goes && !if_has_connected_with_family(on, AF_INET))
		idle();
	else
		settle();
}

static struct prefix subnet_of(const struct family *f)
{
	struct prefix p;

	assert(str2prefix(f->subnet, &p));
	return p;
}

/* the kernel says that its route for the subnet with the metric comes or goes */
static void kernel_route_from(const struct family *f, const char *from, uint32_t metric, bool comes)
{
	struct prefix p = subnet_of(f), src;
	struct prefix_ipv6 *src_p = NULL;
	struct nexthop *nh = nexthop_from_ifindex(IFINDEX, VRF_DEFAULT);

	if (from) {
		assert(str2prefix(from, &src));
		src_p = (struct prefix_ipv6 *)&src;
	}
	if (comes) {
		struct route_entry *re = zebra_rib_route_entry_new(VRF_DEFAULT, ZEBRA_ROUTE_KERNEL,
								   0, 0, 0, RT_TABLE_MAIN, metric,
								   0, 0, 0);
		struct nexthop_group *ng = nexthop_group_new();

		ng->nexthop = nh;
		rib_add_multipath(family2afi(f->af), SAFI_UNICAST, &p, src_p, re, ng, false, true);
		nexthop_group_delete(&ng);
	} else {
		rib_delete(family2afi(f->af), SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_KERNEL, 0, 0,
			   &p, src_p, nh, 0, RT_TABLE_MAIN, metric, 0, true);
		nexthop_free(nh);
	}
	settle();
}

static void kernel_route(const struct family *f, uint32_t metric, bool comes)
{
	kernel_route_from(f, NULL, metric, comes);
}

/* the kernel says that an address comes or goes, the quiet one or the one that asks */
static void address(const struct family *f, bool asks, bool comes)
{
	int flags = asks ? 0 : ZEBRA_IFA_NOPREFIXROUTE;
	struct prefix p = subnet_of(f);
	const char *addr = asks ? f->asks : f->quiet;

	assert(inet_pton(f->af, addr, &p.u.prefix) == 1);
	if (f->af == AF_INET) {
		if (comes)
			connected_add_ipv4(ifp, flags, &p.u.prefix4, p.prefixlen, NULL, NULL,
					   ASKED);
		else
			connected_delete_ipv4(ifp, 0, &p.u.prefix4, p.prefixlen, NULL);
	} else {
		if (comes)
			connected_add_ipv6(ifp, flags, &p.u.prefix6, NULL, p.prefixlen, NULL,
					   ASKED);
		else
			connected_delete_ipv6(ifp, &p.u.prefix6, NULL, p.prefixlen);
	}
	address_done(ifp, !comes && f->af == AF_INET);
}

/*
 * Beside the quiet address one comes that asks, or that goes. For IPv4 it is
 * a secondary of the quiet one and asks when that is gone.
 */
static void asking_address(const struct family *f, bool comes)
{
	if (f->af == AF_INET6) {
		address(f, true, comes);
	} else if (comes) {
		address(f, true, true);
		address(f, false, false);
	} else {
		address(f, true, false);
		address(f, false, true);
	}
}

/* The metrics of the subnet's connected routes in the RIB, a bit for each, 0: there is none. */
#define BIT(metric) (1u << ((metric) / 100))
#define TWICE	    (1u << 30)
#define OTHER	    (1u << 31)

static unsigned int connected_routes_from(const struct family *f, const char *from)
{
	struct route_table *table = zebra_vrf_table(family2afi(f->af), SAFI_UNICAST, VRF_DEFAULT);
	struct prefix p = subnet_of(f), src;
	unsigned int metrics = 0;
	struct route_entry *re;
	struct route_node *rn;

	if (from)
		assert(str2prefix(from, &src));
	rn = srcdest_rnode_lookup(table, &p, from ? (struct prefix_ipv6 *)&src : NULL);
	if (!rn)
		return 0;
	RNODE_FOREACH_RE (rn, re) {
		if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
			continue;
		if (re->type != ZEBRA_ROUTE_CONNECT || re->metric % 100 || re->metric > ASKED)
			metrics |= OTHER;
		else
			metrics |= metrics & BIT(re->metric) ? TWICE : BIT(re->metric);
	}
	route_unlock_node(rn);
	return metrics;
}

static unsigned int connected_routes(const struct family *f)
{
	return connected_routes_from(f, NULL);
}

/* The metric of the connected route zebra goes by, 0: of none */
static uint32_t selected(const struct family *f)
{
	struct route_table *table = zebra_vrf_table(family2afi(f->af), SAFI_UNICAST, VRF_DEFAULT);
	const struct route_entry *re = NULL;
	struct prefix p = subnet_of(f);
	struct route_node *rn = route_node_lookup(table, &p);

	if (rn) {
		re = rib_dest_from_rnode(rn)->selected_fib;
		route_unlock_node(rn);
	}
	return re ? re->metric : 0;
}

/*
 * The metric of the connected route that is selected, 0: of none. What was in
 * the FIB stays there until the dataplane answers, which it does not here.
 */
static uint32_t goes_by(const struct family *f)
{
	struct route_table *table = zebra_vrf_table(family2afi(f->af), SAFI_UNICAST, VRF_DEFAULT);
	struct prefix p = subnet_of(f);
	struct route_node *rn = route_node_lookup(table, &p);
	struct route_entry *re;
	uint32_t metric = 0;

	if (!rn)
		return 0;
	RNODE_FOREACH_RE (rn, re)
		if (CHECK_FLAG(re->flags, ZEBRA_FLAG_SELECTED))
			metric = re->metric;
	route_unlock_node(rn);
	return metric;
}

/* Two routes of the kernel, and the one that is told first, or last, goes first. */
static void two_kernel_routes(const struct family *f)
{
	static const struct {
		const char *name;
		uint32_t first, second, goes, stays;
	} orders[] = {
		{ "100, then 200, 100 goes", LOW, HIGH, LOW, HIGH },
		{ "100, then 200, 200 goes", LOW, HIGH, HIGH, LOW },
		{ "200, then 100, 100 goes", HIGH, LOW, LOW, HIGH },
		{ "200, then 100, 200 goes", HIGH, LOW, HIGH, LOW },
	};
	char name[96];

	address(f, false, true);
	for (size_t i = 0; i < array_size(orders); i++) {
		kernel_route(f, orders[i].first, true);
		kernel_route(f, orders[i].second, true);
		snprintfrr(name, sizeof(name), "%s: both are connected routes, the first is 100",
			   orders[i].name);
		check(f->name, name,
		      connected_routes(f) == (BIT(LOW) | BIT(HIGH)) && selected(f) == LOW);
		kernel_route(f, orders[i].goes, false);
		snprintfrr(name, sizeof(name), "%s: the subnet stays connected by %u",
			   orders[i].name, orders[i].stays);
		check(f->name, name,
		      connected_routes(f) == BIT(orders[i].stays) &&
			      selected(f) == orders[i].stays);
		kernel_route(f, orders[i].stays, false);
		snprintfrr(name, sizeof(name), "%s: it is not connected after the last",
			   orders[i].name);
		check(f->name, name, !connected_routes(f) && !selected(f));
	}

	kernel_route(f, LOW, true);
	kernel_route(f, LOW, true);
	check(f->name, "a route the kernel names twice is one", connected_routes(f) == BIT(LOW));
	kernel_route(f, HIGH, false);
	check(f->name, "it stays when another goes that zebra does not have",
	      connected_routes(f) == BIT(LOW));
	kernel_route(f, LOW, false);
	check(f->name, "it goes with the kernel's", !connected_routes(f));
	address(f, false, false);
}

/* An address without the flag has its own connected route, whatever the kernel has. */
static void beside_an_address(const struct family *f)
{
	address(f, true, true);
	check(f->name, "an address that asks has the connected route",
	      connected_routes(f) == BIT(ASKED));
	kernel_route(f, LOW, true);
	kernel_route(f, HIGH, true);
	check(f->name, "it is the only one beside two of the kernel",
	      connected_routes(f) == BIT(ASKED) && selected(f) == ASKED);
	kernel_route(f, LOW, false);
	kernel_route(f, HIGH, false);
	check(f->name, "it stays when those go", connected_routes(f) == BIT(ASKED));
	address(f, true, false);
	check(f->name, "it goes with the address", !connected_routes(f));

	address(f, false, true);
	kernel_route(f, LOW, true);
	kernel_route(f, HIGH, true);
	asking_address(f, true);
	check(f->name, "an address that asks takes the place of two of the kernel",
	      connected_routes(f) == BIT(ASKED) && selected(f) == ASKED);
	kernel_route(f, HIGH, false);
	kernel_route(f, LOW, false);
	check(f->name, "its route is there when both are gone", connected_routes(f) == BIT(ASKED));
	asking_address(f, false);
	address(f, false, false);
	check(f->name, "none is left without addresses", !connected_routes(f));
}

/* zebra goes through the tables since a device went down, or lost its last IPv4 address */
static void walk(enum rib_update_event event)
{
	if (event == RIB_UPDATE_KERNEL)
		rib_update_handle_vrf_all(event, ZEBRA_ROUTE_KERNEL);
	else
		rib_look_for_lost(ifp, event);
	settle();
}

/* What the kernel drops with a device, or with its last IPv4 address, it does not tell of. */
static void dropped_in_silence(const struct family *f)
{
	bool ipv4 = f->af == AF_INET;

	address(f, false, true);
	kernel_route(f, LOW, true);
	kernel_route(f, HIGH, true);
	rib_look_for_lost(another, RIB_UPDATE_INTERFACE_DOWN);
	settle();
	check(f->name, "the kernel's stay when another device goes down",
	      connected_routes(f) == (BIT(LOW) | BIT(HIGH)));
	UNSET_FLAG(ifp->flags, IFF_UP);
	walk(RIB_UPDATE_INTERFACE_DOWN);
	check(f->name, "the kernel's go with their device", !connected_routes(f) && !selected(f));
	SET_FLAG(ifp->flags, IFF_UP);

	kernel_route(f, LOW, true);
	address(f, false, false);
	walk(RIB_UPDATE_KERNEL_LAST_IPV4_ADDRESS_DELETED);
	check(f->name,
	      ipv4 ? "the kernel's goes with the last address" : "the kernel's stays without one",
	      connected_routes(f) == (ipv4 ? 0 : BIT(LOW)));
	kernel_route(f, LOW, false);

	address(f, true, true);
	UNSET_FLAG(ifp->flags, IFF_UP);
	walk(RIB_UPDATE_INTERFACE_DOWN);
	check(f->name, "the route of an address goes with the address alone",
	      connected_routes(f) == BIT(ASKED));
	SET_FLAG(ifp->flags, IFF_UP);
	address(f, true, false);
}

/*
 * The kernel keeps its route when the device loses the carrier, and tells
 * nothing when that is back. A route can also be told before its device is up.
 */
static void without_a_carrier(const struct family *f)
{
	address(f, false, true);
	UNSET_FLAG(ifp->flags, IFF_RUNNING);
	kernel_route(f, LOW, true);
	check(f->name, "the kernel's is not gone by without a carrier",
	      connected_routes(f) == BIT(LOW) && !goes_by(f));
	SET_FLAG(ifp->flags, IFF_RUNNING);
	walk(RIB_UPDATE_KERNEL);
	check(f->name, "the kernel's is gone by with a carrier", goes_by(f) == LOW);

	UNSET_FLAG(ifp->flags, IFF_RUNNING);
	walk(RIB_UPDATE_INTERFACE_DOWN);
	walk(RIB_UPDATE_KERNEL);
	check(f->name, "the kernel's stays without being gone by when the carrier is lost",
	      connected_routes(f) == BIT(LOW) && !goes_by(f));
	SET_FLAG(ifp->flags, IFF_RUNNING);
	walk(RIB_UPDATE_KERNEL);
	check(f->name, "the kernel's is gone by again when the carrier is back", goes_by(f) == LOW);
	kernel_route(f, LOW, false);
	address(f, false, false);
}

/* The kernel tells of a route for the prefix that somebody made, on link or through a gateway. */
static void made_route(struct prefix *p, struct nexthop *nh, bool comes)
{
	afi_t afi = family2afi(p->family);
	struct nexthop_group *ng;

	if (comes) {
		ng = nexthop_group_new();
		ng->nexthop = nh;
		rib_add_multipath(afi, SAFI_UNICAST, p, NULL,
				  zebra_rib_route_entry_new(VRF_DEFAULT, ZEBRA_ROUTE_KERNEL, 0, 0,
							    0, RT_TABLE_MAIN, LOW, 0, 0, 0),
				  ng, false, false);
		nexthop_group_delete(&ng);
		return;
	}
	connected_kernel_route_goes(VRF_DEFAULT, RT_TABLE_MAIN, afi, p, NULL, nh, LOW);
	rib_delete(afi, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_KERNEL, 0, 0, p, NULL, nh, 0,
		   RT_TABLE_MAIN, LOW, 0, true);
	nexthop_free(nh);
}

/*
 * Whether zebra goes through the tables for an address, or for a route that
 * somebody made: the kernel's route shows that it did.
 */
static bool walks_for(const struct family *f, const char *addr, struct nexthop *nh)
{
	struct prefix p;
	bool walks;

	assert(str2prefix(addr, &p));
	UNSET_FLAG(ifp->flags, IFF_RUNNING);
	kernel_route(f, LOW, true);
	idle();
	SET_FLAG(ifp->flags, IFF_RUNNING);
	assert(!goes_by(f));

	if (nh) {
		struct nexthop *same = nexthop_dup(nh, NULL);

		made_route(&p, nh, true);
		idle();
		walks = goes_by(f) == LOW;
		made_route(&p, same, false);
		settle();
		kernel_route(f, LOW, false);
		return walks;
	}

	if (p.family == AF_INET)
		connected_add_ipv4(ifp, 0, &p.u.prefix4, p.prefixlen, NULL, NULL, ASKED);
	else
		connected_add_ipv6(ifp, 0, &p.u.prefix6, NULL, p.prefixlen, NULL, ASKED);
	idle();
	walks = goes_by(f) == LOW;

	if (p.family == AF_INET)
		connected_delete_ipv4(ifp, 0, &p.u.prefix4, p.prefixlen, NULL);
	else
		connected_delete_ipv6(ifp, &p.u.prefix6, NULL, p.prefixlen);
	settle();
	kernel_route(f, LOW, false);
	return walks;
}

/*
 * The kernel refuses a gateway until its subnet is there. One that is
 * link-local goes by its device, and each device has such an address.
 */
static void walk_for_an_address(const struct family *f)
{
	const char *subnet = f->af == AF_INET ? "198.51.100.0/24" : "2001:db8:1::/64";
	struct prefix gate = subnet_of(f);

	address(f, false, true);
	check(f->name, "an address with a subnet asks for a walk",
	      walks_for(f, f->af == AF_INET ? "198.51.100.1/24" : "2001:db8:1::1/64", NULL));
	if (f->af == AF_INET6)
		check(f->name, "a link-local address asks for none",
		      !walks_for(f, "fe80::1/64", NULL));

	/* the same subnet, for an address without a prefix route */
	check(f->name, "a subnet's route that somebody made asks for a walk",
	      walks_for(f, subnet, nexthop_from_ifindex(IFINDEX, VRF_DEFAULT)));
	assert(inet_pton(f->af, f->asks, &gate.u.prefix) == 1);
	check(f->name, "a route through a gateway asks for none",
	      !walks_for(f, subnet,
			 f->af == AF_INET ? nexthop_from_ipv4_ifindex(&gate.u.prefix4, NULL,
								      IFINDEX, VRF_DEFAULT)
					  : nexthop_from_ipv6_ifindex(&gate.u.prefix6, IFINDEX,
								      VRF_DEFAULT)));
	address(f, false, false);
}

/* Only IPv6 has routes for packets from a prefix. */
static void from_a_prefix(const struct family *f)
{
	static const char from[] = "2001:db8:7::/64";

	address(f, false, true);
	kernel_route(f, LOW, true);
	kernel_route_from(f, from, LOW, true);
	check(f->name, "a route from a prefix is one beside the other",
	      connected_routes(f) == BIT(LOW) && connected_routes_from(f, from) == BIT(LOW));
	kernel_route_from(f, from, LOW, false);
	check(f->name, "it goes with the kernel's", !connected_routes_from(f, from));
	check(f->name, "the other stays", connected_routes(f) == BIT(LOW));
	kernel_route_from(f, from, LOW, true);
	kernel_route(f, LOW, false);
	check(f->name, "the other goes with the kernel's", !connected_routes(f));
	check(f->name, "the one from a prefix stays", connected_routes_from(f, from) == BIT(LOW));
	kernel_route_from(f, from, LOW, false);
	address(f, false, false);
}

/* Every sequence of six: a route of the kernel comes or goes, or the address that asks. */
enum { EV_LOW, EV_HIGH, EV_ASKS, EVENTS };
#define LENGTH 6

static void every_order(const struct family *f)
{
	bool there[EVENTS] = {};
	unsigned int sequences = 1, want = 0;
	bool ok = true;

	for (int i = 0; i < LENGTH; i++)
		sequences *= EVENTS;
	address(f, false, true);
	for (unsigned int seq = 0; ok && seq < sequences; seq++) {
		unsigned int left = seq;

		for (int i = 0; ok && i < LENGTH; i++, left /= EVENTS) {
			unsigned int ev = left % EVENTS;
			uint32_t metric = ev == EV_LOW ? LOW : HIGH;

			there[ev] = !there[ev];
			if (ev == EV_ASKS) {
				asking_address(f, there[ev]);
				/* the kernel does not say again what it has */
				want = there[ev] ? BIT(ASKED) : 0;
			} else {
				kernel_route(f, metric, there[ev]);
				if (!there[EV_ASKS])
					want = there[ev] ? want | BIT(metric) : want & ~BIT(metric);
			}
			ok = connected_routes(f) == want;
			if (!ok)
				printf("  sequence %u, event %d: %#x, not %#x\n", seq, i,
				       connected_routes(f), want);
		}
	}
	check(f->name, "every order: a connected route for each the kernel has, or the address's",
	      ok);
	if (there[EV_LOW])
		kernel_route(f, LOW, false);
	if (there[EV_HIGH])
		kernel_route(f, HIGH, false);
	if (there[EV_ASKS])
		asking_address(f, false);
	address(f, false, false);
}

/* The routes for the subnet in the RIB as text: k is a kernel route, c a connected one. */
static const char *routes(const struct family *f)
{
	struct route_table *table = zebra_vrf_table(family2afi(f->af), SAFI_UNICAST, VRF_DEFAULT);
	static char text[128];
	struct prefix p = subnet_of(f);
	struct route_node *rn = route_node_lookup(table, &p);
	const struct nexthop *nh;
	struct route_entry *re;
	size_t at = 0;

	text[0] = '\0';
	if (!rn)
		return text;
	RNODE_FOREACH_RE (rn, re) {
		if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
			continue;
		at += snprintfrr(text + at, sizeof(text) - at, "%s%c %u", at ? ", " : "",
				 re->type == ZEBRA_ROUTE_CONNECT ? 'c' : 'k', re->metric);
		for (nh = re->nhe->nhg.nexthop; nh; nh = nh->next)
			at += snprintfrr(text + at, sizeof(text) - at, " eth%d%s",
					 nh->ifindex - IFINDEX,
					 nh->type == NEXTHOP_TYPE_IFINDEX ? "" : " gateway");
	}
	route_unlock_node(rn);
	return text;
}

static void check_routes(const struct family *f, const char *name, const char *want)
{
	const char *got = routes(f);

	if (strcmp(got, want))
		printf("  \"%s\", not \"%s\"\n", got, want);
	check(f->name, name, !strcmp(got, want));
}

/* where a route of the kernel goes out */
enum goes_out { ETH0, ETH1, BOTH, GATEWAY, NOWHERE, OBJECT, OBJECT_NOWHERE };

static struct nexthop_group *nexthops_of(const struct family *f, enum goes_out way)
{
	struct nexthop_group *ng = nexthop_group_new();
	struct prefix gate = subnet_of(f);

	if (way == NOWHERE || way == OBJECT_NOWHERE) {
		ng->nexthop = nexthop_from_blackhole(BLACKHOLE_NULL, VRF_DEFAULT);
		return ng;
	}
	if (way == GATEWAY) {
		assert(inet_pton(f->af, f->asks, &gate.u.prefix) == 1);
		ng->nexthop = f->af == AF_INET ? nexthop_from_ipv4_ifindex(&gate.u.prefix4, NULL,
									   IFINDEX, VRF_DEFAULT)
					       : nexthop_from_ipv6_ifindex(&gate.u.prefix6,
									   IFINDEX, VRF_DEFAULT);
		return ng;
	}
	ng->nexthop = nexthop_from_ifindex(way == ETH1 ? ANOTHER : IFINDEX, VRF_DEFAULT);
	if (way == BOTH) {
		ng->nexthop->next = nexthop_from_ifindex(ANOTHER, VRF_DEFAULT);
		ng->nexthop->next->prev = ng->nexthop;
	}
	return ng;
}

/* The id of the nexthop object of the kernel's that a route goes by, 0: of none. */
static uint32_t object_of(const struct family *f, enum goes_out way)
{
	if (way != OBJECT && way != OBJECT_NOWHERE)
		return 0;
	return OBJECTS + way + (f->af == AF_INET6 ? 100 : 0);
}

static void object_told(const struct family *f, enum goes_out way)
{
	struct nexthop_group *ng = nexthops_of(f, way);

	assert(!zebra_nhg_kernel_find(object_of(f, way), ng->nexthop, NULL, 0, VRF_DEFAULT,
				      family2afi(f->af), ZEBRA_ROUTE_KERNEL, 1, NULL));
	nexthop_group_delete(&ng);
}

/* The kernel tells of a route, zebra's queue has not come to it. */
static void route_told(const struct family *f, enum goes_out way, bool replace)
{
	struct route_entry *re = zebra_rib_route_entry_new(VRF_DEFAULT, ZEBRA_ROUTE_KERNEL, 0, 0,
							   object_of(f, way), RT_TABLE_MAIN, LOW,
							   0, 0, 0);
	struct nexthop_group *ng = object_of(f, way) ? NULL : nexthops_of(f, way);
	struct prefix p = subnet_of(f);

	rib_add_multipath(family2afi(f->af), SAFI_UNICAST, &p, NULL, re, ng, false, replace);
	if (ng)
		nexthop_group_delete(&ng);
}

static void route_over(const struct family *f, enum goes_out way, bool replace)
{
	route_told(f, way, replace);
	settle();
}

/* It is deleted: of several nexthops zebra is handed none. */
static void route_gone(const struct family *f, enum goes_out way)
{
	struct nexthop_group *ng = nexthops_of(f, way);
	struct prefix p = subnet_of(f);

	rib_delete(family2afi(f->af), SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_KERNEL, 0, 0, &p,
		   NULL, way == BOTH ? NULL : ng->nexthop, 0, RT_TABLE_MAIN, LOW, 0, true);
	nexthop_group_delete(&ng);
	settle();
}

/* A connected route is one on link, out of one interface. */
static void other_nexthops(const struct family *f)
{
	address(f, false, true);
	route_over(f, BOTH, false);
	check_routes(f, "a route with two nexthops is a kernel route", "k 100 eth0 eth1");
	route_gone(f, BOTH);
	check_routes(f, "a route with two nexthops goes with the kernel's", "");

	route_over(f, GATEWAY, false);
	check_routes(f, "a route through a gateway is a kernel route", "k 100 eth0 gateway");
	route_gone(f, GATEWAY);
	check_routes(f, "a route through a gateway goes with the kernel's", "");
	route_over(f, ETH0, false);
	route_gone(f, GATEWAY);
	check_routes(f, "the connected route stays when one through a gateway goes", "c 100 eth0");

	route_over(f, BOTH, true);
	check_routes(f, "one with two nexthops takes the place of the connected route",
		     "k 100 eth0 eth1");
	route_over(f, ETH0, true);
	check_routes(f, "the connected route takes its place again", "c 100 eth0");
	route_gone(f, ETH0);
	check_routes(f, "nothing is left of what was replaced", "");
	address(f, false, false);
}

/* the kernel says that eth1 has the address that asks, with flags, or that it is gone */
static void another_address(const struct family *f, int flags, bool comes)
{
	struct prefix p = subnet_of(f);

	assert(inet_pton(f->af, f->asks, &p.u.prefix) == 1);
	if (f->af == AF_INET && comes)
		connected_add_ipv4(another, flags, &p.u.prefix4, p.prefixlen, NULL, NULL, ASKED);
	else if (f->af == AF_INET)
		connected_delete_ipv4(another, 0, &p.u.prefix4, p.prefixlen, NULL);
	else if (comes)
		connected_add_ipv6(another, flags, &p.u.prefix6, NULL, p.prefixlen, NULL, ASKED);
	else
		connected_delete_ipv6(another, &p.u.prefix6, NULL, p.prefixlen);
	address_done(another, !comes && f->af == AF_INET);
}

/* What another interface has of the subnet takes nothing from this one. */
static void another_interface(const struct family *f)
{
	static const struct {
		const char *name;
		int flags;
		bool down;
		const char *own;
	} states[] = {
		{ "up", 0, false, "c 300 eth1" },
		{ "down", 0, true, "" },
		{ "tentative", ZEBRA_IFA_TENTATIVE, false, "" },
		{ "a duplicate", ZEBRA_IFA_DADFAILED, false, "" },
	};
	char name[128], want[64];

	for (size_t i = 0; i < array_size(states); i++) {
		const char *sep = states[i].own[0] ? ", " : "";

		if (states[i].down)
			UNSET_FLAG(another->flags, IFF_UP);
		address(f, false, true);
		another_address(f, states[i].flags, true);
		route_over(f, ETH0, false);
		snprintfrr(name, sizeof(name), "eth1 has an address that is %s: eth0 is connected",
			   states[i].name);
		snprintfrr(want, sizeof(want), "c 100 eth0%s%s", sep, states[i].own);
		check_routes(f, name, want);
		route_gone(f, ETH0);
		address(f, false, false);

		/* a route somebody made, out of an interface without an address */
		route_over(f, ETH0, false);
		snprintfrr(name, sizeof(name), "eth1 has an address that is %s: eth0 has a route",
			   states[i].name);
		snprintfrr(want, sizeof(want), "k 100 eth0%s%s", sep, states[i].own);
		check_routes(f, name, want);
		another_address(f, 0, false);
		snprintfrr(name, sizeof(name),
			   "the address of eth1 that was %s goes: eth0 has its route",
			   states[i].name);
		check_routes(f, name, "k 100 eth0");
		SET_FLAG(another->flags, IFF_UP);
		if (!states[i].down) {
			/* the kernel told of a route out of eth1 before the address */
			route_told(f, ETH1, false);
			another_address(f, states[i].flags, true);
			snprintfrr(name, sizeof(name),
				   "eth1 gets an address that is %s: a route out of it makes way",
				   states[i].name);
			snprintfrr(want, sizeof(want), "%s%sk 100 eth0", states[i].own, sep);
			check_routes(f, name, want);
			another_address(f, 0, false);
		}
		route_gone(f, ETH0);
	}
}

/*
 * A device goes down, or loses its last IPv4 address, while the route the
 * kernel told of before waits in the queue.
 */
static void dropped_while_it_waits(const struct family *f)
{
	struct in_addr elsewhere = { .s_addr = htonl(0xcb007101) }; /* 203.0.113.1 */
	bool ipv4 = f->af == AF_INET;

	/* eth1 keeps an address of its own */
	if (ipv4)
		connected_add_ipv4(another, 0, &elsewhere, 24, NULL, NULL, ASKED);
	address(f, false, true);
	route_told(f, ETH0, false);
	UNSET_FLAG(ifp->flags, IFF_UP);
	walk(RIB_UPDATE_INTERFACE_DOWN);
	check_routes(f, "a route that waits goes with its device", "");
	route_gone(f, ETH0);

	SET_FLAG(ifp->flags, IFF_UP);
	route_told(f, ETH0, false);
	UNSET_FLAG(ifp->flags, IFF_UP);
	rib_look_for_lost(ifp, RIB_UPDATE_INTERFACE_DOWN);
	SET_FLAG(ifp->flags, IFF_UP);
	settle();
	check_routes(f, "it goes also when the device is up again by its turn", "");

	route_told(f, ETH0, false);
	UNSET_FLAG(ifp->flags, IFF_UP);
	rib_look_for_lost(ifp, RIB_UPDATE_INTERFACE_DOWN);
	SET_FLAG(ifp->flags, IFF_UP);
	route_told(f, ETH0, false);
	settle();
	check_routes(f, "one told after that stays", "c 100 eth0");
	route_gone(f, ETH0);

	route_told(f, ETH1, false);
	route_told(f, GATEWAY, false);
	UNSET_FLAG(ifp->flags, IFF_UP);
	walk(RIB_UPDATE_INTERFACE_DOWN);
	check_routes(f, "one that waits over another device stays", "k 100 eth1");
	SET_FLAG(ifp->flags, IFF_UP);
	route_gone(f, ETH1);

	/* the kernel put the one over eth0 in the place of the other */
	route_over(f, ETH1, false);
	route_told(f, ETH0, true);
	UNSET_FLAG(ifp->flags, IFF_UP);
	walk(RIB_UPDATE_INTERFACE_DOWN);
	check_routes(f, "what the one that waits replaced does not come back", "");
	SET_FLAG(ifp->flags, IFF_UP);

	route_told(f, ETH0, false);
	address(f, false, false);
	rib_look_for_lost(ifp, RIB_UPDATE_KERNEL_LAST_IPV4_ADDRESS_DELETED);
	settle();
	check_routes(f,
		     ipv4 ? "a route that waits goes with the last address"
			  : "a route that waits stays without an address",
		     ipv4 ? "" : "c 100 eth0");
	route_gone(f, ETH0);
	if (ipv4)
		connected_delete_ipv4(another, 0, &elsewhere, 24, NULL);
	settle();
}

/* a route of the kernel's, and what eth0 has: the quiet address, an IPv4 address elsewhere */
static const struct row {
	const char *name;
	enum goes_out way;
	bool quiet, elsewhere;
} rows[] = {
	{ "on link, with its address", ETH0, true, true },
	{ "on link, with another address", ETH0, false, true },
	{ "on link, without an address", ETH0, false, false },
	{ "through a gateway", GATEWAY, true, true },
	{ "over two interfaces", BOTH, false, true },
	{ "by an object, with an address", OBJECT, false, true },
	{ "by an object, without an address", OBJECT, false, false },
	{ "to nowhere", NOWHERE, false, true },
	{ "to nowhere by an object", OBJECT_NOWHERE, false, true },
};

enum loss { DEVICE, CARRIER, LAST_IPV4, ANOTHER_DEVICE, ANOTHERS_LAST_IPV4, LOSSES };

static const char *const losses[] = {
	[DEVICE] = "eth0 goes down",
	[CARRIER] = "eth0 loses the carrier",
	[LAST_IPV4] = "eth0 loses the last IPv4 address",
	[ANOTHER_DEVICE] = "eth1 goes down",
	[ANOTHERS_LAST_IPV4] = "eth1 loses the last IPv4 address",
};

/*
 * What Linux does. It keeps a route while one nexthop is left, an object goes
 * with the carrier too, and only a route with nexthops of its own needs an
 * IPv4 address on the device, from the moment on the last one goes.
 */
static bool linux_keeps(const struct family *f, const struct row *row, enum loss loss)
{
	if (row->way == BOTH || row->way == NOWHERE || row->way == OBJECT_NOWHERE)
		return true;
	switch (loss) {
	case DEVICE:
		return false;
	case CARRIER:
		return row->way != OBJECT;
	case LAST_IPV4:
		return f->af != AF_INET || row->way == OBJECT;
	case ANOTHER_DEVICE:
	case ANOTHERS_LAST_IPV4:
	case LOSSES:
		break;
	}
	return true;
}

static void elsewhere(struct interface *on, bool comes)
{
	/* 203.0.113.1 and 198.51.100.1 */
	struct in_addr addr = { .s_addr = htonl(on == ifp ? 0xcb007101 : 0xc6336401) };

	if (comes)
		connected_add_ipv4(on, 0, &addr, 24, NULL, NULL, ASKED);
	else
		connected_delete_ipv4(on, 0, &addr, 24, NULL);
}

static void quiet_goes(const struct family *f)
{
	struct prefix p = subnet_of(f);

	assert(inet_pton(f->af, f->quiet, &p.u.prefix) == 1);
	connected_delete_ipv4(ifp, 0, &p.u.prefix4, p.prefixlen, NULL);
}

/* The loss reaches zebra, or is over. An address does not come back. */
static void lose(const struct family *f, const struct row *row, enum loss loss, bool over)
{
	struct interface *of = loss == DEVICE || loss == CARRIER || loss == LAST_IPV4 ? ifp
										      : another;
	uint64_t flags = loss == CARRIER ? IFF_RUNNING | IFF_LOWER_UP : IFF_UP;

	if (loss == LAST_IPV4 || loss == ANOTHERS_LAST_IPV4) {
		if (over)
			return;
		if (loss == LAST_IPV4 && row->quiet && f->af == AF_INET)
			quiet_goes(f);
		elsewhere(loss == LAST_IPV4 ? ifp : another, false);
		rib_look_for_lost(of, RIB_UPDATE_KERNEL_LAST_IPV4_ADDRESS_DELETED);
	} else if (over) {
		SET_FLAG(of->flags, flags);
		rib_update_handle_vrf_all(RIB_UPDATE_KERNEL, ZEBRA_ROUTE_KERNEL);
	} else {
		UNSET_FLAG(of->flags, flags);
		rib_look_for_lost(of, RIB_UPDATE_INTERFACE_DOWN);
		rib_update(RIB_UPDATE_KERNEL, ZEBRA_ROUTE_ALL);
	}
}

static void one_loss(const struct family *f, const struct row *row, enum loss loss, bool waits)
{
	bool had_quiet = row->quiet, had_elsewhere = row->elsewhere && loss != LAST_IPV4, ok;
	char before[64], name[160];
	const char *want;

	elsewhere(another, true);
	if (row->elsewhere)
		elsewhere(ifp, true);
	if (row->quiet)
		address(f, false, true);
	idle();
	if (object_of(f, row->way))
		object_told(f, row->way);

	/* what zebra makes of it when nothing is lost */
	route_told(f, row->way, false);
	idle();
	strlcpy(before, routes(f), sizeof(before));
	if (waits) {
		route_gone(f, row->way);
		assert(!routes(f)[0]);
		route_told(f, row->way, false);
	}

	lose(f, row, loss, false);
	idle();
	want = linux_keeps(f, row, loss) ? before : "";
	ok = before[0] && !strcmp(routes(f), want);
	if (!ok)
		printf("  \"%s\", not \"%s\"\n", routes(f), want);
	lose(f, row, loss, true);
	idle();
	if (strcmp(routes(f), want)) {
		printf("  after its return \"%s\", not \"%s\"\n", routes(f), want);
		ok = false;
	}
	/* the gateway is of a subnet that nothing leads to */
	if (want[0] && row->way != GATEWAY && goes_by(f) != LOW) {
		printf("  after its return it is not gone by\n");
		ok = false;
	}
	snprintfrr(name, sizeof(name), "a route %s%s, %s: it %s", row->name,
		   waits ? ", that waits" : "", losses[loss], want[0] ? "stays" : "goes");
	check(f->name, name, ok);

	if (routes(f)[0])
		route_gone(f, row->way);
	if (had_quiet && !(loss == LAST_IPV4 && f->af == AF_INET))
		address(f, false, false);
	if (had_elsewhere)
		elsewhere(ifp, false);
	if (loss != ANOTHERS_LAST_IPV4)
		elsewhere(another, false);
	idle();
}

/* zebra has what the kernel has, whatever is lost, also when the route waited then */
static void every_loss(const struct family *f)
{
	for (size_t i = 0; i < array_size(rows); i++)
		for (enum loss loss = DEVICE; loss < LOSSES; loss++) {
			if (loss == LAST_IPV4 && !rows[i].elsewhere)
				continue;
			one_loss(f, &rows[i], loss, false);
			one_loss(f, &rows[i], loss, true);
		}
}

/*
 * What happens to a device, one thing after another, with an IPv4 route of the
 * kernel's over both. The model is fib_sync_down_dev() and fib_sync_up() in
 * net/ipv4/fib_semantics.c: a nexthop is dead from the loss of the link or of
 * the last IPv4 address on, until the link or an address comes. It is alive
 * where the route was given without an address. The route goes when both are
 * dead. The kernel tells of none of it. To replace the route by the very same
 * is nothing to it: it tells of nothing and a dead nexthop stays dead. Replaced
 * by any other it has new nexthops, and all of them are alive
 * (fib_table_insert() in net/ipv4/fib_trie.c).
 */
enum happens { LINK0, LINK1, ADDRESS0, ADDRESS1, GIVEN, HAPPENS };

static const char *const happenings[] = {
	[LINK0] = "link of eth0",	[LINK1] = "link of eth1", [ADDRESS0] = "address of eth0",
	[ADDRESS1] = "address of eth1", [GIVEN] = "given again",
};

#define IN_A_ROW 5

struct linux_nexthop {
	struct interface *ifp;
	bool up, address, dead;
};

static void nexthop_happens(struct linux_nexthop *nh, bool link)
{
	bool *what = link ? &nh->up : &nh->address;

	*what = !*what;
	if (!*what)
		nh->dead = true;
	else if (nh->up)
		nh->dead = false;

	if (!link) {
		elsewhere(nh->ifp, nh->address);
	} else if (nh->up) {
		SET_FLAG(nh->ifp->flags, IFF_UP);
		if_up(nh->ifp, true);
	} else {
		UNSET_FLAG(nh->ifp->flags, IFF_UP);
		if_down(nh->ifp);
	}
	idle();
}

static bool one_row(const struct family *f, const bool *addresses, const enum happens *row)
{
	struct linux_nexthop nexthops[] = {
		{ .ifp = ifp, .up = true, .address = addresses[0] },
		{ .ifp = another, .up = true, .address = addresses[1] },
	};
	bool there = true, ok = true;

	for (size_t i = 0; i < array_size(nexthops); i++)
		if (nexthops[i].address)
			elsewhere(nexthops[i].ifp, true);
	idle();
	route_told(f, BOTH, false);
	idle();

	for (size_t at = 0; at < IN_A_ROW && ok; at++) {
		if (row[at] != GIVEN) {
			nexthop_happens(&nexthops[row[at] == LINK1 || row[at] == ADDRESS1],
					row[at] == LINK0 || row[at] == LINK1);
			there = there && !(nexthops[0].dead && nexthops[1].dead);
		} else if (!there && nexthops[0].up && nexthops[1].up) {
			route_told(f, BOTH, false);
			idle();
			nexthops[0].dead = nexthops[1].dead = false;
			there = true;
		} else if (nexthops[0].up && nexthops[1].up) {
			/* it is replaced by one that differs in what zebra does not look at */
			route_told(f, BOTH, true);
			idle();
			nexthops[0].dead = nexthops[1].dead = false;
		}
		ok = !strcmp(routes(f), there ? "k 100 eth0 eth1" : "");
		if (ok)
			continue;
		printf("  the kernel has %s, zebra \"%s\" after:", there ? "it" : "none",
		       routes(f));
		for (size_t i = 0; i <= at; i++)
			printf("%s %s", i ? "," : "", happenings[row[i]]);
		printf("\n");
	}

	if (routes(f)[0])
		route_gone(f, BOTH);
	for (size_t i = 0; i < array_size(nexthops); i++) {
		if (!nexthops[i].up)
			nexthop_happens(&nexthops[i], true);
		if (nexthops[i].address)
			nexthop_happens(&nexthops[i], false);
	}
	return ok;
}

static void losses_in_a_row(const struct family *f)
{
	static const struct {
		const char *name;
		bool addresses[2];
	} starts[] = {
		{ "both have an address", { true, true } },
		{ "eth0 has none", { false, true } },
		{ "none has one", { false, false } },
	};
	enum happens row[IN_A_ROW];
	size_t all = 1;
	char name[128];

	for (size_t i = 0; i < IN_A_ROW; i++)
		all *= HAPPENS;
	for (size_t i = 0; i < array_size(starts); i++) {
		bool ok = true;

		/* the first row that is not so tells enough */
		for (size_t n = 0; n < all && ok; n++) {
			for (size_t at = 0, rest = n; at < IN_A_ROW; at++, rest /= HAPPENS)
				row[at] = rest % HAPPENS;
			ok = one_row(f, starts[i].addresses, row);
		}
		snprintfrr(name, sizeof(name),
			   "a route over two interfaces, given while %s, through all that happens",
			   starts[i].name);
		check(f->name, name, ok);
	}
}

static void main_tables(struct zebra_vrf *zvrf)
{
	zvrf->table_id = RT_TABLE_MAIN;
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
		for (safi_t safi = SAFI_UNICAST; safi <= SAFI_MULTICAST; safi++)
			zvrf->table[afi][safi] = zebra_router_get_table(zvrf, RT_TABLE_MAIN, afi,
									safi);
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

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
	struct vrf *def;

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
	main_tables(def->info);
	/* nothing takes the requests, and the route queue is not to wait for that */
	dplane_set_in_queue_limit(UINT32_MAX, true);
	zrouter.ribq->spec.hold = 0;

	rib_lost_check_set(true);
	ifp = if_get_by_name("eth0", VRF_DEFAULT, VRF_DEFAULT_NAME);
	if_set_index(ifp, IFINDEX);
	ifp->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	another = if_get_by_name("eth1", VRF_DEFAULT, VRF_DEFAULT_NAME);
	if_set_index(another, ANOTHER);
	another->flags = ifp->flags;
	SET_FLAG(another->status, ZEBRA_INTERFACE_ACTIVE);

	for (size_t i = 0; i < array_size(families); i++) {
		const char *name = families[i].name;

		two_kernel_routes(&families[i]);
		beside_an_address(&families[i]);
		dropped_in_silence(&families[i]);
		without_a_carrier(&families[i]);
		walk_for_an_address(&families[i]);
		if (families[i].af == AF_INET6)
			from_a_prefix(&families[i]);
		every_order(&families[i]);
		other_nexthops(&families[i]);
		another_interface(&families[i]);
		dropped_while_it_waits(&families[i]);
		every_loss(&families[i]);
		if (families[i].af == AF_INET)
			losses_in_a_row(&families[i]);
		check(name, "what a walk over all routes finds is found from the device",
		      rib_lost_check_get().looks && !rib_lost_check_get().missed);
		check(name, "each route is on the list of its group", !rib_lists_wrong());
	}

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
