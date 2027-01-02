// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The connected and local routes zebra makes from the addresses of an
 * interface: one connected route for a subnet while a usable address asks
 * for it, one local route for a host while a usable address has it.
 *
 * Each scenario has two or three addresses. From every state they can be in,
 * every event happens: an address is configured, confirmed by the kernel,
 * tentative, a duplicate, gone, not configured any more, the link goes down
 * and up, the interface moves into another VRF, its VRF gets its table back,
 * the kernel has a route of its own for the subnet and deletes it, zebra
 * starts again. What zebra told the RIB is taken by the linker's wrap and
 * compared with what the kernel's messages call for.
 *
 * What becomes of a route the kernel has of its own is asked for every pair of
 * states of the addresses on its interface, beside those on another one.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/nexthop_group.h"
#include "lib/prefix.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"

#include "zebra/connected.h"
#include "zebra/connected_rules.h"
#include "zebra/interface.h"
#include "zebra/redistribute.h"
#include "zebra/rib.h"
#include "zebra/rtadv.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_if_addr.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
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

#define SLOTS	3
#define IFINDEX 7
#define ANOTHER 8
#define RED	5

/* an address of a scenario */
struct address {
	const char *prefix;
	const char *peer;
	bool noprefixroute;
	uint32_t metric;
	/* IPv6: the kernel made it from another one of its subnet */
	bool temporary;
};

struct scenario {
	const char *name;
	struct address address[SLOTS];
	/* events beyond those of the addresses and the link */
	bool vrf, dad, kernel_route;
};

enum heard {
	NOT_THERE,
	CONFIRMED,
	TENTATIVE,
	DUPLICATE,
};

enum kernel_route {
	NO_ROUTE,
	KERNEL_ROUTE,
	ADOPTED_ROUTE,
};

/* what the messages so far say, kept by the test alone */
static struct {
	struct {
		enum heard heard;
		bool configured;
		/* its place in the order the addresses came in */
		unsigned int since;
	} slot[SLOTS];
	unsigned int clock;
	bool down, red;
	/* the kernel has a route of its own for the subnet of the first address */
	bool kernel_has;
	enum kernel_route kernel_route;
} said;

/* the routes zebra told the RIB of */
struct told {
	vrf_id_t vrf_id;
	safi_t safi;
	int type;
	struct prefix p;
	uint32_t metric;
	/* a route of the kernel, which alone can say that it goes */
	bool kernel;
};

static struct told rib[32];
static unsigned int nrib;
static bool said_again;
/* how often zebra looked for unicast routes of the kernel that are to make way */
static unsigned int claims;

/* what the RIB does wrong with what it is told, to see that the test sees it */
enum fault {
	NO_FAULT,
	CONNECTED_LOST,
	CONNECTED_KEPT,
	LOCAL_LOST,
	LOCAL_KEPT,
	METRIC_WRONG,
	MULTICAST_LOST,
	TOLD_TWICE,
	KERNEL_KEPT,
	NFAULTS,
};

static enum fault fault;

static struct vrf *vrfs[2];
static struct zebra_vrf zvrfs[2];
static struct interface *ifp;
static struct zebra_if zif;
static const struct scenario *scenario;

static struct told *rib_find(vrf_id_t vrf_id, safi_t safi, int type, const struct prefix *p)
{
	for (unsigned int i = 0; i < nrib; i++)
		if (rib[i].vrf_id == vrf_id && rib[i].safi == safi && rib[i].type == type &&
		    prefix_same(&rib[i].p, p))
			return &rib[i];
	return NULL;
}

static void rib_forget(struct told *route)
{
	if (route)
		*route = rib[--nrib];
}

static void rib_note(vrf_id_t vrf_id, safi_t safi, int type, const struct prefix *p,
		     uint32_t metric)
{
	struct told *route = rib_find(vrf_id, safi, type, p);

	if (route && route->metric == metric)
		said_again = true;
	if (!route) {
		assert(nrib < array_size(rib));
		route = &rib[nrib++];
	}
	*route = (struct told){ .vrf_id = vrf_id, .safi = safi, .type = type, .metric = metric };
	prefix_copy(&route->p, p);
}

__typeof__(rib_add) __wrap_rib_add;
__typeof__(rib_delete) __wrap_rib_delete, __real_rib_delete;
__typeof__(rib_meta_queue_early_route_cleanup) __wrap_rib_meta_queue_early_route_cleanup;

int __wrap_rib_add(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type, unsigned short instance,
		   uint32_t flags, struct prefix *p, struct prefix_ipv6 *src_p,
		   const struct nexthop *nh, uint32_t nhe_id, uint32_t table_id, uint32_t metric,
		   uint32_t mtu, uint8_t distance, route_tag_t tag, bool startup, bool replace)
{
	assert(nh->ifindex == IFINDEX && table_id == zvrfs[vrf_id == RED].table_id);
	if ((fault == CONNECTED_LOST && type == ZEBRA_ROUTE_CONNECT) ||
	    (fault == LOCAL_LOST && type == ZEBRA_ROUTE_LOCAL) ||
	    (fault == MULTICAST_LOST && safi == SAFI_MULTICAST))
		return 0;
	rib_note(vrf_id, safi, type, p, fault == METRIC_WRONG ? metric + 1 : metric);
	if (fault == TOLD_TWICE)
		rib_note(vrf_id, safi, type, p, metric);
	return 0;
}

void __wrap_rib_delete(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type, unsigned short instance,
		       uint32_t flags, const struct prefix *p, const struct prefix_ipv6 *src_p,
		       const struct nexthop *nh, uint32_t nhe_id, uint32_t table_id,
		       uint32_t metric, uint8_t distance, bool fromkernel)
{
	struct told *route;

	assert(nh->ifindex == IFINDEX);
	if ((fault == CONNECTED_KEPT && type == ZEBRA_ROUTE_CONNECT) ||
	    (fault == LOCAL_KEPT && type == ZEBRA_ROUTE_LOCAL))
		return;
	route = rib_find(vrf_id, safi, type, p);
	if (route && fromkernel && !(route->kernel && route->metric == metric))
		return;
	rib_forget(route);
}

/* zebra makes way for its own route */
void __wrap_rib_meta_queue_early_route_cleanup(const struct prefix *p, afi_t afi, safi_t safi,
					       vrf_id_t vrf_id, uint32_t table, int type,
					       ifindex_t ifindex)
{
	assert(ifindex == IFINDEX);
	claims += safi == SAFI_UNICAST;
	if (fault != KERNEL_KEPT)
		rib_forget(rib_find(vrf_id, safi, type, p));
}

/* the rest of zebra hears of addresses too, which is not looked at here */
__typeof__(zebra_interface_address_add_update) __wrap_zebra_interface_address_add_update;
__typeof__(zebra_interface_address_delete_update) __wrap_zebra_interface_address_delete_update;
__typeof__(rtadv_add_prefix) __wrap_rtadv_add_prefix;
__typeof__(rtadv_delete_prefix) __wrap_rtadv_delete_prefix;
__typeof__(dplane_intf_addr_unset) __wrap_dplane_intf_addr_unset;

void __wrap_zebra_interface_address_add_update(struct interface *i, struct connected *ifc)
{
}

void __wrap_zebra_interface_address_delete_update(struct interface *i, struct connected *ifc)
{
}

void __wrap_rtadv_add_prefix(struct zebra_if *z, const struct prefix_ipv6 *p)
{
}

void __wrap_rtadv_delete_prefix(struct zebra_if *z, const struct prefix *p)
{
}

enum zebra_dplane_result __wrap_dplane_intf_addr_unset(const struct interface *i,
						       const struct connected *ifc,
						       uint32_t request)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* the slots of the scenario as prefixes */
static struct {
	struct prefix address, peer, subnet, host;
} parsed[SLOTS];

static void parse(const struct scenario *what)
{
	scenario = what;
	memset(parsed, 0, sizeof(parsed));
	for (int i = 0; i < SLOTS && what->address[i].prefix; i++) {
		assert(str2prefix(what->address[i].prefix, &parsed[i].address));
		parsed[i].subnet = parsed[i].host = parsed[i].address;
		if (what->address[i].peer) {
			assert(str2prefix(what->address[i].peer, &parsed[i].peer));
			parsed[i].subnet = parsed[i].peer;
		}
		apply_mask(&parsed[i].subnet);
		parsed[i].host.prefixlen = prefix_blen(&parsed[i].host) * 8;
	}
}

static struct prefix address_of(int i)
{
	return parsed[i].address;
}

static bool peer_of(int i, struct prefix *p)
{
	*p = parsed[i].peer;
	return scenario->address[i].peer;
}

static struct prefix subnet_of(int i)
{
	return parsed[i].subnet;
}

static struct prefix host_of(int i)
{
	return parsed[i].host;
}

static bool same_subnet(int i, int j)
{
	return prefix_same(&parsed[i].subnet, &parsed[j].subnet);
}

/* what the messages call for */

/*
 * IPv4: the first of its subnet that came. The others follow it. IPv6: each
 * one but a temporary one, which has no route but that of its origin.
 */
static bool is_primary(int i)
{
	if (said.slot[i].heard == NOT_THERE)
		return false;
	if (subnet_of(i).family == AF_INET6)
		return !scenario->address[i].temporary;
	for (int j = 0; j < SLOTS && scenario->address[j].prefix; j++)
		if (j != i && said.slot[j].heard != NOT_THERE && same_subnet(i, j) &&
		    said.slot[j].since < said.slot[i].since)
			return false;
	return true;
}

/* the address i asks for the route of its subnet, usable or not */
static bool asks(int i)
{
	bool declined = false;

	if (said.slot[i].heard == NOT_THERE && !said.slot[i].configured)
		return false;
	if (said.slot[i].heard != NOT_THERE && scenario->address[i].noprefixroute)
		return false;
	if (is_primary(i))
		return true;
	for (int j = 0; j < SLOTS && scenario->address[j].prefix; j++) {
		if (!same_subnet(i, j) || !is_primary(j))
			continue;
		if (!scenario->address[j].noprefixroute)
			return true;
		declined = true;
	}
	/* a secondary becomes the primary, a temporary address does not */
	return !declined && !(said.slot[i].heard != NOT_THERE && scenario->address[i].temporary);
}

static bool usable(int i)
{
	return !said.down && said.slot[i].heard == CONFIRMED;
}

static uint32_t metric_of(int i)
{
	uint32_t metric = scenario->address[i].metric;

	return metric == (uint32_t)METRIC_MAX ? (uint32_t)ifp->metric : metric;
}

/* the address the route of the subnet of i comes from, -1: there is none */
static int route_from(int i)
{
	int best = -1;

	for (int j = 0; j < SLOTS && scenario->address[j].prefix; j++) {
		if (!same_subnet(i, j) || !usable(j) || !asks(j))
			continue;
		if (best < 0 || (is_primary(j) && !is_primary(best)) ||
		    (is_primary(j) == is_primary(best) && metric_of(j) < metric_of(best)))
			best = j;
	}
	return best;
}

static bool host_used(int i)
{
	for (int j = 0; j < SLOTS && scenario->address[j].prefix; j++) {
		if (prefix_same(&parsed[i].host, &parsed[j].host) && usable(j))
			return true;
	}
	return false;
}

static bool subnet_asked(int i)
{
	for (int j = 0; j < SLOTS && scenario->address[j].prefix; j++)
		if (same_subnet(i, j) && asks(j))
			return true;
	return false;
}

/* a usable address of the subnet leaves the route to the kernel */
static bool subnet_left(int i)
{
	for (int j = 0; j < SLOTS && scenario->address[j].prefix; j++)
		if (same_subnet(i, j) && usable(j) && !asks(j))
			return true;
	return false;
}

static bool subnet_known(int i)
{
	for (int j = 0; j < SLOTS && scenario->address[j].prefix; j++)
		if (same_subnet(i, j) &&
		    (said.slot[j].heard != NOT_THERE || said.slot[j].configured))
			return true;
	return false;
}

/* what is wrong with what zebra told the RIB, NULL: nothing */
static const char *wrong(void)
{
	static const safi_t safis[] = { SAFI_UNICAST, SAFI_MULTICAST };
	unsigned int expected = 0;
	struct prefix seen[2 * SLOTS];
	vrf_id_t vrf_id = said.red ? RED : VRF_DEFAULT;

	if (said_again)
		return "the RIB is told what it has";
	for (int i = 0; i < SLOTS && scenario->address[i].prefix; i++) {
		struct prefix subnet = subnet_of(i), host = host_of(i);
		int from = route_from(i);
		bool adopted = from < 0 && same_subnet(i, 0) && said.kernel_route == ADOPTED_ROUTE;
		bool local = host_used(i), counted[2] = {};

		for (int j = 0; j < i; j++) {
			counted[0] |= prefix_same(&seen[2 * j], &subnet);
			counted[1] |= prefix_same(&seen[2 * j + 1], &host);
		}
		seen[2 * i] = subnet;
		seen[2 * i + 1] = host;

		for (size_t s = 0; s < array_size(safis); s++) {
			/* the kernel's route is a unicast one */
			bool want = from >= 0 || (adopted && safis[s] == SAFI_UNICAST);
			struct told *c = rib_find(vrf_id, safis[s], ZEBRA_ROUTE_CONNECT, &subnet);
			struct told *l = rib_find(vrf_id, safis[s], ZEBRA_ROUTE_LOCAL, &host);

			if (want && !c)
				return "no connected route";
			if (!want && c)
				return "a stale connected route";
			if (from >= 0 && c->metric != metric_of(from))
				return "the metric of the connected route";
			if (local && !l)
				return "no local route";
			if (!local && l)
				return "a stale local route";
			expected += (want && !counted[0]) + (local && !counted[1]);
		}
	}

	struct prefix subnet = subnet_of(0);
	struct told *kernel = rib_find(vrf_id, SAFI_UNICAST, ZEBRA_ROUTE_KERNEL, &subnet);

	if (!!kernel != (said.kernel_route == KERNEL_ROUTE))
		return kernel ? "a kernel route beside the connected one" : "no kernel route";
	expected += !!kernel;
	return nrib == expected ? NULL : "a route in another VRF or for another prefix";
}

/* the events */

enum event_kind {
	CONFIGURE,
	CONFIRM,
	BECOMES_TENTATIVE,
	BECOMES_DUPLICATE,
	GOES,
	UNCONFIGURE,
	LINK_DOWN,
	LINK_UP,
	VRF_MOVE,
	TABLE_BACK,
	KERNEL_ROUTE_COMES,
	KERNEL_ROUTE_GOES,
	ZEBRA_RESTARTS,
	NKINDS,
};

static void up_event(int i)
{
	if (!said.down && said.kernel_route == KERNEL_ROUTE && same_subnet(i, 0) && subnet_asked(i))
		said.kernel_route = NO_ROUTE;
}

static void kernel_says(int i, enum heard heard)
{
	const struct address *a = &scenario->address[i];
	struct prefix p = address_of(i), peer;
	bool has_peer = peer_of(i, &peer);
	int flags = (a->noprefixroute ? ZEBRA_IFA_NOPREFIXROUTE : 0) |
		    (has_peer ? ZEBRA_IFA_PEER : 0) |
		    (heard == TENTATIVE ? ZEBRA_IFA_TENTATIVE : 0) |
		    (heard == DUPLICATE ? ZEBRA_IFA_DADFAILED : 0) |
		    (a->temporary ? ZEBRA_IFA_SECONDARY : 0);
	/* zebra hears nothing new when the kernel says it again */
	bool again = p.family == AF_INET6 && said.slot[i].heard == heard;

	if (said.slot[i].heard != heard) {
		said.slot[i].heard = heard;
		said.slot[i].since = ++said.clock;
	}
	if (p.family == AF_INET) {
		/* Linux marks a secondary itself */
		if (!is_primary(i))
			SET_FLAG(flags, ZEBRA_IFA_SECONDARY);
		connected_add_ipv4(ifp, flags, &p.u.prefix4,
				   has_peer ? peer.prefixlen : p.prefixlen,
				   has_peer ? &peer.u.prefix4 : NULL, NULL, a->metric);
	} else {
		connected_add_ipv6(ifp, flags, &p.u.prefix6, NULL, p.prefixlen, NULL, a->metric);
	}
	if (!again)
		up_event(i);
}

/* The kernel answers a delete behind its message that the address is gone */
static void kernel_answers(void)
{
	const struct zif_addr_if facts = { .device = true };
	struct connected *ifc;

	frr_each_safe (if_connected, ifp->connected, ifc) {
		if (zif_addr_answered(ifc, ifc->request, false, &facts) != ZIF_ADDR_ENDS)
			continue;
		if_connected_del(ifp->connected, ifc);
		connected_free(&ifc);
	}
}

static void kernel_deletes(int i)
{
	struct prefix p = address_of(i), peer;

	said.slot[i].heard = NOT_THERE;
	if (p.family == AF_INET6)
		connected_delete_ipv6(ifp, &p.u.prefix6, NULL, p.prefixlen);
	else if (peer_of(i, &peer))
		connected_delete_ipv4(ifp, ZEBRA_IFA_PEER, &p.u.prefix4, peer.prefixlen,
				      &peer.u.prefix4);
	else
		connected_delete_ipv4(ifp, 0, &p.u.prefix4, p.prefixlen, NULL);
	kernel_answers();
}

static void configured(int i, bool yes)
{
	struct prefix p = address_of(i), peer;
	bool has_peer = peer_of(i, &peer);

	said.slot[i].configured = yes;
	if (p.family == AF_INET6 && yes)
		if_ipv6_address_install(ifp, &p);
	else if (p.family == AF_INET6)
		if_ipv6_address_uninstall(ifp, &p);
	else if (yes)
		if_ip_address_install(ifp, &p, NULL, has_peer ? &peer : NULL);
	else
		if_ip_address_uninstall(ifp, &p, has_peer ? &peer : NULL);
}

/* as zebra does with an interface that comes up and goes down */
static void addresses_up(void)
{
	struct connected *ifc;

	frr_each (if_connected, ifp->connected, ifc)
		connected_up(ifp, ifc);
	for (int i = 0; i < SLOTS && scenario->address[i].prefix; i++)
		if (said.slot[i].heard != NOT_THERE)
			up_event(i);
}

static void addresses_down(void)
{
	struct connected *ifc;

	frr_each_safe (if_connected, ifp->connected, ifc)
		connected_down(ifp, ifc);
}

static void link_is(bool down)
{
	said.down = down;
	ifp->flags = down ? 0 : IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
}

static struct zebra_vrf *zvrf_now(void)
{
	return &zvrfs[said.red];
}

static void kernel_route_comes(void)
{
	struct nexthop_group *ng = nexthop_group_new();
	struct prefix p = subnet_of(0);
	struct zebra_vrf *zvrf = zvrf_now();
	struct route_entry *re = zebra_rib_route_entry_new(zvrf->vrf->vrf_id, ZEBRA_ROUTE_KERNEL,
							   0, 0, 0, zvrf->table_id, 0, 0, 0, 0);

	said.kernel_has = true;
	if ((!subnet_asked(0) || subnet_left(0)) && route_from(0) < 0) {
		if (subnet_known(0))
			said.kernel_route = ADOPTED_ROUTE;
		else if (said.kernel_route == NO_ROUTE)
			said.kernel_route = KERNEL_ROUTE;
	}

	ng->nexthop = nexthop_from_ifindex(IFINDEX, zvrf->vrf->vrf_id);
	if (rib_add_multipath(family2afi(p.family), SAFI_UNICAST, &p, NULL, re, ng, false,
			      false) >= 0) {
		rib_note(zvrf->vrf->vrf_id, SAFI_UNICAST, re->type, &p, 0);
		rib_find(zvrf->vrf->vrf_id, SAFI_UNICAST, re->type, &p)->kernel = true;
	}
	nexthop_group_delete(&ng);
	meta_queue_free(zrouter.mq, zvrf);
}

static void kernel_route_goes(void)
{
	struct zebra_vrf *zvrf = zvrf_now();
	struct prefix p = subnet_of(0);
	struct nexthop *nh = nexthop_from_ifindex(IFINDEX, zvrf->vrf->vrf_id);

	said.kernel_has = false;
	said.kernel_route = NO_ROUTE;
	rib_forget(rib_find(zvrf->vrf->vrf_id, SAFI_UNICAST, ZEBRA_ROUTE_KERNEL, &p));
	__real_rib_delete(family2afi(p.family), SAFI_UNICAST, zvrf->vrf->vrf_id,
			  ZEBRA_ROUTE_KERNEL, 0, 0, &p, NULL, nh, 0, zvrf->table_id, 0, 0, true);
	nexthop_free(nh);
	meta_queue_free(zrouter.mq, zvrf);
}

/* an interface without addresses, as at the start of zebra */
static void no_addresses(void)
{
	struct connected *ifc;

	for (int i = 0; i < SLOTS && scenario->address[i].prefix; i++) {
		if (said.slot[i].configured)
			configured(i, false);
		if (said.slot[i].heard != NOT_THERE)
			kernel_deletes(i);
	}
	while ((ifc = if_connected_pop(ifp->connected)))
		connected_free(&ifc);
	nrib = 0;
}

static void zebra_restarts(void)
{
	__typeof__(said) before = said;

	no_addresses();
	memset(&said.slot, 0, sizeof(said.slot));
	said.kernel_route = NO_ROUTE;
	/* it reads the kernel's addresses, then its routes, then it is configured */
	for (unsigned int since = 0; since <= before.clock; since++)
		for (int i = 0; i < SLOTS && scenario->address[i].prefix; i++)
			if (before.slot[i].heard != NOT_THERE && before.slot[i].since == since)
				kernel_says(i, before.slot[i].heard);
	if (before.kernel_has)
		kernel_route_comes();
	for (int i = 0; i < SLOTS && scenario->address[i].prefix; i++)
		if (before.slot[i].configured)
			configured(i, true);
}

/* false: the event cannot happen now */
static bool happens(unsigned int event)
{
	enum event_kind kind = event / SLOTS;
	int i = event % SLOTS;

	if (kind >= LINK_DOWN && i)
		return false;
	if (!scenario->address[i].prefix)
		return false;

	switch (kind) {
	case CONFIGURE:
		if (said.slot[i].configured)
			return false;
		configured(i, true);
		break;
	case CONFIRM:
		kernel_says(i, CONFIRMED);
		break;
	case BECOMES_TENTATIVE:
	case BECOMES_DUPLICATE:
		if (!scenario->dad)
			return false;
		kernel_says(i, kind == BECOMES_TENTATIVE ? TENTATIVE : DUPLICATE);
		break;
	case GOES:
		if (said.slot[i].heard == NOT_THERE)
			return false;
		kernel_deletes(i);
		break;
	case UNCONFIGURE:
		if (!said.slot[i].configured)
			return false;
		configured(i, false);
		if (said.slot[i].heard != NOT_THERE)
			kernel_deletes(i);
		break;
	case LINK_DOWN:
		if (said.down)
			return false;
		link_is(true);
		addresses_down();
		break;
	case LINK_UP:
		if (!said.down)
			return false;
		link_is(false);
		addresses_up();
		break;
	case VRF_MOVE:
		if (!scenario->vrf || said.down)
			return false;
		if (said.kernel_has)
			kernel_route_goes();
		addresses_down();
		said.red = !said.red;
		if_update_to_new_vrf(ifp, said.red ? RED : VRF_DEFAULT);
		addresses_up();
		break;
	case TABLE_BACK:
		if (!scenario->vrf || said.down || said.kernel_has)
			return false;
		nrib = 0;
		addresses_up();
		break;
	case KERNEL_ROUTE_COMES:
		if (!scenario->kernel_route || said.kernel_has)
			return false;
		kernel_route_comes();
		break;
	case KERNEL_ROUTE_GOES:
		if (!said.kernel_has)
			return false;
		kernel_route_goes();
		break;
	case ZEBRA_RESTARTS:
		zebra_restarts();
		break;
	case NKINDS:
		return false;
	}
	/* zebra's own route takes the place of the kernel's */
	if (route_from(0) >= 0)
		said.kernel_route = NO_ROUTE;
	return true;
}

/* every state, found by the events that lead to it */

#define PATH 24

struct state {
	uint8_t path[PATH];
	uint8_t length;
	char key[96];
};

static struct state *states;
static unsigned int nstates, maxstates;
static unsigned int buckets[1 << 18], *chain;

static void start(void)
{
	no_addresses();
	if (said.red)
		if_update_to_new_vrf(ifp, VRF_DEFAULT);
	memset(&said, 0, sizeof(said));
	link_is(false);
	said_again = false;
}

/* all that zebra and the test go on from */
static void key_of(char *key, size_t size)
{
	const struct connected *ifc;
	int at = snprintfrr(key, size, "%d%d%d%d", said.down, said.red, said.kernel_has,
			    said.kernel_route);

	frr_each (if_connected_const, ifp->connected, ifc) {
		int i = 0;
		struct prefix p, d;

		for (; i < SLOTS && scenario->address[i].prefix; i++) {
			p = address_of(i);
			if (peer_of(i, &d))
				p.prefixlen = IPV4_MAX_BITLEN;
			if (prefix_same(&p, ifc->address) &&
			    (!ifc->destination || prefix_same(&d, ifc->destination)))
				break;
		}
		at += snprintfrr(key + at, size - at, "/%d%d%x,%x", i, i < SLOTS && is_primary(i),
				 ifc->conf, ifc->flags);
	}
	assert((size_t)at < size);
}

static bool state_is_new(const char *key)
{
	uint32_t hash = 2166136261u;

	for (const char *c = key; *c; c++)
		hash = (hash ^ (uint8_t)*c) * 16777619u;
	hash %= array_size(buckets);
	for (unsigned int s = buckets[hash]; s; s = chain[s - 1])
		if (!strcmp(states[s - 1].key, key))
			return false;
	if (nstates == maxstates) {
		maxstates = maxstates ? 2 * maxstates : 1024;
		states = realloc(states, maxstates * sizeof(*states));
		chain = realloc(chain, maxstates * sizeof(*chain));
	}
	chain[nstates] = buckets[hash];
	buckets[hash] = ++nstates;
	memset(&states[nstates - 1], 0, sizeof(*states));
	strlcpy(states[nstates - 1].key, key, sizeof(states->key));
	return true;
}

static const char *const event_names[NKINDS] = {
	"configured", "confirmed", "tentative", "duplicate", "gone",	     "unconfigured",
	"down",	      "up",	   "vrf",	"table",     "kernel route", "no kernel route",
	"restart",
};

/* from every state every event: the first thing that is wrong, NULL: nothing */
static const char *walk(const struct scenario *what)
{
	const char *why = NULL;
	char key[96];

	parse(what);
	nstates = 0;
	memset(buckets, 0, sizeof(buckets));
	start();
	key_of(key, sizeof(key));
	state_is_new(key);

	for (unsigned int s = 0; s < nstates && !why; s++) {
		/* zebra and the test stand in it: an event that cannot happen leaves them there */
		bool in_state = false;

		for (unsigned int event = 0; event < NKINDS * SLOTS && !why; event++) {
			struct state from = states[s];

			if (!in_state) {
				start();
				for (unsigned int i = 0; i < from.length; i++)
					happens(from.path[i]);
			}
			in_state = !happens(event);
			if (in_state)
				continue;
			why = wrong();
			if (why && fault == NO_FAULT) {
				printf("  %s: %s after", what->name, why);
				for (unsigned int i = 0; i <= from.length; i++) {
					unsigned int e = i < from.length ? from.path[i] : event;

					printf(" %s", event_names[e / SLOTS]);
					if (e / SLOTS < LINK_DOWN)
						printf(" %c", 'a' + e % SLOTS);
					printf(",");
				}
				printf("\n");
			}
			key_of(key, sizeof(key));
			if (!why && state_is_new(key)) {
				assert(from.length < PATH);
				from.path[from.length++] = event;
				memcpy(states[nstates - 1].path, from.path, PATH);
				states[nstates - 1].length = from.length;
			}
		}
	}
	start();
	return why;
}

#define NONE METRIC_MAX

static const struct scenario scenarios[] = {
	{ "two IPv4 addresses of a subnet",
	  { { "192.0.2.1/24", NULL, false, NONE }, { "192.0.2.2/24", NULL, false, NONE } },
	  .vrf = true,
	  .kernel_route = true },
	{ "three IPv4 addresses of a subnet",
	  { { "192.0.2.1/24", NULL, false, NONE },
	    { "192.0.2.2/24", NULL, false, NONE },
	    { "192.0.2.3/24", NULL, false, NONE } } },
	{ "IPv4 addresses with metrics",
	  { { "192.0.2.1/24", NULL, false, 100 },
	    { "192.0.2.2/24", NULL, false, 50 },
	    { "192.0.2.3/24", NULL, false, NONE } } },
	{ "IPv4, one asks for no route",
	  { { "192.0.2.1/24", NULL, true, NONE }, { "192.0.2.2/24", NULL, false, NONE } },
	  .vrf = true,
	  .kernel_route = true },
	{ "IPv4, none asks for a route",
	  { { "192.0.2.1/24", NULL, true, NONE }, { "192.0.2.2/24", NULL, true, NONE } },
	  .vrf = true,
	  .kernel_route = true },
	{ "an IPv4 address with two prefix lengths",
	  { { "192.0.2.1/24", NULL, false, NONE },
	    { "192.0.2.1/32", NULL, false, NONE },
	    { "192.0.2.2/24", NULL, false, NONE } } },
	{ "an IPv4 address with two peers",
	  { { "192.0.2.1/32", "198.51.100.1/32", false, NONE },
	    { "192.0.2.1/32", "198.51.100.2/32", false, NONE } },
	  .vrf = true,
	  .kernel_route = true },
	{ "two IPv6 addresses of a subnet",
	  { { "2001:db8::1/64", NULL, false, NONE }, { "2001:db8::2/64", NULL, false, NONE } },
	  .vrf = true,
	  .dad = true,
	  .kernel_route = true },
	{ "three IPv6 addresses of a subnet",
	  { { "2001:db8::1/64", NULL, false, NONE },
	    { "2001:db8::2/64", NULL, false, NONE },
	    { "2001:db8::3/64", NULL, false, NONE } } },
	{ "IPv6 addresses with metrics",
	  { { "2001:db8::1/64", NULL, false, 100 }, { "2001:db8::2/64", NULL, false, 50 } },
	  .dad = true },
	{ "IPv6, one asks for no route",
	  { { "2001:db8::1/64", NULL, true, NONE }, { "2001:db8::2/64", NULL, false, NONE } },
	  .vrf = true,
	  .dad = true,
	  .kernel_route = true },
	{ "the IPv6 subnet of zeros",
	  { { "::5/64", NULL, false, NONE }, { "::6/64", NULL, false, NONE } } },
	{ "IPv6, a temporary address beside two others, one asks for no route",
	  { { "2001:db8::1/64", NULL, true, NONE },
	    { "2001:db8::2/64", NULL, false, NONE },
	    { "2001:db8::3/64", NULL, false, NONE, true } },
	  .dad = true,
	  .kernel_route = true },
};

/* the states an address can be in, for the addresses of an interface */
enum standing { NONE_THERE, USABLE, IN_DAD, DAD_FAILED, IS_DOWN, UNCONFIRMED, NSTANDINGS };

static const char *const standing_names[NSTANDINGS] = {
	"none", "usable", "tentative", "duplicate", "down", "unconfirmed",
};

/* one address that asks for its subnet's route, and one that asks for none */
struct standings {
	enum standing asks, declines;
};

/* the next of all of them, false: that was the last */
static bool next_standings(struct standings *s)
{
	if (++s->asks < NSTANDINGS)
		return true;
	s->asks = NONE_THERE;
	/* what the kernel said of an address goes with it */
	return ++s->declines < UNCONFIRMED;
}

static void add_standing(struct interface *i, const char *prefix, enum standing standing, int flags)
{
	static const int confs[NSTANDINGS] = {
		[USABLE] = ZEBRA_IFC_REAL,
		[IN_DAD] = ZEBRA_IFC_REAL,
		[DAD_FAILED] = ZEBRA_IFC_REAL,
		[IS_DOWN] = ZEBRA_IFC_REAL | ZEBRA_IFC_DOWN,
		[UNCONFIRMED] = ZEBRA_IFC_CONFIGURED,
	};
	struct connected *ifc;

	if (standing == NONE_THERE)
		return;
	ifc = connected_new();
	ifc->ifp = i;
	ifc->conf = confs[standing];
	ifc->flags = flags | (standing == IN_DAD ? ZEBRA_IFA_TENTATIVE : 0) |
		     (standing == DAD_FAILED ? ZEBRA_IFA_DADFAILED : 0);
	ifc->address = prefix_new();
	assert(str2prefix(prefix, ifc->address));
	if_connected_add_tail(i->connected, ifc);
}

static void set_standings(struct interface *i, const struct standings *s, bool ipv4)
{
	struct connected *ifc;

	while ((ifc = if_connected_pop(i->connected)))
		connected_free(&ifc);
	add_standing(i, ipv4 ? "192.0.2.1/24" : "2001:db8::1/64", s->declines,
		     ZEBRA_IFA_NOPREFIXROUTE);
	/* for IPv4 it is the secondary of the other one */
	add_standing(i, ipv4 ? "192.0.2.2/24" : "2001:db8::2/64", s->asks,
		     ipv4 && s->declines ? ZEBRA_IFA_SECONDARY : 0);
}

/* what becomes of the kernel's route out of an interface with these addresses */
static enum connected_kernel_route call_for(const struct standings *s, bool ipv4)
{
	/* beside one that asks for none a secondary has no say, nor has one not confirmed */
	bool asks = s->asks && !(s->declines && (ipv4 || s->asks == UNCONFIRMED));

	if (!s->asks && !s->declines)
		return CONNECTED_KERNEL_KEEP;
	if (asks && s->asks == USABLE)
		return CONNECTED_KERNEL_DROP;
	if (asks && s->declines != USABLE)
		return CONNECTED_KERNEL_DROP;
	return CONNECTED_KERNEL_ADOPT;
}

static bool every_pair(struct interface *another, bool ipv4)
{
	struct standings here, there;
	struct prefix subnet;
	bool ok = true;

	assert(str2prefix(ipv4 ? "192.0.2.0/24" : "2001:db8::/64", &subnet));
	memset(&here, 0, sizeof(here));
	do {
		set_standings(ifp, &here, ipv4);
		memset(&there, 0, sizeof(there));
		do {
			enum connected_kernel_route route;

			set_standings(another, &there, ipv4);
			route = connected_kernel_route(vrfs[0], &subnet, IFINDEX);
			if (ok && route != call_for(&here, ipv4)) {
				printf("  %d, not %d: here %s asks, %s does not, there %s asks, %s does not\n",
				       route, call_for(&here, ipv4), standing_names[here.asks],
				       standing_names[here.declines], standing_names[there.asks],
				       standing_names[there.declines]);
				ok = false;
			}
			/* a gateway's, or one of several nexthops */
			if (ok &&
			    connected_kernel_route(vrfs[0], &subnet, 0) != CONNECTED_KERNEL_KEEP) {
				printf("  a route of no single interface: here %s asks, there %s asks\n",
				       standing_names[here.asks], standing_names[there.asks]);
				ok = false;
			}
		} while (next_standings(&there));
	} while (next_standings(&here));

	memset(&here, 0, sizeof(here));
	set_standings(ifp, &here, ipv4);
	set_standings(another, &here, ipv4);
	return ok;
}

/* a RIB that loses or keeps what it should not is seen, and named */
static const struct {
	const char *name, *seen;
} faults[NFAULTS] = {
	[CONNECTED_LOST] = { "a connected route that is not told", "no connected route" },
	[CONNECTED_KEPT] = { "a connected route that stays", "a stale connected route" },
	[LOCAL_LOST] = { "a local route that is not told", "no local route" },
	[LOCAL_KEPT] = { "a local route that stays", "a stale local route" },
	[METRIC_WRONG] = { "another metric", "the metric of the connected route" },
	[MULTICAST_LOST] = { "a route for unicast only", "no connected route" },
	[TOLD_TWICE] = { "a route told twice", "the RIB is told what it has" },
	[KERNEL_KEPT] = { "a kernel route that stays", "a kernel route beside the connected one" },
};

static void make_vrf(int i, vrf_id_t vrf_id, const char *name, uint32_t table_id)
{
	vrfs[i] = vrf_get(vrf_id, name);
	zvrfs[i].vrf = vrfs[i];
	zvrfs[i].table_id = table_id;
	vrfs[i]->info = &zvrfs[i];
}

int main(int argc, char **argv)
{
	struct interface *another;
	unsigned int total = 0;

	/* a crash keeps the results before it */
	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	zebra_rib_init();
	make_vrf(0, VRF_DEFAULT, VRF_DEFAULT_NAME, RT_TABLE_MAIN);
	make_vrf(1, RED, "red", 1000);

	ifp = if_get_by_name("eth0", VRF_DEFAULT, VRF_DEFAULT_NAME);
	if_set_index(ifp, IFINDEX);
	ifp->metric = 7;
	zif.ifp = ifp;
	zif.ipv4_subnets = route_table_init();
	ifp->info = &zif;
	another = if_get_by_name("eth1", VRF_DEFAULT, VRF_DEFAULT_NAME);
	if_set_index(another, ANOTHER);

	for (size_t i = 0; i < array_size(scenarios); i++) {
		check(scenarios[i].name, !walk(&scenarios[i]));
		total += nstates;
	}
	printf("%u states\n", total);

	check("IPv4: the addresses of its own interface decide on a route of the kernel",
	      every_pair(another, true));
	check("IPv6: the addresses of its own interface decide on a route of the kernel",
	      every_pair(another, false));

	parse(&scenarios[0]);
	start();
	claims = 0;
	kernel_says(0, CONFIRMED);
	check("the kernel's routes are looked for once when an address comes", claims == 1);
	start();

	for (fault = NO_FAULT + 1; fault < NFAULTS; fault++) {
		const char *seen = walk(&scenarios[0]);

		check(faults[fault].name, seen && !strcmp(seen, faults[fault].seen));
	}

	printf("end.\n");
	return failed;
}
