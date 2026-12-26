// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Address linked list routine.
 * Copyright (C) 1997, 98 Kunihiro Ishiguro
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "prefix.h"
#include "linklist.h"
#include "if.h"
#include "table.h"
#include "rib.h"
#include "table.h"
#include "log.h"
#include "memory.h"

#include "vty.h"
#include "zebra/debug.h"
#include "zebra/zserv.h"
#include "zebra/redistribute.h"
#include "zebra/interface.h"
#include "zebra/connected.h"
#include "zebra/connected_rules.h"
#include "zebra/rtadv.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_trace.h"

/*
 * This function goes through and handles the deletion of a kernel route that happened
 * to be the exact same as the connected route, so that the connected route wins.
 * This can happen during processing if we happen to receive events in a slightly
 * unexpected order.  This is similar to code in the other direction where if we
 * have a kernel route don't install it if it perfectly matches a connected route.
 * A route of the kernel over another interface, or through a gateway, stays.
 */
static void connected_subnet_claim(const struct interface *ifp, const struct prefix *p)
{
	struct zebra_vrf *zvrf = ifp->vrf->info;
	afi_t afi = family2afi(p->family);
	struct route_table *table = zebra_vrf_table(afi, SAFI_UNICAST, ifp->vrf->vrf_id);
	const struct nexthop *nh;
	struct route_entry *re;
	struct route_node *rn;

	/*
	 * Needs to be early as that the actual route_node may not exist yet
	 */
	rib_meta_queue_early_route_cleanup(p, afi, SAFI_UNICAST, ifp->vrf->vrf_id, zvrf->table_id,
					   ZEBRA_ROUTE_KERNEL, ifp->ifindex);

	rn = table ? route_node_lookup(table, p) : NULL;
	if (!rn)
		return;

	RNODE_FOREACH_RE (rn, re) {
		nh = re->nhe->nhg.nexthop;
		if (re->type != ZEBRA_ROUTE_KERNEL || CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED) ||
		    connected_route_ifindex(nh) != ifp->ifindex)
			continue;
		rib_delete(afi, SAFI_UNICAST, ifp->vrf->vrf_id, ZEBRA_ROUTE_KERNEL, re->instance,
			   re->flags, p, NULL, nh, 0, zvrf->table_id, re->metric, re->distance,
			   false);
	}
	route_unlock_node(rn);
}

/* The route of type for p, out of ifp, comes with metric or goes, for unicast and multicast. */
static void connected_route_tell(const struct interface *ifp, int type, struct prefix *p, bool add,
				 uint32_t metric)
{
	static const safi_t safis[] = { SAFI_UNICAST, SAFI_MULTICAST };
	struct zebra_vrf *zvrf = ifp->vrf->info;
	afi_t afi = family2afi(p->family);
	uint32_t flags = 0;
	struct nexthop nh = {
		.type = NEXTHOP_TYPE_IFINDEX,
		.ifindex = ifp->ifindex,
		.vrf_id = ifp->vrf->vrf_id,
		.weight = add ? 1 : 0,
	};

	/*
	 * Since we are hand creating the connected routes
	 * in our main routing table, *if* we are working
	 * in an offloaded environment then we need to
	 * pretend like the route is offloaded so everything
	 * else will work
	 */
	if (add && zrouter.zav.asic_offloaded)
		flags |= ZEBRA_FLAG_OFFLOADED;

	for (size_t i = 0; i < array_size(safis); i++) {
		if (add)
			rib_add(afi, safis[i], ifp->vrf->vrf_id, type, 0, flags, p, NULL, &nh, 0,
				zvrf->table_id, metric, 0, 0, 0, false, true);
		else
			rib_delete(afi, safis[i], ifp->vrf->vrf_id, type, 0, 0, p, NULL, &nh, 0,
				   zvrf->table_id, 0, 0, false);
	}
}

/* What the subnet and the host of an address call for, at one moment. */
struct connected_routes {
	bool has_subnet, has_host;
	struct prefix subnet, host;
	/* the addresses the connected and the local route come from, NULL: there is none */
	const struct connected *subnet_from, *host_from;
	uint32_t metric;
};

static struct connected_routes connected_routes_of(const struct connected *ifc,
						   const struct connected *without)
{
	struct connected_routes routes = {};

	routes.has_subnet = connected_subnet(ifc, &routes.subnet);
	routes.has_host = connected_host(ifc, &routes.host);
	if (routes.has_subnet)
		routes.subnet_from = connected_subnet_source(ifc->ifp, &routes.subnet, without);
	if (routes.subnet_from)
		routes.metric = connected_metric(routes.subnet_from);
	if (routes.has_host)
		routes.host_from = connected_host_source(ifc->ifp, &routes.host, without);
	return routes;
}

/*
 * An address of ifp changed. The RIB hears of what is other than before, and
 * hears of a connected or local route from nowhere else.
 */
static void connected_routes_changed(struct interface *ifp, struct connected_routes *before,
				     struct connected_routes *after)
{
	struct zebra_vrf *zvrf = ifp->vrf->info;
	bool subnet = !before->subnet_from != !after->subnet_from ||
		      before->metric != after->metric;
	bool host = !before->host_from != !after->host_from;

	if (subnet && after->subnet_from)
		connected_subnet_claim(ifp, &after->subnet);
	if (subnet)
		connected_route_tell(ifp, ZEBRA_ROUTE_CONNECT, &after->subnet, after->subnet_from,
				     after->metric);
	/*
	 * The kernel refuses a gateway whose subnet is not there yet. One that
	 * is link-local goes by its device.
	 */
	if (subnet && after->subnet_from &&
	    !(after->subnet.family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&after->subnet.u.prefix6)))
		zebra_if_usable_from_now(ifp);
	if (host)
		connected_route_tell(ifp, ZEBRA_ROUTE_LOCAL, &after->host, after->host_from, 0);

	/* Schedule LSP forwarding entries for processing, if appropriate. */
	if ((subnet || host) && ifp->vrf->vrf_id == VRF_DEFAULT) {
		if (IS_ZEBRA_DEBUG_MPLS)
			zlog_debug("IF %s (%s:%u:%u)%pFX address change, scheduling MPLS processing",
				   ifp->name, ifp->vrf->name, ifp->vrf->vrf_id, zvrf->table_id,
				   &after->subnet);
		mpls_mark_lsps_for_processing(zvrf, &after->subnet);
	}
}

/* communicate the withdrawal of a connected address */
static void connected_withdraw(struct connected *ifc)
{
	if (!ifc)
		return;

	/* Update interface address information to protocol daemon. */
	if (CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL)) {
		/* the next address of the subnet may become its primary */
		struct connected_routes before = connected_routes_of(ifc, NULL), after;

		zebra_interface_address_delete_update(ifc->ifp, ifc);

		if (ifc->address->family == AF_INET)
			if_subnet_delete(ifc->ifp, ifc);

		SET_FLAG(ifc->conf, ZEBRA_IFC_DOWN);
		UNSET_FLAG(ifc->conf, ZEBRA_IFC_REAL);
		after = connected_routes_of(ifc, ifc);
		if (ifc->ifp->vrf->info)
			connected_routes_changed(ifc->ifp, &before, &after);
	}

	/* The address is not in the kernel anymore, so clear the flag */
	UNSET_FLAG(ifc->conf, ZEBRA_IFC_QUEUED);

	/* with a request out it can be about an older one: the answer ends it then */
	if (!CHECK_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED) && !ifc->request) {
		if_connected_del(ifc->ifp->connected, ifc);
		connected_free(&ifc);
	}
}

static void connected_counts(struct interface *ifp, struct connected *ifc,
			     const struct connected *without);

static void connected_announce(struct interface *ifp, struct connected *ifc)
{
	if (!ifc)
		return;

	if (!if_is_loopback(ifp) && ifc->address->family == AF_INET) {
		if (ifc->address->prefixlen == IPV4_MAX_BITLEN)
			SET_FLAG(ifc->flags, ZEBRA_IFA_UNNUMBERED);
		else
			UNSET_FLAG(ifc->flags, ZEBRA_IFA_UNNUMBERED);
	}

	if_connected_add_tail(ifp->connected, ifc);

	/* Update interface address information to protocol daemon. */
	if (ifc->address->family == AF_INET)
		if_subnet_add(ifp, ifc);

	zebra_interface_address_add_update(ifp, ifc);

	if (zebra_if_is_usable(ifp)) {
		/* up from here on, before it was not there */
		SET_FLAG(ifc->conf, ZEBRA_IFC_DOWN);
		connected_counts(ifp, ifc, ifc);
	}
}

/* If same interface address is already exist... */
struct connected *connected_check(struct interface *ifp,
				  union prefixconstptr pu)
{
	const struct prefix *p = pu.p;
	struct connected *ifc;

	frr_each (if_connected, ifp->connected, ifc)
		if (prefix_same(ifc->address, p))
			return ifc;

	return NULL;
}

/* same, but with peer address */
struct connected *connected_check_ptp(struct interface *ifp,
				      union prefixconstptr pu,
				      union prefixconstptr du)
{
	const struct prefix *p = pu.p;
	const struct prefix *d = du.p;
	struct connected *ifc;

	frr_each (if_connected, ifp->connected, ifc) {
		if (!prefix_same(ifc->address, p))
			continue;
		if (!CONNECTED_PEER(ifc) && !d)
			return ifc;
		if (CONNECTED_PEER(ifc) && d
		    && prefix_same(ifc->destination, d))
			return ifc;
	}

	return NULL;
}

/* Check if two ifc's describe the same address in the same state */
static int connected_same(struct connected *ifc1, struct connected *ifc2)
{
	if (ifc1->ifp != ifc2->ifp)
		return 0;

	if (ifc1->flags != ifc2->flags)
		return 0;

	/* whether the clients have it is no part of the address */
	if ((ifc1->conf ^ ifc2->conf) & ~ZEBRA_IFC_TOLD)
		return 0;

	if (ifc1->destination)
		if (!ifc2->destination)
			return 0;
	if (ifc2->destination)
		if (!ifc1->destination)
			return 0;

	if (ifc1->destination && ifc2->destination)
		if (!prefix_same(ifc1->destination, ifc2->destination))
			return 0;

	return 1;
}

/* Handle changes to addresses and send the necessary announcements
 * to clients. */
static void connected_update(struct interface *ifp, struct connected *ifc)
{
	struct connected *current;

	/* Check same connected route. */
	current = connected_check_ptp(ifp, ifc->address, ifc->destination);
	if (current) {
		if (CHECK_FLAG(current->conf, ZEBRA_IFC_CONFIGURED))
			SET_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED);
		/*
		 * The message can be about an older request than the one that is out: that one
		 * goes over to the new object.
		 */
		ifc->request = current->request;
		ifc->request_again = current->request_again;
		ifc->request_delete = current->request_delete;

		/* Avoid spurious withdraws, this might be just the kernel
		 * 'reflecting'
		 * back an address we have already added.
		 */
		if (connected_same(current, ifc)) {
			/* nothing to do */
			connected_free(&ifc);
			return;
		}

		/* Clear the configured flag on the old ifc, so it will be freed
		 * by
		 * connected withdraw. */
		UNSET_FLAG(current->conf, ZEBRA_IFC_CONFIGURED);
		current->request = 0;
		connected_withdraw(
			current); /* implicit withdraw - freebsd does this */
	}

	/* If the connected is new or has changed, announce it, if it is usable
	 */
	if (CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL))
		connected_announce(ifp, ifc);
}

/*
 * The address counts from now on, before the subnet was as without it (NULL: it
 * was there, but down). One that counted already has its routes told again: the
 * RIB may have lost them with its table.
 */
static void connected_counts(struct interface *ifp, struct connected *ifc,
			     const struct connected *without)
{
	struct zebra_vrf *zvrf = ifp->vrf->info;
	struct connected_routes before, after;
	bool was_up;

	if (!zvrf) {
		flog_err(
			EC_ZEBRA_VRF_NOT_FOUND,
			"%s: Received Up for interface but no associated zvrf: %s(%d)",
			__func__, ifp->vrf->name, ifp->vrf->vrf_id);
		return;
	}
	if (!CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL))
		return;

	was_up = !CHECK_FLAG(ifc->conf, ZEBRA_IFC_DOWN);
	before = connected_routes_of(ifc, without);
	UNSET_FLAG(ifc->conf, ZEBRA_IFC_DOWN);

	after = connected_routes_of(ifc, NULL);
	if (was_up && before.subnet_from == ifc) {
		before.subnet_from = NULL;
		before.metric = 0;
	}
	if (was_up && before.host_from == ifc)
		before.host_from = NULL;

	/*
	 * A kernel route that would match the connected route makes way when that
	 * is told. For an address in duplicate address detection none is told, and
	 * the kernel's goes all the same: we don't want upper level protocols to be
	 * using it either since the prefix is still tentative.
	 */
	if (after.has_subnet && !after.subnet_from && connected_subnet_asked(ifp, &after.subnet))
		connected_subnet_claim(ifp, &after.subnet);

	if (IS_ZEBRA_DEBUG_KERNEL &&
	    CHECK_FLAG(ifc->flags, ZEBRA_IFA_TENTATIVE | ZEBRA_IFA_DADFAILED))
		zlog_debug("interface %s (%s:%u:%u)%pFX is in %s%s state, no route comes from it",
			   ifp->name, ifp->vrf->name, ifp->vrf->vrf_id, zvrf->table_id,
			   ifc->address,
			   CHECK_FLAG(ifc->flags, ZEBRA_IFA_TENTATIVE) ? "tentative" : "",
			   CHECK_FLAG(ifc->flags, ZEBRA_IFA_DADFAILED) ? " DAD failed" : "");

	connected_routes_changed(ifp, &before, &after);
}

void connected_up(struct interface *ifp, struct connected *ifc)
{
	connected_counts(ifp, ifc, NULL);
}

/*
 * The link of the device went, or its last IPv4 address: the kernel's own IPv4
 * routes over it lose that nexthop, and go with the last one, in silence. The
 * walk that finds them comes later and only the last time is known then, so a
 * walk that still waits for an earlier one is done first.
 */
void connected_ipv4_dead(struct interface *ifp, bool with_link)
{
	struct zebra_if *zif = ifp->info;

	if (zif->ipv4_dead.from)
		rib_update_ipv4_lost_now(zif->ipv4_dead.to ? zif->ipv4_dead.to : UINT64_MAX);
	zif->ipv4_dead.from = zebra_router_get_next_sequence();
	zif->ipv4_dead.to = 0;
	zif->ipv4_dead.with_link = with_link;
}

/* An address or the link is back. What went with the link waits for the link. */
void connected_ipv4_alive(struct interface *ifp, bool with_link)
{
	struct zebra_if *zif = ifp->info;

	if (zif->ipv4_dead.from && !zif->ipv4_dead.to && zif->ipv4_dead.with_link == with_link)
		zif->ipv4_dead.to = zebra_router_get_next_sequence();
}

/* Add connected IPv4 route to the interface. */
void connected_add_ipv4(struct interface *ifp, int flags,
			const struct in_addr *addr, uint16_t prefixlen,
			const struct in_addr *dest, const char *label,
			uint32_t metric)
{
	struct prefix_ipv4 *p;
	struct connected *ifc;

	if (!ipv4_ietf_unicast_valid(addr))
		return;

	/* Make connected structure. */
	ifc = connected_new();
	ifc->ifp = ifp;
	ifc->flags = flags;
	ifc->metric = metric;
	/* If we get a notification from the kernel,
	 * we can safely assume the address is known to the kernel */
	SET_FLAG(ifc->conf, ZEBRA_IFC_QUEUED);
	if (!zebra_if_is_usable(ifp))
		SET_FLAG(ifc->conf, ZEBRA_IFC_DOWN);

	/* Allocate new connected address. */
	p = prefix_ipv4_new();
	p->family = AF_INET;
	p->prefix = *addr;
	p->prefixlen =
		CHECK_FLAG(flags, ZEBRA_IFA_PEER) ? IPV4_MAX_BITLEN : prefixlen;
	ifc->address = (struct prefix *)p;

	/* If there is a peer address. */
	if (CONNECTED_PEER(ifc)) {
		/* validate the destination address */
		if (dest) {
			p = prefix_ipv4_new();
			p->family = AF_INET;
			p->prefix = *dest;
			p->prefixlen = prefixlen;
			ifc->destination = (struct prefix *)p;

			if (IPV4_ADDR_SAME(addr, dest))
				flog_warn(
					EC_ZEBRA_IFACE_SAME_LOCAL_AS_PEER,
					"interface %s has same local and peer address %pI4, routing protocols may malfunction",
					ifp->name, addr);
		} else {
			zlog_debug(
				"%s called for interface %s with peer flag set, but no peer address supplied",
				__func__, ifp->name);
			UNSET_FLAG(ifc->flags, ZEBRA_IFA_PEER);
		}
	}

	/* no destination address was supplied */
	if (!dest && (prefixlen == IPV4_MAX_BITLEN) && if_is_pointopoint(ifp))
		zlog_debug(
			"PtP interface %s with addr %pI4/%d needs a peer address",
			ifp->name, addr, prefixlen);

	/* Label of this address. */
	if (label)
		ifc->label = XSTRDUP(MTYPE_CONNECTED_LABEL, label);

	/* For all that I know an IPv4 address is always ready when we receive
	 * the notification. So it should be safe to set the REAL flag here. */
	SET_FLAG(ifc->conf, ZEBRA_IFC_REAL);

	frrtrace(3, frr_zebra, if_ip_addr_add_del, ifp->name, ifc->address, 0);
	connected_ipv4_alive(ifp, false);
	connected_update(ifp, ifc);
}

/* The address counts no more, until it is up again or gone. */
void connected_down(struct interface *ifp, struct connected *ifc)
{
	struct zebra_vrf *zvrf = ifp->vrf->info;
	struct connected_routes before, after;

	if (!zvrf) {
		flog_err(
			EC_ZEBRA_VRF_NOT_FOUND,
			"%s: Received Down for interface but no associated zvrf: %s(%d)",
			__func__, ifp->vrf->name, ifp->vrf->vrf_id);
		return;
	}

	if (!CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL))
		return;

	/* Skip if we've already done this; this can happen if we have a
	 * config change that takes an interface down, then we receive kernel
	 * notifications about the downed interface and its addresses.
	 */
	if (CHECK_FLAG(ifc->conf, ZEBRA_IFC_DOWN)) {
		if (IS_ZEBRA_DEBUG_RIB)
			zlog_debug("%s: ifc %p, (%s:%u:%u)%pFX already DOWN", __func__, ifc,
				   ifp->vrf->name, ifp->vrf->vrf_id, zvrf->table_id, ifc->address);
		return;
	}

	before = connected_routes_of(ifc, NULL);
	SET_FLAG(ifc->conf, ZEBRA_IFC_DOWN);
	after = connected_routes_of(ifc, NULL);
	connected_routes_changed(ifp, &before, &after);
}

/* The routes of addresses are in the table of their VRF, and in no other. */
static bool connected_table(vrf_id_t vrf_id, uint32_t table_id)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(vrf_id);

	return zvrf && (table_id == zvrf->table_id || table_id == RT_TABLE_MAIN);
}

/* The kernel has a route of its own for p, with the nexthops nh (NULL: not known). */
enum connected_kernel_route connected_kernel_route_comes(vrf_id_t vrf_id, uint32_t table_id,
							 const struct prefix *p,
							 const struct nexthop *nh)
{
	enum connected_kernel_route what;
	struct interface *ifp;
	ifindex_t ifindex;

	if (!connected_table(vrf_id, table_id))
		return CONNECTED_KERNEL_KEEP;

	ifindex = connected_route_ifindex(nh);
	what = connected_kernel_route(vrf_lookup_by_id(vrf_id), p, ifindex);
	ifp = ifindex ? if_lookup_by_index(ifindex, vrf_id) : NULL;
	/* that of an address comes with it, any other brings its subnet by itself */
	if (ifp && what != CONNECTED_KERNEL_DROP)
		zebra_if_usable_from_now(ifp);
	return what;
}

/*
 * The kernel deleted a route of its own for p, the one of the metric and from
 * src_p. Where it did for a connected route, of an address that asks for none,
 * that goes with it. The connected route of an address is not the kernel's.
 */
void connected_kernel_route_goes(vrf_id_t vrf_id, uint32_t table_id, afi_t afi,
				 const struct prefix *p, const struct prefix_ipv6 *src_p,
				 const struct nexthop *nh, uint32_t metric)
{
	if (!connected_route_ifindex(nh) || !connected_table(vrf_id, table_id))
		return;
	rib_delete(afi, SAFI_UNICAST, vrf_id, ZEBRA_ROUTE_CONNECT, 0, 0, p, src_p, nh, 0, table_id,
		   metric, 0, true);
}

static void connected_delete_helper(struct connected *ifc, struct prefix *p)
{
	struct interface *ifp;

	if (!ifc)
		return;
	ifp = ifc->ifp;

	connected_withdraw(ifc);

	/* Schedule LSP forwarding entries for processing, if appropriate. */
	if (ifp->vrf->vrf_id == VRF_DEFAULT) {
		struct zebra_vrf *zvrf = ifp->vrf->info;

		if (IS_ZEBRA_DEBUG_MPLS)
			zlog_debug("IF %s (%s:%u:%u)%pFX address delete, scheduling MPLS processing",
				   ifp->name, ifp->vrf->name, ifp->vrf->vrf_id,
				   zvrf ? zvrf->table_id : 0, p);
		mpls_mark_lsps_for_processing(zvrf, p);
	}
}

/* Delete connected IPv4 route to the interface. */
void connected_delete_ipv4(struct interface *ifp, int flags,
			   const struct in_addr *addr, uint16_t prefixlen,
			   const struct in_addr *dest)
{
	struct prefix p, d;
	struct connected *ifc;

	memset(&p, 0, sizeof(p));
	p.family = AF_INET;
	p.u.prefix4 = *addr;
	p.prefixlen =
		CHECK_FLAG(flags, ZEBRA_IFA_PEER) ? IPV4_MAX_BITLEN : prefixlen;

	if (dest) {
		memset(&d, 0, sizeof(d));
		d.family = AF_INET;
		d.u.prefix4 = *dest;
		d.prefixlen = prefixlen;
		ifc = connected_check_ptp(ifp, &p, &d);
	} else
		ifc = connected_check_ptp(ifp, &p, NULL);

	if (ifc)
		frrtrace(3, frr_zebra, if_ip_addr_add_del, ifp->name, ifc->address, 1);

	connected_delete_helper(ifc, &p);

	/*
	 * The kernel drops its IPv4 routes over a device with the last IPv4
	 * address there, and says nothing.
	 */
	if (!if_has_connected_with_family(ifp, AF_INET)) {
		/* of a device that is down they are gone already */
		if (if_is_up(ifp))
			connected_ipv4_dead(ifp, false);
		rib_update(RIB_UPDATE_KERNEL_LAST_IPV4_ADDRESS_DELETED, ZEBRA_ROUTE_ALL);
	}
}

/* Add connected IPv6 route to the interface. */
void connected_add_ipv6(struct interface *ifp, int flags,
			const struct in6_addr *addr,
			const struct in6_addr *dest, uint16_t prefixlen,
			const char *label, uint32_t metric)
{
	struct prefix_ipv6 *p;
	struct connected *ifc;

	if (ipv6_martian(addr))
		return;

	/* Make connected structure. */
	ifc = connected_new();
	ifc->ifp = ifp;
	ifc->flags = flags;
	ifc->metric = metric;
	/* If we get a notification from the kernel,
	 * we can safely assume the address is known to the kernel */
	SET_FLAG(ifc->conf, ZEBRA_IFC_QUEUED);
	if (!zebra_if_is_usable(ifp))
		SET_FLAG(ifc->conf, ZEBRA_IFC_DOWN);

	/* Allocate new connected address. */
	p = prefix_ipv6_new();
	p->family = AF_INET6;
	IPV6_ADDR_COPY(&p->prefix, addr);
	p->prefixlen = prefixlen;
	ifc->address = (struct prefix *)p;

	/* Add global ipv6 address to the RA prefix list */
	if (!IN6_IS_ADDR_LINKLOCAL(&p->prefix))
		rtadv_add_prefix(ifp->info, p);

	if (dest) {
		p = prefix_ipv6_new();
		p->family = AF_INET6;
		IPV6_ADDR_COPY(&p->prefix, dest);
		p->prefixlen = prefixlen;
		ifc->destination = (struct prefix *)p;
	} else {
		if (CHECK_FLAG(ifc->flags, ZEBRA_IFA_PEER)) {
			zlog_debug(
				"%s called for interface %s with peer flag set, but no peer address supplied",
				__func__, ifp->name);
			UNSET_FLAG(ifc->flags, ZEBRA_IFA_PEER);
		}
	}

	/* Label of this address. */
	if (label)
		ifc->label = XSTRDUP(MTYPE_CONNECTED_LABEL, label);

	/* On Linux, we only get here when DAD is complete, therefore we can set
	 * ZEBRA_IFC_REAL.
	 *
	 * On BSD, there currently doesn't seem to be a way to check for
	 * completion of
	 * DAD, so we replicate the old behaviour and set ZEBRA_IFC_REAL,
	 * although DAD
	 * might still be running.
	 */
	SET_FLAG(ifc->conf, ZEBRA_IFC_REAL);
	frrtrace(3, frr_zebra, if_ip_addr_add_del, ifp->name, ifc->address, 2);
	connected_update(ifp, ifc);
}

void connected_delete_ipv6(struct interface *ifp,
			   const struct in6_addr *address,
			   const struct in6_addr *dest, uint16_t prefixlen)
{
	struct prefix p, d;
	struct connected *ifc;

	memset(&p, 0, sizeof(p));
	p.family = AF_INET6;
	memcpy(&p.u.prefix6, address, sizeof(struct in6_addr));
	p.prefixlen = prefixlen;

	/* Delete global ipv6 address from RA prefix list */
	if (!IN6_IS_ADDR_LINKLOCAL(&p.u.prefix6))
		rtadv_delete_prefix(ifp->info, &p);
	else
		/* LL removed (e.g. MAC change): retract the default from it. */
		rtadv_retract_router(ifp->info, &p.u.prefix6);

	if (dest) {
		memset(&d, 0, sizeof(d));
		d.family = AF_INET6;
		IPV6_ADDR_COPY(&d.u.prefix6, dest);
		d.prefixlen = prefixlen;
		ifc = connected_check_ptp(ifp, &p, &d);
	} else
		ifc = connected_check_ptp(ifp, &p, NULL);

	if (ifc)
		frrtrace(3, frr_zebra, if_ip_addr_add_del, ifp->name, ifc->address, 3);

	connected_delete_helper(ifc, &p);
}

int connected_is_unnumbered(struct interface *ifp)
{
	struct connected *connected;

	frr_each (if_connected, ifp->connected, connected) {
		if (CHECK_FLAG(connected->conf, ZEBRA_IFC_REAL)
		    && connected->address->family == AF_INET)
			return CHECK_FLAG(connected->flags,
					  ZEBRA_IFA_UNNUMBERED);
	}
	return 0;
}
