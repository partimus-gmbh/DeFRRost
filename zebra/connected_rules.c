// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which connected and local routes the addresses of an interface call for.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/connected_rules.h"

bool connected_subnet(const struct connected *ifc, struct prefix *subnet)
{
	prefix_copy(subnet, CONNECTED_PREFIX(ifc));
	apply_mask(subnet);
	return subnet->family != AF_INET || !prefix_ipv4_any((struct prefix_ipv4 *)subnet);
}

bool connected_host(const struct connected *ifc, struct prefix *host)
{
	struct prefix subnet;

	prefix_copy(host, ifc->address);
	host->prefixlen = prefix_blen(host) * 8;
	if (host->family == AF_INET6)
		return !IN6_IS_ADDR_LINKLOCAL(&host->u.prefix6);
	return connected_subnet(ifc, &subnet);
}

/* the kernel has it, zebra did not withdraw it, and nobody else has it */
static bool connected_usable(const struct connected *ifc)
{
	return CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL) && !CHECK_FLAG(ifc->conf, ZEBRA_IFC_DOWN) &&
	       !CHECK_FLAG(ifc->flags, ZEBRA_IFA_TENTATIVE | ZEBRA_IFA_DADFAILED);
}

static bool connected_in_subnet(const struct connected *ifc, const struct prefix *subnet)
{
	struct prefix p;

	return connected_subnet(ifc, &p) && prefix_same(&p, subnet);
}

/*
 * Linux makes no route for a secondary address: one whose primary asks for
 * none has none. A secondary without a primary is about to become one.
 */
static bool connected_primary_declines(const struct interface *ifp, const struct prefix *subnet,
				       const struct connected *without)
{
	const struct connected *ifc;

	frr_each (if_connected_const, ifp->connected, ifc)
		if (ifc != without && CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL) &&
		    CHECK_FLAG(ifc->flags, ZEBRA_IFA_NOPREFIXROUTE) &&
		    !CHECK_FLAG(ifc->flags, ZEBRA_IFA_SECONDARY) &&
		    connected_in_subnet(ifc, subnet))
			return true;
	return false;
}

/* ifc is a primary address, which has the say on the route of its subnet */
static bool connected_is_primary(const struct connected *ifc)
{
	return CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL) &&
	       !CHECK_FLAG(ifc->flags, ZEBRA_IFA_SECONDARY);
}

uint32_t connected_metric(const struct connected *ifc)
{
	return ifc->metric < (uint32_t)METRIC_MAX ? ifc->metric : (uint32_t)ifc->ifp->metric;
}

const struct connected *connected_subnet_source(const struct interface *ifp,
						const struct prefix *subnet,
						const struct connected *without)
{
	const struct connected *ifc, *best = NULL;
	bool declined = connected_primary_declines(ifp, subnet, without);

	frr_each (if_connected_const, ifp->connected, ifc) {
		if (ifc == without || !connected_usable(ifc) ||
		    CHECK_FLAG(ifc->flags, ZEBRA_IFA_NOPREFIXROUTE) ||
		    !connected_in_subnet(ifc, subnet))
			continue;
		if (declined && !connected_is_primary(ifc))
			continue;
		if (best && connected_is_primary(best) && !connected_is_primary(ifc))
			continue;
		if (!best || (connected_is_primary(ifc) && !connected_is_primary(best)) ||
		    connected_metric(ifc) < connected_metric(best))
			best = ifc;
	}
	return best;
}

const struct connected *connected_host_source(const struct interface *ifp,
					      const struct prefix *host,
					      const struct connected *without)
{
	const struct connected *ifc;
	struct prefix p;

	frr_each (if_connected_const, ifp->connected, ifc)
		if (ifc != without && connected_usable(ifc) && connected_host(ifc, &p) &&
		    prefix_same(&p, host))
			return ifc;
	return NULL;
}

bool connected_subnet_asked(const struct interface *ifp, const struct prefix *subnet)
{
	const struct connected *ifc;
	bool declined = connected_primary_declines(ifp, subnet, NULL);

	frr_each (if_connected_const, ifp->connected, ifc) {
		/* what the kernel said of an address it does not have is no more */
		if (CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL) &&
		    CHECK_FLAG(ifc->flags, ZEBRA_IFA_NOPREFIXROUTE))
			continue;
		if ((!declined || connected_is_primary(ifc)) && connected_in_subnet(ifc, subnet))
			return true;
	}
	return false;
}

ifindex_t connected_route_ifindex(const struct nexthop *nh)
{
	return nh && !nh->next && nh->type == NEXTHOP_TYPE_IFINDEX ? nh->ifindex : 0;
}

enum connected_kernel_route connected_kernel_route(struct vrf *vrf, const struct prefix *p,
						   ifindex_t ifindex)
{
	struct interface *ifp = ifindex ? if_lookup_by_index(ifindex, vrf->vrf_id) : NULL;
	const struct connected *ifc;
	bool known = false;

	if (!ifp)
		return CONNECTED_KERNEL_KEEP;
	if (connected_subnet_source(ifp, p, NULL))
		return CONNECTED_KERNEL_DROP;

	frr_each (if_connected_const, ifp->connected, ifc) {
		if (!connected_in_subnet(ifc, p))
			continue;
		/* it goes by the kernel's route, one that is not usable yet can wait */
		if (connected_usable(ifc))
			return CONNECTED_KERNEL_ADOPT;
		known = true;
	}
	if (!known)
		return CONNECTED_KERNEL_KEEP;
	return connected_subnet_asked(ifp, p) ? CONNECTED_KERNEL_DROP : CONNECTED_KERNEL_ADOPT;
}
