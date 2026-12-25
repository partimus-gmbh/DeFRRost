// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The tunnel source of a downstream VNI nexthop, see zebra_dvni_src.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_dvni_src.h"

/* The family of the remote VTEP of an EVPN nexthop, AF_UNSPEC without one */
static int remote_family(const struct nexthop *nexthop)
{
	switch (nexthop->type) {
	case NEXTHOP_TYPE_IPV4:
	case NEXTHOP_TYPE_IPV4_IFINDEX:
		return AF_INET;
	case NEXTHOP_TYPE_IPV6:
	case NEXTHOP_TYPE_IPV6_IFINDEX:
		return IS_MAPPED_IPV6(&nexthop->gate.ipv6) ? AF_INET : AF_INET6;
	case NEXTHOP_TYPE_IFINDEX:
	case NEXTHOP_TYPE_BLACKHOLE:
		break;
	}
	return AF_UNSPEC;
}

static enum nexthop_tunnel_src_status status_of(const struct ipaddr *local, int remote)
{
	if (!local)
		return NEXTHOP_TUNNEL_SRC_NO_DEVICE;
	if (local->ipa_type == IPADDR_NONE)
		return NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS;
	if (ipaddr_family(local) != remote)
		return NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH;
	return NEXTHOP_TUNNEL_SRC_SET;
}

void dvni_src_set(struct nexthop *nexthop, const struct ipaddr *local)
{
	nexthop->tunnel_src_status = status_of(local, remote_family(nexthop));
	memset(&nexthop->tunnel_src, 0, sizeof(nexthop->tunnel_src));
	if (nexthop->tunnel_src_status == NEXTHOP_TUNNEL_SRC_SET)
		nexthop->tunnel_src = *local;
}
