// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which next hop an UPDATE has for one neighbor.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_next_hop_sent.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_updgrp.h"

#define POLICY_NAMES_IPV4                                                                         \
	(BPKT_ATTRVEC_FLAGS_RMAP_IPV4_NH_CHANGED | BPKT_ATTRVEC_FLAGS_RMAP_VPNV4_NH_CHANGED)
#define POLICY_NAMES_IPV6                                                                         \
	(BPKT_ATTRVEC_FLAGS_RMAP_IPV6_GNH_CHANGED | BPKT_ATTRVEC_FLAGS_RMAP_VPNV6_GNH_CHANGED)

struct bgp_next_hop_field bgp_next_hop_field_of(const struct attr *attr, struct peer *peer,
						afi_t afi, safi_t safi)
{
	struct bgp_next_hop_field field = {
		.afi = bgp_packet_nexthop_afi(peer, afi, safi, attr),
		.flags = bpacket_next_hop_flags(attr),
	};

	if (field.afi == AFI_IP) {
		field.length = safi == SAFI_MPLS_VPN ? BGP_ATTR_NHLEN_VPNV4 : BGP_ATTR_NHLEN_IPV4;
		field.ipv4 = afi == AFI_IP && safi != SAFI_MPLS_VPN ? attr->nexthop
								    : attr->mp_nexthop_global_in;
		return field;
	}
	field.length = safi == SAFI_MPLS_VPN ? BGP_ATTR_NHLEN_VPNV6_GLOBAL
					     : BGP_ATTR_NHLEN_IPV6_GLOBAL;
	if (attr->mp_nexthop_len == 2 * field.length)
		field.length = attr->mp_nexthop_len;
	field.global = attr->mp_nexthop_global;
	field.local = attr->mp_nexthop_local;
	return field;
}

/*
 * Whether peer gets the next hop a route-map set on the way out as set. An
 * iBGP or confederation peer does. An eBGP peer does if a route-map that
 * applies its set clauses to the routes announced to it is configured for it:
 * the export route-map, the unsuppress-map, the advertise-map. The
 * default-originate route-map is not one: subgroup_default_originate() resets
 * the next hop it sets.
 */
static bool keeps_policy_next_hop(const struct peer *peer, afi_t afi, safi_t safi)
{
	const struct bgp_filter *filter = &peer->filter[afi][safi];

	if (peer->sort != BGP_PEER_EBGP)
		return true;
	return ROUTE_MAP_OUT(filter) || UNSUPPRESS_MAP(filter) || ADVERTISE_MAP(filter);
}

/*
 * A next hop that nobody named goes to an eBGP neighbor on its own link alone.
 * Not that of a labeled route: the label is one for the whole update group,
 * whose neighbors may be on several links.
 */
static bool is_third_party(struct peer *peer, safi_t safi, const struct bgp_next_hop_field *field)
{
	if (safi == SAFI_LABELED_UNICAST)
		return false;
	if (field->afi == AFI_IP)
		return bgp_multiaccess_check_v4(field->ipv4, peer);
	return bgp_multiaccess_check_v6(field->global, peer);
}

/*
 * Whether the next hop of the family is where packets go to. The one of an EVPN
 * route is the end of a tunnel, the one of a link-state route the router that
 * made it. This router's address can not stand for them.
 */
static bool is_gateway(safi_t safi)
{
	return safi == SAFI_UNICAST || safi == SAFI_MULTICAST || safi == SAFI_LABELED_UNICAST;
}

struct bgp_next_hop_sent bgp_next_hop_sent(struct peer *peer, afi_t afi, safi_t safi,
					   const struct bgp_next_hop_field *field)
{
	const bool ipv4 = field->afi == AFI_IP;
	const bool unspecified = ipv4 ? field->ipv4.s_addr == INADDR_ANY
				      : IN6_IS_ADDR_UNSPECIFIED(&field->global);
	const uint32_t named = ipv4 ? POLICY_NAMES_IPV4 : POLICY_NAMES_IPV6;
	struct bgp_next_hop_sent sent = {};

	/*
	 * The address that a policy names goes out, that of the session where
	 * it says so. Without one it is the session's where the route has none
	 * (next-hop-self and others, see subgroup_announce_check()), and for an
	 * eBGP neighbor unless it reaches the next hop itself or is told it
	 * unchanged.
	 */
	if (CHECK_FLAG(field->flags, named | BPKT_ATTRVEC_FLAGS_RMAP_NH_PEER_ADDRESS) &&
	    keeps_policy_next_hop(peer, afi, safi))
		sent.session = CHECK_FLAG(field->flags, BPKT_ATTRVEC_FLAGS_RMAP_NH_PEER_ADDRESS);
	else
		sent.session = unspecified ||
			       (peer->sort == BGP_PEER_EBGP &&
				!CHECK_FLAG(field->flags, BPKT_ATTRVEC_FLAGS_RMAP_NH_UNCHANGED) &&
				!peer_af_flag_check(peer, afi, safi, PEER_FLAG_NEXTHOP_UNCHANGED) &&
				!is_third_party(peer, safi, field));
	if (ipv4)
		return sent;

	sent.session_local = (field->length == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL ||
			      field->length == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) &&
			     IN6_IS_ADDR_UNSPECIFIED(&field->local);
	/*
	 * A neighbor that takes a link-local next hop alone gets this router's as
	 * a gateway, whatever the route has. In the other families it stands for
	 * the address of the session alone.
	 */
	sent.link_local_alone = field->length == BGP_ATTR_NHLEN_IPV6_GLOBAL &&
				PEER_HAS_LINK_LOCAL_CAPABILITY(peer) &&
				(is_gateway(safi) || sent.session);
	return sent;
}

static struct prefix address_of(const struct bgp_next_hop_field *field)
{
	struct prefix address = { .family = AF_INET, .prefixlen = IPV4_MAX_BITLEN };

	if (field->afi == AFI_IP) {
		address.u.prefix4 = field->ipv4;
	} else if (IS_MAPPED_IPV6(&field->global)) {
		ipv4_mapped_ipv6_to_ipv4(&field->global, &address.u.prefix4);
	} else {
		address.family = AF_INET6;
		address.prefixlen = IPV6_MAX_BITLEN;
		address.u.prefix6 = field->global;
	}
	return address;
}

bool bgp_next_hop_named(const struct attr *attr, struct peer *peer, afi_t afi, safi_t safi,
			struct prefix *address)
{
	const struct bgp_next_hop_field field = bgp_next_hop_field_of(attr, peer, afi, safi);
	const struct bgp_next_hop_sent sent = bgp_next_hop_sent(peer, afi, safi, &field);

	if (sent.session || sent.link_local_alone)
		return false;
	*address = address_of(&field);
	return true;
}

bool bgp_next_hop_is_this_router(const struct attr *attr, struct peer *peer, afi_t afi, safi_t safi)
{
	struct prefix address;

	/* a policy can name an address of this router, which goes out as it is in the field */
	return !bgp_next_hop_named(attr, peer, afi, safi, &address) ||
	       bgp_nexthop_is_own(peer->bgp, &address, false);
}
