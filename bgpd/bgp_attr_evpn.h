// SPDX-License-Identifier: GPL-2.0-or-later
/* E-VPN attribute handling structure file
 * Copyright (C) 2016 6WIND
 */

#ifndef _QUAGGA_BGP_ATTR_EVPN_H
#define _QUAGGA_BGP_ATTR_EVPN_H

#include "lib/evpn_handover.h"

#define MAX_ET 0xffffffff

struct attr;

/*
 * The overlay index an EVPN RT-5 carries in its NLRI (RFC 9136, 3.2), as
 * received, or as set locally to be advertised. It selects which NLRI field
 * is encoded, ESI or GW IP. It does not say how the route is resolved. Only
 * a GW IP is resolved recursively, see install_evpn_route_entry_in_vrf().
 * ESI and MAC overlay indices are NOT SUPPORTED.
 */
enum overlay_index_type {
	/*
	 * Neither ESI nor GW IP. The route may still carry a Router's MAC,
	 * which is used without recursive resolution.
	 */
	OVERLAY_INDEX_TYPE_NONE,
	/* GW IP set, resolved recursively via an RT-2. The only one supported. */
	OVERLAY_INDEX_GATEWAY_IP,
	/*
	 * ESSENTIALLY UNSUPPORTED. The ESI is parsed from the NLRI, but never
	 * recursively resolved via RT-1. The route is installed via its BGP
	 * next hop, as without overlay index. Re-advertising encodes
	 * attr->esi, not the parsed ESI.
	 */
	OVERLAY_INDEX_ESI,
	/*
	 * UNUSED and NOT SUPPORTED. Nothing sets it. The Router's MAC is
	 * kept in the RMAC attribute and never resolved as overlay index.
	 */
	OVERLAY_INDEX_MAC,
};

/*
 * Structure to store the overlay index of EVPN type-5 routes
 * This structure stores ESI and Gateway IP overlay index.
 * The Router's MAC is stored in the RMAC attribute.
 */
struct bgp_route_evpn {
	unsigned long refcnt;
	enum overlay_index_type type;
	esi_t eth_s_id;
	struct ipaddr gw_ip;
};

extern char *ecom_mac2str(char *ecom_mac);

extern void bgp_add_routermac_ecom(struct attr *attr, struct ethaddr *routermac);
extern bool bgp_attr_rmac(struct attr *attr, struct ethaddr *rmac);
/*
 * Make gateway the overlay index of an IP prefix route in place of the one it has.
 * The route has no router MAC then: its overlay index is the one or the other
 * (RFC 9136 Table 1). The address zero is no overlay index and leaves the MAC.
 */
extern void bgp_attr_evpn_gateway_set(struct attr *attr, const struct ipaddr *gateway);
/*
 * The attributes of a route that a tenant originates, copied from its source,
 * give up what they say of a received EVPN route the source descends from:
 * the overlay index and the segment lead to the VTEP or the gateway of that
 * route, the tenant's own route leads to this node. In front of the export map,
 * so an index behind it is the one that "set evpn gateway-ip" gave. The index
 * itself stays the source's.
 */
extern void bgp_attr_evpn_disown(struct attr *attr);
/*
 * The encapsulations a route names in its Encapsulation extended communities
 * (RFC 8365 5.1.3), the one meaning for all who ask. named: at least one.
 * vxlan: VXLAN is among them. Tunnel type 0 is reserved and names nothing, and
 * the Tunnel Encapsulation attribute does not count.
 */
extern void bgp_attr_evpn_encaps(const struct attr *attr, bool *named, bool *vxlan);
/*
 * The extended communities of attr were before. What the receipt of a route
 * reads from them into fields of the attribute is read anew: the router MAC,
 * the number and the sticky flag of MAC Mobility, the flag of the default
 * gateway, those of ARP/ND and the encapsulation. A field whose community is
 * the same stays, a local route has fields that no community says yet.
 */
extern void bgp_attr_ecommunity_changed(struct attr *attr, const struct ecommunity *before);
extern bool bgp_attr_esi_label(struct attr *attr, mpls_label_t *label);

/* the flags octet of the ESI Label extended community */
#define ESI_LABEL_FLAG_SINGLE_ACTIVE (1 << 0)
/*
 * An Ethernet A-D per ES route says that its segment is single-active. Without
 * the community it does not. A route has one of them. Of several one that says
 * so is enough: they are kept sorted, so which came first is not known.
 */
extern bool bgp_attr_esi_single_active(const struct attr *attr);
/* What the route's originator says of the bridge domain, of an Ethernet A-D per EVI route. */
extern struct evpn_ho_said bgp_attr_evpn_said(const struct attr *attr);
extern uint32_t bgp_attr_mac_mobility_seqnum(struct attr *attr);
extern void bgp_attr_default_gw(struct attr *attr);

extern void bgp_attr_evpn_na_flag(struct attr *attr, bool *proxy);


extern bool bgp_route_evpn_same(const struct bgp_route_evpn *e1,
				const struct bgp_route_evpn *e2);
#endif /* _QUAGGA_BGP_ATTR_EVPN_H */
