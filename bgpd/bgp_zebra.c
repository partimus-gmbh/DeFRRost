// SPDX-License-Identifier: GPL-2.0-or-later
/* zebra client
 * Copyright (C) 1997, 98, 99 Kunihiro Ishiguro
 * Copyright (c) 2023 LabN Consulting, L.L.C.
 */

#include <zebra.h>

#include <poll.h>

#include "command.h"
#include "darr.h"
#include "stream.h"
#include "network.h"
#include "prefix.h"
#include "log.h"
#include "sockunion.h"
#include "zapi_evpn.h"
#include "zclient.h"
#include "routemap.h"
#include "frrevent.h"
#include "queue.h"
#include "memory.h"
#include "lib/json.h"
#include "lib/bfd.h"
#include "lib/route_opaque.h"
#include "filter.h"
#include "mpls.h"
#include "vxlan.h"
#include "pbr.h"
#include "frrdistance.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_gr_kept.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_instance_cfg.h"
/* bgp_interface_name_flags() */
#include "bgpd/bgp_global_cfg.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_ra_pass.h"
#include "bgpd/bgp_nhc.h"
#include "bgpd/bgp_nhg.h"
#include "bgpd/bgp_bfd.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_first_routes.h"
#include "bgpd/bgp_evpn_domain.h"
#include "bgpd/bgp_evpn_gateway_owner.h"
#include "bgpd/bgp_evpn_gateway_judge.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_labelpool.h"
#include "bgpd/bgp_vpn_label.h"
#include "bgpd/bgp_pbr.h"
#include "bgpd/bgp_policy_object.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_irb.h"
#include "bgpd/bgp_mac.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_srv6.h"
#include "bgpd/bgp_ls.h"
#include "bgpd/bgp_ls_ted.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"

/* All information about zebra. */
struct zclient *bgp_zclient = NULL;
struct zclient *bgp_zclient_sync;

/* hook to indicate vrf status change for SNMP */
DEFINE_HOOK(bgp_vrf_status_changed, (struct bgp *bgp, struct interface *ifp),
	    (bgp, ifp));

DEFINE_MTYPE_STATIC(BGPD, BGP_IF_INFO, "BGP interface context");

/* Can we install into zebra? */
static inline bool bgp_install_info_to_zebra(struct bgp *bgp)
{
	if (bgp_zclient->sock <= 0)
		return false;

	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"%s: No zebra instance to talk to, not installing information",
				__func__);
		return false;
	}

	return true;
}

int zclient_num_connects;

/* Router-id update message from zebra. */
static int bgp_router_id_update(ZAPI_CALLBACK_ARGS)
{
	struct prefix router_id;

	zebra_router_id_update_read(zclient->ibuf, &router_id);

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx Router Id update VRF %u Id %pFX", vrf_id,
			   &router_id);

	frrtrace(2, frr_bgp, router_id_update_zrecv, vrf_id, &router_id);
	bgp_router_id_zebra_bump(vrf_id, &router_id);
	return 0;
}

/* The unnumbered neighbors configured on ifp have it from now on */
static void bgp_update_interface_nbrs(struct bgp *bgp, struct interface *ifp)
{
	struct listnode *node, *nnode;
	struct peer *peer;

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		if (peer->conf_if && (strcmp(peer->conf_if, ifp->name) == 0))
			peer->ifp = ifp;
	}
}

static int bgp_read_fec_update(ZAPI_CALLBACK_ARGS)
{
	bgp_parse_fec_update();
	return 0;
}

static void bgp_start_interface_nbrs(struct bgp *bgp, struct interface *ifp)
{
	struct listnode *node, *nnode;
	struct peer *peer;

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		if (peer->conf_if && (strcmp(peer->conf_if, ifp->name) == 0) &&
		    !peer_established(peer->connection)) {
			if (peer_active(peer->connection) == BGP_PEER_ACTIVE)
				BGP_EVENT_ADD(peer->connection, BGP_Stop);
			BGP_EVENT_ADD(peer->connection, BGP_Start);
		}
	}
}

static void bgp_nbr_connected_add(struct bgp *bgp, struct nbr_connected *ifc)
{
	struct connected *connected;
	struct interface *ifp;
	struct prefix *p;

	/* Kick-off the FSM for any relevant peers only if there is a
	 * valid local address on the interface.
	 */
	ifp = ifc->ifp;
	frr_each (if_connected, ifp->connected, connected) {
		p = connected->address;
		if (p->family == AF_INET6
		    && IN6_IS_ADDR_LINKLOCAL(&p->u.prefix6))
			break;
	}
	if (!connected)
		return;

	bgp_start_interface_nbrs(bgp, ifp);
}

static void bgp_nbr_connected_delete(struct bgp *bgp, struct nbr_connected *ifc,
				     int del)
{
	struct listnode *node, *nnode;
	struct peer *peer;
	struct interface *ifp;

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		if (peer->conf_if
		    && (strcmp(peer->conf_if, ifc->ifp->name) == 0)) {
			peer_set_last_reset(peer, PEER_DOWN_NBR_ADDR_DEL);
			BGP_EVENT_ADD(peer->connection, BGP_Stop);
		}
	}
	/* Free neighbor also, if we're asked to. */
	if (del) {
		ifp = ifc->ifp;
		listnode_delete(ifp->nbr_connected, ifc);
		nbr_connected_free(ifc);
	}
}

static int bgp_ifp_destroy(struct interface *ifp)
{
	struct bgp *bgp, *nbgp;
	struct listnode *bnode, *node;
	struct peer *peer;

	bgp = ifp->vrf->info;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx Intf del VRF %s IF %s", ifp->vrf->name,
			   ifp->name);

	/*
	 * lib frees an unconfigured ifp once this hook returns. BGP views use
	 * the default VRF's interfaces without being its vrf->info.
	 */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, bnode, nbgp))
		for (ALL_LIST_ELEMENTS_RO(nbgp->peer, node, peer)) {
			if (peer->ifp == ifp)
				peer->ifp = NULL;
			if (peer->nexthop.ifp == ifp) {
				peer->nexthop.ifp = NULL;
				peer->nexthop.ifindex = 0;
				bgp_nht_input_changed(nbgp, peer, BGP_NHT_INPUT_LINK);
			}
			if (peer->nexthop.link_ifp == ifp)
				peer->nexthop.link_ifp = NULL;
		}

	if (bgp)
		hook_call(bgp_vrf_status_changed, bgp, ifp);

	bgp_mac_del_mac_entry(ifp);
	bgp_ra_interface_gone(ifp);

	return 0;
}

static int bgp_ifp_up(struct interface *ifp)
{
	struct connected *c;
	struct nbr_connected *nc;
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bgp = ifp->vrf->info;

	bgp_mac_add_mac_entry(ifp);

	frrtrace(2, frr_bgp, bgp_ifp_oper, ifp, 1);
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx Intf up VRF %s IF %s", ifp->vrf->name, ifp->name);

	if (!bgp)
		return 0;

	frr_each (if_connected, ifp->connected, c)
		bgp_connected_add(bgp, c);
	bgp_peers_nexthop_refresh(bgp);

	for (ALL_LIST_ELEMENTS(ifp->nbr_connected, node, nnode, nc))
		bgp_nbr_connected_add(bgp, nc);

	hook_call(bgp_vrf_status_changed, bgp, ifp);
	bgp_nht_ifp_up(ifp);

	if (bgp_get_default() && if_is_loopback(ifp))
		vpn_leak_vrf_device_changed(bgp);

	if (ifp->vrf->data.l.table_id == 254 && strmatch(ifp->name, DEFAULT_SRV6_IFNAME) &&
	    bgp->vrf_id == VRF_DEFAULT) {
		bgp_srv6_unicast_sid_endpoint(bgp, AFI_IP, ifp, true);
		bgp_srv6_unicast_sid_endpoint(bgp, AFI_IP6, ifp, true);
	}

	return 0;
}

static int bgp_ifp_down(struct interface *ifp)
{
	struct connected *c;
	struct nbr_connected *nc;
	struct listnode *node, *nnode;
	struct bgp *bgp;
	struct peer *peer;

	bgp = ifp->vrf->info;

	/* the MAC stays this node's while the device is down, only its
	 * deletion or a new MAC gives it up. A device that is down already
	 * says a new one with this message.
	 */
	bgp_mac_add_mac_entry(ifp);

	frrtrace(2, frr_bgp, bgp_ifp_oper, ifp, 2);
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx Intf down VRF %s IF %s", ifp->vrf->name,
			   ifp->name);

	if (!bgp)
		return 0;

	frr_each (if_connected, ifp->connected, c)
		bgp_connected_delete(bgp, c);

	for (ALL_LIST_ELEMENTS(ifp->nbr_connected, node, nnode, nc))
		bgp_nbr_connected_delete(bgp, nc, 1);

	/* Fast external-failover */
	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_NO_FAST_EXT_FAILOVER)) {

		for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
			/* Take down directly connected peers. */
			if ((peer->ttl != BGP_DEFAULT_TTL)
			    && (peer->gtsm_hops != BGP_GTSM_HOPS_CONNECTED))
				continue;

			if (ifp == peer->nexthop.ifp) {
				BGP_EVENT_ADD(peer->connection, BGP_Stop);
				peer_set_last_reset(peer, PEER_DOWN_IF_DOWN);
			}
		}
	}

	/*
	 * The sessions keep the next hops they derived. A peer on this link
	 * goes down (above, by BFD or by its hold time), and a BFD session that
	 * reports the link down must not be registered again with another hop
	 * count now. The next address event or the interface coming up derives
	 * them again.
	 */

	hook_call(bgp_vrf_status_changed, bgp, ifp);
	bgp_nht_ifp_down(ifp);

	if (bgp_get_default() && if_is_loopback(ifp))
		vpn_leak_vrf_device_changed(bgp);

	if (ifp->vrf->data.l.table_id == 254 && strmatch(ifp->name, DEFAULT_SRV6_IFNAME) &&
	    bgp->vrf_id == VRF_DEFAULT) {
		bgp_srv6_unicast_sid_endpoint(bgp, AFI_IP, ifp, false);
		bgp_srv6_unicast_sid_endpoint(bgp, AFI_IP6, ifp, false);
	}

	return 0;
}

static int bgp_interface_address_add(ZAPI_CALLBACK_ARGS)
{
	struct connected *ifc;
	struct bgp *bgp;

	bgp = bgp_lookup_by_vrf_id(vrf_id);

	ifc = zebra_interface_address_read(cmd, zclient->ibuf, vrf_id);

	if (ifc == NULL)
		return 0;

	if (bgp_debug_zebra(ifc->address))
		zlog_debug("Rx Intf address add VRF %s IF %s addr %pFX",
			   ifc->ifp->vrf->name, ifc->ifp->name, ifc->address);

	frrtrace(4, frr_bgp, interface_address_oper_zrecv, vrf_id, ifc->ifp->name, ifc->address, 1);

	bgp_evpn_handle_pip_ip_change(ifc->ifp);

	/*
	 * a -l address of the VRF that its listener lacked can be bound now,
	 * also in the default VRF where only views want it
	 */
	bgp_listen_address_add(vrf_id, ifc->address);

	if (!bgp)
		return 0;

	if (if_is_operative(ifc->ifp)) {
		bgp_connected_add(bgp, ifc);

		/* If we have learnt of any neighbors on this interface,
		 * check to kick off any BGP interface-based neighbors,
		 * but only if this is a link-local address.
		 */
		if (IN6_IS_ADDR_LINKLOCAL(&ifc->address->u.prefix6)
		    && !list_isempty(ifc->ifp->nbr_connected))
			bgp_start_interface_nbrs(bgp, ifc->ifp);
	}

	bgp_peers_nexthop_refresh(bgp);

	return 0;
}

static int bgp_interface_address_delete(ZAPI_CALLBACK_ARGS)
{
	struct connected *ifc;
	struct bgp *bgp;

	bgp = bgp_lookup_by_vrf_id(vrf_id);

	ifc = zebra_interface_address_read(cmd, zclient->ibuf, vrf_id);

	if (ifc == NULL)
		return 0;

	if (bgp_debug_zebra(ifc->address))
		zlog_debug("Rx Intf address del VRF %s IF %s addr %pFX",
			   ifc->ifp->vrf->name, ifc->ifp->name, ifc->address);

	frrtrace(4, frr_bgp, interface_address_oper_zrecv, vrf_id, ifc->ifp->name, ifc->address, 2);

	bgp_evpn_handle_pip_ip_change(ifc->ifp);

	if (bgp) {
		if (if_is_operative(ifc->ifp))
			bgp_connected_delete(bgp, ifc);
		/* ifc is off its interface already */
		bgp_peers_nexthop_refresh(bgp);
	}

	connected_free(&ifc);

	return 0;
}

static int bgp_interface_nbr_address_add(ZAPI_CALLBACK_ARGS)
{
	struct nbr_connected *ifc = NULL;
	struct bgp *bgp;

	ifc = zebra_interface_nbr_address_read(cmd, zclient->ibuf, vrf_id);

	if (ifc == NULL)
		return 0;

	if (bgp_debug_zebra(ifc->address))
		zlog_debug("Rx Intf neighbor add VRF %s IF %s addr %pFX",
			   ifc->ifp->vrf->name, ifc->ifp->name, ifc->address);

	frrtrace(4, frr_bgp, interface_address_oper_zrecv, vrf_id, ifc->ifp->name, ifc->address, 3);

	if (if_is_operative(ifc->ifp)) {
		bgp = bgp_lookup_by_vrf_id(vrf_id);
		if (bgp)
			bgp_nbr_connected_add(bgp, ifc);
	}

	return 0;
}

static int bgp_interface_nbr_address_delete(ZAPI_CALLBACK_ARGS)
{
	struct nbr_connected *ifc = NULL;
	struct bgp *bgp;

	ifc = zebra_interface_nbr_address_read(cmd, zclient->ibuf, vrf_id);

	if (ifc == NULL)
		return 0;

	if (bgp_debug_zebra(ifc->address))
		zlog_debug("Rx Intf neighbor del VRF %s IF %s addr %pFX",
			   ifc->ifp->vrf->name, ifc->ifp->name, ifc->address);

	frrtrace(4, frr_bgp, interface_address_oper_zrecv, vrf_id, ifc->ifp->name, ifc->address, 4);

	if (if_is_operative(ifc->ifp)) {
		bgp = bgp_lookup_by_vrf_id(vrf_id);
		if (bgp)
			bgp_nbr_connected_delete(bgp, ifc, 0);
	}

	nbr_connected_free(ifc);

	return 0;
}

/* zebra has sent the routes of a registration of redistribution. */
static int bgp_zebra_redistribute_snapshot_done(ZAPI_CALLBACK_ARGS)
{
	struct bgp *bgp;
	unsigned short instance;
	afi_t afi;
	int type;

	if (zapi_redistribute_snapshot_done_decode(zclient->ibuf, &afi, &type, &instance) < 0)
		return -1;
	bgp = bgp_lookup_by_vrf_id(vrf_id);
	if (!bgp)
		return 0;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx redistribute snapshot end %s afi %d %s %d", bgp->name_pretty, afi,
			   zebra_route_string(type), instance);
	bgp_redistribute_sweep(bgp, afi, type, instance);
	return 0;
}

/* Zebra route add and delete treatment. */
static int zebra_read_route(ZAPI_CALLBACK_ARGS)
{
	enum nexthop_types_t nhtype = 0;
	enum blackhole_type bhtype = BLACKHOLE_UNSPEC;
	struct zapi_route api;
	union g_addr nexthop = {};
	ifindex_t ifindex = IFINDEX_INTERNAL;
	uint32_t seg6local_action = ZEBRA_SEG6_LOCAL_ACTION_UNSPEC;
	const struct seg6local_context *seg6local_ctx = NULL;
	int add;
	struct bgp *bgp;

	bgp = bgp_lookup_by_vrf_id(vrf_id);
	if (!bgp)
		return 0;

	if (zapi_route_decode(zclient->ibuf, &api) < 0)
		return -1;

	/* we completely ignore srcdest routes for now. */
	if (CHECK_FLAG(api.message, ZAPI_MESSAGE_SRCPFX))
		return 0;

	/* ignore link-local address. */
	if (api.prefix.family == AF_INET6
	    && IN6_IS_ADDR_LINKLOCAL(&api.prefix.u.prefix6))
		return 0;

	add = (cmd == ZEBRA_REDISTRIBUTE_ROUTE_ADD);
	if (add) {
		if (api.nexthop_num == 0)
			return 0;

		ifindex = api.nexthops[0].ifindex;
		nhtype = api.nexthops[0].type;

		/* api_nh structure has union of gate and bh_type */
		if (nhtype == NEXTHOP_TYPE_BLACKHOLE) {
			/* bh_type is only applicable if NEXTHOP_TYPE_BLACKHOLE*/
			bhtype = api.nexthops[0].bh_type;
		} else
			nexthop = api.nexthops[0].gate;

		seg6local_action = api.nexthops[0].seg6local_action;
		seg6local_ctx = &api.nexthops[0].seg6local_ctx;

		bgp_redistribute_add(bgp, &api.prefix, &nexthop, ifindex, nhtype, api.distance,
				     bhtype, api.metric, api.type, api.instance, api.tag,
				     seg6local_action, seg6local_ctx);
	} else {
		bgp_redistribute_delete(bgp, &api.prefix, api.type,
					api.instance);
	}

	if (bgp_debug_zebra(&api.prefix)) {
		char buf[PREFIX_STRLEN];

		if (add) {
			inet_ntop(api.prefix.family, &nexthop, buf,
				  sizeof(buf));
			zlog_debug("Rx route ADD %s %s[%d] %pFX nexthop %s (type %d if %u) metric %u distance %u tag %" ROUTE_TAG_PRI,
				   bgp->name_pretty,
				   zebra_route_string(api.type), api.instance,
				   &api.prefix, buf, nhtype, ifindex,
				   api.metric, api.distance, api.tag);
		} else {
			zlog_debug("Rx route DEL %s %s[%d] %pFX",
				   bgp->name_pretty,
				   zebra_route_string(api.type), api.instance,
				   &api.prefix);
		}
	}

	return 0;
}

struct interface *if_lookup_by_ipv4_exact(struct in_addr *addr, vrf_id_t vrf_id)
{
	struct vrf *vrf;
	struct interface *ifp;
	struct connected *connected;
	struct prefix *cp;

	vrf = vrf_lookup_by_id(vrf_id);
	if (!vrf)
		return NULL;

	FOR_ALL_INTERFACES (vrf, ifp) {
		frr_each (if_connected, ifp->connected, connected) {
			cp = connected->address;

			if (cp->family == AF_INET)
				if (IPV4_ADDR_SAME(&cp->u.prefix4, addr))
					return ifp;
		}
	}
	return NULL;
}

struct interface *if_lookup_by_ipv6_exact(struct in6_addr *addr,
					  ifindex_t ifindex, vrf_id_t vrf_id)
{
	struct vrf *vrf;
	struct interface *ifp;
	struct connected *connected;
	struct prefix *cp;

	vrf = vrf_lookup_by_id(vrf_id);
	if (!vrf)
		return NULL;

	FOR_ALL_INTERFACES (vrf, ifp) {
		frr_each (if_connected, ifp->connected, connected) {
			cp = connected->address;

			if (cp->family == AF_INET6)
				if (IPV6_ADDR_SAME(&cp->u.prefix6, addr)) {
					if (IN6_IS_ADDR_LINKLOCAL(
						    &cp->u.prefix6)) {
						if (ifindex == ifp->ifindex)
							return ifp;
					} else
						return ifp;
				}
		}
	}
	return NULL;
}

int if_get_ipv6_global(struct interface *ifp, struct in6_addr *addr)
{
	struct connected *connected;
	struct prefix *cp;

	frr_each (if_connected, ifp->connected, connected) {
		cp = connected->address;

		if (cp->family == AF_INET6)
			if (!IN6_IS_ADDR_LINKLOCAL(&cp->u.prefix6)) {
				memcpy(addr, &cp->u.prefix6, IPV6_MAX_BYTELEN);
				return 1;
			}
	}
	return 0;
}

static bool if_get_ipv6_local(struct interface *ifp, struct in6_addr *addr)
{
	struct connected *connected;
	struct prefix *cp;

	frr_each (if_connected, ifp->connected, connected) {
		cp = connected->address;

		if (cp->family == AF_INET6)
			if (IN6_IS_ADDR_LINKLOCAL(&cp->u.prefix6)) {
				memcpy(addr, &cp->u.prefix6, IPV6_MAX_BYTELEN);
				return true;
			}
	}
	return false;
}

static int if_get_ipv4_address(struct interface *ifp, struct in_addr *addr)
{
	struct connected *connected;
	struct prefix *cp;

	frr_each (if_connected, ifp->connected, connected) {
		cp = connected->address;
		if ((cp->family == AF_INET) &&
		    !ipv4_martian(&(cp->u.prefix4), cmd_allow_reserved_ranges_get())) {
			*addr = cp->u.prefix4;
			return 1;
		}
	}
	return 0;
}


/*
 * The link of this node remote is on, into link, and its interface: of the
 * prefixes the connected table holds for the addresses of the operative
 * interfaces of vrf_id (bgp_connected_prefix()), the longest that covers
 * remote, or for a link-local remote the link-local prefix of the
 * interface of its scope. NULL when there is none. The connected table
 * holds the addresses of operative interfaces only, an interface that is
 * not operative carries no traffic.
 */
static struct interface *bgp_remote_link(const union sockunion *remote, vrf_id_t vrf_id,
					 struct prefix *link)
{
	struct vrf *vrf;
	struct interface *ifp;
	struct interface *found = NULL;
	struct connected *connected;
	struct prefix p;
	struct prefix cp;

	vrf = vrf_lookup_by_id(vrf_id);
	if (!vrf)
		return NULL;

	if (!sockunion2hostprefix(remote, &p))
		return NULL;

	FOR_ALL_INTERFACES (vrf, ifp) {
		if (!if_is_operative(ifp))
			continue;
		frr_each (if_connected, ifp->connected, connected) {
			if (connected->address->family != p.family)
				continue;
			if (!bgp_connected_prefix(connected, &cp)) {
				if (p.family != AF_INET6 ||
				    !IN6_IS_ADDR_LINKLOCAL(&connected->address->u.prefix6) ||
				    (ifindex_t)remote->sin6.sin6_scope_id != ifp->ifindex)
					continue;
				prefix_copy(&cp, connected->address);
				apply_mask(&cp);
			}
			if (!prefix_match(&cp, &p))
				continue;
			if (!found || cp.prefixlen > link->prefixlen) {
				prefix_copy(link, &cp);
				found = ifp;
			}
		}
	}
	return found;
}

/*
 * Derive the next hops of peer's session into nexthop: from the connection
 * (local and remote address), the peer's configuration (update-source,
 * interface) and the addresses of the interfaces as bgpd knows them now.
 * Nothing else is read and nothing is written but nexthop.
 *
 * live is the session's current result once the session runs, NULL when it
 * starts. A running session whose local address is on no interface any more
 * keeps its interface and link: zebra withdraws an address before it
 * announces it again with new flags, and an address that is really gone
 * takes the session down soon. Until then it sends what a session without an
 * address of its own sends: the interface's global address, else its
 * link-local address.
 *
 * Returns false when the result cannot carry the session: no interface, or
 * no link-local address where one is needed. The interface (when found),
 * the shared network and the family in nexthop are valid all the same, its
 * addresses are not.
 */
bool bgp_nexthop_derive(const struct peer *peer, union sockunion *local, union sockunion *remote,
			const struct bgp_nexthop *live, struct bgp_nexthop *nexthop)
{
	struct interface *ifp = NULL;
	bool v6_ll_avail = true;
	bool own_address = true;
	bool address_gone;
	vrf_id_t vrf_id;

	memset(nexthop, 0, sizeof(struct bgp_nexthop));

	if (!local)
		return false;
	if (!remote)
		return false;

	vrf_id = peer->bgp->vrf_id;
	nexthop->afi = remote->sa.sa_family == AF_INET6 &&
				       !IN6_IS_ADDR_LINKLOCAL(&remote->sin6.sin6_addr)
			       ? AFI_IP6
			       : AFI_IP;

	if (local->sa.sa_family == AF_INET) {
		nexthop->v4 = local->sin.sin_addr;
		own_address = !!if_lookup_by_ipv4_exact(&local->sin.sin_addr, vrf_id);
		if (peer->update_if)
			ifp = if_lookup_by_name(peer->update_if, vrf_id);
		else
			ifp = if_lookup_by_ipv4_exact(&local->sin.sin_addr, vrf_id);
	}
	if (local->sa.sa_family == AF_INET6) {
		if (IN6_IS_ADDR_LINKLOCAL(&local->sin6.sin6_addr)) {
			if (peer->conf_if || peer->ifname)
				ifp = if_lookup_by_name(peer->conf_if ? peer->conf_if
								      : peer->ifname,
							vrf_id);
			else if (peer->update_if)
				ifp = if_lookup_by_name(peer->update_if, vrf_id);
		} else {
			own_address = !!if_lookup_by_ipv6_exact(&local->sin6.sin6_addr,
								local->sin6.sin6_scope_id, vrf_id);
			if (peer->update_if)
				ifp = if_lookup_by_name(peer->update_if, vrf_id);
			else
				ifp = if_lookup_by_ipv6_exact(&local->sin6.sin6_addr,
							      local->sin6.sin6_scope_id, vrf_id);
		}
	}

	/* A transparent source is on no interface by design. */
	address_gone = live && !own_address && !CHECK_FLAG(peer->flags, PEER_FLAG_IP_TRANSPARENT);
	if (!ifp && address_gone)
		ifp = live->ifp;

	/* Handle peerings via loopbacks. For instance, peer between
	 * 127.0.0.1 and 127.0.0.2. In short, allow peering with self
	 * via 127.0.0.0/8.
	 */
	if (!ifp && cmd_allow_reserved_ranges_get())
		ifp = if_get_vrf_loopback(vrf_id);

	if (!ifp) {
		if (local->sa.sa_family == AF_INET6)
			nexthop->v6_global = local->sin6.sin6_addr;
		/*
		 * BGP views do not currently get proper data
		 * from zebra( when attached ) to be able to
		 * properly resolve nexthops, so give this
		 * instance type a pass.
		 */
		if (peer->bgp->inst_type == BGP_INSTANCE_TYPE_VIEW)
			return true;
		/*
		 * If we have no interface data but we have established
		 * some connection w/ zebra than something has gone
		 * terribly terribly wrong here, so say this failed
		 * If we do not any zebra connection then not
		 * having a ifp pointer is ok.
		 */
		return zclient_num_connects ? false : true;
	}

	nexthop->ifp = ifp;
	nexthop->ifindex = ifp->ifindex;

	/* The link of this node the remote address is on. */
	if (address_gone) {
		nexthop->shared_network = live->shared_network;
		nexthop->link = live->link;
		nexthop->link_ifp = live->link_ifp;
	} else {
		nexthop->link_ifp = bgp_remote_link(remote, vrf_id, &nexthop->link);
		if (!nexthop->link_ifp && local->sa.sa_family == AF_INET6 &&
		    IN6_IS_ADDR_LINKLOCAL(&local->sin6.sin6_addr))
			nexthop->link_ifp = ifp;
		nexthop->shared_network = !!nexthop->link_ifp;
	}

	/* IPv4 connection, fetch and store IPv6 local address(es) if any. */
	if (local->sa.sa_family == AF_INET) {
		/*
		 * There is no global nexthop. Use link-local address as both
		 * the global and link-local nexthop. In this scenario, the
		 * expectation for interop is that the network admin would use
		 * a route-map to specify the global IPv6 nexthop.
		 */
		if (!if_get_ipv6_global(ifp, &nexthop->v6_global)) {
			v6_ll_avail = if_get_ipv6_local(ifp, &nexthop->v6_global);
			nexthop->v6_local = nexthop->v6_global;
		} else
			v6_ll_avail = if_get_ipv6_local(ifp, &nexthop->v6_local);

		/*
		 * If we are a v4 connection and we are not doing unnumbered
		 * not having a v6 LL address is ok, BUT only if IPv6 AF is NOT configured.
		 * If IPv6 AF is configured, we need IPv6 addresses for proper nexthop handling.
		 */
		if (!v6_ll_avail && !peer->conf_if) {
			bool peer_has_ipv6_configured = false;
			safi_t safi;

			/* Check if peer has any IPv6 address family configured */
			for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++) {
				if (peer->afc[AFI_IP6][safi]) {
					peer_has_ipv6_configured = true;
					break;
				}
			}

			/* Allow bypass if IPv6 AF is NOT configured or connection is NOT direct */
			if (!peer_has_ipv6_configured || !nexthop->shared_network)
				v6_ll_avail = true;
		}
	}

	/* IPv6 connection, fetch and store IPv4 local address if any. */
	if (local->sa.sa_family == AF_INET6) {
		/* IPv4 nexthop. */
		if (!if_get_ipv4_address(ifp, &nexthop->v4) && peer->local_id.s_addr != INADDR_ANY)
			nexthop->v4 = peer->local_id;

		/* Global address*/
		if (!IN6_IS_ADDR_LINKLOCAL(&local->sin6.sin6_addr)) {
			/* If directly connected set link-local address. */
			if (nexthop->shared_network)
				v6_ll_avail = if_get_ipv6_local(ifp, &nexthop->v6_local);
			/*
			 * It's fine to not have a v6 LL when using
			 * update-source loopback/vrf
			 */
			if (!v6_ll_avail && if_is_loopback(ifp))
				v6_ll_avail = true;
			else if (!v6_ll_avail) {
				flog_warn(
					EC_BGP_NO_LL_ADDRESS_AVAILABLE,
					"Interface: %s does not have a v6 LL address associated with it, waiting until one is created for it",
					ifp->name);
			}

			if (!address_gone)
				nexthop->v6_global = local->sin6.sin6_addr;
			else if (!if_get_ipv6_global(ifp, &nexthop->v6_global))
				nexthop->v6_global = nexthop->v6_local;
		} else
		/* Link-local address. */
		{
			/* If there is no global address.  Set link-local
			   address as
			   global.  I know this break RFC specification... */
			/* In this scenario, the expectation for interop is that
			 * the
			 * network admin would use a route-map to specify the
			 * global
			 * IPv6 nexthop.
			 */
			if (!if_get_ipv6_global(ifp, &nexthop->v6_global))
				nexthop->v6_global = local->sin6.sin6_addr;
			/* Always set the link-local address */
			nexthop->v6_local = local->sin6.sin6_addr;
		}

		if (IN6_IS_ADDR_UNSPECIFIED(&nexthop->v6_global))
			v6_ll_avail = false;
	}

	/* If we have identified the local interface, there is no error for now.
	 */
	return v6_ll_avail;
}

static struct in6_addr *
bgp_path_info_to_ipv6_nexthop(struct bgp_path_info *path, ifindex_t *ifindex)
{
	struct in6_addr *nexthop = NULL;
	ifindex_t link;

	/* Only global address nexthop exists. */
	if (path->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL
	    || path->attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL) {
		nexthop = &path->attr->mp_nexthop_global;
		if (IN6_IS_ADDR_LINKLOCAL(nexthop))
			*ifindex = path->attr->nh_ifindex;
	}

	/* If both global and link-local address present. */
	if (path->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL
	    || path->attr->mp_nexthop_len
		       == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) {
		/* Check if route-map is set to prefer global over link-local */
		if (CHECK_FLAG(path->attr->nh_flags,
			       BGP_ATTR_NH_MP_PREFER_GLOBAL)) {
			nexthop = &path->attr->mp_nexthop_global;
			if (IN6_IS_ADDR_LINKLOCAL(nexthop))
				*ifindex = path->attr->nh_ifindex;
		} else {
			/* Workaround for Cisco's nexthop bug.  */
			if (IN6_IS_ADDR_UNSPECIFIED(&path->attr->mp_nexthop_global) &&
			    path->peer->connection->su_remote &&
			    path->peer->connection->su_remote->sa.sa_family == AF_INET6) {
				nexthop = &path->peer->connection->su_remote->sin6.sin6_addr;
				if (IN6_IS_ADDR_LINKLOCAL(nexthop) && path->peer->nexthop.ifindex)
					*ifindex = path->peer->nexthop.ifindex;
			} else {
				nexthop = &path->attr->mp_nexthop_local;
				if (IN6_IS_ADDR_LINKLOCAL(nexthop))
					*ifindex = path->attr->nh_lla_ifindex;
			}
		}
	}

	/* the attribute has the link of the receipt, the session can be on another one now */
	link = nexthop ? bgp_path_nht_link(path, nexthop) : 0;
	if (link)
		*ifindex = link;

	return nexthop;
}

/*
 * The table-map's answer about path. told is what zebra is told of a permitted
 * path: its attribute with the metric, the tag and the next hop of the map. It
 * names the parts of the path's attribute and is there to read. The path stays
 * as it is.
 */
static bool bgp_table_map_apply(struct route_map *map, const struct prefix *p,
				struct bgp_path_info *path, struct attr *told)
{
	struct bgp_policy_object asked;
	route_map_result_t ret;

	bgp_policy_object_make(&asked, path->net, path, path->peer, path->from, path->attr);
	ret = route_map_apply(map, p, &asked.path);
	*told = *path->attr;
	bgp_attr_next_hop_copy(told, &asked.attr);
	if (bgp_attr_exists(&asked.attr, BGP_ATTR_MULTI_EXIT_DISC))
		bgp_attr_set_med(told, asked.attr.med);
	told->tag = asked.attr.tag;
	bgp_policy_object_drop(&asked);

	if (ret != RMAP_DENYMATCH)
		return true;

	if (bgp_debug_zebra(p)) {
		if (p->family == AF_INET) {
			zlog_debug(
				"Zebra rmap deny: IPv4 route %pFX nexthop %pI4",
				p, &path->attr->nexthop);
		}
		if (p->family == AF_INET6) {
			ifindex_t ifindex;
			struct in6_addr *nexthop;

			nexthop = bgp_path_info_to_ipv6_nexthop(path, &ifindex);
			zlog_debug(
				"Zebra rmap deny: IPv6 route %pFX nexthop %pI6",
				p, nexthop);
		}
	}
	return false;
}

/*
 * The table-map's verdict on path, the best path of p, for a route whose
 * nexthops zebra takes from a nexthop group (EVPN MH host routes with
 * use-es-l3nhg): the group carries the nexthops, not the policy. Permitted,
 * metric and tag take what the map sets, as for the first nexthop of an
 * ordinary route in bgp_zebra_announce_parse_nexthop(). Without a table-map
 * every path is permitted and metric and tag stay.
 */
static bool bgp_zebra_nhg_table_map_permits(struct bgp *bgp, afi_t afi, safi_t safi,
					    const struct prefix *p, struct bgp_path_info *path,
					    uint32_t *metric, route_tag_t *tag)
{
	struct attr told;

	if (!bgp->table_map[afi][safi].name)
		return true;

	if (!bgp_table_map_apply(bgp_rmap_map(&bgp->table_map[afi][safi]), p, path, &told))
		return false;

	if (metric)
		*metric = bgp_med_value(&told, bgp);
	if (tag)
		*tag = told.tag;
	return true;
}

static struct event *bgp_tm_thread_connect;
static bool bgp_tm_status_connected;
static bool bgp_tm_chunk_obtained;
#define BGP_FLOWSPEC_TABLE_CHUNK 100000
static uint32_t bgp_tm_min, bgp_tm_max, bgp_tm_chunk_size;

/*
 * The table manager's chunk is the process's, not an instance's. Flowspec
 * entries received before it are not installed (bgp_pbr.c): when it comes,
 * every instance gives its IPv4 and IPv6 flowspec
 * tables to zebra again. No instance is kept for that: one deleted while
 * the chunk was awaited is no longer in the list.
 */
static void bgp_zebra_tm_chunk_announce(void)
{
	struct listnode *node;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		bgp_zebra_announce_table(bgp, AFI_IP, SAFI_FLOWSPEC);
		bgp_zebra_announce_table(bgp, AFI_IP6, SAFI_FLOWSPEC);
	}
}

static void bgp_zebra_tm_connect(struct event *t)
{
	struct zclient *zc;
	int delay = 10, ret = 0;

	zc = EVENT_ARG(t);
	if (bgp_tm_status_connected && zc->sock > 0)
		delay = 60;
	else {
		bgp_tm_status_connected = false;
		ret = tm_table_manager_connect(zc);
	}
	if (ret < 0) {
		flog_err(EC_BGP_ZEBRA_SEND, "Error connecting to table manager!");
		bgp_tm_status_connected = false;
	} else {
		if (!bgp_tm_status_connected) {
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug(
					"Connecting to table manager. Success");
		}
		bgp_tm_status_connected = true;
		if (!bgp_tm_chunk_obtained) {
			if (bgp_zebra_get_table_range(zc, bgp_tm_chunk_size,
						      &bgp_tm_min,
						      &bgp_tm_max) >= 0) {
				bgp_tm_chunk_obtained = true;
				/* parse non installed entries */
				bgp_zebra_tm_chunk_announce();
			}
		}
	}
	event_add_timer(bm->master, bgp_zebra_tm_connect, zc, delay,
			&bgp_tm_thread_connect);
}

bool bgp_zebra_tm_chunk_obtained(void)
{
	return bgp_tm_chunk_obtained;
}

uint32_t bgp_zebra_tm_get_id(void)
{
	static int table_id;

	if (!bgp_tm_chunk_obtained)
		return ++table_id;
	return bgp_tm_min++;
}

void bgp_zebra_init_tm_connect(void)
{
	int delay = 1;

	/* if already set, do nothing
	 */
	if (bgp_tm_thread_connect != NULL)
		return;
	bgp_tm_status_connected = false;
	bgp_tm_chunk_obtained = false;
	bgp_tm_min = bgp_tm_max = 0;
	bgp_tm_chunk_size = BGP_FLOWSPEC_TABLE_CHUNK;
	event_add_timer(bm->master, bgp_zebra_tm_connect, bgp_zclient_sync, delay,
			&bgp_tm_thread_connect);
}

int bgp_zebra_get_table_range(struct zclient *zc, uint32_t chunk_size,
			      uint32_t *start, uint32_t *end)
{
	int ret;

	if (!bgp_tm_status_connected)
		return -1;
	ret = tm_get_table_chunk(zc, chunk_size, start, end);
	if (ret < 0) {
		flog_err(EC_BGP_TABLE_CHUNK,
			 "BGP: Error getting table chunk %u", chunk_size);
		return -1;
	}
	zlog_info("BGP: Table Manager returns range from chunk %u is [%u %u]",
		 chunk_size, *start, *end);
	return 0;
}

/*
 * The next hop of copy, a copy between a VRF and the VPN, for zebra: the way of
 * its first source. Its own attribute has the next hop that others are told.
 */
static bool bgp_zebra_copy_hop(const struct bgp_path_info *copy, const struct prefix *p,
			       struct zapi_nexthop *api_nh)
{
	const struct bgp_path_way way = bgp_path_way(copy);

	api_nh->vrf_id = way.instance->vrf_id;
	if (copy->attr->nh_type == NEXTHOP_TYPE_BLACKHOLE) {
		api_nh->type = NEXTHOP_TYPE_BLACKHOLE;
		api_nh->bh_type = copy->attr->bh_type;
		return true;
	}
	if (way.kind == BGP_PATH_HOP_DEVICE) {
		api_nh->type = NEXTHOP_TYPE_IFINDEX;
		api_nh->ifindex = way.link;
		return true;
	}
	if (way.address.family == AF_INET && p->family == AF_INET) {
		api_nh->type = NEXTHOP_TYPE_IPV4;
		api_nh->gate.ipv4 = way.address.u.prefix4;
	} else {
		api_nh->type = NEXTHOP_TYPE_IPV6;
		if (way.address.family == AF_INET)
			ipv4_to_ipv4_mapped_ipv6(&api_nh->gate.ipv6, way.address.u.prefix4);
		else
			api_nh->gate.ipv6 = way.address.u.prefix6;
	}
	if (bgp_path_forwards_by_evpn(copy)) {
		/* on link, on the L3VNI of the source */
		api_nh->type = api_nh->type == NEXTHOP_TYPE_IPV4 ? NEXTHOP_TYPE_IPV4_IFINDEX
								 : NEXTHOP_TYPE_IPV6_IFINDEX;
		SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN);
		SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_ONLINK);
	} else if (way.address.family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&way.address.u.prefix6)) {
		if (!way.link)
			return false;
		api_nh->type = NEXTHOP_TYPE_IPV6_IFINDEX;
		api_nh->ifindex = way.link;
	}
	return true;
}

static bool update_ipv4nh_for_route_install(struct bgp *nh_bgp, struct in_addr *nexthop,
					    struct attr *attr, bool is_evpn,
					    struct zapi_nexthop *api_nh)
{
	struct bgp_route_evpn *bre = bgp_attr_get_evpn_overlay(attr);

	api_nh->gate.ipv4 = *nexthop;
	api_nh->vrf_id = nh_bgp->vrf_id;

	/* Need to set fields appropriately for EVPN routes imported into
	 * a VRF (which are programmed as onlink on l3-vni SVI).
	 */
	if (attr->nh_type == NEXTHOP_TYPE_BLACKHOLE) {
		api_nh->type = attr->nh_type;
		api_nh->bh_type = attr->bh_type;
	} else if (is_evpn) {
		/*
		 * If the nexthop is EVPN overlay index gateway IP,
		 * treat the nexthop as NEXTHOP_TYPE_IPV4
		 * Else, mark the nexthop as onlink.
		 */
		if (bre && bre->type == OVERLAY_INDEX_GATEWAY_IP)
			api_nh->type = NEXTHOP_TYPE_IPV4;
		else {
			api_nh->type = NEXTHOP_TYPE_IPV4_IFINDEX;
			SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN);
			SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_ONLINK);
		}
	} else
		api_nh->type = NEXTHOP_TYPE_IPV4;

	return true;
}

static bool update_ipv6nh_for_route_install(struct bgp *nh_bgp, struct in6_addr *nexthop,
					    ifindex_t ifindex, struct bgp_path_info *pi,
					    struct bgp_path_info *best_pi, bool is_evpn,
					    struct zapi_nexthop *api_nh)
{
	struct attr *attr;
	struct bgp_route_evpn *bre;

	attr = pi->attr;
	api_nh->vrf_id = nh_bgp->vrf_id;
	bre = bgp_attr_get_evpn_overlay(attr);

	if (attr->nh_type == NEXTHOP_TYPE_BLACKHOLE) {
		api_nh->type = attr->nh_type;
		api_nh->bh_type = attr->bh_type;
	} else if (is_evpn) {
		/*
		 * If the nexthop is EVPN overlay index gateway IP,
		 * treat the nexthop as NEXTHOP_TYPE_IPV4
		 * Else, mark the nexthop as onlink.
		 */
		if (bre && bre->type == OVERLAY_INDEX_GATEWAY_IP)
			api_nh->type = NEXTHOP_TYPE_IPV6;
		else {
			api_nh->type = NEXTHOP_TYPE_IPV6_IFINDEX;
			SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN);
			SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_ONLINK);
		}
	} else {
		if (IN6_IS_ADDR_LINKLOCAL(nexthop)) {
			if (pi == best_pi
			    && attr->mp_nexthop_len
				       == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL)
				ifindex = pi->peer->nexthop.ifindex;
			if (!ifindex) {
				if (pi->peer->conf_if)
					ifindex = pi->peer->ifp ? pi->peer->ifp->ifindex
								: pi->peer->nexthop.ifindex;
				else if (pi->peer->ifname)
					ifindex = ifname2ifindex(
						pi->peer->ifname,
						pi->peer->bgp->vrf_id);
				else
					ifindex = pi->peer->nexthop.ifindex;
			}

			if (ifindex == 0)
				return false;
			api_nh->type = NEXTHOP_TYPE_IPV6_IFINDEX;
			api_nh->ifindex = ifindex;
		} else {
			api_nh->type = NEXTHOP_TYPE_IPV6;
			api_nh->ifindex = 0;
		}
	}
	/* api_nh structure has union of gate and bh_type */
	if (nexthop && api_nh->type != NEXTHOP_TYPE_BLACKHOLE)
		api_nh->gate.ipv6 = *nexthop;

	return true;
}

static bool bgp_zebra_use_nhop_weighted(struct bgp *bgp, struct bgp_path_info *bpi,
					uint64_t *nh_weight)
{
	/* zero link-bandwidth and link-bandwidth not present are treated
	 * as the same situation.
	 */
	uint64_t link_bw = bgp_path_info_get_link_bw(bpi);

	if (!link_bw) {
		/* the only situations should be if we're either told
		 * to skip or use default weight.
		 */
		if (bgp->lb_handling == BGP_LINK_BW_SKIP_MISSING)
			return false;
		*nh_weight = BGP_ZEBRA_DEFAULT_NHOP_WEIGHT;
	} else
		*nh_weight = link_bw;

	return true;
}

/*
 * The name of an EVPN next hop of tenant: the L3VNI the tenant has now, and
 * the VNI that the path brought for the packet. False if there is neither.
 */
static bool bgp_zebra_evpn_hop(const struct bgp *tenant, mpls_label_t *labels, uint8_t num_labels,
			       struct zapi_nexthop *api_nh)
{
	const mpls_label_t *label =
		num_labels ? bgp_evpn_path_info_labels_get_l3vni(labels, num_labels) : NULL;

	api_nh->evpn.own = evpn_wire_id_vni(tenant->l3vni);
	api_nh->evpn.target = evpn_wire_id_vni(label ? label2vni(label) : 0);
	SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN_NAMED);
	return api_nh->evpn.own.vni || api_nh->evpn.target.vni;
}

/*
 * The next hop of the count ones of api that forwards as nh does, NULL
 * without one. The weight is no part of the forwarding.
 */
static struct zapi_nexthop *bgp_zebra_nexthop_find(struct zapi_route *api, unsigned int count,
						   const struct zapi_nexthop *nh)
{
	struct zapi_nexthop same = *nh;
	unsigned int i;

	for (i = 0; i < count; i++) {
		struct zapi_nexthop *other = &api->nexthops[i];

		same.weight = other->weight;
		if (!zapi_nexthop_cmp(&same, other) && same.flags == other->flags &&
		    !memcmp(&same.rmac, &other->rmac, sizeof(same.rmac)))
			return other;
	}
	return NULL;
}

/*
 * The weight of one next hop for two paths through it of weights a and b.
 * An absent weight (0) is one that zebra takes as 1: so it counts next to
 * a weight, and two absent weights stay absent, the share of a next hop
 * that one path without a weight gives. A sum beyond UINT64_MAX is
 * UINT64_MAX.
 */
static uint64_t bgp_zebra_weight_sum(uint64_t a, uint64_t b)
{
	if (!a && !b)
		return 0;
	if (!a)
		a = BGP_ZEBRA_DEFAULT_NHOP_WEIGHT;
	if (!b)
		b = BGP_ZEBRA_DEFAULT_NHOP_WEIGHT;
	return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

/*
 * What the path was imported from, one of EVPN_GW_FROM_*. The immediate parent
 * says it: a copy leaked from another tenant leads to no gateway of this one.
 */
static uint8_t bgp_zebra_path_from(const struct bgp_path_info *pi)
{
	const struct bgp_path_info *parent;
	const struct bgp_route_evpn *overlay;
	const struct prefix_evpn *evp;

	if (pi->sub_type != BGP_ROUTE_IMPORTED || !pi->extra || !pi->extra->vrfleak ||
	    !pi->extra->vrfleak->parent)
		return EVPN_GW_FROM_OTHER;
	parent = pi->extra->vrfleak->parent;
	if (!parent->net || !is_pi_family_evpn(parent))
		return EVPN_GW_FROM_OTHER;

	evp = (const struct prefix_evpn *)bgp_dest_get_prefix(parent->net);
	if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE)
		return EVPN_GW_FROM_MACIP;
	overlay = bgp_attr_get_evpn_overlay(parent->attr);
	if (evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE &&
	    (!overlay || overlay->type == OVERLAY_INDEX_TYPE_NONE))
		return EVPN_GW_FROM_PREFIX;
	return EVPN_GW_FROM_OTHER;
}

/*
 * Whether the route of p may lead to a gateway of its tenant. from has what the
 * paths of each next hop that is sent are from: a path that a map or the limit
 * leaves out says nothing. Only a tenant has copies of MAC/IP routes, with an L3VNI
 * of its own or without.
 */
static void bgp_zebra_gateway_source(const struct bgp *bgp, const struct prefix *p, safi_t safi,
				     const uint8_t *from, unsigned int count,
				     struct zapi_route *api)
{
	if (safi == SAFI_UNICAST && p->prefixlen == prefix_blen(p) * 8 &&
	    evpn_gw_route_is_source(bgp->gateway_mode, from, count))
		SET_FLAG(api->flags, ZEBRA_FLAG_GATEWAY_SOURCE);
}

/*
 * The next hop of a path through a gateway: this address in the tenant, which
 * zebra resolves, and nothing else of the path. True: api_nh has it.
 */
static bool bgp_zebra_gateway_hop(const struct bgp_path_info *pi, struct zapi_nexthop *api_nh)
{
	struct bgp_evpn_gateway gateway;

	if (!bgp_path_evpn_gateway(pi, &gateway))
		return false;
	api_nh->vrf_id = gateway.tenant->vrf_id;
	if (IS_IPADDR_V6(gateway.address)) {
		api_nh->type = NEXTHOP_TYPE_IPV6;
		api_nh->gate.ipv6 = gateway.address->ipaddr_v6;
	} else {
		api_nh->type = NEXTHOP_TYPE_IPV4;
		api_nh->gate.ipv4 = gateway.address->ipaddr_v4;
	}
	return true;
}

static void bgp_zebra_announce_parse_nexthop(struct bgp_path_info *info, const struct prefix *p,
					     struct bgp *bgp, struct zapi_route *api,
					     unsigned int *valid_nh_count, afi_t afi, safi_t safi,
					     uint32_t *nhg_id, uint32_t *metric, route_tag_t *tag,
					     bool *allow_recursion,
					     enum bgp_wecmp_behavior do_wt_ecmp)
{
	struct zapi_nexthop *api_nh;
	int nh_family;
	struct bgp_path_info *mpinfo;
	struct bgp *bgp_orig;
	struct attr local_attr;
	struct bgp_path_info local_info;
	struct bgp_path_info *mpinfo_cp = &local_info;
	mpls_label_t *labels;
	uint8_t num_labels = 0;
	mpls_label_t nh_label;
	bool leaked;
	bool nh_updated = false;
	uint32_t ttl = 0;
	uint32_t bos = 0;
	uint32_t exp = 0;
	bool alone;
	uint8_t from[MULTIPATH_NUM] = {};

	struct bgp_route_evpn *bre = NULL;

	/*
	 * EVPN MAC-IP routes go to the members of their segment, with a L3 NHG id
	 * or with each member as a next hop. The table-map
	 * decides on the best path before the group is used: the loop below,
	 * which applies it per path, is skipped for them. A denied best path
	 * takes the ordinary way, so the knob use-es-l3nhg changes how the
	 * nexthops reach zebra, never which routes do or with which metric and
	 * tag. Off the group *nhg_id is 0: bgp_evpn_path_es_use_nhg()
	 * can return false with the group's id set, and an id without a group
	 * would keep bgp_zebra_announce_actual() from withdrawing a route the
	 * map denies on every path.
	 */
	if (nhg_id && bgp_evpn_path_es_use_nhg(bgp, info, nhg_id) &&
	    bgp_zebra_nhg_table_map_permits(bgp, afi, safi, p, info, metric, tag)) {
		mpinfo = NULL;
		if (*nhg_id)
			zapi_route_set_nhg_id(api, nhg_id);
		else
			*valid_nh_count = bgp_evpn_path_es_members(info, api->nexthops,
								   multipath_num);
		/* the group, or its members, stand for the best path */
		from[0] = bgp_zebra_path_from(info);
		bgp_zebra_gateway_source(bgp, p, safi, from, 1, api);
	} else {
		if (nhg_id)
			*nhg_id = 0;
		mpinfo = info;
	}

	/*
	 * A host on a single-active segment has one node that forwards, the one
	 * whose route was selected. So it has one next hop, whatever its weight.
	 */
	alone = bgp_evpn_path_es_single_active(info);
	if (alone)
		do_wt_ecmp = BGP_WECMP_BEHAVIOR_NONE;

	for (; mpinfo; mpinfo = alone ? NULL : bgp_path_info_mpath_next(mpinfo)) {
		struct zapi_nexthop *same;
		uint64_t nh_weight;
		bool is_evpn;
		bool forwards_by_evpn;
		bool gateway;

		if (*valid_nh_count >= multipath_num)
			break;

		bgp_path_info_copy_for_eval(mpinfo_cp, mpinfo, mpinfo->attr);
		nh_weight = 0;

		/* Get nexthop address-family */
		if (p->family == AF_INET &&
		    !BGP_ATTR_MP_NEXTHOP_LEN_IP6(mpinfo_cp->attr))
			nh_family = AF_INET;
		else if (p->family == AF_INET6 ||
			 (p->family == AF_INET &&
			  BGP_ATTR_MP_NEXTHOP_LEN_IP6(mpinfo_cp->attr)))
			nh_family = AF_INET6;
		else
			continue;

		/* If processing for weighted ECMP, determine the next hop's
		 * weight. Based on user setting, we may skip the next hop
		 * in some situations.
		 */
		if (do_wt_ecmp == BGP_WECMP_BEHAVIOR_LINK_BW) {
			if (!bgp_zebra_use_nhop_weighted(bgp, mpinfo, &nh_weight))
				continue;
		} else if (do_wt_ecmp == BGP_WECMP_BEHAVIOR_NNHN_COUNT) {
			if (bgp_attr_exists(mpinfo->attr, BGP_ATTR_NHC))
				nh_weight = bgp_nhc_nnhn_count(bgp_attr_get_nhc(mpinfo->attr));
		}
		api_nh = &api->nexthops[*valid_nh_count];

		zapi_nexthop_init(api_nh);

		gateway = bgp_zebra_gateway_hop(mpinfo, api_nh);
		/*
		 * the color of this path, which steers it, not the best path's.
		 * A policy goes to an endpoint of the underlay, no gateway is one
		 */
		if (!gateway)
			api_nh->srte_color = bgp_path_info_get_srte_color(mpinfo);

		if (bgp_debug_zebra(&api->prefix)) {
			if (BGP_PATH_INFO_NUM_LABELS(mpinfo)) {
				zlog_debug("%s: p=%pFX, bgp_is_valid_label: %d, num_labels: %d",
					   __func__, p,
					   bgp_is_valid_label(&mpinfo->extra->labels->label[0]),
					   BGP_PATH_INFO_NUM_LABELS(mpinfo));
			} else {
				zlog_debug("%s: p=%pFX, no label", __func__, p);
			}
		}

		if (bgp->table_map[afi][safi].name) {
			if (!bgp_table_map_apply(bgp_rmap_map(&bgp->table_map[afi][safi]), p,
						 mpinfo, &local_attr))
				continue;
			bgp_path_info_attr_init(mpinfo_cp, &local_attr);

			/* metric/tag is only allowed to be
			 * overridden on 1st nexthop */
			if (mpinfo == info) {
				if (metric)
					*metric = bgp_med_value(mpinfo_cp->attr, bgp);
				if (tag)
					*tag = mpinfo_cp->attr->tag;
			}
		}

		BGP_ORIGINAL_UPDATE(bgp_orig, mpinfo, bgp);

		/*
		 * a path leaked from another instance, decided per path: the
		 * multipaths of a route may be leaked copies and paths of its
		 * own instance alike, whichever the best one is
		 */
		leaked = mpinfo->extra && mpinfo->extra->vrfleak &&
			 mpinfo->extra->vrfleak->bgp_orig;

		/* the path's own forwarding, not the one of its origin */
		forwards_by_evpn = bgp_path_forwards_by_evpn(mpinfo);

		if (gateway) {
			nh_updated = true;
			/* it is a host, on no link that a single hop could ask for */
			if (allow_recursion)
				*allow_recursion = true;
		} else if (leaked) {
			nh_updated = bgp_zebra_copy_hop(mpinfo, p, api_nh);
		} else if (nh_family == AF_INET) {
			nh_updated = update_ipv4nh_for_route_install(bgp_orig,
								     &mpinfo_cp->attr->nexthop,
								     mpinfo_cp->attr,
								     forwards_by_evpn, api_nh);
		} else {
			ifindex_t ifindex = IFINDEX_INTERNAL;
			struct in6_addr *nexthop;

			nexthop = bgp_path_info_to_ipv6_nexthop(mpinfo_cp,
								&ifindex);

			if (!nexthop)
				nh_updated =
					update_ipv4nh_for_route_install(bgp_orig,
									&mpinfo_cp->attr->nexthop,
									mpinfo_cp->attr,
									forwards_by_evpn, api_nh);
			else
				nh_updated = update_ipv6nh_for_route_install(bgp_orig, nexthop,
									     ifindex, mpinfo, info,
									     forwards_by_evpn,
									     api_nh);
		}

		is_evpn = !!CHECK_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN);
		bre = bgp_attr_get_evpn_overlay(mpinfo->attr);

		/* Did we get proper nexthop info to update zebra? */
		if (!nh_updated)
			continue;

		/* Allow recursion if it is a multipath group with both
		 * eBGP and iBGP paths.
		 */
		if (allow_recursion && !*allow_recursion &&
		    CHECK_FLAG(bgp->flags, BGP_FLAG_PEERTYPE_MULTIPATH_RELAX) &&
		    (mpinfo->peer->sort == BGP_PEER_IBGP ||
		     mpinfo->peer->sort == BGP_PEER_CONFED))
			*allow_recursion = true;

		num_labels = BGP_PATH_INFO_NUM_LABELS(mpinfo);
		labels = num_labels ? mpinfo->extra->labels->label : NULL;

		/*
		 * The label of a path that forwards by EVPN is a VNI, which only
		 * goes with an EVPN nexthop, in its name. A gateway IP overlay index nexthop
		 * has no label: zebra resolves it through the route to the
		 * gateway, which brings its own encapsulation if it needs one.
		 * The label of every other path is an MPLS label, also where the
		 * path descends from an EVPN route (an import by route target of
		 * its VPN copy).
		 */
		if (is_evpn) {
			/* a next hop that neither has a way for is none */
			if (!bgp_zebra_evpn_hop(bgp_orig, labels, num_labels, api_nh))
				continue;
		} else if (num_labels && !forwards_by_evpn && bgp_is_valid_label(&labels[0])) {
			uint8_t i;
			int max_elements = MIN(array_size(api_nh->labels),
					       array_size(mpinfo->extra->labels->label));

			api_nh->label_num = num_labels;
			if (api_nh->label_num > max_elements) {
				zlog_warn("%s: too many labels provided for zebra (%d), copying first %d",
					  __func__, num_labels, max_elements);
				api_nh->label_num = max_elements;
			}
			for (i = 0; i < api_nh->label_num; i++)
				mpls_lse_decode(labels[i], &api_nh->labels[i], &ttl, &exp, &bos);

			SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_LABEL);
			api_nh->label_type = ZEBRA_LSP_NONE;
		}

		if (is_evpn && !(bre && bre->type == OVERLAY_INDEX_GATEWAY_IP))
			memcpy(&api_nh->rmac, bgp_attr_get_rmac(mpinfo->attr),
			       sizeof(struct ethaddr));

		api_nh->weight = nh_weight;

		struct bgp_attr_srv6_vpn *vpn_tmp = bgp_attr_get_srv6_vpn(mpinfo->attr);
		struct bgp_attr_srv6_service *srv6_l3service =
			bgp_attr_get_srv6_l3service(mpinfo->attr);

		if (((srv6_l3service && !sid_zero_ipv6(&srv6_l3service->sid)) ||
		     (vpn_tmp && !sid_zero_ipv6(&vpn_tmp->sid))) &&
		    !is_evpn && !gateway) {
			struct in6_addr *sid_tmp = srv6_l3service ? (&srv6_l3service->sid)
								  : (&vpn_tmp->sid);

			memcpy(&api_nh->seg6_segs[0], sid_tmp,
			       sizeof(api_nh->seg6_segs[0]));
			api_nh->srv6_encap_behavior = bgp_orig->srv6_encap_behavior;

			if (srv6_l3service && labels && (num_labels > 0) &&
			    bgp_is_valid_label(&labels[0]) &&
			    srv6_l3service->transposition_len != 0) {
				mpls_lse_decode(labels[0], &nh_label, &ttl,
						&exp, &bos);

				if (nh_label < MPLS_LABEL_UNRESERVED_MIN) {
					if (bgp_debug_zebra(&api->prefix))
						zlog_debug(
							"skip invalid SRv6 routes: transposition scheme is used, but label is too small");
					continue;
				}

				transpose_sid(&api_nh->seg6_segs[0], nh_label,
					      srv6_l3service->transposition_offset,
					      srv6_l3service->transposition_len,
					      BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL);
			}

			api_nh->seg_num = 1;
			SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_SEG6);
		}

		/*
		 * Paths that forward the same way are one next hop of the
		 * route, which carries the weight of all of them: the copies
		 * of a route leaked through the source's VRF device, whatever
		 * paths the source has, or a route learned twice with the same
		 * next hop and label.
		 */
		same = bgp_zebra_nexthop_find(api, *valid_nh_count, api_nh);
		if (same) {
			same->weight = bgp_zebra_weight_sum(same->weight, api_nh->weight);
			SET_FLAG(from[same - api->nexthops], bgp_zebra_path_from(mpinfo));
			continue;
		}

		from[*valid_nh_count] = bgp_zebra_path_from(mpinfo);
		(*valid_nh_count)++;
	}
	bgp_zebra_gateway_source(bgp, p, safi, from, *valid_nh_count, api);
}

static void bgp_debug_zebra_nh(struct zapi_route *api)
{
	int i;
	int nh_family;
	char nh_buf[INET6_ADDRSTRLEN];
	char eth_buf[ETHER_ADDR_STRLEN + 7] = { '\0' };
	char buf1[ETHER_ADDR_STRLEN];
	/* strlen("label ") + 8 chars per label + '/' or '\0' for each label */
	char label_buf[6 + BGP_MAX_LABEL_DIGITS];
	char sid_buf[20];
	char segs_buf[256];
	struct zapi_nexthop *api_nh;
	int count;

	count = api->nexthop_num;
	for (i = 0; i < count; i++) {
		api_nh = &api->nexthops[i];
		switch (api_nh->type) {
		case NEXTHOP_TYPE_IFINDEX:
			nh_buf[0] = '\0';
			break;
		case NEXTHOP_TYPE_IPV4:
		case NEXTHOP_TYPE_IPV4_IFINDEX:
			nh_family = AF_INET;
			inet_ntop(nh_family, &api_nh->gate, nh_buf,
				  sizeof(nh_buf));
			break;
		case NEXTHOP_TYPE_IPV6:
		case NEXTHOP_TYPE_IPV6_IFINDEX:
			nh_family = AF_INET6;
			inet_ntop(nh_family, &api_nh->gate, nh_buf,
				  sizeof(nh_buf));
			break;
		case NEXTHOP_TYPE_BLACKHOLE:
			strlcpy(nh_buf, "blackhole", sizeof(nh_buf));
			break;
		default:
			/* Note: add new nexthop case */
			assert(0);
			break;
		}

		label_buf[0] = '\0';
		eth_buf[0] = '\0';
		segs_buf[0] = '\0';
		if (CHECK_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_LABEL) &&
		    !CHECK_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN)) {
			int label_len;
			int j;

			label_len = snprintf(label_buf, sizeof(label_buf), "label %u",
					     api_nh->labels[0]);

			for (j = 1; j < api_nh->label_num; j++) {
				label_len += snprintf(label_buf + label_len,
						      sizeof(label_buf) - label_len, "/%u",
						      api_nh->labels[j]);
			}
		}
		if (CHECK_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_SEG6) &&
		    !CHECK_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN)) {
			inet_ntop(AF_INET6, &api_nh->seg6_segs[0], sid_buf,
				  sizeof(sid_buf));
			snprintf(segs_buf, sizeof(segs_buf), "segs %s", sid_buf);
		}
		if (CHECK_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN) &&
		    !is_zero_mac(&api_nh->rmac))
			snprintf(eth_buf, sizeof(eth_buf), " RMAC %s",
				 prefix_mac2str(&api_nh->rmac, buf1,
						sizeof(buf1)));
		zlog_debug("  nhop [%d]: %s if %u VRF %u wt %" PRIu64
			   " %s %s %s",
			   i + 1, nh_buf, api_nh->ifindex, api_nh->vrf_id,
			   api_nh->weight, label_buf, segs_buf, eth_buf);
	}
}

/*
 * The route of dest goes from the table of zebra it is in. leaf: this bgpd did
 * not tell zebra of it, only what goes by the leaf of that path is meant.
 */
static enum zclient_send_status bgp_zebra_send_withdraw(struct bgp_dest *dest, struct bgp *bgp,
							uint32_t table_id,
							struct bgp_path_info *leaf)
{
	struct bgp_table *table = bgp_dest_table(dest);
	const struct prefix *p = bgp_dest_get_prefix(dest);
	unsigned int nexthops = 0;
	struct zapi_route api;

	zapi_route_init(&api);
	api.vrf_id = bgp->vrf_id;
	api.type = ZEBRA_ROUTE_BGP;
	api.safi = table->safi;
	api.prefix = *p;

	if (table_id) {
		SET_FLAG(api.message, ZAPI_MESSAGE_TABLEID);
		api.tableid = table_id;
	}

	if (leaf) {
		/*
		 * With a map the next hop of zebra's route tells no leaf: the
		 * map there was then can have set it, on this path or on that of
		 * another leaf. The route goes with the end of the wait.
		 */
		if (bgp->table_map[table->afi][table->safi].name)
			return ZCLIENT_SEND_SUCCESS;
		bgp_zebra_announce_parse_nexthop(leaf, p, bgp, &api, &nexthops, table->afi,
						 table->safi, NULL, NULL, NULL, NULL,
						 BGP_WECMP_BEHAVIOR_NONE);
		/* without the name of the leaf it would be about any route */
		if (nexthops != 1 || !CHECK_FLAG(api.nexthops[0].flags, ZAPI_NEXTHOP_FLAG_EVPN))
			return ZCLIENT_SEND_SUCCESS;
		SET_FLAG(api.message, ZAPI_MESSAGE_NEXTHOP);
		api.nexthop_num = nexthops;
	}

	if (bgp_debug_zebra(p))
		zlog_debug("Tx route delete %s (table id %u) %pFX", bgp->name_pretty, api.tableid,
			   &api.prefix);

	dest->za_told = false;
	return zclient_route_send(ZEBRA_ROUTE_DELETE, bgp_zclient, &api);
}

enum zclient_send_status bgp_zebra_announce_actual(struct bgp_dest *dest,
						   struct bgp_path_info *info, struct bgp *bgp)
{
	struct bgp_path_info *bpi_ultimate;
	struct zapi_route api;
	unsigned int valid_nh_count = 0;
	bool allow_recursion = false;
	uint8_t distance;
	struct peer *peer;
	uint32_t metric;
	route_tag_t tag;
	uint32_t nhg_id = 0;
	enum zclient_send_status status;
	struct bgp_table *table = bgp_dest_table(dest);
	const struct prefix *p = bgp_dest_get_prefix(dest);
	enum bgp_wecmp_behavior do_wt_ecmp = BGP_WECMP_BEHAVIOR_NONE;
	unsigned int i;

	if (table->safi == SAFI_FLOWSPEC) {
		bgp_pbr_update_entry(bgp, p, info, table->afi, table->safi,
				     true);
		return ZCLIENT_SEND_SUCCESS;
	}

	zapi_route_init(&api);

	/* Make Zebra API structure. */
	api.vrf_id = bgp->vrf_id;
	api.type = ZEBRA_ROUTE_BGP;
	api.safi = table->safi;
	api.prefix = *p;
	SET_FLAG(api.message, ZAPI_MESSAGE_NEXTHOP);

	peer = info->peer;

	if (info->type == ZEBRA_ROUTE_BGP) {
		bpi_ultimate = bgp_get_imported_bpi_ultimate(info);
		peer = bpi_ultimate->peer;
	}

	tag = info->attr->tag;

	if (peer->sort == BGP_PEER_IBGP || peer->sort == BGP_PEER_CONFED
	    || info->sub_type == BGP_ROUTE_AGGREGATE) {
		SET_FLAG(api.flags, ZEBRA_FLAG_IBGP);
		SET_FLAG(api.flags, ZEBRA_FLAG_ALLOW_RECURSION);
	}

	if ((peer->sort == BGP_PEER_EBGP && peer->ttl != BGP_DEFAULT_TTL)
	    || CHECK_FLAG(peer->flags, PEER_FLAG_DISABLE_CONNECTED_CHECK)
	    || CHECK_FLAG(bgp->flags, BGP_FLAG_DISABLE_NH_CONNECTED_CHK))

		allow_recursion = true;

	if (info->attr->rmap_table_id) {
		SET_FLAG(api.message, ZAPI_MESSAGE_TABLEID);
		api.tableid = info->attr->rmap_table_id;
	}

	/* Metric is currently based on the best-path only */
	metric = info->attr->med;

	/* Determine if we're doing weighted ECMP or not */
	do_wt_ecmp = bgp_path_info_mpath_chkwtd(bgp, dest);
	bgp_zebra_announce_parse_nexthop(info, p, bgp, &api, &valid_nh_count, table->afi,
					 table->safi, &nhg_id, &metric, &tag, &allow_recursion,
					 do_wt_ecmp);

	/*
	 * No usable nexthop is left (e.g. the table-map denied every path).
	 * Withdraw the route instead of sending an ADD without nexthops:
	 * zebra rejects such an ADD, logs a warning and keeps the previously
	 * installed route, which then stays stale in the RIB/FIB.
	 *
	 * An aggregate that covers a gateway IP is announced and not installed: its
	 * discard route would take the gateway's hosts from their subnet.
	 */
	if ((!valid_nh_count && !nhg_id) ||
	    (info->sub_type == BGP_ROUTE_AGGREGATE && evpn_gw_path_hides(info))) {
		enum zclient_send_status status = bgp_zebra_withdraw_actual(dest, info, bgp);

		/* zebra answers for a route it gets: there is no installation to wait for */
		bgp_zebra_update_fib_install_pending(dest, bgp, false);
		return status;
	}

	/* the colors go with the nexthops where one of them has one */
	for (i = 0; i < valid_nh_count; i++)
		if (api.nexthops[i].srte_color) {
			SET_FLAG(api.message, ZAPI_MESSAGE_SRTE);
			break;
		}

	if (do_wt_ecmp == BGP_WECMP_BEHAVIOR_USE_RECURSIVE_VALUE)
		SET_FLAG(api.flags, ZEBRA_FLAG_USE_RECURSIVE_WEIGHT);

	if (CHECK_FLAG(bm->flags, BM_FLAG_SEND_EXTRA_DATA_TO_ZEBRA)) {
		struct bgp_zebra_opaque bzo = {};
		const char *reason =
			bgp_path_selection_reason2str(dest->reason);

		strlcpy(bzo.aspath, info->attr->aspath->str,
			sizeof(bzo.aspath));

		if (bgp_attr_exists(info->attr, BGP_ATTR_COMMUNITIES)) {
			char *str =
				bgp_community2alias_str(bgp_attr_get_community(info->attr)->str);

			strlcpy(bzo.community, str, sizeof(bzo.community));
			XFREE(MTYPE_TMP, str);
		}

		if (bgp_attr_exists(info->attr, BGP_ATTR_LARGE_COMMUNITIES)) {
			char *str =
				bgp_community2alias_str(bgp_attr_get_lcommunity(info->attr)->str);

			strlcpy(bzo.lcommunity, str, sizeof(bzo.lcommunity));
			XFREE(MTYPE_TMP, str);
		}

		strlcpy(bzo.selection_reason, reason,
			sizeof(bzo.selection_reason));

		SET_FLAG(api.message, ZAPI_MESSAGE_OPAQUE);
		api.opaque.length = MIN(sizeof(struct bgp_zebra_opaque),
					ZAPI_MESSAGE_OPAQUE_LENGTH);
		memcpy(api.opaque.data, &bzo, api.opaque.length);
	}

	if (allow_recursion)
		SET_FLAG(api.flags, ZEBRA_FLAG_ALLOW_RECURSION);

	/*
	 * When we create an aggregate route we must also
	 * install a Null0 route in the RIB, so overwrite
	 * what was written into api with a blackhole route
	 */
	if (info->sub_type == BGP_ROUTE_AGGREGATE)
		zapi_route_set_blackhole(&api, BLACKHOLE_NULL);
	/* UPA routes with D-bit set get blackhole nexthop */
	else if (CHECK_FLAG(info->flags, BGP_PATH_UPA) &&
		 CHECK_FLAG(info->flags, BGP_PATH_UPA_DROP)) {
		if (BGP_DEBUG(upa, UPA))
			zlog_debug("UPA route %pFX: setting blackhole nexthop (D-bit=1)", p);
		zapi_route_set_blackhole(&api, BLACKHOLE_NULL);
		UNSET_FLAG(api.flags, ZEBRA_FLAG_GATEWAY_SOURCE);
	} else
		api.nexthop_num = valid_nh_count;

	SET_FLAG(api.message, ZAPI_MESSAGE_METRIC);
	api.metric = metric;

	if (tag) {
		SET_FLAG(api.message, ZAPI_MESSAGE_TAG);
		api.tag = tag;
	}

	distance = bgp_distance_apply(p, info, table->afi, table->safi, bgp);
	if (distance) {
		SET_FLAG(api.message, ZAPI_MESSAGE_DISTANCE);
		api.distance = distance;
	}

	if (bgp_debug_zebra(p)) {
		zlog_debug("Tx route add %s (table id %u) %pFX metric %u tag %" ROUTE_TAG_PRI
			   " count %d nhg %d",
			   bgp->name_pretty, api.tableid, &api.prefix,
			   api.metric, api.tag, api.nexthop_num, nhg_id);
		bgp_debug_zebra_nh(&api);

		zlog_debug("%s: %pFX: announcing to zebra (recursion %sset)",
			   __func__, p, (allow_recursion ? "" : "NOT "));
	}

	/* a route of another table is another route to zebra */
	if (dest->za_told && dest->za_table != api.tableid)
		bgp_zebra_send_withdraw(dest, bgp, dest->za_table, NULL);
	status = zclient_route_send(ZEBRA_ROUTE_ADD, bgp_zclient, &api);
	if (status != ZCLIENT_SEND_FAILURE) {
		dest->za_told = true;
		dest->za_table = api.tableid;
	} else if (dest->za_told) {
		/* zebra would go on with the route before, which is not the selected one */
		bgp_zebra_send_withdraw(dest, bgp, dest->za_table, NULL);
	}
	return status;
}


/*
 * The selected path of dest to zebra again, where zebra takes it. What a
 * table-map leaves of the route is asked where the message is made, for each of
 * its paths, and one that leaves nothing is withdrawn there.
 */
static void bgp_zebra_announce_dest(struct bgp *bgp, struct bgp_dest *dest)
{
	struct bgp_path_info *pi = bgp_dest_selected(dest);

	if (pi && bgp_zebra_announce_eligible(pi))
		bgp_zebra_route_install(dest, pi, bgp, true, NULL, false);
}

/* No other mark goes by the mode than that of a host route from an IP prefix route */
void bgp_zebra_announce_gateway_marks(struct bgp *bgp)
{
	const struct bgp_path_info *pi;
	const struct prefix *p;

	if (!bgp_zclient || !bgp_install_info_to_zebra(bgp))
		return;
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
		struct bgp_table *table = bgp->rib[afi][SAFI_UNICAST];

		for (struct bgp_dest *dest = table ? bgp_table_top(table) : NULL; dest;
		     dest = bgp_route_next(dest)) {
			p = bgp_dest_get_prefix(dest);
			pi = p->prefixlen == prefix_blen(p) * 8 ? bgp_dest_get_bgp_path_info(dest)
								: NULL;
			while (pi && bgp_zebra_path_from(pi) != EVPN_GW_FROM_PREFIX)
				pi = pi->next;
			if (pi)
				bgp_zebra_announce_dest(bgp, dest);
		}
	}
}

/* Announce all routes of a table to zebra */
void bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_dest *dest;
	struct bgp_table *table;

	/* Don't try to install if we're not connected to Zebra or Zebra doesn't
	 * know of this instance.
	 */
	if (!bgp_install_info_to_zebra(bgp))
		return;

	table = bgp->rib[afi][safi];
	if (!table)
		return;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
		bgp_zebra_announce_dest(bgp, dest);
}

/*
 * The route of p of a family that zebra installs, to zebra again: what
 * zebra gets of it depends on a setting that changed (the distance of a
 * backdoor network), not on the path, so no best path selection sends it.
 */
void bgp_zebra_announce_prefix(struct bgp *bgp, afi_t afi, safi_t safi, const struct prefix *p)
{
	struct bgp_dest *dest;

	if (!bgp_fibupd_safi(safi) || !bgp_zclient || !bgp_install_info_to_zebra(bgp) ||
	    !bgp->rib[afi][safi])
		return;
	dest = bgp_node_lookup(bgp->rib[afi][safi], p);
	if (!dest)
		return;
	bgp_zebra_announce_dest(bgp, dest);
	bgp_dest_unlock_node(dest);
}

/* Announce routes of any bgp subtype of a table to zebra */
void bgp_zebra_announce_table_all_subtypes(struct bgp *bgp, afi_t afi,
					   safi_t safi)
{
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;

	if (!bgp_install_info_to_zebra(bgp))
		return;

	table = bgp->rib[afi][safi];
	if (!table)
		return;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		pi = bgp_dest_selected(dest);
		if (pi && pi->type == ZEBRA_ROUTE_BGP)
			bgp_zebra_route_install(dest, pi, bgp, true, NULL, false);
	}
}

enum zclient_send_status bgp_zebra_withdraw_actual(struct bgp_dest *dest,
						   struct bgp_path_info *info,
						   struct bgp *bgp)
{
	struct peer *peer;
	struct bgp_table *table = bgp_dest_table(dest);
	const struct prefix *p = bgp_dest_get_prefix(dest);

	if (table->safi == SAFI_FLOWSPEC) {
		peer = info->peer;
		bgp_pbr_update_entry(peer->bgp, p, info, table->afi,
				     table->safi, false);
		return ZCLIENT_SEND_SUCCESS;
	}

	/* the attributes of the path can be newer than what zebra was told */
	return bgp_zebra_send_withdraw(dest, bgp,
				       dest->za_told ? dest->za_table : info->attr->rmap_table_id,
				       NULL);
}

/*
 * Walk the new Fifo list one by one and invoke bgp_zebra_announce/withdraw
 * to install/withdraw the routes to zebra.
 *
 * If status = ZCLIENT_SEND_SUCCESS (Buffer empt)y i.e. Zebra is free to
 * receive more incoming data, then pick the next item on the list and
 * continue processing.
 *
 * If status = ZCLIENT_SEND_BUFFERED (Buffer pending) i.e. Zebra is busy,
 * break and bail out of the function because once at some point when zebra
 * is free, a callback is triggered which inturn call this same function and
 * continue processing items on list.
 */
#define ZEBRA_ANNOUNCEMENTS_LIMIT 1000

/* Prefer underlay / early-processed routes: drain early FIFO before default. */
static struct bgp_bp_install_node *bgp_zebra_announce_pop_priority(void)
{
	struct bgp_bp_install_node *inode;

	inode = zebra_announce_pop(&bm->zebra_announce_early_head);
	if (!inode)
		inode = zebra_announce_pop(&bm->zebra_announce_head);
	return inode;
}

/*
 * An entry that has to go early moves to the early list. None moves back: it
 * would stand behind the word that says it was sent.
 */
static void bgp_zebra_announce_inode_requeue(struct bgp_bp_install_node *inode, bool want_early)
{
	if (inode->early_queue || !want_early)
		return;
	zebra_announce_del(&bm->zebra_announce_head, inode);
	zebra_announce_add_tail(&bm->zebra_announce_early_head, inode);
	inode->early_queue = true;
}

/* The entry of a destination, off its list, goes. */
static void bgp_zebra_announce_inode_free(struct bgp_bp_install_node *inode)
{
	struct bgp_dest *dest = inode->ptr;
	struct bgp *bgp = bgp_dest_table(dest)->bgp;

	assert(bgp->zebra_announce_queue_cnt > 0);
	bgp->zebra_announce_queue_cnt--;
	bgp_path_info_unlock(inode->path);
	if (inode->first)
		bgp_path_info_unlock(inode->first);
	if (dest->za_inode == inode)
		dest->za_inode = NULL;
	bgp_dest_unlock_node(dest);
	XFREE(MTYPE_BGP_BP_INSTALL_NODE, inode);
}

static void bgp_zebra_announce_drop_from(struct zebra_announce_head *head, const struct bgp *bgp,
					 const struct evpn_bd *vpn)
{
	struct bgp_bp_install_node *inode;

	frr_each_safe (zebra_announce, head, inode) {
		if (inode->type == BGP_BP_INSTALL_ES_WORDS)
			continue;
		if (inode->type == BGP_BP_INSTALL_GR_WORD) {
			struct bgp_gr_item *item = inode->ptr;

			if (vpn || item->bgp != bgp)
				continue;
			zebra_announce_del(head, inode);
			bgp_gr_item_free(item);
			XFREE(MTYPE_BGP_BP_INSTALL_NODE, inode);
			continue;
		}
		if (vpn ? inode->vpn != vpn : bgp_dest_table(inode->ptr)->bgp != bgp)
			continue;
		zebra_announce_del(head, inode);
		bgp_zebra_announce_inode_free(inode);
	}
}

void bgp_zebra_announce_drop(const struct bgp *bgp, const struct evpn_bd *vpn)
{
	bgp_zebra_announce_drop_from(&bm->zebra_announce_early_head, bgp, vpn);
	bgp_zebra_announce_drop_from(&bm->zebra_announce_head, bgp, vpn);
}

/* What the slot of an EVPN route amounts to, see bgp_zebra_slot.h. */
static enum zclient_send_status bgp_zebra_announce_serve_evpn(struct bgp_bp_install_node *inode)
{
	struct bgp_dest *dest = inode->ptr;
	struct bgp *bgp = bgp_dest_table(dest)->bgp;
	const struct prefix_evpn *p = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
	struct bgp_path_info *best = bgp_dest_selected(dest);
	bool own_now = best && best->sub_type != BGP_ROUTE_IMPORTED &&
		       !CHECK_FLAG(best->flags, BGP_PATH_REMOVED);
	bool install = inode->slot.word == BGP_ZEBRA_WORD_INSTALL;

	/* a path that changed again after it took the row is told once */
	if (bgp_zebra_slot_tells_first(&inode->slot, own_now) &&
	    !(install && inode->first == inode->path))
		evpn_zebra_install(bgp, inode->vpn, p, inode->first);
	if (install)
		return evpn_zebra_install(bgp, inode->vpn, p, inode->path);
	return evpn_zebra_uninstall(bgp, inode->vpn, p, inode->path, false);
}

/* Whether a path of dest is left that does not go. */
static bool bgp_dest_has_path_left(const struct bgp_dest *dest)
{
	const struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			return true;
	return false;
}

static enum zclient_send_status bgp_zebra_announce_serve(struct bgp_bp_install_node *inode)
{
	struct bgp_dest *dest = inode->ptr;
	struct bgp_table *table = bgp_dest_table(dest);
	struct bgp *bgp = table->bgp;
	bool is_evpn = table->afi == AFI_L2VPN && table->safi == SAFI_EVPN;
	bool install = inode->slot.word == BGP_ZEBRA_WORD_INSTALL;
	enum zclient_send_status status;

	/* a path came meanwhile: what zebra has can be its, the selection decides */
	if (inode->ahead && bgp_dest_has_path_left(dest))
		return ZCLIENT_SEND_SUCCESS;

	if (bgp_debug_zebra(bgp_dest_get_prefix(dest))) {
		struct bgp_debug_vrf dv = bgp_debug_vrf_get(bgp);

		zlog_debug("BGP %s%s route (%s:%u:%u)%pBD with dest %p and flags 0x%x to zebra",
			   install ? "announcing" : "withdrawing", is_evpn ? " evpn" : " ",
			   dv.name, dv.id, dv.table_id, dest, dest, dest->flags);
	}

	if (!is_evpn && inode->ahead && !dest->za_told)
		return bgp_zebra_send_withdraw(dest, bgp, inode->path->attr->rmap_table_id,
					       inode->path);
	if (!is_evpn)
		return install ? bgp_zebra_announce_actual(dest, inode->path, bgp)
			       : bgp_zebra_withdraw_actual(dest, inode->path, bgp);

	status = bgp_zebra_announce_serve_evpn(inode);
	if (status == ZCLIENT_SEND_FAILURE) {
		const struct prefix_evpn *evp =
			(const struct prefix_evpn *)bgp_dest_get_prefix(dest);

		flog_err(EC_BGP_EVPN_FAIL, "%s (%u): Failed to %s EVPN %pFX %s route in VNI %u",
			 vrf_id_to_name(bgp->vrf_id), bgp->vrf_id,
			 install ? "install" : "uninstall", evp,
			 evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE ? "MACIP" : "IMET",
			 inode->vpn ? inode->vpn->vni : 0);
	}
	return status;
}

static void bgp_handle_route_announcements_to_zebra(struct event *e)
{
	uint32_t count = 0;
	struct bgp_bp_install_node *inode = NULL;
	enum zclient_send_status status = ZCLIENT_SEND_SUCCESS;

	while (count < ZEBRA_ANNOUNCEMENTS_LIMIT) {
		inode = bgp_zebra_announce_pop_priority();

		if (!inode)
			break;

		switch (inode->type) {
		case BGP_BP_INSTALL_ROUTE:
			/* a change that comes while it is served gets an entry of its own */
			((struct bgp_dest *)inode->ptr)->za_inode = NULL;
			status = bgp_zebra_announce_serve(inode);
			bgp_zebra_announce_inode_free(inode);
			break;
		case BGP_BP_INSTALL_GR_WORD:
			status = bgp_gr_entry_turn(inode->ptr);
			XFREE(MTYPE_BGP_BP_INSTALL_NODE, inode);
			break;
		case BGP_BP_INSTALL_ES_WORDS:
			/* what is left of it puts it at the tail again */
			status = bgp_evpn_es_words_turn();
			break;
		}

		if (status == ZCLIENT_SEND_BUFFERED)
			break;

		count++;
	}

	if (status != ZCLIENT_SEND_BUFFERED &&
	    (zebra_announce_count(&bm->zebra_announce_early_head) ||
	     zebra_announce_count(&bm->zebra_announce_head)))
		event_add_event(bm->master,
				bgp_handle_route_announcements_to_zebra, NULL,
				0, &bm->t_bgp_zebra_route);
}

/* The word of a table goes behind all routes that wait to be sent. */
void bgp_zebra_announce_gr_word(struct bgp_gr_item *item)
{
	struct bgp_bp_install_node *inode = XCALLOC(MTYPE_BGP_BP_INSTALL_NODE, sizeof(*inode));

	inode->type = BGP_BP_INSTALL_GR_WORD;
	inode->ptr = item;
	zebra_announce_add_tail(&bm->zebra_announce_head, inode);
	event_add_event(bm->master, bgp_handle_route_announcements_to_zebra, NULL, 0,
			&bm->t_bgp_zebra_route);
}

/* No allocation: it is there once, and its queue ends without it. */
static struct bgp_bp_install_node es_words_node = { .type = BGP_BP_INSTALL_ES_WORDS };

/* behind: the worker serves it, and knows by its status whether zebra reads more now. */
void bgp_zebra_announce_es_words(bool behind)
{
	zebra_announce_add_tail(&bm->zebra_announce_head, &es_words_node);
	if (!behind)
		event_add_event(bm->master, bgp_handle_route_announcements_to_zebra, NULL, 0,
				&bm->t_bgp_zebra_route);
}

void bgp_zebra_announce_es_words_end(void)
{
	if (zebra_announce_member(&bm->zebra_announce_head, &es_words_node))
		zebra_announce_del(&bm->zebra_announce_head, &es_words_node);
}

/*
 * Callback function invoked when zclient_flush_data() receives a BUFFER_EMPTY
 * i.e. zebra is free to receive more incoming data.
 */
static void bgp_zebra_buffer_write_ready(void)
{
	bgp_handle_route_announcements_to_zebra(NULL);
}

void bgp_zebra_update_fib_install_pending(struct bgp_dest *dest, struct bgp *bgp, bool install)
{
	/*
	 * BGP is installing this route and bgp has been configured
	 * to suppress announcements until the route has been installed
	 * let's set the fact that we expect this route to be installed
	 */
	if (install) {
		if (bgp_waits_for_fib(bgp, bgp_dest_table(dest)->safi)) {
			bgp_dest_increment_gr_fib_install_pending_count(dest);
			SET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
		}
	} else {
		bgp_dest_decrement_gr_fib_install_pending_count(dest);
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
	}
}

/* The number of the table of bgp's VRF in zebra, 0 if it is not known. */
static uint32_t bgp_zebra_vrf_table(const struct bgp *bgp)
{
	const struct vrf *vrf = vrf_lookup_by_id(bgp->vrf_id);

	return vrf ? vrf->data.l.table_id : 0;
}

/* Whether zebra's answer about dest's route in table is about what bgpd asks for now. */
static bool bgp_zebra_dest_answer_counts(const struct bgp_dest *dest, const struct bgp *bgp,
					 uint32_t table, bool installed)
{
	enum bgp_zebra_word word = dest->za_told ? BGP_ZEBRA_WORD_INSTALL : BGP_ZEBRA_WORD_WITHDRAW;
	const struct bgp_path_info *selected = bgp_dest_selected(dest);
	uint32_t vrf_table = bgp_zebra_vrf_table(bgp);
	uint32_t asked = dest->za_table;

	if (dest->za_inode) {
		/* a change that waits in the queue is newer than what zebra was told */
		word = dest->za_inode->slot.word;
		if (word == BGP_ZEBRA_WORD_INSTALL)
			asked = dest->za_inode->path->attr->rmap_table_id;
	} else if (installed && selected &&
		   !bgp_zebra_same_table(selected->attr->rmap_table_id, asked, vrf_table)) {
		/*
		 * The selected path got another table and waits for the
		 * selection: "installed" would advertise it as it is now.
		 */
		return false;
	}
	return bgp_zebra_answer_counts(word, asked, vrf_table, table, installed);
}

/*
 * Whether pi, a peer's route of a host, takes a row of zebra from this node:
 * a route of this node for the host is there, one that goes for pi included.
 */
static bool bgp_zebra_path_takes_row(struct bgp_dest *dest, const struct bgp_path_info *pi)
{
	const struct bgp_path_info *own;

	if (pi->sub_type != BGP_ROUTE_IMPORTED)
		return false;
	for (own = bgp_dest_get_bgp_path_info(dest); own; own = own->next)
		if (own->sub_type != BGP_ROUTE_IMPORTED)
			return true;
	return false;
}

/*
 * A dest that changes for zebra waits in a list, in one entry however often
 * it changes until the list is served: the entry holds the path of the last
 * change and says whether zebra is to install or to remove it. What zebra
 * has to hear of the changes before is the rule of bgp_zebra_slot.h.
 */
void bgp_zebra_route_install(struct bgp_dest *dest, struct bgp_path_info *info, struct bgp *bgp,
			     bool install, struct evpn_bd *vpn, bool is_sync)
{
	bool is_evpn = false, is_host, want_early;
	struct bgp_bp_install_node *inode;
	struct bgp_path_info *superseded;
	struct bgp_table *table = NULL;

	table = bgp_dest_table(dest);
	if (table && table->afi == AFI_L2VPN && table->safi == SAFI_EVPN)
		is_evpn = true;

	/*
	 * BGP is installing this route and bgp has been configured
	 * to suppress announcements until the route has been installed
	 * let's set the fact that we expect this route to be installed
	 */
	if (install) {
		if (bgp_waits_for_fib(bgp, table->safi)) {
			/*
			 * If the dest has already been installed at some point
			 * in time, we know that it is safe to immediately send
			 * the route to peers since they have a path toward us
			 * As such let's just let normal mechanisms fly
			 *
			 * That was in the table zebra was told last: a route
			 * that goes to another one is not installed there yet.
			 *
			 * EVPN routes and flowspec rules do not wait: zebra
			 * sends no answer for them that would end it.
			 */
			if (CHECK_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED) &&
			    !bgp_zebra_same_table(dest->za_table, info->attr->rmap_table_id,
						  bgp_zebra_vrf_table(bgp)))
				UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED);
			if (!CHECK_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED)) {
				bgp_dest_increment_gr_fib_install_pending_count(dest);
				SET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
			}
		}

		if (bgp->main_zebra_update_hold && !is_evpn)
			return;
	} else {
		bgp_dest_decrement_gr_fib_install_pending_count(dest);
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
	}

	/*
	 * Don't try to install if we're not connected to Zebra or Zebra doesn't
	 * know of this instance.
	 */
	if (!bgp_install_info_to_zebra(bgp) && !is_evpn)
		return;

	want_early = CHECK_FLAG(dest->flags, BGP_NODE_ZEBRA_ANNOUNCE_EARLY);
	inode = dest->za_inode;
	if (!inode) {
		inode = XCALLOC(MTYPE_BGP_BP_INSTALL_NODE, sizeof(*inode));
		inode->type = BGP_BP_INSTALL_ROUTE;
		inode->ptr = dest;
		inode->early_queue = want_early;
		if (want_early)
			zebra_announce_add_tail(&bm->zebra_announce_early_head, inode);
		else
			zebra_announce_add_tail(&bm->zebra_announce_head, inode);
		bgp->zebra_announce_queue_cnt++;
		bgp_dest_lock_node(dest);
		dest->za_inode = inode;
	} else {
		bgp_zebra_announce_inode_requeue(inode, want_early);
	}
	inode->ahead = false;

	is_host = is_evpn &&
		  ((const struct prefix_evpn *)bgp_dest_get_prefix(dest))->prefix.route_type ==
			  BGP_EVPN_MAC_IP_ROUTE;
	bgp_path_info_lock(info);
	superseded = inode->path;
	inode->path = info;
	inode->vpn = vpn;
	if (bgp_zebra_slot_change(&inode->slot, is_host, install,
				  is_host && install && bgp_zebra_path_takes_row(dest, info))) {
		struct bgp_path_info *old_first = inode->first;

		/* the path before is told first */
		inode->first = superseded;
		superseded = old_first;
	}
	if (superseded)
		bgp_path_info_unlock(superseded);

	event_add_event(bm->master, bgp_handle_route_announcements_to_zebra,
			NULL, 0, &bm->t_bgp_zebra_route);
}

void bgp_zebra_route_withdraw_ahead(struct bgp_dest *dest, struct bgp_path_info *info,
				    struct bgp *bgp, struct evpn_bd *vpn)
{
	/* what a selection queued is of this bgpd: its end is told in any case */
	bool ahead = !dest->za_inode || dest->za_inode->ahead;

	if (bgp_dest_has_path_left(dest))
		return;
	bgp_zebra_route_install(dest, info, bgp, false, vpn, false);
	if (dest->za_inode)
		dest->za_inode->ahead = ahead;
}

/* Withdraw all entries in a BGP instances RIB table from Zebra */
void bgp_zebra_withdraw_table_all_subtypes(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;

	if (!bgp_install_info_to_zebra(bgp))
		return;

	table = bgp->rib[afi][safi];
	if (!table)
		return;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		pi = bgp_dest_selected(dest);
		if (pi && pi->type == ZEBRA_ROUTE_BGP)
			bgp_zebra_route_install(dest, pi, bgp, false, NULL, false);
	}
}

struct bgp_redist *bgp_redist_lookup(struct bgp *bgp, afi_t afi, uint8_t type,
				     unsigned short instance)
{
	struct list *red_list;
	struct listnode *node;
	struct bgp_redist *red;

	red_list = bgp->redist[afi][type];
	if (!red_list)
		return (NULL);

	for (ALL_LIST_ELEMENTS_RO(red_list, node, red))
		if (red->instance == instance)
			return red;

	return NULL;
}

struct bgp_redist *bgp_redist_add(struct bgp *bgp, afi_t afi, uint8_t type,
				  unsigned short instance)
{
	struct list *red_list;
	struct bgp_redist *red;

	red = bgp_redist_lookup(bgp, afi, type, instance);
	if (red)
		return red;

	if (!bgp->redist[afi][type])
		bgp->redist[afi][type] = list_new();

	red_list = bgp->redist[afi][type];
	red = XCALLOC(MTYPE_BGP_REDIST, sizeof(struct bgp_redist));
	red->instance = instance;

	listnode_add(red_list, red);

	return red;
}

static void bgp_redist_del(struct bgp *bgp, afi_t afi, uint8_t type,
			   unsigned short instance)
{
	struct bgp_redist *red;

	red = bgp_redist_lookup(bgp, afi, type, instance);

	if (red) {
		listnode_delete(bgp->redist[afi][type], red);
		XFREE(MTYPE_BGP_REDIST, red);
		if (!bgp->redist[afi][type]->count)
			list_delete(&bgp->redist[afi][type]);
	}
}

/*
 * The registration of one redistribution of bgp in the zclient, under the
 * key zebra keeps it with: the VRF of bgp, and for a numbered kind its
 * number (an OSPF instance, a table, the table of table-direct, which
 * `instance` carries: only tables 1 to 65535 can be named). Two instances
 * with the same numbered redistribution have one registration each.
 *
 * A VRF that zebra has given no ID yet (VRF_UNKNOWN) has none, for every
 * kind, as the bitmap of VRFs takes no VRF_UNKNOWN for the types without
 * an instance: the instance registers its entries when its VRF comes
 * (bgp_instance_up()) and takes them back when it goes
 * (bgp_instance_down()), so a registration never outlives the VRF ID it
 * was made for.
 */
bool bgp_zclient_redist_registered(const struct bgp *bgp, afi_t afi, int type,
				   unsigned short instance)
{
	struct redist_table_direct table = {
		.table_id = instance,
		.vrf_id = bgp->vrf_id,
	};

	if (bgp->vrf_id == VRF_UNKNOWN)
		return false;
	if (!instance)
		return vrf_bitmap_check(&bgp_zclient->redist[afi][type], bgp->vrf_id);
	if (type == ZEBRA_ROUTE_TABLE_DIRECT)
		return redist_lookup_table_direct(&bgp_zclient->mi_redist[afi][type], &table) !=
		       NULL;
	return redist_check_instance(&bgp_zclient->mi_redist[afi][type], bgp->vrf_id, instance) !=
	       NULL;
}

void bgp_zclient_redist_write(const struct bgp *bgp, afi_t afi, int type, unsigned short instance,
			      bool set)
{
	struct redist_table_direct table = {
		.table_id = instance,
		.vrf_id = bgp->vrf_id,
	};
	struct redist_proto *red = &bgp_zclient->mi_redist[afi][type];

	if (bgp->vrf_id == VRF_UNKNOWN)
		return;

	if (!instance) {
		if (set)
			vrf_bitmap_set(&bgp_zclient->redist[afi][type], bgp->vrf_id);
		else
			vrf_bitmap_unset(&bgp_zclient->redist[afi][type], bgp->vrf_id);
	} else if (type == ZEBRA_ROUTE_TABLE_DIRECT) {
		if (set)
			redist_add_table_direct(red, &table);
		else
			redist_del_table_direct(red, &table);
	} else {
		if (set)
			redist_add_instance(red, bgp->vrf_id, instance);
		else
			redist_del_instance(red, bgp->vrf_id, instance);
	}
}

void bgp_zclient_redist_write_all(const struct bgp *bgp, bool set)
{
	afi_t afi;
	int i;
	struct list *red_list;
	struct listnode *node;
	struct bgp_redist *red;

	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		for (i = 0; i < ZEBRA_ROUTE_MAX; i++) {
			red_list = bgp->redist[afi][i];
			if (!red_list)
				continue;

			/*
			 * under the key zebra keeps: table-direct with its own
			 * kind of entry, a numbered instance per VRF
			 */
			for (ALL_LIST_ELEMENTS_RO(red_list, node, red))
				bgp_zclient_redist_write(bgp, afi, i, red->instance, set);
		}
	}
}

/* Other routes redistribution into BGP. */
int bgp_redistribute_set(struct bgp *bgp, afi_t afi, int type,
			 unsigned short instance, bool changed)
{
	/* If redistribute options are changed call
	 * bgp_redistribute_unreg() to reset the option and withdraw
	 * the routes
	 * only where the change ends a registration: zebra sends the routes
	 * again under the new route-map and metric then.
	 * bgp_redistribute_unreg() withdraws also without a registration,
	 * for a removal (zebra away). Without a registration
	 * a change has nothing to end: an entry made by this command holds
	 * no route, a VRF without an ID had its routes purged
	 * (bgp_instance_down()), and with zebra away the held routes take the
	 * new settings from the replay at the reconnection
	 * (bgp_zclient_redist_write_all() in bgp_zebra_connected()). A
	 * withdrawal there would walk the whole unicast table at each first
	 * "redistribute X route-map|metric" for nothing.
	 */
	if (changed && bgp_zclient_redist_registered(bgp, afi, type, instance))
		bgp_redistribute_unreg(bgp, afi, type, instance);

	/*
	 * Return if already redistribute flag is set.
	 * The registration of this instance's VRF only.
	 */
	if (bgp_zclient_redist_registered(bgp, afi, type, instance))
		return CMD_WARNING;

	bgp_zclient_redist_write(bgp, afi, type, instance, true);

	/*
	 * Don't try to register if we're not connected to Zebra or Zebra
	 * doesn't know of this instance.
	 *
	 * When we come up later well resend if needed.
	 */
	if (!bgp_install_info_to_zebra(bgp))
		return CMD_SUCCESS;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Tx redistribute add %s afi %d %s %d",
			   bgp->name_pretty, afi, zebra_route_string(type),
			   instance);

	/* Send distribute add message to zebra. */
	zebra_redistribute_send(ZEBRA_REDISTRIBUTE_ADD, bgp_zclient, afi, type,
				instance, bgp->vrf_id);

	return CMD_SUCCESS;
}

int bgp_redistribute_resend(struct bgp *bgp, afi_t afi, int type,
			    unsigned short instance)
{
	/* Don't try to send if we're not connected to Zebra or Zebra doesn't
	 * know of this instance.
	 */
	if (!bgp_install_info_to_zebra(bgp))
		return -1;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Tx redistribute del/add %s afi %d %s %d",
			   bgp->name_pretty, afi, zebra_route_string(type),
			   instance);

	/* Send distribute add message to zebra. */
	zebra_redistribute_send(ZEBRA_REDISTRIBUTE_DELETE, bgp_zclient, afi, type,
				instance, bgp->vrf_id);
	zebra_redistribute_send(ZEBRA_REDISTRIBUTE_ADD, bgp_zclient, afi, type,
				instance, bgp->vrf_id);

	return 0;
}

/* Redistribute with route-map specification.  */
bool bgp_redistribute_rmap_set(struct bgp_redist *red, const char *name)
{
	if (red->rmap.name && (strcmp(red->rmap.name, name) == 0))
		return false;

	bgp_rmap_bind(&red->rmap, name);

	return true;
}

/* Unset redistribute route-map configuration. */
bool bgp_redistribute_rmap_unset(struct bgp_redist *red)
{
	if (!red->rmap.name)
		return false;

	bgp_rmap_bind(&red->rmap, NULL);

	return true;
}

/* Core function to set or unset redistribution metric. */
static bool bgp_redistribute_metric_set_core(struct bgp *bgp, struct bgp_redist *red, afi_t afi,
					     int type, uint32_t metric, bool set)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi, *next;
	/* whether a written path is passed to the VPN export, -1 until one is written */
	int vpn_export = -1;

	if (set) {
		if (red->redist_metric_flag && red->redist_metric == metric)
			return false;
		red->redist_metric_flag = 1;
		red->redist_metric = metric;
	} else {
		if (!red->redist_metric_flag)
			return false;
		red->redist_metric_flag = 0;
		red->redist_metric = 0;
	}

	for (dest = bgp_table_top(bgp->rib[afi][SAFI_UNICAST]); dest;
	     dest = bgp_route_next(dest)) {
		/* a changed path moves to the head of the list: the walk keeps its next */
		for (pi = bgp_dest_get_bgp_path_info(dest); pi && (next = pi->next, 1); pi = next) {
			if (pi->sub_type == BGP_ROUTE_REDISTRIBUTE && pi->type == type &&
			    pi->instance == red->instance) {
				struct attr new_attr;

				bgp_attr_dup_into(&new_attr, pi->attr);
				new_attr.med = red->redist_metric;
				bgp_path_attr_set(dest, pi, bgp_attr_intern(&new_attr),
						  BGP_PATH_ATTR_SET_ROUTE);
				/*
				 * A registration ends in this commit
				 * (bgp_redistribute_set()): the paths go with
				 * their copies and zebra sends them again.
				 * Without one nothing else passes them to the
				 * VPN export.
				 */
				if (vpn_export < 0)
					vpn_export = (bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
						      bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT) &&
						     !bgp_zclient_redist_registered(bgp, afi, type,
										    red->instance);
				if (vpn_export)
					vpn_leak_from_vrf_update(bgp_get_default(), bgp, pi);
			}
		}
	}

	return true;
}

/* Set redistribution metric. */
bool bgp_redistribute_metric_set(struct bgp *bgp, struct bgp_redist *red, afi_t afi, int type,
				 uint32_t metric)
{
	return bgp_redistribute_metric_set_core(bgp, red, afi, type, metric, true);
}

/* Unset redistribution metric. */
bool bgp_redistribute_metric_unset(struct bgp *bgp, struct bgp_redist *red, afi_t afi, int type)
{
	return bgp_redistribute_metric_set_core(bgp, red, afi, type, 0, false);
}

/* Unset redistribution.  */
int bgp_redistribute_unreg(struct bgp *bgp, afi_t afi, int type,
			   unsigned short instance)
{
	struct bgp_redist *red;

	bool registered;

	red = bgp_redist_lookup(bgp, afi, type, instance);
	if (!red)
		return CMD_SUCCESS;

	/*
	 * the registration of this instance's VRF only: another instance's
	 * of the same number stays. The registration and the routes are two
	 * things: the zclient forgets the registration when zebra goes
	 * (zclient_stop()), bgpd keeps the routes zebra sent. The routes held
	 * are withdrawn whether a registration is there or not, so that a
	 * removal while zebra is away leaves none of them. CMD_WARNING for no
	 * registration.
	 */
	registered = bgp_zclient_redist_registered(bgp, afi, type, instance);
	if (registered) {
		bgp_zclient_redist_write(bgp, afi, type, instance, false);

		if (bgp_install_info_to_zebra(bgp)) {
			/* Send distribute delete message to zebra. */
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug("Tx redistribute del %s afi %d %s %d", bgp->name_pretty,
					   afi, zebra_route_string(type), instance);
			zebra_redistribute_send(ZEBRA_REDISTRIBUTE_DELETE, bgp_zclient, afi, type,
						instance, bgp->vrf_id);
		}
	}

	/* Withdraw redistributed routes from current BGP's routing table. */
	bgp_redistribute_withdraw(bgp, afi, type, instance);

	return registered ? CMD_SUCCESS : CMD_WARNING;
}

/* Unset redistribution.  */
static void _bgp_redistribute_unset(struct bgp *bgp, afi_t afi, int type,
				    unsigned short instance)
{
	struct bgp_redist *red;

	red = bgp_redist_lookup(bgp, afi, type, instance);
	if (!red)
		return;

	bgp_redistribute_unreg(bgp, afi, type, instance);

	/* Unset route-map. */
	bgp_rmap_bind(&red->rmap, NULL);

	/* Unset metric. */
	red->redist_metric_flag = 0;
	red->redist_metric = 0;

	bgp_redist_del(bgp, afi, type, instance);
}

void bgp_redistribute_unset(struct bgp *bgp, afi_t afi, int type,
			    unsigned short instance)
{
	struct listnode *node, *nnode;
	struct bgp_redist *red;

	if ((type != ZEBRA_ROUTE_TABLE && type != ZEBRA_ROUTE_TABLE_DIRECT) ||
	    instance != 0)
		return _bgp_redistribute_unset(bgp, afi, type, instance);

	/* walk over instance */
	if (!bgp->redist[afi][type])
		return;

	for (ALL_LIST_ELEMENTS(bgp->redist[afi][type], node, nnode, red))
		_bgp_redistribute_unset(bgp, afi, type, red->instance);
}

/*
 * Takes back every redistribution of bgp, as the removal of each entry
 * does: every entry of every type and family, those with an instance
 * number (OSPF instances, tables) included. Nothing stays registered for
 * bgp in zebra or in the client's registrations that zebra is told again
 * at a reconnect.
 */
void bgp_redistribute_unset_all(struct bgp *bgp)
{
	afi_t afi;
	int type;
	struct listnode *node, *nnode;
	struct bgp_redist *red;

	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		for (type = 0; type < ZEBRA_ROUTE_MAX; type++) {
			if (type == ZEBRA_ROUTE_BGP || !bgp->redist[afi][type])
				continue;

			for (ALL_LIST_ELEMENTS(bgp->redist[afi][type], node, nnode, red))
				_bgp_redistribute_unset(bgp, afi, type, red->instance);
		}
}

void bgp_redistribute_redo(struct bgp *bgp)
{
	afi_t afi;
	int i;
	struct list *red_list;
	struct listnode *node;
	struct bgp_redist *red;

	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		for (i = 0; i < ZEBRA_ROUTE_MAX; i++) {

			red_list = bgp->redist[afi][i];
			if (!red_list)
				continue;

			for (ALL_LIST_ELEMENTS_RO(red_list, node, red)) {
				bgp_redistribute_resend(bgp, afi, i,
							red->instance);
			}
		}
	}
}

void bgp_zclient_reset(void)
{
	zclient_reset(bgp_zclient);
}

/*
 * Ask zebra for the router ID of the default VRF, which every instance of
 * the default VRF takes (bm->router_id_zebra). bgpd asks as long as it is
 * connected and not only with the base instance's registration: a view
 * runs without the base instance and registers nothing of its own.
 */
static void bgp_zebra_default_router_id_register(void)
{
	if (!bgp_zclient || bgp_zclient->sock < 0)
		return;
	zclient_send_router_id_update(bgp_zclient, ZEBRA_ROUTER_ID_ADD, AFI_IP, VRF_DEFAULT);
}

/* Register this instance with Zebra. Invoked upon connect (for
 * default instance) and when other VRFs are learnt (or created and
 * already learnt).
 */
void bgp_zebra_instance_register(struct bgp *bgp)
{
	/* Don't try to register if we're not connected to Zebra */
	if (!bgp_zclient || bgp_zclient->sock < 0)
		return;

	bgp_nht_assoc_open(bgp);

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Registering %s", bgp->name_pretty);

	/* Register for router-id, interfaces, redistributed routes. */
	zclient_send_reg_requests(bgp_zclient, bgp->vrf_id);

	bgp_nht_register_nexthops(bgp);

	/*
	 * Request SRv6 locator information from Zebra, if SRv6 is enabled
	 * and a locator is configured for this BGP instance.
	 */
	if (bgp->ls_info && bgp->ls_info->enable_distribution)
		bgp_zebra_srv6_manager_get_locator(NULL);
	else if (bgp_srv6_locator_is_configured(bgp) && !bgp_srv6_locator_lookup(NULL, bgp))
		bgp_zebra_srv6_manager_get_locator(bgp->srv6_locator_name);
}

/* Deregister this instance with Zebra. Invoked upon the instance
 * being deleted (default or VRF) and it is already registered.
 */
void bgp_zebra_instance_deregister(struct bgp *bgp)
{
	/* Don't try to deregister if we're not connected to Zebra */
	if (bgp_zclient->sock < 0)
		return;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Deregistering %s", bgp->name_pretty);

	/* Deregister for router-id, interfaces, redistributed routes. */
	zclient_send_dereg_requests(bgp_zclient, bgp->vrf_id);

	/* the views and an instance made later still read the default VRF's */
	if (bgp->vrf_id == VRF_DEFAULT)
		bgp_zebra_default_router_id_register();
}

static int rule_notify_owner(ZAPI_CALLBACK_ARGS)
{
	uint32_t seqno, priority, unique;
	enum zapi_rule_notify_owner note;
	struct bgp_pbr_action *bgp_pbra;
	struct bgp_pbr_rule *bgp_pbr = NULL;
	char ifname[IFNAMSIZ + 1];

	if (!zapi_rule_notify_decode(zclient->ibuf, &seqno, &priority, &unique,
				     ifname, &note))
		return -1;

	bgp_pbra = bgp_pbr_action_rule_lookup(vrf_id, unique);
	if (!bgp_pbra) {
		/* look in bgp pbr rule */
		bgp_pbr = bgp_pbr_rule_lookup(vrf_id, unique);
		if (!bgp_pbr && note != ZAPI_RULE_REMOVED) {
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug("%s: Fail to look BGP rule (%u)",
					   __func__, unique);
			return 0;
		}
	}

	switch (note) {
	case ZAPI_RULE_FAIL_INSTALL:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received RULE_FAIL_INSTALL", __func__);
		if (bgp_pbra) {
			bgp_pbra->installed = false;
			bgp_pbra->install_in_progress = false;
		} else {
			bgp_pbr->installed = false;
			bgp_pbr->install_in_progress = false;
		}
		break;
	case ZAPI_RULE_INSTALLED:
		if (bgp_pbra) {
			bgp_pbra->installed = true;
			bgp_pbra->install_in_progress = false;
		} else {
			struct bgp_path_info *path;
			struct bgp_path_info_extra *extra;

			bgp_pbr->installed = true;
			bgp_pbr->install_in_progress = false;
			bgp_pbr->action->refcnt++;
			/* link bgp_info to bgp_pbr */
			path = (struct bgp_path_info *)bgp_pbr->path;
			extra = bgp_path_info_extra_get(path);
			if (!extra->flowspec) {
				extra->flowspec =
					XCALLOC(MTYPE_BGP_ROUTE_EXTRA_FS,
						sizeof(struct bgp_path_info_extra_fs));
				extra->flowspec->bgp_fs_iprule = NULL;
				extra->flowspec->bgp_fs_pbr = NULL;
			}
			listnode_add_force(&extra->flowspec->bgp_fs_iprule, bgp_pbr);
		}
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received RULE_INSTALLED", __func__);
		break;
	case ZAPI_RULE_FAIL_REMOVE:
	case ZAPI_RULE_REMOVED:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received RULE REMOVED", __func__);
		break;
	}

	return 0;
}

static int ipset_notify_owner(ZAPI_CALLBACK_ARGS)
{
	uint32_t unique;
	enum zapi_ipset_notify_owner note;
	struct bgp_pbr_match *bgp_pbim;

	if (!zapi_ipset_notify_decode(zclient->ibuf,
				      &unique,
				      &note))
		return -1;

	bgp_pbim = bgp_pbr_match_ipset_lookup(vrf_id, unique);
	if (!bgp_pbim) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Fail to look BGP match ( %u, ID %u)",
				   __func__, note, unique);
		return 0;
	}

	switch (note) {
	case ZAPI_IPSET_FAIL_INSTALL:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPSET_FAIL_INSTALL", __func__);
		bgp_pbim->installed = false;
		bgp_pbim->install_in_progress = false;
		break;
	case ZAPI_IPSET_INSTALLED:
		bgp_pbim->installed = true;
		bgp_pbim->install_in_progress = false;
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPSET_INSTALLED", __func__);
		break;
	case ZAPI_IPSET_FAIL_REMOVE:
	case ZAPI_IPSET_REMOVED:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPSET REMOVED", __func__);
		break;
	}

	return 0;
}

static int ipset_entry_notify_owner(ZAPI_CALLBACK_ARGS)
{
	uint32_t unique;
	char ipset_name[ZEBRA_IPSET_NAME_SIZE];
	enum zapi_ipset_entry_notify_owner note;
	struct bgp_pbr_match_entry *bgp_pbime;

	if (!zapi_ipset_entry_notify_decode(
				zclient->ibuf,
				&unique,
				ipset_name,
				&note))
		return -1;
	bgp_pbime = bgp_pbr_match_ipset_entry_lookup(vrf_id,
						     ipset_name,
						     unique);
	if (!bgp_pbime) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"%s: Fail to look BGP match entry (%u, ID %u)",
				__func__, note, unique);
		return 0;
	}

	switch (note) {
	case ZAPI_IPSET_ENTRY_FAIL_INSTALL:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPSET_ENTRY_FAIL_INSTALL",
				   __func__);
		bgp_pbime->installed = false;
		bgp_pbime->install_in_progress = false;
		break;
	case ZAPI_IPSET_ENTRY_INSTALLED:
		{
		struct bgp_path_info *path;
		struct bgp_path_info_extra *extra;

		bgp_pbime->installed = true;
		bgp_pbime->install_in_progress = false;
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPSET_ENTRY_INSTALLED",
				   __func__);
		/* link bgp_path_info to bpme */
		path = (struct bgp_path_info *)bgp_pbime->path;
		extra = bgp_path_info_extra_get(path);
		if (!extra->flowspec) {
			extra->flowspec =
				XCALLOC(MTYPE_BGP_ROUTE_EXTRA_FS,
					sizeof(struct bgp_path_info_extra_fs));
			extra->flowspec->bgp_fs_iprule = NULL;
			extra->flowspec->bgp_fs_pbr = NULL;
		}
		listnode_add_force(&extra->flowspec->bgp_fs_pbr, bgp_pbime);
		}
		break;
	case ZAPI_IPSET_ENTRY_FAIL_REMOVE:
	case ZAPI_IPSET_ENTRY_REMOVED:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPSET_ENTRY_REMOVED",
				   __func__);
		break;
	}
	return 0;
}

static int iptable_notify_owner(ZAPI_CALLBACK_ARGS)
{
	uint32_t unique;
	enum zapi_iptable_notify_owner note;
	struct bgp_pbr_match *bgpm;

	if (!zapi_iptable_notify_decode(
					zclient->ibuf,
					&unique,
					&note))
		return -1;
	bgpm = bgp_pbr_match_iptable_lookup(vrf_id, unique);
	if (!bgpm) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Fail to look BGP iptable (%u %u)",
				   __func__, note, unique);
		return 0;
	}
	switch (note) {
	case ZAPI_IPTABLE_FAIL_INSTALL:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPTABLE_FAIL_INSTALL",
				   __func__);
		bgpm->installed_in_iptable = false;
		bgpm->install_iptable_in_progress = false;
		break;
	case ZAPI_IPTABLE_INSTALLED:
		bgpm->installed_in_iptable = true;
		bgpm->install_iptable_in_progress = false;
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPTABLE_INSTALLED", __func__);
		bgpm->action->refcnt++;
		break;
	case ZAPI_IPTABLE_FAIL_REMOVE:
	case ZAPI_IPTABLE_REMOVED:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPTABLE REMOVED", __func__);
		break;
	}
	return 0;
}

/* Process route notification messages from RIB */
static int bgp_zebra_route_notify_owner(int command, struct zclient *zclient,
					zebra_size_t length, vrf_id_t vrf_id)
{
	struct prefix p;
	enum zapi_route_notify_owner note;
	uint32_t table_id;
	afi_t afi;
	safi_t safi;
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp *bgp;
	struct bgp_path_info *new_select;
	struct bgp_debug_vrf dv = {
		.name = "Unknown",
		.id = VRF_UNKNOWN,
		.table_id = 0,
	};

	if (!zapi_route_notify_decode(zclient->ibuf, &p, &table_id, &note,
				      &afi, &safi)) {
		flog_err(EC_BGP_ZEBRA_MSG_DECODE, "%s : error in msg decode", __func__);
		return -1;
	}

	/* Get the bgp instance */
	bgp = bgp_lookup_by_vrf_id(vrf_id);
	if (!bgp) {
		flog_err(EC_BGP_INVALID_BGP_INSTANCE,
			 "%s : bgp instance not found vrf %d", __func__,
			 vrf_id);
		return -1;
	}

	/* Find the bgp route node */
	dest = bgp_safi_node_lookup(bgp->rib[afi][safi], safi, &p,
				    &bgp->vrf_prd);
	if (!dest) {
		if (bgp_debug_zebra(&p))
			zlog_debug("%s: %pFX does not exist in the BGP table, nothing to do for %u",
				   __func__, &p, note);
		return -1;
	}

	frrtrace(3, frr_bgp, bgp_zebra_route_notify_owner, note, dest, &p);
	if (bgp_debug_zebra(&p))
		dv = bgp_dest_debug_vrf(dest);
	if (note != ZAPI_ROUTE_REMOVE_FAIL &&
	    !bgp_zebra_dest_answer_counts(dest, bgp, table_id, note == ZAPI_ROUTE_INSTALLED)) {
		if (bgp_debug_zebra(&p))
			zlog_debug("route (%s:%u:%u)%pBD: answer %u for table %u is not about the route it has now",
				   dv.name, dv.id, dv.table_id, dest, note, table_id);
		return 0;
	}
	switch (note) {
	case ZAPI_ROUTE_INSTALLED:
		new_select = NULL;
		/* Clear the flags so that route can be processed */
		bgp_dest_decrement_gr_fib_install_pending_count(dest);
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
		SET_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED);
		if (bgp_debug_zebra(&p))
			zlog_debug("route (%s:%u:%u)%pBD : INSTALLED", dv.name, dv.id,
				   dv.table_id, dest);
		/* Find the best route */
		new_select = bgp_dest_selected(dest);
		/* Advertise the route.
		 * Note: do NOT call bgp_aggregate_increment() here.
		 * The aggregates took the path at its add and follow its
		 * flags (bgp_path.c); calling it again here would
		 * double-count the route in aggregate->count.
		 */
		if (new_select)
			group_announce_dest(bgp, afi, safi, dest, new_select);
		else {
			flog_err(EC_BGP_INVALID_ROUTE,
				 "selected route %pBD not found", dest);

			return -1;
		}
		break;
	case ZAPI_ROUTE_REMOVED:
		/* Route deleted from dataplane, reset the installed flag
		 * so that route can be reinstalled when client sends
		 * route add later
		 */
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED);
		if (bgp_debug_zebra(&p))
			zlog_debug("route (%s:%u:%u)%pBD: Removed from Fib", dv.name, dv.id,
				   dv.table_id, dest);
		break;
	case ZAPI_ROUTE_FAIL_INSTALL:
		new_select = NULL;
		if (bgp_debug_zebra(&p))
			zlog_debug("route: (%s:%u:%u)%pBD Failed to Install into Fib", dv.name,
				   dv.id, dv.table_id, dest);
		bgp_dest_decrement_gr_fib_install_pending_count(dest);
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED);
		new_select = bgp_dest_selected(dest);
		if (new_select)
			group_announce_dest(bgp, afi, safi, dest, new_select);
		/* Error will be logged by zebra module */
		break;
	case ZAPI_ROUTE_BETTER_ADMIN_WON:
		if (bgp_debug_zebra(&p))
			zlog_debug("route: (%s:%u:%u)%pBD removed due to better admin won",
				   dv.name, dv.id, dv.table_id, dest);
		new_select = NULL;
		bgp_dest_decrement_gr_fib_install_pending_count(dest);
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED);
		new_select = bgp_dest_selected(dest);
		if (new_select)
			group_announce_dest(bgp, afi, safi, dest, new_select);
		/* Note: do NOT call bgp_aggregate_decrement() here.  The BGP
		 * path is still present in the RIB with BGP_PATH_VALID set;
		 * only the FIB lost to a better admin-distance route.
		 * Aggregate counting tracks BGP RIB presence, not FIB state.
		 * Decrementing here would underflow the count when the route is
		 * later properly withdrawn (bgp_path_info_mark_for_delete()).
		 */
		break;
	case ZAPI_ROUTE_REMOVE_FAIL:
		zlog_warn("%s: Route %pBD failure to remove", __func__, dest);
		break;
	}

	return 0;
}

/* this function is used to forge ip rule,
 * - either for iptable/ipset using fwmark id
 * - or for sample ip rule cmd
 */
static void bgp_encode_pbr_rule_action(struct stream *s,
				       struct bgp_pbr_action *pbra,
				       struct bgp_pbr_rule *pbr)
{
	uint8_t fam = AF_INET;
	struct pbr_rule r;

	if (pbra->nh.type == NEXTHOP_TYPE_IPV6)
		fam = AF_INET6;

	/*
	 * Convert to canonical form
	 */
	memset(&r, 0, sizeof(r));
	/* r.seq unused */
	if (pbr)
		r.priority = pbr->priority;

	/* ruleno unused - priority change
	 * ruleno permits distinguishing various FS PBR entries
	 * - FS PBR entries based on ipset/iptables
	 * - FS PBR entries based on iprule
	 * the latter may contain default routing information injected by FS
	 */
	if (pbr)
		r.unique = pbr->unique;
	else
		r.unique = pbra->unique;

	r.family = fam;

	/* filter */

	if (pbr && pbr->flags & MATCH_IP_SRC_SET) {
		SET_FLAG(r.filter.filter_bm, PBR_FILTER_SRC_IP);
		r.filter.src_ip = pbr->src;
	} else {
		/* ??? */
		r.filter.src_ip.family = fam;
	}
	if (pbr && pbr->flags & MATCH_IP_DST_SET) {
		SET_FLAG(r.filter.filter_bm, PBR_FILTER_DST_IP);
		r.filter.dst_ip = pbr->dst;
	} else {
		/* ??? */
		r.filter.dst_ip.family = fam;
	}
	/* src_port, dst_port, pcp, dsfield not used */
	if (!pbr) {
		SET_FLAG(r.filter.filter_bm, PBR_FILTER_FWMARK);
		r.filter.fwmark = pbra->fwmark;
	}

	SET_FLAG(r.action.flags, PBR_ACTION_TABLE); /* always valid */
	r.action.table = pbra->table_id;

	zapi_pbr_rule_encode(s, &r);
}

static void bgp_encode_pbr_ipset_match(struct stream *s,
				  struct bgp_pbr_match *pbim)
{
	stream_putl(s, pbim->unique);
	stream_putl(s, pbim->type);
	stream_putc(s, pbim->family);
	stream_put(s, pbim->ipset_name,
		   ZEBRA_IPSET_NAME_SIZE);
}

static void bgp_encode_pbr_ipset_entry_match(struct stream *s,
				  struct bgp_pbr_match_entry *pbime)
{
	stream_putl(s, pbime->unique);
	/* check that back pointer is not null */
	stream_put(s, pbime->backpointer->ipset_name,
		   ZEBRA_IPSET_NAME_SIZE);

	stream_putc(s, pbime->src.family);
	stream_putc(s, pbime->src.prefixlen);
	stream_put(s, &pbime->src.u.prefix, prefix_blen(&pbime->src));

	stream_putc(s, pbime->dst.family);
	stream_putc(s, pbime->dst.prefixlen);
	stream_put(s, &pbime->dst.u.prefix, prefix_blen(&pbime->dst));

	stream_putw(s, pbime->src_port_min);
	stream_putw(s, pbime->src_port_max);
	stream_putw(s, pbime->dst_port_min);
	stream_putw(s, pbime->dst_port_max);
	stream_putc(s, pbime->proto);
}

static void bgp_encode_pbr_iptable_match(struct stream *s,
					 struct bgp_pbr_action *bpa,
					 struct bgp_pbr_match *pbm)
{
	stream_putl(s, pbm->unique2);

	stream_putl(s, pbm->type);

	stream_putl(s, pbm->flags);

	/* TODO: correlate with what is contained
	 * into bgp_pbr_action.
	 * currently only forward supported
	 */
	if (bpa->nh.type == NEXTHOP_TYPE_BLACKHOLE)
		stream_putl(s, ZEBRA_IPTABLES_DROP);
	else
		stream_putl(s, ZEBRA_IPTABLES_FORWARD);
	stream_putl(s, bpa->fwmark);
	stream_put(s, pbm->ipset_name,
		   ZEBRA_IPSET_NAME_SIZE);
	stream_putc(s, pbm->family);
	stream_putw(s, pbm->pkt_len_min);
	stream_putw(s, pbm->pkt_len_max);
	stream_putw(s, pbm->tcp_flags);
	stream_putw(s, pbm->tcp_mask_flags);
	stream_putc(s, pbm->dscp_value);
	stream_putc(s, pbm->fragment);
	stream_putc(s, pbm->protocol);
	stream_putw(s, pbm->flow_label);
}

void bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
				   const struct zapi_evpn_name *name, uint32_t id)
{
	struct zapi_evpn_replay request = { .scope = scope, .id = id };
	char buf[ZAPI_EVPN_NAME_STRLEN];
	struct stream *s;

	if (!bgp_zclient || bgp_zclient->sock < 0)
		return;
	if (scope == ZAPI_EVPN_REPLAY_INSTANCE)
		request.name = *name;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Tx EVPN_REPLAY of %s id %u",
			   name ? zapi_evpn_name_str(name, buf, sizeof(buf)) : "all", id);
	s = bgp_zclient->obuf;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_EVPN_REPLAY, VRF_DEFAULT);
	zapi_evpn_replay_encode(s, &request);
	stream_putw_at(s, 0, stream_get_endp(s));
	zclient_send_message(bgp_zclient);
}

bool bgp_zebra_evpn_connected(void)
{
	return bgp_zclient && bgp_zclient->sock >= 0;
}

uint64_t bgp_zebra_evpn_mark(void)
{
	return buffer_octets_in(bgp_zclient->wb);
}

bool bgp_zebra_evpn_mark_out(uint64_t mark)
{
	return !bgp_zebra_evpn_connected() || buffer_octets_out(bgp_zclient->wb) >= mark;
}

/*
 * It asks only for the connection: the instance that told zebra can be on its
 * way out, or gone. A new zebra was told nothing yet.
 */
void bgp_zebra_evpn_remote_end(const struct zapi_evpn_name *name)
{
	char buf[ZAPI_EVPN_NAME_STRLEN];
	struct stream *s;

	if (!bgp_zebra_evpn_connected())
		return;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Tx EVPN_REMOTE_END of %s", zapi_evpn_name_str(name, buf, sizeof(buf)));
	s = bgp_zclient->obuf;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_EVPN_REMOTE_END, VRF_DEFAULT);
	zapi_evpn_name_encode(s, name);
	stream_putw_at(s, 0, stream_get_endp(s));
	zclient_send_message(bgp_zclient);
}

/*
 * The name of the instance of kind that zebra's message what is about,
 * where s goes on with it. Each message of zebra is about one instance:
 * one without a name, or with that of another kind, is not read any
 * further.
 */
static bool bgp_zebra_evpn_name_read(struct stream *s, enum zapi_evpn_kind kind, const char *what,
				     struct zapi_evpn_name *name)
{
	if (zapi_evpn_name_decode(s, name) && name->kind == kind)
		return true;
	zlog_err("Rx %s from zebra without the name of its EVPN instance", what);
	return false;
}

/*
 * bgpd drops what zebra sends of an EVPN object it does not hold: a bridge
 * domain of a name that is not declared, or one that is not live (zebra's
 * VNI add was dropped or refused): the object asks zebra for a replay of it
 * when it can go live.
 */
static bool bgp_zebra_evpn_dropped(const struct zapi_evpn_name *name, const char *what)
{
	char buf[ZAPI_EVPN_NAME_STRLEN];

	if (bgp_model_evpn_live(name))
		return false;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx %s of %s dropped, it is not live", what,
			   zapi_evpn_name_str(name, buf, sizeof(buf)));
	return true;
}

/* BGP has established connection with Zebra. */
static void bgp_zebra_connected(struct zclient *zclient)
{
	struct bgp *bgp;
	struct listnode *bnode;
	afi_t afi;
	safi_t safi;

	zclient_num_connects++; /* increment even if not responding */
	if (zclient_num_connects == 1)
		bgp_ra_settle_wait();

	/* Send the client registration */
	bfd_client_sendmsg(zclient, ZEBRA_BFD_CLIENT_REGISTER, VRF_DEFAULT);

	bgp_zebra_default_router_id_register();

	/* no id crosses into the new connection */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, bnode, bgp))
		bgp_nht_assoc_conn(bgp, BGP_ZA_CONN_UP);

	/* A restarted zebra has lost any previously installed BGP routes, and a
	 * stable BGP RIB will not re-select unchanged best paths on its own.
	 * Re-register every BGP instance known to zebra and replay its selected
	 * routes so zebra and the kernel FIB are rebuilt. This must cover the
	 * tenant VRF instances too, not just the default instance, or their
	 * routes are lost after a zebra restart.
	 */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, bnode, bgp)) {
		if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp))
			continue;

		/*
		 * the zclient forgot the registrations
		 * of redistribution at the disconnection (zclient_stop()):
		 * written again from the configuration before the registration
		 * replays them, for the default instance as for a VRF
		 */
		bgp_zclient_redist_write_all(bgp, true);

		bgp_zebra_instance_register(bgp);

		/* what waits is told in front of the routes that end the wait */
		bgp_instance_gr_tell_zebra(bgp);

		/* EVPN state, replayed as zebra learns what it depends on */
		bgp_evpn_zebra_connected(bgp);

		FOREACH_AFI_SAFI (afi, safi) {
			if (!bgp_fibupd_safi(safi))
				continue;

			bgp_zebra_announce_table(bgp, afi, safi);
		}
	}
	bgp_evpn_es_words_connected();
	bgp_gr_vrfs_look();
	bgp_gr_words_ask();

	/*
	 * bgpd asks for zebra's EVPN state at every connect, after the marks
	 * of bgp_evpn_zebra_connected(): zebra applies what is declared for
	 * EVPN without bgpd, and tells a new session nothing of what it has
	 * until it is asked. An object bgpd does not hold yet is dropped as it
	 * comes. Only while its EVPN is on (a declared domain on the base
	 * instance): the request waits for the base otherwise,
	 * bgp_model_evpn_zebra_connected().
	 */
	bgp_model_evpn_zebra_connected();
	bgp_evpn_first_routes_mark();

	/*
	 * Link-state: a registration that failed while zebra was away, or one
	 * the zebra that went away had, is made now.
	 */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, bnode, bgp))
		bgp_ls_registration_update(bgp);

	/*
	 * The label manager session is up as well (the two share fate,
	 * zclient_share_fate(), and it connects first): the manual export
	 * labels are reserved first, before the pool asks for a chunk that
	 * could hold one of them (their owner installs the exports of each
	 * family that gets its label), then the pool asks for the labels its
	 * requesters wait for, and the exports run.
	 */
	bgp_vpn_label_reserve_all();
	bgp_lp_event_zebra_up();
	bgp_label_fec_reconnected();
	if (bgp_get_default())
		vpn_leak_postchange_all();

	/* A new connection starts without the route notifications */
	bm->route_notify_requested = false;
	bgp_zebra_route_notify_sync();

	/* Retry the deferred suppress-fib-pending configuration */
	bgp_zebra_suppress_fib_pending_config_retry();

	/* TODO - What if we have peers and networks configured, do we have to
	 * kick-start them?
	 */
}

/* BGP has lost its connection with Zebra. */
static void bgp_zebra_disconnected(struct zclient *zclient)
{
	struct bgp *bgp;
	struct listnode *node;

	/*
	 * seen in the log with debug bgp zebra, so that a
	 * test knows the zclient forgot its registrations (zclient_stop())
	 */
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("zebra connection lost");

	/* zebra forgets the route notifications of this connection */
	bm->route_notify_requested = false;
	bgp_gr_kept_zebra_lost();
	/* nothing can be opened or closed: the other nodes of the segments are not asked */
	bgp_evpn_df_mark_all();
	bgp_ra_zebra_lost();

	/*
	 * and the MPLS entries it holds: VRF labels, next-hop labels, swaps;
	 * the label manager session went with it (the two share fate): the
	 * reservations of the manual labels go, and what was exported with
	 * them
	 */
	bgp_vpn_label_zebra_lost();
	bgp_mplsvpn_nh_labels_zebra_lost();

	/*
	 * The router IDs zebra told are those of the zebra that went away.
	 * The next zebra tells its own at the registration, but only one it
	 * has: an ID kept from now would seed an instance made later (and an
	 * instance's fallback from its static ID) with an address the next
	 * zebra may not have. The router ID an instance runs with stays until
	 * the next zebra tells one, so peers and the RDs derived from it do not
	 * move for a restart of zebra. A router ID that waited for an instance's
	 * last established peer to go is one of the zebra that went away as
	 * well: it is dropped, the instance keeps the ID it runs with when that
	 * peer goes (bgp_router_id_zebra_pending_apply()).
	 */
	bm->router_id_zebra.s_addr = INADDR_ANY;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		bgp->router_id_zebra.s_addr = INADDR_ANY;
		bgp->router_id_zebra_pending = false;

		/*
		 * zebra tracks none of the next hops of the instance: the
		 * connection registers them anew (bgp_zebra_instance_register()),
		 * the resolutions held meanwhile stay until zebra answers
		 */
		bgp_nht_registrations_lost(bgp);
		bgp_nht_assoc_conn(bgp, BGP_ZA_CONN_DOWN);
		/* and its record of a graceful restart went with the connection */
		bgp_gr_relation_ends(bgp);

		/* zebra has lost the registration with its link-state database */
		bgp_ls_registration_lost(bgp);

		/* zebra has lost the SIDs of BGP */
		vpn_leak_zebra_vrf_sids_forget(bgp);
		if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
			bgp_srv6_unicast_sids_forget(bgp);

		/* the locators may have changed when zebra is started again */
		srv6_locator_free(bgp->srv6_locator);
		bgp->srv6_locator = NULL;
	}

	/*
	 * The chunks of the pool and every label given from them are gone.
	 * Nothing is published with one of them from now on, the connection
	 * asks for all of them again.
	 */
	bgp_lp_event_zebra_down();
	bgp_label_fec_registrations_lost();

	/* the sources send what they still have in the next session */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		bgp_redistribute_unconfirm(bgp);
}

/* zebra replayed all of its EVPN state, see bgp_evpn_zebra_replay_done() */
static int bgp_zebra_process_evpn_replay_done(ZAPI_CALLBACK_ARGS)
{
	struct bgp *bgp = bgp_lookup_by_vrf_id(vrf_id);
	struct zapi_evpn_replay_done done;

	if (!zapi_evpn_replay_done_decode(zclient->ibuf, &done))
		return -1;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx EVPN_REPLAY_DONE vrf %u scope %u VNI %u id %u%s%s", vrf_id,
			   /* 0: all, else the kind of the instance */
			   done.request.name.kind, done.request.name.wire.vni, done.request.id,
			   done.complete ? "" : " (incomplete)", done.ready ? "" : " (not ready)");
	if (done.request.scope != ZAPI_EVPN_REPLAY_ALL) {
		bgp_model_evpn_replay_done(&done.request.name, done.ready, done.request.id);
		return 0;
	}
	/*
	 * "not ready": zebra has EVPN off and keeps the
	 * request, it replays when EVPN goes on; nothing came, nothing is
	 * swept. bgpd learns whether its request was answered.
	 */
	if (!bgp_model_evpn_replay_all_done(vrf_id, done.ready, done.complete, done.request.id))
		return 0;
	if (bgp && bgp->evpn_attachment)
		bgp_evpn_zebra_replay_done(bgp, done.complete);
	return 0;
}

/* What zebra's IRB sets hold, see bgp_evpn_irb_hold() */
static int bgp_zebra_process_evpn_irb_hold(ZAPI_CALLBACK_ARGS)
{
	struct stream *s = zclient->ibuf;
	struct ipaddr *ips = NULL;
	struct zapi_evpn_name name;
	struct bgp *bgp;
	struct evpn_bd *vpn;
	struct ethaddr mac;
	uint16_t count;
	uint8_t flags;
	vni_t vni;

	if (!bgp_zebra_evpn_name_read(s, ZAPI_EVPN_L2, "IRB HOLD", &name) ||
	    !stream_get2(&mac.octet, s, ETH_ALEN) || !stream_getc2(s, &flags) ||
	    !stream_getw2(s, &count) || count > ZEBRA_EVPN_IRB_HOLD_CHUNK)
		return -1;
	vni = name.wire.vni;
	for (uint i = 0; i < count; i++)
		if (!stream_get_ipaddr(s, darr_append(ips))) {
			darr_free(ips);
			return -1;
		}
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx IRB HOLD VNI %u MAC %pEA flags 0x%x addresses %u", vni, &mac, flags,
			   count);
	if (bgp_zebra_evpn_dropped(&name, "IRB HOLD")) {
		darr_free(ips);
		return 0;
	}
	bgp = bgp_evpn_domain_transport(bgp_evpn_domain_find(name.domain));
	vpn = bgp ? evpn_bd_lookup(bgp, vni) : NULL;
	if (!vpn) {
		darr_free(ips);
		return 0;
	}
	bgp_evpn_irb_hold(bgp, vpn, &mac, ips, flags);
	return 0;
}

/*
 * zebra's echo of bgpd's EVPN_REPLAY_SYNC, body uint32 its id, see
 * bgp_evpn_zebra_replay_synced()
 */
static int bgp_zebra_process_evpn_replay_sync(ZAPI_CALLBACK_ARGS)
{
	struct bgp *bgp = bgp_lookup_by_vrf_id(vrf_id);
	uint32_t id = 0;

	if (STREAM_READABLE(zclient->ibuf) >= sizeof(uint32_t) && !stream_getl2(zclient->ibuf, &id))
		return -1;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx EVPN_REPLAY_SYNC vrf %u id %u", vrf_id, id);
	if (bgp && bgp->evpn_attachment)
		bgp_evpn_zebra_replay_synced(bgp, id);
	return 0;
}

void bgp_zebra_evpn_replay_sync(struct bgp *bgp, uint32_t id)
{
	struct stream *s;

	if (!bgp_zclient || bgp_zclient->sock < 0)
		return;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Tx EVPN_REPLAY_SYNC vrf %u id %u", bgp->vrf_id, id);
	s = bgp_zclient->obuf;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_EVPN_REPLAY_SYNC, bgp->vrf_id);
	stream_putl(s, id);
	stream_putw_at(s, 0, stream_get_endp(s));
	zclient_send_message(bgp_zclient);
}

static int bgp_zebra_process_local_es_add(ZAPI_CALLBACK_ARGS)
{
	esi_t esi;
	struct bgp *bgp = NULL;
	struct stream *s = NULL;
	char buf[ESI_STR_LEN];
	struct ipaddr originator_ip = { .ipa_type = IPADDR_V4 };
	enum zapi_evpn_es_link link;
	uint8_t bypass;
	uint64_t number, newest;
	bool locked;

	bgp = bgp_lookup_by_vrf_id(vrf_id);
	if (!bgp)
		return 0;

	s = zclient->ibuf;
	stream_get(&esi, s, sizeof(esi_t));
	if (!stream_get_ipaddr(s, &originator_ip)) {
		flog_err(EC_BGP_EVPN_ROUTE_INVALID, "%u: Failed to read originator IP for ESI %s",
			 vrf_id, esi_to_str(&esi, buf, sizeof(buf)));
		return -1;
	}
	link = stream_getc(s);
	bypass = stream_getc(s);
	number = stream_getq(s);
	locked = stream_getc(s);
	newest = stream_getq(s);

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx add ESI %s originator-ip %pIA active %u number %" PRIu64 " %s",
			   esi_to_str(&esi, buf, sizeof(buf)), &originator_ip, link, number,
			   bypass ? "bypass" : "");

	/* the replay of the next domain that runs over it brings what zebra has then */
	if (!bgp_evpn_runs_over(bgp))
		return 0;

	frrtrace(4, frr_bgp, evpn_mh_local_es_add_zrecv, &esi, &originator_ip, link, bypass);

	bgp_evpn_local_es_add(bgp, &esi, originator_ip, link, number, !!bypass, locked, newest);

	return 0;
}

static int bgp_zebra_process_local_es_del(ZAPI_CALLBACK_ARGS)
{
	esi_t esi;
	struct bgp *bgp = NULL;
	struct stream *s = NULL;
	char buf[ESI_STR_LEN];

	memset(&esi, 0, sizeof(esi_t));
	bgp = bgp_lookup_by_vrf_id(vrf_id);
	if (!bgp)
		return 0;

	s = zclient->ibuf;
	stream_get(&esi, s, sizeof(esi_t));

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx del ESI %s",
				esi_to_str(&esi, buf, sizeof(buf)));

	/* the replay of the next domain that runs over it brings what zebra has then */
	if (!bgp_evpn_runs_over(bgp))
		return 0;

	frrtrace(1, frr_bgp, evpn_mh_local_es_del_zrecv, &esi);

	bgp_evpn_local_es_del(bgp, &esi);

	return 0;
}

/* EVIs of a segment that zebra saw closed at its port, and that have no host there any more. */
static int bgp_zebra_process_es_closed(ZAPI_CALLBACK_ARGS)
{
	struct bgp *bgp = bgp_lookup_by_vrf_id(vrf_id);
	struct stream *s = zclient->ibuf;
	struct zapi_evpn_es_closed closed;
	uint16_t count;
	esi_t esi;

	if (!bgp)
		return 0;
	if (!stream_get2(&esi, s, sizeof(esi)) || !stream_getw2(s, &count))
		return -1;
	for (; count; count--) {
		if (!zapi_evpn_es_closed_decode(s, &closed)) {
			zlog_err("Rx closed EVIs from zebra: %u of them cannot be read", count);
			return -1;
		}
		if (!bgp_zebra_evpn_dropped(&closed.name, "ES-EVI that is closed"))
			bgp_evpn_local_es_evi_closed(bgp, &esi, &closed);
	}
	return 0;
}

static int bgp_zebra_process_local_es_evi(ZAPI_CALLBACK_ARGS)
{
	esi_t esi;
	vni_t vni;
	struct bgp *bgp;
	struct stream *s;
	struct zapi_evpn_name name;
	struct zapi_evpn_es_evi evi;
	uint64_t newest;
	char buf[ESI_STR_LEN];
	bool closed;

	bgp = bgp_lookup_by_vrf_id(vrf_id);
	if (!bgp)
		return 0;

	s = zclient->ibuf;
	stream_get(&esi, s, sizeof(esi_t));
	if (!bgp_zebra_evpn_name_read(s, ZAPI_EVPN_L2, "ES-EVI", &name))
		return -1;
	vni = name.wire.vni;
	if ((cmd == ZEBRA_LOCAL_ES_EVI_ADD && !zapi_evpn_es_evi_decode(s, &evi)) ||
	    !stream_getq2(s, &newest)) {
		zlog_err("Rx ES-EVI from zebra for ESI %s and VNI %u without its numbers",
			 esi_to_str(&esi, buf, sizeof(buf)), vni);
		return -1;
	}
	/* in front of each return: zebra waits for a word with it whatever becomes of the EVI */
	bgp_evpn_df_newest(bgp, &esi, newest);
	closed = cmd == ZEBRA_LOCAL_ES_EVI_DEL && zapi_evpn_es_evi_closed_decode(s);

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx %s ESI %s VNI %u%s", (cmd == ZEBRA_LOCAL_ES_EVI_ADD) ? "add" : "del",
			   esi_to_str(&esi, buf, sizeof(buf)), vni, closed ? " closed" : "");

	if (bgp_zebra_evpn_dropped(&name, "ES-EVI"))
		return 0;

	/* the replay of the next domain that runs over it brings what zebra has then */
	if (!bgp_evpn_runs_over(bgp))
		return 0;

	if (cmd == ZEBRA_LOCAL_ES_EVI_ADD) {
		frrtrace(2, frr_bgp, evpn_mh_local_es_evi_add_zrecv, &esi, vni);

		bgp_evpn_local_es_evi_add(bgp, &esi, vni, &evi);
	} else {
		frrtrace(2, frr_bgp, evpn_mh_local_es_evi_del_zrecv, &esi, vni);

		if (closed)
			bgp_evpn_local_es_evi_left(bgp, &esi, vni);
		else
			bgp_evpn_local_es_evi_del(bgp, &esi, vni);
	}

	return 0;
}

static int bgp_zebra_process_local_l3vni(ZAPI_CALLBACK_ARGS)
{
	struct zapi_evpn_name name;
	struct zapi_evpn_l3_said said = {};
	struct stream *s;

	s = zclient->ibuf;
	if (!bgp_zebra_evpn_name_read(s, ZAPI_EVPN_L3, "L3VNI", &name))
		return -1;
	if (cmd == ZEBRA_L3VNI_ADD) {
		if (!zapi_evpn_l3_said_decode(s, &said)) {
			zlog_err("L3VNI ADD of %u: its body is none", name.wire.vni);
			return -1;
		}
	}

	/*
	 * bgpd makes no instance on zebra's word (no BGP_VRF_AUTO): the
	 * IP-VRF object of the name takes the L3VNI, checks it and publishes
	 * it, or drops it (bgp_model_evpn.h).
	 */
	if (cmd == ZEBRA_L3VNI_ADD)
		return bgp_model_evpn_l3vni_add(&name, vrf_id, &said);
	return bgp_model_evpn_l3vni_del(&name, vrf_id);
}

static int bgp_zebra_process_local_vni(ZAPI_CALLBACK_ARGS)
{
	struct stream *s;
	struct zapi_evpn_name name;
	struct bgp *bgp;
	struct zapi_evpn_l2_said said = {};

	s = zclient->ibuf;
	if (!bgp_zebra_evpn_name_read(s, ZAPI_EVPN_L2, "VNI", &name))
		return -1;
	if (cmd == ZEBRA_VNI_ADD) {
		if (!zapi_evpn_l2_said_decode(s, &name, &said)) {
			zlog_err("VNI ADD of %u: its body is none", name.wire.vni);
			return -1;
		}
	}

	bgp = bgp_lookup_by_vrf_id(vrf_id);
	if (!bgp)
		return 0;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx VNI %s VRF %s VNI %u tenant-vrf %s SVI %s",
			   (cmd == ZEBRA_VNI_ADD) ? "add" : "del", vrf_id_to_name(vrf_id),
			   name.wire.vni, said.linux_vrf[0] ? said.linux_vrf : "-",
			   (cmd == ZEBRA_VNI_ADD) ? zapi_evpn_svi_text(said.svi) : "-");

	/*
	 * bgpd hands the VNI to the object of its bridge domain, which checks
	 * it and makes it live or keeps it apart with the reason
	 * (bgp_model_evpn.h); no object: dropped.
	 */
	if (cmd == ZEBRA_VNI_ADD)
		return bgp_model_evpn_vni_add(bgp, &name, &said);
	return bgp_model_evpn_vni_del(bgp, &name);
}

static int bgp_zebra_process_local_macip(ZAPI_CALLBACK_ARGS)
{
	struct stream *s;
	struct zapi_evpn_name name;
	vni_t vni;
	struct bgp *bgp;
	struct ethaddr mac;
	struct ipaddr ip;
	int ipa_len;
	uint8_t flags = 0;
	uint8_t arp_nd = 0;
	uint32_t seqnum = 0;
	int state = 0;
	char buf2[ESI_STR_LEN];
	esi_t esi;

	memset(&ip, 0, sizeof(ip));
	s = zclient->ibuf;
	if (!bgp_zebra_evpn_name_read(s, ZAPI_EVPN_L2, "MACIP", &name))
		return -1;
	vni = name.wire.vni;
	stream_get(&mac.octet, s, ETH_ALEN);
	ipa_len = stream_getl(s);
	if (ipa_len != 0 && ipa_len != IPV4_MAX_BYTELEN
	    && ipa_len != IPV6_MAX_BYTELEN) {
		flog_err(EC_BGP_MACIP_LEN,
			 "%u:Recv MACIP %s with invalid IP addr length %d",
			 vrf_id, (cmd == ZEBRA_MACIP_ADD) ? "Add" : "Del",
			 ipa_len);
		return -1;
	}

	if (ipa_len) {
		ip.ipa_type =
			(ipa_len == IPV4_MAX_BYTELEN) ? IPADDR_V4 : IPADDR_V6;
		stream_get(&ip.ip.addr, s, ipa_len);
	}
	if (cmd == ZEBRA_MACIP_ADD) {
		flags = stream_getc(s);
		seqnum = stream_getl(s);
		stream_get(&esi, s, sizeof(esi_t));
		arp_nd = stream_getc(s); /* ZEBRA_MACIP_ARP_ND_* */
	} else {
		state = stream_getl(s);
		memset(&esi, 0, sizeof(esi_t));
	}

	if (bgp_zebra_evpn_dropped(&name, "MACIP"))
		return 0;

	bgp = bgp_lookup_by_vrf_id(vrf_id);
	if (!bgp)
		return 0;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%u:Recv MACIP %s f 0x%x arp-nd 0x%x MAC %pEA IP %pIA VNI %u seq %u state %d ESI %s",
			   vrf_id, (cmd == ZEBRA_MACIP_ADD) ? "Add" : "Del", flags, arp_nd, &mac,
			   &ip, vni, seqnum, state, esi_to_str(&esi, buf2, sizeof(buf2)));

	if (cmd == ZEBRA_MACIP_ADD) {
		frrtrace(6, frr_bgp, evpn_local_macip_add_zrecv, vni, &mac, &ip,
			 flags, seqnum, &esi);

		/* bgpd's override of the MAC's sequence number outlives zebra's adds */
		if (IS_IPADDR_NONE(&ip) && bgp_local_mac_override_seq(vni, &mac, &seqnum) &&
		    BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("VNI %u MAC %pEA keeps its override, seq %u", vni, &mac, seqnum);

		return bgp_evpn_local_macip_add(bgp, vni, &mac, &ip, flags, arp_nd, seqnum, &esi);
	}

	frrtrace(4, frr_bgp, evpn_local_macip_del_zrecv, vni, &mac, &ip, state);
	return bgp_evpn_local_macip_del(bgp, vni, &mac, &ip, state);
}

static int bgp_zebra_process_local_ip_prefix(ZAPI_CALLBACK_ARGS)
{
	struct stream *s = zclient->ibuf;
	struct zapi_evpn_name name;
	struct prefix p;

	if (!bgp_zebra_evpn_name_read(s, ZAPI_EVPN_L2, "subnet", &name) ||
	    !stream_get2(&p, s, sizeof(p)) || !family2afi(p.family))
		return -1;

	frrtrace(3, frr_bgp, bgp_zebra_process_local_ip_prefix_zrecv, &p, cmd, vrf_id);
	if (bgp_debug_zebra(&p))
		zlog_debug("Recv prefix %pFX %s on vrf %s of vpls %s", &p,
			   (cmd == ZEBRA_IP_PREFIX_ROUTE_ADD) ? "ADD" : "DEL",
			   vrf_id_to_name(vrf_id), name.entry);

	/* the bridge domain has the subnet: the VRF of the header is not asked for */
	bgp_model_evpn_subnet(&name, &p, cmd == ZEBRA_IP_PREFIX_ROUTE_ADD);
	return 0;
}

extern struct zebra_privs_t bgpd_privs;

static int bgp_ifp_create(struct interface *ifp)
{
	struct bgp *bgp;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx Intf add VRF %s IF %s", ifp->vrf->name,
			   ifp->name);

	/* We don't need to check for vrf->bgp link to add this local MAC
	 * to the hash table as the tenant VRF might not have the BGP instance.
	 */
	bgp_mac_add_mac_entry(ifp);
	bgp_ra_interface_reported(ifp);

	bgp = ifp->vrf->info;
	if (!bgp)
		return 0;

	bgp_update_interface_nbrs(bgp, ifp);
	hook_call(bgp_vrf_status_changed, bgp, ifp);

	/* Be careful when changing: this call is also responsible for
	 * processing deferred route leaks when default BGP instance is
	 * created
	 */
	if (bgp_get_default() && if_is_loopback(ifp))
		vpn_leak_vrf_device_changed(bgp);

	return 0;
}

static int bgp_zebra_process_srv6_locator_chunk(ZAPI_CALLBACK_ARGS)
{
	struct stream *s = NULL;
	struct bgp *bgp = bgp_get_default();
	struct listnode *node;
	struct srv6_locator_chunk *c;
	struct srv6_locator_chunk *chunk;

	if (!bgp)
		return 0;

	chunk = srv6_locator_chunk_alloc();

	s = zclient->ibuf;
	zapi_srv6_locator_chunk_decode(s, chunk);

	if (strcmp(bgp->srv6_locator_name, chunk->locator_name) != 0) {
		flog_err(EC_BGP_SRV6_LOCATOR_MISMATCH, "%s: Locator name unmatch %s:%s", __func__,
			 bgp->srv6_locator_name, chunk->locator_name);
		srv6_locator_chunk_free(&chunk);
		return 0;
	}

	for (ALL_LIST_ELEMENTS_RO(bgp->srv6_locator_chunks, node, c)) {
		if (!prefix_cmp(&c->prefix, &chunk->prefix)) {
			srv6_locator_chunk_free(&chunk);
			return 0;
		}
	}

	listnode_add(bgp->srv6_locator_chunks, chunk);
	vpn_leak_postchange_all();
	return 0;
}

/**
 * Internal function to process an SRv6 locator
 *
 * @param locator The locator to be processed
 */
static int bgp_zebra_process_srv6_locator_internal(struct srv6_locator *locator, struct bgp *bgp)
{
	if (!bgp || !bgp_srv6_locator_is_configured(bgp) || !locator)
		return -1;

	/*
	 * Check if the BGP instance is configured to use the received
	 * locator
	 */
	if (strcmp(bgp->srv6_locator_name, locator->name) != 0)
		return 0;

	zlog_info("%s(%d): %s, Received SRv6 locator %s %pFX, loc-block-len=%u, loc-node-len=%u func-len=%u, arg-len=%u",
		  bgp->name_pretty, bgp->vrf_id, __func__, locator->name, &locator->prefix,
		  locator->block_bits_length, locator->node_bits_length,
		  locator->function_bits_length, locator->argument_bits_length);

	/* Store the locator in the BGP instance */
	if (bgp->srv6_locator)
		srv6_locator_free(bgp->srv6_locator);
	bgp->srv6_locator = srv6_locator_alloc(locator->name);
	srv6_locator_copy(bgp->srv6_locator, locator);

	/*
	 * Process VPN-to-VRF and VRF-to-VPN leaks to advertise new locator
	 * and SIDs.
	 */
	vpn_leak_postchange_all();
	bgp_srv6_unicast_ensure_afi_sid(bgp, AFI_IP);
	bgp_srv6_unicast_ensure_afi_sid(bgp, AFI_IP6);

	return 0;
}

static int bgp_zebra_srv6_sid_notify(ZAPI_CALLBACK_ARGS)
{
	afi_t afi = AFI_UNSPEC;
	afi_t dt46_afi;
	struct bgp *bgp;
	struct srv6_locator *locator_bgp;
	struct srv6_sid_ctx ctx;
	struct srv6_policy *unicast;
	struct in6_addr sid_addr;
	enum zapi_srv6_sid_notify note;
	struct bgp *bgp_vrf;
	struct vrf *vrf;
	struct listnode *node, *nnode;
	char buf[256];
	struct prefix_ipv6 tmp_prefix;
	uint32_t sid_func, sid_wide_func = 0;
	bool found = false;
	char loc_name[SRV6_LOCNAME_SIZE];

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (!bgp_srv6_locator_is_configured(bgp))
			continue;

		if (!bgp_srv6_locator_lookup(NULL, bgp))
			continue;

		/* at least one locator configured and available */
		break;
	}

	if (!bgp) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s, ignoring SRv6 SID notify: locator not set", __func__);
		return -1;
	}

	/* Decode the received notification message */
	if (!zapi_srv6_sid_notify_decode(zclient->ibuf, &ctx, &sid_addr, &sid_func, &sid_wide_func,
					 &note, loc_name, sizeof(loc_name))) {
		zlog_err("%s : error in msg decode", __func__);
		return -1;
	}

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: received SRv6 SID notify: ctx %s sid_value %pI6 %s, locator %s",
			   __func__, srv6_sid_ctx2str(buf, sizeof(buf), &ctx), &sid_addr,
			   zapi_srv6_sid_notify2str(note), loc_name);

	/* Get the BGP instance for which the SID has been requested, if any */
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp_vrf)) {
		vrf = vrf_lookup_by_id(bgp_vrf->vrf_id);
		if (!vrf)
			continue;

		if (vrf->vrf_id == ctx.vrf_id) {
			found = true;
			break;
		}
	}

	if (!found) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: ignoring SRv6 SID notify: No VRF suitable for received SID ctx %s sid_value %pI6",
				   __func__,
				   srv6_sid_ctx2str(buf, sizeof(buf), &ctx),
				   &sid_addr);
		return -1;
	}

	locator_bgp = bgp_srv6_locator_lookup(bgp_vrf, bgp_get_default());
	if (!locator_bgp)
		return -1;

	if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6)
		afi = AFI_IP6;
	else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4)
		afi = AFI_IP;

	/* Handle notification */
	switch (note) {
	case ZAPI_SRV6_SID_ALLOCATED:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("SRv6 SID %pI6 %s : ALLOCATED", &sid_addr,
				   srv6_sid_ctx2str(buf, sizeof(buf), &ctx));

		if (!strmatch(locator_bgp->name, loc_name) ||
		    (bgp_vrf->srv6_locator_name[0] != '\0' &&
		     !strmatch(bgp_vrf->srv6_locator_name, loc_name))) {
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug("%s(%d): %s, SRv6 Locator name unmatch %s:%s, releasing SID.",
					   bgp->name_pretty, bgp->vrf_id, __func__,
					   locator_bgp->name, loc_name);
			bgp_zebra_release_srv6_sid(&ctx, loc_name);
			return -1;
		}

		/* Verify that the received SID belongs to the configured locator */
		tmp_prefix.family = AF_INET6;
		tmp_prefix.prefixlen = IPV6_MAX_BITLEN;
		tmp_prefix.prefix = sid_addr;

		if (!prefix_match((struct prefix *)&locator_bgp->prefix,
				  (struct prefix *)&tmp_prefix)) {
			/* locator may have changed - release the SID */
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug("SRv6 SID %pI6 %s : locator prefix mismatch (%s), releasing it.",
					   &sid_addr, srv6_sid_ctx2str(buf, sizeof(buf), &ctx),
					   locator_bgp->name);
			bgp_zebra_release_srv6_sid(&ctx, loc_name);
			return -1;
		}

		/* Get label */
		uint8_t func_len = locator_bgp->function_bits_length;
		mpls_label_t label = MPLS_LABEL_IMPLICIT_NULL;

		if (sid_wide_func && (CHECK_FLAG(locator_bgp->flags, SRV6_LOCATOR_F3216) ||
				      CHECK_FLAG(locator_bgp->flags, SRV6_LOCATOR_F4816))) {
			if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6)
				SET_FLAG(bgp_vrf->vpn_policy[AFI_IP6].flags,
					 BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
			else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4)
				SET_FLAG(bgp_vrf->vpn_policy[AFI_IP].flags,
					 BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
			else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46)
				SET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE);
		} else if (func_len <= BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL)
			label = sid_func
				<< (BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL - func_len);

		/* Un-export VPN to VRF routes */
		if (is_srv6_vpn_enabled(bgp_vrf)) {
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, bgp, bgp_vrf);
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP6, bgp, bgp_vrf);
		}

		/* Store SID, locator, and label */
		bool dt46_changed[AFI_MAX] = {};
		bool dt46_sid_unregistered = false;

		if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6 ||
		    ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4) {
			if (is_srv6_vpn_afi_enabled(bgp_vrf, afi)) {
				srv6_locator_free(bgp_vrf->vpn_policy[afi].tovpn_sid_locator);
				sid_unregister(bgp, bgp_vrf->vpn_policy[afi].tovpn_sid);
				XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->vpn_policy[afi].tovpn_sid);

				bgp_vrf->vpn_policy[afi].tovpn_sid =
					XCALLOC(MTYPE_BGP_SRV6_SID, sizeof(struct in6_addr));
				*bgp_vrf->vpn_policy[afi].tovpn_sid = sid_addr;
				bgp_vrf->vpn_policy[afi].tovpn_sid_locator =
					srv6_locator_alloc(locator_bgp->name);
				srv6_locator_copy(bgp_vrf->vpn_policy[afi].tovpn_sid_locator,
						  locator_bgp);
				bgp_vrf->vpn_policy[afi].tovpn_sid_transpose_label = label;
			} else if (is_srv6_unicast_enabled(bgp_vrf, afi)) {
				srv6_locator_free(bgp_vrf->srv6_unicast[afi].sid_locator);
				sid_unregister(bgp, bgp_vrf->srv6_unicast[afi].sid);
				XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->srv6_unicast[afi].sid);

				bgp_vrf->srv6_unicast[afi].sid = XCALLOC(MTYPE_BGP_SRV6_SID,
									 sizeof(struct in6_addr));
				*bgp_vrf->srv6_unicast[afi].sid = sid_addr;
				bgp_vrf->srv6_unicast[afi].sid_locator =
					srv6_locator_alloc(locator_bgp->name);
				srv6_locator_copy(bgp_vrf->srv6_unicast[afi].sid_locator,
						  locator_bgp);
			}
		} else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46) {
			if (is_srv6_vpn_vrf_enabled(bgp_vrf)) {
				srv6_locator_free(bgp_vrf->tovpn_sid_locator);
				sid_unregister(bgp, bgp_vrf->tovpn_sid);
				XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->tovpn_sid);

				bgp_vrf->tovpn_sid = XCALLOC(MTYPE_BGP_SRV6_SID,
							     sizeof(struct in6_addr));
				*bgp_vrf->tovpn_sid = sid_addr;
				bgp_vrf->tovpn_sid_locator = srv6_locator_alloc(locator_bgp->name);
				srv6_locator_copy(bgp_vrf->tovpn_sid_locator, locator_bgp);
				bgp_vrf->tovpn_sid_transpose_label = label;
			}

			for (dt46_afi = AFI_IP; dt46_afi <= AFI_IP6; dt46_afi++) {
				unicast = &bgp_vrf->srv6_unicast[dt46_afi];
				if (!is_srv6_unicast_dt46_enabled(bgp_vrf, dt46_afi) ||
				    sid_same(unicast->sid, &sid_addr))
					continue;

				/* DT46 uses one SID shared by both AFIs: unregister it once */
				if (!dt46_sid_unregistered) {
					sid_unregister(bgp, unicast->sid);
					dt46_sid_unregistered = true;
				}

				srv6_locator_free(unicast->sid_locator);
				XFREE(MTYPE_BGP_SRV6_SID, unicast->sid);

				unicast->sid = XCALLOC(MTYPE_BGP_SRV6_SID, sizeof(struct in6_addr));
				*unicast->sid = sid_addr;
				unicast->sid_locator = srv6_locator_alloc(locator_bgp->name);
				srv6_locator_copy(unicast->sid_locator, locator_bgp);

				dt46_changed[dt46_afi] = true;
			}
		} else {
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug("Unsupported behavior. Not assigned SRv6 SID: %s %pI6, releasing it.",
					   srv6_sid_ctx2str(buf, sizeof(buf), &ctx), &sid_addr);
			bgp_zebra_release_srv6_sid(&ctx, loc_name);
			return -1;
		}

		/* Register the new SID */
		sid_register(bgp, &sid_addr, locator_bgp->name);

		/* the routes that the VRF exports take the SID, and no other VRF's */
		vpn_leak_source_changed(bgp_vrf);

		/* SRv6 unicast */
		if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46) {
			for (dt46_afi = AFI_IP; dt46_afi <= AFI_IP6; dt46_afi++) {
				unicast = &bgp_vrf->srv6_unicast[dt46_afi];
				if (!is_srv6_unicast_dt46_enabled(bgp_vrf, dt46_afi))
					continue;

				/*
				 * If AFI_IP already installed this shared DT46 SID in zebra,
				 * set AFI_IP6 zebra_sid_last_sent to the same SID so AFI_IP6
				 * does not send a duplicate ROUTE_ADD.
				 */
				if (dt46_afi == AFI_IP6 &&
				    sid_same(unicast->sid, bgp_vrf->srv6_unicast[AFI_IP].sid) &&
				    sid_same(bgp_vrf->srv6_unicast[AFI_IP].zebra_sid_last_sent,
					     bgp_vrf->srv6_unicast[AFI_IP].sid)) {
					XFREE(MTYPE_BGP_SRV6_SID, unicast->zebra_sid_last_sent);
					unicast->zebra_sid_last_sent =
						XCALLOC(MTYPE_BGP_SRV6_SID,
							sizeof(struct in6_addr));
					*unicast->zebra_sid_last_sent = *unicast->sid;
				} else if (!sid_same(unicast->zebra_sid_last_sent, unicast->sid)) {
					/* If the SID has not already been installed in zebra, install it. */
					bgp_srv6_unicast_sid_update(bgp_vrf, dt46_afi);
				}
				/* If the SID has changed, re-advertise routes with the new SID. */
				if (dt46_changed[dt46_afi])
					bgp_srv6_unicast_announce(bgp_vrf, dt46_afi);
			}
		} else if (is_srv6_unicast_enabled(bgp_vrf, afi)) {
			bgp_srv6_unicast_sid_update(bgp_vrf, afi);
			bgp_srv6_unicast_announce(bgp_vrf, afi);
		}

		break;
	case ZAPI_SRV6_SID_RELEASED:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("SRv6 SID %pI6 %s: RELEASED", &sid_addr,
				   srv6_sid_ctx2str(buf, sizeof(buf), &ctx));

		if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6 &&
		    !sid_same(bgp_vrf->vpn_policy[AFI_IP6].tovpn_sid, &sid_addr) &&
		    !sid_same(bgp_vrf->srv6_unicast[AFI_IP6].sid, &sid_addr))
			break;
		else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4 &&
			 !sid_same(bgp_vrf->vpn_policy[AFI_IP].tovpn_sid, &sid_addr) &&
			 !sid_same(bgp_vrf->srv6_unicast[AFI_IP].sid, &sid_addr))
			break;
		else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46 &&
			 !sid_same(bgp_vrf->tovpn_sid, &sid_addr) &&
			 !sid_same(bgp_vrf->srv6_unicast[AFI_IP].sid, &sid_addr) &&
			 !sid_same(bgp_vrf->srv6_unicast[AFI_IP6].sid, &sid_addr))
			break;

		/* Un-export VPN to VRF routes */
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, bgp,
				   bgp_vrf);
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP6, bgp,
				   bgp_vrf);

		/* Remove SID, locator, and label */
		if ((ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6) ||
		    (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4)) {
			if (bgp_vrf->vpn_policy[afi].tovpn_sid_locator) {
				srv6_locator_free(bgp_vrf->vpn_policy[afi].tovpn_sid_locator);
				bgp_vrf->vpn_policy[afi].tovpn_sid_locator = NULL;
			} else if (bgp_vrf->srv6_unicast[afi].sid_locator) {
				srv6_locator_free(bgp_vrf->srv6_unicast[afi].sid_locator);
				bgp_vrf->srv6_unicast[afi].sid_locator = NULL;
			}
			bgp_vrf->vpn_policy[afi].tovpn_sid_transpose_label = 0;

			/* Unregister the SID */
			sid_unregister(bgp, bgp_vrf->vpn_policy[afi].tovpn_sid);
			XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->vpn_policy[afi].tovpn_sid);
			UNSET_FLAG(bgp_vrf->vpn_policy[afi].flags,
				   BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
			sid_unregister(bgp_vrf, bgp_vrf->srv6_unicast[afi].sid);
			XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->srv6_unicast[afi].sid);
		} else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46) {
			if (is_srv6_vpn_vrf_enabled(bgp_vrf)) {
				if (bgp_vrf->tovpn_sid_locator) {
					srv6_locator_free(bgp_vrf->tovpn_sid_locator);
					bgp_vrf->tovpn_sid_locator = NULL;
				}

				bgp_vrf->tovpn_sid_transpose_label = 0;

				/* Unregister the SID */
				sid_unregister(bgp, bgp_vrf->tovpn_sid);
				XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->tovpn_sid);
				UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE);
			}

			if (is_srv6_unicast_dt46_enabled(bgp_vrf, AFI_IP) ||
			    is_srv6_unicast_dt46_enabled(bgp_vrf, AFI_IP6)) {
				/* Shared DT46 local SID: delete in zebra at most once across both AFIs. */
				bool shared_sid_deleted_in_zebra = false;
				struct interface *ifp_dt46 = if_lookup_by_name(DEFAULT_SRV6_IFNAME,
									       VRF_DEFAULT);

				for (dt46_afi = AFI_IP; dt46_afi <= AFI_IP6; dt46_afi++) {
					unicast = &bgp_vrf->srv6_unicast[dt46_afi];
					if (!is_srv6_unicast_dt46_enabled(bgp_vrf, dt46_afi) ||
					    !sid_same(unicast->sid, &sid_addr))
						continue;

					/* Send ROUTE_DELETE if we still have last-sent state. */
					if (!shared_sid_deleted_in_zebra && ifp_dt46 &&
					    unicast->zebra_sid_last_sent) {
						bgp_srv6_unicast_sid_endpoint(bgp_vrf, dt46_afi,
									      ifp_dt46, false);
						shared_sid_deleted_in_zebra = true;
					} else {
						XFREE(MTYPE_BGP_SRV6_SID,
						      unicast->zebra_sid_last_sent);
					}

					/* Remove per-route SRv6 attributes and free SID/locator state. */
					bgp_srv6_unicast_withdraw(bgp_vrf, dt46_afi);
					srv6_locator_free(unicast->sid_locator);
					unicast->sid_locator = NULL;
					XFREE(MTYPE_BGP_SRV6_SID, unicast->sid);
				}

				/* Unregister the SID */
				sid_unregister(bgp_vrf, &sid_addr);
			}
		} else {
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug("Unsupported behavior. Not assigned SRv6 SID: %s %pI6",
					   srv6_sid_ctx2str(buf, sizeof(buf),
							    &ctx),
					   &sid_addr);
			bgp_zebra_release_srv6_sid(&ctx, loc_name);
			return -1;
		}

		/* Export VPN to VRF routes*/
		vpn_leak_postchange_all();
		if (afi != AFI_UNSPEC)
			bgp_srv6_unicast_withdraw(bgp_vrf, afi);
		break;
	case ZAPI_SRV6_SID_FAIL_ALLOC:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("SRv6 SID %pI6 %s: Failed to allocate",
				   &sid_addr,
				   srv6_sid_ctx2str(buf, sizeof(buf), &ctx));

		/* Error will be logged by zebra module */
		break;
	case ZAPI_SRV6_SID_FAIL_RELEASE:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: SRv6 SID %pI6 %s failure to release",
				   __func__, &sid_addr,
				   srv6_sid_ctx2str(buf, sizeof(buf), &ctx));

		/* Error will be logged by zebra module */
		break;
	}

	return 0;
}

static int bgp_zebra_process_srv6_locator_add(ZAPI_CALLBACK_ARGS)
{
	struct srv6_locator loc = {};
	struct bgp *bgp;
	struct listnode *node;

	if (zapi_srv6_locator_decode(zclient->ibuf, &loc) < 0)
		return -1;

	bgp_ls_originate_srv6_locator_prefix(bgp_get_default(), &loc);

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (!bgp_srv6_locator_is_configured(bgp))
			continue;
		bgp_zebra_process_srv6_locator_internal(&loc, bgp);
	}
	return 0;
}

static void bgp_zebra_process_srv6_locator_delete_per_bgp(struct srv6_locator *loc, struct bgp *bgp)
{
	struct listnode *node, *nnode;
	struct srv6_locator_chunk *chunk;
	struct srv6_locator *tovpn_sid_locator;
	struct bgp_srv6_function *func;
	struct bgp *bgp_vrf;
	struct in6_addr *tovpn_sid;
	struct in6_addr *unicast_sid;
	struct prefix_ipv6 tmp_prefix;
	struct srv6_locator *sid_locator;
	afi_t afi;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		if (bgp_vrf->inst_type != BGP_INSTANCE_TYPE_VRF)
			/* TODO: accept SRv6 entries on default VRF */
			continue;

		if (bgp->inst_type == BGP_INSTANCE_TYPE_VRF && bgp_vrf != bgp)
			continue;

		tovpn_sid_locator = bgp_srv6_locator_lookup(bgp_vrf, bgp);
		if (!tovpn_sid_locator)
			continue;

		if (!strmatch(tovpn_sid_locator->name, loc->name))
			continue;

		if (bgp_vrf->vpn_policy[AFI_IP].tovpn_sid_locator)
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, bgp_get_default(),
					   bgp_vrf);

		if (bgp_vrf->vpn_policy[AFI_IP6].tovpn_sid_locator)
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP6, bgp_get_default(),
					   bgp_vrf);

		if (bgp_vrf->tovpn_sid_locator) {
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, bgp_get_default(),
					   bgp_vrf);
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP6, bgp_get_default(),
					   bgp_vrf);
		}
	}

	// refresh chunks
	for (ALL_LIST_ELEMENTS(bgp->srv6_locator_chunks, node, nnode, chunk))
		if (prefix_match((struct prefix *)&loc->prefix, (struct prefix *)&chunk->prefix)) {
			listnode_delete(bgp->srv6_locator_chunks, chunk);
			srv6_locator_chunk_free(&chunk);
		}

	// refresh functions
	for (ALL_LIST_ELEMENTS(bgp->srv6_functions, node, nnode, func)) {
		tmp_prefix.family = AF_INET6;
		tmp_prefix.prefixlen = IPV6_MAX_BITLEN;
		tmp_prefix.prefix = func->sid;
		if (prefix_match((struct prefix *)&loc->prefix, (struct prefix *)&tmp_prefix)) {
			listnode_delete(bgp->srv6_functions, func);
			srv6_function_free(func);
		}
	}

	// refresh tovpn_sid and tovpn_sid_locator
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		if (bgp_vrf->inst_type != BGP_INSTANCE_TYPE_VRF)
			/* TODO: accept SRv6 entries on default VRF */
			continue;

		if (bgp->inst_type == BGP_INSTANCE_TYPE_VRF && bgp != bgp_vrf)
			continue;

		tovpn_sid_locator = bgp_srv6_locator_lookup(bgp_vrf, bgp);
		if (!tovpn_sid_locator)
			continue;

		if (!strmatch(tovpn_sid_locator->name, loc->name))
			continue;

		// refresh vpnv4 tovpn_sid
		tovpn_sid = bgp_vrf->vpn_policy[AFI_IP].tovpn_sid;
		if (tovpn_sid) {
			tmp_prefix.family = AF_INET6;
			tmp_prefix.prefixlen = IPV6_MAX_BITLEN;
			tmp_prefix.prefix = *tovpn_sid;
			if (prefix_match((struct prefix *)&loc->prefix,
					 (struct prefix *)&tmp_prefix)) {
				XFREE(MTYPE_BGP_SRV6_SID,
				      bgp_vrf->vpn_policy[AFI_IP].tovpn_sid);
				UNSET_FLAG(bgp_vrf->vpn_policy[AFI_IP].flags,
					   BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
				/* refresh vpnv4 tovpn_sid_locator */
				srv6_locator_free(bgp_vrf->vpn_policy[AFI_IP].tovpn_sid_locator);
				bgp_vrf->vpn_policy[AFI_IP].tovpn_sid_locator = NULL;
			}
		}

		// refresh vpnv6 tovpn_sid
		tovpn_sid = bgp_vrf->vpn_policy[AFI_IP6].tovpn_sid;
		if (tovpn_sid) {
			tmp_prefix.family = AF_INET6;
			tmp_prefix.prefixlen = IPV6_MAX_BITLEN;
			tmp_prefix.prefix = *tovpn_sid;
			if (prefix_match((struct prefix *)&loc->prefix,
					 (struct prefix *)&tmp_prefix)) {
				XFREE(MTYPE_BGP_SRV6_SID,
				      bgp_vrf->vpn_policy[AFI_IP6].tovpn_sid);
				UNSET_FLAG(bgp_vrf->vpn_policy[AFI_IP6].flags,
					   BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
				/* refresh vpnv6 tovpn_sid_locator */
				srv6_locator_free(bgp_vrf->vpn_policy[AFI_IP6].tovpn_sid_locator);
				bgp_vrf->vpn_policy[AFI_IP6].tovpn_sid_locator = NULL;
			}
		}

		/* refresh per-vrf tovpn_sid */
		tovpn_sid = bgp_vrf->tovpn_sid;
		if (tovpn_sid) {
			tmp_prefix.family = AF_INET6;
			tmp_prefix.prefixlen = IPV6_MAX_BITLEN;
			tmp_prefix.prefix = *tovpn_sid;
			if (prefix_match((struct prefix *)&loc->prefix,
					 (struct prefix *)&tmp_prefix)) {
				XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->tovpn_sid);
				UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE);
				/* refresh per-vrf tovpn_sid_locator */
				srv6_locator_free(bgp_vrf->tovpn_sid_locator);
				bgp_vrf->tovpn_sid_locator = NULL;
			}
		}
	}

	/* Clear SRv6 unicast SIDs */
	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		unicast_sid = bgp->srv6_unicast[afi].sid;
		sid_locator = bgp->srv6_unicast[afi].sid_locator;
		if (!unicast_sid || !sid_locator)
			continue;
		if (!strmatch(sid_locator->name, loc->name))
			continue;
		tmp_prefix.family = AF_INET6;
		tmp_prefix.prefixlen = IPV6_MAX_BITLEN;
		tmp_prefix.prefix = *unicast_sid;
		if (!prefix_match((struct prefix *)&loc->prefix, (struct prefix *)&tmp_prefix))
			continue;
		bgp_srv6_unicast_withdraw(bgp, afi);
		bgp_srv6_unicast_sid_withdraw(bgp, afi);
		srv6_locator_free(bgp->srv6_unicast[afi].sid_locator);
		bgp->srv6_unicast[afi].sid_locator = NULL;
		sid_unregister(bgp, bgp->srv6_unicast[afi].sid);
		XFREE(MTYPE_BGP_SRV6_SID, bgp->srv6_unicast[afi].sid);
	}

	// clear SRv6 locator
	if (bgp->srv6_locator) {
		srv6_locator_free(bgp->srv6_locator);
		bgp->srv6_locator = NULL;
	}


	vpn_leak_postchange_all();
}

static int bgp_zebra_process_srv6_locator_delete(ZAPI_CALLBACK_ARGS)
{
	struct srv6_locator loc = {};
	struct bgp *bgp;
	struct listnode *node;

	if (zapi_srv6_locator_decode(zclient->ibuf, &loc) < 0)
		return -1;

	bgp_ls_withdraw_srv6_locator_prefix(bgp_get_default(), &loc);

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (!bgp->srv6_locator)
			continue;
		if (!strmatch(bgp->srv6_locator->name, loc.name))
			return 0;
		bgp_zebra_process_srv6_locator_delete_per_bgp(&loc, bgp);
	}

	return 0;
}

/* Handle producer registration notifications for BGP-LS link-state sync */
static int bgp_zebra_opaque_notif_handler(ZAPI_CALLBACK_ARGS)
{
	struct zapi_opaque_notif_info info;
	struct bgp *bgp = bgp_get_default();

	if (zclient_opaque_notif_decode(zclient->ibuf, &info) != 0) {
		zlog_err("%s: Failed to decode opaque notification", __func__);
		return -1;
	}

	if (info.msg_type != LINK_STATE_SYNC || !info.reg)
		return 0;

	if (!bgp_ls_is_registered(bgp))
		return 0;

	if (BGP_DEBUG(zebra, ZEBRA) || BGP_DEBUG(linkstate, LINKSTATE))
		zlog_debug("BGP-LS: Link State producer registered, requesting initial sync");

	bgp_ls_request_sync(bgp);
	return 0;
}

/* Handle ZEBRA_OPAQUE_MESSAGE for BGP-LS link-state updates */
static int bgp_zebra_opaque_msg_handler(ZAPI_CALLBACK_ARGS)
{
	int ret = 0;
	struct stream *s;
	struct zapi_opaque_msg info;

	s = zclient->ibuf;
	if (zclient_opaque_decode(s, &info) != 0) {
		zlog_err("%s: Failed to decode opaque message", __func__);
		return -1;
	}

	switch (info.type) {
	case LINK_STATE_SYNC:
	case LINK_STATE_UPDATE:
		ret = bgp_ls_process_linkstate_message(s, info.type);
		break;

	default:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Ignoring unknown opaque message type %d", __func__,
				   info.type);
		break;
	}

	return ret;
}

static int bgp_zebra_evpn_startup_delay(ZAPI_CALLBACK_ARGS)
{
	uint32_t seconds;

	if (!zapi_evpn_startup_delay_decode(zclient->ibuf, &seconds)) {
		zlog_warn("EVPN_STARTUP_DELAY from zebra cannot be read");
		return -1;
	}
	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("Rx startup delay: %u s", seconds);
	bgp_evpn_first_routes_delay(seconds);
	return 0;
}

static zclient_handler *const bgp_handlers[] = {
	[ZEBRA_ROUTER_ID_UPDATE] = bgp_router_id_update,
	[ZEBRA_INTERFACE_ADDRESS_ADD] = bgp_interface_address_add,
	[ZEBRA_INTERFACE_ADDRESS_DELETE] = bgp_interface_address_delete,
	[ZEBRA_INTERFACE_NBR_ADDRESS_ADD] = bgp_interface_nbr_address_add,
	[ZEBRA_INTERFACE_NBR_ADDRESS_DELETE] = bgp_interface_nbr_address_delete,
	[ZEBRA_REDISTRIBUTE_ROUTE_ADD] = zebra_read_route,
	[ZEBRA_REDISTRIBUTE_ROUTE_DEL] = zebra_read_route,
	[ZEBRA_FEC_UPDATE] = bgp_read_fec_update,
	[ZEBRA_LOCAL_ES_ADD] = bgp_zebra_process_local_es_add,
	[ZEBRA_LOCAL_ES_DEL] = bgp_zebra_process_local_es_del,
	[ZEBRA_VNI_ADD] = bgp_zebra_process_local_vni,
	[ZEBRA_LOCAL_ES_EVI_ADD] = bgp_zebra_process_local_es_evi,
	[ZEBRA_LOCAL_ES_EVI_DEL] = bgp_zebra_process_local_es_evi,
	[ZEBRA_EVPN_ES_CLOSED] = bgp_zebra_process_es_closed,
	[ZEBRA_GR_KEPT] = bgp_gr_kept_message,
	[ZEBRA_EVPN_STARTUP_DELAY] = bgp_zebra_evpn_startup_delay,
	[ZEBRA_VRF_INVENTORY_DONE] = bgp_gr_kept_inventory_over,
	[ZEBRA_VNI_DEL] = bgp_zebra_process_local_vni,
	[ZEBRA_MACIP_ADD] = bgp_zebra_process_local_macip,
	[ZEBRA_MACIP_DEL] = bgp_zebra_process_local_macip,
	[ZEBRA_L3VNI_ADD] = bgp_zebra_process_local_l3vni,
	[ZEBRA_L3VNI_DEL] = bgp_zebra_process_local_l3vni,
	[ZEBRA_IP_PREFIX_ROUTE_ADD] = bgp_zebra_process_local_ip_prefix,
	[ZEBRA_IP_PREFIX_ROUTE_DEL] = bgp_zebra_process_local_ip_prefix,
	[ZEBRA_RULE_NOTIFY_OWNER] = rule_notify_owner,
	[ZEBRA_IPSET_NOTIFY_OWNER] = ipset_notify_owner,
	[ZEBRA_IPSET_ENTRY_NOTIFY_OWNER] = ipset_entry_notify_owner,
	[ZEBRA_IPTABLE_NOTIFY_OWNER] = iptable_notify_owner,
	[ZEBRA_ROUTE_NOTIFY_OWNER] = bgp_zebra_route_notify_owner,
	[ZEBRA_SRV6_LOCATOR_ADD] = bgp_zebra_process_srv6_locator_add,
	[ZEBRA_SRV6_LOCATOR_DELETE] = bgp_zebra_process_srv6_locator_delete,
	[ZEBRA_SRV6_MANAGER_GET_LOCATOR_CHUNK] = bgp_zebra_process_srv6_locator_chunk,
	[ZEBRA_SRV6_SID_NOTIFY] = bgp_zebra_srv6_sid_notify,
	[ZEBRA_EVPN_REPLAY_DONE] = bgp_zebra_process_evpn_replay_done,
	[ZEBRA_EVPN_REPLAY_SYNC] = bgp_zebra_process_evpn_replay_sync,
	[ZEBRA_EVPN_IRB_HOLD] = bgp_zebra_process_evpn_irb_hold,
	[ZEBRA_OPAQUE_NOTIFY] = bgp_zebra_opaque_notif_handler,
	[ZEBRA_OPAQUE_MESSAGE] = bgp_zebra_opaque_msg_handler,
	[ZEBRA_REDISTRIBUTE_SNAPSHOT_DONE] = bgp_zebra_redistribute_snapshot_done,
};

static int bgp_if_new_hook(struct interface *ifp)
{
	struct bgp_interface *iifp;

	if (ifp->info)
		return 0;
	iifp = XCALLOC(MTYPE_BGP_IF_INFO, sizeof(struct bgp_interface));
	/* the flags the model keeps for the name */
	iifp->flags = bgp_interface_name_flags(ifp->name);
	ifp->info = iifp;

	return 0;
}

static int bgp_if_delete_hook(struct interface *ifp)
{
	XFREE(MTYPE_BGP_IF_INFO, ifp->info);
	return 0;
}

void bgp_if_init(void)
{
	/* Initialize Zebra interface data structure. */
	hook_register_prio(if_add, 0, bgp_if_new_hook);
	hook_register_prio(if_del, 0, bgp_if_delete_hook);
}

static bool bgp_zebra_label_manager_ready(void)
{
	return bgp_zclient_sync && bgp_zclient_sync->sock >= 0;
}

#ifdef DEV_BUILD
/*
 * A test hook, in a development build: one of bgpd's two sessions to zebra
 * ends, its socket shut down as a peer that went leaves it. The two share
 * fate: zebra closes the other one, bgpd drops both and connects both
 * again.
 */
DEFUN_HIDDEN (test_bgp_zebra_session_end,
	      test_bgp_zebra_session_end_cmd,
	      "test bgp zebra session-end <ordinary|label-manager>",
	      "Test\n"
	      BGP_STR
	      "Zebra\n"
	      "End one session to zebra\n"
	      "The ordinary session\n"
	      "The synchronous label manager session\n")
{
	struct zclient *zc = strmatch(argv[4]->text, "ordinary") ? bgp_zclient : bgp_zclient_sync;

	if (!zc || zc->sock < 0) {
		vty_out(vty, "%% The session is not connected\n");
		return CMD_WARNING;
	}
	shutdown(zc->sock, SHUT_RDWR);
	return CMD_SUCCESS;
}
#endif /* DEV_BUILD */

static void bgp_zebra_capabilities(struct zclient_capabilities *cap)
{
	bm->v6_with_v4_nexthops = cap->v6_with_v4_nexthop;
	bgp_nhg_window_told(cap->nhg_window);
}

void bgp_zebra_init(struct event_loop *master)
{
	zclient_num_connects = 0;

	/* the replay request as a test hook */
	bgp_model_evpn_vty_init();
#ifdef DEV_BUILD
	/* the end of one session to zebra as a test hook */
	install_element(ENABLE_NODE, &test_bgp_zebra_session_end_cmd);
#endif

	hook_register_prio(if_real, 0, bgp_ifp_create);
	hook_register_prio(if_up, 0, bgp_ifp_up);
	hook_register_prio(if_down, 0, bgp_ifp_down);
	hook_register_prio(if_unreal, 0, bgp_ifp_destroy);

	bgp_gr_kept_start();

	/* Set default values. */
	bgp_zclient = zclient_new(master, &zclient_options_vrf_state, bgp_handlers,
				  array_size(bgp_handlers));
	zclient_init(bgp_zclient, ZEBRA_ROUTE_BGP, 0, &bgpd_privs);
	bgp_zclient->zebra_buffer_write_ready = bgp_zebra_buffer_write_ready;
	bgp_zclient->zebra_connected = bgp_zebra_connected;
	bgp_zclient->zebra_disconnected = bgp_zebra_disconnected;
	bgp_zclient->zebra_capabilities = bgp_zebra_capabilities;
	bgp_zclient->nexthop_update = bgp_nexthop_update;

	/* Initialize special zclient for synchronous message exchanges. */
	bgp_zclient_sync = zclient_new(master, &zclient_options_sync, NULL, 0);
	bgp_zclient_sync->sock = -1;
	bgp_zclient_sync->redist_default = ZEBRA_ROUTE_BGP;
	bgp_zclient_sync->session_id = 1;
	bgp_zclient_sync->privs = &bgpd_privs;

	/*
	 * One fate for both: the label manager session connects first, a
	 * failure of either drops both (bgp_zebra_disconnected()) and both
	 * connect again (bgp_zebra_connected())
	 */
	zclient_share_fate(bgp_zclient, bgp_zclient_sync);
}

/*
 * bgpd ends: the sessions are closed in front of all that is taken down. zebra
 * cleans up in one event, as after a crash, and keeps what a graceful restart
 * keeps. So it never has a part of what bgpd told, and no owner of a state has to
 * know in which order to take it back, or that it must not.
 */
void bgp_zebra_sessions_end(void)
{
	struct listnode *node;
	struct bgp *bgp;

	if (!bgp_zclient)
		return;
	zclient_stop(bgp_zclient);
	/* nothing is registered any more: nobody tries to take a registration back */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		bgp_nht_registrations_lost(bgp);
		bgp_nht_assoc_conn(bgp, BGP_ZA_CONN_DOWN);
		bgp_ls_registration_lost(bgp);
	}
}

void bgp_zebra_destroy(void)
{
	bgp_gr_kept_finish();
	if (bgp_zclient == NULL)
		return;
	zclient_stop(bgp_zclient);
	zclient_free(bgp_zclient);
	bgp_zclient = NULL;

	if (bgp_zclient_sync == NULL)
		return;
	zclient_stop(bgp_zclient_sync);
	zclient_free(bgp_zclient_sync);
	bgp_zclient_sync = NULL;
}

int bgp_zebra_num_connects(void)
{
	return zclient_num_connects;
}

void bgp_send_pbr_rule_action(struct bgp_pbr_action *pbra,
			      struct bgp_pbr_rule *pbr,
			      bool install)
{
	struct stream *s;

	if (pbra->install_in_progress && !pbr)
		return;
	if (pbr && pbr->install_in_progress)
		return;
	if (BGP_DEBUG(zebra, ZEBRA)) {
		if (pbr)
			zlog_debug("%s: table %d (ip rule) %d", __func__,
				   pbra->table_id, install);
		else
			zlog_debug("%s: table %d fwmark %d %d", __func__,
				   pbra->table_id, pbra->fwmark, install);
	}
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s,
			      install ? ZEBRA_RULE_ADD : ZEBRA_RULE_DELETE,
			      VRF_DEFAULT);

	bgp_encode_pbr_rule_action(s, pbra, pbr);

	if ((zclient_send_message(bgp_zclient) != ZCLIENT_SEND_FAILURE)
	    && install) {
		if (!pbr)
			pbra->install_in_progress = true;
		else
			pbr->install_in_progress = true;
	}
}

void bgp_send_pbr_ipset_match(struct bgp_pbr_match *pbrim, bool install)
{
	struct stream *s;

	if (pbrim->install_in_progress)
		return;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: name %s type %d %d, ID %u", __func__,
			   pbrim->ipset_name, pbrim->type, install,
			   pbrim->unique);
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s,
			      install ? ZEBRA_IPSET_CREATE :
			      ZEBRA_IPSET_DESTROY,
			      VRF_DEFAULT);

	stream_putl(s, 1); /* send one pbr action */

	bgp_encode_pbr_ipset_match(s, pbrim);

	stream_putw_at(s, 0, stream_get_endp(s));
	if ((zclient_send_message(bgp_zclient) != ZCLIENT_SEND_FAILURE) && install)
		pbrim->install_in_progress = true;
}

void bgp_send_pbr_ipset_entry_match(struct bgp_pbr_match_entry *pbrime,
				    bool install)
{
	struct stream *s;

	if (pbrime->install_in_progress)
		return;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: name %s %d %d, ID %u", __func__,
			   pbrime->backpointer->ipset_name, pbrime->unique,
			   install, pbrime->unique);
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s,
			      install ? ZEBRA_IPSET_ENTRY_ADD :
			      ZEBRA_IPSET_ENTRY_DELETE,
			      VRF_DEFAULT);

	stream_putl(s, 1); /* send one pbr action */

	bgp_encode_pbr_ipset_entry_match(s, pbrime);

	stream_putw_at(s, 0, stream_get_endp(s));
	if ((zclient_send_message(bgp_zclient) != ZCLIENT_SEND_FAILURE) && install)
		pbrime->install_in_progress = true;
}

static void bgp_encode_pbr_interface_list(struct bgp *bgp, struct stream *s,
					  uint8_t family)
{
	struct bgp_pbr_config *bgp_pbr_cfg = bgp->bgp_pbr_cfg;
	struct bgp_pbr_interface_head *head;
	struct bgp_pbr_interface *pbr_if;
	struct interface *ifp;

	if (!bgp_pbr_cfg)
		return;
	if (family == AF_INET)
		head = &(bgp_pbr_cfg->ifaces_by_name_ipv4);
	else
		head = &(bgp_pbr_cfg->ifaces_by_name_ipv6);
	RB_FOREACH (pbr_if, bgp_pbr_interface_head, head) {
		ifp = if_lookup_by_name(pbr_if->name, bgp->vrf_id);
		if (ifp)
			stream_putl(s, ifp->ifindex);
	}
}

static int bgp_pbr_get_ifnumber(struct bgp *bgp, uint8_t family)
{
	struct bgp_pbr_config *bgp_pbr_cfg = bgp->bgp_pbr_cfg;
	struct bgp_pbr_interface_head *head;
	struct bgp_pbr_interface *pbr_if;
	int cnt = 0;

	if (!bgp_pbr_cfg)
		return 0;
	if (family == AF_INET)
		head = &(bgp_pbr_cfg->ifaces_by_name_ipv4);
	else
		head = &(bgp_pbr_cfg->ifaces_by_name_ipv6);
	RB_FOREACH (pbr_if, bgp_pbr_interface_head, head) {
		if (if_lookup_by_name(pbr_if->name, bgp->vrf_id))
			cnt++;
	}
	return cnt;
}

void bgp_send_pbr_iptable(struct bgp_pbr_action *pba,
			  struct bgp_pbr_match *pbm,
			  bool install)
{
	struct stream *s;
	int ret = 0;
	int nb_interface;

	if (pbm->install_iptable_in_progress)
		return;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: name %s type %d mark %d %d, ID %u", __func__,
			   pbm->ipset_name, pbm->type, pba->fwmark, install,
			   pbm->unique2);
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s,
			      install ? ZEBRA_IPTABLE_ADD :
			      ZEBRA_IPTABLE_DELETE,
			      VRF_DEFAULT);

	bgp_encode_pbr_iptable_match(s, pba, pbm);
	nb_interface = bgp_pbr_get_ifnumber(pba->bgp, pbm->family);
	stream_putl(s, nb_interface);
	if (nb_interface)
		bgp_encode_pbr_interface_list(pba->bgp, s, pbm->family);
	stream_putw_at(s, 0, stream_get_endp(s));
	ret = zclient_send_message(bgp_zclient);
	if (install) {
		if (ret != ZCLIENT_SEND_FAILURE)
			pba->refcnt++;
		else
			pbm->install_iptable_in_progress = true;
	}
}

/* inject in table <table_id> a default route to:
 * - if nexthop IP is present : to this nexthop
 * - if vrf is different from local : to the matching VRF
 */
void bgp_zebra_announce_default(struct bgp *bgp, struct nexthop *nh,
				afi_t afi, uint32_t table_id, bool announce)
{
	struct zapi_nexthop *api_nh;
	struct zapi_route api;
	struct prefix p;

	if (!nh || (nh->type != NEXTHOP_TYPE_IPV4
		    && nh->type != NEXTHOP_TYPE_IPV6)
	    || nh->vrf_id == VRF_UNKNOWN)
		return;

	/* in vrf-lite, no default route has to be announced
	 * the table id of vrf is directly used to divert traffic
	 */
	if (bgp->vrf_id != nh->vrf_id)
		return;

	memset(&p, 0, sizeof(p));
	if (afi != AFI_IP && afi != AFI_IP6)
		return;
	p.family = afi2family(afi);
	zapi_route_init(&api);
	api.vrf_id = bgp->vrf_id;
	api.type = ZEBRA_ROUTE_BGP;
	api.safi = SAFI_UNICAST;
	api.prefix = p;
	api.tableid = table_id;
	api.nexthop_num = 1;
	SET_FLAG(api.message, ZAPI_MESSAGE_TABLEID);
	SET_FLAG(api.message, ZAPI_MESSAGE_NEXTHOP);
	api_nh = &api.nexthops[0];

	zapi_nexthop_init(api_nh);

	api.distance = ZEBRA_EBGP_DISTANCE_DEFAULT;
	SET_FLAG(api.message, ZAPI_MESSAGE_DISTANCE);

	api_nh->vrf_id = nh->vrf_id;

	if (BGP_DEBUG(zebra, ZEBRA)) {
		struct vrf *vrf;

		vrf = vrf_lookup_by_id(nh->vrf_id);
		zlog_debug("%s: %s default route to %pNHvv(%s) table %d",
			   bgp->name_pretty, announce ? "adding" : "withdrawing",
			   nh, VRF_LOGNAME(vrf), table_id);
	}

	/* redirect IP */
	if (afi == AFI_IP && nh->gate.ipv4.s_addr != INADDR_ANY) {
		api_nh->gate.ipv4 = nh->gate.ipv4;
		api_nh->type = NEXTHOP_TYPE_IPV4;
	} else if (afi == AFI_IP6 && memcmp(&nh->gate.ipv6, &in6addr_any,
					    sizeof(struct in6_addr))) {
		memcpy(&api_nh->gate.ipv6, &nh->gate.ipv6,
		       sizeof(struct in6_addr));
		api_nh->type = NEXTHOP_TYPE_IPV6;
	} else if (nh->vrf_id != bgp->vrf_id) {
		struct vrf *vrf;
		struct interface *ifp;

		vrf = vrf_lookup_by_id(nh->vrf_id);
		if (!vrf)
			return;
		/* create default route with interface <VRF>
		 * with nexthop-vrf <VRF>
		 */
		ifp = if_lookup_by_name_vrf(vrf->name, vrf);
		if (!ifp)
			return;
		api_nh->type = NEXTHOP_TYPE_IFINDEX;
		api_nh->ifindex = ifp->ifindex;
	}

	zclient_route_send(announce ? ZEBRA_ROUTE_ADD : ZEBRA_ROUTE_DELETE,
			   bgp_zclient, &api);
}

/*
 * Whether zebra keeps a graceful restart record of the instance: zebra
 * keeps one per VRF for the routes bgpd installed there. A view installs
 * none, and its VRF ID is the default VRF's: a message of a view would
 * change the record of the base instance. The messages of
 * ZEBRA_CLIENT_CAPABILITIES are not sent for a view, and that is no
 * failure.
 */
static bool bgp_zebra_gr_record_of(const struct bgp *bgp)
{
	return bgp->inst_type != BGP_INSTANCE_TYPE_VIEW;
}

/* Whether there is a connection that zebra can be told something over. */
bool bgp_zebra_gr_connected(void)
{
	return bgp_zclient && bgp_zclient->sock >= 0 && !event_is_scheduled(bgp_zclient->t_connect);
}

bool bgp_zebra_is_unread(void)
{
	struct pollfd fd = { .events = POLLIN };

	/* the end of bgpd waits for nothing, and nor does what nobody reads */
	if (bm->terminating || !bgp_zclient || bgp_zclient->sock < 0 ||
	    !event_is_scheduled(bgp_zclient->t_read))
		return false;
	fd.fd = bgp_zclient->sock;
	return poll(&fd, 1, 0) > 0 && CHECK_FLAG(fd.revents, POLLIN);
}

/*
 * Whether zebra can be told something of the graceful restart of bgp: there is
 * a connection, and bgp has a VRF there. It is told as soon as both are.
 */
bool bgp_zebra_gr_can_tell(const struct bgp *bgp)
{
	return bgp_zebra_gr_record_of(bgp) && bgp->vrf_id != VRF_UNKNOWN &&
	       bgp_zebra_gr_connected();
}

/*
 * Ask zebra for a record of the graceful restart of bgp, or to drop the one it
 * has. The relation begins or ends with it. Without a connection or a VRF
 * nothing is sent and nothing failed.
 */
int bgp_zebra_send_capabilities(struct bgp *bgp, bool disable)
{
	struct zapi_cap api = {
		.cap = disable ? ZEBRA_CLIENT_GR_DISABLE : ZEBRA_CLIENT_GR_CAPABILITIES,
		.stale_removal_time = disable ? 0 : bgp->rib_stale_time,
		.vrf_id = bgp->vrf_id,
	};

	if (!bgp_zebra_gr_can_tell(bgp)) {
		if (BGP_DEBUG(zebra, ZEBRA) || BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%s: %s has no zebra to tell", __func__, bgp->name_pretty);
		return BGP_GR_SUCCESS;
	}

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s(%d): Sending GR capability %s to zebra", bgp->name_pretty,
			   bgp->vrf_id, disable ? "disabled" : "enabled");

	if (zclient_capabilities_send(ZEBRA_CLIENT_CAPABILITIES, bgp_zclient, &api) ==
	    ZCLIENT_SEND_FAILURE) {
		zlog_err("%s(%d): Error sending GR capability to zebra", bgp->name_pretty,
			 bgp->vrf_id);
		return BGP_GR_FAILURE;
	}

	if (BGP_DEBUG(zebra, ZEBRA) || BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%s: %s send capability success", __func__, bgp->name_pretty);
	frrtrace(3, frr_bgp, gr_send_capabilities, bgp->name_pretty, bgp->vrf_id, disable);

	if (disable)
		bgp_gr_relation_ends(bgp);
	else
		bgp_gr_relation_begins(bgp);

	return BGP_GR_SUCCESS;
}

/*
 * Tell zebra to end a record it has of vrf, in which no instance has one. A
 * failure is one of the connection: the next one hears it.
 */
void bgp_zebra_gr_keeps_nothing(const struct vrf *vrf)
{
	struct zapi_cap api = { .cap = ZEBRA_CLIENT_GR_DISABLE, .vrf_id = vrf->vrf_id };

	if (BGP_DEBUG(zebra, ZEBRA) || BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("VRF %s(%u): zebra has nothing to keep", vrf->name, vrf->vrf_id);

	if (zclient_capabilities_send(ZEBRA_CLIENT_CAPABILITIES, bgp_zclient, &api) ==
	    ZCLIENT_SEND_FAILURE)
		zlog_err("VRF %s(%u): Error sending GR capability to zebra", vrf->name,
			 vrf->vrf_id);
}

/*
 * Tell zebra that a table waits, or that it is complete. Whether zebra is to
 * hear it at all is asked before (bgp_gr_words.c). A failure is one of the
 * connection: the next one hears it.
 */
enum zclient_send_status bgp_zebra_update(struct bgp *bgp, afi_t afi, safi_t safi,
					  enum zserv_client_capabilities type)
{
	enum zclient_send_status status;
	struct zapi_cap api = {
		.cap = type,
		.afi = afi,
		.safi = safi,
		.vrf_id = bgp->vrf_id,
	};

	if (!bgp_zebra_gr_can_tell(bgp))
		return ZCLIENT_SEND_FAILURE;

	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%s: %s afi: %u safi: %u Command %s", __func__, bgp->name_pretty, afi,
			   safi, zserv_gr_client_cap_string(type));

	status = zclient_capabilities_send(ZEBRA_CLIENT_CAPABILITIES, bgp_zclient, &api);
	if (status == ZCLIENT_SEND_FAILURE) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: %s error sending capability", __func__, bgp->name_pretty);
		return status;
	}

	frrtrace(4, frr_bgp, gr_zebra_update, bgp->name_pretty, afi, safi,
		 zserv_gr_client_cap_string(type));

	return status;
}

/* Send RIB stale timer update */
int bgp_zebra_stale_timer_update(struct bgp *bgp)
{
	struct zapi_cap api;

	if (!bgp_zebra_gr_record_of(bgp))
		return BGP_GR_SUCCESS;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: %s Timer Update to %u", __func__,
			   bgp->name_pretty, bgp->rib_stale_time);

	if (bgp_zclient == NULL) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("zclient invalid");
		return BGP_GR_FAILURE;
	}

	/* Check if the client is connected */
	if ((bgp_zclient->sock < 0) || event_is_scheduled(bgp_zclient->t_connect)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: %s client not connected", __func__,
				   bgp->name_pretty);
		return BGP_GR_FAILURE;
	}

	memset(&api, 0, sizeof(api));
	api.cap = ZEBRA_CLIENT_RIB_STALE_TIME;
	api.stale_removal_time = bgp->rib_stale_time;
	api.vrf_id = bgp->vrf_id;
	if (zclient_capabilities_send(ZEBRA_CLIENT_CAPABILITIES, bgp_zclient, &api)
	    == ZCLIENT_SEND_FAILURE) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: %s error sending capability", __func__,
				   bgp->name_pretty);
		return BGP_GR_FAILURE;
	}

	return BGP_GR_SUCCESS;
}

int bgp_zebra_srv6_manager_get_locator_chunk(const char *name)
{
	return srv6_manager_get_locator_chunk(bgp_zclient, name);
}

int bgp_zebra_srv6_manager_release_locator_chunk(const char *name)
{
	return srv6_manager_release_locator_chunk(bgp_zclient, name);
}

/**
 * Ask the SRv6 Manager (zebra) about a specific locator
 *
 * @param name Locator name
 * @return 0 on success, -1 otherwise
 */
int bgp_zebra_srv6_manager_get_locator(const char *name)
{
	/*
	 * Send the Get Locator request to the SRv6 Manager and return the
	 * result
	 */
	return srv6_manager_get_locator(bgp_zclient, name);
}

/**
 * Ask the SRv6 Manager (zebra) to allocate a SID.
 *
 * Optionally, it is possible to provide an IPv6 address (sid_value parameter).
 *
 * When sid_value is provided, the SRv6 Manager allocates the requested SID
 * address, if the request can be satisfied (explicit allocation).
 *
 * When sid_value is not provided, the SRv6 Manager allocates any available SID
 * from the provided locator (dynamic allocation).
 *
 * @param ctx Context to be associated with the request SID
 * @param sid_value IPv6 address to be associated with the requested SID (optional)
 * @param locator_name Name of the locator from which the SID must be allocated
 * @param sid_func SID Function allocated by the SRv6 Manager.
 */
bool bgp_zebra_request_srv6_sid(const struct srv6_sid_ctx *ctx,
				struct in6_addr *sid_value,
				const char *locator_name, uint32_t *sid_func)
{
	int ret;

	if (!ctx || !locator_name)
		return false;

	/*
	 * Send the Get SRv6 SID request to the SRv6 Manager and check the
	 * result
	 */
	ret = srv6_manager_get_sid(bgp_zclient, ctx, sid_value, locator_name, sid_func, false);
	if (ret < 0) {
		zlog_warn("%s: error getting SRv6 SID!", __func__);
		return false;
	}

	return true;
}

/**
 * Ask the SRv6 Manager (zebra) to release a previously allocated SID.
 *
 * This function is used to tell the SRv6 Manager that BGP no longer intends
 * to use the SID.
 *
 * @param ctx Context to be associated with the SID to be released
 * @param locator_name Parent locator of the SID
 */
void bgp_zebra_release_srv6_sid(const struct srv6_sid_ctx *ctx, const char *locator_name)
{
	int ret;

	if (!ctx || !locator_name)
		return;

	/*
	 * Send the Release SRv6 SID request to the SRv6 Manager and check the
	 * result
	 */
	ret = srv6_manager_release_sid(bgp_zclient, ctx, locator_name, false);
	if (ret < 0) {
		zlog_warn("%s: error releasing SRv6 SID!", __func__);
		return;
	}
}

/*
 * True when the message went out (or is buffered): only then may the caller
 * record what zebra holds. A failure is no session to zebra, which drops
 * the labels of a client that goes.
 */
bool bgp_zebra_send_nexthop_label(int cmd, mpls_label_t label, ifindex_t ifindex, vrf_id_t vrf_id,
				  enum lsp_types_t ltype, struct prefix *p, uint8_t num_labels,
				  mpls_label_t out_labels[])
{
	struct zapi_labels zl = {};
	struct zapi_nexthop *znh;
	int i = 0;

	zl.type = ltype;
	zl.local_label = label;
	zl.nexthop_num = 1;
	znh = &zl.nexthops[0];
	if (p->family == AF_INET)
		IPV4_ADDR_COPY(&znh->gate.ipv4, &p->u.prefix4);
	else
		IPV6_ADDR_COPY(&znh->gate.ipv6, &p->u.prefix6);
	if (ifindex == IFINDEX_INTERNAL)
		znh->type = (p->family == AF_INET) ? NEXTHOP_TYPE_IPV4
						   : NEXTHOP_TYPE_IPV6;
	else
		znh->type = (p->family == AF_INET) ? NEXTHOP_TYPE_IPV4_IFINDEX
						   : NEXTHOP_TYPE_IPV6_IFINDEX;
	znh->ifindex = ifindex;
	znh->vrf_id = vrf_id;
	if (num_labels == 0)
		znh->label_num = 0;
	else {
		if (num_labels > MPLS_MAX_LABELS)
			znh->label_num = MPLS_MAX_LABELS;
		else
			znh->label_num = num_labels;
		for (i = 0; i < znh->label_num; i++)
			znh->labels[i] = out_labels[i];
	}
	/* vrf_id is DEFAULT_VRF */
	return zebra_send_mpls_labels(bgp_zclient, cmd, &zl) != ZCLIENT_SEND_FAILURE;
}

bool bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size,
				   bool label_auto)
{
	int ret;
	uint32_t start, end;

	if (!bgp_zclient_sync || !bgp_zebra_label_manager_ready())
		return false;

	ret = lm_get_label_chunk(bgp_zclient_sync, 0, base, chunk_size, &start,
				 &end);
	if (ret < 0) {
		zlog_warn("%s: error getting label range!", __func__);
		return false;
	}

	if (start > end || start < MPLS_LABEL_UNRESERVED_MIN ||
	    end > MPLS_LABEL_UNRESERVED_MAX) {
		flog_err(EC_BGP_LM_ERROR, "%s: Invalid Label chunk: %u - %u",
			 __func__, start, end);
		return false;
	}

	if (label_auto)
		/* label automatic is serviced by the bgp label pool
		 * manager, which allocates label chunks in
		 * pre-pools, and which needs to be notified about
		 * new chunks availability
		 */
		bgp_lp_event_chunk(start, end);

	return true;
}

void bgp_zebra_release_label_range(uint32_t start, uint32_t end)
{
	int ret;

	if (!bgp_zclient_sync || !bgp_zebra_label_manager_ready())
		return;

	ret = lm_release_label_chunk(bgp_zclient_sync, start, end);
	if (ret < 0)
		zlog_warn("%s: error releasing label range!", __func__);
}
