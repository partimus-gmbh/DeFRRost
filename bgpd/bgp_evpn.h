// SPDX-License-Identifier: GPL-2.0-or-later
/* E-VPN header for packet handling
 * Copyright (C) 2016 6WIND
 */

#ifndef _QUAGGA_BGP_EVPN_H
#define _QUAGGA_BGP_EVPN_H

#include "vxlan.h"
#include "zapi_evpn.h"
#include "bgpd.h"
#include "bgp_attr.h"
#include "bgp_attr_evpn.h"
#include "bgpd/bgp_evpn_gateway_judge.h"

#define EVPN_ROUTE_STRLEN 200 /* Must be >> MAC + IPv6 strings. */
#define EVPN_AUTORT_VXLAN 0x10000000

/* EVPN is on in bgp: the classic advertise-all-vni or, in a model bgpd,
 * the declared domain on the base. Every reader asks
 * through this, never through either field.
 */
static inline bool bgp_evpn_enabled(const struct bgp *bgp)
{
	return bgp->advertise_all_vni || bgp->evpn_model_domain;
}

#define EVPN_ENABLED(bgp) bgp_evpn_enabled(bgp)

/* The role alone does not say it: while no domain runs, the default instance keeps the role. */
static inline bool bgp_evpn_runs_over(const struct bgp *bgp)
{
	return bgp && bgp == bgp_get_evpn() && bgp_evpn_enabled(bgp);
}

static inline int is_evpn_enabled(void)
{
	struct bgp *bgp = NULL;

	bgp = bgp_get_evpn();
	return bgp ? EVPN_ENABLED(bgp) : 0;
}

/*
 * Whether the paths of afi and safi of bgp_vrf are sources of its IP prefix
 * routes: the best path (this one), every path (gateway-ip, the one
 * below). Only the unicast family is: a path of another SAFI of the AFI
 * (VPN, multicast, labeled unicast) comes through the same arrival code and
 * is no source, whatever is advertised.
 */
static inline int advertise_type5_routes_bestpath(const struct bgp *bgp_vrf, afi_t afi, safi_t safi)
{
	uint16_t flags = bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN];

	if (safi != SAFI_UNICAST || !bgp_vrf->l3vni)
		return 0;

	if (afi == AFI_IP && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV4_UNICAST))
		return 1;
	if (afi == AFI_IP6 && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV6_UNICAST))
		return 1;

	return 0;
}

/* The setting for every path (gateway-ip), with an L3VNI or without one. */
static inline bool bgp_evpn_type5_gateway_set(const struct bgp *bgp_vrf, afi_t afi, safi_t safi)
{
	uint16_t flags = bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN];

	if (safi != SAFI_UNICAST)
		return false;
	return (afi == AFI_IP && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP)) ||
	       (afi == AFI_IP6 && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP));
}

static inline int advertise_type5_routes_multipath(const struct bgp *bgp_vrf, afi_t afi,
						   safi_t safi)
{
	return bgp_vrf->l3vni && bgp_evpn_type5_gateway_set(bgp_vrf, afi, safi);
}

static inline bool bgp_evpn_suppress_import_from_evpn(struct bgp *bgp_vrf, afi_t afi)
{
	if (!bgp_vrf)
		return false;

	if (afi == AFI_IP)
		return CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				  BGP_L2VPN_EVPN_SUPPRESS_IPV4_IMPORT_FROM_EVPN);

	if (afi == AFI_IP6)
		return CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				  BGP_L2VPN_EVPN_SUPPRESS_IPV6_IMPORT_FROM_EVPN);

	return false;
}

/* Flag if the route's parent is a EVPN route. */
static inline struct bgp_path_info *
get_route_parent_evpn(struct bgp_path_info *ri)
{
	struct bgp_path_info *parent_ri;

	/* If not imported (or doesn't have a parent), bail. */
	if (ri->sub_type != BGP_ROUTE_IMPORTED || !ri->extra ||
	    !ri->extra->vrfleak || !ri->extra->vrfleak->parent)
		return NULL;

	/* Determine parent recursively */
	for (parent_ri = ri->extra->vrfleak->parent;
	     parent_ri->extra && parent_ri->extra->vrfleak &&
	     parent_ri->extra->vrfleak->parent;
	     parent_ri = parent_ri->extra->vrfleak->parent)
		;

	return parent_ri;
}

/* Flag if the route's parent is a EVPN route. */
static inline int is_route_parent_evpn(struct bgp_path_info *ri)
{
	struct bgp_path_info *parent_ri;
	struct bgp_table *table;
	struct bgp_dest *dest;

	parent_ri = get_route_parent_evpn(ri);
	if (!parent_ri)
		return 0;

	/* See if of family L2VPN/EVPN */
	dest = parent_ri->net;
	if (!dest)
		return 0;
	table = bgp_dest_table(dest);
	if (table &&
	    table->afi == AFI_L2VPN &&
	    table->safi == SAFI_EVPN)
		return 1;
	return 0;
}

/* Flag if the route path's family is EVPN. */
static inline bool is_pi_family_evpn(const struct bgp_path_info *pi)
{
	return is_pi_family_matching(pi, AFI_L2VPN, SAFI_EVPN);
}

/*
 * Whether pi forwards by EVPN: on-link to the VTEP of its next hop on the
 * L3VNI SVI of its next hop's instance, with the route's router MAC, or
 * with the encapsulation of the VNI it carries, a label of it being a VNI.
 * A path imported from the EVPN table does, and a copy leaked from another
 * instance of this router where the leak kept that forwarding
 * (vpn_leak_to_vrf_import_onevrf() decides it). Every other path does not,
 * whatever its ancestry: the VPN copy of an EVPN route and an import of that
 * copy by route target carry an MPLS label, a copy leaked through the
 * source's VRF device none. What a path is told by its origin (an EVPN
 * route imported from the table or leaked) is is_route_parent_evpn().
 */
static inline bool bgp_path_forwards_by_evpn(const struct bgp_path_info *pi)
{
	const struct bgp_path_info *parent;

	if (pi->sub_type != BGP_ROUTE_IMPORTED || !pi->extra || !pi->extra->vrfleak ||
	    !pi->extra->vrfleak->parent)
		return false;
	parent = pi->extra->vrfleak->parent;
	return is_pi_family_evpn(parent) || pi->extra->vrfleak->evpn_forwarding;
}

/*
 * Whether the next hop of the path is the gateway IP of an EVPN type-5
 * route (its overlay index), which a MAC/IP route must resolve. An imported
 * type-5 route without one has the VTEP as an ordinary next hop.
 */
static inline bool is_route_nexthop_evpn_gateway_ip(const struct bgp_path_info *pi)
{
	const struct bgp_route_evpn *bre = bgp_attr_get_evpn_overlay(pi->attr);

	return bre && bre->type == OVERLAY_INDEX_GATEWAY_IP && bgp_path_forwards_by_evpn(pi);
}

/* A gateway: an address, and the instance of the tenant where that is one */
struct bgp_evpn_gateway {
	struct bgp *tenant;
	const struct ipaddr *address;
};

/*
 * The gateway that the path goes through, true: it has one. zebra is asked about this
 * address in this instance, and is given both as the next hop. The next hop attributes
 * of the path can say something else: the VTEP, or what a route-map made of it. A copy
 * that another instance has of the tenant's path goes through the tenant's gateway.
 */
extern bool bgp_path_evpn_gateway(const struct bgp_path_info *pi, struct bgp_evpn_gateway *gateway);

/*
 * The instance in which the VTEP of a path of the EVPN table is reached and tracked,
 * that of the neighbor that sent it: the underlay, never the tenant.
 */
/*
 * Why the IP prefix route that a tenant made in gateway mode has no gateway IP and
 * goes to this VTEP: "noNextHop", "linkLocal" or "otherFamily", as it was made.
 * NULL for every other route.
 */
extern const char *bgp_evpn_type5_no_gateway(const struct bgp_path_info *route);
extern struct bgp *evpn_path_underlay_vrf(const struct bgp_path_info *path);

#define IS_PATH_IMPORTED_FROM_EVPN_TABLE(pi)                                                      \
	(pi->sub_type == BGP_ROUTE_IMPORTED && is_route_parent_evpn(pi))

/*
 * The selection of dest, a destination of a unicast table of bgp_vrf, has
 * run: every path of it gets the IP prefix route it should have now, or loses
 * the one it has (bgp_evpn_type5_wanted()). Other tables have none. It
 * changes no path of dest but for a note, and not their order. Held, the
 * prefix is recorded. The changes of the paths are read from their marks
 * (BGP_PATH_ATTR_CHANGED), so it runs before the selection takes them.
 * mark_taken is the path whose mark it has taken before, or NULL.
 */
extern void bgp_evpn_type5_dest_selected(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
					 struct bgp_dest *dest,
					 const struct bgp_path_info *mark_taken);
/*
 * dest is marked while a graceful restart defers its selection. In gateway
 * mode nothing hangs on the selection, and a peer that keeps no routes over
 * the restart would wait for the slowest neighbor of the tenant: the route is
 * asked for now. In best path mode it waits.
 *
 * changed is the path that dest is marked for, and only that one is asked: in
 * gateway mode the route of a path hangs on no other path of dest. The marks
 * of the paths (BGP_PATH_ATTR_CHANGED) stay for the whole deferral, so asking
 * all of them at each event would make every attribute again each time. NULL
 * where the event names no path: all of them are asked.
 */
extern void bgp_evpn_type5_dest_deferred(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
					 struct bgp_dest *dest, struct bgp_path_info *changed);
/* The IP prefix routes of p are asked again: of its paths and the one without a path. */
extern void bgp_evpn_type5_prefix_ask(struct bgp *bgp_vrf, afi_t afi, const struct prefix *p);
/* The one without a path: there while zebra or default-originate publishes p. */
extern void bgp_evpn_type5_unsourced_ask(struct bgp *bgp_vrf, afi_t afi, const struct prefix *p);
/*
 * Every IP prefix route of bgp_vrf is asked again, whatever the modes of its
 * families are: of its unicast paths, of the prefixes of zebra and of
 * default-originate. What a route hangs on changed for all of them at once: a
 * setting of the export, the L3VNI, the RD, the instance that has the EVPN
 * table. A route that stays wanted is written in place. Held, the tenant is
 * recorded.
 */
extern void bgp_evpn_type5_vrf_pass(struct bgp *bgp_vrf);
/*
 * The export of a family goes off: none of its routes that were made from a
 * path is left, also in a hold and while the selection of a path waits.
 */
extern void bgp_evpn_type5_sources_remove(struct bgp *bgp_vrf, afi_t afi);
/*
 * For the audit (bgp_copy.h): the paths of the family and the prefixes
 * published without one whose IP prefix route is not what a pass would make
 * now. It asks as the pass does and writes nothing. A selection that waits is
 * passed over, in best path mode one that is deferred too, and in a hold all.
 */
extern uint32_t bgp_evpn_type5_not_as_due(struct bgp *bgp_vrf, afi_t afi);
/* The same: route, one without a path, is published by its tenant, under its RD. */
extern bool bgp_evpn_type5_unsourced_due(const struct bgp_path_info *route);
/*
 * pi, a path of the table of dest, is being reaped: the IP prefix routes made
 * from it lose their link, the live one is removed. Nothing else would find
 * them, and the selection of dest runs behind the reap or not at all.
 */
extern void bgp_evpn_type5_source_reap(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void bgp_evpn_vrf_delete(struct bgp *bgp_vrf);
extern void bgp_evpn_handle_router_id_update(struct bgp *bgp, int withdraw);
extern char *bgp_evpn_label2str(mpls_label_t *label, uint8_t num_labels,
				char *buf, int len);
extern void bgp_evpn_route2json(const struct prefix_evpn *p, json_object *json);
extern void bgp_evpn_encode_prefix(struct stream *s, const struct prefix *p,
				   const struct prefix_rd *prd,
				   mpls_label_t *label, uint8_t num_labels,
				   struct attr *attr, bool addpath_capable,
				   uint32_t addpath_tx_id);
/* What a received UPDATE does, see bgp_evpn_update_validate() */
enum bgp_evpn_update_disposition {
	/* Its routes are taken, the malformed ones skipped */
	EVPN_UPDATE_APPLY,
	/* RFC 7606 section 2: every route of every field is withdrawn */
	EVPN_UPDATE_WITHDRAW,
	/* NOTIFICATION and session reset */
	EVPN_UPDATE_RESET,
};

extern enum bgp_evpn_update_disposition bgp_evpn_update_validate(struct peer *peer,
								 struct attr *attr,
								 const struct bgp_nlri *reach,
								 const struct bgp_nlri *unreach);
extern int bgp_nlri_parse_evpn(struct peer *peer, struct attr *attr, const struct bgp_nlri *packet,
			       bool withdraw);
extern void bgp_evpn_own_address_gone(struct event *event);
extern void bgp_filter_evpn_routes_upon_martian_change(struct bgp *bgp,
						       enum bgp_martian_type martian_type);
extern int bgp_evpn_local_macip_del(struct bgp *bgp, vni_t vni,
				    struct ethaddr *mac, struct ipaddr *ip,
					int state);
extern int bgp_evpn_local_macip_add(struct bgp *bgp, vni_t vni, struct ethaddr *mac,
				    struct ipaddr *ip, uint8_t flags, uint8_t arp_nd, uint32_t seq,
				    esi_t *esi);
extern int bgp_evpn_local_l3vni_add(vni_t vni, vrf_id_t vrf_id,
				    const struct zapi_evpn_l3_said *said,
				    struct ipaddr *originator_ip, int filter);
/*
 * l3vni deleted from the instance at hand, whatever its VRF id leads to.
 * For an instance with an IP-VRF the IP-VRF's binding is the one writer of
 * bgp->l3vni: it deletes here and steps the outcome. Any other caller ends
 * an L3VNI that no IP-VRF publishes.
 */
extern int bgp_evpn_local_l3vni_del_bgp(struct bgp *bgp_vrf, vni_t l3vni);
extern void bgp_evpn_consumer_start(struct bgp *bgp_vrf);
extern void bgp_evpn_consumer_end(struct bgp *bgp_vrf);
/* The same for the instance that vrf_id leads to. */
extern int bgp_evpn_local_l3vni_del(vni_t vni, vrf_id_t vrf_id);
extern void bgp_evpn_instance_down(struct bgp *bgp);
extern int bgp_evpn_local_vni_del(struct bgp *bgp, vni_t vni);
extern void bgp_evpn_zebra_connected(struct bgp *bgp);
extern void bgp_evpn_zebra_replay_done(struct bgp *bgp, bool complete);
extern void bgp_evpn_zebra_replay_synced(struct bgp *bgp, uint32_t id);
extern void bgp_evpn_zebra_sync_forget(struct bgp *bgp);
/*
 * The VRF of the transport of bgp, over which EVPN runs, ends. Without it zebra
 * has no EVPN state. One that ran ends each part by a message in front of this.
 * One that came back without the VRF does not know them, and keeps the request
 * of the replay until the VRF is there: what the zebra before had told goes now.
 */
extern void bgp_evpn_zebra_transport_away(struct bgp *bgp);
/*
 * A source of bgp_vrf without a BGP path publishes p: the subnet of a bridge
 * domain of the tenant (advertise-subnet), or default-originate for the
 * default prefix. Both publish one route (no source path), which goes only
 * when neither does.
 */
extern bool bgp_evpn_type5_unsourced_published(struct bgp *bgp_vrf, afi_t afi,
					       const struct prefix *p);
extern int bgp_evpn_local_vni_add(struct bgp *bgp, vni_t vni, struct ipaddr *originator_ip,
				  const struct zapi_evpn_l2_said *said);
extern void bgp_evpn_flood_control_change(struct bgp *bgp);
extern void bgp_evpn_cleanup_per_vni_routes(struct bgp *bgp);
extern void bgp_evpn_cleanup(struct bgp *bgp);
extern void bgp_evpn_init(struct bgp *bgp);
extern int bgp_evpn_get_type5_prefixlen(const struct prefix *pfx);
extern bool bgp_evpn_is_prefix_nht_supported(const struct prefix *pfx);
extern enum evpn_gw_place bgp_evpn_gateway_place(const struct bgp_nexthop_cache *bnc, bool *bound);
extern mpls_label_t *bgp_evpn_path_info_labels_get_l3vni(mpls_label_t *labels,
							 uint8_t num_labels);
extern vni_t bgp_evpn_path_info_get_l3vni(const struct bgp_path_info *pi);
extern bool bgp_evpn_path_is_dvni(const struct bgp *bgp_vrf, const struct bgp_path_info *pi);
extern bool bgp_evpn_mpath_has_dvni(const struct bgp *bgp_vrf, struct bgp_path_info *mpinfo);

extern enum zclient_send_status evpn_zebra_install(struct bgp *bgp, struct evpn_bd *vpn,
						   const struct prefix_evpn *p,
						   struct bgp_path_info *pi);
extern enum zclient_send_status evpn_zebra_uninstall(struct bgp *bgp, struct evpn_bd *vpn,
						     const struct prefix_evpn *p,
						     struct bgp_path_info *pi, bool is_sync);
extern void bgp_zebra_evpn_pop_items_from_announce_fifo(struct evpn_bd *vpn);
extern void bgp_evpn_fill_rmac_nh_to_attr(struct bgp *bgp_vrf, struct attr *attr,
					  struct prefix_evpn *evp, struct ipaddr *vtep_ip);
/*
 * The router MAC beside the address of the tenant's endpoint, which nodes can share: zero
 * without a published L3VNI. The routes of a bridge domain can have another one, by its own
 * endpoint.
 */
extern struct ethaddr bgp_evpn_vrf_rmac(const struct bgp *bgp_vrf);
extern bool bgp_evpn_derive_pip(struct bgp *bgp_vrf);
/*
 * Why the configured primary IP of the tenant bgp_vrf is not applied, as a
 * text in buf: while the tenant's L3VNI has a tunnel source of the other
 * family. NULL while it applies, while none is configured, and while
 * the tunnel source is not known. BGP_EVPN_PIP_REASON_LEN holds any text.
 */
#define BGP_EVPN_PIP_REASON_LEN (INET6_ADDRSTRLEN + 64)
extern const char *bgp_evpn_pip_ip_not_applied(const struct bgp *bgp_vrf, char *buf, size_t size);
/*
 * Why the routes of the tenant bgp_vrf that are this node's alone, beside the
 * tunnel source vtep_ip, have the address and the MAC that nodes can share and
 * not the primary pair, as a text. NULL: they have the primary one.
 */
extern const char *bgp_evpn_primary_not_used(struct bgp *bgp_vrf, const struct ipaddr *vtep_ip);
extern void bgp_evpn_handle_pip_ip_change(struct interface *ifp);
extern void bgp_evpn_self_mac_changed(const struct ethaddr *mac);
/*
 * The router MACs of this node's routes, as far as the configuration or zebra gives them
 * now (darr, the caller's, in no order, one can be there twice): written on the endpoint
 * of a bridge domain whose routes have one (evpn_bd_announces_rmac()) or of a tenant with
 * a published L3VNI, and that of a primary pair that routes have.
 */
extern struct ethaddr *bgp_evpn_announced_macs(void);
#endif /* _QUAGGA_BGP_EVPN_H */
