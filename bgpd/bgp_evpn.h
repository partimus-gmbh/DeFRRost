// SPDX-License-Identifier: GPL-2.0-or-later
/* E-VPN header for packet handling
 * Copyright (C) 2016 6WIND
 */

#ifndef _QUAGGA_BGP_EVPN_H
#define _QUAGGA_BGP_EVPN_H

#include "vxlan.h"
#include "bgpd.h"
#include "bgp_attr.h"
#include "bgp_attr_evpn.h"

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
static inline int is_evpn_enabled(void)
{
	struct bgp *bgp = NULL;

	bgp = bgp_get_evpn();
	return bgp ? EVPN_ENABLED(bgp) : 0;
}

/*
 * Whether the paths of afi and safi of bgp_vrf are sources of its IP prefix
 * routes: the best path (this one), every path (gateway-ip, the one
 * below). Only the unicast and the VPN families are: a path of another
 * SAFI of the AFI (multicast, labeled unicast) comes through the same
 * arrival code and is no source, whatever is advertised.
 */
static inline int advertise_type5_routes_bestpath(const struct bgp *bgp_vrf, afi_t afi, safi_t safi)
{
	uint16_t flags = bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN];

	if (safi == SAFI_MPLS_VPN) {
		if (afi == AFI_IP && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV4_VPN))
			return 1;

		if (afi == AFI_IP6 && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV6_VPN))
			return 1;

		return 0;
	}

	if (safi != SAFI_UNICAST || !bgp_vrf->l3vni)
		return 0;

	if (afi == AFI_IP && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV4_UNICAST))
		return 1;
	if (afi == AFI_IP6 && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV6_UNICAST))
		return 1;

	return 0;
}

static inline int advertise_type5_routes_multipath(const struct bgp *bgp_vrf, afi_t afi,
						   safi_t safi)
{
	uint16_t flags = bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN];

	if (safi != SAFI_UNICAST || !bgp_vrf->l3vni)
		return 0;

	if (afi == AFI_IP && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP))
		return 1;
	if (afi == AFI_IP6 && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP))
		return 1;

	return 0;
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
static inline bool is_route_nexthop_evpn_gateway_ip(struct bgp_path_info *pi)
{
	const struct bgp_route_evpn *bre = bgp_attr_get_evpn_overlay(pi->attr);

	return bre && bre->type == OVERLAY_INDEX_GATEWAY_IP && bgp_path_forwards_by_evpn(pi);
}

#define IS_PATH_IMPORTED_FROM_EVPN_TABLE(pi)                                                      \
	(pi->sub_type == BGP_ROUTE_IMPORTED && is_route_parent_evpn(pi))

#define IS_L2VPN_AFI_IN_NON_DEFAULT_VRF(bgp, afi, safi)                                           \
	(afi == AFI_L2VPN && safi == SAFI_EVPN && bgp != bgp_get_evpn())

static inline bool evpn_resolve_overlay_index(void)
{
	struct bgp *bgp = NULL;

	bgp = bgp_get_evpn();
	return bgp ? bgp->resolve_overlay_index : false;
}

extern void bgp_evpn_advertise_type5_route(struct bgp *bgp_vrf, struct bgp_path_info *originator,
					   const struct prefix *p, const struct attr *src_attr,
					   afi_t afi, safi_t safi, uint32_t addpath_id);
extern void bgp_evpn_withdraw_type5_route(struct bgp *bgp_vrf,
					  const struct bgp_path_info *originator,
					  const struct prefix *p, afi_t afi, safi_t safi);
extern void bgp_evpn_withdraw_type5_routes(struct bgp *bgp_vrf, afi_t afi,
					   safi_t safi);
extern void bgp_evpn_withdraw_imported_type5_leaked_routes(struct bgp *bgp_vrf, afi_t afi);
extern void bgp_evpn_advertise_type5_routes(struct bgp *bgp_vrf, afi_t afi,
					    safi_t safi);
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
extern int bgp_evpn_import_route(struct bgp *bgp, afi_t afi, safi_t safi,
				 const struct prefix *p,
				 struct bgp_path_info *ri);
extern int bgp_evpn_unimport_route(struct bgp *bgp, afi_t afi, safi_t safi,
				   const struct prefix *p,
				   struct bgp_path_info *ri);
extern void bgp_evpn_export_type5_route(struct bgp *bgp, struct bgp_dest *dest,
					struct bgp_path_info *pi, afi_t afi, safi_t safi);
extern void bgp_evpn_export_type5_path(struct bgp *bgp, struct bgp_dest *dest,
				       struct bgp_path_info *pi, afi_t afi, safi_t safi,
				       uint32_t addpath_id);
extern void bgp_evpn_unexport_type5_route(struct bgp *bgp, const struct bgp_dest *dest,
					  const struct bgp_path_info *pi, afi_t afi, safi_t safi);
extern void
bgp_reimport_evpn_routes_upon_macvrf_soo_change(struct bgp *bgp,
						struct ecommunity *old_soo,
						struct ecommunity *new_soo);
extern void bgp_reimport_evpn_routes_upon_martian_change(
	struct bgp *bgp, enum bgp_martian_type martian_type, void *old_martian,
	void *new_martian);
extern void
bgp_filter_evpn_routes_upon_martian_change(struct bgp *bgp,
					   enum bgp_martian_type martian_type);
extern int bgp_evpn_local_macip_del(struct bgp *bgp, vni_t vni,
				    struct ethaddr *mac, struct ipaddr *ip,
					int state);
extern int bgp_evpn_local_macip_add(struct bgp *bgp, vni_t vni, struct ethaddr *mac,
				    struct ipaddr *ip, uint8_t flags, uint8_t arp_nd, uint32_t seq,
				    esi_t *esi);
extern int bgp_evpn_local_l3vni_add(vni_t vni, vrf_id_t vrf_id,
				    struct ethaddr *rmac,
				    struct ethaddr *vrr_rmac,
				    struct ipaddr *originator_ip, int filter,
				    ifindex_t svi_ifindex, bool is_anycast_mac);
/*
 * l3vni deleted from the instance at hand, whatever its VRF id leads to.
 * For an instance with an IP-VRF the IP-VRF's binding is the one writer of
 * bgp->l3vni: it deletes here and steps the outcome. Any other caller ends
 * an L3VNI that no IP-VRF publishes.
 */
extern int bgp_evpn_local_l3vni_del_bgp(struct bgp *bgp_vrf, vni_t l3vni);
/* The same for the instance that vrf_id leads to. */
extern int bgp_evpn_local_l3vni_del(vni_t vni, vrf_id_t vrf_id);
extern void bgp_evpn_instance_down(struct bgp *bgp);
extern int bgp_evpn_local_vni_del(struct bgp *bgp, vni_t vni);
extern void bgp_evpn_zebra_connected(struct bgp *bgp);
extern void bgp_evpn_zebra_replay_done(struct bgp *bgp, bool complete);
extern void bgp_evpn_zebra_replay_synced(struct bgp *bgp, uint32_t id);
extern void bgp_evpn_zebra_sync_forget(struct bgp *bgp);
extern void bgp_evpn_zebra_prefix_seen(struct bgp *bgp_vrf, const struct prefix *p, bool add);
/*
 * A source of bgp_vrf without a BGP path publishes p: a prefix zebra gave
 * it (advertise-subnet), or default-originate for the default prefix. Both
 * publish one route (no source path), which goes only when neither does.
 */
extern bool bgp_evpn_type5_unsourced_published(struct bgp *bgp_vrf, afi_t afi,
					       const struct prefix *p);
/* One of those sources stopped publishing p: the route goes unless the other publishes it. */
extern void bgp_evpn_type5_unsourced_withdraw(struct bgp *bgp_vrf, const struct prefix *p);
/*
 * The prefixes zebra gave bgp_vrf are dropped, nothing published of them
 * (its L3VNI is not live): zebra sends them again, the replay of the
 * IP-VRF all of them.
 */
extern void bgp_evpn_zebra_prefixes_drop(struct bgp *bgp_vrf);
extern int bgp_evpn_local_vni_add(struct bgp *bgp, vni_t vni,
				  struct ipaddr *originator_ip,
				  vrf_id_t tenant_vrf_id,
				  struct in_addr mcast_grp,
				  ifindex_t svi_ifindex);
extern void bgp_evpn_flood_control_change(struct bgp *bgp);
extern void bgp_evpn_cleanup_per_vni_routes(struct bgp *bgp);
extern void bgp_evpn_cleanup(struct bgp *bgp);
extern void bgp_evpn_init(struct bgp *bgp);
extern int bgp_evpn_get_type5_prefixlen(const struct prefix *pfx);
extern bool bgp_evpn_is_prefix_nht_supported(const struct prefix *pfx);
extern void update_advertise_vrf_routes(struct bgp *bgp_vrf);
extern void bgp_evpn_show_remote_ip_hash(struct hash_bucket *bucket,
					 void *args);
extern void bgp_evpn_show_vni_svi_hash(struct hash_bucket *bucket, void *args);
extern bool bgp_evpn_is_gateway_ip_resolved(struct bgp_nexthop_cache *bnc);
extern void
bgp_evpn_handle_resolve_overlay_index_set(struct hash_bucket *bucket,
					  void *arg);
extern void
bgp_evpn_handle_resolve_overlay_index_unset(struct hash_bucket *bucket,
					    void *arg);
extern mpls_label_t *bgp_evpn_path_info_labels_get_l3vni(mpls_label_t *labels,
							 uint8_t num_labels);
extern vni_t bgp_evpn_path_info_get_l3vni(const struct bgp_path_info *pi);
extern bool bgp_evpn_path_is_dvni(const struct bgp *bgp_vrf, const struct bgp_path_info *pi);
extern bool bgp_evpn_mpath_has_dvni(const struct bgp *bgp_vrf,
				    struct bgp_path_info *mpinfo);
extern bool is_route_injectable_into_evpn(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
					  struct bgp_path_info *pi);
extern bool is_route_injectable_into_evpn_non_supp(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
						   struct bgp_path_info *pi);
extern void bgp_aggr_supp_withdraw_from_evpn(struct bgp *bgp, afi_t afi,
					     safi_t safi);

extern enum zclient_send_status evpn_zebra_install(struct bgp *bgp, struct evpn_bd *vpn,
						   const struct prefix_evpn *p,
						   struct bgp_path_info *pi);
extern enum zclient_send_status evpn_zebra_uninstall(struct bgp *bgp, struct evpn_bd *vpn,
						     const struct prefix_evpn *p,
						     struct bgp_path_info *pi, bool is_sync);
bool bgp_evpn_skip_vrf_import_of_local_es(struct bgp *bgp_vrf, const struct prefix_evpn *evp,
					  struct bgp_path_info *pi, int install);
int uninstall_evpn_route_entry_in_vrf(struct bgp *bgp_vrf, const struct prefix_evpn *evp,
				      struct bgp_path_info *parent_pi);
extern void bgp_zebra_evpn_pop_items_from_announce_fifo(struct evpn_bd *vpn);
extern int install_uninstall_routes_for_vni(struct bgp *bgp, struct evpn_bd *vpn, bool install);
extern void bgp_evpn_fill_rmac_nh_to_attr(struct bgp *bgp_vrf, struct attr *attr,
					  struct prefix_evpn *evp, struct ipaddr *vtep_ip);
extern bool bgp_evpn_derive_pip(struct bgp *bgp_vrf);
/*
 * Why the configured primary IP of the tenant bgp_vrf is not applied, as a
 * text in buf: while the tenant's L3VNI has a tunnel source of the other
 * family. NULL while it applies, while none is configured, and while
 * the tunnel source is not known. BGP_EVPN_PIP_REASON_LEN holds any text.
 */
#define BGP_EVPN_PIP_REASON_LEN (INET6_ADDRSTRLEN + 64)
extern const char *bgp_evpn_pip_ip_not_applied(const struct bgp *bgp_vrf, char *buf, size_t size);
extern void bgp_evpn_handle_pip_ip_change(struct interface *ifp);
extern void bgp_evpn_self_mac_changed(const struct ethaddr *mac);
#endif /* _QUAGGA_BGP_EVPN_H */
