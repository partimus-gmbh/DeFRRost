// SPDX-License-Identifier: GPL-2.0-or-later
/* zebra connection and redistribute functions.
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _QUAGGA_BGP_ZEBRA_H
#define _QUAGGA_BGP_ZEBRA_H

#include "vxlan.h"
#include "zapi_evpn.h"
#include "zclient.h"

/* the inline readers below look into struct bgp_path_info */
#include "bgpd/bgp_route.h"

/* The global zapi session handle */
extern struct zclient *bgp_zclient;

/* Macro to update bgp_original based on bpg_path_info */
#define BGP_ORIGINAL_UPDATE(_bgp_orig, _mpinfo, _bgp)                          \
	((_mpinfo->extra && _mpinfo->extra->vrfleak &&                        \
	  _mpinfo->extra->vrfleak->bgp_orig &&                                \
	  _mpinfo->sub_type == BGP_ROUTE_IMPORTED)                             \
		 ? (_bgp_orig = _mpinfo->extra->vrfleak->bgp_orig)            \
		 : (_bgp_orig = _bgp))

/* Default weight for next hop, if doing weighted ECMP. */
#define BGP_ZEBRA_DEFAULT_NHOP_WEIGHT 1

/*
 * Check if the path is eligible for announcing to zebra.
 * UPA routes are only eligible if D-bit is set (blackhole route).
 */
static inline bool bgp_zebra_announce_eligible(struct bgp_path_info *pi)
{
	bool subtype_ok = (pi->sub_type == BGP_ROUTE_NORMAL ||
			   pi->sub_type == BGP_ROUTE_AGGREGATE ||
			   pi->sub_type == BGP_ROUTE_IMPORTED);

	/* UPA routes (locally originated or received) are only eligible if D-bit is set.
	 * BGP_PATH_UPA_DROP flag mirrors the D-bit set in the UPA extended community.
	 */
	if (CHECK_FLAG(pi->flags, BGP_PATH_UPA))
		return (pi->type == ZEBRA_ROUTE_BGP) && subtype_ok &&
		       CHECK_FLAG(pi->flags, BGP_PATH_UPA_DROP);

	/* Keep selective table announce behavior scoped to key subtypes. */
	return (pi->type == ZEBRA_ROUTE_BGP) && subtype_ok;
}

extern void bgp_zebra_init(struct event_loop *master);
extern void bgp_if_init(void);
extern void bgp_zebra_init_tm_connect(void);
extern uint32_t bgp_zebra_tm_get_id(void);
extern bool bgp_zebra_tm_chunk_obtained(void);
extern void bgp_zebra_destroy(void);
/* When bgpd ends, behind its neighbors and in front of all else, see there. */
extern void bgp_zebra_sessions_end(void);
extern int bgp_zebra_get_table_range(struct zclient *zc, uint32_t chunk_size,
				     uint32_t *start, uint32_t *end);
extern int bgp_if_update_all(void);
/*
 * info, the last path of dest, went, and the selection of dest waits for the
 * end of a graceful restart, which would say so. zebra hears it now: what goes
 * by the leaf of info ends. Nothing of it when dest has a path, also when one
 * comes before the queue is served.
 */
extern void bgp_zebra_route_withdraw_ahead(struct bgp_dest *dest, struct bgp_path_info *info,
					   struct bgp *bgp, struct evpn_bd *vpn);
extern void bgp_zebra_route_install(struct bgp_dest *dest, struct bgp_path_info *path,
				    struct bgp *bgp, bool install, struct evpn_bd *vpn,
				    bool is_sync);
/* What waits for zebra is dropped: of the bridge domain vpn, without one of bgp. */
extern void bgp_zebra_announce_drop(const struct bgp *bgp, const struct evpn_bd *vpn);
extern void bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi);
/* The host routes whose mark as a gateway's route can go by the mode of the tenant */
extern void bgp_zebra_announce_gateway_marks(struct bgp *bgp);
extern void bgp_zebra_announce_prefix(struct bgp *bgp, afi_t afi, safi_t safi,
				      const struct prefix *p);

/* Announce routes of any bgp subtype of a table to zebra */
extern void bgp_zebra_announce_table_all_subtypes(struct bgp *bgp, afi_t afi,
						  safi_t safi);

/* Withdraw all entries of any subtype in a BGP instances RIB table from Zebra */
extern void bgp_zebra_withdraw_table_all_subtypes(struct bgp *bgp, afi_t afi, safi_t safi);

extern void bgp_zebra_instance_register(struct bgp *bgp);
extern void bgp_zebra_instance_deregister(struct bgp *bgp);

extern void bgp_redistribute_redo(struct bgp *bgp);
extern bool bgp_zclient_redist_registered(const struct bgp *bgp, afi_t afi, int type,
					  unsigned short instance);
extern void bgp_zclient_redist_write(const struct bgp *bgp, afi_t afi, int type,
				     unsigned short instance, bool set);
/*
 * Every redistribution of bgp's configuration
 * (bgp->redist) registered in the zclient under bgp's VRF (set), or taken
 * out (!set). The one routine that rebuilds the registrations: at every
 * connection to zebra (the zclient forgot them at the disconnection), for
 * the default instance as for a VRF, and when a VRF comes and goes.
 */
extern void bgp_zclient_redist_write_all(const struct bgp *bgp, bool set);
extern struct bgp_redist *bgp_redist_lookup(struct bgp *bgp, afi_t afi,
					    uint8_t type,
					    unsigned short instance);
extern struct bgp_redist *bgp_redist_add(struct bgp *bgp, afi_t afi,
					 uint8_t type, unsigned short instance);
extern int bgp_redistribute_set(struct bgp *bgp, afi_t afi, int type,
				unsigned short instance, bool changed);
extern int bgp_redistribute_resend(struct bgp *bgp, afi_t afi, int type,
				   unsigned short instance);
extern bool bgp_redistribute_rmap_set(struct bgp_redist *red, const char *name,
				      struct route_map *route_map);
extern bool bgp_redistribute_rmap_unset(struct bgp_redist *red);
extern bool bgp_redistribute_metric_set(struct bgp *bgp, struct bgp_redist *red,
					afi_t afi, int type, uint32_t metric);
extern bool bgp_redistribute_metric_unset(struct bgp *bgp, struct bgp_redist *red, afi_t afi,
					  int type);
extern void bgp_redistribute_unset(struct bgp *bgp, afi_t afi, int type,
				   unsigned short instance);
extern void bgp_redistribute_unset_all(struct bgp *bgp);
extern int bgp_redistribute_unreg(struct bgp *bgp, afi_t afi, int type,
				  unsigned short instance);

extern struct interface *if_lookup_by_ipv4_exact(struct in_addr *addr, vrf_id_t vrf_id);
extern struct interface *if_lookup_by_ipv6_exact(struct in6_addr *addr, ifindex_t ifindex,
						 vrf_id_t vrf_id);

extern int bgp_zebra_num_connects(void);

extern bool bgp_nexthop_derive(const struct peer *peer, union sockunion *local,
			       union sockunion *remote, const struct bgp_nexthop *live,
			       struct bgp_nexthop *nexthop);
struct bgp_pbr_action;
struct bgp_pbr_match;
struct bgp_pbr_rule;
struct bgp_pbr_match_entry;

extern void bgp_send_pbr_rule_action(struct bgp_pbr_action *pbra,
				     struct bgp_pbr_rule *pbr,
				     bool install);
extern void bgp_send_pbr_ipset_match(struct bgp_pbr_match *pbrim,
				     bool install);
extern void bgp_send_pbr_ipset_entry_match(struct bgp_pbr_match_entry *pbrime,
				    bool install);
extern void bgp_send_pbr_iptable(struct bgp_pbr_action *pba,
			  struct bgp_pbr_match *pbm,
			  bool install);

extern void bgp_zebra_announce_default(struct bgp *bgp, struct nexthop *nh,
				afi_t afi, uint32_t table_id, bool announce);
struct bgp_gr_item;
extern bool bgp_zebra_gr_connected(void);
/* Whether zebra has said something that bgpd has not read yet, and will read */
extern bool bgp_zebra_is_unread(void);
extern bool bgp_zebra_gr_can_tell(const struct bgp *bgp);
extern int bgp_zebra_send_capabilities(struct bgp *bgp, bool disable);
extern void bgp_zebra_gr_keeps_nothing(const struct vrf *vrf);
extern enum zclient_send_status bgp_zebra_update(struct bgp *bgp, afi_t afi, safi_t safi,
						 enum zserv_client_capabilities type);
extern void bgp_zebra_announce_gr_word(struct bgp_gr_item *item);
extern void bgp_zebra_announce_es_words(bool behind);
extern void bgp_zebra_announce_es_words_end(void);
extern int bgp_zebra_stale_timer_update(struct bgp *bgp);
/*
 * Ask zebra to echo everything sent so far, see bgp_evpn_zebra_replay_done():
 * the echo carries id.
 */
extern void bgp_zebra_evpn_replay_sync(struct bgp *bgp, uint32_t id);
/*
 * Ask zebra to replay its EVPN state of scope: all (name NULL), or what it
 * has of the instance name. Answered by ZEBRA_EVPN_REPLAY_DONE, which
 * echoes id (0: none).
 */
extern void bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id);
/* bgpd has a connection to zebra */
extern bool bgp_zebra_evpn_connected(void);
/* A mark behind all that was sent on it, and whether that is in the socket or lost. */
extern uint64_t bgp_zebra_evpn_mark(void);
extern bool bgp_zebra_evpn_mark_out(uint64_t mark);
/* All that zebra was told of the bridge domain name so far ends (ZEBRA_EVPN_REMOTE_END). */
extern void bgp_zebra_evpn_remote_end(const struct zapi_evpn_name *name);
extern int bgp_zebra_srv6_manager_get_locator_chunk(const char *name);
extern int bgp_zebra_srv6_manager_release_locator_chunk(const char *name);
extern int bgp_zebra_srv6_manager_get_locator(const char *name);
extern bool bgp_zebra_request_srv6_sid(const struct srv6_sid_ctx *ctx,
				       struct in6_addr *sid_value,
				       const char *locator_name,
				       uint32_t *sid_func);
extern void bgp_zebra_release_srv6_sid(const struct srv6_sid_ctx *ctx, const char *locator_name);

extern bool bgp_zebra_send_nexthop_label(int cmd, mpls_label_t label, ifindex_t index,
					 vrf_id_t vrfid, enum lsp_types_t ltype, struct prefix *p,
					 uint8_t num_labels, mpls_label_t out_labels[]);
extern bool bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size,
					  bool label_auto);
extern void bgp_zebra_release_label_range(uint32_t start, uint32_t end);
extern enum zclient_send_status
bgp_zebra_withdraw_actual(struct bgp_dest *dest, struct bgp_path_info *info, struct bgp *bgp);
extern int if_get_ipv6_global(struct interface *ifp, struct in6_addr *addr);
extern enum zclient_send_status
bgp_zebra_announce_actual(struct bgp_dest *dest, struct bgp_path_info *info, struct bgp *bgp);
extern void bgp_zebra_update_fib_install_pending(struct bgp_dest *dest, struct bgp *bgp,
						 bool install);
#endif /* _QUAGGA_BGP_ZEBRA_H */
