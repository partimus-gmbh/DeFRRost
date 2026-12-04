// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the address families of an instance: the commands
 * of an address-family node that are not about one neighbor (networks,
 * aggregates, table-map, distance, dampening, redistribution,
 * maximum-paths and the like), as checks and setters without a vty. The
 * rules are the ones of the other areas (bgp_cfg.h, bgp_instance_cfg.h).
 * The commands about one neighbor in an address family are in
 * bgp_neighbor_cfg.h.
 *
 * A setter is bgp_af_<leaf>_set() and bgp_af_<leaf>_unset() and takes
 * the live instance and the address family: (struct bgp *bgp, afi_t afi,
 * safi_t safi, ...). The mapping of the node of a session to afi and safi
 * (bgp_node_afi(), bgp_node_safi()) stays in the handlers. The prefix
 * bgp_af_ is the area's because bgp_route.c already has bgp_static_set(),
 * bgp_aggregate_set(), bgp_aggregate_unset(), bgp_distance_set() and
 * bgp_distance_unset() as names of its classic helpers.
 *
 * The file has one section per group of commands.
 */

#ifndef _FRR_BGP_AF_CFG_H
#define _FRR_BGP_AF_CFG_H

#include "lib/mpls.h"
#include "lib/prefix.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"

/* Networks, aggregates, table-map, distance, dampening. */

/*
 * Networks: the static routes of an address family
 * (bgp->static_routes[afi][safi], for vpn and evpn one table per RD under
 * the node of the RD). The classic helper bgp_static_set() in
 * bgp_route.c keeps its name, its vty, its parse and the texts of the
 * parse ("% Malformed prefix" and the like). Behind the parse it calls the
 * setters below. Its callers stay as they are: the two handlers below and
 * the seven of vpn and evpn (vpnv4_network, vpnv4_network_route_map,
 * no_vpnv4_network, vpnv6_network, no_vpnv6_network in bgp_mplsvpn.c,
 * evpnrt5_network, no_evpnrt5_network in bgp_evpn_vty.c).
 * CLI: [no] network <A.B.C.D/M$prefix|A.B.C.D$address [mask A.B.C.D$netmask]> [{route-map RMAP_NAME$map_name|label-index (0-1048560)$label_index|backdoor$backdoor}]
 * CLI: [no] network X:X::X:X/M$prefix [{route-map RMAP_NAME$map_name|label-index (0-1048560)$label_index}]
 * (the two strings stand in the source over several lines)
 *
 * The networks have no check in front of the setters: the setters ask the
 * rules at the places of the classic code. With an RD the classic code
 * takes a lock on the node of the RD by its lookup before every refusal
 * and never gives it back (kept), and the set refuses behind
 * bgp_node_get() of the prefix.
 */

/*
 * Rule: the removal of a network with an RD finds the RD in the table.
 * rd_configured: the static routes have a node of the RD. rd_text is the
 * RD as the caller names it: the text prints it, nothing looks it up.
 */
extern enum bgp_cfg_result bgp_af_network_rd_unset_rule(bool rd_configured, const char *rd_text,
							struct bgp_cfg_out *out);
/* Rule: the removal of a network finds the prefix in the table. */
extern enum bgp_cfg_result bgp_af_network_unset_rule(bool configured, struct bgp_cfg_out *out);
/*
 * Rule: what the removal gives matches the network in place. label_index
 * BGP_INVALID_LABEL_INDEX: none given. rmap NULL: none given,
 * configured_rmap NULL: none configured. A route-map is compared only
 * when both are there (kept).
 */
extern enum bgp_cfg_result bgp_af_network_unset_match_rule(uint32_t label_index,
							   uint32_t configured_label_index,
							   const char *rmap,
							   const char *configured_rmap,
							   struct bgp_cfg_out *out);
/* Rule: the label index of a network in place does not change. */
extern enum bgp_cfg_result bgp_af_network_set_rule(uint32_t label_index, uint32_t old_label_index,
						   struct bgp_cfg_out *out);

/*
 * The setters of a network of the prefix p (masked by the caller) in afi
 * and safi. prd is the RD, for SAFI_MPLS_VPN and SAFI_EVPN only (NULL for
 * the others), rd_str its text as given: a new network stores it as the
 * RD's text (prd_pretty), the removal prints it in its refusal.
 *
 * bgp_af_network_set(): label is the label of vpn and evpn
 * (MPLS_INVALID_LABEL: none). label_index BGP_INVALID_LABEL_INDEX: none.
 * esi, routermac and gw_ip are used in SAFI_EVPN only (NULL: not given).
 * With an RD: the node of the RD and its table are made when they are
 * not there (the lookup's lock is kept, as in the classic code). Then the
 * node of p (bgp_node_get()). A network in place: the rule of the label
 * index, BGP_CFG_REFUSED with its text when it refuses. Nothing was made
 * then: the network in place means that its table and the node of the RD
 * were there. Else backdoor and the route-map are written (no route-map:
 * the one in place is removed), the evpn values given replace those in
 * place. A new network is stored with all of them. Then the network is
 * valid. bgp_static_withdraw() (with no RD) when a valid network changes
 * its backdoor, and bgp_static_update() when it is no backdoor.
 *
 * bgp_af_network_unset(): label_index and rmap as given with the removal
 * (BGP_INVALID_LABEL_INDEX, NULL: none). The rules in the order of the
 * classic code, each refusal BGP_CFG_REFUSED with its text and nothing
 * removed. Then bgp_static_withdraw() (with the RD for vpn and evpn) when
 * the network is no backdoor, and the network is freed and taken out of
 * the table. prd is not const because bgp_static_withdraw() takes none.
 */
extern enum bgp_cfg_result bgp_af_network_set(struct bgp *bgp, afi_t afi, safi_t safi,
					      const struct prefix *p, const struct prefix_rd *prd,
					      const char *rd_str, mpls_label_t label,
					      const char *rmap, int backdoor, uint32_t label_index,
					      const esi_t *esi, const struct ethaddr *routermac,
					      const struct prefix *gw_ip, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_af_network_unset(struct bgp *bgp, afi_t afi, safi_t safi,
						const struct prefix *p, struct prefix_rd *prd,
						const char *rd_str, uint32_t label_index,
						const char *rmap, struct bgp_cfg_out *out);

/*
 * Aggregates: bgp->aggregate[afi][safi]. The classic helpers
 * bgp_aggregate_set() and bgp_aggregate_unset() in bgp_route.c keep their
 * names, their vty and the parse of the prefix ("Malformed prefix"). The
 * two handlers stay as they are.
 * CLI: [no] aggregate-address <A.B.C.D/M$prefix|A.B.C.D$addr A.B.C.D$mask> [{as-set$as_set_s|summary-only$summary_only|route-map RMAP_NAME$rmap_name|origin <egp|igp|incomplete>$origin_s|matching-MED-only$match_med|suppress-map RMAP_NAME$suppress_map|upa$upa [drop$upa_drop] [max-routes (1-65535)$upa_max_routes]}]
 * CLI: [no] aggregate-address X:X::X:X/M$prefix [{as-set$as_set_s|summary-only$summary_only|route-map RMAP_NAME$rmap_name|origin <egp|igp|incomplete>$origin_s|matching-MED-only$match_med|suppress-map RMAP_NAME$suppress_map|upa$upa [drop$upa_drop] [max-routes (1-65535)$upa_max_routes]}]
 * (the two strings stand in the source over several lines)
 */

/* Rule: summary-only and a suppress-map are not given together. */
extern enum bgp_cfg_result bgp_af_aggregate_summary_only_rule(bool summary_only, bool suppress_map,
							      struct bgp_cfg_out *out);
/*
 * Rule: the prefix of an aggregate is shorter than a host's. prefix_text
 * is the prefix as the caller names it: the text prints it.
 */
extern enum bgp_cfg_result bgp_af_aggregate_prefix_rule(afi_t afi, uint8_t prefixlen,
							const char *prefix_text,
							struct bgp_cfg_out *out);
/* Rule: the removal finds an aggregate of the prefix. */
extern enum bgp_cfg_result bgp_af_aggregate_unset_rule(bool configured, struct bgp_cfg_out *out);
/*
 * The check of the removal: the rule with the aggregate of p in place.
 * It looks the node up and gives its lock back (bgp_node_lookup(),
 * bgp_dest_unlock_node()).
 */
extern enum bgp_cfg_result bgp_af_aggregate_unset_check(const struct bgp *bgp, afi_t afi,
							safi_t safi, const struct prefix *p,
							struct bgp_cfg_out *out);

/*
 * bgp_af_aggregate_set(): the aggregate of the prefix p (masked by the
 * caller) with the values given. The arguments are those of the classic
 * helper (rmap and suppress_map NULL: none). Asks no rule: the caller
 * asks bgp_af_aggregate_summary_only_rule() and
 * bgp_af_aggregate_prefix_rule() first.
 * - The same values in place: BGP_CFG_OK, nothing done.
 * - Other values in place: the text "There is already same aggregate
 *   network.", then the old aggregate is removed with
 *   bgp_af_aggregate_unset() (by p, the prefix parsed once). Its refusal
 *   gives "Error deleting aggregate." and BGP_CFG_REFUSED, nothing
 *   removed (from reading: bgp_af_aggregate_unset() finds the node that
 *   bgp_node_get() returned with the aggregate on it, so it does not
 *   refuse there).
 * - The new aggregate is stored. With `bgp reject-as-sets` and as_set the
 *   text "Ignoring as-set because `bgp reject-as-sets` is enabled." and a
 *   log, as_set is stored all the same (kept). Then
 *   bgp_aggregate_route(). When it answers false the new aggregate is
 *   taken out and freed: BGP_CFG_STORED_REFUSED when an old one was
 *   removed before (the state then: no aggregate of p, the old one
 *   removed, kept: the classic CLI printed the text of the replacement
 *   and answered CMD_WARNING_CONFIG_FAILED), else BGP_CFG_REFUSED (no
 *   aggregate of p, as before). A second call finds no aggregate.
 * - Else bgp_upa_originate_all() when upa became enabled,
 *   bgp_upa_withdraw_all() when it became disabled (against the old
 *   aggregate, none: disabled).
 *
 * bgp_af_aggregate_unset(): the rule with the aggregate of p in place,
 * BGP_CFG_REFUSED with its text when there is none. Else
 * bgp_aggregate_delete(), the count of the aggregate set to 0,
 * bgp_aggregate_install() with it, and the aggregate taken out of the
 * table and freed.
 */
extern enum bgp_cfg_result
bgp_af_aggregate_set(struct bgp *bgp, afi_t afi, safi_t safi, const struct prefix *p,
		     const char *rmap, uint8_t summary_only, uint8_t as_set, uint8_t origin,
		     bool match_med, const char *suppress_map, bool upa_enabled, bool upa_drop,
		     uint32_t upa_max_routes, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_af_aggregate_unset(struct bgp *bgp, afi_t afi, safi_t safi,
						  const struct prefix *p, struct bgp_cfg_out *out);


/* Redistribution, maximum-paths, prefer-global, upa. */


#endif /* _FRR_BGP_AF_CFG_H */
