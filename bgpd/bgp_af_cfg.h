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
 * rules at the places of the classic code. With an RD the node of the RD
 * and its table are there while the RD has a network, and the set refuses
 * behind bgp_node_get() of the prefix.
 */

/*
 * Rule: the removal of a network finds the prefix in the table. With an
 * RD the same rule and text where the RD has no network: the classic code
 * refused "% Can't find static route RD specified" for an RD that never
 * had one, and kept the node of an RD that had one, so its answer
 * depended on what was configured before.
 */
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
 * the others), rd_str (the set only) its text as given: a new network
 * stores it as the RD's text (prd_pretty).
 *
 * bgp_af_network_set(): label is the label of vpn and evpn
 * (MPLS_INVALID_LABEL: none). label_index BGP_INVALID_LABEL_INDEX: none.
 * esi, routermac and gw_ip are used in SAFI_EVPN only (NULL: none).
 * With an RD: the node of the RD and its table are made when they are
 * not there (the node holds one lock while the RD has a network). Then the
 * node of p (bgp_node_get()). A network in place: the rule of the label
 * index, BGP_CFG_REFUSED with its text when it refuses. Nothing was made
 * then: the network in place means that its table and the node of the RD
 * were there. Else backdoor, the label (vpn and evpn) and the route-map
 * are written (no route-map: the one in place is removed), as are the
 * evpn values (NULL: the one in place is removed). A new network is stored with all
 * of them. Then the network is
 * valid. bgp_static_withdraw() (with no RD) when a valid network changes
 * its backdoor, and bgp_static_update() when it is no backdoor.
 *
 * bgp_af_network_unset(): label_index and rmap as given with the removal
 * (BGP_INVALID_LABEL_INDEX, NULL: none). The rules in the order of the
 * classic code, each refusal BGP_CFG_REFUSED with its text and nothing
 * removed. Then bgp_static_withdraw() (with the RD for vpn and evpn) when
 * the network is no backdoor, and the network is freed and taken out of
 * the table; with an RD, the RD's table and node go with its last
 * network. prd is not const because bgp_static_withdraw() takes none.
 */
extern enum bgp_cfg_result bgp_af_network_set(struct bgp *bgp, afi_t afi, safi_t safi,
					      const struct prefix *p, const struct prefix_rd *prd,
					      const char *rd_str, mpls_label_t label,
					      const char *rmap, int backdoor, uint32_t label_index,
					      const esi_t *esi, const struct ethaddr *routermac,
					      const struct prefix *gw_ip, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_af_network_unset(struct bgp *bgp, afi_t afi, safi_t safi,
						const struct prefix *p, struct prefix_rd *prd,
						uint32_t label_index, const char *rmap,
						struct bgp_cfg_out *out);

/*
 * Aggregates: bgp->aggregate[afi][safi]. The classic helpers
 * bgp_aggregate_set() and bgp_aggregate_unset() in bgp_route.c keep their
 * names, their vty and the parse of the prefix ("Malformed prefix"). The
 * two handlers stay as they are.
 * CLI: [no] aggregate-address <A.B.C.D/M$prefix|A.B.C.D$addr A.B.C.D$mask> [{as-set$as_set_s|summary-only$summary_only|route-map RMAP_NAME$rmap_name|origin <egp|igp|incomplete>$origin_s|matching-MED-only$match_med|suppress-map RMAP_NAME$suppress_map|upa$upa [drop$upa_drop] [max-routes (1-65535)$upa_max_routes]}]
 * CLI: [no] aggregate-address X:X::X:X/M$prefix [{as-set$as_set_s|summary-only$summary_only|route-map RMAP_NAME$rmap_name|origin <egp|igp|incomplete>$origin_s|matching-MED-only$match_med|suppress-map RMAP_NAME$suppress_map|upa$upa [drop$upa_drop] [max-routes (1-65535)$upa_max_routes]}]
 * (the two strings stand in the source over several lines)
 */

/* Rule: the removal finds an aggregate of the prefix. */
extern enum bgp_cfg_result bgp_af_aggregate_unset_rule(bool configured, struct bgp_cfg_out *out);

/*
 * bgp_af_aggregate_set(): the aggregate of the prefix p (masked by the
 * caller) with the values given. The arguments are those of the classic
 * helper (rmap and suppress_map NULL: none). Asks no rule: the caller
 * refuses summary-only with a suppress-map, and a host prefix, first.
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
 * - Else bgp_upa_originate_all() when the new aggregate has upa (an old
 *   one took its UPA back at its removal).
 *
 * bgp_af_aggregate_unset(): the rule with the aggregate of p in place,
 * BGP_CFG_REFUSED with its text when there is none. Else
 * bgp_upa_withdraw_all() when the aggregate has upa (a prefix the global
 * UPA wants is handed to it), bgp_aggregate_delete(), the count of the
 * aggregate set to 0, bgp_aggregate_install() with it, and the aggregate
 * taken out of the table and freed.
 */
extern enum bgp_cfg_result
bgp_af_aggregate_set(struct bgp *bgp, afi_t afi, safi_t safi, const struct prefix *p,
		     const char *rmap, uint8_t summary_only, uint8_t as_set, uint8_t origin,
		     bool match_med, const char *suppress_map, bool upa_enabled, bool upa_drop,
		     uint32_t upa_max_routes, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_af_aggregate_unset(struct bgp *bgp, afi_t afi, safi_t safi,
						  const struct prefix *p, struct bgp_cfg_out *out);

/*
 * The table-map of an address family: bgp->table_map[afi][safi]. The
 * classic helpers bgp_table_map_set() and bgp_table_map_unset() in
 * bgp_route.c keep their names and their vty and call the setters below.
 * The two handlers stay as they are.
 * CLI: table-map WORD
 * CLI: no table-map WORD
 *
 * bgp_af_table_map_set(): name (not NULL) replaces the name in place, the
 * route-map is looked up by name with route_map_lookup_by_name(), which
 * prints no warning for a route-map that is not there (kept), and the
 * counters of the old and the new route-map are moved. No refusal.
 * bgp_af_table_map_unset(): the name and the route-map are removed,
 * whatever name the command gave (kept: the classic handler does not
 * compare it), also when none was there. No refusal.
 * Both then call bgp_zebra_announce_table(bgp, afi, safi) when
 * bgp_fibupd_safi(safi), also when the value was in place already.
 */
extern enum bgp_cfg_result bgp_af_table_map_set(struct bgp *bgp, afi_t afi, safi_t safi,
						const char *name);
extern enum bgp_cfg_result bgp_af_table_map_unset(struct bgp *bgp, afi_t afi, safi_t safi);

/*
 * The distances of an address family: bgp->distance_ebgp, distance_ibgp and
 * distance_local of [afi][safi].
 *
 * bgp_af_distance_write(): the write of the three, without the walk: true
 * where a value changed. A caller that changes more of the family's
 * distances at once (the model: the three and distance-by-source in one
 * commit) calls bgp_announce_routes_distance_update() once after all of
 * them.
 */
extern bool bgp_af_distance_write(struct bgp *bgp, afi_t afi, safi_t safi, uint8_t distance_ebgp,
				  uint8_t distance_ibgp, uint8_t distance_local);

/*
 * The distances of an IP source prefix: bgp->distance_table[afi][safi],
 * one table per instance and family. A command in VRF RED changes RED
 * only; the deletion of an instance empties its own tables
 * (bgp_address_family_distance_delete(), called by bgp_delete()). The
 * setters do not tell zebra: a caller tells it once per changed family
 * with bgp_announce_routes_distance_update() (bgp_route.c). The classic
 * helpers bgp_distance_set() and bgp_distance_unset() in bgp_route.c keep
 * their names, their vty and the parse of the prefix ("Malformed prefix"
 * and CMD_WARNING_CONFIG_FAILED), and call it after each change. The
 * eight handlers stay as they are, and they answer CMD_SUCCESS whatever
 * their helper returns (kept): a refusal prints its text and the command
 * succeeds.
 * CLI: distance (1-255) A.B.C.D/M
 * CLI: no distance (1-255) A.B.C.D/M
 * CLI: distance (1-255) A.B.C.D/M WORD
 * CLI: no distance (1-255) A.B.C.D/M WORD
 * CLI: distance (1-255) X:X::X:X/M
 * CLI: no distance (1-255) X:X::X:X/M
 * CLI: distance (1-255) X:X::X:X/M WORD
 * CLI: no distance (1-255) X:X::X:X/M WORD
 */

/*
 * Rule: the removal finds an entry of the prefix (configured) whose
 * distance is the one the command gave. The texts have no "% " (kept).
 */
extern enum bgp_cfg_result bgp_af_distance_source_unset_rule(bool configured, int distance,
							     int configured_distance,
							     struct bgp_cfg_out *out);
/*
 * bgp_af_distance_source_set(): the entry of p (the node of bgp_node_get(),
 * which masks the prefix) is made when there is none, then its distance is
 * written and its access-list name replaced by access_list (NULL: none, the
 * one in place is removed). No refusal, no call out.
 *
 * bgp_af_distance_source_unset(): the entry of p and distance as in the
 * check; the rule's refusal is BGP_CFG_REFUSED with its text and nothing
 * removed. Else the entry is freed and taken out of the table. The
 * access-list name the command gave is not looked at (kept), so it takes
 * none.
 */
extern enum bgp_cfg_result bgp_af_distance_source_set(struct bgp *bgp, afi_t afi, safi_t safi,
						      const struct prefix *p, uint8_t distance,
						      const char *access_list);
extern enum bgp_cfg_result bgp_af_distance_source_unset(struct bgp *bgp, afi_t afi, safi_t safi,
							const struct prefix *p, int distance,
							struct bgp_cfg_out *out);

/*
 * bgp_af_dampening_set(): bgp_damp_enable() (bgp_damp.c) with half and max
 * in seconds. bgp_af_dampening_unset(): bgp_damp_disable(). No refusal:
 * the classic handlers answered the result of these two as their code,
 * and both return 0 on every path (bgp_damp.c, read).
 */
extern enum bgp_cfg_result bgp_af_dampening_set(struct bgp *bgp, afi_t afi, safi_t safi,
						time_t half, unsigned int reuse,
						unsigned int suppress, time_t max);
extern enum bgp_cfg_result bgp_af_dampening_unset(struct bgp *bgp, afi_t afi, safi_t safi);

/* Redistribution, prefer-global, upa. */

/*
 * The redistribution of the routes of another protocol into an address
 * family of an instance (struct bgp_redist in bgp->redist[afi][type], one
 * entry per instance of the protocol). The handlers of bgp_vty.c keep
 * their parse: the route type from its token (proto_redistnum(), "%
 * Invalid route type"), the protocol of the forms with an instance, the
 * numbers, and the lookup of the route-map by its name
 * (route_map_lookup_warn_noexist(), whose note goes to a shell session
 * only). The IPv4 handlers hand AFI_IP in every node they are installed
 * in (address-family ipv4 unicast, and the router node for the hidden
 * aliases), the IPv6 ones AFI_IP6.
 *
 * CLI: "redistribute " FRR_IP_REDIST_STR_BGPD
 * CLI: "redistribute " FRR_IP_REDIST_STR_BGPD " route-map RMAP_NAME"
 * CLI: "redistribute " FRR_IP_REDIST_STR_BGPD " metric (0-4294967295)"
 * CLI: "redistribute " FRR_IP_REDIST_STR_BGPD " route-map RMAP_NAME metric (0-4294967295)"
 * CLI: "redistribute " FRR_IP_REDIST_STR_BGPD " metric (0-4294967295) route-map RMAP_NAME"
 * CLI: redistribute <ospf|table|table-direct> (1-65535)
 * CLI: redistribute <ospf|table|table-direct> (1-65535) route-map RMAP_NAME
 * CLI: redistribute <ospf|table|table-direct> (1-65535) metric (0-4294967295)
 * CLI: redistribute <ospf|table|table-direct> (1-65535) route-map RMAP_NAME metric (0-4294967295)
 * CLI: redistribute <ospf|table|table-direct> (1-65535) metric (0-4294967295) route-map RMAP_NAME
 * CLI: "redistribute " FRR_IP6_REDIST_STR_BGPD
 * CLI: "redistribute " FRR_IP6_REDIST_STR_BGPD " route-map RMAP_NAME"
 * CLI: "redistribute " FRR_IP6_REDIST_STR_BGPD " metric (0-4294967295)"
 * CLI: "redistribute " FRR_IP6_REDIST_STR_BGPD " route-map RMAP_NAME metric (0-4294967295)"
 * CLI: "redistribute " FRR_IP6_REDIST_STR_BGPD " metric (0-4294967295) route-map RMAP_NAME"
 * CLI: redistribute table-direct (1-65535)$table_id [{metric$metric (0-4294967295)$metric_val|route-map WORD$rmap}]
 * CLI: no redistribute <ospf|table|table-direct> (1-65535) [{metric (0-4294967295)|route-map RMAP_NAME}]
 * CLI: "no redistribute " FRR_IP_REDIST_STR_BGPD " [{metric (0-4294967295)|route-map RMAP_NAME}]"
 * CLI: no redistribute table-direct (1-65535)$table_id [{metric (0-4294967295)|route-map WORD}]
 * CLI: "no redistribute " FRR_IP6_REDIST_STR_BGPD " [{metric (0-4294967295)|route-map RMAP_NAME}]"
 */

/*
 * What a redistribute command does with the route-map or the metric of the
 * entry: the command names it (GIVE), or does not name it and removes what
 * the entry has (REMOVE, every form but one), or does not name it and keeps
 * what the entry has (KEEP, the IPv6 form of table-direct, kept).
 */
struct route_map;

enum bgp_af_redistribute_option {
	BGP_AF_REDISTRIBUTE_REMOVE = 0,
	BGP_AF_REDISTRIBUTE_GIVE,
	BGP_AF_REDISTRIBUTE_KEEP,
};

/*
 * The setter of every set form: bgp_redist_add() for (afi, type,
 * instance), then the route-map step and the metric step, in the order
 * metric_first says (each handler passes the order of its classic body:
 * the metric first for the forms that name only a route-map and for the
 * forms that name the metric before the route-map), then
 * bgp_redistribute_set() with whether either step changed the entry. The
 * route-map step: GIVE calls bgp_redistribute_rmap_set() with rmap_name
 * (the name as typed) and route_map (what the handler's lookup found, NULL
 * for none), REMOVE calls bgp_redistribute_rmap_unset(). The metric step:
 * GIVE calls bgp_redistribute_metric_set() with metric, REMOVE
 * bgp_redistribute_metric_unset(). KEEP calls nothing. rmap_name and
 * route_map are read only with GIVE, metric only with GIVE.
 *
 * BGP_CFG_OK: bgp_redistribute_set() answered CMD_SUCCESS.
 * BGP_CFG_STORED_WARNED: bgp_redistribute_set() answered CMD_WARNING, which
 * it does only when it was told that nothing changed and found the
 * registration of the type (and instance) for the VRF of bgp in place in
 * the process's zclient. The entry with the route-map and the metric of
 * the command is in place then (written before, or as it was), and the
 * registration is in place (kept: the classic CLI answered CMD_WARNING
 * without a text). The registration of an instance of a protocol (ospf,
 * table) is one per process and afi, not per VRF: an entry of another
 * instance gets the warning, its own entry written.
 */
extern enum bgp_cfg_result
bgp_af_redistribute_set(struct bgp *bgp, afi_t afi, int type, unsigned short instance,
			enum bgp_af_redistribute_option rmap_option, const char *rmap_name,
			struct route_map *route_map, enum bgp_af_redistribute_option metric_option,
			uint32_t metric, bool metric_first);
/*
 * The setter of every removal: bgp_redistribute_unset() for (afi, type,
 * instance), whatever route-map or metric the command named (kept: the
 * classic handlers ignore them). Always BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_af_redistribute_unset(struct bgp *bgp, afi_t afi, int type,
						     unsigned short instance);

/*
 * nexthop prefer-global of an address family
 * (bgp->nexthop_prefer_global[afi][safi]): installed in IPv6 unicast,
 * multicast and labeled-unicast.
 *
 * CLI: [no] nexthop prefer-global
 */

/*
 * The families that have the setting: IPv6 unicast, multicast and
 * labeled-unicast. In this header because the writer of the configuration
 * in bgp_vty.c uses it too.
 */
static inline bool bgp_nexthop_prefer_global_supported(afi_t afi, safi_t safi)
{
	return (afi == AFI_IP6 && BGP_IPV6_SAFI_SUPPORTS_NEXTHOP_PREFER_GLOBAL(safi));
}

/*
 * The setters write true (set) or false (unset, also where the profile's
 * default is true: the classic `no` form stores false), and only when the
 * value is another, then call bgp_clear_soft_in() (bgp_clear.h) for bgp,
 * afi and safi. Always BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_af_nexthop_prefer_global_set(struct bgp *bgp, afi_t afi,
							    safi_t safi);
extern enum bgp_cfg_result bgp_af_nexthop_prefer_global_unset(struct bgp *bgp, afi_t afi,
							      safi_t safi);

/*
 * The UPA of an address family (bgp->upa_enabled, upa_drop and
 * upa_max_routes [afi][safi]): installed in IPv4 and IPv6 unicast.
 *
 * CLI: upa originate-all
 * CLI: no upa originate-all
 */

/*
 * The set writes upa_enabled, then calls bgp_upa_originate_global(), also
 * when it was enabled already (kept). The removal calls
 * bgp_upa_withdraw_global() while upa_enabled is still set, then clears
 * it. Both BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_af_upa_originate_all_set(struct bgp *bgp, afi_t afi, safi_t safi);
extern enum bgp_cfg_result bgp_af_upa_originate_all_unset(struct bgp *bgp, afi_t afi, safi_t safi);

/*
 * CLI: upa max-routes (1-4294967295)$max
 * CLI: no upa max-routes [(1-4294967295)]
 *
 * The set writes max, the removal 0 (unlimited), whatever number the
 * removal names (kept). Neither takes back or originates (kept: the cap
 * reaches the routes at the next origination). Always BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_af_upa_max_routes_set(struct bgp *bgp, afi_t afi, safi_t safi,
						     uint32_t max);
extern enum bgp_cfg_result bgp_af_upa_max_routes_unset(struct bgp *bgp, afi_t afi, safi_t safi);

/*
 * CLI: upa drop
 * CLI: no upa drop
 *
 * The set writes upa_drop true, the removal false, then, where upa_enabled
 * is set, bgp_upa_withdraw_global() and bgp_upa_originate_global(), also
 * when the value was in place (kept). Always BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_af_upa_drop_set(struct bgp *bgp, afi_t afi, safi_t safi);
extern enum bgp_cfg_result bgp_af_upa_drop_unset(struct bgp *bgp, afi_t afi, safi_t safi);

/*
 * The BGP-only fabric topology of BGP-LS (bgp->ls_info->enable_distribution
 * and instance_id): the sessions as links, the routers as nodes and the
 * unicast routes as prefixes, advertised in the link-state family of the
 * default instance.
 *
 * CLI: distribute bgp-fabric-link-state [instance-id WORD]
 * CLI: no distribute bgp-fabric-link-state [instance-id WORD]
 *
 * The set does nothing where the distribution runs with instance_id
 * already. Where it runs with another, it withdraws every route it made
 * (bgp_ls_withdraw_all()) before the new identifier is written. Then it
 * subscribes to every IPv6 route of zebra (the redistribution of
 * ZEBRA_ROUTE_ALL, which feeds static SRv6 SIDs to BGP-LS), asks zebra
 * for the SRv6 locators and exports the topology
 * (bgp_ls_export_bgp_topology()). The removal, where the distribution
 * runs, ends the subscription, clears both values and withdraws every
 * route it made. BGP_CFG_OK; BGP_CFG_REFUSED where bgp has no BGP-LS
 * (a hidden instance).
 */
extern enum bgp_cfg_result bgp_af_ls_distribute_set(struct bgp *bgp, uint64_t instance_id,
						    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_af_ls_distribute_unset(struct bgp *bgp);

#endif /* _FRR_BGP_AF_CFG_H */
