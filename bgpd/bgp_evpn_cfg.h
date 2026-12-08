// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the EVPN area: the commands of the l2vpn evpn node
 * of an instance, of its vni node, the RD and route-targets of a VRF, and
 * the hidden test hooks of an ES.
 *
 * Three kinds of functions, none knows a vty:
 *
 * A rule (_rule) decides over the few typed facts it is given. It gets no
 * instance, so it serves the running state and a candidate configuration
 * alike. A rule about a change gets the previous value as an argument of
 * its own.
 *
 * A classic adapter (_check) is the check of one classic command: it
 * reads the facts from the running state and asks the rules in the order
 * the classic handler refused in.
 *
 * A setter (_set, _unset) changes the state and does the side effects.
 * The caller runs the check first and calls the setter only after
 * BGP_CFG_OK.
 *
 * A rule and an adapter may modify only the output of the caller
 * (struct bgp_cfg_out) and its backing storage. Where an adapter takes an
 * instance or a VNI without const, it is because a function it reads
 * through takes none: const is not the proof.
 *
 * The "CLI:" line above a group is the command string of the DEFUN or
 * DEFPY with its $name bindings, search for it to get from a command to
 * its functions.
 */

#ifndef _FRR_BGP_EVPN_CFG_H
#define _FRR_BGP_EVPN_CFG_H

#include "ipaddr.h"
#include "prefix.h"
#include "vxlan.h"

#include "bgpd/bgp_cfg.h"
#include "bgpd/bgpd.h"
/* bgp_evpn_private.h needs these first, as bgp_evpn_irb.c includes them */
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"

struct ecommunity;

/*
 * The commands of the l2vpn evpn node of an instance. Where a setter
 * writes the state of the process (bgp_mh_info) it takes no instance: the
 * classic handler writes that state from the node of any instance, and so
 * does the setter.
 */

/*
 * Rules.
 *
 * dup-addr-detection is a command of the instance with EVPN on
 * (advertise-all-vni): evpn_enabled. The refusal is CMD_WARNING in the
 * classic CLI: BGP_CFG_WARNED.
 */
extern enum bgp_cfg_result bgp_evpn_dad_rule(bool evpn_enabled, struct bgp_cfg_out *out);

/*
 * enable-resolve-overlay-index and ead-es-route-target are commands of the
 * EVPN instance: evpn_instance is what each classic handler asked (the
 * instance is the EVPN instance of the process, or it has EVPN on). The
 * commands of the VNI node ask it too, with EVPN on in the instance
 * (bgp_evpn_vni_enabled_check()). The refusal is CMD_WARNING
 * in the classic CLI: BGP_CFG_WARNED.
 */
extern enum bgp_cfg_result bgp_evpn_instance_rule(bool evpn_instance, struct bgp_cfg_out *out);

/*
 * mac-vrf soo. has_evpn: the process has an EVPN instance with its EVPN
 * information, else BGP_CFG_WARNED without a text (both forms).
 * is_evpn (the set only): the instance of the command is that instance,
 * else BGP_CFG_REFUSED naming it (evpn_name, its name_pretty).
 */
extern enum bgp_cfg_result bgp_evpn_macvrf_soo_set_rule(bool has_evpn, bool is_evpn,
							const char *evpn_name,
							struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_macvrf_soo_unset_rule(bool has_evpn, struct bgp_cfg_out *out);

/*
 * advertise <ipv4|ipv6> <unicast|multicast|vpn>: the address family and
 * the options the command gave, in the order of the classic handler, each
 * refusal BGP_CFG_WARNED (CMD_WARNING). The set refuses another afi than
 * IPv4 and IPv6, another safi than unicast and vpn, then gateway-ip with
 * vpn, then skip-evpn-imported with vpn. The removal refuses the same afi
 * and safi, then skip-evpn-imported with vpn, then gateway-ip with vpn.
 */
extern enum bgp_cfg_result bgp_evpn_advertise_type5_set_rule(afi_t afi, safi_t safi,
							     bool gateway_ip,
							     bool skip_evpn_imported,
							     struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_advertise_type5_unset_rule(afi_t afi, safi_t safi,
							       bool gateway_ip,
							       bool skip_evpn_imported,
							       struct bgp_cfg_out *out);

/*
 * advertise-pip is a command of an instance that is not the EVPN instance
 * (an L3VNI VRF): l3vni_vrf is false for no instance and for an instance
 * with EVPN on. BGP_CFG_REFUSED.
 */
extern enum bgp_cfg_result bgp_evpn_advertise_pip_rule(bool l3vni_vrf, struct bgp_cfg_out *out);

/*
 * no advertise-pip ip A [mac M]: the address and the MAC the removal names
 * must be the static ones. ip_differs: an address other than 0.0.0.0 was
 * named and is not the static one. mac_differs: a MAC other than all zero
 * was named and is not the static one. The address first, BGP_CFG_REFUSED.
 */
extern enum bgp_cfg_result bgp_evpn_advertise_pip_ip_unset_rule(bool ip_differs, bool mac_differs,
								struct bgp_cfg_out *out);

/*
 * Classic adapters and setters.
 */

/*
 * CLI: [no$no] flooding <disable$disable|head-end-replication$her>
 *
 * The BUM handling of the instance (bgp->vxlan_flood_ctrl), through the
 * domain primitive: when it changes, it is written and
 * bgp_evpn_flood_control_change() is called; when it is in place,
 * nothing. The removal sets head-end replication when the mode it names
 * (named) is the one in place; another named mode changes nothing and
 * gives BGP_EVPN_VALUE_MISMATCH with BGP_CFG_OK (as
 * `no dup-addr-detection`).
 */
extern enum bgp_cfg_result bgp_evpn_flooding_set(struct bgp *bgp,
						 enum vxlan_flood_control flood_ctrl);
extern enum bgp_cfg_result bgp_evpn_flooding_unset(struct bgp *bgp, enum vxlan_flood_control named,
						   struct bgp_cfg_out *out);

/*
 * CLI: autort rfc8365-compatible
 * CLI: no autort rfc8365-compatible
 *
 * The RFC 8365 derivation of the automatic route-targets of the instance,
 * per direction (bgp->autort_rfc8365_import, _export): the set turns on,
 * the removal turns off the directions that are true. When one of them
 * changed, the setter calls bgp_evpn_handle_autort_change() once. The
 * deprecated commands give both directions. The classic handler prints the
 * note that the command is deprecated before it calls the setter. No
 * check.
 */
extern enum bgp_cfg_result bgp_evpn_autort_rfc8365_set(struct bgp *bgp, bool import, bool export);
extern enum bgp_cfg_result bgp_evpn_autort_rfc8365_unset(struct bgp *bgp, bool import, bool export);

/*
 * CLI: default-originate <ipv4$ipv4 | ipv6$ipv6>
 * CLI: no default-originate <ipv4$ipv4 | ipv6$ipv6>
 *
 * The flag that the instance originates the EVPN default route of afi
 * (AFI_IP or AFI_IP6). When it changes and the L3VNI of the instance is
 * live (is_l3vni_live()), the setter calls
 * bgp_evpn_install_uninstall_default_route() for unicast of afi. When it is
 * in place, nothing. No check.
 */
extern enum bgp_cfg_result bgp_evpn_default_originate_set(struct bgp *bgp_vrf, afi_t afi);
extern enum bgp_cfg_result bgp_evpn_default_originate_unset(struct bgp *bgp_vrf, afi_t afi);

/*
 * CLI: dup-addr-detection [max-moves (2-1000)$max_moves_val time (2-1800)$time_val]
 * CLI: dup-addr-detection freeze <permanent |(30-3600)$freeze_time_val>
 * CLI: no dup-addr-detection [max-moves (2-1000)$max_moves_val time (2-1800)$time_val | freeze <permanent$permanent_val | (30-3600)$freeze_time_val>]
 *
 * Duplicate address detection of the instance (bgp->evpn_info). The check
 * of each form asks bgp_evpn_dad_rule() whether the instance has EVPN on.
 *
 * Every form goes through the domain primitive: zebra is
 * told (bgp_zebra_dup_addr_detection()) only when the set changed.
 *
 * bgp_evpn_dad_set(): turns detection on and writes the maximum of moves
 * and the time that are not 0 (0: not given). bgp_evpn_dad_freeze_set():
 * turns detection and the freeze on with freeze_time (0: permanent).
 *
 * bgp_evpn_dad_unset(), the form without values: when detection is on, it
 * turns detection and the freeze off, writes the defaults and calls
 * bgp_zebra_dup_addr_detection(). When it is off, nothing.
 *
 * bgp_evpn_dad_limits_unset() and bgp_evpn_dad_freeze_unset(), the forms
 * with values: each value named (not 0, freeze_time 0 names the permanent
 * freeze) must be the configured one, else out gets "% Value does not
 * match with config" and the setter returns BGP_CFG_OK (the classic code
 * is CMD_SUCCESS) and changes nothing. All values are compared before any
 * is reset. When all match, they are reset in one
 * change.
 */
extern enum bgp_cfg_result bgp_evpn_dad_set_check(const struct bgp *bgp, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_dad_set(struct bgp *bgp, uint32_t max_moves, uint32_t dad_time);
extern enum bgp_cfg_result bgp_evpn_dad_freeze_set(struct bgp *bgp, uint32_t freeze_time);
extern enum bgp_cfg_result bgp_evpn_dad_unset_check(const struct bgp *bgp, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_dad_unset(struct bgp *bgp);
extern enum bgp_cfg_result bgp_evpn_dad_limits_unset(struct bgp *bgp, uint32_t max_moves,
						     uint32_t dad_time, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_dad_freeze_unset(struct bgp *bgp, uint32_t freeze_time,
						     struct bgp_cfg_out *out);

/*
 * CLI: mac-vrf soo ASN:NN_OR_IP-ADDRESS:NN$soo
 * CLI: no mac-vrf soo [ASN:NN_OR_IP-ADDRESS:NN$soo]
 *
 * The MAC-VRF Site-of-Origin of the EVPN instance of the process
 * (bgp_get_evpn()). The check of the set refuses unless bgp is that
 * instance, the check of the removal only asks that there is one. The
 * handler parses the value after the check.
 *
 * Both setters are handed the EVPN instance and call
 * bgp_evpn_handle_global_macvrf_soo_change() for it: the set with soo,
 * which the setter TAKES (that function stores it or frees it), the
 * removal with NULL. The check of the removal is the one of the set (the
 * instance of the command is the EVPN instance), and a removal that names
 * a value (named, NULL for none) other than the one in place changes
 * nothing and gives BGP_EVPN_VALUE_MISMATCH with BGP_CFG_OK. The caller
 * keeps named.
 */
extern enum bgp_cfg_result bgp_evpn_macvrf_soo_set_check(const struct bgp *bgp,
							 struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_macvrf_soo_set(struct bgp *bgp_evpn, struct ecommunity *soo);
extern enum bgp_cfg_result bgp_evpn_macvrf_soo_unset_check(const struct bgp *bgp,
							   struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_macvrf_soo_unset(struct bgp *bgp_evpn,
						     const struct ecommunity *named,
						     struct bgp_cfg_out *out);

/*
 * CLI: advertise <ipv4|ipv6> <unicast|multicast|vpn> [gateway-ip] [route-map RMAP_NAME$rmap_name] [skip-evpn-imported$skip_evpn_imported]
 * CLI: no advertise <ipv4|ipv6> <unicast|multicast|vpn> [gateway-ip$gateway_ip] [route-map RMAP_NAME$rmap_name] [skip-evpn-imported$skip_evpn_imported]
 *
 * The type-5 routes of the instance for afi and safi (unicast or vpn).
 * The handler asks the rule of the form (no state is read). rmap_name:
 * NULL for none.
 *
 * The set turns the advertisement on, moves it to the gateway IP overlay
 * index (gateway_ip, never back), sets the route-map and turns
 * skip-evpn-imported on (never off). When all of that is in place, nothing.
 * Else, in this order: bgp_evpn_withdraw_type5_routes() when the instance
 * advertised and the route-map or the overlay index changes; when
 * skip-evpn-imported comes on, bgp_evpn_withdraw_imported_type5_leaked_routes()
 * if it advertised, and the flag; the route-map name and map are released
 * when it changes; the flags; bgp_addpath_type_changed() when the overlay
 * index changed; the new route-map (route_map_lookup_by_name()); and
 * bgp_evpn_advertise_type5_routes() when the instance advertises now
 * (advertise_type5_routes_bestpath() or _multipath(), so with an L3VNI for
 * unicast) and it did not before or the route-map or index changed.
 *
 * The removal with an option (skip-evpn-imported, a route-map, gateway-ip)
 * takes away each option named that is in place, the advertisement stays:
 * skip-evpn-imported off and bgp_evpn_advertise_type5_routes() when the
 * instance advertises; a route-map of that name withdrawn
 * (bgp_evpn_withdraw_type5_routes()), released and advertised again when
 * the advertisement is on; gateway-ip back to no overlay index with a
 * withdrawal, bgp_addpath_type_changed() and an advertisement. The
 * removal without an option withdraws and turns the advertisement off when
 * it is on (bgp_addpath_type_changed() when it had gateway-ip), turns
 * skip-evpn-imported off for unicast and releases the route-map.
 */
extern enum bgp_cfg_result bgp_evpn_advertise_type5_set(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
							bool gateway_ip, const char *rmap_name,
							bool skip_evpn_imported);
extern enum bgp_cfg_result bgp_evpn_advertise_type5_unset(struct bgp *bgp_vrf, afi_t afi,
							  safi_t safi, bool gateway_ip,
							  const char *rmap_name,
							  bool skip_evpn_imported);

/*
 * CLI: [no$no] use-es-l3nhg
 * CLI: [no$no] disable-ead-evi-rx
 * CLI: [no$no] disable-ead-evi-tx
 * CLI: [no$no] ead-es-frag evi-limit (1-1000)$limit
 *
 * Multihoming settings of the process (bgp_mh_info). Only the EVPN
 * instance of the process (bgp_get_evpn()) sets them: the check of each
 * command refuses another instance (bgp_evpn_instance_rule()), the
 * running configuration writes them under the EVPN instance only, and
 * they end at each change of the EVPN instance (bgp_set_evpn()).
 *
 * Each goes through the domain primitive.
 *
 * use-es-l3nhg: host_routes_use_l3nhg on (set) or off (removal); the ES
 * NHGs go to zebra or leave it and the ES host routes are installed again
 * (bgp_evpn_mh_use_l3nhg_change()).
 *
 * disable-ead-evi-rx (-tx): the set turns the receipt (the sending) of
 * EAD-EVI routes off, the removal on. When it changes, the setter writes it
 * and calls bgp_evpn_switch_ead_evi_rx() (_tx()). When it is in place,
 * nothing.
 *
 * ead-es-frag evi-limit: the EVIs per EAD-ES fragment, limit (1 to 1000),
 * the local ESes fragmented again (bgp_evpn_mh_evi_per_es_frag_change()).
 * The removal writes BGP_EVPN_MAX_EVI_PER_ES_FRAG when the limit it names
 * is the one in place, else changes nothing and gives
 * BGP_EVPN_VALUE_MISMATCH with BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_evpn_mh_settings_check(const struct bgp *bgp,
						      struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_use_es_l3nhg_set(void);
extern enum bgp_cfg_result bgp_evpn_use_es_l3nhg_unset(void);
extern enum bgp_cfg_result bgp_evpn_disable_ead_evi_rx_set(void);
extern enum bgp_cfg_result bgp_evpn_disable_ead_evi_rx_unset(void);
extern enum bgp_cfg_result bgp_evpn_disable_ead_evi_tx_set(void);
extern enum bgp_cfg_result bgp_evpn_disable_ead_evi_tx_unset(void);
extern enum bgp_cfg_result bgp_evpn_ead_es_frag_evi_limit_set(uint32_t limit);
extern enum bgp_cfg_result bgp_evpn_ead_es_frag_evi_limit_unset(uint32_t named,
								struct bgp_cfg_out *out);

/*
 * CLI: [no$no] enable-resolve-overlay-index
 *
 * The check refuses unless bgp is the EVPN instance of the process
 * (bgp_evpn_instance_rule()). When the setting changes, the set turns it on
 * and then calls bgp_evpn_handle_resolve_overlay_index_set() for each VNI
 * of the instance (hash_iterate()), the removal calls
 * bgp_evpn_handle_resolve_overlay_index_unset() for each and then turns it
 * off. When it is in place, nothing.
 */
extern enum bgp_cfg_result bgp_evpn_resolve_overlay_index_set_check(const struct bgp *bgp,
								    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_resolve_overlay_index_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_evpn_resolve_overlay_index_unset_check(const struct bgp *bgp,
								      struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_resolve_overlay_index_unset(struct bgp *bgp);

/*
 * CLI: [no$no] advertise-pip [ip <A.B.C.D> [mac <X:X:X:X:X:X|X:X:X:X:X:X/M>]]
 *
 * The primary IP and MAC of an L3VNI VRF instance (bgp_vrf->evpn_info).
 * Every check first asks bgp_evpn_advertise_pip_rule(); bgp_vrf may be
 * NULL there (no instance: refused). ip: an address of either family (the
 * command gives an IPv4 one), none or the unspecified address for none.
 * mac: all zero for none.
 *
 * bgp_evpn_advertise_pip_set(), the form without values: when the
 * advertisement is on, nothing; else as bgp_evpn_advertise_pip_ip_set()
 * with neither.
 *
 * bgp_evpn_advertise_pip_ip_set(): turns the advertisement on, the static IP
 * becomes ip (or none), a mac given becomes the static MAC (none given: the
 * static MAC stays). The whole set is compared first: equal, nothing; else it
 * is written and the advertised IP and MAC are derived as one pair,
 * bgp_evpn_derive_pip().
 *
 * bgp_evpn_advertise_pip_unset(), the form without values: when the
 * advertisement is off, nothing; else it is turned off and the static IP
 * and MAC are reset, bgp_evpn_derive_pip().
 *
 * bgp_evpn_advertise_pip_ip_unset(): the check refuses an ip or mac that is
 * not the static one. The advertisement stays; the static IP and MAC are
 * reset, bgp_evpn_derive_pip().
 *
 * Each of them that did not end early then, when EVPN is on in the process
 * (is_evpn_enabled()), calls update_advertise_vrf_routes() for bgp_vrf and
 * update_routes_for_vni() with the EVPN instance for each L2VNI of
 * bgp_vrf.
 */
extern enum bgp_cfg_result bgp_evpn_advertise_pip_set_check(const struct bgp *bgp_vrf,
							    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_advertise_pip_set(struct bgp *bgp_vrf);
extern enum bgp_cfg_result
bgp_evpn_advertise_pip_ip_set(struct bgp *bgp_vrf, const struct ipaddr *ip, struct ethaddr mac);
extern enum bgp_cfg_result bgp_evpn_advertise_pip_unset_check(const struct bgp *bgp_vrf,
							      struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_advertise_pip_unset(struct bgp *bgp_vrf);
extern enum bgp_cfg_result bgp_evpn_advertise_pip_ip_unset_check(const struct bgp *bgp_vrf,
								 const struct ipaddr *ip,
								 struct ethaddr mac,
								 struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_advertise_pip_ip_unset(struct bgp *bgp_vrf);

/*
 * CLI: ead-es-route-target export RT
 * CLI: no ead-es-route-target export RT
 *
 * The export route-targets of the EAD-ES routes of the process
 * (bgp_mh_info->ead_es_export_rtl). The check of each form refuses unless
 * bgp has EVPN on and is the EVPN instance (bgp_evpn_instance_rule(), as
 * bgp_evpn_mh_settings_check()); the handler parses the route-target
 * after the check.
 *
 * The set TAKES rt: a route-target the list has already is freed and
 * nothing is called; else bgp_evpn_mh_config_ead_export_rt() adds it. The
 * removal does not take rt: a route-target the list does not have gives
 * "% RT specified does not match EAD-ES RT configuration" and
 * BGP_CFG_WARNED; else bgp_evpn_mh_config_ead_export_rt() removes it.
 */
extern enum bgp_cfg_result bgp_evpn_ead_es_rt_set_check(const struct bgp *bgp,
							struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_ead_es_rt_set(struct bgp *bgp, struct ecommunity *rt);
extern enum bgp_cfg_result bgp_evpn_ead_es_rt_unset_check(const struct bgp *bgp,
							  struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_ead_es_rt_unset(struct bgp *bgp, struct ecommunity *rt,
						    struct bgp_cfg_out *out);

/*
 * The VNI node (BGP_EVPN_VNI_NODE) below the EVPN address family: one
 * L2VNI of an instance (struct bgpevpn in the instance's vnihash), its
 * creation and removal, its RD, route targets, flooding mode and the
 * subnet advertisement.
 *
 * Rules.
 */

/*
 * The commands of the VNI node that change what the VNI advertises need
 * EVPN on in the instance (advertise-all-vni): the rule is
 * bgp_evpn_instance_rule() (same text, same code), asked by
 * bgp_evpn_vni_enabled_check().
 */

/* A VNI is removed only when it exists and is configured: BGP_CFG_WARNED. */
extern enum bgp_cfg_result bgp_evpn_vni_unset_rule(bool exists, bool configured,
						   struct bgp_cfg_out *out);

/*
 * The RD of a VNI is removed only when it is configured and, where the
 * removal names one, is the one named (matches is true where none is
 * named). BGP_CFG_WARNED.
 */
extern enum bgp_cfg_result bgp_evpn_vni_rd_unset_rule(bool configured, bool matches,
						      struct bgp_cfg_out *out);

/*
 * A wildcard route target (`*:NN`) belongs to the import direction only:
 * refused in any other direction, with the text of the command's parser.
 * rt_str: the route target as given, for the text. BGP_CFG_WARNED. The
 * route target list setters of a VNI and of an IP-VRF ask it for every
 * entry before they change anything.
 */
extern enum bgp_cfg_result bgp_evpn_rt_wildcard_rule(enum bgp_evpn_rt_direction direction,
						     bool wildcard, const char *rt_str,
						     struct bgp_cfg_out *out);

/*
 * One route target of a list, added in direction: refused when it is
 * configured already, in both directions for RT_TYPE_BOTH (have_import,
 * have_export: it is in the import or export list of the VNI). rt_str:
 * the route target as the command gave it, for the text. BGP_CFG_WARNED.
 */
extern enum bgp_cfg_result bgp_evpn_vni_rt_set_rule(enum bgp_evpn_rt_direction direction,
						    bool have_import, bool have_export,
						    const char *rt_str, struct bgp_cfg_out *out);
/*
 * One route target of a list, removed in direction: refused when it is
 * not configured, in neither direction for RT_TYPE_BOTH. BGP_CFG_WARNED.
 */
extern enum bgp_cfg_result bgp_evpn_vni_rt_unset_rule(enum bgp_evpn_rt_direction direction,
						      bool have_import, bool have_export,
						      const char *rt_str, struct bgp_cfg_out *out);
/*
 * All route targets of one direction (RT_TYPE_IMPORT or RT_TYPE_EXPORT)
 * are removed only when the VNI has one there. BGP_CFG_WARNED.
 */
extern enum bgp_cfg_result bgp_evpn_vni_rt_all_unset_rule(enum bgp_evpn_rt_direction direction,
							  bool configured, struct bgp_cfg_out *out);

/*
 * The removal of the automatic route target mode clears something in at
 * least one of the directions it names: clear_import, clear_export. mode:
 * the mode the removal named, as the command spelled it, for the text,
 * NULL where it named none. BGP_CFG_WARNED.
 */
extern enum bgp_cfg_result bgp_evpn_vni_autort_unset_rule(bool clear_import, bool clear_export,
							  const char *mode,
							  struct bgp_cfg_out *out);

/*
 * The subnet of a VNI is advertised only when the tenant VRF of the VNI
 * has an instance. The refusal has no text: BGP_CFG_WARNED.
 */
extern enum bgp_cfg_result bgp_evpn_vni_advertise_subnet_set_rule(bool tenant_instance,
								  struct bgp_cfg_out *out);

/*
 * Classic adapters and setters.
 *
 * Every setter of the VNI node below marks the VNI configured, as entering
 * the node does: a session that stayed in the node of a live VNI another
 * session removed (`no vni`) brings the VNI back into the configuration
 * with its next change. A refusal marks
 * nothing.
 *
 * EVPN on in bgp, the first check of every command of the VNI node that
 * asks for it.
 */
extern enum bgp_cfg_result bgp_evpn_vni_enabled_check(const struct bgp *bgp,
						      struct bgp_cfg_out *out);

/* CLI: [no$no] flooding <disable$disable|head-end-replication$her> (in the VNI node) */
/*
 * The flooding mode of vpn: the same mode again does nothing, another
 * one is written and bgp_evpn_flood_control_change(bgp) is called.
 */
extern enum bgp_cfg_result bgp_evpn_vni_flooding_set(struct bgp *bgp, struct bgpevpn *vpn,
						     enum vxlan_flood_control flood_ctrl);
/*
 * Back to the mode of the instance (VXLAN_FLOOD_INHERIT_GLOBAL), as _set,
 * when named is the VNI's mode; else nothing and BGP_EVPN_VALUE_MISMATCH
 * with BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_evpn_vni_flooding_unset(struct bgp *bgp, struct bgpevpn *vpn,
						       enum vxlan_flood_control named,
						       struct bgp_cfg_out *out);

/* CLI: "vni " CMD_VNI_RANGE */
/*
 * The VNI vni of bgp, made where bgp has none (bgp_evpn_new() with the
 * router-id of bgp as originator) and marked configured. *vpnp gets the
 * VNI. Refused, with a log of EC_BGP_VNI first and nothing made, when bgp
 * has no such VNI and an instance has vni as its L3VNI: BGP_CFG_WARNED,
 * *vpnp NULL. The refusal stays here because the log comes before the
 * text in the classic CLI.
 */
extern enum bgp_cfg_result bgp_evpn_vni_set(struct bgp *bgp, vni_t vni, struct bgpevpn **vpnp,
					    struct bgp_cfg_out *out);

/* CLI: "no vni " CMD_VNI_RANGE */
/*
 * *vpnp gets the VNI the check found (NULL when it refused), for the
 * setter: the VNI is looked up once.
 */
extern enum bgp_cfg_result bgp_evpn_vni_unset_check(struct bgp *bgp, vni_t vni,
						    struct bgpevpn **vpnp, struct bgp_cfg_out *out);
/*
 * vpn, the VNI the check found: one that is not live is freed
 * (bgp_evpn_free()). A live one keeps living as a VNI zebra announced: it
 * becomes the empty want (bgp_evpn_vni_want_empty(), not configured) in one
 * change, the subnet advertisement and its message to
 * zebra included.
 */
extern enum bgp_cfg_result bgp_evpn_vni_unset(struct bgp *bgp, struct bgpevpn *vpn);

/* CLI: rd ASN:NN_OR_IP-ADDRESS:NN (in the VNI node) */
/*
 * Through the VNI primitive: the same configured RD again
 * does nothing; an RD equal to the auto RD in place is stored as
 * configured without a route action; another value is, for a live
 * VNI, bgp_evpn_handle_rd_change(withdraw) under the old RD, the RD,
 * rd_str and the mark written, bgp_evpn_handle_rd_change(advertise).
 */
extern enum bgp_cfg_result bgp_evpn_vni_rd_set(struct bgp *bgp, struct bgpevpn *vpn,
					       const char *rd_str, struct prefix_rd *prd);

/* CLI: no rd ASN:NN_OR_IP-ADDRESS:NN (in the VNI node) */
/* CLI: no rd (in the VNI node) */
/* prd: the RD the removal names, NULL where it names none. */
extern enum bgp_cfg_result bgp_evpn_vni_rd_unset_check(struct bgpevpn *vpn, struct prefix_rd *prd,
						       struct bgp_cfg_out *out);
/*
 * Back to the automatic RD (bgp_evpn_derive_auto_rd()) through the VNI
 * primitive: a live VNI's routes are withdrawn and advertised again only
 * when the value changes.
 */
extern enum bgp_cfg_result bgp_evpn_vni_rd_unset(struct bgp *bgp, struct bgpevpn *vpn);

/*
 * The route target lists of the VNI node: bgp_evpn_vni_rt_list_set() and
 * _unset(), below.
 */

/* CLI: no route-target <import$import|export$export> (in the VNI node) */
/* direction: RT_TYPE_IMPORT or RT_TYPE_EXPORT. */
extern enum bgp_cfg_result bgp_evpn_vni_rt_all_unset_check(struct bgpevpn *vpn,
							   enum bgp_evpn_rt_direction direction,
							   struct bgp_cfg_out *out);
/* Every route target of the direction out of its list, one change of the VNI. */
extern enum bgp_cfg_result bgp_evpn_vni_rt_all_unset(struct bgp *bgp, struct bgpevpn *vpn,
						     enum bgp_evpn_rt_direction direction);

/* CLI: auto-route-target <both|import|export>$type <add-always|add-never|add-if-no-manual>$mode (in the VNI node) */
/*
 * The automatic route target mode of one direction, one change of the VNI
 * through its primitive. The same mode again does nothing. `both` is the
 * caller's import then export.
 */
extern enum bgp_cfg_result bgp_evpn_vni_autort_import_set(struct bgp *bgp, struct bgpevpn *vpn,
							  enum bgp_evpn_autort_cfgd autort);
extern enum bgp_cfg_result bgp_evpn_vni_autort_export_set(struct bgp *bgp, struct bgpevpn *vpn,
							  enum bgp_evpn_autort_cfgd autort);

/* CLI: no auto-route-target [<both|import|export>$type [<add-always|add-never|add-if-no-manual>$mode]] (in the VNI node) */
/*
 * do_import, do_export: the directions the removal names. mode: the mode it
 * names, BGP_EVPN_AUTORT_NOT_CFGD where it names none; mode_str: its
 * spelling for the text, NULL where it names none.
 */
extern enum bgp_cfg_result bgp_evpn_vni_autort_unset_check(struct bgpevpn *vpn, bool do_import,
							   bool do_export,
							   enum bgp_evpn_autort_cfgd mode,
							   const char *mode_str,
							   struct bgp_cfg_out *out);
/*
 * The mode of one direction back to "not configured", with the steps of
 * the set, where it is configured and, when mode names one, is mode.
 * Else nothing.
 */
extern enum bgp_cfg_result bgp_evpn_vni_autort_import_unset(struct bgp *bgp, struct bgpevpn *vpn,
							    enum bgp_evpn_autort_cfgd mode);
extern enum bgp_cfg_result bgp_evpn_vni_autort_export_unset(struct bgp *bgp, struct bgpevpn *vpn,
							    enum bgp_evpn_autort_cfgd mode);

/* CLI: advertise-subnet */
extern enum bgp_cfg_result bgp_evpn_vni_advertise_subnet_set_check(const struct bgpevpn *vpn,
								   struct bgp_cfg_out *out);
/*
 * Set already: nothing. Else the flag set and
 * bgp_zebra_advertise_subnet(bgp, 1, vni) called (the VNI primitive).
 */
extern enum bgp_cfg_result bgp_evpn_vni_advertise_subnet_set(struct bgp *bgp, struct bgpevpn *vpn);

/* CLI: no advertise-subnet */
/*
 * Not set: nothing. Else the flag cleared and
 * bgp_zebra_advertise_subnet(bgp, 0, vni) called.
 */
extern enum bgp_cfg_result bgp_evpn_vni_advertise_subnet_unset(struct bgp *bgp,
							       struct bgpevpn *vpn);

/*
 * The EVPN instance (advertise-all-vni), the RD and the route-targets of
 * an IP-VRF (the l2vpn evpn node of an instance, read as the instance's
 * IP-VRF), and the hidden test hooks of an ES.
 */

/*
 * Rules.
 *
 * advertise-all-vni: another instance is the EVPN instance and has EVPN
 * on. other_name: its name_pretty, for the text.
 */
extern enum bgp_cfg_result bgp_evpn_advertise_all_vni_rule(bool other_evpn_enabled,
							   const char *other_name,
							   struct bgp_cfg_out *out);
/*
 * The removal of the RD of an IP-VRF. configured: the VRF has a
 * configured RD (BGP_VRF_RD_CFGD). old: the RD the VRF holds. prd: the RD
 * the command named, NULL when it named none. The refusals are
 * CMD_WARNING in the classic CLI: BGP_CFG_WARNED.
 */
extern enum bgp_cfg_result bgp_evpn_vrf_rd_unset_rule(bool configured, const struct prefix_rd *old,
						      const struct prefix_rd *prd,
						      struct bgp_cfg_out *out);
/*
 * The removal of the RFC 8365 encoding of the automatic route-targets.
 * old_import, old_export: the encoding is set for that direction. import,
 * export: the directions the command names. Refused when no named
 * direction has it.
 */
extern enum bgp_cfg_result bgp_evpn_vrf_autort_rfc8365_unset_rule(bool old_import, bool old_export,
								  bool import, bool export,
								  struct bgp_cfg_out *out);
/*
 * The removal of the add-mode autort of the automatic route-targets.
 * old_import, old_export: the add-mode configured per direction. Refused
 * when no named direction has autort. mode_name: the keyword the command
 * gave, for the text; NULL gives the text without a mode (the deprecated
 * `no route-target <dir> auto`, autort BGP_EVPN_AUTORT_ADD_ALWAYS).
 */
extern enum bgp_cfg_result bgp_evpn_vrf_auto_rt_unset_rule(enum bgp_evpn_autort_cfgd old_import,
							   enum bgp_evpn_autort_cfgd old_export,
							   bool import, bool export,
							   enum bgp_evpn_autort_cfgd autort,
							   const char *mode_name,
							   struct bgp_cfg_out *out);
/*
 * The removal of every automatic route-target setting of the named
 * directions: the add-mode (old_import, old_export, set when not
 * BGP_EVPN_AUTORT_NOT_CFGD) and the RFC 8365 encoding (old_rfc_import,
 * old_rfc_export). Refused when no named direction has either.
 */
extern enum bgp_cfg_result
bgp_evpn_vrf_auto_rt_all_unset_rule(enum bgp_evpn_autort_cfgd old_import,
				    enum bgp_evpn_autort_cfgd old_export, bool old_rfc_import,
				    bool old_rfc_export, bool import, bool export,
				    struct bgp_cfg_out *out);

/*
 * Classic adapters and setters.
 *
 * CLI: advertise-all-vni
 * CLI: no advertise-all-vni
 *
 * The check reads the EVPN instance (bgp_get_evpn()) and refuses when it
 * is another instance than bgp and has EVPN on. The removal has no check.
 * The set writes advertise_all_vni, makes bgp the EVPN instance
 * (bgp_set_evpn()) and calls bgp_zebra_advertise_all_vni(bgp, 1); when it
 * is on already, nothing. The removal clears
 * advertise_all_vni, makes the default instance the EVPN instance
 * (bgp_set_evpn(bgp_get_default()), which ends the multihoming settings
 * where the role changes), calls bgp_zebra_advertise_all_vni(bgp,
 * 0) and bgp_evpn_cleanup_on_disable(bgp); when it is off in bgp, nothing
 * (the EVPN instance stays what it is).
 */
extern enum bgp_cfg_result bgp_evpn_advertise_all_vni_set_check(const struct bgp *bgp,
								struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_advertise_all_vni_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_evpn_advertise_all_vni_unset(struct bgp *bgp);

/*
 * CLI: rd ASN:NN_OR_IP-ADDRESS:NN
 * CLI: no rd ASN:NN_OR_IP-ADDRESS:NN
 * CLI: no rd
 *
 * The RD of the IP-VRF of bgp_vrf, through the VRF primitive. The set
 * does nothing when the VRF holds prd as configured; an
 * RD equal to the auto RD in place is stored as configured without a
 * route action; another value: bgp_evpn_handle_vrf_rd_change(bgp_vrf,
 * 1), prd, a copy of rd_str and the mark BGP_VRF_RD_CFGD stored,
 * bgp_evpn_handle_vrf_rd_change(bgp_vrf, 0). The check of the removal
 * (prd NULL for `no rd`) asks bgp_evpn_vrf_rd_unset_rule(). The removal
 * clears the mark and derives the auto RD
 * (bgp_evpn_derive_auto_rd_for_vrf()), with the two calls around it when
 * the value changes.
 */
extern enum bgp_cfg_result bgp_evpn_vrf_rd_set(struct bgp *bgp_vrf, const struct prefix_rd *prd,
					       const char *rd_str);
extern enum bgp_cfg_result bgp_evpn_vrf_rd_unset_check(const struct bgp *bgp_vrf,
						       const struct prefix_rd *prd,
						       struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_vrf_rd_unset(struct bgp *bgp_vrf);

/*
 * CLI: route-target <both$both|import$import|export$export> RTLIST...
 * CLI: no route-target <both$both|import$import|export$export> RTLIST...
 *
 * The manual route-targets of the IP-VRF of bgp, in direction dir
 * (RT_TYPE_BOTH: import and export). cfgd_rts: n parsed route-targets,
 * names: the spelling of each as the command gave it, for the texts. The
 * setter takes every entry of cfgd_rts (each is NULL afterwards); the
 * array stays the caller's. No check: the refusals are per route-target,
 * inside the walk.
 *
 * The walk queues each route-target in its own order. The set refuses one
 * that is configured for the direction already, or queued by an earlier
 * entry ("% RT specified already configured for this VRF: NAME"); for
 * RT_TYPE_BOTH only one that is in both directions, and one in one
 * direction is queued for the other. The removal refuses one that is not
 * configured for the direction, or queued for removal by an earlier entry
 * ("% RT specified does not match configuration for this VRF: NAME"); for
 * RT_TYPE_BOTH one that is in neither direction. A refused route-target
 * is freed. Behind the walk, the queued import list and then the queued
 * export list go to bgp_evpn_configure_import_rts_for_vrf_batch() and
 * bgp_evpn_configure_export_rts_for_vrf_batch() (the removal:
 * bgp_evpn_unconfigure_import_rts_for_vrf_batch() and _export_), each
 * called also when its list is empty.
 *
 * Result: BGP_CFG_OK when nothing was refused. BGP_CFG_WARNED when every
 * route-target was refused: the lists handed on were empty. Else
 * BGP_CFG_STORED_WARNED: the route-targets that were not refused were
 * handed on.
 *
 * Before the walk: a wildcard route-target in
 * another direction than import (bgp_evpn_rt_wildcard_rule()) refuses the
 * whole list with its text, every entry freed, nothing called:
 * BGP_CFG_WARNED.
 */
extern enum bgp_cfg_result bgp_evpn_vrf_rt_set(struct bgp *bgp, enum bgp_evpn_rt_direction dir,
					       struct bgp_evpn_cfgd_rt **cfgd_rts,
					       const char *const *names, int n,
					       struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_vrf_rt_unset(struct bgp *bgp, enum bgp_evpn_rt_direction dir,
						 struct bgp_evpn_cfgd_rt **cfgd_rts,
						 const char *const *names, int n,
						 struct bgp_cfg_out *out);

/*
 * CLI: auto-route-target <both|import|export>$type <add-always|add-never|add-if-no-manual|rfc8365-compatible>$mode
 * CLI: route-target <both|import|export>$type auto
 *
 * The add-mode of the automatic route-targets of the IP-VRF of bgp, for
 * the directions import and export: bgp_evpn_configure_import_auto_rt_for_vrf()
 * for import first, then bgp_evpn_configure_export_auto_rt_for_vrf(). The
 * deprecated form is autort BGP_EVPN_AUTORT_ADD_ALWAYS; its note stays in
 * its handler, in front of the setter.
 *
 * The RFC 8365 encoding (mode rfc8365-compatible): the setter of the
 * instance node, bgp_evpn_autort_rfc8365_set(), marks each
 * named direction (autort_rfc8365_import, _export) and calls
 * bgp_evpn_handle_autort_change(bgp) once when a mark changed.
 */
extern enum bgp_cfg_result bgp_evpn_vrf_auto_rt_set(struct bgp *bgp, bool import, bool export,
						    enum bgp_evpn_autort_cfgd autort);

/*
 * CLI: no auto-route-target [<both|import|export>$type [<add-always|add-never|add-if-no-manual|rfc8365-compatible>$mode]]
 * CLI: no route-target <both|import|export>$type auto
 *
 * Three forms, each with its check and its setter. import, export: the
 * named directions (both when the command names none).
 * - With rfc8365-compatible: the check asks
 *   bgp_evpn_vrf_autort_rfc8365_unset_rule(). The removal is
 *   bgp_evpn_autort_rfc8365_unset() of the instance node: it
 *   clears the mark of each named direction that has it and calls
 *   bgp_evpn_handle_autort_change(bgp) once when a mark changed.
 * - With an add-mode autort (and the deprecated form, autort
 *   BGP_EVPN_AUTORT_ADD_ALWAYS, mode_name NULL): the check asks
 *   bgp_evpn_vrf_auto_rt_unset_rule(). The removal calls
 *   bgp_evpn_unconfigure_import_auto_rt_for_vrf() when import is named and
 *   has autort, then bgp_evpn_unconfigure_export_auto_rt_for_vrf() the
 *   same way for export.
 * - Without a mode: the check asks bgp_evpn_vrf_auto_rt_all_unset_rule().
 *   The removal calls the two unconfigure functions for each named
 *   direction whose add-mode is configured, then clears the RFC 8365 mark
 *   as above.
 */
extern enum bgp_cfg_result bgp_evpn_vrf_autort_rfc8365_unset_check(const struct bgp *bgp,
								   bool import, bool export,
								   struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_vrf_auto_rt_unset_check(const struct bgp *bgp, bool import,
							    bool export,
							    enum bgp_evpn_autort_cfgd autort,
							    const char *mode_name,
							    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_vrf_auto_rt_unset(struct bgp *bgp, bool import, bool export,
						      enum bgp_evpn_autort_cfgd autort);
extern enum bgp_cfg_result bgp_evpn_vrf_auto_rt_all_unset_check(const struct bgp *bgp, bool import,
								bool export,
								struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_vrf_auto_rt_all_unset(struct bgp *bgp, bool import,
							  bool export);

/*
 * CLI: [no$no] test es NAME$esi_str [state NAME$state_str]
 * CLI: [no$no] test es NAME$esi_str vni (1-16777215)$vni
 *
 * Hidden test hooks on the EVPN instance bgp (the handler looks it up and
 * keeps its text when there is none). The set of an ES calls
 * bgp_evpn_local_es_add(bgp, esi, the router-id of bgp, oper_up,
 * EVPN_MH_DF_PREF_MIN, false), the removal bgp_evpn_local_es_del(); the
 * ES-VNI forms bgp_evpn_local_es_evi_add() and _del(). When the callee
 * answers -1 (it found no ES, VNI or ES-VNI and changed nothing): its
 * text and BGP_CFG_WARNED.
 */
extern enum bgp_cfg_result bgp_evpn_es_test_set(struct bgp *bgp, esi_t esi, bool oper_up,
						struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_es_test_unset(struct bgp *bgp, esi_t esi,
						  struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_es_vni_test_set(struct bgp *bgp, esi_t esi, vni_t vni,
						    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_es_vni_test_unset(struct bgp *bgp, esi_t esi, vni_t vni,
						      struct bgp_cfg_out *out);

/*
 * The primitives of the EVPN objects, for both
 * modes. A want is the whole coupled set of one object: the caller builds
 * it (classic: the current settings with the one change of the command;
 * the model: the tree), the primitive compares it with what the object
 * holds and acts for what changed only:
 * - nothing changed: nothing is called;
 * - the RD value changed: the local routes are withdrawn under the old RD
 *   before the write and advertised under the new one after it; a change of
 *   the configured mark alone (rd X equal to the auto RD) is written
 *   without a route action;
 * - the import side changed (manual import RTs, the auto mode or the
 *   format of import): the imports are uninstalled under the old RTs and
 *   installed under the new ones, no local route is withdrawn;
 * - the export side changed: the local routes are updated once, their
 *   attributes regenerated from their sources, also where the RD changed
 *   with it (the RD's advertisement copies the attributes the update
 *   left, so it comes after it);
 * - flooding: the RT-3 decision only, through the flood walk of the
 *   instance (one per transaction, bgp_evpn_hold.h); the subnet: one
 *   message to zebra.
 * Every changed member of the want acts: no change stands in for another.
 *
 * The release of a primitive's publication is where the hold applies: the
 * "release old" calls come before every write, the "install new" calls
 * after all of them, each group in one place.
 *
 * Inside the outer hold of a transaction
 * (bgp_commit_hold.h) the "release old" calls act at once and the
 * "install new" calls are recorded (bgp_evpn_hold.h): they act once, at the
 * release, with the final state of every object. Every setter below takes
 * that hold for its own scope.
 */

/* One L2VNI (MAC-VRF). */
struct bgp_evpn_vni_want {
	/*
	 * The VNI is configured (VNI_FLAG_CFGD; classic: it is in the running
	 * configuration). A change of it alone acts on no route.
	 */
	bool configured;
	/* false: the auto RD of the VNI */
	bool rd_cfgd;
	struct prefix_rd prd;
	/* the text of a configured RD, borrowed from the caller */
	const char *rd_pretty;
	/* the auto modes and the manual route targets, owned by the want */
	struct bgp_evpn_rt_config rt;
	/* the RFC 8365 form of the auto route targets per direction */
	bool rfc8365_import;
	bool rfc8365_export;
	enum vxlan_flood_control flood;
	/* the subnet advertisement (classic; zebra's in model mode) */
	bool advertise_subnet;
};

/* The want of what vpn holds now: its lists are copies. */
extern void bgp_evpn_vni_want_get(struct bgpevpn *vpn, struct bgp_evpn_vni_want *want);
/* The empty want of a VNI of bgp: not configured, the instance's format. */
extern void bgp_evpn_vni_want_empty(const struct bgp *bgp, struct bgp_evpn_vni_want *want);
/* Frees the route targets the want holds. */
extern void bgp_evpn_vni_want_fini(struct bgp_evpn_vni_want *want);
/*
 * vpn of bgp becomes want. The route target entries of a changed list move
 * into the VNI; the caller calls bgp_evpn_vni_want_fini() after it in any
 * case.
 */
extern void bgp_evpn_vni_policy_apply(struct bgp *bgp, struct bgpevpn *vpn,
				      struct bgp_evpn_vni_want *want);

/*
 * One IP-VRF: its RD and its primary IP and MAC. The route targets, the
 * type-5 settings and the default route have setters of their own.
 */
struct bgp_evpn_vrf_want {
	bool rd_cfgd;
	struct prefix_rd prd;
	const char *rd_pretty;
	/*
	 * advertise-pip, its static IP of either family and MAC (IP: none or
	 * the unspecified address, MAC: all zero, for none)
	 */
	bool advertise_pip;
	struct ipaddr pip_ip;
	struct ethaddr pip_mac;
};

extern void bgp_evpn_vrf_want_get(const struct bgp *bgp_vrf, struct bgp_evpn_vrf_want *want);
extern void bgp_evpn_vrf_policy_apply(struct bgp *bgp_vrf, const struct bgp_evpn_vrf_want *want);

/*
 * The domain: the settings of the EVPN instance and the multihoming
 * settings of the process. bgp NULL: no instance, the process
 * settings only.
 */
struct bgp_evpn_domain_want {
	enum vxlan_flood_control flood;
	bool dad;
	uint32_t dad_max_moves;
	uint32_t dad_time;
	bool dad_freeze;
	uint32_t dad_freeze_time;
	bool use_l3nhg;
	bool ead_evi_rx;
	bool ead_evi_tx;
	uint32_t evi_per_es_frag;
};

extern void bgp_evpn_domain_want_get(const struct bgp *bgp, struct bgp_evpn_domain_want *want);
extern void bgp_evpn_domain_apply(struct bgp *bgp, const struct bgp_evpn_domain_want *want);

/*
 * CLI: route-target <both$both|import$import|export$export> RTLIST... (in the VNI node)
 * CLI: no route-target <both$both|import$import|export$export> RTLIST... (in the VNI node)
 *
 * The list as ONE change of the VNI: each route target is checked
 * against the lists as the entries before it left them, a refused one
 * gives its text (bgp_evpn_vni_rt_set_rule(),
 * bgp_evpn_vni_rt_unset_rule()) and is freed, the others go into one want.
 * The setter takes every entry of cfgd_rts (each is NULL afterwards).
 * Result: BGP_CFG_OK when none was refused, else BGP_CFG_WARNED (the
 * classic code, CMD_WARNING, also when others were applied).
 *
 * Before any entry: a wildcard route target in
 * another direction than import (bgp_evpn_rt_wildcard_rule()) refuses the
 * whole list with its text, every entry freed, the VNI unchanged:
 * BGP_CFG_WARNED.
 */
extern enum bgp_cfg_result bgp_evpn_vni_rt_list_set(struct bgp *bgp, struct bgpevpn *vpn,
						    enum bgp_evpn_rt_direction direction,
						    struct bgp_evpn_cfgd_rt **cfgd_rts,
						    const char *const *names, int n,
						    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_evpn_vni_rt_list_unset(struct bgp *bgp, struct bgpevpn *vpn,
						      enum bgp_evpn_rt_direction direction,
						      struct bgp_evpn_cfgd_rt **cfgd_rts,
						      const char *const *names, int n,
						      struct bgp_cfg_out *out);

/* The text of a removal whose value is not the configured one. */
#define BGP_EVPN_VALUE_MISMATCH "%% Value does not match with config\n"

#endif /* _FRR_BGP_EVPN_CFG_H */
