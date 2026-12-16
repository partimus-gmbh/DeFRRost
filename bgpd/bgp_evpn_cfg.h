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
 * Classic adapters and setters.
 */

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
 * CLI: mac-vrf soo ASN:NN_OR_IP-ADDRESS:NN$soo
 * CLI: no mac-vrf soo [ASN:NN_OR_IP-ADDRESS:NN$soo]
 *
 * The MAC-VRF Site-of-Origin of the EVPN instance of the process
 * (bgp_get_evpn()).
 *
 * Both setters are handed the EVPN instance and call
 * bgp_evpn_handle_global_macvrf_soo_change() for it: the set with soo,
 * which the setter TAKES (that function stores it or frees it), the
 * removal with NULL. A removal that names
 * a value (named, NULL for none) other than the one in place changes
 * nothing and gives BGP_EVPN_VALUE_MISMATCH with BGP_CFG_OK. The caller
 * keeps named.
 */
extern enum bgp_cfg_result bgp_evpn_macvrf_soo_set(struct bgp *bgp_evpn, struct ecommunity *soo);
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
 * CLI: [no$no] enable-resolve-overlay-index
 *
 * When the setting changes, the set turns it on
 * and then calls bgp_evpn_handle_resolve_overlay_index_set() for each VNI
 * of the instance (hash_iterate()), the removal calls
 * bgp_evpn_handle_resolve_overlay_index_unset() for each and then turns it
 * off. When it is in place, nothing.
 */
extern enum bgp_cfg_result bgp_evpn_resolve_overlay_index_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_evpn_resolve_overlay_index_unset(struct bgp *bgp);

/*
 * CLI: ead-es-route-target export RT
 * CLI: no ead-es-route-target export RT
 *
 * The export route-targets of the EAD-ES routes of the process
 * (bgp_mh_info->ead_es_export_rtl).
 *
 * The set TAKES rt: a route-target the list has already is freed and
 * nothing is called; else bgp_evpn_mh_config_ead_export_rt() adds it. The
 * removal does not take rt: a route-target the list does not have gives
 * "% RT specified does not match EAD-ES RT configuration" and
 * BGP_CFG_WARNED; else bgp_evpn_mh_config_ead_export_rt() removes it.
 */
extern enum bgp_cfg_result bgp_evpn_ead_es_rt_set(struct bgp *bgp, struct ecommunity *rt);
extern enum bgp_cfg_result bgp_evpn_ead_es_rt_unset(struct bgp *bgp, struct ecommunity *rt,
						    struct bgp_cfg_out *out);

/*
 * The VNI node (BGP_EVPN_VNI_NODE) below the EVPN address family: one
 * L2VNI of an instance (struct evpn_bd in the instance's evpn_bd_hash), its
 * creation and removal, its RD, route targets, flooding mode and the
 * subnet advertisement.
 */

/* CLI: "vni " CMD_VNI_RANGE */
/*
 * The VNI vni of bgp, made where bgp has none (evpn_bd_new() with the
 * router-id of bgp as originator) and marked configured. *vpnp gets the
 * VNI. Refused, with a log of EC_BGP_VNI first and nothing made, when bgp
 * has no such VNI and an instance has vni as its L3VNI: BGP_CFG_WARNED,
 * *vpnp NULL. The refusal stays here because the log comes before the
 * text in the classic CLI.
 */
extern enum bgp_cfg_result bgp_evpn_vni_set(struct bgp *bgp, vni_t vni, struct evpn_bd **vpnp,
					    struct bgp_cfg_out *out);

/* CLI: "no vni " CMD_VNI_RANGE */
/*
 * vpn, a VNI of bgp: one that is not live is freed
 * (evpn_bd_free()). A live one keeps living as a VNI zebra announced: it
 * becomes the empty want (bgp_evpn_vni_want_empty(), not configured) in one
 * change, the subnet advertisement and its message to
 * zebra included.
 */
extern enum bgp_cfg_result bgp_evpn_vni_unset(struct bgp *bgp, struct evpn_bd *vpn);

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
	 * The VNI is configured (EVPN_BD_FLAG_CFGD; classic: it is in the running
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
extern void bgp_evpn_vni_want_get(struct evpn_bd *vpn, struct bgp_evpn_vni_want *want);
/* The empty want of a VNI of bgp: not configured, the instance's format. */
extern void bgp_evpn_vni_want_empty(const struct bgp *bgp, struct bgp_evpn_vni_want *want);
/* Frees the route targets the want holds. */
extern void bgp_evpn_vni_want_fini(struct bgp_evpn_vni_want *want);
/*
 * vpn of bgp becomes want. The route target entries of a changed list move
 * into the VNI; the caller calls bgp_evpn_vni_want_fini() after it in any
 * case.
 */
extern void bgp_evpn_vni_policy_apply(struct bgp *bgp, struct evpn_bd *vpn,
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

/* The text of a removal whose value is not the configured one. */
#define BGP_EVPN_VALUE_MISMATCH "%% Value does not match with config\n"

#endif /* _FRR_BGP_EVPN_CFG_H */
