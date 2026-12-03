// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of what is not of one BGP instance, see
 * bgp_process_cfg.h. The bodies of the setters are the ones of the
 * classic CLI handlers: the same order of side effects, the same result
 * when the value is already set.
 */

#include <zebra.h>

#include "linklist.h"
#include "vrf.h"

#include "frrevent.h"
#include "if.h"
#include "ipaddr.h"
#include "linklist.h"
#include "prefix.h"
#include "zclient.h"


#include "bgpd/bgpd.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_process_cfg.h"

/*
 * Options of the process and the BGP knobs of an interface.
 */

/* The local MAC of a VNI of the default instance. */

enum bgp_cfg_result bgp_default_instance_rule(bool usable, struct bgp_cfg_out *out)
{
	if (!usable) {
		bgp_cfg_out_add(out, "Default BGP instance is not there\n");
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_local_mac_check(const struct bgp *bgp, struct bgp_cfg_out *out)
{
	return bgp_default_instance_rule(bgp && !IS_BGP_INSTANCE_HIDDEN(bgp), out);
}

enum bgp_cfg_result bgp_process_local_mac_set(struct bgp *bgp, vni_t vni, struct ethaddr mac,
					      uint32_t seq, struct bgp_cfg_out *out)
{
	struct ipaddr ip;
	int rv;

	memset(&ip, 0, sizeof(ip));

	rv = bgp_evpn_local_macip_add(bgp, vni, &mac, &ip, 0 /* flags */, 0 /* arp_nd */, seq,
				      zero_esi);
	if (rv < 0) {
		bgp_cfg_out_add(out, "Internal error\n");
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_local_mac_unset(struct bgp *bgp, vni_t vni, struct ethaddr mac,
						struct bgp_cfg_out *out)
{
	struct ipaddr ip;
	int rv;

	memset(&ip, 0, sizeof(ip));

	rv = bgp_evpn_local_macip_del(bgp, vni, &mac, &ip, ZEBRA_NEIGH_ACTIVE);
	if (rv < 0) {
		bgp_cfg_out_add(out, "Internal error\n");
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

/* The alias of a community. */

enum bgp_cfg_result bgp_community_alias_rule(bool is_community, bool is_large_community,
					     struct bgp_cfg_out *out)
{
	if (!is_community && !is_large_community) {
		bgp_cfg_out_add(out, "Invalid community format\n");
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_community_alias_check(const char *community,
						      struct bgp_cfg_out *out)
{
	struct community *comm;
	struct lcommunity *lcomm;
	bool is_community, is_large_community;

	comm = community_str2com(community);
	is_community = comm != NULL;
	community_free(&comm);

	lcomm = lcommunity_str2com(community);
	is_large_community = lcomm != NULL;
	lcommunity_free(&lcomm);

	return bgp_community_alias_rule(is_community, is_large_community, out);
}

enum bgp_cfg_result bgp_process_community_alias_set(const char *community, const char *alias,
						    struct bgp_cfg_out *out)
{
	struct community_alias ca = {};
	struct community_alias *lookup_community;
	struct community_alias *lookup_alias;
	bool deleted = false;

	strlcpy(ca.community, community, sizeof(ca.community));
	strlcpy(ca.alias, alias, sizeof(ca.alias));

	lookup_community = bgp_ca_community_lookup(&ca);
	lookup_alias = bgp_ca_alias_lookup(&ca);

	if (lookup_alias) {
		/* Lookup if community hash table has an item
		 * with the same alias name.
		 */
		strlcpy(ca.community, lookup_alias->community, sizeof(ca.community));
		if (bgp_ca_community_lookup(&ca)) {
			bgp_cfg_out_add(out, "community (%s) already has this alias (%s)\n",
					lookup_alias->community, lookup_alias->alias);
			return BGP_CFG_WARNED;
		}
		bgp_ca_alias_delete(&ca);
		deleted = true;
	}

	if (lookup_community) {
		/* Lookup if alias hash table has an item
		 * with the same community.
		 */
		strlcpy(ca.alias, lookup_community->alias, sizeof(ca.alias));
		if (bgp_ca_alias_lookup(&ca)) {
			bgp_cfg_out_add(out, "alias (%s) already has this community (%s)\n",
					lookup_community->alias, lookup_community->community);
			/* the entry that was deleted above stays deleted */
			return deleted ? BGP_CFG_STORED_WARNED : BGP_CFG_WARNED;
		}
		bgp_ca_community_delete(&ca);
	}

	bgp_ca_alias_insert(&ca);
	bgp_ca_community_insert(&ca);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_community_alias_unset(const char *community, const char *alias)
{
	struct community_alias ca = {};

	strlcpy(ca.community, community, sizeof(ca.community));
	strlcpy(ca.alias, alias, sizeof(ca.alias));

	bgp_ca_alias_delete(&ca);
	bgp_ca_community_delete(&ca);

	return BGP_CFG_OK;
}

/* No-rib and the advertisement delay of the process. */

enum bgp_cfg_result bgp_process_no_rib_set(struct bgp_cfg_out *out)
{
	if (bgp_option_check(BGP_OPT_NO_FIB)) {
		bgp_cfg_out_add(out, "%% No-RIB option is already set, nothing to do here.\n");
		return BGP_CFG_OK;
	}

	bgp_option_norib_set_runtime();

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_no_rib_unset(struct bgp_cfg_out *out)
{
	if (!bgp_option_check(BGP_OPT_NO_FIB)) {
		bgp_cfg_out_add(out, "%% No-RIB option is not set, nothing to do here.\n");
		return BGP_CFG_OK;
	}

	bgp_option_norib_unset_runtime();

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_advertisement_delay_set(uint16_t delay)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->v_advertisement_delay = delay;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp->v_advertisement_delay = bm->v_advertisement_delay;

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_advertisement_delay_unset(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->v_advertisement_delay = BGP_ADVERTISEMENT_DELAY_DEFAULT;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		bgp->v_advertisement_delay = BGP_ADVERTISEMENT_DELAY_DEFAULT;
		if (bgp->advertisement_delay_started && !bgp->advertisement_delay_over) {
			event_cancel(&bgp->t_advertisement_delay);
			bgp->advertisement_delay_started = 0;
			bgp->advertisement_delay_over = 0;
			if (!bgp_update_delay_active(bgp) && !bgp->main_zebra_update_hold) {
				bgp->main_peers_update_hold = 0;
				bgp_start_routeadv(bgp);
			}
		} else {
			event_cancel(&bgp->t_advertisement_delay);
			bgp->advertisement_delay_started = 0;
			bgp->advertisement_delay_over = 0;
		}
	}

	return BGP_CFG_OK;
}

/* The BGP knobs of an interface. */

enum bgp_cfg_result bgp_interface_bgp_data_rule(bool has_data, const char *name,
						struct bgp_cfg_out *out)
{
	if (!has_data) {
		bgp_cfg_out_add(out, "Interface %s not available\n", name);
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_interface_bgp_data_check(const struct interface *ifp,
						 struct bgp_cfg_out *out)
{
	return bgp_interface_bgp_data_rule(ifp->info != NULL, ifp->name, out);
}

/*
 * The flag of the BGP data of the interface as `set` says. Where that
 * changes the flag, an interface that is operative gets its next hop
 * update.
 */
static void bgp_interface_flag_write(struct interface *ifp, uint32_t flag, bool set)
{
	struct bgp_interface *iifp = ifp->info;
	bool check;

	check = CHECK_FLAG(iifp->flags, flag);
	if (check == set)
		return;
	if (set)
		SET_FLAG(iifp->flags, flag);
	else
		UNSET_FLAG(iifp->flags, flag);
	/* trigger a nht update on eBGP sessions */
	if (if_is_operative(ifp))
		bgp_nht_ifp_up(ifp);
}

enum bgp_cfg_result bgp_interface_mpls_bgp_forwarding_set(struct interface *ifp)
{
	bgp_interface_flag_write(ifp, BGP_INTERFACE_MPLS_BGP_FORWARDING, true);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_interface_mpls_bgp_forwarding_unset(struct interface *ifp)
{
	bgp_interface_flag_write(ifp, BGP_INTERFACE_MPLS_BGP_FORWARDING, false);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_interface_l3vpn_multi_domain_switching_set(struct interface *ifp)
{
	bgp_interface_flag_write(ifp, BGP_INTERFACE_MPLS_L3VPN_SWITCHING, true);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_interface_l3vpn_multi_domain_switching_unset(struct interface *ifp)
{
	bgp_interface_flag_write(ifp, BGP_INTERFACE_MPLS_L3VPN_SWITCHING, false);

	return BGP_CFG_OK;
}

/*
 * Graceful restart and graceful shutdown as given outside an instance:
 * they write the state of the process and then walk every instance. The
 * forms of one instance are in bgp_instance_cfg.c.
 */

/* A time or a flag of graceful restart: the process, then every instance. */

enum bgp_cfg_result bgp_process_gr_stalepath_time_set(uint32_t stalepath_time)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->stalepath_time = stalepath_time;
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_stalepath_time_set(bgp, stalepath_time);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_gr_stalepath_time_unset(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->stalepath_time = BGP_DEFAULT_STALEPATH_TIME;
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_stalepath_time_unset(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_gr_select_defer_time_set(uint32_t defer_time)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->select_defer_time = defer_time;
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_select_defer_time_set(bgp, defer_time);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_gr_select_defer_time_unset(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->select_defer_time = BGP_DEFAULT_SELECT_DEFERRAL_TIME;
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_select_defer_time_unset(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_gr_preserve_fw_set(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	SET_FLAG(bm->flags, BM_FLAG_GR_PRESERVE_FWD);
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_preserve_fw_set(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_gr_preserve_fw_unset(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	UNSET_FLAG(bm->flags, BM_FLAG_GR_PRESERVE_FWD);
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_preserve_fw_unset(bgp);
	return BGP_CFG_OK;
}

/* The restart time: the process, then every instance and its peers. */

enum bgp_cfg_result bgp_process_gr_restart_time_set(uint32_t restart_time)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->restart_time = restart_time;
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_restart_time_set(bgp, restart_time);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_gr_restart_time_unset(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->restart_time = BGP_DEFAULT_RESTART_TIME;
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_restart_time_unset(bgp);
	return BGP_CFG_OK;
}

/*
 * Update delay and the router advertisements for IPv6 as given outside an
 * instance: they write the state of the process and then walk every
 * instance. The forms of one instance are in bgp_instance_cfg.c.
 */

enum bgp_cfg_result bgp_global_update_delay_instance_rule(uint16_t global_update_delay,
							  uint16_t instance_update_delay,
							  const char *vrf_name,
							  struct bgp_cfg_out *out)
{
	if (global_update_delay == BGP_UPDATE_DELAY_DEFAULT &&
	    instance_update_delay != BGP_UPDATE_DELAY_DEFAULT) {
		bgp_cfg_out_add(out, "%% update-delay configuration found in vrf %s\n", vrf_name);
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_update_delay_set_rule(bool instance_conflict, uint16_t update_delay,
						     uint16_t establish_wait,
						     struct bgp_cfg_out *out)
{
	if (instance_conflict) {
		bgp_cfg_out_add(out, "%%Failed: global update-delay config not permitted\n");
		return BGP_CFG_WARNED;
	}

	return bgp_update_delay_wait_rule(update_delay, establish_wait, out);
}

enum bgp_cfg_result bgp_global_update_delay_set_check(uint16_t update_delay,
						      uint16_t establish_wait,
						      struct bgp_cfg_out *out)
{
	struct listnode *node;
	struct bgp *bgp;
	bool vrf_cfg = false;

	/*
	 * See if update-delay is set per-vrf and warn user to delete it
	 * Note that we only need to check this if this is the first time
	 * setting the global config.
	 */
	if (bm->v_update_delay == BGP_UPDATE_DELAY_DEFAULT) {
		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
			const char *vrf_name = bgp->name;

			if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
				vrf_name = VRF_DEFAULT_NAME;
			if (bgp_global_update_delay_instance_rule(bm->v_update_delay,
								  bgp->v_update_delay, vrf_name,
								  out) != BGP_CFG_OK)
				vrf_cfg = true;
		}
	}

	return bgp_global_update_delay_set_rule(vrf_cfg, update_delay, establish_wait, out);
}

enum bgp_cfg_result bgp_global_update_delay_set(uint16_t update_delay, uint16_t establish_wait)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->v_update_delay = update_delay;
	bm->v_establish_wait = establish_wait;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		bgp->v_update_delay = bm->v_update_delay;
		bgp->v_establish_wait = bm->v_establish_wait;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_update_delay_unset(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->v_update_delay = BGP_UPDATE_DELAY_DEFAULT;
	bm->v_establish_wait = bm->v_update_delay;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		bgp->v_update_delay = bm->v_update_delay;
		bgp->v_establish_wait = bm->v_establish_wait;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_ipv6_auto_ra_set(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	UNSET_FLAG(bm->flags, BM_FLAG_IPV6_NO_AUTO_RA);
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		UNSET_FLAG(bgp->flags, BGP_FLAG_IPV6_NO_AUTO_RA);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_ipv6_auto_ra_unset(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	SET_FLAG(bm->flags, BM_FLAG_IPV6_NO_AUTO_RA);
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		SET_FLAG(bgp->flags, BGP_FLAG_IPV6_NO_AUTO_RA);

	return BGP_CFG_OK;
}
