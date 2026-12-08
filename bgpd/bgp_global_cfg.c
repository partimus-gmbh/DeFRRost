// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of what is not of one BGP instance, see
 * bgp_global_cfg.h. The bodies of the setters are the ones of the
 * classic CLI handlers: the same order of side effects, the same result
 * when the value is already set.
 */

#include <zebra.h>

#include "frrevent.h"
#include "if.h"
#include "ipaddr.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"
/* the flags kept by interface name */
#include "typesafe.h"
#include "vrf.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
/* bgp_evpn.h and others need these two in front of them */
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_global_cfg.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_zebra.h"

/*
 * Options of the process and the BGP knobs of an interface.
 */

/* The local MAC of a VNI of the default instance. */

DEFINE_MTYPE_STATIC(BGPD, BGP_LOCAL_MAC, "BGP sequence number override of a local MAC");

PREDECL_RBTREE_UNIQ(bgp_local_macs);

/* The sequence number `bgp local-mac` gave a MAC of a VNI. */
struct bgp_local_mac {
	struct bgp_local_macs_item item;
	vni_t vni;
	struct ethaddr mac;
	uint32_t seq;
};

static int bgp_local_mac_cmp(const struct bgp_local_mac *one, const struct bgp_local_mac *other)
{
	if (one->vni != other->vni)
		return one->vni < other->vni ? -1 : 1;
	return memcmp(&one->mac, &other->mac, sizeof(one->mac));
}

DECLARE_RBTREE_UNIQ(bgp_local_macs, struct bgp_local_mac, item, bgp_local_mac_cmp);

static struct bgp_local_macs_head local_macs = INIT_RBTREE_UNIQ(local_macs);

static struct bgp_local_mac *local_mac_find(vni_t vni, const struct ethaddr *mac)
{
	struct bgp_local_mac key = { .vni = vni, .mac = *mac };

	return bgp_local_macs_find(&local_macs, &key);
}

bool bgp_local_mac_override_seq(vni_t vni, const struct ethaddr *mac, uint32_t *seq)
{
	struct bgp_local_mac *override = local_mac_find(vni, mac);

	if (!override)
		return false;
	*seq = override->seq;
	return true;
}

void bgp_local_mac_overrides_fini(void)
{
	struct bgp_local_mac *override;

	while ((override = bgp_local_macs_pop(&local_macs)))
		XFREE(MTYPE_BGP_LOCAL_MAC, override);
	bgp_local_macs_fini(&local_macs);
}

enum bgp_cfg_result bgp_default_instance_rule(bool usable, struct bgp_cfg_out *out)
{
	if (!usable) {
		bgp_cfg_out_add(out, "Default BGP instance is not there\n");
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_local_mac_check(const struct bgp *bgp, struct bgp_cfg_out *out)
{
	return bgp_default_instance_rule(bgp && !IS_BGP_INSTANCE_HIDDEN(bgp), out);
}

enum bgp_cfg_result bgp_global_local_mac_set(struct bgp *bgp, vni_t vni, struct ethaddr mac,
					     uint32_t seq, struct bgp_cfg_out *out)
{
	struct bgp_local_mac *override;
	struct ipaddr ip;
	int rv;

	memset(&ip, 0, sizeof(ip));

	rv = bgp_evpn_local_macip_add(bgp, vni, &mac, &ip, 0 /* flags */, 0 /* arp_nd */, seq,
				      zero_esi);
	if (rv < 0) {
		bgp_cfg_out_add(out, "Internal error\n");
		return BGP_CFG_WARNED;
	}

	/* kept for every later add of the MAC from zebra, see bgp_local_mac_override_seq() */
	override = local_mac_find(vni, &mac);
	if (!override) {
		override = XCALLOC(MTYPE_BGP_LOCAL_MAC, sizeof(*override));
		override->vni = vni;
		override->mac = mac;
		bgp_local_macs_add(&local_macs, override);
	}
	override->seq = seq;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_local_mac_unset(struct bgp *bgp, vni_t vni, struct ethaddr mac,
					       struct bgp_cfg_out *out)
{
	struct bgp_local_mac *override = local_mac_find(vni, &mac);
	struct bgpevpn *vpn = bgp_evpn_lookup_vni(bgp, vni);
	struct ipaddr ip;
	int rv;

	if (override) {
		bgp_local_macs_del(&local_macs, override);
		XFREE(MTYPE_BGP_LOCAL_MAC, override);
	}

	/*
	 * A VNI that is not live has no local route to withdraw: they went
	 * with it, and its next add from zebra brings the MAC with zebra's
	 * sequence number.
	 */
	if (!vpn || !is_vni_live(vpn))
		return BGP_CFG_OK;

	memset(&ip, 0, sizeof(ip));

	rv = bgp_evpn_local_macip_del(bgp, vni, &mac, &ip, ZEBRA_NEIGH_ACTIVE);
	if (rv < 0) {
		bgp_cfg_out_add(out, "Internal error\n");
		return BGP_CFG_WARNED;
	}

	/*
	 * The route is gone also where zebra holds the MAC as local (learnt
	 * in the bridge): zebra sends the VNI's local MACs again and the MAC
	 * it holds comes back with zebra's sequence number. The other MACs
	 * of the VNI come again too and keep their overrides
	 * (bgp_local_mac_override_seq()). No request id: the answer ends
	 * the wait of no object.
	 */
	bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_L2VNI, vni, NULL, 0);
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

enum bgp_cfg_result bgp_global_community_alias_check(const char *community, struct bgp_cfg_out *out)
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

enum bgp_cfg_result bgp_global_community_alias_set(const char *community, const char *alias,
						   struct bgp_cfg_out *out)
{
	struct community_alias ca = {};
	struct community_alias *lookup_community;
	struct community_alias *lookup_alias;
	bool deleted = false;

	/* the rule the model has too (aliases_validate(), bgpd/bgp_model_rules.c) */
	if (community_alias_name_reads_as_community(alias)) {
		bgp_cfg_out_add(out, COMMUNITY_ALIAS_READS_AS_COMMUNITY "\n", alias);
		return BGP_CFG_WARNED;
	}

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

enum bgp_cfg_result bgp_global_community_alias_unset(const char *community, const char *alias)
{
	struct community_alias ca = {};

	strlcpy(ca.community, community, sizeof(ca.community));
	strlcpy(ca.alias, alias, sizeof(ca.alias));

	bgp_ca_alias_delete(&ca);
	bgp_ca_community_delete(&ca);

	return BGP_CFG_OK;
}

/* No-rib and the advertisement delay of the process. */

enum bgp_cfg_result bgp_global_no_rib_set(struct bgp_cfg_out *out)
{
	if (bgp_option_check(BGP_OPT_NO_FIB)) {
		bgp_cfg_out_add(out, "%% No-RIB option is already set, nothing to do here.\n");
		return BGP_CFG_OK;
	}

	bgp_option_norib_set_runtime();

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_no_rib_unset(struct bgp_cfg_out *out)
{
	if (!bgp_option_check(BGP_OPT_NO_FIB)) {
		bgp_cfg_out_add(out, "%% No-RIB option is not set, nothing to do here.\n");
		return BGP_CFG_OK;
	}

	bgp_option_norib_unset_runtime();

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_advertisement_delay_set(uint16_t delay)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->v_advertisement_delay = delay;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp->v_advertisement_delay = bm->v_advertisement_delay;

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_advertisement_delay_unset(void)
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
/*
 * The flags of mask of the BGP data of the interface
 * as flags says, with what a change of them does: the one writer for the
 * classic setters and for the flags of a name (bgp_interface_name_flags_set()).
 */
static void bgp_interface_flags_write(struct interface *ifp, uint32_t mask, uint32_t flags)
{
	struct bgp_interface *iifp = ifp->info;
	uint32_t changed;

	if (!iifp)
		return;
	changed = (iifp->flags ^ flags) & mask;
	if (!changed)
		return;
	iifp->flags = (iifp->flags & ~mask) | (flags & mask);
	/* trigger a nht update on eBGP sessions */
	if (if_is_operative(ifp))
		bgp_nht_ifp_up(ifp);
	/*
	 * The label bindings that the flag decides
	 * follow it, also of paths that the walk above does not reach.
	 */
	if (CHECK_FLAG(changed, BGP_INTERFACE_MPLS_L3VPN_SWITCHING))
		bgp_mplsvpn_nh_label_bind_ifp_changed(ifp);
}

static void bgp_interface_flag_write(struct interface *ifp, uint32_t flag, bool set)
{
	bgp_interface_flags_write(ifp, flag, set ? flag : 0);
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

/* The flags of the BGP data of an interface that a name keeps. */
#define BGP_INTERFACE_NAME_FLAGS                                                                  \
	(BGP_INTERFACE_MPLS_BGP_FORWARDING | BGP_INTERFACE_MPLS_L3VPN_SWITCHING)

DEFINE_MTYPE_STATIC(BGPD, BGP_IF_NAME, "BGP flags of an interface name");

PREDECL_RBTREE_UNIQ(bgp_if_names);

/* The flags kept for one name: an entry exists only for flags other than 0. */
struct bgp_if_name {
	struct bgp_if_names_item item;
	char name[IFNAMSIZ];
	uint32_t flags;
};

static int bgp_if_name_cmp(const struct bgp_if_name *one, const struct bgp_if_name *other)
{
	return strcmp(one->name, other->name);
}

DECLARE_RBTREE_UNIQ(bgp_if_names, struct bgp_if_name, item, bgp_if_name_cmp);

static struct bgp_if_names_head if_names_kept = INIT_RBTREE_UNIQ(if_names_kept);

static struct bgp_if_name *if_name_kept(const char *name)
{
	struct bgp_if_name key = {};

	strlcpy(key.name, name, sizeof(key.name));
	return bgp_if_names_find(&if_names_kept, &key);
}

uint32_t bgp_interface_name_flags(const char *name)
{
	struct bgp_if_name *kept = if_name_kept(name);

	return kept ? kept->flags : 0;
}

void bgp_interface_name_flags_set(const char *name, uint32_t flags)
{
	struct bgp_if_name *kept = if_name_kept(name);
	char own[IFNAMSIZ];
	struct interface *ifp;
	struct vrf *vrf;

	flags &= BGP_INTERFACE_NAME_FLAGS;
	strlcpy(own, name, sizeof(own));
	if (flags && !kept) {
		kept = XCALLOC(MTYPE_BGP_IF_NAME, sizeof(*kept));
		strlcpy(kept->name, name, sizeof(kept->name));
		bgp_if_names_add(&if_names_kept, kept);
	}
	if (kept)
		kept->flags = flags;
	/* name may be the entry's own: it is not read after the entry goes */
	if (kept && !flags) {
		bgp_if_names_del(&if_names_kept, kept);
		XFREE(MTYPE_BGP_IF_NAME, kept);
	}

	/*
	 * every interface of the name through the one
	 * writer, as each gets the kept flags when it is made
	 * (bgp_ifp_create()). The library keeps one interface per name
	 * (if_get_by_name() moves it between VRFs), so today this is one.
	 * own: name may have been the entry's, freed above.
	 */
	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		ifp = if_lookup_by_name_vrf(own, vrf);
		if (ifp)
			bgp_interface_flags_write(ifp, BGP_INTERFACE_NAME_FLAGS, flags);
	}
}

void bgp_interface_names_each(void (*fn)(const char *name, const void *arg), const void *arg)
{
	struct bgp_if_name *kept;

	frr_each_safe (bgp_if_names, &if_names_kept, kept)
		fn(kept->name, arg);
}

void bgp_interface_names_fini(void)
{
	struct bgp_if_name *kept;

	while ((kept = bgp_if_names_pop(&if_names_kept)))
		XFREE(MTYPE_BGP_IF_NAME, kept);
	bgp_if_names_fini(&if_names_kept);
}

/*
 * Graceful restart and graceful shutdown as given outside an instance:
 * they write the state of the process and then walk every instance. The
 * forms of one instance are in bgp_instance_cfg.c.
 */

/* The mode of graceful restart of the process. */

enum bgp_cfg_result bgp_gr_global_mode_instance_rule(bool process_has_mode,
						     enum global_mode instance_mode,
						     const char *name, struct bgp_cfg_out *out)
{
	if (!process_has_mode && instance_mode != GLOBAL_HELPER) {
		bgp_cfg_out_add(out, "%% graceful-restart configuration found in %s, mode %d\n",
				name, instance_mode);
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_gr_global_mode_set_rule(bool instance_conflict, struct bgp_cfg_out *out)
{
	if (instance_conflict) {
		bgp_cfg_out_add(out,
				"%%Failed: global graceful-restart not permitted with per-vrf configuration\n");
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

/*
 * The check of the classic command that sets flag, on the running state.
 * As the classic handler: the flag first, then the instances only while
 * the process has no mode, each line when its instance is found.
 */
static enum bgp_cfg_result bgp_global_gr_mode_set_check(uint32_t flag, struct bgp_cfg_out *out)
{
	struct listnode *node;
	struct bgp *bgp;
	bool process_has_mode;
	bool vrf_cfg = false;

	if (CHECK_FLAG(bm->flags, flag))
		return BGP_CFG_OK;

	/* See if GR is set per-vrf and warn user to delete */
	process_has_mode = !!CHECK_FLAG(bm->flags, BM_FLAG_GR_CONFIGURED);
	if (!process_has_mode) {
		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
			enum global_mode gr_mode = bgp_global_gr_mode_get(bgp);
			/* the name only of an instance that the rule has a line for */
			const char *name = gr_mode == GLOBAL_HELPER ? NULL : bgp->name_pretty;

			if (bgp_gr_global_mode_instance_rule(process_has_mode, gr_mode, name,
							     out) != BGP_CFG_OK)
				vrf_cfg = true;
		}
	}

	return bgp_gr_global_mode_set_rule(vrf_cfg, out);
}

enum bgp_cfg_result bgp_global_gr_restarter_set_check(struct bgp_cfg_out *out)
{
	return bgp_global_gr_mode_set_check(BM_FLAG_GR_RESTARTER, out);
}

enum bgp_cfg_result bgp_global_gr_disabled_set_check(struct bgp_cfg_out *out)
{
	return bgp_global_gr_mode_set_check(BM_FLAG_GR_DISABLED, out);
}

/*
 * The four commands of the mode given outside an instance: on sets and
 * the other removes, disable is the mode that disables.
 */
static enum bgp_cfg_result bgp_global_gr_mode_change(bool on, bool disable, struct bgp_cfg_out *out)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;
	enum global_gr_command command;
	const char *str;
	int ret = BGP_GR_FAILURE;

	if (disable) {
		if ((on && CHECK_FLAG(bm->flags, BM_FLAG_GR_DISABLED)) ||
		    (!on && !CHECK_FLAG(bm->flags, BM_FLAG_GR_DISABLED)))
			return BGP_CFG_OK;
		command = on ? GLOBAL_DISABLE_CMD : NO_GLOBAL_DISABLE_CMD;
	} else {
		if ((on && CHECK_FLAG(bm->flags, BM_FLAG_GR_RESTARTER)) ||
		    (!on && !CHECK_FLAG(bm->flags, BM_FLAG_GR_RESTARTER)))
			return BGP_CFG_OK;
		command = on ? GLOBAL_GR_CMD : NO_GLOBAL_GR_CMD;
	}

	/* Set flag globally */
	if (on) {
		if (disable) {
			UNSET_FLAG(bm->flags, BM_FLAG_GR_RESTARTER);
			SET_FLAG(bm->flags, BM_FLAG_GR_DISABLED);
		} else {
			SET_FLAG(bm->flags, BM_FLAG_GR_RESTARTER);
			UNSET_FLAG(bm->flags, BM_FLAG_GR_DISABLED);
		}
	} else {
		if (disable)
			UNSET_FLAG(bm->flags, BM_FLAG_GR_DISABLED);
		else
			UNSET_FLAG(bm->flags, BM_FLAG_GR_RESTARTER);
	}

	/* Initiate processing for all BGP instances. */
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		/* the one code of the classic CLI for the step, a failed message first */
		ret = bgp_gr_mode_step_code(bgp_instance_gr_mode_command(bgp, command));
		if (ret != BGP_GR_SUCCESS)
			bgp_cfg_out_add(out,
					"%% Applying global graceful-restart %s config to vrf %s failed, error %d\n",
					(disable) ? "disable" : "",
					bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT ? "Default"
										    : bgp->name,
					ret);
	}

	bgp_cfg_out_add(out,
			"Graceful restart configuration changed, reset all peers to take effect\n");

	/* the code of the last instance ends the command, as in the classic CLI */
	str = bgp_cfg_error_text(ret);
	if (!str)
		return BGP_CFG_OK;
	bgp_cfg_out_add(out, "%% %s\n", str);
	return BGP_CFG_STORED_REFUSED;
}

enum bgp_cfg_result bgp_global_gr_restarter_set(struct bgp_cfg_out *out)
{
	return bgp_global_gr_mode_change(true, false, out);
}

enum bgp_cfg_result bgp_global_gr_restarter_unset(struct bgp_cfg_out *out)
{
	return bgp_global_gr_mode_change(false, false, out);
}

enum bgp_cfg_result bgp_global_gr_disabled_set(struct bgp_cfg_out *out)
{
	return bgp_global_gr_mode_change(true, true, out);
}

enum bgp_cfg_result bgp_global_gr_disabled_unset(struct bgp_cfg_out *out)
{
	return bgp_global_gr_mode_change(false, true, out);
}

/* A time or a flag of graceful restart: the process, then every instance. */

enum bgp_cfg_result bgp_global_gr_stalepath_time_set(uint32_t stalepath_time)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->stalepath_time = stalepath_time;
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_stalepath_time_set(bgp, stalepath_time);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_gr_stalepath_time_unset(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->stalepath_time = BGP_DEFAULT_STALEPATH_TIME;
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_stalepath_time_unset(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_gr_select_defer_time_set(uint32_t defer_time)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->select_defer_time = defer_time;
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_select_defer_time_set(bgp, defer_time);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_gr_select_defer_time_unset(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->select_defer_time = BGP_DEFAULT_SELECT_DEFERRAL_TIME;
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_select_defer_time_unset(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_gr_preserve_fw_set(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	SET_FLAG(bm->flags, BM_FLAG_GR_PRESERVE_FWD);
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_preserve_fw_set(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_gr_preserve_fw_unset(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	UNSET_FLAG(bm->flags, BM_FLAG_GR_PRESERVE_FWD);
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_preserve_fw_unset(bgp);
	return BGP_CFG_OK;
}

/* The restart time: the process, then every instance and its peers. */

enum bgp_cfg_result bgp_global_gr_restart_time_set(uint32_t restart_time)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->restart_time = restart_time;
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_restart_time_set(bgp, restart_time);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_gr_restart_time_unset(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->restart_time = BGP_DEFAULT_RESTART_TIME;
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_gr_restart_time_unset(bgp);
	return BGP_CFG_OK;
}

/* Graceful shutdown of the process. */

enum bgp_cfg_result bgp_graceful_shutdown_global_instance_rule(bool process_graceful_shutdown,
							       bool instance_graceful_shutdown,
							       const char *vrf_name,
							       struct bgp_cfg_out *out)
{
	if (!process_graceful_shutdown && instance_graceful_shutdown) {
		bgp_cfg_out_add(out, "%% graceful-shutdown configuration found in vrf %s\n",
				vrf_name);
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_graceful_shutdown_global_set_rule(bool instance_conflict,
							  struct bgp_cfg_out *out)
{
	if (instance_conflict) {
		bgp_cfg_out_add(out, "%%Failed: global graceful-shutdown not permitted\n");
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_graceful_shutdown_set_check(struct bgp_cfg_out *out)
{
	struct listnode *node;
	struct bgp *bgp;
	bool process_graceful_shutdown;
	bool vrf_cfg = false;

	process_graceful_shutdown = !!CHECK_FLAG(bm->flags, BM_FLAG_GRACEFUL_SHUTDOWN);
	if (process_graceful_shutdown)
		return BGP_CFG_OK;

	/* See if graceful-shutdown is set per-vrf and warn user to delete */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		bool has = !!CHECK_FLAG(bgp->flags, BGP_FLAG_GRACEFUL_SHUTDOWN);
		const char *vrf_name = NULL;

		/*
		 * the name only of an instance that the rule has a line for:
		 * the name of the default VRF is a call
		 */
		if (has)
			vrf_name = bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT ? VRF_DEFAULT_NAME
									       : bgp->name;
		if (bgp_graceful_shutdown_global_instance_rule(process_graceful_shutdown, has,
							       vrf_name, out) != BGP_CFG_OK)
			vrf_cfg = true;
	}

	return bgp_graceful_shutdown_global_set_rule(vrf_cfg, out);
}

enum bgp_cfg_result bgp_global_graceful_shutdown_set(struct bgp_cfg_out *out)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	if (CHECK_FLAG(bm->flags, BM_FLAG_GRACEFUL_SHUTDOWN))
		return BGP_CFG_OK;

	/* Set flag globally */
	SET_FLAG(bm->flags, BM_FLAG_GRACEFUL_SHUTDOWN);

	/* Initiate processing for all BGP instances. */
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_graceful_shutdown_apply(bgp, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_graceful_shutdown_unset(struct bgp_cfg_out *out)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	if (!CHECK_FLAG(bm->flags, BM_FLAG_GRACEFUL_SHUTDOWN))
		return BGP_CFG_OK;

	/* Unset flag globally */
	UNSET_FLAG(bm->flags, BM_FLAG_GRACEFUL_SHUTDOWN);

	/* Initiate processing for all BGP instances. */
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_instance_graceful_shutdown_apply(bgp, out);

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
			const char *vrf_name = NULL;

			/*
			 * the name only of an instance that the rule has a
			 * line for: the name of the default VRF is a call
			 */
			if (bgp->v_update_delay != BGP_UPDATE_DELAY_DEFAULT)
				vrf_name = bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT
						   ? VRF_DEFAULT_NAME
						   : bgp->name;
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

/*
 * The creation and the removal of an instance.
 */

void bgp_need_listening(struct bgp *bgp)
{
	struct vrf *vrf;

	/* the need is per -l address, not one listener */
	if (bgp_vrf_listens_everywhere(bgp))
		return;
	SET_FLAG(bgp->flags, BGP_FLAG_VRF_MAY_LISTEN);
	vrf = bgp_vrf_lookup_by_instance_type(bgp);
	bgp_handle_socket(bgp, vrf, VRF_UNKNOWN, true);
}

enum bgp_cfg_result bgp_sole_instance_rule(bool has_default, unsigned int instances,
					   struct bgp_cfg_out *out)
{
	if (!has_default) {
		bgp_cfg_out_add(out, "%% No BGP process is configured\n");
		return BGP_CFG_REFUSED;
	}

	if (instances > 1) {
		bgp_cfg_out_add(out, "%% Please specify ASN and VRF\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_found_rule(bool found, struct bgp_cfg_out *out)
{
	if (!found) {
		bgp_cfg_out_add(out, "%% Can't find BGP instance\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_l3vni_rule(vni_t l3vni, struct bgp_cfg_out *out)
{
	if (l3vni) {
		bgp_cfg_out_add(out, "%% Please unconfigure l3vni %u\n", l3vni);
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_dependent_vrf_rule(bool vpn_leak, bool evpn_advertise, bool l3vni,
						    struct bgp_cfg_out *out)
{
	if (vpn_leak || evpn_advertise || l3vni) {
		bgp_cfg_out_add(out,
				"%% Cannot delete default BGP instance. Dependent VRF instances exist\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

/*
 * The list of the process is read only when there is a default instance,
 * as in the classic commands: without one they refuse first.
 */
static unsigned int bgp_instances_beside(const struct bgp *bgp)
{
	return bgp ? listcount(bm->bgp) : 0;
}

enum bgp_cfg_result bgp_global_sole_instance_set_check(const struct bgp *bgp,
						       struct bgp_cfg_out *out)
{
	return bgp_sole_instance_rule(bgp != NULL, bgp_instances_beside(bgp), out);
}

enum bgp_cfg_result bgp_global_sole_instance_unset_check(const struct bgp *bgp,
							 struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;

	ret = bgp_sole_instance_rule(bgp != NULL, bgp_instances_beside(bgp), out);
	if (ret != BGP_CFG_OK)
		return ret;

	return bgp_instance_l3vni_rule(bgp->l3vni, out);
}

enum bgp_cfg_result bgp_global_instance_unset_check(const struct bgp *bgp, struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;

	ret = bgp_instance_found_rule(bgp != NULL, out);
	if (ret != BGP_CFG_OK)
		return ret;

	return bgp_instance_l3vni_rule(bgp->l3vni, out);
}

enum bgp_cfg_result bgp_global_sole_instance_set(struct bgp *bgp)
{
	/* unset the auto created flag as the user config is now present */
	UNSET_FLAG(bgp->vrf_flags, BGP_VRF_AUTO);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_instance_set(as_t as, const char *as_pretty, const char *name,
					    enum bgp_instance_type inst_type,
					    enum asnotation_mode asnotation, struct bgp **bgp_val,
					    struct bgp_cfg_out *out)
{
	struct bgp *bgp = NULL;
	int ret;

	if (as == BGP_PRIVATE_AS_MAX || as == BGP_AS4_MAX)
		bgp_cfg_out_add(out, "Reserved AS used (%u|%u); AS is %u\n", BGP_PRIVATE_AS_MAX,
				BGP_AS4_MAX, as);

	ret = bgp_lookup_by_as_name_type(&bgp, &as, as_pretty, asnotation, name, inst_type, true);
	if (bgp && ret == BGP_INSTANCE_EXISTS)
		ret = BGP_SUCCESS;
	else if (bgp == NULL && ret == BGP_SUCCESS)
		/* SUCCESS and bgp is NULL */
		ret = bgp_get_vty(&bgp, &as, name, inst_type, as_pretty, asnotation);
	/*
	 * Each refusal below comes from an answer behind which the two
	 * functions have written nothing of BGP's configuration: plain
	 * refusals.
	 */
	switch (ret) {
	case BGP_ERR_AS_MISMATCH:
		bgp_cfg_out_add(out, "BGP is already running; AS is %s\n",
				bgp ? bgp->as_pretty : "unknown");
		return BGP_CFG_REFUSED;
	case BGP_ERR_INSTANCE_MISMATCH:
		bgp_cfg_out_add(out, "BGP instance name and AS number mismatch\n");
		bgp_cfg_out_add(out, "BGP instance is already running; AS is %s\n",
				bgp ? bgp->as_pretty : "unknown");
		return BGP_CFG_REFUSED;
	}

	if (!bgp) {
		bgp_cfg_out_add(out, "BGP instance not found\n");
		return BGP_CFG_REFUSED;
	}

	if (inst_type == BGP_INSTANCE_TYPE_DEFAULT)
		bgp_need_listening(bgp);

	/*
	 * The leaks waiting for this instance are
	 * the caller's: bgp_global_instance_leak() for the classic command,
	 * the model orders its own.
	 */
	if (inst_type == BGP_INSTANCE_TYPE_VRF || IS_BGP_INSTANCE_HIDDEN(bgp)) {
		UNSET_FLAG(bgp->flags, BGP_FLAG_INSTANCE_HIDDEN);
		UNSET_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);
	}
	/* Pending: handle when user tries to change a view to vrf n vv.
	 */
	/* for an instance that carries the mark of one that EVPN made,
	 * - update as_pretty
	 * - update asnotation if explicitly mentioned and none is configured
	 */
	if (CHECK_FLAG(bgp->vrf_flags, BGP_VRF_AUTO)) {
		XFREE(MTYPE_BGP_NAME, bgp->as_pretty);
		bgp->as_pretty = XSTRDUP(MTYPE_BGP_NAME, as_pretty);
		if (!CHECK_FLAG(bgp->config, BGP_CONFIG_ASNOTATION) &&
		    asnotation != ASNOTATION_UNDEFINED) {
			SET_FLAG(bgp->config, BGP_CONFIG_ASNOTATION);
			bgp->asnotation = asnotation;
		}
	}

	/* unset the auto created flag as the user config is now present */
	UNSET_FLAG(bgp->vrf_flags, BGP_VRF_AUTO);

	*bgp_val = bgp;
	return BGP_CFG_OK;
}

bool bgp_global_instance_appears(const char *name)
{
	struct bgp *bgp = name ? bgp_lookup_by_name_filter(name, false) : bgp_get_default();

	return !bgp || IS_BGP_INSTANCE_HIDDEN(bgp);
}

void bgp_global_instance_leak(struct bgp *bgp, enum bgp_instance_type inst_type, bool appeared)
{
	/*
	 * the instances that import from it, at every entry where the kind
	 * of a VRF was asked for: the kind asked for, not the
	 * kind of the instance (an instance that EVPN made is taken over by
	 * another kind)
	 */
	if (inst_type == BGP_INSTANCE_TYPE_VRF) {
		bgp_vpn_leak_export(bgp);
		return;
	}
	if (bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT || !appeared)
		return;

	/*
	 * the leaks that waited for the default instance, once, where it
	 * appears: the instances that import from it, then the exports of
	 * every VRF to its VPN tables and the imports from them. Run only
	 * behind the interfaces that zebra sends again for the registration of
	 * the instance (bgp_ifp_create()), they would not run without zebra
	 * and not in the order of the make.
	 */
	bgp_vpn_leak_export(bgp);
	vpn_leak_postchange_all();
}

/*
 * What the rule of the dependent VRF asks about the VPN configuration of
 * an instance of a VRF.
 */
static bool bgp_instance_vpn_leak(const struct bgp *bgp)
{
	return CHECK_FLAG(bgp->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT) ||
	       CHECK_FLAG(bgp->af_flags[AFI_IP6][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT) ||
	       CHECK_FLAG(bgp->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT) ||
	       CHECK_FLAG(bgp->af_flags[AFI_IP6][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT) ||
	       CHECK_FLAG(bgp->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_EXPORT) ||
	       CHECK_FLAG(bgp->af_flags[AFI_IP6][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_EXPORT);
}

/* The same about what it advertises in EVPN. */
static bool bgp_instance_evpn_advertise(const struct bgp *bgp)
{
	return CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST) ||
	       CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN],
			  BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP) ||
	       CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV6_UNICAST) ||
	       CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN],
			  BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP);
}

enum bgp_cfg_result bgp_global_instance_unset(struct bgp *bgp, struct bgp_cfg_out *out)
{
	/* an instance that EVPN made was ended by the walk */
	bool ended = false;

	/*
	 * A default instance does not go while an instance of a VRF depends
	 * on it. One without the mark of EVPN that does not depend on it
	 * stays behind, one with that mark is ended when the walk gets to it.
	 */
	if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT) {
		struct listnode *node, *nnode;
		struct bgp *tmp_bgp;
		enum bgp_cfg_result ret;
		bool evpn_advertise;

		for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, tmp_bgp)) {
			if (tmp_bgp->inst_type != BGP_INSTANCE_TYPE_VRF)
				continue;

			if (CHECK_FLAG(tmp_bgp->vrf_flags, BGP_VRF_AUTO)) {
				bgp_delete(tmp_bgp);
				ended = true;
				continue;
			}

			/*
			 * A refusal comes behind the deletions of the walk
			 * so far, which stay: the facts are read now, not
			 * before the walk.
			 */
			evpn_advertise = bgp == bgp_get_evpn() &&
					 bgp_instance_evpn_advertise(tmp_bgp);
			ret = bgp_instance_dependent_vrf_rule(bgp_instance_vpn_leak(tmp_bgp),
							      evpn_advertise, tmp_bgp->l3vni != 0,
							      out);
			if (ret != BGP_CFG_OK)
				return ended ? BGP_CFG_STORED_REFUSED : BGP_CFG_REFUSED;
		}
	}

	bgp_delete(bgp);

	return BGP_CFG_OK;
}
