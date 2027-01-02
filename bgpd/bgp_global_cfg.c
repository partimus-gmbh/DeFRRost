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
	struct ipaddr ip;
	int rv;

	if (override) {
		bgp_local_macs_del(&local_macs, override);
		XFREE(MTYPE_BGP_LOCAL_MAC, override);
	}

	memset(&ip, 0, sizeof(ip));

	/*
	 * It fails only where the VNI is not there or not live: such a VNI
	 * has no local route to withdraw, they went with it, and its next add
	 * from zebra brings the MAC with zebra's sequence number.
	 */
	rv = bgp_evpn_local_macip_del(bgp, vni, &mac, &ip, ZEBRA_NEIGH_ACTIVE);
	if (rv < 0)
		return BGP_CFG_OK;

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

/* No-rib of the process. */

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

/* The BGP knobs of an interface. */

/*
 * The flags of mask of the BGP data of the interface
 * as flags says, with what a change of them does: the writer of the flags
 * of a name (bgp_interface_name_flags_set()).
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

enum bgp_cfg_result bgp_global_instance_unset_check(const struct bgp *bgp, struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;

	ret = bgp_instance_found_rule(bgp != NULL, out);
	if (ret != BGP_CFG_OK)
		return ret;

	return bgp_instance_l3vni_rule(bgp->l3vni, out);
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

	/*
	 * The leaks waiting for this instance are
	 * the caller's: bgp_global_instance_leak() for the classic command,
	 * the model orders its own.
	 */
	if (inst_type == BGP_INSTANCE_TYPE_VRF || IS_BGP_INSTANCE_HIDDEN(bgp)) {
		UNSET_FLAG(bgp->flags, BGP_FLAG_INSTANCE_HIDDEN);
		UNSET_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);
	}

	/* a base instance listens while it is there, also one hidden until now */
	if (inst_type == BGP_INSTANCE_TYPE_DEFAULT)
		bgp_need_listening(bgp);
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
