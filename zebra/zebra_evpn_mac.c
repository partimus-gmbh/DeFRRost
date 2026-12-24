// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN for VxLAN code
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 */

#include <zebra.h>

#include "hash.h"
#include "interface.h"
#include "jhash.h"
#include "memory.h"
#include "prefix.h"
#include "vlan.h"
#include "json.h"
#include "printfrr.h"

#include "zebra/zserv.h"
#include "zebra/debug.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_evpn_adapter_dev.h"

DEFINE_MTYPE_STATIC(ZEBRA, MAC, "EVPN MAC");

/*
 * Return number of valid MACs in an EVPN's MAC hash table - all
 * remote MACs and non-internal (auto) local MACs count.
 */
uint32_t num_valid_macs(struct zebra_evpn *zevpn)
{
	unsigned int i;
	uint32_t num_macs = 0;
	struct hash *hash;
	struct hash_bucket *hb;
	struct zebra_mac *mac;

	hash = zevpn->mac_table;
	if (!hash)
		return num_macs;
	for (i = 0; i < hash->size; i++) {
		for (hb = hash->index[i]; hb; hb = hb->next) {
			mac = (struct zebra_mac *)hb->data;
			if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) ||
			    CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL) ||
			    !CHECK_FLAG(mac->flags, ZEBRA_MAC_AUTO))
				num_macs++;
		}
	}

	return num_macs;
}

uint32_t num_dup_detected_macs(struct zebra_evpn *zevpn)
{
	unsigned int i;
	uint32_t num_macs = 0;
	struct hash *hash;
	struct hash_bucket *hb;
	struct zebra_mac *mac;

	hash = zevpn->mac_table;
	if (!hash)
		return num_macs;
	for (i = 0; i < hash->size; i++) {
		for (hb = hash->index[i]; hb; hb = hb->next) {
			mac = (struct zebra_mac *)hb->data;
			if (mac->dad_duplicate)
				num_macs++;
		}
	}

	return num_macs;
}

/* Setup mac_list against the access port. This is done when a mac uses
 * the ifp as destination for the first time
 */
static void zebra_evpn_mac_ifp_new(struct zebra_if *zif)
{
	if (IS_ZEBRA_DEBUG_EVPN_MH_MAC)
		zlog_debug("MAC list created for ifp %s (%u)", zif->ifp->name,
			   zif->ifp->ifindex);

	zif->mac_list = list_new();
	listset_app_node_mem(zif->mac_list);
}

/* Unlink local mac from a destination access port */
static void zebra_evpn_mac_ifp_unlink(struct zebra_mac *zmac)
{
	struct zebra_if *zif;
	struct interface *ifp = zmac->ifp;

	if (!ifp)
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_MAC)
		zlog_debug("VNI %d MAC %pEA unlinked from ifp %s (%u)",
			   zmac->zevpn->vni, &zmac->macaddr, ifp->name,
			   ifp->ifindex);

	zif = ifp->info;

	if (zif && zif->mac_list)
		list_delete_node(zif->mac_list, &zmac->ifp_listnode);

	zmac->ifp = NULL;
}

/* Free up the mac_list if any as a part of the interface del/cleanup */
void zebra_evpn_mac_ifp_del(struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;
	struct listnode *node;
	struct zebra_mac *zmac;

	if (!zif->mac_list)
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_MAC)
		zlog_debug("MAC list deleted for ifp %s (%u)", zif->ifp->name,
			   zif->ifp->ifindex);

	for (ALL_LIST_ELEMENTS_RO(zif->mac_list, node, zmac))
		zebra_evpn_mac_ifp_unlink(zmac);

	list_delete(&zif->mac_list);
}

/* Link local mac to destination access port. This is done only if the
 * local mac is associated with a zero ESI i.e. single attach or lacp-bypass
 * bridge port member
 */
static void zebra_evpn_mac_ifp_link(struct zebra_mac *zmac,
				    struct interface *ifp)
{
	struct zebra_if *zif;

	if (!CHECK_FLAG(zmac->flags, ZEBRA_MAC_LOCAL))
		return;

	/* already linked to the destination */
	if (zmac->ifp == ifp)
		return;

	/* unlink the mac from any old destination */
	if (zmac->ifp)
		zebra_evpn_mac_ifp_unlink(zmac);

	if (!ifp)
		return;

	zif = ifp->info;
	/* the interface mac_list is created on first mac link attempt */
	if (!zif->mac_list)
		zebra_evpn_mac_ifp_new(zif);

	if (IS_ZEBRA_DEBUG_EVPN_MH_MAC)
		zlog_debug("VNI %d MAC %pEA linked to ifp %s (%u)",
			   zmac->zevpn->vni, &zmac->macaddr, ifp->name,
			   ifp->ifindex);

	zmac->ifp = ifp;
	listnode_init(&zmac->ifp_listnode, zmac);
	listnode_add(zif->mac_list, &zmac->ifp_listnode);
}

/* If the mac is a local mac clear links to destination access port */
void zebra_evpn_mac_clear_fwd_info(struct zebra_mac *zmac)
{
	zebra_evpn_mac_ifp_unlink(zmac);
	memset(&zmac->fwd_info, 0, sizeof(zmac->fwd_info));
}

/*
 * Install remote MAC into the forwarding plane.
 */
bool zebra_evpn_mac_frozen(const struct zebra_mac *mac)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	return zvrf && zvrf->dad_freeze && mac->dad_duplicate;
}

/*
 * Install a remote MAC into the kernel, unless duplicate address
 * detection froze it: the one decision for every path that installs one.
 */
int zebra_evpn_rem_mac_install(struct zebra_evpn *zevpn, struct zebra_mac *mac,
			       bool was_static)
{
	struct zevpn_facts facts;
	bool sticky;
	enum zebra_dplane_result res;
	uint32_t nhg_id;
	struct ipaddr vtep_ip;

	if (zebra_evpn_mac_frozen(mac)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u: not installing frozen duplicate %pEA", zevpn->vni,
				   &mac->macaddr);
		return 0;
	}

	facts = zevpn_l2_dev_facts(zevpn);
	if (!facts.ifp || !facts.zif || !facts.br_ifp || !facts.vnip)
		return -1;

	sticky = zebra_evpn_rcv_mac_is_remote_static(zevpn, mac);
	memset(&vtep_ip, 0, sizeof(vtep_ip));

	/* If nexthop group for the FDB entry is inactive (not programmed in
	 * the dataplane) the MAC entry cannot be installed
	 */
	if (mac->es) {
		if (!(mac->es->flags & ZEBRA_EVPNES_NHG_ACTIVE))
			return -1;
		nhg_id = mac->es->nhg_id;
		SET_IPADDR_NONE(&vtep_ip);
	} else {
		nhg_id = 0;
		vtep_ip = mac->fwd_info.r_vtep_ip;
	}

	/* without a VLAN the entry would apply to every VLAN of the port */
	if (facts.vlan_unmapped) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u has no VLAN, MAC %pEA not changed in the kernel",
				   zevpn->vni, &mac->macaddr);
		return -1;
	}

	/*
	 * The kernel keeps a static, sticky entry so on a replace without
	 * those flags: a MAC that is no longer static goes away and comes
	 * back dynamic.
	 */
	/* the kernel has it, through an ES's nexthop group not active yet too */
	if (!sticky && CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DP_STATIC))
		zebra_evpn_rem_mac_uninstall(zevpn, mac, true /*force*/);

	/* the device's row first: no frame finds the bridge's without it */
	zfdb_dev_write(facts.ifp, zevpn->vni, &mac->macaddr);
	res = dplane_rem_mac_add(facts.ifp, facts.br_ifp, facts.fdb_vid, &mac->macaddr,
				 facts.vnip->vni, &vtep_ip, sticky, nhg_id, was_static);
	if (res == ZEBRA_DPLANE_REQUEST_FAILURE)
		return -1;
	if (sticky)
		SET_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DP_STATIC);
	else
		UNSET_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DP_STATIC);
	return 0;
}

/* The MAC is behind the network, or on a segment that is down here */
static bool zebra_evpn_mac_by_device(const struct zebra_mac *mac)
{
	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL))
		return CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE);
	return mac->es && zebra_evpn_es_local_mac_via_network_port(mac->es) &&
	       zebra_evpn_mac_is_static(mac);
}

/* The row of a host whose MAC zebra only learned is the kernel's own matter */
static bool zebra_evpn_mac_by_bridge(struct zebra_mac *mac)
{
	return mac->by_device ||
	       (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL) && zebra_evpn_mac_is_static(mac));
}

void zebra_evpn_mac_fwd_changed(struct zebra_mac *mac)
{
	bool was = mac->by_device, was_by_bridge = mac->by_bridge;

	mac->by_device = zebra_evpn_mac_by_device(mac);
	mac->by_bridge = zebra_evpn_mac_by_bridge(mac);
	if (!mac->zevpn->binding)
		return;
	if (was || mac->by_device)
		zfdb_dev_kick(mac->zevpn->binding->vxlan_if, mac->zevpn->vni, &mac->macaddr);
	zfdb_br_kick_mac(mac->zevpn->binding, &mac->macaddr, 0, was_by_bridge || mac->by_bridge);
}

/* The same, and the port has a row that no table names any more */
void zebra_evpn_mac_unlearn(struct zebra_mac *mac, const struct interface *port)
{
	zebra_evpn_mac_fwd_changed(mac);
	if (port && mac->zevpn->binding)
		zfdb_br_kick_mac(mac->zevpn->binding, &mac->macaddr, port->ifindex, true);
}

void zebra_evpn_mac_port_changed(const struct zebra_if *zif)
{
	struct listnode *node;
	struct zebra_mac *mac;

	if (zif->es_info.es)
		zfdb_dev_kick_es(zif->es_info.es);
	if (!zif->mac_list)
		return;
	for (ALL_LIST_ELEMENTS_RO(zif->mac_list, node, mac))
		zebra_evpn_mac_fwd_changed(mac);
}

/* A row of the VXLAN device has the mark too, also that of a local MAC */
static void zebra_evpn_mac_sticky_set(struct zebra_mac *mac, bool sticky)
{
	if (sticky == !!CHECK_FLAG(mac->flags, ZEBRA_MAC_STICKY))
		return;
	if (sticky)
		SET_FLAG(mac->flags, ZEBRA_MAC_STICKY);
	else
		UNSET_FLAG(mac->flags, ZEBRA_MAC_STICKY);
	zebra_evpn_mac_fwd_changed(mac);
}

/*
 * Uninstall remote MAC from the forwarding plane.
 */
int zebra_evpn_rem_mac_uninstall(struct zebra_evpn *zevpn,
				 struct zebra_mac *mac, bool force)
{
	struct zevpn_facts facts;
	struct ipaddr vtep_ip = { .ipa_type = IPADDR_NONE };
	enum zebra_dplane_result res;

	/* If the MAC was not installed there is no need to uninstall it */
	if (!force && mac->es && !CHECK_FLAG(mac->es->flags, ZEBRA_EVPNES_NHG_ACTIVE)) {
		/* Logged because an earlier non-ES install is left in the
		 * kernel when this skip happens on a non-ES to ES change.
		 */
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: VNI %u MAC %pEA uninstall skipped: es %s nhg not active (es flags 0x%x remote %d nhg_active %d)",
				   __func__, zevpn->vni, &mac->macaddr, mac->es->esi_str,
				   mac->es->flags,
				   !!CHECK_FLAG(mac->es->flags, ZEBRA_EVPNES_REMOTE),
				   !!CHECK_FLAG(mac->es->flags, ZEBRA_EVPNES_NHG_ACTIVE));
		return -1;
	}

	facts = zevpn_l2_dev_facts(zevpn);
	if (!facts.ifp) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p couldn't be uninstalled - no intf",
				   zevpn->vni, zevpn);
		return -1;
	}
	if (!facts.zif || !facts.br_ifp || !facts.vnip)
		return -1;

	/* a local MAC has its port in the VTEP's place */
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE))
		vtep_ip = mac->fwd_info.r_vtep_ip;

	/*
	 * A VNI without a VLAN is written nothing for, so its entries are from
	 * before the bridge began to filter, and have no VLAN either. A delete
	 * without one takes the MAC from every VLAN of the port. That is right
	 * for a device of one VNI. On a single device those are the VLANs of
	 * other VNIs: there the bridge's entry stays, which no frame finds while
	 * the bridge filters. The device's own follows the table of MACs, see
	 * zebra_evpn_mac_fwd_changed(), and FPM is told.
	 */
	if (facts.vlan_unmapped && IS_ZEBRA_VXLAN_IF_SVD(facts.zif)) {
		res = dplane_rem_mac_net_del(facts.ifp, facts.br_ifp, &mac->macaddr,
					     facts.vnip->vni, &vtep_ip);
		return res == ZEBRA_DPLANE_REQUEST_FAILURE ? -1 : 0;
	}

	res = dplane_rem_mac_del(facts.ifp, facts.br_ifp, facts.fdb_vid, &mac->macaddr,
				 facts.vnip->vni, &vtep_ip);
	if (res == ZEBRA_DPLANE_REQUEST_FAILURE)
		return -1;
	UNSET_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DP_STATIC);
	return 0;
}

/*
 * Tell FPM that a MAC has lost its remote entry while the bridge keeps one: it
 * is local now. In the kernel the VXLAN device's row follows by itself, see
 * zebra_evpn_mac_fwd_changed(), and this message passes the kernel by. FPM
 * hears of remote MACs by the messages for the bridge's row, which name the
 * VTEP too, and there is none for this one.
 *
 * Only for single-homed MACs: the message names the VTEP, and a MAC behind an
 * ES has a nexthop group.
 */
void zebra_evpn_rem_mac_net_entry_del(struct zebra_evpn *zevpn, const struct ethaddr *macaddr,
				      const struct ipaddr *vtep_ip)
{
	struct zevpn_facts facts;

	if (ipaddr_is_zero(vtep_ip))
		return;
	/* the device, its information and its bridge: no VNI entry or VLAN needed */
	facts = zevpn_l2_dev_facts(zevpn);
	if (!facts.ifp || !facts.zif || !facts.br_ifp)
		return;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u MAC %pEA is local, telling FPM of the entry to VTEP %pIA",
			   zevpn->vni, macaddr, vtep_ip);

	dplane_rem_mac_net_del(facts.ifp, facts.br_ifp, macaddr, zevpn->vni, vtep_ip);
}

static void zebra_evpn_mac_get_access_info(struct zebra_mac *mac, struct interface **p_ifp,
					   vlanid_t *vid);

/*
 * A local MAC, a host's or a peer's on a local ES, becomes an IRB MAC: BGP
 * loses its route, the peers' sync state, its timer and the ES go, and the
 * bridge port forgets the MAC, the IRB device has it now.
 */
void zebra_evpn_mac_local_release(struct zebra_evpn *zevpn, struct zebra_mac *mac)
{
	struct interface *ifp;
	struct zebra_if *zif;
	vlanid_t vid;

	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL) || CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB))
		return;
	if (zebra_evpn_mac_is_ready_for_bgp(mac->flags))
		zebra_evpn_mac_send_del_to_client(mac, false /* force */);
	zebra_evpn_mac_get_access_info(mac, &ifp, &vid);
	zif = ifp ? ifp->info : NULL;
	if (zif && zif->brslave_info.br_if)
		dplane_local_mac_del(ifp, zif->brslave_info.br_if, vid, &mac->macaddr);
	zebra_evpn_mac_clear_sync_info(mac);
	UNSET_FLAG(mac->flags, ZEBRA_MAC_LOCAL_INACTIVE);
	zebra_evpn_es_mac_deref_entry(mac);
}

/*
 * Forget mac's duplicate address detection: its moves, the freeze and the
 * recovery timer, which would advertise or install the MAC as it was.
 */
void zebra_evpn_mac_dad_clear(struct zebra_mac *mac)
{
	event_cancel(&mac->dad_mac_auto_recovery_timer);
	mac->dad_duplicate = false;
	mac->dad_count = 0;
	mac->detect_start_time.tv_sec = 0;
	mac->detect_start_time.tv_usec = 0;
	mac->dad_dup_detect_time = 0;
	zebra_evpn_mac_fwd_changed(mac);
}

/*
 * A remote MAC becomes local without a bridge port learning it (an IRB
 * device's MAC): no kernel learn replaces the remote entry, so take the
 * entry down, both the bridge's and the VXLAN device's, while the old VTEP
 * and ES are still known, and drop what made the MAC remote.
 */
void zebra_evpn_mac_remote_release(struct zebra_evpn *zevpn, struct zebra_mac *mac)
{
	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE))
		return;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u MAC %pEA of VTEP %pIA becomes local", zevpn->vni, &mac->macaddr,
			   &mac->fwd_info.r_vtep_ip);
	zebra_evpn_rem_mac_uninstall(zevpn, mac, true /*force*/);
	if (!mac->es)
		zebra_evpn_rem_mac_net_entry_del(zevpn, &mac->macaddr, &mac->fwd_info.r_vtep_ip);
	zebra_evpn_es_mac_deref_entry(mac);
	UNSET_FLAG(mac->flags, ZEBRA_MAC_REMOTE | ZEBRA_MAC_REMOTE_DEF_GW | ZEBRA_MAC_STICKY);
	mac->rem_seq = 0;
	zebra_evpn_mac_fwd_changed(mac);
}

/*
 * A remote MAC ends and its entry stays for the neighbors on it: an auto MAC,
 * with nothing of the peer that had it. What stayed of the peer's flags would
 * be asked of the next one that has the MAC, a host of this node too.
 */
static void zebra_evpn_mac_remote_ends(struct zebra_mac *mac)
{
	zebra_evpn_mac_clear_fwd_info(mac);
	UNSET_FLAG(mac->flags, ZEBRA_MAC_REMOTE | ZEBRA_MAC_STICKY | ZEBRA_MAC_REMOTE_DEF_GW |
				       ZEBRA_MAC_REMOTE_DP_STATIC);
	SET_FLAG(mac->flags, ZEBRA_MAC_AUTO);
	mac->rem_seq = 0;
	zebra_evpn_mac_fwd_changed(mac);
}

/*
 * A neighbor on the MAC went, or the word on one of its addresses: what that
 * means for the MAC is said here alone. A MAC with a word of its own, bgpd's
 * or a local host's, stays. One that is held for its neighbors goes with the
 * last of them, its rows with the last remote one.
 */
void zebra_evpn_deref_ip2mac(struct zebra_evpn *zevpn, struct zebra_mac *mac)
{
	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_AUTO))
		return;

	/* If all remote neighbors referencing a remote MAC go away,
	 * we need to uninstall the MAC.
	 */
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) &&
	    remote_neigh_count(mac) == 0) {
		zebra_evpn_rem_mac_uninstall(zevpn, mac, false);
		zebra_evpn_es_mac_deref_entry(mac);
		zebra_evpn_mac_remote_ends(mac);
	}

	/* If no references, delete the MAC. */
	if (!zebra_evpn_mac_in_use(mac))
		zebra_evpn_mac_del(zevpn, mac);
}

static void zebra_evpn_mac_get_access_info(struct zebra_mac *mac,
					   struct interface **p_ifp,
					   vlanid_t *vid)
{
	/* if the mac is associated with an ES we must get the access
	 * info from the ES
	 */
	if (mac->es) {
		/* get the access port from the es */
		*p_ifp = mac->es->zif ? mac->es->zif->ifp : NULL;
		/* get the vlan from the EVPN */
		*vid = zebra_evpn_fdb_vid(mac->zevpn);
	} else {
		*vid = mac->fwd_info.local.vid;
		*p_ifp = if_lookup_by_index_per_ns(zebra_ns_get(), mac->fwd_info.local.ifindex);
	}
}

struct interface *zebra_evpn_mac_access_port(struct zebra_mac *mac)
{
	struct interface *ifp;
	vlanid_t vid;

	zebra_evpn_mac_get_access_info(mac, &ifp, &vid);
	return ifp;
}

#define MAC_BUF_SIZE 256
/*
 * The state of a MAC as text: its flags, and whether it is a duplicate,
 * which is no flag. Takes both, not a MAC, so that flags saved before a
 * change print with the duplicate state the MAC has.
 */
static char *zebra_evpn_mac_state_dump(uint32_t flags, bool duplicate, char *buf, size_t len)
{
	if (flags == 0 && !duplicate) {
		snprintfrr(buf, len, "None ");
		return buf;
	}

	snprintfrr(buf, len, "%s%s%s%s%s%s%s%s%s%s%s%s",
		   CHECK_FLAG(flags, ZEBRA_MAC_LOCAL) ? "LOC " : "",
		   CHECK_FLAG(flags, ZEBRA_MAC_REMOTE) ? "REM " : "",
		   CHECK_FLAG(flags, ZEBRA_MAC_AUTO) ? "AUTO " : "",
		   CHECK_FLAG(flags, ZEBRA_MAC_STICKY) ? "STICKY " : "",
		   CHECK_FLAG(flags, ZEBRA_MAC_REMOTE_RMAC) ? "REM Router " : "",
		   CHECK_FLAG(flags, ZEBRA_MAC_IRB) ? "IRB " : "",
		   CHECK_FLAG(flags, ZEBRA_MAC_REMOTE_DEF_GW) ? "REM DEF GW " : "",
		   duplicate ? "DUP " : "", CHECK_FLAG(flags, ZEBRA_MAC_FPM_SENT) ? "FPM " : "",
		   CHECK_FLAG(flags, ZEBRA_MAC_ES_PEER_ACTIVE) ? "PEER Active " : "",
		   CHECK_FLAG(flags, ZEBRA_MAC_ES_PEER_PROXY) ? "PROXY " : "",
		   CHECK_FLAG(flags, ZEBRA_MAC_LOCAL_INACTIVE) ? "LOC Inactive " : "");
	return buf;
}

static char *zebra_evpn_zebra_mac_flag_dump(struct zebra_mac *mac, char *buf, size_t len)
{
	return zebra_evpn_mac_state_dump(mac->flags, mac->dad_duplicate, buf, len);
}

bool zebra_evpn_mac_for_bgp(const struct zebra_mac *mac)
{
	return zebra_evpn_mac_is_ready_for_bgp(mac->flags) && !zebra_evpn_mac_frozen(mac);
}

/*
 * What duplicate address detection holds of mac changed, by a recovery, a
 * clear or the freeze policy: mac was frozen if was_frozen and BGP had it
 * if was_adv. The kernel gets or loses a remote MAC, BGP a local one that
 * is ready for it. A local MAC BGP had is withdrawn there, the freeze's
 * own delete would only ask BGP for its remote path
 * (zebra_evpn_mac_send_del_to_client()).
 */
static void zebra_evpn_mac_dad_settle(struct zebra_evpn *zevpn, struct zebra_mac *mac,
				      bool was_frozen, bool was_adv)
{
	bool frozen = zebra_evpn_mac_frozen(mac);

	if (frozen != was_frozen)
		zebra_evpn_mac_fwd_changed(mac);
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE)) {
		if (frozen && !was_frozen)
			zebra_evpn_rem_mac_uninstall(zevpn, mac, false /*force*/);
		else if (!frozen && was_frozen)
			zebra_evpn_rem_mac_install(zevpn, mac, false /*was_static*/);
	} else if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
		zebra_evpn_mac_send_add_del_to_client(mac, was_adv, zebra_evpn_mac_for_bgp(mac));
	}
}

void zebra_evpn_mac_dad_release(struct zebra_evpn *zevpn, struct zebra_mac *mac)
{
	bool was_frozen = zebra_evpn_mac_frozen(mac);
	bool was_adv = zebra_evpn_mac_for_bgp(mac);
	struct listnode *node;
	struct zebra_neigh *nbr;

	zebra_evpn_mac_dad_clear(mac);
	zebra_evpn_mac_dad_settle(zevpn, mac, was_frozen, was_adv);

	/*
	 * Its neighbors go with it, after the MAC: their duplicate flags,
	 * inherited from it or their own, and their recovery timers.
	 */
	for (ALL_LIST_ELEMENTS_RO(mac->neigh_list, node, nbr))
		zebra_evpn_neigh_dad_release(zevpn, nbr);
}

static void zebra_evpn_dad_mac_auto_recovery_exp(struct event *t)
{
	struct zebra_mac *mac = EVENT_ARG(t);

	if (IS_ZEBRA_DEBUG_VXLAN) {
		char mac_buf[MAC_BUF_SIZE];

		zlog_debug("%s: duplicate addr mac %pEA flags %slearn count %u host count %u auto recovery expired",
			   __func__, &mac->macaddr,
			   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
							  sizeof(mac_buf)),
			   mac->dad_count, listcount(mac->neigh_list));
	}

	zebra_evpn_mac_dad_release(mac->zevpn, mac);
}

void zebra_evpn_mac_dad_policy(struct zebra_evpn *zevpn, struct zebra_mac *mac, bool old_freeze)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();
	bool was_adv;

	if (!zvrf || !mac->dad_duplicate)
		return;

	/* the recovery the policy has now, none for a permanent freeze */
	event_cancel(&mac->dad_mac_auto_recovery_timer);
	if (zvrf->dad_freeze && zvrf->dad_freeze_time)
		event_add_timer(zrouter.master, zebra_evpn_dad_mac_auto_recovery_exp, mac,
				zvrf->dad_freeze_time, &mac->dad_mac_auto_recovery_timer);

	was_adv = zebra_evpn_mac_is_ready_for_bgp(mac->flags) && !old_freeze;
	zebra_evpn_mac_dad_settle(zevpn, mac, old_freeze, was_adv);
}

static void zebra_evpn_dup_addr_detect_for_mac(struct zebra_mac *mac, struct ipaddr *vtep_ip,
					       bool do_dad, bool *is_dup_detect, bool is_local)
{
	const struct zebra_vrf *zvrf = zebra_evpn_dup_addr_detect_vrf();
	struct zebra_neigh *nbr;
	struct listnode *node = NULL;
	struct timeval elapsed = { 0, 0 };
	bool reset_params = false;

	if (!zvrf || !do_dad)
		return;

	/* MAC is detected as duplicate,
	 * Local MAC event -> hold on advertising to BGP.
	 * Remote MAC event -> hold on installing it.
	 */
	if (mac->dad_duplicate) {
		if (IS_ZEBRA_DEBUG_VXLAN) {
			char mac_buf[MAC_BUF_SIZE];

			zlog_debug("%s: duplicate addr MAC %pEA flags %sskip update to client, learn count %u recover time %u",
				   __func__, &mac->macaddr,
				   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
								  sizeof(mac_buf)),
				   mac->dad_count, zvrf->dad_freeze_time);
		}
		/* For duplicate MAC do not update
		 * client but update neigh due to
		 * this MAC update.
		 */
		if (zvrf->dad_freeze)
			*is_dup_detect = true;

		return;
	}

	/* Check if detection time (M-secs) expired.
	 * Reset learn count and detection start time.
	 */
	monotime_since(&mac->detect_start_time, &elapsed);
	reset_params = (elapsed.tv_sec > zvrf->dad_time);
	if (is_local && !reset_params) {
		/* RFC-7432: A PE/VTEP that detects a MAC mobility
		 * event via LOCAL learning starts an M-second timer.
		 *
		 * NOTE: This is the START of the probe with count is
		 * 0 during LOCAL learn event.
		 * (mac->dad_count == 0 || elapsed.tv_sec >= zvrf->dad_time)
		 */
		reset_params = !mac->dad_count;
	}

	if (reset_params) {
		if (IS_ZEBRA_DEBUG_VXLAN) {
			char mac_buf[MAC_BUF_SIZE];

			zlog_debug("%s: duplicate addr MAC %pEA flags %sdetection time passed, reset learn count %u",
				   __func__, &mac->macaddr,
				   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
								  sizeof(mac_buf)),
				   mac->dad_count);
		}

		mac->dad_count = 0;
		/* Start dup. addr detection (DAD) start time,
		 * ONLY during LOCAL learn.
		 */
		if (is_local)
			monotime(&mac->detect_start_time);

	} else if (!is_local) {
		/* For REMOTE MAC, increment detection count
		 * ONLY while in probe window, once window passed,
		 * next local learn event should trigger DAD.
		 */
		mac->dad_count++;
	}

	/* For LOCAL MAC learn event, once count is reset above via either
	 * initial/start detection time or passed the probe time, the count
	 * needs to be incremented.
	 */
	if (is_local)
		mac->dad_count++;

	if (mac->dad_count >= zvrf->dad_max_moves) {
		flog_warn(EC_ZEBRA_DUP_MAC_DETECTED,
			  "VNI %u: MAC %pEA detected as duplicate during %s VTEP %pIA",
			  mac->zevpn->vni, &mac->macaddr,
			  is_local ? "local update, last" : "remote update, from", vtep_ip);

		mac->dad_duplicate = true;

		/* Capture Duplicate detection time */
		mac->dad_dup_detect_time = monotime(NULL);

		/* Mark all IPs/Neighs as duplicate
		 * associated with this MAC
		 */
		for (ALL_LIST_ELEMENTS_RO(mac->neigh_list, node, nbr)) {
			/* Only Mark IPs which are Local */
			if (!CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_LOCAL))
				continue;

			nbr->dad_duplicate = true;

			nbr->dad_dup_detect_time = monotime(NULL);

			flog_warn(EC_ZEBRA_DUP_IP_INHERIT_DETECTED,
				  "VNI %u: MAC %pEA IP %pIA detected as duplicate during %s update, inherit duplicate from MAC",
				  mac->zevpn->vni, &mac->macaddr, &nbr->ip,
				  is_local ? "local" : "remote");
		}

		/* Start auto recovery timer for this MAC */
		event_cancel(&mac->dad_mac_auto_recovery_timer);
		if (zvrf->dad_freeze && zvrf->dad_freeze_time) {
			if (IS_ZEBRA_DEBUG_VXLAN) {
				char mac_buf[MAC_BUF_SIZE];

				zlog_debug("%s: duplicate addr MAC %pEA flags %sauto recovery time %u start",
					   __func__, &mac->macaddr,
					   zebra_evpn_zebra_mac_flag_dump(
						   mac, mac_buf,
						   sizeof(mac_buf)),
					   zvrf->dad_freeze_time);
			}

			event_add_timer(zrouter.master,
					zebra_evpn_dad_mac_auto_recovery_exp,
					mac, zvrf->dad_freeze_time,
					&mac->dad_mac_auto_recovery_timer);
		}

		/* In case of local update, do not inform to client (BGPd),
		 * upd_neigh for neigh sequence change.
		 */
		if (zvrf->dad_freeze)
			*is_dup_detect = true;
	}
}

/*
 * Print a specific MAC entry.
 */
void zebra_evpn_print_mac(struct zebra_mac *mac, struct vty *vty, json_object *json)
{
	struct zebra_neigh *n = NULL;
	struct listnode *node = NULL;
	char buf1[ETHER_ADDR_STRLEN];
	char buf2[INET6_ADDRSTRLEN];
	struct zebra_vrf *zvrf;
	struct timeval detect_start_time = { 0, 0 };
	char timebuf[MONOTIME_STRLEN];
	char thread_buf[EVENT_TIMER_STRLEN];
	time_t uptime;
	char up_str[MONOTIME_STRLEN];

	zvrf = zebra_vrf_get_evpn();
	prefix_mac2str(&mac->macaddr, buf1, sizeof(buf1));

	uptime = monotime(NULL);
	uptime -= mac->uptime;

	frrtime_to_interval(uptime, up_str, sizeof(up_str));

	if (json) {
		json_object *json_mac = json_object_new_object();

		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
			struct interface *ifp;
			vlanid_t vid;

			zebra_evpn_mac_get_access_info(mac, &ifp, &vid);
			json_object_string_add(json_mac, "type", "local");
			if (ifp) {
				json_object_string_add(json_mac, "intf",
						       ifp->name);
				json_object_int_add(json_mac, "ifindex",
						    ifp->ifindex);
			}
			if (vid)
				json_object_int_add(json_mac, "vlan", vid);
		} else if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE)) {
			json_object_string_add(json_mac, "type", "remote");
			if (mac->es)
				json_object_string_add(json_mac, "remoteEs",
						       mac->es->esi_str);
			else
				json_object_string_addf(json_mac, "remoteVtep", "%pIA",
							&mac->fwd_info.r_vtep_ip);
		} else if (CHECK_FLAG(mac->flags, ZEBRA_MAC_AUTO))
			json_object_string_add(json_mac, "type", "auto");

		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_STICKY))
			json_object_boolean_true_add(json_mac, "stickyMac");

		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB))
			json_object_boolean_true_add(json_mac, "irb");

		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB_ANYCAST))
			json_object_boolean_true_add(json_mac, "irbAnycast");

		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB_MAC_ONLY))
			json_object_boolean_true_add(json_mac, "macOnly");

		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DEF_GW))
			json_object_boolean_true_add(json_mac,
						     "remoteGatewayMac");

		json_object_string_add(json_mac, "uptime", up_str);
		json_object_int_add(json_mac, "localSequence", mac->loc_seq);
		json_object_int_add(json_mac, "remoteSequence", mac->rem_seq);

		json_object_int_add(json_mac, "detectionCount", mac->dad_count);
		if (mac->dad_duplicate)
			json_object_boolean_true_add(json_mac, "isDuplicate");
		else
			json_object_boolean_false_add(json_mac, "isDuplicate");

		json_object_int_add(json_mac, "syncNeighCount",
				    mac->sync_neigh_cnt);
		zfdb_dev_show(vty, json_mac, mac->zevpn->binding->vxlan_if, mac->zevpn->vni,
			      &mac->macaddr);
		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL_INACTIVE))
			json_object_boolean_true_add(json_mac, "localInactive");
		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_PROXY))
			json_object_boolean_true_add(json_mac, "peerProxy");
		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_ACTIVE))
			json_object_boolean_true_add(json_mac, "peerActive");
		if (event_is_scheduled(mac->hold_timer))
			json_object_string_add(
				json_mac, "peerActiveHold",
				event_timer_to_hhmmss(thread_buf,
						      sizeof(thread_buf),
						      mac->hold_timer));
		if (mac->es)
			json_object_string_add(json_mac, "esi",
					       mac->es->esi_str);
		/* print all the associated neigh */
		if (!listcount(mac->neigh_list))
			json_object_string_add(json_mac, "neighbors", "none");
		else {
			json_object *json_active_nbrs = json_object_new_array();
			json_object *json_inactive_nbrs =
				json_object_new_array();
			json_object *json_nbrs = json_object_new_object();

			for (ALL_LIST_ELEMENTS_RO(mac->neigh_list, node, n)) {
				if (IS_ZEBRA_NEIGH_ACTIVE(n))
					json_object_array_add(
						json_active_nbrs,
						json_object_new_string(
							ipaddr2str(&n->ip, buf2,
								   sizeof(buf2))));
				else
					json_object_array_add(
						json_inactive_nbrs,
						json_object_new_string(
							ipaddr2str(&n->ip, buf2,
								   sizeof(buf2))));
			}

			json_object_object_add(json_nbrs, "active",
					       json_active_nbrs);
			json_object_object_add(json_nbrs, "inactive",
					       json_inactive_nbrs);
			json_object_object_add(json_mac, "neighbors", json_nbrs);
		}

		json_object_object_add(json, buf1, json_mac);
	} else {
		vty_out(vty, "MAC: %s\n", buf1);

		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
			struct interface *ifp;
			vlanid_t vid;

			zebra_evpn_mac_get_access_info(mac, &ifp, &vid);

			if (mac->es)
				vty_out(vty, " ESI: %s\n", mac->es->esi_str);

			if (ifp)
				vty_out(vty, " Intf: %s(%u)", ifp->name,
					ifp->ifindex);
			else
				vty_out(vty, " Intf: -");
			vty_out(vty, " VLAN: %u", vid);
		} else if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE)) {
			if (mac->es)
				vty_out(vty, " Remote ES: %s", mac->es->esi_str);
			else
				vty_out(vty, " Remote VTEP: %pIA",
					&mac->fwd_info.r_vtep_ip);
		} else if (CHECK_FLAG(mac->flags, ZEBRA_MAC_AUTO)) {
			vty_out(vty, " Auto Mac ");
		}

		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_STICKY))
			vty_out(vty, " Sticky Mac ");

		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB))
			vty_out(vty, " IRB Mac ");

		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB_MAC_ONLY))
			vty_out(vty, " MAC-only ");

		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DEF_GW))
			vty_out(vty, " Remote-gateway Mac ");

		vty_out(vty, "\n");
		vty_out(vty, " Sync-info: neigh#: %u", mac->sync_neigh_cnt);
		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL_INACTIVE))
			vty_out(vty, " local-inactive");
		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_PROXY))
			vty_out(vty, " peer-proxy");
		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_ACTIVE))
			vty_out(vty, " peer-active");
		if (event_is_scheduled(mac->hold_timer))
			vty_out(vty, " (ht: %s)",
				event_timer_to_hhmmss(thread_buf,
						      sizeof(thread_buf),
						      mac->hold_timer));
		vty_out(vty, "\n");
		vty_out(vty, " Local Seq: %u Remote Seq: %u\n", mac->loc_seq,
			mac->rem_seq);
		zfdb_dev_show(vty, NULL, mac->zevpn->binding->vxlan_if, mac->zevpn->vni,
			      &mac->macaddr);
		vty_out(vty, " Uptime: %s\n", up_str);

		if (mac->dad_duplicate) {
			vty_out(vty, " Duplicate, detected at %s",
				time_to_string(mac->dad_dup_detect_time,
					       timebuf));
		} else if (mac->dad_count) {
			monotime_since(&mac->detect_start_time,
				       &detect_start_time);
			if (detect_start_time.tv_sec <= zvrf->dad_time) {
				time_to_string(mac->detect_start_time.tv_sec,
					       timebuf);
				vty_out(vty,
					" Duplicate detection started at %s, detection count %u\n",
					timebuf, mac->dad_count);
			}
		}

		/* print all the associated neigh */
		vty_out(vty, " Neighbors:\n");
		if (!listcount(mac->neigh_list))
			vty_out(vty, "    No Neighbors\n");
		else {
			for (ALL_LIST_ELEMENTS_RO(mac->neigh_list, node, n)) {
				vty_out(vty, "    %s %s\n",
					ipaddr2str(&n->ip, buf2, sizeof(buf2)),
					(IS_ZEBRA_NEIGH_ACTIVE(n) ? "Active"
								  : "Inactive"));
			}
		}

		vty_out(vty, "\n");
	}
}

static char *zebra_evpn_print_mac_flags(struct zebra_mac *mac, char *flags_buf,
					size_t flags_buf_sz)
{
	snprintf(flags_buf, flags_buf_sz, "%s%s%s%s",
		 mac->sync_neigh_cnt ? "N" : "",
		 CHECK_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_ACTIVE) ? "P" : "",
		 CHECK_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_PROXY) ? "X" : "",
		 CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL_INACTIVE) ? "I" : "");

	return flags_buf;
}

/*
 * Print MAC hash entry - called for display of all MACs.
 */
void zebra_evpn_print_mac_hash(struct hash_bucket *bucket, void *ctxt)
{
	struct vty *vty;
	json_object *json_mac_hdr = NULL, *json_mac = NULL;
	struct zebra_mac *mac;
	char buf1[ETHER_ADDR_STRLEN];
	char addr_buf[PREFIX_STRLEN];
	struct mac_walk_ctx *wctx = ctxt;
	char flags_buf[6];

	vty = wctx->vty;
	json_mac_hdr = wctx->json;
	mac = (struct zebra_mac *)bucket->data;

	prefix_mac2str(&mac->macaddr, buf1, sizeof(buf1));

	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
		struct interface *ifp;
		vlanid_t vid;

		if (wctx->flags & SHOW_REMOTE_MAC_FROM_VTEP)
			return;

		if (json_mac_hdr)
			json_mac = json_object_new_object();

		zebra_evpn_mac_get_access_info(mac, &ifp, &vid);
		if (json_mac_hdr == NULL) {
			vty_out(vty, "%-17s %-6s %-5s %-39s", buf1, "local",
				zebra_evpn_print_mac_flags(mac, flags_buf, sizeof(flags_buf)),
				ifp ? ifp->name : "-");
		} else {
			json_object_string_add(json_mac, "type", "local");
			if (ifp)
				json_object_string_add(json_mac, "intf",
						       ifp->name);
		}
		if (vid) {
			if (json_mac_hdr == NULL)
				vty_out(vty, " %-5u", vid);
			else
				json_object_int_add(json_mac, "vlan", vid);
		} else /* No vid? fill out the space */
			if (json_mac_hdr == NULL)
				vty_out(vty, " %-5s", "");
		if (json_mac_hdr == NULL) {
			vty_out(vty, " %u/%u", mac->loc_seq, mac->rem_seq);
			vty_out(vty, "\n");
		} else {
			json_object_int_add(json_mac, "localSequence",
					    mac->loc_seq);
			json_object_int_add(json_mac, "remoteSequence",
					    mac->rem_seq);
			json_object_int_add(json_mac, "detectionCount",
					    mac->dad_count);
			if (mac->dad_duplicate)
				json_object_boolean_true_add(json_mac,
							     "isDuplicate");
			else
				json_object_boolean_false_add(json_mac,
							      "isDuplicate");
			json_object_object_add(json_mac_hdr, buf1, json_mac);
		}

		wctx->count++;
		wctx->json_counter++;

		if (wctx->top_json && wctx->json_counter > 50) {
			/* TODO -- find a better counter threshold */
			/* Flush incremental output */
			frr_json_vty_out(vty, wctx->top_json);
			wctx->json_counter = 0;
		}

	} else if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE)) {
		if (CHECK_FLAG(wctx->flags, SHOW_REMOTE_MAC_FROM_VTEP) &&
		    !ipaddr_is_same(&mac->fwd_info.r_vtep_ip, &wctx->r_vtep_ip))
			return;

		if (json_mac_hdr == NULL) {
			if (CHECK_FLAG(wctx->flags, SHOW_REMOTE_MAC_FROM_VTEP) &&
			    (wctx->count == 0)) {
				vty_out(vty, "\nVNI %u\n\n", wctx->zevpn->vni);
				vty_out(vty, "%-17s %-6s %-5s %-39s %-5s %s\n", "MAC", "Type",
					"Flags", "Intf/Remote ES/VTEP", "VLAN", "Seq #'s");
			}
			if (mac->es == NULL)
				ipaddr2str(&mac->fwd_info.r_vtep_ip, addr_buf, sizeof(addr_buf));

			vty_out(vty, "%-17s %-6s %-5s %-39s %-5s %u/%u\n", buf1, "remote",
				zebra_evpn_print_mac_flags(mac, flags_buf, sizeof(flags_buf)),
				mac->es ? mac->es->esi_str : addr_buf, "", mac->loc_seq,
				mac->rem_seq);
		} else {
			json_mac = json_object_new_object();

			json_object_string_add(json_mac, "type", "remote");
			if (mac->es)
				json_object_string_add(json_mac, "remoteEs",
						       mac->es->esi_str);
			else
				json_object_string_addf(json_mac, "remoteVtep", "%pIA",
							&mac->fwd_info.r_vtep_ip);
			json_object_object_add(json_mac_hdr, buf1, json_mac);
			json_object_int_add(json_mac, "localSequence",
					    mac->loc_seq);
			json_object_int_add(json_mac, "remoteSequence",
					    mac->rem_seq);
			json_object_int_add(json_mac, "detectionCount",
					    mac->dad_count);
			if (mac->dad_duplicate)
				json_object_boolean_true_add(json_mac,
							     "isDuplicate");
			else
				json_object_boolean_false_add(json_mac,
							      "isDuplicate");
		}

		wctx->count++;
	}
}

/*
 * Print MAC hash entry in detail - called for display of all MACs.
 */
void zebra_evpn_print_mac_hash_detail(struct hash_bucket *bucket, void *ctxt)
{
	struct vty *vty;
	json_object *json_mac_hdr = NULL;
	struct zebra_mac *mac;
	struct mac_walk_ctx *wctx = ctxt;

	vty = wctx->vty;
	json_mac_hdr = wctx->json;
	mac = (struct zebra_mac *)bucket->data;
	if (!mac)
		return;

	wctx->count++;
	wctx->json_counter++;

	zebra_evpn_print_mac(mac, vty, json_mac_hdr);

	/* TODO -- find a better counter threshold */
	/* Periodically flush incremental json output */
	if (json_mac_hdr && wctx->json_counter > 50) {
		frr_json_vty_out(vty, wctx->top_json);
		wctx->json_counter = 0;
	}
}

/*
 * Inform BGP about local MACIP.
 */
int zebra_evpn_macip_send_msg_to_client(vni_t vni, const struct ethaddr *macaddr,
					const struct ipaddr *ip, uint8_t flags, uint8_t arp_nd,
					uint32_t seq, int state, struct zebra_evpn_es *es,
					uint16_t cmd)
{
	int ipa_len;
	struct zserv *client = NULL;
	struct stream *s = NULL;
	esi_t *esi = es ? &es->esi : zero_esi;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	/* The bridge domain advertises no MAC/IP routes, see zebra_evpn_adv. */
	if (cmd == ZEBRA_MACIP_ADD && !zsvc_vni_mac_ip_advertise(vni))
		return 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	zclient_create_header(s, cmd, zebra_vrf_get_evpn_id());
	stream_putl(s, vni);
	stream_put(s, macaddr->octet, ETH_ALEN);
	if (ip) {
		ipa_len = 0;
		if (IS_IPADDR_V4(ip))
			ipa_len = IPV4_MAX_BYTELEN;
		else if (IS_IPADDR_V6(ip))
			ipa_len = IPV6_MAX_BYTELEN;

		stream_putl(s, ipa_len); /* IP address length */
		if (ipa_len)
			stream_put(s, &ip->ip.addr, ipa_len); /* IP address */
	} else
		stream_putl(s, 0); /* Just MAC. */

	if (cmd == ZEBRA_MACIP_ADD) {
		stream_putc(s, flags); /* sticky mac/gateway mac */
		stream_putl(s, seq);   /* sequence number */
		stream_put(s, esi, sizeof(esi_t));
		stream_putc(s, arp_nd); /* ZEBRA_MACIP_ARP_ND_* */
	} else {
		stream_putl(s, state); /* state - active/inactive */
	}


	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN) {
		char flag_buf[MACIP_BUF_SIZE];

		zlog_debug("Send MACIP %s f %s arp-nd 0x%x state %u MAC %pEA IP %pIA seq %u L2-VNI %u ESI %s to %s",
			   (cmd == ZEBRA_MACIP_ADD) ? "Add" : "Del",
			   zclient_evpn_dump_macip_flags(flags, flag_buf, sizeof(flag_buf)),
			   arp_nd, state, macaddr, ip, seq, vni, es ? es->esi_str : "-",
			   zebra_route_string(client->proto));
	}

	if (cmd == ZEBRA_MACIP_ADD)
		client->macipadd_cnt++;
	else
		client->macipdel_cnt++;

	return zserv_send_message(client, s);
}

static unsigned int mac_hash_keymake(const void *p)
{
	const struct zebra_mac *pmac = p;
	const void *pnt = (void *)pmac->macaddr.octet;

	return jhash(pnt, ETH_ALEN, 0xa5a5a55a);
}

/*
 * Compare two MAC addresses.
 */
static bool mac_cmp(const void *p1, const void *p2)
{
	const struct zebra_mac *pmac1 = p1;
	const struct zebra_mac *pmac2 = p2;

	if (pmac1 == NULL && pmac2 == NULL)
		return true;

	if (pmac1 == NULL || pmac2 == NULL)
		return false;

	return (memcmp(pmac1->macaddr.octet, pmac2->macaddr.octet, ETH_ALEN) ==
		0);
}

/*
 * Callback to allocate MAC hash entry.
 */
static void *zebra_evpn_mac_alloc(void *p)
{
	const struct zebra_mac *tmp_mac = p;
	struct zebra_mac *mac;

	mac = XCALLOC(MTYPE_MAC, sizeof(struct zebra_mac));
	*mac = *tmp_mac;

	return ((void *)mac);
}

/*
 * Add MAC entry.
 */
struct zebra_mac *zebra_evpn_mac_add(struct zebra_evpn *zevpn,
				     const struct ethaddr *macaddr)
{
	struct zebra_mac tmp_mac;
	struct zebra_mac *mac = NULL;

	memset(&tmp_mac, 0, sizeof(tmp_mac));
	memcpy(&tmp_mac.macaddr, macaddr, ETH_ALEN);
	mac = hash_get(zevpn->mac_table, &tmp_mac, zebra_evpn_mac_alloc);

	mac->zevpn = zevpn;
	event_cancel(&mac->dad_mac_auto_recovery_timer);

	mac->neigh_list = list_new();
	mac->neigh_list->cmp = neigh_list_cmp;

	mac->uptime = monotime(NULL);

	if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
		char mac_buf[MAC_BUF_SIZE];

		zlog_debug("%s: MAC %pEA flags %s", __func__, &mac->macaddr,
			   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
							  sizeof(mac_buf)));
	}
	return mac;
}

/*
 * Delete MAC entry.
 */
int zebra_evpn_mac_del(struct zebra_evpn *zevpn, struct zebra_mac *mac)
{
	struct zebra_mac *tmp_mac;

	if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
		char mac_buf[MAC_BUF_SIZE];

		zlog_debug("%s: MAC %pEA flags %s", __func__, &mac->macaddr,
			   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
							  sizeof(mac_buf)));
	}

	/* force de-ref any ES entry linked to the MAC */
	zebra_evpn_es_mac_deref_entry(mac);

	/* remove links to the destination access port */
	zebra_evpn_mac_clear_fwd_info(mac);
	/* behind both, where the MAC has no place any more, whether it stays or not */
	zebra_evpn_mac_fwd_changed(mac);

	/* Cancel proxy hold timer */
	zebra_evpn_mac_stop_hold_timer(mac);

	/* Cancel auto recovery */
	event_cancel(&mac->dad_mac_auto_recovery_timer);

	/* If the MAC is freed before the neigh we will end up
	 * with a stale pointer against the neigh.
	 * The situation can arise when a MAC is in remote state
	 * and its associated neigh is local state.
	 * zebra_evpn_cfg_cleanup() cleans up remote neighs and MACs.
	 * Instead of deleting remote MAC, if its neigh list is non-empty
	 * (associated to local neighs), mark the MAC as AUTO.
	 */
	if (!list_isempty(mac->neigh_list)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("MAC %pEA (flags 0x%x vni %u) has non-empty neigh list "
				   "count %u, mark MAC as AUTO",
				   &mac->macaddr, mac->flags, zevpn->vni,
				   listcount(mac->neigh_list));

		zebra_evpn_mac_remote_ends(mac);
		return 0;
	}

	list_delete(&mac->neigh_list);

	/* Free the VNI hash entry and allocated memory. */
	tmp_mac = hash_release(zevpn->mac_table, mac);
	XFREE(MTYPE_MAC, tmp_mac);

	return 0;
}

/*
 * Add Auto MAC entry.
 */
struct zebra_mac *zebra_evpn_mac_add_auto(struct zebra_evpn *zevpn,
					  const struct ethaddr *macaddr)
{
	struct zebra_mac *mac;

	mac = zebra_evpn_mac_add(zevpn, macaddr);
	if (!mac)
		return NULL;

	zebra_evpn_mac_clear_fwd_info(mac);
	memset(&mac->flags, 0, sizeof(uint32_t));
	SET_FLAG(mac->flags, ZEBRA_MAC_AUTO);

	return mac;
}

/*
 * Whether a remote MAC stays behind the end of a restart, as it does behind a
 * withdrawal (zebra_evpn_rem_mac_del()): a route that stays is for it, or a
 * remote neighbor needs it. The neighbors that no route names are gone by now.
 */
static bool zebra_evpn_rem_mac_stays(const struct mac_walk_ctx *wctx, struct zebra_mac *mac)
{
	if (zebra_evpn_rcv_names(wctx->zevpn, &mac->macaddr, NULL, wctx->stale_up_to))
		return true;
	if (!remote_neigh_count(mac))
		return false;
	/* held for its neighbors alone: it goes with the last of them */
	SET_FLAG(mac->flags, ZEBRA_MAC_AUTO);
	return true;
}

static bool zebra_evpn_check_mac_del_from_db(struct mac_walk_ctx *wctx, struct zebra_mac *mac,
					     bool *uninstall)
{
	*uninstall = wctx->uninstall;

	if (CHECK_FLAG(wctx->flags, DEL_LOCAL_MAC) &&
	    CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL))
		return true;
	else if (CHECK_FLAG(wctx->flags, DEL_REMOTE_MAC) &&
		 CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE)) {
		return !wctx->gr_stale_cleanup || !zebra_evpn_rem_mac_stays(wctx, mac);
	} else if (CHECK_FLAG(wctx->flags, DEL_REMOTE_MAC_FROM_VTEP) &&
		   CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) &&
		   ipaddr_is_same(&mac->fwd_info.r_vtep_ip, &wctx->r_vtep_ip)) {
		return !wctx->gr_stale_cleanup || !zebra_evpn_rem_mac_stays(wctx, mac);
	} else if (CHECK_FLAG(wctx->flags, DEL_LOCAL_MAC) &&
		   CHECK_FLAG(mac->flags, ZEBRA_MAC_AUTO) && !listcount(mac->neigh_list)) {
		if (IS_ZEBRA_DEBUG_VXLAN) {
			char mac_buf[MAC_BUF_SIZE];

			zlog_debug("%s: Del MAC %pEA flags %s", __func__,
				   &mac->macaddr,
				   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
								  sizeof(mac_buf)));
		}
		*uninstall = false;

		return true;
	}

	return false;
}

/*
 * Free MAC hash entry (callback)
 */
static int zebra_evpn_mac_del_hash_entry(struct hash_bucket *bucket, void *arg)
{
	struct mac_walk_ctx *wctx = arg;
	struct zebra_mac *mac = bucket->data;
	bool uninstall;

	if (zebra_evpn_sweep_turn_over(wctx->left))
		return HASHWALK_ABORT;
	if (!zebra_evpn_check_mac_del_from_db(wctx, mac, &uninstall))
		return HASHWALK_CONTINUE;
	zebra_evpn_sweep_row_ends(wctx->left);

	if (wctx->upd_client && CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
		zebra_evpn_mac_send_del_to_client(mac, false);
	}
	if (uninstall) {
		if (zebra_evpn_mac_is_static(mac))
			zebra_evpn_sync_mac_dp_install(mac, false, true,
						       __func__);

		if (mac->flags & ZEBRA_MAC_REMOTE)
			zebra_evpn_rem_mac_uninstall(wctx->zevpn, mac, false);
	}

	zebra_evpn_mac_del(wctx->zevpn, mac);

	return HASHWALK_CONTINUE;
}

/*
 * Delete all MAC entries for this EVPN.
 */
void zebra_evpn_mac_del_all(struct zebra_evpn *zevpn, int uninstall, int upd_client,
			    uint32_t flags, struct l2vni_walk_ctx *l2_wctx)
{
	struct mac_walk_ctx wctx;

	if (!zevpn->mac_table)
		return;

	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.uninstall = uninstall;
	wctx.upd_client = upd_client;
	wctx.flags = flags;
	if (l2_wctx) {
		wctx.gr_stale_cleanup = l2_wctx->gr_stale_cleanup;
		wctx.stale_up_to = l2_wctx->stale_up_to;
		wctx.left = l2_wctx->left;
	}

	hash_walk(zevpn->mac_table, zebra_evpn_mac_del_hash_entry, &wctx);
}

/*
 * Look up MAC hash entry.
 */
struct zebra_mac *zebra_evpn_mac_lookup(struct zebra_evpn *zevpn,
					const struct ethaddr *mac)
{
	struct zebra_mac tmp;
	struct zebra_mac *pmac;

	memset(&tmp, 0, sizeof(tmp));
	memcpy(&tmp.macaddr, mac, ETH_ALEN);
	pmac = hash_lookup(zevpn->mac_table, &tmp);

	return pmac;
}

/*
 * Inform BGP about local MAC addition.
 */
int zebra_evpn_mac_send_add_to_client(const struct zebra_mac *mac)
{
	uint8_t flags = 0;

	/* the freeze keeps a duplicate out of BGP, whichever update wants it there */
	if (zebra_evpn_mac_frozen(mac))
		return 0;

	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL_INACTIVE)) {
		/* host reachability has not been verified locally */

		/* if no ES peer is claiming reachability we can't advertise the
		 * entry
		 */
		if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_ACTIVE))
			return 0;

		/* ES peers are claiming reachability; we will
		 * advertise the entry but with a proxy flag
		 */
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	}

	/* An IRB MAC is configured: advertised with the static flag. */
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_STICKY | ZEBRA_MAC_IRB))
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY);
	/* bgpd reports the peers' paths for it (bgp_evpn_irb.h) */
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB))
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_IRB);

	/*
	 * bgpd takes no host before its VNI: the VNI's announcement sends the
	 * hosts (zebra_evpn_send_add_to_client())
	 */
	if (!zebra_evpn_send_to_client_ok(mac->zevpn))
		return 0;
	/* a MAC-only route carries no ARP/ND community (RFC 9047 3.1) */
	return zebra_evpn_macip_send_msg_to_client(mac->zevpn->vni, &mac->macaddr, NULL, flags, 0,
						   mac->loc_seq, ZEBRA_NEIGH_ACTIVE, mac->es,
						   ZEBRA_MACIP_ADD);
}

/*
 * Inform BGP about local MAC deletion.
 */
int zebra_evpn_mac_send_del_to_client(const struct zebra_mac *mac, bool force)
{
	int state = ZEBRA_NEIGH_ACTIVE;

	if (!force) {
		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL_INACTIVE) &&
		    !CHECK_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_ACTIVE))
			/* the host was not advertised - nothing  to delete */
			return 0;

		/* Duplicate detect action is freeze enabled and
		 * Local MAC is duplicate detected, this local
		 * mobility event is not known to bgpd.
		 * Upon receiving local delete ask bgp to reinstall
		 * the best route (remote entry).
		 */
		if (zebra_evpn_mac_frozen(mac))
			state = ZEBRA_NEIGH_INACTIVE;
	}

	return zebra_evpn_macip_send_msg_to_client(mac->zevpn->vni, &mac->macaddr, NULL, 0, 0, 0,
						   state, NULL, ZEBRA_MACIP_DEL);
}

/*
 * wrapper to create a MAC hash table
 */
struct hash *zebra_mac_db_create(const char *desc)
{
	return hash_create_size(8, mac_hash_keymake, mac_cmp, desc);
}

/* program sync mac flags in the dataplane  */
int zebra_evpn_sync_mac_dp_install(struct zebra_mac *mac, bool set_inactive,
				   bool force_clear_static, const char *caller)
{
	struct interface *ifp;
	bool sticky;
	bool set_static;
	struct zebra_evpn *zevpn = mac->zevpn;
	vlanid_t vid;
	struct zebra_if *zif;
	struct interface *br_ifp;

	/* If the ES-EVI doesn't exist defer install. When the ES-EVI is
	 * created we will attempt to install the mac entry again
	 */
	if (mac->es) {
		struct zebra_evpn_es_evi *es_evi;

		es_evi = zebra_evpn_es_evi_find(mac->es, mac->zevpn);
		if (!es_evi) {
			if (IS_ZEBRA_DEBUG_EVPN_MH_MAC)
				zlog_debug("%s: dp-install sync-mac vni %u mac %pEA es %s 0x%x %sskipped, no es-evi",
					   caller, zevpn->vni, &mac->macaddr,
					   mac->es ? mac->es->esi_str : "-",
					   mac->flags,
					   set_inactive ? "inactive " : "");
			return -1;
		}
	}

	/* get the access vlan from the vxlan_device */
	zebra_evpn_mac_get_access_info(mac, &ifp, &vid);

	if (!ifp) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
			char mac_buf[MAC_BUF_SIZE];

			zlog_debug("%s: dp-install sync-mac vni %u mac %pEA es %s %s%sskipped, no access-port",
				   caller, zevpn->vni, &mac->macaddr,
				   mac->es ? mac->es->esi_str : "-",
				   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
								  sizeof(mac_buf)),
				   set_inactive ? "inactive " : "");
		}
		return -1;
	}

	zif = ifp->info;
	br_ifp = zif->brslave_info.br_if;
	if (!br_ifp) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
			char mac_buf[MAC_BUF_SIZE];

			zlog_debug("%s: dp-install sync-mac vni %u mac %pEA es %s %s%sskipped, no br",
				   caller, zevpn->vni, &mac->macaddr,
				   mac->es ? mac->es->esi_str : "-",
				   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
								  sizeof(mac_buf)),
				   set_inactive ? "inactive " : "");
		}
		return -1;
	}

	/* the kernel's entry is inactive while zebra's is (rt_netlink.c) */
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL_INACTIVE))
		set_inactive = true;

	sticky = !!CHECK_FLAG(mac->flags, ZEBRA_MAC_STICKY);
	if (force_clear_static)
		set_static = false;
	else
		set_static = zebra_evpn_mac_is_static(mac);

	/* We can install a local mac that has been synced from the peer
	 * over the VxLAN-overlay/network-port if fast failover is not
	 * supported and if the local ES is oper-down.
	 */
	if (mac->es && zebra_evpn_es_local_mac_via_network_port(mac->es)) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
			char mac_buf[MAC_BUF_SIZE];

			zlog_debug("dp-%s sync-nw-mac vni %u mac %pEA es %s %s%s",
				   set_static ? "install" : "uninstall",
				   zevpn->vni, &mac->macaddr,
				   mac->es ? mac->es->esi_str : "-",
				   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
								  sizeof(mac_buf)),
				   set_inactive ? "inactive " : "");
		}
		if (set_static)
			/* XXX - old_static needs to be computed more
			 * accurately
			 */
			zebra_evpn_rem_mac_install(zevpn, mac, true);
		else
			zebra_evpn_rem_mac_uninstall(zevpn, mac, false);

		return 0;
	}

	if (IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
		char mac_buf[MAC_BUF_SIZE];

		zlog_debug("dp-install sync-mac vni %u mac %pEA es %s %s%s%s",
			   zevpn->vni, &mac->macaddr,
			   mac->es ? mac->es->esi_str : "-",
			   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
							  sizeof(mac_buf)),
			   set_static ? "static " : "",
			   set_inactive ? "inactive " : "");
	}

	dplane_local_mac_add(ifp, br_ifp, vid, &mac->macaddr, sticky,
			     set_static, set_inactive);
	return 0;
}

void zebra_evpn_mac_send_add_del_to_client(struct zebra_mac *mac,
					   bool old_bgp_ready,
					   bool new_bgp_ready)
{
	if (new_bgp_ready)
		zebra_evpn_mac_send_add_to_client(mac);
	else if (old_bgp_ready)
		zebra_evpn_mac_send_del_to_client(mac, true);
}

/* MAC hold timer is used to age out peer-active flag.
 *
 * During this wait time we expect the dataplane component or an
 * external neighmgr daemon to probe existing hosts to independently
 * establish their presence on the ES.
 */
static void zebra_evpn_mac_hold_exp_cb(struct event *t)
{
	struct zebra_mac *mac;
	bool old_bgp_ready;
	bool new_bgp_ready;
	bool old_static;
	bool new_static;

	mac = EVENT_ARG(t);
	/* the purpose of the hold timer is to age out the peer-active
	 * flag
	 */
	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_ACTIVE))
		return;

	old_bgp_ready = zebra_evpn_mac_is_ready_for_bgp(mac->flags);
	old_static = zebra_evpn_mac_is_static(mac);
	UNSET_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_ACTIVE);
	zebra_evpn_mac_fwd_changed(mac);
	new_bgp_ready = zebra_evpn_mac_is_ready_for_bgp(mac->flags);
	new_static = zebra_evpn_mac_is_static(mac);

	if (IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
		char mac_buf[MAC_BUF_SIZE];

		zlog_debug("sync-mac vni %u mac %pEA es %s %s hold expired", mac->zevpn->vni,
			   &mac->macaddr, mac->es ? mac->es->esi_str : "-",
			   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf, sizeof(mac_buf)));
	}

	/* re-program the local mac in the dataplane if the mac is no
	 * longer static
	 */
	if (old_static != new_static)
		zebra_evpn_sync_mac_dp_install(mac, false, false, __func__);

	/* inform bgp if needed */
	if (old_bgp_ready != new_bgp_ready)
		zebra_evpn_mac_send_add_del_to_client(mac, old_bgp_ready,
						      new_bgp_ready);
}

static inline void zebra_evpn_mac_start_hold_timer(struct zebra_mac *mac)
{
	if (event_is_scheduled(mac->hold_timer))
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
		char mac_buf[MAC_BUF_SIZE];

		zlog_debug("sync-mac vni %u mac %pEA es %s %s hold started", mac->zevpn->vni,
			   &mac->macaddr, mac->es ? mac->es->esi_str : "-",
			   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf, sizeof(mac_buf)));
	}
	event_add_timer(zrouter.master, zebra_evpn_mac_hold_exp_cb, mac,
			zmh_info->mac_hold_time, &mac->hold_timer);
}

void zebra_evpn_mac_stop_hold_timer(struct zebra_mac *mac)
{
	if (!event_is_scheduled(mac->hold_timer))
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
		char mac_buf[MAC_BUF_SIZE];

		zlog_debug("sync-mac vni %u mac %pEA es %s %s hold stopped", mac->zevpn->vni,
			   &mac->macaddr, mac->es ? mac->es->esi_str : "-",
			   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf, sizeof(mac_buf)));
	}

	event_cancel(&mac->hold_timer);
}

void zebra_evpn_sync_mac_del(struct zebra_mac *mac)
{
	bool old_static;
	bool new_static;

	if (IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
		char mac_buf[MAC_BUF_SIZE];

		zlog_debug("sync-mac del vni %u mac %pEA es %s seq %d f %s",
			   mac->zevpn->vni, &mac->macaddr,
			   mac->es ? mac->es->esi_str : "-", mac->loc_seq,
			   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
							  sizeof(mac_buf)));
	}

	old_static = zebra_evpn_mac_is_static(mac);
	UNSET_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_PROXY);
	zebra_evpn_mac_fwd_changed(mac);
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_ACTIVE))
		zebra_evpn_mac_start_hold_timer(mac);
	new_static = zebra_evpn_mac_is_static(mac);

	if (old_static != new_static)
		/* program the local mac in the kernel */
		zebra_evpn_sync_mac_dp_install(mac, false, false, __func__);
}

static inline bool zebra_evpn_mac_is_bgp_seq_ok(struct zebra_evpn *zevpn,
						struct zebra_mac *mac,
						uint32_t seq, bool sync)
{
	char mac_buf[MAC_BUF_SIZE];
	uint32_t tmp_seq;
	const char *n_type;
	bool is_local = false;

	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
		tmp_seq = mac->loc_seq;
		n_type = "local";
		is_local = true;
	} else {
		tmp_seq = mac->rem_seq;
		n_type = "remote";
	}

	if (seq >= tmp_seq)
		return true;

	if (is_local && !zebra_evpn_mac_is_ready_for_bgp(mac->flags)) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_MAC || IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s-macip not ready vni %u %s-mac %pEA lower seq %u f 0x%x",
				   sync ? "sync" : "rem", zevpn->vni, n_type,
				   &mac->macaddr, tmp_seq, mac->flags);
		return true;
	}

	/* a remote entry: the route replacing it is BGP's selection, sequence weighed */
	if (!is_local) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_MAC || IS_ZEBRA_DEBUG_VXLAN) {
			zlog_debug("%s-macip accept vni %u %s-mac %pEA lower seq %u f %s",
				   (sync ? "sync" : "rem"), zevpn->vni, n_type,
				   &mac->macaddr, tmp_seq,
				   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
								  sizeof(mac_buf)));
		}

		return true;
	}

	if (IS_ZEBRA_DEBUG_EVPN_MH_MAC || IS_ZEBRA_DEBUG_VXLAN) {
		zlog_debug("%s-macip ignore vni %u %s-mac %pEA as existing has higher seq %u f %s",
			   (sync ? "sync" : "rem"), zevpn->vni, n_type,
			   &mac->macaddr, tmp_seq,
			   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
							  sizeof(mac_buf)));
	}

	return false;
}

/*
 * A remote single-VTEP MAC is about to become local via a sync route.
 * Delete the VXLAN device's "dst <vtep>" entry while the remote VTEP is
 * still recorded and before mac->es is switched. An ES MAC was installed
 * with a nexthop group and no VTEP, so there is no single-VTEP entry to
 * remove here.
 */
static void zebra_evpn_sync_mac_del_old_remote(struct zebra_evpn *zevpn, struct zebra_mac *mac)
{
	/* The delete is scoped by this dst. A remote MAC has one; check
	 * anyway so a zero address is not handed to the dataplane.
	 */
	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) || mac->es ||
	    ipaddr_is_zero(&mac->fwd_info.r_vtep_ip))
		return;

	zebra_evpn_rem_mac_net_entry_del(zevpn, &mac->macaddr, &mac->fwd_info.r_vtep_ip);
}

struct zebra_mac *zebra_evpn_proc_sync_mac_update(struct zebra_evpn *zevpn,
						  const struct ethaddr *macaddr,
						  uint16_t ipa_len,
						  const struct ipaddr *ipaddr,
						  uint8_t flags, uint32_t seq,
						  const esi_t *esi)
{
	struct zebra_mac *mac;
	bool inform_bgp = false;
	bool inform_dataplane = false;
	bool mac_inactive = false;
	bool seq_change = false;
	bool es_change = false;
	uint32_t tmp_seq;
	char ipbuf[INET6_ADDRSTRLEN];
	bool old_local = false;
	bool old_bgp_ready;
	bool new_bgp_ready;
	bool created = false;

	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (!mac) {
		/* if it is a new local path we need to inform both
		 * the control protocol and the data-plane
		 */
		inform_bgp = true;
		inform_dataplane = true;
		mac_inactive = true;

		/* create the MAC and associate it with the dest ES */
		mac = zebra_evpn_mac_add(zevpn, macaddr);
		zebra_evpn_es_mac_ref(mac, esi);

		/* local mac activated by an ES peer */
		SET_FLAG(mac->flags, ZEBRA_MAC_LOCAL);
		/* if mac-only route setup peer flags */
		if (!ipa_len) {
			if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT))
				SET_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_PROXY);
			else
				SET_FLAG(mac->flags, ZEBRA_MAC_ES_PEER_ACTIVE);
		}
		SET_FLAG(mac->flags, ZEBRA_MAC_LOCAL_INACTIVE);
		old_bgp_ready = false;
		zebra_evpn_mac_fwd_changed(mac);
		new_bgp_ready = zebra_evpn_mac_is_ready_for_bgp(mac->flags);
		created = true;
	} else {
		uint32_t old_flags;
		uint32_t new_flags;
		bool old_static;
		bool new_static;
		bool sticky;
		bool remote_gw;

		mac->uptime = monotime(NULL);

		old_flags = mac->flags;
		sticky = !!CHECK_FLAG(old_flags, ZEBRA_MAC_STICKY);
		remote_gw = !!CHECK_FLAG(old_flags, ZEBRA_MAC_REMOTE_DEF_GW);
		if (zebra_evpn_rcv_mac_is_remote_static(zevpn, mac)) {
			if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
				zlog_debug("Ignore sync-macip vni %u mac %pEA%s%s%s%s",
					   zevpn->vni, macaddr,
					   ipa_len ? " IP " : "",
					   ipa_len ? ipaddr2str(ipaddr, ipbuf,
								sizeof(ipbuf))
						   : "",
					   sticky ? " sticky" : "",
					   remote_gw ? " remote_gw" : "");
			return NULL;
		}
		if (!zebra_evpn_mac_is_bgp_seq_ok(zevpn, mac, seq, true))
			return NULL;

		old_local = !!CHECK_FLAG(old_flags, ZEBRA_MAC_LOCAL);
		old_static = zebra_evpn_mac_is_static(mac);

		/* re-build the mac flags */
		new_flags = 0;
		SET_FLAG(new_flags, ZEBRA_MAC_LOCAL);
		/* retain old local activity flag */
		if (CHECK_FLAG(old_flags, ZEBRA_MAC_LOCAL))
			SET_FLAG(new_flags,
				 CHECK_FLAG(old_flags,
					    ZEBRA_MAC_LOCAL_INACTIVE));
		else
			SET_FLAG(new_flags, ZEBRA_MAC_LOCAL_INACTIVE);

		if (ipa_len) {
			/* if mac-ip route do NOT update the peer flags
			 * i.e. retain only flags as is
			 */
			SET_FLAG(new_flags,
				 CHECK_FLAG(old_flags,
					    ZEBRA_MAC_ALL_PEER_FLAGS));
		} else {
			/* if mac-only route update peer flags */
			if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT)) {
				SET_FLAG(new_flags, ZEBRA_MAC_ES_PEER_PROXY);
				/* if the mac was peer-active previously we
				 * need to keep the flag and start the
				 * holdtimer on it. the peer-active flag is
				 * cleared on holdtimer expiry.
				 */
				if (CHECK_FLAG(old_flags,
					       ZEBRA_MAC_ES_PEER_ACTIVE)) {
					SET_FLAG(new_flags,
						 ZEBRA_MAC_ES_PEER_ACTIVE);
					zebra_evpn_mac_start_hold_timer(mac);
				}
			} else {
				SET_FLAG(new_flags, ZEBRA_MAC_ES_PEER_ACTIVE);
				/* stop hold timer if a peer has verified
				 * reachability
				 */
				zebra_evpn_mac_stop_hold_timer(mac);
			}
		}
		mac->rem_seq = 0;
		/* Remove the kernel entry for the old remote VTEP, if any. This
		 * must run before the remote VTEP is cleared and the flags are
		 * replaced, because the helper checks the old state.
		 */
		zebra_evpn_sync_mac_del_old_remote(zevpn, mac);
		zebra_evpn_mac_clear_fwd_info(mac);
		mac->flags = new_flags;

		if (IS_ZEBRA_DEBUG_EVPN_MH_MAC && (old_flags != new_flags)) {
			char mac_buf[MAC_BUF_SIZE], omac_buf[MAC_BUF_SIZE];

			zlog_debug("sync-mac vni %u mac %pEA old_f %snew_f %s", zevpn->vni, macaddr,
				   zebra_evpn_mac_state_dump(old_flags, mac->dad_duplicate,
							     omac_buf, sizeof(omac_buf)),
				   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf, sizeof(mac_buf)));
		}

		/* update es */
		es_change = zebra_evpn_es_mac_ref(mac, esi);
		if (es_change || old_flags != new_flags)
			zebra_evpn_mac_fwd_changed(mac);
		/* if mac dest change - inform both sides */
		if (es_change) {
			inform_bgp = true;
			inform_dataplane = true;
			mac_inactive = true;
		}

		/* if peer-flag is being set notify dataplane that the
		 * entry must not be expired because of local inactivity
		 */
		new_static = zebra_evpn_mac_is_static(mac);
		if (old_static != new_static)
			inform_dataplane = true;

		old_bgp_ready = zebra_evpn_mac_is_ready_for_bgp(old_flags);
		new_bgp_ready = zebra_evpn_mac_is_ready_for_bgp(mac->flags);
		if (old_bgp_ready != new_bgp_ready)
			inform_bgp = true;
	}


	/* update sequence number; if that results in a new local sequence
	 * inform bgp
	 */
	tmp_seq = MAX(mac->loc_seq, seq);
	if (tmp_seq != mac->loc_seq) {
		mac->loc_seq = tmp_seq;
		seq_change = true;
		inform_bgp = true;
	}

	if (IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
		char mac_buf[MAC_BUF_SIZE];

		zlog_debug("sync-mac %s vni %u mac %pEA es %s seq %d f %s%s%s",
			   created ? "created" : "updated", zevpn->vni, macaddr,
			   mac->es ? mac->es->esi_str : "-", mac->loc_seq,
			   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
							  sizeof(mac_buf)),
			   inform_bgp ? "inform_bgp" : "",
			   inform_dataplane ? " inform_dp" : "");
	}

	if (inform_bgp)
		zebra_evpn_mac_send_add_del_to_client(mac, old_bgp_ready,
						      new_bgp_ready);

	/* neighs using the mac may need to be re-sent to
	 * bgp with updated info
	 */
	if (seq_change || es_change || !old_local)
		zebra_evpn_process_neigh_on_local_mac_change(zevpn, mac,
							     seq_change,
							     es_change);

	if (inform_dataplane && !ipa_len) {
		/* program the local mac in the kernel. when the ES
		 * change we need to force the dataplane to reset
		 * the activity as we are yet to establish activity
		 * locally
		 */
		zebra_evpn_sync_mac_dp_install(mac, mac_inactive, false,
					       __func__);
	}

	return mac;
}

/* update local forwarding info. return true if a dest-ES change
 * is detected
 */
static bool zebra_evpn_local_mac_update_fwd_info(struct zebra_mac *mac,
						 struct interface *ifp,
						 vlanid_t vid)
{
	struct zebra_if *zif = ifp->info;
	bool es_change;
	struct zebra_evpn_es *es;

	zebra_evpn_mac_clear_fwd_info(mac);

	es = zif->es_info.es;
	if (es && (es->flags & ZEBRA_EVPNES_BYPASS))
		es = NULL;
	es_change = zebra_evpn_es_mac_ref_entry(mac, es);

	if (!mac->es) {
		/* if es is set fwd_info is not-relevant/taped-out */
		mac->fwd_info.local.ifindex = ifp->ifindex;
		mac->fwd_info.local.vid = vid;
		zebra_evpn_mac_ifp_link(mac, ifp);
	}

	return es_change;
}

/* Notify Local MACs to the client, skips IRB MACs (zebra_evpn_adv replays them) */
static void zebra_evpn_send_mac_hash_entry_to_client(struct hash_bucket *bucket,
						     void *arg)
{
	struct zebra_mac *zmac = bucket->data;

	if (CHECK_FLAG(zmac->flags, ZEBRA_MAC_IRB))
		return;

	if (zebra_evpn_mac_for_bgp(zmac))
		zebra_evpn_mac_send_add_to_client(zmac);
}

/* Iterator to Notify Local MACs of a EVPN */
void zebra_evpn_send_mac_list_to_client(struct zebra_evpn *zevpn)
{
	struct mac_walk_ctx wctx;

	if (!zevpn->mac_table)
		return;

	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;

	hash_iterate(zevpn->mac_table, zebra_evpn_send_mac_hash_entry_to_client,
		     &wctx);
}

void zebra_evpn_rem_mac_del(struct zebra_evpn *zevpn, struct zebra_mac *mac)
{
	zebra_evpn_process_neigh_on_remote_mac_del(zevpn, mac);
	/* the remote sequence number in the auto mac entry
	 * needs to be reset to 0 as the mac entry may have
	 * been removed on all VTEPs (including
	 * the originating one)
	 */
	mac->rem_seq = 0;

	/* If all remote neighbors referencing a remote MAC
	 * go away, we need to uninstall the MAC.
	 */
	if (remote_neigh_count(mac) == 0) {
		zebra_evpn_rem_mac_uninstall(zevpn, mac, false);
		zebra_evpn_es_mac_deref_entry(mac);
		zebra_evpn_mac_remote_ends(mac);
	}

	if (list_isempty(mac->neigh_list))
		zebra_evpn_mac_del(zevpn, mac);
	else
		SET_FLAG(mac->flags, ZEBRA_MAC_AUTO);
}

/* Print Duplicate MAC */
void zebra_evpn_print_dad_mac_hash(struct hash_bucket *bucket, void *ctxt)
{
	struct zebra_mac *mac;

	mac = (struct zebra_mac *)bucket->data;
	if (!mac)
		return;

	if (mac->dad_duplicate)
		zebra_evpn_print_mac_hash(bucket, ctxt);
}

/* Print Duplicate MAC in detail */
void zebra_evpn_print_dad_mac_hash_detail(struct hash_bucket *bucket, void *ctxt)
{
	struct zebra_mac *mac;

	mac = (struct zebra_mac *)bucket->data;
	if (!mac)
		return;

	if (mac->dad_duplicate)
		zebra_evpn_print_mac_hash_detail(bucket, ctxt);
}

int zebra_evpn_mac_remote_macip_add(struct zebra_evpn *zevpn, const struct ethaddr *macaddr,
				    struct ipaddr *vtep_ip, uint8_t flags, uint32_t seq,
				    const esi_t *esi)
{
	bool sticky;
	bool remote_gw;
	int update_mac = 0;
	bool do_dad = false;
	bool is_dup_detect = false;
	esi_t *old_esi;
	bool old_static = false;
	struct zebra_mac *mac;
	bool old_es_present;
	bool old_remote_vtep;
	bool new_es_present;
	bool restored = false;

	sticky = !!CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY);
	remote_gw = !!CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_GW);

	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (mac) {
		restored = mac->restored;
		mac->restored = false;
	}

	/* Ignore if the mac belongs to a local IRB set */
	if (mac && CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB) &&
	    CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Ignore remote MACIP ADD VNI %u MAC %pEA as MAC belongs to a local IRB set",
				   zevpn->vni, macaddr);
		return -1;
	}

	old_esi = (mac && mac->es) ? &mac->es->esi : zero_esi;

	/* check if the remote MAC is unknown or has a change.
	 * If so, that needs to be updated first. Note that client could
	 * install MAC and MACIP separately or just install the latter.
	 */
	if (!mac || restored || !CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) ||
	    sticky != !!CHECK_FLAG(mac->flags, ZEBRA_MAC_STICKY) ||
	    remote_gw != !!CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DEF_GW) ||
	    !ipaddr_is_same(&mac->fwd_info.r_vtep_ip, vtep_ip) ||
	    memcmp(old_esi, esi, sizeof(esi_t)) || seq != mac->rem_seq)
		update_mac = 1;

	if (update_mac) {
		if (!mac) {
			mac = zebra_evpn_mac_add(zevpn, macaddr);
			zebra_evpn_es_mac_ref(mac, esi);
		} else {
			/* When host moves but changes its (MAC,IP)
			 * binding, BGP may install a MACIP entry that
			 * corresponds to "older" location of the host
			 * in transient situations (because {IP1,M1}
			 * is a different route from {IP1,M2}). Check
			 * the sequence number and ignore this update
			 * if appropriate.
			 */
			/*
			 * A peer's static route beats a local host whatever
			 * the sequence, as in BGP's best path (RFC 7432
			 * section 15.2).
			 */
			if (!(zebra_evpn_rcv_flags_static(zevpn, flags) &&
			      CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) &&
			    !zebra_evpn_mac_is_bgp_seq_ok(zevpn, mac, seq, false))
				return -1;

			old_es_present = !!mac->es;
			/* A remote MAC always has fwd_info.r_vtep_ip; check it
			 * anyway, as the delete is scoped by that dst.
			 */
			old_remote_vtep = CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) &&
					  !IS_IPADDR_NONE(&mac->fwd_info.r_vtep_ip);
			zebra_evpn_es_mac_ref(mac, esi);
			new_es_present = !!mac->es;
			/* XXX - dataplane is currently not able to handle a MAC
			 * replace if the destination changes from L2-NHG to
			 * single VTEP and vice-versa. So delete the old entry
			 * and re-install
			 *
			 * The uninstall must act on what is in the kernel, i.e.
			 * the old state. zebra_evpn_rem_mac_uninstall() skips
			 * (unless forced) a MAC whose ES NHG is inactive,
			 * but mac->es is already the new ES here. For a remote
			 * MAC that moves from a single VTEP to an ES, the old
			 * single-VTEP entry was installed regardless of the
			 * new ES's NHG, so force the delete. Otherwise the
			 * entry survives and the replace with an nhid, when
			 * the NHG becomes active, is rejected by the kernel
			 * ("Cannot replace an existing non nexthop fdb with
			 * a nexthop"). A local MAC has no vxlan entry to
			 * delete, so it keeps the unforced behavior.
			 */
			if (old_es_present != new_es_present) {
				bool force_uninstall = !old_es_present && old_remote_vtep;

				zebra_evpn_rem_mac_uninstall(zevpn, mac, force_uninstall);
			}
		}

		/* Check MAC's current state is local (this is the case
		 * where MAC has moved from L->R) and check previous
		 * detection started via local learning.
		 * RFC-7432: A PE/VTEP that detects a MAC mobility
		 * event via local learning starts an M-second timer.
		 *
		 * VTEP-IP or seq. change alone is not considered
		 * for dup. detection.
		 *
		 * MAC is already marked duplicate set dad, then
		 * is_dup_detect will be set to not install the entry.
		 */
		if ((!CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) && mac->dad_count) ||
		    mac->dad_duplicate)
			do_dad = true;

		/* Remove local MAC from BGP. */
		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
			/* force drop the sync flags */
			old_static = zebra_evpn_mac_is_static(mac);
			if (IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
				char mac_buf[MAC_BUF_SIZE];

				zlog_debug("sync-mac->remote vni %u mac %pEA es %s seq %d f %s",
					   zevpn->vni, macaddr,
					   mac->es ? mac->es->esi_str : "-",
					   mac->loc_seq,
					   zebra_evpn_zebra_mac_flag_dump(
						   mac, mac_buf,
						   sizeof(mac_buf)));
			}

			zebra_evpn_mac_clear_sync_info(mac);
			zebra_evpn_mac_send_del_to_client(mac, false);
			if (CHECK_FLAG(mac->flags, ZEBRA_MAC_STICKY)) {
				/* a MAC of a local ES is linked to no port */
				zlog_warn("Received remote mac add for MAC %pEA VNI %u VTEP %pIA, "
					  "but it is already learnt as local sticky MAC on Intf %s",
					  macaddr, zevpn->vni, vtep_ip,
					  mac->ifp ? mac->ifp->name : "-");
			}
		}

		/* Set "auto" and "remote" forwarding info. */
		zebra_evpn_mac_clear_fwd_info(mac);
		UNSET_FLAG(mac->flags, ZEBRA_MAC_ALL_LOCAL_FLAGS);
		SET_FLAG(mac->flags, ZEBRA_MAC_REMOTE);
		mac->fwd_info.r_vtep_ip = *vtep_ip;

		zebra_evpn_mac_sticky_set(mac, sticky);
		if (remote_gw)
			SET_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DEF_GW);
		else
			UNSET_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DEF_GW);

		zebra_evpn_dup_addr_detect_for_mac(mac, &mac->fwd_info.r_vtep_ip, do_dad,
						   &is_dup_detect, false);
		zebra_evpn_mac_fwd_changed(mac);

		/*
		 * The MAC is a peer's now, also one the freeze keeps out of
		 * the kernel: its local neighbors leave BGP, a neighbor is
		 * advertised with its MAC local here only.
		 */
		zebra_evpn_process_neigh_on_remote_mac_add(zevpn, mac);
		if (!is_dup_detect) {
			/* Install the entry. */
			zebra_evpn_rem_mac_install(zevpn, mac, old_static);
		}
	}

	/* Update seq number. */
	mac->rem_seq = seq;

	UNSET_FLAG(mac->flags, ZEBRA_MAC_AUTO);
	return 0;
}

int zebra_evpn_add_update_local_mac(struct zebra_evpn *zevpn, struct interface *ifp,
				    const struct ethaddr *macaddr, vlanid_t vid, bool sticky,
				    bool local_inactive, bool dp_static, struct zebra_mac *mac)
{
	bool mac_sticky = false;
	bool inform_client = false;
	bool upd_neigh = false;
	bool is_dup_detect = false;
	struct ipaddr vtep_ip = { .ipa_type = IPADDR_NONE };
	bool es_change = false;
	bool new_bgp_ready;
	/* assume inactive if not present or if not local */
	bool old_local_inactive = true;
	bool old_bgp_ready = false;
	bool inform_dataplane = false;
	bool new_static = false;

	assert(ifp);
	/* Check if we need to create or update or it is a NO-OP. */
	if (!mac)
		mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (!mac) {
		if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_MAC)
			zlog_debug("ADD %sMAC %pEA intf %s(%u) VID %u -> VNI %u%s",
				   sticky ? "sticky " : "", macaddr, ifp->name,
				   ifp->ifindex, vid, zevpn->vni,
				   local_inactive ? " local-inactive" : "");

		mac = zebra_evpn_mac_add(zevpn, macaddr);
		SET_FLAG(mac->flags, ZEBRA_MAC_LOCAL);
		es_change = zebra_evpn_local_mac_update_fwd_info(mac, ifp, vid);
		zebra_evpn_mac_sticky_set(mac, sticky);
		inform_client = true;
	} else {
		if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
			char mac_buf[MAC_BUF_SIZE];

			zlog_debug("UPD %sMAC %pEA intf %s(%u) VID %u -> VNI %u %scurFlags %s",
				   sticky ? "sticky " : "", macaddr, ifp->name,
				   ifp->ifindex, vid, zevpn->vni,
				   local_inactive ? "local-inactive " : "",
				   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
								  sizeof(mac_buf)));
		}

		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
			struct interface *old_ifp;
			vlanid_t old_vid;
			bool old_static;

			zebra_evpn_mac_get_access_info(mac, &old_ifp, &old_vid);
			old_bgp_ready =
				zebra_evpn_mac_is_ready_for_bgp(mac->flags);
			old_local_inactive = !!(mac->flags &
						ZEBRA_MAC_LOCAL_INACTIVE);
			old_static = zebra_evpn_mac_is_static(mac);
			if (CHECK_FLAG(mac->flags, ZEBRA_MAC_STICKY))
				mac_sticky = true;
			es_change = zebra_evpn_local_mac_update_fwd_info(mac,
									 ifp,
									 vid);

			/*
			 * Update any changes and if changes are relevant to
			 * BGP, note it.
			 */
			if (mac_sticky == sticky && old_ifp == ifp &&
			    old_vid == vid &&
			    old_local_inactive == local_inactive &&
			    dp_static == old_static && !es_change) {
				if (IS_ZEBRA_DEBUG_VXLAN)
					zlog_debug("        Add/Update %sMAC %pEA intf %s(%u) VID %u -> VNI %u%s, entry exists and has not changed ",
						   sticky ? "sticky " : "", macaddr, ifp->name,
						   ifp->ifindex, vid, zevpn->vni,
						   local_inactive ? " local_inactive" : "");
				return 0;
			}
			if (mac_sticky != sticky) {
				zebra_evpn_mac_sticky_set(mac, sticky);
				inform_client = true;
			}

			/* If an es_change is detected we need to advertise
			 * the route with a sequence that is one
			 * greater. This is need to indicate a mac-move
			 * to the ES peers
			 */
			if (es_change) {
				/* update the sequence number only if the entry
				 * is locally active
				 */
				if (!local_inactive)
					mac->loc_seq = mac->loc_seq + 1;
				/* force drop the peer/sync info as it is
				 * simply no longer relevant
				 */
				if (CHECK_FLAG(mac->flags,
					       ZEBRA_MAC_ALL_PEER_FLAGS)) {
					zebra_evpn_mac_clear_sync_info(mac);
					new_static =
						zebra_evpn_mac_is_static(mac);
					/* if we clear peer-flags we
					 * also need to notify the dataplane
					 * to drop the static flag
					 */
					if (old_static != new_static)
						inform_dataplane = true;
				}
			}
		} else if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) ||
			   CHECK_FLAG(mac->flags, ZEBRA_MAC_AUTO)) {
			bool do_dad = false;

			/*
			 * MAC has either moved or was "internally" created due
			 * to a neighbor learn and is now actually learnt. If
			 * it was learnt as a remote sticky MAC, this is an
			 * operator error.
			 */
			if (zebra_evpn_rcv_mac_is_remote_static(zevpn, mac)) {
				zebra_evpn_rcv_local_claim(zevpn, macaddr, NULL);
				return 0;
			}

			/* If an actual move, compute MAC's seq number */
			if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE)) {
				mac->loc_seq = MAX(mac->rem_seq + 1,
						   mac->loc_seq);
				vtep_ip = mac->fwd_info.r_vtep_ip;
				/* Trigger DAD for remote MAC */
				do_dad = true;
				/*
				 * The bridge has taken over its own entry;
				 * the vxlan device's entry to the old VTEP
				 * stays unless it is removed.
				 */
				if (!mac->es)
					zebra_evpn_rem_mac_net_entry_del(zevpn, macaddr, &vtep_ip);
			}

			UNSET_FLAG(mac->flags, ZEBRA_MAC_REMOTE);
			UNSET_FLAG(mac->flags, ZEBRA_MAC_AUTO);
			SET_FLAG(mac->flags, ZEBRA_MAC_LOCAL);
			es_change = zebra_evpn_local_mac_update_fwd_info(mac,
									 ifp,
									 vid);
			zebra_evpn_mac_sticky_set(mac, sticky);
			zebra_evpn_mac_fwd_changed(mac);
			/*
			 * We have to inform BGP of this MAC as well as process
			 * all neighbors.
			 */
			inform_client = true;
			upd_neigh = true;

			zebra_evpn_dup_addr_detect_for_mac(mac, &vtep_ip, do_dad, &is_dup_detect,
							   true);
			if (is_dup_detect) {
				inform_client = false;
				upd_neigh = false;
				es_change = false;
			}
		}
	}

	/* if the dataplane thinks the entry is sync but it is
	 * not sync in zebra (or vice-versa) we need to re-install
	 * to fixup
	 */
	new_static = zebra_evpn_mac_is_static(mac);
	if (dp_static != new_static)
		inform_dataplane = true;

	if (local_inactive)
		SET_FLAG(mac->flags, ZEBRA_MAC_LOCAL_INACTIVE);
	else
		UNSET_FLAG(mac->flags, ZEBRA_MAC_LOCAL_INACTIVE);

	new_bgp_ready = zebra_evpn_mac_is_ready_for_bgp(mac->flags);
	/* if local-activity has changed we need update bgp
	 * even if bgp already knows about the mac
	 */
	if ((old_local_inactive != local_inactive) ||
	    (new_bgp_ready != old_bgp_ready)) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
			char mac_buf[MAC_BUF_SIZE];

			zlog_debug("local mac vni %u mac %pEA es %s seq %d f %s%s",
				   zevpn->vni, macaddr,
				   mac->es ? mac->es->esi_str : "", mac->loc_seq,
				   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
								  sizeof(mac_buf)),
				   local_inactive ? "local-inactive" : "");
		}

		if (!is_dup_detect)
			inform_client = true;
	}

	if (es_change) {
		inform_client = true;
		upd_neigh = true;
	}

	/* Inform dataplane if required. */
	if (inform_dataplane)
		zebra_evpn_sync_mac_dp_install(mac, false, false, __func__);

	/* Inform BGP if required. */
	if (inform_client)
		zebra_evpn_mac_send_add_del_to_client(mac, old_bgp_ready,
						      new_bgp_ready);

	/* Process all neighbors associated with this MAC, if required. */
	if (upd_neigh)
		zebra_evpn_process_neigh_on_local_mac_change(zevpn, mac, 0,
							     es_change);

	return 0;
}

int zebra_evpn_del_local_mac(struct zebra_evpn *zevpn, struct zebra_mac *mac,
			     bool clear_static)
{
	bool old_bgp_ready;
	bool new_bgp_ready;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("DEL MAC %pEA VNI %u seq %u flags 0x%x nbr count %u",
			   &mac->macaddr, zevpn->vni, mac->loc_seq, mac->flags,
			   listcount(mac->neigh_list));

	old_bgp_ready = zebra_evpn_mac_is_ready_for_bgp(mac->flags);
	if (!clear_static && zebra_evpn_mac_is_static(mac)) {
		/* this is a synced entry and can only be removed when the
		 * es-peers stop advertising it.
		 */
		zebra_evpn_mac_clear_fwd_info(mac);

		if (IS_ZEBRA_DEBUG_EVPN_MH_MAC) {
			char mac_buf[MAC_BUF_SIZE];

			zlog_debug("re-add sync-mac vni %u mac %pEA es %s seq %d f %s",
				   zevpn->vni, &mac->macaddr,
				   mac->es ? mac->es->esi_str : "-",
				   mac->loc_seq,
				   zebra_evpn_zebra_mac_flag_dump(mac, mac_buf,
								  sizeof(mac_buf)));
		}

		/* inform-bgp about change in local-activity if any */
		if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL_INACTIVE)) {
			SET_FLAG(mac->flags, ZEBRA_MAC_LOCAL_INACTIVE);
			new_bgp_ready =
				zebra_evpn_mac_is_ready_for_bgp(mac->flags);
			zebra_evpn_mac_send_add_del_to_client(mac, old_bgp_ready,
							      new_bgp_ready);
		}

		/* re-install the inactive entry in the kernel */
		zebra_evpn_sync_mac_dp_install(mac, true, false, __func__);

		return 0;
	}

	/* flush the peer info */
	zebra_evpn_mac_clear_sync_info(mac);

	/* Update all the neigh entries associated with this mac */
	zebra_evpn_process_neigh_on_local_mac_del(zevpn, mac);

	/* Remove MAC from BGP. */
	zebra_evpn_mac_send_del_to_client(mac, clear_static);

	zebra_evpn_es_mac_deref_entry(mac);

	/* remove links to the destination access port */
	zebra_evpn_mac_clear_fwd_info(mac);

	/*
	 * If there are no neigh associated with the mac delete the mac
	 * else mark it as AUTO for forward reference
	 */
	if (!listcount(mac->neigh_list)) {
		zebra_evpn_mac_del(zevpn, mac);
	} else {
		UNSET_FLAG(mac->flags, ZEBRA_MAC_ALL_LOCAL_FLAGS);
		UNSET_FLAG(mac->flags, ZEBRA_MAC_STICKY);
		SET_FLAG(mac->flags, ZEBRA_MAC_AUTO);
		mac->rem_seq = 0;
	}

	return 0;
}

/*
 * A read in graceful restart found a static (sticky) kernel entry of a MAC
 * zebra has already, from BGP's route: the earlier zebra wrote the entry,
 * and the replace this zebra made for a route that is not static kept the
 * flag. Note what the kernel holds for zebra_evpn_rem_mac_install(), and
 * install a remote MAC that BGP no longer makes static again, the install
 * takes the static entry away first. A dynamic entry changes nothing: the
 * read can be older than a static install of this zebra.
 */
static void zebra_vxlan_stale_remote_mac_read_existing(struct zebra_evpn *zevpn,
						       struct zebra_mac *mac, bool sticky)
{
	if (!sticky || CHECK_FLAG(mac->flags, ZEBRA_MAC_ALL_LOCAL_FLAGS))
		return;
	SET_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DP_STATIC);
	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) ||
	    zebra_evpn_rcv_mac_is_remote_static(zevpn, mac))
		return;
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN-GR: kernel entry of MAC %pEA L2VNI %u is static, BGP's route is not: installing it again",
			   &mac->macaddr, zevpn->vni);
	zebra_evpn_rem_mac_install(zevpn, mac, false /*was_static*/);
}

static void zebra_vxlan_stale_remote_mac_add_l2vni(struct zebra_evpn *zevpn,
						   struct ethaddr *macaddr, struct ipaddr vtep_ip,
						   bool sticky)
{
	struct zebra_mac *mac;

	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (mac && CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL | ZEBRA_MAC_REMOTE)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN-GR: Remote %sMAC %pEA (%p) zevpn %p,VTEP %pIA L2VNI %d exists",
				   sticky ? "sticky " : "", macaddr, mac, zevpn, &vtep_ip,
				   zevpn->vni);
		zebra_vxlan_stale_remote_mac_read_existing(zevpn, mac, sticky);
		return;
	}

	/* the device's row is being written or removed: this is zebra's own write, read late */
	if (zfdb_dev_find(zevpn->binding->vxlan_if, zevpn->vni, macaddr))
		return;

	/* Create remote MAC entry in table, or let the one held for neighbors take the row in */
	if (!mac)
		mac = zebra_evpn_mac_add(zevpn, macaddr);
	if (!mac) {
		zlog_debug("EVPN-GR: Failed to add remote MAC %pEA, VTEP %pIA, L2VNI %d", macaddr,
			   &vtep_ip, zevpn->vni);
		return;
	}

	mac->restored = true;
	zebra_evpn_row_restored();

	/* Set "remote" forwarding info. */
	UNSET_FLAG(mac->flags, ZEBRA_MAC_AUTO);
	SET_FLAG(mac->flags, ZEBRA_MAC_REMOTE);
	mac->fwd_info.r_vtep_ip = vtep_ip;
	/* the row is the one that was read, nothing is to be done about it */
	mac->by_device = true;

	/*
	 * Sticky could be set either when ZEBRA_MAC_STICKY or
	 * ZEBRA_MAC_REMOTE_DEF_GW is set. So set both here.
	 * If one of them is not required, then zebra will
	 * update it correctly when BGP downloads the remote MAC
	 * to zebra.
	 */
	if (sticky) {
		SET_FLAG(mac->flags, ZEBRA_MAC_STICKY);
		SET_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DEF_GW);
	} else {
		UNSET_FLAG(mac->flags, ZEBRA_MAC_STICKY);
		UNSET_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DEF_GW);
	}
	/* what the kernel entry is: a later replace that is not static must
	 * delete it first, see zebra_evpn_rem_mac_install() */
	if (sticky)
		SET_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DP_STATIC);
	else
		UNSET_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DP_STATIC);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN-GR: Added stale remote %sMAC %pEA (%p) zevpn %p, VTEP %pIA L2VNI %d",
			   sticky ? "sticky " : "", macaddr, mac, zevpn, &vtep_ip, zevpn->vni);
}

void zebra_vxlan_stale_remote_mac_add(const struct interface *ifp, struct ethaddr *macaddr,
				      struct ipaddr vtep_ip, bool sticky, vni_t vni)
{
	struct zebra_evpn *zevpn;
	struct zebra_l3vni *zl3vni = NULL;

	/* Restore remote Router-MAC */
	zl3vni = zl3vni_lookup(vni);
	if (zl3vni) {
		if (zl3vni->binding->vxlan_if != ifp) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("EVPN-GR: RMAC %pEA of L3VNI %u on %s, not its device",
					   macaddr, vni, ifp->name);
			zebra_vxlan_stale_row_ambiguous(ifp, vni, macaddr, &vtep_ip);
			return;
		}
		/* a held one takes in nothing, the row stays as it is */
		if (zebra_evpn_l3vni_admitted(vni))
			zebra_vxlan_stale_remote_mac_add_l3vni(zl3vni, macaddr, vtep_ip);
		return;
	}

	/* Restore remote MAC */
	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn || !zevpn->binding->vxlan_if || zevpn->binding->vxlan_if != ifp) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN-GR: Add of remote %sMAC %pEA VNI %u, could not find EVPN inst/intf (%p)",
				   sticky ? "sticky " : "", macaddr, vni, zevpn);
		zebra_vxlan_stale_row_ambiguous(ifp, vni, macaddr, &vtep_ip);
		return;
	}

	zebra_vxlan_stale_remote_mac_add_l2vni(zevpn, macaddr, vtep_ip, sticky);
}
