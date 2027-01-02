// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN Data structures and definitions
 * These are "internal" to this function.
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 * Copyright (C) 2020 Volta Networks.
 */

#ifndef _ZEBRA_EVPN_H
#define _ZEBRA_EVPN_H

#include "lib/linklist.h"
#include "lib/hash.h"
#include "lib/bitfield.h"
#include "lib/prefix.h"
#include "lib/json.h"
#include "lib/if.h"

#include "zebra/interface.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_evpn_base.h"
#include "zebra/zebra_evpn_adapter_dev.h"

struct zapi_evpn_name;

#ifdef __cplusplus
extern "C" {
#endif

/* Private Structure to pass callback data for hash iterator */
struct zebra_evpn_show {
	struct vty *vty;
	json_object *json;
	bool use_json;
};

/*
 * VTEP info
 *
 * Right now, this just has each remote VTEP's IP address.
 */
struct zebra_vtep {
	/* Remote IP. */
	struct ipaddr vtep_ip;
	/* Flood mode (one of enum vxlan_flood_control) based on the PMSI
	 * tunnel type advertised by the remote VTEP
	 */
	int flood_control;
	/*
	 * bgpd's type-3 route chose flood_control. Written by
	 * zebra_vxlan_remote_vtep_add() alone: neither a MAC route that names the
	 * VTEP nor a row of the kernel is a choice.
	 */
	bool flood_chosen;

	/* Links. */
	struct zebra_vtep *next;
	struct zebra_vtep *prev;

	/*
	 * The session that said it last (rib_session_is_stale()),
	 * RIB_SESSION_KERNEL for one read from the kernel at a graceful start
	 * that nobody has said yet.
	 */
	uint32_t session;
};

/* for parsing evpn and vni contexts */
struct zebra_from_svi_param {
	struct interface *br_if;
	struct interface *svi_if;
	struct interface *ret_ifp;
	struct zebra_if *zif;
	struct zebra_evpn *zevpn;
	struct zebra_l3vni *zl3vni;
	uint8_t bridge_vlan_aware;
	vlanid_t vid;
};

struct interface *zvni_map_to_svi(vlanid_t vid, struct interface *br_if);

/*
 * This function is called whenever a remote neigh is to be installed or
 * removed.
 * At the time of remote neigh istalltion, if the ifp is oper down,
 * the remote neigh will not be installed. However, at the time of
 * remote neigh uninstall, neigh will be uninstalled even if ifp is
 * oper down. Caller must set check_oper_state = true at the time of
 * installation and `false` during removal.
 */
static inline struct interface *zevpn_map_to_svi(struct zebra_evpn *zevpn, bool check_oper_state)
{
	struct interface *ifp;
	struct zebra_if *zif = NULL;
	struct zebra_vxlan_vni *vni;

	ifp = zevpn->binding->vxlan_if;
	if (!ifp)
		return NULL;
	zif = ifp->info;
	if (!zif)
		return NULL;
	vni = zebra_vxlan_if_vni_find(zif, zevpn->vni);
	if (!vni)
		return NULL;
	/*
	 * Caller has asked to check operation state of interface and
	 * interface is operationally down. We're done.
	 */
	if (check_oper_state && !if_is_operative(ifp))
		return NULL;

	/* If not mapped to a bridge, we're done. */
	if (!zif->brslave_info.br_if)
		return NULL;

	return zvni_map_to_svi(vni->access_vlan, zif->brslave_info.br_if);
}

struct l2vni_walk_ctx {
	/* only what is stale goes: what no session behind stale_up_to said */
	bool gr_stale_cleanup;
	int64_t stale_up_to;
	/* the rows a turn of the stale sweep may still end, NULL: no limit */
	unsigned int *left;
};

/* The rows a stale sweep ends in one turn of the main thread */
extern unsigned int zebra_evpn_sweep_rows(void);

/*
 * Asked before anything is done to a row: what a turn does to one it has to
 * do at once, for the next turn asks each row anew.
 */
static inline bool zebra_evpn_sweep_turn_over(const unsigned int *left)
{
	return left && !*left;
}

static inline void zebra_evpn_sweep_row_ends(unsigned int *left)
{
	if (left)
		(*left)--;
}

/*
 * The name of the instance in every message to bgpd about it, from what the
 * instance holds, and that name at the end of s. A message with it has a
 * buffer of ZAPI_EVPN_NAME_MAX beside the rest of it.
 */
void zebra_evpn_name(const struct zebra_evpn *zevpn, struct zapi_evpn_name *name);
void zebra_evpn_name_put(struct stream *s, const struct zebra_evpn *zevpn);

/*
 * The kernel has deleted the device with this index, and no interface has it
 * any more: the hosts that the instances have on it end, and their addresses.
 */
void zebra_evpn_index_deleted(ifindex_t ifindex);

void zebra_evpn_print(struct zebra_evpn *zevpn, void **ctxt);
/* zevpn_l2_walk() of the shows of all VNIs: arg the vty and the json, struct zebra_evpn_show in detail */
void zebra_evpn_print_one(struct zebra_evpn *zevpn, void *arg);
void zebra_evpn_print_one_detail(struct zebra_evpn *zevpn, void *arg);
/*
 * Bind an L2VNI to its SVI, NULL for none. The SVI decides the tenant VRF,
 * the L3VNI the VNI belongs to and the subnets advertise-subnet sends to
 * BGP: the old binding goes as a whole before the new one comes. True if
 * the binding changed, BGP must hear of it (zebra_evpn_send_add_to_client).
 */
bool zebra_evpn_svi_bind(struct zebra_evpn *zevpn, struct interface *svi);
/*
 * Whether zevpn is a member of the L3VNI of the VRF it is bound into: while
 * it is bound to an SVI there, and only where that VRF is its declared
 * tenant's (zebra_evpn_in_owner_vrf()). Without a tenant it is of none.
 */
bool zebra_evpn_l3vni_member(const struct zebra_evpn *zevpn);
/* zevpn in the L3VNI of its VRF, or out of it, as zebra_evpn_l3vni_member() says. */
void zebra_evpn_l3vni_membership_sync(struct zebra_evpn *zevpn);
/*
 * Bring the subnets BGP has of the VNI in line with advertise-subnet and
 * the addresses of its SVI: send the new ones, withdraw those that went,
 * all of them from the VRF they were sent in once the VNI's VRF changed.
 * None is sent for a VRF zebra_evpn_in_owner_vrf() refuses.
 */
void zebra_evpn_subnets_sync(struct zebra_evpn *zevpn);
/*
 * Withdraw the subnets BGP has of a VNI that zebra_evpn_in_owner_vrf()
 * refuses now, or that announces none any more by the declaration. A pass
 * does it before an L3VNI is announced: BGP originates what it has of the
 * tenant with its L3VNI.
 */
void zebra_evpn_subnets_end_undue(struct zebra_evpn *zevpn);
/* Whether the applied inventory lets the VNI announce its subnets. */
bool zebra_evpn_subnets_declared(const struct zebra_evpn *zevpn);
/* Send BGP every subnet prefix it has of the VNI again (a replay). */
void zebra_evpn_subnets_resend(struct zebra_evpn *zevpn);
/*
 * Replay one L2VNI to BGP from zebra's tables (ZEBRA_EVPN_REPLAY of the
 * instance): its subnet prefixes, then, if zebra announces it (its VXLAN
 * device is up and in a bridge), the VNI, its READY ES-EVIs, its local MACs
 * and neighbors, its IRB routes and holds (scheduled).
 */
void zebra_evpn_replay_to_client(struct zebra_evpn *zevpn);
struct zebra_evpn *zebra_evpn_from_svi(struct interface *ifp, struct interface *br_if);
void zebra_evpn_read_mac_neigh(struct zebra_evpn *zevpn, struct interface *ifp);
int zebra_evpn_list_cmp(void *p1, void *p2);
struct zebra_evpn *zebra_evpn_lookup(vni_t vni);
struct zebra_evpn *zebra_evpn_add(vni_t vni);
int zebra_evpn_del(struct zebra_evpn *zevpn);
/*
 * A VNI on a VLAN-aware bridge whose port lost the VNI's VLAN (its PVID)
 * maps to no VLAN: it is not announced and nothing is installed for it.
 * An FDB entry without a VLAN would apply to every VLAN left on the port.
 */
bool zebra_evpn_vlan_unmapped(const struct zebra_evpn *zevpn);
/*
 * The VLAN of the kernel's FDB entries of zevpn on the ports of its bridge:
 * the VNI's access VLAN on a VLAN-aware bridge, 0 on a bridge without VLAN
 * filtering. There the kernel learns and keeps every entry without a VLAN,
 * and a delete that names the access VLAN finds nothing.
 */
vlanid_t zebra_evpn_fdb_vid(const struct zebra_evpn *zevpn);
/*
 * Tell BGP the EVPN, true if the message went out. The first time, which makes
 * the EVPN announced (zebra_evpn_send_to_client_ok()), its local MACs and
 * neighbors follow: until then no host of it goes to BGP. A caller that says
 * an announced EVPN again and wants its hosts said again sends them itself.
 */
bool zebra_evpn_send_add_to_client(struct zebra_evpn *zevpn);
int zebra_evpn_send_del_to_client(struct zebra_evpn *zevpn);
struct zebra_vtep *zebra_evpn_vtep_find(struct zebra_evpn *zevpn, struct ipaddr *vtep_ip);
struct zebra_vtep *zebra_evpn_vtep_add(struct zebra_evpn *zevpn, struct ipaddr *vtep_ip,
				       int flood_control, uint32_t session);
int zebra_evpn_vtep_del(struct zebra_evpn *zevpn, struct zebra_vtep *zvtep);
int zebra_evpn_vtep_del_all(struct zebra_evpn *zevpn, int uninstall,
			    struct l2vni_walk_ctx *l2_wctx);
int zebra_evpn_vtep_install(struct zebra_evpn *zevpn, struct zebra_vtep *zvtep);
int zebra_evpn_vtep_uninstall(struct zebra_evpn *zevpn, struct ipaddr *vtep_ip);
void zebra_evpn_handle_flooding_remote_vteps(struct zebra_evpn *zevpn);
bool zebra_evpn_flooding_head_end(const struct zebra_evpn *zevpn);
void zebra_evpn_rem_macip_add(vni_t vni, const struct ethaddr *macaddr, uint16_t ipa_len,
			      const struct ipaddr *ipaddr, uint8_t flags, uint8_t arp_nd,
			      uint32_t seq, struct ipaddr *vtep_ip, const esi_t *esi,
			      const struct ipaddr *peer_vtep, uint32_t session);
void zebra_evpn_rem_macip_del(vni_t vni, const struct ethaddr *macaddr, uint16_t ipa_len,
			      const struct ipaddr *ipaddr, struct ipaddr *vtep_ip,
			      uint32_t session);
/*
 * What zebra makes of a peer's route it keeps (zebra_evpn_rcv.h), without
 * keeping or dropping it: a remote or sync entry and its removal. session is
 * the one that said the route.
 */
/* A peer's route for a local ES (a sync route), ready to be synced. */
bool zebra_evpn_rem_macip_is_sync(uint8_t flags, const esi_t *esi);
void zebra_evpn_rem_macip_install(struct zebra_evpn *zevpn, const struct ethaddr *macaddr,
				  uint16_t ipa_len, const struct ipaddr *ipaddr, uint8_t flags,
				  uint8_t arp_nd, uint32_t seq, const struct ipaddr *vtep,
				  const struct ipaddr *peer, const esi_t *esi, uint32_t session);
void zebra_evpn_rem_macip_uninstall(struct zebra_evpn *zevpn, const struct ethaddr *macaddr,
				    uint16_t ipa_len, const struct ipaddr *ipaddr,
				    const struct ipaddr *vtep_ip);
/*
 * What bgpd told of the VNI's hosts and VTEPs in its sessions up to the cut
 * (RIB_CUT_ALL: in each) goes from zebra and from the kernel, with it the
 * remote entries no session told. What is local stays, without the marks of
 * the peers. The peers of an IRB MAC are not among it
 * (zebra_evpn_rcv_peers_end()). left: as in struct l2vni_walk_ctx.
 */
extern void zebra_evpn_remote_end(struct zebra_evpn *zevpn, int64_t cut, unsigned int *left);
/* The end of that by bgpd's word, from zebra's queue: of session and those before it */
extern void zebra_evpn_remote_end_vni(vni_t vni, uint32_t session);
void zebra_evpn_cfg_cleanup(struct zebra_evpn *zevpn, void *ctxt);

#ifdef __cplusplus
}
#endif

#endif /*_ZEBRA_EVPN_H */
