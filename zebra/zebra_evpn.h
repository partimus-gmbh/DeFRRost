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

/*
 * VTEP info
 *
 * Right now, this just has each remote VTEP's IP address.
 */
struct zebra_vtep {
	/* Remote IP. */
	struct ipaddr vtep_ip;
	/*
	 * Flood mode (one of enum vxlan_flood_control) based on the PMSI
	 * tunnel type advertised by the remote VTEP in its type-3 route,
	 * VXLAN_FLOOD_DISABLED without one.
	 */
	int flood_control;
	/*
	 * bgpd has the type-3 route. A MAC route that names the VTEP is a word
	 * of its own, and none about broadcast: each ends with its own session.
	 */
	bool said;
	bool named;

	/* Its place among those of the instance. */
	struct zebra_vteps_item item;

	/*
	 * The session that told the type-3 route last (rib_session_is_stale()),
	 * and the one that told a MAC route last.
	 */
	uint32_t session;
	uint32_t named_session;
};

struct interface *zvni_map_to_svi(vlanid_t vid, struct interface *br_if);

/*
 * The SVI that the instance uses: the one it has, while that is up. NULL: none, its
 * neighbors are nowhere and bgpd has none of it.
 */
static inline struct interface *zebra_evpn_svi(const struct zebra_evpn *zevpn)
{
	return zevpn_place_of(zevpn->binding)->svi_up ? zevpn->binding->svi_if : NULL;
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
/* Its row in the list of all VNIs, or in json what the row has. The state is not in json */
void zebra_evpn_print_one(struct zebra_evpn *zevpn, struct vty *vty, json_object *json);
/*
 * The VRF of the SVI that the instance uses, the default one without an SVI. VRF_UNKNOWN: another VRF has the number of that VRF.
 */
vrf_id_t zebra_evpn_svi_vrf_id(const struct zebra_evpn *zevpn);
/*
 * Whether zevpn is a member of the L3VNI of its tenant, and has subnets there:
 * while it serves and the SVI it uses is in the VRF that its entry declares
 * (zebra_evpn_in_owner_vrf()).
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
int zebra_evpn_list_cmp(void *p1, void *p2);
struct zebra_evpn *zebra_evpn_lookup(vni_t vni);
struct zebra_evpn *zebra_evpn_add(vni_t vni);
int zebra_evpn_del(struct zebra_evpn *zevpn);
/*
 * The VLAN of the kernel's FDB entries of zevpn on the ports of its bridge:
 * the VNI's access VLAN on a VLAN-aware bridge, 0 on a bridge without VLAN
 * filtering. There the kernel learns and keeps every entry without a VLAN,
 * and a delete that names the access VLAN finds nothing.
 */
vlanid_t zebra_evpn_fdb_vid(const struct zebra_evpn *zevpn);
/*
 * Tell BGP the EVPN, if it serves and BGP has it with another content or not at
 * all, or has asked. Its local MACs and neighbors follow where BGP has asked or
 * is another one, and the first time, which makes the EVPN announced
 * (zebra_evpn_send_to_client_ok()): until then no host of it goes to BGP.
 */
void zebra_evpn_tell(struct zebra_evpn *zevpn, bool asked);
/*
 * The number of the time for which BGP has the instance of that incarnation, 0 if
 * it has not. No two times of any instances have one number. What BGP adds to an instance is for the time in which it said so: at a
 * withdrawal it takes all back, and behind the next VNI_ADD it says all anew.
 */
uint32_t zebra_evpn_publication(vni_t vni, uint64_t incarnation);
/* The end, to a BGP that was told of it. Its published state ends in any case. */
int zebra_evpn_send_del_to_client(struct zebra_evpn *zevpn);
struct zebra_vtep *zebra_evpn_vtep_find(const struct zebra_evpn *zevpn,
					const struct ipaddr *vtep_ip);
/* The two writers of bgpd's word by the VTEP's type-3 route: it comes, and it is withdrawn */
void zebra_evpn_vtep_say(struct zebra_evpn *zevpn, const struct ipaddr *vtep_ip, int flood_control,
			 uint32_t session);
void zebra_evpn_vtep_unsay(struct zebra_evpn *zevpn, const struct ipaddr *vtep_ip);
int zebra_evpn_vtep_del_all(struct zebra_evpn *zevpn, struct l2vni_walk_ctx *l2_wctx);
/* The one behind zvtep, or the first one behind NULL */
const struct zebra_vtep *zebra_evpn_vtep_next(const struct zebra_evpn *zevpn,
					      const struct zebra_vtep *zvtep);
bool zebra_evpn_flooding_head_end(const struct zebra_evpn *zevpn);
/* The one writer of its own mode while the instance runs */
void zebra_evpn_flooding_set(struct zebra_evpn *zevpn, enum vxlan_flood_control flood_ctrl);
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
 * What bgpd told of the VNI's hosts, VTEPs and segments in its sessions up to the cut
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
