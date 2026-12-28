// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra VxLAN (EVPN) Data structures and definitions
 * These are "internal" to this function.
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 */

#ifndef _ZEBRA_VXLAN_PRIVATE_H
#define _ZEBRA_VXLAN_PRIVATE_H

#include <zebra.h>

#include "if.h"
#include "linklist.h"
#include "zebra_vxlan.h"
#include "zebra_vxlan_if.h"
#include "zebra_evpn.h"
#include "zebra_evpn_mac.h"
#include "zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_endpoint.h"
#include "zebra/zebra_evpn_place.h"
#include "zebra/zebra_evpn_way.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ERR_STR_SZ 256

/* A remote router MAC of an L3VNI, in its rmac_table */
struct zebra_rmac {
	struct ethaddr macaddr;
	/* the next hop that its row points to */
	struct zevpn_rmac behind;
	/* every next hop with it, as struct ipaddr in the order of ipaddr_cmp() */
	struct list *nh_list;
	/* the session that said it last (rib_session_is_stale()) */
	uint32_t session;
};

/* L3 VNI hash table */
struct zebra_l3vni {

	/* VNI key */
	vni_t vni;

	/*
	 * Its entry of the inventory. With the VNI it is the L3VNI's name in
	 * each message to bgpd (zl3vni_name()), also in the last one, when
	 * the inventory has its successor. The incarnation is that entry's
	 * for as long as the L3VNI lives: what bgpd told of another life of it
	 * waits in zebra's queue under another one.
	 */
	struct zevpn_inst_key key;
	uint64_t incarnation;

	/* vrf_id */
	vrf_id_t vrf_id;
	/*
	 * The number of the time for which it has that VRF, 0 while it has none. What
	 * bgpd told of a next hop waits under it: it goes with the tenant, as
	 * the next hops do that zebra has.
	 */
	uint64_t tenancy;

	/* The devices it is realized on, see zebra_evpn_adapter.h */
	const struct zevpn_binding *binding;

	/*
	 * The local address that bgpd was given and the remote router MACs are
	 * written for. zevpn_ep_look() alone writes it.
	 */
	struct zevpn_ep_pair pair;
	/*
	 * Where it stands and why it does not serve, as zevpn_l3_look() found it
	 * last. The binding has the same devices as interfaces. Between a change
	 * and the look behind it this is what was before, and what bgpd has.
	 */
	struct zevpn_stand held;
	/* what next hops leave by, as it was when the routes were asked to look last */
	struct evpn_way_offer offered;
	/*
	 * What bgpd was told of it last, and in which session (the generation in
	 * zebra/zserv.h). For another session that is nothing, see zl3vni_told().
	 */
	struct zevpn_told told;

	/* list of L2 VNIs associated with the L3 VNI */
	struct list *l2vnis;

	/* list of remote router-macs */
	struct hash *rmac_table;

	/* list of remote vtep-ip neigh */
	struct zebra_neigh_db_head nh_table[1];

	/*
	 * Those of nh_table whose router MAC is not in rmac_table. Any other is
	 * in the nh_list of its router MAC, see zl3vni_rmac_nh_join().
	 */
	struct zebra_neigh_wait_head nh_waiting[1];

	/*
	 * The SVI last seen in another VRF than vrf_id, and the VRFs it was
	 * warned for since it was last seen in vrf_id (darr), see
	 * zl3vni_svi_vrf_check(). IFINDEX_INTERNAL: none.
	 */
	ifindex_t misplaced_svi;
	vrf_id_t *misplaced_warned;
};

/*
 * The L3VNI's remote router MACs and next hops (and its references to the
 * shared next hops of a single VXLAN device) out of the kernel and freed,
 * through the device, bridge and SVI it has. Called before it forgets
 * them: what was installed through them cannot be removed later.
 */
extern void zl3vni_remote_flush(struct zebra_l3vni *zl3vni);

/*
 * The neighbors of its next hops on a single VXLAN device, which its L3VNIs share
 * and count. zl3vni_svd_release(): it gives its references back, at the device it
 * has. zl3vni_svd_hold(): each next hop has one, write: the kernel has them too.
 */
extern void zl3vni_svd_release(struct zebra_l3vni *zl3vni);
extern void zl3vni_svd_hold(struct zebra_l3vni *zl3vni, bool write);
/*
 * The same of a tenant without an L3VNI, whose next hops are hops, on svd_if, and
 * their end. A hold gives a neighbor to each that has none, write: the kernel gets
 * them all again.
 */
extern void zebra_vxlan_hops_release(struct zebra_neigh_db_head *hops);
extern void zebra_vxlan_hops_hold(struct zebra_neigh_db_head *hops, vrf_id_t tenant,
				  struct interface *svd_if, bool write);
extern void zebra_vxlan_hops_end(struct zebra_neigh_db_head *hops);
/* The router MAC of the neighbor ip there, used or not. NULL: there is none to write */
extern const struct ethaddr *zebra_vxlan_svd_nh_mac(const struct interface *svd_if,
						    const struct ipaddr *ip);

/* An instance made, held, and one freed, held: the L3 set's alone (zebra_evpn_l3.c). */
extern struct zebra_l3vni *zl3vni_add(const struct zevpn_inst_key *key, vni_t vni);
extern void zl3vni_del(struct zebra_l3vni *zl3vni);

/* The name of the L3VNI in every message to bgpd about it, from what the instance holds. */
extern void zl3vni_name(const struct zebra_l3vni *zl3vni, struct zapi_evpn_name *name);

#define IS_ZL3VNI_SVD_BACKED(zl3vni)                                                              \
	(zl3vni->binding->vxlan_if && zl3vni->binding->vxlan_if->info &&                          \
	 IS_ZEBRA_VXLAN_IF_SVD((struct zebra_if *)zl3vni->binding->vxlan_if->info))

/* get the vx-intf name for l3vni */
static inline const char *zl3vni_vxlan_if_name(struct zebra_l3vni *zl3vni)
{
	return zl3vni->binding->vxlan_if ? zl3vni->binding->vxlan_if->name : "None";
}

/* get the svi intf name for l3vni */
static inline const char *zl3vni_svi_if_name(struct zebra_l3vni *zl3vni)
{
	return zl3vni->binding->svi_if ? zl3vni->binding->svi_if->name : "None";
}

/* get the vrf name for l3vni */
static inline const char *zl3vni_vrf_name(struct zebra_l3vni *zl3vni)
{
	return vrf_id_to_name(zl3vni->vrf_id);
}

/* get the rmac string */
static inline const char *zl3vni_rmac2str(struct zebra_l3vni *zl3vni, char *buf,
					  int size)
{
	char *ptr;

	if (!buf)
		ptr = XMALLOC(MTYPE_TMP, ETHER_ADDR_STRLEN * sizeof(char));
	else {
		assert(size >= ETHER_ADDR_STRLEN);
		ptr = buf;
	}

	if (zl3vni->binding->mac_vlan_if)
		snprintf(ptr, (ETHER_ADDR_STRLEN), "%02x:%02x:%02x:%02x:%02x:%02x",
			 (uint8_t)zl3vni->binding->mac_vlan_if->hw_addr[0],
			 (uint8_t)zl3vni->binding->mac_vlan_if->hw_addr[1],
			 (uint8_t)zl3vni->binding->mac_vlan_if->hw_addr[2],
			 (uint8_t)zl3vni->binding->mac_vlan_if->hw_addr[3],
			 (uint8_t)zl3vni->binding->mac_vlan_if->hw_addr[4],
			 (uint8_t)zl3vni->binding->mac_vlan_if->hw_addr[5]);
	else if (zl3vni->binding->svi_if)
		snprintf(ptr, (ETHER_ADDR_STRLEN), "%02x:%02x:%02x:%02x:%02x:%02x",
			 (uint8_t)zl3vni->binding->svi_if->hw_addr[0],
			 (uint8_t)zl3vni->binding->svi_if->hw_addr[1],
			 (uint8_t)zl3vni->binding->svi_if->hw_addr[2],
			 (uint8_t)zl3vni->binding->svi_if->hw_addr[3],
			 (uint8_t)zl3vni->binding->svi_if->hw_addr[4],
			 (uint8_t)zl3vni->binding->svi_if->hw_addr[5]);
	else
		snprintf(ptr, ETHER_ADDR_STRLEN, "None");

	return ptr;
}

/* get the sys mac string */
static inline const char *zl3vni_sysmac2str(struct zebra_l3vni *zl3vni,
					    char *buf, int size)
{
	char *ptr;

	if (!buf)
		ptr = XMALLOC(MTYPE_TMP, ETHER_ADDR_STRLEN * sizeof(char));
	else {
		assert(size >= ETHER_ADDR_STRLEN);
		ptr = buf;
	}

	if (zl3vni->binding->svi_if)
		snprintf(ptr, (ETHER_ADDR_STRLEN), "%02x:%02x:%02x:%02x:%02x:%02x",
			 (uint8_t)zl3vni->binding->svi_if->hw_addr[0],
			 (uint8_t)zl3vni->binding->svi_if->hw_addr[1],
			 (uint8_t)zl3vni->binding->svi_if->hw_addr[2],
			 (uint8_t)zl3vni->binding->svi_if->hw_addr[3],
			 (uint8_t)zl3vni->binding->svi_if->hw_addr[4],
			 (uint8_t)zl3vni->binding->svi_if->hw_addr[5]);
	else
		snprintf(ptr, ETHER_ADDR_STRLEN, "None");

	return ptr;
}

/*
 * Whether the L3VNI is up, and the first reason why it is not (ZEVPN_PLACE_UP if it
 * is): what the last look found, see zebra_evpn_place.h. All of zebra has this
 * one answer, a device is not asked for it.
 */
static inline enum zevpn_word zl3vni_down_reason(const struct zebra_l3vni *zl3vni)
{
	return zl3vni->held.place.word;
}

static inline bool zl3vni_oper_up(const struct zebra_l3vni *zl3vni)
{
	return zl3vni_down_reason(zl3vni) == ZEVPN_PLACE_UP;
}

/* The session of bgpd that zebra talks to, 0 for none */
extern uint32_t zebra_evpn_bgpd_session(void);
/* That bgpd has asked for what zebra has, for all or for one instance */
extern bool zebra_evpn_bgpd_asked(void);
/*
 * Whether the bgpd of now has the L3VNI. The end of a session needs no step
 * here, and an old one that closes late takes nothing from its successor.
 */
extern bool zl3vni_told(const struct zebra_l3vni *zl3vni);
/*
 * bgpd is told of the L3VNI if it is up and that is not what it was told last,
 * or if it has asked. If it was told and that is over, it is told the end.
 */
extern void zl3vni_tell(struct zebra_l3vni *zl3vni, bool asked);
/* It is told the end, if it was told: under the VRF it was told */
extern void zl3vni_withdraw(struct zebra_l3vni *zl3vni);

/*
 * The shows of a VNI that several devices carry (ZL3VNI_AMBIGUOUS, an
 * L2VNI that has no object for it): the devices' names in the field
 * ambiguousVxlanIntfs, as a line in text. Nothing if one or none does.
 */
extern void zebra_vxlan_vni_ambiguity_show(vni_t vni, struct vty *vty, json_object *json);

/*
 * Logs a warning when the L3VNI's SVI is found in another VRF than the
 * L3VNI's (vrf-mismatch), once per SVI and VRF it is found in, again only
 * after the SVI was seen in the L3VNI's VRF. Each look calls it.
 */
extern void zl3vni_svi_vrf_check(struct zebra_l3vni *zl3vni);

static inline int is_l3vni_oper_up(const struct zebra_l3vni *zl3vni)
{
	return zl3vni && zl3vni_oper_up(zl3vni);
}

static inline const char *zl3vni_state2str(struct zebra_l3vni *zl3vni)
{
	if (!zl3vni)
		return NULL;

	if (is_l3vni_oper_up(zl3vni))
		return "Up";
	else
		return "Down";

	return NULL;
}

static inline vrf_id_t zl3vni_vrf_id(struct zebra_l3vni *zl3vni)
{
	return zl3vni->vrf_id;
}


/* context for neigh hash walk - update l3vni and rmac */
struct neigh_l3info_walk_ctx {

	struct zebra_evpn *zevpn;
	struct zebra_l3vni *zl3vni;
	int add;
};

struct nh_walk_ctx {

	struct vty *vty;
	struct json_object *json;
};

extern struct zebra_l3vni *zl3vni_from_vrf(vrf_id_t vrf_id);
extern struct zebra_neigh *zl3vni_nh_lookup(struct zebra_l3vni *zl3vni, const struct ipaddr *ip);
extern struct zebra_l3vni *zl3vni_lookup(vni_t vni);
/* Whether bgpd itself has the VTEP in the L3VNI, for a segment, and whether it has a router MAC */
extern bool zl3vni_leaf_held(const struct zebra_l3vni *zl3vni, const struct ipaddr *vtep_ip,
			     bool *rmac);
/* The remote router MAC of the L3VNI, NULL if it has none with this address */
extern struct zebra_rmac *zl3vni_rmac_lookup(struct zebra_l3vni *zl3vni,
					     const struct ethaddr *rmac);

#ifdef __cplusplus
}
#endif

/*
 * Multicast hash table.
 *
 * This table contains -
 * 1. The (S, G) entries used for encapsulating and forwarding BUM traffic.
 *    S is the local VTEP-IP and G is a BUM mcast group address.
 * 2. The (X, G) entries used for terminating a BUM flow.
 * Multiple L2-VNIs can share the same MDT hence the need to maintain
 * an aggregated table that pimd can consume without much
 * re-interpretation.
 */
struct zebra_vxlan_sg {
	struct zebra_vrf *zvrf;

	struct prefix_sg sg;
	char sg_str[PREFIX_SG_STR_LEN];

	/* For SG - num of L2 VNIs using this entry for sending BUM traffic */
	/* For XG - num of SG using this as parent */
	uint32_t ref_cnt;
};

extern bool zebra_evpn_do_dup_addr_detect(struct zebra_vrf *zvrf);
/*
 * The VRF by whose settings duplicate addresses are found: the EVPN VRF,
 * whichever VRF a device is in. NULL: none are, it does not have it on or
 * there is none.
 */
extern struct zebra_vrf *zebra_evpn_dup_addr_detect_vrf(void);
/* PIM's entry for a pair it has one for (zevpn_ep_pim()): zevpn_ep_look() alone asks */
extern void zebra_vxlan_sg_ref(const struct ipaddr *local_vtep_ip, struct in_addr mcast_grp);
extern void zebra_vxlan_sg_deref(const struct ipaddr *local_vtep_ip, struct in_addr mcast_grp);
/* The destination that the kernel's row of a remote router MAC has or gets */
extern struct ipaddr zl3vni_rmac_row(const struct zebra_l3vni *zl3vni,
				     const struct zebra_rmac *zrmac);
/*
 * The L3VNI holds another source than before: every remote router MAC whose
 * destination is another one for it is written.
 */
extern void zl3vni_rmacs_source_changed(struct zebra_l3vni *zl3vni, const struct ipaddr *before);

#endif /* _ZEBRA_VXLAN_PRIVATE_H */
