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

#ifdef __cplusplus
extern "C" {
#endif

#define ERR_STR_SZ 256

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

	/* The devices it is realized on, see zebra_evpn_adapter.h */
	const struct zevpn_binding *binding;

	/*
	 * The local address that bgpd was given and the remote router MACs are
	 * written for. zevpn_ep_look() alone writes it.
	 */
	struct zevpn_ep_pair pair;
	/*
	 * The bgpd session that was told of it, with the pair, by its number
	 * (the generation in zebra/zserv.h). 0: of its end since, or nobody.
	 * zl3vni_told() says what has to be withdrawn, whether the L3VNI is up
	 * says what may be announced.
	 */
	uint32_t told_session;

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
 * The MAC-VLAN that gives the L3VNI its anycast router MAC: the one it
 * holds while that is up on the L3VNI's SVI and in the SVI's VRF (a
 * MAC-VLAN of another VRF is another tenant's), else NULL. Every reader
 * of the anycast MAC, the announcement and the shows, goes through it.
 */
extern struct interface *zl3vni_anycast_if(const struct zebra_l3vni *zl3vni);

/*
 * The L3VNI's remote router MACs and next hops (and its references to the
 * shared next hops of a single VXLAN device) out of the kernel and freed,
 * through the device, bridge and SVI it has. Called before it forgets
 * them: what was installed through them cannot be removed later.
 */
extern void zl3vni_remote_flush(struct zebra_l3vni *zl3vni);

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

	if (zl3vni_anycast_if(zl3vni))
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
 * Why an L3VNI is down, ZL3VNI_UP while it is up. The checks go in this
 * order, the first that fails is the reason: EVPN is on (zebra_evpn_on()),
 * the L3VNI's VRF exists, it is bound to a VXLAN device (none while several
 * carry its VNI: ambiguous, see zebra_vxlan_vni_device()) that is oper up, the
 * device is a port of a bridge and the kernel does not block the VNI's
 * VLAN on it, an SVI is associated that the device
 * reaches on that bridge (zebra_vxlan_bound_via()) and is oper up, and the
 * SVI is in the L3VNI's VRF: an SVI of another tenant would announce the
 * L3VNI with that tenant's router MAC and route what arrives on the L3VNI
 * in that tenant. The checks read the device's bridge membership now, not
 * what the L3VNI cached of it.
 */
enum zl3vni_down_reason {
	ZL3VNI_UP,
	ZL3VNI_EVPN_DISABLED,
	/* held: the domain's transport is disabled */
	ZL3VNI_TRANSPORT_DISABLED,
	/* held: there is no usable VRF of the Linux VRF's name */
	ZL3VNI_NO_VRF,
	ZL3VNI_NO_VXLAN_DEVICE,
	ZL3VNI_AMBIGUOUS,
	ZL3VNI_VXLAN_DEVICE_DOWN,
	ZL3VNI_NO_BRIDGE,
	ZL3VNI_VLAN_BLOCKED,
	ZL3VNI_NO_SVI,
	ZL3VNI_SVI_DOWN,
	ZL3VNI_VRF_MISMATCH,
	/* bound while its device's bridge was not settled: it holds no pair */
	ZL3VNI_BRIDGE_UNSETTLED,
};

extern enum zl3vni_down_reason zl3vni_down_reason(const struct zebra_l3vni *zl3vni);
/*
 * Whether the L3VNI is up: zl3vni_down_reason() is ZL3VNI_UP. It does not
 * tell an ambiguous VNI from one without a device, which costs a walk of
 * the interfaces: only the shows ask for that.
 */
extern bool zl3vni_oper_up(const struct zebra_l3vni *zl3vni);
/*
 * Whether the bgpd of now has the L3VNI. The end of a session needs no step
 * here, and an old one that closes late takes nothing from its successor.
 */
extern bool zl3vni_told(const struct zebra_l3vni *zl3vni);
/* Whether nothing but the pair it has to hold keeps it from being up. */
extern bool zl3vni_up_but_for_pair(const struct zebra_l3vni *zl3vni);

/* The reason's name in show output, NULL for ZL3VNI_UP. */
extern const char *zl3vni_down_reason2str(enum zl3vni_down_reason reason);

/*
 * The shows of a VNI that several devices carry (ZL3VNI_AMBIGUOUS, an
 * L2VNI that has no object for it): the devices' names in the field
 * ambiguousVxlanIntfs, as a line in text. Nothing if one or none does.
 */
extern void zebra_vxlan_vni_ambiguity_show(vni_t vni, struct vty *vty, json_object *json);

/*
 * Logs a warning when the L3VNI's SVI is found in another VRF than the
 * L3VNI's (vrf-mismatch), once per SVI and VRF it is found in, again only
 * after the SVI was seen in the L3VNI's VRF. Every path that associates the
 * L3VNI with an SVI, or moves the SVI or the L3VNI to a VRF, calls it.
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

static inline void zl3vni_get_svi_rmac(struct zebra_l3vni *zl3vni,
				       struct ethaddr *rmac)
{
	if (!zl3vni)
		return;

	if (!is_l3vni_oper_up(zl3vni))
		return;

	if (zl3vni->binding->svi_if && if_is_operative(zl3vni->binding->svi_if))
		memcpy(rmac->octet, zl3vni->binding->svi_if->hw_addr, ETH_ALEN);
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
extern struct interface *zl3vni_map_to_vxlan_if(struct zebra_l3vni *zl3vni);
extern struct interface *zl3vni_map_to_svi_if(struct zebra_l3vni *zl3vni);
extern struct interface *zl3vni_map_to_mac_vlan_if(struct zebra_l3vni *zl3vni);
extern struct zebra_l3vni *zl3vni_lookup(vni_t vni);
/* The remote router MAC of the L3VNI, NULL if it has none with this address */
extern struct zebra_mac *zl3vni_rmac_lookup(struct zebra_l3vni *zl3vni, const struct ethaddr *rmac);
extern vni_t vni_id_from_svi(struct interface *ifp, struct interface *br_if);

/*
 * The device binding of an EVPN object, an L2VNI's zevpn and an L3VNI
 * alike: the one device that carries the VNI binds it (its vxlan_if),
 * none while several do (zebra_vxlan_vni_device()).
 *
 * zebra_vxlan_bound_via(): whether the object of vni bound to the device
 * bound is reached from the bridge br_if, on a VLAN-aware bridge from its
 * VLAN vid: bound is a port of br_if that maps vni to vid. Every lookup
 * from a bridge, an SVI or a port to an EVPN object takes the object only
 * through its bound device.
 */
extern bool zebra_vxlan_bound_via(const struct interface *bound, vni_t vni,
				  const struct interface *br_if, vlanid_t vid);
/* Maps the L3VNI to the SVI and the MAC-VLAN its bound device leads to now. */
extern void zl3vni_device_map(struct zebra_l3vni *zl3vni);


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
				     const struct zebra_mac *zrmac);
/*
 * The L3VNI holds another source than before: every remote router MAC whose
 * destination is another one for it is written.
 */
extern void zl3vni_rmacs_source_changed(struct zebra_l3vni *zl3vni, const struct ipaddr *before);
extern void zebra_vxlan_process_l3vni_oper_up(struct zebra_l3vni *zl3vni);
extern void zebra_vxlan_process_l3vni_oper_down(struct zebra_l3vni *zl3vni);
extern void zebra_vxlan_stale_remote_mac_add_l3vni(struct zebra_l3vni *zl3vni,
						   struct ethaddr *macaddr, struct ipaddr vtep_ip);

#endif /* _ZEBRA_VXLAN_PRIVATE_H */
