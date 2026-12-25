// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra Layer-2 interface Data structures and definitions
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 */

#ifndef _ZEBRA_L2_H
#define _ZEBRA_L2_H

#include <zebra.h>

#include "if.h"
#include "typesafe.h"
#include "vlan.h"
#include "vxlan.h"
#include "zebra/zebra_vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ZEBRA_BRIDGE_NO_ACTION (0)
#define ZEBRA_BRIDGE_MASTER_MAC_CHANGE (1 << 1)
#define ZEBRA_BRIDGE_MASTER_UP (1 << 2)

/* Those values are mapped from linux TUNNEL_ENCAP_FLAG_xxx values */
#define ZEBRA_GRE_ENCAP_FLAGS_CSUM  (1 << 1)
#define ZEBRA_GRE_ENCAP_FLAGS_CSUM6 (1 << 2)

/* zebra L2 interface information - bridge slave (linkage to bridge) */
struct zebra_l2info_brslave {
	ifindex_t bridge_ifindex; /* Bridge Master */
	struct interface *br_if;  /* Pointer to master, see zebra_l2_port_bridge_set() */
	uint32_t entered;	  /* number of the port's stay in br_if, no two are the same */
};

/* the ports of a bridge, by ifindex */
PREDECL_RBTREE_NONUNIQ(zebra_brports);

/* A port among those that name one bridge, also where zebra has no such bridge (yet) */
PREDECL_RBTREE_UNIQ(zif_enslaved);
struct zif_port {
	struct zif_enslaved_item item;
	/* 0: in no tree */
	ifindex_t bridge;
	ifindex_t ifindex;
	struct zebra_if *zif;
};

struct zebra_l2info_bond {
	struct list *mbr_zifs; /* slaves using this bond as a master */
};

struct zebra_l2_bridge_vlan {
	vlanid_t vid;
	struct zebra_evpn_access_bd *access_bd;
};

struct zebra_l2_bridge_if_ctx {
	/* input */
	struct zebra_if *zif;
	int (*func)(struct zebra_if *zif, struct zebra_l2_bridge_vlan *vlan,
		    void *arg);

	/* input-output */
	void *arg;
};

struct zebra_l2_bridge_if {
	uint8_t vlan_aware;
	struct zebra_if *br_zif;
	struct hash *vlan_table;
};

/* zebra L2 interface information - bridge interface */
struct zebra_l2info_bridge {
	struct zebra_l2_bridge_if bridge;
};

/* the devices whose link is one device (zebra_if_link_set()) */
PREDECL_DLIST(zif_link_users);

PREDECL_RBTREE_UNIQ(zif_uppers);

/* A VLAN or MAC-VLAN device among those on its lower link (zebra_l2_uppers_walk()) */
struct zif_upper {
	struct zif_uppers_item item;
	/* 0: in no tree */
	ifindex_t lower;
	/* 0 of a MAC-VLAN */
	vlanid_t vlan;
	ifindex_t ifindex;
	struct zebra_if *zif;
};

/* zebra L2 interface information - VLAN interface */
struct zebra_l2info_vlan {
	vlanid_t vid; /* VLAN id */
};

/* The mode of a macvlan (the kernel's IFLA_MACVLAN_MODE) */
enum zebra_macvlan_mode {
	ZEBRA_MACVLAN_MODE_UNKNOWN = 0,
	ZEBRA_MACVLAN_MODE_PRIVATE,
	ZEBRA_MACVLAN_MODE_VEPA,
	ZEBRA_MACVLAN_MODE_BRIDGE,
	ZEBRA_MACVLAN_MODE_PASSTHRU,
	ZEBRA_MACVLAN_MODE_SOURCE,
};

/* zebra L2 interface information - macvlan interface */
struct zebra_l2info_macvlan {
	enum zebra_macvlan_mode mode;
};

extern const char *zebra_macvlan_mode_str(enum zebra_macvlan_mode mode);

/* zebra L2 interface information - GRE interface */
struct zebra_l2info_gre {
	struct ipaddr vtep_ip;	      /* IFLA_GRE_LOCAL */
	struct ipaddr vtep_ip_remote; /* IFLA_GRE_REMOTE */
	uint32_t ikey;
	uint32_t okey;
	uint16_t encap_flags;	/* IFLA_GRE_ENCAP_FLAGS */
	ifindex_t ifindex_link; /* Interface index of interface
				 * linked with GRE, IFINDEX_INTERNAL if it is
				 * in another network namespace
				 */
};

struct zebra_vxlan_vni {
	vni_t vni;	      /* VNI */
	vlanid_t access_vlan; /* Access VLAN - for VLAN-aware bridge. */
	struct in_addr mcast_grp;
	uint16_t flags;
	/*
	 * The device's reference on the access VLAN (zebra_evpn_vl_vxl_ref())
	 * is given back while the VNI has the VLAN. Moved by
	 * zebra_vxlan_if_vlan_give() and zebra_vxlan_if_vlan_take() alone, and
	 * gone with the VLAN.
	 */
	bool vlan_given_back;
	/*
	 * The kernel blocks the access VLAN on the device's port, moved by its
	 * messages alone (zevpn_vlan_blocked()), whether EVPN is on or not. A
	 * device per VNI is told of no state of its VLAN and has none.
	 */
	bool vlan_blocked;
	/*
	 * The device carries the VNI no more, and what hangs on it is about to
	 * end. Until that is through the entry is in the device's table: who has
	 * its VNI finds it (zebra_vxlan_if_vni_find()), for the VLAN that it had.
	 * Who asks what the device or a VLAN has is not told of it.
	 */
	bool leaving;
};

struct zebra_vxlan_vni_array {
	uint16_t count;
	struct zebra_vxlan_vni vnis[0];
};

enum {
	ZEBRA_VXLAN_IF_VNI = 0, /* per vni vxlan if */
	ZEBRA_VXLAN_IF_SVD	/* single vxlan device */
};

struct zebra_vxlan_if_vlan_ctx {
	vlanid_t vid;
	struct zebra_vxlan_vni *vni;
};

struct zebra_vxlan_if_update_ctx {
	uint16_t chgflags;
	struct ipaddr old_vtep_ip;
	struct zebra_vxlan_vni old_vni;
	/* what the device had before, of the VNIs that stay */
	struct hash *old_vni_table;
};

struct zebra_vxlan_if_ctx {
	/* input */
	struct zebra_if *zif;
	int (*func)(struct zebra_if *zif, struct zebra_vxlan_vni *vni,
		    void *arg);

	/* input-output */
	void *arg;
};

struct zebra_vxlan_vni_info {
	int iftype;
	union {
		struct zebra_vxlan_vni vni; /* per vni vxlan device vni info */
		struct hash *vni_table;	    /* table of vni's associated with this if */
	};
};

/* zebra L2 interface information - VXLAN interface */
struct zebra_l2info_vxlan {
	struct zebra_vxlan_vni_info vni_info;
	struct ipaddr vtep_ip;	/* Local tunnel IP */
	ifindex_t ifindex_link; /* Interface index of interface
				 * linked with VXLAN, IFINDEX_INTERNAL if it is
				 * in another network namespace
				 */
};

struct zebra_l2info_bondslave {
	ifindex_t bond_ifindex;    /* Bridge Master */
	struct interface *bond_if; /* Pointer to master */
};

union zebra_l2if_info {
	struct zebra_l2info_bridge br;
	struct zebra_l2info_vlan vl;
	struct zebra_l2info_vxlan vxl;
	struct zebra_l2info_gre gre;
	struct zebra_l2info_macvlan mvl;
};

struct zebra_vxlan_vlan {
	uint8_t state;
	uint32_t vrange;
	vlanid_t vid;
};

struct zebra_vxlan_vlan_array {
	uint16_t count;
	struct zebra_vxlan_vlan vlans[0];
};

/* NOTE: These macros are to be invoked only in the "correct" context.
 * IOW, the macro VNI_FROM_ZEBRA_IF() will assume the interface is
 * of type ZEBRA_IF_VXLAN.
 */
#define VNI_INFO_FROM_ZEBRA_IF(zif) (&((zif)->l2info.vxl.vni_info))
/* l2info is a union: its VXLAN part is valid on VXLAN interfaces only */
#define IS_ZEBRA_VXLAN_IF_SVD(zif)                                                                \
	((zif)->zif_type == ZEBRA_IF_VXLAN &&                                                     \
	 (zif)->l2info.vxl.vni_info.iftype == ZEBRA_VXLAN_IF_SVD)
#define IS_ZEBRA_VXLAN_IF_VNI(zif)                                                                \
	((zif)->zif_type == ZEBRA_IF_VXLAN &&                                                     \
	 (zif)->l2info.vxl.vni_info.iftype == ZEBRA_VXLAN_IF_VNI)
#define VLAN_ID_FROM_ZEBRA_IF(zif) (zif)->l2info.vl.vid

#define BRIDGE_FROM_ZEBRA_IF(zif) (&((zif)->l2info.br.bridge))
#define IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(zif)                                     \
	((zif)->l2info.br.bridge.vlan_aware == 1)

extern void zebra_l2_port_bridge_set(struct zebra_if *zif, struct interface *br_if);
/* The port names the bridge of that index, IFINDEX_INTERNAL: none */
extern void zebra_l2_port_names_bridge(struct zebra_if *zif, ifindex_t bridge);
extern void zebra_l2_bridge_ports_release(struct zebra_if *br_zif);
extern void zebra_l2_bridge_port_walk(const struct interface *br_if,
				      int (*func)(struct interface *ifp, void *arg), void *arg);
extern void zebra_l2_map_slave_to_bridge(struct zebra_if *zif, struct zebra_ns *zns);
extern void
zebra_l2_bridge_add_update(struct interface *ifp,
			   const struct zebra_l2info_bridge *bridge_info);
extern void zebra_l2_bridge_del(struct interface *ifp);
/*
 * zif's kind, its lower link or its VLAN is another one, or the kind ends (drop).
 * Who writes one of the three calls it: a device that is not found here is no SVI.
 */
extern void zebra_l2_upper_set(struct zebra_if *zif);
extern void zebra_l2_upper_drop(struct zebra_if *zif);
/*
 * The VLAN devices of a VLAN on lower, or with vlan 0 the MAC-VLANs on it, the lowest
 * index first, until func returns ZNS_WALK_STOP
 */
extern void zebra_l2_uppers_walk(ifindex_t lower, vlanid_t vlan,
				 int (*func)(struct interface *ifp, void *arg), void *arg);
extern void zebra_l2_vlanif_update(struct interface *ifp,
				   const struct zebra_l2info_vlan *vlan_info);
extern void zebra_l2_greif_add_update(struct interface *ifp,
				      const struct zebra_l2info_gre *vxlan_info,
				      int add);
extern void
zebra_l2_vxlanif_add_update(struct interface *ifp,
			    const struct zebra_l2info_vxlan *vxlan_info,
			    int add);
extern void zebra_l2_vxlanif_update_access_vlan(struct interface *ifp,
						vlanid_t access_vlan);
extern void zebra_l2_greif_del(struct interface *ifp);
extern void zebra_l2_vxlanif_del(struct interface *ifp);
extern void zebra_l2if_update_bridge_slave(struct interface *ifp, ifindex_t bridge_ifindex,
					   uint8_t chgflags);

extern void zebra_l2if_update_bond_slave(struct interface *ifp,
					 ifindex_t bond_ifindex, bool bypass);
extern void zebra_vlan_bitmap_compute(struct interface *ifp,
		uint32_t vid_start, uint16_t vid_end);
extern void zebra_vlan_mbr_re_eval(struct interface *ifp,
		bitfield_t vlan_bitmap);
extern void zebra_l2if_update_bond(struct interface *ifp, bool add);
extern void zebra_l2if_update_bridge(struct interface *ifp, uint8_t chgflags);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_L2_H */
