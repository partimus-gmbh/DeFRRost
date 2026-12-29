// SPDX-License-Identifier: GPL-2.0-or-later

/* Interface function header.
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _ZEBRA_INTERFACE_H
#define _ZEBRA_INTERFACE_H

#include "redistribute.h"
#include "vrf.h"
#include "hook.h"
#include "bitfield.h"

#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_nhg_private.h"
#include "zebra/zebra_admin.h"
#include "zebra/zebra_pd.h"
#include "zebra/zebra_router.h"
#include "zebra/rtadv.h"

#ifdef __cplusplus
extern "C" {
#endif

/* For interface configuration. */
#define IF_ZEBRA_DATA_UNSPEC 0
#define IF_ZEBRA_DATA_ON 1
#define IF_ZEBRA_DATA_OFF 2

#define IF_VLAN_BITMAP_MAX 4096

/* Zebra "slave" interface type */
enum zebra_slave_iftype {
	ZEBRA_IF_SLAVE_NONE,   /* Not a slave */
	ZEBRA_IF_SLAVE_VRF,    /* Member of a VRF */
	ZEBRA_IF_SLAVE_BRIDGE, /* Member of a bridge */
	ZEBRA_IF_SLAVE_BOND,   /* Bond member */
	ZEBRA_IF_SLAVE_OTHER,  /* Something else - e.g., bond slave */
};

/* Ethernet segment info used for setting up EVPN multihoming */
struct zebra_evpn_es;
struct zebra_es_if_info {
	uint8_t flags;
#define ZIF_CFG_ES_FLAG_BYPASS (1 << 0)

	struct zebra_evpn_es *es; /* local ES */
};

enum zebra_if_flags {
	/* device has been configured as an uplink for
	 * EVPN multihoming
	 */
	ZIF_FLAG_EVPN_MH_UPLINK = (1 << 0),
	ZIF_FLAG_EVPN_MH_UPLINK_OPER_UP = (1 << 1),

	/* Dataplane protodown-on, as the kernel was last seen to hold it */
	ZIF_FLAG_PROTODOWN = (1 << 2),

	/* LACP bypass state is set by the dataplane on a bond member
	 * and inherited by the bond (if one or more bond members are in
	 * a bypass state the bond is placed in a bypass state)
	 */
	ZIF_FLAG_LACP_BYPASS = (1 << 5),

	/* Kernel protodown state from RTM_NEWLINK - used to detect kernel
	 * protodown transitions independently from ZIF_FLAG_PROTODOWN
	 */
	ZIF_FLAG_KERNEL_PROTODOWN_SET = (1 << 6)
};

#define ZEBRA_IF_IS_PROTODOWN(zif) ((zif)->flags & ZIF_FLAG_PROTODOWN)
#define ZEBRA_IF_IS_PROTODOWN_ONLY_EXTERNAL(zif)                               \
	((zif)->protodown_rc == ZEBRA_PROTODOWN_EXTERNAL)

/* `zebra' daemon local interface structure. */
struct zebra_if {
	/* back pointer to the interface */
	struct interface *ifp;

	/* Event timer to batch  ICMPv6 join requests */
	struct event *icmpv6_join_timer;

	enum zebra_if_flags flags;

	/* Shutdown configuration. */
	uint8_t shutdown;

	/* Multicast configuration. */
	uint8_t multicast;

	/* MPLS status. */
	bool mpls;

	/* MPLS configuration */
	uint8_t mpls_config;

	/* Linkdown status */
	bool linkdown, linkdownv6;

	/* Is Multicast Forwarding on? */
	bool v4mcast_on, v6mcast_on;

	/* zebra's clients have the interface, see zebra_if_told.h */
	bool told;

	/* Router advertise configuration. */
	uint8_t rtadv_enable;

	/*
	 * The last time the nexthops over the device were dead that the
	 * kernel's own IPv4 routes carry themselves: from the loss of the last
	 * IPv4 address or of the link until there is one again. In numbers of
	 * zebra_router_get_next_sequence().
	 */
	struct {
		uint64_t from; /* 0: never */
		uint64_t to;   /* 0: they are still */
		bool with_link;
	} ipv4_dead;

	/*
	 * When the device or a subnet of it came last, of
	 * zebra_router_get_next_sequence(). It can be a way to a gateway since.
	 * zebra_if_usable_from_now() alone writes it.
	 */
	uint64_t came_at;

	/* Installed addresses chains tree. */
	struct route_table *ipv4_subnets;

	/* Nexthops pointing to this interface */
	/**
	 * Any nexthop that we get should have an
	 * interface. When an interface goes down,
	 * we will use this list to update the nexthops
	 * pointing to it with that info.
	 */
	struct nhg_connected_tree_head nhg_dependents;

	/* Information about up/down changes */
	unsigned int up_count;
	char up_last[FRR_TIMESTAMP_LEN];
	unsigned int down_count;
	char down_last[FRR_TIMESTAMP_LEN];
	uint32_t carrier_changes;

	struct rtadvconf rtadv;
	/* The sender that claimed this interface, see struct rtadv_sender. */
	struct rtadv_sender *ra_sender;
	unsigned int ra_sent, ra_rcvd;
	unsigned int rs_rcvd;

	/* ptm enable configuration */
	uint8_t ptm_enable;

	/* Zebra interface and "slave" interface type */
	enum zebra_iftype zif_type;
	enum zebra_slave_iftype zif_slave_type;

	/* Additional L2 info, depends on zif_type */
	union zebra_l2if_info l2info;

	/* For members of a bridge, link to bridge. */
	/* Note: If additional fields become necessary, this can be modified to
	 * be a pointer to a dynamically allocd struct.
	 */
	struct zebra_l2info_brslave brslave_info;
	/* the entry in its bridge's ports, and the ports of a bridge */
	struct zebra_brports_item brport_item;
	struct zebra_brports_head brports[1];
	struct zif_port port;

	struct zebra_l2info_bondslave bondslave_info;
	struct zebra_l2info_bond bond_info;

	/* ethernet segment */
	struct zebra_es_if_info es_info;

	/* bitmap of vlans associated with this interface */
	bitfield_t vlan_bitmap;

	/* An interface can be error-disabled if a protocol (such as EVPN or
	 * VRRP) detects a problem with keeping it operationally-up.
	 * If any of the protodown bits are set protodown-on is programmed
	 * in the dataplane. This results in a carrier/L1 down on the
	 * physical device.
	 */
	uint32_t protodown_rc;

	/*
	 * The last protodown request sent to the kernel: its identity (0:
	 * none in this run of zebra), the flag it asks for, whether its
	 * result is still to come, and whether a kernel event of the device
	 * said otherwise while it was. Only its own result is evidence.
	 */
	struct {
		uint32_t seq;
		bool down;
		bool outstanding;
		bool contradicted;
	} pd_req;

	/* who wants the device protodown, and the loop that sees to it */
	struct zebra_pd pd;
	struct event *pd_timer;
	/* all reasons the kernel was last heard to hold, one bit each */
	uint32_t pd_seen_reasons;
	/* errno of the last protodown request that has a result, 0: done */
	int pd_error;

	/* why the link is wanted down, zebra/zebra_admin_if.c alone writes it */
	struct zebra_admin admin;
	struct event *admin_timer;

	/* list of zebra_mac entries using this interface as destination */
	struct list *mac_list;

	/* Link fields - for sub-interfaces. */
	ifindex_t link_ifindex;
	/* zebra_if_link_set() writes it, and the place among the users of that link */
	struct interface *link;
	struct zif_link_users_item link_item;
	/* the devices whose link this one is */
	struct zif_link_users_head link_users;
	struct zif_upper upper;

#define INTERFACE_SPEED_ERROR_READ    -1
#define INTERFACE_SPEED_ERROR_UNKNOWN -2

	uint8_t speed_update_count;
	struct event *speed_update;
	uint32_t speed_checked;

	/*
	 * Does this interface have a v6 to v4 ll neighbor entry
	 * for bgp unnumbered?
	 */
	bool v6_2_v4_ll_neigh_entry;
	char neigh_mac[6];
	struct in6_addr v6_2_v4_ll_addr6;

	/* Linkage for per-vrf/per-NS ifp container */
	struct ifp_tree_link *ns_tree_link;

	/* The description of the interface */
	char *desc;
};

DECLARE_HOOK(zebra_if_extra_info, (struct vty * vty, json_object *json_if, struct interface *ifp),
	     (vty, json_if, ifp));

#define IS_ZEBRA_IF_VRF(ifp)                                                   \
	(((struct zebra_if *)(ifp->info))->zif_type == ZEBRA_IF_VRF)

#define IS_ZEBRA_IF_BRIDGE(ifp)                                                \
	(((struct zebra_if *)(ifp->info))->zif_type == ZEBRA_IF_BRIDGE)

#define IS_ZEBRA_IF_VLAN(ifp)                                                  \
	(((struct zebra_if *)(ifp->info))->zif_type == ZEBRA_IF_VLAN)

#define IS_ZEBRA_IF_VXLAN(ifp)                                                 \
	(((struct zebra_if *)(ifp->info))->zif_type == ZEBRA_IF_VXLAN)

#define IS_ZEBRA_IF_MACVLAN(ifp)                                               \
	(((struct zebra_if *)(ifp->info))->zif_type == ZEBRA_IF_MACVLAN)

#define IS_ZEBRA_IF_VETH(ifp)                                               \
	(((struct zebra_if *)(ifp->info))->zif_type == ZEBRA_IF_VETH)

#define IS_ZEBRA_IF_BOND(ifp)                                                  \
	(((struct zebra_if *)(ifp->info))->zif_type == ZEBRA_IF_BOND)

#define IS_ZEBRA_IF_GRE(ifp)                                               \
	(((struct zebra_if *)(ifp->info))->zif_type == ZEBRA_IF_GRE)

#define IS_ZEBRA_IF_IP6GRE(ifp) (((struct zebra_if *)(ifp->info))->zif_type == ZEBRA_IF_IP6GRE)

#define IS_ZEBRA_IF_GRETAP(ifp) (((struct zebra_if *)(ifp->info))->zif_type == ZEBRA_IF_GRETAP)

#define IS_ZEBRA_IF_IP6GRETAP(ifp)                                                                \
	(((struct zebra_if *)(ifp->info))->zif_type == ZEBRA_IF_IP6GRETAP)

#define IS_ZEBRA_IF_DUMMY(ifp) (((struct zebra_if *)(ifp->info))->zif_type == ZEBRA_IF_DUMMY)

#define IS_ZEBRA_IF_BRIDGE_SLAVE(ifp)					\
	(((struct zebra_if *)(ifp->info))->zif_slave_type                      \
	 == ZEBRA_IF_SLAVE_BRIDGE)

#define IS_ZEBRA_IF_VRF_SLAVE(ifp)                                             \
	(((struct zebra_if *)(ifp->info))->zif_slave_type == ZEBRA_IF_SLAVE_VRF)

#define IS_ZEBRA_IF_BOND_SLAVE(ifp)					\
	(((struct zebra_if *)(ifp->info))->zif_slave_type                      \
	 == ZEBRA_IF_SLAVE_BOND)

extern void zebra_if_init(void);

extern struct interface *if_lookup_by_index_per_ns(struct zebra_ns *ns, uint32_t ifindex);
extern struct interface *if_lookup_by_name_per_ns(struct zebra_ns *ns, const char *ifname);
extern const char *ifindex2ifname_per_ns(struct zebra_ns *zns, unsigned int ifindex);

extern void if_nbr_mac_to_ipv4ll_neigh_update(struct interface *fip,
					      char mac[6],
					      struct in6_addr *address,
					      int add);
extern void if_nbr_ipv6ll_to_ipv4ll_neigh_update(struct interface *ifp,
						 struct in6_addr *address,
						 int add);
extern void if_nbr_ipv6ll_to_ipv4ll_neigh_del_all(struct interface *ifp);
extern void if_delete_update(struct interface **ifp);
extern void if_add_update(struct interface *ifp);
/* its link is up, and nothing holds it down */
extern bool zebra_if_is_usable(const struct interface *ifp);
extern void zebra_if_usable_from_now(struct interface *ifp);
extern void if_up(struct interface *ifp, bool install_connected);
extern void if_down(struct interface *ifp);
extern void if_refresh(struct interface *ifp);
extern int if_subnet_add(struct interface *ifp, struct connected *ifc);
extern int if_subnet_delete(struct interface *ifp, struct connected *ifc);
/*
 * ifp leaves its VRF, and is in the one of the number then. settled: the link state
 * zebra has is the one of now, and ifp stays.
 */
extern void if_handle_vrf_change(struct interface *ifp, vrf_id_t vrf_id, bool settled);
/* vrf is up, its interfaces are in it already */
extern void zebra_if_vrf_came(struct vrf *vrf);
/* vrf is about to end for the clients, with its interfaces */
extern void zebra_if_vrf_goes(struct vrf *vrf);
/*
 * The kernel has a VRF device with the number, the name and the table. A known
 * number with another name is the end of the VRF it was and the start of another
 * one. NULL if no VRF can have the name.
 */
extern struct vrf *zebra_vrf_device_told(vrf_id_t vrf_id, const char *name, uint32_t tableid);
/* link_ifindex is IFINDEX_INTERNAL for a link in another network namespace */
/* The one writer of a device's pointer to its link, which has the device among its users */
extern void zebra_if_link_set(struct zebra_if *zif, struct interface *link);
extern void zebra_if_update_link(struct interface *ifp, ifindex_t link_ifindex);
extern void zebra_if_update_all_links(struct zebra_ns *zns);
/**
 * Directly update entire protodown & reason code bitfield.
 */
extern int zebra_if_update_protodown_rc(struct interface *ifp, bool new_down,
					uint32_t new_protodown_rc);

extern void cli_show_legacy_admin_group(struct vty *vty,
					const struct lyd_node *dnode,
					bool show_defaults);
extern void cli_show_affinity_mode(struct vty *vty,
				   const struct lyd_node *dnode,
				   bool show_defaults);
extern void cli_show_affinity(struct vty *vty, const struct lyd_node *dnode,
			      bool show_defaults);

/*
 * Who wants ifp's device protodown, see zebra/zebra_pd.h. The set of
 * frr-services that has the device, decided by a whole pass over the sets,
 * and a client in its session: ZEBRA_PD_EV_DOWN, _UP or _SESSION_END.
 */
extern void zebra_if_pd_set(struct interface *ifp, enum zebra_pd_set set);
extern void zebra_if_pd_client(struct interface *ifp, enum zebra_pd_client client,
			       enum zebra_pd_event_type says, uint32_t session);
extern void zebra_if_pd_look_result(struct zebra_dplane_ctx *ctx);
/*
 * Of the owner of a virtual router's devices alone: a request with the bits of the reason
 * that it is about and what they become, and the number of its look behind it
 */
extern bool zebra_if_pd_write(struct interface *ifp, bool down, uint32_t mask, uint32_t value);
extern uint32_t zebra_if_pd_look_next(void);
/*
 * Why the kernel does not hold what is wanted of ifp's protodown, into buf.
 * False if it does, or if nothing was tried yet.
 */
extern bool zebra_if_pd_trouble(const struct interface *ifp, char *buf, size_t len);
/* One of the two ends of zebra's start, or both: nothing is written before. */
extern void zebra_if_pd_start(bool links, bool config);
extern void if_ip_address_install(struct interface *ifp, struct prefix *prefix,
				  const char *label, struct prefix *pp);
extern void if_ip_address_uninstall(struct interface *ifp,
				    struct prefix *prefix, struct prefix *pp);
extern void if_ip_address_relabel(struct interface *ifp, struct prefix *prefix, const char *label,
				  struct prefix *pp);
extern void if_ipv6_address_install(struct interface *ifp,
				    struct prefix *prefix);
extern void if_ipv6_address_uninstall(struct interface *ifp,
				      struct prefix *prefix);
extern void if_shutdown(struct interface *ifp);
extern void if_no_shutdown(struct interface *ifp);
extern void if_arp(struct interface *ifp, bool enable);
extern int if_multicast_set(struct interface *ifp);
extern int if_multicast_unset(struct interface *ifp);
extern void if_linkdetect(struct interface *ifp, bool detect);
extern void if_addr_wakeup(struct interface *ifp);
/* The kernel's answer to a request for an address or its delete, of the configuration or not */
extern void zebra_if_addr_result(const struct zebra_dplane_ctx *ctx);

void link_param_cmd_set_uint32(struct interface *ifp, uint32_t *field,
			       uint32_t type, uint32_t value);
void link_param_cmd_set_float(struct interface *ifp, float *field,
			      uint32_t type, float value);
void link_param_cmd_unset(struct interface *ifp, uint32_t type);

/* Nexthop group connected functions */
extern bool if_nhg_dependents_is_empty(const struct interface *ifp);

extern void vrf_add_update(struct vrf *vrfp);
extern void zebra_l2_unmap_slave_from_bond(struct zebra_if *zif);
extern const char *zebra_protodown_rc_str(uint32_t protodown_rc, char *pd_buf,
					  uint32_t pd_buf_len);
void zebra_if_dplane_result(struct zebra_dplane_ctx *ctx);
void zebra_if_bridge_vlans_del(struct zebra_dplane_ctx *ctx);

#ifdef HAVE_PROC_NET_DEV
extern void ifstat_update_proc(void);
#endif /* HAVE_PROC_NET_DEV */
#ifdef HAVE_PROC_NET_DEV
extern int interface_list_proc(void);
#endif /* HAVE_PROC_NET_DEV */
#ifdef HAVE_PROC_NET_IF_INET6
extern int ifaddr_proc_ipv6(void);
#endif /* HAVE_PROC_NET_IF_INET6 */

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_INTERFACE_H */
