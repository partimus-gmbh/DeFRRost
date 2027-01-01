// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra dataplane layer api interfaces.
 * Copyright (c) 2018 Volta Networks, Inc.
 */

#ifndef _ZEBRA_DPLANE_H
#define _ZEBRA_DPLANE_H 1

#include "lib/zebra.h"
#include "lib/prefix.h"
#include "lib/nexthop.h"
#include "lib/nexthop_group.h"
#include "lib/pbr.h"
#include "lib/vlan.h"
#include "lib/tc.h"
#include "zebra/zebra_ns.h"
#include "zebra/rib.h"
#include "zebra/zserv.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_evpn_fdb.h"
#include "zebra/zebra_evpn_fdb_br.h"
#include "zebra/zebra_evpn_neigh_row.h"
#include "zebra/zebra_evpn_nhg.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_req_clock.h"
#include "zebra/zebra_tc_ident.h"
#include "zebra/zebra_vlan_set.h"
#include "zebra/ge_netlink.h"

#ifdef __cplusplus
extern "C" {
#endif

DECLARE_MTYPE(VLAN_CHANGE_ARR);

/* Retrieve the dataplane API version number; see libfrr.h to decode major,
 * minor, sub version values.
 * Plugins should pay attention to the major version number, at least, to
 * be able to detect API changes that may not be backward-compatible.
 */
uint32_t zebra_dplane_get_version(void);

uint32_t zebra_dplane_get_work_limit(void);

/* Key netlink info from zebra ns */
struct zebra_dplane_info {
	int sock;
	uint32_t seq; /* reserved for a context, 0: none (netlink_seq_reserve()) */
	bool is_cmd;
};

/* Utility to fill in zns info from main zns struct */
static inline void
zebra_dplane_info_from_zns(struct zebra_dplane_info *zns_info,
			   const struct zebra_ns *zns, bool is_cmd)
{
	zns_info->is_cmd = is_cmd;
	if (is_cmd)
		zns_info->sock = zns->netlink_cmd.sock;
	else
		zns_info->sock = zns->netlink_dplane_in.sock;
	/* no number reserved, a request takes its own (netlink_read_next()) */
	zns_info->seq = 0;
}

/*
 * Notify dplane when namespaces are enabled and disabled. The dplane
 * needs to start and stop reading incoming events from the ns.
 */
void zebra_dplane_ns_enable(struct zebra_ns *zns, bool enabled);

/*
 * Result codes used when returning status back to the main zebra context.
 */

/*
 * Philosophy Note:
 *
 * Flags being SET/UNSET do not belong in the South Bound
 * Interface.  This Setting belongs at the calling level
 * because we can and will have multiple different interfaces
 * and we will have potentially multiple different
 * modules/filters to call.  As such Setting/Unsetting
 * success failure should be handled by the caller.
 */
enum zebra_dplane_status {
	ZEBRA_DPLANE_STATUS_NONE = 0,
	ZEBRA_DPLANE_INSTALL_SUCCESS,
	ZEBRA_DPLANE_INSTALL_FAILURE,
	ZEBRA_DPLANE_DELETE_SUCCESS,
	ZEBRA_DPLANE_DELETE_FAILURE,

};

enum zebra_dplane_result {
	ZEBRA_DPLANE_REQUEST_QUEUED,
	ZEBRA_DPLANE_REQUEST_SUCCESS,
	ZEBRA_DPLANE_REQUEST_FAILURE,
};

enum zebra_dplane_startup_notifications {
	ZEBRA_DPLANE_INTERFACES_READ,
	ZEBRA_DPLANE_TUNNELS_READ,
	ZEBRA_DPLANE_ADDRESSES_READ,
	ZEBRA_DPLANE_NEXTHOPS_READ,
	ZEBRA_DPLANE_FINISHED_READING,
};
/*
 * API between the zebra dataplane system and the main zebra processing
 * context.
 */

/*
 * Operations that the dataplane can process.
 */
enum dplane_op_e {
	DPLANE_OP_NONE = 0,

	/* Route update */
	DPLANE_OP_ROUTE_INSTALL,
	DPLANE_OP_ROUTE_UPDATE,
	DPLANE_OP_ROUTE_DELETE,
	DPLANE_OP_ROUTE_NOTIFY,

	/* Nexthop update */
	DPLANE_OP_NH_INSTALL,
	DPLANE_OP_NH_UPDATE,
	DPLANE_OP_NH_DELETE,

	/* LSP update */
	DPLANE_OP_LSP_INSTALL,
	DPLANE_OP_LSP_UPDATE,
	DPLANE_OP_LSP_DELETE,
	DPLANE_OP_LSP_NOTIFY,

	/* Pseudowire update */
	DPLANE_OP_PW_INSTALL,
	DPLANE_OP_PW_UNINSTALL,

	/* System route notification */
	DPLANE_OP_SYS_ROUTE_ADD,
	DPLANE_OP_SYS_ROUTE_DELETE,

	/* Interface address update */
	DPLANE_OP_ADDR_INSTALL,
	DPLANE_OP_ADDR_UNINSTALL,

	/* MAC address update */
	DPLANE_OP_MAC_INSTALL,
	DPLANE_OP_MAC_DELETE,

	/* EVPN neighbor updates */
	DPLANE_OP_NEIGH_INSTALL,
	DPLANE_OP_NEIGH_UPDATE,
	DPLANE_OP_NEIGH_DELETE,

	/* EVPN VTEP updates */
	DPLANE_OP_VTEP_ADD,
	DPLANE_OP_VTEP_DELETE,

	/* Policy based routing rule update */
	DPLANE_OP_RULE_ADD,
	DPLANE_OP_RULE_DELETE,
	DPLANE_OP_RULE_UPDATE,

	/* Link layer address discovery */
	DPLANE_OP_NEIGH_DISCOVER,

	/* bridge port update */
	DPLANE_OP_BR_PORT_UPDATE,

	/* Policy based routing iptable update */
	DPLANE_OP_IPTABLE_ADD,
	DPLANE_OP_IPTABLE_DELETE,

	/* Policy based routing ipset update */
	DPLANE_OP_IPSET_ADD,
	DPLANE_OP_IPSET_DELETE,
	DPLANE_OP_IPSET_ENTRY_ADD,
	DPLANE_OP_IPSET_ENTRY_DELETE,

	/* LINK LAYER IP address update */
	DPLANE_OP_NEIGH_IP_INSTALL,
	DPLANE_OP_NEIGH_IP_DELETE,

	/* 38 and 39 are retired, do not reuse */

	/* Incoming interface address events */
	DPLANE_OP_INTF_ADDR_ADD = DPLANE_OP_NEIGH_IP_DELETE + 3,
	DPLANE_OP_INTF_ADDR_DEL,

	/* Incoming interface config events */
	DPLANE_OP_INTF_NETCONFIG,
	DPLANE_OP_INTF_SPEED_GET,

	/* Interface update */
	DPLANE_OP_INTF_INSTALL,
	DPLANE_OP_INTF_UPDATE,
	DPLANE_OP_INTF_DELETE,

	/* Traffic control */
	DPLANE_OP_TC_QDISC_INSTALL,
	DPLANE_OP_TC_QDISC_UNINSTALL,
	DPLANE_OP_TC_CLASS_ADD,
	DPLANE_OP_TC_CLASS_DELETE,
	DPLANE_OP_TC_CLASS_UPDATE,
	DPLANE_OP_TC_FILTER_ADD,
	DPLANE_OP_TC_FILTER_DELETE,
	DPLANE_OP_TC_FILTER_UPDATE,

	/* VLAN update */
	DPLANE_OP_VLAN_INSTALL,
	DPLANE_OP_VLAN_DELETE,

	/* Startup Control */
	DPLANE_OP_STARTUP_STAGE,

	/* Source address for SRv6 encapsulation */
	DPLANE_OP_SRV6_ENCAP_SRCADDR_SET,

	/* EVPN FDB/neighbor reads */
	DPLANE_OP_FDB_READ,
	DPLANE_OP_NEIGH_READ,

	/* Traffic control qdisc read */
	DPLANE_OP_TC_QDISC_READ,
	/* the ingress filters of one device (a clsact's or an ingress qdisc's) */
	DPLANE_OP_TC_FILTER_READ,
	DPLANE_OP_TC_QDISC_NOTIFY,
	/* a filter added or deleted in the kernel */
	DPLANE_OP_TC_FILTER_NOTIFY,

	/* Incoming kernel tunnel (VXLAN VNI filter) events */
	DPLANE_OP_TUNNEL_NOTIFY,

	/* the kernel told of a number of EVPN-MH, or it was read at the start */
	DPLANE_OP_NH_FDB_NOTIFY,

	/* the VLANs of up to DPLANE_PORT_VLAN_PORTS bridge ports, each read twice */
	DPLANE_OP_PORT_VLAN_READ,

	/* one request about zebra's own tc filters at the hooks of a device */
	DPLANE_OP_TC_OWN,

	/* the VXLAN device's row of a MAC is to be as wished */
	DPLANE_OP_FDB_DEV_SET,

	/* one look at a device's protodown */
	DPLANE_OP_INTF_PROTODOWN_READ,

	/* the FDB next hop or group at a number is to be as wished */
	DPLANE_OP_NH_FDB_SET,

	/* the bridge's row of a MAC is to be as wished */
	DPLANE_OP_FDB_BR_SET,

	/* the neighbor row of an address on an SVI is to be as wished */
	DPLANE_OP_NEIGH_SET,

	/* a macvlan of zebra's own is made, set up or deleted */
	DPLANE_OP_MACVLAN,
};

/* Operational status of Bridge Ports */
#define ZEBRA_DPLANE_BR_STATE_DISABLED	 0x01
#define ZEBRA_DPLANE_BR_STATE_LISTENING	 0x02
#define ZEBRA_DPLANE_BR_STATE_LEARNING	 0x04
#define ZEBRA_DPLANE_BR_STATE_FORWARDING 0x08
#define ZEBRA_DPLANE_BR_STATE_BLOCKING	 0x10

/*
 * The vxlan/evpn neighbor management code needs some values to use
 * when programming neighbor changes. Offer some platform-neutral values
 * here for use within the dplane apis and plugins.
 */

/* Neighbor cache flags */
#define DPLANE_NTF_EXT_LEARNED    0x01
#define DPLANE_NTF_ROUTER         0x02
#define DPLANE_NTF_USE            0x04

/* Neighbor cache states */
#define DPLANE_NUD_REACHABLE      0x01
#define DPLANE_NUD_STALE          0x02
#define DPLANE_NUD_NOARP          0x04
#define DPLANE_NUD_PROBE          0x08
#define DPLANE_NUD_INCOMPLETE     0x10
#define DPLANE_NUD_PERMANENT      0x20
#define DPLANE_NUD_FAILED         0x40

/* MAC update flags - dplane_mac_info.update_flags */
#define DPLANE_MAC_REMOTE (1 << 0)
/* Address the VXLAN device's own FDB only (NTF_SELF), not the bridge's */
#define DPLANE_MAC_SELF_ONLY (1 << 1)

/* Neigh update flags - dplane_neigh_info.update_flags */
#define DPLANE_NEIGH_REMOTE	  (1 << 0)
#define DPLANE_NEIGH_SET_STATIC   (1 << 2)
#define DPLANE_NEIGH_SET_INACTIVE (1 << 3)
#define DPLANE_NEIGH_NO_EXTENSION (1 << 4)

#define DPLANE_BR_PORT_NON_DF (1 << 0)

/* Definitions for the dplane 'netconf' apis, corresponding to the netlink
 * NETCONF api.
 * Sadly, netlink sends incremental updates, so its messages may contain
 * just a single changed attribute, and not necessarily
 * a complete snapshot of the attributes.
 */
enum dplane_netconf_status_e {
	DPLANE_NETCONF_STATUS_UNKNOWN = 0,
	DPLANE_NETCONF_STATUS_ENABLED,
	DPLANE_NETCONF_STATUS_DISABLED
};

/* Some special ifindex values that may be part of the dplane netconf api. */
#define DPLANE_NETCONF_IFINDEX_ALL     -1
#define DPLANE_NETCONF_IFINDEX_DEFAULT -2

/*
 * Generic TC qdisc notification enum.
 */
enum dplane_tc_qdisc_notify_e {
	DPLANE_TC_QDISC_NOTIFY_NEW,
	DPLANE_TC_QDISC_NOTIFY_DEL,
};

/*
 * Kernel tunnel (VXLAN VNI filter) notification enum.
 */
enum dplane_tunnel_notify_e {
	DPLANE_TUNNEL_NOTIFY_NEW,
	DPLANE_TUNNEL_NOTIFY_DEL,
};

/* Enable system route notifications */
void dplane_enable_sys_route_notifs(void);

/*
 * The dataplane context struct is used to exchange info between the main zebra
 * context and the dataplane module(s). If these are two independent pthreads,
 * they cannot share existing global data structures safely.
 */

/* Define a list type for context blocks. The list is exposed/public,
 * but the internal linkage in the context struct is private, so there
 * are accessor apis that support enqueue and dequeue.
 */

PREDECL_DLIST(dplane_ctx_list);

/* Declare a type for (optional) extended interface info objects. */
PREDECL_DLIST(dplane_intf_extra_list);

/* Allocate a context object */
struct zebra_dplane_ctx *dplane_ctx_alloc(void);

/*
 * Reset an allocated context object for re-use. All internal allocations are
 * freed.
 */
void dplane_ctx_reset(struct zebra_dplane_ctx *ctx);

/*
 * Allow zebra code to walk the queue of pending contexts, evaluate each one
 * using a callback function. The caller can supply an optional void* arg also.
 * If the function returns 'true', the context will be dequeued and freed
 * without being processed.
 */
int dplane_clean_ctx_queue(bool (*context_cb)(struct zebra_dplane_ctx *ctx,
					      void *arg), void *val);

/* Return a dataplane results context block after use; the caller's pointer will
 * be cleared.
 */
void dplane_ctx_fini(struct zebra_dplane_ctx **pctx);

/* Enqueue a context block to caller's tailq. This exists so that the
 * context struct can remain opaque.
 */
void dplane_ctx_enqueue_tail(struct dplane_ctx_list_head *q,
			     const struct zebra_dplane_ctx *ctx);

/* Append a list of context blocks to another list - again, just keeping
 * the context struct opaque.
 */
void dplane_ctx_list_append(struct dplane_ctx_list_head *to_list,
			    struct dplane_ctx_list_head *from_list);

uint32_t dplane_ctx_list_append_count_max(struct dplane_ctx_list_head *to_list,
					  struct dplane_ctx_list_head *from_list, uint32_t limit);

/* Dequeue a context block from the head of caller's tailq */
struct zebra_dplane_ctx *dplane_ctx_dequeue(struct dplane_ctx_list_head *q);
struct zebra_dplane_ctx *dplane_ctx_get_head(struct dplane_ctx_list_head *q);
/* The context after ctx on q, NULL at the end. */
struct zebra_dplane_ctx *dplane_ctx_get_next(struct dplane_ctx_list_head *q,
					     struct zebra_dplane_ctx *ctx);

/* Init a list of contexts */
void dplane_ctx_q_init(struct dplane_ctx_list_head *q);

uint32_t dplane_ctx_queue_count(struct dplane_ctx_list_head *q);

/*
 * Accessors for information from the context object
 */
enum zebra_dplane_result dplane_ctx_get_status(
	const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_status(struct zebra_dplane_ctx *ctx,
			   enum zebra_dplane_result status);

/*
 * errno (positive, 0 == none) associated with the result of the request.
 */
int dplane_ctx_get_errno(const struct zebra_dplane_ctx *ctx);
/* the identity the requester gave the operation, 0 for none */
uint32_t dplane_ctx_get_req_id(const struct zebra_dplane_ctx *ctx);
/* The context carries track from now on, up to its end */
void dplane_ctx_set_track(struct zebra_dplane_ctx *ctx, struct zreq_track *track);
/* Whether somebody asks where the context is */
bool dplane_ctx_is_tracked(const struct zebra_dplane_ctx *ctx);
/* Right in front of each system call that has a message of the context */
void dplane_ctx_to_kernel(const struct zebra_dplane_ctx *ctx);
/* Its requester has taken it back: it ends without the kernel, as one that failed */
bool dplane_ctx_is_withdrawn(const struct zebra_dplane_ctx *ctx);
/* What its requester sees of it. One without a track is always in the queue */
struct zreq_look dplane_ctx_look(const struct zebra_dplane_ctx *ctx);
/* The requester class and id of a tagged request, 0 for every other */
uint8_t dplane_ctx_get_tag_class(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_get_tag_id(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_errno(struct zebra_dplane_ctx *ctx, int err);

const char *dplane_res2str(enum zebra_dplane_result res);

enum dplane_op_e dplane_ctx_get_op(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_op(struct zebra_dplane_ctx *ctx, enum dplane_op_e op);
const char *dplane_op2str(enum dplane_op_e op);

const struct prefix *dplane_ctx_get_dest(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_dest(struct zebra_dplane_ctx *ctx,
			 const struct prefix *dest);
const char *dplane_ctx_get_ifname(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifname(struct zebra_dplane_ctx *ctx, const char *ifname);
ifindex_t dplane_ctx_get_ifindex(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifindex(struct zebra_dplane_ctx *ctx, ifindex_t ifindex);
void dplane_ctx_set_ifp_bond_ifindex(struct zebra_dplane_ctx *ctx,
				     ifindex_t ifindex);
ifindex_t dplane_ctx_get_ifp_bond_ifindex(const struct zebra_dplane_ctx *ctx);
enum zebra_iftype
dplane_ctx_get_ifp_zif_type(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_zif_type(struct zebra_dplane_ctx *ctx,
				 enum zebra_iftype zif_type);
void dplane_ctx_set_ifp_table_id(struct zebra_dplane_ctx *ctx,
				 uint32_t table_id);
uint32_t dplane_ctx_get_ifp_table_id(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_hw_addr(struct zebra_dplane_ctx *ctx,
				int32_t hw_addr_len, uint8_t *hw_addr);
int32_t dplane_ctx_get_ifp_hw_addr_len(const struct zebra_dplane_ctx *ctx);
const uint8_t *dplane_ctx_get_ifp_hw_addr(const struct zebra_dplane_ctx *ctx);
struct zebra_l2info_bridge;
void dplane_ctx_set_ifp_bridge_info(struct zebra_dplane_ctx *ctx,
				    struct zebra_l2info_bridge *binfo);
const struct zebra_l2info_bridge *
dplane_ctx_get_ifp_bridge_info(const struct zebra_dplane_ctx *ctx);
struct zebra_l2info_vlan;
struct zebra_l2info_macvlan;
void dplane_ctx_set_ifp_macvlan_info(struct zebra_dplane_ctx *ctx,
				     const struct zebra_l2info_macvlan *info);
const struct zebra_l2info_macvlan *
dplane_ctx_get_ifp_macvlan_info(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_vlan_info(struct zebra_dplane_ctx *ctx,
				  struct zebra_l2info_vlan *vinfo);
const struct zebra_l2info_vlan *
dplane_ctx_get_ifp_vlan_info(const struct zebra_dplane_ctx *ctx);
struct zebra_l2info_vxlan;
void dplane_ctx_set_ifp_vxlan_info(struct zebra_dplane_ctx *ctx,
				   struct zebra_l2info_vxlan *vxinfo);
const struct zebra_l2info_vxlan *
dplane_ctx_get_ifp_vxlan_info(const struct zebra_dplane_ctx *ctx);
struct zebra_l2info_gre;
void dplane_ctx_set_ifp_gre_info(struct zebra_dplane_ctx *ctx,
				 struct zebra_l2info_gre *greinfo);
const struct zebra_l2info_gre *
dplane_ctx_get_ifp_gre_info(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_zltype(struct zebra_dplane_ctx *ctx,
			       enum zebra_link_type zlt);
enum zebra_link_type dplane_ctx_get_ifp_zltype(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_desc(struct zebra_dplane_ctx *ctx, const char *desc);
char *dplane_ctx_get_ifp_desc(struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_mtu(struct zebra_dplane_ctx *ctx, uint32_t mtu);
uint32_t dplane_ctx_get_ifp_mtu(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_vrf_id(struct zebra_dplane_ctx *ctx, vrf_id_t vrf_id);
vrf_id_t dplane_ctx_get_ifp_vrf_id(const struct zebra_dplane_ctx *ctx);
enum zebra_slave_iftype;
void dplane_ctx_set_ifp_zif_slave_type(struct zebra_dplane_ctx *ctx,
				       enum zebra_slave_iftype zslave_type);
enum zebra_slave_iftype
dplane_ctx_get_ifp_zif_slave_type(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_master_ifindex(struct zebra_dplane_ctx *ctx,
				       ifindex_t master_ifindex);
ifindex_t dplane_ctx_get_ifp_master_ifindex(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_bridge_ifindex(struct zebra_dplane_ctx *ctx,
				       ifindex_t bridge_ifindex);
ifindex_t dplane_ctx_get_ifp_bridge_ifindex(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_bypass(struct zebra_dplane_ctx *ctx, uint8_t bypass);
uint8_t dplane_ctx_get_ifp_bypass(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_flags(struct zebra_dplane_ctx *ctx, uint64_t flags);
uint64_t dplane_ctx_get_ifp_flags(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_change_flags(struct zebra_dplane_ctx *ctx, uint64_t change_flags);
uint64_t dplane_ctx_get_ifp_change_flags(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_protodown(struct zebra_dplane_ctx *ctx, bool protodown);
bool dplane_ctx_get_ifp_protodown(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_startup(struct zebra_dplane_ctx *ctx, bool startup);
bool dplane_ctx_get_startup(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_protodown_set(struct zebra_dplane_ctx *ctx, bool set);
bool dplane_ctx_get_ifp_protodown_set(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_rc_bitfield(struct zebra_dplane_ctx *ctx,
				    uint32_t rc_bitfield);
uint32_t dplane_ctx_get_ifp_rc_bitfield(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_link_ifindex(struct zebra_dplane_ctx *ctx,
				     ifindex_t link_ifindex);
ifindex_t dplane_ctx_get_ifp_link_ifindex(const struct zebra_dplane_ctx *ctx);
/* The link of an interface install is in another namespace */
void dplane_ctx_set_ifp_link_other_ns(struct zebra_dplane_ctx *ctx, bool other_ns);
bool dplane_ctx_get_ifp_link_other_ns(const struct zebra_dplane_ctx *ctx);
/* A VXLAN or GRE kind's own data, which holds its link, was read in full */
void dplane_ctx_set_ifp_typed_link_read(struct zebra_dplane_ctx *ctx, bool read);
bool dplane_ctx_get_ifp_typed_link_read(const struct zebra_dplane_ctx *ctx);
/* What an interface install says of the device's address and its kind's data */
struct zevpn_link_facts;
void dplane_ctx_set_ifp_link_facts(struct zebra_dplane_ctx *ctx,
				   const struct zevpn_link_facts *facts);
const struct zevpn_link_facts *dplane_ctx_get_ifp_link_facts(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_family(struct zebra_dplane_ctx *ctx, uint8_t family);
uint8_t dplane_ctx_get_ifp_family(const struct zebra_dplane_ctx *ctx);
struct zebra_vxlan_vni_array;
void dplane_ctx_set_ifp_vxlan_vni_array(struct zebra_dplane_ctx *ctx,
					struct zebra_vxlan_vni_array *vniarray);
void dplane_ctx_set_ifp_speed_set(struct zebra_dplane_ctx *ctx, bool set);
bool dplane_ctx_get_ifp_speed_set(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_ifp_speed(struct zebra_dplane_ctx *ctx, uint32_t speed);
uint32_t dplane_ctx_get_ifp_speed(const struct zebra_dplane_ctx *ctx);

/*
 * These defines mirror the values for bridge values in linux
 * at this point since we only have a linux implementation
 * we don't need to do any type of translation.  Let's just
 * pass these through and use them
 */
#define DPLANE_BRIDGE_VLAN_INFO_PVID                                           \
	(1 << 1) /* VLAN is PVID, ingress untagged */
#define DPLANE_BRIDGE_VLAN_INFO_RANGE_BEGIN                                    \
	(1 << 3) /* VLAN is start of vlan range */
#define DPLANE_BRIDGE_VLAN_INFO_RANGE_END                                      \
	(1 << 4) /* VLAN is end of vlan range */
const struct zebra_vxlan_vni_array *
dplane_ctx_get_ifp_vxlan_vni_array(const struct zebra_dplane_ctx *ctx);
struct zebra_dplane_bridge_vlan_info {
	uint16_t flags;
	uint16_t vid;
};

struct zebra_dplane_bridge_vlan_info_array {
	int count;
	struct zebra_dplane_bridge_vlan_info array[0];
};
void dplane_ctx_set_ifp_bridge_vlan_info_array(
	struct zebra_dplane_ctx *ctx,
	struct zebra_dplane_bridge_vlan_info_array *bvarray);
const struct zebra_dplane_bridge_vlan_info_array *
dplane_ctx_get_ifp_bridge_vlan_info_array(const struct zebra_dplane_ctx *ctx);

/* Retrieve last/current provider id */
uint32_t dplane_ctx_get_provider(const struct zebra_dplane_ctx *ctx);

/* Providers running before the kernel can control whether a kernel
 * update should be done.
 */
void dplane_ctx_set_skip_kernel(struct zebra_dplane_ctx *ctx);
bool dplane_ctx_is_skip_kernel(const struct zebra_dplane_ctx *ctx);

/* Source prefix is a little special - use convention to return NULL
 * to mean "no src prefix"
 */
const struct prefix *dplane_ctx_get_src(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_src(struct zebra_dplane_ctx *ctx, const struct prefix *src);

bool dplane_ctx_is_update(const struct zebra_dplane_ctx *ctx);
/*
 * The sequence number of the next message ctx sends: its reserved numbers
 * one after the other (two for an update), 0 once they are used up or if
 * none were reserved.
 */
uint32_t dplane_ctx_next_seq(struct zebra_dplane_ctx *ctx);
uint64_t dplane_ctx_get_seq(const struct zebra_dplane_ctx *ctx);
uint64_t dplane_ctx_get_old_seq(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_vrf(struct zebra_dplane_ctx *ctx, vrf_id_t vrf);
vrf_id_t dplane_ctx_get_vrf(const struct zebra_dplane_ctx *ctx);

/* In some paths we have only a namespace id */

bool dplane_ctx_is_from_notif(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_notif_provider(struct zebra_dplane_ctx *ctx,
				   uint32_t id);
uint32_t dplane_ctx_get_notif_provider(const struct zebra_dplane_ctx *ctx);

/* Accessors for route update information */
void dplane_ctx_set_type(struct zebra_dplane_ctx *ctx, int type);
int dplane_ctx_get_type(const struct zebra_dplane_ctx *ctx);
int dplane_ctx_get_old_type(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_afi(struct zebra_dplane_ctx *ctx, afi_t afi);
afi_t dplane_ctx_get_afi(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_safi(struct zebra_dplane_ctx *ctx, safi_t safi);
safi_t dplane_ctx_get_safi(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_table(struct zebra_dplane_ctx *ctx, uint32_t table);
uint32_t dplane_ctx_get_table(const struct zebra_dplane_ctx *ctx);
route_tag_t dplane_ctx_get_tag(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_tag(struct zebra_dplane_ctx *ctx, route_tag_t tag);
route_tag_t dplane_ctx_get_old_tag(const struct zebra_dplane_ctx *ctx);
uint16_t dplane_ctx_get_instance(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_instance(struct zebra_dplane_ctx *ctx, uint16_t instance);
uint16_t dplane_ctx_get_old_instance(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_get_flags(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_flags(struct zebra_dplane_ctx *ctx, uint32_t flags);
bool dplane_ctx_route_get_replace(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_route_set_replace(struct zebra_dplane_ctx *ctx, bool replace);
void dplane_ctx_set_route_notif(struct zebra_dplane_ctx *ctx, bool notif);
bool dplane_ctx_get_route_notif(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_get_metric(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_get_old_metric(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_route_metric(struct zebra_dplane_ctx *ctx, uint32_t metric);
void dplane_ctx_set_route_mtu(struct zebra_dplane_ctx *ctx, uint32_t mtu);
uint32_t dplane_ctx_get_mtu(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_get_nh_mtu(const struct zebra_dplane_ctx *ctx);
uint8_t dplane_ctx_get_distance(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_distance(struct zebra_dplane_ctx *ctx, uint8_t distance);
uint8_t dplane_ctx_get_old_distance(const struct zebra_dplane_ctx *ctx);
/* Route blackhole type */
enum blackhole_type dplane_ctx_get_route_bhtype(
	const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_route_bhtype(struct zebra_dplane_ctx *ctx,
				 enum blackhole_type bhtype);
/* IPv4 'preferred source', at route-level */
const struct ipaddr *dplane_ctx_get_route_prefsrc(
	const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_route_prefsrc(struct zebra_dplane_ctx *ctx,
				  const struct ipaddr *addr);
/* Route 'gateway', at route-level */
const struct ipaddr *dplane_ctx_get_route_gw(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_route_gw(struct zebra_dplane_ctx *ctx, const struct ipaddr *gw);

/* Accessors for traffic control context */
/* the number of the ZAPI session that asked for a tc operation, 0: zebra did */
uint32_t dplane_ctx_tc_get_session(const struct zebra_dplane_ctx *ctx);
/* the filter of a tc filter operation */
void dplane_ctx_tc_filter_get_filter(const struct zebra_dplane_ctx *ctx, struct tc_filter *filter);
int dplane_ctx_tc_qdisc_get_kind(const struct zebra_dplane_ctx *ctx);
const char *
dplane_ctx_tc_qdisc_get_kind_str(const struct zebra_dplane_ctx *ctx);

uint32_t dplane_ctx_tc_class_get_handle(const struct zebra_dplane_ctx *ctx);
int dplane_ctx_tc_class_get_kind(const struct zebra_dplane_ctx *ctx);
const char *
dplane_ctx_tc_class_get_kind_str(const struct zebra_dplane_ctx *ctx);
uint64_t dplane_ctx_tc_class_get_rate(const struct zebra_dplane_ctx *ctx);
uint64_t dplane_ctx_tc_class_get_ceil(const struct zebra_dplane_ctx *ctx);

int dplane_ctx_tc_filter_get_kind(const struct zebra_dplane_ctx *ctx);
const char *
dplane_ctx_tc_filter_get_kind_str(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_tc_filter_get_priority(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_tc_filter_get_handle(const struct zebra_dplane_ctx *ctx);
uint16_t dplane_ctx_tc_filter_get_minor(const struct zebra_dplane_ctx *ctx);
uint16_t dplane_ctx_tc_filter_get_eth_proto(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_tc_filter_get_filter_bm(const struct zebra_dplane_ctx *ctx);
const struct prefix *
dplane_ctx_tc_filter_get_src_ip(const struct zebra_dplane_ctx *ctx);
uint16_t
dplane_ctx_tc_filter_get_src_port_min(const struct zebra_dplane_ctx *ctx);
uint16_t
dplane_ctx_tc_filter_get_src_port_max(const struct zebra_dplane_ctx *ctx);
const struct prefix *
dplane_ctx_tc_filter_get_dst_ip(const struct zebra_dplane_ctx *ctx);
uint16_t
dplane_ctx_tc_filter_get_dst_port_min(const struct zebra_dplane_ctx *ctx);
uint16_t
dplane_ctx_tc_filter_get_dst_port_max(const struct zebra_dplane_ctx *ctx);
uint8_t dplane_ctx_tc_filter_get_ip_proto(const struct zebra_dplane_ctx *ctx);
uint8_t dplane_ctx_tc_filter_get_dsfield(const struct zebra_dplane_ctx *ctx);
uint8_t
dplane_ctx_tc_filter_get_dsfield_mask(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_tc_filter_get_classid(const struct zebra_dplane_ctx *ctx);
enum tc_filter_parent dplane_ctx_tc_filter_get_parent(const struct zebra_dplane_ctx *ctx);
/* the destination MAC key, with TC_FLOWER_DST_MAC in the filter bitmap */
const struct ethaddr *dplane_ctx_tc_filter_get_dst_mac(const struct zebra_dplane_ctx *ctx);
enum tc_flower_action dplane_ctx_tc_filter_get_action(const struct zebra_dplane_ctx *ctx);

int dplane_ctx_tc_qdisc_notify_get_kind(const struct zebra_dplane_ctx *ctx);
ifindex_t dplane_ctx_tc_qdisc_notify_get_ifindex(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_tc_qdisc_notify_get_major_handle(const struct zebra_dplane_ctx *ctx);
/* a hook of it has the filters of a shared block */
bool dplane_ctx_tc_qdisc_notify_has_block(const struct zebra_dplane_ctx *ctx);
enum dplane_tc_qdisc_notify_e
dplane_ctx_tc_qdisc_notify_get_type(const struct zebra_dplane_ctx *ctx);
bool dplane_ctx_tc_filter_notify_is_deleted(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_tc_filter_notify_get_chain(const struct zebra_dplane_ctx *ctx);
/* ifindex, parent, priority, protocol, handle, kind and a flower's dst_mac */
const struct tc_filter *dplane_ctx_tc_filter_notify_get_filter(const struct zebra_dplane_ctx *ctx);
/*
 * For the 'startup' indication on the notification ctx, use the
 * generic dplane_ctx_get_startup() / dplane_ctx_set_startup() pair.
 */

uint8_t dplane_ctx_tunnel_notify_get_family(const struct zebra_dplane_ctx *ctx);
ifindex_t dplane_ctx_tunnel_notify_get_ifindex(const struct zebra_dplane_ctx *ctx);
vni_t dplane_ctx_tunnel_notify_get_vni_start(const struct zebra_dplane_ctx *ctx);
vni_t dplane_ctx_tunnel_notify_get_vni_end(const struct zebra_dplane_ctx *ctx);
const struct in_addr *
dplane_ctx_tunnel_notify_get_mcast_grp(const struct zebra_dplane_ctx *ctx);
const struct in6_addr *
dplane_ctx_tunnel_notify_get_mcast_grp6(const struct zebra_dplane_ctx *ctx);
bool dplane_ctx_tunnel_notify_has_mcast_grp(const struct zebra_dplane_ctx *ctx);
bool dplane_ctx_tunnel_notify_has_mcast_grp6(const struct zebra_dplane_ctx *ctx);
enum dplane_tunnel_notify_e
dplane_ctx_tunnel_notify_get_type(const struct zebra_dplane_ctx *ctx);

void dplane_ctx_set_nexthops(struct zebra_dplane_ctx *ctx, struct nexthop *nh);
void dplane_ctx_set_backup_nhg(struct zebra_dplane_ctx *ctx,
			       const struct nexthop_group *nhg);

void dplane_ctx_set_nhg_id(struct zebra_dplane_ctx *ctx, uint32_t nhgid);
uint32_t dplane_ctx_get_nhg_id(const struct zebra_dplane_ctx *ctx);
const struct nexthop_group *dplane_ctx_get_ng(
	const struct zebra_dplane_ctx *ctx);
const struct nexthop_group *dplane_ctx_get_old_ng(
	const struct zebra_dplane_ctx *ctx);

/* Optional extra info about interfaces in nexthops - a plugin must enable
 * this extra info.
 */
const struct dplane_intf_extra *
dplane_ctx_get_intf_extra(const struct zebra_dplane_ctx *ctx);

const struct dplane_intf_extra *
dplane_ctx_intf_extra_next(const struct zebra_dplane_ctx *ctx,
			   const struct dplane_intf_extra *ptr);

vrf_id_t dplane_intf_extra_get_vrfid(const struct dplane_intf_extra *ptr);
uint32_t dplane_intf_extra_get_ifindex(const struct dplane_intf_extra *ptr);
uint32_t dplane_intf_extra_get_flags(const struct dplane_intf_extra *ptr);
uint32_t dplane_intf_extra_get_status(const struct dplane_intf_extra *ptr);

/* Backup nexthop information (list of nexthops) if present. */
const struct nexthop_group *
dplane_ctx_get_backup_ng(const struct zebra_dplane_ctx *ctx);
const struct nexthop_group *
dplane_ctx_get_old_backup_ng(const struct zebra_dplane_ctx *ctx);

/* Setters/accessors for nexthop information */
void dplane_ctx_set_nhe_id(struct zebra_dplane_ctx *ctx, uint32_t id);
void dplane_ctx_set_nhe_afi(struct zebra_dplane_ctx *ctx, afi_t afi);
void dplane_ctx_set_nhe_vrf_id(struct zebra_dplane_ctx *ctx, vrf_id_t vrf_id);
void dplane_ctx_set_nhe_type(struct zebra_dplane_ctx *ctx, int type);
void dplane_ctx_set_nhe_nh_grp(struct zebra_dplane_ctx *ctx, const struct nh_grp *grp,
			       uint16_t count);
void dplane_ctx_set_nhe_resilience(struct zebra_dplane_ctx *ctx,
				   const struct nhg_resilience *resilience);
void dplane_ctx_set_nhe_nh(struct zebra_dplane_ctx *ctx, const struct nexthop *nh);
void dplane_ctx_set_nhe_labels(struct zebra_dplane_ctx *ctx, const mpls_label_t *labels,
			       uint16_t count);
void dplane_ctx_set_nhe_notif(struct zebra_dplane_ctx *ctx, bool notif);

uint32_t dplane_ctx_get_nhe_id(const struct zebra_dplane_ctx *ctx);
uint64_t dplane_ctx_get_nhe_request(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_get_old_nhe_id(const struct zebra_dplane_ctx *ctx);
afi_t dplane_ctx_get_nhe_afi(const struct zebra_dplane_ctx *ctx);
vrf_id_t dplane_ctx_get_nhe_vrf_id(const struct zebra_dplane_ctx *ctx);
int dplane_ctx_get_nhe_type(const struct zebra_dplane_ctx *ctx);
const struct nexthop_group *
dplane_ctx_get_nhe_ng(const struct zebra_dplane_ctx *ctx);
const struct nh_grp *
dplane_ctx_get_nhe_nh_grp(const struct zebra_dplane_ctx *ctx);
uint16_t dplane_ctx_get_nhe_nh_grp_count(const struct zebra_dplane_ctx *ctx);
bool dplane_ctx_get_nhe_notif(const struct zebra_dplane_ctx *ctx);
const struct nhg_resilience *dplane_ctx_get_nhe_resilience(const struct zebra_dplane_ctx *ctx);
const struct nexthop *dplane_ctx_get_nhe_nh(const struct zebra_dplane_ctx *ctx);
uint16_t dplane_ctx_get_nhe_label_count(const struct zebra_dplane_ctx *ctx);
const mpls_label_t *dplane_ctx_get_nhe_labels(const struct zebra_dplane_ctx *ctx);


/* Accessors for LSP information */

/* Init the internal LSP data struct - necessary before adding to it.
 * If 'lsp' is non-NULL, info will be copied from it to the internal
 * context data area.
 */
int dplane_ctx_lsp_init(struct zebra_dplane_ctx *ctx, enum dplane_op_e op,
			struct zebra_lsp *lsp);

mpls_label_t dplane_ctx_get_in_label(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_in_label(struct zebra_dplane_ctx *ctx,
			     mpls_label_t label);
uint8_t dplane_ctx_get_addr_family(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_addr_family(struct zebra_dplane_ctx *ctx,
				uint8_t family);
uint32_t dplane_ctx_get_lsp_flags(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_lsp_flags(struct zebra_dplane_ctx *ctx,
			      uint32_t flags);
const struct nhlfe_list_head *dplane_ctx_get_nhlfe_list(
	const struct zebra_dplane_ctx *ctx);
const struct nhlfe_list_head *dplane_ctx_get_backup_nhlfe_list(
	const struct zebra_dplane_ctx *ctx);

struct zebra_nhlfe *dplane_ctx_add_nhlfe(struct zebra_dplane_ctx *ctx,
					 enum lsp_types_t lsp_type,
					 enum nexthop_types_t nh_type,
					 const union g_addr *gate,
					 ifindex_t ifindex, uint8_t num_labels,
					 mpls_label_t *out_labels);

struct zebra_nhlfe *dplane_ctx_add_backup_nhlfe(
	struct zebra_dplane_ctx *ctx, enum lsp_types_t lsp_type,
	enum nexthop_types_t nh_type, const union g_addr *gate,
	ifindex_t ifindex, uint8_t num_labels, mpls_label_t *out_labels);

const struct zebra_nhlfe *
dplane_ctx_get_best_nhlfe(const struct zebra_dplane_ctx *ctx);
const struct zebra_nhlfe *
dplane_ctx_set_best_nhlfe(struct zebra_dplane_ctx *ctx,
			  struct zebra_nhlfe *nhlfe);
uint32_t dplane_ctx_get_lsp_num_ecmp(const struct zebra_dplane_ctx *ctx);

/* Accessors for pseudowire information */
mpls_label_t dplane_ctx_get_pw_local_label(const struct zebra_dplane_ctx *ctx);
mpls_label_t dplane_ctx_get_pw_remote_label(const struct zebra_dplane_ctx *ctx);
int dplane_ctx_get_pw_type(const struct zebra_dplane_ctx *ctx);
int dplane_ctx_get_pw_af(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_get_pw_flags(const struct zebra_dplane_ctx *ctx);
int dplane_ctx_get_pw_status(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_pw_status(struct zebra_dplane_ctx *ctx, int status);
const union g_addr *dplane_ctx_get_pw_dest(
	const struct zebra_dplane_ctx *ctx);
const union pw_protocol_fields *dplane_ctx_get_pw_proto(
	const struct zebra_dplane_ctx *ctx);
const struct nexthop_group *dplane_ctx_get_pw_nhg(
	const struct zebra_dplane_ctx *ctx);
const struct nexthop_group *
dplane_ctx_get_pw_primary_nhg(const struct zebra_dplane_ctx *ctx);
const struct nexthop_group *
dplane_ctx_get_pw_backup_nhg(const struct zebra_dplane_ctx *ctx);

/* Accessors for interface information */
uint32_t dplane_ctx_get_intf_metric(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_intf_metric(struct zebra_dplane_ctx *ctx, uint32_t metric);
uint32_t dplane_ctx_get_intf_pd_reason_val(const struct zebra_dplane_ctx *ctx);
/* The bits of the reason that a request is about, 0: FRR's own one, and what they become */
uint32_t dplane_ctx_get_intf_pd_reasons(const struct zebra_dplane_ctx *ctx, uint32_t *value);
void dplane_ctx_set_intf_pd_reason_val(struct zebra_dplane_ctx *ctx, bool val);
bool dplane_ctx_intf_is_protodown(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_get_intf_pd_seq(const struct zebra_dplane_ctx *ctx);
/* The number that dplane_intf_addr_set() or _unset() was given, 0 for any other request */
uint32_t dplane_ctx_get_intf_conf_request(const struct zebra_dplane_ctx *ctx);
/* Is interface addr p2p? */
bool dplane_ctx_intf_is_connected(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_intf_set_connected(struct zebra_dplane_ctx *ctx);
bool dplane_ctx_intf_is_secondary(const struct zebra_dplane_ctx *ctx);
bool dplane_ctx_intf_is_nodad(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_intf_set_nodad(struct zebra_dplane_ctx *ctx);
void dplane_ctx_intf_set_secondary(struct zebra_dplane_ctx *ctx);
bool dplane_ctx_intf_is_noprefixroute(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_intf_set_noprefixroute(struct zebra_dplane_ctx *ctx);
bool dplane_ctx_intf_is_broadcast(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_intf_set_broadcast(struct zebra_dplane_ctx *ctx);
bool dplane_ctx_intf_is_tentative(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_intf_set_tentative(struct zebra_dplane_ctx *ctx);
bool dplane_ctx_intf_is_dadfailed(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_intf_set_dadfailed(struct zebra_dplane_ctx *ctx);
const struct prefix *dplane_ctx_get_intf_addr(
	const struct zebra_dplane_ctx *ctx);
const struct in6_addr *
dplane_ctx_get_srv6_encap_srcaddr(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_intf_addr(struct zebra_dplane_ctx *ctx,
			      const struct prefix *p);
bool dplane_ctx_intf_has_dest(const struct zebra_dplane_ctx *ctx);
const struct prefix *dplane_ctx_get_intf_dest(
	const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_intf_dest(struct zebra_dplane_ctx *ctx,
			      const struct prefix *p);
bool dplane_ctx_intf_has_label(const struct zebra_dplane_ctx *ctx);
const char *dplane_ctx_get_intf_label(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_intf_label(struct zebra_dplane_ctx *ctx, const char *label);
void dplane_ctx_set_intf_txqlen(struct zebra_dplane_ctx *ctx, uint32_t txqlen);
uint32_t dplane_ctx_get_intf_txqlen(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_intf_carrier_changes(struct zebra_dplane_ctx *ctx, uint32_t cchanges);
uint32_t dplane_ctx_get_intf_carrier_changes(const struct zebra_dplane_ctx *ctx);

/*
 * A row of a forwarding database as the kernel tells it, by a message or in a
 * read. The function that reads the answer to a look has read it, so it can be
 * compared like that one. In front of a delete message it is what has gone.
 */
struct dplane_fdb_row {
	enum dplane_fdb_row_of {
		/* neither of the two, or it cannot be read */
		DPLANE_FDB_ROW_OF_NONE = 0,
		/* a VXLAN device's, with a destination */
		DPLANE_FDB_ROW_OF_DEVICE,
		DPLANE_FDB_ROW_OF_BRIDGE,
	} of;
	/* the bridge that the row names as its own, 0: none */
	ifindex_t bridge;
	union {
		struct zfdb_dev_row dev;
		struct zfdb_br_row br;
	};
};

/* Accessors for MAC information */
vlanid_t dplane_ctx_mac_get_vlan(const struct zebra_dplane_ctx *ctx);
bool dplane_ctx_mac_is_sticky(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_mac_get_update_flags(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_mac_get_nhg_id(const struct zebra_dplane_ctx *ctx);
const struct ethaddr *dplane_ctx_mac_get_addr(
	const struct zebra_dplane_ctx *ctx);
vni_t dplane_ctx_mac_get_vni(const struct zebra_dplane_ctx *ctx);
const struct ipaddr *dplane_ctx_mac_get_vtep_ip(const struct zebra_dplane_ctx *ctx);
ifindex_t dplane_ctx_mac_get_br_ifindex(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_mac_get_dst_present(const struct zebra_dplane_ctx *ctx);
bool dplane_ctx_mac_get_local_inactive(const struct zebra_dplane_ctx *ctx);
bool dplane_ctx_mac_get_dp_static(const struct zebra_dplane_ctx *ctx);
/*
 * The kernel tells of the row's activity. And the row came in a read, or stands
 * for one of a read: told in a message meanwhile, but nobody has spoken there.
 */
bool dplane_ctx_mac_get_dp_watched(const struct zebra_dplane_ctx *ctx);
bool dplane_ctx_mac_get_of_read(const struct zebra_dplane_ctx *ctx);
const struct dplane_fdb_row *dplane_ctx_mac_get_row(const struct zebra_dplane_ctx *ctx);
uint16_t dplane_ctx_mac_get_ndm_state(const struct zebra_dplane_ctx *ctx);
uint8_t dplane_ctx_mac_get_ndm_flags(const struct zebra_dplane_ctx *ctx);

void dplane_ctx_mac_set_addr(struct zebra_dplane_ctx *ctx, const struct ethaddr *mac);
void dplane_ctx_mac_set_vid(struct zebra_dplane_ctx *ctx, vlanid_t vid);
void dplane_ctx_mac_set_vni(struct zebra_dplane_ctx *ctx, vni_t vni);
void dplane_ctx_mac_set_nhg_id(struct zebra_dplane_ctx *ctx, uint32_t nhg_id);
void dplane_ctx_mac_set_dst_present(struct zebra_dplane_ctx *ctx, uint32_t dst_present);
void dplane_ctx_mac_set_is_sticky(struct zebra_dplane_ctx *ctx, bool is_sticky);
void dplane_ctx_mac_set_vtep_ip(struct zebra_dplane_ctx *ctx, const struct ipaddr *vtep_ip);
void dplane_ctx_mac_set_local_inactive(struct zebra_dplane_ctx *ctx, bool local_inactive);
void dplane_ctx_mac_set_dp_static(struct zebra_dplane_ctx *ctx, bool dp_static);
void dplane_ctx_mac_set_dp_watched(struct zebra_dplane_ctx *ctx, bool watched);
void dplane_ctx_mac_set_of_read(struct zebra_dplane_ctx *ctx, bool of_read);
void dplane_ctx_mac_set_row(struct zebra_dplane_ctx *ctx, const struct dplane_fdb_row *row);
void dplane_ctx_mac_set_ndm_state(struct zebra_dplane_ctx *ctx, uint16_t ndm_state); //__u16
void dplane_ctx_mac_set_ndm_flags(struct zebra_dplane_ctx *ctx, uint8_t ndm_flags);

/* Accessors for neighbor information */
const struct ipaddr *dplane_ctx_neigh_get_ipaddr(
	const struct zebra_dplane_ctx *ctx);
const struct ethaddr *dplane_ctx_neigh_get_mac(
	const struct zebra_dplane_ctx *ctx);
vni_t dplane_ctx_neigh_get_vni(const struct zebra_dplane_ctx *ctx);
const struct ipaddr *
dplane_ctx_neigh_get_link_ip(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_neigh_get_flags(const struct zebra_dplane_ctx *ctx);
uint16_t dplane_ctx_neigh_get_state(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_neigh_get_update_flags(const struct zebra_dplane_ctx *ctx);
/* The row a message has told of, with whose it is */
const struct zneigh_row *dplane_ctx_neigh_get_row(const struct zebra_dplane_ctx *ctx);
bool dplane_ctx_neigh_get_is_router(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_neigh_set_ipaddr(struct zebra_dplane_ctx *ctx, struct ipaddr *ip);
void dplane_ctx_neigh_set_mac(struct zebra_dplane_ctx *ctx, const struct ethaddr *mac);
int dplane_ctx_neigh_get_l2_len(const struct zebra_dplane_ctx *ctx);
uint16_t dplane_ctx_neigh_get_ndm_state(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_neigh_get_ndm_family(const struct zebra_dplane_ctx *ctx);
union sockunion dplane_ctx_neigh_get_link_layer_ipv4(const struct zebra_dplane_ctx *ctx);

void dplane_ctx_neigh_set_row(struct zebra_dplane_ctx *ctx, const struct zneigh_row *row);
void dplane_ctx_neigh_set_is_router(struct zebra_dplane_ctx *ctx, bool is_router);
void dplane_ctx_neigh_set_l2_len(struct zebra_dplane_ctx *ctx, int l2_len);
void dplane_ctx_neigh_set_ndm_state(struct zebra_dplane_ctx *ctx, uint16_t ndm_state);	 //__u16
void dplane_ctx_neigh_set_ndm_family(struct zebra_dplane_ctx *ctx, uint32_t ndm_family); //__u8
void dplane_ctx_neigh_set_link_layer_ipv4(struct zebra_dplane_ctx *ctx,
					  union sockunion link_layer_ipv4);

/* Accessors for policy based routing rule information */
struct zebra_pbr_rule;
void dplane_ctx_rule_get(const struct zebra_dplane_ctx *ctx,
	struct pbr_rule *pNew, struct pbr_rule *pOld);
void dplane_ctx_set_rule_notif(struct zebra_dplane_ctx *ctx, bool notif);
bool dplane_ctx_get_rule_notif(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_rule_proto(struct zebra_dplane_ctx *ctx, uint8_t proto);
uint8_t dplane_ctx_get_rule_proto(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_rule_from_pbr(struct zebra_dplane_ctx *ctx,
				  const struct zebra_pbr_rule *rule);
uint32_t dplane_ctx_rule_get_session(const struct zebra_dplane_ctx *ctx);
int dplane_ctx_rule_get_unique(const struct zebra_dplane_ctx *ctx);
int dplane_ctx_rule_get_seq(const struct zebra_dplane_ctx *ctx);
const char *dplane_ctx_rule_get_ifname(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_rule_get_priority(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_rule_get_old_priority(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_rule_get_table(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_rule_get_old_table(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_rule_get_filter_bm(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_rule_get_old_filter_bm(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_rule_get_fwmark(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_rule_get_old_fwmark(const struct zebra_dplane_ctx *ctx);
uint8_t dplane_ctx_rule_get_dsfield(const struct zebra_dplane_ctx *ctx);
uint8_t dplane_ctx_rule_get_old_dsfield(const struct zebra_dplane_ctx *ctx);
uint8_t dplane_ctx_rule_get_ipproto(const struct zebra_dplane_ctx *ctx);
uint8_t dplane_ctx_rule_get_old_ipproto(const struct zebra_dplane_ctx *ctx);
uint16_t dplane_ctx_rule_get_src_port(const struct zebra_dplane_ctx *ctx);
uint16_t dplane_ctx_rule_get_old_src_port(const struct zebra_dplane_ctx *ctx);
uint16_t dplane_ctx_rule_get_dst_port(const struct zebra_dplane_ctx *ctx);
uint16_t dplane_ctx_rule_get_old_dst_port(const struct zebra_dplane_ctx *ctx);
const struct prefix *
dplane_ctx_rule_get_src_ip(const struct zebra_dplane_ctx *ctx);
const struct prefix *
dplane_ctx_rule_get_old_src_ip(const struct zebra_dplane_ctx *ctx);
const struct prefix *
dplane_ctx_rule_get_dst_ip(const struct zebra_dplane_ctx *ctx);
const struct prefix *
dplane_ctx_rule_get_old_dst_ip(const struct zebra_dplane_ctx *ctx);
const struct ethaddr *
dplane_ctx_rule_get_smac(const struct zebra_dplane_ctx *ctx);
const struct ethaddr *
dplane_ctx_rule_get_dmac(const struct zebra_dplane_ctx *ctx);
int dplane_ctx_rule_get_out_ifindex(const struct zebra_dplane_ctx *ctx);
intptr_t dplane_ctx_rule_get_dp_flow_ptr(const struct zebra_dplane_ctx *ctx);
intptr_t
dplane_ctx_rule_get_old_dp_flow_ptr(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_rule_set_dp_flow_ptr(struct zebra_dplane_ctx *ctx,
				     intptr_t dp_flow_ptr);
vrf_id_t dplane_ctx_rule_get_vrfid(const struct zebra_dplane_ctx *ctx);

/* Accessors for policy based routing iptable information */
struct zebra_pbr_iptable;
void dplane_ctx_get_pbr_iptable(const struct zebra_dplane_ctx *ctx,
				struct zebra_pbr_iptable *table);
struct zebra_pbr_ipset;
void dplane_ctx_get_pbr_ipset(const struct zebra_dplane_ctx *ctx,
			      struct zebra_pbr_ipset *ipset);
struct zebra_pbr_ipset_entry;
void dplane_ctx_get_pbr_ipset_entry(const struct zebra_dplane_ctx *ctx,
				    struct zebra_pbr_ipset_entry *entry);
/* Accessors for bridge port information */
uint32_t dplane_ctx_get_br_port_flags(const struct zebra_dplane_ctx *ctx);
uint32_t
dplane_ctx_get_br_port_sph_filter_cnt(const struct zebra_dplane_ctx *ctx);
const struct ipaddr *dplane_ctx_get_br_port_sph_filters(const struct zebra_dplane_ctx *ctx);
uint32_t
dplane_ctx_get_br_port_backup_nhg_id(const struct zebra_dplane_ctx *ctx);

/*
 * Accessors for EVPN FDB read context.
 */
ifindex_t dplane_ctx_get_macfdb_read_ifindex(const struct zebra_dplane_ctx *ctx);
ifindex_t dplane_ctx_get_macfdb_read_br_ifindex(const struct zebra_dplane_ctx *ctx);
const struct zebra_vlan_set *dplane_ctx_get_macfdb_read_vlans(const struct zebra_dplane_ctx *ctx);
/* the number a read of a bridge was given, 0: a read of another kind */
uint32_t dplane_ctx_get_macfdb_read_number(const struct zebra_dplane_ctx *ctx);
vlanid_t dplane_ctx_get_macfdb_read_vid(const struct zebra_dplane_ctx *ctx);
vni_t dplane_ctx_get_macfdb_read_vni(const struct zebra_dplane_ctx *ctx);
const struct ethaddr *dplane_ctx_get_macfdb_read_mac(const struct zebra_dplane_ctx *ctx);
bool dplane_ctx_get_macfdb_read_vlan_aware(const struct zebra_dplane_ctx *ctx);
bool dplane_ctx_get_macfdb_read_is_vxlan(const struct zebra_dplane_ctx *ctx);

/*
 * Accessors for EVPN neighbor read context.
 */
ifindex_t dplane_ctx_get_neigh_read_ifindex(const struct zebra_dplane_ctx *ctx);
const struct ipaddr *dplane_ctx_get_neigh_read_ip(const struct zebra_dplane_ctx *ctx);

/* Interface netconf info */
enum dplane_netconf_status_e
dplane_ctx_get_netconf_mpls(const struct zebra_dplane_ctx *ctx);
enum dplane_netconf_status_e
dplane_ctx_get_netconf_mcast(const struct zebra_dplane_ctx *ctx);
enum dplane_netconf_status_e
dplane_ctx_get_netconf_linkdown(const struct zebra_dplane_ctx *ctx);

void dplane_ctx_set_netconf_mpls(struct zebra_dplane_ctx *ctx,
				 enum dplane_netconf_status_e val);
void dplane_ctx_set_netconf_mcast(struct zebra_dplane_ctx *ctx,
				  enum dplane_netconf_status_e val);
void dplane_ctx_set_netconf_linkdown(struct zebra_dplane_ctx *ctx,
				     enum dplane_netconf_status_e val);
/* Whether the kernel told of a reverse path filter: its value is read where it counts */
bool dplane_ctx_get_netconf_rp_filter(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_netconf_rp_filter(struct zebra_dplane_ctx *ctx, bool told);

/* Namespace fd info - esp. for netlink communication */
const struct zebra_dplane_info *dplane_ctx_get_ns(
	const struct zebra_dplane_ctx *ctx);
int dplane_ctx_get_ns_sock(const struct zebra_dplane_ctx *ctx);

/* Indicates zebra shutdown/exit is in progress. Some operations may be
 * simplified or skipped during shutdown processing.
 */
bool dplane_is_in_shutdown(void);

/*
 * Enqueue route change operations for the dataplane.
 */
enum zebra_dplane_result dplane_route_add(struct route_node *rn,
					  struct route_entry *re);

enum zebra_dplane_result dplane_route_update(struct route_node *rn,
					     struct route_entry *re,
					     struct route_entry *old_re);

enum zebra_dplane_result dplane_route_delete(struct route_node *rn,
					     struct route_entry *re);

/* Notify the dplane when system/connected routes change */
enum zebra_dplane_result dplane_sys_route_add(struct route_node *rn,
					      struct route_entry *re);
enum zebra_dplane_result dplane_sys_route_del(struct route_node *rn,
					      struct route_entry *re);

/* Update from an async notification, to bring other fibs up-to-date */
enum zebra_dplane_result dplane_route_notif_update(
	struct route_node *rn,
	struct route_entry *re,
	enum dplane_op_e op,
	struct zebra_dplane_ctx *ctx);

/*
 * Enqueue bridge port changes for the dataplane.
 */
enum zebra_dplane_result dplane_br_port_update(const struct interface *ifp, bool non_df,
					       uint32_t sph_filter_cnt,
					       const struct ipaddr *sph_filters,
					       uint32_t backup_nhg_id);

/* Forward ref of nhg_hash_entry */
struct nhg_hash_entry;
/*
 * Enqueue a nexthop change operation for the dataplane.
 */
enum zebra_dplane_result dplane_nexthop_add(struct nhg_hash_entry *nhe);
enum zebra_dplane_result dplane_nexthop_update(struct nhg_hash_entry *nhe);
enum zebra_dplane_result dplane_nexthop_delete(struct nhg_hash_entry *nhe);

/*
 * Enqueue LSP change operations for the dataplane.
 */
enum zebra_dplane_result dplane_lsp_add(struct zebra_lsp *lsp);
enum zebra_dplane_result dplane_lsp_update(struct zebra_lsp *lsp);
enum zebra_dplane_result dplane_lsp_delete(struct zebra_lsp *lsp);

/* Update or un-install resulting from an async notification */
enum zebra_dplane_result dplane_lsp_notif_update(struct zebra_lsp *lsp,
						 enum dplane_op_e op,
						 struct zebra_dplane_ctx *ctx);

/*
 * Enqueue pseudowire operations for the dataplane.
 */
enum zebra_dplane_result dplane_pw_install(struct zebra_pw *pw);
enum zebra_dplane_result dplane_pw_uninstall(struct zebra_pw *pw);

enum zebra_dplane_result
dplane_intf_mpls_modify_state(const struct interface *ifp, const bool set);
/*
 * Enqueue interface address changes for the dataplane. The result has the number of the
 * request, dplane_ctx_get_intf_conf_request().
 */
enum zebra_dplane_result dplane_intf_addr_set(const struct interface *ifp,
					      const struct connected *ifc, uint32_t request);
enum zebra_dplane_result dplane_intf_addr_unset(const struct interface *ifp,
						const struct connected *ifc, uint32_t request);
/*
 * As the two above, req_id comes back with the result. nodad: an IPv6
 * address goes in without duplicate address detection. track: tells where the
 * request is, NULL if nobody asks.
 */
enum zebra_dplane_result dplane_intf_addr_request(const struct interface *ifp,
						  const struct connected *ifc, bool install,
						  bool nodad, uint32_t req_id,
						  struct zreq_track *track);

/*
 * Enqueue interface link changes for the dataplane.
 */
/*
 * Ask for the interface's protodown flag down and FRR's reason bit
 * frr_reason. seq is the interface's identity of the request, it comes back
 * with the result.
 */
enum zebra_dplane_result dplane_intf_protodown(const struct interface *ifp, bool down,
					       bool frr_reason, uint32_t seq);
/* The same with the bits of the reason, mask is not 0: they become what value has of them */
enum zebra_dplane_result dplane_intf_protodown_bits(const struct interface *ifp, bool down,
						    uint32_t mask, uint32_t value, uint32_t seq);
/*
 * Look at ifp's protodown in the kernel. The look shows what every request
 * made before it did, and nothing of those after it. The answer goes from the
 * kernel provider straight to zebra, DPLANE_OP_INTF_PROTODOWN_READ with
 * number as its dplane_ctx_get_intf_pd_seq(). Each look that was queued gets
 * one, whatever becomes of its request: who waits for it needs no limit. Only
 * the end of zebra drops looks. It is a reading only if
 * dplane_ctx_get_ifp_protodown_set() says so: then it has the flag, the
 * kernel's reasons and the device's flags.
 */
enum zebra_dplane_result dplane_intf_protodown_read(const struct interface *ifp, uint32_t number);
enum zebra_dplane_result dplane_intf_speed_get(const struct interface *ifp);

/*
 * A macvlan that zebra makes for itself. It is made in mode bridge and down: the kernel does
 * not look at a protodown in that request. Set up, the kernel gives it no IPv6 address.
 * The requests go in the order in which they are made, those for the protodown of the
 * device too.
 */
enum dplane_macvlan_act {
	DPLANE_MACVLAN_MAKE,
	DPLANE_MACVLAN_UP,
	DPLANE_MACVLAN_DELETE,
};

struct dplane_macvlan_ask {
	enum dplane_macvlan_act act;
	uint32_t number;     /* of the request, it comes back with the answer */
	ifindex_t ifindex;   /* for the log alone, the kernel is told the name */
	char name[IFNAMSIZ]; /* the whole one. Where another device has it none is made */
	/* what is to be made */
	struct ethaddr mac;
	ifindex_t parent;
	ifindex_t master; /* the device of the VRF, 0: the default one */
};
extern enum zebra_dplane_result dplane_macvlan_ask(const struct dplane_macvlan_ask *ask);
extern const struct dplane_macvlan_ask *dplane_ctx_get_macvlan(const struct zebra_dplane_ctx *ctx);

/*
 * Enqueue tc link changes for the dataplane.
 */

struct zebra_tc_qdisc;
struct zebra_tc_class;
struct zebra_tc_filter;
enum zebra_dplane_result dplane_tc_qdisc_install(struct zebra_tc_qdisc *qdisc);
enum zebra_dplane_result
dplane_tc_qdisc_uninstall(struct zebra_tc_qdisc *qdisc);
enum zebra_dplane_result dplane_tc_class_add(struct zebra_tc_class *class);
enum zebra_dplane_result dplane_tc_class_delete(struct zebra_tc_class *class);
enum zebra_dplane_result dplane_tc_class_update(struct zebra_tc_class *class);
enum zebra_dplane_result dplane_tc_filter_add(struct zebra_tc_filter *filter);
enum zebra_dplane_result
dplane_tc_filter_delete(struct zebra_tc_filter *filter);
enum zebra_dplane_result
dplane_tc_filter_update(struct zebra_tc_filter *filter);

/*
 * Enqueue a kernel TC qdisc notification from the dplane thread to
 * the zebra master thread for policy processing. The kernel-specific
 * message type is translated into a generic dplane_tc_qdisc_notify_e
 * by the dplane decoder before this is called.
 */
enum zebra_dplane_result dplane_tc_qdisc_notify_enqueue(enum dplane_tc_qdisc_notify_e notify_type,
							bool startup, int kind, ifindex_t ifindex,
							uint32_t major_handle, bool has_block);

/*
 * Enqueue a kernel TC filter notification, decoded by the dplane, to the
 * zebra master thread. A deleted filter of handle 0 stands for every
 * filter of its preference and protocol.
 */
enum zebra_dplane_result dplane_tc_filter_notify_enqueue(bool deleted, bool startup, uint32_t chain,
							 const struct tc_filter *filter);

/*
 * Enqueue a kernel tunnel (VXLAN VNI filter) notification from the dplane
 * thread to the zebra master thread. The kernel-specific RTM_*TUNNEL
 * message type is translated into a generic dplane_tunnel_notify_e
 * by the dplane decoder before this is called.
 */
enum zebra_dplane_result
dplane_tunnel_notify_enqueue(enum dplane_tunnel_notify_e notify_type, bool startup, uint8_t family,
			     ifindex_t ifindex, vni_t vni_start, vni_t vni_end,
			     const struct in_addr *mcast_grp, const struct in6_addr *mcast_grp6);

/* News for a remote FIB alone: a device's row that has none in the bridge goes */
enum zebra_dplane_result dplane_rem_mac_net_del(const struct interface *ifp,
						const struct interface *bridge_ifp,
						const struct ethaddr *mac, vni_t vni,
						const struct ipaddr *vtep_ip);

/*
 * Publish a tagged request (zebra_evpn_adapter.c alone does): built by one of
 * the functions below, NULL when refused, put on the update list by this one,
 * which takes the context.
 */
void dplane_tagged_enqueue(struct zebra_dplane_ctx **pctx);

/* What is asked about the hooks of a device. */
enum dplane_tc_own_ask {
	/* all filters there (struct zebra_tc_look) */
	DPLANE_TC_OWN_LOOK,
	/* a filter in, where its key is free */
	DPLANE_TC_OWN_PUT,
	/* the filter at a key out, if it is of the kind */
	DPLANE_TC_OWN_DELETE,
	/* a clsact, where there is neither one nor a plain ingress qdisc */
	DPLANE_TC_OWN_CLSACT,
	/* accepts of single VLANs out and in, at most DPLANE_TC_OWN_ACCEPTS */
	DPLANE_TC_OWN_VLANS,
};

/* Nobody reads the kernel's events while a request is worked on: some 13 ms with these. */
#define DPLANE_TC_OWN_ACCEPTS 2000

/*
 * The request and its answer. error: 0 or an errno. It is ENODATA from the
 * start and stays so when the kernel was not asked, because a provider before
 * it kept the context: the status of such a context can be success.
 *
 * What a write answers does not tell what is in the kernel: only a look does,
 * and one that is asked for behind the answer of a write shows that write.
 */
struct dplane_tc_own {
	enum dplane_tc_own_ask ask;
	ifindex_t ifindex;
	/* put, delete */
	struct zebra_tc_own filter;
	/* the accepts, by enum zebra_tc_vlan_place. Else NULL */
	struct zebra_tc_vlans_write *vlans;

	int error;
	/* a look: whole if error is 0 */
	struct zebra_tc_look look;
	/* the accepts: error is the errno of the first that was not taken */
	struct zebra_tc_vlans_result result;
};

/*
 * A tagged request about zebra's own tc filters, built for
 * dplane_tagged_enqueue(): NULL for class 0. filter is NULL but for a put and
 * a delete. The answer is the context itself, DPLANE_OP_TC_OWN, which goes from
 * the kernel provider straight to zebra. The requests reach the kernel in their
 * order, but a look does not wait for the other tc operations before it.
 */
struct zebra_dplane_ctx *dplane_tagged_tc_ctx(enum dplane_tc_own_ask ask, ifindex_t ifindex,
					      const struct zebra_tc_own *filter, uint8_t tag_class,
					      uint32_t tag_id);
/* The same for the accepts of a port, by enum zebra_tc_vlan_place. */
struct zebra_dplane_ctx *dplane_tagged_tc_vlans_ctx(ifindex_t ifindex,
						    const struct zebra_tc_vlans_write vlans[],
						    uint8_t tag_class, uint32_t tag_id);
/* Request and answer of the context, which go with it. */
struct dplane_tc_own *dplane_ctx_get_tc_own(struct zebra_dplane_ctx *ctx);

/*
 * The VXLAN device's row of a MAC and what it is to be. The kernel provider
 * looks and writes until it is so, zfdb_dev_next() says how. What was queued
 * before is in the kernel first, and what is queued behind comes after it.
 * Only neighbors are passed by the operations that go with one in front of
 * them, see kernel_dplane_process_func().
 */
struct dplane_fdb_dev {
	struct zfdb_key key;
	struct zfdb_dev_wish wish;
	/* the last operation on the key ended with zebra's row there */
	bool ours;
	/* not known from the start: it stays so if nobody asked the kernel */
	struct zfdb_dev_result result;
};

/*
 * A tagged request for it, built for dplane_tagged_enqueue(): NULL for class
 * 0. The answer is the context itself. A refused one and one whose end is not
 * known are failed contexts, they do not pass the providers behind the kernel.
 */
struct zebra_dplane_ctx *dplane_tagged_fdb_dev_ctx(const struct zfdb_key *key,
						   const struct zfdb_dev_wish *wish, bool ours,
						   uint8_t tag_class, uint32_t tag_id);
struct dplane_fdb_dev *dplane_ctx_get_fdb_dev(struct zebra_dplane_ctx *ctx);

/*
 * The bridge's row of a MAC, in the same way: zfdb_br_next() says how. With it
 * go the words for a provider that keeps a remote FIB. They do not depend on
 * what the kernel says.
 */
struct dplane_fdb_br {
	struct zfdb_key key;
	/*
	 * Not known from the start: its result stays so if nobody asked the
	 * kernel. The row to unlearn may be there then.
	 */
	struct zfdb_br_operation op;
	struct zfdb_br_say say[ZFDB_BR_SAY_MAX];
	unsigned int n_say;
};

/*
 * A tagged request for it, as the one above. Its context never fails in the
 * kernel, so the providers behind have each word in its order: whether the
 * kernel took the row says the result of its operation.
 */
struct zebra_dplane_ctx *dplane_tagged_fdb_br_ctx(const struct zfdb_key *key,
						  const struct zfdb_br_operation *op,
						  const struct zfdb_br_say *say, unsigned int n_say,
						  uint8_t tag_class, uint32_t tag_id);
/*
 * The same for a remote FIB that connects now and knows nothing of the key:
 * an empty or new context with the words for what was told of it last. It is
 * for that FIB's provider alone and is not enqueued.
 */
void dplane_fdb_br_told_init(struct zebra_dplane_ctx *ctx, const struct zfdb_key *key,
			     const struct zfdb_br_told *told);
struct dplane_fdb_br *dplane_ctx_get_fdb_br(struct zebra_dplane_ctx *ctx);

/*
 * The neighbor row of an address on an SVI and what it is to be, in the same
 * way: zneigh_next() says how. It is on no row of a MAC and names none, so it
 * and the operations on those pass each other. No provider but the kernel's
 * does anything with it.
 */
struct dplane_neigh_set {
	struct zfdb_key key;
	struct zneigh_wish wish;
	/* not known from the start: it stays so if nobody asked the kernel */
	struct zfdb_dev_result result;
};

/* A tagged request for it, as dplane_tagged_fdb_dev_ctx() */
struct zebra_dplane_ctx *dplane_tagged_neigh_set_ctx(const struct zfdb_key *key,
						     const struct zneigh_wish *wish,
						     uint8_t tag_class, uint32_t tag_id);
struct dplane_neigh_set *dplane_ctx_get_neigh_set(struct zebra_dplane_ctx *ctx);

/*
 * A tagged request for the flood entry of a VTEP on a VXLAN device. It is one
 * message in the batch with those around it, and the kernel takes these in the
 * order in which they were queued. The answer is in dplane_ctx_get_status() and
 * dplane_ctx_get_errno().
 */
struct zebra_dplane_ctx *dplane_tagged_vtep_ctx(bool add, const struct interface *ifp, vni_t vni,
						const struct ipaddr *vtep, uint8_t tag_class,
						uint32_t tag_id);

/*
 * The FDB next hop or group at a number of zebra and what it is to be, in the
 * same way: znh_next() says how. What is wished goes in front of the rows that
 * are queued with it, an end behind them. One that may delete waits for a read
 * of the whole FDB, any other passes it, see znh_may_delete(). No provider but
 * the kernel's does anything with it.
 */
struct dplane_nh_fdb_set {
	uint32_t number;
	/* not known from the start: its result stays so if nobody asked the kernel */
	struct znh_operation op;
};

/* A tagged request for it, as dplane_tagged_fdb_dev_ctx() */
struct zebra_dplane_ctx *dplane_tagged_nh_fdb_set_ctx(uint32_t number,
						      const struct znh_operation *op,
						      uint8_t tag_class, uint32_t tag_id);
struct dplane_nh_fdb_set *dplane_ctx_get_nh_fdb_set(struct zebra_dplane_ctx *ctx);

/* What the kernel says of a number that is zebra's for them, whoever has it */
struct dplane_nh_fdb_told {
	uint32_t number;
	/* the read at the start has found it, else it is a message */
	bool read;
	/* it is there, with zebra's protocol */
	bool of_zebra;
	bool deleted;
	struct znh_found found;
};

/* A context with it for zebra: DPLANE_OP_NH_FDB_NOTIFY */
struct zebra_dplane_ctx *dplane_nh_fdb_told_ctx(const struct dplane_nh_fdb_told *told);
const struct dplane_nh_fdb_told *dplane_ctx_get_nh_fdb_told(const struct zebra_dplane_ctx *ctx);

/*
 * Enqueue evpn neighbor updates for the dataplane.
 */
enum zebra_dplane_result dplane_local_neigh_add(const struct interface *ifp,
					  const struct ipaddr *ip,
					  const struct ethaddr *mac,
					  bool set_router, bool set_static,
					  bool set_inactive);
enum zebra_dplane_result dplane_rem_neigh_delete(const struct interface *ifp,
					     const struct ipaddr *ip);

/*
 * Enqueue a neighbour discovery request for the dataplane.
 */
enum zebra_dplane_result dplane_neigh_discover(const struct interface *ifp,
					       const struct ipaddr *ip);

/*
 * Enqueue an SRv6 encap source address set
 */
enum zebra_dplane_result dplane_srv6_encap_srcaddr_set(const struct in6_addr *addr);

/*
 * Enqueue EVPN FDB read requests for the dataplane.
 */
/*
 * A full read of the FDB or the neighbors. evpn_replay is the number of the
 * full read of the EVPN replay to BGP the read is part of (0: none), which
 * its context carries back, see dplane_ctx_get_evpn_replay_read().
 */
enum zebra_dplane_result dplane_fdb_read(struct zebra_ns *zns, uint32_t evpn_replay);
enum zebra_dplane_result dplane_neigh_read(struct zebra_ns *zns, uint32_t evpn_replay);
/* A read of a whole table: it is done in turns */
bool dplane_ctx_reads_table(const struct zebra_dplane_ctx *ctx);
uint32_t dplane_ctx_get_evpn_replay_read(const struct zebra_dplane_ctx *ctx);
bool dplane_ctx_is_evpn_replay_read(const struct zebra_dplane_ctx *ctx);
/*
 * An errno (positive) of a read from the kernel that can pass: the kernel
 * could not answer now (no buffer, no memory, another dump on the socket)
 * or the answer was lost or cut. Asking again can help. Any other errno
 * is the kernel's answer: an entry or a device that is not there, a
 * request it does not know.
 */
bool dplane_read_errno_can_pass(int err);
/*
 * A read context came back from the kernel (dplane pthread). Returns true
 * if it is taken to be asked again: the read failed for an errno that can
 * pass and nobody else asks again for it (the startup read stops zebra,
 * the EVPN replay asks itself). zebra then never sees the failed context,
 * it gets the read's entries and its context once the kernel answered:
 * a VNI that came up on a bridge with hosts gets to know them.
 */
bool dplane_ctx_read_again(struct zebra_dplane_ctx *ctx);
/*
 * The full neighbor read of zebra's startup, dplane_neigh_read() without
 * evpn_replay: zebra does not start without it (netlink_startup_stop()).
 */
bool dplane_ctx_is_startup_read(const struct zebra_dplane_ctx *ctx);
/*
 * The kernel gives the table of the whole bridge, whatever is wanted of it:
 * one read for all VLANs, not one for each (zebra_evpn_fdb_read.h). Rows of
 * another VLAN than these are passed over; with 0 in vlans, and on a bridge
 * that is not VLAN-aware, none is. number, not 0, comes back with its end.
 */
enum zebra_dplane_result dplane_fdb_read_for_bridge(struct zebra_ns *zns,
						    const struct interface *br_ifp,
						    const struct zebra_vlan_set *vlans,
						    uint32_t number);
enum zebra_dplane_result dplane_fdb_read_mcast_for_vni(struct zebra_ns *zns,
						       const struct interface *ifp, vni_t vni);
enum zebra_dplane_result dplane_fdb_read_specific_mac(struct zebra_ns *zns,
						      const struct interface *br_ifp,
						      const struct ethaddr *mac, vlanid_t vid);

/*
 * Enqueue EVPN neighbor read requests for the dataplane.
 */
enum zebra_dplane_result dplane_neigh_read_for_vlan(struct zebra_ns *zns,
						    const struct interface *vlan_ifp);
enum zebra_dplane_result dplane_neigh_read_specific_ip(struct zebra_ns *zns,
						       const struct ipaddr *ip,
						       const struct interface *vlan_ifp);

/*
 * Enqueue a traffic control qdisc read request for the dataplane. startup:
 * the read zebra starts with, whose end ends zebra's startup reads.
 */
enum zebra_dplane_result dplane_tc_qdisc_read(struct zebra_ns *zns, bool startup);
/*
 * Read the ingress filters of a device: each comes as a
 * DPLANE_OP_TC_FILTER_NOTIFY with startup set, then the read itself as
 * DPLANE_OP_TC_FILTER_READ with its status.
 */
enum zebra_dplane_result dplane_tc_filter_read(ifindex_t ifindex);

/* The most ports of one dplane_port_vlan_read(), and how often each is read. */
#define DPLANE_PORT_VLAN_PORTS 32
#define DPLANE_PORT_VLAN_READS 2

/* A bridge port to read, with its asker's numbers of what the index is now. */
struct dplane_port_vlan_ask {
	ifindex_t ifindex;
	int64_t incarnation;
	int64_t attachment;
};

/* One read of a port's VLANs, one request to the kernel. */
struct dplane_port_vlan_dump {
	bool asked;
	/* asked: 0 if the read has its end mark and no error, else a negative errno */
	int err;
	/*
	 * asked: the kernel's whole answer came, or an error it reported. An err
	 * is the kernel's then. Else the read broke off or a part of it was cut,
	 * and its err is the socket's, -EIO or -EMSGSIZE.
	 */
	bool answered;
	/*
	 * The kernel's netlink messages, one after the other, each padded to
	 * NLMSG_ALIGN(). None from a read with an error. Nobody looked at them.
	 */
	char *msgs;
	size_t len;
	size_t size;
};

/*
 * The answer about a port. reads[0] not asked: the port was not reached.
 * The second read is the request right behind the first, and is asked only
 * if the first has no error.
 */
struct dplane_port_vlan {
	struct dplane_port_vlan_ask ask;
	/* reached: when the first read began, monotime() */
	struct timeval began;
	struct dplane_port_vlan_dump reads[DPLANE_PORT_VLAN_READS];
};

/*
 * Read the VLANs of 1 to DPLANE_PORT_VLAN_PORTS bridge ports, in this
 * order. The first port is always read, no other is started once the
 * reading took 3 ms. A read that fails is not repeated. The answer is the
 * context itself, DPLANE_OP_PORT_VLAN_READ, which goes from the kernel
 * provider straight to zebra. One that a provider before the kernel kept
 * from it or failed comes back too, on the way of any other context, with
 * no port reached. Its status says nothing: each read has its own error.
 */
enum zebra_dplane_result dplane_port_vlan_read(const struct dplane_port_vlan_ask *asks,
					       unsigned int count);
/* The ports of the context, count of them. Their messages go with it. */
struct dplane_port_vlan *dplane_ctx_get_port_vlans(struct zebra_dplane_ctx *ctx,
						   unsigned int *count);
/* How long the reads took, without the time the context waited in a queue. */
int64_t dplane_ctx_get_port_vlan_read_usec(const struct zebra_dplane_ctx *ctx);
void dplane_ctx_set_port_vlan_read_usec(struct zebra_dplane_ctx *ctx, int64_t usec);
struct nlmsghdr;
/* Copy a message of the kernel into a read. */
void dplane_port_vlan_dump_add(struct dplane_port_vlan_dump *dump, const struct nlmsghdr *h);

/* Forward ref of zebra_pbr_rule */
struct zebra_pbr_rule;

/*
 * Enqueue policy based routing rule for the dataplane.
 * It is possible that the user-defined sequence number and the one in the
 * forwarding plane may not coincide, hence the API requires a separate
 * rule priority - maps to preference/FRA_PRIORITY on Linux.
 */
enum zebra_dplane_result dplane_pbr_rule_add(struct zebra_pbr_rule *rule);
enum zebra_dplane_result dplane_pbr_rule_delete(struct zebra_pbr_rule *rule);
enum zebra_dplane_result
dplane_pbr_rule_update(struct zebra_pbr_rule *old_rule,
		       struct zebra_pbr_rule *new_rule);
/* iptable */
enum zebra_dplane_result
dplane_pbr_iptable_add(struct zebra_pbr_iptable *iptable);
enum zebra_dplane_result
dplane_pbr_iptable_delete(struct zebra_pbr_iptable *iptable);

/* ipset */
struct zebra_pbr_ipset;
enum zebra_dplane_result dplane_pbr_ipset_add(struct zebra_pbr_ipset *ipset);
enum zebra_dplane_result dplane_pbr_ipset_delete(struct zebra_pbr_ipset *ipset);

/* ipset entry */
struct zebra_pbr_ipset_entry;
enum zebra_dplane_result
dplane_pbr_ipset_entry_add(struct zebra_pbr_ipset_entry *ipset);
enum zebra_dplane_result
dplane_pbr_ipset_entry_delete(struct zebra_pbr_ipset_entry *ipset);

/* Encode route information into data plane context. */
int dplane_ctx_route_init(struct zebra_dplane_ctx *ctx, enum dplane_op_e op,
			  struct route_node *rn, struct route_entry *re);

int dplane_ctx_route_init_basic(struct zebra_dplane_ctx *ctx,
				enum dplane_op_e op, struct route_entry *re,
				const struct prefix *p,
				const struct prefix_ipv6 *src_p, afi_t afi,
				safi_t safi);

/* Encode next hop information into data plane context. */
int dplane_ctx_nexthop_init(struct zebra_dplane_ctx *ctx, enum dplane_op_e op,
			    struct nhg_hash_entry *nhe);

/* Encode interface information into data plane context. */
int dplane_ctx_intf_init(struct zebra_dplane_ctx *ctx, enum dplane_op_e op,
			 const struct interface *ifp);

/* Encode traffic control information into data plane context. */
int dplane_ctx_tc_init(struct zebra_dplane_ctx *ctx, enum dplane_op_e op);

/* Retrieve the limit on the number of pending, unprocessed updates. */
uint32_t dplane_get_in_queue_limit(void);

/* Configure limit on the number of pending, queued updates. If 'unset', reset
 * to default value.
 */
void dplane_set_in_queue_limit(uint32_t limit, bool set);

/* Retrieve the current queue depth of incoming, unprocessed updates */
uint32_t dplane_get_in_queue_len(void);

void dplane_ctx_set_vlan_ifindex(struct zebra_dplane_ctx *ctx,
				 ifindex_t ifindex);
ifindex_t dplane_ctx_get_vlan_ifindex(struct zebra_dplane_ctx *ctx);
struct zebra_vxlan_vlan_array;

/*
 * In netlink_vlan_change(), the memory allocated for vlan_array is freed
 * in two cases
 *  1) Inline free in netlink_vlan_change() when there are no new
 *     vlans to process i.e. nothing is enqueued to main thread.
 *  2) Dplane-ctx takes over the vlan memory which gets freed in
 *     rib_process_dplane_results() after handling the vlan install
 *
 * Note: MTYPE of interest for this purpose is MTYPE_VLAN_CHANGE_ARR
 */
void dplane_ctx_set_vxlan_vlan_array(struct zebra_dplane_ctx *ctx,
				     struct zebra_vxlan_vlan_array *vlan_array);
const struct zebra_vxlan_vlan_array *
dplane_ctx_get_vxlan_vlan_array(struct zebra_dplane_ctx *ctx);

/*
 * Vty/cli apis
 */
int dplane_show_helper(struct vty *vty, bool detailed);
int dplane_show_provs_helper(struct vty *vty, bool detailed);

/*
 * Dataplane providers: modules that process or consume dataplane events.
 */

struct zebra_dplane_provider;

/* Support string name for a dataplane provider */
#define DPLANE_PROVIDER_NAMELEN 64

/* Priority or ordering values for providers. The idea is that there may be
 * some pre-processing, followed by an external or remote dataplane,
 * followed by the kernel, followed by some post-processing step (such as
 * the fpm output stream.)
 */
enum dplane_provider_prio {
	DPLANE_PRIO_NONE = 0,
	DPLANE_PRIO_PREPROCESS,
	DPLANE_PRIO_PRE_KERNEL,
	DPLANE_PRIO_KERNEL,
	DPLANE_PRIO_POSTPROCESS,
	DPLANE_PRIO_LAST
};

/* Flags values used during provider registration. */
#define DPLANE_PROV_FLAGS_DEFAULT  0x0

/* Provider will be spawning its own worker thread */
#define DPLANE_PROV_FLAG_THREADED  0x1

/* Provider registration: ordering or priority value, callbacks, and optional
 * opaque data value. If 'prov_p', return the newly-allocated provider object
 * on success.
 */

/* Providers offer an entry-point for incoming work, called in the context of
 * the dataplane pthread. The dataplane pthread enqueues any new work to the
 * provider's 'inbound' queue, then calls the callback. The dataplane
 * then checks the provider's outbound queue for completed work.
 */

/*
 * Providers can offer a 'start' callback; if present, the dataplane will
 * call it when it is starting - when its pthread and event-scheduling
 * thread_master are available.
 */

/* Providers can offer an entry-point for shutdown and cleanup. This is called
 * with 'early' during shutdown, to indicate that the dataplane subsystem
 * is allowing work to move through the providers and finish.
 * When called without 'early', the provider should release
 * all resources (if it has any allocated).
 */
int dplane_provider_register(const char *name,
			     enum dplane_provider_prio prio,
			     int flags,
			     int (*start_fp)(struct zebra_dplane_provider *),
			     int (*fp)(struct zebra_dplane_provider *),
			     int (*fini_fp)(struct zebra_dplane_provider *,
					    bool early),
			     void *data,
			     struct zebra_dplane_provider **prov_p);

/* Accessors for provider attributes */
const char *dplane_provider_get_name(const struct zebra_dplane_provider *prov);
uint32_t dplane_provider_get_id(const struct zebra_dplane_provider *prov);
void *dplane_provider_get_data(const struct zebra_dplane_provider *prov);

/*
 * Lock/unlock a provider's mutex
 */
void dplane_provider_lock(struct zebra_dplane_provider *prov);
void dplane_provider_unlock(struct zebra_dplane_provider *prov);

/* Obtain thread_master for dataplane thread */
struct event_loop *dplane_get_thread_master(void);

/* Providers should (generally) limit number of updates per work cycle */
int dplane_provider_get_work_limit(const struct zebra_dplane_provider *prov);

/* Provider api to signal that work/events are available
 * for the dataplane pthread.
 */
int dplane_provider_work_ready(void);

/* Dequeue, maintain associated counter and locking */
struct zebra_dplane_ctx *dplane_provider_dequeue_in_ctx(
	struct zebra_dplane_provider *prov);

/* Dequeue work to a list, maintain counter and locking, return count */
int dplane_provider_dequeue_in_list(struct zebra_dplane_provider *prov,
				    struct dplane_ctx_list_head *listp);

/* Current completed work queue length */
uint32_t dplane_provider_out_ctx_queue_len(struct zebra_dplane_provider *prov);

/* Enqueue completed work, maintain associated counter and locking */
void dplane_provider_enqueue_out_ctx(struct zebra_dplane_provider *prov,
				     struct zebra_dplane_ctx *ctx);

/* Enqueue a context directly to zebra main. */
void dplane_provider_enqueue_to_zebra(struct zebra_dplane_ctx *ctx);
/* zebra has done a part of the results it had: a read's rows may go on. Any pthread */
void dplane_results_taken(void);

/* Enqueue a context list to zebra main. */
void dplane_provider_enqueue_ctx_list_to_zebra(struct dplane_ctx_list_head *batch_list);

/* Enable collection of extra info about interfaces in route updates;
 * this allows a provider/plugin to see some extra info in route update
 * context objects.
 */
void dplane_enable_intf_extra_info(void);

/*
 * Initialize the dataplane modules at zebra startup. This is currently called
 * by the rib module. Zebra registers a results callback with the dataplane.
 * The callback is called in the dataplane pthread context,
 * so the expectation is that the contexts are queued for the zebra
 * main pthread.
 */
void zebra_dplane_init(int (*)(struct dplane_ctx_list_head *));

/*
 * Start the dataplane pthread. This step needs to be run later than the
 * 'init' step, in case zebra has fork-ed.
 */
void zebra_dplane_start(void);

/* Finalize/cleanup apis, one called early as shutdown is starting,
 * one called late at the end of zebra shutdown, and then one called
 * from the zebra main pthread to stop the dplane pthread and
 * free all resources.
 *
 * Zebra expects to try to clean up all vrfs and all routes during
 * shutdown, so the dplane must be available until very late.
 */
void zebra_dplane_pre_finish(void);
void zebra_dplane_finish(void);
void zebra_dplane_shutdown(void);

#ifdef DEV_BUILD
/* Test hooks: hold or release sending new contexts in dplane_thread_loop. */
void zebra_dplane_install_plug(void);
void zebra_dplane_install_unplug(void);
#endif

void zebra_dplane_startup_stage(enum zebra_dplane_startup_notifications spot);

enum zebra_dplane_startup_notifications
dplane_ctx_get_startup_spot(struct zebra_dplane_ctx *ctx);

#ifdef __cplusplus
}
#endif

#endif	/* _ZEBRA_DPLANE_H */
