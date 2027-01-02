// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN MAC Data structures and definitions
 * These are "internal" to this function.
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 * Copyright (C) 2020 Volta Networks.
 */

#ifndef _ZEBRA_EVPN_MAC_H
#define _ZEBRA_EVPN_MAC_H

#include <stdint.h>

#include "lib/typesafe.h"
#include "lib/linklist.h"
#include "lib/hash.h"
#include "lib/vlan.h"	/* vlanid_t */
#include "lib/vxlan.h"	/* vni_t */
#include "lib/prefix.h" /* esi_t, ethaddr */
#include "lib/if.h"

#include "zebra/zebra_evpn_fdb.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct json_object json_object;
struct l2vni_walk_ctx;

/*
 * Who has an EVPN next hop of a tenant: the route to p in a table of the RIB,
 * which may be of another VRF, or bgpd itself for its segments (p is of
 * AF_EVPN then, vrf_id VRF_UNKNOWN).
 */
struct evpn_nh_holder {
	struct prefix p;
	vrf_id_t vrf_id;
	uint32_t table_id;
};

struct host_rb_entry {
	RB_ENTRY(host_rb_entry) hl_entry;

	struct evpn_nh_holder holder;

	/* the session that said it last (rib_session_is_stale()) */
	uint32_t session;
};

/*
 * MAC hash table.
 *
 * This table contains the MAC addresses pertaining to this VNI.
 * This includes local MACs learnt on an attached VLAN that maps
 * to this VNI as well as remote MACs learnt and installed by BGP.
 * Local MACs will be known either on a VLAN sub-interface or
 * on (port, VLAN); however, it is sufficient for zebra to maintain
 * against the VNI i.e., it does not need to retain the local "port"
 * information. The correct VNI will be obtained as zebra maintains
 * the mapping (of VLAN to VNI).
 */
struct zebra_mac {
	/* MAC address. */
	struct ethaddr macaddr;

	/* When modifying flags please fixup zebra_evpn_zebra_mac_flag_dump */
	uint32_t flags;
#define ZEBRA_MAC_LOCAL 0x01
#define ZEBRA_MAC_REMOTE 0x02
#define ZEBRA_MAC_AUTO 0x04	/* Auto created for neighbor. */
#define ZEBRA_MAC_STICKY 0x08      /* Static MAC */
#define ZEBRA_MAC_REMOTE_RMAC 0x10 /* remote router mac */
/* Local MAC of an IRB address set configured in frr-services, owned by
 * zebra_evpn_adv; advertised with the static flag.
 */
#define ZEBRA_MAC_IRB 0x20
/* Remote VTEP advertised the MAC as default GW (carried the Default
 * Gateway extended community).
 */
#define ZEBRA_MAC_REMOTE_DEF_GW 0x40
/* 0x80 is free: a duplicate is no flag, see dad_duplicate */
#define ZEBRA_MAC_FPM_SENT 0x100 /* whether or not this entry was sent. */
/* MAC is locally active on an ethernet segment peer */
#define ZEBRA_MAC_ES_PEER_ACTIVE 0x200
/* MAC has been proxy-advertised by peers. This means we need to
 * keep the entry for forwarding but cannot advertise it
 */
#define ZEBRA_MAC_ES_PEER_PROXY 0x400
/* We have not been able to independently establish that the host is
 * local connected but one or more ES peers claims it is.
 * We will maintain the entry for forwarding purposes and continue
 * to advertise it as locally attached but with a "proxy" flag
 */
#define ZEBRA_MAC_LOCAL_INACTIVE 0x800
/* The IRB set advertises the MAC with a MAC-only route */
#define ZEBRA_MAC_IRB_MAC_ONLY 0x1000
/* The IRB MAC belongs to an anycast set: every node has it */
#define ZEBRA_MAC_IRB_ANYCAST 0x2000
/*
 * A remote router MAC read back from the kernel: r_vtep_ip is the
 * destination of its row, no next hop. The first next hop clears it.
 */
#define ZEBRA_MAC_RMAC_RESTORED 0x8000

#define ZEBRA_MAC_ALL_LOCAL_FLAGS (ZEBRA_MAC_LOCAL | ZEBRA_MAC_LOCAL_INACTIVE)
#define ZEBRA_MAC_ALL_PEER_FLAGS                                               \
	(ZEBRA_MAC_ES_PEER_PROXY | ZEBRA_MAC_ES_PEER_ACTIVE)

	/* back pointer to zevpn */
	struct zebra_evpn *zevpn;

	/* Local or remote info.
	 * Note: fwd_info is only relevant if mac->es is NULL.
	 */
	union {
		struct {
			ifindex_t ifindex;
			vlanid_t vid;
		} local;

		struct ipaddr r_vtep_ip;
	} fwd_info;

	/* Local or remote ES */
	struct zebra_evpn_es *es;
	/* memory used to link the mac to the es */
	struct listnode es_listnode;
	/* remote and on a single-active ES: the way to it, one of es->fwd_list */
	struct zebra_evpn_es_fwd *es_fwd;
	/* remote: the VTEP whose route it is, also on an ES, where fwd_info names none */
	struct ipaddr reporter;

	/* access-port/bridge member. only relevant for local macs that
	 * are associated with a zero-ESI,
	 * XXX - this belongs in fwd_info.local; however fwd_info is
	 * being cleared and memset to zero in different ways that can
	 * mess up the links.
	 */
	struct interface *ifp;
	/* memory used to link the mac to the ifp */
	struct listnode ifp_listnode;

	/* at the last zebra_evpn_mac_fwd_changed() it was reached by the VXLAN device */
	bool by_device;
	/* the bridge's row is one zebra writes, as it was at the last change */
	bool by_bridge;

	/* Mobility sequence numbers associated with this entry. */
	uint32_t rem_seq;
	uint32_t loc_seq;

	/* List of neigh associated with this mac */
	struct list *neigh_list;

	/* List of nexthop associated with this RMAC */
	struct list *nh_list;

	/*
	 * Duplicate mac detection. Its state is none of the flags above:
	 * a sync update from an ES peer builds the flags anew, and neither
	 * that nor any other update of the MAC ends a freeze.
	 */
	bool dad_duplicate;
	uint32_t dad_count;

	struct event *dad_mac_auto_recovery_timer;

	struct timeval detect_start_time;

	time_t dad_dup_detect_time;

	/* used for ageing out the PEER_ACTIVE flag */
	struct event *hold_timer;

	/* number of neigh entries (using this mac) that have
	 * ZEBRA_MAC_ES_PEER_ACTIVE or ZEBRA_NEIGH_ES_PEER_PROXY
	 */
	uint32_t sync_neigh_cnt;

	time_t uptime;

	/*
	 * A router MAC: the session that said it last (rib_session_is_stale()).
	 * A MAC of an L2VNI has no mark, the routes kept for it are what bgpd
	 * said (zebra_evpn_rcv_names()).
	 */
	uint32_t session;

	/* of an L2VNI, read from the kernel at a graceful start: nobody has said it yet */
	bool restored;
};

/*
 * Context for MAC hash walk - used by callbacks.
 */
struct mac_walk_ctx {
	struct zebra_evpn *zevpn; /* EVPN hash */
	struct zebra_vrf *zvrf; /* VRF - for client notification. */
	int uninstall;		/* uninstall from kernel? */
	int upd_client;		/* uninstall from client? */

	uint32_t flags;
#define DEL_LOCAL_MAC 0x1
#define DEL_REMOTE_MAC 0x2
#define DEL_ALL_MAC (DEL_LOCAL_MAC | DEL_REMOTE_MAC)
#define DEL_REMOTE_MAC_FROM_VTEP 0x4
#define SHOW_REMOTE_MAC_FROM_VTEP 0x8

	struct ipaddr r_vtep_ip; /* To walk MACs from specific VTEP */

	struct vty *vty;	  /* Used by VTY handlers */
	uint32_t count;		  /* Used by VTY handlers */
	struct json_object *json; /* Used for JSON Output */
	bool print_dup;		  /* Used to print dup addr list */
	bool gr_stale_cleanup;	  /* Used for cleaning up stale entries for GR */
	int64_t stale_up_to;
	unsigned int *left; /* as in struct l2vni_walk_ctx */

	/* Fields for incremental json output */
	struct json_object *top_json;
	uint32_t json_counter;
};

struct zebra_l3vni;

struct rmac_walk_ctx {
	struct vty *vty;
	struct json_object *json;
	const struct zebra_l3vni *zl3vni;
};

/**************************** SYNC MAC handling *****************************/
/* if the mac has been added of a mac-route from the peer
 * or if it is being referenced by a neigh added by the
 * peer we cannot let it age out i.e. we set the static bit
 * in the dataplane
 */
static inline bool zebra_evpn_mac_is_static(struct zebra_mac *mac)
{
	return ((mac->flags & ZEBRA_MAC_ALL_PEER_FLAGS) || mac->sync_neigh_cnt);
}

/* mac needs to be locally active or active on an ES peer */
static inline bool zebra_evpn_mac_is_ready_for_bgp(uint32_t flags)
{
	return (flags & ZEBRA_MAC_LOCAL)
	       && (!(flags & ZEBRA_MAC_LOCAL_INACTIVE)
		   || (flags & ZEBRA_MAC_ES_PEER_ACTIVE));
}

void zebra_evpn_mac_stop_hold_timer(struct zebra_mac *mac);

/*
 * Where frames for mac go has changed: its place, its segment, its VTEP,
 * static or not, frozen or not. Call it behind the change. The VXLAN device's
 * row follows if the MAC was or is reached by that device.
 */
void zebra_evpn_mac_fwd_changed(struct zebra_mac *mac);

static inline void zebra_evpn_mac_clear_sync_info(struct zebra_mac *mac)
{
	UNSET_FLAG(mac->flags, ZEBRA_MAC_ALL_PEER_FLAGS);
	zebra_evpn_mac_stop_hold_timer(mac);
	zebra_evpn_mac_fwd_changed(mac);
}

static inline bool zebra_evpn_mac_in_use(struct zebra_mac *mac)
{
	return !list_isempty(mac->neigh_list) || CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB_MAC_ONLY);
}

struct hash *zebra_mac_db_create(const char *desc);
uint32_t num_valid_macs(struct zebra_evpn *zevi);
uint32_t num_dup_detected_macs(struct zebra_evpn *zevi);
/*
 * Duplicate address detection froze mac (freeze on, mac duplicate): a
 * remote one stays out of the kernel, a local one out of BGP, until
 * recovery clears it. Warn-only detection (no freeze) holds nothing.
 */
bool zebra_evpn_mac_frozen(const struct zebra_mac *mac);
/* The port of a local MAC, that of its segment if it has one. NULL if zebra has none */
struct interface *zebra_evpn_mac_access_port(struct zebra_mac *mac);
/*
 * Where the frames for a MAC go that a peer has too, or that is remote on a
 * segment, by zfdb_place(). Ask when it is needed: no one tells of a change.
 */
struct zfdb_place zebra_evpn_mac_place(struct zebra_mac *mac);
/* The port has a row of the MAC that has to go, whatever is wished */
void zebra_evpn_mac_unlearn(struct zebra_mac *mac, const struct interface *port);
/*
 * A MAC that a peer of its segment has is not active here while it cannot be
 * on the segment's port here. The kernel does not always say that: it tells
 * of no row that went with the port, and zebra's own writes say nothing about
 * the host. Call it behind each event that takes the port away, and behind
 * the one that makes the MAC static meanwhile. It does nothing to other MACs.
 */
void zebra_evpn_mac_not_here(struct zebra_mac *mac);
/* The port has entered or left a bridge: the MACs of its segment and those linked to it */
void zebra_evpn_mac_port_changed(const struct zebra_if *zif);
/*
 * BGP has mac: a local MAC that is ready for it
 * (zebra_evpn_mac_is_ready_for_bgp()) and that the freeze does not hold.
 * Every update keeps BGP at that, and the replay to BGP sends by it.
 */
bool zebra_evpn_mac_for_bgp(const struct zebra_mac *mac);
/*
 * Duplicate address detection lets mac go, by its recovery timer or a
 * clear: mac is no duplicate anymore, and none of its neighbors is
 * (zebra_evpn_neigh_dad_release()). A remote MAC the freeze held comes
 * into the kernel, a local one goes to BGP if it is ready for it.
 */
void zebra_evpn_mac_dad_release(struct zebra_evpn *zevpn, struct zebra_mac *mac);
/* The freeze policy changed: mac follows it, as zebra_evpn_neigh_dad_policy(). */
void zebra_evpn_mac_dad_policy(struct zebra_evpn *zevpn, struct zebra_mac *mac, bool old_freeze);
void zebra_evpn_deref_ip2mac(struct zebra_evpn *zevi, struct zebra_mac *mac);
struct zebra_mac *zebra_evpn_mac_lookup(struct zebra_evpn *zevi,
					const struct ethaddr *mac);
struct zebra_mac *zebra_evpn_mac_add(struct zebra_evpn *zevi,
				     const struct ethaddr *macaddr);
struct zebra_mac *zebra_evpn_mac_add_auto(struct zebra_evpn *zevi,
					  const struct ethaddr *macaddr);
int zebra_evpn_mac_del(struct zebra_evpn *zevi, struct zebra_mac *mac);
int zebra_evpn_macip_send_msg_to_client(const struct zebra_evpn *zevpn,
					const struct ethaddr *macaddr, const struct ipaddr *ip,
					uint8_t flags, uint8_t arp_nd, uint32_t seq, int state,
					struct zebra_evpn_es *es, uint16_t cmd);
void zebra_evpn_print_mac(struct zebra_mac *mac, struct vty *vty, json_object *json);
void zebra_evpn_print_mac_hash(struct hash_bucket *bucket, void *ctxt);
void zebra_evpn_print_mac_hash_detail(struct hash_bucket *bucket, void *ctxt);
void zebra_evpn_mac_send_add_del_to_client(struct zebra_mac *mac,
					   bool old_bgp_ready,
					   bool new_bgp_ready);

void zebra_evpn_mac_del_all(struct zebra_evpn *zevi, int uninstall, int upd_client, uint32_t flags,
			    struct l2vni_walk_ctx *l2_wctx);
/*
 * Tell BGP the local MAC mac, with its sequence number and ES. Nothing is
 * sent for a MAC the freeze holds (zebra_evpn_mac_frozen()): no caller
 * can advertise a frozen duplicate.
 */
int zebra_evpn_mac_send_add_to_client(const struct zebra_mac *mac);
/* Take the local MAC mac from BGP. */
int zebra_evpn_mac_send_del_to_client(const struct zebra_mac *mac, bool force);
void zebra_evpn_send_mac_list_to_client(struct zebra_evpn *zevi);
struct zebra_mac *zebra_evpn_proc_sync_mac_update(struct zebra_evpn *zevi,
						  const struct ethaddr *macaddr,
						  uint16_t ipa_len,
						  const struct ipaddr *ipaddr,
						  uint8_t flags, uint32_t seq,
						  const esi_t *esi);
void zebra_evpn_sync_mac_del(struct zebra_mac *mac);
void zebra_evpn_rem_mac_del(struct zebra_evpn *zevi, struct zebra_mac *mac);
void zebra_evpn_print_dad_mac_hash(struct hash_bucket *bucket, void *ctxt);
void zebra_evpn_print_dad_mac_hash_detail(struct hash_bucket *bucket,
					  void *ctxt);
int zebra_evpn_mac_remote_macip_add(struct zebra_evpn *zevpn, const struct ethaddr *macaddr,
				    struct ipaddr *vtep_ip, const struct ipaddr *reporter,
				    uint8_t flags, uint32_t seq, const esi_t *esi);

int zebra_evpn_add_update_local_mac(struct zebra_evpn *zevpn, struct interface *ifp,
				    const struct ethaddr *macaddr, vlanid_t vid, bool sticky,
				    bool local_inactive, bool dp_static, struct zebra_mac *mac);
int zebra_evpn_del_local_mac(struct zebra_evpn *zevpn, struct zebra_mac *mac, bool clear_static);
void zebra_evpn_mac_ifp_del(struct interface *ifp);
void zebra_evpn_mac_clear_fwd_info(struct zebra_mac *zmac);
void zebra_evpn_mac_remote_release(struct zebra_evpn *zevpn, struct zebra_mac *mac);
void zebra_evpn_mac_local_release(struct zebra_evpn *zevpn, struct zebra_mac *mac);
void zebra_evpn_mac_dad_clear(struct zebra_mac *mac);
extern void zebra_vxlan_stale_remote_mac_add(const struct interface *ifp, struct ethaddr *macaddr,
					     struct ipaddr vtep_ip, bool sticky, vni_t vni);

#ifdef __cplusplus
}
#endif

#endif /*_ZEBRA_EVPN_MAC_H */
