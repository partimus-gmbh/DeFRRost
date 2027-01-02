// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN MH Data structures and definitions
 *
 * Copyright (C) 2019 Cumulus Networks, Inc.
 * Anuradha Karuppiah
 */

#ifndef _ZEBRA_EVPN_MH_H
#define _ZEBRA_EVPN_MH_H

#include <zebra.h>

#include "if.h"
#include "linklist.h"
#include "bitfield.h"
#include "lib/evpn_es_forward.h"
#include "evpn_df_word.h"
#include "lib/evpn_port_step.h"
#include "lib/zapi_evpn.h"
#include "typesafe.h"
#include "zebra_vxlan.h"
#include "zebra_vxlan_private.h"
#include "zebra_nhg.h"
#include "zebra_nb.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_mh_hold_if.h"
#include "zebra/zebra_evpn_mh_rise.h"
#include "zebra/zebra_evpn_mh_yield.h"
#include "zebra/zebra_evpn_mh_signal_if.h"
#include "zebra/zebra_evpn_es_others.h"
#include "zebra/zebra_evpn_es_vtep_said.h"
#include "zebra/zebra_evpn_mh_hosts_wire.h"
#include "zebra/zebra_evpn_nhg_wire.h"

#include "lib/evpn_es_forward.h"

/* Ethernet Segment entry -
 * - Local and remote ESs are maintained in a global RB tree,
 * zmh_info->es_rb_tree using ESI as key
 * - Local ESs are added via zebra config (ZEBRA_EVPNES_LOCAL) when an
 *   access port is associated with an ES-ID
 * - Remotes ESs are added by BGP based on received/remote EAD/Type-1 routes
 *   (ZEBRA_EVPNES_REMOTE)
 * - An ES can be simultaneously LOCAL and REMOTE; in fact all LOCAL ESs are
 *   expected to have REMOTE ES peers.
 */
struct zebra_evpn_es {
	esi_t esi;
	char esi_str[ESI_STR_LEN];

	/* ES flags */
	uint32_t flags;
#define ZEBRA_EVPNES_LOCAL         (1 << 0) /* configured in zebra */
#define ZEBRA_EVPNES_REMOTE        (1 << 1) /* added by bgp */
#define ZEBRA_EVPNES_OPER_UP       (1 << 2) /* es->ifp is oper-up */
#define ZEBRA_EVPNES_READY_FOR_BGP (1 << 3) /* ready to be sent to BGP */
/* When the ES becomes a bridge port we need to activate the BUM non-DF
 * filter, SPH filter and backup NHG for fast-failover
 */
#define ZEBRA_EVPNES_BR_PORT (1 << 6)
/* ES is in bypass mode i.e. must not be advertised. ES-bypass is set
 * when the associated host bond goes into LACP bypass
 */
#define ZEBRA_EVPNES_BYPASS (1 << 7)
/*
 * This node can serve the port: it has a link, or only the sign to the host holds its
 * links down (zebra_evpn_mh_signal.h). bgpd announces the segment by that. Whoever puts a
 * frame or a row on the port asks for ZEBRA_EVPNES_OPER_UP.
 */
#define ZEBRA_EVPNES_SERVES (1 << 8)

	/* memory used for adding the es to zmh_info->es_rb_tree */
	RB_ENTRY(zebra_evpn_es) rb_node;

	/* [EVPNES_LOCAL] memory used for linking the es to
	 * zmh_info->local_es_list
	 */
	struct listnode local_es_listnode;

	/* [EVPNES_LOCAL] corresponding interface */
	struct zebra_if *zif;
	/* [EVPNES_LOCAL] its index when the ES was attached */
	ifindex_t attached_ifindex;

	/* list of ES-EVIs associated with the ES */
	struct list *es_evi_list;

	/* [!EVPNES_LOCAL] List of remote VTEPs (zebra_evpn_es_vtep) */
	struct list *es_vtep_list;
	/* which of them are there, for how long the word of a silent host is held */
	struct zevpn_es_others others;

	/* list of zebra_mac entries using this ES as destination */
	struct list *mac_list;

	/* the group of all peers */
	union {
		struct zebra_evpn_es_group;
		struct zebra_evpn_es_group group;
	};

	/* this node is one of its nodes, and what it says itself (zebra_evpn_es_member_look()) */
	bool member;
	bool says_single_active;
	/* those and the VTEPs with single_active, written with evpn_es_say(): the ES's mode is evpn_es_mode() */
	unsigned int single_active_cnt;
	/* the zebra_evpn_es_fwd of a single-active ES */
	struct list *fwd_list;

	/*
	 * [EVPNES_LOCAL] The number of the segment for bgpd's words
	 * (evpn_df_life()): another one when it is attached and when its port
	 * goes down.
	 */
	uint64_t df_number;
	/*
	 * [EVPNES_LOCAL] the last number drawn for the segment or for one of its
	 * EVIs. Each message to bgpd about either of them ends with it.
	 */
	uint64_t df_newest;
	/*
	 * [EVPNES_READY_FOR_BGP] the number drawn when bgpd was told of the segment, which
	 * it did not have. 0: it does not have it (evpn_port_word_counts())
	 */
	uint64_t df_told;
	/* [EVPNES_LOCAL] what its entry says, and whether the port is locked */
	enum evpn_es_entry entry;
	struct evpn_port_lock port_lock;
	/* the form of the port that its hosts were made for (zevpn_hosts_form_changed()) */
	bool hosts_closed;
	/* what bgpd said of the port last, newest 0: nothing, and its session */
	struct zapi_evpn_es_port port_said;
	uint32_t port_said_session;

	/*
	 * The EVIs at the port, those that bgpd was told of, those it has said a
	 * word for, those of them whose word is kept (struct evpn_df_said), and those
	 * this node forwards for by it. moved: they or their VLANs changed and the
	 * filters were not told yet. The numbers are written by
	 * zebra_evpn_es_evi_count() alone.
	 */
	unsigned int df_evis;
	unsigned int df_announced;
	unsigned int df_heard;
	unsigned int df_kept;
	unsigned int df_forwarding;
	bool df_moved;

	/* read with zebra_evpn_es_role() */
	struct zevpn_role_answer role;
	/* written by the loop of the segments' filters alone */
	struct zebra_evpn_es_changes dp_changes;
	struct zevpn_dp_lasting dp_lasting;
	/* the way past the filters that the log has told of, START: none */
	enum zevpn_dp_reason_kind dp_warned;
	/* the log has told that the port stays closed for the filters of a peer */
	bool dp_waited;
	/* [EVPNES_LOCAL] zebra_evpn_mh_es_covered() writes it */
	enum zebra_evpn_es_covered covered;
	/* [EVPNES_LOCAL] what the dataplane was told of the bridge port */
	struct zevpn_es_port port_told;
	/* [EVPNES_LOCAL] the sign to the host, written by zebra_evpn_mh_signal_if.c alone */
	struct zebra_evpn_es_signal signal;
	/* [EVPNES_LOCAL] what keeps the hosts off the port, by zebra_evpn_mh_hold_if.c alone */
	struct zebra_evpn_es_hold hold;
	/* [EVPNES_LOCAL] when its port counts as up, written by zebra_evpn_es_port_up() alone */
	struct zevpn_rise rise;
	/*
	 * [EVPNES_LOCAL] whether this node gives the port to another one, and that one came since this
	 * one was elected. Written by the same
	 */
	struct zevpn_yield yield;
	bool other_came;
	/* both are looked at again */
	struct event *t_rise;
	/* [EVPNES_READY_FOR_BGP] what bgpd was told of the port last */
	enum zapi_evpn_es_link link_told;
};
RB_HEAD(zebra_es_rb_head, zebra_evpn_es);
RB_PROTOTYPE(zebra_es_rb_head, zebra_evpn_es, rb_node, zebra_es_rb_cmp);

/*
 * The role of this node for the segment's EVI of zevpn, NULL: for a filter
 * that knows no EVI. A reader names the EVI it asks for, the answer is that of
 * the segment for each of them.
 */
static inline const struct zevpn_role_answer *zebra_evpn_es_role(const struct zebra_evpn_es *es,
								 const struct zebra_evpn *zevpn)
{
	return &es->role;
}

/* ES per-EVI info
 * - ES-EVIs are maintained per-EVPN (vni->es_evi_rb_tree)
 * - Local ES-EVIs are linked to per-EVPN list for quick access
 * - Although some infrastructure is present for remote ES-EVIs, currently
 *   BGP does NOT send remote ES-EVIs to zebra. This may change in the
 *   future (but must be changed thoughtfully and only if needed as ES-EVI
 *   can get prolific and come in the way of rapid failovers)
 */
struct zebra_evpn_es_evi {
	struct zebra_evpn_es *es;
	struct zebra_evpn *zevpn;

	/* ES-EVI flags */
	uint32_t flags;
	/* local ES-EVI */
#define ZEBRA_EVPNES_EVI_LOCAL         (1 << 0) /* created by zebra */
#define ZEBRA_EVPNES_EVI_READY_FOR_BGP (1 << 1) /* ready to be sent to BGP */

	/* bgpd's word whether this node forwards for the EVI, and its number */
	struct evpn_df_said df_said;
	/* its VLAN ID at the port. bgpd was told this one, the EVI is elected by it */
	vlanid_t df_vid;
	/* how it stands in the counts of the segment */
	bool df_counted;
	bool df_announced;
	bool df_heard;
	bool df_kept;
	bool df_forwards;

	struct zevpn_hosts hosts;

	/* memory used for adding the es_evi to
	 * es_evi->zevpn->es_evi_rb_tree
	 */
	RB_ENTRY(zebra_evpn_es_evi) rb_node;
	/* memory used for linking the es_evi to
	 * es_evi->zevpn->local_es_evi_list
	 */
	struct listnode l2vni_listnode;
	/* memory used for linking the es_evi to
	 * es_evi->es->es_evi_list
	 */
	struct listnode es_listnode;
};

PREDECL_RBTREE_UNIQ(peer_nhs);
PREDECL_DLIST(zebra_evpn_nh_peers);

/*
 * One nexthop for all segments with the same VTEP, there while a peer of one has
 * it. See zebra_evpn_nhg_wire.h
 */
struct zebra_evpn_l2_nh {
	struct ipaddr vtep_ip;

	/* MAC nexthop id */
	uint32_t nh_id;

	/* the peers of segments that have it */
	struct zebra_evpn_nh_peers_head peers;
	struct peer_nhs_item item;
};

PREDECL_SORTLIST_UNIQ(mh_vtep_list);
PREDECL_DLIST(mh_vtep_es_list);

/* Global ES peer VTEP - one per unique peer VTEP on local ESs.
 * Used for "show evpn es-peer" (SPH VTEP list) with real SPH offset.
 */
struct zebra_evpn_mh_vtep {
	struct ipaddr vtep_ip;

	/* List of zebra_evpn_es_vtep entries (ES-VTEPs using this peer VTEP) */
	struct mh_vtep_es_list_head es_vtep_list;

	/* Link in zmh_info->mh_vtep_list */
	struct mh_vtep_list_item listnode;
};

/*
 * The MACs on a single-active ES that go one way (evpn_es_way()): a group of
 * their own with one nexthop, a node that the way names or the only other one
 * (evpn_es_forward()). It is there as long as a remote MAC goes by it, so that
 * a node that leaves the ES changes one group and no MAC.
 */
struct zebra_evpn_es_fwd {
	struct zebra_evpn_es *es;
	struct evpn_es_way way;

	/* the group with the nexthop of that node */
	union {
		struct zebra_evpn_es_group;
		struct zebra_evpn_es_group group;
	};

	/* the MACs with this es_fwd, counted by zebra_evpn_mac_es_fwd_set() alone */
	uint32_t mac_cnt;
	/* the last of them has left, it ends behind their rows */
	struct event *t_end;

	/* memory used for adding the entry to es->fwd_list */
	struct listnode es_listnode;
};

/* PE attached to an ES */
struct zebra_evpn_es_vtep {
	struct zebra_evpn_es *es; /* parent ES */
	struct ipaddr vtep_ip;

	uint32_t flags;
#define ZEBRA_EVPNES_VTEP_DEL_IN_PROG (1 << 1)
	/* ES VTEP is associated with a local ES (on mh_vtep_list) */
#define ZEBRA_EVPNES_VTEP_LOCAL (1 << 2)

	/* what bgpd said of it, which session last */
	struct zevpn_es_vtep_facts facts;

	/* MAC nexthop info, while facts say that the VTEP is a next hop */
	struct zebra_evpn_l2_nh *nh;
	struct zebra_evpn_nh_peers_item nh_item;

	/* memory used for adding the entry to es->es_vtep_list */
	struct listnode es_listnode;

	/* [LOCAL ES only] backpointer to global MH VTEP; link in mh_vtep->es_vtep_list */
	struct zebra_evpn_mh_vtep *mh_vtep;
	struct mh_vtep_es_list_item vtep_listnode;

	/* facts.single_active, as the ES counts it */
	bool single_active;

	/* XXX - maintain a backpointer to struct zebra_vtep */
};

/* Local/access-side broadcast domain - zebra_evpn_access_bd is added to -
 * zrouter->evpn_vlan_table (for VLAN aware bridges) OR
 * zrouter->evpn_bridge_table (for VLAN unaware bridges)
 * XXX - support for VLAN unaware bridges is yet to be flushed out
 */
struct zebra_evpn_access_bd {
	vlanid_t vid;

	ifindex_t bridge_ifindex;

	/*
	 * the bridge, until that ends, and the instances that claim the VLAN, each kind
	 * for itself, and which one has it
	 */
	struct zevpn_vlan place;
	/* list of members associated with the BD i.e. (potential) ESs */
	struct list *mbr_zifs;
	/* it has the EVIs of the segments of mbr_zifs (zebra_evpn_acc_bd_follow()) */
	struct zebra_evpn *zevpn;
	/* the instances that serve with this VLAN: a moment two, one that leaves and one that comes */
	unsigned int serving;
};

/* multihoming information stored in zrouter */
#define zmh_info (zrouter.mh_info)
struct zebra_evpn_mh_info {
	uint32_t flags;
/* DAD support for EVPN-MH is yet to be added. So on detection of
 * first local ES, DAD is turned off
 */
#define ZEBRA_EVPN_MH_DUP_ADDR_DETECT_OFF (1 << 1)

	/* RB tree of Ethernet segments (used for EVPN-MH)  */
	struct zebra_es_rb_head es_rb_tree;
	/* List of local ESs */
	struct list *local_es_list;

	/* EVPN MH broadcast domains indexed by the VID */
	struct hash *evpn_vlan_table;

	/* A base L2-VNI is maintained to derive parameters such as
	 * ES originator-IP.
	 * XXX: once single vxlan device model becomes available this will
	 * not be necessary
	 */
	struct zebra_evpn *es_base_evpn;
	struct ipaddr es_originator_ip;
	/* an instance serves: bgpd is told of the segments, also without an address */
	bool es_overlay;
	/* the last number of a segment or of an EVI at one (evpn_df_life()) */
	uint64_t df_numbers;
	/* the end of the words that are kept, which are all of one session */
	struct event *t_df_kept;
	/* the last session of bgpd that ended, of all that did the one that came last */
	uint32_t df_ended;
	/*
	 * above 0: elections tell no port, and a base that is lost keeps its
	 * address, zebra_evpn_es_ports_release() makes up for both
	 */
	unsigned int ports_held;

	/* L2 NH and NHG ids: most significant 4 bits is type, lower 28 bits is the value */
#define EVPN_NH_ID_MAX       (16*1024)
/* An id counts as a whole: the NH and the NHG of one value are two ids, see
 * zebra_evpn_nhg_number.h
 */
#define EVPN_NH_ID_TYPE_BIT (NHG_TYPE_L2_NH << NHG_ID_TYPE_POS)
#define EVPN_NHG_ID_TYPE_BIT (NHG_TYPE_L2 << NHG_ID_TYPE_POS)

	/* List of ES peer VTEPs (zebra_evpn_mh_vtep) - peers on local ESs */
	struct mh_vtep_list_head mh_vtep_list;

	/* XXX - re-visit the default hold timer value */
	int mac_hold_time;
#define ZEBRA_EVPN_MH_MAC_HOLD_TIME_DEF (18 * 60)
	int neigh_hold_time;
#define ZEBRA_EVPN_MH_NEIGH_HOLD_TIME_DEF (18 * 60)
	/* and while no other node of the segment is lost, see zask_hold_until() */
	uint32_t unanswered_hold_time;
#define ZEBRA_EVPN_MH_UNANSWERED_HOLD_DEF 10

	/* the longest hold of the ports of a node that is new, zebra_evpn_mh_hold.h */
	int startup_delay_time; /* seconds */
#define ZEBRA_EVPN_MH_STARTUP_DELAY_DEF (3 * 60)

	/* the interfaces with "evpn mh uplink", and the event that judges them */
	struct zebra_admin_uplinks uplinks;
	struct event *t_uplinks;
};

/* returns TRUE if the EVPN is ready to be sent to BGP */
static inline bool zebra_evpn_send_to_client_ok(struct zebra_evpn *zevpn)
{
	return !!(zevpn->flags & ZEVPN_READY_FOR_BGP);
}

static inline bool zebra_evpn_mac_is_es_local(struct zebra_mac *mac)
{
	return mac->es && (mac->es->flags & ZEBRA_EVPNES_LOCAL);
}

/* Returns true if the id is of L2-NHG or L2-NH type */
static inline bool zebra_evpn_mh_is_fdb_nh(uint32_t id)
{
	return ((id & EVPN_NHG_ID_TYPE_BIT) ||
			(id & EVPN_NH_ID_TYPE_BIT));
}

static inline bool zebra_evpn_mh_do_dup_addr_detect(void)
{
	return !(zmh_info->flags & ZEBRA_EVPN_MH_DUP_ADDR_DETECT_OFF);
}

/*****************************************************************************/
extern esi_t *zero_esi;
extern void zebra_evpn_mh_init(void);
extern void zebra_evpn_mh_terminate(void);
/* The dataplane is told what the segment's port is to have, if that has changed */
extern void zebra_evpn_es_port_sync(struct zebra_evpn_es *es, const char *caller);
extern bool zebra_evpn_es_is_single_active(const struct zebra_evpn_es *es);
/* The peer that the frames of the way go to, NULL: none */
extern const struct ipaddr *zebra_evpn_es_fwd_to(const struct zebra_evpn_es_fwd *fwd,
						 enum evpn_es_answer *answer);
/* The group of the MAC's segment or way, NULL if it has none */
extern struct zebra_evpn_es_group *zebra_evpn_mac_group(const struct zebra_mac *mac);
/* a bond, or a device that can be the port of a segment that is not all-active */
extern bool zebra_evpn_is_if_es_capable(const struct zebra_if *zif);
extern void zebra_evpn_if_init(struct zebra_if *zif);
extern void zebra_evpn_if_cleanup(struct zebra_if *zif);
extern void zebra_evpn_if_renamed(struct zebra_if *zif);
extern void zebra_evpn_es_evi_init(struct zebra_evpn *zevpn);
extern void zebra_evpn_es_evi_cleanup(struct zebra_evpn *zevpn);
/*
 * The instance serves on the bridge, whose table or whose port's table has this
 * VLAN for the VNI: it has the EVIs of the segments on the ports of the VLAN, also
 * on a bridge that does not filter. Without a bridge or a VLAN it has none. One
 * that comes waits for the one that has them: that one gives them on when it leaves.
 */
extern void zebra_evpn_acc_bd_follow(struct zebra_evpn *zevpn, struct interface *br_if,
				     vlanid_t vid);
extern void zebra_evpn_es_set_base_evpn(struct zebra_evpn *zevpn);
extern void zebra_evpn_es_clear_base_evpn(struct zebra_evpn *zevpn);
extern void zebra_evpn_es_base_settle(void);
extern void zebra_evpn_es_base_seek(void);
extern void zebra_evpn_es_ports_hold(void);
extern void zebra_evpn_es_ports_release(void);
extern void zebra_evpn_vl_mbr_ref(uint16_t vid, struct zebra_if *zif);
extern void zebra_evpn_vl_mbr_deref(uint16_t vid, struct zebra_if *zif);
extern void zebra_evpn_port_bridge_join(struct zebra_if *zif);
extern void zebra_evpn_port_bridge_leave(struct zebra_if *zif);
extern void zebra_evpn_es_send_all_to_client(bool add);
extern void zebra_evpn_es_if_oper_state_change(struct zebra_if *zif, bool up);
extern void zebra_evpn_es_show(struct vty *vty, bool uj);
extern void zebra_evpn_es_show_detail(struct vty *vty, bool uj);
extern void zebra_evpn_es_show_esi(struct vty *vty, bool uj, esi_t *esi);
extern void zebra_evpn_mh_vtep_show(struct vty *vty, bool uj);
extern void zebra_evpn_update_all_es(struct zebra_evpn *zevpn);
/* bgpd's words whether this node forwards for the EVIs of a segment: read, and applied */
extern void zebra_evpn_es_role_zapi(ZAPI_HANDLER_ARGS);
extern void zebra_evpn_es_role_said(vni_t vni, const esi_t *esi, uint64_t number,
				    enum evpn_df_word word, uint32_t count, uint32_t session);
/*
 * bgpd is told that the EVI has left the port of es, and gives up what it had of an older zebra.
 * closed: zevpn_left_is_closed()
 */
extern void zebra_evpn_es_evi_left(struct zebra_evpn_es *es, const struct zebra_evpn *zevpn,
				   bool closed);
/*
 * The session of bgpd is over, and none of its queue is dropped yet. held: it restarts
 * gracefully, and its words stand. Otherwise they go, but where it said that this node is
 * alone at a segment.
 */
extern void zebra_evpn_es_roles_session_ends(struct zserv *client, bool held);
/*
 * Words of an earlier session of bgpd wait to be applied. What zebra tells the
 * session of now of an EVI says whether it holds one, so that comes behind them.
 */
extern bool zebra_evpn_df_words_ahead(void);
/* bgpd's word for the port of a segment: read, and applied */
extern void zebra_evpn_es_port_zapi(ZAPI_HANDLER_ARGS);
extern void zebra_evpn_es_port_said(const esi_t *esi, const struct zapi_evpn_es_port *port,
				    uint32_t session);
/*
 * In zebra's start the port has rows that only a closed one has: an earlier zebra
 * closed it. Until bgpd frees it, it stays so.
 */
extern void zebra_evpn_es_port_was_closed(struct zebra_evpn_es *es);
/* zebra_evpn_lease_opens() has another answer. forget: the words that were said count no more */
extern void zebra_evpn_es_lease_moved(bool forget);
/*
 * For the filters of the segment's port, evis, answers and whole_open of vlans are
 * written: the VLANs of its EVIs, and those among them that this node forwards for.
 * The EVI of a bridge without VLANs is in neither. At a closed port whole_open says
 * that it is open, at another one the role of the segment is that of each EVI.
 */
extern void zebra_evpn_es_dp_answers(const struct zebra_evpn_es *es, struct zevpn_dp_vlans *vlans);
/* The same for one EVI at a closed port: it is to be open there, as all is at this moment */
extern bool zebra_evpn_es_evi_opens(const struct zebra_evpn_es_evi *es_evi);
/* br_if filters VLANs from here on, or filters no more: what was open at its ports was of the other form */
extern void zebra_evpn_es_bridge_switched(const struct interface *br_if);
/*
 * The session of bgpd that said each word for the EVIs of the segment and each ES route of
 * its peers. 0: there is none, or more than one.
 */
extern uint32_t zebra_evpn_es_said_by(const struct zebra_evpn_es *es);
/* Each VLAN of the port is closed both ways unless it is opened (evpn_port_closed()). */
extern bool zebra_evpn_es_dp_closed(const struct zebra_evpn_es *es);
extern void zebra_evpn_es_evi_resend_ready(struct zebra_evpn *zevpn);
extern void zebra_evpn_proc_remote_es(ZAPI_HANDLER_ARGS);
/*
 * What a session of bgpd says of a VTEP of the segment (zevpn_es_vtep_hear()).
 * flags: ZAPI_ES_VTEP_FLAG_*.
 */
int zebra_evpn_remote_es_add(const esi_t *esi, struct ipaddr *vtep_ip, uint32_t flags,
			     uint32_t session);
int zebra_evpn_remote_es_del(const esi_t *esi, struct ipaddr *vtep_ip, uint32_t session);
extern void zebra_evpn_es_evi_show(struct vty *vty, bool uj, int detail);
extern void zebra_evpn_es_evi_show_vni(struct vty *vty, bool uj,
		vni_t vni, int detail);
extern void zebra_evpn_es_mac_deref_entry(struct zebra_mac *mac);
/* mac's ES, the node that reports it or its being remote can have changed */
extern void zebra_evpn_mac_es_fwd_set(struct zebra_mac *mac);
/* The group a remote MAC goes by, 0: the kernel has none */
extern uint32_t zebra_evpn_mac_es_group(const struct zebra_mac *mac);
extern bool zebra_evpn_es_mac_ref_entry(struct zebra_mac *mac,
					struct zebra_evpn_es *es);
extern bool zebra_evpn_es_mac_ref(struct zebra_mac *mac, const esi_t *esi);
extern struct zebra_evpn_es *zebra_evpn_es_find(const esi_t *esi);
extern void zebra_evpn_acc_vl_show(struct vty *vty, bool uj);
extern void zebra_evpn_acc_vl_show_detail(struct vty *vty, bool uj);
extern void zebra_evpn_if_es_print(struct vty *vty, json_object *json,
				   struct zebra_if *zif);
extern struct zebra_evpn_access_bd *
zebra_evpn_acc_vl_find(vlanid_t vid, struct interface *br_if);
struct zebra_evpn_access_bd *
zebra_evpn_acc_vl_find_index(vlanid_t vid, ifindex_t bridge_ifindex);
/* The record of the VLAN, made if there is none: the caller claims it, or serves with it */
extern struct zebra_evpn_access_bd *zebra_evpn_acc_vl_get(vlanid_t vid, struct interface *br_if);
/* Nothing is to come for the place of a record: it goes if nobody has it */
extern void zebra_evpn_acc_vl_settle(struct zevpn_vlan *place);
extern void zebra_evpn_acc_vl_show_vid(struct vty *vty, bool uj, vlanid_t vid,
				       struct interface *br_if);
extern void zebra_evpn_es_cleanup(void);
extern void zebra_evpn_remote_es_cleanup(int64_t cut, unsigned int *left);
/* The words that are held now are held for that time too */
extern void zebra_evpn_mh_unanswered_hold_set(uint32_t seconds);
extern int zebra_evpn_mh_mac_holdtime_update(struct vty *vty,
		uint32_t duration, bool set_default);
void zebra_evpn_mh_config_write(struct vty *vty);
int zebra_evpn_mh_neigh_holdtime_update(struct vty *vty,
		uint32_t duration, bool set_default);
void zebra_evpn_es_local_br_port_update(struct zebra_if *zif);
extern int zebra_evpn_mh_startup_delay_update(struct vty *vty,
					      uint32_t duration,
					      bool set_default);
extern void zebra_evpn_mh_uplink_oper_update(struct zebra_if *zif);
/* now, and not behind the configuration or the message that runs: the start is over */
extern void zebra_evpn_mh_uplinks_judge(void);
/* Another node of the segment is announced as one that hosts are reached by. */
extern bool zebra_evpn_es_other_serves(const struct zebra_evpn_es *es);
/* LACP with the host is lost, and the sign that holds the link down does not bring the role back. */
extern bool zebra_evpn_es_stays_away(const struct zebra_evpn_es *es);
/* The port has closed, or the role is another one: is it given to another node? */
extern void zebra_evpn_es_yield_bell(struct zebra_evpn_es *es);
/* What the port is for bgpd can have changed: it hears it if so */
extern void zebra_evpn_es_link_say(struct zebra_evpn_es *es);

/*
 * A link of a port is a device whose link the hosts there see: each member of a bond, and
 * of a port that is no bond the port itself.
 */
/* the segment whose hosts see the link of ifp, NULL: none */
extern struct zebra_evpn_es *zebra_evpn_link_es(const struct interface *ifp);
/* the link of the port behind this one, the first one behind NULL. NULL: there is none */
extern struct zebra_if *zebra_evpn_port_link_next(const struct zebra_if *port,
						  const struct zebra_if *link);
/* The link is one of its bond now, and before it is one no longer. */
extern void zebra_evpn_link_joined(struct zebra_if *zif);
extern void zebra_evpn_link_leaves(struct zebra_if *zif);
/*
 * A member of the bond has another link, or is one from now on or no longer: is
 * its segment up? The bond can have no word of its own for it.
 */
extern void zebra_evpn_mh_bond_look(struct zebra_if *bond_zif);
/* What else holds the link beside the sign to the host has begun, or is over. */
extern void zebra_evpn_link_held(struct interface *ifp);
/* What holds the links of the port down by its segment is another reason now, or none. */
extern void zebra_evpn_port_links_hold(struct zebra_if *port);
/* a link of a segment, and nobody knows yet whether it can be up */
extern bool zebra_evpn_link_unjudged(const struct interface *ifp);
extern void zebra_evpn_mh_es_covered(struct zebra_evpn_es *es, enum zebra_evpn_es_covered now);
extern void zebra_evpn_mh_print(struct vty *vty);
extern void zebra_evpn_mh_json(json_object *json);
extern void zebra_evpn_access_bd_bridge_cleanup(vlanid_t vid, struct interface *br_if,
						struct zebra_evpn_access_bd *acc_bd);
extern void zebra_evpn_es_bypass_update(struct zebra_evpn_es *es,
					struct interface *ifp, bool bypass);
extern void zebra_evpn_proc_remote_nh(ZAPI_HANDLER_ARGS);
extern struct zebra_evpn_es_evi *zebra_evpn_es_evi_find(struct zebra_evpn_es *es,
							struct zebra_evpn *zevpn);

/* The steps of zebra_evpn_es_plan.h, taken by zebra_evpn_es_conf.c */
void zebra_evpn_es_attach(struct zebra_if *zif, const esi_t *esi);
/* The segment stays at its port, and its entry has another mode or administrative state */
void zebra_evpn_es_settings(struct zebra_evpn_es *es);
void zebra_evpn_es_detach(struct zebra_evpn_es *es);
void zebra_evpn_es_bypass_cfg_update(struct zebra_if *zif, bool bypass);
void zebra_evpn_mh_uplink_cfg_update(struct zebra_if *zif, bool set);

#endif /* _ZEBRA_EVPN_MH_H */
