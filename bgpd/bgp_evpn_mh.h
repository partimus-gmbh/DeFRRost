// SPDX-License-Identifier: GPL-2.0-or-later
/* EVPN header for multihoming procedures
 *
 * Copyright (C) 2019 Cumulus Networks
 * Anuradha Karuppiah
 *
 */

#ifndef _FRR_BGP_EVPN_MH_H
#define _FRR_BGP_EVPN_MH_H

#include "vlan.h"
#include "vxlan.h"
#include "lib/evpn_es_forward.h"
#include "zapi_evpn.h"
#include "bgpd/bgp_evpn_df.h"
#include "bgpd/bgp_evpn_es_answer.h"
#include "bgpd/bgp_evpn_es_told.h"
#include "bgpd/bgp_evpn_es_word.h"
#include "bgpd/bgp_nhg_wait.h"
#include "bgpd.h"
#include "bgp_evpn.h"
#include "bgp_evpn_private.h"
#include "bgp_attr.h"

struct bgp_rd_answer;
struct bgp_rd_want;

#define BGP_EVPN_AD_ES_ETH_TAG 0xffffffff
#define BGP_EVPN_AD_EVI_ETH_TAG 0

#define BGP_EVPNES_INCONS_STR_SZ 80
#define BGP_EVPN_VTEPS_FLAG_STR_SZ (BGP_EVPN_FLAG_STR_SZ * ES_VTEP_MAX_CNT)

#define BGP_EVPN_CONS_CHECK_INTERVAL 60

#define BGP_EVPN_MH_USE_ES_L3NHG_DEF true

/* XXX - tune this */
#define BGP_EVPN_MAX_EVI_PER_ES_FRAG 128

/* An ES can result in multiple EAD-per-ES route. Each EAD fragment is
 * associated with an unique RD
 */
struct bgp_evpn_es_frag {
	/* frag is associated with a parent ES */
	struct bgp_evpn_es *es;

	/* Its place in the ES, the lowest one free when it was made. The first one has 0. */
	uint32_t place;

	/*
	 * Its RD "router-id:rd_id", written by the pass of the RDs' numbers
	 * (bgp_evpn_es_frags_rd_follow()) alone. rd_id 0: none.
	 */
	uint16_t rd_id;
	struct prefix_rd prd;
	/*
	 * Its routes go under the RD. Not while it has none, and not from the
	 * withdrawal for a new router ID to the pass behind it.
	 */
	bool rd_held;
	/* why it has none, as shown */
	const char *rd_none;

	/* Memory used for linking bgp_evpn_es_frag to
	 * bgp_evpn_es->es_frag_list
	 */
	struct listnode es_listnode;

	/* List of ES-EVIs associated with this fragment */
	struct list *es_evi_frag_list;
};

/* Ethernet Segment entry -
 * - Local and remote ESs are in the RB tree of the domain they belong to
 *   (struct bgp_evpn_attachment), using ESI as key: two domains can have the
 *   same one
 * - Local ESs are received from zebra (BGP_EVPNES_LOCAL)
 * - Remotes ESs are implicitly created (by reference) by a remote ES-EVI
 *   (BGP_EVPNES_REMOTE)
 * - An ES can be simultaneously LOCAL and REMOTE; in fact all LOCAL ESs are
 *   expected to have REMOTE ES peers.
 */
struct bgp_evpn_es {
	/* Ethernet Segment Identifier */
	esi_t esi;
	/*
	 * Which Ethernet segment this is among all that the process made
	 * (bgp_evpn_incarnation_next(), never 0), fixed for its life: a later
	 * one at the same address or of the same ESI has another. Read, never
	 * followed.
	 */
	uint64_t incarnation;
	char esi_str[ESI_STR_LEN];

	/* es flags */
	uint32_t flags;
	/* created via zebra config */
#define BGP_EVPNES_LOCAL           (1 << 0)
	/* created implicitly by a remote ES-EVI reference */
#define BGP_EVPNES_REMOTE          (1 << 1)
	/* local ES link is oper-up: the ES route goes with it */
#define BGP_EVPNES_OPER_UP         (1 << 2)
	/*
	 * The EAD-EVI routes of the local ES-EVIs are out, as a set. Written by
	 * bgp_evpn_es_settle_to() alone.
	 */
#define BGP_EVPNES_ADV_EVI         (1 << 3)
	/* consistency checks pending */
#define BGP_EVPNES_CONS_CHECK_PEND (1 << 4)
	/* ES is in LACP bypass mode - don't advertise EAD-ES or ESR */
#define BGP_EVPNES_BYPASS (1 << 5)
	/* local ES from an earlier zebra, not replayed by the new one yet */
#define BGP_EVPNES_ZEBRA_STALE (1 << 6)
	/* the local half ends: no route of its own is out or comes */
#define BGP_EVPNES_ENDS (1 << 7)
	/* its host takes no frame from the link yet: all but the ES route waits for that */
#define BGP_EVPNES_WAITS (1 << 8)
	/* bits needed for printing the flags + null */
#define BGP_EVPN_FLAG_STR_SZ 7

	/* memory used for adding the es to bgp->es_rb_tree */
	RB_ENTRY(bgp_evpn_es) rb_node;

	/* [EVPNES_LOCAL] memory used for linking the es to
	 * local_es_list of the attachment
	 */
	struct listnode es_listnode;

	/* memory used for linking the es to "processing" pending list
	 * pend_es_list of the attachment
	 */
	struct listnode pend_es_listnode;

	/* [EVPNES_LOCAL] List of RDs for this ES (bgp_evpn_es_frag) */
	struct list *es_frag_list;
	struct bgp_evpn_es_frag *es_base_frag;

	/* [EVPNES_LOCAL] originator ip address  */
	struct ipaddr originator_ip;
	/* zebra said none: it is the router-id (bgp_model_evpn_endpoint()) */
	bool endpoint_follows;

	/* [EVPNES_LOCAL] Route table for EVPN routes for this ESI-
	 * - Type-4 local and remote routes
	 * - Type-1 local routes
	 */
	struct bgp_table *route_table;

	/* list of PEs (bgp_evpn_es_vtep) attached to the ES */
	struct list *es_vtep_list;

	/* List of ES-EVIs associated with this ES */
	struct list *es_evi_list;

	/* List of ES-VRFs associated with this ES */
	struct list *es_vrf_list;

	/* List of MAC-IP VNI paths using this ES as destination -
	 * element is bgp_path_info_extra->es_info
	 * Note: Only local/zebra-added MACIP paths in the VNI
	 * routing table are linked to this list
	 */
	struct list *macip_evi_path_list;

	/* List of MAC-IP paths in the global routing table using this
	 * ES as destination - data is bgp_path_info_extra->es_info
	 * Note: Only non-local/imported MACIP paths in the global
	 * routing table are linked to this list
	 */
	struct list *macip_global_path_list;

	/* Number of remote VNIs referencing this ES */
	uint32_t remote_es_evi_cnt;

	/*
	 * The EAD-per-ES routes that the VNIs have imported, and those among them
	 * that say single-active: the mode of the ES (evpn_es_mode()). Both counts
	 * are of the entries in es_evi_vtep_list, and see below. An input of the words
	 * (bgp_evpn_es_word.h), as all that is const here.
	 */
	const unsigned int ead_es_cnt;
	const unsigned int single_active_cnt;
	/*
	 * This node's ES route is out: it is one of the nodes. Then what its own entry
	 * says of the mode counts too, in single_active_cnt alone.
	 */
	bool member;
	const bool says_single_active;
	/* one of these or a VTEP that is active changed */
	struct bgp_evpn_es_words_segments_item word_mark;

	uint32_t inconsistencies;
	/* there are one or more EVIs whose VTEP list doesn't match
	 * with the ES's VTEP list
	 */
#define BGP_EVPNES_INCONS_VTEP_LIST (1 << 0)

	/* number of es-evi entries whose VTEP list doesn't match
	 * with the ES's
	 */
	uint32_t incons_evi_vtep_cnt;

	/*
	 * [EVPNES_LOCAL] The election of the forwarder (bgp_evpn_df.h): the pass
	 * has to look at all EVIs of the ES, and what the log knows.
	 */
	bool df_marked;
	/* or at these alone: what they are made of is another one */
	struct bgp_evpn_df_marks_head df_marks;
	/*
	 * The word of some EVI is due and held back, or its beginning runs. What ends
	 * the reason for that sets df_retry, and the pass looks at those EVIs again.
	 */
	bool df_waits;
	bool df_retry;
	/*
	 * a word that replaces one from before a restart waits in front of the socket to
	 * zebra, up to this mark (bgp_zebra_evpn_mark()). 0: none does
	 */
	uint64_t df_buffered;
	/* or at the port alone */
	bool df_port_marked;
	/* its local EVIs with df_differs and with df_waits, kept with these */
	unsigned int df_evis_differ, df_evis_wait;
	struct bgp_evpn_df_told df_told;
	/* of zebra's last add (evpn_df_life()) */
	uint64_t df_number;
	/* the last number of zebra that was read, of the segment or of one of its EVIs */
	uint64_t df_newest;
	/*
	 * zebra's port of the segment is locked (lib/evpn_port_step.h), as zebra told it
	 * last. That bgpd says it is free does not make it so: a newer number refuses it.
	 */
	bool port_locked;
	/* what its hosts were asked with last (bgp_evpn_es_hosts_look()) */
	bool hosts_local;
	/* what the last pass said of the port, and how it came to that */
	struct zapi_evpn_es_port port_told;
	bool port_told_set;
	/* port-active, and another node does not say port mode: the VLANs are shared */
	bool port_shared;
	struct evpn_port_facts port_facts;
	/* the others hear of a changed mode, and of what this node heard first */
	struct evpn_df_timer port_wait;
	/* zebra gets the other nodes in front of its first word */
	bool df_peers_due;
	/* what the last pass knew of other nodes, which is of all EVIs */
	bool df_other;
	bool df_sure;
	/* its beginning (evpn_df_first_end()), and the next look at an EVI that waits */
	struct evpn_df_timer df_first;
	struct event *t_df_wait;
	/*
	 * What the ES route says, away while it is not out. While it waits: since when it
	 * could be out, in ms, and the end of the time for the routes of the others.
	 */
	struct evpn_df_own df_own;
	uint64_t df_back;
	struct event *t_df_back;
	/*
	 * What is out for the segment, and what its last step came to. The settings and the
	 * port ask for something else at once, and get it when the EVIs are closed. Written by
	 * bgp_evpn_df_es_step() alone.
	 */
	struct evpn_ho_es out;
	struct evpn_ho_es_out out_step;
	/*
	 * The ES route is out with df_said, or would be with an RD. df_looked: the say by which
	 * the last look at all EVIs found who is elected.
	 */
	bool df_says;
	/* a new zebra left EVIs out, and they stay until it has looked at the port */
	bool evis_left_out;
	struct evpn_df_say df_said, df_looked;
	/* routes of others whose question or answer does not count (bgp_evpn_handover_write()) */
	uint32_t handover_ignored;

	QOBJ_FIELDS;
};
DECLARE_QOBJ_TYPE(bgp_evpn_es);
RB_PROTOTYPE(bgp_es_rb_head, bgp_evpn_es, rb_node, bgp_es_rb_cmp);

/* PE attached to an ES */
struct bgp_evpn_es_vtep {
	struct bgp_evpn_es *es; /* parent ES */
	struct ipaddr vtep_ip;

	char vtep_str[INET6_ADDRSTRLEN];

	uint32_t flags;
	/* Rxed a Type4 route from this PE */
#define BGP_EVPNES_VTEP_ESR	   (1 << 0)

	/* rxed EAD-ES and EAD-EVI in an EVI, so it can be included as a nexthop */
	const bool active;

	uint32_t evi_cnt; /* es_evis referencing this vtep as an active path */

	/* the last word to zebra, or what the replay to a new zebra brings */
	struct evpn_es_vtep_told told;

	/* memory used for adding the entry to es->es_vtep_list */
	struct listnode es_listnode;
};

/* ES-VRF element needed for managing L3 NHGs. It is implicitly created
 * when an ES-EVI is associated with a tenant VRF
 */
struct bgp_evpn_es_vrf {
	struct bgp_evpn_es *es;
	struct bgp *bgp_vrf;

	uint32_t flags;
/* The group for IPv4 hosts is in zebra: it has a member, a VTEP that is active
 * in the ES and has a router MAC in the VRF (bgp_evpn_nhg_member.h)
 */
#define BGP_EVPNES_VRF_NHG_ACTIVE (1 << 0)
/* the one for IPv6 hosts, and for all hosts behind VTEPs with IPv6 addresses */
#define BGP_EVPNES_VRF_V6_NHG_ACTIVE (1 << 1)

	/* memory used for adding the es_vrf to
	 * es_vrf->bgp_vrf->es_vrf_rb_tree
	 */
	RB_ENTRY(bgp_evpn_es_vrf) rb_node;

	/* memory used for linking the es_vrf to es_vrf->es->es_vrf_list */
	struct listnode es_listnode;

	uint32_t nhg_id;
	uint32_t v6_nhg_id;
	/* waits while they are 0 */
	struct bgp_nhg_waiter nhg_waiter;

	/* Number of ES-EVI entries associated with this ES-VRF */
	uint32_t ref_cnt;

	/* bgp_evpn_es_fwd, while the ES is single-active */
	struct list *fwd_list;
};

/*
 * How the hosts of a tenant on a single-active ES are reached that go one way
 * (lib/evpn_es_forward.h). It is there while there is such a host route, also
 * when nobody forwards for them. Its two groups have one member each, so a change
 * of the VTEPs is one message and none about a host. Without the groups each host
 * route names the member itself.
 */
struct bgp_evpn_es_fwd {
	struct bgp_evpn_es_vrf *es_vrf;
	/* made of the next hop of the hosts' EVPN routes, which can be none of the ES's VTEPs */
	struct evpn_es_way way;

	/* for IPv4 and for IPv6 hosts, as in the ES-VRF. 0: it waits for numbers */
	uint32_t nhg_id;
	uint32_t v6_nhg_id;
	struct bgp_nhg_waiter nhg_waiter;
	/* the gateway for them, in zebra's group if there is one. none: nobody forwards */
	struct ipaddr member;
	struct ipaddr v6_member;

	/* the hosts' copies in the VRF (struct bgp_path_evpn_nh_info) */
	struct list *nh_info_list;
	/* memory used for adding it to es_vrf->fwd_list */
	struct listnode es_vrf_listnode;
};

/* ES per-EVI info
 * - ES-EVIs are maintained per-L2-VNI (vpn->es_evi_rb_tree)
 * - ES-EVIs are also linked to the parent ES (es->es_evi_list)
 * - Local ES-EVIs are created by zebra (via config). They are linked to a
 *   per-VNI list (vpn->local_es_evi_list) for quick access
 * - Remote ES-EVIs are created implicitly when a bgp_evpn_es_evi_vtep
 *   references it.
 */
struct bgp_evpn_es_evi {
	struct bgp_evpn_es *es;
	/* Only applicableif EVI_LOCAL */
	struct bgp_evpn_es_frag *es_frag;
	struct evpn_bd *vpn;

	/* ES-EVI flags */
	uint32_t flags;
/* local ES-EVI, created by zebra */
#define BGP_EVPNES_EVI_LOCAL            (1 << 0)
/* created via a remote VTEP imported by BGP */
#define BGP_EVPNES_EVI_REMOTE           (1 << 1)
#define BGP_EVPNES_EVI_INCONS_VTEP_LIST (1 << 2)
/* local ES-EVI from an earlier zebra, not replayed by the new one yet */
#define BGP_EVPNES_EVI_ZEBRA_STALE (1 << 4)
/* its route was held back when the others of the segment went out (bgp_evpn_es_evi_misses()) */
#define BGP_EVPNES_EVI_HELD_BACK (1 << 5)

	/* memory used for adding the es_evi to es_evi->vpn->es_evi_rb_tree */
	RB_ENTRY(bgp_evpn_es_evi) rb_node;
	/* memory used for linking the es_evi to
	 * es_evi->vpn->local_es_evi_list
	 */
	struct listnode l2vni_listnode;
	/* memory used for linking the es_evi to
	 * es_evi->es->es_evi_list
	 */
	struct listnode es_listnode;

	/* memory used for linking the es_evi to
	 * es_evi->es_frag->es_evi_frag_list
	 */
	struct listnode es_frag_listnode;
	/* list of PEs (bgp_evpn_es_evi_vtep) attached to the ES for this VNI */
	struct list *es_evi_vtep_list;

	struct bgp_evpn_es_vrf *es_vrf;

	/* [EVI_LOCAL] what zebra said of the EVI, and was told of the election */
	struct evpn_df_teller df;
	/* the pass has to look at it */
	struct bgp_evpn_df_marks_item df_mark;
	/* the last pass: another node says the other mode, and its word is due and held back */
	bool df_differs;
	bool df_waits;
	/* its wait for the routes of the other nodes */
	struct evpn_df_timer df_wait;
	/* and its VLAN ID, the number of the EVI unless one is set. 0: none */
	vlanid_t df_vid;
	/* [EVI_LOCAL] while the segment is single-active: what it and the others say (bgp_evpn_handover.h) */
	struct bgp_evpn_handover *handover;
};

/* PE attached to an ES for a VNI. This entry is created when an EAD-per-ES
 * or EAD-per-EVI Type1 route is imported into the VNI.
 */
struct bgp_evpn_es_evi_vtep {
	struct bgp_evpn_es_evi *es_evi; /* parent ES-EVI */
	struct ipaddr vtep_ip;

	uint32_t flags;
	/* Rxed an EAD-per-ES route from the PE */
#define BGP_EVPN_EVI_VTEP_EAD_PER_ES  (1 << 0) /* rxed EAD-per-ES */
	/* Rxed an EAD-per-EVI route from the PE */
#define BGP_EVPN_EVI_VTEP_EAD_PER_EVI (1 << 1) /* rxed EAD-per-EVI */
#define BGP_EVPN_EVI_VTEP_EAD         (BGP_EVPN_EVI_VTEP_EAD_PER_ES |\
		BGP_EVPN_EVI_VTEP_EAD_PER_EVI)

	/* VTEP is active i.e. will result in the creation of an es-vtep */
	const bool active;
	/* its EAD-per-ES route says that the ES is single-active */
	const bool single_active;
	/* its EAD-per-EVI route says which node forwards here */
	const struct evpn_ho_said said;

	/* memory used for adding the entry to es_evi->es_evi_vtep_list */
	struct listnode es_evi_listnode;
	struct bgp_evpn_es_vtep *es_vtep;
};

/* A nexthop is created when a path (imported from an EVPN type-2 route)
 * is added to the VRF route table using that nexthop.
 * It is added on first pi reference and removed on last pi deref.
 */
struct bgp_evpn_nh {
	/* backpointer to the VRF */
	struct bgp *bgp_vrf;
	/* nexthop/VTEP IP */
	struct ipaddr ip;
	/* description for easy logging */
	char nh_str[INET6_ADDRSTRLEN];
	struct ethaddr rmac;
	/* pi from which we are pulling the nh RMAC */
	struct bgp_path_info *ref_pi;
	/* List of VRF paths using this nexthop */
	struct list *pi_list;
	/* the L3VNI zebra was told rmac for: the delete says the same name */
	struct zapi_evpn_name told_of;
	uint8_t flags;
/* rmac is chosen, while the VRF has its L3VNI: a new zebra gets it with the L3VNI's add */
#define BGP_EVPN_NH_READY_FOR_ZEBRA (1 << 0)
/* on bgp_mh_info->pend_nh_list */
#define BGP_EVPN_NH_PENDING (1 << 1)
/* zebra was told of it, for told_of */
#define BGP_EVPN_NH_TOLD (1 << 2)
};

/* multihoming information stored in bgp_master */
#define bgp_mh_info (bm->mh_info)
struct bgp_evpn_mh_info {
	/* periodic timer for running background consistency checks */
	struct event *t_cons_check;
	/*
	 * Next hops whose paths changed: the router MAC is chosen again once the
	 * step on the path is over, see bgp_evpn_path_nh_settle()
	 */
	struct list *pend_nh_list;
	struct event *t_nh_settle;
	bool nh_settling;

	/* config knobs for optimizing or interop */
	/* Generate EAD-EVI routes even if the ES is oper-down. This can be
	 * enabled as an optimization to avoid a storm of updates when an ES
	 * link flaps.
	 */
	bool ead_evi_adv_for_down_links;
	/* Enable ES consistency checking */
	bool consistency_checking;
	/* If the Local ES is inactive we advertise the MAC-IP without the
	 * L3 ecomm
	 */
	bool suppress_l3_ecomm_on_inactive_es;
	/* Setup EVPN PE nexthops and their RMAC in bgpd */
	bool bgp_evpn_nh_setup;
};

#define BGP_EVPN_MH_EAD_EVI_RX_DEF true
#define BGP_EVPN_MH_EAD_EVI_TX_DEF true

/* The settings of the domain whose segment es is. */
extern const struct bgp_evpn_settings *bgp_evpn_es_settings(const struct bgp_evpn_es *es);

/****************************************************************************/
static inline int bgp_evpn_is_es_local(struct bgp_evpn_es *es)
{
	return CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL) ? 1 : 0;
}

extern esi_t *zero_esi;
static inline bool bgp_evpn_is_esi_valid(const esi_t *esi)
{
	return !!memcmp(esi, zero_esi, sizeof(esi_t));
}

static inline const esi_t *bgp_evpn_attr_get_esi(const struct attr *attr)
{
	return attr ? bgp_attr_get_esi(attr) : zero_esi;
}

static inline bool bgp_evpn_attr_is_sync(struct attr *attr)
{
	return attr ? !!(bgp_attr_get_es_flags(attr) & (ATTR_ES_PEER_PROXY | ATTR_ES_PEER_ACTIVE))
		    : false;
}

static inline uint32_t bgp_evpn_attr_get_sync_seq(struct attr *attr)
{
	return attr ? bgp_attr_get_mm_sync_seqnum(attr) : 0;
}

static inline bool bgp_evpn_attr_is_active_on_peer(struct attr *attr)
{
	return attr ? !!(bgp_attr_get_es_flags(attr) & ATTR_ES_PEER_ACTIVE) : false;
}

static inline bool bgp_evpn_attr_is_router_on_peer(struct attr *attr)
{
	return attr ? !!(bgp_attr_get_es_flags(attr) & ATTR_ES_PEER_ROUTER) : false;
}

static inline bool bgp_evpn_attr_is_proxy(struct attr *attr)
{
	return attr ? !!(bgp_attr_get_es_flags(attr) & ATTR_ES_PROXY_ADVERT) : false;
}

static inline bool bgp_evpn_local_es_is_active(struct bgp_evpn_es *es)
{
	return CHECK_FLAG(es->flags, BGP_EVPNES_OPER_UP) &&
	       !CHECK_FLAG(es->flags, BGP_EVPNES_WAITS | BGP_EVPNES_BYPASS);
}

/****************************************************************************/
/* The instance a local ES is in. */
extern struct bgp *bgp_evpn_local_es_bgp(const struct bgp_evpn_es *es);
/* Tell zebra all other nodes of es, whether it was told of them or not. */
extern void bgp_evpn_es_peers_say(struct bgp_evpn_es *es);
extern bool evpn_attr_has_route_target(const struct attr *attr);
/* The copy of a received ES route in the table of the ES, for bgp_evpn_import_pass.c alone. */
extern void bgp_evpn_es_copy_write(struct bgp_evpn_es *es, const struct prefix_evpn *p,
				   struct bgp_path_info *parent_pi);
extern void bgp_evpn_es_copy_end(struct bgp_evpn_es *es, struct bgp_path_info *pi);
/*
 * The selections that copies of route, an EVPN route, wait for in tables whose
 * owners select at once: those of the bridge domains and of a segment.
 */
extern void bgp_evpn_waiting_copies_select(const struct bgp_path_info *route);
extern void update_type1_routes_for_evi(struct bgp *bgp, struct evpn_bd *vpn);
extern int delete_global_ead_evi_routes(struct bgp *bgp, struct evpn_bd *vpn);
extern void bgp_evpn_mh_route_update(struct bgp *bgp, struct bgp_evpn_es *es, struct evpn_bd *vpn,
				     afi_t afi, safi_t safi, struct bgp_dest *dest,
				     struct attr *attr, struct bgp_path_info **ri,
				     int *route_changed);
struct evpn_nlri_error;
enum evpn_nlri_pass;
int bgp_evpn_type1_route_process(struct peer *peer, afi_t afi, safi_t safi, struct attr *attr,
				 uint8_t *pfx, int psize, uint32_t addpath_id,
				 enum evpn_nlri_pass pass, struct evpn_nlri_error *err);
int bgp_evpn_type4_route_process(struct peer *peer, afi_t afi, safi_t safi, struct attr *attr,
				 uint8_t *pfx, int psize, uint32_t addpath_id,
				 enum evpn_nlri_pass pass, struct evpn_nlri_error *err);
/* All that one message of zebra says of a local segment: it is taken before anybody is asked. */
extern int bgp_evpn_local_es_add(struct bgp *bgp, esi_t *esi, struct ipaddr originator_ip,
				 enum zapi_evpn_es_link link, uint64_t number, bool bypass,
				 bool locked, uint64_t newest);
extern int bgp_evpn_local_es_del(struct bgp *bgp, esi_t *esi);
extern int bgp_evpn_local_es_evi_add(struct bgp *bgp, esi_t *esi, vni_t vni,
				     const struct zapi_evpn_es_evi *told);
/* The EVI ends at the segment, and its port can be open. */
extern int bgp_evpn_local_es_evi_del(struct bgp *bgp, esi_t *esi, vni_t vni);
/* It has left the port, and zebra saw that none of its frames passes there any more. */
extern int bgp_evpn_local_es_evi_left(struct bgp *bgp, esi_t *esi, vni_t vni);
struct zapi_evpn_es_closed;
struct zapi_nexthop;
extern void bgp_evpn_local_es_evi_closed(struct bgp *bgp, const esi_t *esi,
					 const struct zapi_evpn_es_closed *closed);
/* The A-D per EVI route of a local EVI is there, and it is the VNI's: no goodbye. */
extern bool bgp_evpn_es_evi_is_out(const struct bgp_evpn_es_evi *es_evi);
/* It was held back, and nothing does that any more. */
extern bool bgp_evpn_es_evi_misses(const struct bgp_evpn_es_evi *es_evi);
/* The A-D per EVI route of a local EVI is out as it is now, if it is out at all. */
extern void bgp_evpn_es_evi_say(struct bgp_evpn_es_evi *es_evi);
extern enum zclient_send_status bgp_evpn_remote_es_evi_add(struct bgp *bgp, struct evpn_bd *vpn,
							   const struct prefix_evpn *p,
							   struct bgp_path_info *pi);
extern enum zclient_send_status bgp_evpn_remote_es_evi_del(struct bgp *bgp, struct evpn_bd *vpn,
							   const struct prefix_evpn *p,
							   struct bgp_path_info *pi);
extern void bgp_evpn_mh_init(void);
extern void bgp_evpn_mh_finish(void);
extern void bgp_evpn_mh_zebra_replay_es(struct bgp *bgp, bool vnis_named);
extern void bgp_evpn_mh_zebra_vni_named(struct bgp *bgp, const struct evpn_bd *vpn);
extern void bgp_evpn_mh_zebra_mark_stale(struct bgp *bgp);
extern void bgp_evpn_mh_zebra_sweep_stale(struct bgp *bgp);
extern void bgp_evpn_mh_zebra_replay_vrf(struct bgp *bgp_vrf);
/*
 * The router ID of bgp is about to change: the routes of the fragments of its
 * segments are withdrawn under the RDs it is in. The fragments hold no RD until
 * the pass behind the change (bgp_model_evpn_router_id_changed()).
 */
extern void bgp_evpn_es_router_id_withdraw(struct bgp *bgp);

/*
 * endpoint is the router ID now: the routes of the segments that follow it go
 * under the one before and come under this one.
 */
extern void bgp_evpn_es_endpoint_follow(struct bgp *bgp, const struct ipaddr *endpoint);

/*
 * The fragments' part in the pass of the RDs' numbers (bgp_rd_index.h). The
 * fragments that can have an RD in the EVPN instance evpn (NULL: none), in the
 * order of their ESIs and places, with their wants behind wants. Each other one
 * leaves its RD. A darr of the caller, as wants.
 */
extern struct bgp_evpn_es_frag **bgp_evpn_es_frags_rd_want(bool evpn_on, const struct bgp *evpn,
							   struct bgp_rd_want **wants);
/*
 * Each of them follows its answer: all that lose or change their RD withdraw
 * their routes, then the RDs are written, then the new ones have their routes.
 */
extern void bgp_evpn_es_frags_rd_follow(struct bgp_evpn_es_frag *const *frags,
					const struct bgp_rd_answer *answers);
extern void bgp_evpn_es_end(struct bgp *bgp);
/* The table of the segments of att. fini: each has ended. */
extern void bgp_evpn_es_table_init(struct bgp_evpn_attachment *att);
extern void bgp_evpn_es_table_fini(struct bgp_evpn_attachment *att);
void bgp_evpn_vni_es_init(struct evpn_bd *vpn);
void bgp_evpn_vni_es_cleanup(struct evpn_bd *vpn);
extern void bgp_evpn_vni_es_evi_end(struct evpn_bd *vpn);
void bgp_evpn_es_show_esi(struct vty *vty, esi_t *esi, bool uj);
void bgp_evpn_es_show(struct vty *vty, bool uj, bool detail);
void bgp_evpn_es_evi_show_vni(struct vty *vty, vni_t vni,
		bool uj, bool detail);
void bgp_evpn_es_evi_show(struct vty *vty, bool uj, bool detail);
/* The segment esi of the domain that runs over bgp. NULL: it has none, or there is no domain. */
struct bgp_evpn_es *bgp_evpn_es_find(const struct bgp *bgp, const esi_t *esi);
/* The segments of all domains, and those of them that are local: the one behind es, the first for NULL. */
extern struct bgp_evpn_es *bgp_evpn_es_next(struct bgp_evpn_es *es);
extern struct bgp_evpn_es *bgp_evpn_local_es_next(const struct bgp_evpn_es *es);
extern struct bgp_evpn_es_evi *bgp_evpn_es_evi_find(struct bgp_evpn_es *es, struct evpn_bd *vpn);
extern struct bgp_evpn_es_evi_vtep *bgp_evpn_es_evi_vtep_find(struct bgp_evpn_es_evi *es_evi,
							      struct ipaddr vtep_ip);
/* The routes of a local ES are made those that its state of now wants. */
extern void bgp_evpn_es_settle(struct bgp_evpn_es *es);
/* The same behind a pass of the election, for what its step moves alone. */
extern void bgp_evpn_es_follow(struct bgp_evpn_es *es);
/* The EVIs that a new zebra left out end once it has looked at all that it named. */
extern void bgp_evpn_es_left_out_look(struct bgp_evpn_es *es);
extern void bgp_evpn_vrf_es_init(struct bgp *bgp_vrf);
/*
 * Whether esi is a segment that is local to this node and not in LACP bypass.
 * Asked where it is needed: no route holds the answer (bgp_evpn_es_answer.h).
 */
extern bool bgp_evpn_es_answers_local(const struct bgp *bgp, const esi_t *esi);
/* Not all of the other nodes say the same mode. */
extern bool bgp_evpn_es_mode_mismatch(const struct bgp_evpn_es *es);
/* The last step of whatever can change that answer: its hosts are asked if it is another one. */
extern void bgp_evpn_es_hosts_look(const struct bgp *bgp, const esi_t *esi);
/* Behind a change of what makes the nodes of es active. */
extern void bgp_evpn_es_members_look(struct bgp_evpn_es *es);
extern void bgp_evpn_es_vrf_deref(struct bgp_evpn_es_evi *es_evi);
extern void bgp_evpn_es_vrf_ref(struct bgp_evpn_es_evi *es_evi,
				struct bgp *bgp_vrf);
extern void bgp_evpn_path_mh_info_free(struct bgp_path_mh_info *mh_info);
/* Whether pi is on the list of another segment now, not whether it is on one. */
extern bool bgp_evpn_path_es_link(struct bgp_path_info *pi, vni_t vni, const esi_t *esi);
/*
 * Behind each change of a received route of a host: it is on the list of the
 * segment it belongs to (bgp_evpn_es_host_fate_decide()), whoever imports it.
 */
extern void bgp_evpn_path_es_look(struct bgp_path_info *route);
/*
 * A domain runs over bgp now or leaves it (bgp_evpn_runs_over()). The received
 * routes of hosts join their segments or leave them, and are selected by what the
 * segments are now.
 */
extern void bgp_evpn_es_evpn_changed(struct bgp *bgp);
/* The local segments of bgp end, as when zebra has them no more. The domain leaves it. */
extern void bgp_evpn_local_es_leave(struct bgp *bgp);
/* No received route is on a segment any more. Nothing is selected again. */
extern void bgp_evpn_es_hosts_leave(struct bgp *bgp);
/* pi is or comes from the route of a host on a single-active ES: it alone says where frames go. */
extern bool bgp_evpn_path_es_single_active(struct bgp_path_info *pi);
extern bool bgp_evpn_path_es_use_nhg(struct bgp *bgp_vrf,
				     struct bgp_path_info *pi, uint32_t *nhg_p);
extern unsigned int bgp_evpn_path_es_members(struct bgp_path_info *pi, struct zapi_nexthop *hops,
					     unsigned int max);
extern void bgp_evpn_es_vrf_show(struct vty *vty, bool uj,
				 struct bgp_evpn_es *es);
extern void bgp_evpn_es_vrf_show_esi(struct vty *vty, esi_t *esi, bool uj);
extern bool bgp_evpn_es_add_l3_attrs_ok(const struct bgp *bgp, const esi_t *esi);
extern enum bgp_evpn_es_group bgp_evpn_path_answers_group(struct bgp_path_info *pi,
							  uint32_t *nhg_id);
extern void bgp_evpn_nh_init(struct bgp *bgp_vrf);
extern void bgp_evpn_nh_finish(struct bgp *bgp_vrf);
extern void bgp_evpn_nh_show(struct vty *vty, bool uj);
extern void bgp_evpn_path_nh_add(struct bgp *bgp_vrf, struct bgp_path_info *pi);
extern void bgp_evpn_path_nh_del(struct bgp *bgp_vrf, struct bgp_path_info *pi);
extern void bgp_evpn_path_nh_settle(void);
/*
 * bgp_vrf has its L3VNI, from an add of zebra, or has none any more: zebra is
 * told every next hop there is, or the end of each it was told of.
 */
extern void bgp_evpn_nh_l3vni_changed(struct bgp *bgp_vrf);
extern void bgp_evpn_mh_config_ead_export_rt(struct bgp *bgp, struct ecommunity *ecom, bool del);

void bgp_evpn_vtep_ip_to_attr_nh(const struct ipaddr *vtep_ip, struct attr *attr);
extern void bgp_evpn_switch_ead_evi_rx(struct bgp *bgp);
extern void bgp_evpn_switch_ead_evi_tx(struct bgp *bgp);

/*
 * The writers of two multihoming settings of the process that re-evaluate
 * their readers: the L3 NHG use of the ES host routes, and the EVIs
 * per EAD-ES fragment. Equal to the setting: nothing.
 */
extern void bgp_evpn_mh_use_l3nhg_change(struct bgp_evpn_attachment *att, bool use);
extern void bgp_evpn_mh_evi_per_es_frag_change(struct bgp_evpn_attachment *att, uint32_t limit);

#endif /* _FRR_BGP_EVPN_MH_H */
