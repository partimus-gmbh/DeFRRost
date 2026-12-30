// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP routing information base
 * Copyright (C) 1996, 97, 98, 2000 Kunihiro Ishiguro
 */

#ifndef _QUAGGA_BGP_ROUTE_H
#define _QUAGGA_BGP_ROUTE_H

#include <stdbool.h>

#include "hook.h"
#include "queue.h"
#include "nexthop.h"
#include "typesafe.h"
#include "bgp_table.h"
#include "bgp_addpath_types.h"
#include "bgp_rpki.h"
#include "bgp_path.h"
#include "bgp_copy.h"
#include "bgp_gr_table.h"
#include "bgpd/bgp_dpath_aggregate.h"
#include "bgpd/bgp_select_wait.h"

struct bgp_nexthop_cache;
struct bgp_route_evpn;
struct bgp_unreach_nlri;

/*
 * VRF name, id, and kernel table id for debug output of the form
 * (%s:%u:%u)%pBD. Call only from a debug path: resolving the VRF walks
 * the VRF hash. BGP views have no VRF; the printable instance name is
 * used and the table id is 0.
 */
struct bgp_debug_vrf {
	const char *name;
	vrf_id_t id;
	uint32_t table_id;
};

extern struct bgp_debug_vrf bgp_debug_vrf_get(struct bgp *bgp);
extern struct bgp_debug_vrf bgp_dest_debug_vrf(struct bgp_dest *dest);

enum bgp_show_type {
	bgp_show_type_normal,
	bgp_show_type_regexp,
	bgp_show_type_prefix_list,
	bgp_show_type_access_list,
	bgp_show_type_filter_list,
	bgp_show_type_route_map,
	bgp_show_type_neighbor,
	bgp_show_type_cidr_only,
	bgp_show_type_prefix_longer,
	bgp_show_type_community_alias,
	bgp_show_type_community_all,
	bgp_show_type_community,
	bgp_show_type_community_exact,
	bgp_show_type_community_list,
	bgp_show_type_community_list_exact,
	bgp_show_type_extcommunity,
	bgp_show_type_extcommunity_exact,
	bgp_show_type_lcommunity_all,
	bgp_show_type_lcommunity,
	bgp_show_type_lcommunity_exact,
	bgp_show_type_lcommunity_list,
	bgp_show_type_lcommunity_list_exact,
	bgp_show_type_flap_statistics,
	bgp_show_type_flap_neighbor,
	bgp_show_type_dampend_paths,
	bgp_show_type_damp_neighbor,
	bgp_show_type_detail,
	bgp_show_type_rpki,
	bgp_show_type_aspa,
	bgp_show_type_prefix_version,
	bgp_show_type_self_originated,
};

enum bgp_show_adj_route_type {
	bgp_show_adj_route_advertised,
	bgp_show_adj_route_received,
	bgp_show_adj_route_filtered,
	bgp_show_adj_route_bestpath,
};

struct bgp_aspa_show_filter {
	int direction;
	enum aspa_states state;
};

#define BGP_SHOW_SCODE_HEADER                                                  \
	"Status codes:  s suppressed, d damped, "                              \
	"h history, u unsorted, * valid, > best, = multipath,\n"               \
	"               i internal, r RIB-failure, S Stale, R Removed\n"
#define BGP_SHOW_OCODE_HEADER                                                  \
	"Origin codes:  i - IGP, e - EGP, ? - incomplete\n"
#define BGP_SHOW_NCODE_HEADER "Nexthop codes: @NNN nexthop's vrf id, < announce-nh-self\n"
#define BGP_SHOW_RPKI_HEADER                                                   \
	"RPKI validation codes: V valid, I invalid, N Not found\n\n"
#define BGP_SHOW_HEADER "     Network          Next Hop            Metric LocPrf Weight Path\n"
#define BGP_SHOW_HEADER_WIDE "     Network                                      Next Hop                                  Metric LocPrf Weight Path\n"
#define BGP_SHOW_BGP_LS_PREFIX_CODES_HEADER                                                                                \
	"Prefix codes: E link, V node, T IP reachable route, S SRv6 SID, SP SRTE Policy, u/U unknown\n"                    \
	"              I Identifier, N local node, R remote node, L link, P prefix, S SID, C candidate path\n"             \
	"              L1/L2 ISIS level-1/level-2, O OSPF, O3 OSPFv3, D direct, ST static/peer-node, SR Segment Routing\n" \
	"              a area-ID, l link-ID, t topology-ID, s ISO-ID,\n"                                                   \
	"              c confed-ID/ASN, b bgp-identifier, r router-ID, te te-router-ID, sd SID\n"                          \
	"              i if-address, n nbr-address, o OSPF Route-type, p IP-prefix\n"                                      \
	"              d designated router address, po protocol-origin, f flag\n"                                          \
	"              e endpoint-ip, cl color, as originator-asn oa originator-address\n"                                 \
	"              di discriminator, q bgp-router-ID\n"

/* Maximum number of sids we can process or send with a prefix. */
#define BGP_MAX_SIDS 6

/* Maximum buffer length for storing BGP best path selection reason */
#define BGP_MAX_SELECTION_REASON_STR_BUF 32

/* Error codes for handling NLRI */
#define BGP_NLRI_PARSE_OK				 0
#define BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW		 -2
#define BGP_NLRI_PARSE_ERROR_PREFIX_LENGTH		 -3
#define BGP_NLRI_PARSE_ERROR_PACKET_LENGTH		 -4
#define BGP_NLRI_PARSE_ERROR_LABEL_LENGTH		 -5
#define BGP_NLRI_PARSE_ERROR_EVPN_MISSING_TYPE		 -6
#define BGP_NLRI_PARSE_ERROR_EVPN_TYPE2_SIZE		 -7
#define BGP_NLRI_PARSE_ERROR_EVPN_TYPE3_SIZE		 -8
#define BGP_NLRI_PARSE_ERROR_EVPN_TYPE4_SIZE		 -9
#define BGP_NLRI_PARSE_ERROR_EVPN_TYPE5_SIZE		 -10
#define BGP_NLRI_PARSE_ERROR_FLOWSPEC_IPV6_NOT_SUPPORTED -11
#define BGP_NLRI_PARSE_ERROR_FLOWSPEC_BAD_FORMAT	 -13
#define BGP_NLRI_PARSE_ERROR_ADDRESS_FAMILY		 -14
#define BGP_NLRI_PARSE_ERROR_EVPN_TYPE1_SIZE		 -15
#define BGP_NLRI_PARSE_ERROR				 -32

/* 1. local MAC-IP/type-2 paths in the VNI routing table are linked to the
 * destination ES
 * 2. remote MAC-IP paths in the global routing table are linked to the
 * destination ES
 */
struct bgp_path_es_info {
	/* back pointer to the route */
	struct bgp_path_info *pi;
	vni_t vni;
	/* destination ES */
	struct bgp_evpn_es *es;
	/* memory used for linking the path to the destination ES */
	struct listnode es_listnode;
	uint8_t flags;
/* Path is linked to the VNI list */
#define BGP_EVPN_PATH_ES_INFO_VNI_LIST (1 << 0)
/* Path is linked to the global list */
#define BGP_EVPN_PATH_ES_INFO_GLOBAL_LIST (1 << 1)
};

/* IP paths imported into the VRF from an EVPN route source
 * are linked to the nexthop/VTEP IP
 */
struct bgp_path_evpn_nh_info {
	/* back pointer to the route */
	struct bgp_path_info *pi;
	struct bgp_evpn_nh *nh;
	/* memory used for linking the path to the nexthop */
	struct listnode nh_listnode;
	/* on a single-active segment: how all hosts of the path's VTEP are reached */
	struct bgp_evpn_es_fwd *fwd;
	/* memory used for linking the path to fwd->nh_info_list */
	struct listnode fwd_listnode;
};

struct bgp_path_mh_info {
	struct bgp_path_es_info *es_info;
	struct bgp_path_evpn_nh_info *nh_info;
};

struct bgp_sid_info {
	struct in6_addr sid;
	uint8_t loc_block_len;
	uint8_t loc_node_len;
	uint8_t func_len;
	uint8_t arg_len;
	uint8_t transposition_len;
	uint8_t transposition_offset;
};

/* The kind of object that published a local EVPN route. */
enum bgp_evpn_publisher_kind {
	/* none: no local EVPN publication (a network of the instance) */
	BGP_EVPN_PUBLISHER_NONE = 0,
	/* an L2VNI (struct evpn_bd), numbered by its incarnation */
	BGP_EVPN_PUBLISHER_BD,
	/* an Ethernet segment (struct bgp_evpn_es), numbered by its incarnation */
	BGP_EVPN_PUBLISHER_ES,
	/* a VRF instance (struct bgp), numbered by its generation */
	BGP_EVPN_PUBLISHER_TENANT,
	/* what is left of an EVI that this node gave up (bgp_evpn_farewell.h) */
	BGP_EVPN_PUBLISHER_FAREWELL,
};

/*
 * The object that published a local EVPN route, as a value: its kind and
 * its number, which no other object of the kind has in the life of the
 * process. An object made at the address of a freed one has another
 * value, so it never takes the publications of the freed one. The zero
 * value names none. It holds no pointer (bgp_evpn_publisher_bd() and its
 * siblings make it).
 */
struct bgp_evpn_publisher {
	enum bgp_evpn_publisher_kind kind;
	uint64_t number;
};

static inline bool bgp_evpn_publisher_same(struct bgp_evpn_publisher a, struct bgp_evpn_publisher b)
{
	return a.kind == b.kind && a.number == b.number;
}

/*
 * What a tenant made an IP prefix route from: a path of its unicast table
 * (from_path), or a prefix zebra gave it or default-originate, which have no
 * path. Of the first, link is on the record of that path (bgp_copy.h) while
 * both are in their tables.
 */
struct bgp_path_info_extra_type5 {
	struct bgp_copy_link link;
	bool from_path;
	/*
	 * why it has no gateway IP (enum bgp_evpn_type5_gateway), as it was made:
	 * 0 with one, and for a route that is due to have none
	 */
	uint8_t no_gateway;
};

/* new structure for EVPN */
struct bgp_path_info_extra_evpn {
#define BGP_EVPN_MACIP_TYPE_SVI_IP (1 << 0)
/* a local route from an earlier zebra, not replayed by the new one yet */
#define BGP_EVPN_MACIP_ZEBRA_STALE (1 << 1)
/* a local route that is not announced: another one won (bgp_evpn_own.h) */
#define BGP_EVPN_MACIP_BEATEN (1 << 2)
	/* af specific flags */
	uint16_t af_flags;
	union {
		struct ethaddr mac; /* MAC set here for VNI IP table */
		struct ipaddr ip;   /* IP set here for VNI MAC table */
	} vni_info;
	/* Destination Ethernet Segment links for EVPN MH */
	struct bgp_path_mh_info *mh_info;

	/*
	 * the copy of a received IP prefix route in the VPN table (else NULL):
	 * its link on the record of that route (bgp_evpn_vpn_table.h)
	 */
	struct bgp_copy_link *projection;
	/* an IP prefix route of a tenant (else NULL): what it was made from */
	struct bgp_path_info_extra_type5 *type5;
	/*
	 * the object that published this local route (bgp_evpn.c,
	 * bgp_evpn_mh.c): the L2VNI (struct evpn_bd) of a MAC/IP, IMET or
	 * EAD per EVI route, the Ethernet segment (struct bgp_evpn_es) of an
	 * ES or EAD per ES route, the VRF instance (struct bgp) of an IP
	 * prefix route, with type5. A withdrawal or an update
	 * takes only the path its object published, never one another object
	 * published under the same RD and prefix, nor one an earlier object
	 * published at the same address. Kind none: no publisher.
	 */
	struct bgp_evpn_publisher publisher;
};

/* new structure for flowspec*/
struct bgp_path_info_extra_fs {
	/* presence of FS pbr firewall based entry */
	struct list *bgp_fs_pbr;
	/* presence of FS pbr iprule based entry */
	struct list *bgp_fs_iprule;
};

/* Per-path Reporter TLV storage for SAFI_UNREACH (draft-tantsura-idr-unreachability-safi). */
struct bgp_path_info_extra_unreach {
	struct in_addr reporter; /* BGP Router ID */
	uint32_t reporter_as;	 /* Reporter AS Number (4-octet) */
	uint16_t reason_code;	 /* Sub-TLV Type 1 value */
	uint64_t timestamp;	 /* Sub-TLV Type 2 value */
	bool has_reporter;
	bool has_reporter_as;
	bool has_reason_code;
	bool has_timestamp;
};

/* new structure for vrfleak*/
struct bgp_path_info_extra_vrfleak {
	void *parent; /* parent from global table */
	/*
	 * Original bgp instance for imported routes. Needed for:
	 * 1. Find all routes from a specific vrf for deletion
	 * 2. vrf context of original nexthop
	 *
	 * Store pointer to bgp instance rather than bgp->vrf_id because
	 * bgp->vrf_id is not always valid (or may change?).
	 *
	 * Set to NULL if route is not imported from another bgp instance.
	 */
	struct bgp *bgp_orig;
	/*
	 * Original bgp session to know if the session is a
	 * connected EBGP session or not
	 */
	struct peer *peer_orig;
	/*
	 * A copy leaked between two instances of this router that forwards as
	 * its EVPN source does (bgp_path_forwards_by_evpn()): set by the leak.
	 */
	bool evpn_forwarding;
	/*
	 * This copy on the record of parent (bgp_copy.h): linked by the set
	 * of parent, unlinked by the free of the extra.
	 */
	struct bgp_copy_link link;
};

/* Ancillary information to struct bgp_path_info,
 * used for uncommonly used data (aggregation, MPLS, etc.)
 * and lazily allocated to save memory.
 */
struct bgp_path_info_extra {
	/* Pointer to dampening structure.  */
	struct bgp_damp_info *damp_info;

	/** List of aggregations that suppress this path. */
	struct list *aggr_suppressors;

	/* MPLS label(s) - VNI(s) for EVPN-VxLAN  */
	struct bgp_labels *labels;

	/* timestamp of the rib installation */
	time_t bgp_rib_uptime;

	/*For EVPN*/
	struct bgp_path_info_extra_evpn *evpn;

	/* For flowspec*/
	struct bgp_path_info_extra_fs *flowspec;

	/* SAFI_UNREACH per-path Reporter TLV storage. */
	struct bgp_path_info_extra_unreach *unreach;

	/* For vrf leaking*/
	struct bgp_path_info_extra_vrfleak *vrfleak;

	/* SR-TE Color (set by route-map 'set sr-te color' or derived from
	 * the Color Extended Community via bgp_path_info_get_srte_color()).
	 */
	uint32_t srte_color;
};

struct bgp_mplsvpn_label_nh {
	/* For nexthop per label linked list */
	LIST_ENTRY(bgp_path_info) label_nh_thread;

	/* Back pointer to the bgp label per nexthop structure */
	struct bgp_label_per_nexthop_cache *label_nexthop_cache;
};

struct bgp_mplsvpn_nh_label_bind {
	/* For mplsvpn nexthop label bind linked list */
	LIST_ENTRY(bgp_path_info) nh_label_bind_thread;

	/* Back pointer to the bgp mplsvpn nexthop label bind structure */
	struct bgp_mplsvpn_nh_label_bind_cache *nh_label_bind_cache;
};

struct bgp_path_info {
	/* For linked list. */
	struct bgp_path_info *next;
	struct bgp_path_info *prev;

	/* Hash linkage for pi_hash in bgp_table */
	struct bgp_pi_hash_item pi_hash_link;

	/*
	 * In the list of its next-hop entry, or without one in a list of an
	 * instance (enum bgp_path_nht_by), or in none. Only path_nh_map() and
	 * path_nh_list() write it.
	 */
	LIST_ENTRY(bgp_path_info) nh_thread;

	/* Back pointer to the prefix node */
	struct bgp_dest *net;

	/* Back pointer to the nexthop structure */
	struct bgp_nexthop_cache *nexthop;

	/* Peer structure.  */
	struct peer *peer;

	/* From peer structure */
	struct peer *from;

	/*
	 * Attribute structure. Read through attr. A path in a table changes it
	 * through bgp_path_attr_set(), a path in no table gets it from
	 * bgp_path_info_attr_init(): attr_w is bgp_path.c's own.
	 */
	union {
		struct attr *const attr;
		struct attr *attr_w;
	};

	/* Extra information */
	struct bgp_path_info_extra *extra;

	/* the record of the copies that hold this path, NULL if none (bgp_copy.h) */
	struct bgp_copy_source *copies;

	/* Uptime.  */
	time_t uptime;

	/* reference count */
	int lock;

	/* BGP information status.  */
	/*
	 * BGP information status. Read through flags. A path in a table
	 * changes them through the writers of bgp_path.h by their kind, a
	 * path in no table gets them from bgp_path_info_flags_init():
	 * flags_w is bgp_path.c's own.
	 */
	union {
		const uint32_t flags;
		uint32_t flags_w;
	};
#define BGP_PATH_IGP_CHANGED (1 << 0)
#define BGP_PATH_DAMPED (1 << 1)
#define BGP_PATH_HISTORY       (1 << 2)
#define BGP_PATH_VALID (1 << 4)
#define BGP_PATH_ATTR_CHANGED (1 << 5)
#define BGP_PATH_DMED_CHECK (1 << 6)
#define BGP_PATH_DMED_SELECTED (1 << 7)
#define BGP_PATH_STALE (1 << 8)
#define BGP_PATH_REMOVED (1 << 9)
#define BGP_PATH_COUNTED (1 << 10)
/*
 * A BGP_PATH_MULTIPATH flag is not set on the best path
 * it is set on every other node that is part of ECMP
 * for that particular dest
 */
#define BGP_PATH_MULTIPATH (1 << 11)
#define BGP_PATH_MULTIPATH_CHG (1 << 12)
#define BGP_PATH_RIB_ATTR_CHG (1 << 13)
#define BGP_PATH_ANNC_NH_SELF (1 << 14)
#define BGP_PATH_LINK_BW_CHG (1 << 15)
#define BGP_PATH_ACCEPT_OWN (1 << 16)
#define BGP_PATH_MPLSVPN_LABEL_NH (1 << 17)
#define BGP_PATH_MPLSVPN_NH_LABEL_BIND (1 << 18)
#define BGP_PATH_UNSORTED (1 << 19)
/*
 * BGP_PATH_MULTIPATH_NEW is set on those bgp_path_info
 * nodes that we have decided should possibly be in the
 * ecmp path for a particular dest.  This flag is
 * removed when the bgp_path_info's are looked at to
 * decide on whether or not a bgp_path_info is on
 * the actual ecmp path.
 */
#define BGP_PATH_MULTIPATH_NEW (1 << 20)
/*
 * A copy for evaluation (bgp_path_info_copy_for_eval(), bgp_policy_object.h)
 * of the path that was selected when it was made: never a path in a table,
 * bgp_path_is_selected() reads it.
 */
#define BGP_PATH_COPY_OF_SELECTED (1 << 21)
#define BGP_PATH_UPA                                                                              \
	(1 << 22) /* Route has UPA marking (locally originated or received with UPA ExtCom) */
#define BGP_PATH_UPA_DROP (1 << 23) /* UPA route has D-bit set (drop/blackhole) */
/* Type-5 export was suppressed by skip-evpn-imported. */
#define BGP_PATH_EVPN_TYPE5_SKIP_IMPORTED (1 << 24)
/*
 * A redistributed path held from a session of zebra that went: its source
 * has not sent it again yet. The end of the source's snapshot in the next
 * session withdraws it (bgp_redistribute_sweep()). Not shown.
 */
#define BGP_PATH_REDIST_UNCONFIRMED (1 << 25)
/*
 * A path of an address of a bridge domain whose MAC has the address by an
 * immutable binding: bgp_evpn_immutable_mark().
 */
#define BGP_PATH_EVPN_BOUND (1 << 26)
/*
 * Why a path has BGP_PATH_STALE: a graceful restart of its neighbor keeps it,
 * until it is sent again or the neighbor has sent all. Without this mark an
 * enhanced route refresh waits for it. What the session knows of the restart
 * ends earlier, when it is Established again. Not shown.
 */
#define BGP_PATH_RESTART_KEPT (1 << 27)
/*
 * A copy of the MAC/IP route of an address that has moved to another leaf:
 * bgp_evpn_outdated_mark().
 */
#define BGP_PATH_EVPN_OUTDATED (1 << 28)

	/* BGP route type.  This can be static, RIP, OSPF, BGP etc.  */
	uint8_t type;

	/* When above type is BGP.  This sub type specify BGP sub type
	   information.  */
	uint8_t sub_type;
#define BGP_ROUTE_NORMAL       0
#define BGP_ROUTE_STATIC       1
#define BGP_ROUTE_AGGREGATE    2
#define BGP_ROUTE_REDISTRIBUTE 3
#define BGP_ROUTE_IMPORTED     5        /* from another bgp instance/safi */

	unsigned short instance;

	enum bgp_path_selection_reason reason : 8;

	/*
	 * The version of the neighbor's allow-own-as that receipt accepted the
	 * path with (own_as_judged()), beside reason in one word: there is one
	 * of these for each path.
	 */
	uint32_t own_as_version : OWN_AS_VERSION_BITS;

	/* Addpath identifiers */
	uint32_t addpath_rx_id;
	struct bgp_addpath_info_data tx_addpath;

	union {
		struct bgp_mplsvpn_label_nh blnc;
		struct bgp_mplsvpn_nh_label_bind bmnc;
	} mplsvpn;
};

/*
 * pi is the selected path of its destination (bgp_dest_selected()), or a
 * copy for evaluation of the path that was selected when it was made.
 */
static inline bool bgp_path_is_selected(const struct bgp_path_info *pi)
{
	return (pi->net && pi->net->selected == pi) ||
	       CHECK_FLAG(pi->flags, BGP_PATH_COPY_OF_SELECTED);
}

/* Structure used in BGP path selection */
struct bgp_path_info_pair {
	struct bgp_path_info *old;
	struct bgp_path_info *new;
};

/* BGP static route configuration. */
struct bgp_static {
	/* Backdoor configuration.  */
	int backdoor;

	/* Label index configuration; applies to LU prefixes. */
	uint32_t label_index;
#define BGP_INVALID_LABEL_INDEX   0xFFFFFFFF

	/* Import check status.  */
	uint8_t valid;

	uint16_t encap_tunneltype;

	/* IGP metric. */
	uint32_t igpmetric;

	/* IGP nexthop. */
	struct in_addr igpnexthop;

	/* Atomic set reference count (ie cause of pathlimit) */
	uint32_t atomic;

	/* BGP redistribute route-map.  */
	struct bgp_rmap rmap;

	/* Route Distinguisher */
	struct prefix_rd prd;
	char *prd_pretty;

	/* MPLS label.  */
	mpls_label_t label;

	/* EVPN */
	esi_t *eth_s_id;
	struct ethaddr *router_mac;
	struct prefix gatewayIp;
};

/* Aggreagete address:
 *
 *  advertise-map  Set condition to advertise attribute
 *  as-set         Generate AS set path information
 *  attribute-map  Set attributes of aggregate
 *  route-map      Set parameters of aggregate
 *  summary-only   Filter more specific routes from updates
 *  suppress-map   Conditionally filter more specific routes from updates
 *  <cr>
 */
struct bgp_aggregate {
	/* Summary-only flag. */
	uint8_t summary_only;

	/* AS set generation. */
	uint8_t as_set;

	/* Optional modify flag to override ORIGIN */
	uint8_t origin;

	/** Are there MED mismatches? */
	bool med_mismatched;
	/* MED matching state. */
	/** Did we get the first MED value? */
	bool med_initialized;
	/** Match only equal MED. */
	bool match_med;

	/* Route-map for aggregated route. */
	struct bgp_rmap rmap;

	/* More-specific active routes contributing to this aggregate,
	 * excluding aggregate routes (sub_type == BGP_ROUTE_AGGREGATE).
	 */
	unsigned long count;

	/* Count of routes of origin type incomplete under this aggregate. */
	unsigned long incomplete_origin_count;

	/* Count of routes of origin type egp under this aggregate. */
	unsigned long egp_origin_count;

	/* Hash containing the communities of all the
	 * routes under this aggregate.
	 */
	struct hash *community_hash;

	/* Hash containing the extended communities of all the
	 * routes under this aggregate.
	 */
	struct hash *ecommunity_hash;

	/* Hash containing the large communities of all the
	 * routes under this aggregate.
	 */
	struct hash *lcommunity_hash;

	/* Hash containing the AS-Path of all the
	 * routes under this aggregate.
	 */
	struct hash *aspath_hash;

	/* Aggregate route's community. */
	struct community *community;

	/* Aggregate route's extended community. */
	struct ecommunity *ecommunity;

	/* Aggregate route's large community. */
	struct lcommunity *lcommunity;

	/* Aggregate route's as-path. */
	struct aspath *aspath;

	/* Which domains its contributors have passed (D-PATH) */
	struct bgp_dpath_contributors dpath;

	/** MED value found in current group. */
	uint32_t med_matched_value;

	/**
	 * Test if aggregated address MED of all route match, otherwise
	 * returns `false`. This macro will also return `true` if MED
	 * matching is disabled.
	 */
#define AGGREGATE_MED_VALID(aggregate)                                         \
	(((aggregate)->match_med && !(aggregate)->med_mismatched)              \
	 || !(aggregate)->match_med)

	/** Suppress map (no name when disabled). */
	struct bgp_rmap suppress_map;

	/* UPA (Unreachable Prefix Announcement) state for this aggregate.
	 *
	 * upa_enabled  true when "aggregate-address ... upa" is configured.
	 * upa_drop     true when the D-bit should be set on originated UPAs.
	 * upa_max_routes  per-aggregate cap on simultaneous UPA entries (0=unlimited).
	 * upa_routes   typesafe hash of prefixes currently announced as UPA under this
	 *              aggregate; keyed by prefix, cleaned up in bgp_free_aggregate_info().
	 *
	 * bgp_aggregate_new() uses XCALLOC so all fields default to
	 * false/0/NULL without explicit initialisation.
	 */
	bool upa_enabled;
	bool upa_drop;
	uint32_t upa_max_routes;
	struct bgp_upa_prefix_hash_head upa_routes;
};

#define BGP_NEXTHOP_AFI_FROM_NHLEN(nhlen)                                      \
	((nhlen) < IPV4_MAX_BYTELEN                                            \
		 ? 0                                                           \
		 : ((nhlen) < IPV6_MAX_BYTELEN ? AFI_IP : AFI_IP6))

#define BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr)                                      \
	((attr)->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL ||               \
	 (attr)->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL ||        \
	 (attr)->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL ||              \
	 (attr)->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL)

#define BGP_ATTR_NEXTHOP_AFI_IP6(attr)                                                            \
	(!bgp_attr_exists(attr, BGP_ATTR_NEXT_HOP) && BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr))

#define BGP_PATH_COUNTABLE(BI)                                                 \
	(!CHECK_FLAG((BI)->flags, BGP_PATH_HISTORY)                            \
	 && !CHECK_FLAG((BI)->flags, BGP_PATH_REMOVED))

/* Flags which indicate a route is unusable in some form */
#define BGP_PATH_UNUSEABLE                                                     \
	(BGP_PATH_HISTORY | BGP_PATH_DAMPED | BGP_PATH_REMOVED)
/* Macro to check BGP information is alive or not.  Sadly,
 * not equivalent to just checking previous, because of the
 * sense of the additional VALID flag.
 */
#define BGP_PATH_HOLDDOWN(BI)                                                  \
	(!CHECK_FLAG((BI)->flags, BGP_PATH_VALID)                              \
	 || CHECK_FLAG((BI)->flags, BGP_PATH_UNUSEABLE))

#define DISTRIBUTE_IN_NAME(F)   ((F)->dlist[FILTER_IN].name)
#define DISTRIBUTE_IN(F)	bgp_dlist_list(&(F)->dlist[FILTER_IN])
#define DISTRIBUTE_OUT_NAME(F)  ((F)->dlist[FILTER_OUT].name)
#define DISTRIBUTE_OUT(F)	bgp_dlist_list(&(F)->dlist[FILTER_OUT])

#define PREFIX_LIST_IN_NAME(F)  ((F)->plist[FILTER_IN].name)
#define PREFIX_LIST_IN(F)	bgp_plist_list(&(F)->plist[FILTER_IN])
#define PREFIX_LIST_OUT_NAME(F) ((F)->plist[FILTER_OUT].name)
#define PREFIX_LIST_OUT(F)	bgp_plist_list(&(F)->plist[FILTER_OUT])

#define FILTER_LIST_IN_NAME(F)  ((F)->aslist[FILTER_IN].name)
#define FILTER_LIST_IN(F)	bgp_aslist_list(&(F)->aslist[FILTER_IN])
#define FILTER_LIST_OUT_NAME(F) ((F)->aslist[FILTER_OUT].name)
#define FILTER_LIST_OUT(F)	bgp_aslist_list(&(F)->aslist[FILTER_OUT])

#define ROUTE_MAP_IN_NAME(F)    ((F)->map[RMAP_IN].name)
#define ROUTE_MAP_IN(F)		bgp_rmap_map(&(F)->map[RMAP_IN])
#define ROUTE_MAP_OUT_NAME(F)   ((F)->map[RMAP_OUT].name)
#define ROUTE_MAP_OUT(F)	bgp_rmap_map(&(F)->map[RMAP_OUT])

#define UNSUPPRESS_MAP_NAME(F)  ((F)->usmap.name)
#define UNSUPPRESS_MAP(F)	bgp_rmap_map(&(F)->usmap)

#define ADVERTISE_MAP_NAME(F) ((F)->advmap.amap.name)
#define ADVERTISE_MAP(F)      bgp_rmap_map(&(F)->advmap.amap)

#define ADVERTISE_CONDITION(F)	((F)->advmap.condition)

#define CONDITION_MAP_NAME(F) ((F)->advmap.cmap.name)
#define CONDITION_MAP(F)      bgp_rmap_map(&(F)->advmap.cmap)

/* path PREFIX (addpath rxid NUMBER) */
#define PATH_ADDPATH_STR_BUFFER PREFIX2STR_BUFFER + 32

#define BGP_PATH_INFO_NUM_LABELS(pi)                                           \
	((pi) && (pi)->extra && (pi)->extra->labels                            \
		 ? (pi)->extra->labels->num_labels                             \
		 : 0)

enum bgp_path_type {
	BGP_PATH_SHOW_ALL,
	BGP_PATH_SHOW_BESTPATH,
	BGP_PATH_SHOW_MULTIPATH
};

/* meta-queue structure:
 * sub-queue 0: soo routes
 * sub-queue 1: other routes
 */
#define MQ_SIZE 3

/* For checking that an object has already queued in some sub-queue */
#define MQ_BIT_MASK ((1 << MQ_SIZE) - 1)

struct meta_queue {
	STAILQ_HEAD(bgp_dest_queue, bgp_dest) * subq[MQ_SIZE];
	uint32_t size; /* sum of lengths of all subqueues */
	struct bgp_select_wait wait;
};

/*
 * When the update-delay expires, BGP inserts an EOIU (End-Of-Initial-Update) marker
 * into the BGP_PROCESS_QUEUE_EOIU_MARKER meta queue. This meta queue holds only
 * bgp_dest structures. To process the EOIU marker, we need to call bgp_process_main_one()
 * on the corresponding BGP instance. Since the marker itself isn't a real route
 * (a dummy dest is created for this) and doesn't inherently carry the BGP instance pointer,
 * we store the struct bgp pointer in the dest->info field. This ensures that, when processing
 * the EOIU marker, we have the necessary context (the relevant BGP instance) available.
 */
struct bgp_eoiu_info {
	struct bgp *bgp;
};

/*
 * Meta Q's specific names
 */
enum meta_queue_indexes {
	META_QUEUE_EARLY_ROUTE,
	META_QUEUE_OTHER_ROUTE,
	META_QUEUE_EOIU_MARKER,
};

static inline void bgp_bump_version(struct bgp_dest *dest)
{
	dest->version = bgp_table_next_version(bgp_dest_table(dest));
}

/*
 * The families whose selected routes are routes of a table of zebra: zebra
 * answers for each whether it is installed. Labeled unicast is selected in the
 * unicast table.
 */
static inline bool bgp_zebra_route_safi(safi_t safi)
{
	return safi == SAFI_UNICAST || safi == SAFI_MULTICAST || safi == SAFI_LABELED_UNICAST;
}

/*
 * The families whose selection goes to zebra: those, and flowspec, whose rules
 * go as policy routing, without an answer for the rule.
 */
static inline int bgp_fibupd_safi(safi_t safi)
{
	return bgp_zebra_route_safi(safi) || safi == SAFI_FLOWSPEC;
}

/* Whether a route of the family is advertised only after zebra installed it. */
static inline bool bgp_waits_for_fib(struct bgp *bgp, safi_t safi)
{
	return bgp_zebra_route_safi(safi) && BGP_SUPPRESS_FIB_ENABLED(bgp);
}

/* Flag if the route path's family matches params. */
static inline bool is_pi_family_matching(const struct bgp_path_info *pi, afi_t afi, safi_t safi)
{
	struct bgp_table *table;
	struct bgp_dest *dest;

	dest = pi->net;
	if (!dest)
		return false;
	table = bgp_dest_table(dest);
	if (table &&
	    table->afi == afi &&
	    table->safi == safi)
		return true;
	return false;
}

extern struct bgp_path_info_extra *bgp_path_info_extra_get(struct bgp_path_info *path);

/*
 * The path for a route-map whose set clauses the configuration refuses. Any
 * other gets a struct bgp_policy_object, in which a set clause finds all parts.
 */
static inline void prep_for_rmap_apply(struct bgp_path_info *dst_pi,
				       struct bgp_path_info_extra *dst_pie, struct bgp_dest *dest,
				       struct bgp_path_info *src_pi, struct peer *peer,
				       struct peer *from, struct attr *attr)
{
	memset(dst_pi, 0, sizeof(struct bgp_path_info));
	memset(dst_pie, 0, sizeof(struct bgp_path_info_extra));
	dst_pi->peer = peer;
	dst_pi->from = from;
	bgp_path_info_attr_init(dst_pi, attr);
	dst_pi->net = dest;
	dst_pi->extra = dst_pie;
	if (src_pi) {
		bgp_path_info_flags_copy(dst_pi, src_pi);
		dst_pi->type = src_pi->type;
		dst_pi->sub_type = src_pi->sub_type;
		/* for bgp_path_igp_metric() to read by: dst_pi is on no list of the entry */
		dst_pi->nexthop = src_pi->nexthop;
		if (src_pi->extra)
			memcpy(dst_pie, src_pi->extra, sizeof(struct bgp_path_info_extra));
	}
}

static inline void bgp_path_info_extra_propagate(struct bgp_path_info *dst_bpi,
						 const struct bgp_path_info *src_bpi)
{
	uint32_t src_srte_color;

	if (!src_bpi || !dst_bpi)
		return;

	src_srte_color = src_bpi->extra ? src_bpi->extra->srte_color : 0;
	if (src_srte_color || (dst_bpi->extra && dst_bpi->extra->srte_color))
		bgp_path_info_extra_get(dst_bpi)->srte_color = src_srte_color;
}

static inline bool bgp_path_info_extra_same(const struct bgp_path_info *old_bpi,
					    const struct bgp_path_info *new_bpi)
{
	uint32_t old_srte_color = old_bpi && old_bpi->extra ? old_bpi->extra->srte_color : 0;
	uint32_t new_srte_color = new_bpi && new_bpi->extra ? new_bpi->extra->srte_color : 0;

	return old_srte_color == new_srte_color;
}

static inline bool bgp_check_advertise(struct bgp *bgp, struct bgp_dest *dest,
				       safi_t safi)
{
	return (!(bgp_waits_for_fib(bgp, safi) &&
		  CHECK_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING) &&
		  (!bgp_option_check(BGP_OPT_NO_FIB))));
}

/*
 * If we have a fib result and it failed to install( or was withdrawn due
 * to better admin distance we need to send down the wire a withdrawal.
 * This function assumes that bgp_check_advertise was already returned
 * as good to go.
 */
static inline bool bgp_check_withdrawal(struct bgp *bgp, struct bgp_dest *dest,
					safi_t safi)
{
	struct bgp_path_info *pi, *selected = NULL;

	if (!bgp_waits_for_fib(bgp, safi))
		return false;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (bgp_path_is_selected(pi)) {
			selected = pi;
			continue;
		}

		if (pi->sub_type != BGP_ROUTE_NORMAL)
			return true;
	}

	/*
	 * pi is selected and bgp is dealing with a static route
	 * ( ie a network statement of some sort ).  FIB installed
	 * is irrelevant
	 *
	 * I am not sure what the above for loop is wanted in this
	 * manner at this point.  But I do know that if I have
	 * a static route that is selected and it's the one
	 * being checked for should I withdrawal we do not
	 * want to withdraw the route on installation :)
	 */
	if (selected && selected->sub_type == BGP_ROUTE_STATIC)
		return false;

	if (CHECK_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED))
		return false;

	return true;
}

/* called before bgp_process() */
DECLARE_HOOK(bgp_process,
	     (struct bgp *bgp, afi_t afi, safi_t safi, struct bgp_dest *bn,
	      struct peer *peer, bool withdraw),
	     (bgp, afi, safi, bn, peer, withdraw));

/* whether a component other than soft-reconfiguration inbound needs the
 * peer's Adj-RIB-In to be maintained (e.g. BMP pre-policy monitoring)
 */
DECLARE_HOOK(bgp_adj_in_needed, (struct peer *peer, afi_t afi, safi_t safi), (peer, afi, safi));

/*
 * The selected path of bn changed from old_route to new_route. bgp is the
 * instance that owns bn's table and selected: a selected path can carry the
 * peer of another instance, whose instance is not the RIB's.
 */
DECLARE_HOOK(bgp_route_update,
	     (struct bgp *bgp, afi_t afi, safi_t safi, struct bgp_dest *bn,
	      struct bgp_path_info *old_route, struct bgp_path_info *new_route),
	     (bgp, afi, safi, bn, old_route, new_route));

extern int bgp_pi_hash_cmp(const struct bgp_path_info *p1, const struct bgp_path_info *p2);
extern uint32_t bgp_pi_hash_hashfn(const struct bgp_path_info *pi);

DECLARE_HASH(bgp_pi_hash, struct bgp_path_info, pi_hash_link, bgp_pi_hash_cmp, bgp_pi_hash_hashfn);

/* UPA prefix hash - for tracking unreachable prefixes */
extern int bgp_upa_prefix_cmp(const struct bgp_upa_prefix_entry *e1,
			      const struct bgp_upa_prefix_entry *e2);
extern uint32_t bgp_upa_prefix_hashfn(const struct bgp_upa_prefix_entry *entry);

DECLARE_HASH(bgp_upa_prefix_hash, struct bgp_upa_prefix_entry, hash_link, bgp_upa_prefix_cmp,
	     bgp_upa_prefix_hashfn);

/* BGP show options */
#define BGP_SHOW_OPT_JSON (1 << 0)
#define BGP_SHOW_OPT_WIDE (1 << 1)
#define BGP_SHOW_OPT_AFI_ALL (1 << 2)
#define BGP_SHOW_OPT_AFI_IP (1 << 3)
#define BGP_SHOW_OPT_AFI_IP6 (1 << 4)
#define BGP_SHOW_OPT_ESTABLISHED (1 << 5)
#define BGP_SHOW_OPT_FAILED (1 << 6)
#define BGP_SHOW_OPT_JSON_DETAIL (1 << 7)
#define BGP_SHOW_OPT_TERSE (1 << 8)
#define BGP_SHOW_OPT_ROUTES_DETAIL (1 << 9)
#define BGP_SHOW_OPT_INTERNAL_DATA (1 << 10)

/* Prototypes. */
extern void bgp_rib_remove(struct bgp_dest *dest, struct bgp_path_info *pi,
			   struct peer *peer, afi_t afi, safi_t safi);
/*
 * A path of a neighbor goes, whoever takes it: with all that was made of it,
 * and with its removal from the RIB.
 */
extern void bgp_received_path_end(struct bgp_path_info *pi);
/* accept-own's condition on a route peer sent (RFC 7611) */
extern bool bgp_accept_own_eligible(struct peer *peer, afi_t afi, safi_t safi, struct attr *attr);
extern void bgp_process_queue_init(struct bgp *bgp);
extern void bgp_route_init(void);
extern void bgp_route_finish(void);
extern void bgp_cleanup_routes(struct bgp *bgp);
extern void bgp_free_aggregate_info(struct bgp_aggregate *aggregate);
extern void bgp_announce_route(struct peer *peer, afi_t afi, safi_t safi,
			       bool force);
extern void bgp_stop_announce_route_timer(struct peer_af *paf);
extern void bgp_announce_route_all(struct peer *peer);
extern void bgp_default_originate(struct peer *peer, afi_t afi, safi_t safi);
extern void bgp_default_originate_config(struct peer *peer, afi_t afi, safi_t safi);
extern void bgp_default_originate_unconfig(struct peer *peer, afi_t afi, safi_t safi);
extern void bgp_soft_reconfig_table_task_cancel(const struct bgp *bgp,
						const struct bgp_table *table,
						const struct peer *peer);

/*
 * If this peer is configured for soft reconfig in then do the work
 * and return true.  If it is not return false; and do nothing
 */
extern bool bgp_soft_reconfig_in(struct peer *peer, afi_t afi, safi_t safi);
/* What a clear of a peer's routes does with each path */
enum bgp_clear_disposition {
	/*
	 * Remove it, or keep it as stale while a graceful restart or an
	 * enhanced route refresh of the peer is under way
	 */
	BGP_CLEAR_REMOVE_OR_STALE,
	/* Remove it, whatever the peer's session is doing */
	BGP_CLEAR_REMOVE,
};

extern void bgp_clear_route(struct peer *peer, afi_t afi, safi_t safi);
/*
 * bgp_clear_route() for routes that must go (RFC 4760 section 7,
 * peer_af_rx_disable()): none is kept as stale. The disposition travels
 * with each queued node, so the worker does not ask the session again.
 */
extern void bgp_clear_route_remove(struct peer *peer, afi_t afi, safi_t safi);
extern void bgp_clear_route_all(struct peer *peer);
extern bool bgp_clear_node_queue_drain(struct peer *peer);
/* Clear routes for a batch of peers */
void bgp_clear_route_batch(struct bgp_clearing_info *cinfo);

extern bool bgp_adj_in_needed(struct peer *peer, afi_t afi, safi_t safi);
extern bool bgp_adj_in_kept(struct peer *peer, afi_t afi, safi_t safi);
/*
 * Whether the storage setting of afi, safi (keep-pre-policy-routes) is the
 * one of the stored routes of its RIB: safi is the wire family the peer
 * has there (bgp_peer_rx_safi()). The other one of unicast and labeled
 * unicast stores nothing and has no input to ask for again.
 */
extern bool bgp_adj_in_slot_stores(const struct peer *peer, afi_t afi, safi_t safi);
extern void bgp_clear_adj_in(struct peer *peer, afi_t afi, safi_t safi);
/* pi is a route peer sent in the family of its RIB, not a copy of one of another RIB. */
extern bool bgp_path_sent_by(const struct bgp_path_info *pi, const struct peer *peer);
extern void bgp_clear_stale_route(struct peer *peer, afi_t afi, safi_t safi);
extern void bgp_set_stale_route(struct peer *peer, afi_t afi, safi_t safi);
extern bool bgp_outbound_policy_exists(struct peer *peer, struct bgp_filter *filter);
extern bool bgp_inbound_policy_exists(struct peer *peer, struct bgp_filter *filter);

extern struct bgp_dest *bgp_afi_node_get(struct bgp_table *table, afi_t afi, safi_t safi,
					 const struct prefix *p, const struct prefix_rd *prd);
extern struct bgp_path_info *bgp_path_info_lock(struct bgp_path_info *path);
extern struct bgp_path_info *bgp_path_info_unlock(struct bgp_path_info *path);
extern bool bgp_path_info_nexthop_changed(struct bgp_path_info *pi,
					  struct peer *to, afi_t afi);
/*
 * The labels pi of dest goes to `to` with as it is now, at most
 * BGP_MAX_LABELS. attr is what goes with them (NULL: not known yet), with
 * the EVPN labels the outbound route-map set. A local label that is not
 * allocated yet is MPLS_INVALID_LABEL in labels[0].
 */
/*
 * What the module rpki says: an enum rpki_states of the prefix, an enum
 * aspa_states of the AS path in a direction (BGP_ASPA_). 0 without the module.
 */
extern int bgp_prefix_rpki_state(struct peer *peer, struct attr *attr, const struct prefix *prefix);
extern int bgp_path_aspa_state(struct peer *peer, struct attr *attr, int direction);
extern void bgp_path_adv_labels(struct bgp_dest *dest, struct bgp_path_info *pi, struct peer *to,
				afi_t afi, safi_t safi, const struct attr *attr,
				mpls_label_t *labels, uint8_t *num_labels);
/*
 * The flag l3vpn-multi-domain-switching of ifp changed: the MPLS VPN
 * destinations whose selected path resolves over ifp are processed again.
 */
struct interface;
extern void bgp_mplsvpn_nh_label_bind_ifp_changed(struct interface *ifp);
extern struct bgp_path_info *bgp_get_imported_bpi_ultimate(struct bgp_path_info *info);
extern void bgp_path_info_extra_free(struct bgp_path_info_extra **extra);
/*
 * pi (its extra->vrfleak made) leaked from parent as a copy of kind, a VPN
 * export copy with its transport (0 for the other kinds).
 * bgp_path_info_extra_free() releases it
 */
extern void bgp_path_info_leak_parent_set(struct bgp_path_info *pi, struct bgp_path_info *parent,
					  enum bgp_copy_kind kind, uint8_t transport);
extern struct bgp_path_info_extra *
bgp_path_info_extra_get(struct bgp_path_info *path);
extern struct bgp_path_info_extra *bgp_evpn_path_info_extra_get(struct bgp_path_info *path);
/* path, which has no EVPN extra yet, is an IP prefix route of a tenant. */
/* path becomes the copy of an IP prefix route in the VPN table, its link is on no record yet. */
extern struct bgp_copy_link *bgp_path_info_projection_new(struct bgp_path_info *path);
extern struct bgp_path_info_extra_type5 *bgp_path_info_type5_new(struct bgp_path_info *path,
								 bool from_path);
extern bool bgp_path_info_has_valid_label(const struct bgp_path_info *path);
struct bgp_attr_srv6_service;
extern void bgp_path_info_srv6_sid_transposed(const struct prefix *p, struct bgp_path_info *pi,
					      struct bgp_attr_srv6_service *srv6_service,
					      uint8_t type, safi_t safi, struct in6_addr *sid);
extern void bgp_path_info_path_with_addpath_rx_str(struct bgp_path_info *pi,
						   char *buf, size_t buf_len);
extern bool bgp_path_info_labels_same(const struct bgp_path_info *bpi,
				      const mpls_label_t *label, uint32_t n);

extern int bgp_nlri_parse_ip(struct peer *peer, struct attr *attr, struct bgp_nlri *packet);

extern bool bgp_maximum_prefix_overflow(struct peer *peer, afi_t afi, safi_t safi, int always);
/*
 * The check of the family's prefix limit waits for the end of an inbound
 * replay (PEER_STATUS_PREFIX_DEFERRED): every check holds off, the one
 * per UPDATE and the one a later commit asks for, and the end (of the walk of the stored routes, or the EoRR or the stale
 * timer of an enhanced route refresh) checks once. A session that goes
 * down ends it without a check (bgp_stop() clears af_sflags).
 */
extern void bgp_maximum_prefix_defer(struct peer *peer, afi_t afi, safi_t safi);
extern void bgp_maximum_prefix_defer_end(struct peer *peer, afi_t afi, safi_t safi);

extern void bgp_redistribute_add(struct bgp *bgp, struct prefix *p, const union g_addr *nexthop,
				 ifindex_t ifindex, enum nexthop_types_t nhtype, uint8_t distance,
				 enum blackhole_type bhtype, uint32_t metric, uint8_t type,
				 unsigned short instance, route_tag_t tag,
				 uint32_t seg6local_action,
				 const struct seg6local_context *seg6local_ctx);
extern void bgp_redistribute_delete(struct bgp *bgp, struct prefix *p, uint8_t type,
				    unsigned short instance);
extern void bgp_redistribute_withdraw(struct bgp *bgp, afi_t afi, int type,
				      unsigned short instance);
extern void bgp_redistribute_unconfirm(struct bgp *bgp);
extern void bgp_redistribute_sweep(struct bgp *bgp, afi_t afi, int type, unsigned short instance);

extern void bgp_static_add(struct bgp *bgp);
extern void bgp_static_delete(struct bgp *bgp);
extern void bgp_address_family_distance_delete(struct bgp *bgp);
extern void bgp_static_redo_import_check(struct bgp *bgp);
extern void bgp_purge_static_redist_routes(struct bgp *bgp);
/*
 * Whether pi is the path of a network of bgp: this node's static path that
 * no L2VNI, Ethernet segment or IP-VRF published.
 */
extern bool bgp_path_is_network(const struct bgp *bgp, const struct bgp_path_info *pi);
extern void bgp_static_update(struct bgp *bgp, const struct prefix *p,
			      struct bgp_static *s, afi_t afi, safi_t safi);
extern void bgp_static_withdraw(struct bgp *bgp, const struct prefix *p, afi_t afi, safi_t safi,
				const struct prefix_rd *prd);

/* this is primarily for MPLS-VPN */
extern void bgp_update(struct peer *peer, const struct prefix *p,
		       uint32_t addpath_id, struct attr *attr, afi_t afi,
		       safi_t safi, int type, int sub_type,
		       struct prefix_rd *prd, mpls_label_t *label,
		       uint8_t num_labels, int soft_reconfig,
		       struct bgp_route_evpn *evpn,
		       struct bgp_unreach_nlri *unreach);
extern void bgp_withdraw(struct peer *peer, const struct prefix *p,
			 uint32_t addpath_id, afi_t afi, safi_t safi, int type,
			 int sub_type, struct prefix_rd *prd,
			 mpls_label_t *label, uint8_t num_labels);
/*
 * A received L3VPN route comes in the encapsulation that is configured for its
 * neighbor. True for every other path.
 */
extern bool bgp_path_encapsulation_accepted(const struct bgp_path_info *pi);
extern void bgp_update_check_valid_flags(struct peer *peer, struct bgp_dest *dest, afi_t afi,
					 safi_t safi, struct bgp_path_info *pi, bool accept_own);

/*
 * Add a route to be processed for bgp bestpath through the bgp
 * workqueue.  This route is added to the end of all other routes
 * queued for processing
 *
 * bgp_process_early adds the route for processing at the beginning
 * of the current queue for processing.
 *
 * The route is queued on the instance that owns the table of dest, not
 * on bgp.
 *
 * pi is the path of dest that has changed, one call for each of several, or
 * NULL where no path has. While the selection of dest is deferred only pi is
 * asked for its IP prefix route (bgp_evpn_type5_dest_deferred()): another path
 * that changed would keep an old one until the deferral ends.
 */
extern void bgp_process(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
			afi_t afi, safi_t safi);
/* the labeled-unicast labels of afi after a change of what decides them */
extern void bgp_lu_labels_update(struct bgp *bgp, afi_t afi);

extern void bgp_process_early(struct bgp *bgp, struct bgp_dest *dest,
			      struct bgp_path_info *pi, afi_t afi, safi_t safi);

/*
 * Add an end-of-initial-update marker to the process queue. This is just a
 * queue element with NULL bgp node.
 */
extern void bgp_add_eoiu_mark(struct bgp *bgp);
extern void bgp_config_write_table_map(struct vty *vty, struct bgp *bgp, afi_t afi, safi_t safi);
extern void bgp_config_write_network(struct vty *vty, struct bgp *bgp, afi_t afi, safi_t safi);
extern void bgp_config_write_distance(struct vty *vty, struct bgp *bgp, afi_t afi, safi_t safi);

extern void bgp_aggregate_delete(struct bgp *bgp, const struct prefix *p,
				 afi_t afi, safi_t safi,
				 struct bgp_aggregate *aggregate);
extern bool bgp_aggregate_route(struct bgp *bgp, const struct prefix *p,
				afi_t afi, safi_t safi,
				struct bgp_aggregate *aggregate);
extern void bgp_aggregate_route_all(struct bgp *bgp);
/* bgp has got its domain id of D-PATH, or lost it: which contributors are suppressed */
extern void bgp_aggregate_domain_changed(struct bgp *bgp);
extern void bgp_aggregate_increment(struct bgp *bgp, const struct prefix *p,
				    struct bgp_path_info *path, afi_t afi,
				    safi_t safi);
extern void bgp_aggregate_decrement(struct bgp *bgp, const struct prefix *p,
				    struct bgp_path_info *path, afi_t afi,
				    safi_t safi);

extern uint8_t bgp_distance_apply(const struct prefix *p,
				  struct bgp_path_info *path, afi_t afi,
				  safi_t safi, struct bgp *bgp);

/*
 * What the commands of an address family share with bgp_af_cfg.c, moved
 * out of static in bgp_route.c. The distances of an IP source prefix are
 * held per instance and family, in bgp->distance_table[afi][safi].
 */
struct bgp_distance {
	/* Distance value for the IP source prefix. */
	uint8_t distance;

	/* the routes that it is for, every one while none is configured */
	struct bgp_dlist access_list;
};

extern struct bgp_distance *bgp_distance_new(void);
extern void bgp_distance_free(struct bgp_distance *bdistance);
extern struct bgp_static *bgp_static_new(void);
extern void bgp_static_free(struct bgp_static *bgp_static);
extern struct bgp_aggregate *bgp_aggregate_new(void);
extern void bgp_aggregate_install(struct bgp *bgp, afi_t afi, safi_t safi, const struct prefix *p,
				  uint8_t origin, struct aspath *aspath,
				  struct community *community, struct ecommunity *ecommunity,
				  struct lcommunity *lcommunity, uint8_t atomic_aggregate,
				  struct bgp_aggregate *aggregate);
extern void bgp_announce_routes_distance_update(struct bgp *bgp, afi_t update_afi,
						safi_t update_safi);
extern bool bgp_aggregate_cmp_params(struct bgp_aggregate *aggregate, const char *rmap,
				     uint8_t summary_only, uint8_t as_set, uint8_t origin,
				     bool match_med, const char *suppress_map, bool upa_enabled,
				     bool upa_drop, uint32_t upa_max_routes);
/* The as_set of an aggregate (declared here for bgp_af_cfg.c). */
#define AGGREGATE_AS_SET   1
#define AGGREGATE_AS_UNSET 0

extern struct bgp_path_info *info_make(int type, int sub_type,
				       unsigned short instance,
				       struct peer *peer, struct attr *attr,
				       struct bgp_dest *dest);

extern void route_vty_out(struct vty *vty, const struct prefix *p, struct bgp_path_info *path,
			  int display, struct attr *attr, safi_t safi, json_object *json_paths,
			  bool wide, char *rd_str);
extern void route_vty_out_tag(struct vty *vty, const struct prefix *p,
			      struct bgp_path_info *path, int display,
			      safi_t safi, json_object *json);
extern void route_vty_out_tmp(struct vty *vty, struct bgp *bgp,
			      struct bgp_dest *dest, const struct prefix *p,
			      struct attr *attr, safi_t safi, bool use_json,
			      json_object *json_ar, bool wide);
extern void route_vty_out_overlay(struct vty *vty, const struct prefix *p,
				  struct bgp_path_info *path, int display,
				  json_object *json);

extern void bgp_notify_conditional_adv_scanner(struct update_subgroup *subgrp);

extern bool subgroup_process_announce_selected(struct update_subgroup *subgrp,
					       struct bgp_path_info *selected,
					       struct bgp_dest *dest, afi_t afi, safi_t safi,
					       uint32_t addpath_tx_id);

extern bool subgroup_announce_check(struct bgp_dest *dest, struct bgp_path_info *pi,
				    struct update_subgroup *subgrp, const struct prefix *p,
				    struct attr *attr);
/*
 * The advertise-map amap of peer permits pi, the path of dest, as
 * subgroup_announce_check() decides it: on the attributes pi was received
 * with and the neighbor it came from.
 */
extern bool bgp_advmap_permits(struct route_map *amap, struct peer *peer, struct bgp_dest *dest,
			       struct bgp_path_info *pi);

/* for encap/vpn */
extern struct bgp_dest *bgp_safi_node_lookup(struct bgp_table *table, safi_t safi,
					     const struct prefix *p, const struct prefix_rd *prd);

extern void bgp_attr_add_llgr_community(struct attr *attr);
extern void bgp_attr_add_gshut_community(struct attr *attr);

/*
 * Whether the selection of bgp sets pi aside: its peer left Established and no
 * graceful restart retains its paths.
 */
extern bool bgp_path_peer_down(const struct bgp *bgp, const struct bgp_path_info *pi);
extern void bgp_best_selection(struct bgp *bgp, struct bgp_dest *dest,
			       struct bgp_maxpaths_cfg *mpath_cfg,
			       struct bgp_path_info_pair *result, afi_t afi,
			       safi_t safi);
extern void bgp_zebra_clear_route_change_flags(struct bgp_dest *dest);
extern bool bgp_zebra_has_route_changed(struct bgp_path_info *selected);

extern void route_vty_out_detail_header(struct vty *vty, struct bgp *bgp,
					struct bgp_dest *dest,
					const struct prefix *p,
					const struct prefix_rd *prd, afi_t afi,
					safi_t safi, json_object *json,
					bool incremental_print,
					bool local_table);
extern void route_vty_out_detail(struct vty *vty, struct bgp *bgp, struct bgp_dest *bn,
				 const struct prefix *p, struct bgp_path_info *path, afi_t afi,
				 safi_t safi, enum rpki_states, json_object *json_paths,
				 struct attr *attr, uint16_t show_opts);
extern int bgp_show_table_rd(struct vty *vty, struct bgp *bgp, afi_t afi, safi_t safi,
			     struct bgp_table *table, struct prefix_rd *prd,
			     enum bgp_show_type type, void *output_arg,
			     uint16_t show_flags);

extern bool bgp_gr_wait_open(struct bgp *bgp, afi_t afi, safi_t safi, enum bgp_gr_opener opener,
			     bool neighbors);
extern void bgp_gr_installation_wait_over(struct bgp *bgp, afi_t afi, safi_t safi);
extern void bgp_do_deferred_path_selection(struct bgp *bgp, afi_t afi, safi_t safi);
/*
 * Puts mark, no destination of a table (BGP_NODE_MARK), at the end of the
 * selection queue of bgp: bgp_gr_mark_turn() is called behind all that is
 * queued there now. It stands with the ordinary routes: the lists are served
 * strictly in order, and in one of its own it could wait for ever.
 */
extern void bgp_process_mark(struct bgp *bgp, struct bgp_dest *mark);
extern bool bgp_gr_wait_can_open(struct bgp *bgp);
extern bool bgp_gr_evpn_wait_ended(void);
/*
 * The domain is about to leave its instance in a commit: the answer of
 * bgp_gr_evpn_wait_ended() stays as it is until a domain is attached again, or
 * to the end of the commit.
 */
extern void bgp_gr_evpn_wait_leaves(void);
extern void bgp_gr_evpn_wait_check(void);
extern void bgp_gr_peerless_start(struct bgp *bgp);
extern bool bgp_gr_waits_for_evpn(const struct bgp *bgp, afi_t afi, safi_t safi);
extern void bgp_dest_increment_gr_fib_install_pending_count(struct bgp_dest *dest);
extern void bgp_dest_decrement_gr_fib_install_pending_count(struct bgp_dest *dest);
extern void bgp_process_gr_deferral_complete(struct bgp *bgp, afi_t afi, safi_t safi);
/*
 * A look at a table that can wait for the open work of zebra
 * (bgp_gr_work_open()): it goes on if that is over. Whether it still waits.
 */
extern bool bgp_gr_answers_look(struct bgp *bgp, afi_t afi, safi_t safi);
/* Whether the wait of a table opened and the table is not complete. */
static inline bool bgp_gr_table_open(const struct bgp *bgp, afi_t afi, safi_t safi)
{
	return bgp->gr_info[afi][safi].af_enabled && !bgp->gr_info[afi][safi].route_sync_tier2;
}
/* The same of any table of an instance that is not being deleted. */
extern bool bgp_gr_tables_open(const struct bgp *bgp);
/*
 * A look at the restart of all of bgpd (bgp_gr_restart_over()): what it held
 * back goes if it is over. Whether it still runs.
 */
extern bool bgp_gr_restart_look(void);
extern bool bgp_update_martian_nexthop(struct bgp *bgp, afi_t afi, safi_t safi,
				       uint8_t type, uint8_t stype,
				       struct attr *attr, struct bgp_dest *dest);
extern int bgp_evpn_path_info_cmp(struct bgp *bgp, struct bgp_path_info *new,
				  struct bgp_path_info *exist, int *paths_eq,
				  bool debug);
extern void bgp_aggregate_toggle_suppressed(struct bgp_aggregate *aggregate,
					    struct bgp *bgp,
					    const struct prefix *p, afi_t afi,
					    safi_t safi, bool suppress);
extern void subgroup_announce_reset_nhop(uint8_t family, struct attr *attr);
const char *
bgp_path_selection_reason2str(enum bgp_path_selection_reason reason);
extern bool bgp_path_suppressed(struct bgp_path_info *pi);
extern bool bgp_addpath_encode_rx(struct peer *peer, afi_t afi, safi_t safi);
extern void bgp_path_info_free_with_caller(const char *caller, struct bgp_path_info *path);
extern void bgp_aggregate_free(struct bgp_aggregate *aggregate);

/* UPA (Unreachable Prefix Announcement) functions */
extern void bgp_upa_originate_all(struct bgp *bgp, const struct prefix *aggr_p, afi_t afi,
				  safi_t safi, struct bgp_aggregate *aggregate);
extern void bgp_upa_withdraw_all(struct bgp *bgp, const struct prefix *aggr_p, afi_t afi,
				 safi_t safi);
extern void bgp_upa_originate_global(struct bgp *bgp, afi_t afi, safi_t safi);
extern void bgp_upa_withdraw_global(struct bgp *bgp, afi_t afi, safi_t safi);
extern void bgp_upa_check_prefix_global(struct bgp *bgp, const struct prefix *p, afi_t afi,
					safi_t safi);
/* pi, NULL for none, announces its prefix as unreachable: BGP_PATH_UPA, whoever originated it. */
extern bool bgp_path_is_upa(const struct bgp_path_info *pi);
extern bool bgp_upa_get_dbit(struct bgp_path_info *pi);
/*
 * What attr makes of a path received from peer, 0 for a route:
 * BGP_PATH_UPA where attr carries the UPA extended community of a router,
 * with BGP_PATH_UPA_DROP where that one has the D-bit and UPA is enabled for
 * peer in afi and safi. p is the prefix, for the log.
 */
extern uint32_t bgp_upa_received_flags(const struct peer *peer, afi_t afi, safi_t safi,
				       const struct prefix *p, const struct attr *attr);

extern bool bgp_path_info_leaked(const struct bgp_path_info *path);
extern int bgp_path_info_cmp(struct bgp *bgp, struct bgp_path_info *new,
			     struct bgp_path_info *exist, int *paths_eq,
			     struct bgp_maxpaths_cfg *mpath_cfg, bool debug, char *pfx_buf,
			     afi_t afi, safi_t safi, enum bgp_path_selection_reason *reason);
#define bgp_path_info_free(B) bgp_path_info_free_with_caller(__func__, (B))
extern void bgp_meta_queue_free(struct meta_queue *mq);
extern void bgp_process_queue_cancel(struct bgp *bgp);
#ifdef DEV_BUILD
extern void bgp_meta_queue_plug(struct bgp *bgp);
extern void bgp_meta_queue_unplug(struct bgp *bgp);
#endif
extern int early_route_process(struct bgp *bgp, struct bgp_dest *dest);
extern int other_route_process(struct bgp *bgp, struct bgp_dest *dest);
extern int eoiu_marker_process(struct bgp *bgp, struct bgp_dest *dest);
extern uint32_t bgp_med_value(struct attr *attr, struct bgp *bgp);
extern int bgp_dest_set_defer_flag(struct bgp_dest *dest, bool delete);
extern void bgp_process_main_one(struct bgp *bgp, struct bgp_dest *dest, afi_t afi, safi_t safi);
extern uint32_t bgp_path_info_get_srte_color(struct bgp_path_info *bpi);
extern uint64_t bgp_path_info_get_link_bw(struct bgp_path_info *bpi);
#endif /* _QUAGGA_BGP_ROUTE_H */
