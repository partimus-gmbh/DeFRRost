// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP EVPN internal definitions
 * Copyright (C) 2017 Cumulus Networks, Inc.
 */

#ifndef _BGP_EVPN_PRIVATE_H
#define _BGP_EVPN_PRIVATE_H

#include "vxlan.h"
#include "zebra.h"
#include "zapi_evpn.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_es_word.h"
#include "bgpd/bgp_evpn_immutable.h"
#include "bgpd/bgp_evpn_import.h"
#include "bgpd/bgp_evpn_import_plan.h"
#include "bgpd/bgp_evpn_vrf_import.h"
#include "bgpd/bgp_mac.h"
#include "bgpd/bgp_rib_key.h"

/* An IP-VRF advertises its primary IP unless told not to (advertise-primary-ip). */
#define BGP_EVPN_ADVERTISE_PIP_DEFAULT true

/* It's not clear how "28" was derived.
 * Worst Case length for <local_admin>:<global_admin> is IPv4, i.e.
 * "255.255.255.255:65535" = 15 + 1 + 5
 * "SoO:" prefix -> 4, so 15 + 1 + 5 + 4 = 25
 * Plus one NUL terminator, so 25 + 1 = 26 - still some headroom...
 */
#define RT_ADDRSTRLEN 28

/* EVPN prefix lengths. This represents the sizeof struct evpn_addr
 * in bits  */
#define EVPN_ROUTE_PREFIXLEN (sizeof(struct evpn_addr) * 8)

/* EVPN route RD buffer length */
#define BGP_EVPN_PREFIX_RD_LEN 100

/* packet sizes for EVPN routes */
/* Type-1 route should be 25 bytes
 *  RD (8), ESI (10), eth-tag (4), vni (3)
 */
#define BGP_EVPN_TYPE1_PSIZE 25
/* Type-4 route should be either 23 or 35 bytes
 *  RD (8), ESI (10), ip-len (1), ip (4 or 16)
 */
#define BGP_EVPN_TYPE4_V4_PSIZE 23
#define BGP_EVPN_TYPE4_V6_PSIZE 35

static const struct message bgp_evpn_route_type_str[] = { { BGP_EVPN_AD_ROUTE, "AD" },
							  { BGP_EVPN_MAC_IP_ROUTE, "MACIP" },
							  { BGP_EVPN_IMET_ROUTE, "IMET" },
							  { BGP_EVPN_ES_ROUTE, "ES" },
							  { BGP_EVPN_IP_PREFIX_ROUTE, "IP-PREFIX" },
							  { 0 } };

RB_HEAD(bgp_es_evi_rb_head, bgp_evpn_es_evi);
RB_PROTOTYPE(bgp_es_evi_rb_head, bgp_evpn_es_evi, rb_node,
		bgp_es_evi_rb_cmp);
/*
 * Hash table of EVIs. Right now, the only type of EVI supported is with
 * VxLAN encapsulation, hence each EVI corresponds to a L2 VNI.
 * The VNIs are not "created" through BGP but through some other interface
 * on the system. This table stores VNIs that BGP comes to know as present
 * on the system (through interaction with zebra) as well as pre-configured
 * VNIs (which need to be defined in the system to become "live").
 */
PREDECL_HASH(bgp_evpn_irb_macs);

struct evpn_bd;

/*
 * The EVPN instance (EVI) of a bridge domain: its RD, its route targets
 * and its entries in the import RT indexes (bgp_evpn_l2vni_fq_irt_node,
 * bgp_evpn_l2vni_wildcard_irt_node). Each bridge domain has exactly one,
 * made in evpn_bd_new() before its RD and route targets are derived and
 * freed last in evpn_bd_free(), just before its bridge domain.
 */
struct evpn_evi {
	/* its bridge domain */
	struct evpn_bd *bd;

	uint32_t flags;
#define EVPN_EVI_FLAG_RD_CFGD 0x1 /* RD is user configured. */

	/* Id for deriving the RD automatically */
	uint16_t rd_id;

	/* RD of the EVI. */
	struct prefix_rd prd;
	char *prd_pretty;

	/* User route-target configuration */
	struct bgp_evpn_rt_config *rt_config;

	/* Derived route targets: wildcard import (match local admin only),
	 * fully qualified import, fully qualified export
	 */
	struct bgp_evpn_effective_wildcard_rt_slu_head effective_wildcard_import_rts;
	struct bgp_evpn_effective_fq_rt_slu_head effective_fq_import_rts;
	struct bgp_evpn_effective_fq_rt_slu_head effective_fq_export_rts;

	/*
	 * The RFC 8365 form of the automatic route targets, per direction:
	 * the auto export RT and the wildcard auto import RT are derived from
	 * these (with the VNI of the bridge domain), not from the instance. A
	 * classic bgpd copies the instance's fields (autort_rfc8365_import,
	 * _export) here at creation and at each change of them; the model
	 * writes them per bridge domain.
	 */
	bool autort_rfc8365_import;
	bool autort_rfc8365_export;
};

struct evpn_bd {
	vni_t vni;
	/*
	 * Which bridge domain this is among all that the process made
	 * (bgp_evpn_incarnation_next(), never 0), fixed for its life: a later
	 * one at the same address or of the same VNI has another. Read,
	 * never followed.
	 */
	uint64_t incarnation;
	/* zebra's word for its SVI, one only while the VNI is live */
	enum zapi_evpn_svi svi;
	uint32_t flags;
#define EVPN_BD_FLAG_CFGD    0x1 /* VNI is user configured */
#define EVPN_BD_FLAG_LIVE    0x2 /* VNI is "live" */
/* type-2 routes can be there that are marked with BGP_EVPN_MACIP_ZEBRA_STALE */
#define EVPN_BD_FLAG_ZEBRA_STALE 0x8
	/*
	 * Bits 0x4, 0x10 and 0x20 are unused: whether the RD is configured is the
	 * EVI's, and whether a MAC/IP route carries two labels is what
	 * evpn_bd_macip_carries_l3vni() says.
	 */

	struct bgp *bgp_vrf; /* back pointer to the vrf instance */

	/* Flag to indicate if we are
	 * advertising subnet for this VNI */
	uint8_t advertise_subnet;

	/* frr-services evpn/arp-nd-community/receive-immutable-flag is ignore */
	bool ignore_immutable;
	/* its addresses with two immutable bindings */
	struct bgp_evpn_immutable_bd immutable;

	/* its EVPN instance: RD, route targets, import index entries */
	struct evpn_evi *evi;

	/*
	 * The Ethernet tag of its local MAC/IP and IMET routes: 0, the one
	 * bridge domain of its EVI (RFC 7432 section 6.1, VLAN-based).
	 */
	uint32_t eth_tag;

	/* Route type 3 field */
	struct ipaddr originator_ip;
	/* the router MAC written on the endpoint of that address, as zebra said it, zero: none */
	struct ethaddr router_mac;

	/* PIM-SM MDT group for BUM flooding */
	struct in_addr mcast_grp;

	/* Route tables for EVPN routes for
	 * this VNI. */
	struct bgp_table *ip_table;
	struct bgp_table *mac_table;

	/* MACs of the local IRB routes, see bgp_evpn_irb.h */
	struct bgp_evpn_irb_macs_head irb_macs;

	/* RB tree of ES-EVIs */
	struct bgp_es_evi_rb_head es_evi_rb_tree;

	/* List of local ESs */
	struct list *local_es_evi_list;

	/* what the nodes of the ESs say of this one */
	struct bgp_evpn_bd_words es_words;

	/* whether it still needs the routes that came before it */
	struct evpn_import_member import;

	enum vxlan_flood_control vxlan_flood_ctrl;

	QOBJ_FIELDS;
};

DECLARE_QOBJ_TYPE(evpn_bd);

/* Mapping of a fully qualified Import RT to VNIs.
 * The fully qualified import RTs of all VNIs are maintained in a hash
 * table with each RT linking to all VNIs that will import routes
 * carrying exactly this RT.
 */
struct bgp_evpn_l2vni_fq_irt_node {
	/* RT */
	struct ecommunity_val rt;

	/* The EVIs (struct evpn_evi) importing routes matching this RT. */
	struct list *evis;

	struct bgp_evpn_l2vni_fq_irt_item item;
};

extern int bgp_evpn_l2vni_fq_irt_cmp(const struct bgp_evpn_l2vni_fq_irt_node *irt1,
				     const struct bgp_evpn_l2vni_fq_irt_node *irt2);
extern uint32_t bgp_evpn_l2vni_fq_irt_hash(const struct bgp_evpn_l2vni_fq_irt_node *irt);

DECLARE_HASH(bgp_evpn_l2vni_fq_irt, struct bgp_evpn_l2vni_fq_irt_node, item,
	     bgp_evpn_l2vni_fq_irt_cmp, bgp_evpn_l2vni_fq_irt_hash);

/* Mapping of a wildcard Import RT to VNIs.
 * The wildcard import RTs of all VNIs are maintained in a hash table
 * keyed on the local admin value alone, with each entry linking to all
 * VNIs that will import routes carrying a route target with this local
 * admin value, regardless of the global admin field.
 */
struct bgp_evpn_l2vni_wildcard_irt_node {
	/* local admin value in network byte order */
	uint32_t local_admin_nbo;

	/* The EVIs (struct evpn_evi) importing routes matching this RT. */
	struct list *evis;

	struct bgp_evpn_l2vni_wildcard_irt_item item;
};

extern int bgp_evpn_l2vni_wildcard_irt_cmp(const struct bgp_evpn_l2vni_wildcard_irt_node *irt1,
					   const struct bgp_evpn_l2vni_wildcard_irt_node *irt2);
extern uint32_t bgp_evpn_l2vni_wildcard_irt_hash(const struct bgp_evpn_l2vni_wildcard_irt_node *irt);

DECLARE_HASH(bgp_evpn_l2vni_wildcard_irt, struct bgp_evpn_l2vni_wildcard_irt_node, item,
	     bgp_evpn_l2vni_wildcard_irt_cmp, bgp_evpn_l2vni_wildcard_irt_hash);

/* Mapping of a fully qualified Import RT to VRFs.
 * The fully qualified import RTs of all VRFs are maintained in a hash
 * table with each RT linking to all VRFs that will import routes
 * carrying exactly this RT.
 */
struct bgp_evpn_vrf_fq_irt_node {
	/* RT */
	struct ecommunity_val rt;

	/* List of VRFs (struct bgp) importing routes matching this RT. */
	struct list *vrfs;

	struct bgp_evpn_vrf_fq_irt_item item;
};

extern int bgp_evpn_vrf_fq_irt_cmp(const struct bgp_evpn_vrf_fq_irt_node *irt1,
				   const struct bgp_evpn_vrf_fq_irt_node *irt2);
extern uint32_t bgp_evpn_vrf_fq_irt_hash(const struct bgp_evpn_vrf_fq_irt_node *irt);

DECLARE_HASH(bgp_evpn_vrf_fq_irt, struct bgp_evpn_vrf_fq_irt_node, item, bgp_evpn_vrf_fq_irt_cmp,
	     bgp_evpn_vrf_fq_irt_hash);

/* Mapping of a wildcard Import RT to VRFs. See the VNI variant above
 * for the wildcard matching semantics.
 */
struct bgp_evpn_vrf_wildcard_irt_node {
	/* local admin value in network byte order */
	uint32_t local_admin_nbo;

	/* List of VRFs (struct bgp) importing routes matching this RT. */
	struct list *vrfs;

	struct bgp_evpn_vrf_wildcard_irt_item item;
};

extern int bgp_evpn_vrf_wildcard_irt_cmp(const struct bgp_evpn_vrf_wildcard_irt_node *irt1,
					 const struct bgp_evpn_vrf_wildcard_irt_node *irt2);
extern uint32_t bgp_evpn_vrf_wildcard_irt_hash(const struct bgp_evpn_vrf_wildcard_irt_node *irt);

DECLARE_HASH(bgp_evpn_vrf_wildcard_irt, struct bgp_evpn_vrf_wildcard_irt_node, item,
	     bgp_evpn_vrf_wildcard_irt_cmp, bgp_evpn_vrf_wildcard_irt_hash);


/* Direction(s) of a configured EVPN route target. */
enum bgp_evpn_rt_direction {
	RT_TYPE_IMPORT = 1,
	RT_TYPE_EXPORT = 2,
	RT_TYPE_BOTH = 3,
};

/* Type discriminator for user configured route targets */
enum bgp_evpn_cfgd_rt_type {
	/* Wildcard route target, *:<uint32>, e.g. *:98765432 */
	BGP_EVPN_CFGD_RT_TYPE_WILDCARD = 1,
	/* 2-byte AS route target, <AS2>:<uint32>, e.g. 64496:98765432,
	 * BGP extended community type 0x00
	 */
	BGP_EVPN_CFGD_RT_TYPE_AS2 = 2,
	/* IPv4 route target, <IPv4>:<uint16>, e.g. 192.0.2.255:12345,
	 * BGP extended community type 0x01
	 */
	BGP_EVPN_CFGD_RT_TYPE_IP4 = 3,
	/* 4-byte AS route target, <AS4>:<uint16>, e.g. 4200000000:12345,
	 * BGP extended community type 0x02
	 */
	BGP_EVPN_CFGD_RT_TYPE_AS4 = 4,
};

/* User configured wildcard route target */
struct bgp_evpn_cfgd_wildcard_rt {
	uint32_t local_admin;
};

/* User configured 2-byte AS route target */
struct bgp_evpn_cfgd_as2_rt {
	uint16_t as;
	uint32_t local_admin;
};

/* User configured IPv4 route target */
struct bgp_evpn_cfgd_ip4_rt {
	struct in_addr ip;
	uint16_t local_admin;
};

/* User configured 4-byte AS route target */
struct bgp_evpn_cfgd_as4_rt {
	uint32_t as;
	uint16_t local_admin;
};

PREDECL_SORTLIST_UNIQ(bgp_evpn_cfgd_rt_slu);

/* User configured route target, kept in the exact shape the user
 * entered it so that the configuration can be written back verbatim.
 * Used for both L3VNI VRFs and L2VNIs (strictly speaking an L2VNI is
 * an EVI; FRR historically uses the two terms interchangeably).
 */
struct bgp_evpn_cfgd_rt {
	enum bgp_evpn_cfgd_rt_type type;
	union {
		struct bgp_evpn_cfgd_wildcard_rt wildcard_rt;
		struct bgp_evpn_cfgd_as2_rt as2_rt;
		struct bgp_evpn_cfgd_ip4_rt ip4_rt;
		struct bgp_evpn_cfgd_as4_rt as4_rt;
	} payload;

	struct bgp_evpn_cfgd_rt_slu_item slu_item;
};

extern int bgp_evpn_cfgd_rt_cmp(const struct bgp_evpn_cfgd_rt *rt1,
				const struct bgp_evpn_cfgd_rt *rt2);
extern struct bgp_evpn_cfgd_rt *bgp_evpn_cfgd_rt_dup(const struct bgp_evpn_cfgd_rt *cfgd_rt);
extern void bgp_evpn_cfgd_rt_free(struct bgp_evpn_cfgd_rt *cfgd_rt);

DECLARE_SORTLIST_UNIQ(bgp_evpn_cfgd_rt_slu, struct bgp_evpn_cfgd_rt, slu_item,
		      bgp_evpn_cfgd_rt_cmp);

/* Auto route target configuration of one direction */
enum bgp_evpn_autort_cfgd {
	BGP_EVPN_AUTORT_NOT_CFGD = 0, /* default: add if no manual RT */
	BGP_EVPN_AUTORT_ADD_ALWAYS = 1,
	BGP_EVPN_AUTORT_ADD_NEVER = 2,
	BGP_EVPN_AUTORT_ADD_IF_NO_MANUAL = 3, /* explicit default, round-trips in config */
};

/* User route target configuration of a L3VNI VRF or L2VNI.
 *
 * "route-target both" is a plain alias for configuring the same route
 * target as import and export at the same time, so only import and
 * export are stored.
 *
 * Wildcard route targets are only valid for import (an advertised route
 * must carry fully qualified route targets), so cfgd_export never
 * contains wildcard entries.
 */
struct bgp_evpn_rt_config {
	enum bgp_evpn_autort_cfgd autort_cfgd_import;
	enum bgp_evpn_autort_cfgd autort_cfgd_export;

	struct bgp_evpn_cfgd_rt_slu_head cfgd_import;
	struct bgp_evpn_cfgd_rt_slu_head cfgd_export;
};

/* Effective (derived) wildcard import route target. Matches routes
 * carrying any route target with this local admin value, regardless of
 * the global admin field.
 */
struct bgp_evpn_effective_wildcard_rt {
	/* local admin value in network byte order (parallel to how it is
	 * laid out in an ecommunity_val)
	 */
	uint32_t local_admin_nbo;

	struct bgp_evpn_effective_wildcard_rt_slu_item slu_item;
};

extern int bgp_evpn_effective_wildcard_rt_cmp(const struct bgp_evpn_effective_wildcard_rt *rt1,
					      const struct bgp_evpn_effective_wildcard_rt *rt2);

DECLARE_SORTLIST_UNIQ(bgp_evpn_effective_wildcard_rt_slu, struct bgp_evpn_effective_wildcard_rt,
		      slu_item, bgp_evpn_effective_wildcard_rt_cmp);

/* Effective (derived) fully qualified route target */
struct bgp_evpn_effective_fq_rt {
	struct ecommunity_val ecom_val;

	struct bgp_evpn_effective_fq_rt_slu_item slu_item;
};

extern int bgp_evpn_effective_fq_rt_cmp(const struct bgp_evpn_effective_fq_rt *rt1,
					const struct bgp_evpn_effective_fq_rt *rt2);

DECLARE_SORTLIST_UNIQ(bgp_evpn_effective_fq_rt_slu, struct bgp_evpn_effective_fq_rt, slu_item,
		      bgp_evpn_effective_fq_rt_cmp);

extern struct bgp_evpn_rt_config *bgp_evpn_rt_config_new(void);
extern void bgp_evpn_rt_config_free(struct bgp_evpn_rt_config *rt_config);

extern void bgp_evpn_format_cfgd_rt(char *buf, size_t buflen,
				    const struct bgp_evpn_cfgd_rt *cfgd_rt);
extern void bgp_evpn_format_wildcard_rt_local_admin(char *buf, size_t buflen,
						    uint32_t local_admin_nbo);
extern void bgp_evpn_format_fq_rt_ecom_val(char *buf, size_t buflen,
					   const struct ecommunity_val *eval);

#define EVPN_DAD_DEFAULT_TIME 180 /* secs */
#define EVPN_DAD_DEFAULT_MAX_MOVES 5 /* default from RFC 7432 */
#define EVPN_DAD_DEFAULT_AUTO_RECOVERY_TIME 1800 /* secs */

/*
 * What bgpd does with a malformed EVPN route, the setting
 * malformed-route-handling. What counts as malformed is listed at
 * bgp_nlri_parse_evpn().
 */
enum bgp_evpn_malformed_route_handling {
	/* The route is not used, the rest of the UPDATE is, the session stays */
	EVPN_MALFORMED_WITHDRAW_SINGLE_NLRI = 0,
	/* RFC 7606 section 2: every route of the UPDATE is withdrawn */
	EVPN_MALFORMED_WITHDRAW_UPDATE,
	/* RFC 4760 section 7: the peer's EVPN routes are deleted and ignored */
	EVPN_MALFORMED_DISABLE_SAFI,
	/* NOTIFICATION and session reset */
	EVPN_MALFORMED_RESET_SESSION,
};

/*
 * The setting is one value for the bgpd process, set by the global command
 * `bgp evpn malformed-route-handling`, written in the global part of the
 * configuration (bgp_evpn_config_write_global()), shown by `show bgp
 * router` (bgp_evpn_show_global()) and read by the receive path. No BGP
 * instance owns it.
 */
extern enum bgp_evpn_malformed_route_handling bgp_evpn_malformed_route_handling_get(void);
extern void bgp_evpn_malformed_route_handling_set(enum bgp_evpn_malformed_route_handling handling);

/* The value as the command malformed-route-handling spells it */
extern const char *
bgp_evpn_malformed_route_handling_name(enum bgp_evpn_malformed_route_handling handling);

/* What a per-type processor returns for a malformed EVPN route */
#define EVPN_NLRI_MALFORMED -1

/* What is wrong with a malformed EVPN route, for the log */
struct evpn_nlri_error {
	char text[128];
};

/*
 * The two passes over the EVPN NLRIs of an UPDATE. bgpd decides what the
 * whole UPDATE does before it takes a route of it
 * (bgp_evpn_update_validate()), so a per-type processor sees each route
 * twice.
 */
enum evpn_nlri_pass {
	/* Say whether the route is malformed, change nothing */
	EVPN_NLRI_VALIDATE,
	/* Take or withdraw the route */
	EVPN_NLRI_APPLY,
};

/*
 * The key of a received EVPN route, per route type: the octets that say
 * which route an NLRI is about, counted from the start of the route (behind
 * the route type and length octets). A malformed route whose NLRI holds
 * its whole key names a route bgpd may hold, and that route is withdrawn
 * (bgp_evpn_nlri_keyed_malformed()). An NLRI that ends inside the key
 * names no route and is skipped. What stands behind the key is no part of
 * it: a label that is short, missing or followed by more octets leaves
 * the key readable.
 *
 * - type 1 (RFC 7432 7.1): RD (8), ESI (10), Ethernet Tag ID (4), which
 *   are 22 octets. Behind the key: MPLS Label (3). Well-formed with 25
 *   octets.
 * - type 2 (RFC 7432 7.2): RD (8), ESI (10), Ethernet Tag ID (4), MAC
 *   Address Length (1), MAC Address (6), IP Address Length (1), IP Address
 *   (0, 4 or 16), which are 30 octets and the address. The ESI is no key
 *   field, it stands between key fields. The two length octets say where
 *   the key ends: a MAC Address Length other than 48 or an IP Address
 *   Length that is none of 0, 32 and 128 leaves no key. Behind the key:
 *   MPLS Label1 (3) and MPLS Label2 (0 or 3). Well-formed with 33 or 36
 *   octets and the address.
 * - type 3 (RFC 7432 7.3): RD (8), Ethernet Tag ID (4), IP Address Length
 *   (1), Originating Router's IP Address (4 or 16), which are 13 octets
 *   and the address: the whole route. An IP Address Length that is neither
 *   32 nor 128 leaves no key.
 * - type 4 (RFC 7432 7.4): RD (8), ESI (10), IP Address Length (1),
 *   Originating Router's IP Address (4 or 16), which are 19 octets and
 *   the address: the whole route. An IP Address Length that is neither 32
 *   nor 128 leaves no key.
 * - type 5 (RFC 9136 3.1): RD (8), Ethernet Tag ID (4), IP Prefix Length
 *   (1) and IP Prefix (4 or 16), with the ESI (10) between RD and Ethernet
 *   Tag ID. No field of the route says whether the prefix has 4 or 16
 *   octets, only the length of the route does: 34 or 58 octets. So a route
 *   of any other length has no key, however many octets it has. A route
 *   of 34 or 58 octets has its key when the IP Prefix Length fits the
 *   address family.
 */
#define EVPN_TYPE1_KEY_SIZE 22
/* Types 2 to 4: without the IP address the key ends with */
#define EVPN_TYPE2_KEY_SIZE 30
#define EVPN_TYPE3_KEY_SIZE 13
#define EVPN_TYPE4_KEY_SIZE 19

/*
 * A malformed route whose NLRI holds its whole key (see the list above):
 * the route held with that key is withdrawn. Returns EVPN_NLRI_MALFORMED.
 */
extern int bgp_evpn_nlri_keyed_malformed(struct peer *peer, afi_t afi, safi_t safi,
					 struct prefix_evpn *p, struct prefix_rd *prd,
					 uint32_t addpath_id, int psize, enum evpn_nlri_pass pass,
					 struct evpn_nlri_error *err);

struct bgp_evpn_info {
	/* enable disable dup detect */
	bool dup_addr_detect;

	/* the bridge domains and tenants that need the routes that came before them */
	struct evpn_import import;
	/* the next step of the walk that brings them, and where it goes on */
	struct event *t_import;
	struct bgp_rib_key import_key;
	/* what its steps took so far, else those of the last one, and when the last step was */
	uint64_t import_took_us;
	struct timeval import_step;

	/* zebra's replay read the kernel's tables completely */
	bool zebra_reads_complete;
	/*
	 * The id of the EVPN_REPLAY_SYNC sent after zebra's replay and not
	 * echoed yet, 0: none. Only its echo lets bgpd sweep.
	 */
	uint32_t zebra_sync_id;

	/* Detection time(M) */
	int dad_time;
	/* Detection max moves(N) */
	uint32_t dad_max_moves;
	/* Permanent freeze */
	bool dad_freeze;
	/* Recovery time */
	uint32_t dad_freeze_time;

	/* MAC-VRF Site-of-Origin
	 * - added to all routes exported from L2VNI
	 * - Type-2/3 routes with matching SoO not imported into L2VNI
	 * - Type-2/5 routes with matching SoO not imported into L3VNI
	 */
	struct ecommunity *soo;

	/*
	 * A tenant's import policy, beside its import route targets: no MAC/IP
	 * route is imported (bgp_evpn_vrf_rt2_strip_symmetric_set())
	 */
	bool rt2_strip_symmetric;
	/*
	 * A tenant without an L3VNI: its import runs. Only bgp_evpn_consumer_start()
	 * and bgp_evpn_consumer_end() write it (bgp_evpn_consumer.h).
	 */
	bool consumer;
	/* a tenant: the walk of a commit's end is for it (bgp_evpn_vrfs_import()), else false */
	bool import_marked;
	/* a tenant: whether it still needs the routes that came before it */
	struct evpn_import_member tenant_import;

	/* PIP feature knob */
	bool advertise_pip;
	/* PIP IP (sys ip) */
	struct ipaddr pip_ip;
	/* the configured PIP IP, of either family (IPADDR_NONE: none) */
	struct ipaddr pip_ip_static;
	/*
	 * the configured PIP IP last logged as not applied, IPADDR_NONE
	 * while it applies: the log says it once per change
	 */
	struct ipaddr pip_ip_static_said;
	/* PIP MAC (sys MAC) */
	struct ethaddr pip_rmac;
	struct ethaddr pip_rmac_static;
	/* zebra's last L3VNI_ADD that is published, zero: none is */
	struct zapi_evpn_l3_said said;
};

static inline int is_vrf_rd_configured(struct bgp *bgp_vrf)
{
	return (CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_RD_CFGD));
}

static inline int bgp_evpn_vrf_rd_matches_existing(struct bgp *bgp_vrf,
						   struct prefix_rd *prd)
{
	return (memcmp(&bgp_vrf->vrf_prd.val, prd->val, ECOMMUNITY_SIZE) == 0);
}

static inline vni_t evpn_bd_get_l3vni(struct evpn_bd *vpn)
{
	return vpn->bgp_vrf ? vpn->bgp_vrf->l3vni : 0;
}

/* The MAC/IP routes of vpn carry its L3VNI as second label and the
 * IP-VRF's communities: vpn is linked to an L3VNI that is not for prefix
 * routes only.
 */
static inline bool evpn_bd_macip_carries_l3vni(struct evpn_bd *vpn)
{
	return evpn_bd_get_l3vni(vpn) &&
	       !CHECK_FLAG(vpn->bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY);
}

/*
 * The router MAC of the MAC/IP routes of vpn, false: they have none. elsewhere: another
 * address that routes of this node have beside it, IPADDR_NONE for none.
 */
extern bool bgp_evpn_bd_rmac(struct evpn_bd *vpn, struct ethaddr *mac, struct ipaddr *elsewhere);
/* The same address for the router MAC of a tenant (bgp_evpn_vrf_rmac()), false: none */
extern bool bgp_evpn_tenant_rmac_elsewhere(const struct bgp *bgp_vrf, struct ipaddr *elsewhere);

static inline struct bgp_evpn_effective_fq_rt_slu_head *
evpn_bd_get_vrf_export_rtl(struct evpn_bd *vpn)
{
	if (!vpn->bgp_vrf)
		return NULL;

	return &vpn->bgp_vrf->effective_fq_export_rts;
}

static inline struct bgp_evpn_effective_fq_rt_slu_head *
evpn_bd_get_vrf_import_rtl(struct evpn_bd *vpn)
{
	if (!vpn->bgp_vrf)
		return NULL;

	return &vpn->bgp_vrf->effective_fq_import_rts;
}

/* Is at least one manual (non-auto) import route target configured for
 * the VRF?
 */
static inline bool bgp_evpn_vrf_has_manual_import_rt_cfgd(struct bgp *bgp_vrf)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	return bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_import);
}

/* Is at least one manual (non-auto) export route target configured for
 * the VRF?
 */
static inline bool bgp_evpn_vrf_has_manual_export_rt_cfgd(struct bgp *bgp_vrf)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	return bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_export);
}

/* Is the auto import route target explicitly forced on for the VRF
 * ("auto-route-target import add-always", or its deprecated spelling
 * "route-target import auto")?
 */
static inline bool bgp_evpn_vrf_has_auto_import_rt_cfgd(struct bgp *bgp_vrf)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	return rt_config->autort_cfgd_import == BGP_EVPN_AUTORT_ADD_ALWAYS;
}

/* Is the auto export route target explicitly forced on for the VRF
 * ("auto-route-target export add-always", or its deprecated spelling
 * "route-target export auto")?
 */
static inline bool bgp_evpn_vrf_has_auto_export_rt_cfgd(struct bgp *bgp_vrf)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	return rt_config->autort_cfgd_export == BGP_EVPN_AUTORT_ADD_ALWAYS;
}

extern void bgp_evpn_es_evi_vrf_ref(struct evpn_bd *vpn);
extern void bgp_evpn_es_evi_vrf_deref(struct evpn_bd *vpn);

static inline void evpn_bd_unlink_from_l3vni(struct evpn_bd *vpn)
{
	/* bail if vpn is not associated to bgp_vrf */
	if (!vpn->bgp_vrf)
		return;

	/* During daemon shutdown, VRF EVPN cleanup may already have freed
	 * bgp_vrf->l2vnis before late VNI teardown runs.
	 */
	if (vpn->bgp_vrf->l2vnis)
		listnode_delete(vpn->bgp_vrf->l2vnis, vpn);

	bgp_evpn_es_evi_vrf_deref(vpn);
	bgp_evpn_es_words_ask_all(vpn);
	/* its routes have no router MAC from now on */
	if (!is_zero_mac(&vpn->router_mac))
		bgp_mac_announced_ask();

	/* remove the backpointer to the vrf instance */
	bgp_unlock(vpn->bgp_vrf);
	vpn->bgp_vrf = NULL;
}

static inline int evpn_bd_is_configured(struct evpn_bd *vpn)
{
	return (CHECK_FLAG(vpn->flags, EVPN_BD_FLAG_CFGD));
}

static inline int evpn_bd_is_live(struct evpn_bd *vpn)
{
	return (CHECK_FLAG(vpn->flags, EVPN_BD_FLAG_LIVE));
}

/*
 * The MAC/IP routes of vpn have a router MAC. Each change of the answer asks for the
 * announced MACs anew (bgp_mac_announced_ask()): that of the live flag, of the link, and
 * of the L3VNI and what it is for.
 */
static inline bool evpn_bd_announces_rmac(struct evpn_bd *vpn)
{
	return evpn_bd_is_live(vpn) && evpn_bd_macip_carries_l3vni(vpn);
}

/* bgp_vrf has an L3VNI exactly from zebra's add of it to its delete */
static inline int is_l3vni_live(const struct bgp *bgp_vrf)
{
	return bgp_vrf->l3vni != 0;
}

/* A tenant without an L3VNI that imports. All else that an L3VNI gives it has not. */
static inline bool bgp_evpn_is_consumer(const struct bgp *bgp_vrf)
{
	return bgp_vrf->evpn_info && bgp_vrf->evpn_info->consumer;
}

static inline int evpn_bd_is_rd_configured(struct evpn_bd *vpn)
{
	return (CHECK_FLAG(vpn->evi->flags, EVPN_EVI_FLAG_RD_CFGD));
}

static inline void encode_es_rt_extcomm(struct ecommunity_val *eval,
					struct ethaddr *mac)
{
	memset(eval, 0, sizeof(struct ecommunity_val));
	eval->val[0] = ECOMMUNITY_ENCODE_EVPN;
	eval->val[1] = ECOMMUNITY_EVPN_SUBTYPE_ES_IMPORT_RT;
	memcpy(&eval->val[2], mac, ETH_ALEN);
}

static inline void encode_esi_label_extcomm(struct ecommunity_val *eval,
					bool single_active)
{
	memset(eval, 0, sizeof(struct ecommunity_val));
	eval->val[0] = ECOMMUNITY_ENCODE_EVPN;
	eval->val[1] = ECOMMUNITY_EVPN_SUBTYPE_ESI_LABEL;
	if (single_active)
		eval->val[2] |= ESI_LABEL_FLAG_SINGLE_ACTIVE;
}

static inline void encode_rmac_extcomm(struct ecommunity_val *eval, const struct ethaddr *rmac)
{
	memset(eval, 0, sizeof(*eval));
	eval->val[0] = ECOMMUNITY_ENCODE_EVPN;
	eval->val[1] = ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC;
	memcpy(&eval->val[2], rmac, ETH_ALEN);
}

static inline void encode_default_gw_extcomm(struct ecommunity_val *eval)
{
	memset(eval, 0, sizeof(*eval));
	eval->val[0] = ECOMMUNITY_ENCODE_OPAQUE;
	eval->val[1] = ECOMMUNITY_EVPN_SUBTYPE_DEF_GW;
}

static inline void encode_mac_mobility_extcomm(int static_mac, uint32_t seq,
					       struct ecommunity_val *eval)
{
	memset(eval, 0, sizeof(*eval));
	eval->val[0] = ECOMMUNITY_ENCODE_EVPN;
	eval->val[1] = ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY;
	if (static_mac)
		eval->val[2] = ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY_FLAG_STICKY;
	eval->val[4] = (seq >> 24) & 0xff;
	eval->val[5] = (seq >> 16) & 0xff;
	eval->val[6] = (seq >> 8) & 0xff;
	eval->val[7] = seq & 0xff;
}

/*
 * The ARP/ND community (RFC 9047 2) from a route's evpn_flags: R, O and
 * I with ATTR_EVPN_FLAG_ARP_ND, and the proxy flag of
 * draft-rbickhart-evpn-ip-mac-proxy-adv (flag position 5).
 */
static inline void encode_na_flag_extcomm(struct ecommunity_val *eval, uint8_t evpn_flags,
					  bool proxy)
{
	memset(eval, 0, sizeof(*eval));
	eval->val[0] = ECOMMUNITY_ENCODE_EVPN;
	eval->val[1] = ECOMMUNITY_EVPN_SUBTYPE_ND;
	if (CHECK_FLAG(evpn_flags, ATTR_EVPN_FLAG_ARP_ND)) {
		if (CHECK_FLAG(evpn_flags, ATTR_EVPN_FLAG_ROUTER))
			eval->val[2] |= ECOMMUNITY_EVPN_SUBTYPE_ND_ROUTER_FLAG;
		if (CHECK_FLAG(evpn_flags, ATTR_EVPN_FLAG_OVERRIDE))
			eval->val[2] |= ECOMMUNITY_EVPN_SUBTYPE_ND_OVERRIDE_FLAG;
		if (CHECK_FLAG(evpn_flags, ATTR_EVPN_FLAG_IMMUTABLE))
			eval->val[2] |= ECOMMUNITY_EVPN_SUBTYPE_ND_IMMUTABLE_FLAG;
	}
	if (proxy)
		eval->val[2] |= ECOMMUNITY_EVPN_SUBTYPE_PROXY_FLAG;
}

static inline void ip_prefix_from_type5_prefix(const struct prefix_evpn *evp,
					       struct prefix *ip)
{
	memset(ip, 0, sizeof(struct prefix));
	if (is_evpn_prefix_ipaddr_v4(evp)) {
		ip->family = AF_INET;
		ip->prefixlen = evp->prefix.prefix_addr.ip_prefix_length;
		memcpy(&(ip->u.prefix4), &(evp->prefix.prefix_addr.ip.ip),
		       IPV4_MAX_BYTELEN);
	} else if (is_evpn_prefix_ipaddr_v6(evp)) {
		ip->family = AF_INET6;
		ip->prefixlen = evp->prefix.prefix_addr.ip_prefix_length;
		memcpy(&(ip->u.prefix6), &(evp->prefix.prefix_addr.ip.ip),
		       IPV6_MAX_BYTELEN);
	}
}

static inline bool is_evpn_prefix_default(const struct prefix *evp)
{
	if (evp->family != AF_EVPN)
		return false;

	/*
	 * EVPN default type-5 route
	 * RD:[5]:[0]:[0.0.0.0/0]/352 or RD:[5]:[0]:[::/0]/352
	 */
	if ((evp->u.prefix_evpn.route_type == BGP_EVPN_IP_PREFIX_ROUTE) &&
	    (evp->u.prefix_evpn.prefix_addr.ip_prefix_length == 0))
		return true;

	return false;
}

static inline void ip_prefix_from_type2_prefix(const struct prefix_evpn *evp,
					       struct prefix *ip)
{
	memset(ip, 0, sizeof(struct prefix));
	if (is_evpn_prefix_ipaddr_v4(evp)) {
		ip->family = AF_INET;
		ip->prefixlen = IPV4_MAX_BITLEN;
		memcpy(&(ip->u.prefix4), &(evp->prefix.macip_addr.ip.ip),
		       IPV4_MAX_BYTELEN);
	} else if (is_evpn_prefix_ipaddr_v6(evp)) {
		ip->family = AF_INET6;
		ip->prefixlen = IPV6_MAX_BITLEN;
		memcpy(&(ip->u.prefix6), &(evp->prefix.macip_addr.ip.ip),
		       IPV6_MAX_BYTELEN);
	}
}

static inline void ip_prefix_from_evpn_prefix(const struct prefix_evpn *evp,
					      struct prefix *ip)
{
	if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE)
		ip_prefix_from_type2_prefix(evp, ip);
	else if (evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE)
		ip_prefix_from_type5_prefix(evp, ip);
}

/*
 * A MAC/IP route's key of the Ethernet tag eth_tag: the one of the bridge
 * domain the route belongs to (evpn_bd's eth_tag), 0 where no bridge
 * domain is named (a query of the global table, a debug filter).
 */
static inline void build_evpn_type2_prefix(struct prefix_evpn *p, uint32_t eth_tag,
					   struct ethaddr *mac, struct ipaddr *ip)
{
	memset(p, 0, sizeof(struct prefix_evpn));
	p->family = AF_EVPN;
	p->prefixlen = EVPN_ROUTE_PREFIXLEN;
	p->prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
	p->prefix.macip_addr.eth_tag = eth_tag;
	memcpy(&p->prefix.macip_addr.mac.octet, mac->octet, ETH_ALEN);
	p->prefix.macip_addr.ip.ipa_type = IPADDR_NONE;
	memcpy(&p->prefix.macip_addr.ip, ip, sizeof(*ip));
}

static inline void
build_type5_prefix_from_ip_prefix(struct prefix_evpn *evp,
				  const struct prefix *ip_prefix)
{
	struct ipaddr ip;

	memset(&ip, 0, sizeof(struct ipaddr));
	if (ip_prefix->family == AF_INET) {
		ip.ipa_type = IPADDR_V4;
		memcpy(&ip.ipaddr_v4, &ip_prefix->u.prefix4,
		       sizeof(struct in_addr));
	} else {
		ip.ipa_type = IPADDR_V6;
		memcpy(&ip.ipaddr_v6, &ip_prefix->u.prefix6,
		       sizeof(struct in6_addr));
	}

	memset(evp, 0, sizeof(struct prefix_evpn));
	evp->family = AF_EVPN;
	evp->prefixlen = EVPN_ROUTE_PREFIXLEN;
	evp->prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
	evp->prefix.prefix_addr.ip_prefix_length = ip_prefix->prefixlen;
	evp->prefix.prefix_addr.ip.ipa_type = ip.ipa_type;
	memcpy(&evp->prefix.prefix_addr.ip, &ip, sizeof(struct ipaddr));
}

/* An IMET route's key of the Ethernet tag eth_tag, as build_evpn_type2_prefix(). */
static inline void build_evpn_type3_prefix(struct prefix_evpn *p, uint32_t eth_tag,
					   struct ipaddr *originator_ip)
{
	memset(p, 0, sizeof(struct prefix_evpn));
	p->family = AF_EVPN;
	p->prefixlen = EVPN_ROUTE_PREFIXLEN;
	p->prefix.route_type = BGP_EVPN_IMET_ROUTE;
	p->prefix.imet_addr.eth_tag = eth_tag;
	if (IS_IPADDR_V4(originator_ip))
		p->prefix.imet_addr.ip_prefix_length = IPV4_MAX_BITLEN;
	else if (IS_IPADDR_V6(originator_ip))
		p->prefix.imet_addr.ip_prefix_length = IPV6_MAX_BITLEN;
	p->prefix.imet_addr.ip = *originator_ip;
}

static inline void build_evpn_type4_prefix(struct prefix_evpn *p, esi_t *esi,
					   struct ipaddr originator_ip)
{
	memset(p, 0, sizeof(struct prefix_evpn));
	p->family = AF_EVPN;
	p->prefixlen = EVPN_ROUTE_PREFIXLEN;
	p->prefix.route_type = BGP_EVPN_ES_ROUTE;
	/* Set IP prefix length and address based on originator_ip type */
	if (IS_IPADDR_V4(&originator_ip))
		p->prefix.es_addr.ip_prefix_length = IPV4_MAX_BITLEN;
	else if (IS_IPADDR_V6(&originator_ip))
		p->prefix.es_addr.ip_prefix_length = IPV6_MAX_BITLEN;
	else
		p->prefix.es_addr.ip_prefix_length = IPADDR_NONE;

	p->prefix.es_addr.ip = originator_ip;
	memcpy(&p->prefix.es_addr.esi, esi, sizeof(esi_t));
}

static inline void build_evpn_type1_prefix(struct prefix_evpn *p, uint32_t eth_tag, esi_t *esi,
					   struct ipaddr originator_ip)
{
	memset(p, 0, sizeof(struct prefix_evpn));
	p->family = AF_EVPN;
	p->prefixlen = EVPN_ROUTE_PREFIXLEN;
	p->prefix.route_type = BGP_EVPN_AD_ROUTE;
	p->prefix.ead_addr.eth_tag = eth_tag;
	/* Set IP address and type based on originator_ip */
	if (IS_IPADDR_V4(&originator_ip)) {
		ipaddr_set_v4(&p->prefix.ead_addr.ip, originator_ip.ipaddr_v4);
	} else if (IS_IPADDR_V6(&originator_ip)) {
		ipaddr_set_v6(&p->prefix.ead_addr.ip, &originator_ip.ipaddr_v6);
	} else {
		/* IPADDR_NONE - should not happen, but handle gracefully */
		p->prefix.ead_addr.ip.ipa_type = IPADDR_NONE;
		memset(&p->prefix.ead_addr.ip.ipaddr_v4, 0,
		       sizeof(p->prefix.ead_addr.ip.ipaddr_v4));
	}
	memcpy(&p->prefix.ead_addr.esi, esi, sizeof(esi_t));
}

static inline void evpn_type1_prefix_global_copy(struct prefix_evpn *global_p,
		const struct prefix_evpn *vni_p)
{
	memcpy(global_p, vni_p, sizeof(*global_p));
	/* EAD prefix in global table doesn't include VTEP IP - zero it out
	 * but preserve ipa_type to maintain address family information
	 */
	if (IS_IPADDR_V4(&vni_p->prefix.ead_addr.ip)) {
		global_p->prefix.ead_addr.ip.ipa_type = IPADDR_V4;
		global_p->prefix.ead_addr.ip.ipaddr_v4.s_addr = INADDR_ANY;
	} else if (IS_IPADDR_V6(&vni_p->prefix.ead_addr.ip)) {
		global_p->prefix.ead_addr.ip.ipa_type = IPADDR_V6;
		/* Use standard IPv6 "any" address (::) via IN6ADDR_ANY_INIT */
		global_p->prefix.ead_addr.ip.ipaddr_v6 = (struct in6_addr)IN6ADDR_ANY_INIT;
	} else {
		global_p->prefix.ead_addr.ip.ipa_type = IPADDR_NONE;
		/* ipa_type is IPADDR_NONE, zero everything */
		memset(&global_p->prefix.ead_addr.ip, 0, sizeof(struct ipaddr));
	}
	global_p->prefix.ead_addr.frag_id = 0;
}

/* EAD prefix in the global table doesn't include the VTEP-IP so
 * we need to create a different copy for the VNI
 */
static inline struct prefix_evpn *
evpn_type1_prefix_vni_ip_copy(struct prefix_evpn *vni_p,
			      const struct prefix_evpn *global_p,
			      const struct attr *attr)
{
	memcpy(vni_p, global_p, sizeof(*vni_p));
	/* Extract originator IP from attr based on nexthop length */
	if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4 ||
	    attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV4) {
		/* IPv4 nexthop */
		ipaddr_set_v4(&vni_p->prefix.ead_addr.ip, attr->nexthop);
	} else if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL ||
		   attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL ||
		   attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL ||
		   attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) {
		/* IPv6 nexthop - use global address */
		ipaddr_set_v6(&vni_p->prefix.ead_addr.ip, &attr->mp_nexthop_global);
	} else {
		/* IPADDR_NONE - should not happen, but handle gracefully */
		vni_p->prefix.ead_addr.ip.ipa_type = IPADDR_NONE;
		memset(&vni_p->prefix.ead_addr.ip, 0, sizeof(vni_p->prefix.ead_addr.ip));
	}

	return vni_p;
}

static inline void evpn_type2_prefix_global_copy(
	struct prefix_evpn *global_p, const struct prefix_evpn *vni_p,
	const struct ethaddr *mac, const struct ipaddr *ip)
{
	memcpy(global_p, vni_p, sizeof(*global_p));

	if (mac)
		global_p->prefix.macip_addr.mac = *mac;

	if (ip)
		global_p->prefix.macip_addr.ip = *ip;
}

static inline void
evpn_type2_prefix_vni_ip_copy(struct prefix_evpn *vni_p,
			      const struct prefix_evpn *global_p)
{
	memcpy(vni_p, global_p, sizeof(*vni_p));
	memset(&vni_p->prefix.macip_addr.mac, 0, sizeof(struct ethaddr));
}

static inline void
evpn_type2_prefix_vni_mac_copy(struct prefix_evpn *vni_p,
			       const struct prefix_evpn *global_p)
{
	memcpy(vni_p, global_p, sizeof(*vni_p));
	memset(&vni_p->prefix.macip_addr.ip, 0, sizeof(struct ipaddr));
}

/* Get MAC of path_info prefix */
static inline struct ethaddr *
evpn_type2_path_info_get_mac(const struct bgp_path_info *local_pi)
{
	assert(local_pi->extra && local_pi->extra->evpn);
	return &local_pi->extra->evpn->vni_info.mac;
}

/* Get IP of path_info prefix */
static inline struct ipaddr *
evpn_type2_path_info_get_ip(const struct bgp_path_info *local_pi)
{
	assert(local_pi->extra && local_pi->extra->evpn);
	return &local_pi->extra->evpn->vni_info.ip;
}

/* Set MAC of path_info prefix */
static inline void evpn_type2_path_info_set_mac(struct bgp_path_info *local_pi,
						const struct ethaddr mac)
{
	assert(local_pi->extra && local_pi->extra->evpn);
	local_pi->extra->evpn->vni_info.mac = mac;
}

/* Set IP of path_info prefix */
static inline void evpn_type2_path_info_set_ip(struct bgp_path_info *local_pi,
					       const struct ipaddr ip)
{
	assert(local_pi->extra && local_pi->extra->evpn);
	local_pi->extra->evpn->vni_info.ip = ip;
}

/* Is the IP empty for the RT's dest? */
static inline bool is_evpn_type2_dest_ipaddr_none(const struct bgp_dest *dest)
{
	const struct prefix_evpn *evp =
		(const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	assert(evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE);
	return is_evpn_prefix_ipaddr_none(evp);
}

static inline int evpn_default_originate_set(struct bgp *bgp, afi_t afi,
					     safi_t safi)
{
	if (afi == AFI_IP &&
	    CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN],
		       BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV4))
		return 1;
	else if (afi == AFI_IP6 &&
		 CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN],
			    BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV6))
		return 1;
	return 0;
}

static inline void es_get_system_mac(esi_t *esi,
				     struct ethaddr *mac)
{
	/*
	 * for type-1 and type-3 ESIs,
	 * the system mac starts at val[1]
	 */
	memcpy(mac, &esi->val[1], ETH_ALEN);
}

static inline bool bgp_evpn_is_path_local(struct bgp *bgp,
		struct bgp_path_info *pi)
{
	return (pi->peer == bgp->peer_self
			&& pi->type == ZEBRA_ROUTE_BGP
			&& pi->sub_type == BGP_ROUTE_STATIC);
}

extern void bgp_evpn_install_uninstall_default_route(struct bgp *bgp_vrf, afi_t afi, bool add);
extern void bgp_evpn_l2vni_regenerate_effective_import_rts(struct bgp *bgp, struct evpn_bd *vpn);
extern void bgp_evpn_l2vni_regenerate_effective_export_rts(struct bgp *bgp, struct evpn_bd *vpn);
/*
 * Whether the route-target configuration want, with the auto route target
 * format rfc8365, gives vpn other effective import (export) route targets
 * than it has: only then do its imports (its routes) change.
 */
extern bool bgp_evpn_l2vni_import_rts_differ(struct evpn_bd *vpn, struct bgp_evpn_rt_config *want,
					     bool rfc8365);
extern bool bgp_evpn_l2vni_export_rts_differ(struct bgp *bgp, struct evpn_bd *vpn,
					     struct bgp_evpn_rt_config *want, bool rfc8365);
extern int bgp_evpn_handle_export_rt_change(struct bgp *bgp, struct evpn_bd *vpn);
extern void bgp_evpn_handle_vrf_rd_change(struct bgp *bgp_vrf, int withdraw);
extern void bgp_evpn_handle_rd_change(struct bgp *bgp, struct evpn_bd *vpn, int withdraw);
void bgp_evpn_handle_global_macvrf_soo_change(struct bgp *bgp,
					      struct ecommunity *new_soo);
/*
 * The routes that came before a bridge domain went live or a tenant got its L3VNI
 * come to them later, by a walk over the EVPN table: whether the bridge domain still
 * waits for them, how many bridge domains and tenants wait for those of the instance,
 * and how many walks there were.
 */
extern bool bgp_evpn_import_waits(const struct evpn_bd *vpn);
extern size_t bgp_evpn_import_open(const struct bgp *bgp);
extern uint64_t bgp_evpn_import_walks(const struct bgp *bgp);
/* All that wait get their routes before it returns. */
extern void bgp_evpn_import_finish(struct bgp *bgp);
/* None waits any more: the instance ends. */
extern void bgp_evpn_import_stop(struct bgp *bgp);
extern void bgp_evpn_prune_routes(struct bgp *bgp, struct evpn_bd *vpn);
extern int bgp_evpn_install_routes(struct bgp *bgp, struct evpn_bd *vpn);
extern void bgp_evpn_map_vrf_to_its_rts(struct bgp *bgp_vrf);
extern void bgp_evpn_unmap_vrf_from_its_rts(struct bgp *bgp_vrf);
/*
 * The route targets of the IP-VRF bgp_vrf become want (the manual lists and
 * the auto modes) with the RFC 8365 form of its auto route targets per
 * direction, each direction in one transition: an import change maps the VRF
 * to the final set, and one walk ends what that does not name and brings what
 * it does; an export change updates the VRF's routes once
 * under the final set. A direction equal to what the VRF holds does
 * nothing. The entries of a changed list move into the VRF and want gets
 * the old ones: the caller frees what want holds after the call.
 */
extern void bgp_evpn_vrf_rt_policy_apply(struct bgp *bgp_vrf, struct bgp_evpn_rt_config *want,
					 bool rfc8365_import, bool rfc8365_export);
/*
 * Whether the IP-VRF bgp_vrf strips the symmetric attributes of the MAC/IP
 * routes it receives, so imports none of them. A change moves the MAC/IP
 * routes that are present (bgp_evpn_vrf_rt2_receive_apply()), at once or at
 * the release of the hold.
 */
extern void bgp_evpn_vrf_rt2_strip_symmetric_set(struct bgp *bgp_vrf, bool strip);
extern void bgp_evpn_map_vni_to_its_rts(struct bgp *bgp, struct evpn_bd *vpn);
extern void bgp_evpn_unmap_vni_from_its_rts(struct bgp *bgp, struct evpn_bd *vpn);
extern void bgp_evpn_derive_auto_rt_import(struct bgp *bgp, struct evpn_bd *vpn);
extern void bgp_evpn_derive_auto_rt_export(struct bgp *bgp, struct evpn_bd *vpn);
extern void bgp_evpn_derive_auto_rd(struct bgp *bgp, struct evpn_bd *vpn);
extern void bgp_evpn_derive_auto_rd_for_vrf(struct bgp *bgp);
/*
 * The RD a holder originates its routes under, NULL while it holds none:
 * of an L2VNI (its MAC/IP, IMET and EAD per EVI routes) and of an IP-VRF
 * (its IP prefix routes). Every local route of the holder enters the
 * global table under this RD and only while there is one.
 */
extern struct prefix_rd *evpn_bd_held_rd(struct evpn_bd *vpn);
extern struct prefix_rd *bgp_evpn_vrf_held_rd(struct bgp *bgp_vrf);
/*
 * Why an object has no RD, as the shows say it (NULL: it has one, the
 * gate above gives it): an L2VNI, an IP-VRF. buf holds the text.
 */
extern const char *evpn_bd_rd_none(struct evpn_bd *vpn, char *buf, size_t size);
extern const char *bgp_evpn_vrf_rd_none(struct bgp *bgp_vrf, char *buf, size_t size);

/*
 * The RD of an EVPN object in the shows, one form for every object: rd
 * where it has one, else none and why. The JSON has key with the RD, or
 * key_none with the reason; the text is the RD, or "none, " and the
 * reason.
 */
extern void bgp_evpn_rd_json(json_object *json, const char *key, const char *key_none,
			     const struct prefix_rd *rd, enum asnotation_mode asnotation,
			     const char *none);
extern const char *bgp_evpn_rd_text(char *buf, size_t size, const struct prefix_rd *rd,
				    enum asnotation_mode asnotation, const char *none);
extern struct evpn_bd *evpn_bd_lookup(struct bgp *bgp, vni_t vni);
/* The endpoint of a VNI: of the L3VNI of bgp_vrf, or (NULL) of vpn. */
extern void bgp_evpn_handle_tunnel_ip_change(struct bgp *bgp_vrf, struct bgp *bgp_evpn,
					     struct evpn_bd *vpn, struct ipaddr *originator_ip);
/*
 * The incarnation of an object bgpd makes now: a bridge domain
 * (evpn_bd_new()) or an Ethernet segment (bgp_evpn_es_new()). One counter
 * for the process, from 1 on, never reset: a number names one object in
 * the life of the process. 0 names none.
 */
extern uint64_t bgp_evpn_incarnation_next(void);
extern struct evpn_bd *evpn_bd_new(struct bgp *bgp, vni_t vni, struct ipaddr *originator_ip,
				   const struct zapi_evpn_l2_said *said);
extern void evpn_bd_free(struct bgp *bgp, struct evpn_bd *vpn);
/*
 * A live VNI after zebra connected again: its selected remote routes (the
 * remote VTEPs and MAC/IP routes) sent to zebra again, which a re-import
 * would not do, it skips paths whose attributes did not change. And at the
 * echo of zebra's full replay, the local MACs and neighbors the replay
 * left out deleted if zebra read them completely, the IRB entries it left
 * out deleted.
 */
extern void bgp_evpn_vni_zebra_replay(struct bgp *bgp, struct evpn_bd *vpn);
extern void bgp_evpn_vni_zebra_sweep(struct bgp *bgp, struct evpn_bd *vpn, bool complete);
/*
 * zebra has no host of the segment in vpn: what an older one had told goes, also while the
 * replay of this one is under way or was not complete.
 */
extern void bgp_evpn_es_hosts_gone(struct bgp *bgp, struct evpn_bd *vpn, const esi_t *esi);
extern bool bgp_evpn_lookup_l3vni_l2vni_table(vni_t vni);
extern int update_routes_for_vni(struct bgp *bgp, struct evpn_bd *vpn);
/*
 * The acts of the release of the EVPN hold (bgp_evpn_hold.h) that have no
 * public function of their own: the local routes of vpn advertised into
 * the global table under its RD (the advertising half of
 * bgp_evpn_handle_rd_change()); the install of the imports of bgp_vrf; the
 * MAC/IP routes of bgp_vrf as its receive setting has them: every copy out
 * of its unicast tables, or those imported that its import rules let in now.
 * The latter touches no IP prefix route.
 * And the RT-3 of a live vpn whose flood mode is head-end replication, as
 * the flood walk (bgp_evpn_flood_control_change()) originates it.
 */
extern void bgp_evpn_vni_advertise_global(struct bgp *bgp, struct evpn_bd *vpn);
extern void bgp_evpn_vni_type3_originate(struct bgp *bgp, struct evpn_bd *vpn);
extern void bgp_evpn_vrf_install_routes(struct bgp *bgp_vrf);
/*
 * One walk makes the imports of all the IP-VRFs of the list what their route
 * targets and settings say now: prefixes, of the IP prefix routes too, not of
 * the MAC/IP routes alone.
 */
extern void bgp_evpn_vrfs_import(const struct list *vrfs, bool prefixes);
extern void bgp_evpn_vrf_rt2_receive_apply(struct bgp *bgp_vrf);
/*
 * The local path of dest that publisher published (bgp_route.h,
 * bgp_path_info_extra_evpn.publisher): an L2VNI, an Ethernet segment, a
 * VRF instance. Every update and withdrawal of a local route finds its
 * path here, in the global table and in the object's own tables.
 */
extern struct bgp_path_info *bgp_evpn_published_path(struct bgp *bgp, struct bgp_dest *dest,
						     struct bgp_evpn_publisher publisher);
extern void bgp_evpn_path_publisher_set(struct bgp_path_info *pi,
					struct bgp_evpn_publisher publisher);
/* The publisher value of a bridge domain, an Ethernet segment, a VRF instance. */
extern struct bgp_evpn_publisher bgp_evpn_publisher_bd(const struct evpn_bd *vpn);
extern struct bgp_evpn_publisher bgp_evpn_publisher_es(const struct bgp_evpn_es *es);
extern struct bgp_evpn_publisher bgp_evpn_publisher_tenant(const struct bgp *bgp_vrf);
/* publisher's local path of dest marked for deletion, NULL: it published none there */
extern struct bgp_path_info *delete_evpn_route_entry(struct bgp *bgp, afi_t afi, safi_t safi,
						     struct bgp_dest *dest,
						     struct bgp_evpn_publisher publisher);
int evpn_bd_list_cmp(void *p1, void *p2);
/* The VTEP of pi: its next hop. */
extern void bgp_evpn_path_vtep(const struct bgp_path_info *pi, struct ipaddr *vtep);
extern int evpn_route_select_install(struct bgp *bgp, struct evpn_bd *vpn, struct bgp_dest *dest,
				     struct bgp_path_info *pi);
extern struct bgp_dest *
bgp_evpn_global_node_get(struct bgp_table *table, afi_t afi, safi_t safi,
			 const struct prefix_evpn *evp, struct prefix_rd *prd,
			 const struct bgp_path_info *local_pi);
extern struct bgp_dest *bgp_evpn_global_node_lookup(
	struct bgp_table *table, safi_t safi, const struct prefix_evpn *evp,
	struct prefix_rd *prd, const struct bgp_path_info *local_pi);
extern struct bgp_dest *
bgp_evpn_vni_ip_node_get(struct bgp_table *const table,
			 const struct prefix_evpn *evp,
			 const struct bgp_path_info *parent_pi);
extern struct bgp_dest *
bgp_evpn_vni_ip_node_lookup(const struct bgp_table *const table,
			    const struct prefix_evpn *evp,
			    const struct bgp_path_info *parent_pi);
extern struct bgp_dest *
bgp_evpn_vni_mac_node_get(struct bgp_table *const table,
			  const struct prefix_evpn *evp,
			  const struct bgp_path_info *parent_pi);
extern struct bgp_dest *
bgp_evpn_vni_mac_node_lookup(const struct bgp_table *const table,
			     const struct prefix_evpn *evp,
			     const struct bgp_path_info *parent_pi);
extern struct bgp_dest *evpn_bd_node_get(struct evpn_bd *vpn, const struct prefix_evpn *p,
					 const struct bgp_path_info *parent_pi);
extern struct bgp_dest *evpn_bd_node_lookup(const struct evpn_bd *vpn, const struct prefix_evpn *p,
					    const struct bgp_path_info *parent_pi);

/* The ways an EVI or an IP-VRF is found by a route target of a route. */
#define EVPN_RT_WAYS 2
extern void evpn_evis_of_rt(struct bgp *bgp, const struct ecommunity *ecom, uint32_t i,
			    struct list *evis[EVPN_RT_WAYS]);
extern void evpn_vrfs_of_rt(struct bgp *bgp, const struct ecommunity *ecom, uint32_t i,
			    struct list *vrfs[EVPN_RT_WAYS]);
extern bool bgp_evpn_route_matches_macvrf_soo(struct bgp_path_info *pi,
					      const struct prefix_evpn *evp);
extern bool bgp_evpn_type5_route_is_vpn(const struct prefix_evpn *evp,
					const struct bgp_path_info *pi);
/*
 * The copies of a received route, each written or ended in its place: for
 * bgp_evpn_import_pass.c alone.
 */
extern void evpn_bd_copy_write(struct evpn_bd *vpn, enum evpn_import_part part,
			       const struct prefix_evpn *p, struct bgp_path_info *parent_pi);
extern void evpn_bd_copy_end(struct evpn_bd *vpn, enum evpn_import_part part,
			     struct bgp_path_info *pi);
extern bool evpn_vrf_takes(const struct bgp *bgp_vrf, const struct prefix_evpn *evp,
			   struct bgp_path_info *parent_pi, struct ethaddr *rmac);
extern void evpn_vrf_copy_write(struct bgp *bgp_vrf, const struct prefix_evpn *evp,
				struct bgp_path_info *parent_pi, const struct ethaddr *rmac);
extern void evpn_vrf_copy_end(struct bgp *bgp_vrf, struct bgp_path_info *pi);
/* The labels of a copy and of its route, for the copies above and those of bgp_evpn_vpn_table.c. */
extern bool evpn_copy_labels_same(const struct bgp_path_info *copy,
				  const struct bgp_path_info *route);
extern void evpn_copy_labels_set(struct bgp_dest *dest, struct bgp_path_info *copy,
				 const struct bgp_path_info *route);
extern void bgp_evpn_update_type2_route_entry(struct bgp *bgp, struct evpn_bd *vpn,
					      struct bgp_dest *rn, struct bgp_path_info *local_pi,
					      const char *caller);
extern bool bgp_evpn_vrf_import_ask(struct bgp *bgp_vrf, struct bgp_path_info *pi,
				    enum evpn_vrf_import_answer *answer, struct ethaddr *rmac,
				    bool *copy);
extern void bgp_evpn_xxport_delete_ecomm(void *val);
extern int bgp_evpn_route_target_cmp(struct ecommunity *ecom1,
				     struct ecommunity *ecom2);
extern void bgp_evpn_handle_deferred_bestpath_for_vnis(struct bgp *bgp, uint16_t cnt);
extern uint16_t bgp_deferred_path_selection(struct bgp *bgp, afi_t afi, safi_t safi,
					    struct bgp_table *table, uint16_t cnt,
					    struct evpn_bd *vpn, bool evpn_select);

#endif /* _BGP_EVPN_PRIVATE_H */
