// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP message definition header.
 * Copyright (C) 1996, 97, 98, 99, 2000 Kunihiro Ishiguro
 */

#ifndef _QUAGGA_BGPD_H
#define _QUAGGA_BGPD_H

#include "qobj.h"
#include <pthread.h>

#include "hook.h"
#include "frr_pthread.h"
#include "frratomic.h"
#include "lib/json.h"
#include "vrf.h"
#include "vty.h"
#include "srv6.h"
#include "evpn_lease.h"
#include "iana_afi.h"
#include "asn.h"
#include "bgpd/bgp_gr_table.h"
#include "bgpd/bgp_ra.h"
#include "bgpd/bgp_zebra_slot.h"

PREDECL_LIST(zebra_announce);
PREDECL_LIST(bgp_emptied_rd_tables);
PREDECL_HASH(bgp_upa_prefix_hash);
PREDECL_HASH(bgp_generations);

enum bgp_bp_install_type {
	/* ptr: the destination */
	BGP_BP_INSTALL_ROUTE,
	/* ptr: struct bgp_gr_item, the word of a table behind its routes */
	BGP_BP_INSTALL_GR_WORD,
	/* ptr: none. The turn of the words of the EVIs (bgp_evpn_es_word.h), one for all. */
	BGP_BP_INSTALL_ES_WORDS,
};

struct bgp_bp_install_node {
	struct zebra_announce_item zai;
	enum bgp_bp_install_type type;
	void *ptr;
	bool early_queue;
	/* a withdrawal in front of a selection that waits (bgp_zebra_route_withdraw_ahead()) */
	bool ahead;

	/* a route: what the slot holds, the path of the last change and the one to tell first */
	struct bgp_zebra_slot slot;
	struct bgp_path_info *path;
	struct bgp_path_info *first;
	struct evpn_bd *vpn;
};

/* For union sockunion.  */
#include "queue.h"
#include "sockunion.h"
#include "routemap.h"
#include "linklist.h"
#include "bgp_memory.h"
#include "bitfield.h"
#include "vxlan.h"
#include "bgp_labelpool.h"
#include "bgp_addpath_types.h"
#include "bgp_nexthop.h"
#include "bgp_io.h"
#include "bgp_damp.h"
/* BGP_ADMIN_SHUTDOWN_MSG_LEN, which mgmtd's rules of the model read too */
#include "bgp_model.h"
#include "bgp_rib_key.h"
#include "bgp_zebra_assoc.h"

#include "lib/bfd.h"
#include "lib/evpn_df_word.h"

/* UPA prefix tracking structure for typesafe hash.
 * Wraps a prefix to allow storage in intrusive typesafe hash tables.
 */
struct bgp_upa_prefix_entry {
	struct prefix prefix;
	struct bgp_upa_prefix_hash_item hash_link;
};

#define BGP_MAX_HOSTNAME 64	/* Linux max, is larger than most other sys */
#define BGP_PEER_MAX_HASH_SIZE 16384

/* Default interval for IPv6 RAs when triggered by BGP unnumbered neighbor. */
#define BGP_UNNUM_DEFAULT_RA_INTERVAL 10

/* Max number of peers to process without rescheduling */
#define BGP_CONN_ERROR_DEQUEUE_MAX 10
/* Limit the number of clearing dests we'll process per callback */
#define BGP_CLEARING_BATCH_MAX_DESTS 100

struct update_subgroup;
struct bpacket;
struct bgp_pbr_config;
struct bgp_membership;

/*
 * Allow the neighbor XXXX remote-as to take internal or external
 * AS_SPECIFIED is zero to auto-inherit original non-feature/enhancement
 * behavior
 * in the system.
 */
enum peer_asn_type {
	AS_UNSPECIFIED = 1,
	AS_SPECIFIED = 2,
	AS_INTERNAL = 4,
	AS_EXTERNAL = 8,
	AS_AUTO = 16,
};

/* Zebra Gracaful Restart states */
enum zebra_gr_mode {
	ZEBRA_GR_DISABLE = 0,
	ZEBRA_GR_ENABLE
};

/* Typedef BGP specific types.  */
typedef uint16_t as16_t; /* we may still encounter 16 Bit asnums */
typedef uint16_t bgp_size_t;

enum bgp_af_index {
	BGP_AF_START,
	BGP_AF_IPV4_UNICAST = BGP_AF_START,
	BGP_AF_IPV4_MULTICAST,
	BGP_AF_IPV4_VPN,
	BGP_AF_IPV6_UNICAST,
	BGP_AF_IPV6_MULTICAST,
	BGP_AF_IPV6_VPN,
	BGP_AF_IPV4_ENCAP,
	BGP_AF_IPV6_ENCAP,
	BGP_AF_L2VPN_EVPN,
	BGP_AF_IPV4_LBL_UNICAST,
	BGP_AF_IPV6_LBL_UNICAST,
	BGP_AF_IPV4_FLOWSPEC,
	BGP_AF_IPV6_FLOWSPEC,
	BGP_AF_BGP_LS,
	BGP_AF_IPV4_UNREACH,
	BGP_AF_IPV6_UNREACH,
	BGP_AF_MAX
};

#define AF_FOREACH(af) for ((af) = BGP_AF_START; (af) < BGP_AF_MAX; (af)++)

#define FOREACH_SAFI(safi)                                            \
	for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++)

extern struct frr_pthread *bgp_pth_io;
extern struct frr_pthread *bgp_pth_ka;

/* FIFO list for peer connections */
PREDECL_LIST(peer_connection_fifo);

/* BGP master for system wide configurations and variables.  */
struct bgp_master {
	/* BGP instance list.  */
	struct list *bgp;
	/* the instances of that list by their generation (bgp_lookup_by_generation()) */
	struct bgp_generations_head generations;

	/* BGP thread master.  */
	struct event_loop *master;

	/* Listening sockets */
	struct list *listen_sockets;

	/* BGP port number.  */
	uint16_t port;

	/* FIFO list head for peer connections */
	struct peer_connection_fifo_head connection_fifo;
	struct event *e_process_packet;
	pthread_mutex_t peer_connection_mtx;

	/* Listener addresses */
	struct list *addresses;

	/* The Mac table */
	struct hash *self_mac_hash;

	/* BGP start time.  */
	time_t start_time;

	/* Various BGP global configuration.  */
	uint8_t options;

#define BGP_OPT_NO_FIB                   (1 << 0)
#define BGP_OPT_NO_LISTEN                (1 << 1)
#define BGP_OPT_NO_ZEBRA                 (1 << 2)
#define BGP_OPT_TRAPS_RFC4273            (1 << 3)
#define BGP_OPT_TRAPS_BGP4MIBV2          (1 << 4)
#define BGP_OPT_TRAPS_RFC4382		 (1 << 5)

	uint64_t updgrp_idspace;
	uint64_t subgrp_idspace;

	/* a look at what a graceful restart still has to say (bgp_gr_words.h) */
	struct event *t_gr_words;
	/* a look at whom it waits for, and at the records of zebra (bgp_gr_ask()) */
	struct event *t_gr_look;
	/* and the next one by itself, with the pause before it in ms, 0: none */
	struct event *t_gr_look_again;
	uint32_t gr_look_pause;

	/* timer to dampen route map changes */
	struct event *t_rmap_update; /* Handle route map updates */
	uint32_t rmap_update_timer;   /* Route map update timer */
#define RMAP_DEFAULT_UPDATE_TIMER 5 /* disabled by default */

	/* dynamic mpls label allocation pool */
	struct labelpool labelpool;

	/* BGP-EVPN VRF ID. Defaults to default VRF (if any) */
	struct bgp* bgp_evpn;

	/* How big should we set the socket buffer size */
	uint32_t socket_buffer;

	/* Should we do wait for fib install globally? */
	bool wait_for_fib;

	/* Advertisement delay (ms) for suppress-fib-pending (global) */
	uint16_t suppress_fib_adv_delay;

	/*
	 * Whether bgpd asked zebra, on the present connection, to tell it
	 * the fate of its routes. bgp_zebra_route_notify_sync() keeps it equal
	 * to what wait_for_fib and the instances want.
	 */
	bool route_notify_requested;

	/*
	 * The router ID that zebra gave the default VRF last. Every instance
	 * of the default VRF (the base instance and each view) has it as its
	 * router_id_zebra, also one made after zebra told it (bgp_get()).
	 * bgpd asks for it as long as it is connected, whatever instances run.
	 * It is the one of the present connection: a loss of zebra sets it
	 * (and each instance's router_id_zebra) to 0 (bgp_zebra_disconnected()).
	 */
	struct in_addr router_id_zebra;

	/* EVPN multihoming */
	struct bgp_evpn_mh_info *mh_info;

	/* global update-delay timer values */
	uint16_t v_update_delay;
	uint16_t v_establish_wait;
	/* global advertisement-delay timer value */
	uint16_t v_advertisement_delay;

	uint32_t flags;
#define BM_FLAG_GRACEFUL_SHUTDOWN        (1 << 0)
#define BM_FLAG_SEND_EXTRA_DATA_TO_ZEBRA (1 << 1)
#define BM_FLAG_MAINTENANCE_MODE	 (1 << 2)
#define BM_FLAG_GR_RESTARTER		 (1 << 3)
#define BM_FLAG_GR_DISABLED		 (1 << 4)
#define BM_FLAG_GR_PRESERVE_FWD		 (1 << 5)
#define BM_FLAG_GRACEFUL_RESTART	 (1 << 6)
#define BM_FLAG_GR_COMPLETE		 (1 << 7)
#define BM_FLAG_IPV6_NO_AUTO_RA		 (1 << 8)
#define BM_FLAG_CONFIG_LOADED		 (1 << 9)
/* the load has ended, by its end mark or by its time, and the instances heard of it */
#define BM_FLAG_LOAD_OVER (1 << 10)

#define BM_FLAG_GR_CONFIGURED (BM_FLAG_GR_RESTARTER | BM_FLAG_GR_DISABLED)

	/* BGP-wide graceful restart config params */
	uint32_t restart_time;
	uint32_t stalepath_time;
	uint32_t select_defer_time;
	uint32_t rib_stale_time;

	time_t startup_time;
	time_t gr_completion_time;

	bool terminating;	/* global flag that sigint terminate seen */

	/* TOS value for outgoing packets in BGP connections */
	uint8_t ip_tos;

#define BM_DEFAULT_Q_LIMIT 10000
	uint32_t inq_limit;
	uint32_t outq_limit;

	struct event *t_bgp_sync_label_manager;

	struct event *t_bgp_zebra_route;
	/* what is due in the VPN table outside of a leak hold (bgp_leak_hold.c) */
	struct event *t_vpn_leak_due;

	bool v6_with_v4_nexthops;

	/* Debug buffer for received UPDATE attributes (single-threaded) */
	char rcvd_attr_str[BUFSIZ];
	bool rcvd_attr_printed;

	/* To preserve ordering of installations into zebra across all Vrfs */
	struct zebra_announce_head zebra_announce_head;
	struct zebra_announce_head zebra_announce_early_head;

	/* ID value for peer clearing batches */
	uint32_t peer_clearing_batch_id;

	/* Limits for batched peer clearing code:
	 * Max number of errored peers to process without rescheduling
	 */
	uint32_t peer_conn_errs_dequeue_limit;
	/* Limit the number of clearing dests we'll process per callback */
	uint32_t peer_clearing_batch_max_dests;

	QOBJ_FIELDS;
};
DECLARE_QOBJ_TYPE(bgp_master);

/* BGP route-map structure.  */
struct bgp_rmap {
	char *name;
	struct route_map *map;
};

struct bgp_redist {
	unsigned short instance;

	/* BGP redistribute metric configuration. */
	uint8_t redist_metric_flag;
	uint32_t redist_metric;

	/* BGP redistribute route-map.  */
	struct bgp_rmap rmap;
};

enum vpn_policy_direction {
	BGP_VPN_POLICY_DIR_FROMVPN = 0,
	BGP_VPN_POLICY_DIR_TOVPN = 1,
	BGP_VPN_POLICY_DIR_MAX = 2
};

struct srv6_policy {
	uint32_t sid_index; /* unset => set to 0 */
	struct in6_addr *sid_explicit;
	struct in6_addr *sid;
	struct srv6_locator *sid_locator;
	struct in6_addr *zebra_sid_last_sent;
	char *rmap_name;
	/* the map of rmap_name, counted (route_map_binding_resolve()) */
	struct route_map *rmap;
	uint32_t flags;
#define SRV6_POLICY_FLAG_BEHAVIOR_DT46 (1 << 0)
#define SRV6_POLICY_FLAG_SID_AUTO      (1 << 1)
};

struct vpn_policy {
	struct bgp *bgp; /* parent */
	afi_t afi;
	struct ecommunity *rtlist[BGP_VPN_POLICY_DIR_MAX];
	struct ecommunity *import_redirect_rtlist;
	char *rmap_name[BGP_VPN_POLICY_DIR_MAX];
	struct route_map *rmap[BGP_VPN_POLICY_DIR_MAX];

	/* should be mpls_label_t? */
	uint32_t tovpn_label; /* may be MPLS_LABEL_NONE */
	uint32_t tovpn_zebra_vrf_label_last_sent;
	char *tovpn_rd_pretty;
	struct prefix_rd tovpn_rd;
	struct prefix tovpn_nexthop; /* unset => set to 0 */
	uint32_t flags;
#define BGP_VPN_POLICY_TOVPN_LABEL_AUTO        (1 << 0)
#define BGP_VPN_POLICY_TOVPN_RD_SET            (1 << 1)
#define BGP_VPN_POLICY_TOVPN_NEXTHOP_SET       (1 << 2)
#define BGP_VPN_POLICY_TOVPN_SID_AUTO          (1 << 3)
#define BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP (1 << 4)
/* Manual label is registered with zebra label manager */
#define BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG (1 << 5)
#define BGP_VPN_POLICY_TOVPN_SID_EXPLICIT     (1 << 6)
/* Is this RD value set by the cli? */
#define BGP_VPN_POLICY_TOVPN_RD_CLI_SET       (1 << 7)
#define BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE    (1 << 8)
/* Is this RT value set by the cli? */
#define BGP_VPN_POLICY_TOVPN_RT_CLI_SET (1 << 9)
/*
 * Something of the exports may be published: a route
 * passed the eligibility of the export once since the last withdrawal of
 * all exports (a VPN child, a source linked to a per-next-hop label or a
 * route waiting for one). Set by vpn_leak_from_vrf_update(), cleared by
 * vpn_leak_from_vrf_withdraw_all(); the withdrawals ask it, not the
 * eligibility of now.
 */
#define BGP_VPN_POLICY_TOVPN_LEAKED (1 << 10)
/*
 * The instance ends and imports no more, whatever its import policy says
 * (vpn_leak_import_end()). A fact of the instance and not of its
 * configuration: nothing clears it.
 */
#define BGP_VPN_POLICY_FROMVPN_ENDED (1 << 11)

	/*
	 * If we are importing another vrf into us keep a list of
	 * vrf names that are being imported into us.
	 */
	struct list *import_vrf;

	/*
	 * The names of import_vrf whose EVPN routes are leaked by their
	 * own EVPN forwarding (evpn-route-next-hop direct), the others
	 * through the source's VRF device; NULL where none.
	 */
	struct list *import_vrf_evpn_direct;
	/*
	 * Whether the EVPN routes that this instance imports from the VPN
	 * by route target and that another instance of this router exported
	 * are leaked by their own EVPN forwarding (evpn-route-next-hop of
	 * the family direct), else through the source's VRF device.
	 */
	bool import_vpn_evpn_direct;

	/*
	 * if we are being exported to another vrf keep a list of
	 * vrf names that we are being exported to.
	 */
	struct list *export_vrf;

	/*
	 * Segment-Routing SRv6 Mode
	 */
	uint32_t tovpn_sid_index; /* unset => set to 0 */
	struct in6_addr *tovpn_sid;
	struct in6_addr *tovpn_sid_explicit;
	struct srv6_locator *tovpn_sid_locator;
	uint32_t tovpn_sid_transpose_label;
	struct in6_addr *tovpn_zebra_vrf_sid_last_sent;
};

/*
 * Type of 'struct bgp'.
 * - Default: The default instance
 * - VRF: A specific (non-default) VRF
 * - View: An instance used for route exchange
 * The "default" instance is treated separately to simplify the code. Note
 * that if deployed in a Multi-VRF environment, it may not exist.
 */
enum bgp_instance_type {
	BGP_INSTANCE_TYPE_DEFAULT,
	BGP_INSTANCE_TYPE_VRF,
	BGP_INSTANCE_TYPE_VIEW
};

/*
 * Whether a table waits for no neighbor any more: its first tier is over, and
 * the second one if it was opened.
 */
#define BGP_GR_SELECT_DEFER_DONE(bgp, afi, safi)                                                  \
	((bgp)->gr_info[afi][safi].select_defer_over &&                                           \
	 (!(bgp)->gr_info[afi][safi].select_defer_tier2_required ||                               \
	  (bgp)->gr_info[afi][safi].select_defer_over_tier2))

/*
 * Send eor if:
 * If eor is enabled and
 * 1. GR is NOT enabled
 * OR
 * 2. GR is enabled and complete
 */
#define BGP_SEND_EOR(bgp, afi, safi)                                                              \
	(!CHECK_FLAG(bgp->flags, BGP_FLAG_GR_DISABLE_EOR) && !bgp_in_graceful_restart() &&        \
	 bgp_gr_end_of_rib_may_go(bgp, afi, safi))

/*
 * Checks is tier1 or tier2 GR select deferral timer is
 * running for given afi safi in given BGP instance
 */
#define BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING(bgp, afi, safi)                                   \
	(bgp->gr_info[afi][safi].t_select_deferral ||                                             \
	 bgp->gr_info[afi][safi].t_select_deferral_tier2)

/* BGP GR Global ds */

#define BGP_GLOBAL_GR_MODE 4
#define BGP_GLOBAL_GR_EVENT_CMD 4

/* Graceful restart selection deferral timer info */
struct graceful_restart_info {
	/* Deferral Timer */
	struct event *t_select_deferral;

	/* If multihop BGP peers are present, and if their
	 * loopback is learnt via another BGP peer,
	 * then BGP needs to do 2 level deferred bestpath
	 * calculation. Hence we need additional select
	 * deferral timer
	 */
	struct event *t_select_deferral_tier2;
	/* Routes Deferred */
	uint32_t gr_deferred;
	/* Routes waiting for FIB install */
	uint32_t gr_route_fib_install_pending_cnt;
	/* Bounds the wait for their installation, once the neighbors' wait ended */
	struct event *t_fib_install;
	/* It has expired: what was selected until then holds the table no more */
	bool fib_install_over;
	/* The table waits for the open work of zebra alone since then, 0: not yet */
	time_t answers_since;
	/* The connection to zebra in which a look found that work over, 0: not yet */
	uint32_t work_over_conn;
	/* Best route select */
	struct event *t_route_select;
	/* AFI, SAFI enabled */
	bool af_enabled;
	/* Route update completed */
	bool route_sync;
	bool select_defer_over;
	bool select_defer_tier2_required;
	bool select_defer_over_tier2;
	bool route_sync_tier2;
	/* what zebra still has to hear of the table (bgp_gr_words.h) */
	struct bgp_gr_word zebra_word;
	/* and where it is on its way, NULL: in no queue */
	struct bgp_gr_item *zebra_item;
	/* the same for End-of-RIB to the neighbors, also of the VPN families */
	struct bgp_gr_word neighbor_word;
	struct bgp_gr_item *neighbor_item;
	/* the mark behind the last selection, and that it had its turn */
	struct bgp_gr_item *own_item;
	bool own_served;
	/*
	 * End-of-RIB waits for the installation of routes that were selected
	 * behind the own wait of the table, for so long: while nothing else
	 * holds it. zebra did not answer in that time, or not in that of
	 * t_fib_install; that says nothing of the routes an open feed brings.
	 */
	struct event *t_late_install;
	bool late_install_over;
};

enum global_mode {
	GLOBAL_HELPER = 0, /* This is the default mode */
	GLOBAL_GR,
	GLOBAL_DISABLE,
	GLOBAL_INVALID
};

enum global_gr_command {
	GLOBAL_GR_CMD = 0,
	NO_GLOBAL_GR_CMD,
	GLOBAL_DISABLE_CMD,
	NO_GLOBAL_DISABLE_CMD
};

#define BGP_GR_SUCCESS 0
#define BGP_GR_FAILURE 1

/* Handling of BGP link bandwidth (LB) on receiver - whether and how to
 * do weighted ECMP. Note: This applies after multipath computation.
 */
enum bgp_link_bw_handling {
	/* Do ECMP if some paths don't have LB - default */
	BGP_LINK_BW_ECMP,
	/* Completely ignore LB, just do regular ECMP */
	BGP_LINK_BW_IGNORE_BW,
	/* Skip paths without LB, do wECMP on others */
	BGP_LINK_BW_SKIP_MISSING,
	/* Do wECMP with default weight for paths not having LB */
	BGP_LINK_BW_DEFWT_4_MISSING
};

RB_HEAD(bgp_es_vrf_rb_head, bgp_evpn_es_vrf);
RB_PROTOTYPE(bgp_es_vrf_rb_head, bgp_evpn_es_vrf, rb_node, bgp_es_vrf_rb_cmp);

struct bgp_snmp_stats {
	/* SNMP variables for mplsL3Vpn*/
	time_t creation_time;
	time_t modify_time;
	bool active;
	uint32_t routes_added;
	uint32_t routes_deleted;
};

struct bgp_srv6_function {
	struct in6_addr sid;
	char locator_name[SRV6_LOCNAME_SIZE];
};

struct as_confed {
	as_t as;
	char *as_pretty;
};

struct bgp_mplsvpn_nh_label_bind_cache;
PREDECL_RBTREE_UNIQ(bgp_mplsvpn_nh_label_bind_cache);

/* List of peers that have connection errors in the io pthread */
PREDECL_DLIST(bgp_peer_conn_errlist);

/* List of info about peers that are being cleared from BGP RIBs in a batch */
PREDECL_DLIST(bgp_clearing_info);

/* Hash of peers in clearing info object */
PREDECL_HASH(bgp_clearing_hash);

/* Info about a batch of peers that need to be cleared from the RIB.
 * If many peers need to be cleared, we process them in batches, taking
 * one walk through the RIB for each batch. This is only used for "all"
 * afi/safis, typically when processing peer connection errors.
 */
struct bgp_clearing_info {
	/* Owning bgp instance */
	struct bgp *bgp;

	/* Hash of peers */
	struct bgp_clearing_hash_head peers;

	/* Batch ID, for debugging/logging */
	uint32_t id;

	/* Flags */
	uint32_t flags;

	/* Event to schedule/reschedule processing */
	struct event *t_sched;

	/* Info for rescheduling the RIB walk: its RIB and the key of the last dest examined */
	afi_t last_afi;
	safi_t last_safi;
	struct bgp_rib_key last_key;

	/* Counters: current iteration, overall total, and processed count. */
	uint32_t curr_counter;
	uint32_t total_counter;

	/* TODO -- id, serial number, for debugging/logging? */

	/* Linkage for list of batches per bgp */
	struct bgp_clearing_info_item link;
};

/* Batch is open, new peers can be added */
#define BGP_CLEARING_INFO_FLAG_OPEN  (1 << 0)
/* Batch is resuming iteration after yielding */
#define BGP_CLEARING_INFO_FLAG_RESUME (1 << 1)

/*
 * Helper macro to check if a SAFI supports nexthop prefer-global.
 * Currently limited to IPv6 UNICAST, MULTICAST, and LABELED_UNICAST.
 */
#define BGP_IPV6_SAFI_SUPPORTS_NEXTHOP_PREFER_GLOBAL(safi)                                        \
	((safi) == SAFI_UNICAST || (safi) == SAFI_MULTICAST || (safi) == SAFI_LABELED_UNICAST)

/* EVPN route-target configuration (see bgp_evpn_private.h) */
struct bgp_evpn_rt_config;
PREDECL_SORTLIST_UNIQ(bgp_evpn_effective_wildcard_rt_slu);
PREDECL_SORTLIST_UNIQ(bgp_evpn_effective_fq_rt_slu);

/* EVPN import route-target hash tables (see bgp_evpn_private.h) */
PREDECL_HASH(bgp_evpn_l2vni_fq_irt);
PREDECL_HASH(bgp_evpn_l2vni_wildcard_irt);
PREDECL_HASH(bgp_evpn_vrf_fq_irt);
PREDECL_HASH(bgp_evpn_vrf_wildcard_irt);

/* An instance of bm->bgp under its generation. */
struct bgp_by_generation {
	struct bgp_generations_item item;
	uint64_t generation;
	struct bgp *bgp;
};

/* BGP instance structure.  */
struct bgp {
	/* AS number of this BGP instance.  */
	as_t as;
	char *as_pretty;

	/* Name of this BGP instance.  */
	char *name;
	char *name_pretty;	/* printable "VRF|VIEW name|default" */

	/* Type of instance and VRF id. */
	enum bgp_instance_type inst_type;
	vrf_id_t vrf_id;

	/*
	 * The association of the instance with its VRF id and the zebra
	 * connection, which owns the lifetime id of its next-hop
	 * registrations (bgp_nht.c).
	 */
	struct bgp_zebra_assoc zassoc;

	/*
	 * Which instance this is among all that the process made, from 1 on
	 * (bgp_create()): no two instances share it, whereas the address of
	 * one that ended can be the address of a later one. Whoever keeps a pointer to
	 * an instance across a point where instances end and are made (the
	 * leak hold) keeps this beside it, and asks bgp_lookup_by_generation()
	 * before it reads the instance.
	 */
	uint64_t generation;
	/* its entry in bm->generations while it is in bm->bgp */
	struct bgp_by_generation by_generation;

	/* Reference count to allow peer_delete to finish after bgp_delete */
	int lock;

	/* Self peer.  */
	struct peer *peer_self;

	/* BGP peer. */
	struct list *peer;
	struct hash *connectionhash;
	/*
	 * The configured neighbors on an interface of bgp->peer by their
	 * interface name (peer_lookup_by_conf_if()): added where peer_create()
	 * makes one, removed where peer_delete() takes it off bgp->peer.
	 */
	struct hash *conf_if_hash;

	/* BGP peer group.  */
	struct list *group;

	/* The logical peer-groups of the model (struct bgp_membership), by name. */
	struct list *memberships;

	/* The listen ranges (struct bgp_listen_range, bgp_listen_range.h) */
	struct list *listen_ranges;

	/* The maximum number of BGP dynamic neighbors that can be created */
	int dynamic_neighbors_limit;

	/* The current number of BGP dynamic neighbors (bgp_listen_range.h) */
	int dynamic_neighbors_count;

	struct hash *update_groups[BGP_AF_MAX];

	/*
	 * Global statistics for update groups.
	 */
	struct {
		uint32_t join_events;
		uint32_t prune_events;
		uint32_t merge_events;
		uint32_t split_events;
		uint32_t updgrp_switch_events;
		uint32_t peer_refreshes_combined;
		uint32_t adj_count;
		uint32_t merge_checks_triggered;

		uint32_t updgrps_created;
		uint32_t updgrps_deleted;
		uint32_t subgrps_created;
		uint32_t subgrps_deleted;
	} update_group_stats;

	/* A subgroup merge was refused while best path was pending */
	bool update_group_merge_retry;

	struct bgp_snmp_stats *snmp_stats;

	/* BGP configuration.  */
	uint16_t config;
#define BGP_CONFIG_CLUSTER_ID             (1 << 0)
#define BGP_CONFIG_CONFEDERATION          (1 << 1)
#define BGP_CONFIG_ASNOTATION             (1 << 2)

	/* BGP router identifier.  */
	struct in_addr router_id;
	struct in_addr router_id_static;
	struct in_addr router_id_zebra;
	/*
	 * Whether router_id_zebra waits for the last established peer to go
	 * (bgp_router_id_zebra_pending_apply()). Only a router ID that zebra
	 * told is ever pending: a loss of zebra clears it.
	 */
	bool router_id_zebra_pending;

	/* BGP route reflector cluster ID.  */
	struct in_addr cluster_id;

	/* BGP confederation information.  */
	as_t confed_id;
	char *confed_id_pretty;
	struct as_confed *confed_peers;
	int confed_peers_cnt;

	/* start-up timer on only once at the beginning */
	struct event *t_startup;

	struct event *clearing_end;

	/*
	 * The tables of RDs of the two-level RIBs that lost their last node,
	 * listed without a reference, and the event that releases them
	 * (bgp_table.c).
	 */
	struct bgp_emptied_rd_tables_head emptied_rd_tables;
	struct event *t_emptied_rd_tables;
	/*
	 * The holds on the tables of its RDs: every holder gives its hold
	 * back while the instance is there (bgp_rd_table_hold()).
	 */
	uint32_t rd_table_holds;

	uint32_t v_maxmed_onstartup; /* Duration of max-med on start-up */
#define BGP_MAXMED_ONSTARTUP_UNCONFIGURED  0 /* 0 means off, its the default */
	uint32_t maxmed_onstartup_value;     /* Max-med value when active on
						 start-up */

	/* non-null when max-med onstartup is on */
	struct event *t_maxmed_onstartup;
	uint8_t maxmed_onstartup_over; /* Flag to make it effective only once */

	bool v_maxmed_admin; /* true/false if max-med administrative is on/off
			      */
#define BGP_MAXMED_ADMIN_UNCONFIGURED false /* Off by default */
	uint32_t maxmed_admin_value; /* Max-med value when administrative in on
				      */
#define BGP_MAXMED_VALUE_DEFAULT  4294967294 /* Maximum by default */

	uint8_t maxmed_active; /* 1/0 if max-med is active or not */
	uint32_t maxmed_value; /* Max-med value when its active */

	/* BGP update delay on startup */
	struct event *t_update_delay;
	struct event *t_establish_wait;
	/* the prefixes waiting for revalidation (bgp_revalidate.h) */
	struct bgp_revalidate *revalidate[AFI_MAX][SAFI_MAX];

	uint8_t update_delay_over;
	uint8_t main_zebra_update_hold;
	uint8_t main_peers_update_hold;
#ifdef DEV_BUILD
	/* No UPDATEs are built for any peer while set */
	bool updates_plugged;
#endif
	uint16_t v_update_delay;
	uint16_t v_establish_wait;
	char update_delay_begin_time[64];
	char update_delay_end_time[64];
	char update_delay_zebra_resume_time[64];
	char update_delay_peers_resume_time[64];
	uint32_t established;
	uint32_t restarted_peers;
	uint32_t received_eors;
#define BGP_UPDATE_DELAY_DEFAULT 0
#define BGP_ADVERTISEMENT_DELAY_DEFAULT 0

	/* Advertisement delay (hold route advertisements after first peer establishes) */
	struct event *t_advertisement_delay;
	bool advertisement_delay_over;
	bool advertisement_delay_started;
	uint16_t v_advertisement_delay;
	char advertisement_delay_resume_time[64];

	/* Reference bandwidth for BGP link-bandwidth. Used when
	 * the LB value has to be computed based on some other
	 * factor (e.g., number of multipaths for the prefix)
	 * Value is in Mbps
	 */
	uint64_t lb_ref_bw;
#define BGP_LINK_BW_REF_BW                1

	/* BGP flags. */
	uint64_t flags;
#define BGP_FLAG_ALWAYS_COMPARE_MED (1ULL << 0)
#define BGP_FLAG_DETERMINISTIC_MED (1ULL << 1)
#define BGP_FLAG_MED_MISSING_AS_WORST (1ULL << 2)
#define BGP_FLAG_MED_CONFED (1ULL << 3)
#define BGP_FLAG_NO_CLIENT_TO_CLIENT (1ULL << 4)
#define BGP_FLAG_COMPARE_ROUTER_ID (1ULL << 5)
#define BGP_FLAG_ASPATH_IGNORE (1ULL << 6)
#define BGP_FLAG_IMPORT_CHECK (1ULL << 7)
#define BGP_FLAG_NO_FAST_EXT_FAILOVER (1ULL << 8)
#define BGP_FLAG_LOG_NEIGHBOR_CHANGES (1ULL << 9)

/* This flag is set when we have full BGP Graceful-Restart mode enable */
#define BGP_FLAG_GRACEFUL_RESTART (1ULL << 10)

#define BGP_FLAG_ASPATH_CONFED (1ULL << 11)
#define BGP_FLAG_ASPATH_MULTIPATH_RELAX (1ULL << 12)
#define BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY (1ULL << 13)
#define BGP_FLAG_DISABLE_NH_CONNECTED_CHK (1ULL << 14)
#define BGP_FLAG_MULTIPATH_RELAX_AS_SET (1ULL << 15)
#define BGP_FLAG_FORCE_STATIC_PROCESS (1ULL << 16)
#define BGP_FLAG_SHOW_HOSTNAME (1ULL << 17)
#define BGP_FLAG_GR_PRESERVE_FWD (1ULL << 18)
#define BGP_FLAG_GRACEFUL_SHUTDOWN (1ULL << 19)
#define BGP_FLAG_DELETE_IN_PROGRESS (1ULL << 20)
#define BGP_FLAG_SELECT_DEFER_DISABLE (1ULL << 21)
#define BGP_FLAG_GR_DISABLE_EOR (1ULL << 22)
#define BGP_FLAG_EBGP_REQUIRES_POLICY (1ULL << 23)
#define BGP_FLAG_SHOW_NEXTHOP_HOSTNAME (1ULL << 24)

/* This flag is set if the instance is in administrative shutdown */
#define BGP_FLAG_SHUTDOWN (1ULL << 25)
#define BGP_FLAG_SUPPRESS_FIB_PENDING (1ULL << 26)
#define BGP_FLAG_SUPPRESS_DUPLICATES (1ULL << 27)
#define BGP_FLAG_SUPPRESS_FIB_PENDING_OP_DEFERRED (1ULL << 28)
#define BGP_FLAG_PEERTYPE_MULTIPATH_RELAX (1ULL << 29)
/* Indicate Graceful Restart support for BGP NOTIFICATION messages */
#define BGP_FLAG_GRACEFUL_NOTIFICATION (1ULL << 30)
/* Send Hard Reset CEASE Notification for 'Administrative Reset' */
#define BGP_FLAG_HARD_ADMIN_RESET (1ULL << 31)
/* Evaluate the AIGP attribute during the best path selection process */
#define BGP_FLAG_COMPARE_AIGP (1ULL << 32)
/* For BGP-LU, force IPv4 local prefixes to use ipv4-explicit-null label */
#define BGP_FLAG_LU_IPV4_EXPLICIT_NULL (1ULL << 33)
/* For BGP-LU, force IPv6 local prefixes to use ipv6-explicit-null label */
#define BGP_FLAG_LU_IPV6_EXPLICIT_NULL (1ULL << 34)
#define BGP_FLAG_SOFT_VERSION_CAPABILITY_OLD (1ULL << 35)
#define BGP_FLAG_ENFORCE_FIRST_AS (1ULL << 36)
#define BGP_FLAG_DYNAMIC_CAPABILITY (1ULL << 37)
#define BGP_FLAG_VNI_DOWN		     (1ULL << 38)
/* Prohibit BGP from enabling IPv6 RA on interfaces */
#define BGP_FLAG_IPV6_NO_AUTO_RA	    (1ULL << 40)
#define BGP_FLAG_LINK_LOCAL_CAPABILITY	    (1ULL << 43)
#define BGP_FLAG_VRF_MAY_LISTEN		    (1ULL << 44)
#define BGP_FLAG_SOFT_VERSION_CAPABILITY_NEW (1ULL << 45)
#define BGP_FLAG_USE_RECURSIVE_WEIGHT (1ULL << 46)
/* Use current (imported) path's attributes instead of source path's attributes
 * for bestpath comparison of imported paths.
 */
#define BGP_FLAG_BESTPATH_USE_IMPORTED_ATTRS (1ULL << 47)
/* Shutdown without sending notification (for HA standby transition) */
#define BGP_FLAG_SHUTDOWN_NO_NOTIFY (1ULL << 48)
/* default-originate with set-only route-map works even with empty table */
#define BGP_FLAG_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL (1ULL << 49)
#define BGP_FLAG_BESTPATH_PREFER_MPLS_OVER_SRV6		 (1ULL << 50)
/* the default of a new peer, PEER_FLAG_CONNECT_RETRY_BACKOFF */
#define BGP_FLAG_CONNECT_RETRY_BACKOFF (1ULL << 51)

	/* BGP default address-families.
	 * New peers inherit enabled afi/safis from bgp instance.
	 */
	uint16_t default_af[AFI_MAX][SAFI_MAX];

	enum global_mode GLOBAL_GR_FSM[BGP_GLOBAL_GR_MODE]
				      [BGP_GLOBAL_GR_EVENT_CMD];
	enum global_mode global_gr_present_state;
	/* the configuration gives the instance a mode of its own, whatever it is */
	bool gr_mode_written;

	/* This variable stores the current Graceful Restart state of Zebra
	 * - ZEBRA_GR_ENABLE / ZEBRA_GR_DISABLE
	 */
	enum zebra_gr_mode present_zebra_gr_state;

	/* Is deferred path selection evaluated? Currently, this is done
	 * upon first peer establishing in an instance.
	 */
	bool gr_select_defer_evaluated;

	bool gr_multihop_peer_exists;

	/*
	 * at the last look it had the EVPN role and a written neighbor that a
	 * restart waits for (bgp_gr_commit_ends())
	 */
	bool gr_evpn_awaits;

	/* BGP Per AF flags */
	uint16_t af_flags[AFI_MAX][SAFI_MAX];
#define BGP_CONFIG_DAMPENING				(1 << 0)
/* l2vpn evpn flags - 1 << 0 is used for DAMPENNG */
#define BGP_L2VPN_EVPN_ADV_IPV4_UNICAST (1 << 1)
#define BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP (1 << 2)
#define BGP_L2VPN_EVPN_ADV_IPV6_UNICAST (1 << 3)
#define BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP (1 << 4)
#define BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV4 (1 << 5)
#define BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV6 (1 << 6)
/* import/export between address families */
#define BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT (1 << 7)
#define BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT (1 << 8)
/* vpnvx retain flag */
#define BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL (1 << 11)
#define BGP_L2VPN_EVPN_SUPPRESS_IPV4_IMPORT_FROM_EVPN (1 << 12)
#define BGP_L2VPN_EVPN_SUPPRESS_IPV6_IMPORT_FROM_EVPN (1 << 13)

	/* BGP per AF peer count */
	uint32_t af_peer_count[AFI_MAX][SAFI_MAX];

	/* Tree for next-hop lookup cache. */
	struct bgp_nexthop_cache_head nexthop_cache_table[AFI_MAX];

	/* Tree for import-check */
	struct bgp_nexthop_cache_head import_check_table[AFI_MAX];

	/*
	 * The paths that ask for no entry because of the link or the
	 * capability of their neighbor in this instance, and because of the
	 * import check of this instance (enum bgp_path_nht_by).
	 */
	struct bgp_path_nht_list nht_by_neighbor;
	struct bgp_path_nht_list nht_by_check;

	/*
	 * The inputs of next-hop questions that changed for the whole instance
	 * (1 << enum bgp_nht_input), until their readers are asked again.
	 */
	uint8_t nht_inputs;
	struct event *t_nht_inputs;

	struct bgp_table *connected_table[AFI_MAX];

	struct hash *address_hash;

	/* DB for all local tunnel-ips - used mainly for martian checks
	   Currently it only has all VxLan tunnel IPs*/
	struct hash *tip_hash;
	/* one of them has gone that routes were dropped for */
	struct event *t_tip_gone;

	/* Static route configuration.  */
	struct bgp_table *static_routes[AFI_MAX][SAFI_MAX];

	/* Aggregate address configuration.  */
	struct bgp_table *aggregate[AFI_MAX][SAFI_MAX];

	/* Global UPA (Unreachable Prefix Announcement) configuration per AFI/SAFI.
	 *
	 * upa_enabled[][]      true when "upa originate" configured at AF level.
	 * upa_drop[][]         true when D-bit should be set on originated UPAs.
	 * upa_max_routes[][]   global cap on simultaneous UPA entries (0=unlimited).
	 * upa_routes[][]       typesafe hash of prefixes currently announced as UPA globally;
	 *                      keyed by prefix, cleaned up in bgp_free().
	 *
	 * When upa_enabled is true, BGP originates UPAs for ANY unreachable prefix
	 * in the RIB (not limited to aggregate constituents). This is independent of
	 * per-aggregate UPA configuration in struct bgp_aggregate.
	 */
	bool upa_enabled[AFI_MAX][SAFI_MAX];
	bool upa_drop[AFI_MAX][SAFI_MAX];
	uint32_t upa_max_routes[AFI_MAX][SAFI_MAX];
	struct bgp_upa_prefix_hash_head upa_routes[AFI_MAX][SAFI_MAX];

	/* BGP routing information base.  */
	struct bgp_table *rib[AFI_MAX][SAFI_MAX];

	/* BGP-LS specific data */
	struct bgp_ls *ls_info;

	/* BGP table route-map.  */
	struct bgp_rmap table_map[AFI_MAX][SAFI_MAX];

	/* BGP redistribute configuration. */
	struct list *redist[AFI_MAX][ZEBRA_ROUTE_MAX];
	/* paths of it may be BGP_PATH_REDIST_UNCONFIRMED */
	bool redist_unconfirmed[AFI_MAX];

	/* Allocate MPLS labels */
	uint8_t allocate_mpls_labels[AFI_MAX][SAFI_MAX];

	/* Tree for next-hop lookup cache. */
	struct bgp_label_per_nexthop_cache_head
		mpls_labels_per_nexthop[AFI_MAX];

	/* Tree for mplsvpn next-hop label bind cache */
	struct bgp_mplsvpn_nh_label_bind_cache_head mplsvpn_nh_label_bind;

	/* Allocate hash entries to store policy routing information
	 * The hash are used to host pbr rules somewhere.
	 * Actually, pbr will only be used by flowspec
	 * those hash elements will have relationship together as
	 * illustrated in below diagram:
	 *
	 *  pbr_action a <----- pbr_match i <--- pbr_match_entry 1..n
	 *              <----- pbr_match j <--- pbr_match_entry 1..m
	 *              <----- pbr_rule k
	 *
	 * - here in BGP structure, the list of match and actions will
	 * stand for the list of ipset sets, and table_ids in the kernel
	 * - the arrow above between pbr_match and pbr_action indicate
	 * that a backpointer permits match to find the action
	 * - the arrow between match_entry and match is a hash list
	 * contained in match, that lists the whole set of entries
	 */
	struct hash *pbr_match_hash;
	struct hash *pbr_rule_hash;
	struct hash *pbr_action_hash;

	/* timer to re-evaluate neighbor default-originate route-maps */
	struct event *t_rmap_def_originate_eval;
	uint16_t rmap_def_originate_eval_timer;
#define RMAP_DEFAULT_ORIGINATE_EVAL_TIMER 5

	/* BGP distance configuration.  */
	uint8_t distance_ebgp[AFI_MAX][SAFI_MAX];
	uint8_t distance_ibgp[AFI_MAX][SAFI_MAX];
	uint8_t distance_local[AFI_MAX][SAFI_MAX];

	/*
	 * The distances of an IP source prefix (struct bgp_distance), one
	 * table per family of this instance. Made with the instance, emptied
	 * by bgp_delete(), freed by bgp_free().
	 */
	struct bgp_table *distance_table[AFI_MAX][SAFI_MAX];

	/* BGP default local-preference.  */
	uint32_t default_local_pref;

	/* BGP default subgroup pkt queue max  */
	uint32_t default_subgroup_pkt_queue_max;

	/* BGP default timer.  */
	uint32_t default_holdtime;
	uint32_t default_keepalive;
	uint32_t default_connect_retry;
	uint32_t default_delayopen;

	/* BGP minimum holdtime.  */
	uint16_t default_min_holdtime;

	/* BGP graceful restart */
	uint32_t restart_time;
	uint32_t stalepath_time;
	uint32_t select_defer_time;
	struct graceful_restart_info gr_info[AFI_MAX][SAFI_MAX];
	uint32_t rib_stale_time;

	/* BGP Long-lived Graceful Restart */
	uint32_t llgr_stale_time;

#define BGP_ROUTE_SELECT_DELAY 1
#define BGP_MAX_BEST_ROUTE_SELECT 10000
	/* Maximum-paths configuration */
	struct bgp_maxpaths_cfg {
		uint16_t maxpaths_ebgp;
		uint16_t maxpaths_ibgp;
		bool same_clusterlen;
	} maxpaths[AFI_MAX][SAFI_MAX];

	_Atomic uint32_t wpkt_quanta; // max # packets to write per i/o cycle
	_Atomic uint32_t rpkt_quanta; // max # packets to read per i/o cycle

	/* Automatic coalesce adjust on/off */
	bool heuristic_coalesce;
	/* Actual coalesce time */
	uint32_t coalesce_time;

	/* Auto-shutdown new peers */
	bool autoshutdown;

	struct bgp_addpath_bgp_data tx_addpath;

	/* EVPN related information */

	/* EVI hash table */
	struct hash *evpn_bd_hash;

	/* EVPN enable - advertise local VNIs and their MACs etc. */
	int advertise_all_vni;

	/* EVPN on in a model bgpd: the tree declares a domain and this, the
	 * base, has an AS. Written only by bgpd/bgp_model_evpn.c.
	 */
	bool evpn_model_domain;

	/* draft-ietf-idr-deprecate-as-set-confed-set
	 * Reject aspaths with AS_SET and/or AS_CONFED_SET.
	 */
	bool reject_as_sets;

	struct bgp_evpn_info *evpn_info;
	/* the gateway IPs that its routes name (bgp_evpn_gateway_owner.h), NULL: none */
	struct evpn_gw_work *evpn_gateways;

	/* EVPN - use RFC 8365 to auto-derive RT, per direction */
	bool autort_rfc8365_import;
	bool autort_rfc8365_export;

	/*
	 * Flooding mechanism for BUM packets for VxLAN-EVPN.
	 */
	enum vxlan_flood_control vxlan_flood_ctrl;

	/* Hash tables of fully qualified and wildcard import RTs to VNIs */
	struct bgp_evpn_l2vni_fq_irt_head l2vni_fq_irt_nodes;
	struct bgp_evpn_l2vni_wildcard_irt_head l2vni_wildcard_irt_nodes;

	/* Hash tables of fully qualified and wildcard VRF import RTs to
	 * VRFs
	 */
	struct bgp_evpn_vrf_fq_irt_head vrf_fq_irt_nodes;
	struct bgp_evpn_vrf_wildcard_irt_head vrf_wildcard_irt_nodes;

	/*
	 * L3-VNI corresponding to this vrf. For an instance with an IP-VRF
	 * the IP-VRF's binding to zebra is the one writer: it sets it through
	 * bgp_evpn_local_l3vni_add() and clears it through
	 * bgp_evpn_local_l3vni_del_bgp(). Everyone else reads it, or deletes
	 * one that no IP-VRF publishes through the same function.
	 */
	vni_t l3vni;

	/* originator ip - to be used as NH for type-5 routes */
	struct ipaddr originator_ip;

	/* RB tree of ES-VRFs */
	struct bgp_es_vrf_rb_head es_vrf_rb_tree;

	/* Hash table of EVPN nexthops maintained per-tenant-VRF */
	struct hash *evpn_nh_table;

	/*
	 * Which routes of this VRF lead to the gateway IPs that its EVPN IP
	 * prefix routes name: enum evpn_gw_mode, bgp_evpn_gateway_mode_set().
	 */
	uint8_t gateway_mode;

	/* vrf flags */
	uint32_t vrf_flags;
#define BGP_VRF_AUTO                        (1 << 0)
/* Bits (1 << 1) through (1 << 4) are unused. They used to be the
 * BGP_VRF_{IMPORT,EXPORT}[_AUTO]_RT_CFGD flags, which are superseded by
 * the vrf_route_target_config structure.
 */
#define BGP_VRF_RD_CFGD                     (1 << 5)
#define BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY    (1 << 6)
/* per-VRF toVPN SID */
#define BGP_VRF_TOVPN_SID_AUTO              (1 << 7)
#define BGP_VRF_TOVPN_SID_EXPLICIT	    (1 << 8)
#define BGP_VRF_TOVPN_SID_FUNC_WIDE	    (1 << 9)
/* zebra (re)connected: replay the VRF's EVPN state on its L3VNI add */
#define BGP_VRF_ZEBRA_RESYNC (1 << 10)

	/* RD for this VRF */
	struct prefix_rd vrf_prd;
	char *vrf_prd_pretty;

	/* User route-target configuration of this L3VNI VRF */
	struct bgp_evpn_rt_config *vrf_route_target_config;

	/* Derived route targets: wildcard import (match local admin only),
	 * fully qualified import, fully qualified export
	 */
	struct bgp_evpn_effective_wildcard_rt_slu_head effective_wildcard_import_rts;
	struct bgp_evpn_effective_fq_rt_slu_head effective_fq_import_rts;
	struct bgp_evpn_effective_fq_rt_slu_head effective_fq_export_rts;

	/* list of corresponding l2vnis (struct evpn_bd) */
	struct list *l2vnis;

	/* route map for advertise ipv4/ipv6 unicast (type-5 routes) */
	struct bgp_rmap adv_cmd_rmap[AFI_MAX][SAFI_MAX];

	struct vpn_policy vpn_policy[AFI_MAX];

	struct bgp_pbr_config *bgp_pbr_cfg;

	/* Count of peers in established state */
	uint32_t established_peers;

	/* Weighted ECMP related config. */
	enum bgp_link_bw_handling lb_handling;

	/* Process Queue for handling routes */
	struct work_queue *process_queue;
	/* the word on the first EVPN routes goes behind what the queue has */
	bool evpn_word_waits;

#ifdef DEV_BUILD
	/* Plugged by bgp_meta_queue_plug(), independent of update-delay */
	bool meta_queue_plugged;
#endif

	/* Meta Queue Information */
	struct meta_queue *mq;

	bool fast_convergence;

	/* BGP Conditional advertisement */
	uint32_t condition_check_period;
	uint32_t condition_filter_count;
	struct event *t_condition_check;

	/* Advertisement delay (ms) for suppress-fib-pending */
	uint16_t suppress_fib_adv_delay;


	/* BGP L3 service VPN SRv6 backend */
	char srv6_locator_name[SRV6_LOCNAME_SIZE];
	enum srv6_headend_behavior srv6_encap_behavior;
	struct srv6_locator *srv6_locator;
	struct list *srv6_locator_chunks;
	struct list *srv6_functions;
	uint32_t tovpn_sid_index; /* unset => set to 0 */
	struct in6_addr *tovpn_sid;
	struct in6_addr *tovpn_sid_explicit;
	struct srv6_locator *tovpn_sid_locator;
	uint32_t tovpn_sid_transpose_label;
	struct in6_addr *tovpn_zebra_vrf_sid_last_sent;
	bool srv6_only;

	/* BGP L3 service IPv4/v6 SRv6 backend */
	struct srv6_policy srv6_unicast[AFI_MAX];

	/* TCP keepalive parameters for BGP connection */
	uint16_t tcp_keepalive_idle;
	uint16_t tcp_keepalive_intvl;
	uint16_t tcp_keepalive_probes;

	/* List of peers that have connection errors in the IO pthread */
	struct bgp_peer_conn_errlist_head peer_conn_errlist;

	/* Mutex that guards the connection-errors list */
	pthread_mutex_t peer_errs_mtx;

	/* Event indicating that there have been connection errors; this
	 * is typically signalled in the IO pthread; it's handled in the
	 * main pthread.
	 */
	struct event *t_conn_errors;

	/* List of batches of peers being cleared from BGP RIBs */
	struct bgp_clearing_info_head clearing_list;

	struct timeval ebgprequirespolicywarning;
#define FIFTEENMINUTE2USEC (int64_t)15 * 60 * 1000000

	bool allow_martian;

	enum asnotation_mode asnotation;

	/*
	 * IPv6 nexthop prefer-global configuration.
	 * When enabled, prefer global IPv6 addresses over link-local
	 * addresses when both are available as nexthops.
	 */
	bool nexthop_prefer_global[AFI_MAX][SAFI_MAX];

	/* Number of dests queued in the global zebra_announce_head for this instance */
	uint32_t zebra_announce_queue_cnt;

	/* BGP route flap dampening configuration */
	struct bgp_damp_config damp[AFI_MAX][SAFI_MAX];

	uint64_t bestpath_runs;
	uint64_t node_already_on_queue;
	uint64_t node_deferred_on_queue;

	QOBJ_FIELDS;
};
DECLARE_QOBJ_TYPE(bgp);

struct bgp_interface {
#define BGP_INTERFACE_MPLS_BGP_FORWARDING (1 << 0)
/* L3VPN multi domain switching */
#define BGP_INTERFACE_MPLS_L3VPN_SWITCHING (1 << 1)
	uint32_t flags;

	/*
	 * Router advertisements: what this connection to zebra was told, and
	 * the need, which only the pass over the neighbors writes and reads
	 */
	enum bgp_ra_told ra_told;
	bool ra_needed;
};

DECLARE_HOOK(bgp_inst_delete, (struct bgp *bgp), (bgp));
/* the instance is freed: no reader may keep its address any longer */
DECLARE_HOOK(bgp_inst_free, (struct bgp *bgp), (bgp));
DECLARE_HOOK(bgp_inst_config_write,
		(struct bgp *bgp, struct vty *vty),
		(bgp, vty));
DECLARE_HOOK(bgp_snmp_traps_config_write, (struct vty *vty), (vty));
DECLARE_HOOK(bgp_config_end, (struct bgp *bgp), (bgp));
DECLARE_HOOK(bgp_hook_vrf_update, (struct vrf *vrf, bool enabled),
	     (vrf, enabled));
DECLARE_HOOK(bgp_instance_state, (struct bgp *bgp), (bgp));
DECLARE_HOOK(bgp_routerid_update, (struct bgp *bgp, bool withdraw), (bgp, withdraw));
DECLARE_HOOK(bgp_route_distinguisher_update, (struct bgp *bgp, afi_t afi, bool preconfig),
	     (bgp, afi, preconfig));

/* Thread callback information */
struct afi_safi_info {
	afi_t afi;
	safi_t safi;
	struct bgp *bgp;
	bool tier2_gr;
};

#define BGP_ROUTE_ADV_HOLD(bgp) (bgp->main_peers_update_hold)

#define IS_BGP_INST_KNOWN_TO_ZEBRA(bgp)                                        \
	(bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT                           \
	 || (bgp->inst_type == BGP_INSTANCE_TYPE_VRF                           \
	     && bgp->vrf_id != VRF_UNKNOWN))

/*
 * Whether bgp has routes of its own: its networks and aggregates, what it
 * redistributes, and what it exports of all that. The instance of a VRF has
 * none while the VRF has no device, whichever came first, the configuration
 * or the device's end: nothing here could forward to them. bgp_instance_up()
 * makes them all when the device comes. The default instance and a view have
 * no such device and always may.
 */
static inline bool bgp_instance_originates(const struct bgp *bgp)
{
	return bgp->inst_type != BGP_INSTANCE_TYPE_VRF || bgp->vrf_id != VRF_UNKNOWN;
}

#define BGP_SELECT_DEFER_DISABLE(bgp)                                          \
	(CHECK_FLAG(bgp->flags, BGP_FLAG_SELECT_DEFER_DISABLE))

#define BGP_SUPPRESS_FIB_ENABLED(bgp)                                          \
	(CHECK_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_FIB_PENDING)                 \
	 || bm->wait_for_fib)

/* BGP peer-group support. */
struct peer_group {
	/* Name of the peer-group. */
	char *name;

	/* Pointer to BGP.  */
	struct bgp *bgp;

	/* Peer-group client list. */
	struct list *peer;

	/* Peer-group config */
	struct peer *conf;
};

/* BGP Notify message format. */
struct bgp_notify {
	uint8_t code;
	uint8_t subcode;
	bgp_size_t length;
	bool hard_reset;
	char *data;
	uint8_t *raw_data;
};

/*
 * The next hops of a peer's session, derived state: bgp_nexthop_derive()
 * makes it from the connection, the peer's configuration and the addresses
 * of the interfaces, and nothing else writes it.
 */
struct bgp_nexthop {
	struct interface *ifp;
	/*
	 * The number of ifp, 0 without one. A peer that is deleted keeps it
	 * and gives ifp up: its routes are read until they are cleared, and
	 * bgp_ifp_destroy() finds only the peers of the instances' lists.
	 */
	ifindex_t ifindex;
	struct in_addr v4;
	struct in6_addr v6_global;
	struct in6_addr v6_local;
	/*
	 * The family of the session: IPv6 between global IPv6 addresses,
	 * else IPv4 (an unnumbered session too).
	 */
	afi_t afi;
	/*
	 * The remote address is on a link of this node: it is covered by a
	 * prefix of an operative interface, or the session runs between
	 * link-local addresses.
	 */
	bool shared_network;
	/*
	 * The prefix of the connected table (bgp_connected_prefix()) of an
	 * operative interface that covers the remote address most
	 * specifically, family 0 where none does. A next hop the connected
	 * table finds on this prefix is on the peer's link
	 * (bgp_multiaccess_check_v4()).
	 */
	struct prefix link;
	/*
	 * The interface of that address, or of the link-local addresses of
	 * the session. NULL where the peer is on no link of this node.
	 */
	struct interface *link_ifp;
};

/*
 * Whether a session with next hops nh sends a link-local address with its
 * IPv6 next hops: on a shared network, with a link-local address of its own.
 */
static inline bool bgp_nexthop_has_link_local(const struct bgp_nexthop *nh)
{
	return nh->shared_network && IN6_IS_ADDR_LINKLOCAL(&nh->v6_local);
}

/* BGP addpath values */
#define BGP_ADDPATH_RX     1
#define BGP_ADDPATH_TX     2
#define BGP_ADDPATH_ID_LEN 4

#define BGP_ADDPATH_TX_ID_FOR_DEFAULT_ORIGINATE 1

/* Route map direction */
#define RMAP_IN  0
#define RMAP_OUT 1
#define RMAP_MAX 2

#define BGP_DEFAULT_TTL         1
#define BGP_GTSM_HOPS_DISABLED  0
#define BGP_GTSM_HOPS_CONNECTED 1

/* Advertise map */
#define CONDITION_NON_EXIST	false
#define CONDITION_EXIST		true

/*
 * The state of a conditional advertisement for its neighbor: its condition
 * not yet evaluated (the outbound policy applies as without it), not met
 * (the routes of the advertise-map withdrawn) or met (advertised).
 */
enum update_type { UPDATE_TYPE_NONE, UPDATE_TYPE_WITHDRAW, UPDATE_TYPE_ADVERTISE };

#include "filter.h"

/* BGP filter structure. */
struct bgp_filter {
	/* Distribute-list.  */
	struct {
		char *name;
		struct access_list *alist;
	} dlist[FILTER_MAX];

	/* Prefix-list.  */
	struct {
		char *name;
		struct prefix_list *plist;
	} plist[FILTER_MAX];

	/* Filter-list.  */
	struct {
		char *name;
		struct as_list *aslist;
	} aslist[FILTER_MAX];

	/* Route-map.  */
	struct {
		char *name;
		struct route_map *map;
	} map[RMAP_MAX];

	/* Unsuppress-map.  */
	struct {
		char *name;
		struct route_map *map;
	} usmap;

	/* Advertise-map */
	struct {
		char *aname;
		struct route_map *amap;

		bool condition;

		char *cname;
		struct route_map *cmap;

		enum update_type update_type;
	} advmap;
};

/* IBGP/EBGP identifier.  We also have a CONFED peer, which is to say,
   a peer who's AS is part of our Confederation.  */
enum bgp_peer_sort {
	BGP_PEER_UNSPECIFIED,
	BGP_PEER_IBGP,
	BGP_PEER_EBGP,
	BGP_PEER_INTERNAL,
	BGP_PEER_CONFED,
};

/* BGP peering sub-types
 * E.g.:
 * EBGP-OAD - https://datatracker.ietf.org/doc/html/draft-uttaro-idr-bgp-oad
 */
enum bgp_peer_sub_sort {
	BGP_PEER_EBGP_OAD = 1,
};

/* BGP message header and packet size.  */
#define BGP_MARKER_SIZE		                16
#define BGP_HEADER_SIZE		                19
#define BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE 4096
#define BGP_EXTENDED_MESSAGE_MAX_PACKET_SIZE 65535
#define BGP_MAX_PACKET_SIZE BGP_EXTENDED_MESSAGE_MAX_PACKET_SIZE
#define BGP_MAX_PACKET_SIZE_OVERFLOW          1024
#define BGP_IBUF_WORK_SIZE			(BGP_MAX_PACKET_SIZE + BGP_MAX_PACKET_SIZE / 2)

/*
 * Trigger delay for bgp_announce_route().
 */
#define BGP_ANNOUNCE_ROUTE_SHORT_DELAY_MS  100
#define BGP_ANNOUNCE_ROUTE_DELAY_MS        500

struct peer_af {
	/* back pointer to the peer */
	struct peer *peer;

	/* which subgroup the peer_af belongs to */
	struct update_subgroup *subgroup;

	/* for being part of an update subgroup's peer list */
	LIST_ENTRY(peer_af) subgrp_train;

	/* for being part of a packet's peer list */
	LIST_ENTRY(peer_af) pkt_train;

	struct bpacket *next_pkt_to_send;

	/*
	 * Trigger timer for bgp_announce_route().
	 */
	struct event *t_announce_route;

	/* Long-lived Graceful Restart "Long-lived Stale Time" timer */
	struct event *t_llgr_stale;

	/* Runs from a received BoRR until the matching EoRR */
	struct event *t_refresh_stalepath;

	afi_t afi;
	safi_t safi;
	int afid;
};
/* BGP GR per peer ds */

#define BGP_PEER_GR_MODE 5
#define BGP_PEER_GR_EVENT_CMD 6

enum peer_mode {
	PEER_HELPER = 0,
	PEER_GR,
	PEER_DISABLE,
	PEER_INVALID,
	PEER_GLOBAL_INHERIT /* This is the default mode */

};

enum peer_gr_command {
	PEER_GR_CMD = 0,
	NO_PEER_GR_CMD,
	PEER_DISABLE_CMD,
	NO_PEER_DISABLE_CMD,
	PEER_HELPER_CMD,
	NO_PEER_HELPER_CMD
};

typedef unsigned int (*bgp_peer_gr_action_ptr)(struct peer *peer, enum peer_mode old_mode,
					       enum peer_mode new_mode);

struct bgp_peer_gr {
	enum peer_mode next_state;
	bgp_peer_gr_action_ptr action_fun;
};

/*
 * BGP FSM event codes, per RFC 4271 ss. 8.1
 */
enum bgp_fsm_rfc_codes {
	BGP_FSM_ManualStart = 1,
	BGP_FSM_ManualStop = 2,
	BGP_FSM_AutomaticStart = 3,
	BGP_FSM_ManualStart_with_PassiveTcpEstablishment = 4,
	BGP_FSM_AutomaticStart_with_PassiveTcpEstablishment = 5,
	BGP_FSM_AutomaticStart_with_DampPeerOscillations = 6,
	BGP_FSM_AutomaticStart_with_DampPeerOscillations_and_PassiveTcpEstablishment =
		7,
	BGP_FSM_AutomaticStop = 8,
	BGP_FSM_ConnectRetryTimer_Expires = 9,
	BGP_FSM_HoldTimer_Expires = 10,
	BGP_FSM_KeepaliveTimer_Expires = 11,
	BGP_FSM_DelayOpenTimer_Expires = 12,
	BGP_FSM_IdleHoldTimer_Expires = 13,
	BGP_FSM_TcpConnection_Valid = 14,
	BGP_FSM_Tcp_CR_Invalid = 15,
	BGP_FSM_Tcp_CR_Acked = 16,
	BGP_FSM_TcpConnectionConfirmed = 17,
	BGP_FSM_TcpConnectionFails = 18,
	BGP_FSM_BGPOpen = 19,
	BGP_FSM_BGPOpen_with_DelayOpenTimer_running = 20,
	BGP_FSM_BGPHeaderErr = 21,
	BGP_FSM_BGPOpenMsgErr = 22,
	BGP_FSM_OpenCollisionDump = 23,
	BGP_FSM_NotifMsgVerErr = 24,
	BGP_FSM_NotifMsg = 25,
	BGP_FSM_KeepAliveMsg = 26,
	BGP_FSM_UpdateMsg = 27,
	BGP_FSM_UpdateMsgErr = 28,
	BGP_FSM_SendHoldTimer_Expires = 29,
};

/*
 * BGP finite state machine events
 *
 * Note: these do not correspond to RFC-defined event codes. Those are
 * defined elsewhere.
 */
enum bgp_fsm_events {
	BGP_Start = 1,
	BGP_Stop,
	TCP_connection_open,
	TCP_connection_open_w_delay,
	TCP_connection_closed,
	TCP_connection_open_failed,
	TCP_fatal_error,
	ConnectRetry_timer_expired,
	Hold_Timer_expired,
	KeepAlive_timer_expired,
	DelayOpen_timer_expired,
	Receive_OPEN_message,
	Receive_KEEPALIVE_message,
	Receive_UPDATE_message,
	Receive_NOTIFICATION_message,
	Clearing_Completed,
	BGP_EVENTS_MAX,
};

/* BGP finite state machine status.  */
enum bgp_fsm_status {
	Idle = 1,
	Connect,
	Active,
	OpenSent,
	OpenConfirm,
	Established,
	Clearing,
	Deleted,
	BGP_STATUS_MAX,
};

#define PEER_HOSTNAME(peer) ((peer)->host ? (peer)->host : "(unknown peer)")

struct llgr_info {
	uint32_t stale_time;
	uint8_t flags;
};

struct addpath_paths_limit {
	uint16_t send;
	uint16_t receive;
};

/*
 * The peer data structure has a incoming and outgoing peer connection
 * variables.  In the early stage of the FSM, it is possible to have
 * both a incoming and outgoing connection at the same time.  These
 * connections both have events scheduled to happen that both produce
 * logs.  It is very hard to tell these debugs apart when looking at
 * the log files so the debugs are now adding direction strings to
 * help figure out what is going on.  At a later stage in the FSM
 * one of the connections will be closed and the other one kept.
 * The one being kept is moved to the ESTABLISHED connection direction
 * so that debugs can be figured out.
 */
enum connection_direction {
	UNKNOWN,
	CONNECTION_INCOMING,
	CONNECTION_OUTGOING,
	ESTABLISHED,
};

struct peer_connection {
	struct peer *peer;
	enum connection_direction dir;

	/* The UPDATE being received, only while bgp_update_receive() runs */
	struct bgp_update_rx *update_rx;

	/* Status of the peer connection. */
	enum bgp_fsm_status status;
	enum bgp_fsm_status ostatus;

	int fd;

	/*
	 * Accepted from a restarted peer: the OPEN exchange begins when the
	 * neighbor's own connection has left Clearing (bgp_accept_waits(),
	 * bgp_accepted_open_waiting()). The socket is neither read nor written
	 * until then.
	 */
	bool open_waits;

	/*
	 * Not dialled, in Active: an accepted connection of the neighbor comes
	 * up (bgp_dial_waits()). The end of that one (bgp_dial_accepted_ended())
	 * or t_connect starts the dial.
	 */
	bool dial_waits;

	/* Thread flags */
	_Atomic uint32_t thread_flags;
#define PEER_THREAD_WRITES_ON (1U << 0)
#define PEER_THREAD_READS_ON  (1U << 1)
#define PEER_THREAD_WRITES_PAUSED (1U << 2) /* output queue was full */

	/* Packet receive and send buffer. */
	pthread_mutex_t io_mtx;	  // guards ibuf, obuf
	struct stream_fifo *ibuf; // packets waiting to be processed
	uint64_t packets_taken;	  // from ibuf, ever, by the main thread alone
	struct stream_fifo *obuf; // packets waiting to be written

	/*
	 * A NOTIFICATION was sent and ends the session of this connection. No
	 * second one goes, and what still comes until bgp_stop() changes
	 * neither what becomes of the neighbor's routes
	 * (PEER_STATUS_NSF_WAIT) nor the recorded reason. Written under
	 * io_mtx, read with bgp_connection_notified().
	 */
	bool notify_sent;

	struct ringbuf *ibuf_work; // WiP buffer used by bgp_read() only

	struct event *t_read;
	struct event *t_write;
	struct event *t_connect;
	struct event *t_delayopen;
	struct event *t_start;
	struct event *t_holdtime;

	struct event *t_connect_check_r;
	struct event *t_connect_check_w;

	struct event *t_gr_restart;
	struct event *t_gr_stale;

	struct event *t_generate_updgrp_packets;
	struct event *t_pmax_restart;

	struct event *t_routeadv;

	struct event *t_stop_with_notify;

	/* the attempt queued because the next hop is up: one at a time */
	struct event *t_nht_retry;
	/*
	 * The attempt began without a good next hop, or its neighbor got another
	 * entry under way: when it fails, a next hop that is up by then starts
	 * the next one at once (bgp_peer_nht_step()).
	 */
	bool nht_ask_again;

	/* Linkage for list connections with errors, from IO pthread */
	struct bgp_peer_conn_errlist_item conn_err_link;

	/* Connection error code */
	uint16_t connection_errcode;

	union sockunion su;
#define BGP_CONNECTION_SU_UNSPEC(connection)                                   \
	(connection->su.sa.sa_family == AF_UNSPEC)

	union sockunion *su_local;  /* Sockunion of local address. */
	union sockunion *su_remote; /* Sockunion of remote address. */

	/* For FIFO list */
	struct peer_connection_fifo_item fifo_item;

	struct stream *curr;

	/*
	 * Timestamp of the last outgoing message to the peer.
	 * This timestamp is written on multiple threads and read
	 * on the master pthread.  As such it must be atomic.
	 */
	atomic_time_t last_sendq_ok;
	/*
	 * only updated under io_mtx.
	 * last_sendq_warn is only for ratelimiting log warning messages.
	 */
	time_t last_sendq_warn;

	/* The first EVPN routes are out on this session, the main thread's. */
	bool evpn_routes_out;
	/*
	 * What the neighbor has of this node (bgp_evpn_lease.h), under the
	 * mutex there. The octets are those written since anybody counts them.
	 */
	struct evpn_lease_conn evpn_lease;
	uint64_t evpn_lease_octets;
};

/* Declare the FIFO list implementation */
DECLARE_LIST(peer_connection_fifo, struct peer_connection, fifo_item);

static inline enum connection_direction
bgp_peer_get_connection_direction(const struct peer_connection *connection)
{
	return connection->dir;
}

const char *bgp_peer_get_connection_direction_string(const struct peer_connection *connection);
extern struct peer_connection *bgp_peer_connection_new(struct peer *peer, const union sockunion *su,
						       enum connection_direction dir);
extern void bgp_peer_connection_free(struct peer_connection **connection);
extern void bgp_peer_connection_buffers_free(struct peer_connection *connection);

struct bgp_session_plan;

/* BGP neighbor structure. */
struct peer {
	/* BGP structure.  */
	struct bgp *bgp;

	/* reference count, primarily to allow bgp_process'ing of route_node's
	 * to be done after a struct peer is deleted.
	 *
	 * named 'lock' for hysterical reasons within Quagga.
	 */
	int lock;

	/* BGP peer group.  */
	struct peer_group *group;

	/*
	 * The logical peer-group of a model neighbor, which is in no bgpd
	 * peer-group (bgp_membership.h). NULL in classic and for a peer in
	 * no group. Never set together with group.
	 */
	struct bgp_membership *membership;

	/* BGP peer_af structures, per configured AF on this peer */
	struct peer_af *peer_af_array[BGP_AF_MAX];

	/* Peer's remote AS number. */
	enum peer_asn_type as_type;
	as_t as;
	/* for vty as format */
	char *as_pretty;

	/* Peer's local AS number. */
	as_t local_as;

	enum bgp_peer_sort sort;
	enum bgp_peer_sub_sort sub_sort;

	/* Peer's Change local AS number. */
	as_t change_local_as;
	/* for vty as format */
	char *change_local_as_pretty;
	/*
	 * The configured local AS, 0: none. change_local_as is the one in
	 * use: under dual-as a NOTIFICATION "Bad Peer AS" switches it between
	 * this one and the instance's AS, which is no change of configuration.
	 */
	as_t change_local_as_cfg;

	/* Remote router ID. */
	struct in_addr remote_id;

	/* Local router ID. */
	struct in_addr local_id;

	/* the doppelganger peer structure, due to dual TCP conn setup */
	struct peer *doppelganger;

	/* The session action recorded while held (bgp_session_hold.h), else NULL. */
	struct bgp_session_plan *session_plan;

	/* FSM events, stored for debug purposes.
	 * Note: uchar used for reduced memory usage.
	 */
	enum bgp_fsm_events cur_event;
	enum bgp_fsm_events last_event;
	enum bgp_fsm_events last_major_event;

	/* Peer index, used for dumping TABLE_DUMP_V2 format */
	uint16_t table_dump_index;

	/* Peer information */

	/*
	 * We will have 2 `struct peer_connection` data structures
	 * connection is our attempt to talk to our peer.  incoming
	 * is the peer attempting to talk to us.  When it is
	 * time to consolidate between the two, we'll solidify
	 * into the connection variable being used.
	 */
	struct peer_connection *connection;

	int ttl;	     /* TTL of TCP connection to the peer. */
	/* configured ebgp-multihop hop count; 0 if none */
	int cfg_ttl;
	int rtt;	     /* Estimated round-trip-time from TCP_INFO */
	int rtt_expected; /* Expected round-trip-time for a peer */
	uint8_t rtt_keepalive_rcv; /* Received count for RTT shutdown */
	uint8_t rtt_keepalive_conf; /* Configured count for RTT shutdown */
	int gtsm_hops;       /* minimum hopcount to peer */
	char *desc;	  /* Description of the peer. */
	unsigned short port; /* Destination port for peer */
	char *host;	  /* Printable address of the peer. */

	time_t uptime;       /* Last Up/Down time */
	/*
	 * Last warning about an UPDATE with several MAC Mobility communities,
	 * and the UPDATEs like it since then that were not logged.
	 */
	struct timeval mac_mobility_warned;
	unsigned int mac_mobility_unlogged;
	/*
	 * Malformed EVPN routes received from the peer (the list is at
	 * bgp_nlri_parse_evpn()): their count, the last log line about one
	 * and the routes since then that were not logged.
	 */
	struct {
		uint32_t count;
		struct timeval logged;
		unsigned int unlogged;
	} evpn_malformed;
	/*
	 * It gave its End-of-RIB for L2VPN EVPN in this session, and what came in front of it
	 * counts (evpn_df_neighbor_told())
	 */
	bool evpn_told;
	/* what it sent in this session, by the packets that its connection took from ibuf */
	struct evpn_df_read evpn_read;
	/* since when it counts for the first routes of EVPN, in ms (bgp_evpn_first_routes.c) */
	uint64_t evpn_counted;
	/* Address families whose routes from the peer are ignored, or NULL */
	struct peer_af_rx_disabled *af_rx_disabled[AFI_MAX][SAFI_MAX];
	time_t readtime;     /* Last read time */
	time_t resettime;    /* Last reset time */

	char *conf_if;	 /* neighbor interface config name. */
	struct interface *ifp; /* corresponding interface */
	char *ifname;	  /* bind interface name. */
	char *update_if;
	union sockunion *update_source;

	struct bgp_nexthop nexthop; /* Nexthop */

	/*
	 * The entry that tracks the neighbor's address, and what the neighbor
	 * was told about it last (bgp_peer_nht_event()). Only a configured or
	 * dynamic neighbor holds one, and only peer_nh_map() writes it.
	 */
	struct bgp_nexthop_cache *nht_entry;
	enum bgp_nht_known nht_told;
	/* told UP by this entry, and no loss since: kept while nothing is known */
	bool nht_was_up;
	/* it asks again (bgp_peer_nht_request()), only while it holds an entry */
	struct event *t_nht_request;

	/* what changed for the paths it sent (bgp_nht_input_changed()), a bit each */
	uint8_t nht_inputs;

	/* in the list of that entry (bgp_nexthop_cache.peers) */
	LIST_ENTRY(peer) nht_thread;

	/* Roles in bgp session */
	uint8_t local_role;
	uint8_t remote_role;
#define ROLE_PROVIDER                       0
#define ROLE_RS_SERVER                      1
#define ROLE_RS_CLIENT                      2
#define ROLE_CUSTOMER                       3
#define ROLE_PEER			    4

#define ROLE_NAME_MAX_LEN                  20

	/* Peer address family configuration. */
	uint8_t afc[AFI_MAX][SAFI_MAX];
	uint8_t afc_nego[AFI_MAX][SAFI_MAX];
	uint8_t afc_adv[AFI_MAX][SAFI_MAX];
	uint8_t afc_recv[AFI_MAX][SAFI_MAX];

	/* Capability flags (reset in bgp_stop) */
	uint64_t cap;
#define PEER_CAP_REFRESH_ADV (1ULL << 0) /* refresh advertised */
#define PEER_CAP_REFRESH_RCV (1ULL << 2) /* refresh rfc received */
#define PEER_CAP_DYNAMIC_ADV (1ULL << 3) /* dynamic advertised */
#define PEER_CAP_DYNAMIC_RCV (1ULL << 4) /* dynamic received */
#define PEER_CAP_RESTART_ADV (1ULL << 5) /* restart advertised */
#define PEER_CAP_RESTART_RCV (1ULL << 6) /* restart received */
#define PEER_CAP_AS4_ADV     (1ULL << 7) /* as4 advertised */
#define PEER_CAP_AS4_RCV     (1ULL << 8) /* as4 received */
/* sent graceful-restart restart (R) bit */
#define PEER_CAP_GRACEFUL_RESTART_R_BIT_ADV (1ULL << 9)
/* received graceful-restart restart (R) bit */
#define PEER_CAP_GRACEFUL_RESTART_R_BIT_RCV (1ULL << 10)
#define PEER_CAP_ADDPATH_ADV		    (1ULL << 11) /* addpath advertised */
#define PEER_CAP_ADDPATH_RCV		    (1ULL << 12) /* addpath received */
#define PEER_CAP_ENHE_ADV		    (1ULL << 13) /* Extended nexthop advertised */
#define PEER_CAP_ENHE_RCV		    (1ULL << 14) /* Extended nexthop received */
#define PEER_CAP_HOSTNAME_ADV		    (1ULL << 15) /* hostname advertised */
#define PEER_CAP_HOSTNAME_RCV		    (1ULL << 16) /* hostname received */
#define PEER_CAP_ENHANCED_RR_ADV	    (1ULL << 17) /* enhanced rr advertised */
#define PEER_CAP_ENHANCED_RR_RCV	    (1ULL << 18) /* enhanced rr received */
#define PEER_CAP_EXTENDED_MESSAGE_ADV	    (1ULL << 19)
#define PEER_CAP_EXTENDED_MESSAGE_RCV	    (1ULL << 20)
#define PEER_CAP_LLGR_ADV		    (1ULL << 21)
#define PEER_CAP_LLGR_RCV		    (1ULL << 22)
/* sent graceful-restart notification (N) bit */
#define PEER_CAP_GRACEFUL_RESTART_N_BIT_ADV (1ULL << 23)
/* received graceful-restart notification (N) bit */
#define PEER_CAP_GRACEFUL_RESTART_N_BIT_RCV (1ULL << 24)
#define PEER_CAP_ROLE_ADV		    (1ULL << 25) /* role advertised */
#define PEER_CAP_ROLE_RCV		    (1ULL << 26) /* role received */
#define PEER_CAP_SOFT_VERSION_ADV	    (1ULL << 27)
#define PEER_CAP_SOFT_VERSION_RCV	    (1ULL << 28)
#define PEER_CAP_PATHS_LIMIT_ADV (1U << 29)
#define PEER_CAP_PATHS_LIMIT_RCV (1U << 30)
#define PEER_CAP_LINK_LOCAL_ADV		    (1ULL << 31)
#define PEER_CAP_LINK_LOCAL_RCV		    (1ULL << 32)

	/* Capability flags (reset in bgp_stop) */
	uint32_t af_cap[AFI_MAX][SAFI_MAX];
#define PEER_CAP_ORF_PREFIX_SM_ADV          (1U << 0) /* send-mode advertised */
#define PEER_CAP_ORF_PREFIX_RM_ADV          (1U << 1) /* receive-mode advertised */
#define PEER_CAP_ORF_PREFIX_SM_RCV          (1U << 2) /* send-mode received */
#define PEER_CAP_ORF_PREFIX_RM_RCV          (1U << 3) /* receive-mode received */
#define PEER_CAP_RESTART_AF_RCV             (1U << 6) /* graceful restart afi/safi received */
#define PEER_CAP_RESTART_AF_PRESERVE_RCV    (1U << 7) /* graceful restart afi/safi F-bit received */
#define PEER_CAP_ADDPATH_AF_TX_ADV          (1U << 8) /* addpath tx advertised */
#define PEER_CAP_ADDPATH_AF_TX_RCV          (1U << 9) /* addpath tx received */
#define PEER_CAP_ADDPATH_AF_RX_ADV          (1U << 10) /* addpath rx advertised */
#define PEER_CAP_ADDPATH_AF_RX_RCV          (1U << 11) /* addpath rx received */
#define PEER_CAP_ENHE_AF_ADV                (1U << 12) /* Extended nexthopi afi/safi advertised */
#define PEER_CAP_ENHE_AF_RCV                (1U << 13) /* Extended nexthop afi/safi received */
#define PEER_CAP_ENHE_AF_NEGO               (1U << 14) /* Extended nexthop afi/safi negotiated */
#define PEER_CAP_LLGR_AF_ADV                (1U << 15)
#define PEER_CAP_LLGR_AF_RCV                (1U << 16)
#define PEER_CAP_PATHS_LIMIT_AF_ADV         (1U << 17)
#define PEER_CAP_PATHS_LIMIT_AF_RCV	    (1U << 18)

	/* Global configuration flags. */
	/*
	 * Parallel array to flags that indicates whether each flag originates
	 * from a peer-group or if it is config that is specific to this
	 * individual peer. If a flag is set independent of the peer-group, the
	 * same bit should be set here. If this peer is a peer-group, this
	 * memory region should be all zeros.
	 *
	 * The assumption is that the default state for all flags is unset,
	 * so if a flag is unset, the corresponding override flag is unset too.
	 * However if a flag is set, the corresponding override flag is set.
	 */
	uint64_t flags_override;
	/*
	 * Parallel array to flags that indicates whether the default behavior
	 * of *flags_override* should be inverted. If a flag is unset and the
	 * corresponding invert flag is set, the corresponding override flag
	 * would be set. However if a flag is set and the corresponding invert
	 * flag is unset, the corresponding override flag would be unset.
	 *
	 * This can be used for attributes like *send-community*, which are
	 * implicitly enabled and have to be disabled explicitly, compared to
	 * 'normal' attributes like *next-hop-self* which are implicitly set.
	 *
	 * All operations dealing with flags should apply the following boolean
	 * logic to keep the internal flag system in a sane state:
	 *
	 * value=0 invert=0	Inherit flag if member, otherwise unset flag
	 * value=0 invert=1	Unset flag unconditionally
	 * value=1 invert=0	Set flag unconditionally
	 * value=1 invert=1	Inherit flag if member, otherwise set flag
	 *
	 * Contrary to the implementation of *flags_override*, the flag
	 * inversion state can be set either on the peer OR the peer *and* the
	 * peer-group. This was done on purpose, as the inversion state of a
	 * flag can be determined on either the peer or the peer-group.
	 *
	 * Example: Enabling the cisco configuration mode inverts all flags
	 * related to *send-community* unconditionally for both peer-groups and
	 * peers.
	 *
	 * This behavior is different for interface peers though, which enable
	 * the *extended-nexthop* flag by default, which regular peers do not.
	 * As the peer-group can contain both regular and interface peers, the
	 * flag inversion state must be set on the peer only.
	 *
	 * When a peer inherits the configuration from a peer-group and the
	 * inversion state of the flag differs between peer and peer-group, the
	 * newly set value must equal to the inverted state of the peer-group.
	 */
	uint64_t flags_invert;
	/*
	 * Effective array for storing the peer/peer-group flags. In case of a
	 * peer-group, the peer-specific overrides (see flags_override and
	 * flags_invert) must be respected.
	 * When changing the structure of flags/af_flags, do not forget to
	 * change flags_invert/flags_override too.
	 */
	uint64_t flags;
#define PEER_FLAG_PASSIVE                   (1ULL << 0) /* passive mode */
#define PEER_FLAG_SHUTDOWN                  (1ULL << 1) /* shutdown */
#define PEER_FLAG_DONT_CAPABILITY           (1ULL << 2) /* dont-capability */
#define PEER_FLAG_OVERRIDE_CAPABILITY       (1ULL << 3) /* override-capability */
#define PEER_FLAG_STRICT_CAP_MATCH          (1ULL << 4) /* strict-match */
#define PEER_FLAG_DYNAMIC_CAPABILITY        (1ULL << 5) /* dynamic capability */
#define PEER_FLAG_DISABLE_CONNECTED_CHECK   (1ULL << 6) /* disable-connected-check */
#define PEER_FLAG_LOCAL_AS_NO_PREPEND       (1ULL << 7) /* local-as no-prepend */
#define PEER_FLAG_LOCAL_AS_REPLACE_AS       (1ULL << 8) /* local-as no-prepend replace-as */
#define PEER_FLAG_DELETE                    (1ULL << 9) /* mark the peer for deleting */
#define PEER_FLAG_CONFIG_NODE               (1ULL << 10) /* the node to update configs on */
#define PEER_FLAG_LONESOUL                  (1ULL << 11)
#define PEER_FLAG_DYNAMIC_NEIGHBOR          (1ULL << 12) /* dynamic neighbor */
#define PEER_FLAG_CAPABILITY_ENHE           (1ULL << 13) /* Extended next-hop (rfc 5549)*/
#define PEER_FLAG_IFPEER_V6ONLY             (1ULL << 14) /* if-based peer is v6 only */
#define PEER_FLAG_ENFORCE_FIRST_AS          (1ULL << 16) /* enforce-first-as */
#define PEER_FLAG_ROUTEADV                  (1ULL << 17) /* route advertise */
#define PEER_FLAG_TIMER                     (1ULL << 18) /* keepalive & holdtime */
#define PEER_FLAG_TIMER_CONNECT             (1ULL << 19) /* connect timer */
#define PEER_FLAG_PASSWORD                  (1ULL << 20) /* password */
#define PEER_FLAG_LOCAL_AS                  (1ULL << 21) /* local-as */
#define PEER_FLAG_UPDATE_SOURCE             (1ULL << 22) /* update-source */

	/* BGP-GR Peer related  flags */
#define PEER_FLAG_GRACEFUL_RESTART_HELPER   (1ULL << 23) /* Helper */
#define PEER_FLAG_GRACEFUL_RESTART          (1ULL << 24) /* Graceful Restart */
#define PEER_FLAG_GRACEFUL_RESTART_GLOBAL_INHERIT (1ULL << 25) /* Global-Inherit */
#define PEER_FLAG_RTT_SHUTDOWN (1ULL << 26) /* shutdown rtt */
#define PEER_FLAG_TIMER_DELAYOPEN (1ULL << 27) /* delayopen timer */
#define PEER_FLAG_TCP_MSS (1ULL << 28)	 /* tcp-mss */
/* Disable IEEE floating-point link bandwidth encoding in
 * extended communities.
 */
#define PEER_FLAG_DISABLE_LINK_BW_ENCODING_IEEE (1ULL << 29)
/* force the extended format for Optional Parameters in OPEN message */
#define PEER_FLAG_EXTENDED_OPT_PARAMS (1ULL << 30)

	/* BGP Open Policy flags.
	 * Enforce using roles on both sides:
	 * `local-role ROLE strict-mode` configured.
	 */
#define PEER_FLAG_ROLE_STRICT_MODE (1ULL << 31)
	/* `local-role` configured */
#define PEER_FLAG_ROLE (1ULL << 32)
#define PEER_FLAG_PORT (1ULL << 33)
#define PEER_FLAG_AIGP (1ULL << 34)
#define PEER_FLAG_GRACEFUL_SHUTDOWN (1ULL << 35)
#define PEER_FLAG_CAPABILITY_SOFT_VERSION_OLD (1ULL << 36)
#define PEER_FLAG_CAPABILITY_FQDN (1ULL << 37)  /* fqdn capability */
#define PEER_FLAG_AS_LOOP_DETECTION (1ULL << 38) /* as path loop detection */
#define PEER_FLAG_EXTENDED_LINK_BANDWIDTH (1ULL << 39)
#define PEER_FLAG_DUAL_AS		  (1ULL << 40)
#define PEER_FLAG_CAPABILITY_LINK_LOCAL	  (1ULL << 41)
/* Peer is part of a batch clearing its routes */
#define PEER_FLAG_CLEARING_BATCH (1ULL << 42)
/* BFD strict mode */
#define PEER_FLAG_BFD_STRICT (1ULL << 43)
/* https://datatracker.ietf.org/doc/html/draft-ietf-idr-entropy-label */
#define PEER_FLAG_SEND_NHC_ATTRIBUTE (1ULL << 44)
#define PEER_FLAG_IP_TRANSPARENT     (1ULL << 45) /* ip-transparent */
#define PEER_FLAG_RPKI_STRICT	     (1ULL << 46) /* RPKI strict mode */
#define PEER_FLAG_CAPABILITY_SOFT_VERSION_NEW (1ULL << 47)
#define PEER_FLAG_REMOTE_AS		      (1ULL << 48) /* remote-as override */
/* BGP-LS per-peer link identifiers configured */
#define PEER_FLAG_LS_LOCAL_LINK_ID  (1ULL << 49)
#define PEER_FLAG_LS_REMOTE_LINK_ID (1ULL << 50)
#define PEER_FLAG_EBGP_MULTIHOP	    (1ULL << 51) /* explicit ebgp-multihop config */
/* the connect retry time doubles after each attempt that runs out (bgp_fsm.c) */
#define PEER_FLAG_CONNECT_RETRY_BACKOFF (1ULL << 52)

	/*
	 *GR-Disabled mode means unset PEER_FLAG_GRACEFUL_RESTART
	 *& PEER_FLAG_GRACEFUL_RESTART_HELPER
	 *and PEER_FLAG_GRACEFUL_RESTART_GLOBAL_INHERIT
	 */

	struct bgp_peer_gr PEER_GR_FSM[BGP_PEER_GR_MODE][BGP_PEER_GR_EVENT_CMD];
	enum peer_mode peer_gr_present_state;
	/* Non stop forwarding afi-safi count for BGP gr feature*/
	uint8_t nsf_af_count;

	uint8_t peer_gr_new_status_flag;
#define PEER_GRACEFUL_RESTART_NEW_STATE_HELPER   (1U << 0)
#define PEER_GRACEFUL_RESTART_NEW_STATE_RESTART  (1U << 1)
#define PEER_GRACEFUL_RESTART_NEW_STATE_INHERIT  (1U << 2)

	/* outgoing message sent in CEASE_ADMIN_SHUTDOWN notify */
	char *tx_shutdown_message;

	/* NSF mode (graceful restart) */
	uint8_t nsf[AFI_MAX][SAFI_MAX];
	/* EOR Send time */
	time_t eor_stime[AFI_MAX][SAFI_MAX];
	/* Last update packet sent time */
	time_t pkt_stime[AFI_MAX][SAFI_MAX];

	/* Peer / peer group route flap dampening configuration (allocated on demand) */
	struct bgp_damp_config *damp[AFI_MAX][SAFI_MAX];

	/* Peer Per AF flags */
	/*
	 * Please consult the comments for *flags_override*, *flags_invert* and
	 * *flags* to understand what these three arrays do. The address-family
	 * specific attributes are being treated the exact same way as global
	 * peer attributes.
	 */
	uint64_t af_flags_override[AFI_MAX][SAFI_MAX];
	uint64_t af_flags_invert[AFI_MAX][SAFI_MAX];
	uint64_t af_flags[AFI_MAX][SAFI_MAX];
#define PEER_FLAG_SEND_COMMUNITY (1ULL << 0)
#define PEER_FLAG_SEND_EXT_COMMUNITY (1ULL << 1)
#define PEER_FLAG_NEXTHOP_SELF (1ULL << 2)
#define PEER_FLAG_REFLECTOR_CLIENT (1ULL << 3)
#define PEER_FLAG_RSERVER_CLIENT (1ULL << 4)
#define PEER_FLAG_SOFT_RECONFIG (1ULL << 5)
#define PEER_FLAG_AS_PATH_UNCHANGED (1ULL << 6)
#define PEER_FLAG_NEXTHOP_UNCHANGED (1ULL << 7)
#define PEER_FLAG_MED_UNCHANGED (1ULL << 8)
#define PEER_FLAG_DEFAULT_ORIGINATE (1ULL << 9)
#define PEER_FLAG_REMOVE_PRIVATE_AS (1ULL << 10)
#define PEER_FLAG_ALLOWAS_IN (1ULL << 11)
#define PEER_FLAG_ORF_PREFIX_SM (1ULL << 12)
#define PEER_FLAG_ORF_PREFIX_RM (1ULL << 13)
#define PEER_FLAG_MAX_PREFIX (1ULL << 14)
#define PEER_FLAG_MAX_PREFIX_WARNING (1ULL << 15)
#define PEER_FLAG_NEXTHOP_LOCAL_UNCHANGED (1ULL << 16)
#define PEER_FLAG_FORCE_NEXTHOP_SELF (1ULL << 17)
#define PEER_FLAG_REMOVE_PRIVATE_AS_ALL (1ULL << 18)
#define PEER_FLAG_REMOVE_PRIVATE_AS_REPLACE (1ULL << 19)
#define PEER_FLAG_AS_OVERRIDE (1ULL << 20)
#define PEER_FLAG_REMOVE_PRIVATE_AS_ALL_REPLACE (1ULL << 21)
#define PEER_FLAG_WEIGHT (1ULL << 22)
#define PEER_FLAG_ALLOWAS_IN_ORIGIN (1ULL << 23)
#define PEER_FLAG_SEND_LARGE_COMMUNITY (1ULL << 24)
#define PEER_FLAG_MAX_PREFIX_OUT (1ULL << 25)
#define PEER_FLAG_MAX_PREFIX_FORCE (1ULL << 26)
#define PEER_FLAG_DISABLE_ADDPATH_RX (1ULL << 27)
#define PEER_FLAG_SOO (1ULL << 28)
#define PEER_FLAG_SEND_EXT_COMMUNITY_RPKI (1ULL << 29)
#define PEER_FLAG_ADDPATH_RX_PATHS_LIMIT (1ULL << 30)
#define PEER_FLAG_CONFIG_ENCAPSULATION_SRV6	(1ULL << 32)
#define PEER_FLAG_CONFIG_ENCAPSULATION_SRV6_RELAX (1ULL << 33)
#define PEER_FLAG_CONFIG_ENCAPSULATION_MPLS	  (1ULL << 34)
#define PEER_FLAG_BGP_LS_IPV4			  (1ULL << 35)
#define PEER_FLAG_BGP_LS_IPV6			  (1ULL << 36)
/* UPA (Unreachable Prefix Announcement) enabled for this peer.
 * Governs both directions: send UPA routes to this peer, and honor the
 * D-bit of UPA routes received from it (install a blackhole/drop entry).
 * Without this flag a received UPA route is never installed into zebra.
 */
#define PEER_FLAG_UPA	     (1ULL << 37)
#define PEER_FLAG_ACCEPT_OWN (1ULL << 63)

	enum bgp_addpath_strat addpath_type[AFI_MAX][SAFI_MAX];

	/* MD5 password */
	char *password;
	/*
	 * The key of password is on the listen sockets: set by bgp_md5_set()
	 * where it succeeded with a password, cleared where it failed and by
	 * bgp_md5_unset(). The model's owner of the password reads it to try
	 * a failed install again (bgp_neighbor_password_install()).
	 */
	bool md5_installed;

	/* default-originate route-map.  */
	struct {
		char *name;
		struct route_map *map;
	} default_rmap[AFI_MAX][SAFI_MAX];

#ifdef DEV_BUILD
	/* No UPDATEs are built for this peer while set */
	bool updates_plugged;
#endif

	/* Peer status flags. */
	uint16_t sflags;
#define PEER_STATUS_PREFIX_OVERFLOW   (1U << 0) /* prefix-overflow */
#define PEER_STATUS_CAPABILITY_OPEN   (1U << 1) /* capability open send */
#define PEER_STATUS_GROUP             (1U << 2) /* peer-group conf */
#define PEER_STATUS_NSF_MODE          (1U << 3) /* NSF aware peer */
#define PEER_STATUS_NSF_WAIT          (1U << 4) /* wait comeback peer */
/* received extended format encoding for OPEN message */
#define PEER_STATUS_EXT_OPT_PARAMS_LENGTH	 (1U << 5)
#define PEER_STATUS_BFD_STRICT_HOLD_TIME_EXPIRED (1U << 6) /* BFD strict hold time expired */
#define PEER_STATUS_COND_ADV_PENDING		 (1U << 7) /* conditional advertisement pending */
#define PEER_STATUS_BFD_STRICT_HOLD		 (1U << 8) /* BFD strict mode holds the connection */
/*
 * The RTT trip (neighbor X shutdown rtt): a latch of the session, no
 * configuration. Set where the trip sends its Cease (peer_rtt_shutdown_trip()),
 * it suppresses the start (BGP_PEER_START_SUPPRESSED) until an act on the
 * peer releases it (peer_rtt_shutdown_release()).
 */
#define PEER_STATUS_RTT_SHUTDOWN (1U << 9)
/*
 * The status flags that the received OPEN sets: they belong to the
 * connection that received it, so peer_xfer_conn() carries them from an
 * incoming (doppelganger) peer to the configured one, as it carries cap.
 * A new flag read from the OPEN goes here.
 */
#define PEER_STATUS_FROM_OPEN PEER_STATUS_EXT_OPT_PARAMS_LENGTH
/*
 * A neighbor on an interface whose derived address
 * (bgp_peer_conf_if_to_su_update()) another configured peer of the instance
 * holds: it takes no address and has no session until that peer goes
 * (bgp_connection_hash_add()).
 */
#define PEER_STATUS_ADDR_HELD (1U << 10)

	/* Peer status af flags (reset in bgp_stop) */
	uint16_t af_sflags[AFI_MAX][SAFI_MAX];
#define PEER_STATUS_ORF_PREFIX_SEND   (1U << 0) /* prefix-list send peer */
#define PEER_STATUS_ORF_WAIT_REFRESH  (1U << 1) /* wait refresh received peer */
#define PEER_STATUS_PREFIX_THRESHOLD  (1U << 2) /* exceed prefix-threshold */
#define PEER_STATUS_PREFIX_LIMIT      (1U << 3) /* exceed prefix-limit */
#define PEER_STATUS_EOR_SEND          (1U << 4) /* end-of-rib send to peer */
#define PEER_STATUS_EOR_RECEIVED      (1U << 5) /* end-of-rib received from peer */
#define PEER_STATUS_ENHANCED_REFRESH (1U << 6) /* Enhanced Route Refresh */
#define PEER_STATUS_BORR_SEND (1U << 7) /* BoRR send to peer */
#define PEER_STATUS_BORR_RECEIVED (1U << 8) /* BoRR received from peer */
#define PEER_STATUS_EORR_SEND (1U << 9) /* EoRR send to peer */
#define PEER_STATUS_EORR_RECEIVED (1U << 10) /* EoRR received from peer */
/* LLGR aware peer */
#define PEER_STATUS_LLGR_WAIT (1U << 11)
#define PEER_STATUS_REFRESH_PENDING (1U << 12) /* refresh request from peer */
/*
 * The check of the prefix limit waits for the end of an inbound replay
 * (bgp_maximum_prefix_defer()): while the replay runs, the count holds
 * routes the final policy may drop. Ended by the end of the walk of the
 * stored routes, the EoRR of an enhanced route refresh or its stale timer
 * (bgp_maximum_prefix_defer_end()), which check once.
 */
#define PEER_STATUS_PREFIX_DEFERRED (1U << 13)
/*
 * The End-of-RIB that a restart of bgpd waits for is still to come. Set from the
 * creation of the neighbor on (bgp_gr_peer_expect()) and by a session that can
 * bring it, bgp_stop() keeps it. It goes with the End-of-RIB, with a session
 * that brings none and with the timer that gives the neighbor up.
 */
#define PEER_STATUS_GR_WAIT_EOR (1U << 14)
/* Paths-Limit tuple received in the current CAPABILITY message */
#define PEER_STATUS_PATHS_LIMIT_MSG_RCV (1U << 15)
	/* Configured timer values. */
	_Atomic uint32_t holdtime;
	_Atomic uint32_t keepalive;
	_Atomic uint32_t connect;
	_Atomic uint32_t routeadv;
	_Atomic uint32_t delayopen;

	/* Timer values. */
	_Atomic uint32_t v_start;
	_Atomic uint32_t v_connect;
	_Atomic uint32_t v_holdtime;
	_Atomic uint32_t v_keepalive;
	_Atomic uint32_t v_routeadv;
	_Atomic uint32_t v_delayopen;
	_Atomic uint32_t v_pmax_restart;
	_Atomic uint32_t v_gr_restart;

	/* Thread flags. */
	_Atomic uint32_t thread_flags;
#define PEER_THREAD_KEEPALIVES_ON (1U << 0)
#define PEER_THREAD_SUBGRP_ADV_DELAY (1U << 1)

	/* workqueues */
	struct work_queue *clear_node_queue;

#define PEER_TOTAL_RX(peer)                                                    \
	atomic_load_explicit(&peer->open_in, memory_order_relaxed)             \
		+ atomic_load_explicit(&peer->update_in, memory_order_relaxed) \
		+ atomic_load_explicit(&peer->notify_in, memory_order_relaxed) \
		+ atomic_load_explicit(&peer->refresh_in,                      \
				       memory_order_relaxed)                   \
		+ atomic_load_explicit(&peer->keepalive_in,                    \
				       memory_order_relaxed)                   \
		+ atomic_load_explicit(&peer->dynamic_cap_in,                  \
				       memory_order_relaxed)

#define PEER_TOTAL_TX(peer)                                                    \
	atomic_load_explicit(&peer->open_out, memory_order_relaxed)            \
		+ atomic_load_explicit(&peer->update_out,                      \
				       memory_order_relaxed)                   \
		+ atomic_load_explicit(&peer->notify_out,                      \
				       memory_order_relaxed)                   \
		+ atomic_load_explicit(&peer->refresh_out,                     \
				       memory_order_relaxed)                   \
		+ atomic_load_explicit(&peer->keepalive_out,                   \
				       memory_order_relaxed)                   \
		+ atomic_load_explicit(&peer->dynamic_cap_out,                 \
				       memory_order_relaxed)

	/* Statistics field */
	_Atomic uint32_t open_in;	 /* Open message input count */
	_Atomic uint32_t open_out;	/* Open message output count */
	_Atomic uint32_t update_in;       /* Update message input count */
	_Atomic uint32_t update_out;      /* Update message output count */
	_Atomic time_t update_time;       /* Update message received time. */
	_Atomic uint32_t keepalive_in;    /* Keepalive input count */
	_Atomic uint32_t keepalive_out;   /* Keepalive output count */
	_Atomic uint32_t notify_in;       /* Notify input count */
	_Atomic uint32_t notify_out;      /* Notify output count */
	_Atomic uint32_t refresh_in;      /* Route Refresh input count */
	_Atomic uint32_t refresh_out;     /* Route Refresh output count */
	_Atomic uint32_t dynamic_cap_in;  /* Dynamic Capability input count.  */
	_Atomic uint32_t dynamic_cap_out; /* Dynamic Capability output count. */

	uint32_t stat_pfx_filter;
	uint32_t stat_pfx_aspath_loop;
	uint32_t stat_pfx_originator_loop;
	uint32_t stat_pfx_cluster_loop;
	uint32_t stat_pfx_nh_invalid;
	uint32_t stat_pfx_dup_withdraw;
	uint32_t stat_pfx_withdraw; /* RFC7606: treat-as-withdraw */
	uint32_t stat_pfx_discard;  /* The number of prefixes with discarded attributes */
	uint64_t stat_pfx_loc_rib; /* RFC7854 : Number of routes in Loc-RIB */
	uint64_t stat_pfx_adj_rib_in; /* RFC7854 : Number of routes in Adj-RIBs-In */

	/* BGP state count */
	uint32_t established; /* Established */
	uint32_t dropped;     /* Dropped */

	/* Update delay related fields */
	uint8_t update_delay_over; /* When this is set, BGP is no more waiting
				     for EOR */

	time_t synctime;
	/* timestamp when the last UPDATE msg was written */
	_Atomic time_t last_write;
	/* timestamp when the last msg was written */
	_Atomic time_t last_update;

	/* Notify data. */
	struct bgp_notify notify;

	/* Filter structure. */
	struct bgp_filter filter[AFI_MAX][SAFI_MAX];

	/*
	 * Parallel array to filter that indicates whether each filter
	 * originates from a peer-group or if it is config that is specific to
	 * this individual peer. If a filter is set independent of the
	 * peer-group the appropriate bit should be set here. If this peer is a
	 * peer-group, this memory region should be all zeros. The assumption
	 * is that the default state for all flags is unset. Due to filters
	 * having a direction (e.g. in/out/...), this array has a third
	 * dimension for storing the overrides independently per direction.
	 *
	 * Notes:
	 * - if a filter for an individual peer is unset, the corresponding
	 *   override flag is unset and the peer is considered to be back in
	 *   sync with the peer-group.
	 * - This does *not* contain the filter values, rather it contains
	 *   whether the filter in filter (struct bgp_filter) is peer-specific.
	 */
	uint8_t filter_override[AFI_MAX][SAFI_MAX][FILTER_MAX];
#define PEER_FT_DISTRIBUTE_LIST       (1U << 0) /* distribute-list */
#define PEER_FT_FILTER_LIST           (1U << 1) /* filter-list */
#define PEER_FT_PREFIX_LIST           (1U << 2) /* prefix-list */
#define PEER_FT_ROUTE_MAP             (1U << 3) /* route-map */
#define PEER_FT_UNSUPPRESS_MAP        (1U << 4) /* unsuppress-map */
#define PEER_FT_ADVERTISE_MAP         (1U << 5) /* advertise-map */

	/* ORF Prefix-list */
	struct prefix_list *orf_plist[AFI_MAX][SAFI_MAX];

	/* Accepted prefix count */
	uint32_t pcount[AFI_MAX][SAFI_MAX];

	/* Duplicate update count */
	uint32_t pcount_dup[AFI_MAX][SAFI_MAX];

	/* Max prefix count. */
	uint32_t pmax[AFI_MAX][SAFI_MAX];
	uint8_t pmax_threshold[AFI_MAX][SAFI_MAX];
	uint16_t pmax_restart[AFI_MAX][SAFI_MAX];
#define MAXIMUM_PREFIX_THRESHOLD_DEFAULT 75
	/*
	 * The family whose limit set PEER_STATUS_PREFIX_OVERFLOW, written with
	 * it (bgp_maximum_prefix_overflow()). The overflow is the peer's, its
	 * owner is this family: a change of another family's limit leaves it
	 * (peer_maximum_prefix_set(), _unset()); a clear of the peer and its
	 * shutdown end it whatever the family.
	 */
	afi_t pmax_overflow_afi;
	safi_t pmax_overflow_safi;

	/* Send prefix count. */
	uint32_t pmax_out[AFI_MAX][SAFI_MAX];

	/* allowas-in. */
	char allowas_in[AFI_MAX][SAFI_MAX];

	/* allowas-in with route-map. */
	struct {
		char *name;
		struct route_map *rmap;
	} allowas_in_rmap[AFI_MAX][SAFI_MAX];

	/* soo */
	struct ecommunity *soo[AFI_MAX][SAFI_MAX];

	/* weight */
	unsigned long weight[AFI_MAX][SAFI_MAX];

	/* peer reset cause */
	uint8_t last_reset;		    /* when established */
	uint8_t down_last_reset;	    /* when not established */
	uint32_t reset_established;	    /* "established" for last_reset */
	time_t down_resettime;		    /* down reset time */
#define PEER_DOWN_NONE			 0U /* No peer down event */
#define PEER_DOWN_RID_CHANGE             1U /* bgp router-id command */
#define PEER_DOWN_REMOTE_AS_CHANGE       2U /* neighbor remote-as command */
#define PEER_DOWN_LOCAL_AS_CHANGE        3U /* neighbor local-as command */
#define PEER_DOWN_CLID_CHANGE            4U /* bgp cluster-id command */
#define PEER_DOWN_CONFED_ID_CHANGE       5U /* bgp confederation id command */
#define PEER_DOWN_CONFED_PEER_CHANGE     6U /* bgp confederation peer command */
#define PEER_DOWN_RR_CLIENT_CHANGE       7U /* neighbor rr-client command */
#define PEER_DOWN_RS_CLIENT_CHANGE       8U /* neighbor rs-client command */
#define PEER_DOWN_UPDATE_SOURCE_CHANGE   9U /* neighbor update-source command */
#define PEER_DOWN_AF_ACTIVATE           10U /* neighbor activate command */
#define PEER_DOWN_USER_SHUTDOWN         11U /* neighbor shutdown command */
#define PEER_DOWN_USER_RESET            12U /* clear ip bgp command */
#define PEER_DOWN_NOTIFY_RECEIVED       13U /* notification received */
#define PEER_DOWN_NOTIFY_SEND           14U /* notification send */
#define PEER_DOWN_CLOSE_SESSION         15U /* tcp session close */
#define PEER_DOWN_NEIGHBOR_DELETE       16U /* neghbor delete */
#define PEER_DOWN_RMAP_BIND             17U /* neghbor peer-group command */
#define PEER_DOWN_RMAP_UNBIND           18U /* no neighbor peer-group command */
#define PEER_DOWN_CAPABILITY_CHANGE     19U /* neighbor capability command */
#define PEER_DOWN_PASSIVE_CHANGE        20U /* neighbor passive command */
#define PEER_DOWN_MULTIHOP_CHANGE       21U /* neighbor multihop command */
#define PEER_DOWN_NSF_CLOSE_SESSION     22U /* NSF tcp session close */
#define PEER_DOWN_V6ONLY_CHANGE         23U /* if-based peering v6only toggled */
#define PEER_DOWN_BFD_DOWN              24U /* BFD down */
#define PEER_DOWN_IF_DOWN               25U /* Interface down */
#define PEER_DOWN_NBR_ADDR_DEL          26U /* Peer address lost */
#define PEER_DOWN_WAITING_NHT           27U /* Waiting for NHT to resolve */
#define PEER_DOWN_NBR_ADDR              28U /* Waiting for peer address */
#define PEER_DOWN_VRF_UNINIT            29U /* Associated VRF is not init yet */
#define PEER_DOWN_NOAFI_ACTIVATED       30U /* No AFI/SAFI activated for peer */
#define PEER_DOWN_AS_SETS_REJECT        31U /* Reject routes with AS_SET */
#define PEER_DOWN_RPKI_DOWN             32U /* RPKI cache is not connected due to strict mode */
#define PEER_DOWN_PFX_COUNT             33U /* Reached received prefix count */
#define PEER_DOWN_SOCKET_ERROR          34U /* Some socket error happened */
#define PEER_DOWN_RTT_SHUTDOWN          35U /* Automatically shutdown due to RTT */
#define PEER_DOWN_SUPPRESS_FIB_PENDING	 36U /* Suppress fib pending changed */
#define PEER_DOWN_PASSWORD_CHANGE	 37U /* neighbor password command */
#define PEER_DOWN_ROUTER_ID_ZERO	 38U /* router-id is 0.0.0.0 */
#define PEER_DOWN_CEASE_UNSPECIFIC	 39U /* Cease unspecific: 0 */
#define PEER_DOWN_CEASE_BFD_DOWN	 PEER_DOWN_BFD_DOWN
#define PEER_DOWN_CEASE_PRX_COUNT	 PEER_DOWN_PFX_COUNT
#define PEER_DOWN_CEASE_ADMIN_RESET	 PEER_DOWN_USER_RESET
#define PEER_DOWN_CEASE_ADMIN_SHUTDOWN	 PEER_DOWN_USER_SHUTDOWN
#define PEER_DOWN_CEASE_PEER_UNCONFIG	 40U /* Peer de-configured */
#define PEER_DOWN_CEASE_CONNECT_REJECT	 41U /* Connection rejected */
#define PEER_DOWN_CEASE_CONFIG_CHANGE	 42U /* Other configuration change */
#define PEER_DOWN_CEASE_COLLISION	 43U /* Connection collision resolution */
#define PEER_DOWN_CEASE_NO_RESOURCE	 44U /* Out of resources */
#define PEER_DOWN_CEASE_HARD_RESET	 45U /* Hard reset */
#define PEER_DOWN_CEASE_UNKNOWN		 46U /* Subcode unknown */
/* an interface neighbor's derived address is another configured peer's */
#define PEER_DOWN_NBR_ADDR_HELD 47U

	/*
	 * Remember to update peer_down_str in bgp_fsm.c when you add
	 * a new value to the last_reset reason
	 */

	struct stream *last_reset_cause;

	/* The kind of route-map Flags.*/
	uint8_t rmap_type;
#define PEER_RMAP_TYPE_IN             (1U << 0) /* neighbor route-map in */
#define PEER_RMAP_TYPE_OUT            (1U << 1) /* neighbor route-map out */
#define PEER_RMAP_TYPE_NETWORK        (1U << 2) /* network route-map */
#define PEER_RMAP_TYPE_REDISTRIBUTE   (1U << 3) /* redistribute route-map */
#define PEER_RMAP_TYPE_DEFAULT        (1U << 4) /* default-originate route-map */
#define PEER_RMAP_TYPE_AGGREGATE      (1U << 5) /* aggregate-address route-map */
#define PEER_RMAP_TYPE_ALLOWAS_IN     (1U << 6) /* allowas-in route-map */

	/** Peer overwrite configuration. */
	struct bfd_session_config {
		/**
		 * Manual configuration bit.
		 *
		 * This flag only makes sense for real peers (and not groups),
		 * it keeps track if the user explicitly configured BFD for a
		 * peer.
		 */
		bool manual;
		/** Control Plane Independent. */
		bool cbit;
		/** Detection multiplier. */
		uint8_t detection_multiplier;
		/** Minimum required RX interval. */
		uint32_t min_rx;
		/** Minimum required TX interval. */
		uint32_t min_tx;
		/*
		 * BFD_REG_SET_* of the values above the configuration sets:
		 * bfdd runs those, also where they equal the default, and
		 * gives the others the profile's value, else the default.
		 */
		uint8_t set;
		/** Profile name. */
		char profile[BFD_PROFILE_NAME_LEN];
		/** Peer BFD session */
		struct bfd_session_params *session;
		/* Hold time value used for the BfdHoldTimer.
		 * The default value for this attribute is 30 seconds and is
		 * user configurable.
		 */
		uint32_t hold_time;
		/* Hold timer used when the BGP HoldTime has been negotiated
		 * to zero to ensure the BGP session terminates if the associated
		 * BFD session does not enter the Up state.
		 */
		struct event *t_hold_timer;
		/* Single-hop install held back until the egress interface is known. */
		bool install_pending;
	} * bfd_config;

	/* hostname and domainname advertised by host */
	char *hostname;
	char *domainname;

	/* Extended Message Support */
	uint16_t max_packet_size;

	/* Conditional advertisement */
	bool advmap_config_change[AFI_MAX][SAFI_MAX];
	bool advmap_table_change;

	/* set TCP max segment size */
	uint32_t tcp_mss;

	/* Long-lived Graceful Restart */
	struct llgr_info llgr[AFI_MAX][SAFI_MAX];

	bool shut_during_cfg;

	/* BGP-LS per-peer link identifiers (draft-ietf-idr-bgp-ls-bgp-only-fabric) */
	uint32_t ls_local_link_id;
	uint32_t ls_remote_link_id;

#define BGP_ATTR_MAX 255
	/* Path attributes discard */
	bool discard_attrs[BGP_ATTR_MAX + 1];

	/* Path attributes treat-as-withdraw */
	bool withdraw_attrs[BGP_ATTR_MAX + 1];

	/* BGP Software Version Capability */
#define BGP_MAX_SOFT_VERSION 64
	char *soft_version;

	/* Add-Path Best selected paths number to advertise */
	uint8_t addpath_best_selected[AFI_MAX][SAFI_MAX];

	/* Add-Path Paths-Limit */
	struct addpath_paths_limit addpath_paths_limit[AFI_MAX][SAFI_MAX];

	/* Linkage for hash of clearing peers being cleared in a batch */
	struct bgp_clearing_hash_item clear_hash_link;

	QOBJ_FIELDS;
};
DECLARE_QOBJ_TYPE(peer);

/* Inherit peer attribute from peer-group. */
/* A route-map binding that counts its map: the member holds the group's, counted. */
#define PEER_RMAP_ATTR_INHERIT(peer, group, attr)                                                 \
	route_map_binding_set(&(peer)->attr, (group)->conf->attr)
#define PEER_ATTR_INHERIT(peer, group, attr)                                   \
	((peer)->attr = (group)->conf->attr)
#define PEER_STR_ATTR_INHERIT(peer, group, attr, mt)                           \
	do {                                                                   \
		XFREE(mt, (peer)->attr);                                       \
		if ((group)->conf->attr)                                       \
			(peer)->attr = XSTRDUP(mt, (group)->conf->attr);       \
		else                                                           \
			(peer)->attr = NULL;                                   \
	} while (0)
#define PEER_SU_ATTR_INHERIT(peer, group, attr)                                \
	do {                                                                   \
		if ((peer)->attr)                                              \
			sockunion_free((peer)->attr);                          \
		if ((group)->conf->attr)                                       \
			(peer)->attr = sockunion_dup((group)->conf->attr);     \
		else                                                           \
			(peer)->attr = NULL;                                   \
	} while (0)

/* Check if suppress start/restart of sessions to peer. */
#define BGP_PEER_START_SUPPRESSED(P)                                                              \
	(CHECK_FLAG((P)->flags, PEER_FLAG_SHUTDOWN) ||                                            \
	 CHECK_FLAG((P)->sflags, PEER_STATUS_PREFIX_OVERFLOW) ||                                  \
	 CHECK_FLAG((P)->sflags, PEER_STATUS_RTT_SHUTDOWN) ||                                     \
	 CHECK_FLAG((P)->bgp->flags, BGP_FLAG_SHUTDOWN) || (P)->shut_during_cfg ||                \
	 (bgp_in_graceful_restart() &&                                                            \
	  !CHECK_FLAG(bm->flags, BM_FLAG_CONFIG_LOADED | BM_FLAG_LOAD_OVER)))

#define PEER_ROUTE_ADV_DELAY(peer)					       \
	(CHECK_FLAG(peer->thread_flags, PEER_THREAD_SUBGRP_ADV_DELAY))

#define PEER_PASSWORD_MINLEN	(1)
#define PEER_PASSWORD_MAXLEN	(80)

/* This structure's member directly points incoming packet data
   stream. */
struct bgp_nlri {
	/* AFI.  */
	uint16_t afi; /* iana_afi_t */

	/* SAFI.  */
	uint8_t safi; /* iana_safi_t */

	/* Length of whole NLRI.  */
	bgp_size_t length;

	/* Pointer to NLRI byte stream.  */
	uint8_t *nlri;
};

/* BGP versions.  */
#define BGP_VERSION_4		                 4

/* Default BGP port number.  */
#define BGP_PORT_DEFAULT                       179

/* BGP minimum message size.  */
#define BGP_OPEN_BODY_MIN_SIZE                  10 /* Version(1) + AS(2) + Hold(2) + ID(4) + OptLen(1) */
#define BGP_MSG_OPEN_MIN_SIZE                   (BGP_HEADER_SIZE + BGP_OPEN_BODY_MIN_SIZE)
#define BGP_MSG_UPDATE_MIN_SIZE                 (BGP_HEADER_SIZE + 4)
#define BGP_MSG_NOTIFY_MIN_SIZE                 (BGP_HEADER_SIZE + 2)
#define BGP_MSG_KEEPALIVE_MIN_SIZE              (BGP_HEADER_SIZE + 0)
#define BGP_MSG_ROUTE_REFRESH_MIN_SIZE          (BGP_HEADER_SIZE + 4)
#define BGP_MSG_CAPABILITY_MIN_SIZE             (BGP_HEADER_SIZE + 3)

/* BGP message types.  */
#define	BGP_MSG_OPEN		                 1
#define	BGP_MSG_UPDATE		                 2
#define	BGP_MSG_NOTIFY		                 3
#define	BGP_MSG_KEEPALIVE	                 4
#define BGP_MSG_ROUTE_REFRESH			 5
#define BGP_MSG_CAPABILITY			 6

/* BGP open optional parameter.  */
#define BGP_OPEN_OPT_CAP                         2

/* BGP4 attribute type codes.  */
#define BGP_ATTR_ORIGIN                          1
#define BGP_ATTR_AS_PATH                         2
#define BGP_ATTR_NEXT_HOP                        3
#define BGP_ATTR_MULTI_EXIT_DISC                 4
#define BGP_ATTR_LOCAL_PREF                      5
#define BGP_ATTR_ATOMIC_AGGREGATE                6
#define BGP_ATTR_AGGREGATOR                      7
#define BGP_ATTR_COMMUNITIES                     8
#define BGP_ATTR_ORIGINATOR_ID                   9
#define BGP_ATTR_CLUSTER_LIST                   10
#define BGP_ATTR_MP_REACH_NLRI                  14
#define BGP_ATTR_MP_UNREACH_NLRI                15
#define BGP_ATTR_EXT_COMMUNITIES                16
#define BGP_ATTR_AS4_PATH                       17
#define BGP_ATTR_AS4_AGGREGATOR                 18
#define BGP_ATTR_PMSI_TUNNEL                    22
#define BGP_ATTR_ENCAP                          23
#define BGP_ATTR_IPV6_EXT_COMMUNITIES           25
#define BGP_ATTR_AIGP                           26
#define BGP_ATTR_LINK_STATE                     29 /* BGP-LS Attribute (RFC 9552) */
#define BGP_ATTR_LARGE_COMMUNITIES              32
#define BGP_ATTR_OTC                            35
#define BGP_ATTR_NHC                            39
#define BGP_ATTR_PREFIX_SID                     40

/* BGP update origin.  */
#define BGP_ORIGIN_IGP                           0
#define BGP_ORIGIN_EGP                           1
#define BGP_ORIGIN_INCOMPLETE                    2
#define BGP_ORIGIN_UNSPECIFIED                 255

/* BGP notify message codes.  */
#define BGP_NOTIFY_HEADER_ERR                    1
#define BGP_NOTIFY_OPEN_ERR                      2
#define BGP_NOTIFY_UPDATE_ERR                    3
#define BGP_NOTIFY_HOLD_ERR                      4
#define BGP_NOTIFY_FSM_ERR                       5
#define BGP_NOTIFY_CEASE                         6
#define BGP_NOTIFY_ROUTE_REFRESH_ERR             7
#define BGP_NOTIFY_SEND_HOLD_ERR                 8

/* Subcodes for BGP Finite State Machine Error */
#define BGP_NOTIFY_FSM_ERR_SUBCODE_UNSPECIFIC  0
#define BGP_NOTIFY_FSM_ERR_SUBCODE_OPENSENT    1
#define BGP_NOTIFY_FSM_ERR_SUBCODE_OPENCONFIRM 2
#define BGP_NOTIFY_FSM_ERR_SUBCODE_ESTABLISHED 3

#define BGP_NOTIFY_SUBCODE_UNSPECIFIC            0

/* BGP_NOTIFY_HEADER_ERR sub codes.  */
#define BGP_NOTIFY_HEADER_NOT_SYNC               1
#define BGP_NOTIFY_HEADER_BAD_MESLEN             2
#define BGP_NOTIFY_HEADER_BAD_MESTYPE            3

/* BGP_NOTIFY_OPEN_ERR sub codes.  */
#define BGP_NOTIFY_OPEN_MALFORMED_ATTR           0
#define BGP_NOTIFY_OPEN_UNSUP_VERSION            1
#define BGP_NOTIFY_OPEN_BAD_PEER_AS              2
#define BGP_NOTIFY_OPEN_BAD_BGP_IDENT            3
#define BGP_NOTIFY_OPEN_UNSUP_PARAM              4
#define BGP_NOTIFY_OPEN_UNACEP_HOLDTIME          6
#define BGP_NOTIFY_OPEN_UNSUP_CAPBL              7
#define BGP_NOTIFY_OPEN_ROLE_MISMATCH           11

/* BGP_NOTIFY_UPDATE_ERR sub codes.  */
#define BGP_NOTIFY_UPDATE_MAL_ATTR               1
#define BGP_NOTIFY_UPDATE_UNREC_ATTR             2
#define BGP_NOTIFY_UPDATE_MISS_ATTR              3
#define BGP_NOTIFY_UPDATE_ATTR_FLAG_ERR          4
#define BGP_NOTIFY_UPDATE_ATTR_LENG_ERR          5
#define BGP_NOTIFY_UPDATE_INVAL_ORIGIN           6
#define BGP_NOTIFY_UPDATE_INVAL_NEXT_HOP         8
#define BGP_NOTIFY_UPDATE_OPT_ATTR_ERR           9
#define BGP_NOTIFY_UPDATE_INVAL_NETWORK         10
#define BGP_NOTIFY_UPDATE_MAL_AS_PATH           11

/* BGP_NOTIFY_CEASE sub codes (RFC 4486).  */
#define BGP_NOTIFY_CEASE_MAX_PREFIX              1
#define BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN          2
#define BGP_NOTIFY_CEASE_PEER_UNCONFIG           3
#define BGP_NOTIFY_CEASE_ADMIN_RESET             4
#define BGP_NOTIFY_CEASE_CONNECT_REJECT          5
#define BGP_NOTIFY_CEASE_CONFIG_CHANGE           6
#define BGP_NOTIFY_CEASE_COLLISION_RESOLUTION    7
#define BGP_NOTIFY_CEASE_OUT_OF_RESOURCE         8
#define BGP_NOTIFY_CEASE_HARD_RESET 9
#define BGP_NOTIFY_CEASE_BFD_DOWN 10

/* BGP_NOTIFY_ROUTE_REFRESH_ERR sub codes (RFC 7313). */
#define BGP_NOTIFY_ROUTE_REFRESH_INVALID_MSG_LEN 1

/* BGP route refresh optional subtypes. */
#define BGP_ROUTE_REFRESH_NORMAL 0
#define BGP_ROUTE_REFRESH_BORR 1
#define BGP_ROUTE_REFRESH_EORR 2

/* BGP timers default value.  */
#define BGP_INIT_START_TIMER		       1
#define BGP_MAX_CONNECT_RETRY                  120

#define BGP_DEFAULT_EBGP_ROUTEADV                0
#define BGP_DEFAULT_IBGP_ROUTEADV                0

/* BGP RFC 4271 DelayOpenTime default value */
#define BGP_DEFAULT_DELAYOPEN 120

/* BGP default local preference.  */
#define BGP_DEFAULT_LOCAL_PREF                 100

/* BGP local-preference to send when 'bgp graceful-shutdown'
 * is configured */
#define BGP_GSHUT_LOCAL_PREF                     0

/* BGP default subgroup packet queue max .  */
#define BGP_DEFAULT_SUBGROUP_PKT_QUEUE_MAX      40

/* BGP graceful restart  */
#define BGP_DEFAULT_RESTART_TIME               120
#define BGP_DEFAULT_STALEPATH_TIME             360
#define BGP_DEFAULT_SELECT_DEFERRAL_TIME       120
#define BGP_DEFAULT_RIB_STALE_TIME             500
#define BGP_DEFAULT_UPDATE_ADVERTISEMENT_TIME  1
#define BGP_DEFAULT_SUPPRESS_FIB_ADV_DELAY     1000 /* ms */

/* BGP Long-lived Graceful Restart */
#define BGP_DEFAULT_LLGR_STALE_TIME 0

/* BGP uptime string length.  */
#define BGP_UPTIME_LEN 25

/* Default configuration settings for bgpd.  */
#define BGP_DEFAULT_CONFIG             "bgpd.conf"

/* BGP Dynamic Neighbors feature */
#define BGP_DYNAMIC_NEIGHBORS_LIMIT_DEFAULT    100
#define BGP_DYNAMIC_NEIGHBORS_LIMIT_MIN          1
#define BGP_DYNAMIC_NEIGHBORS_LIMIT_MAX      65535

/* BGP AIGP */
#define BGP_AIGP_TLV_MIN_LEN	 3 /* minimum generic TLV header (type + length field) */
#define BGP_AIGP_TLV_RESERVED 0 /* AIGP Reserved */
#define BGP_AIGP_TLV_METRIC 1   /* AIGP Metric */
#define BGP_AIGP_TLV_METRIC_LEN 11
#define BGP_AIGP_TLV_METRIC_MAX 0xffffffffffffffffULL
#define BGP_AIGP_TLV_METRIC_DESC "Accumulated IGP Metric"

/* Max Buffer size for BGP Send Community */
#define BGP_SEND_COMMUNITY_STR_SIZE 30

/* Type of 'clear bgp' operation. */
enum bgp_clear_type {
	BGP_CLEAR_HARD,
	BGP_CLEAR_SOFT_OUT,
	BGP_CLEAR_SOFT_IN,
	BGP_CLEAR_SOFT_BOTH,
	BGP_CLEAR_SOFT_IN_ORF_PREFIX,
	BGP_CLEAR_MESSAGE_STATS,
	BGP_CLEAR_CAPABILITIES,
};

/* Macros. */
#define BGP_INPUT(C)	 ((C)->curr)
#define BGP_INPUT_PNT(C) (stream_pnt(BGP_INPUT(C)))
#define BGP_IS_VALID_STATE_FOR_NOTIF(S)                                        \
	(((S) == OpenSent) || ((S) == OpenConfirm) || ((S) == Established))

/* BGP error codes.  */
enum bgp_create_error_code {
	BGP_SUCCESS = 0,
	BGP_CREATED = 1,
	BGP_INSTANCE_EXISTS = 2,
	BGP_ERR_INVALID_VALUE = -1,
	BGP_ERR_INVALID_FLAG = -2,
	BGP_ERR_INVALID_AS = -3,
	BGP_ERR_PEER_GROUP_NO_REMOTE_AS = -5,
	BGP_ERR_PEER_GROUP_CANT_CHANGE = -6,
	BGP_ERR_PEER_GROUP_MISMATCH = -7,
	BGP_ERR_AS_MISMATCH = -9,
	BGP_ERR_PEER_FLAG_CONFLICT = -10,
	BGP_ERR_PEER_GROUP_SHUTDOWN = -11,
	BGP_ERR_PEER_FILTER_CONFLICT = -12,
	BGP_ERR_NOT_INTERNAL_PEER = -13,
	BGP_ERR_REMOVE_PRIVATE_AS = -14,
	BGP_ERR_AF_UNCONFIGURED = -15,
	BGP_ERR_SOFT_RECONFIG_UNCONFIGURED = -16,
	BGP_ERR_INSTANCE_MISMATCH = -17,
	BGP_ERR_CANNOT_HAVE_LOCAL_AS_SAME_AS = -19,
	BGP_ERR_TCPSIG_FAILED = -20,
	BGP_ERR_NO_EBGP_MULTIHOP_WITH_TTLHACK = -21,
	BGP_ERR_NO_IBGP_WITH_TTLHACK = -22,
	BGP_ERR_NO_INTERFACE_CONFIG = -23,
	BGP_ERR_AS_OVERRIDE = -25,
	BGP_ERR_INVALID_DYNAMIC_NEIGHBORS_LIMIT = -26,
	BGP_ERR_DYNAMIC_NEIGHBORS_RANGE_EXISTS = -27,
	BGP_ERR_DYNAMIC_NEIGHBORS_RANGE_NOT_FOUND = -28,
	BGP_ERR_INVALID_FOR_DYNAMIC_PEER = -29,
	BGP_ERR_INVALID_FOR_DIRECT_PEER = -30,
	BGP_ERR_PEER_SAFI_CONFLICT = -31,

	/* BGP GR ERRORS */
	BGP_ERR_GR_INVALID_CMD = -32,
	BGP_ERR_GR_OPERATION_FAILED = -33,
	BGP_GR_NO_OPERATION = -34,

	/*BGP Open Policy ERRORS */
	BGP_ERR_INVALID_ROLE_NAME = -35,
	BGP_ERR_INVALID_INTERNAL_ROLE = -36,

	/* an address of the default VRF is one instance's */
	BGP_ERR_PEER_ADDRESS_OTHER_INSTANCE = -37
};

/*
 * Enumeration of different policy kinds a peer can be configured with.
 */
enum bgp_policy_type {
	BGP_POLICY_ROUTE_MAP,
	BGP_POLICY_FILTER_LIST,
	BGP_POLICY_PREFIX_LIST,
	BGP_POLICY_DISTRIBUTE_LIST,
};

/* peer_flag_change_type. */
enum peer_change_type {
	peer_change_none,
	peer_change_reset,
	peer_change_reset_in,
	peer_change_reset_out,
	peer_change_best_path,
};

/* Enumeration of martian ("self") entry types.
 * Routes carrying fields that match a self entry are considered martians
 * and should be handled accordingly, i.e. dropped or import-filtered.
 * Note:
 *     These "martians" are separate from routes optionally allowed via
 *     'bgp allow-martian-nexthop'. The optionally allowed martians are
 *     simply prefixes caught by ipv4_martian(), i.e. routes outside
 *     the non-reserved IPv4 Unicast address space.
 */
enum bgp_martian_type {
	BGP_MARTIAN_IF_IP,  /* bgp->address_hash */
	BGP_MARTIAN_TUN_IP, /* bgp->tip_hash */
	BGP_MARTIAN_IF_MAC, /* bgp->self_mac_hash */
	BGP_MARTIAN_RMAC,   /* bgp_evpn_vrf_rmac() */
	BGP_MARTIAN_SOO,    /* bgp->evpn_info->macvrf_soo */
};

/* Distinguish the reason why the peer is not active. */
enum bgp_peer_active {
	BGP_PEER_ACTIVE,
	BGP_PEER_CONNECTION_UNSPECIFIED,
	BGP_PEER_BFD_DOWN,
	BGP_PEER_BFD_ADMIN_DOWN,
	BGP_PEER_AF_UNCONFIGURED,
};

extern const struct message bgp_martian_type_str[];
extern const char *bgp_martian_type2str(enum bgp_martian_type mt);

extern struct bgp_master *bm;
extern unsigned int multipath_num;

/* Prototypes. */
extern void bgp_terminate(void);
/*
 * Every instance ends with the process, once: the tenants first, then the one
 * that has the EVPN role, the default instance last.
 */
extern void bgp_instances_end(void);
extern void bgp_reset(void);
extern void bgp_zclient_reset(void);
extern struct bgp *bgp_get_default(void);
extern struct bgp *bgp_lookup(as_t as, const char *name);
extern struct bgp *bgp_lookup_by_name(const char *name);
extern struct bgp *bgp_lookup_by_name_filter(const char *name, bool filter_auto);
extern struct bgp *bgp_lookup_vrf_instance(const char *name, bool filter_auto);
extern struct bgp *bgp_lookup_by_vrf_id(vrf_id_t vrf_id);
/*
 * The instance of bm->bgp with that generation, NULL: it ended. Costs the same
 * however many instances there are.
 */
extern struct bgp *bgp_lookup_by_generation(uint64_t generation);
/* The writers of bm->bgp: an instance that runs, it has its generation, and one that ended */
extern void bgp_master_add(struct bgp *bgp);
extern void bgp_master_del(struct bgp *bgp);
extern struct bgp *bgp_get_evpn(void);
extern void bgp_set_evpn(struct bgp *bgp);
extern struct peer *peer_lookup(struct bgp *bgp, union sockunion *su);
extern struct peer *peer_lookup_by_conf_if(struct bgp *bgp, const char *ifname);
extern struct peer *peer_lookup_by_hostname(struct bgp *bgp, const char *hostname);
extern void bgp_peer_conf_if_to_su_update(struct peer_connection *connection);
/*
 * The configured neighbor that the address su names in bgp: an address
 * neighbor (or a dynamic one), never a neighbor on an interface whose
 * derived address su is. For the configuration: a command or the model that
 * names a neighbor by its address. peer_lookup() is for a connection: it
 * finds whichever configured peer holds the address.
 */
extern struct peer *peer_lookup_address(struct bgp *bgp, union sockunion *su);
/*
 * The address connection now has (a neighbor on an interface: the one it
 * derived) is another configured peer's of the instance: an address
 * neighbor that has it, or a neighbor on another interface that derived it
 * first. Its TCP MD5 key at that address is the holder's (bgp_md5_set()).
 */
extern bool peer_address_held(struct peer_connection *connection);
/*
 * The address a neighbor on ifp derives into su: the other end of an IPv4
 * /30 or /31 (not where v6only), else the IPv6 link-local address its
 * router advertisement gave. false where it derives none, su untouched.
 */
extern bool bgp_interface_neighbor_address(struct interface *ifp, bool v6only, union sockunion *su);
/*
 * The connection hash of an instance (bgp->connectionhash) finds a peer by
 * the address it holds: an address neighbor by its own, a neighbor on an
 * interface by the address it derived, the peer of an incoming connection
 * by its source, a peer without an address not at all. One configured peer
 * per address: a neighbor on an interface yields an address that an address
 * neighbor of the instance holds (PEER_STATUS_ADDR_HELD). A connection adds
 * and removes only its own entry, so that the removal of one peer never
 * takes the entry of another peer with the same address.
 */
extern void bgp_connection_hash_add(struct peer_connection *connection);
extern void bgp_connection_hash_del(struct peer_connection *connection);
/*
 * The instances of the default VRF, the base instance and the views, share
 * its addresses: one listening socket, one TCP MD5 key per address on it.
 * So an address there belongs to one neighbor of one of them, as within
 * one instance (peer_address_held()): a second address neighbor of it in
 * another instance is refused (BGP_ERR_PEER_ADDRESS_OTHER_INSTANCE), a
 * neighbor on an interface yields it to an address neighbor of any of
 * them, and a connection of the default VRF is taken by whichever of them
 * holds its address. An instance of a VRF has its addresses to itself.
 */
/* Whether bgp is an instance of the default VRF: the base instance or a view. */
extern bool bgp_in_default_vrf(const struct bgp *bgp);
/*
 * peer_lookup() over the instances that share the addresses of bgp: bgp
 * first, then, for an instance of the default VRF, the others of it. bgp
 * NULL: the default VRF without a base instance (an incoming connection).
 */
extern struct peer *peer_lookup_shared(struct bgp *bgp, union sockunion *su);
/*
 * peer_lookup_dynamic_neighbor() over the same instances: the first one
 * with a listen range that takes su makes the dynamic neighbor.
 */
extern struct peer *peer_lookup_dynamic_shared(struct bgp *bgp, union sockunion *su);
extern struct peer_group *peer_group_lookup(struct bgp *bgp, const char *name);
extern struct peer *peer_lookup_dynamic_neighbor(struct bgp *bgp,
						 union sockunion *su);

/*
 * Peers are incredibly easy to memory leak
 * due to the various ways that they are actually used
 * Provide some functionality to debug locks and unlocks
 */
extern struct peer *peer_lock_with_caller(const char *name, struct peer *peer);
extern struct peer *peer_unlock_with_caller(const char *name, struct peer *peer);
#define peer_unlock(A) peer_unlock_with_caller(__FUNCTION__, (A))
#define peer_lock(B) peer_lock_with_caller(__FUNCTION__, (B))

extern enum bgp_peer_sort peer_sort(struct peer *peer);
extern enum bgp_peer_sort peer_sort_lookup(struct peer *peer);

extern enum bgp_peer_active peer_active(struct peer_connection *connection);
extern bool peer_active_nego(struct peer *peer);

/*
 * "AFI/SAFI disable" (RFC 4760 section 7, RFC 7606 section 2): the routes
 * the peer sent in an address family were deleted and the ones it sends
 * later are ignored, until the session ends. The session, the other
 * address families and what bgpd sends in this one go on.
 *
 * peer_af_rx_disable() enters the state and deletes the routes,
 * peer_af_rx_disable_end_all() leaves it when the session stops. Everything
 * that takes routes from a peer asks peer_af_rx_disabled(): the NLRIs of a
 * received UPDATE (bgp_update_receive_one()), the replay of the
 * Adj-RIB-In (bgp_soft_reconfig_in()) and the request for the routes again
 * (bgp_route_refresh_send()).
 */
struct peer_af_rx_disabled {
	/* Monotonic time the state was entered */
	time_t since;
	/* What the peer sent, for the operator */
	char reason[192];
};

extern bool peer_af_rx_disabled(const struct peer *peer, afi_t afi, safi_t safi);
extern void peer_af_rx_disable(struct peer *peer, afi_t afi, safi_t safi, const char *reason);
extern void peer_af_rx_disable_end_all(struct peer *peer);
extern bool peer_afc_received(struct peer *peer);
extern bool peer_afc_advertised(struct peer *peer);
extern void bgp_recalculate_all_bestpaths(struct bgp *bgp);
extern struct peer *peer_create(union sockunion *su, const char *conf_if, struct bgp *bgp,
				as_t remote_as, enum peer_asn_type as_type,
				struct peer_group *group, bool config_node, const char *as_str,
				enum connection_direction dir);
extern struct peer *peer_create_accept(struct bgp *bgp, union sockunion *su);
/*
 * The defaults of the instance a new peer takes, in the classic creators
 * only (bgpd.c says which and how). A no-op for a configured neighbor in
 * model mode.
 */
extern void peer_defaults_apply(struct peer *peer);
extern void peer_xfer_config(struct peer *dst, struct peer *src);
extern char *peer_uptime(time_t uptime2, char *buf, size_t len, bool use_json,
			 json_object *json);

extern void bgp_master_init(struct event_loop *master, const int buffer_size,
			    struct list *addresses);

extern void bgp_init(void);
extern void bgp_pthreads_run(void);
extern void bgp_pthreads_finish(void);
extern void bgp_route_map_init(void);
/*
 * Whether arg is a rule of `set as-path replace` (the text of the leaf
 * replace-as-path); false with the reason in errmsg. The compiler of the
 * rule refuses the same texts.
 */
extern bool bgp_route_set_aspath_replace_check(const char *arg, char *errmsg, size_t errmsg_len);
extern void bgp_session_reset(struct peer *peer);

extern int bgp_option_set(int flag);
extern int bgp_option_unset(int flag);
extern int bgp_option_check(int flag);

/* set the bgp no-rib option during runtime and remove installed routes */
extern void bgp_option_norib_set_runtime(void);

/* unset the bgp no-rib option during runtime and reset all peers */
extern void bgp_option_norib_unset_runtime(void);

extern int bgp_get(struct bgp **bgp, as_t *as, const char *name,
		   enum bgp_instance_type kind, const char *as_pretty,
		   enum asnotation_mode asnotation);
extern void bgp_instance_up(struct bgp *bgp);
extern void bgp_instance_down(struct bgp *bgp);
extern int bgp_delete(struct bgp *bgp);

extern int bgp_handle_socket(struct bgp *bgp, struct vrf *vrf,
			     vrf_id_t old_vrf_id, bool create);
/*
 * The address p appeared in the VRF vrf_id: where it is a -l address of a
 * listener that is wanted (the one of the default VRF while an instance
 * needs it, the one of a VRF instance that listens) and has no socket on
 * it, the socket is made.
 */
extern void bgp_listen_address_add(vrf_id_t vrf_id, const struct prefix *p);

extern void bgp_router_id_zebra_bump(vrf_id_t vrf_id, const struct prefix *prefix);
extern void bgp_router_id_zebra_pending_apply(struct bgp *bgp);
extern void bgp_router_id_static_set(struct bgp *bgp, struct in_addr router_id);

extern void bgp_suppress_fib_pending_set(struct bgp *bgp, bool set,
					  uint16_t adv_delay);
extern uint16_t bgp_suppress_fib_get_adv_delay(struct bgp *bgp);
extern void bgp_cluster_id_set(struct bgp *bgp, struct in_addr *cluster_id);
extern void bgp_cluster_id_unset(struct bgp *bgp);

extern void bgp_confederation_id_set(struct bgp *bgp, as_t as,
				     const char *as_str);
extern void bgp_confederation_id_unset(struct bgp *bgp);
extern bool bgp_confederation_peers_check(struct bgp *bgp, as_t as);
extern as_t bgp_local_as_for_peer(struct peer *peer);
/* The AS a neighbor is presented, and what an OPEN teaches of it (bgpd.c). */
extern as_t peer_local_as_derive(struct bgp *bgp, as_t as, enum peer_asn_type as_type);
extern void peer_local_as_update(struct peer *peer);
/*
 * peer's neighbor opened with as, on the connection peer has. False when the
 * socket does not take the hop limit that follows: the session can not go on.
 */
extern bool peer_remote_as_learn(struct peer *peer, as_t as);
/*
 * peer has taken the connection of from_peer, the peer of an incoming
 * connection, and with it what that session taught. It asks for its next hop
 * after it (bgp_peer_nht_sync()). False as for peer_remote_as_learn().
 */
extern bool peer_session_take(struct peer *peer, const struct peer *from_peer);
/*
 * The neighbor refused the AS of peer's OPEN ("Bad Peer AS"): with dual-as the
 * next one carries the other AS, the configured local AS or the instance's.
 * The connection ends with it, so its socket stays as it is and the next start
 * asks for the next hop. Asked here, an answer would start the next attempt
 * without the start timer, again and again for a neighbor that refuses both.
 */
extern void peer_local_as_refused(struct peer *peer);
/*
 * Whether as, the AS a neighbor opened with, is outside what peer sends it:
 * peer, given without a number (internal, external, auto), is sent the AS
 * peer_local_as_derive() gives such a peer, and a neighbor of as given by
 * its number would be sent another (the confederation identifier: as is
 * outside the confederation). Never for a peer given by its number.
 */
extern bool peer_remote_as_outside(struct peer *peer, as_t as);

extern void bgp_confederation_peers_add(struct bgp *bgp, as_t as,
					const char *as_str);
extern void bgp_confederation_peers_text_set(struct bgp *bgp, as_t as, const char *as_str);
extern void bgp_confederation_peers_remove(struct bgp *bgp, as_t as);

/* out: the output of bgp_cfg.h that gets the text of this function, NULL for none. */
struct bgp_cfg_out;
extern void bgp_timers_set(struct bgp_cfg_out *out, struct bgp *bgp, uint32_t keepalive,
			   uint32_t holdtime, uint32_t connect_retry, uint32_t delayopen);
extern void bgp_timers_unset(struct bgp *bgp);

extern void bgp_default_local_preference_set(struct bgp *bgp,
					     uint32_t local_pref);
extern void bgp_default_local_preference_unset(struct bgp *bgp);

extern void bgp_default_subgroup_pkt_queue_max_set(struct bgp *bgp, uint32_t queue_size);

extern bool bgp_update_delay_active(struct bgp *bgp);
extern bool bgp_update_delay_configured(struct bgp *bgp);
extern bool bgp_advertisement_delay_active(struct bgp *bgp);
extern bool bgp_advertisement_delay_applicable(struct bgp *bgp);
extern bool bgp_advertisement_delay_configured(struct bgp *bgp);
extern bool bgp_afi_safi_peer_exists(struct bgp *bgp, afi_t afi, safi_t safi);
extern void peer_as_change(struct peer *peer, as_t as,
			   enum peer_asn_type as_type, const char *as_str);
/*
 * Whether remote-as as, as_type accepts the neighbor's AS remote, as the
 * check of its OPEN asks (bgp_open_receive()). external and auto do not
 * accept an AS outside the confederation (peer_remote_as_outside()).
 */
extern bool peer_remote_as_accepts(const struct peer *peer, as_t as, enum peer_asn_type as_type,
				   as_t remote);
/*
 * Whether the live session of peer is still accepted under the remote-as
 * as, as_type: it is Established, the new remote-as accepts the AS of its
 * OPEN, and the AS we sent in our OPEN and the kind of the session
 * (peer_sort()) stay. Where it is, peer_as_keep() stores the new mode
 * without a session action, else the session ends.
 */
extern bool peer_remote_as_keeps_session(struct peer *peer, as_t as, enum peer_asn_type as_type);
/* peer_as_change() for a session peer_remote_as_keeps_session() keeps: no session action. */
extern void peer_as_keep(struct peer *peer, as_t as, enum peer_asn_type as_type,
			 const char *as_str);
extern int peer_remote_as(struct bgp *bgp, union sockunion *su,
			  const char *conf_if, as_t *as,
			  enum peer_asn_type as_type, const char *as_str);
extern int peer_group_remote_as(struct bgp *bgp, const char *peer_str, as_t *as,
				enum peer_asn_type as_type, const char *as_str);
extern int peer_delete(struct peer *peer);
extern void peer_notify_unconfig(struct peer_connection *connection);
extern bool peer_notify_config_change(struct peer_connection *connection);
extern int peer_group_delete(struct peer_group *group);

extern void bgp_zebra_suppress_fib_pending_config_retry(void);
extern void bgp_zebra_route_notify_sync(void);

extern int peer_activate(struct peer *peer, afi_t afi, safi_t safi);
extern int peer_deactivate(struct peer *peer, afi_t afi, safi_t safi);
extern void peer_orf_plist_name(const struct peer *peer, afi_t afi, safi_t safi, char *buf,
				size_t size);

extern int peer_group_bind(struct bgp *bgp, union sockunion *su, struct peer *peer,
			   struct peer_group *group, as_t *as);

extern int peer_flag_set(struct peer *peer, uint64_t flag);
extern int peer_flag_unset(struct peer *peer, uint64_t flag);
extern void peer_flag_inherit(struct peer *peer, uint64_t flag);

extern int peer_af_flag_set(struct peer *peer, afi_t afi, safi_t safi,
			    uint64_t flag);
extern int peer_af_flag_unset(struct peer *peer, afi_t afi, safi_t safi,
			      uint64_t flag);
extern bool peer_af_flag_check(struct peer *peer, afi_t afi, safi_t safi,
			       uint64_t flag);
extern void peer_af_flag_inherit(struct peer *peer, afi_t afi, safi_t safi,
				 uint64_t flag);
/*
 * Whether the configuration of peer itself has flag: the flag as the peer
 * holds it, the inversion taken into account, for a peer outside a group,
 * and whether it overrides its group for a member. The writer of the
 * configuration prints such a flag.
 */
extern bool peergroup_flag_check(struct peer *peer, uint64_t flag);
extern bool peergroup_af_flag_check(struct peer *peer, afi_t afi, safi_t safi, uint64_t flag);

/*
 * The flags whose default the instance gives (peer_defaults_apply()):
 * PEER_FLAG_DYNAMIC_CAPABILITY (bgp default dynamic-capability),
 * PEER_FLAG_CAPABILITY_LINK_LOCAL (bgp default link-local-capability),
 * PEER_FLAG_CAPABILITY_SOFT_VERSION_OLD and _NEW (bgp default
 * software-version-capability [latest-encoding]) and
 * PEER_FLAG_ENFORCE_FIRST_AS (bgp enforce-first-as).
 *
 * Held: peer->flags. A neighbor in no group and a group hold their own
 * setting, else the instance's default at the time they were made (a later
 * change of the default touches no peer). A member, static or dynamic,
 * holds its own setting (flags_override), else what its group holds. The
 * session reads what is held: the OPEN writer (bgp_open.c) and
 * bgp_capability_send() for the capabilities, the UPDATE parser
 * (bgp_attr.c) for enforce-first-as. peergroup_flag_check() answers
 * whether a peer has a line of its own, not what it holds: no reader of
 * the session asks it for these flags.
 *
 * Printed (peer_default_flag_line()): a neighbor in no group and a group
 * the value they hold where it differs from the instance's default as it
 * is now, which a read-back makes them with. A member its own setting as
 * its value. A dynamic member nothing (it is not written). The running
 * configuration read back gives every peer the value it held.
 *
 * Capabilities. I the instance's default, G the group (unset: as made
 * under I), M the member's own setting. Sent = held:
 *
 *   I    G      M      held  printed for G        printed for M
 *   off  unset  unset  off   -                    -
 *   off  unset  on     on    -                    neighbor M cmd
 *   off  on     unset  on    neighbor G cmd       -
 *   off  on     on     on    neighbor G cmd       neighbor M cmd
 *   off  off    unset  off   -                    -
 *   off  off    on     on    -                    neighbor M cmd
 *   on   unset  unset  on    -                    -
 *   on   unset  on     on    -                    neighbor M cmd
 *   on   on     unset  on    -                    -
 *   on   on     on     on    -                    neighbor M cmd
 *   on   off    unset  off   no neighbor G cmd    -
 *   on   off    on     on    no neighbor G cmd    neighbor M cmd
 *
 * M off cannot be made: "no neighbor M cmd" on a member is "as its group"
 * (peer_flag_modify(), tests/bgpd/test_peer_attr.c), the row of M unset.
 * A dynamic member has the rows of M unset. A neighbor in no group holds
 * its setting X, else I, and is printed X where X differs from I.
 *
 * enforce-first-as: the same, except for a member made under the default
 * on, which holds the flag inverted (flags_invert, also its group): there
 * "no neighbor M enforce-first-as" is its own off and the positive line is
 * "as its group", so M on cannot be made and M off can:
 *
 *   on   unset  off    off   -                    no neighbor M enforce-first-as
 *   on   on     off    off   -                    no neighbor M enforce-first-as
 *   on   off    off    off   no neighbor G ...    no neighbor M enforce-first-as
 *
 * A member takes its group's inversion when it joins without a setting of
 * its own (peer_group2peer_config_copy()), so it holds what its group
 * holds also when the default changed between the two. Out of reach of the
 * two forms of the command: a member's own setting made under the other
 * default (bgp enforce-first-as changed after it was made). The writer
 * prints it as its value, the read-back under the default now reads the
 * line as "as its group".
 */
enum peer_default_line {
	PEER_DEFAULT_LINE_NONE,
	PEER_DEFAULT_LINE_SET, /* neighbor X <command> */
	PEER_DEFAULT_LINE_NO,  /* no neighbor X <command> */
};

extern enum peer_default_line peer_default_flag_line(struct peer *peer, uint64_t flag,
						     bool instance_default);
extern void peer_change_action(struct peer *peer, afi_t afi, safi_t safi,
			       enum peer_change_type type);

extern int peer_ebgp_multihop_set(struct peer *peer, int ttl);
extern int peer_ebgp_multihop_unset(struct peer *peer);
extern void peer_cfg_ttl_set(struct peer *peer, int cfg_ttl);
extern int is_ebgp_multihop_configured(struct peer *peer);

extern int peer_role_set(struct peer *peer, uint8_t role, bool strict_mode);
extern int peer_role_unset(struct peer *peer);

extern void peer_description_set(struct peer *peer, const char *desc);
extern void peer_description_unset(struct peer *peer);

extern int peer_update_source_if_set(struct peer *peer, const char *ifname);
extern void peer_update_source_addr_set(struct peer *peer,
					const union sockunion *su);
extern void peer_update_source_unset(struct peer *peer);

extern int peer_default_originate_set(struct peer *peer, afi_t afi, safi_t safi,
				      const char *rmap,
				      struct route_map *route_map);
extern int peer_default_originate_unset(struct peer *peer, afi_t afi, safi_t safi);
extern void bgp_tcp_keepalive_set(struct bgp *bgp, uint16_t idle,
				  uint16_t interval, uint16_t probes);
extern void bgp_tcp_keepalive_unset(struct bgp *bgp);

extern void peer_port_set(struct peer *peer, uint16_t port);
extern void peer_port_unset(struct peer *peer);

extern int peer_weight_set(struct peer *peer, afi_t afi, safi_t safi, uint16_t weight);
extern int peer_weight_unset(struct peer *peer, afi_t afi, safi_t safi);
extern int peer_soo_set(struct peer *peer, afi_t afi, safi_t safi, struct ecommunity *soo);
extern int peer_soo_unset(struct peer *peer, afi_t afi, safi_t safi);

extern int peer_timers_set(struct peer *peer, uint32_t keepalive, uint32_t holdtime);

extern int peer_timers_connect_set(struct peer *peer, uint32_t connect);

extern int peer_advertise_interval_set(struct peer *peer, uint32_t routeadv);
extern int peer_advertise_interval_unset(struct peer *peer);

extern int peer_timers_delayopen_set(struct peer *peer, uint32_t delayopen);
extern int peer_timers_delayopen_unset(struct peer *peer);

extern void peer_interface_set(struct peer *peer, const char *str);
extern void peer_interface_unset(struct peer *peer);

extern int peer_distribute_set(struct peer *peer, afi_t afi, safi_t safi, int direct,
			       const char *name);
extern int peer_distribute_unset(struct peer *peer, afi_t afi, safi_t safi, int direct);

extern int peer_allowas_in_set(struct peer *peer, afi_t afi, safi_t safi, int allow_num,
			       bool origin, const char *rmap_name);
extern int peer_allowas_in_unset(struct peer *peer, afi_t afi, safi_t safi);

extern int peer_local_as_set(struct peer *peer, as_t as, bool no_prepend,
			     bool replace_as, bool dual_as, const char *as_str);
extern int peer_local_as_unset(struct peer *peer);

extern int peer_prefix_list_set(struct peer *peer, afi_t afi, safi_t safi, int direct,
				const char *name);
extern int peer_prefix_list_unset(struct peer *peer, afi_t afi, safi_t safi, int direct);

extern int peer_aslist_set(struct peer *peer, afi_t afi, safi_t safi, int direct, const char *name);
extern int peer_aslist_unset(struct peer *peer, afi_t afi, safi_t safi, int direct);

extern int peer_route_map_set(struct peer *peer, afi_t afi, safi_t safi, int direct,
			      const char *name, struct route_map *route_map);
extern int peer_route_map_unset(struct peer *peer, afi_t afi, safi_t safi, int direct);

extern int peer_unsuppress_map_set(struct peer *peer, afi_t afi, safi_t safi,
				   const char *name,
				   struct route_map *route_map);

extern int peer_advertise_map_set(struct peer *peer, afi_t afi, safi_t safi,
				  const char *advertise_name,
				  struct route_map *advertise_map,
				  const char *condition_name,
				  struct route_map *condition_map,
				  bool condition);

extern int peer_password_set(struct peer *peer, const char *password);
extern int peer_password_unset(struct peer *peer);

extern int peer_unsuppress_map_unset(struct peer *peer, afi_t afi, safi_t safi);

extern int peer_advertise_map_unset(struct peer *peer, afi_t afi, safi_t safi,
				    const char *advertise_name,
				    struct route_map *advertise_map,
				    const char *condition_name,
				    struct route_map *condition_map,
				    bool condition);

extern int peer_maximum_prefix_set(struct peer *peer, afi_t afi, safi_t safi, uint32_t max,
				   uint8_t threshold, int warning, uint16_t restart, bool force);
extern int peer_maximum_prefix_unset(struct peer *peer, afi_t afi, safi_t safi);

extern void peer_maximum_prefix_out_refresh_routes(struct peer *peer, afi_t afi,
						   safi_t safi);
extern int peer_maximum_prefix_out_set(struct peer *peer, afi_t afi,
				       safi_t safi, uint32_t max);
extern int peer_maximum_prefix_out_unset(struct peer *peer, afi_t afi,
					 safi_t safi);

/*
 * clear bgp of peer: the RTT latch and a prefix overflow end, each starting
 * the session only where nothing else suppresses its start. Without either,
 * the session of a peer that is not shut down (itself or its instance) is
 * reset: a Cease where a NOTIFICATION can be sent, else a stop.
 */
extern int peer_clear(struct peer *peer, struct listnode **nnode);
extern int peer_clear_soft(struct peer *peer, afi_t afi, safi_t safi, enum bgp_clear_type stype);

/*
 * The RTT trip (neighbor X shutdown rtt) of peer: the latch
 * PEER_STATUS_RTT_SHUTDOWN is set, the session ends with a Cease
 * (administrative shutdown) that carries reason, or is reset where no
 * NOTIFICATION can be sent. The configuration of the peer (its shutdown
 * flag and shutdown message) is not touched.
 */
extern void peer_rtt_shutdown_trip(struct peer *peer, const char *reason);
/*
 * The release of the latch, by an act of the operator on peer: clear bgp
 * (peer_clear()), the end of an administrative shutdown, a change of
 * neighbor X shutdown rtt (bgp_neighbor_shutdown_rtt_set() and _unset()),
 * of a group for its members that do not override it. Where the latch
 * was set and nothing else suppresses the start, the session starts.
 * Answers whether the latch was set.
 */
extern bool peer_rtt_shutdown_release(struct peer *peer);

extern int peer_ttl_security_hops_set(struct peer *peer, int gtsm_hops);
extern int peer_ttl_security_hops_unset(struct peer *peer);

extern void peer_tx_shutdown_message_set(struct peer *peer, const char *msg);
extern void peer_tx_shutdown_message_unset(struct peer *peer);

extern const char *bgp_get_local_role_name(const struct peer *peer);
extern const char *bgp_get_remote_role_name(const struct peer *peer);
extern enum asnotation_mode bgp_get_asnotation(struct bgp *bgp);

extern void bgp_route_map_terminate(void);

extern bool bgp_route_map_has_extcommunity_rt(const struct route_map *map);

extern int peer_cmp(struct peer *p1, struct peer *p2);

extern int bgp_map_afi_safi_iana2int(iana_afi_t pkt_afi, iana_safi_t pkt_safi,
				     afi_t *afi, safi_t *safi);
extern int bgp_map_afi_safi_int2iana(afi_t afi, safi_t safi,
				     iana_afi_t *pkt_afi,
				     iana_safi_t *pkt_safi);

extern struct peer_af *peer_af_create(struct peer *peer, afi_t afi, safi_t safi);
extern struct peer_af *peer_af_find(struct peer *peer, afi_t afi, safi_t safi);
extern int peer_af_delete(struct peer *peer, afi_t afi, safi_t safi);

extern void bgp_shutdown_enable(struct bgp *bgp, const char *msg, bool send_notify);
extern void bgp_shutdown_disable(struct bgp *bgp);

extern void bgp_close(void);
extern void bgp_free(struct bgp *bgp);
extern void bgp_gr_start_peers(void);

/* BGP GR */
int bgp_global_gr_init(struct bgp *bgp);
int bgp_peer_gr_init(struct peer *peer);

/* APIs for the per-bgp peer connection error list */
int bgp_enqueue_conn_err(struct bgp *bgp, struct peer_connection *connection,
			 int errcode);
struct peer_connection *bgp_dequeue_conn_err(struct bgp *bgp, bool *more_p);
void bgp_conn_err_reschedule(struct bgp *bgp);
static inline bool bgp_gr_supported_for_afi_safi(afi_t afi, safi_t safi);

static inline struct bgp *bgp_lock(struct bgp *bgp)
{
	bgp->lock++;
	return bgp;
}

static inline void bgp_unlock(struct bgp *bgp)
{
	assert(bgp->lock > 0);
	if (--bgp->lock == 0)
		bgp_free(bgp);
}

static inline int afindex(afi_t afi, safi_t safi)
{
	switch (afi) {
	case AFI_IP:
		switch (safi) {
		case SAFI_UNICAST:
			return BGP_AF_IPV4_UNICAST;
		case SAFI_MULTICAST:
			return BGP_AF_IPV4_MULTICAST;
		case SAFI_LABELED_UNICAST:
			return BGP_AF_IPV4_LBL_UNICAST;
		case SAFI_MPLS_VPN:
			return BGP_AF_IPV4_VPN;
		case SAFI_ENCAP:
			return BGP_AF_IPV4_ENCAP;
		case SAFI_FLOWSPEC:
			return BGP_AF_IPV4_FLOWSPEC;
		case SAFI_BGP_LS:
			return BGP_AF_BGP_LS;
		case SAFI_UNREACH:
			return BGP_AF_IPV4_UNREACH;
		case SAFI_EVPN:
		case SAFI_UNSPEC:
		case SAFI_MAX:
			return BGP_AF_MAX;
		}
		break;
	case AFI_IP6:
		switch (safi) {
		case SAFI_UNICAST:
			return BGP_AF_IPV6_UNICAST;
		case SAFI_MULTICAST:
			return BGP_AF_IPV6_MULTICAST;
		case SAFI_LABELED_UNICAST:
			return BGP_AF_IPV6_LBL_UNICAST;
		case SAFI_MPLS_VPN:
			return BGP_AF_IPV6_VPN;
		case SAFI_ENCAP:
			return BGP_AF_IPV6_ENCAP;
		case SAFI_FLOWSPEC:
			return BGP_AF_IPV6_FLOWSPEC;
		case SAFI_BGP_LS:
			return BGP_AF_BGP_LS;
		case SAFI_UNREACH:
			return BGP_AF_IPV6_UNREACH;
		case SAFI_EVPN:
		case SAFI_UNSPEC:
		case SAFI_MAX:
			return BGP_AF_MAX;
		}
		break;
	case AFI_L2VPN:
		switch (safi) {
		case SAFI_EVPN:
			return BGP_AF_L2VPN_EVPN;
		case SAFI_BGP_LS:
		case SAFI_UNICAST:
		case SAFI_MULTICAST:
		case SAFI_LABELED_UNICAST:
		case SAFI_MPLS_VPN:
		case SAFI_ENCAP:
		case SAFI_FLOWSPEC:
		case SAFI_UNREACH:
		case SAFI_UNSPEC:
		case SAFI_MAX:
			return BGP_AF_MAX;
		}
		break;
	case AFI_BGP_LS:
		switch (safi) {
		case SAFI_BGP_LS:
			return BGP_AF_BGP_LS;
		case SAFI_UNICAST:
		case SAFI_MULTICAST:
		case SAFI_LABELED_UNICAST:
		case SAFI_MPLS_VPN:
		case SAFI_ENCAP:
		case SAFI_EVPN:
		case SAFI_FLOWSPEC:
		case SAFI_UNREACH:
		case SAFI_UNSPEC:
		case SAFI_MAX:
			return BGP_AF_MAX;
		}
		break;
	case AFI_UNSPEC:
	case AFI_MAX:
		return BGP_AF_MAX;
	}

	assert(!"Reached end of function we should never hit");
	return BGP_AF_MAX;
}

/* If the peer is not a peer-group but is bound to a peer-group return 1 */
static inline int peer_group_active(struct peer *peer)
{
	if (!CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP) && peer->group)
		return 1;
	return 0;
}

/*
 * The configured timers of a peer: its own (neighbor X timers, also the
 * copy of its group's) while PEER_FLAG_TIMER is set, else the instance's
 * (timers bgp), read when they are used and never copied into the peer.
 * The keepalive is held as set (peer_timers_set() and bgp_timers_set()
 * keep it at a third of the hold time at most). The values a session
 * runs with are v_holdtime and v_keepalive, agreed at the OPEN.
 */
static inline uint32_t peer_cfg_holdtime(const struct peer *peer)
{
	if (CHECK_FLAG(peer->flags, PEER_FLAG_TIMER))
		return atomic_load_explicit(&peer->holdtime, memory_order_relaxed);
	return peer->bgp->default_holdtime;
}

static inline uint32_t peer_cfg_keepalive(const struct peer *peer)
{
	if (CHECK_FLAG(peer->flags, PEER_FLAG_TIMER))
		return atomic_load_explicit(&peer->keepalive, memory_order_relaxed);
	return peer->bgp->default_keepalive;
}

/*
 * The configured connect retry time of a peer: its own (neighbor X timers
 * connect, also the copy of its group's) while PEER_FLAG_TIMER_CONNECT is
 * set, else the instance's. The time in use, v_connect, starts from it
 * and grows between failed attempts (bgp_fsm.c).
 */
static inline uint32_t peer_cfg_connect_retry(const struct peer *peer)
{
	if (CHECK_FLAG(peer->flags, PEER_FLAG_TIMER_CONNECT))
		return atomic_load_explicit(&peer->connect, memory_order_relaxed);
	return peer->bgp->default_connect_retry;
}

/*
 * Labeled unicast (RFC 8277) is a wire family of its own whose received
 * routes bgpd selects in the unicast RIB. Every consumer of a family asks
 * this one mapping, in both modes, instead of deciding alone:
 *
 * - bgp_rib_safi(): the RIB of what a wire family receives, with its
 *   Adj-RIB-In, its prefix count and its addpath IDs, and so what a
 *   soft-in, a clear or a stale walk of the family's routes goes through.
 * - bgp_peer_rx_safi(): the wire family a neighbor's paths in a RIB came
 *   in, for the neighbor's settings and state of that family.
 * - bgp_cfg_safi(): the slot a setting of a wire family is held in.
 * - bgp_lu_out_owner() (bgp_updgrp_adv.c): the RIB whose selection a
 *   labeled-unicast receiver gets for a prefix, so that a prefix has one
 *   outbound record per receiver.
 */
static inline safi_t bgp_rib_safi(safi_t safi)
{
	return safi == SAFI_LABELED_UNICAST ? SAFI_UNICAST : safi;
}

/*
 * A neighbor has unicast or labeled unicast of an AFI, never both
 * (peer_activate()): its paths in the unicast RIB came in the one it has.
 */
static inline safi_t bgp_peer_rx_safi(const struct peer *peer, afi_t afi, safi_t rib_safi)
{
	if (rib_safi == SAFI_UNICAST && peer->afc[afi][SAFI_LABELED_UNICAST])
		return SAFI_LABELED_UNICAST;
	return rib_safi;
}

/*
 * The session of the neighbor is gone and an open graceful restart keeps its
 * paths in a RIB. Not to be asked later about one path: the session is back
 * before its paths are (BGP_PATH_RESTART_KEPT).
 */
static inline bool bgp_peer_restart_keeps(const struct peer *peer, afi_t afi, safi_t rib_safi)
{
	return CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT) &&
	       peer->nsf[afi][bgp_peer_rx_safi(peer, afi, rib_safi)];
}

/*
 * The slots of the settings of a family. Labeled unicast reads the slot
 * of unicast for the settings that act in the RIB or that one OPEN and
 * one addpath ID space carry; it has its own slot for the rest (filters,
 * weight, keep-pre-policy-routes, prefix limit, the outbound flags).
 */
enum bgp_cfg_slot {
	/* the wire family's own slot */
	BGP_CFG_OWN,
	/* addpath_type and addpath_best_selected: the OPEN, the update group, the IDs */
	BGP_CFG_ADDPATH_TX,
	/* allowas-in, site-of-origin, dampening, the instance's prefer-global next hop */
	BGP_CFG_RX_PATH,
	/* the instance's maximum-paths, the backdoor of a network, the distances */
	BGP_CFG_BEST_PATH,
};

static inline safi_t bgp_cfg_safi(enum bgp_cfg_slot slot, safi_t safi)
{
	return slot == BGP_CFG_OWN ? safi : bgp_rib_safi(safi);
}

/* If peer is negotiated at least one address family return 1. */
static inline int peer_afi_active_nego(const struct peer *peer, afi_t afi)
{
	if (peer->afc_nego[afi][SAFI_UNICAST] || peer->afc_nego[afi][SAFI_MULTICAST] ||
	    peer->afc_nego[afi][SAFI_LABELED_UNICAST] || peer->afc_nego[afi][SAFI_MPLS_VPN] ||
	    peer->afc_nego[afi][SAFI_ENCAP] || peer->afc_nego[afi][SAFI_FLOWSPEC] ||
	    peer->afc_nego[afi][SAFI_UNREACH] || peer->afc_nego[afi][SAFI_EVPN])
		return 1;
	return 0;
}

/* If at least one address family activated for group, return 1. */
static inline int peer_group_af_configured(struct peer_group *group)
{
	struct peer *peer = group->conf;
	afi_t afi;
	safi_t safi;

	/* every family, as peer_active(): a list by hand missed one before */
	FOREACH_AFI_SAFI (afi, safi)
		if (peer->afc[afi][safi])
			return 1;
	return 0;
}

static inline bool peer_established(struct peer_connection *connection)
{
	return connection->status == Established;
}

static inline void peer_set_last_reset(struct peer *peer, uint8_t reset_cause)
{
	/*
	 * Record the cause in last_reset for debugging if the session is
	 * never established.
	 *
	 * Also always record the cause in last_reset for operations like
	 * snmp when a notification is involved.
	 */
	if ((peer->established == 0) || (reset_cause == PEER_DOWN_NOTIFY_SEND) ||
	    (reset_cause == PEER_DOWN_NOTIFY_RECEIVED)) {
		peer->last_reset = reset_cause;
		peer->reset_established = peer->established;
		return;
	}

	/*
	 * If the peer is established, record the cause in last_reset. In case
	 * this function is called more than once while the session remains
	 * established, record the first reset which should be more useful.
	 *
	 * If the peer is non-established, record the cause for debugging in a
	 * separate field in order to avoid overwriting the last_reset value.
	 */
	if (peer_established(peer->connection)) {
		if (peer->reset_established != peer->established) {
			peer->last_reset = reset_cause;
			peer->reset_established = peer->established;
		}
	} else {
		peer->down_last_reset = reset_cause;
		peer->down_resettime = monotime(NULL);
	}
}

static inline bool peer_dynamic_neighbor(struct peer *peer)
{
	return CHECK_FLAG(peer->flags, PEER_FLAG_DYNAMIC_NEIGHBOR);
}

static inline bool peer_dynamic_neighbor_no_nsf(struct peer *peer)
{
	return (peer_dynamic_neighbor(peer) &&
		!CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT));
}

static inline bool peer_is_config_node(const struct peer *peer)
{
	return !!CHECK_FLAG(peer->flags, PEER_FLAG_CONFIG_NODE);
}

/*
 * The peer of the incoming connection of the configured peer (the
 * doppelganger bgp_accept() makes, until peer_xfer_conn() hands its
 * connection over or it is deleted), NULL for none.
 */
static inline struct peer *peer_incoming(const struct peer *peer)
{
	struct peer *other = peer->doppelganger;

	if (!peer_is_config_node(peer) || !other || peer_is_config_node(other) ||
	    other->connection->status == Deleted)
		return NULL;
	return other;
}

static inline int peer_cap_enhe(struct peer *peer, afi_t afi, safi_t safi)
{
	assert(peer);
	return (CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_ENHE_AF_NEGO));
}

/* The link-state family sends its next hop in the family of the session. */
static inline afi_t bgp_ls_nexthop_afi(const struct peer *peer)
{
	return CHECK_FLAG(peer->af_flags[AFI_BGP_LS][SAFI_BGP_LS], PEER_FLAG_BGP_LS_IPV6) ? AFI_IP6
											  : AFI_IP;
}

/*
 * The family of the next hop of a network's EVPN route on peer's session:
 * the session's (struct bgp_nexthop). Every other EVPN route keeps the
 * family of its own next hop. An unnumbered session's IPv4 next hop is
 * its interface's address or the router-id (bgp_nexthop_derive()). The
 * update group's copy of the peer keeps it.
 */
static inline afi_t bgp_evpn_self_nexthop_afi(const struct peer *peer)
{
	return peer->nexthop.afi == AFI_IP6 ? AFI_IP6 : AFI_IP;
}

/*
 * Dynamic Capability is usable only if both sides advertised it,
 * otherwise bgp_capability_send() does nothing.
 */
static inline bool peer_cap_dynamic_nego(const struct peer *peer)
{
	return CHECK_FLAG(peer->cap, PEER_CAP_DYNAMIC_ADV) &&
	       CHECK_FLAG(peer->cap, PEER_CAP_DYNAMIC_RCV);
}

/*
 * Whether we advertise Extended Next Hop Encoding (RFC 8950) for the
 * given AFI/SAFI on this connection.
 */
static inline bool bgp_connection_enhe_af_adv(const struct peer_connection *connection, afi_t afi,
					      safi_t safi)
{
	return CHECK_FLAG(connection->peer->flags, PEER_FLAG_CAPABILITY_ENHE) &&
	       connection->su.sa.sa_family == AF_INET6 && afi == AFI_IP &&
	       (safi == SAFI_UNICAST || safi == SAFI_MPLS_VPN || safi == SAFI_LABELED_UNICAST);
}

/* Lookup VRF for BGP instance based on its type. */
static inline struct vrf *bgp_vrf_lookup_by_instance_type(struct bgp *bgp)
{
	struct vrf *vrf;

	if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
		vrf = vrf_lookup_by_id(VRF_DEFAULT);
	else if (bgp->inst_type == BGP_INSTANCE_TYPE_VRF)
		vrf = vrf_lookup_by_name(bgp->name);
	else
		vrf = NULL;

	return vrf;
}

static inline uint32_t bgp_vrf_interfaces(struct bgp *bgp, bool active)
{
	struct vrf *vrf;
	struct interface *ifp;
	uint32_t count = 0;

	/* if there is one interface in the vrf which is up then it is deemed
	 *  active
	 */
	vrf = bgp_vrf_lookup_by_instance_type(bgp);
	if (vrf == NULL)
		return 0;
	RB_FOREACH (ifp, if_name_head, &vrf->ifaces_by_name) {
		if (strcmp(ifp->name, bgp->name) == 0)
			continue;
		if (!active || if_is_up(ifp))
			count++;
	}
	return count;
}

/* Link BGP instance to VRF. */
extern void bgp_vrf_link(struct bgp *bgp, struct vrf *vrf);

/* Unlink BGP instance from VRF. */
extern void bgp_vrf_unlink(struct bgp *bgp, struct vrf *vrf);

static inline bool bgp_in_graceful_shutdown(struct bgp *bgp)
{
	/* True if either set for this instance or globally */
	return (!!CHECK_FLAG(bgp->flags, BGP_FLAG_GRACEFUL_SHUTDOWN) ||
	        !!CHECK_FLAG(bm->flags, BM_FLAG_GRACEFUL_SHUTDOWN));
}

static inline bool bgp_in_graceful_restart(void)
{
	/* True if BGP has (re)started gracefully (based on flags
	 * noted at startup) and GR is not complete.
	 */
	return (CHECK_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART) &&
		!CHECK_FLAG(bm->flags, BM_FLAG_GR_COMPLETE));
}

static inline bool bgp_is_graceful_restart_complete(void)
{
	/* True if BGP has (re)started gracefully (based on flags
	 * noted at startup) and GR is marked as complete.
	 */
	return (CHECK_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART) &&
		CHECK_FLAG(bm->flags, BM_FLAG_GR_COMPLETE));
}

static inline bool bgp_gr_is_forwarding_preserved(struct bgp *bgp)
{
	/*
	 * F-bit should only be set when a graceful restart is actually
	 * in progress (t_startup running or GR not yet complete).
	 * If there is no restart (e.g. port flap), F-bit must be 0
	 * regardless of preserve-fw-state config or -K flag.
	 * This aligns F-bit logic with R-bit logic per RFC 4724.
	 */
	if (!(bgp->t_startup || bgp_in_graceful_restart()))
		return false;

	return (CHECK_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART) ||
		CHECK_FLAG(bgp->flags, BGP_FLAG_GR_PRESERVE_FWD));
}

static inline bool bgp_gr_is_forwarding_preserved_for_safi(struct bgp *bgp, afi_t afi, safi_t safi)
{
	/* SAFI_UNREACH has no forwarding state (purely control-plane UI-RIB).
	 * Per RFC 4724, F-bit indicates forwarding state preservation.
	 * Since there's no forwarding state, F=0.
	 */
	if (safi == SAFI_UNREACH)
		return false;

	return bgp_gr_is_forwarding_preserved(bgp);
}

static inline bool bgp_gr_supported_for_afi_safi(afi_t afi, safi_t safi)
{
	/*
	 * GR restarter behavior is supported only for IPv4-unicast,
	 * IPv6-unicast, L2vpn EVPN, and IPv4/IPv6 unreachability
	 */
	if ((afi == AFI_IP && safi == SAFI_UNICAST) || (afi == AFI_IP6 && safi == SAFI_UNICAST) ||
	    (afi == AFI_L2VPN && safi == SAFI_EVPN) || (afi == AFI_IP && safi == SAFI_UNREACH) ||
	    (afi == AFI_IP6 && safi == SAFI_UNREACH))
		return true;
	return false;
}

/* Iterate only the AFI/SAFIs for which GR restarter behavior is supported.
 */
#define FOREACH_AFI_SAFI_GR(afi, safi)                                                            \
	FOREACH_AFI_SAFI_NSF (afi, safi)                                                          \
		if (bgp_gr_supported_for_afi_safi(afi, safi))

extern struct peer *peer_new(struct bgp *bgp, union sockunion *su, enum connection_direction dir);

extern struct peer *peer_lookup_in_view(struct vty *vty, struct bgp *bgp,
					const char *ip_str, bool use_json);
extern int bgp_lookup_by_as_name_type(struct bgp **bgp_val, as_t *as, const char *as_pretty,
				      enum asnotation_mode asnotation, const char *name,
				      enum bgp_instance_type inst_type, bool force_config);

/* Hooks */
DECLARE_HOOK(bgp_vrf_status_changed, (struct bgp *bgp, struct interface *ifp),
	     (bgp, ifp));
DECLARE_HOOK(peer_status_changed, (struct peer_connection *connection), (connection));
DECLARE_HOOK(bgp_snmp_init_stats, (struct bgp *bgp), (bgp));
DECLARE_HOOK(bgp_snmp_update_last_changed, (struct bgp *bgp), (bgp));
DECLARE_HOOK(bgp_snmp_update_stats,
	     (struct bgp_dest *rn, struct bgp_path_info *pi, bool added),
	     (rn, pi, added));
DECLARE_HOOK(bgp_rpki_prefix_status,
	     (struct peer * peer, struct attr *attr,
	      const struct prefix *prefix),
	     (peer, attr, prefix));
DECLARE_HOOK(bgp_rpki_connection_status, (const char *vrf_name), (vrf_name));
DECLARE_HOOK(bgp_aspa_path_status, (struct peer *peer, struct attr *attr, int direction),
	     (peer, attr, direction));

#define BGP_ASPA_UPSTREAM   0
#define BGP_ASPA_DOWNSTREAM 1

void peer_nsf_stop(struct peer *peer);

void peer_tcp_mss_set(struct peer *peer, uint32_t tcp_mss);
void peer_tcp_mss_unset(struct peer *peer);

extern void bgp_recalculate_afi_safi_bestpaths(struct bgp *bgp, afi_t afi,
					       safi_t safi);
extern void peer_on_policy_change(struct peer *peer, afi_t afi, safi_t safi,
				  int outbound);

/*
 * The session primitives of a configuration change of one family (each
 * recorded while the session hold is taken and carried out once per
 * family at its release, bgp_session_hold.h; else at once).
 *
 * IN, bgp_peer_in_replay(): the routes received in the family go through
 * the inbound policy again. From the routes the peer's storage keeps
 * (soft-reconfiguration inbound), else by a ROUTE-REFRESH, else by a reset
 * of the session: a peer that can replay nothing sends its routes again
 * only in a new session. refill: the storage itself is filled anew
 * (soft-reconfiguration just turned on), the peer is asked also where
 * routes are stored. Nothing where the session is not Established, did
 * not negotiate the family (bgp_peer_in_negotiated()) or the family's
 * receive is disabled.
 */
enum bgp_in_replay {
	/* nothing to replay, or the session is not Established */
	BGP_IN_REPLAY_NONE = 0,
	/* recorded: the hold is taken */
	BGP_IN_REPLAY_HELD,
	/* from the storage: ends with the walk of the stored routes */
	BGP_IN_REPLAY_STORED,
	/* a ROUTE-REFRESH to a peer of enhanced route refresh: ends with its EoRR */
	BGP_IN_REPLAY_ENHANCED,
	/* a plain ROUTE-REFRESH: no end marker */
	BGP_IN_REPLAY_REFRESH,
	/* neither storage nor refresh: the session reset */
	BGP_IN_REPLAY_RESET,
};

extern enum bgp_in_replay bgp_peer_in_replay(struct peer *peer, afi_t afi, safi_t safi,
					     bool refill);
/* Whether bgp_peer_in_replay() could replay without a reset. */
extern bool bgp_peer_in_replayable(struct peer *peer, afi_t afi, safi_t safi, bool refill);
/*
 * Whether a route the inbound settings of afi and safi decide can come
 * from the peer: the session negotiated the family, or, for unicast,
 * labeled unicast, whose routes bgp_update() takes under the settings of
 * unicast (allowas-in, site-of-origin, route-reflector-client). Without,
 * bgp_peer_in_replay() does nothing and resets nothing.
 */
extern bool bgp_peer_in_negotiated(const struct peer *peer, afi_t afi, safi_t safi);
/*
 * OUT: the family's outbound again: the update group of the peer adjusted
 * to what it holds, then, for an Established session, the table announced
 * (force: also what the peer was sent already).
 */
extern void bgp_peer_out_redo(struct peer *peer, afi_t afi, safi_t safi, bool force);
/*
 * OUT of every family the peer has an update group slot for (peer_af), not
 * forced: what changed reaches every family (the advertisement interval,
 * the extended next hop capability).
 */
extern void bgp_peer_out_redo_all(struct peer *peer);
/*
 * PMAX_CHECK: the limit of the family checked against what the peer sent
 * (bgp_maximum_prefix_overflow(), every time), for an Established session
 * active in the family.
 */
extern void bgp_peer_pmax_check(struct peer *peer, afi_t afi, safi_t safi);
/*
 * A setting that the OPEN carries changed for peer (a family's activation,
 * addpath send type or receive, the paths limit): a connection whose OPEN
 * is out (OpenSent, OpenConfirm) would come up with the old value, so it
 * is reset; an incoming connection is told (it copied the old values at
 * accept). An Established session is the caller's.
 */
extern void peer_open_carried_change(struct peer *peer);
/*
 * Whether a family that comes or goes on peer resets its session now. The
 * families of a session are negotiated by its OPEN and by nothing else
 * (RFC 4760, RFC 5492): a connection whose OPEN went out (OpenSent,
 * OpenConfirm, Established) is reset with the Cease "configuration change"
 * so that the next OPEN carries them, with the dynamic capability too,
 * which changes no family. In Idle, Connect or Active the next OPEN
 * carries them. Asked by the setters (peer_activate(), peer_deactivate())
 * and the model's planner of a commit, so that both decide alike.
 */
extern bool peer_af_change_resets(const struct peer *peer);
/*
 * The family afi, safi is deactivated (peer_af_delete()): its inbound
 * replays end, the one from storage, the enhanced refresh with its stale
 * timer, and the wait of the prefix limit check for them, without a
 * check, before the family's state goes and the session is reset.
 */
extern void peer_af_in_replays_end(struct peer *peer, afi_t afi, safi_t safi);
extern bool bgp_path_attribute_discard(struct peer *peer, char *buf,
				       size_t size);
extern bool bgp_path_attribute_treat_as_withdraw(struct peer *peer, char *buf,
						 size_t size);

extern void srv6_function_free(struct bgp_srv6_function *func);

extern void bgp_session_reset_safe(struct peer *peer, struct listnode **nnode);

/* Add a peer to an open clearing batch. If its previous batch is already
 * walking the RIB, move it to an open batch, creating and scheduling one
 * if necessary. Return false for per-AFI/SAFI clearing when no batch is
 * available; new batches are not created during daemon termination.
 */
bool bgp_clearing_batch_add_peer(struct bgp *bgp, struct peer *peer);
/* Check whether a dest's peer is relevant to a clearing batch */
bool bgp_clearing_batch_check_peer(struct bgp_clearing_info *cinfo,
				   const struct peer *peer);
/* Check whether a clearing batch has no peers left. */
bool bgp_clearing_batch_is_empty(const struct bgp_clearing_info *cinfo);
/* Done with a peer clearing batch; deal with refcounts, free memory */
void bgp_clearing_batch_completed(struct bgp_clearing_info *cinfo);
/* Start a new batch of peers to clear */
void bgp_clearing_batch_begin(struct bgp *bgp);
/* End a new batch of peers to clear */
void bgp_clearing_batch_end_event_start(struct bgp *bgp);

bool bgp_srv6_locator_is_configured(struct bgp *bgp);
struct srv6_locator *bgp_srv6_locator_lookup(struct bgp *bgp_vrf, struct bgp *bgp);

#ifdef _FRR_ATTRIBUTE_PRINTFRR
/* clang-format off */
#pragma FRR printfrr_ext "%pBP" (struct peer *)
/* clang-format on */
#endif

#define PEER_HAS_LINK_LOCAL_CAPABILITY(_peer)                                                     \
	(CHECK_FLAG(_peer->flags, PEER_FLAG_CAPABILITY_LINK_LOCAL) &&                             \
	 CHECK_FLAG(_peer->cap, PEER_CAP_LINK_LOCAL_ADV) &&                                       \
	 CHECK_FLAG(_peer->cap, PEER_CAP_LINK_LOCAL_RCV) &&                                       \
	 IN6_IS_ADDR_LINKLOCAL(&_peer->nexthop.v6_local))

#endif /* _QUAGGA_BGPD_H */
