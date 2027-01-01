// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Routing Information Base header
 * Copyright (C) 1997 Kunihiro Ishiguro
 */

#ifndef _ZEBRA_RIB_H
#define _ZEBRA_RIB_H

#include "zebra.h"
#include "memory.h"
#include "hook.h"
#include "typesafe.h"
#include "linklist.h"
#include "prefix.h"
#include "table.h"
#include "queue.h"
#include "nexthop.h"
#include "nexthop_group.h"
#include "vrf.h"
#include "if.h"
#include "mpls.h"
#include "srcdest_table.h"
#include "zebra/zebra_client_kind.h"
#include "zebra/zebra_nhg.h"

#ifdef __cplusplus
extern "C" {
#endif

DECLARE_MGROUP(ZEBRA);

DECLARE_MTYPE(RE);

PREDECL_LIST(rnh_list);
PREDECL_RBTREE_UNIQ(rnh_rbtree);

/* Nexthop structure. */
struct rnh {
	/*
	 * CONNECTED and RESOLVE_VIA_DEFAULT are the question the client asks
	 * and, with the client's session, the registration's identity under its
	 * prefix: set before it is stored and never changed.
	 */
	uint8_t flags;

#define ZEBRA_NHT_CONNECTED 0x1
#define ZEBRA_NHT_DELETED 0x2
#define ZEBRA_NHT_RESOLVE_VIA_DEFAULT 0x4

	/* VRF identifier. */
	vrf_id_t vrf_id;

	afi_t afi;
	safi_t safi;

	uint64_t seqno;

	/* the lifetime id of the client's last register, echoed in every answer */
	uint64_t id;

	struct route_entry *state;
	struct prefix resolved_route;
	/* the count of state and resolved_route, see struct zapi_nht_answer */
	uint32_t change;
	/* whether that route may lead to a gateway */
	uint8_t source; /* enum zapi_nht_source */
	/* and the bridge domain that it is the subnet of, NULL: none */
	struct zapi_nht_place *place;

	/* Single client that owns this rnh */
	struct zserv *client;
	/* The client's protocol and instance when the rnh was made: its place in the order */
	uint8_t client_proto;
	unsigned short client_instance;

	/* The client's last message about the prefix was this rnh's register */
	bool asked_last;

	/* pseudowires dependent on this nh */
	struct list *zebra_pseudowire_list;

	struct route_node *node;

	/*
	 * if this has been filtered for the client
	 */
	bool filtered;

	struct rnh_list_item rnh_list_item;

	struct rnh_rbtree_item rnh_rbtree_item;
};

#define DISTANCE_INFINITY 255

PREDECL_LIST(re_list);
PREDECL_RBTREE_UNIQ(rib_routed_tables);

struct re_opaque {
	uint16_t length;
	uint8_t data[];
};

struct route_label;

struct route_entry {
	/* Link list. */
	struct re_list_item next;

	/* Nexthop group, shared/refcounted, based on the nexthop(s)
	 * provided by the owner of the route
	 */
	struct nhg_hash_entry *nhe;
	/*
	 * The node whose list the entry is in, NULL: it is in no table. With one it is on
	 * the list of nhe too: rib_link(), rib_unlink() and route_entry_update_nhe().
	 */
	struct route_node *rn;
	struct nhg_entries_item nhe_item;

	struct nhg_hash_entry *nhe_received;

	/*
	 * Nexthop group hash entry IDs.
	 * Since the nhe_id is used as a temporary holder
	 * of the nexthop group id ( say the route was learned
	 * from the kernel and it had a nhg_id, this value will
	 * need to stay for the moment, until we untangle
	 * route reception from handling of nexthop groups a bit more
	 */
	uint32_t nhe_id;
	/*
	 * The installed id is the id of the nexthop group
	 * that is installed in the FIB.  This can be different
	 * a great example is a recursive singleton through
	 * another singleton.  See the test_zebra_recursive_nhg_installed
	 * for more details on how to setup this situation.
	 */
	uint32_t nhe_installed_id;

	/* Type of this route. */
	int type;

	/* VRF identifier. */
	vrf_id_t vrf_id;

	/* Which routing table */
	uint32_t table;

	/* Metric */
	uint32_t metric;

	/* MTU */
	uint32_t mtu;
	uint32_t nexthop_mtu;

	/* Flags of this route.
	 * This flag's definition is in lib/zclient.h ZEBRA_FLAG_* and is
	 * exposed to clients via Zserv
	 */
	uint32_t flags;

	/* RIB internal status */
	uint32_t status;
#define ROUTE_ENTRY_REMOVED          0x1
/* The Route Entry has changed */
#define ROUTE_ENTRY_CHANGED          0x2
/* The Label has changed on the Route entry */
#define ROUTE_ENTRY_LABELS_CHANGED   0x4
/* Route is queued for Installation into the Data Plane */
#define ROUTE_ENTRY_QUEUED   0x8
/* Route is installed into the Data Plane */
#define ROUTE_ENTRY_INSTALLED        0x10
/* Route has Failed installation into the Data Plane in some manner */
#define ROUTE_ENTRY_FAILED           0x20
/*
 * Route entries that are going to the dplane for a Route Replace
 * let's note the fact that this is happening.  This will
 * be useful when zebra is determining if a route can be
 * used for nexthops
 */
#define ROUTE_ENTRY_ROUTE_REPLACING 0x80
/*
 * If the route entry experiences a quick flap
 * of the route entry due to interface flapping
 * we need to note that we should send a nht removal
 * then addition.
 */
#define ROUTE_ENTRY_SEND_NHT_REMOVAL 0x100
/*
 * A connected route that is the kernel's own, for an address that asks for
 * none. The kernel has one for each metric and says when it goes. The
 * connected route of an address has not this mark.
 */
#define ROUTE_ENTRY_KERNEL_CONNECTED 0x200
/*
 * There was no way to one of the nexthops when zebra last decided on them. It
 * decides again when their device or a subnet of that comes.
 */
#define ROUTE_ENTRY_NO_WAY 0x400

	/* Sequence value incremented for each dataplane operation */
	uint64_t dplane_sequence;

	/* Source protocol instance */
	uint16_t instance;

	/* Distance. */
	uint8_t distance;

	/*
	 * The entry of its prefix that the clients which redistribute have been told
	 * of: redist_tell() alone writes it.
	 */
	bool redist_told : 1;
	/*
	 * The entry of its prefix that the kernel took last, by its answers, and has
	 * still, unless zebra asked for its end: rib_kernel_last() alone writes it. A
	 * refused request leaves it, also where the entry itself asked again.
	 */
	bool kernel_last : 1;
	/*
	 * Of an entry that zebra read from the kernel at its start: the kernel has the
	 * route of the earlier zebra still, or this zebra's install of the entry, and
	 * was not asked for its end. rib_left_answered() and rib_left_ends() say when.
	 */
	bool left : 1;
	/* A sweep took such an entry: it goes when rib_unclaimed_does() says so */
	bool unclaimed : 1;

	/* Tag */
	route_tag_t tag;

	/* Uptime. */
	time_t uptime;

	/*
	 * Who gave zebra the entry: the session of the client that sent it
	 * (struct zserv's number), RIB_SESSION_KERNEL or
	 * RIB_SESSION_ZEBRA, see rib_session_is_stale().
	 */
	uint32_t session;
	/* Who put which label on its nexthops, but for those that the route came with. */
	struct route_label *labels;

	/*
	 * When zebra got the entry, of zebra_router_get_next_sequence(). What
	 * a device lost before that took nothing from it.
	 */
	uint64_t given_at;

	struct re_opaque *opaque;
};

#define RIB_SYSTEM_ROUTE(R) RSYSTEM_ROUTE((R)->type)

#define RIB_KERNEL_ROUTE(R) RKERNEL_ROUTE((R)->type)

/* Define route types that are equivalent to "connected". */
#define RIB_CONNECTED_ROUTE(R) ((R)->type == ZEBRA_ROUTE_CONNECT || (R)->type == ZEBRA_ROUTE_LOCAL)

/* The entry goes: what it has of labels is freed. */
extern void zebra_mpls_route_labels_free(struct route_entry *re);

/* meta-queue structure:
 * sub-queue 0: nexthop group objects
 * sub-queue 1: EVPN/VxLAN objects
 * sub-queue 2: Early Route Processing
 * sub-queue 3: Early Label Processing
 * sub-queue 4: connected
 * sub-queue 5: kernel
 * sub-queue 6: static
 * sub-queue 7: OSPF, OSPF6, IS-IS
 * sub-queue 8: iBGP, eBGP
 * sub-queue 9: any other origin (if any) typically those that
 *              don't generate routes
 * sub-queue 10: GR run
 * sub-queue 11: Finished startup
 */
#define MQ_SIZE 12

/* For checking that an object has already queued in some sub-queue */
#define MQ_BIT_MASK ((1 << MQ_SIZE) - 1)

struct meta_queue {
	struct list *subq[MQ_SIZE];
	uint32_t size; /* sum of lengths of all subqueues */
	_Atomic uint32_t max_subq[MQ_SIZE];    /* Max size of individual sub queue */
	_Atomic uint32_t max_metaq;	       /* Max size of the MetaQ */
	_Atomic uint32_t total_subq[MQ_SIZE];  /* Total subq events */
	_Atomic uint32_t total_metaq;	       /* Total MetaQ events */
	_Atomic uint32_t re_subq[MQ_SIZE];     /* current RE count sub queue */
	_Atomic uint32_t max_re_subq[MQ_SIZE]; /* Max RE in sub queue */
};

/* What the kernel has of a prefix beside the entry that zebra has */
struct zebra_rnh_node {
	bool has;     /* a route of zebra */
	bool refused; /* the replacement of it was refused */
	bool passed;  /* it took one since the last answer that zebra let go of before */
	bool lost;    /* the one it had went, and it took none since */
};

/*
 * The route of a prefix that the clients which redistribute have been told of
 * (redistribute.c). A client that takes routes of its type has it. It is here to
 * take it back when its entry, the one with redist_told, is gone.
 */
struct zebra_redist_told {
	uint8_t type; /* ZEBRA_ROUTE_SYSTEM, that is 0: they have none */
	bool foreign; /* another VRF than the table's put it there */
	uint16_t instance;
};

/*
 * Structure that represents a single destination (prefix).
 */
typedef struct rib_dest_t_ {

	/*
	 * Back pointer to the route node for this destination. This helps
	 * us get to the prefix that this structure is for.
	 */
	struct route_node *rnode;

	/*
	 * Doubly-linked list of routes for this prefix.
	 */
	struct re_list_head routes;

	struct route_entry *selected_fib;

	/*
	 * Flags, see below.
	 */
	uint32_t flags;

	/*
	 * The list of nht prefixes that have ended up
	 * depending on this route node.
	 * After route processing is returned from
	 * the data plane we will run evaluate_rnh
	 * on these prefixes.
	 */
	struct rnh_list_head nht;

	/* The results of the requests for a route, written by rib_node_result() */
	struct zebra_rnh_node kernel;
	uint32_t kernel_nhe_id; /* the group of the route that it took last */
	uint64_t kernel_seq;	/* the request for that */
	bool kernel_source;	/* that may lead to a gateway, said its owner */
	/*
	 * That is of the type, the instance and the VRF side in redist_told, and
	 * zebra did not ask for its end
	 */
	bool kernel_as_told;
	struct zebra_redist_told redist_told;
	struct nhg_prefixes_item kernel_nhe_item; /* on the list of that group */
} rib_dest_t;

DECLARE_LIST(rnh_list, struct rnh, rnh_list_item);
DECLARE_LIST(re_list, struct route_entry, next);
DECLARE_DLIST(nhg_entries, struct route_entry, nhe_item);
DECLARE_DLIST(nhg_prefixes, struct rib_dest_t_, kernel_nhe_item);

/* That it is in sub-queue x. One of MQ_BIT_MASK: in any */
#define RIB_ROUTE_QUEUED(x) (1 << (x))

/*
 * The maximum qindex that can be used.
 */
#define ZEBRA_MAX_QINDEX        (MQ_SIZE - 1)

/*
 * This flag is set when we need to send an update to the FPM about a
 * dest.
 */
#define RIB_DEST_UPDATE_FPM    (1 << (ZEBRA_MAX_QINDEX + 2))

#define RIB_DEST_UPDATE_LSPS   (1 << (ZEBRA_MAX_QINDEX + 3))

/* rib_look_for_lost() has the prefix among those it is about to work on. */
#define RIB_DEST_LOOKED_AT (1 << (ZEBRA_MAX_QINDEX + 4))

/*
 * Macro to iterate over each route for a destination (prefix).
 */
#define RE_DEST_FOREACH_ROUTE(dest, re)                                        \
	for ((re) = (dest) ? re_list_first(&((dest)->routes)) : NULL; (re);    \
	     (re) = re_list_next(&((dest)->routes), (re)))

/*
 * Same as above, but allows the current node to be unlinked.
 */
#define RE_DEST_FOREACH_ROUTE_SAFE(dest, re, next)                             \
	for ((re) = (dest) ? re_list_first(&((dest)->routes)) : NULL;          \
	     (re) && ((next) = re_list_next(&((dest)->routes), (re)), 1);      \
	     (re) = (next))

#define RE_DEST_FIRST_ROUTE(dest, re)                                          \
	((re) = (dest) ? re_list_first(&((dest)->routes)) : NULL)

#define RE_DEST_NEXT_ROUTE(dest, re)                                           \
	((re) = (dest) ? re_list_next(&((dest)->routes), (re)) : NULL)

#define RNODE_FOREACH_RE(rn, re)                                               \
	RE_DEST_FOREACH_ROUTE (rib_dest_from_rnode(rn), re)

#define RNODE_FOREACH_RE_SAFE(rn, re, next)                                    \
	RE_DEST_FOREACH_ROUTE_SAFE (rib_dest_from_rnode(rn), re, next)

#define RNODE_FIRST_RE(rn, re) RE_DEST_FIRST_ROUTE(rib_dest_from_rnode(rn), re)

#define RNODE_NEXT_RE(rn, re) RE_DEST_NEXT_ROUTE(rib_dest_from_rnode(rn), re)

/*
 * rib_table_info_t
 *
 * Structure that is hung off of a route_table that holds information about
 * the table.
 */
struct rib_table_info {

	/*
	 * Back pointer to zebra_vrf.
	 */
	struct zebra_vrf *zvrf;
	afi_t afi;
	safi_t safi;
	uint32_t table_id;

	/*
	 * Whose routes entered it: a table has routes of other VRFs than zvrf
	 * when a route names it by its number. routes_vrf is the VRF of all of
	 * them, unless there are several.
	 */
	bool has_routes;
	bool has_several_vrfs;
	vrf_id_t routes_vrf;

	/*
	 * The route entries in it now, and its place among the tables that have
	 * one: only rib_link() and rib_unlink() write them. table is its own.
	 */
	unsigned long entries;
	struct rib_routed_tables_item routed_item;
	struct route_table *table;
};

enum rib_tables_iter_state {
	RIB_TABLES_ITER_S_INIT,
	RIB_TABLES_ITER_S_ITERATING,
	RIB_TABLES_ITER_S_DONE
};

/*
 * Structure that holds state for iterating over all tables in the
 * Routing Information Base.
 */
typedef struct rib_tables_iter_t_ {
	vrf_id_t vrf_id;
	int afi_safi_ix;

	enum rib_tables_iter_state state;
} rib_tables_iter_t;

/* Events/reasons triggering a RIB update. */
enum rib_update_event {
	RIB_UPDATE_INTERFACE_DOWN,
	RIB_UPDATE_KERNEL,
	RIB_UPDATE_RMAP_CHANGE,
	RIB_UPDATE_OTHER,
	RIB_UPDATE_KERNEL_LAST_IPV4_ADDRESS_DELETED,
	RIB_UPDATE_MAX
};
void rib_update_finish(void);

int route_entry_update_nhe(struct route_entry *re,
			   struct nhg_hash_entry *new_nhghe);

#define route_entry_dump(prefix, src, re) _route_entry_dump(__func__, prefix, src, re)
extern void _route_entry_dump(const char *func, union prefixconstptr pp,
			      union prefixconstptr src_pp,
			      const struct route_entry *re);

void zebra_rib_route_entry_free(struct route_entry *re);

struct route_entry *zebra_rib_route_entry_new(vrf_id_t vrf_id, int type, uint16_t instance,
					      uint32_t flags, uint32_t nhe_id, uint32_t table_id,
					      uint32_t metric, uint32_t mtu, uint8_t distance,
					      route_tag_t tag);

#define ZEBRA_RIB_LOOKUP_ERROR -1
#define ZEBRA_RIB_FOUND_EXACT 0
#define ZEBRA_RIB_FOUND_NOGATE 1
#define ZEBRA_RIB_FOUND_CONNECTED 2
#define ZEBRA_RIB_NOTFOUND 3

extern int is_zebra_valid_kernel_table(uint32_t table_id);
extern int is_zebra_main_routing_table(uint32_t table_id);
extern int zebra_check_addr(const struct prefix *p);

extern void rib_delnode(struct route_node *rn, struct route_entry *re);
extern void rib_install_kernel(struct route_node *rn, struct route_entry *re,
			       struct route_entry *old);
extern void rib_uninstall_kernel(struct route_node *rn, struct route_entry *re);

/* NOTE:
 * All rib_add function will not just add prefix into RIB, but
 * also implicitly withdraw equal prefix of same type. */
extern int rib_add(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type, unsigned short instance,
		   uint32_t flags, struct prefix *p, struct prefix_ipv6 *src_p,
		   const struct nexthop *nh, uint32_t nhe_id, uint32_t table_id, uint32_t metric,
		   uint32_t mtu, uint8_t distance, route_tag_t tag, bool startup, bool replace);
/*
 * Multipath route apis.
 */
extern int rib_add_multipath(afi_t afi, safi_t safi, struct prefix *p, struct prefix_ipv6 *src_p,
			     struct route_entry *re, struct nexthop_group *ng, bool startup,
			     bool replace);
/*
 * -1 -> some sort of error
 *  0 -> an add
 *  1 -> an update
 */
extern int rib_add_multipath_nhe(afi_t afi, safi_t safi, struct prefix *p,
				 struct prefix_ipv6 *src_p, struct route_entry *re,
				 struct nhg_hash_entry *nhe, bool startup, bool replace);

extern void rib_delete(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type,
		       unsigned short instance, uint32_t flags,
		       const struct prefix *p, const struct prefix_ipv6 *src_p,
		       const struct nexthop *nh, uint32_t nhe_id,
		       uint32_t table_id, uint32_t metric, uint8_t distance,
		       bool fromkernel);

/*
 * The session withdraws a route of its client that goes to leaf. What it said
 * itself goes, wherever it goes to. What an earlier session of the client left,
 * or the kernel had, goes if leaf is its only next hop, in the same tenant and
 * with the same VNI and router MAC: the client's word is about one leaf's host,
 * and does not know what is there.
 */
extern void rib_delete_by_leaf(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type,
			       unsigned short instance, const struct prefix *p, uint32_t table_id,
			       const struct nexthop *leaf, uint32_t session);

extern struct route_entry *rib_match(afi_t afi, safi_t safi, vrf_id_t vrf_id,
				     const union g_addr *addr, struct route_node **rn_out);

extern void rib_update(enum rib_update_event event, int type);
/*
 * The kernel drops routes in silence: with the link of ifp (RIB_UPDATE_INTERFACE_DOWN),
 * or its own ones with the last IPv4 address there (the event of that). Those that are
 * concerned are looked at now, and no others. NULL: it dropped a group, and no device went.
 */
extern void rib_look_for_lost(const struct interface *ifp, enum rib_update_event event);

/*
 * For the tests: how much was looked at. on: a walk over all routes says what each look
 * misses, and a look at the same prefixes which route it leaves out of the kernel.
 */
struct rib_lost_check {
	bool on;
	uint64_t looks, nodes, missed;
};
extern void rib_lost_check_set(bool on);
extern struct rib_lost_check rib_lost_check_get(void);
/* The entries and prefixes that are on a wrong list or on none */
extern unsigned long rib_lists_wrong(void);
extern void rib_update_table(struct route_table *table,
			     enum rib_update_event event, int rtype);
extern void rib_sweep_route(struct event *t);
extern void rib_sweep_table(struct route_table *table);
extern void rib_close_table(struct route_table *table);
extern void zebra_rib_init(void);
extern void zebra_rib_terminate(void);
/* the SAFIs a sweep is for: graceful restart keeps unicast routes only */
enum rib_sweep_safis {
	RIB_SWEEP_EVERY_SAFI,
	RIB_SWEEP_UNICAST,
	RIB_SWEEP_NOT_UNICAST,
};

/*
 * Which routes of a client a sweep takes: those that no session behind the cut
 * said (rib_session_is_stale()), by the VRF the route is of. The table says
 * nothing: a route can be in one of another VRF, or of none.
 */
struct rib_sweep {
	uint8_t proto;
	uint16_t instance;
	int64_t cut;
	/* the lowest session it is for, 0: it is for all up to the cut */
	uint32_t first;
	/* IPv4 or IPv6, AFI_UNSPEC for both */
	afi_t afi;
	enum rib_sweep_safis safis;
	/* whether it is for the routes of vrf_id, NULL: for those of each VRF */
	bool (*of_vrf)(const struct rib_sweep *sweep, vrf_id_t vrf_id);
	/* what of_vrf asks for: one VRF, or something of the caller */
	vrf_id_t vrf_id;
	const void *arg;
};

/* Take the routes, at most max of them if that is not 0. Returns how many went. */
extern unsigned long rib_sweep_client(const struct rib_sweep *sweep, unsigned long max);
/* Take the adds of such routes that still wait in the queue. */
extern void rib_sweep_client_queued(const struct rib_sweep *sweep);

extern int rib_queue_add(struct route_node *rn);

struct nhg_ctx; /* Forward declaration */

/* Enqueue incoming nhg from OS for processing */
extern int rib_queue_nhg_ctx_add(struct nhg_ctx *ctx);

/* Enqueue incoming nhg from proto daemon for processing */
extern int rib_queue_nhe_add(struct nhg_hash_entry *nhe);
extern int rib_queue_nhe_del(struct nhg_hash_entry *nhe);
/* Groups are ending: zebra_nhg_settle() behind all routes that wait */
extern int rib_queue_nhg_settle(void);
/* The number of each group of a daemon whose add waits. */
extern void rib_queued_nhgs(void (*cb)(uint32_t id, void *arg), void *arg);

/*
 * bgpd's own hold on an EVPN next hop, for a segment. The routes of the RIB
 * are no callers: their next hops follow the entries of the RIB by themselves.
 */
int zebra_rib_queue_evpn_route_add(vni_t l3vni, uint64_t incarnation, const struct ethaddr *rmac,
				   const struct ipaddr *vtep_ip, const struct prefix *host_prefix,
				   const struct zserv *client);
int zebra_rib_queue_evpn_route_del(vni_t l3vni, uint64_t incarnation, const struct ipaddr *vtep_ip,
				   const struct prefix *host_prefix, const struct zserv *client);

/*
 * What the next hops that name the L3 instance of tenant leave by can be
 * another one now: the routes are looked at once zebra has what waits already
 * (work: EVPN_LOOK_*). tenant is a number, a VRF that is gone has one too. A
 * caller says that something changed and not what is to come of it.
 */
extern void zebra_rib_queue_evpn_look(vrf_id_t tenant, unsigned int work);
/*
 * Every tracked next hop is looked at when the queue gets to it, once for all
 * that asked by then: groups go by other members in the kernel, and their
 * routes, which stay on them, tell nobody.
 */
extern void zebra_rib_queue_nht_look(void);

/*
 * The table of rn is the default VRF's again, and that VRF lends the device of
 * a downstream VNI from here on: an entry whose next hops name their tenants is
 * decided again, and one on a group of a daemon, which it stays on. False for
 * any other entry, nothing is done with it. The other way round a VRF that
 * starts asks for a look at all that is in its tables.
 */
extern bool rib_evpn_way_moved(struct route_node *rn, struct route_entry *re);

/*
 * How many paths of holder's route go through vtep in the VRF vrf_id: read
 * from the live entries of the RIB when asked, bgpd's own hold is one. rmac,
 * unless it is NULL, gets the router MAC of the first one of the RIB, of the
 * newest session if several said one, and session that session.
 */
struct evpn_es_word;
struct evpn_nh_holder;
extern unsigned int rib_evpn_next_hop_paths(vrf_id_t vrf_id, const struct ipaddr *vtep,
					    const struct evpn_nh_holder *holder,
					    struct ethaddr *rmac, uint32_t *session);
/* The entry re of rn, one of the VRF old_vrf_id before, is one of another VRF now. */
extern void rib_evpn_next_hops_moved(const struct route_node *rn, const struct route_entry *re,
				     vrf_id_t old_vrf_id);
/*
 * The remote EVPN state a client session sent (ESs, MAC/IP routes, VTEPs, the
 * next hops of ESs, the words of ESs), queued for processing. It belongs to that session: its close asks of
 * the adds still queued what it asks of the state they make (zebra_gr_keeps_evpn_state()).
 * Kept, they are applied in their turn. Not kept, they are dropped and the deletes are done
 * (zebra_rib_queue_evpn_client_gone()).
 * What names an instance has its incarnation of when it was read
 * (zevpn_msg_applied()), and is applied to that life of it or to none.
 */
/* No such message waits in zebra's queue. */
bool zebra_rib_queue_evpn_empty(void);
/* Enqueue EVPN remote ES for processing */
int zebra_rib_queue_evpn_rem_es_add(const esi_t *esi, const struct ipaddr *vtep_ip, uint32_t flags,
				    const struct zserv *client);
int zebra_rib_queue_evpn_rem_es_del(const esi_t *esi, const struct ipaddr *vtep_ip,
				    const struct zserv *client);
/* Enqueue EVPN remote macip update for processing */
int zebra_rib_queue_evpn_rem_macip_del(vni_t vni, uint64_t incarnation,
				       const struct ethaddr *macaddr, const struct ipaddr *ip,
				       struct ipaddr *vtep_ip, const struct zserv *client);
int zebra_rib_queue_evpn_rem_macip_add(vni_t vni, uint64_t incarnation,
				       const struct ethaddr *macaddr, const struct ipaddr *ipaddr,
				       uint8_t flags, uint8_t arp_nd, uint32_t seq,
				       struct ipaddr *vtep_ip, const esi_t *esi,
				       const struct ipaddr *peer_vtep, const struct zserv *client);
/* Enqueue VXLAN remote vtep update for processing */
int zebra_rib_queue_evpn_rem_vtep_add(vrf_id_t vrf_id, vni_t vni, uint64_t incarnation,
				      struct ipaddr *vtep_ip, int flood_control,
				      const struct zserv *client);
int zebra_rib_queue_evpn_rem_vtep_del(vrf_id_t vrf_id, vni_t vni, uint64_t incarnation,
				      struct ipaddr *vtep_ip, const struct zserv *client);
/*
 * bgpd's word of a segment in the instance vni (zebra_evpn_es_word_said()), NULL:
 * its end. What word holds is the queue's then, and word says nothing.
 */
extern int zebra_rib_queue_evpn_es_word(vni_t vni, uint64_t incarnation, const esi_t *esi,
					struct evpn_es_word *word, const struct zserv *client);
/* bgpd's end of what it told of a VNI, behind what waits (zebra_evpn_remote_end_vni()) */
extern int zebra_rib_queue_evpn_remote_end(vni_t vni, uint64_t incarnation,
					   const struct zserv *client);
/* bgpd's word whether this node forwards for the EVI vni of a segment (zebra_evpn_es_role_said()) */
extern int zebra_rib_queue_evpn_es_role(vni_t vni, uint64_t incarnation, const esi_t *esi,
					uint64_t number, enum evpn_df_word word, uint32_t count,
					const struct zserv *client);
struct zapi_evpn_es_port;
/* bgpd's word for the port of a segment (zebra_evpn_es_port_said()) */
extern int zebra_rib_queue_evpn_es_port(const esi_t *esi, const struct zapi_evpn_es_port *port,
					const struct zserv *client);
/* Whether words of the two kinds from another session than this one wait in the queue. */
extern bool rib_evpn_df_words_wait(uint32_t session);
/*
 * Whether session said that this node is not alone at esi, by a word or by the ES route
 * of another one, and that waits in the queue.
 */
extern bool rib_evpn_df_other_waits(const esi_t *esi, uint32_t session);
/*
 * The session client ended and no graceful restart keeps its EVPN state: the
 * remote EVPN adds it queued are not applied.
 */
extern void zebra_rib_queue_evpn_client_gone(const struct zserv *client);

extern void meta_queue_free(struct meta_queue *mq, struct zebra_vrf *zvrf);
extern int zebra_rib_labeled_unicast(struct route_entry *re);
extern void rib_meta_queue_early_route_cleanup(const struct prefix *p, afi_t afi, safi_t safi,
					       vrf_id_t vrf_id, uint32_t table, int route_type,
					       ifindex_t ifindex);
extern struct route_table *rib_table_ipv6;

extern uint32_t zebra_rib_meta_queue_size(void);

/*
 * The route entry was added to the node: its table has one more, and the group it goes
 * by. rib_unlink() takes it off again.
 */
extern void rib_table_entry_comes(struct route_node *rn, struct route_entry *re);
extern void rib_unlink(struct route_node *rn, struct route_entry *re);
extern int rib_gc_dest(struct route_node *rn);
extern struct route_table *rib_tables_iter_next(rib_tables_iter_t *iter);

extern uint8_t route_distance(int type);

extern void zebra_rib_evaluate_rn_nexthops(struct route_node *rn, uint64_t seq, bool rt_delete);

extern void rib_update_handle_vrf_all(enum rib_update_event event, int rtype);
int zebra_show_metaq_counter(struct vty *vty, bool uj);

/*
 * rib_find_rn_from_ctx
 *
 * Returns a lock increased route_node for the appropriate
 * table and prefix specified by the context.  Developer
 * should unlock the node when done.
 */
extern struct route_node *
rib_find_rn_from_ctx(const struct zebra_dplane_ctx *ctx);

/*
 * Inline functions.
 */

/*
 * rib_table_info
 */
static inline struct rib_table_info *rib_table_info(struct route_table *table)
{
	return (struct rib_table_info *)route_table_get_info(table);
}

/*
 * rib_dest_from_rnode
 */
static inline rib_dest_t *rib_dest_from_rnode(struct route_node *rn)
{
	return (rib_dest_t *)rn->info;
}

/*
 * rnode_to_ribs
 *
 * Returns a pointer to the list of routes corresponding to the given
 * route_node.
 */
static inline struct route_entry *rnode_to_ribs(struct route_node *rn)
{
	rib_dest_t *dest;

	dest = rib_dest_from_rnode(rn);
	if (!dest)
		return NULL;

	return re_list_first(&dest->routes);
}

/*
 * rib_dest_prefix
 */
static inline struct prefix *rib_dest_prefix(rib_dest_t *dest)
{
	return &dest->rnode->p;
}

/*
 * rib_dest_af
 *
 * Returns the address family that the destination is for.
 */
static inline uint8_t rib_dest_af(rib_dest_t *dest)
{
	return dest->rnode->p.family;
}

/*
 * rib_dest_table
 */
static inline struct route_table *rib_dest_table(rib_dest_t *dest)
{
	return srcdest_rnode_table(dest->rnode);
}

/*
 * rib_dest_vrf
 */
static inline struct zebra_vrf *rib_dest_vrf(rib_dest_t *dest)
{
	return rib_table_info(rib_dest_table(dest))->zvrf;
}

/*
 * Create the rib_dest_t and attach it to the specified node
 */
extern rib_dest_t *zebra_rib_create_dest(struct route_node *rn);

/*
 * rib_tables_iter_init
 */
static inline void rib_tables_iter_init(rib_tables_iter_t *iter)

{
	memset(iter, 0, sizeof(*iter));
	iter->state = RIB_TABLES_ITER_S_INIT;
}

/*
 * rib_tables_iter_started
 *
 * Returns true if this iterator has started iterating over the set of
 * tables.
 */
static inline int rib_tables_iter_started(rib_tables_iter_t *iter)
{
	return iter->state != RIB_TABLES_ITER_S_INIT;
}

/*
 * rib_tables_iter_cleanup
 */
static inline void rib_tables_iter_cleanup(rib_tables_iter_t *iter)
{
	iter->state = RIB_TABLES_ITER_S_DONE;
}

/*
 * Access installed/fib nexthops, which may be a subset of the
 * rib nexthops.
 */
static inline struct nexthop_group *rib_get_fib_nhg(struct route_entry *re)
{
	return &(re->nhe->nhg);
}

/*
 * Every session of a client has a number, a later one a higher one
 * (zserv_client_connected()), and a route entry holds the number of the
 * session that sent it. The end of a session
 * makes stale what that session sent and the ones before it: the cut of a
 * client is the number of its last session that ended, and a sweep takes what
 * is at or below the cut. So a session keeps its routes whatever it sends
 * them before, the end of the session before it included.
 *
 * What the kernel tells is older than every session, at zebra's start and
 * later. What zebra makes itself is never stale.
 */
#define RIB_SESSION_KERNEL 0
#define RIB_SESSION_ZEBRA  UINT32_MAX

/* the cut of a client none of whose sessions ended */
#define RIB_CUT_NONE -1
/* the cut of the start of zebra: what the kernel had */
#define RIB_CUT_ZEBRA_START RIB_SESSION_KERNEL
/* the cut behind every session: all goes */
#define RIB_CUT_ALL RIB_SESSION_ZEBRA

/* the cut of a client after its session ended too */
static inline int64_t rib_cut_raise(int64_t cut, uint32_t session)
{
	return session > cut ? session : cut;
}

static inline bool rib_session_is_stale(uint32_t session, int64_t cut)
{
	return session <= cut;
}

/* What is done about an entry of an earlier zebra's route that nobody claims */
enum rib_unclaimed_does {
	RIB_UNCLAIMED_GOES,  /* alone: the kernel's route of the prefix is another one, or none */
	RIB_UNCLAIMED_ENDS,  /* with its route */
	RIB_UNCLAIMED_WAITS, /* not before the kernel's answer: that decides which it is */
};

/*
 * The kernel has one route of zebra for a prefix. A delete names its protocol
 * alone, so it must not come behind the install of another entry. If the kernel
 * refuses that, the earlier zebra's is there still.
 * there: the kernel has the route of the entry, or gets it by a request that is out.
 * others: a request for another entry of the prefix is out.
 */
static inline enum rib_unclaimed_does rib_unclaimed_does(bool there, bool others)
{
	if (!there)
		return RIB_UNCLAIMED_GOES;
	return others ? RIB_UNCLAIMED_WAITS : RIB_UNCLAIMED_ENDS;
}

/*
 * The session of an entry in the place of another one: the kernel telling a
 * route again does not take it from the session that sent it, and does not
 * send it for one that did not.
 */
static inline uint32_t rib_session_in_place_of(uint32_t session, uint32_t replaced)
{
	return session == RIB_SESSION_KERNEL ? replaced : session;
}

extern void zebra_gr_process_client(afi_t afi, vrf_id_t vrf_id, uint8_t proto, uint16_t instance,
				    int64_t stale_up_to, uint64_t stale_over);

/* zebra_gr_process_client() behind all that waits in the queue. */
extern int rib_add_gr_run(afi_t afi, vrf_id_t vrf_id, uint8_t proto, uint16_t instance,
			  int64_t stale_up_to, uint64_t stale_over);
extern void rib_add_finished_startup(void);

extern void zebra_vty_init(void);
/* So many results of the dataplane may wait for zebra before the meta queue waits for them */
#define ZEBRA_DPLANE_RESULTS_MAX 1000

extern uint32_t zebra_rib_dplane_results_count(void);
extern uint32_t zebra_rib_dplane_results_max(void);
#ifdef DEV_BUILD
extern void zebra_rib_dplane_results_plug(void);
extern void zebra_rib_dplane_results_unplug(void);
#endif

extern pid_t zebra_pid;

extern uint32_t rt_table_main_id;

void route_entry_dump_nh(const struct route_entry *re, const char *straddr,
			 const struct vrf *re_vrf,
			 const struct nexthop *nexthop);

/* Name of hook calls */
#define ZEBRA_ON_RIB_PROCESS_HOOK_CALL "on_rib_process_dplane_results"

extern char *zebra_rib_dump_re_status(const struct route_entry *re, char *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /*_ZEBRA_RIB_H */
