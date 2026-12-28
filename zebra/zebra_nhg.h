// SPDX-License-Identifier: GPL-2.0-or-later
/* Zebra Nexthop Group header.
 * Copyright (C) 2019 Cumulus Networks, Inc.
 *                    Donald Sharp
 *                    Stephen Worley
 */
#ifndef __ZEBRA_NHG_H__
#define __ZEBRA_NHG_H__

#include "lib/nexthop.h"
#include "lib/nexthop_group.h"

#include "zebra/zebra_nhg_fib.h"

#ifdef __cplusplus
extern "C" {
#endif

/* This struct is used exclusively for dataplane
 * interaction via a dataplane context.
 *
 * It is designed to mimic the netlink nexthop_grp
 * struct in include/linux/nexthop.h
 */
struct nh_grp {
	uint32_t id;
	uint16_t weight;
};

PREDECL_RBTREE_UNIQ(nhg_connected_tree);
PREDECL_RBTREE_UNIQ(nhg_named);
PREDECL_DLIST(nhg_keepers);
PREDECL_DLIST(nhg_entries);
PREDECL_DLIST(nhg_prefixes);
PREDECL_DLIST(nhg_lost);

struct route_entry;
struct rib_dest_t_;
struct nhg_over;

/* What the kernel has of a group beside the members of the entry */
struct nhg_kept {
	struct nexthop_group nhg;
	/* the last of them went, and the group was not told yet */
	bool gone;
	/* the entries of those members, each with a reference of these */
	uint16_t count;
	uint32_t id[];
};

/*
 * Hashtables containing nhg entries is in `zebra_router`.
 */
struct nhg_hash_entry {
	uint32_t id;
	afi_t afi;
	vrf_id_t vrf_id;

	/* Time since last update */
	time_t uptime;

	/* Source protocol - zebra or another daemon */
	int type;

	/* zapi instance and session id, for groups from other daemons */
	uint16_t zapi_instance;
	uint32_t zapi_session;

	/*
	 * The number of the session that said the group last (struct zserv's
	 * number), RIB_SESSION_KERNEL for one no daemon said to this zebra.
	 */
	uint32_t session;

	struct nexthop_group nhg;

	/* If supported, a mapping of backup nexthops. */
	struct nhg_backup_info *backup_info;

	/* If this is not a group, it
	 * will be a single nexthop
	 * and must have an interface
	 * associated with it.
	 * Otherwise, this will be null.
	 */
	struct interface *ifp;

	uint32_t refcnt;
	uint64_t dplane_ref;

	/*
	 * What the kernel forwards through the entry: the prefixes whose route there goes
	 * by it, each group with such ones that has it as a member, and each list of kept
	 * members that has it. An entry over a single VXLAN device holds its neighbor
	 * there as long as that is not zero.
	 */
	uint32_t forwards;
	struct zebra_neigh *neighbor;
	/* of zebra_router_get_next_sequence(): a request before that named another entry */
	uint64_t numbered_at;

	uint32_t flags;

	/* The last request to the dataplane, what INSTALLED is said of. */
	struct nhg_fib fib;

	/*
	 * The members the kernel forwards by, while it did not take those of nhg
	 * or refused them. NULL: those of nhg, as far as zebra knows. They change
	 * by what the kernel says of them alone: it took a request behind them, or
	 * it dropped a device of theirs, whose member is not active then.
	 */
	struct nhg_kept *kept;
	/* in the list of those that have some */
	struct nhg_keepers_item keepers_item;

	/* Dependency trees for other entries.
	 * For instance a group with two
	 * nexthops will have two dependencies
	 * pointing to those nhg_hash_entries.
	 *
	 * Using a rb tree here to make lookups
	 * faster with ID's.
	 *
	 * nhg_depends the RB tree of entries that this
	 * group contains.
	 *
	 * nhg_dependents the RB tree of entries that
	 * this group is being used by
	 *
	 * NHG id 3 with nexthops id 1/2
	 * nhg(3)->nhg_depends has 1 and 2 in the tree
	 * nhg(3)->nhg_dependents is empty
	 *
	 * nhg(1)->nhg_depends is empty
	 * nhg(1)->nhg_dependents is 3 in the tree
	 *
	 * nhg(2)->nhg_depends is empty
	 * nhg(2)->nhg_dependents is 3 in the tree
	 */
	struct nhg_connected_tree_head nhg_depends, nhg_dependents;

	/*
	 * Whom it concerns when the kernel drops something: the entries of the tables
	 * whose nhe this is (route_entry_goes_by()), and the prefixes whose route in the
	 * kernel goes by this (zebra_nhg_prefix_goes_by()).
	 */
	struct nhg_entries_head entries;
	struct nhg_prefixes_head prefixes;
	/* the devices that nhg names, each once */
	struct nhg_over *over;
	uint32_t over_count;
	/* in the list of those that the kernel dropped and whose routes were not looked at since */
	struct nhg_lost_item lost_item;

	struct event *timer;

	/* the groups of daemons whose members name a tenant, by that and by number */
	struct nhg_named_item named_item;

/*
 * Is this nexthop group valid, ie all nexthops are fully resolved.
 * What is fully resolved?  It's a nexthop that is either self contained
 * and correct( ie no recursive pointer ) or a nexthop that is recursively
 * resolved and correct.
 */
#define NEXTHOP_GROUP_VALID (1 << 0)
/*
 * The dataplane has an object under this group's id. It is what the group
 * is now unless NEXTHOP_GROUP_REINSTALL is set as well. This flag and the
 * two below change in zebra_nhg_fib.c, which has the rule.
 */
#define NEXTHOP_GROUP_INSTALLED (1 << 1)
/*
 * A request for this group is on its way to the dataplane, its answer is
 * not here yet.
 */
#define NEXTHOP_GROUP_QUEUED (1 << 2)
/*
 * Is this a nexthop that is recursively resolved?
 */
#define NEXTHOP_GROUP_RECURSIVE (1 << 3)

/*
 * Backup nexthop support - identify groups that are backups for
 * another group.
 */
#define NEXTHOP_GROUP_BACKUP (1 << 4)

/*
 * The NHG has been release by an upper level protocol via the
 * `zebra_nhg_proto_del()` API.
 *
 * We use this flag to track this state in case the NHG is still being used
 * by routes therefore holding their refcnts as well. Otherwise, the NHG will
 * be removed and uninstalled.
 *
 */
#define NEXTHOP_GROUP_PROTO_RELEASED (1 << 5)

/*
 * When deleting a NHG notice that it is still installed
 * and if it is, slightly delay the actual removal to
 * the future.  So that upper level protocols might
 * be able to take advantage of some NHG's that
 * are there
 */
#define NEXTHOP_GROUP_KEEP_AROUND (1 << 6)

/*
 * Track FPM installation status..
 */
#define NEXTHOP_GROUP_FPM (1 << 7)

/*
 * What the dataplane has under this group's id, or was last sent, is not
 * what the group is now: it is to be sent again.
 */
#define NEXTHOP_GROUP_REINSTALL (1 << 8)

/*
 * Connected routes and kernel routes received
 * from the kernel or created by Zebra do no
 * need to be installed.  For connected, this
 * is because the routes are in the local table
 * but not imported and we create an amalgram
 * route for it.  For kernel routes if the route
 * is an pre-nhg route, there is no nexthop associated
 * with it and we should not create it until it
 * is used by something else.
 * The reason for this is because is that this just
 * fills up the DPlane's nexthop slots when there
 * are a bunch of interfaces or pre-existing routes
 * As such let's not initially install it ( but
 * pretend it was successful ) and if another route
 * chooses this NHG then we can install it then.
 */
#define NEXTHOP_GROUP_INITIAL_DELAY_INSTALL (1 << 9)

#define NEXTHOP_GROUP_RECEIVED_FROM_EXTERNAL (1 << 10)

/*
 * A daemon holds a reference on this group. It is taken when the daemon adds
 * the group and given back once, at its delete or at the end of its session.
 * A group zebra read from the kernel has none until its daemon adds it.
 */
#define NEXTHOP_GROUP_PROTO_HELD (1 << 12)

/*
 * The daemon gave its reference back, and it is still on: routes may wait in
 * the queue that name the group by its number (zebra_nhg_settle()).
 */
#define NEXTHOP_GROUP_PROTO_ENDING (1 << 13)

/*
 * The routes on the group have something to decide again since its members were
 * exchanged. It stays set over later exchanges, until the walk over the routes
 * that tells them (zebra_nhg_told()).
 */
#define NEXTHOP_GROUP_TELLS (1 << 14)

/*
 * The kernel has a route by this group that zebra let go of: it refused the one
 * that was to take its place. The kernel drops the route with the group.
 */
#define NEXTHOP_GROUP_KEEPS_ROUTE (1 << 15)
};

/* Upper 4 bits of the NHG are reserved for indicating the NHG type */
#define NHG_ID_TYPE_POS 28
enum nhg_type {
	NHG_TYPE_L3 = 0,
	NHG_TYPE_L2_NH, /* NHs in a L2 NHG used as a MAC/FDB dest */
	NHG_TYPE_L2,    /* L2 NHG used as a MAC/FDB dest */
};

/* Was this one we created, either this session or previously? */
#define ZEBRA_NHG_CREATED(NHE)                                                 \
	(((NHE->type) <= ZEBRA_ROUTE_MAX) && (NHE->type != ZEBRA_ROUTE_KERNEL))

/* Is this an NHE owned by zebra and not an upper level protocol? */
#define ZEBRA_OWNED(NHE) (NHE->type == ZEBRA_ROUTE_NHG)

#define PROTO_OWNED(NHE) (NHE->id >= ZEBRA_NHG_PROTO_LOWER)

/* Wrapper macro for zebra-specific usage */
#define ZEBRA_NHG_IS_SINGLETON(NHE) NHG_IS_SINGLETON(&((NHE)->nhg))

/*
 * Backup nexthops: this is a group object itself, so
 * that the backup nexthops can use the same code as a normal object.
 */
struct nhg_backup_info {
	struct nhg_hash_entry *nhe;
};

enum nhg_ctx_op_e {
	NHG_CTX_OP_NONE = 0,
	NHG_CTX_OP_NEW,
	NHG_CTX_OP_DEL,
};

enum nhg_ctx_status {
	NHG_CTX_NONE = 0,
	NHG_CTX_QUEUED,
	NHG_CTX_REQUEUED,
	NHG_CTX_SUCCESS,
	NHG_CTX_FAILURE,
};

/*
 * Context needed to queue nhg updates on the
 * work queue.
 */
struct nhg_ctx {

	/* Unique ID */
	uint32_t id;

	vrf_id_t vrf_id;
	afi_t afi;

	/*
	 * This should only ever be ZEBRA_ROUTE_NHG unless we get a a kernel
	 * created nexthop not made by us.
	 */
	int type;

	/* If its a group array, how many? */
	uint16_t count;

	/* Its either a single nexthop or an array of ID's */
	union {
		struct nexthop nh;
		struct nh_grp grp[MULTIPATH_NUM];
	} u;

	struct nhg_resilience resilience;
	enum nhg_ctx_op_e op;
	enum nhg_ctx_status status;

	bool startup;
};

/* Global control to disable use of kernel nexthops, if available. We can't
 * force the kernel to support nexthop ids, of course, but we can disable
 * zebra's use of them, for testing e.g. By default, if the kernel supports
 * nexthop ids, zebra uses them.
 */
void zebra_nhg_enable_kernel_nexthops(bool set);
bool zebra_nhg_kernel_nexthops_enabled(void);

/*
 * The kernel keeps a route by the group id that zebra has none for. For who tracks
 * a next hop it ends with the group: zebra deletes the object then, and where routes
 * have their next hops themselves it knows no more by which devices this one goes.
 */
extern void zebra_nhg_route_kept(uint32_t id);
/* The kernel's route for the prefix goes by the group id from here on, by the request seq. */
extern void zebra_nhg_prefix_goes_by(struct rib_dest_t_ *dest, uint32_t id, uint64_t seq);
/* The device of the entry ends */
extern void zebra_nhg_device_ends(struct nhg_hash_entry *nhe);
/* That route is there still */
extern bool zebra_nhg_keeps_route(uint32_t id);
/* What the kernel forwards by it now, NULL where the route has its next hops itself */
extern const struct nexthop_group *zebra_nhg_route_goes_by(uint32_t id);

/* Global control for zebra to only use proto-owned nexthops */
void zebra_nhg_set_proto_nexthops_only(bool set);
bool zebra_nhg_proto_nexthops_only(void);

/* Global control for use of activated backups for recursive resolution. */
void zebra_nhg_set_recursive_use_backups(bool set);
bool zebra_nhg_recursive_use_backups(void);

/* Global control to create every zebra multipath NHG as resilient. */
void zebra_nhg_set_resilience(uint16_t buckets, uint32_t idle_timer,
			      uint32_t unbalanced_timer);

/**
 * NHE abstracted tree functions.
 * Use these where possible instead of direct access.
 */
struct nhg_hash_entry *zebra_nhg_alloc(void);
void zebra_nhg_free(struct nhg_hash_entry *nhe);
/* In order to clear a generic hash, we need a generic api, sigh. */
void zebra_nhg_hash_free(void *p);
void zebra_nhg_hash_free_zero_id(struct hash_bucket *b, void *arg);

/* Init an nhe, for use in a hash lookup for example. There's some fuzziness
 * if the nhe represents only a single nexthop, so we try to capture that
 * variant also.
 */
void zebra_nhe_init(struct nhg_hash_entry *nhe, afi_t afi,
		    const struct nexthop *nh);

/*
 * Shallow copy of 'orig', into new/allocated nhe.
 */
struct nhg_hash_entry *zebra_nhe_copy(const struct nhg_hash_entry *orig,
				      uint32_t id);

/* Allocate, free backup nexthop info objects */
struct nhg_backup_info *zebra_nhg_backup_alloc(void);
void zebra_nhg_backup_free(struct nhg_backup_info **p);

struct nexthop_group *zebra_nhg_get_backup_nhg(struct nhg_hash_entry *nhe);

extern struct nhg_hash_entry *zebra_nhg_resolve(struct nhg_hash_entry *nhe);

extern unsigned int zebra_nhg_depends_count(const struct nhg_hash_entry *nhe);
extern bool zebra_nhg_depends_is_empty(const struct nhg_hash_entry *nhe);

extern unsigned int
zebra_nhg_dependents_count(const struct nhg_hash_entry *nhe);
extern bool zebra_nhg_dependents_is_empty(const struct nhg_hash_entry *nhe);

/* Lookup ID, doesn't create */
extern struct nhg_hash_entry *zebra_nhg_lookup_id(uint32_t id);

/* Hash functions */
extern uint32_t zebra_nhg_hash_key(const void *arg);
extern uint32_t zebra_nhg_id_key(const void *arg);

extern bool zebra_nhg_hash_equal(const void *arg1, const void *arg2);
extern bool zebra_nhg_hash_id_equal(const void *arg1, const void *arg2);

/*
 * Process a context off of a queue.
 * Specifically this should be from
 * the rib meta queue.
 */
extern int nhg_ctx_process(struct nhg_ctx *ctx);
void nhg_ctx_free(struct nhg_ctx **ctx);

/* Find via kernel nh creation */
extern int zebra_nhg_kernel_find(uint32_t id, struct nexthop *nh, struct nh_grp *grp,
				 uint16_t count, vrf_id_t vrf_id, afi_t afi, int type, int startup,
				 struct nhg_resilience *resilience);
/* Del via kernel */
extern int zebra_nhg_kernel_del(uint32_t id, vrf_id_t vrf_id);

/* Find an nhe based on a nexthop_group */
extern struct nhg_hash_entry *zebra_nhg_rib_find(uint32_t id,
						 struct nexthop_group *nhg,
						 afi_t rt_afi, int type);

/* Find an nhe based on a route's nhe, used during route creation */
struct nhg_hash_entry *
zebra_nhg_rib_find_nhe(struct nhg_hash_entry *rt_nhe, afi_t rt_afi);


/**
 * Functions for Add/Del/Replace via protocol NHG creation.
 *
 * The NHEs will not be hashed. They will only be present in the
 * ID table and therefore not sharable.
 *
 * It is the owning protocols job to manage these.
 */

/*
 * Add NHE. If already exists, it gets these members, and stays the entry that
 * its routes are on.
 *
 * The daemon holds it from here on. session is the number of the one that said
 * it: with the end of that the hold ends (zebra_nhg_session_ended()).
 *
 * Returns allocated NHE on success, otherwise NULL.
 */
struct nhg_hash_entry *zebra_nhg_proto_add(uint32_t id, int type, uint16_t instance,
					   uint32_t zapi_session, uint32_t session,
					   struct nexthop_group *nhg, afi_t afi);

/*
 * The daemon's hold on a group ends, if it has one, once no route waits in the
 * queue any more: from then on the group is there for the routes on it alone.
 * True if there was a hold to end.
 */
bool zebra_nhg_proto_ends(struct nhg_hash_entry *nhe);

/* No route waits: the holds go that are ending. The queue calls it behind the routes. */
void zebra_nhg_settle(void);
/* zebra ends, and its queue with it */
void zebra_nhg_settle_forget(void);

/* The VTEP that a next hop over an SVI goes to, false for any other next hop. */
bool nexthop_leaf(const struct nexthop *nh, struct ipaddr *vtep_ip);

/*
 * Something changed that decides which members of the groups of tenant are
 * used: its L3 instance, or a VTEP there. Each group whose members are decided
 * otherwise now has those from here on. True if routes on one of them have
 * something to decide again (NEXTHOP_GROUP_TELLS).
 */
bool zebra_nhg_evpn_look(vrf_id_t tenant);

/* The device is gone, down or without a carrier: its nexthops leave the kept members */
extern void zebra_nhg_kept_lose_device(const struct interface *ifp);
/*
 * Behind that, once the members of the groups know it too: the kernel drops a group
 * with its last member, and the routes by it, also one that waits for others.
 */
extern void zebra_nhg_kept_gone(void);

/* The members by which the kernel forwards what goes by the entry */
static inline const struct nexthop_group *zebra_nhg_forwards(const struct nhg_hash_entry *nhe)
{
	return nhe->kept ? &nhe->kept->nhg : &nhe->nhg;
}

/* The walk over the routes told those on each group with NEXTHOP_GROUP_TELLS */
void zebra_nhg_told(void);

/*
 * The longest stretch of the numbers of a protocol that zebra has no group of,
 * nor one on its way: whoever made them, with a route or without. An eighth of
 * the numbers at most, so that several lives of a daemon have room.
 */
struct nhg_window zebra_nhg_free_window(uint8_t proto);

/* A daemon deletes a group, see zebra_nhg_proto_ends(). False if it does not hold it. */
bool zebra_nhg_proto_del(uint32_t id, int type);

/*
 * A session of a daemon ended, with graceful restart or without: the holds end
 * that the sessions first to last took, behind the routes that wait. A route that
 * is kept for the restart keeps the group it is on, and what no route is on goes after
 * the time zebra keeps an unused group. Nobody has to sweep groups.
 *
 * Returns the number of holds.
 */
unsigned long zebra_nhg_session_ended(int type, uint16_t instance, uint32_t first, uint32_t last);

/* Reference counter functions */
extern void zebra_nhg_decrement_ref(struct nhg_hash_entry *nhe);
extern void zebra_nhg_increment_ref(struct nhg_hash_entry *nhe);

/* Check validity of nhe, if invalid will update dependents as well */
extern void zebra_nhg_check_valid(struct nhg_hash_entry *nhe);

/* Convert nhe depends to a grp context that can be passed around safely */
extern uint16_t zebra_nhg_nhe2grp(struct nh_grp *grp, struct nhg_hash_entry *nhe, int size);

/* Dataplane install/uninstall */
extern void zebra_nhg_install_kernel(struct nhg_hash_entry *nhe, uint8_t type);
extern void zebra_nhg_uninstall_kernel(struct nhg_hash_entry *nhe);
extern void zebra_interface_nhg_reinstall(struct interface *ifp);

/*
 * The devices a walk over the routes came by. Many routes go over few devices,
 * and each is looked up once. Good for one walk only, in which no device comes
 * or goes.
 */
PREDECL_HASH(nhg_walk_devices);
struct nhg_walk_device;

struct nhg_walk {
	struct nhg_walk_devices_head devices;
	const struct nhg_walk_device *last;
};

/*
 * The entries whose routes can have gone with the device of this index, each may be
 * told more than once: those with a nexthop over it, and with lost also those that the
 * kernel dropped since the last call with lost, whatever the reason.
 */
extern void zebra_nhg_concerned(ifindex_t ifindex, bool lost,
				void (*tell)(struct nhg_hash_entry *nhe, void *arg), void *arg);
/* nhe is on the lists of just the devices that it names. */
extern bool zebra_nhg_over_is_right(const struct nhg_hash_entry *nhe);

extern void zebra_nhg_walk_start(struct nhg_walk *walk);
extern void zebra_nhg_walk_end(struct nhg_walk *walk);
extern struct interface *zebra_nhg_walk_interface(struct nhg_walk *walk,
						  const struct nexthop *nexthop);

extern bool zebra_nhg_lost_since(struct nhg_hash_entry *nhe, uint64_t asked);
extern void zebra_nhg_route_refused(struct nhg_hash_entry *nhe);
extern bool zebra_nhg_kernel_keeps_route(struct nhg_walk *walk, struct nhg_hash_entry *nhe,
					 uint64_t asked);
extern bool zebra_nhg_kernel_keeps_its_route(struct nhg_walk *walk,
					     const struct nhg_hash_entry *nhe, int family,
					     uint64_t given_at);
extern bool zebra_nhg_has_way_out(struct nhg_walk *walk, const struct nhg_hash_entry *nhe);
extern bool zebra_nhg_way_may_be_back(struct nhg_walk *walk, const struct nhg_hash_entry *nhe,
				      uint64_t since);

/* Forward ref of dplane update context type */
struct zebra_dplane_ctx;
extern void zebra_nhg_dplane_result(struct zebra_dplane_ctx *ctx);


/* Sweep the nhg hash tables for old entries on restart */
extern void zebra_nhg_sweep_table(struct hash *hash, bool stale_sweep);

/*
 * We are shutting down but the nexthops should be kept
 * as that -r has been specified and we don't want to delete
 * the routes unintentionally
 */
extern void zebra_nhg_mark_keep(void);

/* Nexthop resolution processing */
struct route_entry; /* Forward ref to avoid circular includes */
extern void nexthop_vrf_update(struct route_node *rn, struct route_entry *re, vrf_id_t vrf_id);

/*
 * Why the EVPN next hop of a route at rn has no way out, as a word for the
 * show and from the state of now. NULL for one that has one, or that is not
 * active for another reason.
 */
extern const char *zebra_nhg_evpn_no_way(const struct nexthop *nexthop,
					 const struct route_node *rn);

struct zebra_sr_policy;

/*
 * Resolve nexthop through newhop, a nexthop of the route its gateway
 * matched: the nexthop built for it leaves as newhop does and is added to
 * nexthop->resolved. With an SR policy its labels are the policy's.
 */
extern struct nexthop *nexthop_set_resolved(afi_t afi, const struct nexthop *newhop,
					    struct nexthop *nexthop,
					    struct zebra_sr_policy *policy, uint32_t flags);
extern int nexthop_active_update(struct route_node *rn, struct route_entry *re,
				 struct route_entry *old_re);

extern const char *zebra_nhg_afi2str(struct nhg_hash_entry *nhe);

/* Format NHG flags into a comma-separated string for display */
extern void dump_nhg_flags(uint32_t flags, char *buf, size_t len);

#ifdef _FRR_ATTRIBUTE_PRINTFRR
#pragma FRR printfrr_ext "%pNG" (const struct nhg_hash_entry *)
#endif

#ifdef __cplusplus
}
#endif

#endif	/* __ZEBRA_NHG_H__ */
