// SPDX-License-Identifier: GPL-2.0-or-later
/* Zebra next hop tracking code
 * Copyright (C) 2013 Cumulus Networks, Inc.
 */

#include <zebra.h>

#include "prefix.h"
#include "table.h"
#include "memory.h"
#include "command.h"
#include "if.h"
#include "log.h"
#include "sockunion.h"
#include "linklist.h"
#include "frrevent.h"
#include "workqueue.h"
#include "prefix.h"
#include "routemap.h"
#include "stream.h"
#include "nexthop.h"
#include "vrf.h"
#include "jhash.h"
#include "defaults.h"
#include "defaults_yang.h"
#include "northbound.h"

#include "zebra/zebra_router.h"
#include "zebra/rib.h"
#include "zebra/rt.h"
#include "zebra/zserv.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"
#include "zebra/redistribute.h"
#include "zebra/debug.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_routemap.h"
#include "zebra/zebra_srte.h"
#include "zebra/interface.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_evpn_neigh_wire.h"

/* an answer carries a registration's flags with zebra's values */
static_assert(ZEBRA_NHT_CONNECTED == ZAPI_NHT_CONNECTED, "connected flag of an answer");
static_assert(ZEBRA_NHT_RESOLVE_VIA_DEFAULT == ZAPI_NHT_RESOLVE_VIA_DEFAULT,
	      "resolve-via-default flag of an answer");

DEFINE_MTYPE_STATIC(ZEBRA, RNH, "Nexthop tracking object");
DEFINE_MTYPE_STATIC(ZEBRA, RNH_CONTAINER, "RNH per-client");
DEFINE_MTYPE_STATIC(ZEBRA, RNH_SILENT, "RNH without a word");
DEFINE_MTYPE_STATIC(ZEBRA, RNH_PLACE, "RNH in a bridge domain");

/* Container for multiple rnh structures per prefix.
 * This is stored in route_node->info in the rnh_table.
 * This structure is private to zebra_rnh.c.
 */
struct rnh_container {
	/* Hash table of rnh structures, keyed by client */
	struct rnh_rbtree_head rnh_rbtree;
};

/*
 * A registration nothing can be said to now: the most specific route that may
 * answer it is with the dataplane. The client keeps the answer it has. It is
 * tracked at that route until then, whose result or end evaluates it: the route
 * of its last answer can go meanwhile, and nobody would come by there.
 */
PREDECL_RBTREE_UNIQ(rnh_silents);

struct rnh_silent {
	struct rnh_silents_item item;
	const struct rnh *rnh;
	struct prefix at;
	/* a register or another evaluation by force has no answer yet */
	bool owed;
};

static int rnh_silent_cmp(const struct rnh_silent *a, const struct rnh_silent *b)
{
	return numcmp((uintptr_t)a->rnh, (uintptr_t)b->rnh);
}

DECLARE_RBTREE_UNIQ(rnh_silents, struct rnh_silent, item, rnh_silent_cmp);

static struct rnh_silents_head rnh_silents = INIT_RBTREE_UNIQ(rnh_silents);

static struct rnh_silent *rnh_silent_of(const struct rnh *rnh)
{
	const struct rnh_silent key = { .rnh = rnh };

	return rnh_silents_find(&rnh_silents, &key);
}

static void free_state(vrf_id_t vrf_id, struct route_entry *re,
		       struct route_node *rn);
static void copy_state(struct rnh *rnh, const struct route_entry *re,
		       struct route_node *rn);
static bool compare_valid_nexthops(struct route_entry *r1, struct route_entry *r2);
static bool compare_state(struct route_entry *r1, struct route_entry *r2);
static void state_goes_by(struct route_entry *state, const struct nexthop_group *nhg);
static void print_rnh(struct route_node *rn, struct vty *vty,
		      json_object *json);
static int zebra_client_cleanup_rnh(struct zserv *client);
static void zebra_rnh_notify_protocol_clients(struct zebra_vrf *zvrf, afi_t afi,
					      struct route_node *nrn, struct rnh *rnh,
					      const struct prefix *resolving,
					      struct route_entry *re);

/* Sentinel client value for pseudowire RNHs (which don't have a real client) */
static struct zserv pseudowire_client_sentinel;
#define PSEUDOWIRE_CLIENT (&pseudowire_client_sentinel)

/* The question a registration asks, one bit of ZEBRA_RNH_QUESTIONS */
static uint8_t rnh_question(const struct rnh *rnh)
{
	return zebra_rnh_question(CHECK_FLAG(rnh->flags, ZEBRA_NHT_CONNECTED),
				  CHECK_FLAG(rnh->flags, ZEBRA_NHT_RESOLVE_VIA_DEFAULT));
}

/*
 * The order of a prefix's registrations, for the walks and the show: by what
 * the registration recorded when it was made, never by what the session says
 * now, as a HELLO can change that. The session and the question are the
 * identity, rnh_find() looks for these alone.
 */
static int rnh_rbtree_cmp(const struct rnh *rnh1, const struct rnh *rnh2)
{
	int cmp;

	cmp = numcmp(rnh1->client_proto, rnh2->client_proto);
	if (cmp)
		return cmp;
	cmp = numcmp(rnh1->client_instance, rnh2->client_instance);
	if (cmp)
		return cmp;
	cmp = numcmp((uintptr_t)rnh1->client, (uintptr_t)rnh2->client);
	if (cmp)
		return cmp;
	return numcmp(rnh_question(rnh1), rnh_question(rnh2));
}

/* Declare the hash implementation - this stays private to zebra_rnh.c */
DECLARE_RBTREE_UNIQ(rnh_rbtree, struct rnh, rnh_rbtree_item, rnh_rbtree_cmp);

/* A session's registration of a question, by a walk over the prefix's few */
static struct rnh *rnh_find(struct rnh_container *rnhc, const struct zserv *client,
			    uint8_t question)
{
	struct rnh *rnh;

	frr_each (rnh_rbtree, &rnhc->rnh_rbtree, rnh)
		if (rnh->client == client && rnh_question(rnh) == question)
			return rnh;
	return NULL;
}

FRR_PROFILE_KEY(resolve_via_default_ipv4, FRR_PROFILE_BOOL,
		"/frr-vrf:vrf/frr-router:router/next-hop-tracking/ipv4-resolve-via-default");
FRR_PROFILE_KEY(resolve_via_default_ipv6, FRR_PROFILE_BOOL,
		"/frr-vrf:vrf/frr-router:router/next-hop-tracking/ipv6-resolve-via-default");

/*
 * Next hops and routes follow the resolve-via-default value of each VRF and
 * family: its leaf, unset the active profile's. Both change within a
 * transaction in any order, so neither the leaf's callback nor the profile
 * evaluates by itself: at the end of a transaction, and at a profile change
 * outside one, every VRF whose value differs from the one it was last
 * evaluated with is evaluated once. That is its next hop tracking of both
 * SAFIs, and every route, as a route's recursive next hop may be in this
 * VRF and family (a route of another VRF, an IPv4 route over an IPv6
 * gateway) and nobody tracks it.
 */
static int zebra_rnh_resolve_via_default_sync(void)
{
	struct vrf *vrf;
	struct zebra_vrf *zvrf;
	bool changed = false;
	bool now;
	afi_t afi;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		zvrf = vrf->info;
		if (!zvrf)
			continue;
		for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
			now = rnh_resolve_via_default(zvrf, afi2family(afi));
			if (now == zvrf->rnh_default_evaluated[afi])
				continue;
			zvrf->rnh_default_evaluated[afi] = now;
			changed = true;
			zebra_evaluate_rnh(zvrf, afi, 0, NULL, SAFI_UNICAST);
			zebra_evaluate_rnh(zvrf, afi, 0, NULL, SAFI_MULTICAST);
		}
	}
	if (changed)
		rib_update(RIB_UPDATE_OTHER, ZEBRA_ROUTE_ALL);
	return 0;
}

void zebra_rnh_init(void)
{
	hook_register(zserv_client_close, zebra_client_cleanup_rnh);
	hook_register(frr_defaults_change, zebra_rnh_resolve_via_default_sync);
	hook_register(nb_transaction_end, zebra_rnh_resolve_via_default_sync);
}

static inline struct route_table *get_rnh_table(vrf_id_t vrfid, afi_t afi,
						safi_t safi)
{
	struct zebra_vrf *zvrf;
	struct route_table *t = NULL;

	zvrf = zebra_vrf_lookup_by_id(vrfid);
	if (zvrf) {
		if (safi == SAFI_UNICAST)
			t = zvrf->rnh_table[afi];
		else if (safi == SAFI_MULTICAST)
			t = zvrf->rnh_table_multicast[afi];
	}

	return t;
}

/* The node of the table a registration is tracked at, locked, or NULL */
static struct route_node *rnh_tracked_at(const struct rnh *rnh, struct route_table *table)
{
	const struct rnh_silent *silent = rnh_silent_of(rnh);

	return route_node_match(table, silent ? &silent->at : &rnh->resolved_route);
}

static void zebra_rnh_remove_from_routing_table(struct rnh *rnh)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(rnh->vrf_id);
	struct route_table *table;
	struct route_node *rn;
	rib_dest_t *dest;

	if (!zvrf)
		return;

	table = zvrf->table[rnh->afi][rnh->safi];
	if (!table)
		return;

	rn = rnh_tracked_at(rnh, table);
	if (!rn)
		return;

	if (IS_ZEBRA_DEBUG_NHT_DETAILED)
		zlog_debug("%s: (%s:%u:%u)%pRN removed from tracking on (%s:%u:%u)%pRN",
			   __func__, zvrf_name(zvrf), rnh->vrf_id, zvrf->table_id,
			   rnh->node, zvrf_name(zvrf), rnh->vrf_id, zvrf->table_id,
			   rn);

	dest = rib_dest_from_rnode(rn);
	rnh_list_del(&dest->nht, rnh);
	route_unlock_node(rn);
}

static void zebra_rnh_store_in_routing_table(struct rnh *rnh)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(rnh->vrf_id);
	struct route_table *table;
	struct route_node *rn;
	rib_dest_t *dest;

	if (!zvrf)
		return;

	table = zvrf->table[rnh->afi][rnh->safi];
	if (!table)
		return;

	rn = rnh_tracked_at(rnh, table);
	if (!rn)
		return;

	if (IS_ZEBRA_DEBUG_NHT_DETAILED)
		zlog_debug("%s: (%s:%u:%u)%pRN added for tracking on (%s:%u:%u)%pRN",
			   __func__, zvrf_name(zvrf), rnh->vrf_id, zvrf->table_id,
			   rnh->node, zvrf_name(zvrf), rnh->vrf_id, zvrf->table_id,
			   rn);

	dest = rib_dest_from_rnode(rn);
	rnh_list_add_tail(&dest->nht, rnh);
	route_unlock_node(rn);
}

/* Nothing can be said about what rn covers: the registration waits there. */
static void rnh_silent_begin(struct rnh *rnh, const struct route_node *rn, bool owed)
{
	struct rnh_silent *silent = rnh_silent_of(rnh);

	zebra_rnh_remove_from_routing_table(rnh);
	if (!silent) {
		silent = XCALLOC(MTYPE_RNH_SILENT, sizeof(*silent));
		silent->rnh = rnh;
		rnh_silents_add(&rnh_silents, silent);
	}
	prefix_copy(&silent->at, &rn->p);
	silent->owed |= owed;
	zebra_rnh_store_in_routing_table(rnh);

	if (IS_ZEBRA_DEBUG_NHT)
		zlog_debug("(%u)%pRN: nothing to say to client %s while %pRN is with the dataplane",
			   rnh->vrf_id, rnh->node, zebra_route_string(rnh->client_proto), rn);
}

/* It is tracked again where its last answer is from. */
static void rnh_silent_end(struct rnh *rnh)
{
	struct rnh_silent *silent = rnh_silent_of(rnh);

	if (!silent)
		return;
	zebra_rnh_remove_from_routing_table(rnh);
	rnh_silents_del(&rnh_silents, silent);
	XFREE(MTYPE_RNH_SILENT, silent);
	zebra_rnh_store_in_routing_table(rnh);
}

struct zebra_rnh_ask_step zebra_rnh_ask_step(struct zebra_rnh_asked asked,
					     enum zebra_rnh_ask_event ev, uint8_t question)
{
	struct zebra_rnh_ask_step step = { .next = asked, .answer = ZEBRA_RNH_ANSWER_NONE };

	switch (ev) {
	case ZEBRA_RNH_ASK_REGISTER:
		step.answer = asked.last == question ? ZEBRA_RNH_ANSWER_DIRECT
						     : ZEBRA_RNH_ANSWER_WHOLE;
		step.next.registered |= question;
		step.next.last = question;
		break;
	case ZEBRA_RNH_ASK_UNREGISTER:
		step.next.registered &= ~question;
		step.next.last = 0;
		break;
	case ZEBRA_RNH_ASK_EVENT_MAX:
		assert(!"not an event");
	}
	return step;
}

struct rnh *zebra_add_rnh(struct prefix *p, vrf_id_t vrfid, safi_t safi, struct zserv *client,
			  bool connected, bool resolve_via_default)
{
	struct route_table *table;
	struct route_node *rn;
	struct rnh *rnh = NULL;
	struct rnh_container *rnhc = NULL;
	afi_t afi = family2afi(p->family);

	if (IS_ZEBRA_DEBUG_NHT) {
		struct vrf *vrf = vrf_lookup_by_id(vrfid);

		struct zebra_vrf *zvrf = vrf ? vrf->info : NULL;

		zlog_debug("Add RNH (%s:%u:%u)%pFX for safi: %u, client: %s", VRF_LOGNAME(vrf),
			   vrfid, zvrf ? zvrf->table_id : 0, p, safi,
			   client ? zebra_route_string(client->proto) : "pseudowire");
	}

	table = get_rnh_table(vrfid, afi, safi);
	if (!table) {
		struct vrf *vrf = vrf_lookup_by_id(vrfid);

		flog_warn(EC_ZEBRA_RNH_NO_TABLE, "%s(%u): Add RNH %pFX - table not found",
			  VRF_LOGNAME(vrf), vrfid, p);
		return NULL;
	}

	/* Make it sure prefixlen is applied to the prefix. */
	apply_mask(p);

	/* Lookup (or add) route node.*/
	rn = route_node_get(table, p);

	if (!rn->info) {
		/* Create a new container for this prefix */
		rnhc = XCALLOC(MTYPE_RNH_CONTAINER, sizeof(struct rnh_container));
		rnh_rbtree_init(&rnhc->rnh_rbtree);
		rn->info = rnhc;
		route_lock_node(rn);
	} else {
		rnhc = rn->info;
	}

	/* Use sentinel client for pseudowires (NULL client pointer) */
	struct zserv *lookup_client = client ? client : PSEUDOWIRE_CLIENT;

	/* Now look for this client's rnh of the question */
	rnh = rnh_find(rnhc, lookup_client, zebra_rnh_question(connected, resolve_via_default));

	if (!rnh) {
		/* Create new rnh, its place in the order complete before the insert */
		rnh = XCALLOC(MTYPE_RNH, sizeof(struct rnh));

		/*
		 * The resolved route is already 0.0.0.0/0 or
		 * 0::0/0 due to the calloc right above, but
		 * we should set the family so that future
		 * comparisons can just be done
		 */
		rnh->resolved_route.family = p->family;
		rnh->client = lookup_client;
		/* the pseudowires' registration is the last one of its prefix */
		rnh->client_proto = client ? client->proto : UINT8_MAX;
		rnh->client_instance = client ? client->instance : 0;
		if (connected)
			SET_FLAG(rnh->flags, ZEBRA_NHT_CONNECTED);
		if (resolve_via_default)
			SET_FLAG(rnh->flags, ZEBRA_NHT_RESOLVE_VIA_DEFAULT);
		rnh->vrf_id = vrfid;
		rnh->seqno = 0;
		rnh->afi = afi;
		rnh->safi = safi;
		rnh->zebra_pseudowire_list = list_new();
		rnh->node = rn;
		rnh->filtered = false;

		/* Add to hash */
		rnh_rbtree_add(&rnhc->rnh_rbtree, rnh);

		zebra_rnh_store_in_routing_table(rnh);
	}

	route_unlock_node(rn);
	return rnh;
}

/* The registrations of a prefix, NULL without one. The mask of p is applied. */
static struct rnh_container *rnh_container_lookup(struct prefix *p, vrf_id_t vrfid, safi_t safi)
{
	struct route_table *table;
	struct route_node *rn;

	table = get_rnh_table(vrfid, family2afi(PREFIX_FAMILY(p)), safi);
	if (!table)
		return NULL;

	/* Make it sure prefixlen is applied to the prefix. */
	apply_mask(p);

	/* Lookup route node.*/
	rn = route_node_lookup(table, p);
	if (!rn)
		return NULL;

	route_unlock_node(rn);
	return rn->info;
}

struct rnh *zebra_lookup_rnh(struct prefix *p, vrf_id_t vrfid, safi_t safi, struct zserv *client,
			     bool connected, bool resolve_via_default)
{
	struct rnh_container *rnhc = rnh_container_lookup(p, vrfid, safi);

	if (!rnhc)
		return NULL;

	/* Use sentinel client for pseudowires (NULL client pointer) */
	return rnh_find(rnhc, client ? client : PSEUDOWIRE_CLIENT,
			zebra_rnh_question(connected, resolve_via_default));
}

enum zebra_rnh_ask_answer zebra_rnh_ask(struct prefix *p, vrf_id_t vrfid, safi_t safi,
					const struct zserv *client, enum zebra_rnh_ask_event ev,
					bool connected, bool resolve_via_default)
{
	struct rnh_container *rnhc = rnh_container_lookup(p, vrfid, safi);
	struct zebra_rnh_asked asked = {};
	struct zebra_rnh_ask_step step;
	struct rnh *rnh;

	if (rnhc)
		frr_each (rnh_rbtree, &rnhc->rnh_rbtree, rnh) {
			if (rnh->client != client)
				continue;
			asked.registered |= rnh_question(rnh);
			if (rnh->asked_last)
				asked.last = rnh_question(rnh);
		}

	step = zebra_rnh_ask_step(asked, ev, zebra_rnh_question(connected, resolve_via_default));

	if (rnhc)
		frr_each (rnh_rbtree, &rnhc->rnh_rbtree, rnh)
			if (rnh->client == client)
				rnh->asked_last = rnh_question(rnh) == step.next.last;
	return step.answer;
}

/*
 * The pseudowires that track rnh stop tracking it: it goes, and their
 * pointer to it with it.
 */
static void zebra_rnh_release_pseudowires(struct rnh *rnh)
{
	struct listnode *node;
	struct zebra_pw *pw;

	for (ALL_LIST_ELEMENTS_RO(rnh->zebra_pseudowire_list, node, pw))
		pw->rnh = NULL;
	list_delete(&rnh->zebra_pseudowire_list);
}

void zebra_free_rnh(struct rnh *rnh)
{
	struct zebra_vrf *zvrf;
	struct route_table *table;

	rnh_silent_end(rnh);
	zebra_rnh_remove_from_routing_table(rnh);
	rnh->flags |= ZEBRA_NHT_DELETED;
	zebra_rnh_release_pseudowires(rnh);

	zvrf = zebra_vrf_lookup_by_id(rnh->vrf_id);
	if (zvrf) {
		table = zvrf->table[family2afi(rnh->resolved_route.family)][rnh->safi];

		if (table) {
			struct route_node *rern;

			rern = route_node_match(table, &rnh->resolved_route);
			if (rern) {
				rib_dest_t *dest;

				dest = rib_dest_from_rnode(rern);
				rnh_list_del(&dest->nht, rnh);
				route_unlock_node(rern);
			}
		}
	}
	free_state(rnh->vrf_id, rnh->state, rnh->node);
	XFREE(MTYPE_RNH_PLACE, rnh->place);
	XFREE(MTYPE_RNH, rnh);
}

static void zebra_delete_rnh(struct rnh *rnh)
{
	struct route_node *rn;
	struct rnh_container *rnhc;

	if (!list_isempty(rnh->zebra_pseudowire_list))
		return;

	if ((rnh->flags & ZEBRA_NHT_DELETED) || !(rn = rnh->node))
		return;

	if (IS_ZEBRA_DEBUG_NHT) {
		struct vrf *vrf = vrf_lookup_by_id(rnh->vrf_id);
		struct zebra_vrf *zvrf = vrf ? vrf->info : NULL;

		zlog_debug("(%s:%u:%u)%pRN: Del RNH for client %s", VRF_LOGNAME(vrf),
			   rnh->vrf_id, zvrf ? zvrf->table_id : 0, rnh->node,
			   rnh->client ? zebra_route_string(rnh->client->proto) : "pseudowire");
	}

	/* Remove from hash */
	rnhc = rn->info;
	if (rnhc && rnh->client)
		rnh_rbtree_del(&rnhc->rnh_rbtree, rnh);

	zebra_free_rnh(rnh);

	/* If hash is now empty, free the container */
	if (rnhc && rnh_rbtree_count(&rnhc->rnh_rbtree) == 0) {
		rnh_rbtree_fini(&rnhc->rnh_rbtree);
		XFREE(MTYPE_RNH_CONTAINER, rnhc);
		rn->info = NULL;
		route_unlock_node(rn);
	} else if (!rnhc)
		route_unlock_node(rn);
}

/*
 * A register's lifetime id, stored in the registration whether it is new or
 * not. The flags are the registration's question and never change.
 */
void zebra_rnh_register_set(struct rnh *rnh, uint64_t id)
{
	rnh->id = id;
}

/*
 * Answer the registering client from the stored state of its registration:
 * the answer an evaluation gave or would give, through the client's
 * route-map as there. Without a state it is an empty nexthop group, but for
 * one that nothing can be said to now: that is owed its answer.
 */
void zebra_add_rnh_client(struct rnh *rnh, struct zserv *client, struct zebra_vrf *zvrf)
{
	struct rnh_silent *silent = rnh_silent_of(rnh);

	if (IS_ZEBRA_DEBUG_NHT)
		zlog_debug("(%s:%u:%u)%pRN: Client %s registers for RNH", VRF_LOGNAME(zvrf->vrf),
			   zvrf_id(zvrf), zvrf->table_id, rnh->node,
			   zebra_route_string(client->proto));

	/* Each rnh now has a single client, so just verify it matches */
	assert(rnh->client == client);

	if (silent && !rnh->state) {
		silent->owed = true;
		return;
	}

	/*
	 * We always need to respond with known information,
	 * currently multiple daemons expect this behavior
	 */
	zebra_rnh_notify_protocol_clients(zvrf, rnh->afi, rnh->node, rnh,
					  rnh->state ? &rnh->resolved_route : NULL, rnh->state);
}

void zebra_remove_rnh_client(struct rnh *rnh, struct zserv *client)
{
	if (IS_ZEBRA_DEBUG_NHT) {
		struct vrf *vrf = vrf_lookup_by_id(rnh->vrf_id);
		struct zebra_vrf *zvrf = vrf ? vrf->info : NULL;

		zlog_debug("Client %s unregisters for RNH (%s:%u:%u)%pRN",
			   zebra_route_string(client->proto), VRF_LOGNAME(vrf),
			   vrf ? vrf->vrf_id : rnh->vrf_id,
			   zvrf ? zvrf->table_id : 0, rnh->node);
	}

	/* Verify this is the right client */
	if (rnh->client != client) {
		flog_err(EC_ZEBRA_RNH_NO_TABLE, "Attempt to remove wrong client from rnh");
		return;
	}

	zebra_delete_rnh(rnh);
}

/* XXX move this utility function elsewhere? */
static void addr2hostprefix(int af, const union g_addr *addr,
			    struct prefix *prefix)
{
	switch (af) {
	case AF_INET:
		prefix->family = AF_INET;
		prefix->prefixlen = IPV4_MAX_BITLEN;
		prefix->u.prefix4 = addr->ipv4;
		break;
	case AF_INET6:
		prefix->family = AF_INET6;
		prefix->prefixlen = IPV6_MAX_BITLEN;
		prefix->u.prefix6 = addr->ipv6;
		break;
	default:
		memset(prefix, 0, sizeof(*prefix));
		zlog_warn("%s: unknown address family %d", __func__, af);
		break;
	}
}

void zebra_register_rnh_pseudowire(vrf_id_t vrf_id, struct zebra_pw *pw,
				   bool *nht_exists)
{
	struct prefix nh;
	struct rnh *rnh;
	struct zebra_vrf *zvrf;

	*nht_exists = false;

	zvrf = zebra_vrf_lookup_by_id(vrf_id);
	if (!zvrf)
		return;

	addr2hostprefix(pw->af, &pw->nexthop, &nh);
	/* Pseudowires use NULL client */
	rnh = zebra_add_rnh(&nh, vrf_id, SAFI_UNICAST, NULL, false, false);
	if (!rnh)
		return;

	/* a pseudowire tracks one nexthop: the one of its neighbor before goes */
	if (pw->rnh && pw->rnh != rnh)
		zebra_deregister_rnh_pseudowire(vrf_id, pw);

	if (!listnode_lookup(rnh->zebra_pseudowire_list, pw)) {
		listnode_add(rnh->zebra_pseudowire_list, pw);
		pw->rnh = rnh;
		zebra_evaluate_rnh(zvrf, family2afi(pw->af), 1, &nh,
				   SAFI_UNICAST);
	} else
		*nht_exists = true;
}

void zebra_deregister_rnh_pseudowire(vrf_id_t vrf_id, struct zebra_pw *pw)
{
	struct rnh *rnh;

	rnh = pw->rnh;
	if (!rnh)
		return;

	listnode_delete(rnh->zebra_pseudowire_list, pw);
	pw->rnh = NULL;

	zebra_delete_rnh(rnh);
}

int zebra_rnh_iterate_prefix(struct prefix *p, vrf_id_t vrfid, safi_t safi, rnh_iter_cb cb,
			     void *ctx)
{
	struct rnh_container *rnhc = rnh_container_lookup(p, vrfid, safi);
	struct rnh *rnh;
	int count = 0;

	if (!rnhc)
		return 0;

	/* Iterate through all RNHs in the container */
	frr_each (rnh_rbtree, &rnhc->rnh_rbtree, rnh) {
		count++;
		if (cb(rnh, ctx) != 0)
			break;
	}

	return count;
}

/* Clear the NEXTHOP_FLAG_RNH_FILTERED flags on all nexthops
 */
static void zebra_rnh_clear_nexthop_rnh_filters(struct route_entry *re)
{
	struct nexthop *nexthop;

	if (re) {
		for (nexthop = re->nhe->nhg.nexthop; nexthop;
		     nexthop = nexthop->next) {
			UNSET_FLAG(nexthop->flags, NEXTHOP_FLAG_RNH_FILTERED);
		}
	}
}

/* Apply the NHT route-map for a client to the route (and nexthops)
 * resolving a NH.
 */
static int zebra_rnh_apply_nht_rmap(afi_t afi, struct zebra_vrf *zvrf,
				    const struct prefix *resolving, struct route_entry *re,
				    int proto)
{
	int at_least_one = 0;
	struct nexthop *nexthop;
	route_map_result_t ret;

	if (resolving && re) {
		for (nexthop = re->nhe->nhg.nexthop; nexthop;
		     nexthop = nexthop->next) {
			ret = zebra_nht_route_map_check(afi, proto, resolving, zvrf, re, nexthop);
			if (ret != RMAP_DENYMATCH)
				at_least_one++; /* at least one valid NH */
			else {
				SET_FLAG(nexthop->flags,
					 NEXTHOP_FLAG_RNH_FILTERED);
			}
		}
	}
	return (at_least_one);
}

/*
 * Notify the client for this RNH: about a change, or at its register.
 * resolving is the prefix of the resolving route, NULL without one.
 */
static void zebra_rnh_notify_protocol_clients(struct zebra_vrf *zvrf, afi_t afi,
					      struct route_node *nrn, struct rnh *rnh,
					      const struct prefix *resolving,
					      struct route_entry *re)
{
	struct zserv *client;
	int num_resolving_nh;

	client = rnh->client;
	if (!client)
		return;

	if (IS_ZEBRA_DEBUG_NHT) {
		if (resolving && re) {
			zlog_debug("(%s:%u:%u)%pRN: NH resolved over route (%s:%u:%u)%pFX for client %s",
				   VRF_LOGNAME(zvrf->vrf), zvrf->vrf->vrf_id, zvrf->table_id, nrn,
				   VRF_LOGNAME(zvrf->vrf), zvrf->vrf->vrf_id, zvrf->table_id,
				   resolving, zebra_route_string(client->proto));
		} else
			zlog_debug("(%s:%u:%u)%pRN: NH has become unresolved for client %s",
				   VRF_LOGNAME(zvrf->vrf), zvrf->vrf->vrf_id,
				   zvrf->table_id, nrn,
				   zebra_route_string(client->proto));
	}

	if (resolving && re) {
		/* Apply route-map for this client to route resolving
		 * this nexthop to see if it is filtered or not.
		 */
		zebra_rnh_clear_nexthop_rnh_filters(re);
		num_resolving_nh = zebra_rnh_apply_nht_rmap(afi, zvrf, resolving, re,
							    client->proto);
		if (num_resolving_nh)
			rnh->filtered = false;
		else
			rnh->filtered = true;

		if (IS_ZEBRA_DEBUG_NHT)
			zlog_debug("(%s:%u:%u)%pRN: Notifying client %s about NH %s",
				   VRF_LOGNAME(zvrf->vrf), zvrf->vrf->vrf_id,
				   zvrf->table_id, nrn,
				   zebra_route_string(client->proto),
				   num_resolving_nh ? "" : "(filtered by route-map)");
	} else {
		rnh->filtered = false;
		if (IS_ZEBRA_DEBUG_NHT)
			zlog_debug("(%s:%u:%u)%pRN: Notifying client %s about NH (unreachable)",
				   VRF_LOGNAME(zvrf->vrf), zvrf->vrf->vrf_id,
				   zvrf->table_id, nrn,
				   zebra_route_string(client->proto));
	}

	zebra_send_rnh_update(rnh, client, zvrf->vrf->vrf_id, 0, ZAPI_NHT_PRODUCER_RIB);

	if (re)
		zebra_rnh_clear_nexthop_rnh_filters(re);
}

/*
 * Utility to determine whether a candidate nexthop is useable. We make this
 * check in a couple of places, so this is a single home for the logic we
 * use.
 */

static const int RNH_INVALID_NH_FLAGS = (NEXTHOP_FLAG_RECURSIVE |
					 NEXTHOP_FLAG_DUPLICATE |
					 NEXTHOP_FLAG_RNH_FILTERED);

bool rnh_nexthop_valid(const struct route_entry *re, const struct nexthop *nh)
{
	return (CHECK_FLAG(re->status, ROUTE_ENTRY_INSTALLED)
		&& CHECK_FLAG(nh->flags, NEXTHOP_FLAG_ACTIVE)
		&& !CHECK_FLAG(nh->flags, RNH_INVALID_NH_FLAGS));
}

/*
 * True when this nexthop's gateway is the address being tracked.
 * Interface and blackhole nexthops have no gateway.
 */
static bool rnh_nexthop_gate_is_tracked(const struct nexthop *nh, const struct prefix *tracked)
{
	switch (nh->type) {
	case NEXTHOP_TYPE_IPV4:
	case NEXTHOP_TYPE_IPV4_IFINDEX:
		return tracked->family == AF_INET &&
		       IPV4_ADDR_SAME(&nh->gate.ipv4, &tracked->u.prefix4);
	case NEXTHOP_TYPE_IPV6:
	case NEXTHOP_TYPE_IPV6_IFINDEX:
		return tracked->family == AF_INET6 &&
		       IPV6_ADDR_SAME(&nh->gate.ipv6, &tracked->u.prefix6);
	case NEXTHOP_TYPE_IFINDEX:
	case NEXTHOP_TYPE_BLACKHOLE:
		break;
	}

	return false;
}

/*
 * Determine whether an re's nexthops are valid for tracking.
 *
 * nexthop_active() will not resolve a route over itself unless that match
 * is a host route, and it does not apply that check to a cross-VRF nexthop.
 * The same rule applies here for a host registration: a non-host route whose
 * gateway is the tracked address, in the same VRF as the route, depends on
 * the nexthop it would be asked to prove. That gateway, and resolved children
 * reached through it, are skipped in this walk. A gateway in another VRF, or
 * an ECMP member with a different gateway, can still resolve the tracked
 * address.
 *
 * Shorter registrations are masked down to their network address by
 * zebra_add_rnh(). A gateway equal to that network address is a real nexthop,
 * so this comparison is not applied to them.
 */
static bool rnh_check_re_nexthops(const struct route_entry *re, const struct rnh *rnh,
				  const struct prefix *match)
{
	bool ret = false;
	bool saw_self = false;
	bool tracked_host;
	bool host_route;
	bool skip_children;
	const struct prefix *tracked = &rnh->node->p;
	const struct nexthop *nexthop = NULL;

	tracked_host = (tracked->family == AF_INET && tracked->prefixlen == IPV4_MAX_BITLEN) ||
		       (tracked->family == AF_INET6 && tracked->prefixlen == IPV6_MAX_BITLEN);
	host_route = (tracked->family == AF_INET && match->prefixlen == IPV4_MAX_BITLEN) ||
		     (tracked->family == AF_INET6 && match->prefixlen == IPV6_MAX_BITLEN);

	/* Check route's nexthops */
	skip_children = false;
	for (ALL_NEXTHOPS_PTR(zebra_nhg_forwards(re->nhe), nexthop)) {
		if (!nexthop->rparent) {
			skip_children = tracked_host && !host_route &&
					nexthop->vrf_id == re->vrf_id &&
					rnh_nexthop_gate_is_tracked(nexthop, tracked);
			if (skip_children) {
				saw_self = true;
				continue;
			}
		} else if (skip_children)
			continue;

		if (rnh_nexthop_valid(re, nexthop))
			break;
	}

	/* Check backup nexthops, if any. */
	if (nexthop == NULL && re->nhe->backup_info && re->nhe->backup_info->nhe) {
		skip_children = false;
		for (ALL_NEXTHOPS(re->nhe->backup_info->nhe->nhg, nexthop)) {
			if (!nexthop->rparent) {
				skip_children = tracked_host && !host_route &&
						nexthop->vrf_id == re->vrf_id &&
						rnh_nexthop_gate_is_tracked(nexthop, tracked);
				if (skip_children) {
					saw_self = true;
					continue;
				}
			} else if (skip_children)
				continue;

			if (rnh_nexthop_valid(re, nexthop))
				break;
		}
	}

	if (nexthop == NULL) {
		if (IS_ZEBRA_DEBUG_NHT_DETAILED) {
			if (saw_self)
				zlog_debug("        Route Entry %s matched against itself",
					   zebra_route_string(re->type));
			else
				zlog_debug("        Route Entry %s no nexthops",
					   zebra_route_string(re->type));
		}

		goto done;
	}

	/*
	 * Some special checks if registration asked for them.
	 * LOCAL routes are by their definition not CONNECTED
	 * and as such should not be considered here
	 */
	if (CHECK_FLAG(rnh->flags, ZEBRA_NHT_CONNECTED)) {
		if ((re->type == ZEBRA_ROUTE_CONNECT) ||
		    (re->type == ZEBRA_ROUTE_STATIC))
			ret = true;
	} else {
		ret = true;
	}

done:
	return ret;
}

enum zebra_rnh_entry_word zebra_rnh_entry_word(const struct zebra_rnh_entry *entry)
{
	if (!entry->selected || (entry->removed && !entry->uninstall))
		return ZEBRA_RNH_ENTRY_NOTHING;
	if (entry->installed)
		return ZEBRA_RNH_ENTRY_ANSWERS;
	/* what was told of the route before it holds, unless that went meanwhile */
	if (entry->queued && !entry->lost)
		return ZEBRA_RNH_ENTRY_SILENT;
	return entry->refused ? ZEBRA_RNH_ENTRY_KEPT : ZEBRA_RNH_ENTRY_NOTHING;
}

void zebra_rnh_node_result(struct zebra_rnh_node *node, bool entry, bool taken)
{
	if (!taken) {
		/* what is there is there still */
		node->refused = node->refused || (entry && node->has);
		return;
	}
	node->has = true;
	node->lost = false;
	node->passed = !entry;
	if (entry)
		node->refused = false;
}

/* What the entry of the node says about the prefixes the node covers */
static enum zebra_rnh_entry_word rnh_entry_word(const struct route_node *rn,
						const struct route_entry *re)
{
	const rib_dest_t *dest = rib_dest_from_rnode(rn);
	const struct zebra_rnh_entry entry = {
		.selected = CHECK_FLAG(re->flags, ZEBRA_FLAG_SELECTED | ZEBRA_FLAG_FIB_OVERRIDE),
		.removed = CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED),
		.uninstall = dest->selected_fib == re && !RIB_SYSTEM_ROUTE(re),
		.queued = CHECK_FLAG(re->status, ROUTE_ENTRY_QUEUED),
		.installed = CHECK_FLAG(re->status, ROUTE_ENTRY_INSTALLED),
		.refused = dest->kernel.refused && zebra_nhg_keeps_route(dest->kernel_nhe_id),
		.lost = dest->kernel.lost,
	};

	return zebra_rnh_entry_word(&entry);
}

/*
 * What an entry says of itself is what its owner wants. The kernel can have the
 * route of before: then the answer is of that, and so is the word.
 */
enum zapi_nht_source zebra_rnh_source(const struct route_node *rn, const struct route_entry *re)
{
	if (re->type != ZEBRA_ROUTE_BGP)
		return ZAPI_NHT_SOURCE_NO;
	if (re->session == RIB_SESSION_KERNEL)
		return ZAPI_NHT_SOURCE_UNKNOWN;
	return rib_dest_from_rnode(rn)->kernel_source ? ZAPI_NHT_SOURCE_YES : ZAPI_NHT_SOURCE_NO;
}

/*
 * Determine appropriate route (route entry) resolving a tracked
 * nexthop, and its node. Without one *silent, where it is asked for, is the
 * node nothing can be said about, or NULL: then there is no route.
 */
static struct route_entry *
zebra_rnh_resolve_nexthop_entry(struct zebra_vrf *zvrf, afi_t afi, struct route_node *nrn,
				const struct rnh *rnh, struct route_node **prn,
				struct route_node **silent, struct route_node **kept)
{
	enum zebra_rnh_entry_word word;
	struct route_table *route_table;
	struct route_node *rn;
	struct route_entry *re;

	*prn = NULL;
	if (silent)
		*silent = NULL;
	if (kept)
		*kept = NULL;

	route_table = zvrf->table[afi][rnh->safi];
	if (!route_table)
		return NULL;

	rn = route_node_match(route_table, &nrn->p);
	if (!rn)
		return NULL;

	/* Unlock route node - we don't need to lock when walking the tree. */
	route_unlock_node(rn);

	/* While resolving nexthops, we may need to walk up the tree from the
	 * most-specific match. Do similar logic as in zebra_rib.c
	 */
	while (rn) {
		bool node_is_silent = false, node_is_kept = false;

		if (IS_ZEBRA_DEBUG_NHT_DETAILED)
			zlog_debug("%s: (%s:%u:%u)%pRN Possible Match to (%s:%u:%u)%pRN",
				   __func__, VRF_LOGNAME(zvrf->vrf), rnh->vrf_id,
				   zvrf->table_id, rnh->node, VRF_LOGNAME(zvrf->vrf),
				   rnh->vrf_id, zvrf->table_id, rn);

		/* Do not resolve over default route unless allowed &&
		 * match route to be exact if so specified
		 */
		if (is_default_prefix(&rn->p)
		    && (!CHECK_FLAG(rnh->flags, ZEBRA_NHT_RESOLVE_VIA_DEFAULT)
			&& !rnh_resolve_via_default(zvrf, rn->p.family))) {
			if (IS_ZEBRA_DEBUG_NHT_DETAILED)
				zlog_debug(
					"        Not allowed to resolve through default prefix: rnh->resolve_via_default: %u",
					CHECK_FLAG(
						rnh->flags,
						ZEBRA_NHT_RESOLVE_VIA_DEFAULT));
			return NULL;
		}

		/* Identify appropriate route entry. */
		RNODE_FOREACH_RE (rn, re) {
			word = rnh_entry_word(rn, re);
			if (word != ZEBRA_RNH_ENTRY_ANSWERS) {
				if (IS_ZEBRA_DEBUG_NHT_DETAILED)
					zlog_debug("        Route Entry %s %s",
						   zebra_route_string(re->type),
						   word == ZEBRA_RNH_ENTRY_SILENT
							   ? "is with the dataplane"
						   : word == ZEBRA_RNH_ENTRY_KEPT
							   ? "was refused, the kernel has another"
							   : "removed, !selected or !installed");
				if (word == ZEBRA_RNH_ENTRY_SILENT)
					node_is_silent = true;
				if (word == ZEBRA_RNH_ENTRY_KEPT)
					node_is_kept = true;
				continue;
			}

			/* Just being SELECTED isn't quite enough - must
			 * have an installed nexthop to be useful. A route
			 * reached only through the tracked gateway is not.
			 */
			if (!rnh_check_re_nexthops(re, rnh, &rn->p))
				continue;

			break;
		}

		/* Route entry found, we're done; else, walk up the tree. */
		if (re) {
			*prn = rn;
			return re;
		} else if (node_is_silent) {
			if (silent)
				*silent = rn;
			return NULL;
		} else if (node_is_kept) {
			if (kept)
				*kept = rn;
			return NULL;
		} else {
			/* Resolve the nexthop recursively by finding matching
			 * route with lower prefix length
			 */
			rn = rn->parent;
		}
	}

	return NULL;
}

static void zebra_rnh_process_pseudowires(vrf_id_t vrfid, struct rnh *rnh)
{
	struct zebra_pw *pw;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(rnh->zebra_pseudowire_list, node, pw))
		zebra_pw_update(pw);
}

/*
 * See if a tracked nexthop entry has undergone any change, and if so,
 * take appropriate action; this involves notifying any clients and/or
 * scheduling dependent static routes for processing.
 */
/* the last number that an answer was given */
static uint32_t rnh_changes;

/* Everybody who is on the registration hears what it has: the client, or the pseudowires */
static void rnh_tell(struct zebra_vrf *zvrf, afi_t afi, struct route_node *nrn, struct rnh *rnh)
{
	const struct prefix *resolving = rnh->state ? &rnh->resolved_route : NULL;

	zebra_rnh_notify_protocol_clients(zvrf, afi, nrn, rnh, resolving, rnh->state);
	zebra_rnh_process_pseudowires(zvrf->vrf->vrf_id, rnh);
}

/* Where the addresses are that a route leads to: a connected one has one device */
static void rnh_place_now(const struct route_entry *re, struct zapi_nht_place *place)
{
	const struct nexthop *nh;
	const struct interface *ifp;

	memset(place, 0, sizeof(*place));
	if (!re || re->type != ZEBRA_ROUTE_CONNECT)
		return;
	nh = zebra_nhg_forwards(re->nhe)->nexthop;
	ifp = nh ? if_lookup_by_index(nh->ifindex, nh->vrf_id) : NULL;
	if (ifp)
		zneigh_place_of(ifp, place);
}

static bool rnh_place_is(const struct rnh *rnh, const struct zapi_nht_place *place)
{
	return rnh->place ? zapi_nht_place_same(rnh->place, place)
			  : place->kind == ZAPI_NHT_PLACE_NONE;
}

static void rnh_place_set(struct rnh *rnh, const struct zapi_nht_place *place)
{
	if (rnh_place_is(rnh, place))
		return;
	XFREE(MTYPE_RNH_PLACE, rnh->place);
	if (place->kind != ZAPI_NHT_PLACE_NONE)
		rnh->place = XMALLOC(MTYPE_RNH_PLACE, sizeof(*place));
	if (rnh->place)
		*rnh->place = *place;
}

static void zebra_rnh_eval_nexthop_entry(struct zebra_vrf *zvrf, afi_t afi,
					 int force, struct route_node *nrn,
					 struct rnh *rnh,
					 struct route_node *prn,
					 struct route_entry *re)
{
	const struct prefix *resolving = prn ? &prn->p : NULL;
	const enum zapi_nht_source source = re ? zebra_rnh_source(prn, re) : ZAPI_NHT_SOURCE_NO;
	struct zapi_nht_place place;
	int state_changed = 0;

	rnh_place_now(re, &place);

	/* If we're resolving over a different route, resolution has changed or
	 * the resolving route has some change (e.g., metric), there is a state
	 * change.
	 */
	zebra_rnh_remove_from_routing_table(rnh);
	if (!prefix_same(&rnh->resolved_route, resolving)) {
		if (resolving)
			prefix_copy(&rnh->resolved_route, resolving);
		else {
			/*
			 * Just quickly store the family of the resolved
			 * route so that we can reset it in a second here
			 */
			int family = rnh->resolved_route.family;

			memset(&rnh->resolved_route, 0, sizeof(struct prefix));
			rnh->resolved_route.family = family;
		}

		rnh->change = ++rnh_changes;
		copy_state(rnh, re, nrn);
		state_changed = 1;
	} else if (compare_state(re, rnh->state) || source != rnh->source ||
		   !rnh_place_is(rnh, &place)) {
		/* the metric and the place are the client's to compare */
		if (!re || !rnh->state || !compare_valid_nexthops(re, rnh->state))
			rnh->change = ++rnh_changes;
		copy_state(rnh, re, nrn);
		state_changed = 1;
	}
	rnh->source = source;
	rnh_place_set(rnh, &place);
	zebra_rnh_store_in_routing_table(rnh);

	if (state_changed || force ||
	    (re && CHECK_FLAG(re->status, ROUTE_ENTRY_SEND_NHT_REMOVAL))) {
		if (re && CHECK_FLAG(re->status, ROUTE_ENTRY_SEND_NHT_REMOVAL)) {
			struct rnh rnh_empty = *rnh;

			rnh_empty.state = NULL;
			zebra_rnh_notify_protocol_clients(zvrf, afi, nrn, &rnh_empty, resolving,
							  NULL);
		}
		rnh_tell(zvrf, afi, nrn, rnh);
	}
}

enum zebra_rnh_look_step zebra_rnh_look_step(const struct zebra_rnh_look *look)
{
	if (look->silent)
		return ZEBRA_RNH_LOOK_WAIT;
	/* it can last, so a question that is asked again is not left waiting */
	if (look->kept && look->same)
		return look->force || look->owed ? ZEBRA_RNH_LOOK_REPEAT : ZEBRA_RNH_LOOK_NOTHING;
	if (look->force || look->owed)
		return ZEBRA_RNH_LOOK_TELL;
	if (!look->resolved && !look->answered)
		return ZEBRA_RNH_LOOK_NOTHING;
	return ZEBRA_RNH_LOOK_COMPARE;
}

/* Evaluate one registration */
/*
 * The kernel has the route of the last answer, behind a refused one. The group of
 * it can have got other members since, or lost some. True if that is so.
 */
static bool rnh_kept_changed(struct rnh *rnh, const struct route_node *kept)
{
	const struct nexthop_group *nhg =
		zebra_nhg_route_goes_by(rib_dest_from_rnode(kept)->kernel_nhe_id);
	struct route_entry is = *rnh->state;
	struct nhg_hash_entry nhe = *rnh->state->nhe;

	if (!nhg)
		return false;
	nhe.nhg.nexthop = nhg->nexthop;
	is.nhe = &nhe;
	if (compare_valid_nexthops(&is, rnh->state))
		return false;
	state_goes_by(rnh->state, nhg);
	rnh->change = ++rnh_changes;
	return true;
}

static void zebra_rnh_evaluate_one(struct zebra_vrf *zvrf, afi_t afi, int force,
				   struct route_node *nrn, struct rnh *rnh)
{
	const struct rnh_silent *was_silent = rnh_silent_of(rnh);
	struct route_node *prn, *silent, *kept;
	struct route_entry *re;
	struct zebra_rnh_look look;
	bool changed;
	enum zebra_rnh_look_step step;

	/* Identify route entry (RE) resolving this tracked entry. */
	re = zebra_rnh_resolve_nexthop_entry(zvrf, afi, nrn, rnh, &prn, &silent, &kept);

	look = (struct zebra_rnh_look){
		.resolved = re,
		.silent = silent,
		.kept = kept,
		.same = kept && rnh->state && prefix_same(&rnh->resolved_route, &kept->p) &&
			!rib_dest_from_rnode(kept)->kernel.passed,
		.answered = rnh->state,
		.owed = was_silent && was_silent->owed,
		.force = force,
	};
	step = zebra_rnh_look_step(&look);
	if (step == ZEBRA_RNH_LOOK_WAIT) {
		rnh_silent_begin(rnh, silent, force);
		return;
	}
	rnh_silent_end(rnh);
	changed = look.same && rnh_kept_changed(rnh, kept);
	if (step == ZEBRA_RNH_LOOK_REPEAT || changed)
		rnh_tell(zvrf, afi, nrn, rnh);
	else if (step != ZEBRA_RNH_LOOK_NOTHING)
		zebra_rnh_eval_nexthop_entry(zvrf, afi, step == ZEBRA_RNH_LOOK_TELL, nrn, rnh, prn,
					     re);
}

/* Evaluate one tracked entry (can be multiple RNHs per prefix now) */
static void zebra_rnh_evaluate_entry(struct zebra_vrf *zvrf, afi_t afi,
				     int force, struct route_node *nrn)
{
	struct rnh_container *rnhc;
	struct rnh *rnh;

	if (IS_ZEBRA_DEBUG_NHT) {
		zlog_debug("(%s:%u:%u)%pRN: Evaluate RNH, %s", VRF_LOGNAME(zvrf->vrf),
			   zvrf->vrf ? zvrf->vrf->vrf_id : 0, zvrf->table_id, nrn,
			   force ? "(force)" : "");
	}

	rnhc = nrn->info;
	if (!rnhc)
		return;

	/* Iterate through all RNHs for this prefix */
	frr_each (rnh_rbtree, &rnhc->rnh_rbtree, rnh)
		zebra_rnh_evaluate_one(zvrf, afi, force, nrn, rnh);
}

/*
 * Clear the ROUTE_ENTRY_NEXTHOPS_CHANGED flag
 * from the re entries.
 *
 * Please note we are doing this *after* we have
 * notified the world about each nexthop as that
 * we can have a situation where one re entry
 * covers multiple nexthops we are interested in.
 */
static void zebra_rnh_clear_nhc_flag(struct zebra_vrf *zvrf, afi_t afi,
				     struct route_node *nrn)
{
	struct rnh_container *rnhc;
	struct rnh *rnh;
	struct route_entry *re;
	struct route_node *prn;

	rnhc = nrn->info;
	if (!rnhc)
		return;

	/* Two registrations of a prefix can resolve over two routes */
	frr_each (rnh_rbtree, &rnhc->rnh_rbtree, rnh) {
		/* Identify route entry (RIB) resolving this tracked entry. */
		re = zebra_rnh_resolve_nexthop_entry(zvrf, afi, nrn, rnh, &prn, NULL, NULL);

		if (re)
			UNSET_FLAG(re->status, ROUTE_ENTRY_LABELS_CHANGED);
	}
}

/* Evaluate all tracked entries (nexthops or routes for import into BGP)
 * of a particular VRF and address-family or a specific prefix.
 */
void zebra_evaluate_rnh(struct zebra_vrf *zvrf, afi_t afi, int force,
			const struct prefix *p, safi_t safi)
{
	struct route_table *rnh_table;
	struct route_node *nrn;

	rnh_table = get_rnh_table(zvrf->vrf->vrf_id, afi, safi);
	if (!rnh_table)
		return;

	if (p) {
		/* Evaluating a specific entry, make sure it exists. */
		nrn = route_node_lookup(rnh_table, p);
		if (nrn && nrn->info)
			zebra_rnh_evaluate_entry(zvrf, afi, force, nrn);

		if (nrn)
			route_unlock_node(nrn);
	} else {
		/* Evaluate entire table. */
		nrn = route_top(rnh_table);
		while (nrn) {
			if (nrn->info)
				zebra_rnh_evaluate_entry(zvrf, afi, force, nrn);
			nrn = route_next(nrn); /* this will also unlock nrn */
		}
		nrn = route_top(rnh_table);
		while (nrn) {
			if (nrn->info)
				zebra_rnh_clear_nhc_flag(zvrf, afi, nrn);
			nrn = route_next(nrn); /* this will also unlock nrn */
		}
	}
}

void zebra_rnh_look_at_all(void)
{
	static const safi_t safis[] = { SAFI_UNICAST, SAFI_MULTICAST };
	struct route_table *table;
	struct zebra_vrf *zvrf;
	struct route_node *nrn;
	struct vrf *vrf;
	unsigned int i;
	afi_t afi;

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		zvrf = vrf->info;
		if (!zvrf)
			continue;
		for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
			for (i = 0; i < array_size(safis); i++) {
				table = get_rnh_table(vrf->vrf_id, afi, safis[i]);
				for (nrn = table ? route_top(table) : NULL; nrn;
				     nrn = route_next(nrn))
					if (nrn->info)
						zebra_rnh_evaluate_entry(zvrf, afi, 0, nrn);
			}
		}
	}
}

void zebra_print_rnh_table(vrf_id_t vrfid, afi_t afi, safi_t safi,
			   struct vty *vty, const struct prefix *p,
			   json_object *json)
{
	struct route_table *table;
	struct route_node *rn;

	table = get_rnh_table(vrfid, afi, safi);
	if (!table) {
		if (IS_ZEBRA_DEBUG_NHT)
			zlog_debug("print_rnhs: rnh table not found");
		return;
	}

	for (rn = route_top(table); rn; rn = route_next(rn)) {
		if (p && !prefix_match(&rn->p, p))
			continue;

		if (rn->info)
			print_rnh(rn, vty, json);
	}
}

/**
 * free_state - free up the re structure associated with the rnh.
 */
static void free_state(vrf_id_t vrf_id, struct route_entry *re,
		       struct route_node *rn)
{
	if (!re)
		return;

	/* free RE and nexthops */
	zebra_nhg_free(re->nhe);
	zebra_rib_route_entry_free(re);
}

/**
 * zebra_rnh_node_cleanup - cleanup RNH container and all RNHs in a route node
 *
 * This is called during RNH table deletion (e.g., VRF deletion).
 * It properly handles the new rnh_container structure.
 */
void zebra_rnh_node_cleanup(struct route_node *node)
{
	struct rnh_container *rnhc;
	struct rnh *rnh;

	if (!node->info)
		return;

	rnhc = node->info;

	frr_each_safe (rnh_rbtree, &rnhc->rnh_rbtree, rnh) {
		rnh_rbtree_del(&rnhc->rnh_rbtree, rnh);

		rnh_silent_end(rnh);
		/* Mark as deleted to avoid recursive cleanup attempts */
		rnh->flags |= ZEBRA_NHT_DELETED;

		/* MUST remove from routing table dest->nht lists first! */
		zebra_rnh_remove_from_routing_table(rnh);

		/* Clean up RNH resources */
		zebra_rnh_release_pseudowires(rnh);
		free_state(rnh->vrf_id, rnh->state, rnh->node);
		XFREE(MTYPE_RNH_PLACE, rnh->place);
		XFREE(MTYPE_RNH, rnh);
	}

	/* Clean up the container */
	rnh_rbtree_fini(&rnhc->rnh_rbtree);
	XFREE(MTYPE_RNH_CONTAINER, rnhc);
	node->info = NULL;
}

static void state_goes_by(struct route_entry *state, const struct nexthop_group *nhg)
{
	nexthops_free(state->nhe->nhg.nexthop);
	state->nhe->nhg.nexthop = NULL;
	nexthop_group_copy(&state->nhe->nhg, nhg);
}

static void copy_state(struct rnh *rnh, const struct route_entry *re,
		       struct route_node *rn)
{
	struct route_entry *state;

	if (rnh->state) {
		free_state(rnh->vrf_id, rnh->state, rn);
		rnh->state = NULL;
	}

	if (!re)
		return;

	state = XCALLOC(MTYPE_RE, sizeof(struct route_entry));
	state->type = re->type;
	state->distance = re->distance;
	state->metric = re->metric;
	state->vrf_id = re->vrf_id;
	state->status = re->status;

	state->nhe = zebra_nhe_copy(re->nhe, 0);
	if (re->nhe->kept)
		state_goes_by(state, &re->nhe->kept->nhg);

	rnh->state = state;
}

/*
 * Locate the next primary nexthop, used when comparing current rnh info with
 * an updated route.
 */
static struct nexthop *next_valid_primary_nh(struct route_entry *re,
					     struct nexthop *nh)
{
	/* Default path: no special handling, just using the 'installed'
	 * primary nexthops and the common validity test.
	 */
	if (nh == NULL)
		nh = zebra_nhg_forwards(re->nhe)->nexthop;
	else
		nh = nexthop_next(nh);

	while (nh) {
		if (rnh_nexthop_valid(re, nh))
			break;
		else
			nh = nexthop_next(nh);
	}

	return nh;
}

/*
 * Compare two route_entries' nexthops. Account for backup nexthops
 * and for the 'fib' nexthop lists, if present.
 */
static bool compare_valid_nexthops(struct route_entry *r1,
				   struct route_entry *r2)
{
	bool matched_p = false;
	struct nexthop *nh1, *nh2;

	/* Start with the primary nexthops */

	nh1 = next_valid_primary_nh(r1, NULL);
	nh2 = next_valid_primary_nh(r2, NULL);

	while (1) {
		/* Find any differences in the nexthop lists */

		if (nh1 && nh2) {
			/* Any difference is a no-match */
			if (nexthop_cmp(nh1, nh2) != 0) {
				if (IS_ZEBRA_DEBUG_NHT_DETAILED)
					zlog_debug("%s: nh1: %pNHv, nh2: %pNHv differ",
						   __func__, nh1, nh2);
				goto done;
			}

		} else if (nh1 || nh2) {
			/* One list has more valid nexthops than the other */
			if (IS_ZEBRA_DEBUG_NHT_DETAILED)
				zlog_debug("%s: nh1 %s, nh2 %s", __func__,
					   nh1 ? "non-NULL" : "NULL",
					   nh2 ? "non-NULL" : "NULL");
			goto done;
		} else
			break; /* Done with both lists */

		nh1 = next_valid_primary_nh(r1, nh1);
		nh2 = next_valid_primary_nh(r2, nh2);
	}

	/* Well, it's a match */
	matched_p = true;

done:

	if (IS_ZEBRA_DEBUG_NHT_DETAILED)
		zlog_debug("%s: %smatched",
			   __func__, (matched_p ? "" : "NOT "));

	return matched_p;
}

/* Returns 'false' if no difference. */
static bool compare_state(struct route_entry *r1,
			  struct route_entry *r2)
{
	if (!r1 && !r2)
		return false;

	if ((!r1 && r2) || (r1 && !r2))
		return true;

	if (r1->type != r2->type)
		return true;

	if (r1->distance != r2->distance)
		return true;

	if (r1->metric != r2->metric)
		return true;

	if (!compare_valid_nexthops(r1, r2))
		return true;

	return false;
}

/* the header of an answer made from a registration */
void zebra_rnh_answer_header(struct stream *s, const struct rnh *rnh,
			     enum zapi_nht_producer producer)
{
	struct zapi_nht_answer answer = {
		.flags = rnh->flags & (ZEBRA_NHT_CONNECTED | ZEBRA_NHT_RESOLVE_VIA_DEFAULT),
		.id = rnh->id,
		.producer = producer,
		.change = rnh->change,
		/* a policy is no route of the tenant */
		.source = rnh->state && producer != ZAPI_NHT_PRODUCER_POLICY_UP
				  ? rnh->source
				  : ZAPI_NHT_SOURCE_NO,
	};

	if (rnh->state && rnh->place && producer != ZAPI_NHT_PRODUCER_POLICY_UP)
		answer.place = *rnh->place;

	zapi_nht_answer_header_encode(s, &answer);
}

/*
 * The answer of the RIB for a registration. Its length is 16 bits: a
 * next hop that would pass it is left out with the ones after it, and
 * the count says how many were written.
 */
struct stream *zebra_rnh_answer_encode(const struct rnh *rnh, vrf_id_t vrf_id, uint32_t srte_color,
				       enum zapi_nht_producer producer)
{
	struct stream *s = NULL;
	struct route_entry *re;
	unsigned long nump;
	uint16_t num;
	struct nexthop *nh;
	struct route_node *rn;
	int ret;
	uint32_t message = 0;
	bool shortened = false;

	rn = rnh->node;
	re = rnh->state;

	/* Get output stream. */
	s = stream_new_expandable(ZEBRA_MAX_PACKET_SIZ);

	zclient_create_header(s, ZEBRA_NEXTHOP_UPDATE, vrf_id);

	/* Message flags. */
	if (srte_color)
		SET_FLAG(message, ZAPI_MESSAGE_SRTE);
	stream_putl(s, message);

	/*
	 * Put what we were told to match against
	 */
	stream_putw(s, rnh->safi);
	stream_putw(s, rn->p.family);
	stream_putc(s, rn->p.prefixlen);
	switch (rn->p.family) {
	case AF_INET:
		stream_put_in_addr(s, &rn->p.u.prefix4);
		break;
	case AF_INET6:
		stream_put(s, &rn->p.u.prefix6, IPV6_MAX_BYTELEN);
		break;
	default:
		flog_err(EC_ZEBRA_RNH_UNKNOWN_FAMILY,
			 "%s: Unknown family (%d) notification attempted",
			 __func__, rn->p.family);
		goto failure;
	}

	/*
	 * What we matched against
	 */
	stream_putw(s, rnh->resolved_route.family);
	stream_putc(s, rnh->resolved_route.prefixlen);
	switch (rnh->resolved_route.family) {
	case AF_INET:
		stream_put_in_addr(s, &rnh->resolved_route.u.prefix4);
		break;
	case AF_INET6:
		stream_put(s, &rnh->resolved_route.u.prefix6, IPV6_MAX_BYTELEN);
		break;
	default:
		flog_err(EC_ZEBRA_RNH_UNKNOWN_FAMILY,
			 "%s: Unknown family (%d) notification attempted",
			 __func__, rn->p.family);
		goto failure;
	}

	zebra_rnh_answer_header(s, rnh, producer);

	if (srte_color)
		stream_putl(s, srte_color);

	if (re) {
		struct zapi_nexthop znh;
		struct nexthop_group *nhg;

		stream_putc(s, re->type);
		stream_putw(s, re->instance);
		stream_putc(s, re->distance);
		stream_putl(s, re->metric);
		num = 0;
		nump = stream_get_endp(s);
		stream_putw(s, 0);

		nhg = rib_get_fib_nhg(re);
		for (ALL_NEXTHOPS_PTR(nhg, nh)) {
			if (!rnh_nexthop_valid(re, nh))
				continue;
			stream_bound_begin(s, ZAPI_MESSAGE_MAX);
			zapi_nexthop_from_nexthop(&znh, nh);
			ret = zapi_nexthop_encode(s, &znh, 0, message);
			if (ret < 0)
				goto failure;
			if (!stream_bound_end(s)) {
				shortened = true;
				break;
			}

			num++;
		}

		stream_putw_at(s, nump, num);
		if (shortened)
			zlog_warn("%s: the answer for %pRN ends at %u next hops, the length of a message",
				  __func__, rn, num);
	} else {
		stream_putc(s, 0); // type
		stream_putw(s, 0); // instance
		stream_putc(s, 0); // distance
		stream_putl(s, 0); // metric
		stream_putw(s, 0); // nexthops
	}
	stream_putw_at(s, 0, stream_get_endp(s));

	return s;

failure:

	stream_free(s);
	return NULL;
}

int zebra_send_rnh_update(struct rnh *rnh, struct zserv *client, vrf_id_t vrf_id,
			  uint32_t srte_color, enum zapi_nht_producer producer)
{
	struct stream *s = zebra_rnh_answer_encode(rnh, vrf_id, srte_color, producer);

	if (!s)
		return -1;

	client->nh_last_upd_time = monotime(NULL);
	return zserv_send_message(client, s);
}


/*
 * Render a nexthop into a json object; the caller allocates and owns
 * the json object memory.
 */
void show_nexthop_json_helper(json_object *json_nexthop, const struct nexthop *nexthop,
			      const struct route_node *rn, const struct route_entry *re, bool brief)
{
	const char *no_way = rn && re ? zebra_nhg_evpn_no_way(nexthop, rn) : NULL;
	bool display_vrfid = false;
	uint8_t rn_family;

	if ((re == NULL || nexthop->vrf_id != re->vrf_id) && nexthop->type != NEXTHOP_TYPE_BLACKHOLE)
		display_vrfid = true;

	if (rn)
		rn_family = rn->p.family;
	else
		rn_family = AF_UNSPEC;

	nexthop_json_helper(json_nexthop, nexthop, display_vrfid, rn_family, brief);
	if (no_way)
		json_object_string_add(json_nexthop, "evpnInactiveReason", no_way);
}

/*
 * Helper for nexthop output, used in the 'show ip route' path
 */
void show_route_nexthop_helper(struct vty *vty, const struct route_node *rn,
			       const struct route_entry *re,
			       const struct nexthop *nexthop)
{
	const char *no_way = rn && re ? zebra_nhg_evpn_no_way(nexthop, rn) : NULL;
	bool display_vrfid = false;
	uint8_t rn_family;

	if ((re == NULL || nexthop->vrf_id != re->vrf_id) && nexthop->type != NEXTHOP_TYPE_BLACKHOLE)
		display_vrfid = true;

	if (rn)
		rn_family = rn->p.family;
	else
		rn_family = AF_UNSPEC;

	nexthop_vty_helper(vty, nexthop, display_vrfid, rn_family);
	if (no_way)
		vty_out(vty, ", no way out: %s", no_way);
}

static void print_rnh(struct route_node *rn, struct vty *vty, json_object *json)
{
	struct rnh_container *rnhc;
	struct rnh *rnh, *compare_rnh;
	struct nexthop *nexthop;
	struct zserv *client;
	char buf[BUFSIZ];
	char flags_buf[64];
	json_object *json_nht = NULL;
	json_object *json_resolutions = NULL;
	json_object *json_resolution = NULL;
	json_object *json_client_array = NULL;
	json_object *json_client = NULL;
	json_object *json_nexthop_array = NULL;
	json_object *json_nexthop = NULL;
	bool first_resolution = true;

	rnhc = rn->info;
	if (!rnhc)
		return;

	/* Build prefix string */
	snprintf(buf, sizeof(buf), "%s",
		 inet_ntop(rn->p.family, &rn->p.u.prefix, flags_buf, sizeof(flags_buf)));

	if (json) {
		json_nht = json_object_new_object();
		json_resolutions = json_object_new_array();
		json_object_object_add(json, buf, json_nht);
		json_object_object_add(json_nht, "resolutions", json_resolutions);
	} else {
		vty_out(vty, "%s\n", buf);
	}

	/* Group clients by their resolution.
	 * Different clients can resolve to different prefixes due to
	 * different flags (CONNECTED, RESOLVE_VIA_DEFAULT, etc.)
	 */
	frr_each (rnh_rbtree, &rnhc->rnh_rbtree, rnh) {
		bool already_shown = false;

		/* Check if we already displayed this resolution */
		frr_each (rnh_rbtree, &rnhc->rnh_rbtree, compare_rnh) {
			if (compare_rnh == rnh)
				break;

			/* Same resolution if same state and resolved_route */
			if (compare_rnh->state == rnh->state &&
			    prefix_same(&compare_rnh->resolved_route, &rnh->resolved_route)) {
				already_shown = true;
				break;
			}
		}

		if (already_shown)
			continue;

		/* Show resolution details for this group */
		if (json) {
			json_resolution = json_object_new_object();
			json_nexthop_array = json_object_new_array();
			json_client_array = json_object_new_array();
			json_object_array_add(json_resolutions, json_resolution);
			json_object_object_add(json_resolution, "clientList", json_client_array);
			json_object_object_add(json_resolution, "nexthops", json_nexthop_array);
		}

		if (rnh->state) {
			if (json) {
				json_object_string_add(json_resolution, "resolvedProtocol",
						       zebra_route_string(rnh->state->type));
				json_object_string_addf(json_resolution, "prefix", "%pFX",
							&rnh->resolved_route);
				if (rnh->source != ZAPI_NHT_SOURCE_NO)
					json_object_string_add(json_resolution, "gatewaySource",
							       zapi_nht_source_str(rnh->source));
			} else {
				if (!first_resolution)
					vty_out(vty, "\n");
				vty_out(vty, " resolved via %s, prefix %pFX\n",
					zebra_route_string(rnh->state->type), &rnh->resolved_route);
				first_resolution = false;
			}

			if (rnh->place)
				zapi_nht_place_show(vty, json ? json_resolution : NULL, rnh->place);

			for (nexthop = rnh->state->nhe->nhg.nexthop; nexthop;
			     nexthop = nexthop->next) {
				if (json) {
					json_nexthop = json_object_new_object();
					json_object_array_add(json_nexthop_array, json_nexthop);
					show_nexthop_json_helper(json_nexthop, nexthop, rn, NULL,
								 false);
				} else {
					show_route_nexthop_helper(vty, rn, NULL, nexthop);
					vty_out(vty, "\n");
				}
			}
		} else {
			if (json)
				json_object_boolean_add(json_resolution, "unresolved", true);
			else {
				if (!first_resolution)
					vty_out(vty, "\n");
				vty_out(vty, " unresolved\n");
				first_resolution = false;
			}
		}

		/* Show client list for this resolution group */
		if (!json)
			vty_out(vty, " Client list:");

		/* Iterate again to find all clients with same resolution */
		frr_each (rnh_rbtree, &rnhc->rnh_rbtree, compare_rnh) {
			client = compare_rnh->client;

			/* Only show clients that match this resolution */
			if (!(compare_rnh->state == rnh->state &&
			      prefix_same(&compare_rnh->resolved_route, &rnh->resolved_route)))
				continue;

			/* Skip pseudowire sentinel client in client list */
			if (client == PSEUDOWIRE_CLIENT) {
				/* But do show pseudowires if attached */
				if (!json && !list_isempty(compare_rnh->zebra_pseudowire_list))
					vty_out(vty, " zebra[pseudowires]");
				if (json && !list_isempty(compare_rnh->zebra_pseudowire_list))
					json_object_boolean_true_add(json_resolution,
								     "zebraPseudowires");
				continue;
			}

			if (json) {
				json_client = json_object_new_object();
				json_object_array_add(json_client_array, json_client);

				if (client) {
					json_object_string_add(json_client, "protocol",
							       zebra_route_string(client->proto));
					json_object_int_add(json_client, "socket", client->sock);
					json_object_boolean_add(json_client, "filtered",
								compare_rnh->filtered);
					json_object_boolean_add(json_client, "nhtConnected",
								CHECK_FLAG(compare_rnh->flags,
									   ZEBRA_NHT_CONNECTED));
					json_object_boolean_add(json_client, "nhtResolveViaDefault",
								CHECK_FLAG(compare_rnh->flags,
									   ZEBRA_NHT_RESOLVE_VIA_DEFAULT));
					json_object_int_add(json_client, "registrationId",
							    compare_rnh->id);
				}
			} else {
				if (client) {
					char flags_str[32] = "";

					/* Build flag string */
					if (CHECK_FLAG(compare_rnh->flags, ZEBRA_NHT_CONNECTED))
						strlcat(flags_str, ",Connected", sizeof(flags_str));
					if (CHECK_FLAG(compare_rnh->flags,
						       ZEBRA_NHT_RESOLVE_VIA_DEFAULT))
						strlcat(flags_str, ",ResolveViaDefault",
							sizeof(flags_str));
					if (compare_rnh->filtered)
						strlcat(flags_str, ",filtered", sizeof(flags_str));

					/* Remove leading comma if present */
					const char *display_flags = flags_str[0] == ','
									    ? flags_str + 1
									    : flags_str;

					vty_out(vty, " %s(fd %d)%s%s%s",
						zebra_route_string(client->proto), client->sock,
						display_flags[0] ? "(" : "", display_flags,
						display_flags[0] ? ")" : "");
				}
			}
		}

		if (!json)
			vty_out(vty, "\n");
	}
}

static int zebra_cleanup_rnh_client(vrf_id_t vrf_id, afi_t afi, safi_t safi,
				    struct zserv *client)
{
	struct route_table *ntable;
	struct route_node *nrn;
	struct rnh_container *rnhc;
	struct rnh *rnh;

	if (IS_ZEBRA_DEBUG_NHT) {
		struct vrf *vrf = vrf_lookup_by_id(vrf_id);

		zlog_debug("%s(%u): Client %s RNH cleanup for family %s",
			   VRF_LOGNAME(vrf), vrf_id,
			   zebra_route_string(client->proto), afi2str(afi));
	}

	ntable = get_rnh_table(vrf_id, afi, safi);
	if (!ntable) {
		zlog_debug("cleanup_rnh_client: rnh table not found");
		return -1;
	}

	for (nrn = route_top(ntable); nrn; nrn = route_next(nrn)) {
		if (!nrn->info)
			continue;

		rnhc = nrn->info;

		/* Find the rnh for this client and remove it */
		frr_each_safe (rnh_rbtree, &rnhc->rnh_rbtree, rnh) {
			if (rnh->client == client)
				zebra_remove_rnh_client(rnh, client);
		}
	}
	return 1;
}

/* Cleanup registered nexthops (across VRFs) upon client disconnect. */
static int zebra_client_cleanup_rnh(struct zserv *client)
{
	struct vrf *vrf;
	struct zebra_vrf *zvrf;

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		zvrf = vrf->info;
		if (zvrf) {
			zebra_cleanup_rnh_client(zvrf_id(zvrf), AFI_IP,
						 SAFI_UNICAST, client);
			zebra_cleanup_rnh_client(zvrf_id(zvrf), AFI_IP,
						 SAFI_MULTICAST, client);
			zebra_cleanup_rnh_client(zvrf_id(zvrf), AFI_IP6,
						 SAFI_UNICAST, client);
			zebra_cleanup_rnh_client(zvrf_id(zvrf), AFI_IP6,
						 SAFI_MULTICAST, client);
		}
	}

	return 0;
}

bool rnh_resolve_via_default(const struct zebra_vrf *zvrf, int family)
{
	afi_t afi = family2afi(family);

	if (afi != AFI_IP && afi != AFI_IP6)
		return false;
	switch (zvrf->rnh_default_route[afi]) {
	case ZEBRA_RNH_DEFAULT_ROUTE_ON:
		return true;
	case ZEBRA_RNH_DEFAULT_ROUTE_OFF:
		return false;
	case ZEBRA_RNH_DEFAULT_ROUTE_UNSET:
		break;
	}
	return frr_profile_bool(afi == AFI_IP ? &resolve_via_default_ipv4
					      : &resolve_via_default_ipv6);
}

void rnh_resolve_via_default_set(struct zebra_vrf *zvrf, afi_t afi,
				 enum zebra_rnh_default_route setting)
{
	zvrf->rnh_default_route[afi] = setting;
	if (!nb_transaction_open())
		zebra_rnh_resolve_via_default_sync();
}

void rnh_resolve_via_default_init(struct zebra_vrf *zvrf)
{
	zvrf->rnh_default_evaluated[AFI_IP] = rnh_resolve_via_default(zvrf, AF_INET);
	zvrf->rnh_default_evaluated[AFI_IP6] = rnh_resolve_via_default(zvrf, AF_INET6);
}
