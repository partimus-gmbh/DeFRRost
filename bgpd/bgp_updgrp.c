// SPDX-License-Identifier: GPL-2.0-or-later
/**
 * bgp_updgrp.c: BGP update group structures
 *
 * @copyright Copyright (C) 2014 Cumulus Networks, Inc.
 *
 * @author Avneesh Sachdev <avneesh@sproute.net>
 * @author Rajesh Varadarajan <rajesh@sproute.net>
 * @author Pradosh Mohapatra <pradosh@sproute.net>
 */

#include <zebra.h>

#include "prefix.h"
#include "frrevent.h"
#include "buffer.h"
#include "stream.h"
#include "command.h"
#include "sockunion.h"
#include "network.h"
#include "memory.h"
#include "filter.h"
#include "log.h"
#include "linklist.h"
#include "workqueue.h"
#include "hash.h"
#include "jhash.h"
#include "queue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_policy_ask.h"
#include "bgpd/bgp_membership.h"
#include "bgpd/bgp_own_as.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_told_back.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_io.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_trace.h"

/********************
 * PRIVATE FUNCTIONS
 ********************/

/**
 * assign a unique ID to update group and subgroup. Mostly for display/
 * debugging purposes. It's a 64-bit space - used leisurely without a
 * worry about its wrapping and about filling gaps. While at it, timestamp
 * the creation.
 */
/* the walk of the table for a subgroup, as the shows say it */
static const char *const walk_states[] = {
	[BGP_WALK_NONE] = "none",
	[BGP_WALK_WAIT] = "waiting",
	[BGP_WALK_OPEN] = "running",
};

static void update_group_checkin(struct update_group *updgrp)
{
	updgrp->id = ++bm->updgrp_idspace;
	updgrp->uptime = monotime(NULL);
}

static void update_subgroup_checkin(struct update_subgroup *subgrp,
				    struct update_group *updgrp)
{
	subgrp->id = ++bm->subgrp_idspace;
	subgrp->uptime = monotime(NULL);
}

static void sync_init(struct update_subgroup *subgrp,
		      struct update_group *updgrp)
{
	struct peer *peer = UPDGRP_PEER(updgrp);

	subgrp->sync =
		XCALLOC(MTYPE_BGP_SYNCHRONISE, sizeof(struct bgp_synchronize));
	bgp_adv_fifo_init(&subgrp->sync->update);
	bgp_adv_fifo_init(&subgrp->sync->withdraw);

	subgrp->hash =
		hash_create(bgp_advertise_attr_hash_key,
			    bgp_advertise_attr_hash_cmp, "BGP SubGroup Hash");

	/* We use a larger buffer for subgrp->work in the event that:
	 * - We RX a BGP_UPDATE where the attributes alone are just
	 *   under 4096 or 65535 (if Extended Message capability negotiated).
	 * - The user configures an outbound route-map that does many as-path
	 *   prepends or adds many communities.  At most they can have
	 * CMD_ARGC_MAX
	 *   args in a route-map so there is a finite limit on how large they
	 * can
	 *   make the attributes.
	 *
	 * Having a buffer with BGP_MAX_PACKET_SIZE_OVERFLOW allows us to avoid
	 * bounds
	 * checking for every single attribute as we construct an UPDATE.
	 */
	subgrp->work = stream_new(peer->max_packet_size
				  + BGP_MAX_PACKET_SIZE_OVERFLOW);
	subgrp->scratch = stream_new(peer->max_packet_size);
}

static void sync_delete(struct update_subgroup *subgrp)
{
	XFREE(MTYPE_BGP_SYNCHRONISE, subgrp->sync);
	hash_clean_and_free(&subgrp->hash,
			    (void (*)(void *))bgp_advertise_attr_free);

	if (subgrp->work)
		stream_free(subgrp->work);
	subgrp->work = NULL;
	if (subgrp->scratch)
		stream_free(subgrp->scratch);
	subgrp->scratch = NULL;
}

/**
 * conf_copy
 *
 * copy only those fields that are relevant to update group match
 */
static void conf_copy(struct peer *dst, struct peer *src, afi_t afi,
		      safi_t safi)
{
	struct bgp_filter *srcfilter;
	struct bgp_filter *dstfilter;
	/* the slot of the addpath type (bgp_cfg_safi()) */
	safi_t tx_safi = bgp_cfg_safi(BGP_CFG_ADDPATH_TX, safi);

	srcfilter = &src->filter[afi][safi];
	dstfilter = &dst->filter[afi][safi];

	dst->bgp = src->bgp;
	dst->sort = src->sort;
	dst->sub_sort = src->sub_sort;
	dst->as = src->as;
	dst->v_routeadv = src->v_routeadv;
	dst->flags = src->flags;
	dst->af_flags[afi][safi] = src->af_flags[afi][safi];
	dst->pmax_out[afi][safi] = src->pmax_out[afi][safi];
	dst->receiver_asked[afi][safi] = src->receiver_asked[afi][safi];
	dst->told_back[afi][safi] = src->told_back[afi][safi];
	dst->max_packet_size = src->max_packet_size;
	XFREE(MTYPE_BGP_PEER_HOST, dst->host);

	dst->host = XSTRDUP(MTYPE_BGP_PEER_HOST, src->host);
	dst->cap = src->cap;
	dst->af_cap[afi][safi] = src->af_cap[afi][safi];
	dst->afc_nego[afi][safi] = src->afc_nego[afi][safi];
	dst->orf_plist[afi][safi] = src->orf_plist[afi][safi];
	dst->addpath_type[afi][tx_safi] = src->addpath_type[afi][tx_safi];
	dst->addpath_best_selected[afi][tx_safi] = src->addpath_best_selected[afi][tx_safi];
	dst->addpath_paths_limit[afi][safi] =
		src->addpath_paths_limit[afi][safi];
	dst->local_as = src->local_as;
	dst->change_local_as = src->change_local_as;
	dst->local_role = src->local_role;

	if (src->soo[afi][safi]) {
		ecommunity_free(&dst->soo[afi][safi]);
		dst->soo[afi][safi] = ecommunity_dup(src->soo[afi][safi]);
	}

	memcpy(&(dst->nexthop), &(src->nexthop), sizeof(struct bgp_nexthop));

	dst->group = src->group;
	/* the update group keeps the name of a logical group readable */
	if (src->membership)
		dst->membership = bgp_membership_lock(src->membership);

	bgp_rmap_copy(&dst->default_rmap[afi][safi], &src->default_rmap[afi][safi]);
	bgp_dlist_bind(&dstfilter->dlist[FILTER_OUT], afi, DISTRIBUTE_OUT_NAME(srcfilter));
	bgp_plist_bind(&dstfilter->plist[FILTER_OUT], PREFIX_LIST_OUT_NAME(srcfilter));
	bgp_aslist_bind(&dstfilter->aslist[FILTER_OUT], FILTER_LIST_OUT_NAME(srcfilter));
	bgp_rmap_copy(&dstfilter->map[RMAP_OUT], &srcfilter->map[RMAP_OUT]);
	bgp_rmap_copy(&dstfilter->usmap, &srcfilter->usmap);
	bgp_rmap_copy(&dstfilter->advmap.amap, &srcfilter->advmap.amap);
	bgp_rmap_copy(&dstfilter->advmap.cmap, &srcfilter->advmap.cmap);
	if (ADVERTISE_MAP_NAME(srcfilter))
		ADVERTISE_CONDITION(dstfilter) = ADVERTISE_CONDITION(srcfilter);

	dstfilter->advmap.update_type = srcfilter->advmap.update_type;
}

/* What conf_copy() holds and copied. */
static void conf_release(struct peer *src, afi_t afi, safi_t safi)
{
	struct bgp_filter *srcfilter;

	srcfilter = &src->filter[afi][safi];

	bgp_rmap_copy_end(&src->default_rmap[afi][safi]);
	bgp_dlist_bind(&srcfilter->dlist[FILTER_OUT], afi, NULL);
	bgp_plist_bind(&srcfilter->plist[FILTER_OUT], NULL);
	bgp_aslist_bind(&srcfilter->aslist[FILTER_OUT], NULL);
	bgp_rmap_copy_end(&srcfilter->map[RMAP_OUT]);
	bgp_rmap_copy_end(&srcfilter->usmap);
	bgp_rmap_copy_end(&srcfilter->advmap.amap);
	bgp_rmap_copy_end(&srcfilter->advmap.cmap);

	XFREE(MTYPE_BGP_PEER_HOST, src->host);

	ecommunity_free(&src->soo[afi][safi]);

	if (src->membership)
		bgp_membership_unlock(&src->membership);
}

static void peer2_updgrp_copy(struct update_group *updgrp, struct peer_af *paf)
{
	struct peer *src;
	struct peer *dst;

	if (!updgrp || !paf)
		return;

	src = paf->peer;
	dst = updgrp->conf;
	if (!src || !dst)
		return;

	updgrp->afi = paf->afi;
	updgrp->safi = paf->safi;
	updgrp->afid = paf->afid;
	updgrp->bgp = src->bgp;

	conf_copy(dst, src, paf->afi, paf->safi);
}

/**
 * auxiliary functions to maintain the hash table.
 * - updgrp_hash_alloc - to create a new entry, passed to hash_get
 * - updgrp_hash_key_make - makes the key for update group search
 * - updgrp_hash_cmp - compare two update groups.
 */
static void *updgrp_hash_alloc(void *p)
{
	struct update_group *updgrp;
	const struct update_group *in;

	in = (const struct update_group *)p;
	updgrp = XCALLOC(MTYPE_BGP_UPDGRP, sizeof(struct update_group));
	memcpy(updgrp, in, sizeof(struct update_group));
	updgrp->conf = XCALLOC(MTYPE_BGP_PEER, sizeof(struct peer));
	updgrp->conf->connection = XCALLOC(MTYPE_BGP_PEER_CONNECTION,
					   sizeof(struct peer_connection));
	conf_copy(updgrp->conf, in->conf, in->afi, in->safi);
	return updgrp;
}

/*
 * Whether the next hops a group of afi and safi sends to peer can be IPv6
 * next hops: their encoding depends on the session's link-local next hop
 * (subgroup_announce_check()).
 */
static bool updgrp_nexthop_can_be_ipv6(const struct peer *peer, afi_t afi, safi_t safi)
{
	return afi == AFI_IP6 || CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_ENHE_AF_NEGO) ||
	       safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP;
}

/* A link-local address goes out beside the global one, 32 bytes. */
#define UPDGRP_NH_GLOBAL_AND_LINK_LOCAL (1 << 0)
/* A link-local address goes out alone, 16 bytes (link-local next hop capability). */
#define UPDGRP_NH_LINK_LOCAL_ONLY (1 << 1)

/*
 * What the encoders of peer's update group decide by peer's next hops:
 * whether a link-local address goes out beside the global one
 * (subgroup_announce_check()), and whether it goes out alone in the place of
 * the global one (bgp_packet_mpattr_start()). The peers of a group agree on
 * both.
 */
static uint32_t updgrp_nexthop_encoding(const struct peer *peer, afi_t afi, safi_t safi)
{
	uint32_t encoding = 0;

	if (!updgrp_nexthop_can_be_ipv6(peer, afi, safi))
		return 0;
	if (bgp_nexthop_has_link_local(&peer->nexthop))
		SET_FLAG(encoding, UPDGRP_NH_GLOBAL_AND_LINK_LOCAL);
	if (PEER_HAS_LINK_LOCAL_CAPABILITY(peer))
		SET_FLAG(encoding, UPDGRP_NH_LINK_LOCAL_ONLY);
	return encoding;
}

/*
 * The peers that must have an update group each: those that are not told the
 * routes that came from them, those with a maximum-prefix-out, those with
 * graceful shutdown, those that send us an ORF, and those with a policy that
 * asks who gets the route.
 */
static bool updgrp_is_alone(const struct peer *peer, afi_t afi, safi_t safi)
{
	return !peer->told_back[afi][safi] ||
	       CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_MAX_PREFIX_OUT) ||
	       CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN) ||
	       peer->receiver_asked[afi][safi] ||
	       (CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_ORF_PREFIX_RM_ADV) &&
		CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_ORF_PREFIX_SM_RCV));
}

/*
 * Whether the link of peer decides which routes it gets, so that the neighbors of a
 * group have one link. An external neighbor without a setting for it gets the next hop
 * of another router only where it is on that link too (RFC 4271, section 5.1.3).
 *
 * In unicast the next hop alone hangs on that, and it is filled in for each neighbor
 * (bgp_next_hop_sent()). Beside the next hop of a VPN route stands a label of the
 * router that it names: with this router in its place the route has another label, or is
 * not sent (subgroup_announce_label_check()), and that is one answer for the group. In
 * labeled unicast such a neighbor always gets this router and its label.
 */
static bool updgrp_link_decides(const struct peer *peer, afi_t afi, safi_t safi)
{
	return safi == SAFI_MPLS_VPN && peer->sort == BGP_PEER_EBGP &&
	       !CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_NEXTHOP_SELF |
							      PEER_FLAG_FORCE_NEXTHOP_SELF |
							      PEER_FLAG_NEXTHOP_UNCHANGED);
}

/* The link that the neighbors of peer's group have, NULL where it does not matter or is none. */
static const struct prefix *updgrp_link(const struct peer *peer, afi_t afi, safi_t safi)
{
	const struct prefix *link = &peer->nexthop.link;

	return link->family && updgrp_link_decides(peer, afi, safi) ? link : NULL;
}

/* The texts of an update group's key, NULL for none. */
enum updgrp_text {
	/* the peer group, of bgpd or a logical one */
	UPDGRP_GROUP,
	/* chains of policies and lists: the same names are the same objects */
	UPDGRP_EXPORT,
	UPDGRP_UNSUPPRESS,
	UPDGRP_ADVERTISE,
	UPDGRP_DEFAULT,
	UPDGRP_DLIST,
	UPDGRP_PLIST,
	UPDGRP_ASLIST,
	/* the neighbor itself, when it has a group of its own */
	UPDGRP_HOST,
	UPDGRP_TEXTS,
};

/*
 * What makes two neighbors one update group. The hash is made of all of it and
 * all of it is compared, so a field belongs to both or to none.
 */
struct updgrp_key {
	/* compared as memory: updgrp_key_read() clears the gaps too */
	struct {
		uint64_t flags, af_flags, af_flags_bgp_ls, cap;
		uint32_t sort, sub_sort, af_cap;
		uint32_t addpath_type, addpath_best_selected;
		uint32_t paths_limit_send, paths_limit_receive;
		uint32_t v_routeadv, max_packet_size, pmax_out;
		as_t change_local_as;
		/* with the detection of AS loops, else 0 */
		as_t as;
		/* what the condition yields, which is no part of the key itself */
		uint32_t advmap_update_type;
		uint32_t nexthop_encoding;
		/* of the next hop of a network's EVPN route */
		uint32_t evpn_nexthop_afi;
		/* where a link-local next hop stays unchanged, else 0 */
		struct in6_addr v6_global;
		/* updgrp_link(), else 0: an IPv4 one has the first four octets */
		struct in6_addr link;
		uint8_t link_family, link_length;
		uint8_t role;
		bool role_set;
		/* a group of bgpd and a logical one can have one name */
		bool logical_group;
		/*
		 * Not the same as to be alone: the policies of a neighbor that is
		 * alone for another reason are asked without it.
		 */
		bool receiver_asked;
		/* the same: what a group does with the routes of its neighbor is one answer */
		bool told_back;
	} numbers;
	const char *texts[UPDGRP_TEXTS];
	/* the site of origin by its octets: two encodings can have one text. NULL for none */
	const struct ecommunity *soo;
};

static void updgrp_key_read(struct updgrp_key *key, const struct update_group *updgrp)
{
	const struct peer *peer = updgrp->conf;
	const afi_t afi = updgrp->afi;
	const safi_t safi = updgrp->safi;
	const safi_t tx_safi = bgp_cfg_safi(BGP_CFG_ADDPATH_TX, safi);
	const struct bgp_filter *filter = &peer->filter[afi][safi];
	const uint64_t af_flags = peer->af_flags[afi][safi];
	const struct prefix *link = updgrp_link(peer, afi, safi);

	memset(key, 0, sizeof(*key));
	/* remote-as auto: the sort is that of the OPEN message, update_group_create() */
	key->numbers.sort = peer->sort;
	key->numbers.sub_sort = peer->sub_sort;
	key->numbers.flags = CHECK_FLAG(peer->flags, PEER_UPDGRP_FLAGS);
	key->numbers.af_flags = CHECK_FLAG(af_flags, PEER_UPDGRP_AF_FLAGS);
	key->numbers.af_flags_bgp_ls = CHECK_FLAG(peer->af_flags[AFI_BGP_LS][SAFI_BGP_LS],
						  PEER_FLAG_BGP_LS_IPV4 | PEER_FLAG_BGP_LS_IPV6);
	/*
	 * A neighbor that did not agree on the capability for link-local next
	 * hops is in no group with one that did.
	 */
	key->numbers.cap = CHECK_FLAG(peer->cap, PEER_UPDGRP_CAP_FLAGS | PEER_CAP_LINK_LOCAL_RCV |
							 PEER_CAP_LINK_LOCAL_ADV);
	key->numbers.af_cap = CHECK_FLAG(peer->af_cap[afi][safi], PEER_UPDGRP_AF_CAP_FLAGS);
	key->numbers.addpath_type = peer->addpath_type[afi][tx_safi];
	key->numbers.addpath_best_selected = peer->addpath_best_selected[afi][tx_safi];
	key->numbers.paths_limit_send = peer->addpath_paths_limit[afi][safi].send;
	key->numbers.paths_limit_receive = peer->addpath_paths_limit[afi][safi].receive;
	key->numbers.v_routeadv = peer->v_routeadv;
	key->numbers.max_packet_size = peer->max_packet_size;
	key->numbers.pmax_out = peer->pmax_out[afi][safi];
	key->numbers.change_local_as = peer->change_local_as;
	if (CHECK_FLAG(peer->flags, PEER_FLAG_AS_LOOP_DETECTION))
		key->numbers.as = peer->as;
	key->numbers.advmap_update_type = filter->advmap.update_type;
	/*
	 * An IPv6 next hop with a link-local address is encoded with 32 bytes,
	 * one without with 16, and the 16 bytes hold the global or the
	 * link-local address: the peers of a group agree on it.
	 */
	key->numbers.nexthop_encoding = updgrp_nexthop_encoding(peer, afi, safi);
	if (afi == AFI_L2VPN)
		key->numbers.evpn_nexthop_afi = bgp_evpn_self_nexthop_afi(peer);
	if (afi == AFI_IP6 && CHECK_FLAG(af_flags, PEER_FLAG_NEXTHOP_LOCAL_UNCHANGED))
		key->numbers.v6_global = peer->nexthop.v6_global;
	if (link) {
		key->numbers.link_family = link->family;
		key->numbers.link_length = link->prefixlen;
		memcpy(&key->numbers.link, &link->u.prefix, prefix_blen(link));
	}
	/* the sessions with one neighbor can have different roles */
	key->numbers.role_set = !!CHECK_FLAG(peer->flags, PEER_FLAG_ROLE);
	if (key->numbers.role_set)
		key->numbers.role = peer->local_role;
	key->numbers.receiver_asked = peer->receiver_asked[afi][safi];
	key->numbers.told_back = peer->told_back[afi][safi];

	key->numbers.logical_group = !peer->group && peer->membership;
	key->texts[UPDGRP_GROUP] = peer_group_name(peer);
	key->texts[UPDGRP_EXPORT] = filter->map[RMAP_OUT].name;
	key->texts[UPDGRP_UNSUPPRESS] = filter->usmap.name;
	key->texts[UPDGRP_ADVERTISE] = filter->advmap.amap.name;
	key->texts[UPDGRP_DEFAULT] = peer->default_rmap[afi][safi].name;
	key->texts[UPDGRP_DLIST] = filter->dlist[FILTER_OUT].name;
	key->texts[UPDGRP_PLIST] = filter->plist[FILTER_OUT].name;
	key->texts[UPDGRP_ASLIST] = filter->aslist[FILTER_OUT].name;
	key->soo = peer->soo[afi][safi];
	if (updgrp_is_alone(peer, afi, safi))
		key->texts[UPDGRP_HOST] = peer->host;
}

static uint32_t soo_octets(const struct ecommunity *soo)
{
	return soo ? soo->size * soo->unit_size : 0;
}

static unsigned int updgrp_hash_key_make(const void *p)
{
	const struct update_group *updgrp = p;
	const struct peer *peer = updgrp->conf;
	const afi_t afi = updgrp->afi;
	const safi_t safi = updgrp->safi;
	const struct bgp_filter *filter = &peer->filter[afi][safi];
	const uint64_t flags = peer->af_flags[afi][safi];
	struct updgrp_key read;
	uint32_t key;
	size_t i;

	updgrp_key_read(&read, updgrp);
	key = jhash(&read.numbers, sizeof(read.numbers), 999331);
	for (i = 0; i < array_size(read.texts); i++)
		if (read.texts[i])
			key = jhash(read.texts[i], strlen(read.texts[i]), key + i);
	if (read.soo)
		key = jhash(read.soo->val, soo_octets(read.soo), key);

	/* what is added to struct updgrp_key goes here too */
	if (bgp_debug_neighbor_events(peer)) {
		zlog_debug("%pBP Update Group Hash: sort: %d sub_sort: %d UpdGrpFlags: %ju UpdGrpAFFlags: %ju",
			   peer, peer->sort, peer->sub_sort,
			   (intmax_t)CHECK_FLAG(peer->flags, PEER_UPDGRP_FLAGS),
			   (intmax_t)CHECK_FLAG(flags, PEER_UPDGRP_AF_FLAGS));
		zlog_debug("%pBP Update Group Hash: addpath: %u UpdGrpCapFlag: %ju UpdGrpCapAFFlag: %u route_adv: %u change local as: %u, as_path_loop_detection: %d",
			   peer,
			   (uint32_t)peer->addpath_type[afi][bgp_cfg_safi(BGP_CFG_ADDPATH_TX, safi)],
			   (intmax_t)CHECK_FLAG(peer->cap, PEER_UPDGRP_CAP_FLAGS),
			   CHECK_FLAG(peer->af_cap[afi][safi], PEER_UPDGRP_AF_CAP_FLAGS),
			   peer->v_routeadv, peer->change_local_as,
			   !!CHECK_FLAG(peer->flags, PEER_FLAG_AS_LOOP_DETECTION));
		zlog_debug("%pBP Update Group Hash: addpath paths-limit: (send %u, receive %u)",
			   peer, peer->addpath_paths_limit[afi][safi].send,
			   peer->addpath_paths_limit[afi][safi].receive);
		zlog_debug("%pBP Update Group Hash: Link-Local Next Hop capability:%s%s", peer,
			   CHECK_FLAG(peer->cap, PEER_CAP_LINK_LOCAL_RCV) ? " received" : "",
			   CHECK_FLAG(peer->cap, PEER_CAP_LINK_LOCAL_ADV) ? " advertised" : "");
		zlog_debug("%pBP Update Group Hash: max packet size: %u pmax_out: %u Peer Group: %s rmap out: %s",
			   peer, peer->max_packet_size, peer->pmax_out[afi][safi],
			   read.texts[UPDGRP_GROUP] ? read.texts[UPDGRP_GROUP] : "(NONE)",
			   ROUTE_MAP_OUT_NAME(filter) ? ROUTE_MAP_OUT_NAME(filter) : "(NONE)");
		zlog_debug(
			"%pBP Update Group Hash: dlist out: %s plist out: %s aslist out: %s usmap out: %s advmap: %s %d",
			peer,
			DISTRIBUTE_OUT_NAME(filter)
				? DISTRIBUTE_OUT_NAME(filter)
				: "(NONE)",
			PREFIX_LIST_OUT_NAME(filter)
				? PREFIX_LIST_OUT_NAME(filter)
				: "(NONE)",
			FILTER_LIST_OUT_NAME(filter)
				? FILTER_LIST_OUT_NAME(filter)
				: "(NONE)",
			UNSUPPRESS_MAP_NAME(filter)
				? UNSUPPRESS_MAP_NAME(filter)
				: "(NONE)",
			ADVERTISE_MAP_NAME(filter) ? ADVERTISE_MAP_NAME(filter)
						   : "(NONE)",
			filter->advmap.update_type);
		zlog_debug("%pBP Update Group Hash: default rmap: %s receiver asked: %d next hop encoding: %u",
			   peer,
			   peer->default_rmap[afi][safi].name ? peer->default_rmap[afi][safi].name
							      : "(NONE)",
			   peer->receiver_asked[afi][safi],
			   updgrp_nexthop_encoding(peer, afi, safi));
		zlog_debug("%pBP Update Group Hash: Lonesoul: %d told back: %d ORF prefix: %u max prefix out: %ju",
			   peer, !!CHECK_FLAG(peer->flags, PEER_FLAG_LONESOUL),
			   peer->told_back[afi][safi],
			   CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_ORF_PREFIX_SM_RCV),
			   (intmax_t)CHECK_FLAG(peer->af_flags[afi][safi],
						PEER_FLAG_MAX_PREFIX_OUT));
		zlog_debug("%pBP Update Group Hash: local role: %s AIGP: %d SOO: %s", peer,
			   bgp_get_local_role_name(peer), !!CHECK_FLAG(peer->flags, PEER_FLAG_AIGP),
			   peer->soo[afi][safi] ? ecommunity_str(peer->soo[afi][safi]) : "(NONE)");
		zlog_debug("%pBP Update Group Hash: IPv6 nexthop-local unchanged: %d IPv6 global %pI6",
			   peer,
			   afi == AFI_IP6 && (CHECK_FLAG(peer->af_flags[afi][safi],
							 PEER_FLAG_NEXTHOP_LOCAL_UNCHANGED)),
			   &peer->nexthop.v6_global);
		zlog_debug("%pBP Update Group Hash: link: %pFX", peer,
			   updgrp_link(peer, afi, safi));

		zlog_debug("%pBP Update Group Hash key: %u", peer, key);
	}
	return key;
}

static bool updgrp_hash_cmp(const void *p1, const void *p2)
{
	struct updgrp_key one, other;
	size_t i;

	if (!p1 || !p2)
		return false;

	updgrp_key_read(&one, p1);
	updgrp_key_read(&other, p2);
	if (memcmp(&one.numbers, &other.numbers, sizeof(one.numbers)))
		return false;
	for (i = 0; i < array_size(one.texts); i++)
		if (!one.texts[i] != !other.texts[i] ||
		    (one.texts[i] && !strmatch(one.texts[i], other.texts[i])))
			return false;
	return soo_octets(one.soo) == soo_octets(other.soo) &&
	       (!one.soo || !memcmp(one.soo->val, other.soo->val, soo_octets(one.soo)));
}

bool bgp_peer_told_back(const struct peer *peer, afi_t afi, safi_t safi)
{
	const struct policy_chain *chain = bgp_rmap_chain(bgp_peer_own_as_policy(peer, afi, safi));

	if (CHECK_FLAG(peer->flags, PEER_FLAG_LONESOUL))
		return false;
	/*
	 * Between two ASes a route that is sent back ends where an AS in its path
	 * is refused. With unlimited, by the setting or for some route by the
	 * policy beside it, this router does not refuse it, and the peer can have
	 * the same: a withdrawn route would go to and fro for ever.
	 */
	return peer->sort == BGP_PEER_IBGP ||
	       own_as_tells_back(&bgp_peer_own_as(peer, afi, safi)->allowance,
				 bgp_policy_answers(chain, POLICY_ASK_OWN_AS_UNLIMITED, afi,
						    bgp_peer_rx_safi(peer, afi, safi)));
}

void bgp_told_back_settle(struct peer *peer)
{
	struct peer_af *paf;
	int afid;

	AF_FOREACH (afid) {
		paf = peer->peer_af_array[afid];
		if (paf && PAF_SUBGRP(paf) &&
		    bgp_told_back_due(peer->told_back[paf->afi][paf->safi], paf->told_back,
				      bgp_peer_told_back(peer, paf->afi, paf->safi)))
			bgp_peer_out_redo(peer, paf->afi, paf->safi, false);
	}
}

static void peer_lonesoul_or_not(struct peer *peer, int set)
{
	/* no change in status? */
	if (set == (CHECK_FLAG(peer->flags, PEER_FLAG_LONESOUL) > 0))
		return;

	if (set)
		SET_FLAG(peer->flags, PEER_FLAG_LONESOUL);
	else
		UNSET_FLAG(peer->flags, PEER_FLAG_LONESOUL);

	update_group_adjust_peer_afs(peer);
}

/*
 * subgroup_total_packets_enqueued
 *
 * Returns the total number of packets enqueued to a subgroup.
 */
static unsigned int
subgroup_total_packets_enqueued(struct update_subgroup *subgrp)
{
	struct bpacket *pkt;

	pkt = bpacket_queue_last(SUBGRP_PKTQ(subgrp));

	return pkt->ver - 1;
}

static int update_group_show_walkcb(struct update_group *updgrp, void *arg)
{
	struct updwalk_context *ctx = arg;
	struct vty *vty;
	struct update_subgroup *subgrp;
	struct peer_af *paf;
	const struct prefix *link;
	struct bgp_filter *filter;
	struct peer *peer = UPDGRP_PEER(updgrp);
	int match = 0;
	json_object *json_updgrp = NULL;
	json_object *json_subgrps = NULL;
	json_object *json_subgrp = NULL;
	json_object *json_time = NULL;
	json_object *json_subgrp_time = NULL;
	json_object *json_subgrp_event = NULL;
	json_object *json_peers = NULL;
	json_object *json_pkt_info = NULL;
	time_t epoch_tbuf, tbuf;
	char timebuf[32];
	char time_buf[64];

	if (!ctx)
		return CMD_SUCCESS;

	if (ctx->subgrp_id) {
		UPDGRP_FOREACH_SUBGRP (updgrp, subgrp) {
			if (ctx->subgrp_id && (ctx->subgrp_id != subgrp->id))
				continue;
			else {
				match = 1;
				break;
			}
		}
	} else {
		match = 1;
	}

	if (!match) {
		/* Since this routine is invoked from a walk, we cannot signal
		 * any */
		/* error here, can only return. */
		return CMD_SUCCESS;
	}

	vty = ctx->vty;

	if (ctx->uj) {
		json_updgrp = json_object_new_object();
		/* Display json o/p */
		tbuf = monotime(NULL);
		tbuf -= updgrp->uptime;
		epoch_tbuf = time(NULL) - tbuf;
		json_time = json_object_new_object();
		json_object_int_add(json_time, "epoch", epoch_tbuf);
		json_object_string_add(json_time, "epochString",
				       time_to_string_json(updgrp->uptime, timebuf));
		json_object_object_add(json_updgrp, "groupCreateTime",
				       json_time);
		json_object_string_add(json_updgrp, "afi",
				       afi2str(updgrp->afi));
		json_object_string_add(json_updgrp, "safi",
				       safi2str(updgrp->safi));
		/* Calculate createtime and convert it into dd:hh:mm:ss display
		 * format
		 */
		time_to_date_string(updgrp->uptime, time_buf, sizeof(time_buf));
		json_object_string_add(json_updgrp, "grpCreateTimeStr", time_buf);
	} else {
		vty_out(vty, "Update-group %" PRIu64 ":\n", updgrp->id);
		vty_out(vty, "  Created: %s", time_to_string(updgrp->uptime, timebuf));
	}

	link = updgrp_link(updgrp->conf, updgrp->afi, updgrp->safi);
	if (link) {
		if (ctx->uj)
			json_object_string_addf(json_updgrp, "link", "%pFX", link);
		else
			vty_out(vty, "  Link: %pFX\n", link);
	}

	filter = &updgrp->conf->filter[updgrp->afi][updgrp->safi];
	if (filter->map[RMAP_OUT].name) {
		if (ctx->uj)
			json_object_string_add(json_updgrp, "outRouteMap",
					       filter->map[RMAP_OUT].name);
		else
			vty_out(vty, "  Outgoing route map: %s\n",
				filter->map[RMAP_OUT].name);
	}

	if (ctx->uj)
		json_object_int_add(json_updgrp, "minRouteAdvInt",
				    updgrp->conf->v_routeadv);
	else
		vty_out(vty, "  MRAI value (seconds): %d\n",
			updgrp->conf->v_routeadv);

	if (updgrp->conf->change_local_as) {
		if (ctx->uj) {
			json_object_int_add(json_updgrp, "localAs",
					    updgrp->conf->change_local_as);
			json_object_boolean_add(
				json_updgrp, "noPrepend",
				CHECK_FLAG(updgrp->conf->flags,
					   PEER_FLAG_LOCAL_AS_NO_PREPEND));
			json_object_boolean_add(
				json_updgrp, "replaceLocalAs",
				CHECK_FLAG(updgrp->conf->flags,
					   PEER_FLAG_LOCAL_AS_REPLACE_AS));
			json_object_boolean_add(json_updgrp, "dualAs",
						CHECK_FLAG(updgrp->conf->flags,
							   PEER_FLAG_DUAL_AS));
		} else {
			vty_out(vty, "  Local AS %u%s%s%s\n",
				updgrp->conf->change_local_as,
				CHECK_FLAG(updgrp->conf->flags,
					   PEER_FLAG_LOCAL_AS_NO_PREPEND)
					? " no-prepend"
					: "",
				CHECK_FLAG(updgrp->conf->flags,
					   PEER_FLAG_LOCAL_AS_REPLACE_AS)
					? " replace-as"
					: "",
				CHECK_FLAG(updgrp->conf->flags,
					   PEER_FLAG_DUAL_AS)
					? " dual-as"
					: "");
		}
	}
	if (ctx->uj)
		json_subgrps = json_object_new_array();
	UPDGRP_FOREACH_SUBGRP (updgrp, subgrp) {
		if (ctx->subgrp_id && (ctx->subgrp_id != subgrp->id))
			continue;
		if (ctx->uj) {
			json_subgrp = json_object_new_object();
			json_object_int_add(json_subgrp, "subGroupId",
					    subgrp->id);
			tbuf = monotime(NULL);
			tbuf -= subgrp->uptime;
			epoch_tbuf = time(NULL) - tbuf;
			json_subgrp_time = json_object_new_object();
			json_object_int_add(json_subgrp_time, "epoch",
					    epoch_tbuf);
			json_object_string_add(json_subgrp_time, "epochString",
					       time_to_string_json(subgrp->uptime, timebuf));
			json_object_object_add(json_subgrp, "groupCreateTime",
					       json_subgrp_time);
			/* Calculate subgrp createtime and convert it into
			 * dd:hh:mm:ss display format
			 */
			time_to_date_string(subgrp->uptime, time_buf, sizeof(time_buf));
			json_object_string_add(json_subgrp, "subGrpCreateTimeStr", time_buf);
		} else {
			vty_out(vty, "\n");
			vty_out(vty, "  Update-subgroup %" PRIu64 ":\n",
				subgrp->id);
			vty_out(vty, "    Created: %s", time_to_string(subgrp->uptime, timebuf));
		}

		if (subgrp->split_from.update_group_id
		    || subgrp->split_from.subgroup_id) {
			if (ctx->uj) {
				json_object_int_add(
					json_subgrp, "splitGroupId",
					subgrp->split_from.update_group_id);
				json_object_int_add(
					json_subgrp, "splitSubGroupId",
					subgrp->split_from.subgroup_id);
			} else {
				vty_out(vty,
					"    Split from group id: %" PRIu64
					"\n",
					subgrp->split_from.update_group_id);
				vty_out(vty,
					"    Split from subgroup id: %" PRIu64
					"\n",
					subgrp->split_from.subgroup_id);
			}
		}

		if (ctx->uj) {
			json_subgrp_event = json_object_new_object();
			json_object_int_add(json_subgrp_event, "joinEvents",
					    subgrp->join_events);
			json_object_int_add(json_subgrp_event, "pruneEvents",
					    subgrp->prune_events);
			json_object_int_add(json_subgrp_event, "mergeEvents",
					    subgrp->merge_events);
			json_object_int_add(json_subgrp_event, "splitEvents",
					    subgrp->split_events);
			json_object_int_add(json_subgrp_event, "switchEvents",
					    subgrp->updgrp_switch_events);
			json_object_int_add(json_subgrp_event,
					    "peerRefreshEvents",
					    subgrp->peer_refreshes_combined);
			json_object_int_add(json_subgrp_event,
					    "mergeCheckEvents",
					    subgrp->merge_checks_triggered);
			json_object_object_add(json_subgrp, "statistics",
					       json_subgrp_event);
			json_object_int_add(json_subgrp, "coalesceTime",
					    (UPDGRP_INST(subgrp->update_group))
						    ->coalesce_time);
			json_object_int_add(json_subgrp, "version",
					    subgrp->version);
			json_pkt_info = json_object_new_object();
			json_object_int_add(
				json_pkt_info, "qeueueLen",
				bpacket_queue_length(SUBGRP_PKTQ(subgrp)));
			json_object_int_add(
				json_pkt_info, "queuedTotal",
				subgroup_total_packets_enqueued(subgrp));
			json_object_int_add(
				json_pkt_info, "queueHwmLen",
				bpacket_queue_hwm_length(SUBGRP_PKTQ(subgrp)));
			json_object_int_add(
				json_pkt_info, "totalEnqueued",
				subgroup_total_packets_enqueued(subgrp));
			json_object_object_add(json_subgrp, "packetQueueInfo",
					       json_pkt_info);
			json_object_int_add(json_subgrp, "adjListCount",
					    subgrp->adj_count);
			json_object_boolean_add(json_subgrp, "needsRefresh", subgrp->walk.foreign);
			json_object_string_add(json_subgrp, "tableWalk",
					       walk_states[subgrp->walk.state]);
		} else {
			vty_out(vty, "    Join events: %u\n",
				subgrp->join_events);
			vty_out(vty, "    Prune events: %u\n",
				subgrp->prune_events);
			vty_out(vty, "    Merge events: %u\n",
				subgrp->merge_events);
			vty_out(vty, "    Split events: %u\n",
				subgrp->split_events);
			vty_out(vty, "    Update group switch events: %u\n",
				subgrp->updgrp_switch_events);
			vty_out(vty, "    Peer refreshes combined: %u\n",
				subgrp->peer_refreshes_combined);
			vty_out(vty, "    Merge checks triggered: %u\n",
				subgrp->merge_checks_triggered);
			vty_out(vty, "    Coalesce Time: %u%s\n",
				(UPDGRP_INST(subgrp->update_group))
					->coalesce_time,
				subgrp->t_coalesce ? "(Running)" : "");
			vty_out(vty, "    Version: %" PRIu64 "\n",
				subgrp->version);
			vty_out(vty, "    Packet queue length: %d\n",
				bpacket_queue_length(SUBGRP_PKTQ(subgrp)));
			vty_out(vty, "    Total packets enqueued: %u\n",
				subgroup_total_packets_enqueued(subgrp));
			vty_out(vty, "    Packet queue high watermark: %d\n",
				bpacket_queue_hwm_length(SUBGRP_PKTQ(subgrp)));
			vty_out(vty, "    Adj-out list count: %u\n",
				subgrp->adj_count);
			vty_out(vty, "    Advertise list: %s\n",
				advertise_list_is_empty(subgrp) ? "empty"
								: "not empty");
			vty_out(vty, "    Flags: %s\n", subgrp->walk.foreign ? "R" : "");
			vty_out(vty, "    Table walk: %s\n", walk_states[subgrp->walk.state]);
			if (peer)
				vty_out(vty, "    Max packet size: %d\n",
					peer->max_packet_size);
		}
		if (subgrp->peer_count > 0) {
			if (ctx->uj) {
				json_peers = json_object_new_array();
				SUBGRP_FOREACH_PEER (subgrp, paf) {
					json_object *jpeer =
						json_object_new_string(
							paf->peer->host);
					json_object_array_add(json_peers, jpeer);
				}
				json_object_object_add(json_subgrp, "peers",
						       json_peers);
			} else {
				vty_out(vty, "    Peers:\n");
				SUBGRP_FOREACH_PEER (subgrp, paf)
					vty_out(vty, "      - %s\n",
						paf->peer->host);
			}
		}

		if (ctx->uj)
			json_object_array_add(json_subgrps, json_subgrp);
	}

	if (ctx->uj) {
		json_object_object_add(json_updgrp, "subGroup", json_subgrps);
		json_object_object_addf(ctx->json_updategrps, json_updgrp,
					"%" PRIu64, updgrp->id);
	}

	return UPDWALK_CONTINUE;
}

/*
 * Helper function to show the packet queue for each subgroup of update group.
 * Will be constrained to a particular subgroup id if id !=0
 */
static int updgrp_show_packet_queue_walkcb(struct update_group *updgrp,
					   void *arg)
{
	struct updwalk_context *ctx = arg;
	struct update_subgroup *subgrp;
	struct vty *vty;

	vty = ctx->vty;
	UPDGRP_FOREACH_SUBGRP (updgrp, subgrp) {
		if (ctx->subgrp_id && (ctx->subgrp_id != subgrp->id))
			continue;
		vty_out(vty, "update group %" PRIu64 ", subgroup %" PRIu64 "\n",
			updgrp->id, subgrp->id);
		bpacket_queue_show_vty(SUBGRP_PKTQ(subgrp), vty);
	}
	return UPDWALK_CONTINUE;
}

/*
 * Show the packet queue for each subgroup of update group. Will be
 * constrained to a particular subgroup id if id !=0
 */
void update_group_show_packet_queue(struct bgp *bgp, afi_t afi, safi_t safi,
				    struct vty *vty, uint64_t id)
{
	struct updwalk_context ctx;

	memset(&ctx, 0, sizeof(ctx));
	ctx.vty = vty;
	ctx.subgrp_id = id;
	ctx.flags = 0;
	update_group_af_walk(bgp, afi, safi, updgrp_show_packet_queue_walkcb,
			     &ctx);
}

static struct update_group *update_group_find(struct peer_af *paf)
{
	struct update_group *updgrp;
	struct update_group tmp;
	struct peer tmp_conf;
	struct peer_connection tmp_connection;

	if (!peer_established((PAF_PEER(paf))->connection))
		return NULL;

	memset(&tmp, 0, sizeof(tmp));
	memset(&tmp_conf, 0, sizeof(tmp_conf));
	memset(&tmp_connection, 0, sizeof(struct peer_connection));

	tmp.conf = &tmp_conf;
	tmp_conf.connection = &tmp_connection;

	peer2_updgrp_copy(&tmp, paf);

	updgrp = hash_lookup(paf->peer->bgp->update_groups[paf->afid], &tmp);
	conf_release(&tmp_conf, paf->afi, paf->safi);
	return updgrp;
}

static struct update_group *update_group_create(struct peer_af *paf)
{
	struct update_group *updgrp;
	struct update_group tmp;
	struct peer tmp_conf;
	struct peer_connection tmp_connection;

	(void)peer_sort(paf->peer);

	memset(&tmp, 0, sizeof(tmp));
	memset(&tmp_conf, 0, sizeof(tmp_conf));
	memset(&tmp_connection, 0, sizeof(tmp_connection));

	tmp.conf = &tmp_conf;
	tmp_conf.connection = &tmp_connection;
	peer2_updgrp_copy(&tmp, paf);

	updgrp = hash_get(paf->peer->bgp->update_groups[paf->afid], &tmp,
			  updgrp_hash_alloc);
	update_group_checkin(updgrp);

	if (BGP_DEBUG(update_groups, UPDATE_GROUPS))
		zlog_debug("create update group %" PRIu64, updgrp->id);
	frrtrace(2, frr_bgp, ug_create_delete, 1, updgrp->id);

	UPDGRP_GLOBAL_STAT(updgrp, updgrps_created) += 1;

	conf_release(&tmp_conf, paf->afi, paf->safi);
	return updgrp;
}

static void update_group_delete(struct update_group *updgrp)
{
	if (BGP_DEBUG(update_groups, UPDATE_GROUPS))
		zlog_debug("delete update group %" PRIu64, updgrp->id);
	frrtrace(2, frr_bgp, ug_create_delete, 2, updgrp->id);

	UPDGRP_GLOBAL_STAT(updgrp, updgrps_deleted) += 1;

	hash_release(updgrp->bgp->update_groups[updgrp->afid], updgrp);
	conf_release(updgrp->conf, updgrp->afi, updgrp->safi);

	XFREE(MTYPE_BGP_PEER_HOST, updgrp->conf->host);

	XFREE(MTYPE_BGP_PEER_IFNAME, updgrp->conf->ifname);

	XFREE(MTYPE_BGP_PEER_CONNECTION, updgrp->conf->connection);
	XFREE(MTYPE_BGP_PEER, updgrp->conf);
	XFREE(MTYPE_BGP_UPDGRP, updgrp);
}

static void update_group_add_subgroup(struct update_group *updgrp,
				      struct update_subgroup *subgrp)
{
	if (!updgrp || !subgrp)
		return;

	LIST_INSERT_HEAD(&(updgrp->subgrps), subgrp, updgrp_train);
	subgrp->update_group = updgrp;
}

static void update_group_remove_subgroup(struct update_group *updgrp,
					 struct update_subgroup *subgrp)
{
	if (!updgrp || !subgrp)
		return;

	LIST_REMOVE(subgrp, updgrp_train);
	subgrp->update_group = NULL;
	if (LIST_EMPTY(&(updgrp->subgrps)))
		update_group_delete(updgrp);
}

static struct update_subgroup *
update_subgroup_create(struct update_group *updgrp)
{
	struct update_subgroup *subgrp;

	subgrp = XCALLOC(MTYPE_BGP_UPD_SUBGRP, sizeof(struct update_subgroup));
	update_subgroup_checkin(subgrp, updgrp);
	subgrp->v_coalesce = (UPDGRP_INST(updgrp))->coalesce_time;
	sync_init(subgrp, updgrp);
	bpacket_queue_init(SUBGRP_PKTQ(subgrp));
	bpacket_queue_add(SUBGRP_PKTQ(subgrp), NULL, NULL);
	TAILQ_INIT(&(subgrp->adjq));
	if (BGP_DEBUG(update_groups, UPDATE_GROUPS))
		zlog_debug("create subgroup u%" PRIu64 ":s%" PRIu64, updgrp->id,
			   subgrp->id);
	frrtrace(3, frr_bgp, ug_subgroup_create_delete, 1, updgrp->id, subgrp->id);

	update_group_add_subgroup(updgrp, subgrp);

	UPDGRP_INCR_STAT(updgrp, subgrps_created);

	return subgrp;
}

static void update_subgroup_delete(struct update_subgroup *subgrp)
{
	if (!subgrp)
		return;

	if (subgrp->update_group)
		UPDGRP_INCR_STAT(subgrp->update_group, subgrps_deleted);

	event_cancel(&subgrp->t_merge_check);
	subgroup_walk_stop(subgrp);

	bpacket_queue_cleanup(SUBGRP_PKTQ(subgrp));
	subgroup_clear_table(subgrp);

	sync_delete(subgrp);

	if (BGP_DEBUG(update_groups, UPDATE_GROUPS) && subgrp->update_group)
		zlog_debug("delete subgroup u%" PRIu64 ":s%" PRIu64,
			   subgrp->update_group->id, subgrp->id);
	if (subgrp->update_group)
		frrtrace(3, frr_bgp, ug_subgroup_create_delete, 2, subgrp->update_group->id,
			 subgrp->id);

	update_group_remove_subgroup(subgrp->update_group, subgrp);

	if (subgrp->default_originate_attr)
		bgp_attr_unintern(&subgrp->default_originate_attr);

	XFREE(MTYPE_BGP_UPD_SUBGRP, subgrp);
}

void update_subgroup_inherit_info(struct update_subgroup *to,
				  struct update_subgroup *from)
{
	if (!to || !from)
		return;

	/*
	 * Copy default_originate_attr - this is the sentinel that tracks
	 * whether the synthesized default has been sent.  Needs to be
	 * copied so withdraw logic works correctly for the split peer.
	 * The attr is interned, so increment its refcnt.
	 */
	if (from->default_originate_attr)
		to->default_originate_attr = bgp_attr_ref(from->default_originate_attr);
}

/*
 * update_subgroup_check_delete
 *
 * Delete a subgroup if it is ready to be deleted.
 *
 * Returns true if the subgroup was deleted.
 */
static bool update_subgroup_check_delete(struct update_subgroup *subgrp)
{
	if (!subgrp)
		return false;

	if (!LIST_EMPTY(&(subgrp->peers)))
		return false;

	update_subgroup_delete(subgrp);

	return true;
}

/*
 * update_subgroup_add_peer
 *
 * @param send_enqueued_packets If true all currently enqueued packets will
 *                              also be sent to the peer.
 */
static void update_subgroup_add_peer(struct update_subgroup *subgrp,
				     struct peer_af *paf,
				     int send_enqueued_pkts)
{
	struct bpacket *pkt;

	if (!subgrp || !paf)
		return;

	LIST_INSERT_HEAD(&(subgrp->peers), paf, subgrp_train);
	paf->subgroup = subgrp;
	subgrp->peer_count++;

	if (bgp_debug_peer_updout_enabled(paf->peer->host)) {
		UPDGRP_PEER_DBG_EN(subgrp->update_group);
	}

	SUBGRP_INCR_STAT(subgrp, join_events);

	if (send_enqueued_pkts) {
		pkt = bpacket_queue_first(SUBGRP_PKTQ(subgrp));
	} else {

		/*
		 * Hang the peer off of the last, placeholder, packet in the
		 * queue. This means it won't see any of the packets that are
		 * currently the queue.
		 */
		pkt = bpacket_queue_last(SUBGRP_PKTQ(subgrp));
		assert(pkt->buffer == NULL);
	}

	bpacket_add_peer(pkt, paf);

	if (BGP_DEBUG(update_groups, UPDATE_GROUPS))
		zlog_debug("peer %s added to subgroup s%" PRIu64,
				paf->peer->host, subgrp->id);
	frrtrace(7, frr_bgp, ug_subgroup_add_remove_peer, 1, paf->peer->host, paf->afi, paf->safi,
		 paf->afid, subgrp->id, subgrp->peer_count);
}

/*
 * update_subgroup_remove_peer_internal
 *
 * Internal function that removes a peer from a subgroup, but does not
 * delete the subgroup. A call to this function must almost always be
 * followed by a call to update_subgroup_check_delete().
 *
 * @see update_subgroup_remove_peer
 */
static void update_subgroup_remove_peer_internal(struct update_subgroup *subgrp,
						 struct peer_af *paf)
{
	assert(subgrp && paf && subgrp->update_group);

	if (bgp_debug_peer_updout_enabled(paf->peer->host)) {
		UPDGRP_PEER_DBG_DIS(subgrp->update_group);
	}

	bpacket_queue_remove_peer(paf);
	LIST_REMOVE(paf, subgrp_train);
	paf->subgroup = NULL;
	subgrp->peer_count--;

	if (BGP_DEBUG(update_groups, UPDATE_GROUPS))
		zlog_debug("peer %s deleted from subgroup s%"
			   PRIu64 " peer cnt %d",
			   paf->peer->host, subgrp->id, subgrp->peer_count);
	frrtrace(7, frr_bgp, ug_subgroup_add_remove_peer, 2, paf->peer->host, paf->afi, paf->safi,
		 paf->afid, subgrp->id, subgrp->peer_count);
	SUBGRP_INCR_STAT(subgrp, prune_events);
}

/*
 * update_subgroup_remove_peer
 *
 * The session or the family of the peer ends, and with it what it is owed.
 */
void update_subgroup_remove_peer(struct update_subgroup *subgrp,
				 struct peer_af *paf)
{
	if (!subgrp || !paf)
		return;

	bgp_announce_route_end(paf);
	update_subgroup_remove_peer_internal(subgrp, paf);

	if (update_subgroup_check_delete(subgrp))
		return;

	/*
	 * The deletion of the peer may have caused some packets to be
	 * deleted from the subgroup packet queue. Check if the subgroup can
	 * be merged now.
	 */
	update_subgroup_check_merge(subgrp, "removed peer from subgroup");
}

static struct update_subgroup *update_subgroup_find(struct update_group *updgrp,
						    struct peer_af *paf)
{
	struct update_subgroup *subgrp = NULL;
	uint64_t version;

	if (paf->subgroup) {
		assert(0);
		return NULL;
	} else
		version = 0;

	if (!peer_established(PAF_PEER(paf)->connection))
		return NULL;

	UPDGRP_FOREACH_SUBGRP (updgrp, subgrp) {
		/*
		 * Skip subgroups that have already processed routes or
		 * originated a default.  A new peer must join a "fresh"
		 * subgroup because:
		 *   - version != 0 means routes were already announced
		 *   - default_originate_attr != NULL means the default
		 *     route UPDATE was sent directly (not queued), so a
		 *     peer joining this subgroup won't receive it
		 */
		if (subgrp->version != version || subgrp->default_originate_attr)
			continue;

		/*
		 * The version number says nothing of a subgroup that was told
		 * its routes in another update group.
		 */
		if (subgrp->walk.foreign)
			continue;

		break;
	}

	return subgrp;
}

/*
 * update_subgroup_ready_for_merge
 *
 * Returns true if this subgroup is in a state that allows it to be
 * merged into another subgroup.
 */
static bool update_subgroup_ready_for_merge(struct update_subgroup *subgrp)
{
	struct peer_af *paf;

	/*
	 * Not ready if there are any encoded packets waiting to be written
	 * out to peers.
	 */
	if (!bpacket_queue_is_empty(SUBGRP_PKTQ(subgrp)))
		return false;

	/*
	 * Not ready if there enqueued updates waiting to be encoded.
	 */
	if (!advertise_list_is_empty(subgrp))
		return false;

	/*
	 * Not while the table is owed to it, or before it was asked for again
	 * behind a move: the versions say nothing then, the adj_out can be
	 * another one than that of a subgroup of the same version.
	 */
	if (!bgp_walk_merges(&subgrp->walk))
		return false;

	/*
	 * Nor while one of its peers is owed the table and the subgroup is not
	 * asked for it yet: something that the announcements read has changed,
	 * and a subgroup of the same version can have been told by it already.
	 * The table is walked for a difference to the adj_out of the subgroup, so
	 * a peer that came with another one would never be told.
	 */
	SUBGRP_FOREACH_PEER (subgrp, paf)
		if (paf->owed.what != BGP_OWED_NOTHING)
			return false;

	return true;
}

/*
 * When an UPDATE is received, bgp_update() stores the new attributes in
 * the path right away and only queues the prefix for best path.
 * dest->version changes later, when best path runs for the prefix. In
 * between, a subgroup that walks the table, for example one created when a
 * soft clear out splits a peer off, reads and sends the new attributes,
 * while an older subgroup still has the old ones recorded at the same
 * subgrp->version. If the two merged, the older subgroup's peers would be
 * covered by an adj-out saying the new attributes were sent, and best path
 * would never send them. So a subgroup is not mergeable while any prefix
 * it has sent is queued for best path, or has best path deferred.
 */
static bool update_subgroup_waits_for_bestpath(struct update_subgroup *subgrp)
{
	struct bgp_adj_out *adj;

	SUBGRP_FOREACH_ADJ (subgrp, adj) {
		if (CHECK_FLAG(adj->dest->flags,
			       BGP_NODE_PROCESS_SCHEDULED | BGP_NODE_SELECT_DEFER))
			return true;
	}

	return false;
}

/*
 * update_subgrp_can_merge_into
 *
 * Returns true if the first subgroup can merge into the second
 * subgroup.
 *
 * *subgrp_waits remembers whether the first subgroup has a prefix
 * waiting for best path, so its adj-out is walked at most once per
 * merge check:
 *   -1  not walked yet
 *    0  walked, no prefix waiting
 *    1  walked, a prefix is waiting, so no subgroup can take it
 *
 * For example, subgroup 1 is checked against subgroups 2, 3 and 4, and
 * the caller starts with -1. Subgroup 2 passes the cheaper checks, so
 * subgroup 1's adj-out is walked and the answer is stored. If it is 1,
 * the caller stops without trying subgroups 3 and 4. If it is 0,
 * subgroups 3 and 4 reuse it, and only their own adj-out is walked.
 */
static int update_subgroup_can_merge_into(struct update_subgroup *subgrp,
					  struct update_subgroup *target, int *subgrp_waits)
{

	if (subgrp == target)
		return 0;

	/*
	 * Both must have processed the BRIB to the same point in order to
	 * be merged.
	 */
	if (subgrp->version != target->version)
		return 0;

	/*
	 * Both must have the same default-originate state to be merged.
	 * Since attrs are interned, pointer equality means identical
	 * attributes.  This allows merging when:
	 *   - Both are NULL (neither has sent the default)
	 *   - Both point to the same interned attr (sent identical default)
	 * And blocks merging when:
	 *   - One is NULL, other isn't (different send state)
	 *   - Different non-NULL pointers (different attributes advertised)
	 */
	if (subgrp->default_originate_attr != target->default_originate_attr)
		return 0;

	if (subgrp->adj_count != target->adj_count)
		return 0;

	if (!update_subgroup_ready_for_merge(target))
		return 0;

	/* Not walked yet */
	if (*subgrp_waits < 0)
		*subgrp_waits = update_subgroup_waits_for_bestpath(subgrp);

	/* Walked: 1 if subgrp has a prefix waiting, else check the target */
	if (*subgrp_waits || update_subgroup_waits_for_bestpath(target)) {
		if (*subgrp_waits)
			SET_FLAG(subgrp->flags, SUBGRP_FLAG_MERGE_WAITS_BESTPATH);
		else
			SET_FLAG(target->flags, SUBGRP_FLAG_MERGE_WAITS_BESTPATH);

		SUBGRP_INST(subgrp)->update_group_merge_retry = true;
		if (BGP_DEBUG(update_groups, UPDATE_GROUPS))
			zlog_debug("u%" PRIu64 ":s%" PRIu64 " not merged into u%" PRIu64
				   ":s%" PRIu64 ", best path pending",
				   subgrp->update_group->id, subgrp->id, target->update_group->id,
				   target->id);

		return 0;
	}

	return 1;
}

/*
 * update_subgroup_merge
 *
 * Merge the first subgroup into the second one.
 */
static void update_subgroup_merge(struct update_subgroup *subgrp,
				  struct update_subgroup *target,
				  const char *reason)
{
	struct peer_af *paf;
	int result;
	int peer_count;

	assert(subgrp->adj_count == target->adj_count);

	peer_count = subgrp->peer_count;

	while (1) {
		paf = LIST_FIRST(&subgrp->peers);
		if (!paf)
			break;

		update_subgroup_remove_peer_internal(subgrp, paf);

		/*
		 * Add the peer to the target subgroup, while making sure that
		 * any currently enqueued packets won't be sent to it. Enqueued
		 * packets could, for example, result in an unnecessary withdraw
		 * followed by an advertise.
		 */
		update_subgroup_add_peer(target, paf, 0);
	}

	SUBGRP_INCR_STAT(target, merge_events);

	if (BGP_DEBUG(update_groups, UPDATE_GROUPS))
		zlog_debug("u%" PRIu64 ":s%" PRIu64 " (%d peers) merged into u%" PRIu64
			   ":s%" PRIu64 ", trigger: %s",
			   subgrp->update_group ? subgrp->update_group->id : 0, subgrp->id,
			   peer_count, target->update_group ? target->update_group->id : 0,
			   target->id, reason ? reason : "unknown");
	frrtrace(6, frr_bgp, ug_subgroup_merge, subgrp->update_group ? subgrp->update_group->id : 0,
		 subgrp->id, peer_count, target->update_group ? target->update_group->id : 0,
		 target->id, reason ? reason : "unknown");

	result = update_subgroup_check_delete(subgrp);
	assert(result);
}

/*
 * update_subgroup_check_merge
 *
 * Merge this subgroup into another subgroup if possible.
 *
 * Returns true if the subgroup has been merged. The subgroup pointer
 * should not be accessed in this case.
 */
bool update_subgroup_check_merge(struct update_subgroup *subgrp,
				 const char *reason)
{
	struct update_subgroup *target;
	int subgrp_waits = -1;

	if (!update_subgroup_ready_for_merge(subgrp))
		return false;

	/*
	 * Look for a subgroup to merge into.
	 */
	UPDGRP_FOREACH_SUBGRP (subgrp->update_group, target) {
		if (update_subgroup_can_merge_into(subgrp, target, &subgrp_waits))
			break;

		/* No subgroup can take this one while it waits for best path */
		if (subgrp_waits == 1)
			return false;
	}

	if (!target)
		return false;

	update_subgroup_merge(subgrp, target, reason);
	return true;
}

/*
* update_subgroup_merge_check_thread_cb
*/
static void update_subgroup_merge_check_thread_cb(struct event *event)
{
	struct update_subgroup *subgrp;

	subgrp = EVENT_ARG(event);

	update_subgroup_check_merge(subgrp, "triggered merge check");
}

/*
 * update_subgroup_trigger_merge_check
 *
 * Triggers a call to update_subgroup_check_merge() on a clean context.
 *
 * @param force If true, the merge check will be triggered even if the
 *              subgroup doesn't currently look ready for a merge.
 *
 * Returns true if a merge check will be performed shortly.
 */
bool update_subgroup_trigger_merge_check(struct update_subgroup *subgrp,
					 int force)
{
	if (event_is_scheduled(subgrp->t_merge_check))
		return true;

	if (!force && !update_subgroup_ready_for_merge(subgrp))
		return false;

	event_add_timer_msec(bm->master, update_subgroup_merge_check_thread_cb,
			     subgrp, 0, &subgrp->t_merge_check);

	SUBGRP_INCR_STAT(subgrp, merge_checks_triggered);

	return true;
}

static int update_group_retry_merges_walkcb(struct update_group *updgrp, void *arg)
{
	struct update_subgroup *subgrp;

	UPDGRP_FOREACH_SUBGRP (updgrp, subgrp) {
		if (!CHECK_FLAG(subgrp->flags, SUBGRP_FLAG_MERGE_WAITS_BESTPATH))
			continue;

		UNSET_FLAG(subgrp->flags, SUBGRP_FLAG_MERGE_WAITS_BESTPATH);
		update_subgroup_trigger_merge_check(subgrp, 0);
	}

	return UPDWALK_CONTINUE;
}

/*
 * Called when the best-path queue is empty and after each round of deferred
 * best path, so best path has run for the prefixes that blocked a merge. If
 * it sent nothing to those subgroups, no packet will trigger another merge
 * check, so retry the refused merges here. If it did queue an UPDATE, the
 * subgroup is not ready and the send checks it. A merge refused again, for
 * example because a prefix is still deferred, is retried on the next call.
 */
void update_group_retry_merges(struct bgp *bgp)
{
	if (!bgp->update_group_merge_retry)
		return;

	bgp->update_group_merge_retry = false;
	update_group_walk(bgp, update_group_retry_merges_walkcb, NULL);
}

/*
 * update_subgroup_copy_adj_out
 *
 * Helper function that clones the adj out (state about advertised
 * routes) from one subgroup to another. It assumes that the adj out
 * of the target subgroup is empty.
 *
 * What was sent is copied, and so is a withdrawal that waits to be sent. An
 * announcement that waits is made again for the target
 * (update_subgroup_take_announcements()): its policies can be others.
 */
static void update_subgroup_copy_adj_out(struct update_subgroup *source,
					 struct update_subgroup *dest)
{
	struct bgp_adj_out *aout, *aout_copy;
	struct bgp_advertise *adv;

	SUBGRP_FOREACH_ADJ (source, aout) {
		/*
		 * Copy the adj out.
		 */
		aout_copy = bgp_adj_out_alloc(dest, aout->dest,
					      aout->addpath_tx_id);
		aout_copy->attr = aout->attr ? bgp_attr_ref(aout->attr) : NULL;
		/* the packed tuple whole, its labels too */
		aout_copy->labels = bgp_labels_intern(aout->labels);

		if (aout->adv && !aout->adv->baa && aout_copy->attr) {
			adv = bgp_advertise_new();
			adv->adj = aout_copy;
			aout_copy->adv = adv;
			bgp_adv_fifo_add_tail(&dest->sync->withdraw, adv);
		}
		bgp_adj_out_count(aout_copy, aout_copy->attr && !aout_copy->adv);
	}

	dest->scount = source->scount;
}

/*
 * record is the first of its destination that subgrp announces and has not sent yet,
 * where additional paths can have several. again: one of them repeats what was sent.
 */
static bool update_subgroup_first_waiting(struct update_subgroup *subgrp,
					  const struct bgp_adj_out *record, bool *again)
{
	const struct bgp_adj_out *first = NULL;
	struct bgp_adj_out *aout;

	*again = false;
	RB_FOREACH (aout, bgp_adj_out_rb, &record->dest->adj_out) {
		if (aout->subgroup != subgrp || !aout->adv || !aout->adv->baa)
			continue;
		if (!first)
			first = aout;
		*again |= aout->attr == aout->adv->baa->attr;
	}
	return first == record;
}

/*
 * The destinations that wait in the queue of source are announced to dest, which has
 * its neighbor already, as the walk of the table does it: with the policies, the
 * choice of additional paths and the limit of dest. Where source was asked to repeat
 * what was sent, dest repeats it.
 *
 * What source has not even queued is behind the walk that it owes: dest owes one too.
 */
static void update_subgroup_take_announcements(struct update_subgroup *dest,
					       struct update_subgroup *source)
{
	struct bgp_adj_out *aout;
	bool again;

	SUBGRP_FOREACH_ADJ (source, aout) {
		if (!aout->adv || !aout->adv->baa ||
		    !update_subgroup_first_waiting(source, aout, &again))
			continue;
		COND_FLAG(dest->sflags, SUBGRP_STATUS_FORCE_UPDATES, again);
		subgroup_announce_dest(dest, aout->dest);
	}
	UNSET_FLAG(dest->sflags, SUBGRP_STATUS_FORCE_UPDATES);

	subgroup_walk_split(dest, source);
}

/*
 * update_subgroup_copy_packets
 *
 * Copy packets after and including the given packet to the subgroup
 *  'dest'.
 *
 * Returns the number of packets copied.
 */
static int update_subgroup_copy_packets(struct update_subgroup *dest,
					struct bpacket *pkt)
{
	int count;

	count = 0;
	while (pkt && pkt->buffer) {
		bpacket_queue_add(SUBGRP_PKTQ(dest), stream_dup(pkt->buffer),
				  &pkt->arr);
		count++;
		pkt = bpacket_next(pkt);
	}

	return count;
}

static int update_group_walkcb(struct hash_bucket *bucket, void *arg)
{
	struct update_group *updgrp = bucket->data;
	struct updwalk_context *wctx = arg;
	int ret = (*wctx->cb)(updgrp, wctx->context);
	return ret;
}

/********************
 * PUBLIC FUNCTIONS
 ********************/

/*
 * update_subgroup_split_peer
 *
 * Ensure that the given peer is in a subgroup of its own in the
 * specified update group. What its subgroup has queued and not sent yet, or
 * not even queued, goes with the peer: the caller owes it no announcement of
 * the table for that.
 */
void update_subgroup_split_peer(struct peer_af *paf,
				struct update_group *updgrp)
{
	struct update_subgroup *old_subgrp, *subgrp;
	uint64_t old_id;


	old_subgrp = paf->subgroup;

	if (!updgrp)
		updgrp = old_subgrp->update_group;

	/*
	 * If the peer is alone in its subgroup, reuse the existing
	 * subgroup.
	 */
	if (old_subgrp->peer_count == 1) {
		if (updgrp == old_subgrp->update_group)
			return;

		subgrp = old_subgrp;
		old_id = old_subgrp->update_group->id;

		if (bgp_debug_peer_updout_enabled(paf->peer->host)) {
			UPDGRP_PEER_DBG_DIS(old_subgrp->update_group);
		}

		update_group_remove_subgroup(old_subgrp->update_group,
					     old_subgrp);
		update_group_add_subgroup(updgrp, subgrp);

		if (bgp_debug_peer_updout_enabled(paf->peer->host)) {
			UPDGRP_PEER_DBG_EN(updgrp);
		}
		if (BGP_DEBUG(update_groups, UPDATE_GROUPS))
			zlog_debug("u%" PRIu64 ":s%" PRIu64" peer %s moved to u%" PRIu64 ":s%" PRIu64,
				   old_id, subgrp->id, paf->peer->host,
				   updgrp->id, subgrp->id);
		frrtrace(6, frr_bgp, ug_subgroup_split_peer, old_id, subgrp->id,
			 old_subgrp->peer_count, paf->peer->host, updgrp->id, subgrp->id);

		/*
		 * The state of the subgroup (adj_out, advs, packet queue etc)
		 * is consistent internally, but may not be identical to other
		 * subgroups in the new update group even if the version number
		 * matches up: the table is walked for it before it merges.
		 */
		subgroup_walk_moved(subgrp);

		SUBGRP_INCR_STAT(subgrp, updgrp_switch_events);
		return;
	}

	/*
	 * Create a new subgroup under the specified update group, and copy
	 * over relevant state to it.
	 */
	subgrp = update_subgroup_create(updgrp);
	update_subgroup_inherit_info(subgrp, old_subgrp);

	subgrp->split_from.update_group_id = old_subgrp->update_group->id;
	subgrp->split_from.subgroup_id = old_subgrp->id;

	/*
	 * Copy out relevant state from the old subgroup.
	 */
	update_subgroup_copy_adj_out(paf->subgroup, subgrp);
	update_subgroup_copy_packets(subgrp, paf->next_pkt_to_send);

	if (BGP_DEBUG(update_groups, UPDATE_GROUPS))
		zlog_debug("u%" PRIu64 ":s%" PRIu64" peer %s split and moved into u%" PRIu64":s%" PRIu64,
			   paf->subgroup->update_group->id, paf->subgroup->id,
			   paf->peer->host, updgrp->id, subgrp->id);
	frrtrace(6, frr_bgp, ug_subgroup_split_peer, paf->subgroup->update_group->id,
		 paf->subgroup->id, old_subgrp->peer_count, paf->peer->host, updgrp->id,
		 subgrp->id);

	SUBGRP_INCR_STAT(paf->subgroup, split_events);

	/* it has what the old one was told, up to this version */
	subgrp->version = old_subgrp->version;

	/*
	 * Move the peer. The old subgroup has others left, and its queue until
	 * the merge check, which can end it.
	 */
	update_subgroup_remove_peer_internal(old_subgrp, paf);
	update_subgroup_add_peer(subgrp, paf, 1);
	update_subgroup_take_announcements(subgrp, old_subgrp);
	update_subgroup_check_merge(old_subgrp, "removed peer from subgroup");

	/* the withdrawals carried over go out at the peer's next write */
	if (bgp_adv_fifo_count(&subgrp->sync->withdraw))
		bgp_adjust_routeadv(paf->peer);
}

void update_bgp_group_init(struct bgp *bgp)
{
	int afid;

	AF_FOREACH (afid)
		bgp->update_groups[afid] = hash_create(updgrp_hash_key_make, updgrp_hash_cmp,
						       "BGP Update Group Hash");
}

void update_bgp_group_free(struct bgp *bgp)
{
	int afid;

	AF_FOREACH (afid)
		hash_clean_and_free(&bgp->update_groups[afid], NULL);
}

void update_group_show(struct bgp *bgp, afi_t afi, safi_t safi, struct vty *vty,
		       uint64_t subgrp_id, bool uj)
{
	struct updwalk_context ctx;
	json_object *json_vrf_obj = NULL;

	memset(&ctx, 0, sizeof(ctx));
	ctx.vty = vty;
	ctx.subgrp_id = subgrp_id;
	ctx.uj = uj;

	if (uj) {
		ctx.json_updategrps = json_object_new_object();
		json_vrf_obj = json_object_new_object();
	}

	update_group_af_walk(bgp, afi, safi, update_group_show_walkcb, &ctx);

	if (uj) {
		const char *vname;

		if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
			vname = VRF_DEFAULT_NAME;
		else
			vname = bgp->name;
		json_object_object_add(json_vrf_obj, vname,
				       ctx.json_updategrps);
		vty_json(vty, json_vrf_obj);
	}
}

/*
 * update_group_show_stats
 *
 * Show global statistics about update groups.
 */
void update_group_show_stats(struct bgp *bgp, struct vty *vty)
{
	vty_out(vty, "Update groups created: %u\n",
		bgp->update_group_stats.updgrps_created);
	vty_out(vty, "Update groups deleted: %u\n",
		bgp->update_group_stats.updgrps_deleted);
	vty_out(vty, "Update subgroups created: %u\n",
		bgp->update_group_stats.subgrps_created);
	vty_out(vty, "Update subgroups deleted: %u\n",
		bgp->update_group_stats.subgrps_deleted);
	vty_out(vty, "Join events: %u\n", bgp->update_group_stats.join_events);
	vty_out(vty, "Prune events: %u\n",
		bgp->update_group_stats.prune_events);
	vty_out(vty, "Merge events: %u\n",
		bgp->update_group_stats.merge_events);
	vty_out(vty, "Split events: %u\n",
		bgp->update_group_stats.split_events);
	vty_out(vty, "Update group switch events: %u\n",
		bgp->update_group_stats.updgrp_switch_events);
	vty_out(vty, "Peer route refreshes combined: %u\n",
		bgp->update_group_stats.peer_refreshes_combined);
	vty_out(vty, "Merge checks triggered: %u\n",
		bgp->update_group_stats.merge_checks_triggered);
}

/* Whether a policy of peer on the way out asks who gets the route. */
static bool policies_ask_receiver(const struct peer *peer, afi_t afi, safi_t safi)
{
	const struct bgp_filter *filter = &peer->filter[afi][safi];
	const struct policy_chain *const chains[] = {
		bgp_rmap_chain(&filter->map[RMAP_OUT]),
		bgp_rmap_chain(&filter->usmap),
		bgp_rmap_chain(&filter->advmap.amap),
		bgp_rmap_chain(&peer->default_rmap[afi][safi]),
	};
	size_t i;

	for (i = 0; i < array_size(chains); i++)
		if (bgp_policy_answers(chains[i], POLICY_ASK_RECEIVER, afi, safi))
			return true;
	return false;
}

void update_group_policies_changed(struct peer *peer, afi_t afi, safi_t safi)
{
	struct peer_af *paf = peer_af_find(peer, afi, safi);

	if (paf && paf->subgroup &&
	    policies_ask_receiver(peer, afi, safi) != peer->receiver_asked[afi][safi])
		update_group_adjust_peer(paf);
}

struct peer *update_subgroup_receiver(const struct update_subgroup *subgrp)
{
	struct peer *conf = SUBGRP_PEER(subgrp);
	const struct peer_af *paf = LIST_FIRST(&subgrp->peers);

	if (paf && conf->receiver_asked[SUBGRP_AFI(subgrp)][SUBGRP_SAFI(subgrp)])
		return paf->peer;
	return conf;
}

/*
 * update_group_adjust_peer
 */
void update_group_adjust_peer(struct peer_af *paf)
{
	struct update_group *updgrp;
	struct update_subgroup *subgrp, *old_subgrp;
	struct peer *peer;

	if (!paf)
		return;

	peer = PAF_PEER(paf);
	if (!peer_established(peer->connection)) {
		return;
	}

	if (!peer_is_config_node(peer)) {
		return;
	}

	if (!peer->afc_nego[paf->afi][paf->safi]) {
		return;
	}

	old_subgrp = paf->subgroup;

	/* the group has a copy: a policy that changes leaves the groups as they are found */
	peer->receiver_asked[paf->afi][paf->safi] = policies_ask_receiver(peer, paf->afi,
									  paf->safi);
	bgp_told_back_grouped(&peer->told_back[paf->afi][paf->safi], &paf->told_back,
			      bgp_peer_told_back(peer, paf->afi, paf->safi), !old_subgrp,
			      bgp_session_held());
	updgrp = update_group_find(paf);
	if (!updgrp)
		updgrp = update_group_create(paf);

	if (old_subgrp) {
		/*
		 * If we need to announce immediately, put peer in its
		 * own group and set its coalesce timer to 0.
		 */
		if (peer_immediate_announce(peer, paf->afi, paf->safi)) {
			update_subgroup_split_peer(paf, updgrp);
			subgroup_walk_now(paf->subgroup);
			return;
		}

		/*
		 * If the update group of the peer is unchanged, the peer can
		 * stay
		 * in its existing subgroup and we're done.
		 */
		if (old_subgrp->update_group == updgrp)
			return;

		/*
		 * The peer is switching between update groups. Put it in its
		 * own subgroup under the new update group.
		 */
		update_subgroup_split_peer(paf, updgrp);
		return;
	}

	/*
	 * If we need to announce immediately, put peer in its
	 * own group and set its coalesce timer to 0.
	 */
	if (peer_immediate_announce(peer, paf->afi, paf->safi)) {
		subgrp = update_subgroup_create(updgrp);
		subgroup_walk_now(subgrp);
	} else {
		subgrp = update_subgroup_find(updgrp, paf);
		if (!subgrp)
			subgrp = update_subgroup_create(updgrp);
	}

	update_subgroup_add_peer(subgrp, paf, 1);
	if (BGP_DEBUG(update_groups, UPDATE_GROUPS))
		zlog_debug("u%" PRIu64 ":s%" PRIu64 " add peer %s", updgrp->id,
			   subgrp->id, paf->peer->host);

	return;
}

int update_group_adjust_soloness(struct peer *peer, int set)
{
	struct peer_group *group;
	struct listnode *node, *nnode;

	if (!CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
		peer_lonesoul_or_not(peer, set);
		if (!bgp_session_held())
			bgp_told_back_settle(peer);
	} else {
		if (set)
			peer_flag_set(peer, PEER_FLAG_LONESOUL);
		else
			peer_flag_unset(peer, PEER_FLAG_LONESOUL);

		group = peer->group;
		for (ALL_LIST_ELEMENTS(group->peer, node, nnode, peer)) {
			peer_lonesoul_or_not(peer, set);
			if (!bgp_session_held())
				bgp_told_back_settle(peer);
		}
	}
	return 0;
}

void update_group_af_walk(struct bgp *bgp, afi_t afi, safi_t safi,
			  updgrp_walkcb cb, void *ctx)
{
	struct updwalk_context wctx;
	int afid;

	if (!bgp)
		return;
	afid = afindex(afi, safi);
	if (afid >= BGP_AF_MAX)
		return;

	memset(&wctx, 0, sizeof(wctx));
	wctx.cb = cb;
	wctx.context = ctx;

	if (bgp->update_groups[afid])
		hash_walk(bgp->update_groups[afid], update_group_walkcb, &wctx);
}

void update_group_walk(struct bgp *bgp, updgrp_walkcb cb, void *ctx)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi) {
		update_group_af_walk(bgp, afi, safi, cb, ctx);
	}
}

static int
update_group_default_originate_route_map_walkcb(struct update_group *updgrp,
						void *arg)
{
	struct update_subgroup *subgrp;
	struct peer *peer;
	afi_t afi;
	safi_t safi;

	UPDGRP_FOREACH_SUBGRP (updgrp, subgrp) {
		peer = SUBGRP_PEER(subgrp);
		afi = SUBGRP_AFI(subgrp);
		safi = SUBGRP_SAFI(subgrp);

		if (peer->default_rmap[afi][safi].name)
			subgroup_default_originate(subgrp);
	}

	return UPDWALK_CONTINUE;
}

void update_group_refresh_default_originate_route_map(struct event *event)
{
	struct bgp *bgp;
	char reason[] = "refresh default-originate route-map";

	bgp = EVENT_ARG(event);
	update_group_walk(bgp, update_group_default_originate_route_map_walkcb,
			  reason);
	event_cancel(&bgp->t_rmap_def_originate_eval);
}

/*
 * peer_af_announce_route
 *
 * Refreshes routes out to a peer_af immediately.
 *
 * If the combine parameter is true, then this function will try to
 * gather other peers in the subgroup that are owed the table too and
 * efficiently announce routes to all of them, also to one that is held: it
 * stays owed what it is owed, and asks for itself when it is no longer held.
 *
 * For now, the 'combine' option has an effect only if all peers in
 * the subgroup are owed the table.
 */
void peer_af_announce_route(struct peer_af *paf, int combine)
{
	struct update_subgroup *subgrp;
	struct peer_af *cur_paf;
	int all_pending;
	bool all_routes = bgp_announce_route_take(paf);

	subgrp = paf->subgroup;
	all_pending = 0;

	if (combine) {
		/*
		 * If there are other peers in the old subgroup that also need
		 * routes to be announced, pull them into the peer's new
		 * subgroup.
		 * Combine route announcement with other peers if possible.
		 *
		 * For now, we combine only if all peers in the subgroup have an
		 * announcement pending.
		 */
		all_pending = 1;

		SUBGRP_FOREACH_PEER (subgrp, cur_paf) {
			if (cur_paf == paf)
				continue;

			if (cur_paf->owed.what != BGP_OWED_NOTHING)
				continue;

			all_pending = 0;
			break;
		}
	}
	/*
	 * Announce to the peer alone if we were not asked to combine peers,
	 * or if some peers don't have a route announcement pending.
	 */
	if (!combine || !all_pending) {
		update_subgroup_split_peer(paf, NULL);
		subgrp = paf->subgroup;

		assert(subgrp && subgrp->update_group);
		if (bgp_debug_update(paf->peer, NULL, subgrp->update_group, 0))
			zlog_debug("u%" PRIu64 ":s%" PRIu64" %s announcing routes",
				   subgrp->update_group->id, subgrp->id,
				   paf->peer->host);
		frrtrace(3, frr_bgp, upd_peer_af_announce_route, subgrp->update_group->id,
			 subgrp->id, paf->peer->host);

		subgroup_announce_route_now(paf->subgroup, all_routes);
		return;
	}

	/*
	 * We will announce routes the entire subgroup.
	 *
	 * It answers what all the other peers are owed, but for the held ones.
	 */
	SUBGRP_FOREACH_PEER (subgrp, cur_paf) {
		if (cur_paf == paf)
			continue;

		all_routes |= bgp_announce_route_take(cur_paf);
	}

	if (bgp_debug_update(paf->peer, NULL, subgrp->update_group, 0))
		zlog_debug("u%" PRIu64 ":s%" PRIu64" announcing routes to %s, combined into %d peers",
			   subgrp->update_group->id, subgrp->id,
			   paf->peer->host, subgrp->peer_count);
	frrtrace(4, frr_bgp, upd_peer_af_announce_route_combined, subgrp->update_group->id,
		 subgrp->id, paf->peer->host, subgrp->peer_count);

	subgroup_announce_route_now(subgrp, all_routes);

	SUBGRP_INCR_STAT_BY(subgrp, peer_refreshes_combined,
			    subgrp->peer_count - 1);
}

void subgroup_trigger_write(struct update_subgroup *subgrp)
{
	struct peer_af *paf;

	/*
	 * For each peer in the subgroup, schedule a job to pull packets from
	 * the subgroup output queue into their own output queue. This action
	 * will trigger a write job on the I/O thread.
	 */
	SUBGRP_FOREACH_PEER (subgrp, paf) {
		struct peer_connection *connection = paf->peer->connection;

		if (peer_established(connection))
			event_add_timer_msec(bm->master,
					     bgp_generate_updgrp_packets,
					     connection, 0,
					     &connection->t_generate_updgrp_packets);
	}
}

int update_group_clear_update_dbg(struct update_group *updgrp, void *arg)
{
	UPDGRP_PEER_DBG_OFF(updgrp);
	return UPDWALK_CONTINUE;
}

/* Return true if we should addpath encode NLRI to this peer */
bool bgp_addpath_encode_tx(struct peer *peer, afi_t afi, safi_t safi)
{
	return (CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_ADDPATH_AF_TX_ADV)
		&& CHECK_FLAG(peer->af_cap[afi][safi],
			      PEER_CAP_ADDPATH_AF_RX_RCV));
}

bool bgp_addpath_capable(struct bgp_path_info *bpi, struct peer *peer,
			 afi_t afi, safi_t safi)
{
	/* the type is read from its slot (bgp_cfg_safi()) */
	return bgp_addpath_tx_path(peer->addpath_type[afi][bgp_cfg_safi(BGP_CFG_ADDPATH_TX, safi)],
				   bpi);
}

bool bgp_check_selected(struct bgp_path_info *bpi, struct peer *peer,
			bool addpath_capable, afi_t afi, safi_t safi)
{
	return (bgp_path_is_selected(bpi) ||
		(addpath_capable && bgp_addpath_capable(bpi, peer, afi, safi)));
}
