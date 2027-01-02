// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP nexthop scan
 * Copyright (C) 2000 Kunihiro Ishiguro
 */

#ifndef _QUAGGA_BGP_NEXTHOP_H
#define _QUAGGA_BGP_NEXTHOP_H

#include "if.h"
#include "queue.h"
#include "prefix.h"
#include "bgp_table.h"
#include "zapi_evpn.h"

#define NEXTHOP_FAMILY(nexthop_len)                                            \
	(((nexthop_len) == 4 || (nexthop_len) == 12                            \
		  ? AF_INET                                                    \
		  : ((nexthop_len) == 16 || (nexthop_len) == 24                \
				     || (nexthop_len) == 32                    \
				     || (nexthop_len) == 48                    \
			     ? AF_INET6                                        \
			     : AF_UNSPEC)))

#define BGP_MP_NEXTHOP_FAMILY NEXTHOP_FAMILY

PREDECL_RBTREE_UNIQ(bgp_nexthop_cache);

struct bgp_nht_request;

/*
 * What bgpd knows of a next hop, for a neighbor at its address, and what a
 * neighbor was told about it last (UNKNOWN: nothing).
 */
enum bgp_nht_known {
	/* no answer yet to what the entry asks now */
	BGP_NHT_UNKNOWN,
	BGP_NHT_UP,
	/* no route to it, one that drops all packets, or its device is down */
	BGP_NHT_DOWN,
	BGP_NHT_KNOWN_MAX,
};

/* What happens to a neighbor and its next hop */
enum bgp_peer_nht_event {
	/* its connection begins an attempt */
	BGP_PEER_NHT_START,
	/* it asks at another moment: a dynamic neighbor's accept, a new address */
	BGP_PEER_NHT_ATTACHED,
	/* an answer or an interface event was applied to its entry */
	BGP_PEER_NHT_CHANGED,
	/* it asked again by a rule that changed (bgp_peer_nht_request()) */
	BGP_PEER_NHT_SETTLED,
	/* its incoming connection has become its own */
	BGP_PEER_NHT_TAKEOVER,
	/* the same, and it had no entry before */
	BGP_PEER_NHT_TAKEOVER_ATTACHED,
	/* its attempt ended as "open failed", and the connection was stopped */
	BGP_PEER_NHT_FAILED,
	/*
	 * What it was told is about nothing any more: it left its entry or got
	 * another one, the entry asks something else, or its VRF is gone.
	 */
	BGP_PEER_NHT_LOST,
	BGP_PEER_NHT_EVENT_MAX,
};

/* BGP nexthop cache value structure. */
struct bgp_nexthop_cache {
	afi_t afi;

	/* The ifindex of the outgoing interface *if* it's a v6 LL */
	ifindex_t ifindex_ipv6_ll;

	/* RB-tree entry. */
	struct bgp_nexthop_cache_item entry;

	/* IGP route's metric. */
	uint32_t metric;
	/*
	 * the one the paths read when they were told last: 0 while the next hop is lost,
	 * BGP_NHT_METRIC_NOT_TOLD: one of them was told another, the next answer tells all
	 */
	uint32_t metric_told;
#define BGP_NHT_METRIC_NOT_TOLD UINT32_MAX

	/* Nexthop number and nexthop linked list.*/
	uint16_t nexthop_num;

	/*
	 * The entry tracks the gateway IP of an overlay index: its validity
	 * also needs a MAC/IP route of the address. Part of the entry's
	 * identity, so a path of the other kind with the same address never
	 * shares the entry.
	 */
	bool is_evpn_gwip_nexthop;
	/* what the tenant knows of that gateway, NULL for an entry of the other kind */
	struct evpn_gw *gateway;

	/*
	 * The next hop has to be connected, as part of the entry's identity
	 * (bgp_nht_need()): who needs it and who does not each have an entry
	 * of their own. False for an entry with a color, which has the need of
	 * the strictest of its holders in BGP_NEXTHOP_CONNECTED alone.
	 */
	bool must_be_connected;

	/*
	 * The path that an answer is handed to now (evaluate_paths()). It keeps
	 * its entry until then, so the walk can go on from it.
	 */
	const struct bgp_path_info *in_hand;

	uint8_t change_flags;
#define BGP_NEXTHOP_CHANGED	      (1 << 0)
#define BGP_NEXTHOP_METRIC_CHANGED    (1 << 1)

	struct nexthop *nexthop;
	/* zebra's count of the answer that they are from, and its association */
	uint32_t answer_change;
	uint64_t answer_id;
	/* the protocol of its route, and whether that may lead to a gateway (zapi_nht_source) */
	uint8_t answer_type;
	uint8_t answer_source;
	/* the bridge domain that the address is in by that answer */
	struct zapi_nht_place answer_place;
	time_t last_update;
	uint16_t flags;

/* Of a gateway IP: its paths were told that it is resolved (struct evpn_gw) */
#define BGP_NEXTHOP_VALID      (1 << 0)
#define BGP_NEXTHOP_REGISTERED (1 << 1)
/* the question asks for a connected route */
#define BGP_NEXTHOP_CONNECTED (1 << 2)
/*
 * What the entry asks now is answered: by zebra, or by the state of the
 * interface it is tracked by. An answer can say that there is no route.
 */
#define BGP_NEXTHOP_ANSWERED	      (1 << 3)
#define BGP_STATIC_ROUTE              (1 << 4)
#define BGP_STATIC_ROUTE_EXACT_MATCH  (1 << 5)
#define BGP_NEXTHOP_LABELED_VALID     (1 << 6)

/* Of a gateway IP: there is a route to it, and it is not resolved */
#define BGP_NEXTHOP_EVPN_INCOMPLETE (1 << 8)

/*
 * The one device zebra resolves the next hop through went down after
 * zebra's answer, and is not back. A finding of bgpd, kept beside the
 * answer: nexthop, nexthop_num and metric are still what zebra said, and
 * VALID and INCOMPLETE are clear. bgp_nht_reach_step() says what ends it.
 */
#define BGP_NEXTHOP_DEVICE_DOWN (1 << 9)

	uint32_t srte_color;

	/*
	 * The connection to zebra (bgp_zebra_num_connects()) in which the entry was
	 * answered last, 0: not since it asks what it asks now. ANSWERED stays when
	 * the connection ends, for the answer stays in use.
	 */
	uint32_t answered_conn;

	/* Back pointer to the cache tree this entry belongs to. */
	struct bgp_nexthop_cache_head *tree;

	struct prefix prefix;
	struct prefix resolved_prefix;
	/* the neighbors at this address, each holds the entry (peer->nht_entry) */
	LIST_HEAD(nht_peer_list, peer) peers;
	LIST_HEAD(path_list, bgp_path_info) paths;
	unsigned int path_count;
	/* those among them whose own prefix is the address: the import check asks for that */
	unsigned int own_prefix_count;
	/* those that the election of a forwarder goes by: ES and A-D routes of EVPN */
	unsigned int election_path_count;
	/* since when there is one of them, in ms of monotime_ns() */
	uint64_t election_since;
	struct bgp *bgp;

	/*
	 * What the entry asks zebra, held since its last ask, NULL when it asks
	 * nothing (bgpd/bgp_zebra_assoc.h).
	 */
	struct bgp_nht_request *request;
};

/* Paths that are on no entry, linked as those of an entry are */
LIST_HEAD(bgp_path_nht_list, bgp_path_info);

extern int bgp_nexthop_cache_compare(const struct bgp_nexthop_cache *a,
				     const struct bgp_nexthop_cache *b);
DECLARE_RBTREE_UNIQ(bgp_nexthop_cache, struct bgp_nexthop_cache, entry,
		    bgp_nexthop_cache_compare);

/* Own tunnel-ip address structure */
struct tip_addr {
	struct ipaddr addr;
	int refcnt;
	/* an EVPN route of a neighbor had it as next hop and was dropped (bgp_nexthop_is_own()) */
	bool dropped;
};

/* Forward declaration(s). */
struct peer;
struct bgp_nexthop;
struct update_subgroup;
struct bgp_dest;
struct attr;

#define BNC_FLAG_DUMP_SIZE 180
extern char *bgp_nexthop_dump_bnc_flags(struct bgp_nexthop_cache *bnc,
					char *buf, size_t len);
extern char *bgp_nexthop_dump_bnc_change_flags(struct bgp_nexthop_cache *bnc,
					       char *buf, size_t len);
/*
 * The prefix the connected table holds for the address ifc, into p: the
 * peer's prefix of a point-to-point address, else the address's own,
 * masked. False when the table holds none for it (an unspecified or a
 * link-local prefix).
 */
extern bool bgp_connected_prefix(const struct connected *ifc, struct prefix *p);
extern void bgp_connected_add(struct bgp *bgp, struct connected *c);
extern void bgp_connected_delete(struct bgp *bgp, struct connected *c);
/* The length of the longest connected prefix that covers address, -1: none does */
extern int bgp_connected_len(const struct bgp *bgp, const struct prefix *address);
extern void bgp_connected_drop(struct bgp *bgp);
extern void bgp_peers_nexthop_refresh(struct bgp *bgp);
extern void bgp_peers_nexthop_settle(struct bgp *bgp);
/*
 * The next hops of peer's session were written, old is what they were: whoever
 * writes them calls it, for the routes whose next-hop question reads them.
 */
extern void bgp_peer_nexthop_changed(struct peer *peer, const struct bgp_nexthop *old);
extern bool bgp_subgrp_multiaccess_check_v4(struct in_addr nexthop,
					    struct update_subgroup *subgrp,
					    struct peer *exclude);
extern bool bgp_subgrp_multiaccess_check_v6(struct in6_addr nexthop,
					    struct update_subgroup *subgrp,
					    struct peer *exclude);
extern bool bgp_multiaccess_check_v4(struct in_addr nexthop, struct peer *peer);
extern bool bgp_multiaccess_check_v6(struct in6_addr nexthop,
				     struct peer *peer);
extern int bgp_config_write_scan_time(struct vty *vty);
extern bool bgp_nexthop_is_own(struct bgp *bgp, const struct prefix *address, bool dropped);
/*
 * A route of a labeled family goes out, or stays here, by the answer whether address
 * is one of this router: the family is announced again when that changes. Not needed
 * where address is the next hop that next-hop tracking has for the path itself.
 */
extern void bgp_address_asked(struct bgp *bgp, const struct prefix *address, afi_t afi,
			      safi_t safi);
extern bool bgp_nexthop_is_martian(struct bgp *bgp, const struct prefix *address, bool dropped);
extern bool bgp_nexthop_self(struct bgp *bgp, afi_t afi, uint8_t type, uint8_t sub_type,
			     struct attr *attr, struct bgp_dest *dest);
extern bool bgp_hostroute_self(struct bgp *bgp, const struct prefix *p);
extern struct bgp_nexthop_cache *bnc_new(struct bgp_nexthop_cache_head *tree,
					 struct prefix *prefix, uint32_t srte_color,
					 ifindex_t ifindex, bool evpn_gwip, bool must_be_connected);
/* The one end of an entry: it leaves the request it holds */
extern void bnc_free(struct bgp_nexthop_cache *bnc);
/* The entry without the need for a connected route, and the one with it or without */
extern struct bgp_nexthop_cache *bnc_find(struct bgp_nexthop_cache_head *tree,
					  struct prefix *prefix, uint32_t srte_color,
					  ifindex_t ifindex, bool evpn_gwip);
extern struct bgp_nexthop_cache *bnc_find_need(struct bgp_nexthop_cache_head *tree,
					       struct prefix *prefix, uint32_t srte_color,
					       ifindex_t ifindex, bool evpn_gwip,
					       bool must_be_connected);
extern void bnc_nexthop_free(struct bgp_nexthop_cache *bnc);
extern void bgp_scan_init(struct bgp *bgp);
extern void bgp_scan_finish(struct bgp *bgp);
extern void bgp_scan_vty_init(void);
extern void bgp_address_init(struct bgp *bgp);
extern void bgp_address_destroy(struct bgp *bgp);
extern bool bgp_tip_add(struct bgp *bgp, struct ipaddr *tip);
extern void bgp_tip_del(struct bgp *bgp, struct ipaddr *tip);
extern void bgp_tip_hash_init(struct bgp *bgp);
extern void bgp_tip_hash_destroy(struct bgp *bgp);

extern void bgp_nexthop_show_address_hash(struct vty *vty, struct bgp *bgp);
#endif /* _QUAGGA_BGP_NEXTHOP_H */
