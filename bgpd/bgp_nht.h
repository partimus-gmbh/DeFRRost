// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP Nexthop tracking
 * Copyright (C) 2013 Cumulus Networks, Inc.
 */

#ifndef _BGP_NHT_H
#define _BGP_NHT_H

#include "bgpd/bgp_path_nht.h"
#include "bgpd/bgp_zebra_assoc.h"

/**
 * bgp_nexthop_update() - process a nexthop update message from Zebra.
 */
extern void bgp_nexthop_update(struct vrf *vrf, struct prefix *match, struct zapi_route *nhr,
			       const struct zapi_nht_answer *answer);

/*
 * What is known of a next hop that zebra resolves. Only zebra's answer makes
 * it reachable. That its one device went down is seen here before zebra has
 * a new answer: the next hop is not reachable then, and the answer is kept.
 */
enum bgp_nht_reach {
	/* no route, or no answer yet to what the entry asks now */
	BGP_NHT_REACH_NONE,
	BGP_NHT_REACH_ANSWERED,
	/* answered, and the device of the answer is down */
	BGP_NHT_REACH_DEVICE_DOWN,
	BGP_NHT_REACH_MAX,
};

/* the device: the only one that the resolution the entry holds goes through */
enum bgp_nht_reach_event {
	BGP_NHT_EV_ANSWER_ROUTE,
	BGP_NHT_EV_ANSWER_NONE,
	BGP_NHT_EV_DEVICE_DOWN,
	BGP_NHT_EV_DEVICE_UP,
	/* the answer is not about what the entry asks now, or its VRF is gone */
	BGP_NHT_EV_ANSWER_ENDED,
	BGP_NHT_EV_MAX,
};

struct bgp_nht_reach_step {
	enum bgp_nht_reach next;
	/* the resolution the entry holds ends, before an answer brings a new one */
	bool drop;
	/* reachability follows the device: the paths and the neighbor take it */
	bool changed;
};

extern struct bgp_nht_reach_step bgp_nht_reach_step(enum bgp_nht_reach reach,
						    enum bgp_nht_reach_event ev);

struct bgp_peer_nht_facts {
	enum bgp_nht_known told;  /* what the neighbor was told last */
	enum bgp_nht_known known; /* of the entry it holds, UNKNOWN without one */
	bool zebra_seen;	  /* zebra was connected at least once */
	bool ask_again;		  /* the attempt may ask again when it fails */
	bool request_queued;	  /* its rule changed, and it has not asked by it yet */
	bool was_up;		  /* it was told UP, and no loss since */
};

/* What is told is always what is known */
struct bgp_peer_nht_step {
	enum bgp_nht_known told;
	bool go;	    /* START only: the attempt goes on, else it waits */
	bool tell;	    /* the neighbor's own connection */
	bool tell_incoming; /* its incoming connection, if there is one */
	bool ask_again;
	bool retry; /* FAILED only: the next hop came while the attempt ran */
	/*
	 * Kept while nothing is known, as after a change of its rule: the
	 * same answer once more is told, but it is no next hop that came.
	 */
	bool was_up;
};

/*
 * Each change of what is known is told once. What is not known is told to
 * nobody, a loss also to the incoming connection. A start reads what is
 * known in place of being told. A change while a request is queued answers
 * the question of before: it passes the neighbor over, and the request tells
 * what is known when it has asked.
 */
extern struct bgp_peer_nht_step bgp_peer_nht_step(const struct bgp_peer_nht_facts *facts,
						  enum bgp_peer_nht_event ev);

enum bgp_nht_reaction {
	BGP_NHT_REACT_NOTHING,
	BGP_NHT_REACT_START, /* start an idle connection ahead of its start timer */
	BGP_NHT_REACT_RETRY, /* dial now, not when the connect timer is out */
	BGP_NHT_REACT_LATER, /* start or dial, but only when it is due again */
	BGP_NHT_REACT_END,   /* end the attempt or the session */
};

/* A connection that is told about the next hop. The settings are the configured neighbor's. */
struct bgp_nht_listener {
	enum bgp_fsm_status status;
	bool has_socket;   /* an accepted connection has one in Active, too */
	bool retry_queued; /* by an earlier word about the next hop */
	bool passive;
	bool bfd_held;	   /* by the strict mode of BFD */
	bool may_start;	   /* where the start timer of an idle neighbor would run */
	bool ends_at_loss; /* fast convergence, or ttl-security for a connected neighbor */
	bool was_up;	   /* its next hop was up before: it is idle for another reason */
	bool early;	   /* it was dialled for such a word a moment ago (bgp_dial_back_due()) */
};

/* What a connection does when it is told that the next hop is up, or lost */
extern enum bgp_nht_reaction bgp_nht_reaction(const struct bgp_nht_listener *listener, bool up);

/*
 * The configured neighbor peer asks for its own address, and holds the entry
 * after it, or none where it has no address to ask for. True: the address is
 * reachable.
 */
extern bool bgp_nht_peer_ask(struct peer *peer);

/*
 * The IGP metric of the way path forwards, stored at no path: an answer changes
 * it for every path that reads the entry, at once. The entry is the one path is
 * on, whatever put it there, or for a copy without an entry that of its source.
 * bgp_path_igp_entry(): NULL where neither has one. The metric is then 0, and
 * for an entry that does not resolve.
 */
extern const struct bgp_nexthop_cache *bgp_path_igp_entry(const struct bgp_path_info *path);
extern uint32_t bgp_path_igp_metric(const struct bgp_path_info *path);

/* Where the packets of a path go: read at its first source, stored at no copy */
struct bgp_path_way {
	enum bgp_path_hop kind;
	/* of the next hop or the gateway, an IPv4 one never in its mapped form. AF_UNSPEC for a device. */
	struct prefix address;
	/* where the address is looked up */
	struct bgp *instance;
	/* of a link-local address, or the device itself. 0 for not known. */
	ifindex_t link;
	/* the global address that the source has beside a link-local one, else unspecified */
	struct in6_addr global;
};
extern struct bgp_path_way bgp_path_way(const struct bgp_path_info *path);
/* 0.0.0.0 and :: are none */
extern bool bgp_path_way_has_address(const struct bgp_path_way *way);

/* What a compare says of a path */
struct bgp_path_nht_result {
	/* false: next-hop tracking has no word on the path */
	bool says;
	bool valid;
	/* the path is on another entry than before, or on none */
	bool moved;
};

/*
 * Compare what pi asks of next-hop tracking, by its attribute and the settings
 * of now, with the entry it holds, and make the difference. pi is in its table,
 * or is added to it next. The caller writes the flag and publishes.
 */
extern struct bgp_path_nht_result bgp_path_nht_sync(struct bgp_path_info *pi);

/*
 * Whoever changes what the next-hop question of paths depends on beside the
 * paths says so here, after the change: for the paths that peer sent and their
 * copies, or with NULL for all of the instance bgp. Once the commit or the
 * event is through, the paths that read it are asked again, and a changed
 * verdict is published. Nothing else is to do.
 */
extern void bgp_nht_input_changed(struct bgp *bgp, struct peer *peer, enum bgp_nht_input input);

/*
 * What a copy from another instance forwards through may have changed, which it has in
 * the list of no reader where it was refused: a changed verdict goes to who owns it.
 */
extern void bgp_path_nht_ask_copy(struct bgp_path_info *copy);

/*
 * The link of the link-local next hop of pi, by which it is tracked, or on
 * which its neighbor is now where it is not tracked. 0: neither says one.
 */
extern ifindex_t bgp_path_nht_link(struct bgp_path_info *pi, const struct in6_addr *hop);

/* The entry pi holds has a valid answer for it. Nothing is asked. */
extern bool bgp_path_nht_reachable(struct bgp_path_info *pi);

/**
 * bgp_unlink_nexthop() - Unlink the nexthop object from the path structure.
 * ARGUMENTS:
 *   p - path structure.
 */
extern void bgp_unlink_nexthop(struct bgp_path_info *p);

/*
 * A neighbor holds the entry of its address: the entry it holds has it in its
 * list, and nobody finds the one from the other by the address. Asked by
 * bgp_nht_peer_ask(), let go here.
 */
extern void bgp_nht_peer_release(struct peer *peer);
/* What is known of the address of the neighbor now. */
extern enum bgp_nht_known bgp_nht_peer_known(const struct peer *peer);
/*
 * Whether only a connected route makes the next hop of the neighbor good, and
 * that of a route it sent in the family safi: a single-hop external neighbor
 * whose connected check is on.
 */
extern bool bgp_peer_needs_connected(const struct peer *peer);
extern bool bgp_path_needs_connected(const struct peer *peer, safi_t safi);
/* As path_nh_map() for a path: both sides of the reference, NULL for none. Frees no entry. */
extern void peer_nh_map(struct peer *peer, struct bgp_nexthop_cache *bnc);

/*
 * Something happened to the neighbor or to the entry it holds: decided by
 * bgp_peer_nht_step(), remembered, and told to its connections.
 */
extern struct bgp_peer_nht_step bgp_peer_nht_event(struct peer *peer, enum bgp_peer_nht_event ev);

/*
 * Cleanup nexthop registration and status information for BGP nexthops
 * pertaining to this VRF. This is invoked upon VRF deletion.
 */
extern void bgp_cleanup_nexthops(struct bgp *bgp);

/*
 * zebra holds no registration of a next hop of bgp any more: the zebra that
 * held them went, or the VRF did. Each next hop, of the next hop cache and
 * of the import check, is registered anew with the instance
 * (bgp_nht_register_nexthops()), and zebra's answer to that brings its
 * resolution up to date.
 */
extern void bgp_nht_registrations_lost(struct bgp *bgp);

/*
 * The association of an instance with its VRF id and the zebra connection
 * (bgp_zebra_assoc.h). Its open, at the instance's register call while
 * connected and known to zebra. Its end at an id change or the instance's
 * end: every registration it made is taken back while the recorded VRF id
 * names the instance. Its end with the connection.
 */
extern void bgp_nht_assoc_open(struct bgp *bgp);
extern void bgp_nht_assoc_end(struct bgp *bgp, enum bgp_zebra_assoc_event ev);
extern void bgp_nht_assoc_conn(struct bgp *bgp, enum bgp_zebra_assoc_event ev);
/*
 * The id of the association under which bgpd sent the entry's registration
 * and has not taken it back, 0 for none. Sent is not accepted: zebra may
 * have refused the registration or removed it since.
 */
extern uint64_t bgp_nht_registration_id(const struct bgp_nexthop_cache *bnc);

/*
 * The first next hop, or network to look up, of bgp that a path waits for
 * zebra's answer about (bgp_gr_question_open()), NULL for none.
 */
extern const struct bgp_nexthop_cache *bgp_nht_question_open(struct bgp *bgp);
/*
 * For the next hops with a path that the election of a forwarder goes by, and no answer of the
 * zebra that is connected now, whether it was asked already or not: since when the one that
 * waits longest has such a path, in ms of monotime_ns(), 0 for none.
 */
extern uint64_t bgp_nht_election_waits_since(struct bgp *bgp);
/*
 * Whether one of these has no answer of the zebra that is connected, or there is no route to it:
 * the node behind it is not told to zebra.
 */
extern bool bgp_nht_election_hop_open(struct bgp *bgp);

/*
 * The entry leaves the request it holds, if any: the last entry that leaves
 * a request takes its registration back. Only the end of the entry calls it,
 * bnc_free().
 */
extern void bgp_nht_entry_release(struct bgp_nexthop_cache *bnc);

/*
 * Add or remove the tracking of the bgp_path_info that
 * uses this nexthop
 */
extern void path_nh_map(struct bgp_path_info *path,
			struct bgp_nexthop_cache *bnc, bool make);

/* The path is on no entry, but in list, NULL for in none. It holds none that is to be freed. */
extern void path_nh_list(struct bgp_path_info *path, struct bgp_path_nht_list *list);

/* The path is on an entry or in a list of an instance */
extern bool bgp_path_nht_listed(const struct bgp_path_info *path);

/* The lists of the instance end, whatever is still in them */
extern void bgp_path_nht_lists_reset(struct bgp *bgp);
/*
 * When we actually have the connection to
 * the zebra daemon, we need to reregister
 * any nexthops we may have sitting around,
 * those of the import check included
 */
extern void bgp_nht_register_nexthops(struct bgp *bgp);

/*
 * An answer about bnc, or a judgment of its gateway (bnc->change_flags), for its
 * paths, for the copies that read their metric through them, and for its neighbors.
 */
extern void evaluate_paths(struct bgp_nexthop_cache *bnc);

extern void bgp_nht_ifp_up(struct interface *ifp);
extern void bgp_nht_ifp_down(struct interface *ifp);
/*
 * BGP may send labelled packets over ifp from now on, or no longer. The
 * imports of labelled routes read it, zebra knows nothing of it: the paths of
 * each next hop with a way over ifp are judged again, however many ways it has.
 */
extern void bgp_nht_ifp_forwarding_changed(struct interface *ifp);

/* called when a path becomes valid or invalid, because of nexthop tracking */
DECLARE_HOOK(bgp_nht_path_update, (struct bgp *bgp, struct bgp_path_info *pi, bool valid),
	     (bgp, pi, valid));

#endif /* _BGP_NHT_H */
