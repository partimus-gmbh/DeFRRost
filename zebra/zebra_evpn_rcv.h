// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * EVPN receive side: what zebra makes of a peer's route or a local
 * neighbor that claims one of this node's entries.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_RCV_H
#define _ZEBRA_EVPN_RCV_H

#include "lib/ipaddr.h"
#include "lib/prefix.h"
#include "lib/typesafe.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * bgpd hands zebra every peer route, whatever MAC it carries. zebra
 * refuses to install those that would take over an entry of this node:
 *
 * - an IRB MAC (frr-services unique or anycast set): a peer's anycast
 *   route serves the same set, a route for the unique MAC is a conflict,
 * - an IRB address with another MAC: the address never moves,
 * - the MAC of a device that is part of the route's bridge domain (the
 *   bridge, a port of it, the SVI, a macvlan on that): installing it would
 *   move the bridge's local FDB entry to the VXLAN port. A device elsewhere
 *   on the node has no part in the bridge domain, and refuses nothing there.
 *
 * Locally, a neighbor never takes over an IRB address or an address a peer
 * advertises as static (RFC 7432 section 15.2), nor has the MAC of an IRB
 * device, and a host never takes over a peer's static MAC. Nor does a host
 * take over with another MAC an address that a peer binds immutably (RFC 9047
 * section 3.2), and such a route takes the address from a host whatever its
 * sequence. Which of several bindings of one address wins is BGP's
 * per-address selection. It reads frr-services
 * evpn/arp-nd-community/receive-immutable-flag, zebra is told I only where it
 * counts.
 *
 * Every refusal except a peer serving the same anycast set counts per
 * reason, records the last offender and logs a warning at most once per
 * ZEBRA_EVPN_RCV_WARN_SECS and reason.
 *
 * zebra keeps every route BGP selected and handed it, one per address
 * (the binding of the address) and one per MAC for the MAC-only routes,
 * as BGP sent it: MAC, VTEP, flags, ARP/ND community, sequence and ESI. BGP selects them as
 * zebra does, per address and per MAC, the sequence included. A route for
 * the same address or MAC replaces the one kept and what zebra installed
 * for it, whatever its sequence: the route it replaces is not BGP's any
 * more. The sequence decides only between a peer's route and a local
 * entry. A withdrawal of the route kept drops it, one of a route replaced
 * already takes out what is still installed of that one and installs the
 * kept one.
 *
 * What zebra makes of a kept route (ZEBRA_EVPN_RCV_*) follows from it and
 * the rules alone: nothing if refused or if it is a peer's static route
 * on a local ES, a sync entry for another route on a local ES, else a
 * remote entry. Every change goes through one step that takes the old
 * outcome out before the new one goes in: a new route for the same
 * address or MAC, an ownership change (zebra_evpn_rcv_owner_changed(): a
 * device takes or gives up a MAC, an IRB set its MAC or address), a
 * change of a receive setting (zebra_evpn_rcv_settings_reconcile()). A
 * refused route thus takes out the binding it replaces.
 *
 * A device MAC belongs to this node while the kernel has the device, up
 * or down (zebra_evpn_own_wire.h).
 */

struct zebra_evpn;
struct zebra_mac;
struct zebra_neigh;
struct interface;
struct json_object;
struct vty;

enum zebra_evpn_rcv_reason {
	ZEBRA_EVPN_RCV_UNIQUE_MAC,	       /* peer route for the unique MAC */
	ZEBRA_EVPN_RCV_IRB_ADDRESS,	       /* peer route for an IRB address */
	ZEBRA_EVPN_RCV_DEVICE_MAC,	       /* peer route for a device MAC */
	ZEBRA_EVPN_RCV_LOCAL_IRB_ADDRESS,      /* local neighbor for an IRB address */
	ZEBRA_EVPN_RCV_LOCAL_REMOTE_STATIC,    /* local claim of a peer's static entry */
	ZEBRA_EVPN_RCV_LOCAL_IRB_MAC,	       /* local neighbor with an IRB MAC */
	ZEBRA_EVPN_RCV_LOCAL_REMOTE_IMMUTABLE, /* local claim of a peer's immutable binding */
	ZEBRA_EVPN_RCV_REASONS,
};

#define ZEBRA_EVPN_RCV_WARN_SECS 60

struct zebra_evpn_rcv_offender {
	bool valid;
	enum zebra_evpn_rcv_reason reason;
	struct ethaddr mac;
	struct ipaddr ip;   /* IPADDR_NONE without an address */
	struct ipaddr vtep; /* the peer's, IPADDR_NONE for a local claim */
	time_t when;	    /* wall clock */
};

/*
 * The peers' paths for an IRB MAC, as bgpd reports them
 * (ZEBRA_REMOTE_MACIP_PEERS, bgpd/bgp_evpn_irb.h): every peer route with
 * the MAC, the best one and the others, which zebra never installs, and
 * every peer route for one of its addresses with another MAC. A new one of
 * those counts as an irb-address refusal.
 */
struct zebra_evpn_rcv_path {
	struct ipaddr vtep;
	struct ethaddr mac; /* another MAC: a claim of an address of the MAC */
	struct ipaddr ip;   /* IPADDR_NONE: MAC-only route */
	uint8_t flags;	    /* ZEBRA_MACIP_TYPE_* */
	uint32_t seq;
};

PREDECL_HASH(zebra_evpn_rcv_macs);

struct zebra_evpn_rcv_mac {
	struct zebra_evpn_rcv_macs_item item;
	struct ethaddr mac;
	struct zebra_evpn_rcv_path *paths; /* darr */
	bool incomplete;		   /* bgpd had more paths than it sent */
	uint32_t session;		   /* that said it, see rib_session_is_stale() */
};

/* A peer route BGP selected, see above. */
PREDECL_HASH(zebra_evpn_rcv_routes);
PREDECL_RBTREE_UNIQ(zebra_evpn_rcv_bymac);
struct zebra_evpn_rcv_route {
	struct zebra_evpn_rcv_routes_item item; /* by address, MAC-only by MAC */
	struct zebra_evpn_rcv_bymac_item mitem; /* by MAC, then address */
	struct ethaddr mac;
	struct ipaddr ip;   /* IPADDR_NONE: MAC-only route */
	struct ipaddr vtep; /* zero on an ES: the ES is the nexthop */
	struct ipaddr peer; /* the VTEP of the peer that sent it, also on an ES */
	uint8_t flags;	    /* ZEBRA_MACIP_TYPE_* */
	uint8_t arp_nd;	    /* ZEBRA_MACIP_ARP_ND_* the route carried */
	uint32_t seq;
	esi_t esi;
	uint32_t session; /* that said it, see rib_session_is_stale() */
	bool refused;	 /* this node owns its MAC or address */
	bool moved;	 /* its VTEP or number is not the one that was installed last */
	uint8_t applied; /* ZEBRA_EVPN_RCV_* zebra installed for it */
};

/* What zebra makes of a route kept. */
#define ZEBRA_EVPN_RCV_NONE   0 /* nothing: refused, or not synced */
#define ZEBRA_EVPN_RCV_SYNC   1 /* a sync entry of a local ES */
#define ZEBRA_EVPN_RCV_REMOTE 2 /* a remote entry */

/* Per-EVPN state, embedded in struct zebra_evpn */
struct zebra_evpn_rcv {
	uint32_t refused[ZEBRA_EVPN_RCV_REASONS];
	time_t warned[ZEBRA_EVPN_RCV_REASONS]; /* monotime of the last warning */
	struct zebra_evpn_rcv_offender last;
	struct zebra_evpn_rcv_macs_head macs;
	struct zebra_evpn_rcv_routes_head routes;
	struct zebra_evpn_rcv_bymac_head bymac;
	bool default_gateway_as_static; /* the policy the remote MACs have */
	bool default_router;		/* the default R the remote neighbors have */
};

extern void zebra_evpn_rcv_init(struct zebra_evpn *zevpn);
extern void zebra_evpn_rcv_cleanup(struct zebra_evpn *zevpn);

/* BGP no longer has the EVPN's routes for zebra: drop its peer paths and
 * routes kept, BGP sends them again with the EVPN */
extern void zebra_evpn_rcv_flush(struct zebra_evpn *zevpn);

/* The peers' paths for mac (a darr, NULL if bgpd reported none). */
extern const struct zebra_evpn_rcv_path *zebra_evpn_rcv_paths(struct zebra_evpn *zevpn,
							      const struct ethaddr *mac);
/* false if bgpd had more paths for mac than it could send */
extern bool zebra_evpn_rcv_paths_complete(struct zebra_evpn *zevpn, const struct ethaddr *mac);

struct zserv;
struct zmsghdr;
struct stream;
struct zebra_vrf;
extern void zebra_evpn_rcv_zapi_peers(struct zserv *client, struct zmsghdr *hdr,
				      struct stream *msg, struct zebra_vrf *zvrf);

extern const char *zebra_evpn_rcv_reason_name(enum zebra_evpn_rcv_reason reason);

/*
 * A peer's MAC/IP route BGP selected (ip NULL for a MAC-only route). vtep
 * is its forwarding next hop (zero on an ES), peer the VTEP of the peer that
 * sent it (of the ES peer for a sync path), for reports. session said it: one
 * before the session of the route kept changes nothing.
 */
extern void zebra_evpn_rcv_remote_add(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				      const struct ipaddr *ip, uint8_t flags, uint8_t arp_nd,
				      uint32_t seq, const struct ipaddr *vtep, const esi_t *esi,
				      const struct ipaddr *peer, uint32_t session);

/*
 * Whether zebra has a remote entry for the route kept of mac (ip NULL) or of ip,
 * and the route is not stale at the cut. The remote MACs and neighbors are made
 * of the routes kept: one without a route is from before zebra's start or was
 * left behind. A route of a MAC with an address makes the neighbor, the MAC is
 * only held for it.
 */
extern bool zebra_evpn_rcv_names(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				 const struct ipaddr *ip, int64_t cut);

/*
 * What no session behind the cut said goes (rib_session_is_stale()). The
 * routes kept, each as at a withdrawal, left: the rows it may still end, as in
 * struct l2vni_walk_ctx.
 */
extern void zebra_evpn_rcv_routes_end(struct zebra_evpn *zevpn, int64_t cut, unsigned int *left);
/*
 * And the peers' paths for the IRB MACs. They are taken when their message is
 * read, the routes from zebra's queue: what ends both does each at its place.
 */
extern void zebra_evpn_rcv_peers_end(struct zebra_evpn *zevpn, int64_t cut, unsigned int *left);

/*
 * BGP withdrew a peer route, see above: the session's own goes whatever the
 * VTEP is. What an earlier session said, or the kernel had, stays unless it is
 * the route of that MAC to that VTEP. bgpd withdraws it in the wait of its
 * restart, before it knows who else has the host.
 */
extern void zebra_evpn_rcv_remote_del(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				      const struct ipaddr *ip, const struct ipaddr *vtep,
				      uint32_t session);

/*
 * What the MAC-only route kept for mac stood behind has ended, a host here or
 * the hold of a peer: it goes in now. It is bgpd's word as long as it is kept,
 * and the session that said it is open: what a bgpd before said stays where it
 * is, but nothing new is made of it. remote_alone: not a route of a peer of a
 * segment here, bgpd says those again when the segment changes.
 */
extern void zebra_evpn_rcv_mac_in_force(struct zebra_evpn *zevpn, const struct ethaddr *mac,
					bool remote_alone);

/*
 * The number that a host heard at the port of the segment esi has by all routes that are
 * kept for the MAC, with an address or without (zevpn_hosts_seq())
 */
extern uint32_t zebra_evpn_rcv_mac_seq(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				       const esi_t *esi);

/*
 * This node took or gave up mac (ip NULL) or ip (mac NULL): take out the
 * routes kept it refuses now, install those it does not refuse any more.
 */
extern void zebra_evpn_rcv_owner_changed(struct zebra_evpn *zevpn, const struct ethaddr *mac,
					 const struct ipaddr *ip);

/*
 * The same for the MACs that are noted at the place, which are count: the
 * instance is there. It costs no more than the smaller of the two, the notes or
 * the routes kept.
 */
struct zown_notes_head;
struct zown_place;
extern void zebra_evpn_rcv_owners_changed(struct zebra_evpn *zevpn,
					  const struct zown_notes_head *notes,
					  const struct zown_place *place, size_t count);

/* The instance is in another bridge or VLAN, where other devices are: the same for each route */
extern void zebra_evpn_rcv_place_changed(struct zebra_evpn *zevpn);

/*
 * The IRB engine is about to take mac (ip NULL) or ip (mac NULL) over
 * from a peer and removes the peer's entry itself: the routes kept for it
 * are refused from now on.
 */
extern void zebra_evpn_rcv_owner_taking(struct zebra_evpn *zevpn, const struct ethaddr *mac,
					const struct ipaddr *ip);

/*
 * A local neighbor of ip with mac the kernel learned: true if it must not be
 * learned, and then the kernel's row with the MAC goes, for the owner's if
 * there is one. n is zebra's entry for ip, NULL if there is none.
 */
extern bool zebra_evpn_rcv_local_neigh_refused(struct zebra_evpn *zevpn, struct zebra_neigh *n,
					       const struct ipaddr *ip, const struct ethaddr *mac);
/* The same question alone: nothing is counted and no row goes */
extern bool zebra_evpn_rcv_local_neigh_refusal(struct zebra_evpn *zevpn, struct zebra_neigh *n,
					       const struct ipaddr *ip, const struct ethaddr *mac);

/*
 * Whether a peer route or remote MAC is static, the one rule for the
 * dataplane, local learning, the sequence order and sync routes: the MAC
 * Mobility static flag, or the Default Gateway community where the bridge
 * domain counts it as static (frr-services
 * evpn/default-gateway-community/receive).
 */
extern bool zebra_evpn_rcv_flags_static(const struct zebra_evpn *zevpn, uint8_t flags);
struct zebra_mac;
extern bool zebra_evpn_rcv_mac_is_remote_static(const struct zebra_evpn *zevpn,
						const struct zebra_mac *mac);

/*
 * Whether the neighbor of a peer's route for ip is a router (NTF_ROUTER,
 * the R the bridge's ND suppression answers with), the one rule for
 * remote and sync entries, flags and arp_nd (ZEBRA_MACIP_ARP_ND_*) as
 * the route carried them: IPv6 only. The ARP/ND community's R if the
 * route carries one (RFC 9047 3.2), else a router if it carries the
 * Default Gateway community (RFC 7432 7.8), else the bridge domain's
 * default (frr-services evpn/arp-nd-community/default-router-flag).
 */
extern bool zebra_evpn_rcv_router(const struct zebra_evpn *zevpn, const struct ipaddr *ip,
				  uint8_t flags, uint8_t arp_nd);

/*
 * Whether a peer's binding of ip with arp_nd (ZEBRA_MACIP_ARP_ND_*) is
 * immutable, the one rule for zebra: an address, and I. bgpd sets it for the
 * MAC and the address where the bridge domain honors I (frr-services
 * evpn/arp-nd-community/receive-immutable-flag): the route itself can have come
 * without the community (RFC 9047 section 3.2). A route without an address
 * ignores I.
 */
extern bool zebra_evpn_rcv_immutable(const struct ipaddr *ip, uint8_t arp_nd);

/* The route that is kept for the address, NULL for none */
extern const struct zebra_evpn_rcv_route *zebra_evpn_rcv_of_address(struct zebra_evpn *zevpn,
								    const struct ipaddr *ip);
/* The same, if it says the MAC that the neighbor has */
extern const struct zebra_evpn_rcv_route *zebra_evpn_rcv_of_neigh(const struct zebra_neigh *n);
/*
 * The route from another node has its address: it goes in, whatever refused it when it came
 */
extern void zebra_evpn_rcv_in_force(struct zebra_evpn *zevpn, const struct zebra_evpn_rcv_route *r);
/* zaddr_note() for each address that a peer's route says for the MAC */
extern void zebra_evpn_rcv_note_addresses(struct zebra_evpn *zevpn, const struct ethaddr *mac);
/*
 * bgpd has got the segment or has lost it, or the form of its port is another one: a route of
 * its peers that was not applied goes in now, or one that was goes out, in every instance.
 * That of a MAC goes out where the form is closed alone, which shares no hosts.
 */
extern void zebra_evpn_rcv_segment_changed(const esi_t *esi);

/*
 * Whether a host here has only claimed the address of the local neighbor: it has
 * not answered yet, and the route that is kept for the address has another MAC.
 */
extern bool zebra_evpn_rcv_neigh_claimed(struct zebra_evpn *zevpn, const struct zebra_neigh *n);

/*
 * Whether the peer of a remote neighbor binds its address to its MAC, static or
 * immutable: zebra_evpn_rcv_local_neigh_refused() lets no host here have the
 * address with another MAC. Who changes what this reads kicks the neighbor's row.
 */
extern bool zebra_evpn_rcv_neigh_bound(struct zebra_evpn *zevpn, const struct zebra_neigh *n);

/*
 * Whether the MAC of a remote neighbor is its peer's static one, by the route of
 * the MAC or by that of the address: either can be here before the other. The row
 * of the neighbor is the route's then, wherever frames with the MAC are seen (RFC
 * 7432 section 15.2). Whether a host's answer is refused is not asked here: that
 * follows from the route of the MAC alone.
 */
extern bool zebra_evpn_rcv_neigh_static(struct zebra_evpn *zevpn, const struct zebra_neigh *n);

/*
 * A receive setting changed somewhere (evpn/default-gateway-community/
 * receive, evpn/arp-nd-community/default-router-flag): in every EVPN whose
 * value differs from the one its routes were installed with, apply it to the
 * routes kept that it decides for.
 */
extern void zebra_evpn_rcv_settings_reconcile(void);

/*
 * What a MAC's entry is to the MAC-only route that is kept for it. A route that
 * is not in force stays kept, and is when what stands against it ends.
 */
enum zebra_evpn_rcv_force {
	ZEBRA_EVPN_RCV_IN_FORCE,
	ZEBRA_EVPN_RCV_OWN_MAC,		  /* refused: a gateway set or a device has the MAC */
	ZEBRA_EVPN_RCV_STATIC_ON_SEGMENT, /* a peer's static MAC of a segment here */
	ZEBRA_EVPN_RCV_SEGMENT_NOT_READY,
	ZEBRA_EVPN_RCV_HOST,	/* a host here won against it */
	ZEBRA_EVPN_RCV_WAITING, /* nobody has the MAC, bgpd has to say the route again */
};

/* That route for the show of one MAC: into json, the MAC's object, or to vty without one */
extern void zebra_evpn_rcv_route_show(struct vty *vty, struct json_object *json,
				      const struct zebra_mac *mac);

/* A local claim of a peer's static entry refused elsewhere, see above. */
extern void zebra_evpn_rcv_local_claim(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				       const struct ipaddr *ip);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_RCV_H */
