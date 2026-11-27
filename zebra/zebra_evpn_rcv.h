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
 * - the MAC of a local device: installing it would move the bridge's
 *   local FDB entry to the VXLAN port.
 *
 * Locally, a neighbor never takes over an IRB address or an address a peer
 * advertises as static (RFC 7432 section 15.2), and a host never takes
 * over a peer's static MAC.
 *
 * Every refusal except a peer serving the same anycast set counts per
 * reason, records the last offender and logs a warning at most once per
 * ZEBRA_EVPN_RCV_WARN_SECS and reason.
 */

struct zebra_evpn;
struct zebra_neigh;
struct interface;

enum zebra_evpn_rcv_reason {
	ZEBRA_EVPN_RCV_UNIQUE_MAC,	    /* peer route for the unique MAC */
	ZEBRA_EVPN_RCV_IRB_ADDRESS,	    /* peer route for an IRB address */
	ZEBRA_EVPN_RCV_DEVICE_MAC,	    /* peer route for a device MAC */
	ZEBRA_EVPN_RCV_LOCAL_IRB_ADDRESS,   /* local neighbor for an IRB address */
	ZEBRA_EVPN_RCV_LOCAL_REMOTE_STATIC, /* local claim of a peer's static entry */
	ZEBRA_EVPN_RCV_REASONS,
};

#define ZEBRA_EVPN_RCV_WARN_SECS 60

struct zebra_evpn_rcv_offender {
	bool valid;
	enum zebra_evpn_rcv_reason reason;
	struct ethaddr mac;
	struct ipaddr ip;   /* IPADDR_NONE without an address */
	struct ipaddr vtep; /* IPADDR_NONE for a local claim */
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
};

/* Per-EVPN state, embedded in struct zebra_evpn */
struct zebra_evpn_rcv {
	uint32_t refused[ZEBRA_EVPN_RCV_REASONS];
	time_t warned[ZEBRA_EVPN_RCV_REASONS]; /* monotime of the last warning */
	struct zebra_evpn_rcv_offender last;
	struct zebra_evpn_rcv_macs_head macs;
};

extern void zebra_evpn_rcv_init(struct zebra_evpn *zevpn);
extern void zebra_evpn_rcv_cleanup(struct zebra_evpn *zevpn);

/* The peers' paths for mac (a darr, NULL if bgpd reported none). */
extern const struct zebra_evpn_rcv_path *zebra_evpn_rcv_paths(struct zebra_evpn *zevpn,
							      const struct ethaddr *mac);

struct zserv;
struct zmsghdr;
struct stream;
struct zebra_vrf;
extern void zebra_evpn_rcv_zapi_peers(struct zserv *client, struct zmsghdr *hdr,
				      struct stream *msg, struct zebra_vrf *zvrf);

extern const char *zebra_evpn_rcv_reason_name(enum zebra_evpn_rcv_reason reason);

/*
 * A peer's MAC/IP route (ip NULL for a MAC-only route): true if zebra must
 * not install it.
 */
extern bool zebra_evpn_rcv_remote_refused(struct zebra_evpn *zevpn, const struct ethaddr *mac,
					  const struct ipaddr *ip, const struct ipaddr *vtep);

/*
 * A local neighbor of ip with mac: true if it must not be learned. n is
 * zebra's entry for ip, NULL if there is none.
 */
extern bool zebra_evpn_rcv_local_neigh_refused(struct zebra_evpn *zevpn, struct zebra_neigh *n,
					       const struct ipaddr *ip, const struct ethaddr *mac);

/*
 * Whether a remote MAC is static: the MAC Mobility static flag, or the
 * Default Gateway community where the bridge domain counts it as static
 * (frr-services evpn/receive/default-gateway-community).
 */
struct zebra_mac;
extern bool zebra_evpn_rcv_mac_is_remote_static(const struct zebra_evpn *zevpn,
						const struct zebra_mac *mac);

/* The knob changed for vni, 0 for every VNI: reinstall the gateway MACs. */
extern void zebra_evpn_rcv_default_gateway_changed(vni_t vni);

/* A local claim of a peer's static entry refused elsewhere, see above. */
extern void zebra_evpn_rcv_local_claim(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				       const struct ipaddr *ip);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_RCV_H */
