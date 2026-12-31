// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which next hop an UPDATE has for one neighbor: the one that the route or a
 * policy names, or the address of this router on the session.
 *
 * The packet of an update group has the next hop of the attribute, with 0 where
 * this router's belongs. What each neighbor gets is decided here and nowhere
 * else: the writer puts the address in, and the label of a labeled route goes
 * with it, because a label says something to the router that gave it out alone.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_NEXT_HOP_SENT_H
#define _FRR_BGP_NEXT_HOP_SENT_H

#include "bgpd/bgpd.h"

struct attr;

/* The next hop as the packet of the group has it. */
struct bgp_next_hop_field {
	/* AFI_IP: ipv4 is the address. AFI_IP6: global, and local where length has two. */
	afi_t afi;
	/* BGP_ATTR_NHLEN_ */
	uint8_t length;
	struct in_addr ipv4;
	struct in6_addr global;
	struct in6_addr local;
	/* what a policy did about it, BPKT_ATTRVEC_FLAGS_RMAP_ */
	uint32_t flags;
};

/* Which addresses are those of the session. All others go out as they are in the field. */
struct bgp_next_hop_sent {
	/* the IPv4 address, or the global one */
	bool session;
	/* the link-local one behind the global one */
	bool session_local;
	/* the link-local one takes the place of the only address */
	bool link_local_alone;
};

/* The next hop of attr as it is encoded for the group of peer. */
extern struct bgp_next_hop_field bgp_next_hop_field_of(const struct attr *attr, struct peer *peer,
						       afi_t afi, safi_t safi);

extern struct bgp_next_hop_sent bgp_next_hop_sent(struct peer *peer, afi_t afi, safi_t safi,
						  const struct bgp_next_hop_field *field);

/*
 * The address that the route or a policy names, as the neighbor gets it. False where
 * it gets that of the session: this router's, whatever happens to its other addresses.
 */
extern bool bgp_next_hop_named(const struct attr *attr, struct peer *peer, afi_t afi, safi_t safi,
			       struct prefix *address);

/* Whether the neighbor sends the packets of the route to this router. */
extern bool bgp_next_hop_is_this_router(const struct attr *attr, struct peer *peer, afi_t afi,
					safi_t safi);

#endif /* _FRR_BGP_NEXT_HOP_SENT_H */
