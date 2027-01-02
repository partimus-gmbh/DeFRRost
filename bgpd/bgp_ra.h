// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * On which interfaces zebra sends router advertisements for bgpd: which a
 * neighbor needs, and what to tell zebra about one. Pure functions.
 */

#ifndef _FRR_BGP_RA_H
#define _FRR_BGP_RA_H

#ifdef __cplusplus
extern "C" {
#endif

/* what is known of a neighbor */
struct bgp_ra_facts {
	/* its instance has the setting on, and the instance's VRF is there */
	bool wanted, vrf;
	/* a group's template, the temporary one of an incoming connection */
	bool group, temporary;
	bool deleted;
	/* unnumbered: the VRF has an interface of its name */
	bool unnumbered, interface;
	/* its address is IPv6, and it has extended next hop */
	bool ipv6, extended;
};

enum bgp_ra_need {
	BGP_RA_NEED_NONE = 0,
	/*
	 * the interface it is named after, also without extended next hop: its
	 * session can be over IPv4 now and need the link-local address later
	 */
	BGP_RA_NEED_INTERFACE,
	/* those of the next hops of the entry it holds, for IPv4 routes over them */
	BGP_RA_NEED_NEXT_HOPS,
};

/* what this connection to zebra was told about an interface */
enum bgp_ra_told {
	/* zebra has not reported the interface on this connection */
	BGP_RA_ABSENT = 0,
	BGP_RA_NOTHING,
	BGP_RA_ON,
	BGP_RA_OFF,
};

enum bgp_ra_send { BGP_RA_SEND_NONE = 0, BGP_RA_START, BGP_RA_STOP };

extern enum bgp_ra_need bgp_ra_need(const struct bgp_ra_facts *facts);

/*
 * What to send about an interface. A stop for one that zebra was told nothing
 * about ends what an earlier connection, or an earlier bgpd, left there: only
 * once bgpd has settled, because until then a neighbor that needs it may not
 * be known.
 */
extern enum bgp_ra_send bgp_ra_step(enum bgp_ra_told told, bool needed, bool settled);

/* What is told after that was sent, or could not be sent */
extern enum bgp_ra_told bgp_ra_told_after(enum bgp_ra_told told, enum bgp_ra_send send, bool sent);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_RA_H */
