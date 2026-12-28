// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a received IP prefix route has a copy in the VPN table.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * An EVPN IP prefix route (RFC 9136) with a label or an SRv6 service and
 * without an encapsulation is forwarded as a VPN route is. It has a copy in the
 * VPN table of the default instance, from where the VRFs import it.
 *
 * The answer hangs on the route and on what bgpd is told beside it. A change of
 * the route asks for that route. A change of table, keeps_all or imported that
 * can turn the answer to yes has to ask for every route of the EVPN table: no
 * neighbor sends its route again for it.
 *
 * The step from what is there is evpn_vrf_copy_action() (bgp_evpn_vrf_import.h).
 * Nothing here reads or changes anything but its arguments.
 */

#ifndef _FRR_BGP_EVPN_VPN_COPY_H
#define _FRR_BGP_EVPN_VPN_COPY_H

#include <stdbool.h>
#include <stdint.h>

struct evpn_vpn_copy_facts {
	/* the route: a neighbor sent it, its next hop is usable, it is not withdrawn */
	bool received;
	bool valid;
	bool removed;
	/* it is one for the VPN table (bgp_evpn_type5_route_is_vpn()) */
	bool vpn_form;
	/* it has a route target, by which alone it can be imported */
	bool route_target;
	/* there is a default instance, which does not end, with its VPN table */
	bool table;
	/* the table keeps every route */
	bool keeps_all;
	/* an instance imports one of its route targets from the VPN */
	bool imported;
};

extern bool evpn_vpn_copy_wanted(const struct evpn_vpn_copy_facts *facts);

/*
 * The walks over the EVPN table that are asked for and not done yet, a bit for
 * each family. What is asked for in a hold is done at its release, once. What is
 * asked for outside of one is done by one event for all: many VRFs come in the
 * kernel at once, each a callback of its own with holds of its own, and such a
 * hold leaves the event its work. All zero is nothing to do.
 */
struct evpn_vpn_walks {
	uint32_t at_release;
	uint32_t by_event;
};

/* A walk of families is due. true: the caller needs the event. */
extern bool evpn_vpn_walk_ask(struct evpn_vpn_walks *walks, uint32_t families, bool held);
/*
 * The outermost hold is released, or the event runs, held if a hold is there
 * again: the families to walk now. The marks go before the walk, so what it leads
 * to can ask again.
 */
extern uint32_t evpn_vpn_walk_release(struct evpn_vpn_walks *walks);
extern uint32_t evpn_vpn_walk_event(struct evpn_vpn_walks *walks, bool held);

#endif /* _FRR_BGP_EVPN_VPN_COPY_H */
