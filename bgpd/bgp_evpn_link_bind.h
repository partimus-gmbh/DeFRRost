// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * An IP-VRF's binding to zebra as one value, changed by one step without
 * I/O: the caller keeps the value, tells what happened and does the
 * actions of the answer in their order.
 *
 * The value is what zebra said of the IP-VRF's L3VNI on this connection
 * (the observation) together with what bgpd did with it: whether the
 * tenant instance holds the L3VNI (the publication). The publication
 * changes only by the outcome of an add or a delete, which the caller
 * reads from the instance and steps as an input of its own. What the
 * observation says (VRF, MACs, originator, SVI) and the incarnation of the
 * instance are the caller's: the step reads only whether they fit.
 */

#ifndef _FRR_BGP_EVPN_LINK_BIND_H
#define _FRR_BGP_EVPN_LINK_BIND_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum bgp_evpn_link_bind {
	/* the zero value: the IP-VRF is not made yet */
	BGP_EVPN_LINK_UNMADE = 0,
	/* no observation, no publication */
	BGP_EVPN_LINK_ABSENT,
	/* an observation, no publication */
	BGP_EVPN_LINK_HELD,
	/* an observation and the publication */
	BGP_EVPN_LINK_PRESENT,
	/* published before zebra connected again, no observation since */
	BGP_EVPN_LINK_STALE,
	/* published before zebra connected again, its add came and was not published */
	BGP_EVPN_LINK_STALE_BOUND,
	/* published, the observation gone and the publication not withdrawn */
	BGP_EVPN_LINK_UNBOUND,
	/* the IP-VRF is retired: nothing follows */
	BGP_EVPN_LINK_ENDED,
};

struct bgp_evpn_link_bind_state {
	enum bgp_evpn_link_bind bind;
	/*
	 * zebra answered the last replay without the L3VNI: it has no device
	 * of it and is not asked again
	 */
	bool missing;
};

enum bgp_evpn_link_bind_input {
	/* the IP-VRF is made: the first input, from the zero value */
	BGP_EVPN_LINK_IN_MADE = 0,
	/* zebra's add of the L3VNI, naming the VRF of the instance or not */
	BGP_EVPN_LINK_IN_ADD_FIT,
	BGP_EVPN_LINK_IN_ADD_UNFIT,
	/* zebra's delete of the L3VNI, naming the VRF of the instance or not */
	BGP_EVPN_LINK_IN_DEL_FIT,
	BGP_EVPN_LINK_IN_DEL_UNFIT,
	/* the observation checked again (a commit, the retry, the router-id) */
	BGP_EVPN_LINK_IN_REVALIDATE_FIT,
	BGP_EVPN_LINK_IN_REVALIDATE_UNFIT,
	/* zebra connected: what it holds comes with the full replay */
	BGP_EVPN_LINK_IN_ZEBRA_UP,
	/* the echo of the full replay */
	BGP_EVPN_LINK_IN_SYNC,
	/* a replay that covers the L3VNI ended */
	BGP_EVPN_LINK_IN_NONE,
	/* the VRF of the instance went away */
	BGP_EVPN_LINK_IN_AWAY,
	/* the instance is not the one the value describes: that one ended */
	BGP_EVPN_LINK_IN_NEW_INCARNATION,
	/* the IP-VRF ends */
	BGP_EVPN_LINK_IN_RETIRE,
	/* the outcome of a publish: the instance holds the L3VNI from it */
	BGP_EVPN_LINK_IN_PUBLISHED,
	/* the outcome of an unpublish: the instance holds the L3VNI no longer */
	BGP_EVPN_LINK_IN_WITHDRAWN,
};

#define BGP_EVPN_LINK_INPUTS (BGP_EVPN_LINK_IN_WITHDRAWN + 1)

enum bgp_evpn_link_action {
	/* zebra's add applied to the instance; its success is stepped */
	BGP_EVPN_LINK_DO_PUBLISH,
	/*
	 * the L3VNI deleted from the instance; its success is stepped, but
	 * for the one of a retire
	 */
	BGP_EVPN_LINK_DO_UNPUBLISH,
	/* the replay of the IP-VRF wanted, asked where the caller asks its requests */
	BGP_EVPN_LINK_DO_WANT,
	/* zebra has no device of the L3VNI: said in the debug log */
	BGP_EVPN_LINK_DO_NO_DEVICE,
	/* the L3VNI is gone with the old zebra: said in the debug log */
	BGP_EVPN_LINK_DO_GONE,
	/* the IP-VRF freed */
	BGP_EVPN_LINK_DO_FREE,
};

#define BGP_EVPN_LINK_ACTIONS_MAX 2

struct bgp_evpn_link_bind_out {
	struct bgp_evpn_link_bind_state next;
	/* the input cannot come in this state: next is the state, no action */
	bool refused;
	uint8_t n;
	enum bgp_evpn_link_action actions[BGP_EVPN_LINK_ACTIONS_MAX];
};

/*
 * The next value of state at input and the actions, in the order the
 * caller does them. MADE comes only to the zero value and nothing else
 * does, nothing comes after RETIRE. A fit revalidation and a publish need
 * an observation, a withdrawal needs an unpublish that asked for it:
 * anything else is refused.
 */
extern struct bgp_evpn_link_bind_out bgp_evpn_link_bind_step(struct bgp_evpn_link_bind_state state,
							     enum bgp_evpn_link_bind_input input);

/* The value has zebra's add of the L3VNI: held, present or stale_bound. */
extern bool bgp_evpn_link_bind_observed(enum bgp_evpn_link_bind bind);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_LINK_BIND_H */
