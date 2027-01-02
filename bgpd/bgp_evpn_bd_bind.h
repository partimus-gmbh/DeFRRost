// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A bridge domain's binding to zebra as one value, changed by one step
 * without I/O: the caller keeps the value, tells what happened and does
 * the actions of the answer in their order.
 *
 * The value is what zebra binds of the bridge domain's VNI (absent,
 * present, stale) and whether bgpd may have dropped what zebra sent of it
 * since the last request that covers it. Zebra's observation (VTEP, tenant
 * VRF, group, SVI) and the incarnation of the VNI it describes are the
 * caller's.
 *
 * Whether the bridge domain serves is zebra's to say: it adds the VNI while
 * that is up and deletes it when it is not, also for the VRF of its SVI.
 */

#ifndef _FRR_BGP_EVPN_BD_BIND_H
#define _FRR_BGP_EVPN_BD_BIND_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

enum bgp_evpn_bd_bind {
	/* zebra binds nothing bgpd holds of the VNI */
	BGP_EVPN_BD_ABSENT = 0,
	/* zebra has added the VNI: it is published */
	BGP_EVPN_BD_PRESENT,
	/* published from an earlier zebra, the current one has not added it yet */
	BGP_EVPN_BD_STALE,
	/* the bridge domain is retired: nothing follows */
	BGP_EVPN_BD_ENDED,
};

struct bgp_evpn_bd_bind_state {
	enum bgp_evpn_bd_bind bind;
	/*
	 * bgpd may have dropped what zebra sent of the VNI since the last
	 * request that covers it: the VNI going present asks its replay
	 */
	bool dropped;
};

enum bgp_evpn_bd_bind_input {
	/* the bridge domain is made: the first input, from the zero value */
	BGP_EVPN_BD_IN_MADE = 0,
	/* zebra's add of the VNI, for the Linux VRF of the bridge domain's tenant */
	BGP_EVPN_BD_IN_ADD,
	/*
	 * zebra's add for another Linux VRF: one of the two has applied a commit
	 * that the other one has still to apply. zebra has nothing of this bridge
	 * domain then, and what it sends behind the add is dropped.
	 */
	BGP_EVPN_BD_IN_ADD_OTHER_VRF,
	/* zebra's delete of the VNI */
	BGP_EVPN_BD_IN_DEL,
	/* zebra connected: what it binds comes with the full replay */
	BGP_EVPN_BD_IN_ZEBRA_UP,
	/* the echo of the full replay, its reads complete or not */
	BGP_EVPN_BD_IN_SYNC_COMPLETE,
	BGP_EVPN_BD_IN_SYNC_INCOMPLETE,
	/* a request of the VNI's replay went out */
	BGP_EVPN_BD_IN_SENT,
	/* a request of the full replay went out */
	BGP_EVPN_BD_IN_COVERED,
	/* the VNI is not the one the value describes: that one ended */
	BGP_EVPN_BD_IN_NEW_INCARNATION,
	/* the bridge domain ends */
	BGP_EVPN_BD_IN_RETIRE,
};

#define BGP_EVPN_BD_INPUTS (BGP_EVPN_BD_IN_RETIRE + 1)

enum bgp_evpn_bd_action {
	/* zebra's add applied to the VNI: live, or live again with what changed */
	BGP_EVPN_BD_DO_PUBLISH,
	/* the VNI's selected remote routes sent to zebra again */
	BGP_EVPN_BD_DO_REINSTALL,
	/* the VNI not live: its routes withdrawn, its imports uninstalled */
	BGP_EVPN_BD_DO_UNPUBLISH,
	/* what bgpd told zebra of the VNI ended there */
	BGP_EVPN_BD_DO_RECALL,
	/* the replay of the VNI asked now */
	BGP_EVPN_BD_DO_ASK,
	/* the replay of the VNI wanted, asked where the caller asks its requests */
	BGP_EVPN_BD_DO_WANT,
	/*
	 * the VNI's local MACs, neighbors and IRB entries the replay left
	 * out swept, the MACs and neighbors only if its reads were complete
	 */
	BGP_EVPN_BD_DO_SWEEP_COMPLETE,
	BGP_EVPN_BD_DO_SWEEP_INCOMPLETE,
	/* the bridge domain freed with its VNI */
	BGP_EVPN_BD_DO_FREE,
};

#define BGP_EVPN_BD_ACTIONS_MAX 3

struct bgp_evpn_bd_bind_out {
	struct bgp_evpn_bd_bind_state next;
	/* the input cannot come in this state: next is the state, no action */
	bool refused;
	uint8_t n;
	enum bgp_evpn_bd_action actions[BGP_EVPN_BD_ACTIONS_MAX];
};

/*
 * The next value of state at input and the actions, in the order the
 * caller does them. MADE comes only to the zero value, nothing comes
 * after RETIRE: anything else is refused.
 */
extern struct bgp_evpn_bd_bind_out bgp_evpn_bd_bind_step(struct bgp_evpn_bd_bind_state state,
							 enum bgp_evpn_bd_bind_input input);

/* The value is a publication: present or stale. */
extern bool bgp_evpn_bd_bind_published(enum bgp_evpn_bd_bind bind);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_BD_BIND_H */
