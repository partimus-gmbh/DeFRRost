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
 * present, held, incompatible, stale) and whether bgpd may have dropped
 * what zebra sent of it since the last request that covers it. Zebra's
 * observation (VTEP, tenant VRF, group, SVI) and the incarnation of the
 * VNI it describes are the caller's: the step reads only what the VRF of
 * its SVI means for the bridge domain (bgp_evpn_bd_svi_judge()).
 *
 * A tenant's VRF and the SVIs in it do not go and come in one moment, so
 * the VRF of an SVI can be wrong only for as long as zebra's messages take.
 * A published bridge domain is held then: it goes on, routed nowhere, for
 * a time of its own (bgp_evpn_bd_bind_time()), and only if the doubt lasts
 * that long it ends.
 */

#ifndef _FRR_BGP_EVPN_BD_BIND_H
#define _FRR_BGP_EVPN_BD_BIND_H

#include "vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

enum bgp_evpn_bd_bind {
	/* zebra binds nothing bgpd holds of the VNI */
	BGP_EVPN_BD_ABSENT = 0,
	/* zebra's last add was compatible: the VNI is published from it */
	BGP_EVPN_BD_PRESENT,
	/* published, zebra's last add leaves a doubt about the SVI's VRF */
	BGP_EVPN_BD_HELD,
	/* the SVI of zebra's last add is outside of the VRF: kept, not published */
	BGP_EVPN_BD_INCOMPATIBLE,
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
	/* zebra's add of the VNI, its observation compatible, in doubt or not */
	BGP_EVPN_BD_IN_ADD_COMPATIBLE,
	BGP_EVPN_BD_IN_ADD_DOUBT,
	BGP_EVPN_BD_IN_ADD_INCOMPATIBLE,
	/* zebra's delete of the VNI */
	BGP_EVPN_BD_IN_DEL,
	/* the observation checked again (a commit, a VRF there or gone, the retry) */
	BGP_EVPN_BD_IN_REVALIDATE_COMPATIBLE,
	BGP_EVPN_BD_IN_REVALIDATE_DOUBT,
	BGP_EVPN_BD_IN_REVALIDATE_INCOMPATIBLE,
	/* the time of a held binding is over, and zebra is there to have said better */
	BGP_EVPN_BD_IN_TIME_OVER,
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

/* The value is a publication: present, held or stale. */
extern bool bgp_evpn_bd_bind_published(enum bgp_evpn_bd_bind bind);

/* How long a binding is held, in seconds. */
#define BGP_EVPN_BD_HELD_SECS 10

/* What a change of the value does to that time. */
enum bgp_evpn_bd_time {
	BGP_EVPN_BD_TIME_KEEP = 0,
	BGP_EVPN_BD_TIME_START,
	BGP_EVPN_BD_TIME_STOP,
};

extern enum bgp_evpn_bd_time bgp_evpn_bd_bind_time(enum bgp_evpn_bd_bind was,
						   enum bgp_evpn_bd_bind now);

/* What the VRF of the SVI in zebra's last add means for the bridge domain. */
enum bgp_evpn_bd_svi {
	/* no SVI, or an SVI in the bridge domain's VRF */
	BGP_EVPN_BD_SVI_FITS = 0,
	/* the bridge domain's VRF is missing: its SVI cannot be right anywhere */
	BGP_EVPN_BD_SVI_AWAY,
	/*
	 * outside of the VRF, which is there: where the kernel puts an SVI
	 * whose VRF goes, and where one is before it is put into its VRF
	 */
	BGP_EVPN_BD_SVI_DOUBT,
	/* in another VRF */
	BGP_EVPN_BD_SVI_WRONG,
};

struct bgp_evpn_bd_svi_in {
	/* zebra's last add names an SVI, and the number of its VRF */
	bool svi;
	vrf_id_t vrf_id;
	/* the VRF zebra has under that number now, NULL: none */
	const char *vrf;
	/* the bridge domain's VRF, and whether zebra has it now */
	const char *own;
	bool own_there;
};

/* The verdict on an SVI, from what holds now. */
extern enum bgp_evpn_bd_svi bgp_evpn_bd_svi_judge(const struct bgp_evpn_bd_svi_in *in);

/* The input of the step a verdict makes, of zebra's add or of a look again. */
extern enum bgp_evpn_bd_bind_input bgp_evpn_bd_svi_input(enum bgp_evpn_bd_svi svi, bool add);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_BD_BIND_H */
