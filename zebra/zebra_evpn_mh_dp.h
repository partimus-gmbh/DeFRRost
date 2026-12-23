// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The loop that keeps the tc filters of the Ethernet segments in the kernel:
 * it carries out what zebra_evpn_mh_dp_fsm.h decides.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_DP_H
#define _ZEBRA_EVPN_MH_DP_H

#include <stdint.h>

#include "lib/ipaddr.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_evpn_es;

/*
 * init: before zebra asks for the kernel's qdiscs, so that no device they name
 * is missed. start: the loop begins, when zebra's own reads at startup are over.
 * stop: before the dataplane ends, the filters stay in the kernel. A program
 * that calls none of them has no loop, and the functions below do nothing.
 */
extern void zebra_evpn_mh_dp_init(void);
extern void zebra_evpn_mh_dp_start(void);
extern void zebra_evpn_mh_dp_stop(void);

/*
 * The changes of what a verdict on a segment stands on (struct zevpn_dp_es): as
 * they are now, when the pass that runs began, and when the last one that ended
 * did. A number is given once for all segments, so one that is new here differs.
 */
struct zebra_evpn_es_changes {
	uint64_t now;
	uint64_t running;
	uint64_t began;
};

/*
 * The role of the segment or its peers are others, or it is on this node now or
 * no longer. The loop looks behind the handler that calls this.
 */
extern void zebra_evpn_mh_dp_es_changed(struct zebra_evpn_es *es);

/*
 * One of the things that end the start is another one: the configuration is
 * complete, the originator address, the peers with an ES route of a segment.
 */
extern void zebra_evpn_mh_dp_start_bell(void);

/* bgpd has the echo of its EVPN_REPLAY_SYNC: its peers came before it. */
extern void zebra_evpn_mh_dp_echoed(void);

/* The index of the VTEP in the mark of its frames, 0: it has none. */
extern uint8_t zebra_evpn_mh_dp_index_of(const struct ipaddr *vtep);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_DP_H */
