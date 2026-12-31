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
#include "lib/json.h"
#include "lib/vty.h"
#include "zebra/zebra_evpn_mh_trace.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_evpn_es;
struct zevpn_dp_es;
struct zevpn_dp_facts;
struct zevpn_dp_uncovered;
struct zevpn_dp_verdict;
struct zevpn_dp_view;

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
 * complete, an instance serves, the peers with an ES route of a segment.
 */
extern void zebra_evpn_mh_dp_start_bell(void);

/* The loop looks at the kernel again, or for the first time once it begins. */
extern void zebra_evpn_mh_dp_look(void);

/* bgpd has the echo of its EVPN_REPLAY_SYNC: its peers came before it. */
extern void zebra_evpn_mh_dp_echoed(void);

/* All the loop knows, until the next event is handled. *now is the time of it. */
extern void zebra_evpn_mh_dp_view(struct zevpn_dp_view *view, int64_t *now);

/*
 * The state of the segment's filters, with what it stands on, to json if there
 * is one. Nothing for a segment that is not on this node.
 */
extern void zebra_evpn_mh_dp_es_show(struct vty *vty, const struct zebra_evpn_es *es,
				     json_object *json);
/*
 * Whether unknown unicast is filtered at the ports of all-active segments, to json if there
 * is one: at such a segment, or with es NULL a line for all of them. Nothing without one.
 */
extern void zebra_evpn_mh_dp_miss_show(struct vty *vty, const struct zebra_evpn_es *es,
				       json_object *json);
/* The segment as the loop has it, NULL: the loop has none for it */
extern const struct zevpn_dp_es *zebra_evpn_mh_dp_es_of(const struct zevpn_dp_facts *facts,
							const struct zebra_evpn_es *es);
/*
 * A line for the log: the filters of the segment are not in force, and the first reason. It
 * is composed now, and zebra_evpn_mh_dp_lines_write() writes it.
 */
extern void zebra_evpn_mh_dp_es_log(const struct zebra_evpn_es *es,
				    const struct zevpn_dp_verdict *verdict);
/* The same for a port that was closed and stays so for the filters of a peer. */
extern void zebra_evpn_mh_dp_es_closed(const struct zebra_evpn_es *es,
				       const struct zevpn_dp_verdict *verdict);
/* The same for a way past the filters that begins, or that is over: what to do about it. */
/*
 * What an earlier zebra has left at a device, zebra/zebra_evpn_mh_trace.h. Whoever reads or writes
 * the marks tells of each good look and of each write that puts one, in front of it. The rows
 * are told by the passes.
 */
extern void zebra_evpn_mh_dp_trace_seen(ifindex_t ifindex, enum zevpn_trace what, bool there);
extern void zebra_evpn_mh_dp_trace_written(ifindex_t ifindex, enum zevpn_trace what);
extern bool zebra_evpn_mh_dp_trace_old(ifindex_t ifindex, enum zevpn_trace what);
extern bool zebra_evpn_mh_dp_trace_new(ifindex_t ifindex, enum zevpn_trace what);

extern void zebra_evpn_mh_dp_es_warn(const struct zebra_evpn_es *es,
				     const struct zevpn_dp_uncovered *uncovered);
/* There are such lines. */
extern bool zebra_evpn_mh_dp_lines(void);
extern void zebra_evpn_mh_dp_lines_write(void);
/* What the last pass saw, and the indexes. */
extern void zebra_evpn_mh_dp_show(struct vty *vty, bool uj);

/* The index of the VTEP in the mark of its frames, 0: it has none. */
extern uint8_t zebra_evpn_mh_dp_index_of(const struct ipaddr *vtep);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_DP_H */
