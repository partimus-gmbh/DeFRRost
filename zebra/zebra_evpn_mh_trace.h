// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What tells that an earlier zebra had the port of a segment: something of zebra that is at a
 * device and that this zebra has not written. What this one wrote says nothing of an earlier
 * one, whatever comes and goes above the device: the segment, its ESI, the bond.
 *
 * It is kept for each device, where the kernel is read and written. A write counts from the
 * moment it goes out: it can have been carried out though its answer is an error or never
 * comes. Without I/O, zebra/zebra_evpn_mh_dp.c has the one that is in use.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_TRACE_H
#define _ZEBRA_EVPN_MH_TRACE_H

#include <stdbool.h>
#include <stdint.h>

#include "if.h"

#ifdef __cplusplus
extern "C" {
#endif

enum zevpn_trace {
	/* the row that takes a link out of sync for LACP */
	ZEVPN_TRACE_OUT_OF_SYNC,
	/* the mark of a port that has served */
	ZEVPN_TRACE_SERVED,
	/* the mark of a link that was set down for a hold */
	ZEVPN_TRACE_HELD,
	ZEVPN_TRACE_MAX,
};

struct zevpn_trace_dev {
	ifindex_t ifindex;
	/* the device's record, 0: a write went out before it had one */
	int64_t record;
	/* bits of enum zevpn_trace. judged: it was looked at or written since the device is known */
	uint8_t judged;
	/* it was there at the first look, no write of this zebra was before that, and it still is */
	uint8_t old;
};

/* All zeros at first */
struct zevpn_traces {
	/* a darr, by ifindex */
	struct zevpn_trace_dev *devs;
};

/* What the passes over the filters have shown of a port and its links. All zeros at first */
struct zevpn_trace_port {
	/* the rows of each link were read, and each link has the one that takes it out of sync */
	bool looked, rows;
	/* the port or a link of it has something of an earlier zebra */
	bool old;
};

/*
 * A pass has ended. Of now, looked false: a link was not read, and rows says nothing. Returns
 * whether the hold of the port is to be asked again.
 */
extern bool zevpn_trace_port_step(struct zevpn_trace_port *port,
				  const struct zevpn_trace_port *now);

/* A good look at the device. record 0: no device that zebra knows, the look says nothing. */
extern void zevpn_trace_seen(struct zevpn_traces *traces, ifindex_t ifindex, int64_t record,
			     enum zevpn_trace what, bool there);
/* This zebra is about to put it there. */
extern void zevpn_trace_written(struct zevpn_traces *traces, ifindex_t ifindex, int64_t record,
				enum zevpn_trace what);
/* The device is gone, and what was at it. */
extern void zevpn_trace_ended(struct zevpn_traces *traces, ifindex_t ifindex);
/* An earlier zebra has put it there. */
extern bool zevpn_trace_old(const struct zevpn_traces *traces, ifindex_t ifindex, int64_t record,
			    enum zevpn_trace what);
/*
 * No earlier zebra has put it there, whatever is there now: this one has, or a look has shown none
 * before. False also while nobody has looked.
 */
extern bool zevpn_trace_new(const struct zevpn_traces *traces, ifindex_t ifindex, int64_t record,
			    enum zevpn_trace what);
extern void zevpn_traces_fini(struct zevpn_traces *traces);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_TRACE_H */
