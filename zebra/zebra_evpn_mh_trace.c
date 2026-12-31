// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What tells that an earlier zebra had the port of a segment, see zebra_evpn_mh_trace.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"

#include "zebra/zebra_evpn_mh_trace.h"

static unsigned int trace_at(const struct zevpn_traces *traces, ifindex_t ifindex)
{
	unsigned int low = 0, high = darr_len(traces->devs);

	while (low < high) {
		unsigned int mid = low + (high - low) / 2;

		if (traces->devs[mid].ifindex < ifindex)
			low = mid + 1;
		else
			high = mid;
	}
	return low;
}

static struct zevpn_trace_dev *trace_find(const struct zevpn_traces *traces, ifindex_t ifindex)
{
	unsigned int at = trace_at(traces, ifindex);

	if (at == darr_len(traces->devs) || traces->devs[at].ifindex != ifindex)
		return NULL;
	return &traces->devs[at];
}

/* Another record at the same number is another device, but one that has got its first record */
static struct zevpn_trace_dev *trace_dev(struct zevpn_traces *traces, ifindex_t ifindex,
					 int64_t record)
{
	struct zevpn_trace_dev *dev = trace_find(traces, ifindex);

	if (!dev) {
		dev = darr_insert(traces->devs, trace_at(traces, ifindex));
		*dev = (struct zevpn_trace_dev){ .ifindex = ifindex, .record = record };
	} else if (dev->record && record && dev->record != record) {
		*dev = (struct zevpn_trace_dev){ .ifindex = ifindex, .record = record };
	} else if (record) {
		dev->record = record;
	}
	return dev;
}

void zevpn_trace_seen(struct zevpn_traces *traces, ifindex_t ifindex, int64_t record,
		      enum zevpn_trace what, bool there)
{
	const uint8_t bit = 1u << what;
	struct zevpn_trace_dev *dev;

	if (!record)
		return;
	dev = trace_dev(traces, ifindex, record);
	if (!there)
		dev->old &= ~bit;
	else if (!(dev->judged & bit))
		dev->old |= bit;
	dev->judged |= bit;
}

void zevpn_trace_written(struct zevpn_traces *traces, ifindex_t ifindex, int64_t record,
			 enum zevpn_trace what)
{
	/* one that is there of an earlier zebra stays its one */
	trace_dev(traces, ifindex, record)->judged |= 1u << what;
}

void zevpn_trace_ended(struct zevpn_traces *traces, ifindex_t ifindex)
{
	if (trace_find(traces, ifindex))
		darr_remove(traces->devs, trace_at(traces, ifindex));
}

bool zevpn_trace_old(const struct zevpn_traces *traces, ifindex_t ifindex, int64_t record,
		     enum zevpn_trace what)
{
	const struct zevpn_trace_dev *dev = trace_find(traces, ifindex);

	return dev && dev->record == record && dev->old & (1u << what);
}

bool zevpn_trace_new(const struct zevpn_traces *traces, ifindex_t ifindex, int64_t record,
		     enum zevpn_trace what)
{
	const struct zevpn_trace_dev *dev = trace_find(traces, ifindex);

	return dev && dev->record == record && (dev->judged & ~dev->old) & (1u << what);
}

bool zevpn_trace_port_step(struct zevpn_trace_port *port, const struct zevpn_trace_port *now)
{
	const struct zevpn_trace_port was = *port;

	port->old = now->old;
	if (now->looked) {
		port->looked = true;
		port->rows = now->rows;
	}
	return (port->old && !was.old) || port->looked != was.looked || port->rows != was.rows;
}

void zevpn_traces_fini(struct zevpn_traces *traces)
{
	darr_free(traces->devs);
}
