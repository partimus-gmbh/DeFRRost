// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The decisions of an EVPN instance's binding, without I/O: its change
 * mark and what it does when a device ends. The adapter
 * (zebra_evpn_adapter.c) gathers the facts, calls these and acts on the
 * answer alone.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_BINDING_H
#define _ZEBRA_EVPN_BINDING_H

#include <stdbool.h>
#include <stdint.h>

#include "zebra/zebra_evpn_adapter.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The change mark. Values come from one counter that starts at 0, so the
 * first value is 1, and only grows. A binding keeps the value taken at its
 * start and at each counted change: a write of its VXLAN device, bridge or
 * VLAN with a different value, the withdraw of an instance whose VLAN
 * became unmapped, and for an L2 binding each change of what its pull
 * answers (its first gap and its tuple) from the value it last settled
 * on, whatever wrote the facts. The selection keeps the value taken at
 * each change of the source of the pulls: the selection of the EVPN VRF and
 * whether EVPN is on. An answer is the greater of the answered binding's
 * and the selection's value, or the selection's with no live binding or
 * with EVPN off. A binding's end takes no value.
 */
enum zevpn_mark_field {
	ZEVPN_FIELD_VXLAN,
	ZEVPN_FIELD_BRIDGE,
	ZEVPN_FIELD_VLAN,
	ZEVPN_FIELD_SVI,
	ZEVPN_FIELD_MACVLAN,
};

/* What a pull answers for an L2 binding: its first gap and its tuple */
struct zevpn_l2_value {
	enum zevpn_gap gap;
	struct zevpn_tuple tuple;
};

/* Where the pulls answer from: the number of the selection, EVPN on or off */
struct zevpn_source {
	uint64_t selection;
	bool on;
};

enum zevpn_mark_event_kind {
	/* a binding starts */
	ZEVPN_MARK_START,
	/* a binding's field is written */
	ZEVPN_MARK_WRITE,
	/* an L2 binding settles: what its pull answers now against before */
	ZEVPN_MARK_SETTLE,
	/* the source settles: now against before */
	ZEVPN_MARK_SOURCE,
	/* a pull answers */
	ZEVPN_MARK_ANSWER,
};

struct zevpn_mark_event {
	enum zevpn_mark_event_kind kind;
	/* write: the field and whether the new value differs from the stored */
	enum zevpn_mark_field field;
	bool differs;
	/* settle: the value it settled on last, the value now */
	struct zevpn_l2_value value_before;
	struct zevpn_l2_value value_now;
	/* source: the source settled on last, the source now */
	struct zevpn_source source_before;
	struct zevpn_source source_now;
	/* answer: whether it answers a live binding, that binding's value,
	 * whether EVPN is on
	 */
	bool live;
	uint64_t binding_value;
	bool evpn_on;
	/* every kind: the selection's value */
	uint64_t selection_value;
};

struct zevpn_mark_answer {
	/* a value was taken: store it as the binding's or selection's */
	bool take;
	/* the value taken, or the mark answered */
	uint64_t value;
	/* the counter is at its maximum: nothing was taken */
	bool exhausted;
};

extern struct zevpn_mark_answer zevpn_mark_step(uint64_t *counter,
						const struct zevpn_mark_event *event);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_BINDING_H */
