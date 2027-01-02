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
 * each change of the source of the pulls: the effective EVPN table and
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

/* Where the pulls answer from: the effective EVPN table, EVPN on or off */
struct zevpn_source {
	const void *table;
	bool on;
};

enum zevpn_mark_event_kind {
	/* a binding starts */
	ZEVPN_MARK_START,
	/* a binding's field is written */
	ZEVPN_MARK_WRITE,
	/* the withdraw of an instance whose VLAN became unmapped */
	ZEVPN_MARK_UNMAPPED,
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

/*
 * What a binding does when a device X ends. One call per binding, on
 * facts gathered before the first end of the event.
 */
enum zevpn_end_event {
	/* zebra learns that X no longer carries VNI v */
	ZEVPN_END_VNI,
	/* the interface free hook for X, before its zebra_if goes */
	ZEVPN_END_HOOK,
	/* the free walk of X, which clears what names it */
	ZEVPN_END_FREE_WALK,
};

/* What a binding's device names: nothing, X or another interface */
enum zevpn_end_ref {
	ZEVPN_REF_NONE,
	ZEVPN_REF_X,
	ZEVPN_REF_OTHER,
};

struct zevpn_end_facts {
	enum zevpn_end_event event;
	enum zevpn_inst_kind kind;
	enum zevpn_end_ref vxlan;
	enum zevpn_end_ref bridge;
	enum zevpn_end_ref svi;
	/* L3 only */
	enum zevpn_end_ref macvlan;
	/* its VNI is v (ZEVPN_END_VNI) */
	bool vni_match;
	/* L2: the table that holds it is the selected one */
	bool selected;
};

enum zevpn_end_action {
	ZEVPN_END_NOTHING,
	/* the instance ends */
	ZEVPN_END_END,
	/* the fields named below are cleared */
	ZEVPN_END_CLEAR,
	/* no binding may be in this state here */
	ZEVPN_END_VIOLATION,
};

struct zevpn_end_answer {
	enum zevpn_end_action action;
	/* end: tell bgpd the VNI's delete */
	bool vni_delete;
	/* end: uninstall its neighbors, MACs and VTEPs from the kernel */
	bool uninstall;
	/* end: run after every end not answered last in the same event */
	bool last;
	/* clear: the fields, the bridge with its VLAN */
	bool clear_vxlan;
	bool clear_bridge;
	bool clear_svi;
	bool clear_macvlan;
};

extern struct zevpn_end_answer zevpn_end_rule(const struct zevpn_end_facts *facts);

/* An L2 instance a device's end ends, with the rule's answer */
struct zebra_evpn;
struct zevpn_end_item {
	struct zebra_evpn *zevpn;
	struct zevpn_end_answer answer;
};

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_BINDING_H */
