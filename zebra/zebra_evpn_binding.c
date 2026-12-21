// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The decisions of an EVPN instance's binding (zebra_evpn_binding.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_binding.h"

static struct zevpn_mark_answer mark_take(uint64_t *counter)
{
	if (*counter == UINT64_MAX)
		return (struct zevpn_mark_answer){ .exhausted = true };
	return (struct zevpn_mark_answer){ .take = true, .value = ++*counter };
}

static bool mark_counted(enum zevpn_mark_field field)
{
	switch (field) {
	case ZEVPN_FIELD_VXLAN:
	case ZEVPN_FIELD_BRIDGE:
	case ZEVPN_FIELD_VLAN:
		return true;
	case ZEVPN_FIELD_SVI:
	case ZEVPN_FIELD_MACVLAN:
		break;
	}
	return false;
}

static bool value_same(const struct zevpn_l2_value *a, const struct zevpn_l2_value *b)
{
	return a->gap == b->gap && a->tuple.bridge == b->tuple.bridge &&
	       a->tuple.vid == b->tuple.vid && a->tuple.vxlan == b->tuple.vxlan &&
	       a->tuple.vni == b->tuple.vni;
}

static bool source_same(const struct zevpn_source *a, const struct zevpn_source *b)
{
	return a->table == b->table && a->on == b->on;
}

struct zevpn_mark_answer zevpn_mark_step(uint64_t *counter, const struct zevpn_mark_event *event)
{
	uint64_t value;

	switch (event->kind) {
	case ZEVPN_MARK_START:
	case ZEVPN_MARK_UNMAPPED:
		return mark_take(counter);
	case ZEVPN_MARK_WRITE:
		if (event->differs && mark_counted(event->field))
			return mark_take(counter);
		break;
	case ZEVPN_MARK_SETTLE:
		if (!value_same(&event->value_before, &event->value_now))
			return mark_take(counter);
		break;
	case ZEVPN_MARK_SOURCE:
		if (!source_same(&event->source_before, &event->source_now))
			return mark_take(counter);
		break;
	case ZEVPN_MARK_ANSWER:
		value = event->selection_value;
		if (event->live && event->evpn_on && event->binding_value > value)
			value = event->binding_value;
		return (struct zevpn_mark_answer){ .value = value };
	}
	return (struct zevpn_mark_answer){};
}

static struct zevpn_end_answer end_of(bool selected, bool uninstall)
{
	return (struct zevpn_end_answer){
		.action = ZEVPN_END_END,
		/* bgpd holds one VNI per number, the selected instance's */
		.vni_delete = selected,
		.uninstall = uninstall,
		/* an instance outside the selected table ends first */
		.last = selected,
	};
}

static struct zevpn_end_answer free_walk(const struct zevpn_end_facts *f)
{
	struct zevpn_end_answer a = {};

	/* every L2 instance ended with its device before the free walk */
	if (f->kind == ZEVPN_INST_L2 && f->vxlan != ZEVPN_REF_OTHER) {
		a.action = ZEVPN_END_VIOLATION;
		return a;
	}
	a.clear_vxlan = f->kind == ZEVPN_INST_L3 && f->vxlan == ZEVPN_REF_X;
	a.clear_bridge = f->bridge == ZEVPN_REF_X;
	a.clear_svi = f->svi == ZEVPN_REF_X;
	a.clear_macvlan = f->kind == ZEVPN_INST_L3 && f->macvlan == ZEVPN_REF_X;
	if (a.clear_vxlan || a.clear_bridge || a.clear_svi || a.clear_macvlan)
		a.action = ZEVPN_END_CLEAR;
	return a;
}

struct zevpn_end_answer zevpn_end_rule(const struct zevpn_end_facts *facts)
{
	struct zevpn_end_answer nothing = {};

	switch (facts->event) {
	case ZEVPN_END_VNI:
		/* an L3 instance's device is unbound by its own branch */
		if (facts->kind != ZEVPN_INST_L2 || facts->vxlan != ZEVPN_REF_X ||
		    !facts->vni_match)
			return nothing;
		return end_of(facts->selected, true);
	case ZEVPN_END_HOOK:
		if (facts->kind != ZEVPN_INST_L2 || facts->vxlan != ZEVPN_REF_X)
			return nothing;
		/* at the free hook the kernel is asked for nothing */
		return end_of(facts->selected, false);
	case ZEVPN_END_FREE_WALK:
		return free_walk(facts);
	}
	return nothing;
}
