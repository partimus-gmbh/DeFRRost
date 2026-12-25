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
	return a->selection == b->selection && a->on == b->on;
}

struct zevpn_mark_answer zevpn_mark_step(uint64_t *counter, const struct zevpn_mark_event *event)
{
	uint64_t value;

	switch (event->kind) {
	case ZEVPN_MARK_START:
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
