// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The tables of test_zebra_evpn_way.h, checked against each other: every
 * combination of the facts has a row and every row decides one, what is
 * active has a tenant that is there and fits, a VTEP is held wherever an
 * active next hop leaves by its tenant's own SVI or device, and the work of
 * the requests that wait is the sum of what was asked since the last look
 * began.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "test_zebra_evpn_way.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static bool fits(int row, int value)
{
	return row == ANY || row == value;
}

/* a combination that zebra can have: without an L3VNI no VNI fits and no device is its own */
static bool possible(const struct way_row *f)
{
	if (f->instance == INSTANCE_NONE)
		return f->own != OWN_FITS && !f->named_device;
	return f->vrf && (f->instance == INSTANCE_UP || !f->named_device);
}

static int row_of(const struct way_row *f)
{
	for (size_t i = 0; i < array_size(way_rows); i++) {
		const struct way_row *r = &way_rows[i];

		if (fits(r->vrf, f->vrf) && fits(r->instance, f->instance) &&
		    fits(r->own, f->own) && fits(r->target, f->target) &&
		    fits(r->named_device, f->named_device) &&
		    fits(r->table_device, f->table_device) &&
		    fits(r->target_device, f->target_device))
			return i;
	}
	return -1;
}

static bool holds(int instance, int own)
{
	for (size_t i = 0; i < array_size(hold_rows); i++)
		if (fits(hold_rows[i].instance, instance) && fits(hold_rows[i].own, own))
			return hold_rows[i].holds;
	assert(!"no row for a hold");
	return false;
}

/* What holds of every outcome, whatever row it is from */
static bool sound(const struct way_row *f, enum way_out out)
{
	bool tenant = f->vrf && f->instance == INSTANCE_UP && f->own == OWN_FITS;
	bool bare = f->vrf && f->instance == INSTANCE_NONE && f->own == OWN_NONE;

	switch (out) {
	case OUT_SVI:
		return tenant && !f->target && holds(f->instance, f->own);
	case OUT_NAMED_DEVICE:
		return tenant && f->target && f->named_device && holds(f->instance, f->own);
	case OUT_TABLE_DEVICE:
		return (tenant || bare) && f->target && !f->named_device && f->table_device;
	case OUT_TARGET_DEVICE:
		return (tenant || bare) && f->target && !f->named_device && !f->table_device &&
		       f->target_device;
	case OUT_NO_VRF:
		return !f->vrf;
	case OUT_NO_L3VNI:
		return f->vrf && f->instance == INSTANCE_NONE;
	case OUT_VNI_MISMATCH:
		return f->instance != INSTANCE_NONE && f->own != OWN_FITS;
	case OUT_WORD:
		return f->instance == INSTANCE_DOWN;
	case OUT_NO_DEVICE:
		return f->target && !f->named_device && !f->table_device && !f->target_device;
	case OUTS:
		break;
	}
	return false;
}

static void decisions(void)
{
	bool used[array_size(way_rows)] = {}, whole = true, right = true, all = true;
	unsigned int combinations = 0;
	struct way_row f;

	for (unsigned int bits = 0; bits < 32; bits++)
		for (int instance = 0; instance < INSTANCES; instance++)
			for (int own = 0; own < OWNS; own++) {
				int row;

				f = (struct way_row){
					.vrf = !!(bits & 1),
					.instance = instance,
					.own = own,
					.target = !!(bits & 2),
					.named_device = !!(bits & 4),
					.table_device = !!(bits & 8),
					.target_device = !!(bits & 16),
				};
				if (!possible(&f))
					continue;
				combinations++;
				row = row_of(&f);
				if (row < 0) {
					whole = false;
					continue;
				}
				used[row] = true;
				right = right && sound(&f, way_rows[row].out);
			}
	for (size_t i = 0; i < array_size(used); i++)
		all = all && used[i];
	printf("%u combinations\n", combinations);
	check("every combination has a row", whole);
	check("every row decides a combination", all);
	check("every outcome is sound", right);
}

/* the queue: one item for a tenant, its work is taken in front of the look */
static bool pending_is(const struct pending_row *row)
{
	unsigned int items = 0, work = 0, taken = 0, asked = 0;

	for (size_t i = 0; i < array_size(row->events) && row->events[i] != EVENT_END; i++) {
		enum way_event event = row->events[i];

		if (event == LOOK_BEGINS) {
			taken = work;
			items = work = 0;
			if (taken != asked)
				return false;
			asked = 0;
		} else if (event != LOOK_ENDS) {
			items = 1;
			work |= event_asks[event];
			asked |= event_asks[event];
		}
	}
	return items == row->items && work == row->work && work == asked;
}

static bool offers_are_there(void)
{
	bool seen[OFFER_FIELDS] = {};

	for (size_t i = 0; i < array_size(offer_rows); i++) {
		seen[offer_rows[i].differs] = true;
		/* whoever asks for all asks for the tenant too */
		if ((offer_rows[i].single | offer_rows[i].own_device) & LOOK_SETTLE ||
		    !(offer_rows[i].single & LOOK_TENANT))
			return false;
	}
	for (size_t i = 0; i < array_size(seen); i++)
		if (!seen[i])
			return false;
	return true;
}

int main(int argc, char **argv)
{
	bool asks = true;

	decisions();
	check("each part of an offer asks for a look", offers_are_there());
	for (int i = VRF_STARTS; i < LOOK_BEGINS; i++)
		asks = asks && event_asks[i];
	check("each event asks for a look", asks);
	for (size_t i = 0; i < array_size(pending_rows); i++)
		check(pending_rows[i].name, pending_is(&pending_rows[i]));
	return failed;
}
