// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What one pass does with the copies of a received EVPN route, see
 * bgp_evpn_import_plan.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_import_plan.h"

static int place_cmp(const struct evpn_import_place *a, const struct evpn_import_place *b)
{
	int cmp = numcmp((uintptr_t)a->target, (uintptr_t)b->target);

	if (!cmp)
		cmp = numcmp(a->part, b->part);
	return cmp ? cmp : ipaddr_cmp(&a->vtep, &b->vtep);
}

/* By place, one named twice by its first name. */
static int want_place_cmp(const void *a, const void *b)
{
	const struct evpn_import_want *wa = a, *wb = b;
	int cmp = place_cmp(&wa->place, &wb->place);

	return cmp ? cmp : numcmp(wa->seq, wb->seq);
}

/* The two tables of a bridge domain take their step together. */
static int part_class(enum evpn_import_part part)
{
	return part == EVPN_IMPORT_MAC_TABLE ? EVPN_IMPORT_IP_TABLE : part;
}

static int want_step_cmp(const void *a, const void *b)
{
	const struct evpn_import_want *wa = a, *wb = b;
	int cmp = numcmp(part_class(wa->place.part), part_class(wb->place.part));

	return cmp ? cmp : numcmp(wa->seq, wb->seq);
}

static int have_end_cmp(const void *a, const void *b)
{
	const struct evpn_import_have *ha = a, *hb = b;
	int cmp = numcmp(hb->ends, ha->ends);

	if (!cmp)
		cmp = numcmp(ha->place.part, hb->place.part);
	return cmp ? cmp : numcmp(ha->seq, hb->seq);
}

static bool wanted(const struct evpn_import_want *want, size_t n_want,
		   const struct evpn_import_place *place)
{
	size_t low = 0, high = n_want;

	while (low < high) {
		size_t mid = low + (high - low) / 2;
		int cmp = place_cmp(&want[mid].place, place);

		if (!cmp)
			return true;
		if (cmp < 0)
			low = mid + 1;
		else
			high = mid;
	}
	return false;
}

struct evpn_import_plan evpn_import_plan(struct evpn_import_want *want, size_t n_want,
					 struct evpn_import_have *have, size_t n_have)
{
	struct evpn_import_plan plan = {};

	for (size_t i = 0; i < n_want; i++)
		want[i].seq = i;
	if (n_want > 1)
		qsort(want, n_want, sizeof(*want), want_place_cmp);
	for (size_t i = 0; i < n_want; i++)
		if (!plan.steps || place_cmp(&want[plan.steps - 1].place, &want[i].place))
			want[plan.steps++] = want[i];

	for (size_t i = 0; i < n_have; i++) {
		have[i].seq = i;
		have[i].ends = have[i].live && have[i].in_scope &&
			       !wanted(want, plan.steps, &have[i].place);
		plan.ends += have[i].ends;
	}

	if (plan.steps > 1)
		qsort(want, plan.steps, sizeof(*want), want_step_cmp);
	if (plan.ends && n_have > 1)
		qsort(have, n_have, sizeof(*have), have_end_cmp);
	return plan;
}
