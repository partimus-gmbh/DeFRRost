// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which Ethernet segments are attached to which bonds, decided without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_es_plan.h"

enum zebra_es_attachment_state zebra_es_plan_state(const struct zebra_es_plan_entry *entry)
{
	if (!entry->names_interface)
		return ZEBRA_ES_NO_ATTACHMENT;
	if (!entry->port.found)
		return ZEBRA_ES_INTERFACE_MISSING;
	if (!entry->port.bond)
		return ZEBRA_ES_NOT_A_BOND;
	return ZEBRA_ES_ATTACHED;
}

/* The segment is where its entry wants it */
static bool es_plan_in_place(const struct zebra_es_plan_entry *entry,
			     const struct zebra_es_plan_attached *attached)
{
	return zebra_es_plan_state(entry) == ZEBRA_ES_ATTACHED &&
	       entry->port.ifindex == attached->ifindex;
}

size_t zebra_es_plan(const struct zebra_es_plan_entry *entries, size_t n_entries,
		     const struct zebra_es_plan_attached *attached, size_t n_attached,
		     struct zebra_es_plan_step *steps)
{
	size_t n = 0;

	for (size_t a = 0, e = 0; a < n_attached; a++) {
		while (e < n_entries && memcmp(&entries[e].esi, &attached[a].esi, ESI_BYTES) < 0)
			e++;
		if (e < n_entries && !memcmp(&entries[e].esi, &attached[a].esi, ESI_BYTES) &&
		    es_plan_in_place(&entries[e], &attached[a]))
			continue;
		steps[n++] = (struct zebra_es_plan_step){ ZEBRA_ES_PLAN_DETACH, a };
	}

	for (size_t e = 0, a = 0; e < n_entries; e++) {
		while (a < n_attached && memcmp(&attached[a].esi, &entries[e].esi, ESI_BYTES) < 0)
			a++;
		if (zebra_es_plan_state(&entries[e]) != ZEBRA_ES_ATTACHED)
			continue;
		if (a == n_attached || memcmp(&attached[a].esi, &entries[e].esi, ESI_BYTES) ||
		    !es_plan_in_place(&entries[e], &attached[a]))
			steps[n++] = (struct zebra_es_plan_step){ ZEBRA_ES_PLAN_ATTACH, e };
		else if (attached[a].df_pref != entries[e].df_pref)
			steps[n++] = (struct zebra_es_plan_step){ ZEBRA_ES_PLAN_PREFERENCE, e };
	}

	return n;
}
