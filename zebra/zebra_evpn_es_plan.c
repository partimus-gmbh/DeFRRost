// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which Ethernet segments are attached to which bonds, decided without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_es_plan.h"

/* The entry asks for a port that is closed unless this node forwards there */
static bool es_plan_closes(const struct zebra_es_plan_entry *entry)
{
	return entry->names_interface && entry->kind != EVPN_ES_ENTRY_ALL_ACTIVE;
}

enum zebra_es_attachment_state zebra_es_plan_state(const struct zebra_es_plan_entry *entry)
{
	if (!entry->names_interface)
		return ZEBRA_ES_NO_ATTACHMENT;
	if (!entry->port.found)
		return ZEBRA_ES_INTERFACE_MISSING;
	if (entry->port.bond)
		return ZEBRA_ES_ATTACHED;
	if (!es_plan_closes(entry) || !entry->port.plain || entry->port.member)
		return ZEBRA_ES_NOT_A_BOND;
	if (entry->port.in_bridge)
		return ZEBRA_ES_ATTACHED;
	/* the frames of a VLAN device on it pass, and no segment is there for them */
	return entry->port.bridged ? ZEBRA_ES_NOT_A_BOND : ZEBRA_ES_NOT_BRIDGED;
}

/* A device whose frames get into no bridge is left alone: a slip of the pen can name an uplink */
bool zebra_es_plan_holds(const struct zebra_es_plan_entry *entry)
{
	return zebra_es_plan_state(entry) == ZEBRA_ES_NOT_A_BOND && es_plan_closes(entry) &&
	       entry->port.bridged && !entry->port.vxlan && !entry->port.closed_by_bond;
}

/* A segment closes the port, its own or that of its bond, and its filters are not seen yet */
static bool es_plan_waits(const struct zebra_es_plan_entry *entry)
{
	const bool own = !entry->port.bond && zebra_es_plan_state(entry) == ZEBRA_ES_ATTACHED;

	return entry->port.bridged && entry->port.unjudged && (own || entry->port.closed_by_bond);
}

bool zebra_es_plan_hold_turns(const struct zebra_es_plan_entry *entry, bool held,
			      enum zebra_es_plan_turn turn)
{
	const bool hold = zebra_es_plan_holds(entry);

	if (turn == ZEBRA_ES_PLAN_OPENS)
		return held && !hold && !es_plan_waits(entry);
	/* what closed the link goes with its own segment, now that it is a member */
	return !held &&
	       (hold || (entry->port.member && entry->port.has_segment && es_plan_waits(entry)));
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
		else if (attached[a].kind != entries[e].kind)
			steps[n++] = (struct zebra_es_plan_step){ ZEBRA_ES_PLAN_SETTINGS, e };
	}

	return n;
}
