// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which Ethernet segments are attached to which bonds, decided without I/O.
 *
 * The configuration names the segments, each with the interface it is
 * attached to, if any. zebra compares that with the devices it knows and
 * with the segments that are attached, and brings the attached ones in line.
 *
 * - A segment is attached at a device, not at a name: the pair of its ESI and
 *   the interface index says whether it is still the right one. So a new
 *   bond of the same name is another port, and an entry with another name is
 *   the same segment.
 * - Every segment that has to go goes before the first one comes. Two bonds
 *   can swap their segments, and no ESI is ever at two ports.
 * - Nothing is remembered between two runs. A step that did not take place is
 *   a step of the next run again.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_ES_PLAN_H
#define _ZEBRA_EVPN_ES_PLAN_H

#include "lib/evpn_port_step.h"
#include "lib/if.h"
#include "lib/prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

/* What zebra knows of the interface that an entry names */
struct zebra_es_plan_port {
	/* a device has the name, and zebra its index */
	bool found;
	bool bond;
	ifindex_t ifindex;
};

/* One entry of the configuration */
struct zebra_es_plan_entry {
	esi_t esi;
	/* without one the segment has no port */
	bool names_interface;
	struct zebra_es_plan_port port;
	enum evpn_es_entry kind;
};

/* One segment that is attached */
struct zebra_es_plan_attached {
	esi_t esi;
	/* the index the segment was attached with */
	ifindex_t ifindex;
	enum evpn_es_entry kind;
};

enum zebra_es_plan_op {
	/* the segment leaves the device */
	ZEBRA_ES_PLAN_DETACH = 1,
	/* it comes to the device of its entry */
	ZEBRA_ES_PLAN_ATTACH,
	/* it stays where it is and has another mode, or another administrative state */
	ZEBRA_ES_PLAN_SETTINGS,
};

struct zebra_es_plan_step {
	enum zebra_es_plan_op op;
	/* detach: of the attached segments. attach, settings: of the entries */
	size_t at;
};

/* Why an entry is attached or is not */
enum zebra_es_attachment_state {
	ZEBRA_ES_ATTACHED = 0,
	ZEBRA_ES_NO_ATTACHMENT,
	ZEBRA_ES_INTERFACE_MISSING,
	ZEBRA_ES_NOT_A_BOND,
};

/*
 * The steps from the attached segments to those the entries want, in the
 * order they are taken. Both lists are in the order of their ESIs and have
 * each ESI once. No two entries name one interface. steps has room for one
 * step of each entry and of each attached segment. Returns their number.
 */
size_t zebra_es_plan(const struct zebra_es_plan_entry *entries, size_t n_entries,
		     const struct zebra_es_plan_attached *attached, size_t n_attached,
		     struct zebra_es_plan_step *steps);

/* The state of an entry, by the configuration and its port alone */
enum zebra_es_attachment_state zebra_es_plan_state(const struct zebra_es_plan_entry *entry);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_ES_PLAN_H */
