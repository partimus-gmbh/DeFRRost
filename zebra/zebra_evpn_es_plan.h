// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which Ethernet segments are attached to which ports, decided without I/O.
 *
 * The configuration names the segments, each with the interface it is
 * attached to, if any. zebra compares that with the devices it knows and
 * with the segments that are attached, and brings the attached ones in line.
 *
 * - A segment is attached at a device, not at a name: the pair of its ESI and
 *   the interface index says whether it is still the right one. So a new
 *   device of the same name is another port, and an entry with another name is
 *   the same segment.
 * - The port of a segment is a bond. Of one that is not all-active it can be any
 *   device that is a port of a bridge by itself and that hosts are at.
 * - Every segment that has to go goes before the first one comes. Two ports
 *   can swap their segments, and no ESI is ever at two ports.
 * - Nothing is remembered between two runs. A step that did not take place is
 *   a step of the next run again.
 * - An entry that is not all-active promises a port that is closed beside those of
 *   the other nodes. At a device that can be no port no segment keeps that promise,
 *   so its link is held down where its frames get into a bridge. What closes comes in
 *   front of the steps, what opens comes behind them.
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
	/* a device that hosts can be at without a bond: no bridge, no tunnel, on no other one */
	bool plain;
	bool vxlan;
	bool member;
	/* it is a port of a bridge itself */
	bool in_bridge;
	/* it is, or its bond, or a VLAN or MAC-VLAN device on it */
	bool bridged;
	/* it is a member of a bond that an entry closes: the segment there does it */
	bool closed_by_bond;
	/* it has a segment of its own, maybe one that is to leave it */
	bool has_segment;
	/* nobody has seen the filters yet of the segment that it is a link of */
	bool unjudged;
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
	/* no segment of that mode can be there */
	ZEBRA_ES_NOT_A_BOND,
	/* there can be one once it is a port of a bridge */
	ZEBRA_ES_NOT_BRIDGED,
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

/* The entry asks for a closed port, and to have the link of its device down is the one way */
bool zebra_es_plan_holds(const struct zebra_es_plan_entry *entry);

enum zebra_es_plan_turn {
	/* in front of the steps of zebra_es_plan(), and of all else that can set a link up */
	ZEBRA_ES_PLAN_CLOSES,
	/* behind them */
	ZEBRA_ES_PLAN_OPENS,
};

/*
 * The link of a device is held or not, and is to be the other way from this turn on.
 * entry: the one that names the device, and its port. Without one it names no interface.
 * Where a segment closes the port from now on, its own or that of its bond, a link that is
 * held stays down until the filters there are seen. And one that loses its own segment to
 * that of its bond is held for as long as those are not.
 */
bool zebra_es_plan_hold_turns(const struct zebra_es_plan_entry *entry, bool held,
			      enum zebra_es_plan_turn turn);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_ES_PLAN_H */
