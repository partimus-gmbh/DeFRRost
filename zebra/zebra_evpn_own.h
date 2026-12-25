// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MACs of this node's devices, by the place a device has in a bridge.
 *
 * A peer's route for the MAC of a device is refused where a device with that
 * MAC is part of the bridge domain of the route, and only there. The table
 * here answers which device that is. It knows no interface and no instance:
 * what zebra knows of a device comes in as facts, and what a question may be
 * answered otherwise for is noted, for the caller to ask again.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_OWN_H
#define _ZEBRA_EVPN_OWN_H

#include "lib/if.h"
#include "lib/prefix.h"
#include "lib/typesafe.h"

#include "zebra/zebra_services.h"

#ifdef __cplusplus
extern "C" {
#endif

/* What the place of a device follows from its kind: all others have none of their own */
enum zown_kind {
	ZOWN_OTHER,
	ZOWN_BRIDGE,
	ZOWN_VLAN,
	ZOWN_MACVLAN,
};

/* A device that the kernel has */
struct zown_facts {
	enum zown_kind kind;
	/* the bridge that it is a port of, 0 for none */
	ifindex_t bridge;
	/* VLAN device, macvlan: the device below it, seen or not */
	ifindex_t link;
	/* VLAN device: its VLAN */
	vlanid_t vid;
	/* bridge: which one of its number it is, and whether it filters by VLAN */
	int64_t incarnation;
	bool filters;
	/* the MAC counts: it has six bytes and is not zero */
	bool has_mac;
	struct ethaddr mac;
};

/* No VLAN: a device in every VLAN of its bridge */
#define ZOWN_EVERY_VLAN UINT16_MAX

/*
 * A bridge and a VLAN of it, 0 where the bridge does not filter. The place of
 * a device can be every VLAN, that of an instance is one. bridge 0: nowhere.
 */
struct zown_place {
	ifindex_t bridge;
	int64_t incarnation;
	uint16_t vlan;
};

static inline bool zown_same_place(const struct zown_place *a, const struct zown_place *b)
{
	return a->bridge == b->bridge && a->incarnation == b->incarnation && a->vlan == b->vlan;
}

struct zown_key {
	struct zown_place place;
	struct ethaddr mac;
};

PREDECL_HASH(zown_devs);
PREDECL_RBTREE_UNIQ(zown_above);
PREDECL_RBTREE_UNIQ(zown_held);
PREDECL_RBTREE_UNIQ(zown_notes);

/* The record of a device, from when the kernel has it until it is gone */
struct zown_dev {
	struct zown_devs_item item;
	struct zown_above_item above_item;
	struct zown_held_item held_item;

	ifindex_t ifindex;
	struct zown_facts facts;
	/* the number its place follows from, kept while no device has it, 0 for none */
	ifindex_t on;
	struct zown_place place;
	/* it has a place, and its MAC counts there: it is among the held */
	bool holds;
};

struct zown_table {
	struct zown_devs_head devs;
	/* those that stand on a number */
	struct zown_above_head above;
	/* by place, MAC and number */
	struct zown_held_head held;
	/* the keys that got their first holder or lost their last */
	struct zown_notes_head notes;

	/* a key was noted */
	void (*noted)(void *arg);
	void *arg;
};

/*
 * The place of a device from its facts and the record of the device it stands
 * on, NULL if there is none. Its own MAC has no part in that.
 */
extern struct zown_place zown_place(ifindex_t ifindex, const struct zown_facts *dev,
				    const struct zown_dev *on);

extern void zown_init(struct zown_table *table, void (*noted)(void *arg), void *arg);
extern void zown_fini(struct zown_table *table);

/*
 * The one writer: the device ifindex is as facts say now, NULL if the kernel
 * does not have it. What stands on it follows. The same facts again change
 * nothing.
 */
extern void zown_look(struct zown_table *table, ifindex_t ifindex, const struct zown_facts *facts);

/* The device with the lowest number that has the MAC at the place, 0 for nobody */
extern ifindex_t zown_device(const struct zown_table *table, const struct zown_place *place,
			     const struct ethaddr *mac);

/* Every device that has a MAC at the place, by MAC, those in every VLAN first */
extern void zown_walk(const struct zown_table *table, const struct zown_place *place,
		      void (*fn)(const struct zown_dev *dev, void *arg), void *arg);

/*
 * The notes. Who asks again takes them all first, so that what is noted
 * behind that is not lost: into notes, which zown_notes_drop() ends.
 * zown_notes_places() gives each place that has notes, and how many. Notes of
 * every VLAN are about all instances on the bridge, the others about those at
 * the place. zown_notes_at() gives the MACs noted at exactly this place, and
 * zown_noted() says whether a MAC is one of them: who has fewer MACs than are
 * noted asks for its own.
 */
extern void zown_notes_take(struct zown_table *table, struct zown_notes_head *notes);
extern void zown_notes_places(const struct zown_notes_head *notes,
			      void (*fn)(const struct zown_place *place, size_t count, void *arg),
			      void *arg);
extern void zown_notes_at(const struct zown_notes_head *notes, const struct zown_place *place,
			  void (*fn)(const struct ethaddr *mac, void *arg), void *arg);
extern bool zown_noted(const struct zown_notes_head *notes, const struct zown_place *place,
		       const struct ethaddr *mac);
extern void zown_notes_drop(struct zown_notes_head *notes);

/* What the entry of a MAC says of the set that has it */
enum zown_mark {
	ZOWN_MARK_NONE,
	ZOWN_MARK_UNIQUE,
	ZOWN_MARK_ANYCAST,
};

/* Whose a MAC is in a bridge domain */
enum zown_owner {
	ZOWN_NOBODY,
	/* a set that this node serves, or has: with a peer that has it too, or alone */
	ZOWN_SET_SERVED,
	ZOWN_SET_ANYCAST,
	ZOWN_SET_UNIQUE,
	/* a set whose delivery is on its way or held off */
	ZOWN_SET_COMING,
	ZOWN_DEVICE,
};

extern enum zown_owner zown_answer(enum zsvc_mac_delivery delivery, enum zown_mark mark,
				   bool device);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_OWN_H */
