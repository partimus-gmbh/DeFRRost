// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MACs of this node's devices, see zebra_evpn_own.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/jhash.h"
#include "lib/memory.h"

#include "zebra/rib.h"
#include "zebra/zebra_evpn_own.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZOWN_DEV, "EVPN device in a bridge");
DEFINE_MTYPE_STATIC(ZEBRA, ZOWN_NOTE, "EVPN device MAC to ask again");

/* ---- the orders ---- */

static int dev_cmp(const struct zown_dev *a, const struct zown_dev *b)
{
	return numcmp(a->ifindex, b->ifindex);
}

static uint32_t dev_hash(const struct zown_dev *a)
{
	return jhash_1word(a->ifindex, 0x0a17de1c);
}

DECLARE_HASH(zown_devs, struct zown_dev, item, dev_cmp, dev_hash);

static int above_cmp(const struct zown_dev *a, const struct zown_dev *b)
{
	int r = numcmp(a->on, b->on);

	return r ? r : numcmp(a->ifindex, b->ifindex);
}

DECLARE_RBTREE_UNIQ(zown_above, struct zown_dev, above_item, above_cmp);

static int place_cmp(const struct zown_place *a, const struct zown_place *b)
{
	int r = numcmp(a->bridge, b->bridge);

	if (!r)
		r = numcmp(a->incarnation, b->incarnation);
	return r ? r : numcmp(a->vlan, b->vlan);
}

static int key_cmp(const struct zown_place *a, const struct ethaddr *a_mac,
		   const struct zown_place *b, const struct ethaddr *b_mac)
{
	int r = place_cmp(a, b);

	return r ? r : memcmp(a_mac, b_mac, ETH_ALEN);
}

static int held_cmp(const struct zown_dev *a, const struct zown_dev *b)
{
	int r = key_cmp(&a->place, &a->facts.mac, &b->place, &b->facts.mac);

	return r ? r : numcmp(a->ifindex, b->ifindex);
}

DECLARE_RBTREE_UNIQ(zown_held, struct zown_dev, held_item, held_cmp);

struct zown_note {
	struct zown_notes_item item;
	struct zown_key key;
};

static int note_cmp(const struct zown_note *a, const struct zown_note *b)
{
	return key_cmp(&a->key.place, &a->key.mac, &b->key.place, &b->key.mac);
}

DECLARE_RBTREE_UNIQ(zown_notes, struct zown_note, item, note_cmp);

/* ---- the place ---- */

struct zown_place zown_place(ifindex_t ifindex, const struct zown_facts *dev,
			     const struct zown_dev *on)
{
	struct zown_place place = {};

	if (dev->kind == ZOWN_BRIDGE)
		return (struct zown_place){ ifindex, dev->incarnation, ZOWN_EVERY_VLAN };
	if (!on)
		return place;
	if (dev->bridge)
		return on->facts.kind == ZOWN_BRIDGE ? on->place : place;
	switch (dev->kind) {
	case ZOWN_VLAN:
		if (on->facts.kind != ZOWN_BRIDGE)
			break;
		place = on->place;
		if (on->facts.filters)
			place.vlan = dev->vid;
		break;
	case ZOWN_MACVLAN:
		if (on->facts.kind == ZOWN_BRIDGE ||
		    (on->facts.kind == ZOWN_VLAN && !on->facts.bridge))
			place = on->place;
		break;
	case ZOWN_BRIDGE:
	case ZOWN_OTHER:
		break;
	}
	return place;
}

/* The number that the place follows from */
static ifindex_t stands_on(ifindex_t ifindex, const struct zown_facts *f)
{
	ifindex_t on = 0;

	if (f->kind == ZOWN_BRIDGE)
		return 0;
	if (f->bridge)
		on = f->bridge;
	else if (f->kind == ZOWN_VLAN || f->kind == ZOWN_MACVLAN)
		on = f->link;
	/* a number of another namespace can be its own */
	return on == ifindex ? 0 : on;
}

/* ---- the table ---- */

void zown_init(struct zown_table *table, void (*noted)(void *arg), void *arg)
{
	zown_devs_init(&table->devs);
	zown_above_init(&table->above);
	zown_held_init(&table->held);
	zown_notes_init(&table->notes);
	table->noted = noted;
	table->arg = arg;
}

void zown_notes_drop(struct zown_notes_head *notes)
{
	struct zown_note *note;

	while ((note = zown_notes_pop(notes)))
		XFREE(MTYPE_ZOWN_NOTE, note);
	zown_notes_fini(notes);
}

void zown_fini(struct zown_table *table)
{
	struct zown_dev *dev;

	while (zown_held_pop(&table->held))
		;
	while (zown_above_pop(&table->above))
		;
	while ((dev = zown_devs_pop(&table->devs)))
		XFREE(MTYPE_ZOWN_DEV, dev);
	zown_held_fini(&table->held);
	zown_above_fini(&table->above);
	zown_devs_fini(&table->devs);
	zown_notes_drop(&table->notes);
}

static struct zown_dev *dev_find(const struct zown_table *table, ifindex_t ifindex)
{
	const struct zown_dev ref = { .ifindex = ifindex };

	/* the table is not written by a search */
	return ifindex ? zown_devs_find((struct zown_devs_head *)&table->devs, &ref) : NULL;
}

/* The first device that holds the MAC at exactly this place, by its number */
static const struct zown_dev *holder(const struct zown_table *table,
				     const struct zown_place *place, const struct ethaddr *mac)
{
	const struct zown_dev ref = { .place = *place, .facts.mac = *mac };
	const struct zown_dev *dev = zown_held_const_find_gteq(&table->held, &ref);

	return dev && !key_cmp(&dev->place, &dev->facts.mac, place, mac) ? dev : NULL;
}

/* The key of dev, which is not among the held now: with nobody else there it is noted */
static void note_change(struct zown_table *table, const struct zown_dev *dev)
{
	struct zown_note *note;

	if (holder(table, &dev->place, &dev->facts.mac))
		return;
	note = XCALLOC(MTYPE_ZOWN_NOTE, sizeof(*note));
	note->key.place = dev->place;
	note->key.mac = dev->facts.mac;
	if (zown_notes_add(&table->notes, note))
		XFREE(MTYPE_ZOWN_NOTE, note);
	table->noted(table->arg);
}

static void hold(struct zown_table *table, struct zown_dev *dev)
{
	if (!dev->place.bridge || !dev->facts.has_mac)
		return;
	note_change(table, dev);
	zown_held_add(&table->held, dev);
	dev->holds = true;
}

static void let_go(struct zown_table *table, struct zown_dev *dev)
{
	if (!dev->holds)
		return;
	zown_held_del(&table->held, dev);
	dev->holds = false;
	note_change(table, dev);
}

/* What zown_place() reads of the device that another stands on */
static bool same_from_above(const struct zown_facts *a, const struct zown_place *a_place,
			    const struct zown_facts *b, const struct zown_place *b_place)
{
	return a->kind == b->kind && a->bridge == b->bridge && a->filters == b->filters &&
	       zown_same_place(a_place, b_place);
}

static void settle(struct zown_table *table, struct zown_dev *dev, const struct zown_facts *facts);

/* What the device ifindex is has changed: all that stand on the number follow */
static void settle_above(struct zown_table *table, ifindex_t ifindex)
{
	const struct zown_dev ref = { .on = ifindex };
	struct zown_dev *dev, *from = zown_above_find_gteq(&table->above, &ref);

	/* none of them stands on another number behind it */
	frr_each_from (zown_above, &table->above, dev, from) {
		const struct zown_facts facts = dev->facts;

		if (dev->on != ifindex)
			break;
		settle(table, dev, &facts);
	}
}

static void settle(struct zown_table *table, struct zown_dev *dev, const struct zown_facts *facts)
{
	const ifindex_t on = stands_on(dev->ifindex, facts);
	const struct zown_place place = zown_place(dev->ifindex, facts, dev_find(table, on));
	const bool same = same_from_above(&dev->facts, &dev->place, facts, &place);

	if (!zown_same_place(&dev->place, &place) || dev->facts.has_mac != facts->has_mac ||
	    (facts->has_mac && memcmp(&dev->facts.mac, &facts->mac, ETH_ALEN))) {
		let_go(table, dev);
		dev->place = place;
		dev->facts = *facts;
		hold(table, dev);
	}
	dev->facts = *facts;
	if (dev->on != on) {
		if (dev->on)
			zown_above_del(&table->above, dev);
		dev->on = on;
		if (on)
			zown_above_add(&table->above, dev);
	}
	/* also where the device adds no MAC of its own */
	if (!same)
		settle_above(table, dev->ifindex);
}

void zown_look(struct zown_table *table, ifindex_t ifindex, const struct zown_facts *facts)
{
	struct zown_dev *dev = dev_find(table, ifindex);

	if (facts) {
		if (!dev) {
			dev = XCALLOC(MTYPE_ZOWN_DEV, sizeof(*dev));
			dev->ifindex = ifindex;
			zown_devs_add(&table->devs, dev);
		}
		settle(table, dev, facts);
		return;
	}
	if (!dev)
		return;
	let_go(table, dev);
	if (dev->on)
		zown_above_del(&table->above, dev);
	zown_devs_del(&table->devs, dev);
	XFREE(MTYPE_ZOWN_DEV, dev);
	settle_above(table, ifindex);
}

/* ---- the questions ---- */

static struct zown_place every_vlan(const struct zown_place *place)
{
	struct zown_place every = *place;

	every.vlan = ZOWN_EVERY_VLAN;
	return every;
}

ifindex_t zown_device(const struct zown_table *table, const struct zown_place *place,
		      const struct ethaddr *mac)
{
	const struct zown_place every = every_vlan(place);
	const struct zown_dev *a, *b;

	if (!place->bridge)
		return 0;
	a = holder(table, &every, mac);
	b = holder(table, place, mac);
	if (a && b)
		return MIN(a->ifindex, b->ifindex);
	return a ? a->ifindex : b ? b->ifindex : 0;
}

static void walk_place(const struct zown_table *table, const struct zown_place *place,
		       void (*fn)(const struct zown_dev *dev, void *arg), void *arg)
{
	const struct zown_dev ref = { .place = *place };
	const struct zown_dev *dev = zown_held_const_find_gteq(&table->held, &ref);

	for (; dev && zown_same_place(&dev->place, place);
	     dev = zown_held_const_next(&table->held, dev))
		fn(dev, arg);
}

void zown_walk(const struct zown_table *table, const struct zown_place *place,
	       void (*fn)(const struct zown_dev *dev, void *arg), void *arg)
{
	const struct zown_place every = every_vlan(place);

	if (!place->bridge)
		return;
	walk_place(table, &every, fn, arg);
	walk_place(table, place, fn, arg);
}

/* ---- the notes ---- */

void zown_notes_take(struct zown_table *table, struct zown_notes_head *notes)
{
	zown_notes_init(notes);
	zown_notes_swap_all(&table->notes, notes);
}

void zown_notes_places(const struct zown_notes_head *notes,
		       void (*fn)(const struct zown_place *place, size_t count, void *arg),
		       void *arg)
{
	const struct zown_note *note = zown_notes_const_first(notes), *first = note;
	size_t count = 0;

	/* they are in the order of their places */
	for (; first; note = zown_notes_const_next(notes, note)) {
		if (note && zown_same_place(&note->key.place, &first->key.place)) {
			count++;
			continue;
		}
		fn(&first->key.place, count, arg);
		if (!note)
			break;
		first = note;
		count = 1;
	}
}

void zown_notes_at(const struct zown_notes_head *notes, const struct zown_place *place,
		   void (*fn)(const struct ethaddr *mac, void *arg), void *arg)
{
	const struct zown_note ref = { .key.place = *place };
	const struct zown_note *note = zown_notes_const_find_gteq(notes, &ref);

	for (; note && zown_same_place(&note->key.place, place);
	     note = zown_notes_const_next(notes, note))
		fn(&note->key.mac, arg);
}

bool zown_noted(const struct zown_notes_head *notes, const struct zown_place *place,
		const struct ethaddr *mac)
{
	const struct zown_note ref = { .key.place = *place, .key.mac = *mac };

	return zown_notes_const_find(notes, &ref) != NULL;
}

/* ---- whose a MAC is ---- */

enum zown_owner zown_answer(enum zsvc_mac_delivery delivery, enum zown_mark mark, bool device)
{
	if (delivery == ZSVC_MAC_READY)
		return ZOWN_SET_SERVED;
	if (mark != ZOWN_MARK_NONE)
		return mark == ZOWN_MARK_ANYCAST ? ZOWN_SET_ANYCAST : ZOWN_SET_UNIQUE;
	if (delivery != ZSVC_MAC_NOT_DELIVERED)
		return ZOWN_SET_COMING;
	return device ? ZOWN_DEVICE : ZOWN_NOBODY;
}
