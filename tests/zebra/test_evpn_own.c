// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which device of this node has a MAC in a bridge domain. The place of a
 * device is asked for row by row. Then a model of a node (two bridges and one
 * that zebra learns late, a device that is a port or not, a VLAN device, a
 * macvlan, four bridge domains with a peer's route for each of two MACs) goes
 * through every pair of events from every state, and what the table answers is
 * held against the state of the model behind each. Whose a MAC is, is asked
 * with every combination of the facts.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/memory.h"
#include "lib/printfrr.h"

/* the orders of the table are asked for their size */
#include "zebra/zebra_evpn_own.c"

DEFINE_MGROUP(ZEBRA, "zebra");

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static const struct ethaddr macs[] = {
	{ { 0x02, 0, 0, 0, 0, 0x0a } },
	{ { 0x02, 0, 0, 0, 0, 0x0b } },
};
#define MACS (int)array_size(macs)

static unsigned int rung;

static void ring(void *arg)
{
	rung++;
}

/* ---- the model ---- */

enum node_part { BR1, BR2, PORT, VLAN, MACVLAN, LATE, PARTS };

/* the numbers of the devices in the kernel */
static const ifindex_t number[PARTS] = { 1, 2, 3, 4, 5, 9 };

/*
 * BR1:     0 none, else 1 + filters + 2 * has MAC 0 + 4 * is the second of its number
 * BR2:     0 none, 1 does not filter
 * PORT:    0 none, else 1 + MAC + 2 * (0 no port, 1 of BR1, 2 of BR2)
 * VLAN:    0 none, else 1 + (on BR1, on LATE) + 2 * (VLAN 1, 2) + 4 * (no MAC, MAC 0, MAC 1)
 * MACVLAN: 0 none, else 1 + MAC + 2 * (on VLAN, on BR1)
 * LATE:    0 none, 1 a bridge that filters, 2 no bridge
 */
static const int values[PARTS] = { 9, 2, 7, 13, 5, 3 };

struct node {
	int is[PARTS];
};

static void mac_set(struct zown_facts *f, int mac)
{
	f->has_mac = mac >= 0;
	if (mac >= 0)
		f->mac = macs[mac];
}

static bool facts_of(const struct node *n, enum node_part part, struct zown_facts *f)
{
	int is = n->is[part] - 1;

	*f = (struct zown_facts){};
	if (is < 0)
		return false;
	switch (part) {
	case BR1:
		f->kind = ZOWN_BRIDGE;
		f->filters = is & 1;
		f->incarnation = is & 4 ? 12 : 11;
		mac_set(f, is & 2 ? 0 : -1);
		break;
	case BR2:
		f->kind = ZOWN_BRIDGE;
		f->incarnation = 21;
		break;
	case PORT:
		f->bridge = is / 2 ? number[is / 2 == 1 ? BR1 : BR2] : 0;
		mac_set(f, is & 1);
		break;
	case VLAN:
		f->kind = ZOWN_VLAN;
		f->link = number[is & 1 ? LATE : BR1];
		f->vid = is & 2 ? 2 : 1;
		mac_set(f, is / 4 - 1);
		break;
	case MACVLAN:
		f->kind = ZOWN_MACVLAN;
		f->link = number[is & 2 ? BR1 : VLAN];
		mac_set(f, is & 1);
		break;
	case LATE:
		f->kind = is ? ZOWN_OTHER : ZOWN_BRIDGE;
		f->incarnation = is ? 0 : 91;
		f->filters = !is;
		break;
	case PARTS:
		break;
	}
	return true;
}

/* Where the domain is: 0 and 1 in VLAN 1 and 2 of BR1, 2 in BR2, 3 in VLAN 1 of LATE */
#define DOMAINS 4

static struct zown_place domain_at(const struct node *n, int where)
{
	int br1 = n->is[BR1] - 1;

	if (where < 2 && br1 >= 0)
		return (struct zown_place){ number[BR1], br1 & 4 ? 12 : 11,
					    br1 & 1 ? where + 1 : 0 };
	if (where == 2 && n->is[BR2])
		return (struct zown_place){ number[BR2], 21, 0 };
	if (where == 3 && n->is[LATE] == 1)
		return (struct zown_place){ number[LATE], 91, 1 };
	return (struct zown_place){};
}

/* Who has the MAC there by the state of the model, the lowest number */
static ifindex_t owner(const struct node *n, int where, int mac)
{
	const int bridge = where < 2 ? BR1 : where == 2 ? BR2 : LATE;
	const int port = n->is[PORT] - 1, vlan = n->is[VLAN] - 1, macvlan = n->is[MACVLAN] - 1;
	bool filters, vlan_in;

	if (!domain_at(n, where).bridge)
		return 0;
	if (bridge == BR1 && mac == 0 && (n->is[BR1] - 1) & 2)
		return number[BR1];
	if (port >= 0 && (port & 1) == mac && bridge != LATE && port / 2 == (bridge == BR1 ? 1 : 2))
		return number[PORT];
	filters = bridge == LATE || (bridge == BR1 && (n->is[BR1] - 1) & 1);
	vlan_in = vlan >= 0 && bridge == (vlan & 1 ? LATE : BR1) &&
		  (!filters || (vlan & 2 ? 2 : 1) == (where == 1 ? 2 : 1));
	if (vlan_in && vlan / 4 - 1 == mac)
		return number[VLAN];
	if (macvlan >= 0 && (macvlan & 1) == mac && (macvlan & 2 ? bridge == BR1 : vlan_in))
		return number[MACVLAN];
	return 0;
}

/* a domain, what was seen of its place, and whether its routes are refused */
struct domain {
	int where;
	struct zown_place seen;
	bool moved;
	bool refused[MACS];
};

struct run {
	struct node node;
	struct zown_table table;
	struct domain domains[DOMAINS];
};

/* the move of a domain is not noted */
static bool fault_move;

static void domains_see(struct run *r)
{
	for (int i = 0; i < DOMAINS; i++) {
		struct domain *d = &r->domains[i];
		const struct zown_place now = domain_at(&r->node, d->where);

		if (now.bridge != d->seen.bridge || now.incarnation != d->seen.incarnation ||
		    now.vlan != d->seen.vlan)
			d->moved = !fault_move;
		d->seen = now;
	}
}

static void look(struct run *r, enum node_part part)
{
	struct zown_facts f;
	bool there = facts_of(&r->node, part, &f);

	zown_look(&r->table, number[part], there ? &f : NULL);
}

struct asks {
	struct run *r;
	struct domain *d;
	size_t asked;
};

static void ask(const struct ethaddr *mac, void *arg)
{
	struct asks *a = arg;

	a->asked++;
	for (int m = 0; m < MACS; m++)
		if (!memcmp(mac, &macs[m], ETH_ALEN))
			a->d->refused[m] = zown_device(&a->r->table, &a->d->seen, mac) != 0;
}

struct place_asks {
	struct run *r;
	const struct zown_notes_head *notes;
	struct zown_place last;
};

/* the notes of a place come once, in their order, and are found by the MAC too */
static bool notes_wrong;

/* the domains there, each by the notes or by its own MACs in turn */
static void ask_place(const struct zown_place *place, size_t count, void *arg)
{
	struct place_asks *p = arg;
	static bool by_notes;

	if (zown_same_place(place, &p->last))
		notes_wrong = true;
	p->last = *place;
	for (int i = 0; i < DOMAINS; i++) {
		struct asks a = { .r = p->r, .d = &p->r->domains[i] };

		if (a.d->seen.bridge != place->bridge ||
		    a.d->seen.incarnation != place->incarnation ||
		    (place->vlan != ZOWN_EVERY_VLAN && a.d->seen.vlan != place->vlan))
			continue;
		by_notes = !by_notes;
		if (by_notes)
			zown_notes_at(p->notes, place, ask, &a);
		else
			for (int m = 0; m < MACS; m++)
				if (zown_noted(p->notes, place, &macs[m]))
					ask(&macs[m], &a);
		if (a.asked != count)
			notes_wrong = true;
	}
}

/* what the event behind the handlers does */
static void ask_again(struct run *r)
{
	struct zown_notes_head notes;
	struct place_asks p = { .r = r, .notes = &notes };

	zown_notes_take(&r->table, &notes);
	for (int i = 0; i < DOMAINS; i++) {
		struct asks a = { .r = r, .d = &r->domains[i] };

		if (a.d->moved)
			for (int m = 0; m < MACS; m++)
				ask(&macs[m], &a);
		a.d->moved = false;
	}
	zown_notes_places(&notes, ask_place, &p);
	zown_notes_drop(&notes);
}

/* the table is the one of the state, whatever led to it */
static bool table_right(struct run *r)
{
	size_t there = 0;

	for (int p = 0; p < PARTS; p++)
		there += r->node.is[p] != 0;
	if (zown_devs_count(&r->table.devs) != there)
		return false;
	for (int where = 0; where < DOMAINS; where++) {
		const struct zown_place at = domain_at(&r->node, where);

		for (int m = 0; m < MACS; m++)
			if (zown_device(&r->table, &at, &macs[m]) != owner(&r->node, where, m))
				return false;
	}
	return true;
}

static bool routes_right(struct run *r)
{
	for (int i = 0; i < DOMAINS; i++)
		for (int m = 0; m < MACS; m++)
			if (r->domains[i].refused[m] !=
			    (owner(&r->node, r->domains[i].where, m) != 0))
				return false;
	return true;
}

static void run_start(struct run *r, const struct node *n)
{
	*r = (struct run){ .node = *n };
	zown_init(&r->table, ring, NULL);
	for (int i = 0; i < DOMAINS; i++)
		r->domains[i].where = i;
	for (int p = 0; p < PARTS; p++)
		look(r, p);
	domains_see(r);
	ask_again(r);
}

/* An event: a part has another value, the domains go to other places, or they ask */
#define TURN PARTS
#define ASKS (PARTS + 1)

struct event_of {
	int part;
	int value;
};

static struct event_of events[64];
static int n_events;

static void events_make(void)
{
	for (int p = 0; p < PARTS; p++)
		for (int v = 0; v < values[p]; v++)
			events[n_events++] = (struct event_of){ p, v };
	for (int by = 1; by < DOMAINS; by++)
		events[n_events++] = (struct event_of){ TURN, by };
	events[n_events++] = (struct event_of){ ASKS, 0 };
}

/* the event that leads back is given back */
static struct event_of happens(struct run *r, struct event_of e)
{
	struct event_of back = e;

	if (e.part == ASKS) {
		ask_again(r);
	} else if (e.part == TURN) {
		for (int i = 0; i < DOMAINS; i++)
			r->domains[i].where = (r->domains[i].where + e.value) % DOMAINS;
		back.value = DOMAINS - e.value;
	} else {
		back.value = r->node.is[e.part];
		r->node.is[e.part] = e.value;
		look(r, e.part);
	}
	domains_see(r);
	return back;
}

static bool state_next(struct node *n)
{
	/* BR1 is the first of its number, BR2 is there and LATE is not */
	static const int start[PARTS] = { 5, 0, 7, 13, 5, 0 };

	for (int p = 0; p < PARTS; p++) {
		if (++n->is[p] < start[p])
			return true;
		n->is[p] = p == BR2;
	}
	return false;
}

static void node_say(const struct node *n, const char *what, struct event_of a, struct event_of b)
{
	printf("  %s: state %d %d %d %d %d %d, events %d=%d %d=%d\n", what, n->is[0], n->is[1],
	       n->is[2], n->is[3], n->is[4], n->is[5], a.part, a.value, b.part, b.value);
}

/* Each event in each state, and each pair of events */
static bool pairs(bool say, unsigned long *count)
{
	const struct event_of none = { ASKS, 0 };
	struct node n = { .is = { [BR2] = 1 } };
	struct run r;
	bool ok = true;

	do {
		run_start(&r, &n);
		if (!table_right(&r) || !routes_right(&r)) {
			if (say)
				node_say(&n, "start", none, none);
			ok = false;
		}
		for (int i = 0; ok && i < n_events; i++) {
			for (int j = 0; ok && j < n_events; j++) {
				struct event_of a = events[i], b = events[j];

				if (b.part < PARTS && b.value == n.is[b.part] && a.part != b.part)
					continue;
				a = happens(&r, events[i]);
				ok = table_right(&r);
				b = happens(&r, events[j]);
				ok = ok && table_right(&r);
				ask_again(&r);
				ok = ok && routes_right(&r);
				if (!ok && say)
					node_say(&n, "pair", events[i], events[j]);
				happens(&r, b);
				happens(&r, a);
				ask_again(&r);
				(*count)++;
			}
		}
		zown_fini(&r.table);
	} while (ok && state_next(&n));
	return ok;
}

/* A message that comes twice changes nothing and asks nobody */
static bool twice(void)
{
	struct node n = { .is = { [BR2] = 1 } };
	bool ok = true;
	struct run r;

	do {
		run_start(&r, &n);
		rung = 0;
		for (int p = 0; p < PARTS; p++)
			look(&r, p);
		ok = !rung && !zown_notes_count(&r.table.notes) && table_right(&r);
		zown_fini(&r.table);
	} while (ok && state_next(&n));
	return ok;
}

/* The first messages of a start in every order */
static bool orders(void)
{
	struct node n = { .is = { [BR2] = 1 } };
	bool ok = true;

	do {
		for (int order = 0; ok && order < 120; order++) {
			enum node_part left[] = { BR1, BR2, PORT, VLAN, MACVLAN };
			struct run r = { .node = n };
			int rest = order;

			zown_init(&r.table, ring, NULL);
			for (int k = 5; k; rest /= k, k--) {
				int take = rest % k;

				look(&r, left[take]);
				left[take] = left[k - 1];
			}
			ok = table_right(&r);
			zown_fini(&r.table);
		}
	} while (ok && state_next(&n));
	return ok;
}

/* ---- by hand ---- */

#define EVERY ZOWN_EVERY_VLAN

static void place_is(const char *name, ifindex_t ifindex, const struct zown_facts *dev,
		     const struct zown_dev *on, struct zown_place want)
{
	struct zown_place got = zown_place(ifindex, dev, on);

	result(name, got.bridge == want.bridge && got.incarnation == want.incarnation &&
			     got.vlan == want.vlan);
}

static void places(void)
{
	static const struct zown_place nowhere;
	const struct zown_dev bridge = { .ifindex = 1,
					 .facts = { .kind = ZOWN_BRIDGE, .incarnation = 7 },
					 .place = { 1, 7, EVERY } };
	const struct zown_dev aware = {
		.ifindex = 1,
		.facts = { .kind = ZOWN_BRIDGE, .incarnation = 7, .filters = true },
		.place = { 1, 7, EVERY }
	};
	const struct zown_dev svi = { .ifindex = 4,
				      .facts = { .kind = ZOWN_VLAN, .link = 1, .vid = 10 },
				      .place = { 1, 7, 10 } };
	const struct zown_dev vlan_port = { .ifindex = 4,
					    .facts = { .kind = ZOWN_VLAN, .link = 8, .bridge = 1 },
					    .place = { 1, 7, EVERY } };
	const struct zown_dev other = { .ifindex = 3 };
	const struct zown_facts vlan = { .kind = ZOWN_VLAN, .link = 1, .vid = 10 };
	const struct zown_facts macvlan = { .kind = ZOWN_MACVLAN, .link = 1 };
	const struct zown_facts port = { .bridge = 1 };
	const struct zown_facts macvlan_port = { .kind = ZOWN_MACVLAN, .link = 4, .bridge = 1 };

	place_is("place: a bridge is in each VLAN of itself", 1, &aware.facts, NULL,
		 (struct zown_place){ 1, 7, EVERY });
	place_is("place: a port", 3, &port, &aware, (struct zown_place){ 1, 7, EVERY });
	place_is("place: a port of a bridge that zebra has not seen", 3, &port, NULL, nowhere);
	place_is("place: a port of a number that is a VLAN device now", 3, &port, &svi, nowhere);
	place_is("place: a VLAN device that is a port of a bridge that filters", 4,
		 &vlan_port.facts, &aware, (struct zown_place){ 1, 7, EVERY });
	place_is("place: a VLAN device on a bridge that filters", 4, &vlan, &aware,
		 (struct zown_place){ 1, 7, 10 });
	place_is("place: a VLAN device on a bridge that does not filter", 4, &vlan, &bridge,
		 (struct zown_place){ 1, 7, EVERY });
	place_is("place: a VLAN device on another device", 4, &vlan, &other, nowhere);
	place_is("place: a VLAN device on a VLAN device", 6, &vlan, &svi, nowhere);
	place_is("place: a VLAN device on what zebra has not seen", 4, &vlan, NULL, nowhere);
	place_is("place: a macvlan on an SVI", 5, &macvlan, &svi, (struct zown_place){ 1, 7, 10 });
	place_is("place: a macvlan on a bridge", 5, &macvlan, &aware,
		 (struct zown_place){ 1, 7, EVERY });
	place_is("place: a macvlan on another device", 5, &macvlan, &other, nowhere);
	place_is("place: a macvlan on a VLAN device that is a port", 5, &macvlan, &vlan_port,
		 nowhere);
	place_is("place: a macvlan that is a port", 5, &macvlan_port, &aware,
		 (struct zown_place){ 1, 7, EVERY });
	place_is("place: a device that is none of these", 3, &other.facts, NULL, nowhere);
}

static void seen_mac(const struct zown_dev *dev, void *arg)
{
	int *seen = arg;

	*seen = *seen * 10 + dev->ifindex;
}

static void by_hand(void)
{
	struct zown_facts br = { .kind = ZOWN_BRIDGE, .incarnation = 7, .filters = true };
	struct zown_facts svi = { .kind = ZOWN_VLAN, .link = 1, .vid = 10 };
	struct zown_facts macvlan = {
		.kind = ZOWN_MACVLAN, .link = 4, .has_mac = true, .mac = macs[0]
	};
	struct zown_facts port = { .bridge = 1, .has_mac = true, .mac = macs[0] };
	struct zown_facts self = {
		.kind = ZOWN_MACVLAN, .link = 6, .has_mac = true, .mac = macs[0]
	};
	const struct zown_place at = { 1, 7, 10 }, other_vlan = { 1, 7, 20 },
				new_one = { 1, 8, 10 };
	struct zown_table t;
	int seen = 0;

	zown_init(&t, ring, NULL);

	/* the SVI has no MAC that counts */
	zown_look(&t, 5, &macvlan);
	zown_look(&t, 4, &svi);
	result("table: nobody, as long as the bridge is not seen", !zown_device(&t, &at, &macs[0]));
	zown_look(&t, 1, &br);
	result("table: a macvlan above an SVI whose own MAC does not count",
	       zown_device(&t, &at, &macs[0]) == 5 && !zown_device(&t, &other_vlan, &macs[0]));

	/* the SVI is renamed: gone and there again, the macvlan says nothing */
	rung = 0;
	zown_look(&t, 4, NULL);
	result("table: the device below is gone, and with it the place",
	       !zown_device(&t, &at, &macs[0]) && rung == 1);
	zown_look(&t, 4, &svi);
	result("table: the device below is there again, the one above has its place",
	       zown_device(&t, &at, &macs[0]) == 5);

	/* the bridge of the number is another one */
	br.incarnation = 8;
	zown_look(&t, 1, &br);
	result("table: another bridge with the number",
	       !zown_device(&t, &at, &macs[0]) && zown_device(&t, &new_one, &macs[0]) == 5);
	br.incarnation = 7;
	zown_look(&t, 1, &br);

	/* a second device */
	zown_look(&t, 3, &port);
	result("table: of two the lowest number answers", zown_device(&t, &at, &macs[0]) == 3);
	result("table: a port answers in the other VLANs too",
	       zown_device(&t, &other_vlan, &macs[0]) == 3);
	zown_walk(&t, &at, seen_mac, &seen);
	result("table: the walk has those in every VLAN first", seen == 35);
	port.bridge = 0;
	zown_look(&t, 3, &port);
	result("table: one of two leaves, the other answers", zown_device(&t, &at, &macs[0]) == 5);
	rung = 0;
	zown_look(&t, 7, &svi);
	svi.has_mac = true;
	svi.mac = macs[0];
	zown_look(&t, 7, &svi);
	result("table: a second holder of a key asks nobody", !rung);

	/* a number of another namespace is its own */
	zown_look(&t, 6, &self);
	result("table: a device that names itself as the one below has no place",
	       zown_device(&t, &at, &macs[0]) == 5 && zown_devs_count(&t.devs) == 6);
	zown_fini(&t);
}

/* What is below changes and stays in its place: the one above follows all the same */
static void same_place_below(void)
{
	const struct zown_facts br = { .kind = ZOWN_BRIDGE, .incarnation = 7 };
	const struct zown_facts svi = { .kind = ZOWN_VLAN, .link = 1, .vid = 10 };
	const struct zown_facts on_bridge = { .kind = ZOWN_MACVLAN, .link = 1 };
	const struct zown_facts vlan_port = { .kind = ZOWN_VLAN, .link = 1, .vid = 10, .bridge = 1 };
	const struct zown_facts above = {
		.kind = ZOWN_MACVLAN, .link = 4, .has_mac = true, .mac = macs[0]
	};
	const struct zown_place at = { 1, 7, 10 };
	struct zown_table t;
	bool before;

	zown_init(&t, ring, NULL);
	zown_look(&t, 1, &br);
	zown_look(&t, 4, &svi);
	zown_look(&t, 5, &above);
	before = zown_device(&t, &at, &macs[0]) == 5;
	zown_look(&t, 4, &on_bridge);
	result("table: the number below is a macvlan now",
	       before && !zown_device(&t, &at, &macs[0]));
	zown_look(&t, 4, &svi);
	before = zown_device(&t, &at, &macs[0]) == 5;
	zown_look(&t, 4, &vlan_port);
	result("table: the VLAN device below is a port now",
	       before && !zown_device(&t, &at, &macs[0]));
	zown_fini(&t);
}

/* ---- whose it is ---- */

static bool answers(void)
{
	/* the first that applies: a set that is served, one that has it, one on its way */
	static const enum zown_owner by_mark[] = {
		[ZOWN_MARK_NONE] = ZOWN_NOBODY,
		[ZOWN_MARK_UNIQUE] = ZOWN_SET_UNIQUE,
		[ZOWN_MARK_ANYCAST] = ZOWN_SET_ANYCAST,
	};
	int asked = 0;

	for (int delivery = ZSVC_MAC_NOT_DELIVERED; delivery <= ZSVC_MAC_READY; delivery++)
		for (int mark = ZOWN_MARK_NONE; mark <= ZOWN_MARK_ANYCAST; mark++)
			for (int device = 0; device < 2; device++, asked++) {
				enum zown_owner want = by_mark[mark];

				if (delivery == ZSVC_MAC_READY)
					want = ZOWN_SET_SERVED;
				else if (!mark && delivery != ZSVC_MAC_NOT_DELIVERED)
					want = ZOWN_SET_COMING;
				else if (!mark && device)
					want = ZOWN_DEVICE;
				if (zown_answer(delivery, mark, device) != want)
					return false;
			}
	return asked == 30;
}

int main(int argc, char **argv)
{
	unsigned long count = 0;

	places();
	by_hand();
	same_place_below();
	result("answer: each delivery, mark and device", answers());

	events_make();
	result("model: a message that comes twice asks nobody", twice());
	result("model: the first messages in every order", orders());
	result("model: every pair of events from every state", pairs(true, &count));
	printf("  %lu pairs\n", count);
	result("model: the notes of a place come once and all", !notes_wrong);
	fault_move = true;
	result("fault: the move of a domain is not noted", !pairs(false, &count));

	printf("end.\n");
	return failed;
}
