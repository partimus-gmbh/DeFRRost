// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the clients have of an interface (zebra/zebra_if_told.c) in every state that
 * the events below lead to, in any order: two VRFs, of which each is up or waits for
 * its table, a device that comes, moves and goes, its link, protodown and two
 * addresses, a VRF that gets another name, and a client that comes late.
 *
 * The steps of the decision, and the messages zebra sends of a link and of an address
 * that change, are played to clients that count as bgpd does. The promise, in every
 * state: a client has the interface while its VRF is up, and every address of a link
 * that can be used, each told once.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_if_told.h"

#define NADDRS	 2
#define NVRFS	 2
#define NCLIENTS 2

struct client {
	bool there;
	bool vrf[NVRFS];
	bool has;
	/* the link state of the last message */
	bool link;
	/* the callback of an interface that goes up ran last, or the one for down */
	bool up;
	bool address[NADDRS];
	/* its count of the addresses that can be used */
	bool counts[NADDRS];
};

/* no padding: states are compared and kept as bytes */
struct state {
	bool vrf_up[NVRFS];
	bool there;
	bool settled;
	unsigned char in;
	bool link, protodown;
	/* the address is in the kernel, the clients have it, its route is there */
	bool real[NADDRS], told_address[NADDRS], route[NADDRS];
	bool told;
	struct client clients[NCLIENTS];
};

/* why a message to a client is wrong, NULL while none was */
static const char *fault;

static struct state now;

/* the message that is applied says of the link what zebra does not have yet */
static bool link_open;

/* Each client that is there hears it. */
static void everyone(void (*hears)(struct client *c, int arg), int arg)
{
	for (int i = 0; i < NCLIENTS; i++)
		if (now.clients[i].there)
			hears(&now.clients[i], arg);
}

static void must(bool holds, const char *what)
{
	if (!holds && !fault)
		fault = what;
}

static bool usable(void)
{
	return now.link && !now.protodown;
}

static void hears_add(struct client *c, int arg)
{
	must(c->vrf[now.in], "an interface in a VRF the client does not have");
	must(!c->has, "an interface is new twice");
	c->has = true;
	/* protodown is in the add once zebra has all of the device's first message */
	c->link = now.settled ? usable() : now.link;
	c->up = false;
}

static void hears_address(struct client *c, int a)
{
	must(c->has, "an address of an interface the client does not have");
	must(!c->address[a], "an address told twice");
	c->address[a] = true;
	if (c->link)
		c->counts[a] = true;
}

static void hears_no_address(struct client *c, int a)
{
	must(c->has, "the end of an address of an interface the client does not have");
	must(c->address[a], "the end of an address told twice");
	c->address[a] = false;
	if (c->link)
		c->counts[a] = false;
}

static void hears_up(struct client *c, int arg)
{
	must(c->has, "an interface the client does not have goes up");
	must(!link_open, "an up while the link state is not known");
	c->link = true;
	c->up = true;
	memcpy(c->counts, c->address, sizeof(c->counts));
}

static void hears_down(struct client *c, int arg)
{
	c->link = false;
	c->up = false;
	memset(c->counts, 0, sizeof(c->counts));
}

static void hears_gone(struct client *c, int arg)
{
	must(c->has, "the end of an interface the client does not have");
	hears_down(c, 0);
	c->has = false;
}

/* zebra_interface_address_add_update(), zebra_interface_address_delete_update() */
static void address_add(int a)
{
	if (!now.told || now.told_address[a])
		return;
	now.told_address[a] = true;
	everyone(hears_address, a);
}

static void address_del(int a)
{
	if (!now.told_address[a])
		return;
	now.told_address[a] = false;
	everyone(hears_no_address, a);
}

static void take_addresses(void)
{
	for (int a = 0; a < NADDRS; a++) {
		address_del(a);
		now.route[a] = false;
	}
}

static void give_routes(void)
{
	for (int a = 0; a < NADDRS; a++)
		/* a VRF that is down has no table */
		now.route[a] = now.real[a] && now.vrf_up[now.in];
}

/* if_tell() */
static void tell(enum zif_tell_event event, bool settled)
{
	struct zif_tell_facts facts = {
		.told = now.told,
		.vrf_up = now.vrf_up[now.in],
		.settled = settled,
		.link_up = now.link,
		.protodown = now.protodown,
	};
	unsigned int steps = zif_tell_steps(event, &facts);

	if (steps & ZIF_TAKE_ADDRESSES)
		take_addresses();
	if (steps & ZIF_SAY_GONE) {
		everyone(hears_gone, 0);
		now.told = false;
	}
	if (steps & ZIF_SAY_ADD) {
		now.told = true;
		everyone(hears_add, 0);
	}
	if (steps & ZIF_SAY_UP)
		everyone(hears_up, 0);
	if (steps & ZIF_SAY_DOWN)
		everyone(hears_down, 0);
	if (steps & ZIF_GIVE_ADDRESSES)
		for (int a = 0; a < NADDRS; a++)
			if (now.real[a])
				address_add(a);
	if (steps & ZIF_GIVE_ROUTES)
		give_routes();
}

/* if_up() */
static void link_up(void)
{
	if (now.told)
		everyone(hears_up, 0);
	for (int a = 0; a < NADDRS; a++)
		if (now.real[a])
			address_add(a);
	give_routes();
}

/* if_down() */
static void link_down(void)
{
	if (now.told)
		everyone(hears_down, 0);
	take_addresses();
}

static void hears_vrf(struct client *c, int vrf)
{
	bool up = now.vrf_up[vrf];

	must(up || !c->has || now.in != vrf, "a VRF ends with an interface in it");
	c->vrf[vrf] = up;
}

static void vrf_told(int vrf, bool up)
{
	now.vrf_up[vrf] = up;
	everyone(hears_vrf, vrf);
}

enum event {
	VRF_COMES,
	VRF_GOES = VRF_COMES + NVRFS,
	/* the VRF of the device ends and another one with its ports starts: up, or down */
	RENAMED_UP = VRF_GOES + NVRFS,
	RENAMED_HELD,
	MOVED,
	/* the move and the end of the link are one message */
	MOVED_AND_DOWN,
	NEW_DEVICE,
	SETTLED,
	DEVICE_GOES,
	LINK_UP,
	LINK_DOWN,
	LINK_AGAIN,
	PROTODOWN_ON,
	PROTODOWN_OFF,
	ADDRESS_ADD,
	ADDRESS_DEL = ADDRESS_ADD + NADDRS,
	CLIENT = ADDRESS_DEL + NADDRS,
	NEVENTS,
};

/* The event happens. False: it cannot in this state. */
static bool happens(unsigned int ev)
{
	bool was_usable = usable();
	int i;

	if (ev < VRF_GOES) {
		i = ev - VRF_COMES;
		if (now.vrf_up[i])
			return false;
		vrf_told(i, true);
		if (now.there && now.in == i)
			tell(ZIF_TELL_VRF_COMES, now.settled);
	} else if (ev < RENAMED_UP) {
		i = ev - VRF_GOES;
		if (!now.vrf_up[i])
			return false;
		if (now.there && now.in == i)
			tell(ZIF_TELL_LEAVES, true);
		vrf_told(i, false);
	} else if (ev < MOVED) {
		if (!now.there)
			return false;
		tell(ZIF_TELL_LEAVES, true);
		if (now.vrf_up[now.in])
			vrf_told(now.in, false);
		if (ev == RENAMED_UP)
			vrf_told(now.in, true);
		tell(ZIF_TELL_JOINS, now.settled);
	} else if (ev < NEW_DEVICE) {
		if (!now.there || !now.settled || (ev == MOVED_AND_DOWN && !now.link))
			return false;
		tell(ZIF_TELL_LEAVES, true);
		now.in = !now.in;
		link_open = ev == MOVED_AND_DOWN;
		tell(ZIF_TELL_JOINS, ev == MOVED);
		link_open = false;
		if (ev == MOVED_AND_DOWN) {
			now.link = false;
			link_down();
		}
	} else if (ev == NEW_DEVICE) {
		if (now.there)
			return false;
		now.there = true;
		now.settled = false;
		link_open = true;
		tell(ZIF_TELL_JOINS, false);
		link_open = false;
	} else if (ev == SETTLED) {
		if (!now.there || now.settled)
			return false;
		now.settled = true;
		tell(ZIF_TELL_SETTLED, true);
	} else if (ev == DEVICE_GOES) {
		if (!now.there)
			return false;
		tell(ZIF_TELL_LEAVES, true);
		now.there = now.settled = false;
		memset(now.real, 0, sizeof(now.real));
	} else if (ev < ADDRESS_ADD) {
		/* the first message of a device says all of it, the next one comes behind */
		if (now.there != now.settled)
			return false;
		if (ev == LINK_AGAIN) {
			if (!now.there || !was_usable)
				return false;
			/* zebra says that it is up again */
			if (now.told)
				everyone(hears_up, 0);
			return true;
		}
		if (ev == LINK_UP || ev == LINK_DOWN) {
			if (now.link == (ev == LINK_UP))
				return false;
			now.link = !now.link;
		} else {
			if (now.protodown == (ev == PROTODOWN_ON))
				return false;
			now.protodown = !now.protodown;
		}
		if (now.there && usable() && !was_usable)
			link_up();
		else if (now.there && !usable())
			link_down();
	} else if (ev < CLIENT) {
		bool add = ev < ADDRESS_DEL;

		i = ev - (add ? ADDRESS_ADD : ADDRESS_DEL);
		if (!now.there || !now.settled || now.real[i] == add)
			return false;
		if (add) {
			now.real[i] = true;
			address_add(i);
			now.route[i] = usable() && now.vrf_up[now.in];
		} else {
			address_del(i);
			now.real[i] = now.route[i] = false;
		}
	} else {
		struct client *c = &now.clients[1];

		/* it goes, or comes and asks for the VRFs and the interfaces */
		if (c->there) {
			memset(c, 0, sizeof(*c));
			return true;
		}
		c->there = true;
		memcpy(c->vrf, now.vrf_up, sizeof(c->vrf));
		if (now.told) {
			hears_add(c, 0);
			/* the interface comes with its state, a client reads that itself */
			c->up = now.link && !now.protodown;
			for (i = 0; i < NADDRS; i++)
				if (now.told_address[i])
					hears_address(c, i);
		}
	}
	return true;
}

/* The promise, in the state that is now. */
static const char *broken(void)
{
	bool in_vrf = now.there && now.vrf_up[now.in];

	if (fault)
		return fault;
	if (now.told != in_vrf)
		return "zebra tells an interface while its VRF is up";
	for (const struct client *c = now.clients; c < now.clients + NCLIENTS; c++) {
		if (!c->there)
			continue;
		if (c->has != in_vrf)
			return "a client has the interface while its VRF is up";
		if (!now.settled)
			continue;
		if (c->has && (c->up != usable() || c->link != usable()))
			return "a client knows whether the interface can be used";
		for (int a = 0; a < NADDRS; a++) {
			if (c->address[a] != now.told_address[a])
				return "zebra knows the addresses a client has";
			if (c->address[a] && !now.real[a])
				return "a client has an address that is gone";
			if (in_vrf && usable() && c->address[a] != now.real[a])
				return "a client has every address that can be used";
			if (in_vrf && usable() && c->counts[a] != c->address[a])
				return "a client counts the addresses it has";
			if (!usable() && c->counts[a])
				return "a client counts none of a link that cannot be used";
		}
	}
	for (int a = 0; a < NADDRS; a++)
		if (now.settled && now.route[a] != (now.real[a] && in_vrf && usable()))
			return "an address has its route while the interface can be used";
	return NULL;
}

/* the states that were met, each once: open addressing */
#define NSLOTS (1U << 20)
static struct state states[NSLOTS / 2];
static unsigned int slots[NSLOTS];
static unsigned int nstates;

/* where the state came from, for the way to a broken one */
static unsigned int came_from[NSLOTS / 2];
static unsigned char came_by[NSLOTS / 2];

static bool meet(unsigned int from, unsigned int ev)
{
	const unsigned char *bytes = (const unsigned char *)&now;
	uint32_t hash = 2166136261U;

	for (size_t i = 0; i < sizeof(now); i++)
		hash = (hash ^ bytes[i]) * 16777619U;
	for (unsigned int s = hash % NSLOTS;; s = (s + 1) % NSLOTS) {
		if (!slots[s]) {
			assert(nstates < array_size(states));
			states[nstates] = now;
			came_from[nstates] = from;
			came_by[nstates] = ev;
			slots[s] = ++nstates;
			return true;
		}
		if (!memcmp(&states[slots[s] - 1], &now, sizeof(now)))
			return false;
	}
}

static void way_to(unsigned int state)
{
	if (state) {
		way_to(came_from[state]);
		printf(" %u", came_by[state]);
	}
}

static int every_state(void)
{
	unsigned long steps = 0;

	now.clients[0].there = true;
	meet(0, 0);
	for (unsigned int s = 0; s < nstates; s++) {
		for (unsigned int ev = 0; ev < NEVENTS; ev++) {
			const char *why;

			now = states[s];
			fault = NULL;
			if (!happens(ev))
				continue;
			steps++;
			why = broken();
			if (why) {
				printf("  %s: behind the events", why);
				way_to(s);
				printf(" %u\n", ev);
				return 1;
			}
			meet(s, ev);
		}
	}
	printf("%u states, %lu events in them\n", nstates, steps);
	return 0;
}

/* Every fact with every event: what no state above leads to is still an answer. */
static int every_answer(void)
{
	int bad = 0;

	for (unsigned int f = 0; f < 32; f++) {
		struct zif_tell_facts facts = {
			.told = f & 1,
			.vrf_up = f & 2,
			.settled = f & 4,
			.link_up = f & 8,
			.protodown = f & 16,
		};
		unsigned int give = ZIF_SAY_ADD | ZIF_SAY_UP | ZIF_SAY_DOWN | ZIF_GIVE_ADDRESSES |
				    ZIF_GIVE_ROUTES;
		unsigned int take = ZIF_TAKE_ADDRESSES | ZIF_SAY_GONE;

		for (unsigned int ev = ZIF_TELL_JOINS; ev <= ZIF_TELL_LEAVES; ev++) {
			unsigned int steps = zif_tell_steps(ev, &facts);
			bool leaves = ev == ZIF_TELL_LEAVES;

			/* it is told as new once, and gone once */
			bad += (steps & ZIF_SAY_ADD) && (facts.told || !facts.vrf_up);
			bad += (steps & ZIF_SAY_GONE) && !facts.told;
			/* the addresses go with the interface, up comes with the routes */
			bad += !(steps & ZIF_SAY_ADD) != !(steps & ZIF_GIVE_ADDRESSES);
			bad += !(steps & ZIF_SAY_UP) != !(steps & ZIF_GIVE_ROUTES);
			bad += (steps & ZIF_SAY_UP) && (facts.protodown || !facts.link_up);
			/* down behind an add that said up */
			bad += (steps & ZIF_SAY_DOWN) &&
			       (ev != ZIF_TELL_SETTLED || !facts.protodown || !facts.link_up);
			bad += !!(steps & (leaves ? give : take));
		}
	}
	return bad;
}

int main(void)
{
	int broken_states = every_state(), wrong = every_answer();

	printf("in every state a client has what zebra has: %s\n", broken_states ? "failed" : "OK");
	printf("every fact with every event: %s\n", wrong ? "failed" : "OK");
	return broken_states || wrong;
}
