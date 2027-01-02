// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The members of an Ethernet segment's nexthop groups in an IP-VRF, and their
 * router MACs: every list of up to three copies with every current one, and
 * two VTEPs in every state with every sequence of two events, against a zebra
 * that is told step by step and can be away.
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_nhg_member.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The choice. */

enum mac { NONE, MAC_A, MAC_B, MULTICAST, BROADCAST, INVALID_A, MACS };

static const struct ethaddr macs[MACS] = {
	[MAC_A] = { { 0x02, 0, 0, 0, 0, 1 } },
	[MAC_B] = { { 0x02, 0, 0, 0, 0, 2 } },
	[MULTICAST] = { { 0x01, 0, 0x5e, 0, 0, 1 } },
	[BROADCAST] = { { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } },
	[INVALID_A] = { { 0x02, 0, 0, 0, 0, 1 } },
};

#define COPIES 3

struct copies {
	enum mac mac[COPIES];
	size_t n;
};

static const void *copy_next(const void *arg, const void *after)
{
	const struct copies *copies = arg;
	const enum mac *copy = after ? (const enum mac *)after + 1 : copies->mac;

	return copy < copies->mac + copies->n ? copy : NULL;
}

static bool copy_rmac(const void *copy, struct ethaddr *rmac)
{
	const enum mac *mac = copy;

	*rmac = macs[*mac];
	return *mac != INVALID_A;
}

static bool good(enum mac mac)
{
	return mac == MAC_A || mac == MAC_B;
}

static bool same_mac(const struct ethaddr *a, const struct ethaddr *b)
{
	return !memcmp(a, b, sizeof(*a));
}

static void test_choice(void)
{
	bool stays = true, first = true, none = true;
	struct evpn_vtep_rmac_copies in = { .next = copy_next, .rmac = copy_rmac };
	const enum mac *got, *want;
	struct copies copies;
	struct ethaddr rmac;

	for (size_t n = 0; n <= COPIES; n++)
		for (int set = 0; set < MACS * MACS * MACS; set++)
			for (size_t current = 0; current <= n; current++) {
				copies.n = n;
				copies.mac[0] = set % MACS;
				copies.mac[1] = set / MACS % MACS;
				copies.mac[2] = set / MACS / MACS;
				in.arg = &copies;
				want = NULL;
				for (size_t i = 0; i < n && !want; i++)
					if (good(copies.mac[i]))
						want = &copies.mac[i];
				memset(&rmac, 0xa5, sizeof(rmac));
				/* current == n: none */
				got = evpn_vtep_rmac_choose(&in,
							    current < n ? &copies.mac[current]
									: NULL,
							    &rmac);
				if (current < n && good(copies.mac[current]))
					stays = stays && got == &copies.mac[current];
				else if (want)
					first = first && got == want;
				else
					none = none && !got && is_zero_mac(&rmac);
				if (got && !same_mac(&rmac, &macs[*got]))
					first = false;
			}
	check("the copy a MAC came from stays while it has a usable one", stays);
	check("else the first copy with a usable MAC is taken", first);
	check("no usable MAC, no copy and no MAC", none);
}

/* The groups of one segment in one IP-VRF. */

#define VTEPS	 2
#define FAMILIES 2

struct vtep {
	struct ipaddr ip;
	bool active;
	/* the MAC its hosts of a family have now, and the one kept for zebra */
	enum mac hosts[FAMILIES];
	struct ethaddr kept[FAMILIES];
};

struct zebra {
	struct ethaddr neighbor[VTEPS][FAMILIES];
	bool member[VTEPS][FAMILIES];
	bool group[FAMILIES];
};

struct world {
	struct vtep vtep[VTEPS];
	bool group_active[FAMILIES];
	bool away;
	struct zebra zebra;
	/* a group had a member without a neighbor, or was sent without one */
	bool hole;
	unsigned int told;
};

static void look(struct world *w)
{
	for (int v = 0; v < VTEPS; v++)
		for (int f = 0; f < FAMILIES; f++)
			if (w->zebra.member[v][f] && is_zero_mac(&w->zebra.neighbor[v][f]))
				w->hole = true;
}

static bool is_member(const struct world *w, int v, int f)
{
	const struct vtep *vtep = &w->vtep[v];
	struct ipaddr gateway;

	return evpn_nhg_gateway(&vtep->ip, f, &gateway) &&
	       evpn_nhg_is_member(vtep->active, !is_zero_mac(&vtep->kept[f]));
}

static void send_neighbor(struct world *w, int v, int f)
{
	if (w->away)
		return;
	w->zebra.neighbor[v][f] = w->vtep[v].kept[f];
	w->told++;
	look(w);
}

static void send_group(struct world *w, int f, bool there)
{
	bool any = false;

	if (w->away)
		return;
	w->zebra.group[f] = there;
	for (int v = 0; v < VTEPS; v++) {
		w->zebra.member[v][f] = there && is_member(w, v, f);
		any = any || w->zebra.member[v][f];
	}
	if (there && !any)
		w->hole = true;
	w->told++;
	look(w);
}

static void groups_again(struct world *w, int f)
{
	bool any = false;

	for (int v = 0; v < VTEPS; v++)
		any = any || is_member(w, v, f);
	switch (evpn_nhg_step(w->group_active[f], any, true)) {
	case EVPN_NHG_NOTHING:
		return;
	case EVPN_NHG_DELETE_THEN_ROUTES:
		w->group_active[f] = false;
		send_group(w, f, false);
		return;
	case EVPN_NHG_SEND_THEN_ROUTES:
	case EVPN_NHG_SEND:
		w->group_active[f] = true;
		send_group(w, f, true);
		return;
	}
}

static void choose_again(struct world *w, int v, int f)
{
	struct vtep *vtep = &w->vtep[v];
	const struct ethaddr *chosen = &macs[vtep->hosts[f]];

	switch (evpn_vtep_rmac_step(&vtep->kept[f], chosen)) {
	case EVPN_VTEP_RMAC_NOTHING:
		return;
	case EVPN_VTEP_RMAC_NEIGHBOR:
		vtep->kept[f] = *chosen;
		send_neighbor(w, v, f);
		return;
	case EVPN_VTEP_RMAC_NEIGHBOR_THEN_GROUPS:
		vtep->kept[f] = *chosen;
		send_neighbor(w, v, f);
		groups_again(w, f);
		return;
	case EVPN_VTEP_RMAC_GROUPS_THEN_NO_NEIGHBOR:
		vtep->kept[f] = *chosen;
		groups_again(w, f);
		send_neighbor(w, v, f);
		return;
	}
}

static void replay(struct world *w)
{
	memset(&w->zebra, 0, sizeof(w->zebra));
	for (int v = 0; v < VTEPS; v++)
		for (int f = 0; f < FAMILIES; f++)
			if (!is_zero_mac(&w->vtep[v].kept[f]))
				send_neighbor(w, v, f);
	for (int f = 0; f < FAMILIES; f++)
		if (w->group_active[f])
			send_group(w, f, true);
}

/* active of each VTEP, a MAC of each VTEP and family, zebra goes, a new one comes */
#define USED_MACS (MAC_B + 1)
#define EVENTS	  (2 * VTEPS + VTEPS * FAMILIES * USED_MACS + 2)

static void event(struct world *w, int e)
{
	if (e < 2 * VTEPS) {
		struct vtep *vtep = &w->vtep[e / 2];

		if (vtep->active == (e % 2))
			return;
		vtep->active = e % 2;
		for (int f = 0; f < FAMILIES; f++)
			groups_again(w, f);
		return;
	}
	e -= 2 * VTEPS;
	if (e < VTEPS * FAMILIES * USED_MACS) {
		int f = e / USED_MACS % FAMILIES, v = e / USED_MACS / FAMILIES;

		w->vtep[v].hosts[f] = e % USED_MACS;
		choose_again(w, v, f);
		return;
	}
	e -= VTEPS * FAMILIES * USED_MACS;
	if (!e) {
		w->away = true;
		return;
	}
	w->away = false;
	replay(w);
}

/* What zebra has when it is there is what the state asks for, computed from nothing. */
static bool sound(const struct world *w)
{
	for (int f = 0; f < FAMILIES; f++) {
		bool any = false;

		for (int v = 0; v < VTEPS; v++) {
			const struct vtep *vtep = &w->vtep[v];
			bool member = vtep->active && vtep->hosts[f] != NONE &&
				      !(IS_IPADDR_V6(&vtep->ip) && !f);

			any = any || member;
			if (w->away)
				continue;
			if (w->zebra.member[v][f] != member ||
			    !same_mac(&w->zebra.neighbor[v][f], &macs[vtep->hosts[f]]))
				return false;
		}
		if (w->group_active[f] != any || (!w->away && w->zebra.group[f] != any))
			return false;
	}
	return true;
}

static void test_events(void)
{
	bool first_sound = true, second_sound = true, never_a_hole = true, quiet = true;
	unsigned int states = 1 << VTEPS;

	for (int i = 0; i < VTEPS * FAMILIES; i++)
		states *= USED_MACS;
	for (unsigned int state = 0; state < states; state++) {
		struct world start = {};
		unsigned int rest = state;

		str2ipaddr("192.0.2.1", &start.vtep[0].ip);
		str2ipaddr("2001:db8::2", &start.vtep[1].ip);
		for (int v = 0; v < VTEPS; v++) {
			event(&start, 2 * v + rest % 2);
			rest /= 2;
			for (int f = 0; f < FAMILIES; f++) {
				event(&start, 2 * VTEPS + (v * FAMILIES + f) * USED_MACS +
						      rest % USED_MACS);
				rest /= USED_MACS;
			}
		}
		first_sound = first_sound && sound(&start);
		for (int e1 = 0; e1 < EVENTS; e1++) {
			struct world one = start;

			event(&one, e1);
			first_sound = first_sound && sound(&one);
			for (int e2 = 0; e2 < EVENTS; e2++) {
				struct world two = one;

				two.told = 0;
				event(&two, e2);
				second_sound = second_sound && sound(&two);
				never_a_hole = never_a_hole && !two.hole;
				if (e1 == e2 && e2 != EVENTS - 1 && two.told)
					quiet = false;
			}
		}
	}
	check("zebra has the state's groups and neighbors after every event", first_sound);
	check("zebra has the state's groups and neighbors after every two events", second_sound);
	check("no group ever has a member without a router MAC", never_a_hole);
	check("the same event again tells zebra nothing", quiet);
}

static void test_step(void)
{
	static const enum evpn_nhg_step expected[2][2][2] = {
		/* [active][any member][changed] */
		{ { EVPN_NHG_NOTHING, EVPN_NHG_NOTHING },
		  { EVPN_NHG_SEND_THEN_ROUTES, EVPN_NHG_SEND_THEN_ROUTES } },
		{ { EVPN_NHG_DELETE_THEN_ROUTES, EVPN_NHG_DELETE_THEN_ROUTES },
		  { EVPN_NHG_NOTHING, EVPN_NHG_SEND } },
	};
	struct ipaddr vtep = {}, gateway;
	bool as_table = true;

	for (int i = 0; i < 8; i++)
		if (evpn_nhg_step(i & 4, i & 2, i & 1) != expected[!!(i & 4)][!!(i & 2)][i & 1])
			as_table = false;
	check("the step of a group is the table's", as_table);

	check("a VTEP without an address has no gateway",
	      !evpn_nhg_gateway(&vtep, false, &gateway) &&
		      !evpn_nhg_gateway(&vtep, true, &gateway));
	str2ipaddr("192.0.2.1", &vtep);
	check("an IPv4 VTEP for IPv4 hosts",
	      evpn_nhg_gateway(&vtep, false, &gateway) && ipaddr_is_same(&gateway, &vtep));
	check("an IPv4 VTEP for IPv6 hosts is mapped",
	      evpn_nhg_gateway(&vtep, true, &gateway) && IS_IPADDR_V6(&gateway) &&
		      IN6_IS_ADDR_V4MAPPED(&gateway.ipaddr_v6));
}

int main(int argc, char **argv)
{
	test_choice();
	test_step();
	test_events();
	return failed;
}
