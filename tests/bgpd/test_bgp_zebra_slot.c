// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The slot of a destination in bgpd's queue to zebra, and zebra's answers
 * (bgpd/bgp_zebra_slot.h).
 *
 * The table of the slot is checked entry by entry. Then a host is run
 * through every sequence of STEPS events: two peers' routes that come and
 * go, the host heard and gone at a port of this node, the queue served, the
 * connection to zebra lost. bgpd's selection and zebra's rows are models of
 * evpn_route_select_install() and of zebra_evpn_rcv.c with the sequence rule
 * of zebra's rows. After each sequence the queue is served and both have to
 * hold the same.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_zebra_slot.h"

#define STEPS 7

enum event_kind {
	E_ONE_COMES,
	E_ONE_GOES,
	E_TWO_COMES,
	E_TWO_GOES,
	E_HOST_HEARD,
	E_HOST_GONE,
	E_SERVE,
	E_LOST,
	E_COUNT
};

static const char *const event_names[E_COUNT] = {
	[E_ONE_COMES] = "peer 1 comes", [E_ONE_GOES] = "peer 1 goes",
	[E_TWO_COMES] = "peer 2 comes", [E_TWO_GOES] = "peer 2 goes",
	[E_HOST_HEARD] = "host heard",	[E_HOST_GONE] = "host gone",
	[E_SERVE] = "queue served",	[E_LOST] = "connection lost",
};

/* A path or a row. The sequence number of peer N's route is N. */
enum who { NOBODY, PEER_1, PEER_2, OWN };

static const char *const who_names[] = { "nobody", "peer 1", "peer 2", "this node" };

/* What the two peers and this node have in common, and who wins a tie. */
struct variant {
	const char *name;
	/* the MAC the host has with peer 1, peer 2 and this node */
	char mac[4];
	bool own_wins_tie;
	/* a connection that takes nothing until it is lost */
	bool down;
};

static const struct variant variants[] = {
	{ "one MAC", { 0, 'a', 'a', 'a' }, false, false },
	{ "one MAC, this node wins a tie", { 0, 'a', 'a', 'a' }, true, false },
	{ "an address with two MACs", { 0, 'a', 'b', 'a' }, false, false },
	{ "an address with two MACs, this node wins a tie", { 0, 'a', 'b', 'a' }, true, false },
	{ "an address with three MACs", { 0, 'a', 'b', 'c' }, false, false },
	{ "nothing sent before the connection is lost", { 0, 'a', 'b', 'a' }, false, true },
};

static const struct variant *v;

static struct {
	/* bgpd: the paths, the best one, the slot */
	bool peer[3];
	bool own;
	uint32_t own_seq;
	enum who best;
	struct bgp_zebra_slot slot;
	enum who slot_path;
	enum who first_path;
	/* whose route zebra was told last, nobody's behind a withdraw */
	enum who told;
	/* zebra: the route it keeps for bgpd and the row it made */
	enum who kept;
	enum who row;
	uint32_t row_seq;
	bool down;
} now;

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed += !ok;
}

/* zebra */

static void row_install(enum who who)
{
	if (now.row == OWN && now.row_seq > (uint32_t)who)
		return;
	now.row = who;
	now.row_seq = who;
}

static void row_remove(enum who who)
{
	if (now.row != NOBODY && now.row != OWN && v->mac[now.row] == v->mac[who])
		now.row = NOBODY;
}

static void zebra_install(enum who who)
{
	now.kept = who;
	row_install(who);
}

static void zebra_withdraw(enum who who)
{
	bool other = now.kept != NOBODY && v->mac[now.kept] != v->mac[who];

	row_remove(who);
	if (other)
		row_install(now.kept);
	else
		now.kept = NOBODY;
}

/* bgpd */

static void queue(enum who who, bool install)
{
	if (bgp_zebra_slot_change(&now.slot, true, install, install && now.own))
		now.first_path = now.slot_path;
	now.slot_path = who;
}

static void tell(enum who who)
{
	now.told = who;
	if (!now.down)
		zebra_install(who);
}

static void serve(void)
{
	if (bgp_zebra_slot_tells_first(&now.slot, now.best == OWN))
		tell(now.first_path);
	if (now.slot.word == BGP_ZEBRA_WORD_INSTALL) {
		tell(now.slot_path);
	} else if (now.slot.word == BGP_ZEBRA_WORD_WITHDRAW) {
		/* it names the path zebra was told last */
		if (!now.down)
			zebra_withdraw(now.told != NOBODY ? now.told : now.slot_path);
		now.told = NOBODY;
	}
	memset(&now.slot, 0, sizeof(now.slot));
}

static bool own_wins(enum who who)
{
	return now.own_seq > (uint32_t)who || (now.own_seq == (uint32_t)who && v->own_wins_tie);
}

static void select_best(void)
{
	enum who old = now.best, new = NOBODY;

	if (now.peer[2])
		new = PEER_2;
	else if (now.peer[1])
		new = PEER_1;
	if (now.own && (new == NOBODY || own_wins(new)))
		new = OWN;
	now.best = new;

	if (new == PEER_1 || new == PEER_2) {
		/* the peer's route takes zebra's row, this node's route goes */
		if (new != old || now.own)
			queue(new, true);
		now.own = false;
	} else if (old == PEER_1 || old == PEER_2) {
		queue(old, false);
	}
}

static void step(enum event_kind event)
{
	switch (event) {
	case E_ONE_COMES:
	case E_ONE_GOES:
		now.peer[1] = event == E_ONE_COMES;
		break;
	case E_TWO_COMES:
	case E_TWO_GOES:
		now.peer[2] = event == E_TWO_COMES;
		break;
	case E_HOST_HEARD:
		/* the kernel has nothing new to say of a host it has */
		if (now.row == OWN)
			return;
		now.row_seq = now.row == NOBODY ? 0 : now.row_seq + 1;
		now.row = OWN;
		now.own = !now.down;
		now.own_seq = now.row_seq;
		break;
	case E_HOST_GONE:
		if (now.row != OWN)
			return;
		now.row = NOBODY;
		now.own = false;
		break;
	case E_SERVE:
		serve();
		return;
	case E_LOST:
		/* zebra starts with nothing, bgpd sends its best path again */
		now.own = false;
		now.row = NOBODY;
		now.kept = NOBODY;
		select_best();
		now.down = true;
		serve();
		now.down = false;
		if (now.best != NOBODY)
			queue(now.best, true);
		return;
	case E_COUNT:
		return;
	}
	select_best();
}

static bool agree(void)
{
	/* a row of this node and its route, or neither */
	if ((now.row == OWN) != now.own)
		return false;
	return now.row == now.best;
}

static bool sequence(uint32_t number, enum event_kind *events)
{
	memset(&now, 0, sizeof(now));
	now.down = v->down;
	for (int i = 0; i < STEPS; i++) {
		events[i] = number % E_COUNT;
		number /= E_COUNT;
		step(events[i]);
	}
	if (now.down)
		step(E_LOST);
	serve();
	return agree();
}

static void sequences(void)
{
	enum event_kind events[STEPS];
	uint32_t count = 1, wrong = 0;

	for (int i = 0; i < STEPS; i++)
		count *= E_COUNT;
	for (uint32_t number = 0; number < count; number++) {
		if (sequence(number, events))
			continue;
		if (wrong++)
			continue;
		printf("%s:", v->name);
		for (int i = 0; i < STEPS; i++)
			printf(" %s,", event_names[events[i]]);
		printf(" zebra has %s, bgpd %s\n", who_names[now.row], who_names[now.best]);
	}
	if (wrong)
		printf("%u of %u orders\n", wrong, count);
	result(v->name, wrong == 0);
}

/* the table of the slot */

static void table(void)
{
	bool ok = true;

	/* every slot and every change */
	for (int bits = 0; bits < 3 * 4 * 8; bits++) {
		struct bgp_zebra_slot slot = {
			.word = bits / 32,
			.takes_row = bits & 1,
			.first = bits & 2,
		};
		const struct bgp_zebra_slot old = slot;
		bool host = bits & 4, install = bits & 8, takes = bits & 16;
		bool kept;

		/* the slots there are: the first install is a host's, only an install takes a row */
		if ((old.takes_row && old.word != BGP_ZEBRA_WORD_INSTALL) ||
		    (old.first && !old.word) || (!host && (old.first || old.takes_row || takes)))
			continue;
		kept = bgp_zebra_slot_change(&slot, host, install, takes);

		ok &= slot.word == (install ? BGP_ZEBRA_WORD_INSTALL : BGP_ZEBRA_WORD_WITHDRAW);
		ok &= slot.takes_row == (install && takes);
		/* a route zebra has no rows for has its last change alone */
		if (!host)
			ok &= !kept && !slot.first;
		/* an install that takes the row is never dropped, no other one is told late */
		ok &= kept == old.takes_row;
		ok &= slot.first == (old.first || old.takes_row);
		ok &= !bgp_zebra_slot_tells_first(&slot, true);
		ok &= bgp_zebra_slot_tells_first(&slot, false) == slot.first;
	}
	result("the slot after a change", ok);
}

/* the tables of an answer */

/* Two tables that a route map names and the number of the VRF's own, 0 is that one too. */
#define T1  1001
#define T2  1002
#define VRF 10

static void same_table(void)
{
	static const struct {
		uint32_t one, other, vrf;
		bool same;
	} rows[] = {
		{ 0, 0, VRF, true },
		{ 0, VRF, VRF, true },
		{ VRF, VRF, VRF, true },
		{ 0, T1, VRF, false },
		{ T1, VRF, VRF, false },
		{ T1, T1, VRF, true },
		{ T1, T2, VRF, false },
		/* bgpd does not know the number */
		{ 0, 0, 0, true },
		{ 0, T1, 0, true },
		{ T1, T1, 0, true },
		{ T1, T2, 0, false },
	};
	bool ok = true;

	for (unsigned int i = 0; i < array_size(rows); i++) {
		ok &= bgp_zebra_same_table(rows[i].one, rows[i].other, rows[i].vrf) == rows[i].same;
		ok &= bgp_zebra_same_table(rows[i].other, rows[i].one, rows[i].vrf) == rows[i].same;
	}
	result("two numbers of a table", ok);
}

static void answers(void)
{
	static const uint32_t tables[] = { 0, VRF, T1, T2 };
	bool ok = true;

	for (int word = BGP_ZEBRA_WORD_NONE; word <= BGP_ZEBRA_WORD_WITHDRAW; word++)
		for (unsigned int i = 0; i < 4 * 3 * 2; i++) {
			/* zebra's answer has the number of the table always */
			uint32_t asked = tables[i % 4], answer = tables[1 + i / 4 % 3];
			bool installed = i / 12, counts;

			counts = bgp_zebra_answer_counts(word, asked, VRF, answer, installed);
			if ((asked ? asked : VRF) != answer)
				ok &= !counts;
			else if (installed)
				ok &= counts == (word == BGP_ZEBRA_WORD_INSTALL);
			else
				ok &= counts;
		}
	result("zebra's answer for a table", ok);
}

int main(int argc, char **argv)
{
	table();
	same_table();
	answers();
	for (v = variants; v < variants + array_size(variants); v++)
		sequences();
	return failed ? 1 : 0;
}
