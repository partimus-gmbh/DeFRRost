// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * On which interfaces zebra sends router advertisements for bgpd.
 *
 * The need of one neighbor: every combination of what is known of it against
 * a table of its own. The step of one interface: every input against a table.
 *
 * The world: two neighbors, one that needs the first interface or nothing and
 * one that needs nothing, the first or the second, and zebra with its mark of
 * bgpd on each interface. The connection to zebra is lost with the marks kept
 * or gone, an interface is reported before or after a pass, again, goes and
 * comes back, a message is not sent, bgpd starts again. Every state is reached
 * breadth first and takes every event, so every sequence is covered. The rules
 * below hold after each.
 *
 * Then the same with one fault at a time: each has to break the rule named
 * with it.
 */

#include <zebra.h>

#include "printfrr.h"

/*
 * The rules as planned. bgpd has no function for either of them yet: with one
 * there it takes the place of the one here, and the tables and the world judge
 * it.
 */

/* what is known of a neighbor */
struct bgp_ra_facts {
	/* the instance has the setting on, and its VRF is there */
	bool wanted, vrf;
	/* a group's template, the temporary one of an incoming connection */
	bool group, temporary;
	bool deleted;
	/* unnumbered: the VRF has an interface of its name */
	bool unnumbered, interface;
	/* its address is IPv6, and it has extended next hop */
	bool ipv6, extended;
};

enum bgp_ra_need {
	BGP_RA_NEED_NONE = 0,
	/* the interface it is named after */
	BGP_RA_NEED_INTERFACE,
	/* those of the next hops of the entry it holds */
	BGP_RA_NEED_NEXT_HOPS,
};

/* what this connection to zebra was told about an interface */
enum bgp_ra_told {
	/* zebra has not reported it on this connection */
	BGP_RA_ABSENT = 0,
	BGP_RA_NOTHING,
	BGP_RA_ON,
	BGP_RA_OFF,
};

enum bgp_ra_send { BGP_RA_SEND_NONE = 0, BGP_RA_START, BGP_RA_STOP };

static enum bgp_ra_need bgp_ra_need(const struct bgp_ra_facts *facts)
{
	if (!facts->wanted || !facts->vrf || facts->group || facts->temporary || facts->deleted)
		return BGP_RA_NEED_NONE;
	if (facts->unnumbered)
		return facts->interface ? BGP_RA_NEED_INTERFACE : BGP_RA_NEED_NONE;
	return facts->ipv6 && facts->extended ? BGP_RA_NEED_NEXT_HOPS : BGP_RA_NEED_NONE;
}

/* what to send about an interface */
static enum bgp_ra_send bgp_ra_step(enum bgp_ra_told told, bool needed, bool settled)
{
	switch (told) {
	case BGP_RA_ABSENT:
		return BGP_RA_SEND_NONE;
	case BGP_RA_NOTHING:
		if (needed)
			return BGP_RA_START;
		return settled ? BGP_RA_STOP : BGP_RA_SEND_NONE;
	case BGP_RA_ON:
		return needed ? BGP_RA_SEND_NONE : BGP_RA_STOP;
	case BGP_RA_OFF:
		return needed ? BGP_RA_START : BGP_RA_SEND_NONE;
	}
	assert(!"Reached end of function we should never hit");
}

/* what is told after it was sent, or after it could not be sent */
static enum bgp_ra_told bgp_ra_told_after(enum bgp_ra_told told, enum bgp_ra_send send, bool sent)
{
	if (send == BGP_RA_SEND_NONE)
		return told;
	if (!sent)
		return BGP_RA_NOTHING;
	return send == BGP_RA_START ? BGP_RA_ON : BGP_RA_OFF;
}

/* The tables */

/* the facts as bits, in the order of the struct */
enum {
	WANTED = 1 << 0,
	VRF = 1 << 1,
	GROUP = 1 << 2,
	TEMPORARY = 1 << 3,
	DELETED = 1 << 4,
	UNNUMBERED = 1 << 5,
	INTERFACE = 1 << 6,
	IPV6 = 1 << 7,
	EXTENDED = 1 << 8,
	ALL_FACTS = 1 << 9,
};

/* the first line whose bits "of" have the values "are" counts */
static const struct {
	unsigned int of, are;
	enum bgp_ra_need need;
} need_table[] = {
	{ WANTED, 0, BGP_RA_NEED_NONE },
	{ VRF, 0, BGP_RA_NEED_NONE },
	{ GROUP, GROUP, BGP_RA_NEED_NONE },
	{ TEMPORARY, TEMPORARY, BGP_RA_NEED_NONE },
	{ DELETED, DELETED, BGP_RA_NEED_NONE },
	/* with extended next hop and without */
	{ UNNUMBERED | INTERFACE, UNNUMBERED | INTERFACE, BGP_RA_NEED_INTERFACE },
	{ UNNUMBERED, UNNUMBERED, BGP_RA_NEED_NONE },
	{ IPV6 | EXTENDED, IPV6 | EXTENDED, BGP_RA_NEED_NEXT_HOPS },
	{ 0, 0, BGP_RA_NEED_NONE },
};

static bool need_is_the_table(void)
{
	for (unsigned int bits = 0; bits < ALL_FACTS; bits++) {
		const struct bgp_ra_facts facts = {
			.wanted = bits & WANTED,
			.vrf = bits & VRF,
			.group = bits & GROUP,
			.temporary = bits & TEMPORARY,
			.deleted = bits & DELETED,
			.unnumbered = bits & UNNUMBERED,
			.interface = bits & INTERFACE,
			.ipv6 = bits & IPV6,
			.extended = bits & EXTENDED,
		};
		unsigned int line = 0;

		while ((bits & need_table[line].of) != need_table[line].are)
			line++;
		if (bgp_ra_need(&facts) != need_table[line].need)
			return false;
	}
	return true;
}

/* by told, needed and settled: what is sent and what is told then */
static const struct {
	enum bgp_ra_send send;
	enum bgp_ra_told told;
} step_table[4][2][2] = {
	[BGP_RA_ABSENT] = { { { BGP_RA_SEND_NONE, BGP_RA_ABSENT },
			      { BGP_RA_SEND_NONE, BGP_RA_ABSENT } },
			    { { BGP_RA_SEND_NONE, BGP_RA_ABSENT },
			      { BGP_RA_SEND_NONE, BGP_RA_ABSENT } } },
	[BGP_RA_NOTHING] = { { { BGP_RA_SEND_NONE, BGP_RA_NOTHING }, { BGP_RA_STOP, BGP_RA_OFF } },
			     { { BGP_RA_START, BGP_RA_ON }, { BGP_RA_START, BGP_RA_ON } } },
	[BGP_RA_ON] = { { { BGP_RA_STOP, BGP_RA_OFF }, { BGP_RA_STOP, BGP_RA_OFF } },
			{ { BGP_RA_SEND_NONE, BGP_RA_ON }, { BGP_RA_SEND_NONE, BGP_RA_ON } } },
	[BGP_RA_OFF] = { { { BGP_RA_SEND_NONE, BGP_RA_OFF }, { BGP_RA_SEND_NONE, BGP_RA_OFF } },
			 { { BGP_RA_START, BGP_RA_ON }, { BGP_RA_START, BGP_RA_ON } } },
};

static bool step_is_the_table(void)
{
	for (unsigned int in = 0; in < 4 * 2 * 2; in++) {
		enum bgp_ra_told told = in >> 2;
		bool needed = in & 2, settled = in & 1;
		enum bgp_ra_send send = bgp_ra_step(told, needed, settled);

		if (send != step_table[told][needed][settled].send ||
		    bgp_ra_told_after(told, send, true) != step_table[told][needed][settled].told ||
		    bgp_ra_told_after(told, send, false) !=
			    (send == BGP_RA_SEND_NONE ? told : BGP_RA_NOTHING))
			return false;
	}
	return true;
}

/* The world */

#define NIF 2

struct world {
	/* the interface each neighbor needs, a bit each */
	uint8_t unnumbered, numbered;
	/* the connection is up, a message on it was lost */
	bool connected, broken;
	bool settled;
	struct {
		/* the interface is there, and zebra has reported it on this connection */
		bool there, reported;
		/* zebra's mark */
		bool mark;
		/* this connection was told to start */
		bool started;
		enum bgp_ra_told told;
	} intf[NIF];
};

enum rule {
	/* once settled the mark is the need, before that the need has the mark */
	MARK_IS_NEED = 0,
	SECOND_PASS_SILENT,
	NO_STOP_WHERE_NEEDED,
	ONLY_REPORTED,
	EARLY_STOP_ONLY_OF_STARTED,
	RULES,
};

static const char *const rule_names[RULES] = {
	[MARK_IS_NEED] = "after a pass zebra's mark is the need",
	[SECOND_PASS_SILENT] = "a second pass sends nothing",
	[NO_STOP_WHERE_NEEDED] = "no stop where a neighbor needs them",
	[ONLY_REPORTED] = "nothing is sent about an interface zebra has not reported",
	[EARLY_STOP_ONLY_OF_STARTED] = "before bgpd has settled a stop ends only its own start",
};

enum fault {
	FAULT_NONE = 0,
	STOP_FOR_ONE_NEIGHBOR,
	TOLD_KEPT_OVER_LOSS,
	TOLD_KEPT_OVER_REPORT,
	NOTHING_AT_LOSS,
	EARLY_STOP,
	STOP_NOT_NOTED,
	FAULTS,
};

static const struct {
	const char *name;
	enum rule breaks;
} faults[FAULTS] = {
	[STOP_FOR_ONE_NEIGHBOR] = { "a neighbor that goes sends the stop itself",
				    NO_STOP_WHERE_NEEDED },
	[TOLD_KEPT_OVER_LOSS] = { "what was told is kept when the connection is lost",
				  ONLY_REPORTED },
	[TOLD_KEPT_OVER_REPORT] = { "a report does not change what was told", MARK_IS_NEED },
	[NOTHING_AT_LOSS] = { "an interface is not absent when the connection is lost",
			      ONLY_REPORTED },
	[EARLY_STOP] = { "a stop for nothing before bgpd has settled", EARLY_STOP_ONLY_OF_STARTED },
	[STOP_NOT_NOTED] = { "a stop is not noted", SECOND_PASS_SILENT },
};

static enum fault fault;
static unsigned long broken[RULES];

static void rule(enum rule r, bool holds)
{
	if (!holds)
		broken[r]++;
}

static bool needed(const struct world *w, unsigned int i)
{
	return (w->unnumbered | w->numbered) & (1 << i);
}

/* A message about an interface leaves for zebra, or is lost with the connection. */
static bool sent(struct world *w, unsigned int i, enum bgp_ra_send send, bool lost)
{
	rule(ONLY_REPORTED, w->intf[i].reported);
	if (send == BGP_RA_STOP) {
		rule(NO_STOP_WHERE_NEEDED, !needed(w, i));
		rule(EARLY_STOP_ONLY_OF_STARTED, w->settled || w->intf[i].started);
	}
	if (!w->connected || w->broken || lost) {
		w->broken = w->connected;
		return false;
	}
	if (w->intf[i].there)
		w->intf[i].mark = send == BGP_RA_START;
	if (send == BGP_RA_START)
		w->intf[i].started = true;
	return true;
}

/* The pass, from its message number "lost" on none leaves. Returns the number of messages. */
static unsigned int pass(struct world *w, unsigned int lost)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < NIF; i++) {
		enum bgp_ra_told told = w->intf[i].told;
		bool settled = w->settled || fault == EARLY_STOP;
		enum bgp_ra_send send = bgp_ra_step(told, needed(w, i), settled);
		bool ok = true;

		if (send != BGP_RA_SEND_NONE)
			ok = sent(w, i, send, n++ >= lost);
		told = bgp_ra_told_after(told, send, ok);
		if (fault == STOP_NOT_NOTED && send == BGP_RA_STOP)
			told = BGP_RA_NOTHING;
		w->intf[i].told = told;
	}
	return n;
}

static void report(struct world *w, unsigned int i)
{
	w->intf[i].reported = true;
	if (fault != TOLD_KEPT_OVER_REPORT)
		w->intf[i].told = BGP_RA_NOTHING;
}

static void lose(struct world *w, bool marks_stay)
{
	w->connected = w->broken = false;
	for (unsigned int i = 0; i < NIF; i++) {
		w->intf[i].reported = w->intf[i].started = false;
		if (!marks_stay)
			w->intf[i].mark = false;
		if (fault == TOLD_KEPT_OVER_LOSS)
			continue;
		w->intf[i].told = fault == NOTHING_AT_LOSS ? BGP_RA_NOTHING : BGP_RA_ABSENT;
	}
}

/* A neighbor needs other interfaces than before. */
static void need_moves(struct world *w, uint8_t *need, uint8_t now)
{
	uint8_t before = *need;

	*need = now;
	if (fault != STOP_FOR_ONE_NEIGHBOR || !w->connected)
		return;
	for (unsigned int i = 0; i < NIF; i++)
		if ((before & ~now & (1 << i)) && w->intf[i].reported) {
			sent(w, i, BGP_RA_STOP, false);
			w->intf[i].told = BGP_RA_OFF;
		}
}

/* Event number e. False: it cannot happen in this state. */
#define EVENTS 21
static bool event(struct world *w, unsigned int e)
{
	const unsigned int i = e % NIF;

	switch (e) {
	case 0:
		need_moves(w, &w->unnumbered, !w->unnumbered);
		return true;
	case 1:
	case 2:
	case 3:
		if (w->numbered == e - 1)
			return false;
		need_moves(w, &w->numbered, e - 1);
		return true;
	case 4: /* the connection is lost, zebra keeps its marks or not */
	case 5:
		if (!w->connected)
			return false;
		lose(w, e == 4);
		return true;
	case 6:
		if (w->connected)
			return false;
		w->connected = true;
		return true;
	case 7: /* bgpd starts again: a numbered neighbor's answer is not there yet */
	case 8:
		lose(w, e == 7);
		for (unsigned int n = 0; n < NIF; n++)
			w->intf[n].told = BGP_RA_ABSENT;
		w->settled = false;
		w->numbered = 0;
		return true;
	case 9:
		if (w->settled)
			return false;
		w->settled = true;
		return true;
	case 10: /* zebra reports an interface, the first time or again */
	case 11:
		if (!w->connected || w->broken || !w->intf[i].there)
			return false;
		report(w, i);
		return true;
	case 12: /* an interface goes, and its mark with it */
	case 13:
		if (!w->intf[i].there)
			return false;
		w->intf[i].there = w->intf[i].mark = false;
		return true;
	case 14: /* bgpd hears of it */
	case 15:
		if (!w->connected || w->broken || w->intf[i].there || !w->intf[i].reported)
			return false;
		w->intf[i].reported = w->intf[i].started = false;
		w->intf[i].told = BGP_RA_ABSENT;
		return true;
	case 16: /* it is there again, bgpd has heard that it went */
	case 17:
		if (w->intf[i].there || w->intf[i].reported)
			return false;
		w->intf[i].there = true;
		return true;
	case 18: /* a pass whose first message is lost, or the second, or none */
	case 19:
	case 20:
		pass(w, e - 18);
		return true;
	}
	return false;
}

static void judge(const struct world *w)
{
	struct world again = *w;

	if (!w->connected || w->broken)
		return;
	for (unsigned int i = 0; i < NIF; i++) {
		if (!w->intf[i].there || !w->intf[i].reported)
			continue;
		rule(MARK_IS_NEED, w->settled ? w->intf[i].mark == needed(w, i)
					      : w->intf[i].mark || !needed(w, i));
	}
	rule(SECOND_PASS_SILENT, pass(&again, NIF) == 0);
}

static uint32_t code(const struct world *w)
{
	uint32_t code = w->unnumbered | w->numbered << 1 | w->connected << 3 | w->broken << 4 |
			w->settled << 5;

	for (unsigned int i = 0; i < NIF; i++)
		code |= (uint32_t)(w->intf[i].there | w->intf[i].reported << 1 |
				   w->intf[i].mark << 2 | w->intf[i].started << 3 |
				   w->intf[i].told << 4)
			<< (6 + 6 * i);
	return code;
}

#define CODES (1 << (6 + 6 * NIF))
static bool seen[CODES];
static struct world queue[CODES];

static void walk(unsigned long *states, unsigned long *events)
{
	unsigned int head = 0, tail = 0;

	memset(seen, 0, sizeof(seen));
	memset(broken, 0, sizeof(broken));
	*events = 0;
	queue[tail] = (struct world){};
	queue[tail].intf[0].there = queue[tail].intf[1].there = true;
	seen[code(&queue[tail++])] = true;
	while (head < tail) {
		const struct world from = queue[head++];

		for (unsigned int e = 0; e < EVENTS; e++) {
			struct world to = from;

			if (!event(&to, e))
				continue;
			(*events)++;
			if (e == EVENTS - 1)
				judge(&to);
			if (seen[code(&to)])
				continue;
			seen[code(&to)] = true;
			queue[tail++] = to;
		}
	}
	*states = tail;
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

int main(int argc, char **argv)
{
	unsigned long states, events;
	char name[128];

	check("the need is the table's for every neighbor", need_is_the_table());
	check("the step is the table's for every input", step_is_the_table());

	walk(&states, &events);
	printf("%lu states, %lu events\n", states, events);
	for (unsigned int r = 0; r < RULES; r++)
		check(rule_names[r], !broken[r]);

	for (fault = FAULT_NONE + 1; fault < FAULTS; fault++) {
		walk(&states, &events);
		snprintfrr(name, sizeof(name), "fault found: %s", faults[fault].name);
		check(name, broken[faults[fault].breaks]);
		for (unsigned int r = 0; r < RULES; r++)
			if (broken[r])
				printf("  breaks: %s\n", rule_names[r]);
	}
	return failed;
}
