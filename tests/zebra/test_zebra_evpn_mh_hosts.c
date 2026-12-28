// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The hosts of one VLAN at the port of an Ethernet segment
 * (zebra/zebra_evpn_mh_hosts.c).
 *
 * The step has no memory beside its state, so it is asked for every state with every
 * set of facts and every event, and for every two of them in a row. The rows of the
 * bridge and the numbers of a host are asked the same way.
 *
 * Faults: each hides one fact from the function, or changes one answer. It has to break
 * a check, or the checks see less than they say.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_hosts.h"

#define STATES 5
#define EVENTS 3
#define FACTS  128

enum fault {
	FAULT_NONE,
	FAULT_NEVER_LOOKED,
	FAULT_NUMBER_HIDDEN,
	FAULT_OPEN_HIDDEN,
	FAULT_FORM_HIDDEN,
	FAULT_HOST_HIDDEN,
	FAULT_ROW_HIDDEN,
	FAULT_READ_HIDDEN,
	FAULT_ANY_EVENT_IS_A_LOOK,
	FAULT_REPORT_LOST,
	FAULT_LOOK_NOT_ASKED,
	FAULT_TURN_LOST,
	FAULT_LEFT_WITHOUT_A_LOOK,
	FAULT_LEFT_WITH_ITS_ROWS,
	FAULT_EACH_END_IS_CLOSED,
	FAULT_TAKEN_BY_THE_STATE,
	FAULT_REFUSED_ROW_STAYS,
	FAULT_SAME_SEGMENT_IS_A_MOVE,
	FAULT_NUMBER_WRAPS,
	FAULT_ANY_SEGMENT_STAYS,
};

static enum fault fault;
static unsigned long bad;

#define ASK(cond)                                                                                 \
	do {                                                                                      \
		if (!(cond) && !bad++ && fault == FAULT_NONE)                                     \
			printf("line %d: %s\n", __LINE__, #cond);                                 \
	} while (0)

static struct zevpn_hosts_now facts(unsigned int bits)
{
	return (struct zevpn_hosts_now){
		.closed = bits & 1,
		.open = bits & 2,
		.new_number = bits & 4,
		.shut_seen = bits & 8,
		.read = bits & 16,
		.empty = bits & 32,
		.rows = bits & 64,
	};
}

/* ---- the function, with the fault around it ---- */

static struct zevpn_hosts_now hidden(const struct zevpn_hosts_now *now)
{
	struct zevpn_hosts_now f = *now;

	f.shut_seen |= fault == FAULT_NEVER_LOOKED;
	f.new_number &= fault != FAULT_NUMBER_HIDDEN;
	f.open &= fault != FAULT_OPEN_HIDDEN;
	f.closed |= fault == FAULT_FORM_HIDDEN;
	f.empty |= fault == FAULT_HOST_HIDDEN;
	f.rows &= fault != FAULT_ROW_HIDDEN;
	f.read |= fault == FAULT_READ_HIDDEN;
	return f;
}

static struct zevpn_hosts_do step(enum zevpn_hosts_state state, const struct zevpn_hosts_now *now,
				  enum zevpn_hosts_event event)
{
	const struct zevpn_hosts_now f = hidden(now);
	struct zevpn_hosts_do todo;

	if (fault == FAULT_ANY_EVENT_IS_A_LOOK && state == ZEVPN_HOSTS_SHUT)
		event = ZEVPN_HOSTS_LOOK;
	todo = zevpn_hosts_step(state, &f, event);
	todo.report &= fault != FAULT_REPORT_LOST;
	todo.look &= fault != FAULT_LOOK_NOT_ASKED;
	todo.turn &= fault != FAULT_TURN_LOST;
	return todo;
}

/* What the VLAN that left is asked, with a fault or without */
static bool left_is_over(const struct zevpn_left_now *now)
{
	struct zevpn_left_now f = *now;

	if (fault == FAULT_LEFT_WITHOUT_A_LOOK)
		f.shut_seen = true;
	if (fault == FAULT_LEFT_WITH_ITS_ROWS)
		f.rows = false;
	return zevpn_left_is_over(&f);
}

static bool left_is_closed(const struct zevpn_left_now *now)
{
	return fault == FAULT_EACH_END_IS_CLOSED ? left_is_over(now) : zevpn_left_is_closed(now);
}

static struct zevpn_hosts_gate gate_of(enum zevpn_hosts_state state,
				       const struct zevpn_hosts_now *now, bool closed,
				       enum zevpn_hosts_place place)
{
	struct zevpn_hosts_gate gate = zevpn_hosts_gate(state, now, closed, place);

	if (fault == FAULT_TAKEN_BY_THE_STATE && now && state == ZEVPN_HOSTS_OPEN)
		gate = (struct zevpn_hosts_gate){ .take = true };
	if (fault == FAULT_REFUSED_ROW_STAYS)
		gate.unlearn = false;
	return gate;
}

static uint32_t seq_of(uint32_t own, const struct zevpn_hosts_route *routes, unsigned int count)
{
	struct zevpn_hosts_route r[2] = {};
	uint32_t seq;

	memcpy(r, routes, count * sizeof(*r));
	for (unsigned int i = 0; i < count; i++) {
		r[i].same_segment &= fault != FAULT_SAME_SEGMENT_IS_A_MOVE;
		if (fault == FAULT_NUMBER_WRAPS && r[i].seq == UINT32_MAX && !r[i].same_segment)
			r[i].seq = 0;
	}
	seq = zevpn_hosts_seq(own, r, count);
	return seq;
}

static bool stays(bool closed, bool same_segment, bool route_static)
{
	return zevpn_hosts_stays(closed, same_segment || fault == FAULT_ANY_SEGMENT_STAYS,
				 route_static);
}

/* ---- the checks ---- */

static void one_step(enum zevpn_hosts_state state, const struct zevpn_hosts_now *f,
		     enum zevpn_hosts_event event, const struct zevpn_hosts_do *todo)
{
	const bool closed = f->closed && !f->open;
	const bool shown = closed && !f->new_number && f->shut_seen;
	const enum zevpn_hosts_state now = todo->state;

	/* what is reported is true, and it is said once on the way into the state */
	ASK(!todo->report || (now == ZEVPN_HOSTS_DONE && shown && f->empty && !f->rows && f->read));
	ASK(todo->report == (now == ZEVPN_HOSTS_DONE && state != ZEVPN_HOSTS_DONE));
	/* the word and the form alone open it, and they do so at once */
	ASK((now == ZEVPN_HOSTS_OPEN) == !closed);
	ASK(closed || (!todo->look && !todo->turn));
	/* another number begins with a look, whatever the state was */
	ASK(!closed || !f->new_number || (now == ZEVPN_HOSTS_SHUT && todo->look));
	/* each way into SHUT asks for a look, and nothing else does */
	ASK(todo->look ==
	    (now == ZEVPN_HOSTS_SHUT && (state != ZEVPN_HOSTS_SHUT || f->new_number)));
	/* no host ends at a port that nobody has seen closed */
	ASK((now != ZEVPN_HOSTS_SEEN && now != ZEVPN_HOSTS_WALK) || (todo->turn && shown));
	ASK(!todo->turn || now == ZEVPN_HOSTS_SEEN || now == ZEVPN_HOSTS_WALK);
	/* each state has one way in */
	ASK(now != ZEVPN_HOSTS_SEEN || state == ZEVPN_HOSTS_SEEN ||
	    (state == ZEVPN_HOSTS_SHUT && event == ZEVPN_HOSTS_LOOK));
	ASK(now != ZEVPN_HOSTS_WALK || state == ZEVPN_HOSTS_WALK ||
	    (state == ZEVPN_HOSTS_SEEN && event == ZEVPN_HOSTS_TURN));
	/* the look that shows it closed is not wasted, nor the turn that finds nothing left */
	ASK(state != ZEVPN_HOSTS_SHUT || !shown || event != ZEVPN_HOSTS_LOOK ||
	    now == ZEVPN_HOSTS_SEEN);
	ASK(state != ZEVPN_HOSTS_WALK || !shown || !f->empty || f->rows || !f->read ||
	    event != ZEVPN_HOSTS_TURN || now == ZEVPN_HOSTS_DONE);
	/* somebody opens the port behind the report: the loop closes it, it is not said anew */
	ASK(state != ZEVPN_HOSTS_DONE || !closed || f->new_number || now == ZEVPN_HOSTS_DONE);
}

static void every_step(void)
{
	for (unsigned int s = 0; s < STATES; s++)
		for (unsigned int bits = 0; bits < FACTS; bits++)
			for (unsigned int e = 0; e < EVENTS; e++) {
				const struct zevpn_hosts_now f = facts(bits);
				const struct zevpn_hosts_do todo = step(s, &f, e);

				one_step(s, &f, e, &todo);
			}
}

static void every_two_steps(void)
{
	for (unsigned int s = 0; s < STATES; s++)
		for (unsigned int bits = 0; bits < FACTS; bits++)
			for (unsigned int e = 0; e < EVENTS; e++) {
				const struct zevpn_hosts_now f = facts(bits);
				const struct zevpn_hosts_do first = step(s, &f, e);
				struct zevpn_hosts_now again = f;
				struct zevpn_hosts_do next;

				/* the number is noted, and the same facts move nothing more */
				again.new_number = false;
				next = step(first.state, &again, ZEVPN_HOSTS_FACTS);
				ASK(next.report == false && !next.look);
				ASK(next.state == first.state);
				for (unsigned int b = 0; b < FACTS; b++)
					for (unsigned int d = 0; d < EVENTS; d++) {
						const struct zevpn_hosts_now g = facts(b);

						next = step(first.state, &g, d);
						one_step(first.state, &g, d, &next);
						/* a way into SHUT is between two reports */
						ASK(!first.report || !next.report);
					}
			}
}

static void every_row(void)
{
	for (unsigned int s = 0; s < STATES; s++)
		for (unsigned int bits = 0; bits < 2 * FACTS; bits++)
			for (unsigned int p = 0; p < 3; p++) {
				const struct zevpn_hosts_now f = facts(bits);
				const bool vlan = bits & FACTS;
				const struct zevpn_hosts_gate gate = gate_of(s, vlan ? &f : NULL,
									     f.closed, p);

				ASK(gate.take ==
				    (!f.closed || (vlan && s == ZEVPN_HOSTS_OPEN && f.open)));
				ASK(!gate.take || (!gate.ends && !gate.unlearn));
				/* what is not taken has a turn that takes its row, or loses it now */
				ASK(gate.take || gate.unlearn ||
				    (p == ZEVPN_HOSTS_THIS_PORT && vlan && s != ZEVPN_HOSTS_DONE));
				ASK(!gate.ends || (p != ZEVPN_HOSTS_NOT_HERE && gate.unlearn));
				/* the kernel has one row for a MAC in a VLAN, and it moved */
				ASK(gate.take || p != ZEVPN_HOSTS_OTHER_PORT || gate.ends);
			}
}

static void every_number(void)
{
	static const uint32_t v[] = { 0, 1, 2, 3, 4, 7, UINT32_MAX - 1, UINT32_MAX };
	const unsigned int n = array_size(v);

	for (unsigned int i = 0; i < n * n * n * 4; i++) {
		const uint32_t own = v[i % n], a = v[i / n % n], b = v[i / n / n % n];
		const bool a_same = i / n / n / n & 1, b_same = i / n / n / n & 2;
		const struct zevpn_hosts_route r[] = { { a, a_same }, { b, b_same } };
		const struct zevpn_hosts_route turned[] = { r[1], r[0] };
		const uint32_t seq = seq_of(own, r, 2);

		ASK(seq >= own && seq >= a && seq >= b);
		/* no move: the highest that was heard or said */
		ASK(!a_same || !b_same || seq == MAX(own, MAX(a, b)));
		ASK(a_same || a == UINT32_MAX || seq > a);
		ASK(b_same || b == UINT32_MAX || seq > b);
		ASK(seq == seq_of(own, turned, 2));
		ASK(seq_of(own, r, 0) == own);
	}
}

static void every_route(void)
{
	for (unsigned int i = 0; i < 8; i++)
		ASK(stays(i & 1, i & 2, i & 4) == ((i & 1) && (i & 2) && !(i & 4)));
}

/* One that is somebody else's now cannot be opened by the row of before */
static void every_end(void)
{
	for (unsigned int i = 0; i < 8; i++) {
		const struct zevpn_left_now now = {
			.elsewhere = i & 1,
			.shut_seen = i & 2,
			.rows = i & 4,
		};

		ASK(left_is_over(&now) == ((i & 1) || (i & 6) == 2));
		/* somebody else's port can be open, and says nothing of this VLAN */
		ASK(left_is_closed(&now) == (i == 2));
	}
}

static void all_of_it(void)
{
	every_step();
	every_two_steps();
	every_row();
	every_number();
	every_route();
	every_end();
}

int main(void)
{
	static const struct {
		const char *name;
		void (*run)(void);
	} checks[] = {
		{ "hosts: every state, all facts, every event", every_step },
		{ "hosts: every two steps", every_two_steps },
		{ "hosts: every row the bridge learns", every_row },
		{ "hosts: the number behind the routes that are kept", every_number },
		{ "hosts: a route of the same segment", every_route },
		{ "hosts: a VLAN that left the port", every_end },
	};
	static const struct {
		const char *name;
		enum fault fault;
	} faults[] = {
		{ "a report without a look", FAULT_NEVER_LOOKED },
		{ "a new number of the word is not seen", FAULT_NUMBER_HIDDEN },
		{ "the word that opens is not seen", FAULT_OPEN_HIDDEN },
		{ "every port counts as closed", FAULT_FORM_HIDDEN },
		{ "a host is left", FAULT_HOST_HIDDEN },
		{ "a row is left", FAULT_ROW_HIDDEN },
		{ "the rows were not read", FAULT_READ_HIDDEN },
		{ "an old look counts", FAULT_ANY_EVENT_IS_A_LOOK },
		{ "the report is lost", FAULT_REPORT_LOST },
		{ "no look is asked for", FAULT_LOOK_NOT_ASKED },
		{ "no turn is asked for", FAULT_TURN_LOST },
		{ "the end of a VLAN is told before a look", FAULT_LEFT_WITHOUT_A_LOOK },
		{ "the end of a VLAN is told before its rows went", FAULT_LEFT_WITH_ITS_ROWS },
		{ "each end of a VLAN says that it is closed", FAULT_EACH_END_IS_CLOSED },
		{ "a host is taken behind the word", FAULT_TAKEN_BY_THE_STATE },
		{ "a refused row stays", FAULT_REFUSED_ROW_STAYS },
		{ "the same segment is a move", FAULT_SAME_SEGMENT_IS_A_MOVE },
		{ "the last number wraps", FAULT_NUMBER_WRAPS },
		{ "a route of any segment gives way", FAULT_ANY_SEGMENT_STAYS },
	};
	int failed = 0;

	for (size_t i = 0; i < array_size(checks); i++) {
		bad = 0;
		checks[i].run();
		printf("%s: %s\n", checks[i].name, bad ? "failed" : "OK");
		failed |= !!bad;
	}
	for (size_t i = 0; i < array_size(faults); i++) {
		bad = 0;
		fault = faults[i].fault;
		all_of_it();
		printf("fault: %s: %s\n", faults[i].name, bad ? "OK" : "failed");
		failed |= !bad;
	}
	return failed;
}
