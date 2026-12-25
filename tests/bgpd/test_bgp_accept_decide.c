// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * bgp_accept_decide(): what a connection that a neighbor opened does to the
 * connections there are. The named cases come first, then every combination
 * of the inputs against the rules written out here, then every two accepts one
 * after the other, with and without the end of Clearing in between.
 *
 * bgp_dial_waits(): whether this router opens a connection beside an accepted
 * one, for each state of that one.
 *
 * sockopt_tcp_peer_closed() on TCP connections over the loopback interface,
 * accepted after the other end did something to them.
 */

#include <zebra.h>

#include "network.h"
#include "privs.h"
#include "sockopt.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_accept_decide.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed++;
}

static enum bgp_accept_action decide(enum bgp_fsm_status own, enum bgp_fsm_status accepted,
				     bool graceful, bool closed)
{
	const struct bgp_accept_facts facts = {
		.own = own,
		.accepted = accepted,
		.graceful = graceful,
		.closed = closed,
	};

	return bgp_accept_decide(&facts);
}

static void test_named(void)
{
	result("a live connection ends a graceful restart session",
	       decide(Established, Idle, true, false) == BGP_ACCEPT_RESTART);
	result("a closed connection leaves a graceful restart session",
	       decide(Established, Idle, true, true) == BGP_ACCEPT_DROP);
	result("without graceful restart a live connection goes on to its OPEN",
	       decide(Established, Idle, false, false) == BGP_ACCEPT_TAKE);
	result("a closed connection leaves one that comes up",
	       decide(OpenConfirm, Idle, true, true) == BGP_ACCEPT_DROP &&
		       decide(Active, OpenConfirm, true, true) == BGP_ACCEPT_DROP &&
		       decide(Idle, Active, false, true) == BGP_ACCEPT_DROP);
	result("a closed connection alone is read",
	       decide(Active, Idle, true, true) == BGP_ACCEPT_TAKE &&
		       decide(Connect, Idle, false, true) == BGP_ACCEPT_TAKE);
}

/* The rules, written out independently of bgp_accept_decide(). */
static const bool own_competes[BGP_STATUS_MAX] = {
	[OpenSent] = true,
	[OpenConfirm] = true,
	[Established] = true,
};
static const bool accepted_competes[BGP_STATUS_MAX] = {
	[Active] = true,
	[OpenSent] = true,
	[OpenConfirm] = true,
	[Established] = true,
};

static void test_all(void)
{
	unsigned int cases = 0, wrong = 0;

	for (int own = Idle; own < BGP_STATUS_MAX; own++)
		for (int accepted = Idle; accepted < BGP_STATUS_MAX; accepted++)
			for (int bits = 0; bits < 4; bits++) {
				bool graceful = bits & 1, closed = bits & 2;
				enum bgp_accept_action got = decide(own, accepted, graceful,
								    closed);
				enum bgp_accept_action want = BGP_ACCEPT_TAKE;

				if (own == Established && graceful)
					want = BGP_ACCEPT_RESTART;
				if (closed && (own_competes[own] || accepted_competes[accepted]))
					want = BGP_ACCEPT_DROP;
				if (own == Clearing || own == Deleted)
					want = BGP_ACCEPT_DROP;

				cases++;
				if (got != want) {
					wrong++;
					printf("own %d accepted %d graceful %d closed %d: %d, not %d\n",
					       own, accepted, graceful, closed, got, want);
				}
			}
	printf("%u combinations\n", cases);
	result("every combination of the inputs", cases == 4 * (Deleted) * (Deleted) && !wrong);
}

struct pair {
	enum bgp_fsm_status own;
	enum bgp_fsm_status accepted;
};

/* What an accept leaves behind. */
static struct pair after(struct pair now, enum bgp_accept_action action)
{
	if (action == BGP_ACCEPT_RESTART)
		now.own = Clearing;
	if (action != BGP_ACCEPT_DROP)
		now.accepted = Active;
	return now;
}

static void test_two(void)
{
	bool stays = true, survives = true, gives_way = true;

	for (int own = Idle; own < BGP_STATUS_MAX; own++)
		for (int accepted = Idle; accepted < Established; accepted++)
			for (int bits = 0; bits < 16; bits++) {
				bool graceful = bits & 1, closed = bits & 2, closed2 = bits & 4;
				bool cleared = bits & 8;
				struct pair start = { own, accepted };
				enum bgp_accept_action first = decide(own, accepted, graceful,
								      closed);
				struct pair now = after(start, first);
				enum bgp_accept_action second;

				if (cleared && now.own == Clearing)
					now.own = Idle;
				second = decide(now.own, now.accepted, graceful, closed2);

				/* two closed ones, or no graceful restart: no session ends */
				if (own == Established && (!graceful || (closed && closed2)) &&
				    after(now, second).own != Established)
					stays = false;
				/*
				 * the new connection of a restart is replaced by a live one
				 * alone, and by none while the old session is cleared
				 */
				if (first == BGP_ACCEPT_RESTART && second != BGP_ACCEPT_DROP &&
				    (closed2 || !cleared))
					survives = false;
				/* what was taken is not lost to a closed one */
				if (first == BGP_ACCEPT_TAKE && closed2 &&
				    second != BGP_ACCEPT_DROP)
					gives_way = false;
			}
	result("two accepts end no session without a restart", stays);
	result("the connection of a restart survives the next accept", survives);
	result("a closed connection replaces none that was taken", gives_way);
}

static void test_waits(void)
{
	bool ok = true;

	for (int own = Idle; own < BGP_STATUS_MAX; own++)
		ok = ok && bgp_accept_waits(own) == (own == Clearing);
	result("a new connection waits for the end of Clearing alone", ok);
}

static void test_dial(void)
{
	static const bool waits[BGP_STATUS_MAX] = {
		[Active] = true,
		[OpenSent] = true,
		[OpenConfirm] = true,
		[Established] = true,
	};
	bool ok = true, over = true, time = true;

	for (int accepted = Idle; accepted < BGP_STATUS_MAX; accepted++) {
		if (bgp_dial_waits(accepted, false) != waits[accepted]) {
			ok = false;
			printf("accepted %d: %d\n", accepted, !waits[accepted]);
		}
		over = over && !bgp_dial_waits(accepted, true);
	}
	result("a dial waits for an accepted connection that can be the session", ok);
	result("a dial waits once", over);

	/* less than a connect-retry time, wherever a second is less */
	for (uint32_t retry = 0; retry <= UINT16_MAX; retry++) {
		uint32_t wait = bgp_dial_wait_time(retry);

		time = time && wait >= 1 && wait <= 60 && (wait < retry || retry < 2);
	}
	result("the wait of a dial is shorter than its retry",
	       time && bgp_dial_wait_time(10) == 5 && bgp_dial_wait_time(120) == 60);
}

enum far_end { STAYS, SPOKE, CLOSED, SPOKE_AND_CLOSED, RESET, HALF_CLOSED };

/* The other end does one thing before the accept, or after it. */
static bool peer_closed(enum far_end does, bool before)
{
	struct sockaddr_in sin = { .sin_family = AF_INET,
				   .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	struct linger reset = { .l_onoff = 1, .l_linger = 0 };
	socklen_t len = sizeof(sin);
	int listener = socket(AF_INET, SOCK_STREAM, 0);
	int far = socket(AF_INET, SOCK_STREAM, 0);
	int near = -1;
	bool closed;

	assert(listener >= 0 && far >= 0);
	assert(!bind(listener, (struct sockaddr *)&sin, sizeof(sin)) && !listen(listener, 1));
	assert(!getsockname(listener, (struct sockaddr *)&sin, &len));
	assert(!connect(far, (struct sockaddr *)&sin, sizeof(sin)));

	if (!before) {
		near = accept(listener, NULL, NULL);
		assert(near >= 0 && !sockopt_tcp_peer_closed(near));
	}

	if (does == SPOKE || does == SPOKE_AND_CLOSED)
		assert(write(far, "OPEN", 4) == 4);
	if (does == RESET)
		assert(!setsockopt(far, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)));
	if (does == HALF_CLOSED)
		assert(!shutdown(far, SHUT_WR));
	if (does == CLOSED || does == SPOKE_AND_CLOSED || does == RESET) {
		close(far);
		far = -1;
	}

	if (before)
		near = accept(listener, NULL, NULL);
	assert(near >= 0);
	closed = sockopt_tcp_peer_closed(near);

	close(near);
	if (far >= 0)
		close(far);
	close(listener);
	return closed;
}

static void test_socket(void)
{
	static const struct {
		enum far_end does;
		bool closed;
		const char *name;
	} rows[] = {
		{ STAYS, false, "a connection that stays open is not closed" },
		{ SPOKE, false, "data that waits is no close" },
		{ CLOSED, true, "a close is seen" },
		{ SPOKE_AND_CLOSED, true, "a close behind data that waits is seen" },
		{ RESET, true, "a reset is seen" },
		{ HALF_CLOSED, true, "the end of the other direction is seen" },
	};

	for (size_t i = 0; i < array_size(rows); i++)
		result(rows[i].name, peer_closed(rows[i].does, true) == rows[i].closed &&
					     peer_closed(rows[i].does, false) == rows[i].closed);
	result("no socket is not closed", !sockopt_tcp_peer_closed(-1));
}

int main(void)
{
	test_named();
	test_all();
	test_two();
	test_waits();
	test_dial();
	test_socket();
	return failed ? 1 : 0;
}
