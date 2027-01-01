// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How long this node may hold a VLAN of a single-active port open.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <time.h>

#include "lib/evpn_lease.h"

uint64_t evpn_lease_now(void)
{
#ifdef CLOCK_BOOTTIME
	struct timespec ts;

	if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0)
		return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
	return 0;
}

bool evpn_lease_counts(const struct evpn_lease_session *session)
{
	return session->established && session->evpn && session->evpn_instance &&
	       session->routes_out && !session->address_down;
}

bool evpn_lease_hears(const struct evpn_lease_session *session)
{
	return session->established && session->evpn && session->evpn_instance && !session->deaf;
}

bool evpn_lease_may_open(bool counts, bool hears, bool is_open)
{
	return counts && (hears || is_open);
}

void evpn_lease_written(struct evpn_lease_conn *conn, uint64_t before, uint64_t end)
{
	struct evpn_lease_msg msg = { .time = before, .end = end };

	if (!conn->proof.time)
		conn->proof = msg;
	else
		conn->newest = msg;
}

void evpn_lease_acked(struct evpn_lease_conn *conn, uint64_t acked)
{
	if (conn->ended || !conn->proof.time || acked < conn->proof.end)
		return;

	conn->has = conn->proof.time;
	conn->proof = conn->newest;
	conn->newest = (struct evpn_lease_msg){};

	if (conn->proof.time && acked >= conn->proof.end) {
		conn->has = conn->proof.time;
		conn->proof = (struct evpn_lease_msg){};
	}
}

void evpn_lease_set_counts(struct evpn_lease_conn *conn, bool counts)
{
	if (counts && !conn->counts) {
		conn->proof = (struct evpn_lease_msg){};
		conn->newest = (struct evpn_lease_msg){};
		conn->has = 0;
	}
	conn->counts = counts;
}

static uint64_t conn_until(const struct evpn_lease_conn *conn, uint64_t now)
{
	uint64_t until;

	if (!conn->counts || conn->ended || !conn->has)
		return 0;
	if (!conn->hold)
		return EVPN_LEASE_FOREVER;

	/* over: the neighbor may have given this node up, whatever comes later */
	until = conn->has + conn->hold;
	return until > now ? until : 0;
}

void evpn_lease_step(struct evpn_lease *lease, uint64_t now)
{
	const struct evpn_lease_conn *conn;
	uint64_t until = 0;

	if (lease->final)
		return;

	/* the latest: another node waits until its last path is gone */
	frr_each (evpn_lease_conns_const, &lease->conns, conn)
		until = MAX(until, conn_until(conn, now));

	/* the last one is gone, or was gone before this step came */
	if (lease->until && (!until || lease->until <= now))
		lease->breaks = (lease->breaks + 1) & EVPN_LEASE_BREAKS;
	lease->until = until;
}

void evpn_lease_break(struct evpn_lease *lease, bool final)
{
	if (lease->final)
		return;

	lease->breaks = (lease->breaks + 1) & EVPN_LEASE_BREAKS;
	lease->until = 0;
	if (final)
		lease->final = true;
}

uint64_t evpn_lease_sign(const struct evpn_lease *lease)
{
	return evpn_lease_sign_of(lease->breaks, lease->until);
}

enum evpn_lease_answer evpn_lease_ask(bool alive, bool same, uint32_t breaks, uint64_t sign,
				      uint64_t now)
{
	if (!alive)
		return EVPN_LEASE_WAITS;
	if (!same || evpn_lease_sign_breaks(sign) != breaks)
		return EVPN_LEASE_BROKEN;
	return now < evpn_lease_sign_until(sign) ? EVPN_LEASE_HOLDS : EVPN_LEASE_WAITS;
}

void evpn_lease_beat_due(struct evpn_lease_beat *beat)
{
	beat->due = true;
	beat->tried = false;
	beat->said = false;
}

enum evpn_lease_beat_todo evpn_lease_beat_next(const struct evpn_lease_beat *beat)
{
	if (!beat->due)
		return EVPN_LEASE_BEAT_NOTHING;
	if (!beat->connected)
		return EVPN_LEASE_BEAT_CONNECT;
	if (beat->rest)
		return EVPN_LEASE_BEAT_REST;
	return beat->greeted ? EVPN_LEASE_BEAT_SAY : EVPN_LEASE_BEAT_HELLO;
}

void evpn_lease_beat_done(struct evpn_lease_beat *beat, enum evpn_lease_beat_todo what,
			  enum evpn_lease_beat_result result)
{
	if (result == EVPN_LEASE_BEAT_LOST) {
		/* a zebra that is back is tried at once, one that is not at the next heartbeat */
		const bool again = what != EVPN_LEASE_BEAT_CONNECT && !beat->tried;

		*beat = (struct evpn_lease_beat){ .due = again, .tried = beat->tried };
		return;
	}
	if (result == EVPN_LEASE_BEAT_LATER) {
		beat->due = false;
		return;
	}

	switch (what) {
	case EVPN_LEASE_BEAT_CONNECT:
		beat->connected = true;
		beat->tried = true;
		break;
	case EVPN_LEASE_BEAT_HELLO:
		beat->greeted = true;
		beat->rest = result == EVPN_LEASE_BEAT_PART;
		break;
	case EVPN_LEASE_BEAT_REST:
		beat->rest = result == EVPN_LEASE_BEAT_PART;
		break;
	case EVPN_LEASE_BEAT_SAY:
		/* behind its rest the sign can be another one, and is said again */
		beat->rest = result == EVPN_LEASE_BEAT_PART;
		beat->due = beat->rest;
		beat->said = !beat->rest;
		break;
	case EVPN_LEASE_BEAT_NOTHING:
		break;
	}
}

bool evpn_lease_hear(struct evpn_lease_heard *heard, uint32_t session, uint32_t life, uint64_t sign)
{
	if (session < heard->session || (session == heard->session && !heard->open))
		return false;
	if (session != heard->session)
		heard->told = false;
	heard->session = session;
	heard->life = life;
	heard->open = true;
	heard->sign = sign;
	return true;
}

bool evpn_lease_hear_end(struct evpn_lease_heard *heard, uint32_t session)
{
	if (session != heard->session)
		return false;
	heard->open = false;
	return true;
}

enum evpn_lease_answer evpn_lease_heard_ask(struct evpn_lease_heard *heard, uint64_t now)
{
	const enum evpn_lease_answer answer = evpn_lease_ask(heard->open, heard->told,
							     heard->breaks, heard->sign, now);

	if (answer == EVPN_LEASE_BROKEN) {
		heard->told = true;
		heard->breaks = evpn_lease_sign_breaks(heard->sign);
	}
	return answer;
}

void evpn_lease_heard_forget(struct evpn_lease_heard *heard)
{
	heard->told = false;
}

bool evpn_lease_takes(const struct evpn_lease_heard *heard, uint32_t life, uint32_t breaks)
{
	return heard->open && heard->told && heard->life == life && heard->breaks == breaks;
}
