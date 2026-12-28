// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The hosts of one VLAN at the port of an Ethernet segment, see zebra_evpn_mh_hosts.h
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/compiler.h"

#include "zebra/zebra_evpn_mh_hosts.h"

/* The last look and the facts of now show the VLAN closed, for the word of now */
static bool hosts_shut_now(const struct zevpn_hosts_now *now)
{
	return now->closed && !now->open && !now->new_number && now->shut_seen;
}

struct zevpn_hosts_do zevpn_hosts_step(enum zevpn_hosts_state state,
				       const struct zevpn_hosts_now *now,
				       enum zevpn_hosts_event event)
{
	struct zevpn_hosts_do todo = { .state = state };

	if (!now->closed || now->open) {
		todo.state = ZEVPN_HOSTS_OPEN;
		return todo;
	}
	if (state == ZEVPN_HOSTS_OPEN || now->new_number ||
	    ((state == ZEVPN_HOSTS_SEEN || state == ZEVPN_HOSTS_WALK) && !now->shut_seen)) {
		todo.state = ZEVPN_HOSTS_SHUT;
		todo.look = true;
		return todo;
	}
	if (state == ZEVPN_HOSTS_SHUT && event == ZEVPN_HOSTS_LOOK && hosts_shut_now(now))
		todo.state = ZEVPN_HOSTS_SEEN;
	else if (state == ZEVPN_HOSTS_SEEN && event == ZEVPN_HOSTS_TURN)
		todo.state = ZEVPN_HOSTS_WALK;
	if (todo.state == ZEVPN_HOSTS_WALK && event == ZEVPN_HOSTS_TURN && now->empty &&
	    !now->rows && now->read && hosts_shut_now(now)) {
		todo.state = ZEVPN_HOSTS_DONE;
		todo.report = true;
	}
	todo.turn = todo.state == ZEVPN_HOSTS_SEEN || todo.state == ZEVPN_HOSTS_WALK;
	return todo;
}

bool zevpn_left_is_over(const struct zevpn_left_now *now)
{
	return now->elsewhere || zevpn_left_is_closed(now);
}

bool zevpn_left_is_closed(const struct zevpn_left_now *now)
{
	return !now->elsewhere && now->shut_seen && !now->rows;
}

struct zevpn_hosts_gate zevpn_hosts_gate(enum zevpn_hosts_state state,
					 const struct zevpn_hosts_now *now, bool closed,
					 enum zevpn_hosts_place place)
{
	struct zevpn_hosts_gate gate = {};

	if (!closed || (now && state == ZEVPN_HOSTS_OPEN && now->open)) {
		gate.take = true;
		return gate;
	}
	/* one that is here has its turn, or had it */
	if (place == ZEVPN_HOSTS_THIS_PORT && now && state != ZEVPN_HOSTS_DONE)
		return gate;
	gate.ends = place != ZEVPN_HOSTS_NOT_HERE;
	gate.unlearn = true;
	return gate;
}

uint32_t zevpn_hosts_seq(uint32_t own, const struct zevpn_hosts_route *routes, unsigned int count)
{
	for (unsigned int i = 0; i < count; i++) {
		uint32_t seq = routes[i].seq;

		/* the last number there is does not wrap */
		if (!routes[i].same_segment && seq != UINT32_MAX)
			seq++;
		own = MAX(own, seq);
	}
	return own;
}

bool zevpn_hosts_stays(bool closed, bool same_segment, bool route_static)
{
	return closed && same_segment && !route_static;
}

const char *zevpn_hosts_state_name(enum zevpn_hosts_state state)
{
	switch (state) {
	case ZEVPN_HOSTS_OPEN:
		return "taken";
	case ZEVPN_HOSTS_SHUT:
		return "closing";
	case ZEVPN_HOSTS_SEEN:
	case ZEVPN_HOSTS_WALK:
		return "ending";
	case ZEVPN_HOSTS_DONE:
		return "gone";
	}
	return "unknown";
}
