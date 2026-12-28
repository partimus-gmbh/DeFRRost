// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has a MAC, decided without I/O, see zebra_evpn_mac_owner.h
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/compiler.h"

#include "zebra/zebra_evpn_mac_owner.h"

bool zevpn_mac_owners_differ(const struct zevpn_mac_owners *a, const struct zevpn_mac_owners *b)
{
	return a->host != b->host || a->host_static != b->host_static ||
	       a->peer_active != b->peer_active || a->peer_proxy != b->peer_proxy ||
	       a->remote != b->remote || a->route_sticky != b->route_sticky ||
	       a->route_gateway != b->route_gateway || a->gateway != b->gateway ||
	       a->gateway_anycast != b->gateway_anycast || a->gateway_route != b->gateway_route;
}

struct zevpn_mac_word zevpn_mac_word(const struct zevpn_mac_owners *own,
				     const struct zevpn_mac_facts *facts)
{
	struct zevpn_mac_word word = {};

	if (own->gateway) {
		word.said = own->gateway_route && !facts->frozen;
		word.is_static = true;
		return word;
	}
	word.said = zevpn_mac_is_ready(own) && !facts->frozen;
	word.proxy = own->host != ZEVPN_MAC_HOST_HEARD;
	/* the mark is the host's: one that only a peer has does not carry it */
	word.is_static = own->host_static && !word.proxy;
	word.seq = own->seq;
	return word;
}

enum zevpn_mac_tell zevpn_mac_tell(const struct zevpn_mac_word *now, bool told,
				   const struct zevpn_mac_word *was, bool elsewhere)
{
	if (!now->said)
		return told ? ZEVPN_MAC_TELL_DEL : ZEVPN_MAC_TELL_NOTHING;
	if (told && !elsewhere && was->said && was->proxy == now->proxy &&
	    was->is_static == now->is_static && was->seq == now->seq)
		return ZEVPN_MAC_TELL_NOTHING;
	return ZEVPN_MAC_TELL_ADD;
}

/* The peers of the segment have no part in the MAC any more */
static uint32_t peer_goes(struct zevpn_mac_owners *own)
{
	own->peer_active = false;
	own->peer_proxy = false;
	return ZEVPN_MAC_UNHOLD;
}

/* No peer says the MAC any more. Who had it active may only have lost sight of it */
static uint32_t peer_word_ends(struct zevpn_mac_owners *own)
{
	own->peer_proxy = false;
	return own->peer_active ? ZEVPN_MAC_HOLD : 0;
}

static void remote_goes(struct zevpn_mac_owners *own)
{
	own->remote = ZEVPN_MAC_REMOTE_NONE;
	own->route_sticky = false;
	own->route_gateway = false;
	own->remote_seq = 0;
}

static void host_goes(struct zevpn_mac_owners *own)
{
	own->host = ZEVPN_MAC_HOST_NONE;
	own->host_static = false;
}

/* A route with a lower number is older than the host, if there is one */
static bool route_loses(const struct zevpn_mac_owners *own, uint32_t seq)
{
	return seq < own->seq && zevpn_mac_is_ready(own);
}

static uint32_t host_speaks(struct zevpn_mac_owners *own, const struct zevpn_mac_facts *facts,
			    const struct zevpn_mac_event *ev)
{
	uint32_t todo = 0;

	if (own->remote == ZEVPN_MAC_REMOTE_SAID && facts->remote_static)
		return ZEVPN_MAC_REFUSED;
	if (own->remote != ZEVPN_MAC_REMOTE_NONE) {
		/* the last number there is does not wrap */
		if (!ev->counted)
			own->seq = MAX(own->seq, own->remote_seq == UINT32_MAX
							 ? UINT32_MAX
							 : own->remote_seq + 1);
		remote_goes(own);
		todo |= ZEVPN_MAC_MOVED_HERE;
	} else if (own->host != ZEVPN_MAC_HOST_NONE && ev->elsewhere) {
		if (!ev->silent && own->seq != UINT32_MAX)
			own->seq++;
		todo |= peer_goes(own);
	}
	if (ev->counted)
		own->seq = MAX(own->seq, ev->seq);
	own->host = ev->silent ? ZEVPN_MAC_HOST_SILENT : ZEVPN_MAC_HOST_HEARD;
	own->host_static = ev->is_static;
	return todo;
}

static uint32_t host_ends(struct zevpn_mac_owners *own, const struct zevpn_mac_facts *facts,
			  bool flushed, bool needed)
{
	uint32_t todo = 0;

	if (own->host == ZEVPN_MAC_HOST_NONE)
		return 0;
	if (!flushed && (own->peer_active || own->peer_proxy || facts->addresses)) {
		/* what a peer says stays */
		own->host = ZEVPN_MAC_HOST_SILENT;
		own->host_static = false;
	} else {
		host_goes(own);
		todo = peer_goes(own);
		/* nothing of the host is left: what speaks next has a number of its own */
		if (!needed)
			own->seq = 0;
	}
	if (zevpn_mac_is_ready(own))
		return todo;
	return todo | (flushed ? ZEVPN_MAC_ASK_REMOTE : ZEVPN_MAC_ASK);
}

static uint32_t peer_says(struct zevpn_mac_owners *own, const struct zevpn_mac_facts *facts,
			  const struct zevpn_mac_event *ev)
{
	uint32_t todo = 0;

	if (own->remote == ZEVPN_MAC_REMOTE_SAID && facts->remote_static)
		return ZEVPN_MAC_REFUSED;
	/* on one segment both have the host, the numbers do not decide */
	if (ev->elsewhere && route_loses(own, ev->seq))
		return ZEVPN_MAC_LOST | peer_word_ends(own);

	remote_goes(own);
	if (own->host == ZEVPN_MAC_HOST_NONE || ev->elsewhere) {
		/* nobody has spoken at this segment yet */
		own->host = ZEVPN_MAC_HOST_SILENT;
		own->host_static = false;
		todo = peer_goes(own);
	}
	own->peer_proxy = ev->proxy;
	if (!ev->proxy) {
		own->peer_active = true;
		todo = ZEVPN_MAC_UNHOLD;
	} else if (own->peer_active) {
		todo = ZEVPN_MAC_HOLD;
	}
	own->seq = MAX(own->seq, ev->seq);
	return todo;
}

static uint32_t remote_says(struct zevpn_mac_owners *own, const struct zevpn_mac_event *ev)
{
	uint32_t todo = 0;

	/* a static route stands above a host whatever the number (RFC 7432 15.2) */
	if (!ev->is_static &&
	    (route_loses(own, ev->seq) || (ev->gives_way && zevpn_mac_is_ready(own))))
		return ZEVPN_MAC_LOST;

	if (own->host != ZEVPN_MAC_HOST_NONE) {
		host_goes(own);
		todo = peer_goes(own) | ZEVPN_MAC_MOVED_AWAY;
	}
	own->remote = ZEVPN_MAC_REMOTE_SAID;
	own->route_sticky = ev->sticky;
	own->route_gateway = ev->from_gateway;
	own->remote_seq = ev->seq;
	return todo;
}

static uint32_t route_ends(struct zevpn_mac_owners *own, const struct zevpn_mac_event *ev)
{
	if (own->host != ZEVPN_MAC_HOST_NONE)
		return peer_word_ends(own);
	if (own->remote == ZEVPN_MAC_REMOTE_NONE)
		return 0;
	remote_goes(own);
	if (ev->needed)
		own->remote = ZEVPN_MAC_REMOTE_NEEDED;
	return 0;
}

static uint32_t gateway_takes(struct zevpn_mac_owners *own, bool anycast)
{
	uint32_t todo;

	own->gateway_anycast = anycast;
	/* one more address of the set, or another device */
	if (own->gateway)
		return 0;
	host_goes(own);
	remote_goes(own);
	todo = peer_goes(own);
	own->gateway = true;
	/* it does not move: its routes say 0 */
	own->seq = 0;
	return todo;
}

/* Nobody has the MAC then, until the route that is kept is asked for */
static uint32_t gateway_gives(struct zevpn_mac_owners *own)
{
	if (!own->gateway)
		return 0;
	own->gateway = false;
	own->gateway_anycast = false;
	own->gateway_route = false;
	return ZEVPN_MAC_ASK;
}

uint32_t zevpn_mac_step(struct zevpn_mac_owners *own, const struct zevpn_mac_facts *facts,
			const struct zevpn_mac_event *ev)
{
	bool gateway = ev->type == ZEVPN_MAC_GATEWAY_TAKES ||
		       ev->type == ZEVPN_MAC_GATEWAY_ROUTE || ev->type == ZEVPN_MAC_GATEWAY_GIVES;

	/* the set has the MAC: who else speaks for it is heard when it gives it back */
	if (own->gateway && !gateway)
		return ZEVPN_MAC_REFUSED;

	switch (ev->type) {
	case ZEVPN_MAC_GATEWAY_TAKES:
		return gateway_takes(own, ev->anycast);
	case ZEVPN_MAC_GATEWAY_ROUTE:
		if (!own->gateway)
			return ZEVPN_MAC_REFUSED;
		own->gateway_route = ev->announced;
		return 0;
	case ZEVPN_MAC_GATEWAY_GIVES:
		return gateway_gives(own);
	case ZEVPN_MAC_HOST_SPEAKS:
		return host_speaks(own, facts, ev);
	case ZEVPN_MAC_HOST_ENDS:
		return host_ends(own, facts, false, ev->needed);
	case ZEVPN_MAC_HOST_FLUSHED:
		return host_ends(own, facts, true, ev->needed);
	case ZEVPN_MAC_PORT_AWAY:
		if (own->host == ZEVPN_MAC_HOST_HEARD)
			own->host = ZEVPN_MAC_HOST_SILENT;
		return 0;
	case ZEVPN_MAC_PEER_SAYS:
		return peer_says(own, facts, ev);
	case ZEVPN_MAC_PEER_ADDRESS_SAID:
		/* an address gives a place to a MAC that has none, it does not move one */
		if (own->host != ZEVPN_MAC_HOST_NONE || own->remote != ZEVPN_MAC_REMOTE_NONE)
			return ZEVPN_MAC_REFUSED;
		own->host = ZEVPN_MAC_HOST_SILENT;
		own->seq = MAX(own->seq, ev->seq);
		return 0;
	case ZEVPN_MAC_REMOTE_SAYS:
		return remote_says(own, ev);
	case ZEVPN_MAC_ROUTE_ENDS:
		return route_ends(own, ev);
	case ZEVPN_MAC_HOLD_ENDS:
		own->peer_active = false;
		return zevpn_mac_is_ready(own) ? 0 : ZEVPN_MAC_ASK;
	case ZEVPN_MAC_PEERS_END:
		return peer_goes(own);
	}
	return 0;
}
