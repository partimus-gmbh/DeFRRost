// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has the IP address of a host in a bridge domain, decided without I/O
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include "zebra/zebra_evpn_addr_owner.h"

/* A host has spoken in the row. One that zebra wrote for a peer is nobody's word */
static bool host_word(const struct zaddr_facts *facts)
{
	switch (facts->host) {
	case ZADDR_HOST_NONE:
	case ZADDR_HOST_WRITTEN:
		return false;
	case ZADDR_HOST_OLD:
	case ZADDR_HOST_SILENT:
	case ZADDR_HOST_FOUND:
	case ZADDR_HOST_CLAIMED:
	case ZADDR_HOST_CONTESTS:
	case ZADDR_HOST_ANSWERED:
		return true;
	}
	return false;
}

/* It wants an address that a host elsewhere has: at an ordinary port it has to answer too */
static bool contests(const struct zaddr_facts *facts)
{
	return facts->host == ZADDR_HOST_CONTESTS && facts->route == ZADDR_ROUTE_REMOTE &&
	       !facts->route_hosts_mac;
}

/* peer: a peer of the segment says that the host answers there */
static bool host_active(const struct zaddr_facts *facts, bool peer)
{
	/* an answer that came over the network is none of a host here */
	if (!host_word(facts) || !facts->host_at.at_node || !facts->host_at.port_up)
		return false;
	if (contests(facts))
		return false;
	/* others can speak for a host of a segment, so it has to answer here */
	if (facts->host_at.segment)
		return (facts->host == ZADDR_HOST_ANSWERED ||
			(facts->host == ZADDR_HOST_SILENT && !peer)) &&
		       facts->host_since;
	/* nobody else can: a frame of the host says that it is there with its addresses */
	return facts->host_at.heard || facts->host_since;
}

/*
 * A host that has to answer has said that it has the address, or had it when zebra started,
 * and nobody has heard it since: it is asked, and what is older does not take the address
 * from it meanwhile
 */
static bool claim_stands(const struct zaddr_facts *facts, bool peer)
{
	/* the news of its MAC can be on their way, and a bridge can learn none at the port */
	if (facts->host_at.nowhere)
		return host_word(facts) && !facts->route_hosts_mac &&
		       (facts->route == ZADDR_ROUTE_REMOTE || peer);
	if (facts->host != ZADDR_HOST_CLAIMED && facts->host != ZADDR_HOST_CONTESTS &&
	    facts->host != ZADDR_HOST_FOUND)
		return false;
	return facts->host_at.at_node && facts->host_at.port_up &&
	       (facts->host_at.segment || contests(facts));
}

static bool on_segment(const struct zaddr_place *at, uint32_t segment)
{
	return at->at_node && segment && at->segment == segment;
}

/* A peer's word is about its segment: the MAC has to be there, and bgpd to have it */
static bool peer_counts(const struct zaddr_place *at, uint32_t segment)
{
	return on_segment(at, segment) && at->segment_ready;
}

bool zaddr_held_ends(const struct zaddr_place *at, uint32_t segment)
{
	/* a MAC that nobody has for a moment can come back to its segment */
	return !at->nowhere && !on_segment(at, segment);
}

/* The hold is an assumption about one MAC: any word that says something else ends it */
static bool held_stands(const struct zaddr_facts *facts, bool host)
{
	if (!facts->held || zaddr_held_ends(&facts->held_at, facts->held_segment))
		return false;
	if (host && !facts->held_hosts_mac)
		return false;
	switch (facts->route) {
	case ZADDR_ROUTE_NONE:
		return true;
	case ZADDR_ROUTE_PEER:
		/* for another segment it counts when the MAC is there, and that ends the hold */
		return facts->route_helds_mac;
	case ZADDR_ROUTE_REMOTE:
		return false;
	}
	return false;
}

struct zaddr_verdict zaddr_judge(const struct zaddr_facts *facts)
{
	const bool remote = facts->route == ZADDR_ROUTE_REMOTE;
	bool peer = facts->route == ZADDR_ROUTE_PEER &&
		    peer_counts(&facts->route_at, facts->route_segment);
	const bool claim = claim_stands(facts, peer);
	bool active = host_active(facts, peer && facts->route_hosts_mac && !facts->proxy);
	bool host = host_word(facts), held, moves;
	struct zaddr_verdict verdict = {};

	/*
	 * A host that had answered goes with its MAC: it is said on while it is asked at its
	 * new place. With no word for that time the network would go on to the old one
	 */
	moves = host && !active &&
		(facts->host == ZADDR_HOST_ANSWERED || facts->host == ZADDR_HOST_SILENT) &&
		facts->host_near && facts->host_at.segment && facts->host_at.port_up;

	if (facts->gateway) {
		verdict.who = ZADDR_GATEWAY;
		verdict.said = true;
		return verdict;
	}

	/*
	 * What is older than a claim says nothing against it, nor that its host was heard. A
	 * row that zebra has found is no newer than a peer that says the same host
	 */
	if (claim && !facts->route_wins &&
	    !(facts->host == ZADDR_HOST_FOUND && facts->route_hosts_mac))
		peer = false;
	/* against another MAC a host has to be heard or asked, and to have the higher number */
	if (peer && host && !facts->route_hosts_mac &&
	    (!(active || claim || moves) || facts->route_wins))
		host = active = moves = false;
	held = held_stands(facts, host);

	/* an active peer says it for that time, and then this node does not */
	if ((held && peer_counts(&facts->held_at, facts->held_segment)) ||
	    (peer && facts->route_hosts_mac && !facts->proxy))
		moves = false;
	active |= moves;

	/* a route with another MAC, or one that says that the host is elsewhere */
	if (remote && (!(active || claim) || facts->route_wins)) {
		verdict.who = ZADDR_REMOTE;
		return verdict;
	}

	if (host)
		verdict.who = ZADDR_HOST;
	else if (peer)
		verdict.who = ZADDR_PEER;
	else if (held)
		verdict.who = ZADDR_HELD;
	else
		return verdict;

	/* the entry has the host's MAC: of the others only what is about that one */
	if (host && !facts->route_hosts_mac)
		peer = false;
	verdict.active = active;
	verdict.peer_proxy = peer && facts->proxy;
	verdict.held = held && !(peer && !facts->proxy);
	verdict.peer_active = (peer && !facts->proxy) ||
			      (verdict.held && peer_counts(&facts->held_at, facts->held_segment));
	verdict.said = active || verdict.peer_active;
	verdict.said_proxy = verdict.said && !active;
	/* a row that zebra has found says nothing against a route before its host has answered */
	verdict.newer = host && facts->route != ZADDR_ROUTE_NONE && !facts->route_hosts_mac &&
			(active || facts->host != ZADDR_HOST_FOUND);
	/*
	 * Nobody knows whether the host is there: it has only claimed the address, or it
	 * spoke at another place. There is no question from here to one that has only aged, nor
	 * to one of a segment that zebra has found: those wait for their turn
	 */
	if (facts->host == ZADDR_HOST_FOUND && facts->host_at.segment)
		return verdict;
	if (host && (moves || !verdict.said) && !facts->host_asked) {
		if (facts->host_at.nowhere)
			verdict.ask = claim &&
				      !(facts->host == ZADDR_HOST_ANSWERED && facts->host_since);
		else if (facts->host_at.at_node && facts->host_at.port_up)
			verdict.ask = claim || (!peer && !facts->host_since);
	}
	return verdict;
}
