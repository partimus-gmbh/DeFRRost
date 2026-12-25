// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a path asks of next-hop tracking, as planned: which entry it needs, and
 * what makes the difference to the one it holds. bgpd has neither function
 * yet: with one there it takes the place of the one here, and the two programs
 * that include this judge it.
 */

#ifndef _TEST_BGP_PATH_NHT_H
#define _TEST_BGP_PATH_NHT_H

enum bgp_path_nht_kind {
	/* sent by a neighbor, and one of this router that accept-own admitted */
	PATH_RECEIVED = 0,
	PATH_ACCEPTED_OWN,
	/* between a VRF and the VPN, and of an EVPN route in a VRF */
	PATH_COPY,
	PATH_EVPN_IMPORT,
	/* of an EVPN route in the VPN table */
	PATH_PROJECTION,
	PATH_NETWORK,
	PATH_REDISTRIBUTED,
	PATH_AGGREGATE,
	/* any other of this router, for a lost prefix too */
	PATH_OWN,
	PATH_KINDS,
};

enum bgp_path_nht_table {
	TABLE_UNICAST = 0,
	TABLE_LABELED,
	TABLE_VPN,
	/* EVPN routes whose next hop is tracked, and the others */
	TABLE_EVPN,
	TABLE_EVPN_OTHER,
	TABLE_OTHER,
	TABLES,
};

/* the first source of a copy's chain */
enum bgp_path_nht_source {
	SOURCE_RECEIVED = 0,
	SOURCE_ACCEPTED_OWN,
	SOURCE_EVPN,
	SOURCE_PROJECTION,
	/* of a unicast or labeled unicast table, and of the VPN table */
	SOURCE_NETWORK,
	SOURCE_VPN_NETWORK,
	SOURCE_REDISTRIBUTED,
	SOURCE_AGGREGATE,
	SOURCES,
};

/* the entry the source of a copy holds */
enum bgp_path_nht_holds { HOLDS_NONE = 0, HOLDS_ADDRESS, HOLDS_OTHER, HOLDS };

struct bgp_path_nht_facts {
	enum bgp_path_nht_kind kind;
	enum bgp_path_nht_table table;
	bool removed;
	/* the import check of the path's instance */
	bool import_check;
	/* an import of an EVPN route has a gateway */
	bool gateway;
	/* of a received path, or of the source of a copy: */
	/* a link-local address in the global field, with the capability */
	bool untracked;
	/* the prefix is its own next hop */
	bool own_next_hop;
	/* the neighbor is a reflector client */
	bool client;
	/* the neighbor's next hops have to be connected */
	bool single_hop;
	/* of a copy: */
	/* it forwards nowhere, or its source's instance is being deleted */
	bool refused;
	enum bgp_path_nht_source source;
	bool source_valid;
	/* its next hop is of another family than its source's */
	bool other_family;
	/* it is a unicast path with an MPLS label */
	bool labeled;
	enum bgp_path_nht_holds holds;
	/* the source's entry has to be connected */
	bool entry_single_hop;
};

enum bgp_path_nht_ask {
	/* the path keeps what it has, and nothing is said of it */
	ASK_NO_WORD = 0,
	ASK_NONE,
	/* its next hop, its source's, its prefix exactly */
	ASK_NEXT_HOP,
	ASK_SOURCE,
	ASK_PREFIX,
	ASKS,
};

struct bgp_path_nht_want {
	enum bgp_path_nht_ask ask;
	/* without an entry: the verdict, false for no word on it too */
	bool valid, says;
	/* with an entry: its next hops have to be connected */
	bool single_hop;
};

/* what a neighbor's setting says of a source whose entry does not say it */
static inline bool bgp_path_nht_single_hop(const struct bgp_path_nht_facts *facts)
{
	if (facts->holds == HOLDS_ADDRESS)
		return facts->entry_single_hop;
	/* the next hop of an EVPN route is often not the neighbor */
	return facts->source == SOURCE_RECEIVED && facts->single_hop;
}

static inline struct bgp_path_nht_want bgp_path_nht_copy(const struct bgp_path_nht_facts *facts)
{
	const struct bgp_path_nht_want valid = { .ask = ASK_NONE, .says = true, .valid = true };
	const struct bgp_path_nht_want invalid = { .ask = ASK_NONE, .says = true };
	struct bgp_path_nht_want want = { .ask = ASK_SOURCE };

	if (facts->refused)
		return invalid;
	switch (facts->source) {
	case SOURCE_REDISTRIBUTED:
	case SOURCE_ACCEPTED_OWN:
	case SOURCE_AGGREGATE:
		return valid;
	case SOURCE_EVPN:
		if (!facts->labeled)
			return valid;
		break;
	case SOURCE_NETWORK:
		return facts->source_valid ? valid : invalid;
	case SOURCE_RECEIVED:
	case SOURCE_PROJECTION:
	case SOURCE_VPN_NETWORK:
	case SOURCES:
		break;
	}
	if (facts->other_family)
		return invalid;
	if (facts->untracked && facts->holds != HOLDS_ADDRESS)
		return valid;
	if (facts->own_next_hop && facts->import_check)
		return invalid;
	want.single_hop = bgp_path_nht_single_hop(facts);
	return want;
}

static inline struct bgp_path_nht_want bgp_path_nht_want(const struct bgp_path_nht_facts *facts)
{
	const struct bgp_path_nht_want no_word = { .ask = ASK_NO_WORD };
	const struct bgp_path_nht_want none = { .ask = ASK_NONE };
	const struct bgp_path_nht_want valid = { .ask = ASK_NONE, .says = true, .valid = true };
	const struct bgp_path_nht_want invalid = { .ask = ASK_NONE, .says = true };
	struct bgp_path_nht_want want = {};
	bool unicast = facts->table == TABLE_UNICAST || facts->table == TABLE_LABELED;

	if (facts->removed)
		return no_word;
	if (facts->kind == PATH_COPY)
		return bgp_path_nht_copy(facts);
	if (facts->kind == PATH_EVPN_IMPORT) {
		want.ask = ASK_NEXT_HOP;
		return facts->gateway ? want : valid;
	}
	if (facts->kind == PATH_RECEIVED) {
		if (!unicast && facts->table != TABLE_VPN && facts->table != TABLE_EVPN)
			return valid;
		if (facts->untracked)
			return valid;
		if (facts->own_next_hop && facts->import_check && !facts->client)
			return invalid;
		want.ask = ASK_NEXT_HOP;
		want.single_hop = facts->single_hop;
		return want;
	}
	if (!unicast || facts->kind == PATH_PROJECTION || facts->kind == PATH_ACCEPTED_OWN)
		return valid;
	if (facts->kind == PATH_NETWORK) {
		want.ask = ASK_PREFIX;
		return facts->import_check ? want : valid;
	}
	return none;
}

/* what a path does that holds one entry or none and wants one or none */
enum bgp_path_nht_do {
	DO_NOTHING = 0,
	/* the entry it wants is there, and asks */
	DO_FIND,
	DO_ASK,
	/* the path goes from the list of the one to that of the other, or to none */
	DO_MOVE,
	/* the entry it held goes, with its request, if nobody holds it */
	DO_RELEASE,
	DO_METRIC,
};

#define BGP_PATH_NHT_ACTIONS 5
struct bgp_path_nht_step {
	enum bgp_path_nht_do actions[BGP_PATH_NHT_ACTIONS];
	unsigned int n;
	/* the path is on another entry than before */
	bool moved;
};

/*
 * holds and wants: any key but 0, 0 for none. asked: the entry the path holds
 * was asked for on this connection to zebra. The entry it wants asks before the
 * one it held is released: two entries can share a request of zebra (another
 * color alone), which would end and start again, with no answer in between.
 */
static inline struct bgp_path_nht_step bgp_path_nht_step(unsigned int holds, unsigned int wants,
							 bool asked)
{
	struct bgp_path_nht_step step = { .moved = holds != wants };

	if (wants && holds == wants) {
		if (!asked)
			step.actions[step.n++] = DO_ASK;
		step.actions[step.n++] = DO_METRIC;
		return step;
	}
	if (wants) {
		step.actions[step.n++] = DO_FIND;
		step.actions[step.n++] = DO_ASK;
	}
	if (holds || wants)
		step.actions[step.n++] = DO_MOVE;
	if (holds)
		step.actions[step.n++] = DO_RELEASE;
	if (wants)
		step.actions[step.n++] = DO_METRIC;
	return step;
}

/* what a user asks of the entry at an address, a path or a neighbor */
struct bgp_nht_need_facts {
	/* the next hop has to be connected */
	bool needs;
	bool color;
	/* tracked by its interface, or the unspecified address */
	bool interface, unspecified;
	/* a gateway of EVPN, the import check, in a view */
	bool gateway, import, view;
};

struct bgp_nht_need {
	/* the field "must be connected" of the key */
	bool key;
	/* the entry has it from now on, for all who hold it */
	bool raise;
};

/*
 * An entry with a color is not told apart by the need: a second question at
 * the endpoint of a policy makes zebra evaluate the address again, and the
 * entry with the color takes the answer of the routes for the policy's.
 */
static inline struct bgp_nht_need bgp_nht_need(const struct bgp_nht_need_facts *facts)
{
	struct bgp_nht_need need = {};

	/* these ask zebra nothing, or never with the need */
	if (!facts->needs || facts->interface || facts->unspecified || facts->gateway ||
	    facts->import || facts->view)
		return need;
	if (facts->color)
		need.raise = true;
	else
		need.key = true;
	return need;
}

/* The verdict on a path that holds an entry. */
static inline bool bgp_path_nht_verdict(bool view, bool entry_valid)
{
	return view || entry_valid;
}

#endif /* _TEST_BGP_PATH_NHT_H */
