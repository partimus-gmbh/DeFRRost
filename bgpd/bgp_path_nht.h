// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a path asks of next-hop tracking: which entry it needs, and what makes
 * the difference to the one it holds. Functions without I/O.
 */

#ifndef _FRR_BGP_PATH_NHT_H
#define _FRR_BGP_PATH_NHT_H

#ifdef __cplusplus
extern "C" {
#endif

enum bgp_path_nht_kind {
	/* sent by a neighbor, and one of this router that accept-own admitted */
	BGP_PNHT_RECEIVED = 0,
	BGP_PNHT_ACCEPTED_OWN,
	/* between a VRF and the VPN, and of an EVPN route in a VRF */
	BGP_PNHT_COPY,
	BGP_PNHT_EVPN_IMPORT,
	/* of an EVPN route in the VPN table */
	BGP_PNHT_PROJECTION,
	BGP_PNHT_NETWORK,
	BGP_PNHT_REDISTRIBUTED,
	BGP_PNHT_AGGREGATE,
	/* any other of this router, for a lost prefix too */
	BGP_PNHT_OWN,
	BGP_PNHT_KINDS,
};

enum bgp_path_nht_table {
	BGP_PNHT_TABLE_UNICAST = 0,
	BGP_PNHT_TABLE_LABELED,
	BGP_PNHT_TABLE_VPN,
	/* EVPN routes whose next hop is tracked, and the others */
	BGP_PNHT_TABLE_EVPN,
	BGP_PNHT_TABLE_EVPN_OTHER,
	BGP_PNHT_TABLE_OTHER,
	BGP_PNHT_TABLES,
};

/* the first source of a copy's chain */
enum bgp_path_nht_source {
	BGP_PNHT_SOURCE_RECEIVED = 0,
	BGP_PNHT_SOURCE_ACCEPTED_OWN,
	BGP_PNHT_SOURCE_EVPN,
	BGP_PNHT_SOURCE_PROJECTION,
	/* of a unicast or labeled unicast table, and of the VPN table */
	BGP_PNHT_SOURCE_NETWORK,
	BGP_PNHT_SOURCE_VPN_NETWORK,
	BGP_PNHT_SOURCE_REDISTRIBUTED,
	BGP_PNHT_SOURCE_AGGREGATE,
	BGP_PNHT_SOURCES,
};

/* the entry the source of a copy holds */
enum bgp_path_nht_holds {
	BGP_PNHT_HOLDS_NONE = 0,
	BGP_PNHT_HOLDS_ADDRESS,
	BGP_PNHT_HOLDS_OTHER,
	BGP_PNHT_HOLDS
};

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
	BGP_PNHT_ASK_NO_WORD = 0,
	BGP_PNHT_ASK_NONE,
	/* its next hop, its source's, its prefix exactly */
	BGP_PNHT_ASK_NEXT_HOP,
	BGP_PNHT_ASK_SOURCE,
	BGP_PNHT_ASK_PREFIX,
	BGP_PNHT_ASKS,
};

struct bgp_path_nht_want {
	enum bgp_path_nht_ask ask;
	/* without an entry: the verdict, false for no word on it too */
	bool valid, says;
	/* with an entry: its next hops have to be connected */
	bool single_hop;
};

extern struct bgp_path_nht_want bgp_path_nht_want(const struct bgp_path_nht_facts *facts);

/* what a path does that holds one entry or none and wants one or none */
enum bgp_path_nht_do {
	BGP_PNHT_DO_NOTHING = 0,
	/* the entry it wants is there, and asks */
	BGP_PNHT_DO_FIND,
	BGP_PNHT_DO_ASK,
	/* the path goes from the list of the one to that of the other, or to none */
	BGP_PNHT_DO_MOVE,
	/* the entry it held goes, with its request, if nobody holds it */
	BGP_PNHT_DO_RELEASE,
	BGP_PNHT_DO_METRIC,
};

#define BGP_PNHT_ACTIONS 5
struct bgp_path_nht_step {
	enum bgp_path_nht_do actions[BGP_PNHT_ACTIONS];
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
extern struct bgp_path_nht_step bgp_path_nht_step(unsigned int holds, unsigned int wants,
						  bool asked);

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
extern struct bgp_nht_need bgp_nht_need(const struct bgp_nht_need_facts *facts);

/* The verdict on a path that holds an entry. */
extern bool bgp_path_nht_verdict(bool view, bool entry_valid);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_PATH_NHT_H */
