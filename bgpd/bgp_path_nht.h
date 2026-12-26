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
	/* an import of an EVPN route, or a copy of one, has a gateway */
	bool gateway;
	/* of a received path, or of the source of a copy: */
	/* a link-local address in the global field, with the capability */
	bool untracked;
	/* a link-local address on the link of the session, which has none now */
	bool no_link;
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

/*
 * What decided a path that asks for no entry. An instance has a list of the
 * paths of each: no entry leads to them when this changes.
 */
enum bgp_path_nht_by {
	/* nothing that changes under the path */
	BGP_PNHT_BY_ITSELF = 0,
	/* the link or the capability of the neighbor: a list of its instance */
	BGP_PNHT_BY_NEIGHBOR,
	/* the import check: a list of the instance of the path's table */
	BGP_PNHT_BY_CHECK,
	BGP_PNHT_BYS,
};

struct bgp_path_nht_want {
	enum bgp_path_nht_ask ask;
	/* without an entry: the verdict, false for no word on it too */
	bool valid, says;
	enum bgp_path_nht_by by;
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
};

#define BGP_PNHT_ACTIONS 4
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

/*
 * What the question of a path depends on beside the path. It changes while the
 * path stays as it is, so the paths that read it are asked again.
 */
enum bgp_nht_input {
	/* of an instance: a network, or a route's own prefix, has to be in the RIB */
	BGP_NHT_INPUT_IMPORT_CHECK = 0,
	/* the next hops of a neighbor have to be connected */
	BGP_NHT_INPUT_CONNECTED,
	/* the interface of a session, and its link-local next hop capability */
	BGP_NHT_INPUT_LINK,
	BGP_NHT_INPUT_CAPABILITY,
	/* the neighbor is a reflector client */
	BGP_NHT_INPUT_CLIENT,
	BGP_NHT_INPUTS,
};

/* where the paths are that read an input */
/* on the entries of the instance of the neighbor, on those of link-local addresses alone */
#define BGP_NHT_READERS_ENTRIES	   (1U << 0)
#define BGP_NHT_READERS_LINK_LOCAL (1U << 1)
/* on an entry of any instance, whose address is their prefix */
#define BGP_NHT_READERS_OWN (1U << 2)
/* on none, on the lists of an instance */
#define BGP_NHT_READERS_BY_NEIGHBOR (1U << 3)
#define BGP_NHT_READERS_BY_CHECK    (1U << 4)

/* inputs: a bit each, 1 << enum bgp_nht_input. A network is not among the readers. */
extern unsigned int bgp_nht_input_readers(unsigned int inputs);

/* a path that was compared again because an input of its question changed */
struct bgp_path_nht_again_facts {
	/* the compare has a word on it */
	bool says;
	/* it is on an entry that has its answer, or on none */
	bool answered;
	/* the verdict now, and the one that is published */
	bool valid, was_valid;
	/* it is on another entry, or its link is another one */
	bool moved;
	/* dampening keeps it as history */
	bool history;
	/* a graceful restart kept it, and the neighbor has not sent it again */
	bool kept;
};

enum bgp_path_nht_again {
	BGP_PNHT_AGAIN_NOTHING = 0,
	BGP_PNHT_AGAIN_VALID,
	BGP_PNHT_AGAIN_INVALID,
	/* valid as before, over something else */
	BGP_PNHT_AGAIN_INSTALL,
	/* its next hop does not count, so the restart does not keep it */
	BGP_PNHT_AGAIN_END,
	BGP_PNHT_AGAINS,
};

/*
 * What becomes of the path. An entry without an answer says nothing yet: the
 * path stays as it is published, and the answer decides for every path of the
 * entry.
 */
extern enum bgp_path_nht_again bgp_path_nht_again(const struct bgp_path_nht_again_facts *facts);

/* a path on an entry that an answer came for, or a setting that decides on its paths */
struct bgp_path_answer_facts {
	/* it is removed, or dampening keeps it as history */
	bool gone;
	/* the session of its neighbor is over, the clearing takes it */
	bool session_over;
	bool was_valid, valid;
	/* a graceful restart kept it, and the neighbor has not sent it again */
	bool kept;
	/* the entry is a gateway of the tenant, which can come back */
	bool gateway;
	/* what the answer changed: the ways, the metric */
	bool ways, metric;
	/* the path has a color of its own */
	bool color;
	/* what its export to the VPN reads: the metric, the ways for the label */
	bool export_reads_metric, export_reads_ways;
	/* it is a neighbor's VPN route, and the map of an import reads the metric */
	bool import_reads_metric;
};

/* installed and told again although it stays selected */
#define BGP_ANSWER_MARK (1U << 0)
/* a kept path goes, with all that was made of it, and nothing else is done */
#define BGP_ANSWER_END (1U << 1)
/* valid or no longer: the flag, the copies, the export, who listens */
#define BGP_ANSWER_VERDICT (1U << 2)
/* the export runs again, the import maps that read the metric do */
#define BGP_ANSWER_EXPORT      (1U << 3)
#define BGP_ANSWER_IMPORT_MAPS (1U << 4)
/* the destination selects */
#define BGP_ANSWER_SELECT (1U << 5)

/*
 * What becomes of the path. The imports of a VPN route are on entries of their
 * own: the answer is given to each, and to the route itself for its maps alone.
 */
extern unsigned int bgp_path_answer(const struct bgp_path_answer_facts *facts);

/* where the packets of a path go */
enum bgp_path_hop {
	/* to the next hop of its own attribute */
	BGP_PATH_HOP_OWN = 0,
	/* to its gateway in the tenant */
	BGP_PATH_HOP_GATEWAY,
	/* to the next hop of the path it was copied from first */
	BGP_PATH_HOP_SOURCE,
	/* to the device of the VRF of that path, which looks again */
	BGP_PATH_HOP_DEVICE,
};

struct bgp_path_hop_facts {
	/* a copy between a VRF and the VPN */
	bool leaked;
	bool gateway;
	/* an instance of this router exported it */
	bool local;
	/* its first source is an EVPN route, and it forwards by the L3VNI */
	bool evpn, by_evpn;
	/* its first source has no next hop: a network, an aggregate, a connected route */
	bool no_next_hop;
	/* accept-own admitted it: a VPN neighbor sent back what an instance of this router exported */
	bool accept_own;
};

/*
 * A copy goes where its first source goes. The next hop that a setting or a
 * route map gave it is what others are told, and nobody asks here what it is.
 */
extern enum bgp_path_hop bgp_path_hop(const struct bgp_path_hop_facts *facts);

/* what the entry says that a path is on */
enum bgp_path_entry_says {
	BGP_PATH_ENTRY_NOTHING = 0,
	/* its next hop */
	BGP_PATH_ENTRY_NEXT_HOP,
	/* that its prefix is in the RIB: the import check of a network */
	BGP_PATH_ENTRY_PREFIX,
	/* that its SID is reachable */
	BGP_PATH_ENTRY_SID,
};

/* The address of the path's next hop is that of its entry, else it is in the attribute. */
extern bool bgp_path_entry_has_hop(enum bgp_path_entry_says says);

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
