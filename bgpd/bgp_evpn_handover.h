// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the nodes of a single-active Ethernet segment say of an EVI in their
 * Ethernet A-D per EVI routes, for the handover of the EVI between them
 * (lib/evpn_handover.h).
 *
 * Each local EVI of a local single-active segment has a record. It has two
 * halves:
 * - What this node says. The pass of the election writes it, and the route is
 *   sent anew behind that pass. It says what stands: that this node is open
 *   (its last word to zebra), that it is the elected backup, and the number of
 *   the EVI. Nobody may take "not open" for a closed port: the word is on its
 *   way to zebra, no more.
 * - What the others say: the members by their next hop, and under each one
 *   contribution for each path of an Ethernet A-D per EVI route that is in the
 *   global table, of any peer, AddPath id and RD, whether its next hop resolves
 *   or not. The import pass alone writes and ends contributions
 *   (EVPN_IMPORT_MEMBER).
 *
 * Nothing decides by a record yet. It is shown.
 *
 * A contribution holds no lock on its path. It ends with it: the path leaves
 * the table by way of a pass that ends all it has (bgp_rib_remove(),
 * bgp_copy_reap()).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_EVPN_HANDOVER_H
#define _FRR_BGP_EVPN_HANDOVER_H

#include "lib/evpn_handover.h"
#include "lib/ipaddr.h"
#include "lib/json.h"
#include "lib/prefix.h"

struct bgp;
struct bgp_evpn_es;
struct bgp_evpn_es_evi;
struct bgp_evpn_handover;
struct bgp_path_info;
struct evpn_bd;
struct vty;

/* What this node says. */

/*
 * The EVI is about to have its route settled: its record begins or ends with that. stays:
 * the local half of the EVI does not end.
 */
extern void bgp_evpn_handover_settle(struct bgp_evpn_es_evi *es_evi, bool stays);
/* The EVI is freed, whatever its state. */
extern void bgp_evpn_handover_evi_ends(struct bgp_evpn_es_evi *es_evi);
/* The mode of es is another one than its records are for: each EVI of it is to be settled. */
extern bool bgp_evpn_handover_mode_moved(const struct bgp_evpn_es *es);
/*
 * The communities that the route of the EVI has for the others, in octets. 0: none, the
 * segment is not single-active.
 */
extern size_t bgp_evpn_handover_said(const struct bgp_evpn_es_evi *es_evi,
				     uint8_t out[EVPN_HO_WIRE_OCTETS]);

/*
 * From within the pass of the election. Both only mark: the routes go out in an event of
 * their own, one for each EVI however often it was marked.
 */
/* zebra was told whether the EVI is open */
extern void bgp_evpn_handover_told(struct bgp_evpn_es_evi *es_evi, bool open);
/* the EVI has the number v, and this node is its backup or not */
extern void bgp_evpn_handover_elected(struct bgp_evpn_es_evi *es_evi, uint32_t v, bool backup);

/* What the others say. For the import pass. */

/*
 * Calls want for each record of an EVI in bgp that the path, of a route with the key evp, is
 * a word for, some of them more than once. next_hop is the node that says it. A path speaks
 * for each EVI of the segment that takes it by its route targets, but for one that names an
 * EVI which is at the segment here: it speaks for that one alone.
 */
extern void bgp_evpn_handover_wants(struct bgp *bgp, const struct prefix_evpn *evp,
				    const struct bgp_path_info *path,
				    void (*want)(void *arg, struct bgp_evpn_handover *record,
						 const struct ipaddr *next_hop),
				    void *arg);

/* The path says something to the record, for the first time or anew. */
extern void bgp_evpn_handover_write(struct bgp_evpn_handover *record, struct bgp_path_info *path,
				    const struct ipaddr *next_hop);
/* What the path said to the record as the node next_hop ends. Without it nothing is done. */
extern void bgp_evpn_handover_end(struct bgp_evpn_handover *record,
				  const struct bgp_path_info *path, const struct ipaddr *next_hop);

/* The contributions of a path, for a loop. NULL behind the last. */
struct bgp_evpn_handover_word;
extern const struct bgp_evpn_handover_word *
bgp_evpn_handover_of_path(const struct bgp_path_info *path,
			  const struct bgp_evpn_handover_word *after);
extern struct bgp_evpn_handover *
bgp_evpn_handover_word_record(const struct bgp_evpn_handover_word *word);
extern const struct ipaddr *
bgp_evpn_handover_word_next_hop(const struct bgp_evpn_handover_word *word);

/*
 * The EVI imports by other route targets. Its segments ask all paths again, in one event for
 * all that changes in this turn, and in front of whoever reads a record before that.
 */
extern void bgp_evpn_handover_targets_changed(struct evpn_bd *bd);
/* The same for the address of this node at the segment: a path with it is no other node's. */
extern void bgp_evpn_handover_address_changed(const struct bgp_evpn_es *es);

/* The shows, of one EVI and of one segment. json: NULL for text. */
extern void bgp_evpn_handover_evi_show(struct vty *vty, struct bgp_evpn_es_evi *es_evi,
				       json_object *json);
extern void bgp_evpn_handover_es_show(struct vty *vty, struct bgp_evpn_es *es, json_object *json);

#endif /* _FRR_BGP_EVPN_HANDOVER_H */
