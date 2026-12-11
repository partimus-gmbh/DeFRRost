// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* the one owner of the RD indexes. */

#ifndef _FRR_BGP_RD_INDEX_H
#define _FRR_BGP_RD_INDEX_H

#include <stdbool.h>
#include <stdint.h>

/*
 * The RD indexes of the router: the assigned number of every auto RD
 * "router-id:index" (RFC 4364 4.2 type 1, RFC 7432 7.9) this router
 * derives. One index has one holder; this module is the only writer of
 * who holds what, and of who waits for which.
 *
 * - Dynamic holders: an instance of a classic bgpd (vrf_rd_id: the RD of
 *   its IP-VRF and its generated VPN RDs; a model instance derives
 *   neither and holds none), a VNI of a classic bgpd (rd_id), an ES
 *   fragment (rd_id, both modes). bgp_rd_index_alloc() gives the lowest index
 *   that is neither held, reserved nor waited for by a claim; a holder
 *   keeps its index until it releases it (no relocation: a generated VPN
 *   RD and an ES fragment RD never move under a holder).
 * - Claimed holders (model): an object of the tree whose auto RD uses a
 *   fixed index (rd auto-index, or the VNI). bgp_rd_index_claim() takes
 *   that index when it is free; when another holder sits on it, the claim
 *   fails and names that holder.
 * - Waiters: a holder that could not get its index waits for it here, an
 *   allocation for any index, a claim for the one it named. One wait per
 *   object: a later allocation or claim of the object replaces it, its
 *   success or its release (of any index, 0 included) ends it. Every
 *   release, and every change of the reservations, gives the free
 *   indexes to the waiters (bgp_rd_index_grant(), an event of bgpd's
 *   loop): a waiter for one index gets it when it is free, a waiter for
 *   any index the lowest one an allocation would give. The index is held
 *   for the waiter, then the grant function of its kind is called with
 *   it (bgp_rd_index_on_grant()): the holder takes it into its field and
 *   publishes what it holds back, without a configuration commit. A kind
 *   without a grant function keeps waiting. The order among waiters is
 *   the order they came in; no fairness is promised beyond it.
 * - Reservations (model): the indexes the tree's RDs use, set whole at
 *   the start of an apply from the final tree and again wherever the
 *   model recalculates its claims, from the final tree as well while an
 *   apply runs (bgp_rd_index_reserve_begin(),
 *   bgp_rd_index_reserve() per index, bgp_rd_index_reserve_end()). The
 *   dynamic allocation skips them. bgp_rd_index_reserve() names the holder
 *   already on the index, if any. Who is told of a release does not
 *   depend on them.
 * - Index 0 is never given: 0 in a holder's field means "no index", and
 *   such a holder derives no auto RD and originates nothing under one.
 */

enum bgp_rd_index_kind {
	BGP_RD_INDEX_INSTANCE = 1, /* struct bgp, vrf_rd_id */
	BGP_RD_INDEX_VNI,	   /* struct bgpevpn, rd_id */
	BGP_RD_INDEX_ES_FRAG,	   /* struct bgp_evpn_es_frag, rd_id */
	BGP_RD_INDEX_TREE,	   /* a bridge domain of the model's tree (claimed) */
	BGP_RD_INDEX_TREE_IPVRF,   /* an IP-VRF of the model's tree (claimed) */
	BGP_RD_INDEX_TEST,	   /* `test bgp rd-index` (a test hook) */
	BGP_RD_INDEX_KIND_MAX,
};

struct bgp_rd_index_holder {
	enum bgp_rd_index_kind kind;
	const void *object;
	/* true: given by bgp_rd_index_alloc() or a grant of any index; false: claimed */
	bool dynamic;
};

/* The highest index; 0 is never given. */
#define BGP_RD_INDEX_MAX UINT16_MAX

extern void bgp_rd_index_init(void);
extern void bgp_rd_index_finish(void);

/* The lowest index not held, not reserved and not waited for by a claim,
 * held by (kind, object) from now. false when none is left: *index is 0
 * then, the failure is logged and object waits for any index.
 */
extern bool bgp_rd_index_alloc(uint16_t *index, enum bgp_rd_index_kind kind, void *object);

/* Take index (1..BGP_RD_INDEX_MAX) for (kind, object). NULL on success or
 * when the object already holds it; else the holder that has it (nothing
 * changed but that object waits for index). An index 0 is refused with a
 * NULL holder: check the index first.
 */
extern const struct bgp_rd_index_holder *
bgp_rd_index_claim(uint16_t index, enum bgp_rd_index_kind kind, void *object);

/* object gives index back and stops waiting. Nothing is given back for
 * index 0 or for an index the object does not hold; the wait ends in any
 * case, so a holder freed while it waits calls this with its 0.
 */
extern void bgp_rd_index_release(uint16_t index, const void *object);

/* The holder of index, NULL when nobody holds it. */
extern const struct bgp_rd_index_holder *bgp_rd_index_holder(uint16_t index);

/* Whether object waits for an index; *index is the one it waits for, 0: any. */
extern bool bgp_rd_index_waiting(const void *object, uint16_t *index);

/* Reservations, set whole: begin drops every reservation; reserve adds
 * one and returns the holder on that index (NULL when free), which keeps
 * it; end gives what the set no longer reserves to the waiters.
 */
extern void bgp_rd_index_reserve_begin(void);
extern const struct bgp_rd_index_holder *bgp_rd_index_reserve(uint16_t index);
extern void bgp_rd_index_reserve_end(void);
extern bool bgp_rd_index_reserved(uint16_t index);

/*
 * The holder kind's function for a waiter that got index, which is held
 * for object already. One per kind; NULL removes it.
 */
typedef void (*bgp_rd_index_grant_fn)(void *object, uint16_t index);
extern void bgp_rd_index_on_grant(enum bgp_rd_index_kind kind, bgp_rd_index_grant_fn fn);

/*
 * The free indexes to the waiters, now. bgpd runs it as an event after
 * every release and every change of the reservations, while someone
 * waits; a program without bgpd's loop calls it itself.
 */
extern void bgp_rd_index_grant(void);

/* The hidden commands `test bgp rd-index ...` (ENABLE_NODE), in a development build. */
extern void bgp_rd_index_vty_init(void);

#endif /* _FRR_BGP_RD_INDEX_H */
