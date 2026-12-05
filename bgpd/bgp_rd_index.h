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
 * who holds what.
 *
 * - Dynamic holders (both modes): an instance (vrf_rd_id: the RD of its
 *   IP-VRF and its generated VPN RDs), a VNI of a classic bgpd (rd_id),
 *   an ES fragment (rd_id). bgp_rd_index_alloc() gives the lowest index
 *   that is neither held nor reserved; a holder keeps its index until it
 *   releases it (no relocation: a generated VPN RD and an ES fragment RD
 *   never move under a holder).
 * - Claimed holders (model): an object of the tree whose auto RD uses a
 *   fixed index (rd auto-index, or the VNI). bgp_rd_index_claim() takes
 *   that index when it is free; when another holder sits on it, the claim
 *   fails and names that holder (the object stays unpublished).
 * - Reservations (model): the indexes the final tree's auto RDs use, set
 *   at the start of an apply (bgp_rd_index_reserve_begin(), then
 *   bgp_rd_index_reserve() per index). The dynamic allocation skips them.
 *   bgp_rd_index_reserve() names the holder already on the index, if any.
 * - Index 0 is never given: 0 in a holder's field means "no index".
 * - Exhaustion: bgp_rd_index_alloc() returns false and writes 0. A holder
 *   without an index derives no auto RD.
 * - The release of a reserved index calls the hook set with
 *   bgp_rd_index_on_release(), so the owner of the reservation can take
 *   it (under its own hold scope).
 */

enum bgp_rd_index_kind {
	BGP_RD_INDEX_INSTANCE = 1, /* struct bgp, vrf_rd_id */
	BGP_RD_INDEX_VNI,	   /* struct bgpevpn, rd_id */
	BGP_RD_INDEX_ES_FRAG,	   /* struct bgp_evpn_es_frag, rd_id */
	BGP_RD_INDEX_TREE,	   /* an object of the model's tree (claimed) */
};

struct bgp_rd_index_holder {
	enum bgp_rd_index_kind kind;
	const void *object;
	/* true: given by bgp_rd_index_alloc(); false: claimed */
	bool dynamic;
};

/* The highest index; 0 is never given. */
#define BGP_RD_INDEX_MAX UINT16_MAX

extern void bgp_rd_index_init(void);
extern void bgp_rd_index_finish(void);

/* The lowest index not held and not reserved, held by (kind, object) from
 * now. false when none is left: *index is 0 then, and the failure is
 * logged.
 */
extern bool bgp_rd_index_alloc(uint16_t *index, enum bgp_rd_index_kind kind, const void *object);

/* Take index (1..BGP_RD_INDEX_MAX) for (kind, object). NULL on success or
 * when the object already holds it; else the holder that has it (nothing
 * changed). An index 0 is refused with a NULL holder: check the index
 * first.
 */
extern const struct bgp_rd_index_holder *
bgp_rd_index_claim(uint16_t index, enum bgp_rd_index_kind kind, const void *object);

/* object gives index back. Nothing happens for index 0 or for an index the
 * object does not hold. A reserved index released calls the hook.
 */
extern void bgp_rd_index_release(uint16_t index, const void *object);

/* The holder of index, NULL when nobody holds it. */
extern const struct bgp_rd_index_holder *bgp_rd_index_holder(uint16_t index);

/* Reservations: begin drops every reservation; reserve adds one and
 * returns the holder on that index (NULL when free), which keeps it.
 */
extern void bgp_rd_index_reserve_begin(void);
extern const struct bgp_rd_index_holder *bgp_rd_index_reserve(uint16_t index);
extern bool bgp_rd_index_reserved(uint16_t index);

/* Called with a reserved index when its holder released it. One hook; NULL
 * removes it.
 */
typedef void (*bgp_rd_index_release_fn)(uint16_t index);
extern void bgp_rd_index_on_release(bgp_rd_index_release_fn fn);

#endif /* _FRR_BGP_RD_INDEX_H */
