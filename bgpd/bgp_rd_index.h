// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* the one owner of the RD indexes. */

#ifndef _FRR_BGP_RD_INDEX_H
#define _FRR_BGP_RD_INDEX_H

#include <stdbool.h>
#include <stdint.h>

#include "prefix.h"

struct bgp;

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
	BGP_RD_INDEX_VNI,	   /* struct evpn_bd, rd_id */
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

/*
 * The numbers of all RDs "router-id:number" of this router from one pass,
 * without I/O. The functions know no object and keep nothing from one run
 * to the next: the answer follows from the wants alone.
 */

enum bgp_rd_want_kind {
	/* router-id:number of a bridge domain or an IP-VRF */
	BGP_RD_WANT_AUTOMATIC = 1,
	/* an RD the operator wrote for one of these */
	BGP_RD_WANT_CONFIGURED,
	/* a fragment of a local Ethernet segment */
	BGP_RD_WANT_FRAGMENT,
};

struct bgp_rd_want {
	enum bgp_rd_want_kind kind;
	/* the number it needs, of a fragment the one it has. 0: none */
	uint16_t number;
	/* of a fragment: the number of its own, not 0. Its search begins there */
	uint16_t start;
};

enum bgp_rd_status {
	/* every number is taken (a fragment only) */
	BGP_RD_NONE_FREE = 0,
	/* it has bgp_rd_answer.number */
	BGP_RD_GIVEN,
	/* a configured RD that is none of router-id:number: it is held */
	BGP_RD_NOT_NEEDED,
	/* the want at bgp_rd_answer.holder, automatic or configured, has the number */
	BGP_RD_TAKEN,
	/* no router ID is known: no automatic RD, no RD of a fragment */
	BGP_RD_NO_ROUTER_ID,
	/* an automatic RD without a number of 1 to 65535 */
	BGP_RD_NO_NUMBER,
};

struct bgp_rd_answer {
	enum bgp_rd_status status;
	uint16_t number;
	unsigned int holder;
};

/* What an object that follows its answer does with its routes. */
enum bgp_rd_act {
	BGP_RD_ACT_NOTHING = 0,
	/* withdraw them under the RD before */
	BGP_RD_ACT_LEAVE,
	/* originate them under the RD now */
	BGP_RD_ACT_ENTER,
	/* the one, then the other */
	BGP_RD_ACT_MOVE,
};

/*
 * The want of a bridge domain or an IP-VRF: number is that of an automatic
 * RD (auto-index or the VNI), rd the configured one. A configured RD needs
 * a number only where it is router-id:number itself.
 */
extern struct bgp_rd_want bgp_rd_want_of(bool automatic, uint32_t number,
					 const struct prefix_rd *rd, struct in_addr router_id);

/*
 * One answer per want, no number (1 to max) twice.
 *
 * The configuration comes first, automatic before configured, so its answers
 * do not depend on the fragments. Of two that need one number the first in
 * the array has it.
 *
 * Then the fragments, in the order of the array. A fragment holds its start
 * when the number it has is its start.
 * - One that holds its start keeps it, unless the configuration has it.
 * - One that needs a number, because it has none or lost it to one of those
 *   before, gets its start, unless the configuration or a fragment with the
 *   same start has it. A displaced fragment on that number loses it.
 * - A displaced one that did not lose its number stays there, also when its
 *   start is free again.
 * - The others get the first free number from their start upwards, behind
 *   max from 1 on.
 * So a fragment has its own start whatever came before it, unless the
 * configuration or an equal start has it.
 */
extern void bgp_rd_assign(const struct bgp_rd_want *wants, struct bgp_rd_answer *answers,
			  unsigned int count, bool router_id_known, uint16_t max);

/* The RDs are compared whole: the address can change under the same number. */
extern enum bgp_rd_act bgp_rd_step(bool was_held, const struct prefix_rd *before, bool is_held,
				   const struct prefix_rd *now);

/*
 * Whether a fragment has an RD at all: its segment is local, EVPN is on, and
 * the segment's table belongs to the instance that runs EVPN.
 */
extern bool bgp_rd_frag_entitled(bool local, bool evpn_on, const struct bgp *table,
				 const struct bgp *evpn);

/* Why an object with the answer status originates nothing, as shown. */
extern const char *bgp_rd_none_text(enum bgp_rd_status status);

/* The hidden commands `test bgp rd-index ...` (ENABLE_NODE), in a development build. */
extern void bgp_rd_index_vty_init(void);

#endif /* _FRR_BGP_RD_INDEX_H */
