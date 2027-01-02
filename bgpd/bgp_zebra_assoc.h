// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * The association of a BGP instance with zebra: the instance, the VRF id
 * it had when the association opened and one connection. It owns a
 * 64-bit lifetime id, carried by every next-hop register and unregister
 * it sends and echoed by zebra in every answer, and the set of prefixes
 * it registered. An answer whose id has ended is not applied.
 *
 * The transition is two pure functions: the decision before a send and
 * the commit after it. bgp_zebra_assoc_commit_on() is the only writer of
 * an association, of the id counter and of the index of living ids.
 */
#ifndef _FRR_BGP_ZEBRA_ASSOC_H
#define _FRR_BGP_ZEBRA_ASSOC_H

#include "lib/prefix.h"
#include "lib/typesafe.h"

#ifdef __cplusplus
extern "C" {
#endif

enum bgp_zebra_assoc_state {
	BGP_ZEBRA_ASSOC_NONE,
	BGP_ZEBRA_ASSOC_LIVING,
	BGP_ZEBRA_ASSOC_ENDED,
};

/* The state as the transition sees it: LIVING by the prefix in hand */
enum bgp_zebra_assoc_at {
	BGP_ZA_NONE,
	BGP_ZA_LIVING_OUT, /* the prefix in hand is not in the sent set */
	BGP_ZA_LIVING_IN,  /* the prefix in hand is in the sent set */
	BGP_ZA_ENDED,
	BGP_ZA_AT_MAX,
};

enum bgp_zebra_assoc_event {
	BGP_ZA_OPEN,	     /* the instance's register call */
	BGP_ZA_REGISTER,     /* an entry's register */
	BGP_ZA_UNREGISTER,   /* an entry's unregister */
	BGP_ZA_ID_CHANGE,    /* the instance's VRF id is written anew */
	BGP_ZA_INSTANCE_END, /* the instance is deleted */
	BGP_ZA_CONN_DOWN,    /* the disconnect callback */
	BGP_ZA_CONN_UP,	     /* the connect callback, before its replay */
	BGP_ZA_EVENT_MAX,
};

struct bgp_zebra_assoc_ctx {
	bool connected;	  /* the zebra socket is open */
	bool known;	  /* the instance is known to zebra */
	bool named;	  /* lib's id table gives the recorded VRF id to the instance */
	bool same_record; /* OPEN's VRF id and connection are the recorded ones */
};

enum bgp_zebra_assoc_decision {
	BGP_ZA_NOTHING,
	BGP_ZA_SEND, /* a register, an unregister or a cancellation's unregister */
	BGP_ZA_REFUSE,
	BGP_ZA_ERROR,
};

enum bgp_zebra_assoc_result {
	BGP_ZA_NOT_SENT,
	BGP_ZA_OK,
	BGP_ZA_BUFFERED,
	BGP_ZA_FAILED,
	BGP_ZA_RESULT_MAX,
};

enum bgp_zebra_assoc_set_change {
	BGP_ZA_SET_KEEP,
	BGP_ZA_SET_ADD,
	BGP_ZA_SET_REMOVE,
	BGP_ZA_SET_EMPTY,
};

struct bgp_zebra_assoc_step {
	enum bgp_zebra_assoc_at next;
	bool id_opened;
	bool id_ended;
	enum bgp_zebra_assoc_set_change set;
	bool error;
};

extern enum bgp_zebra_assoc_decision bgp_zebra_assoc_decide(enum bgp_zebra_assoc_at at,
							    enum bgp_zebra_assoc_event ev,
							    const struct bgp_zebra_assoc_ctx *ctx);
extern struct bgp_zebra_assoc_step bgp_zebra_assoc_commit(enum bgp_zebra_assoc_at at,
							  enum bgp_zebra_assoc_event ev,
							  const struct bgp_zebra_assoc_ctx *ctx,
							  enum bgp_zebra_assoc_result result);

/* An answer is applied unless its id is nonzero and not living */
extern bool bgp_nht_answer_check(uint64_t id, bool living);

PREDECL_RBTREE_UNIQ(bgp_zebra_assoc_sent);
PREDECL_HASH(bgp_zebra_assoc_ids);

struct bgp_zebra_assoc {
	enum bgp_zebra_assoc_state state;
	/* while LIVING: the id, the VRF id and the connection recorded */
	uint64_t id;
	vrf_id_t vrf_id;
	uint32_t conn;
	/* the prefixes registered and not unregistered since, zebra's mask */
	struct bgp_zebra_assoc_sent_head sent;
	struct bgp_zebra_assoc_ids_item ids_item;
};

/* What one SEND puts on the wire */
struct bgp_zebra_assoc_msg {
	int command; /* ZEBRA_NEXTHOP_REGISTER or ZEBRA_NEXTHOP_UNREGISTER */
	vrf_id_t vrf_id;
	uint64_t id;
	struct prefix prefix;
	bool connected;
	bool resolve_via_default;
};

extern void bgp_zebra_assoc_init(struct bgp_zebra_assoc *a);
/* An association that is not LIVING releases its set */
extern void bgp_zebra_assoc_fini(struct bgp_zebra_assoc *a);

extern enum bgp_zebra_assoc_at bgp_zebra_assoc_at(const struct bgp_zebra_assoc *a,
						  const struct prefix *p);
extern bool bgp_zebra_assoc_sent_has(const struct bgp_zebra_assoc *a, const struct prefix *p);
extern size_t bgp_zebra_assoc_sent_size(const struct bgp_zebra_assoc *a);

/*
 * The decision before a send, p the prefix in hand. A register and an
 * unregister need it and are an error without it; every other event
 * takes it or NULL.
 */
extern enum bgp_zebra_assoc_decision
bgp_zebra_assoc_decide_on(const struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
			  const struct prefix *p, const struct bgp_zebra_assoc_ctx *ctx);

/*
 * Commit an event to the association, p the prefix in hand as for the
 * decision, and vrf_id and conn the record an OPEN takes. A transition
 * the commit calls an error asserts, and so does a register or an
 * unregister without its prefix.
 */
extern void bgp_zebra_assoc_commit_on(struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
				      const struct prefix *p, const struct bgp_zebra_assoc_ctx *ctx,
				      enum bgp_zebra_assoc_result result, vrf_id_t vrf_id,
				      uint32_t conn);

/*
 * The message of a SEND for the prefix p, never NULL: the recorded VRF
 * id and the living id, the caller's flags for a register, zero for an
 * unregister.
 */
extern void bgp_zebra_assoc_msg(const struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
				const struct prefix *p, bool connected, bool resolve_via_default,
				struct bgp_zebra_assoc_msg *msg);

extern bool bgp_zebra_assoc_living(uint64_t id);

typedef enum bgp_zebra_assoc_result (*bgp_zebra_assoc_send_fn)(const struct bgp_zebra_assoc_msg *msg,
							       void *arg);

/*
 * The end of a LIVING association at an id change or at the instance's
 * end: while the recorded VRF id names the instance, one unregister per
 * prefix of the set, in set order, until a send fails; then the end,
 * once, whatever the sends did. Nothing else changes.
 */
extern void bgp_zebra_assoc_cancel(struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
				   const struct bgp_zebra_assoc_ctx *ctx,
				   bgp_zebra_assoc_send_fn send, void *arg);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_ZEBRA_ASSOC_H */
