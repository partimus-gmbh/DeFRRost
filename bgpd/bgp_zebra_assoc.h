// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * The association of a BGP instance with zebra: the instance, the VRF id
 * it had when the association opened and one connection. It owns a
 * 64-bit lifetime id, carried by every next-hop register and unregister
 * it sends and echoed by zebra in every answer. An answer whose id has
 * ended is not applied.
 *
 * It also owns the instance's requests. What a next-hop cache entry asks
 * zebra is a question: a prefix, whether a connected route has to resolve
 * it, whether the default route may. A request is one question with the
 * number of entries that hold it and whether it was sent under the living
 * id. Holders are counted in every state of the association, sent is set
 * only while it lives.
 *
 * The transition is two pure functions: the decision before a send and
 * the commit after it. bgp_zebra_assoc_commit_question() is the only
 * writer of an association, of its requests, of the id counter and of the
 * index of living ids. What an entry asks, what it does when it asks and
 * whether it takes an answer are pure functions as well.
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

/* The state as the transition sees it: the association and the request in hand */
struct bgp_zebra_assoc_at {
	enum bgp_zebra_assoc_state state;
	uint32_t holders; /* entries that hold the request, 0 without a request in hand */
	bool sent;	  /* registered under the living id and not unregistered since */
};

enum bgp_zebra_assoc_event {
	BGP_ZA_OPEN,	     /* the instance's register call */
	BGP_ZA_HOLD,	     /* an entry takes the request */
	BGP_ZA_REGISTER,     /* a register of the request's question */
	BGP_ZA_RELEASE,	     /* an entry leaves the request */
	BGP_ZA_UNREGISTER,   /* an unregister of a question nobody holds */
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
	BGP_ZA_SEND, /* a register, a last release's unregister or a cancellation's */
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

/*
 * A request is in the table while it has a holder or is sent. id_ended
 * clears sent on every request of the association and leaves its holders.
 */
struct bgp_zebra_assoc_step {
	struct bgp_zebra_assoc_at next;
	bool id_opened;
	bool id_ended;
	bool error;
};

/*
 * HOLD adds one holder and sends nothing. REGISTER sends while LIVING and
 * is refused otherwise. RELEASE takes one holder and sends the unregister
 * exactly when it was the last one of a sent request; the request then
 * goes, whatever the result.
 */
extern enum bgp_zebra_assoc_decision bgp_zebra_assoc_decide(const struct bgp_zebra_assoc_at *at,
							    enum bgp_zebra_assoc_event ev,
							    const struct bgp_zebra_assoc_ctx *ctx);
extern struct bgp_zebra_assoc_step bgp_zebra_assoc_commit(const struct bgp_zebra_assoc_at *at,
							  enum bgp_zebra_assoc_event ev,
							  const struct bgp_zebra_assoc_ctx *ctx,
							  enum bgp_zebra_assoc_result result);

/* An answer is applied unless its id is nonzero and not living */
extern bool bgp_nht_answer_check(uint64_t id, bool living);

/* What an entry asks zebra; two questions of one prefix are two registrations */
struct bgp_nht_question {
	struct prefix prefix;
	bool connected;
	bool resolve_via_default;
};

/* What decides an entry's question. A view's entry has none and is not asked about. */
struct bgp_nht_entry_facts {
	bool scoped;	  /* it has an interface index: tracked by interface events */
	bool unspecified; /* its prefix is the unspecified host address */
	bool import;	  /* it is in the import check table: a network's entry */
	bool connected;	  /* BGP_NEXTHOP_CONNECTED */
	bool exact;	  /* BGP_STATIC_ROUTE_EXACT_MATCH */
};

/*
 * The question of an entry for the prefix p, false when it has none: an
 * entry with an interface index, and a next hop that is the unspecified
 * address. q gets the prefix with its mask applied.
 */
extern bool bgp_nht_question(const struct bgp_nht_entry_facts *facts, const struct prefix *p,
			     struct bgp_nht_question *q);

/* The entry an answer was found for */
struct bgp_nht_taker {
	bool same_question; /* its question is the answered one */
	bool import;	    /* it is in the import check table */
	bool gateway;	    /* it tracks a gateway address of EVPN */
	uint32_t color;
};

/*
 * An entry takes the answers to its own question: of its own color, and
 * as a colored next hop also the colorless ones, because zebra answers
 * nothing for a policy that does not exist.
 */
extern bool bgp_nht_answer_takes(const struct bgp_nht_taker *taker, uint32_t answer_color);

enum bgp_nht_holds {
	BGP_NHT_HOLDS_NOTHING,
	BGP_NHT_HOLDS_ITS_QUESTION, /* the request of its present question */
	BGP_NHT_HOLDS_ANOTHER,	    /* the request of a question it no longer has */
	BGP_NHT_HOLDS_MAX,
};

/* What an entry does when it asks, in this order */
struct bgp_nht_ask {
	bool hold;	    /* take the request of its question */
	bool send_register; /* of its question */
	bool release;	    /* the request it held before, whatever the register did */
	bool track_here;    /* mark it and schedule its first evaluation */
	bool marked;	    /* it stays marked */
	bool error;	    /* a change of question left the mark */
};

/*
 * An entry asks: which request it holds, whether it has a question,
 * whether it is tracked here by interface events, whether it is marked as
 * registered.
 */
extern struct bgp_nht_ask bgp_nht_ask_step(enum bgp_nht_holds holds, bool has_question,
					   bool tracked_here, bool marked);

/*
 * The mark after the step, result the outcome of its register,
 * BGP_ZA_NOT_SENT without one: an entry that asks is marked by a register
 * that was sent or buffered and by nothing else.
 */
extern bool bgp_nht_ask_marks(const struct bgp_nht_ask *ask, enum bgp_zebra_assoc_result result);

PREDECL_RBTREE_UNIQ(bgp_nht_requests);
PREDECL_HASH(bgp_zebra_assoc_ids);

struct bgp_nht_request {
	struct bgp_nht_requests_item item;
	struct bgp_nht_question question;
	uint32_t holders;
	bool sent;
};

struct bgp_zebra_assoc {
	enum bgp_zebra_assoc_state state;
	/* while LIVING: the id, the VRF id and the connection recorded */
	uint64_t id;
	vrf_id_t vrf_id;
	uint32_t conn;
	/* by prefix, connected, resolve-via-default */
	struct bgp_nht_requests_head requests;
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
/* An association that is not LIVING goes, without a request left */
extern void bgp_zebra_assoc_fini(struct bgp_zebra_assoc *a);

/* The request of a question, NULL when nobody holds it and it is not sent */
extern const struct bgp_nht_request *bgp_zebra_assoc_request(const struct bgp_zebra_assoc *a,
							     const struct bgp_nht_question *q);
extern void bgp_zebra_assoc_requests_each(const struct bgp_zebra_assoc *a,
					  void (*fn)(const struct bgp_nht_request *request,
						     void *arg),
					  void *arg);
/* How many requests are sent */
extern size_t bgp_zebra_assoc_sent_size(const struct bgp_zebra_assoc *a);
extern struct bgp_zebra_assoc_at bgp_zebra_assoc_at(const struct bgp_zebra_assoc *a,
						    const struct bgp_nht_question *q);

/*
 * The decision before a send, q the question in hand. A hold, a register,
 * a release and an unregister need it and are an error without it; every
 * other event takes it or NULL.
 */
extern enum bgp_zebra_assoc_decision
bgp_zebra_assoc_decide_question(const struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
				const struct bgp_nht_question *q,
				const struct bgp_zebra_assoc_ctx *ctx);

/*
 * Commit an event to the association, q the question in hand as for the
 * decision, and vrf_id and conn the record an OPEN takes. Returns the
 * question's request as it is after the event, NULL when there is none:
 * the pointer is good while an entry holds the request. A transition the
 * commit calls an error asserts, and so does an event without the
 * question it needs.
 */
extern struct bgp_nht_request *bgp_zebra_assoc_commit_question(
	struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev, const struct bgp_nht_question *q,
	const struct bgp_zebra_assoc_ctx *ctx, enum bgp_zebra_assoc_result result, vrf_id_t vrf_id,
	uint32_t conn);

/*
 * The message of a SEND for the question q, never NULL: the recorded VRF
 * id, the living id, the question's flags.
 */
extern void bgp_zebra_assoc_msg_question(const struct bgp_zebra_assoc *a,
					 enum bgp_zebra_assoc_event ev,
					 const struct bgp_nht_question *q,
					 struct bgp_zebra_assoc_msg *msg);

/*
 * The same for the prefix p, for a caller that registers without holding:
 * the question is (p, not connected, not via the default route), whatever
 * the flags of its register are. Only the message of a register takes the
 * caller's flags.
 */
extern bool bgp_zebra_assoc_sent_has(const struct bgp_zebra_assoc *a, const struct prefix *p);
extern enum bgp_zebra_assoc_decision
bgp_zebra_assoc_decide_on(const struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
			  const struct prefix *p, const struct bgp_zebra_assoc_ctx *ctx);
extern void bgp_zebra_assoc_commit_on(struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
				      const struct prefix *p, const struct bgp_zebra_assoc_ctx *ctx,
				      enum bgp_zebra_assoc_result result, vrf_id_t vrf_id,
				      uint32_t conn);
extern void bgp_zebra_assoc_msg(const struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
				const struct prefix *p, bool connected, bool resolve_via_default,
				struct bgp_zebra_assoc_msg *msg);

extern bool bgp_zebra_assoc_living(uint64_t id);

typedef enum bgp_zebra_assoc_result (*bgp_zebra_assoc_send_fn)(const struct bgp_zebra_assoc_msg *msg,
							       void *arg);

/*
 * The end of a LIVING association at an id change or at the instance's
 * end: while the recorded VRF id names the instance, one unregister per
 * sent request with its question's flags, in table order, until a send
 * fails; then the end, once, whatever the sends did. A request that is
 * not sent is passed over wherever it sorts. Holders do not change.
 */
extern void bgp_zebra_assoc_cancel(struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
				   const struct bgp_zebra_assoc_ctx *ctx,
				   bgp_zebra_assoc_send_fn send, void *arg);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_ZEBRA_ASSOC_H */
