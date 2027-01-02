// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra next hop tracking header
 * Copyright (C) 2013 Cumulus Networks, Inc.
 */

#ifndef _ZEBRA_RNH_H
#define _ZEBRA_RNH_H

#include "prefix.h"
#include "vty.h"
#include "zebra/zebra_vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

extern void zebra_rnh_init(void);

/*
 * A client's question about a prefix is the pair of flags of its register:
 * four questions, one bit each.
 */
#define ZEBRA_RNH_QUESTIONS 4

static inline uint8_t zebra_rnh_question(bool connected, bool resolve_via_default)
{
	return 1 << ((connected ? 1 : 0) + (resolve_via_default ? 2 : 0));
}

/* What one client session has asked about one prefix of a VRF and SAFI */
struct zebra_rnh_asked {
	uint8_t registered; /* the questions registered */
	uint8_t last;	    /* one of them, if the session's last message was its register, or 0 */
};

enum zebra_rnh_ask_event {
	ZEBRA_RNH_ASK_REGISTER,
	ZEBRA_RNH_ASK_UNREGISTER,
	ZEBRA_RNH_ASK_EVENT_MAX,
};

enum zebra_rnh_ask_answer {
	ZEBRA_RNH_ANSWER_NONE,	 /* an unregister has no answer */
	ZEBRA_RNH_ANSWER_DIRECT, /* from the stored state of the one registration */
	ZEBRA_RNH_ANSWER_WHOLE,	 /* the whole prefix is evaluated by force */
};

struct zebra_rnh_ask_step {
	struct zebra_rnh_asked next;
	enum zebra_rnh_ask_answer answer;
};

/*
 * A register or an unregister of a question, for one session and one
 * prefix. A register that repeats the session's last message about the
 * prefix is answered directly. Every other register evaluates the whole
 * prefix, which also refreshes what else depends on it. An unregister ends
 * the question it names, if the session has it, and is the last message
 * whatever it names.
 */
extern struct zebra_rnh_ask_step zebra_rnh_ask_step(struct zebra_rnh_asked asked,
						    enum zebra_rnh_ask_event ev, uint8_t question);

/* An entry of the RIB, as far as it says something about the prefixes it covers */
struct zebra_rnh_entry {
	bool selected;	/* the RIB chose it */
	bool removed;	/* its owner took it back or sent another one, the RIB did not look yet */
	bool uninstall; /* the RIB has to take it from the dataplane then */
	bool queued;	/* the dataplane has a request for it and did not answer yet */
	bool installed; /* it is in the kernel */
	bool refused;	/* the kernel refused it, and has the route that it was to replace */
	bool lost;	/* the kernel lost the route that it had there, and took none since */
};

enum zebra_rnh_entry_word {
	ZEBRA_RNH_ENTRY_NOTHING, /* it is none: another entry can answer, or a covering route */
	ZEBRA_RNH_ENTRY_ANSWERS, /* its next hops are the answer */
	ZEBRA_RNH_ENTRY_SILENT,	 /* nothing can be said about what it covers */
	ZEBRA_RNH_ENTRY_KEPT,	 /* the kernel has the route of before, which zebra let go of */
};

/*
 * A route that is with the dataplane is no prefix without a route: the kernel
 * can have the entry it takes the place of all the time. The word comes with
 * the result, and every request has one: behind it the prefix is evaluated,
 * also when the entry is replaced or gone by then. An entry that goes is in the
 * kernel until the RIB looks at the prefix, and what the RIB sends then has a
 * result too.
 *
 * A route that took no other one's place is no route when the kernel refuses it.
 * A replacement that is refused leaves the route of before there, and that can
 * last: who was answered by it keeps the answer, and nobody else gets one.
 */
extern enum zebra_rnh_entry_word zebra_rnh_entry_word(const struct zebra_rnh_entry *entry);

/* What an evaluation of a registration found, and what the client knows */
struct zebra_rnh_look {
	bool resolved; /* a route answers */
	bool silent;   /* nothing can be said */
	bool kept;     /* the kernel has a route that zebra let go of */
	bool same;     /* and the client's last answer is that route */
	bool answered; /* the client's last answer is a route */
	bool owed;     /* an evaluation by force could say nothing */
	bool force;    /* this one is by force */
};

enum zebra_rnh_look_step {
	ZEBRA_RNH_LOOK_WAIT,	/* the client keeps its answer, by force it is owed one */
	ZEBRA_RNH_LOOK_NOTHING, /* no route, and it knows */
	ZEBRA_RNH_LOOK_COMPARE, /* it is told if something changed */
	ZEBRA_RNH_LOOK_TELL,	/* it is told */
	ZEBRA_RNH_LOOK_REPEAT,	/* it is told its last answer once more */
};

extern enum zebra_rnh_look_step zebra_rnh_look_step(const struct zebra_rnh_look *look);

/*
 * The result of a request for a route of the prefix. entry: of the entry that
 * zebra has now, not of one that it let go of since.
 */
extern void zebra_rnh_node_result(struct zebra_rnh_node *node, bool entry, bool taken);

/*
 * Whether the route may lead to a gateway (ZEBRA_FLAG_GATEWAY_SOURCE). Of a
 * route of bgpd that no session sent to this zebra, nobody told it.
 */
extern enum zapi_nht_source zebra_rnh_source(const struct route_node *rn,
					     const struct route_entry *re);

/*
 * The registration of a prefix by a client session, NULL for the
 * pseudowires: one per question. zebra_add_rnh() finds or makes it.
 */
extern struct rnh *zebra_add_rnh(struct prefix *p, vrf_id_t vrfid, safi_t safi,
				 struct zserv *client, bool connected, bool resolve_via_default);
extern struct rnh *zebra_lookup_rnh(struct prefix *p, vrf_id_t vrfid, safi_t safi,
				    struct zserv *client, bool connected, bool resolve_via_default);
/*
 * The session's message about a question of the prefix, noted on its
 * registrations: which of them it asked last. A register's is noted once
 * its registration exists, an unregister's before it goes. Returns how the
 * message is answered.
 */
extern enum zebra_rnh_ask_answer zebra_rnh_ask(struct prefix *p, vrf_id_t vrfid, safi_t safi,
					       const struct zserv *client,
					       enum zebra_rnh_ask_event ev, bool connected,
					       bool resolve_via_default);
extern void zebra_free_rnh(struct rnh *rnh);
extern void zebra_rnh_node_cleanup(struct route_node *node);
extern void zebra_add_rnh_client(struct rnh *rnh, struct zserv *client, struct zebra_vrf *zvrf);

/* Callback function for iterating through RNHs for a prefix.
 * Return non-zero to stop iteration early.
 */
typedef int (*rnh_iter_cb)(struct rnh *rnh, void *ctx);

/* Iterate through all RNHs registered for a given prefix.
 * Returns number of RNHs processed.
 */
extern int zebra_rnh_iterate_prefix(struct prefix *p, vrf_id_t vrfid, safi_t safi, rnh_iter_cb cb,
				    void *ctx);
extern int zebra_send_rnh_update(struct rnh *rnh, struct zserv *client, vrf_id_t vrf_id,
				 uint32_t srte_color, enum zapi_nht_producer producer);
extern struct stream *zebra_rnh_answer_encode(const struct rnh *rnh, vrf_id_t vrf_id,
					      uint32_t srte_color, enum zapi_nht_producer producer);
extern void zebra_rnh_answer_header(struct stream *s, const struct rnh *rnh,
				    enum zapi_nht_producer producer);
extern void zebra_rnh_register_set(struct rnh *rnh, uint64_t id);
extern void zebra_register_rnh_pseudowire(vrf_id_t vrf_id, struct zebra_pw *pw, bool *nht_exists);
extern void zebra_deregister_rnh_pseudowire(vrf_id_t vrf_id, struct zebra_pw *pw);
extern void zebra_remove_rnh_client(struct rnh *rnh, struct zserv *client);
extern void zebra_evaluate_rnh(struct zebra_vrf *zvrf, afi_t afi, int force,
			       const struct prefix *p, safi_t safi);
/*
 * Every registration of every VRF is evaluated, and who is answered otherwise
 * hears it. Which one a group concerns cannot be told by where it resolves now:
 * the member that it has left can be one that goes through the tracked address.
 */
extern void zebra_rnh_look_at_all(void);
extern void zebra_print_rnh_table(vrf_id_t vrfid, afi_t afi, safi_t safi,
				  struct vty *vty, const struct prefix *p,
				  struct json_object *json);

/*
 * Whether next hops of the family resolve through the default route in the
 * VRF: its resolve-via-default leaf, unset the active profile's value.
 */
extern bool rnh_resolve_via_default(const struct zebra_vrf *zvrf, int family);
/*
 * The leaf written (ON, OFF) or deleted (UNSET): next hops and routes
 * follow at the end of the transaction.
 */
extern void rnh_resolve_via_default_set(struct zebra_vrf *zvrf, afi_t afi,
					enum zebra_rnh_default_route setting);
/* A new VRF: what its next hops are evaluated with from now on. */
extern void rnh_resolve_via_default_init(struct zebra_vrf *zvrf);

extern bool rnh_nexthop_valid(const struct route_entry *re,
			      const struct nexthop *nh);

void show_nexthop_json_helper(struct json_object *json_nexthop, const struct nexthop *nexthop,
			      const struct route_node *rn, const struct route_entry *re,
			      bool brief);
void show_route_nexthop_helper(struct vty *vty, const struct route_node *rn,
			       const struct route_entry *re,
			       const struct nexthop *nexthop);

#ifdef __cplusplus
}
#endif

#endif /*_ZEBRA_RNH_H */
