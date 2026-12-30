// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VXLAN device's row of a MAC, decided without I/O.
 *
 * A MAC behind the network has two rows in the kernel, one in the bridge
 * and one in the VXLAN device. This is about the device's: where frames to
 * the MAC are sent, a VTEP or the group of a segment. Its key is the
 * device, the VNI and the MAC. It has no VLAN and no bridge.
 *
 * Three decisions, each a function of what it is given:
 *
 * - The wish. Each owner says what it knows about the key, a claim. One
 *   function makes the row that is wanted of all claims, or none.
 * - The operation. The dataplane thread brings the row to the wish with at
 *   most four messages, and each depends on the answers before it.
 * - The object. The main thread keeps one for each key with a row of zebra
 *   or with work left. It says when an operation is sent, and it keeps the
 *   last outcome. It has no wish of its own: the claims are read when an
 *   operation is sent.
 *
 * The table of zebra_evpn_fdb_obj.h holds the objects. It reads the claims,
 * sends and wakes up through the caller's functions.
 *
 * Times are microseconds of the monotonic clock.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_FDB_H
#define _ZEBRA_EVPN_FDB_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/ipaddr.h"

#include "zebra/zebra_evpn_fdb_obj.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- the wish ---- */

enum zfdb_dev_to {
	/* no destination: as a wish, no row */
	ZFDB_DEV_TO_NONE = 0,
	/* a VTEP */
	ZFDB_DEV_TO_ADDRESS,
	/* the group of a segment, by its number */
	ZFDB_DEV_TO_GROUP,
};

/* The row zebra wants. A field its destination does not use is zero */
struct zfdb_dev_wish {
	enum zfdb_dev_to to : 8;
	bool is_static;
	struct ipaddr vtep;
	uint32_t group;
};

/* Who says something about a key, the one that goes first in front */
enum zfdb_dev_owner {
	/* the L2 instance of the VNI, for a MAC of its table */
	ZFDB_DEV_OWNER_MAC = 0,
	/* the L3 instance of the VNI, for a router MAC */
	ZFDB_DEV_OWNER_ROUTER_MAC,
};

enum zfdb_dev_place {
	/* in no table, or neither here nor there */
	ZFDB_DEV_PLACE_NONE = 0,
	ZFDB_DEV_PLACE_REMOTE,
	ZFDB_DEV_PLACE_LOCAL,
};

/*
 * Where the frames for a host go that a peer has too, so that zebra writes
 * its rows. The question is asked when a row is computed, for the row of the
 * device and for that of the bridge alike, and nobody keeps the answer.
 */
enum zfdb_place_at {
	/* no port of the bridge is known for it, and no segment has it: no row */
	ZFDB_PLACE_NOWHERE = 0,
	/* on its port here */
	ZFDB_PLACE_PORT,
	/* behind the VXLAN device, with the other nodes of its segment */
	ZFDB_PLACE_NETWORK,
};

struct zfdb_place_facts {
	/* a route put it behind another node: no port here is asked for */
	bool remote;
	bool has_segment;
	/* the segment's port has its link and takes traffic */
	bool port_up;
	/* the port is known and in the instance's bridge, that of a segment in the VLAN too */
	bool port_in_bridge;
	/* the segment's group, and whether the kernel has it */
	bool group_active;
	uint32_t group;
};

struct zfdb_place {
	enum zfdb_place_at at;
	/* network: the group to send to, 0 if there is none */
	uint32_t group;
};

extern struct zfdb_place zfdb_place(const struct zfdb_place_facts *facts);

/*
 * What one owner knows, as its tables have it. zfdb_dev_wish() says what
 * follows, the reader of the tables decides nothing.
 */
struct zfdb_dev_claim {
	enum zfdb_dev_owner owner;
	/* the owner's device is this one, is on a bridge and has the VNI */
	bool bound;
	enum zfdb_dev_place place;
	/* remote: the route says that the MAC does not move */
	bool is_static;
	/* local: a peer of its segment has the MAC too */
	bool peer_static;
	/* local: it is a gateway's here */
	bool gateway;
	/* a duplicate that is held still */
	bool frozen;
	bool has_segment;
	/* of a segment, or local and static by a peer: where its frames go */
	struct zfdb_place goes;
	struct ipaddr vtep;
	uint32_t sequence;
};

/* The row that n claims about one key ask for together */
extern struct zfdb_dev_wish zfdb_dev_wish(const struct zfdb_dev_claim *claims, unsigned int n);

extern bool zfdb_dev_wish_same(const struct zfdb_dev_wish *a, const struct zfdb_dev_wish *b);

/* ---- the operation ---- */

enum zfdb_dev_row_state {
	ZFDB_DEV_ROW_DYNAMIC = 0,
	ZFDB_DEV_ROW_STATIC,
	/* permanent, zebra writes none */
	ZFDB_DEV_ROW_OTHER,
};

/* A row the kernel has */
struct zfdb_dev_row {
	bool extern_learn;
	bool sticky;
	enum zfdb_dev_row_state state;
	enum zfdb_dev_to to;
	struct ipaddr vtep;
	uint32_t group;
	/* it names a port, a VNI or a link other than the device's */
	bool own_path;
};

/* Whether the row has one of the two marks zebra gives its rows */
extern bool zfdb_dev_row_marked(const struct zfdb_dev_row *row);

/* Whether the row is what a put of the wish gives on an empty key */
extern bool zfdb_dev_row_as_wished(const struct zfdb_dev_row *row,
				   const struct zfdb_dev_wish *wish);

enum zfdb_dev_msg {
	/* no message: the operation has its result */
	ZFDB_DEV_MSG_END = 0,
	/* read the row by its key */
	ZFDB_DEV_MSG_LOOK,
	/* write the wish, only if the key has no row */
	ZFDB_DEV_MSG_CREATE,
	/* write the wish over the row */
	ZFDB_DEV_MSG_PUT,
	/* a delete without a destination: whatever row is there */
	ZFDB_DEV_MSG_DELETE,
};

/* The most messages one operation sends */
#define ZFDB_DEV_MSG_MAX 4

enum zfdb_dev_answer_kind {
	/* a write was taken */
	ZFDB_DEV_ANSWER_TAKEN = 0,
	/* a look found a row */
	ZFDB_DEV_ANSWER_ROW,
	/* the kernel's error, for a look also that there is no row */
	ZFDB_DEV_ANSWER_ERROR,
	/* no answer, or none that can be read */
	ZFDB_DEV_ANSWER_LOST,
};

struct zfdb_dev_answer {
	enum zfdb_dev_answer_kind kind;
	/* the errno of an error, or why an answer is lost, 0 if that is not known */
	int err;
	struct zfdb_dev_row row;
};

enum zfdb_dev_outcome {
	/* nothing was answered so far */
	ZFDB_DEV_OUTCOME_NONE = 0,
	/* the wished row is there */
	ZFDB_DEV_STANDS,
	/* no row was wished and none is there */
	ZFDB_DEV_NO_ROW,
	/* no row was wished, and the one that is there is not zebra's */
	ZFDB_DEV_LEFT,
	/* the kernel did not take the row, and none of zebra is there */
	ZFDB_DEV_REFUSED,
	/* what is there cannot be said */
	ZFDB_DEV_NOT_KNOWN,
	/* the kernel was not asked */
	ZFDB_DEV_NO_KERNEL,
};

struct zfdb_dev_result {
	enum zfdb_dev_outcome outcome : 8;
	/* a row without a mark of zebra was taken away for the wish */
	bool replaced;
	/* a neighbor's row was left, and the kernel asks its host */
	bool asked;
	/* the question of the wish has gone out, see zneigh_wish.question */
	bool questioned;
	/* it has not, and nothing the kernel tells will say so: it is due again */
	bool unasked;
	/* refused: the errno of the write. Not known: the last answer's or 0 */
	int err;
};

/* Whether an operation with this outcome is to be repeated */
extern bool zfdb_dev_failed(enum zfdb_dev_outcome outcome);

/* The name of an outcome, as the show has it */
extern const char *zfdb_dev_outcome_name(enum zfdb_dev_outcome outcome);

/* Where an operation is: the message that is out and why it was sent */
enum zfdb_dev_phase {
	ZFDB_DEV_PHASE_START = 0,
	/* the first message, on a key that may have a row */
	ZFDB_DEV_PHASE_CREATE_FIRST,
	/* before the wish is written */
	ZFDB_DEV_PHASE_LOOK,
	/* behind a first create that was refused */
	ZFDB_DEV_PHASE_LOOK_REFUSED,
	/* no row is wished */
	ZFDB_DEV_PHASE_LOOK_UNWANTED,
	ZFDB_DEV_PHASE_PUT,
	/* a row that a put cannot turn into the wish */
	ZFDB_DEV_PHASE_DELETE_OTHER,
	/* the old row behind a write that was refused */
	ZFDB_DEV_PHASE_DELETE_REFUSED,
	ZFDB_DEV_PHASE_DELETE_UNWANTED,
	/* on a key that was empty a message ago */
	ZFDB_DEV_PHASE_CREATE_EMPTY,
	ZFDB_DEV_PHASE_END,
};

struct zfdb_dev_operation {
	struct zfdb_dev_wish wish;
	/* the last operation on the key ended with zebra's row there */
	bool ours;
	enum zfdb_dev_phase phase;
	/* the row that was found has no mark of zebra */
	bool foreign;
	/* the errno of the write that was refused */
	int refused;
	struct zfdb_dev_result result;
};

/*
 * The next message of an operation. answer is that to the message before
 * and NULL for the first one. Behind ZFDB_DEV_MSG_END op->result is set.
 */
extern enum zfdb_dev_msg zfdb_dev_next(struct zfdb_dev_operation *op,
				       const struct zfdb_dev_answer *answer);

/* ---- the object ---- */

struct zfdb_dev_obj {
	union {
		struct zfdb_obj;
		struct zfdb_obj base;
	};
	/* the last operation sent ended with zebra's row there */
	bool ours;
	/* the last outcome */
	struct zfdb_dev_result last;
	/* the wish that was sent last */
	struct zfdb_dev_wish sent;
};

struct zfdb_dev_event {
	union {
		struct zfdb_event;
		struct zfdb_event base;
	};
	/* send and stop */
	struct zfdb_dev_wish wish;
	/* answer */
	struct zfdb_dev_result result;
};

struct zfdb_dev_do {
	union {
		struct zfdb_do;
		struct zfdb_do base;
	};
	/* send an operation with this wish and hint */
	struct zfdb_dev_wish wish;
	bool ours;
};

/* One event of an object, see zfdb_step() */
extern struct zfdb_dev_do zfdb_dev_step(struct zfdb_dev_obj *obj, const struct zfdb_dev_event *ev);

/* ---- the table, see zebra_evpn_fdb_obj.h ---- */

struct zfdb_dev_calls {
	union {
		struct zfdb_calls;
		struct zfdb_calls base;
	};
	/* the claims of today's tables, made into a wish */
	struct zfdb_dev_wish (*wish)(void *arg, const struct zfdb_key *key);
	/* queue an operation: its number, 0 if it could not be queued */
	uint32_t (*send)(void *arg, const struct zfdb_key *key, const struct zfdb_dev_wish *wish,
			 bool ours);
	/* the first refusal with this errno in the table */
	void (*refused)(void *arg, const struct zfdb_key *key, const struct zfdb_dev_wish *wish,
			int err);
	/* the row is refused, or is no longer: the bridge's follows. NULL: nobody asks */
	void (*turned)(void *arg, const struct zfdb_key *key);
};

extern void zfdb_dev_table_init(struct zfdb_table *table, const struct zfdb_dev_calls *calls,
				void *arg);
extern void zfdb_dev_table_answer(struct zfdb_table *table, const struct zfdb_key *key,
				  uint32_t request, const struct zfdb_dev_result *result);
extern const struct zfdb_dev_obj *zfdb_dev_table_find(struct zfdb_table *table,
						      const struct zfdb_key *key);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FDB_H */
