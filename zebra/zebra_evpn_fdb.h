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
 * The table holds the objects. It reads the claims, sends and wakes up
 * through the caller's functions.
 *
 * Times are microseconds of the monotonic clock.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_FDB_H
#define _ZEBRA_EVPN_FDB_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/if.h"
#include "lib/ipaddr.h"
#include "lib/prefix.h"
#include "lib/typesafe.h"
#include "lib/vxlan.h"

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
	enum zfdb_dev_to to;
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
	/* a duplicate that is held still */
	bool frozen;
	/* the MAC's segment, its group, and whether that is in the kernel */
	bool has_segment;
	bool group_active;
	uint32_t group;
	/* the segment has no link up here and forwards by the network */
	bool segment_by_network;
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
	enum zfdb_dev_outcome outcome;
	/* refused: the errno of the write. Not known: the last answer's or 0 */
	int err;
	/* a row without a mark of zebra was taken away for the wish */
	bool replaced;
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

struct zfdb_dev_key {
	ifindex_t ifindex;
	/* the device's incarnation, see zebra_evpn_device.h */
	int64_t incarnation;
	vni_t vni;
	struct ethaddr mac;
};

extern bool zfdb_dev_key_same(const struct zfdb_dev_key *a, const struct zfdb_dev_key *b);

/* The pause behind a failure doubles from ZEVPN_PACE_HOLD_FIRST up to here */
#define ZFDB_DEV_PAUSE_MAX 10000000

enum zfdb_dev_state {
	/* no object */
	ZFDB_DEV_NONE = 0,
	/* an operation is to be sent */
	ZFDB_DEV_DUE,
	/* the answer to the last operation is to come */
	ZFDB_DEV_OUT,
	/* answered, nothing to do before the next kick */
	ZFDB_DEV_SETTLED,
	/* failed, the next try is behind a pause */
	ZFDB_DEV_HOLD,
	/* zebra stops: nothing is sent any more */
	ZFDB_DEV_STOPPED,
};

struct zfdb_dev_obj {
	enum zfdb_dev_state state;
	/* the last operation sent ended with zebra's row there */
	bool ours;
	/* the number of the operation that is out, else 0 */
	uint32_t request;
	/* the last outcome and when it came */
	struct zfdb_dev_result last;
	int64_t since;
	/*
	 * The wish that was sent last. If it failed, pause is how long it waits
	 * and next_try when it may be sent again, else pause is 0.
	 */
	struct zfdb_dev_wish sent;
	int64_t pause;
	int64_t next_try;
};

enum zfdb_dev_event_kind {
	/* something the wish is made of has changed */
	ZFDB_DEV_EV_KICK,
	/* the caller sends what is due and has read the claims */
	ZFDB_DEV_EV_SEND,
	/* what came of a send: the operation's number, 0 if it was not queued */
	ZFDB_DEV_EV_QUEUED,
	ZFDB_DEV_EV_ANSWER,
	/* the timer: the pause is over */
	ZFDB_DEV_EV_PAUSE_OVER,
	/* the kernel's device is gone */
	ZFDB_DEV_EV_DEVICE_ENDED,
	/* zebra stops, the claims are read a last time */
	ZFDB_DEV_EV_STOP,
};

struct zfdb_dev_event {
	enum zfdb_dev_event_kind kind;
	int64_t now;
	/* kick: the device of this incarnation is there */
	bool device_lives;
	/* send and stop */
	struct zfdb_dev_wish wish;
	/* queued and answer */
	uint32_t request;
	/* answer */
	struct zfdb_dev_result result;
};

struct zfdb_dev_do {
	/* send an operation with this wish and hint, then tell what came of it */
	bool send;
	struct zfdb_dev_wish wish;
	bool ours;
	/* no result of this number is waited for any more, 0 for none */
	uint32_t forget;
	/* the answer was that of the operation that is out */
	bool answered;
};

/* One event of an object. An object in the state none is to be freed */
extern struct zfdb_dev_do zfdb_dev_step(struct zfdb_dev_obj *obj, const struct zfdb_dev_event *ev);

/* ---- the table ---- */

/* The timer takes at most this many a turn, and a turn has a pause for each */
#define ZFDB_DEV_TURN	   100
#define ZFDB_DEV_TURN_EACH 1000

struct zfdb_dev_calls {
	int64_t (*now)(void *arg);
	bool (*device_lives)(void *arg, ifindex_t ifindex, int64_t incarnation);
	/* the claims of today's tables, made into a wish */
	struct zfdb_dev_wish (*wish)(void *arg, const struct zfdb_dev_key *key);
	/* queue an operation: its number, 0 if it could not be queued */
	uint32_t (*send)(void *arg, const struct zfdb_dev_key *key,
			 const struct zfdb_dev_wish *wish, bool ours);
	void (*forget)(void *arg, uint32_t request);
	/* call zfdb_dev_table_send_due() behind the work in hand */
	void (*wake)(void *arg);
	/*
	 * call zfdb_dev_table_turn() at that time or before. A call that is
	 * planned stays if it is early enough, a later one is moved up.
	 */
	void (*wake_at)(void *arg, int64_t when);
	/* the first refusal with this errno in the table */
	void (*refused)(void *arg, const struct zfdb_dev_key *key,
			const struct zfdb_dev_wish *wish, int err);
};

PREDECL_RBTREE_UNIQ(zfdb_dev_rows);
PREDECL_DLIST(zfdb_dev_due);
PREDECL_RBTREE_UNIQ(zfdb_dev_held);

struct zfdb_dev_entry {
	struct zfdb_dev_key key;
	struct zfdb_dev_obj obj;
	/* which of two with the same next try waits for longer */
	uint64_t order;
	struct zfdb_dev_rows_item rows_item;
	struct zfdb_dev_due_item due_item;
	struct zfdb_dev_held_item held_item;
};

/* The errnos that are told apart, any other is counted with the last one */
#define ZFDB_DEV_KINDS 16

struct zfdb_dev_table {
	const struct zfdb_dev_calls *calls;
	void *arg;
	bool stopped;
	struct zfdb_dev_rows_head rows;
	/* the objects that are due, in the order they became so */
	struct zfdb_dev_due_head due;
	/* those on hold, by their next try */
	struct zfdb_dev_held_head held;
	uint64_t orders;
	/* the timer takes nothing before */
	int64_t turn_from;
	struct {
		int err;
		uint64_t count;
	} refusals[ZFDB_DEV_KINDS];
};

extern void zfdb_dev_table_init(struct zfdb_dev_table *table, const struct zfdb_dev_calls *calls,
				void *arg);
/* Free every object. Nothing is sent */
extern void zfdb_dev_table_fini(struct zfdb_dev_table *table);

/* Something the wish of the key is made of has changed */
extern void zfdb_dev_table_kick(struct zfdb_dev_table *table, const struct zfdb_dev_key *key);
/* The same for each object of the device's VNI */
extern void zfdb_dev_table_kick_vni(struct zfdb_dev_table *table, ifindex_t ifindex,
				    int64_t incarnation, vni_t vni);
/* A kick, and the operation is sent now: something else goes behind it */
extern void zfdb_dev_table_write(struct zfdb_dev_table *table, const struct zfdb_dev_key *key);
/* Send all that is due */
extern void zfdb_dev_table_send_due(struct zfdb_dev_table *table);
/* The timer: send what has been on hold for long enough, the oldest first */
extern void zfdb_dev_table_turn(struct zfdb_dev_table *table);
extern void zfdb_dev_table_answer(struct zfdb_dev_table *table, const struct zfdb_dev_key *key,
				  uint32_t request, const struct zfdb_dev_result *result);
/* The record of the device's incarnation ends, and all its objects */
extern void zfdb_dev_table_device_ended(struct zfdb_dev_table *table, ifindex_t ifindex,
					int64_t incarnation);
/* Send all that is not settled once more, then nothing */
extern void zfdb_dev_table_stop(struct zfdb_dev_table *table);

extern const struct zfdb_dev_obj *zfdb_dev_table_find(struct zfdb_dev_table *table,
						      const struct zfdb_dev_key *key);
extern size_t zfdb_dev_table_count(const struct zfdb_dev_table *table);
/* How many objects of the device's VNI are not known to have their row, or none */
extern unsigned int zfdb_dev_table_open(struct zfdb_dev_table *table, ifindex_t ifindex,
					int64_t incarnation, vni_t vni);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FDB_H */
