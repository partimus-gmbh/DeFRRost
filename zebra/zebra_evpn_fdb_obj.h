// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The object and the table behind zebra's rows of a MAC and of a neighbor,
 * without I/O.
 *
 * A MAC behind the network has two rows in the kernel, one in the VXLAN
 * device and one in the bridge. zebra_evpn_fdb.h and zebra_evpn_fdb_br.h say
 * what is wanted in each and which messages bring it there, and
 * zebra_evpn_neigh_row.h does for the row of an address on an SVI. A row of
 * the VXLAN device can point to a group of next hops, see zebra_evpn_nhg.h.
 * Common to all is when an operation is sent: the main thread keeps an object for each key
 * with a row of zebra or with work left. It has no copy of what is wanted,
 * that is read when an operation is sent.
 *
 * What a wish and an answer mean is not known here. The kind of row says of
 * a wish whether it is the one that was sent last, and of an answer whether
 * it is to be tried again and whether the object ends with it.
 *
 * Times are microseconds of the monotonic clock.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_FDB_OBJ_H
#define _ZEBRA_EVPN_FDB_OBJ_H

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

/* ---- the key ---- */

struct zfdb_key {
	/* of the VXLAN device, of the bridge or of the SVI, see zebra_evpn_device.h */
	int64_t incarnation;
	ifindex_t ifindex;
	union {
		/* of a device's row */
		vni_t vni;
		/* of a bridge's row, 0 without VLAN filtering */
		uint32_t vlan;
		/* of a next hop or group, the only part its key has */
		uint32_t number;
	};
	/* zero in the key of a neighbor */
	struct ethaddr mac;
	/* of a neighbor, without a type in the two keys of a MAC */
	struct ipaddr ip;
};

extern int zfdb_key_cmp(const struct zfdb_key *a, const struct zfdb_key *b);
extern bool zfdb_key_same(const struct zfdb_key *a, const struct zfdb_key *b);
/* The key of a MAC names a station, no flood entry and no group's */
extern bool zfdb_key_of_station(const struct zfdb_key *key);

/* ---- the object ---- */

/* The pause behind a failure doubles from ZEVPN_PACE_HOLD_FIRST up to here */
#define ZFDB_PAUSE_MAX 10000000

enum zfdb_state {
	/* no object */
	ZFDB_NONE = 0,
	/* an operation is to be sent */
	ZFDB_DUE,
	/* the answer to the last operation is to come */
	ZFDB_OUT,
	/* answered or asleep, nothing to do before the next kick */
	ZFDB_SETTLED,
	/* failed, the next try is behind a pause */
	ZFDB_HOLD,
	/* zebra stops: nothing is sent any more */
	ZFDB_STOPPED,
};

/* There is one for each MAC and neighbor: the order and the widths here are for its size */
struct zfdb_obj {
	enum zfdb_state state : 8;
	/* out: something has changed since the operation was sent */
	bool changed;
	/* settled: nothing may be sent for the key now, the row is left as it is */
	bool asleep;
	/* the last answer said that the wished row is there */
	bool stands;
	/* the number of the operation that is out, else 0 */
	uint32_t request;
	/* when the last answer came */
	int64_t since;
	/*
	 * If the wish that was sent last failed, pause is how long it waits
	 * and next_try when it may be sent again, else pause is 0.
	 */
	int64_t pause;
	int64_t next_try;
};

enum zfdb_event_kind {
	/* something the wish is made of has changed */
	ZFDB_EV_KICK,
	/* the caller sends what is due and has read the wish */
	ZFDB_EV_SEND,
	/* the same behind the operation that is out: its answer is not waited for any more */
	ZFDB_EV_PASS,
	/* what came of a send: the operation's number, 0 if it was not queued */
	ZFDB_EV_QUEUED,
	ZFDB_EV_ANSWER,
	/* the timer: the pause is over */
	ZFDB_EV_PAUSE_OVER,
	/* the kernel's device is gone */
	ZFDB_EV_DEVICE_ENDED,
	/* zebra stops, the wish is read a last time */
	ZFDB_EV_STOP,
};

struct zfdb_event {
	enum zfdb_event_kind kind;
	int64_t now;
	/* kick: the device of this incarnation is there */
	bool device_lives;
	/*
	 * kick: an operation that is out keeps its answer, and the next one
	 * goes behind that. Else its answer is not waited for any more.
	 */
	bool waits;
	/* send, pass and stop: nothing may be sent for the key now */
	bool asleep;
	/* send and pass: the wish is the one that was sent last */
	bool same;
	/*
	 * The pause is that of a part of the wish that did not change, and it
	 * stays with the time of the next try. Send and pass: if the wish is
	 * another one. Queued and answer: the operation went in the pause
	 * without that part, so it neither ends the pause nor begins one.
	 */
	bool keeps;
	/* queued and answer */
	uint32_t request;
	/* answer: the wished row is there, it is to be tried again, no object is needed */
	bool stands;
	bool failed;
	bool ends;
	/* answer: the next operation is due at once, without a pause */
	bool again;
};

struct zfdb_do {
	/* send an operation, then tell what came of it */
	bool send;
	/* no result of this number is waited for any more, 0 for none */
	uint32_t forget;
	/* the answer was that of the operation that is out */
	bool answered;
};

/* One event of an object. An object in the state none is to be freed */
extern struct zfdb_do zfdb_step(struct zfdb_obj *obj, const struct zfdb_event *ev);

/* ---- the table ---- */

/* The timer takes at most this many a turn, and a turn has a pause for each */
#define ZFDB_TURN      100
#define ZFDB_TURN_EACH 1000

PREDECL_RBTREE_UNIQ(zfdb_rows);
PREDECL_DLIST(zfdb_due);
PREDECL_RBTREE_UNIQ(zfdb_held);
PREDECL_DLIST(zfdb_gws);
PREDECL_RBTREE_UNIQ(zfdb_spoken);
PREDECL_RBTREE_UNIQ(zfdb_owed);

/* A kind's entry begins with this and has the kind's object behind it */
struct zfdb_entry {
	struct zfdb_key key;
	/* the common part of the kind's object */
	struct zfdb_obj *obj;
	/* which of two with the same next try waits for longer */
	uint64_t order;
	/* the group that it holds, 0 for none. See zfdb_table_names() */
	uint32_t group;
	struct zfdb_rows_item rows_item;
	/* it is due or on hold, never both */
	union {
		struct zfdb_due_item due_item;
		struct zfdb_held_item held_item;
	};
};

struct zfdb_table;

/* What the table asks of the kind of row it has */
struct zfdb_kind {
	/* the kind can have a row with this key, no other one gets an entry */
	bool (*is_key)(const struct zfdb_key *key);
	/* a new entry with an object in the state none, and its end */
	struct zfdb_entry *(*make)(void);
	void (*free)(struct zfdb_entry *entry);
	/*
	 * One event of the entry's object: zfdb_step() with what the kind has
	 * around it. ev is the first part of the kind's own event if the kind
	 * made it. A kick, the end of a pause and that of a device are made
	 * here and have nothing behind them.
	 */
	void (*step)(struct zfdb_entry *entry, const struct zfdb_event *ev, struct zfdb_do *todo);
	/* the object is as the step has left it. Or NULL */
	void (*stepped)(struct zfdb_table *table, struct zfdb_entry *entry);
	/*
	 * Somebody else may have written the row: it is not deleted before it
	 * is looked at. NULL if zfdb_table_heard() is not for the kind.
	 */
	void (*doubt)(struct zfdb_entry *entry);
	/* read the wish and send it, by zfdb_table_step() and zfdb_table_queued() */
	void (*send)(struct zfdb_table *table, struct zfdb_entry *entry, enum zfdb_event_kind kind);
	/* the device of the entry has ended, whatever is out: the entry goes behind this. Or NULL */
	void (*ended)(struct zfdb_table *table, struct zfdb_entry *entry);
	/* the entry has no object any more and is freed behind this. Or NULL */
	void (*leaves)(struct zfdb_table *table, struct zfdb_entry *entry);
	/* see zfdb_event */
	bool waits;
};

/* What the table asks of the caller, whatever its kind */
struct zfdb_calls {
	int64_t (*now)(void *arg);
	/* NULL: the keys have no device */
	bool (*device_lives)(void *arg, ifindex_t ifindex, int64_t incarnation);
	void (*forget)(void *arg, uint32_t request);
	/* something is due: call zfdb_turns_look(), nothing is sent in here */
	void (*wake)(void *arg);
	/*
	 * call zfdb_table_turn() at that time or before. A call that is
	 * planned stays if it is early enough, a later one is moved up.
	 */
	void (*wake_at)(void *arg, int64_t when);
	/*
	 * An entry holds the group now in place of the group was, 0 for none.
	 * The new one is held first. NULL: no group is known
	 */
	void (*names)(void *arg, uint32_t now, uint32_t was);
};

/* The errnos that are told apart, any other is counted with the last one */
#define ZFDB_KINDS 16

struct zfdb_turns;

struct zfdb_table {
	const struct zfdb_kind *kind;
	const struct zfdb_calls *calls;
	void *arg;
	bool stopped;
	struct zfdb_rows_head rows;
	/* the objects that are due, in the order they became so */
	struct zfdb_due_head due;
	/* those on hold, by their next try */
	struct zfdb_held_head held;
	/* the records of gateway sets, of the bridge's kind alone */
	struct zfdb_gws_head gws;
	/* who told a remote FIB last of each device's row, of the bridge's kind alone */
	struct zfdb_spoken_head spoken;
	/* the rows that still have to go from a port, of the bridge's kind alone */
	struct zfdb_owed_head owed;
	uint64_t orders;
	/* whose next hops and groups go in front of each operation, or NULL */
	const struct zfdb_turns *turns;
	/* the timer takes nothing before */
	int64_t turn_from;
	struct {
		int err;
		uint64_t count;
	} refusals[ZFDB_KINDS];
};

/* Free every object. Nothing is sent */
extern void zfdb_table_fini(struct zfdb_table *table);

/* Something the wish of the key is made of has changed */
extern void zfdb_table_kick(struct zfdb_table *table, const struct zfdb_key *key);
/* The same for each object of the device's VNI, or of the bridge's VLAN */
extern void zfdb_table_kick_vni(struct zfdb_table *table, ifindex_t ifindex, int64_t incarnation,
				uint32_t vni);
/* The same for each object of the device, or of the bridge */
extern void zfdb_table_kick_device(struct zfdb_table *table, ifindex_t ifindex,
				   int64_t incarnation);
/* The same for those of them whose MAC is wanted */
extern void zfdb_table_kick_macs(struct zfdb_table *table, ifindex_t ifindex, int64_t incarnation,
				 bool (*wanted)(const struct ethaddr *mac, const void *arg),
				 const void *arg);
/* The same for each object that is asleep: what kept it asleep is over */
extern void zfdb_table_kick_asleep(struct zfdb_table *table);
/*
 * The kernel tells of the key what does not fit to what was sent. That can be
 * late or an echo, so it ends no wait for an answer, but nothing goes away
 * unseen behind it. A key without an object gets one.
 */
extern void zfdb_table_heard(struct zfdb_table *table, const struct zfdb_key *key);
/* A kick, and the operation is sent now: something else goes behind it */
extern void zfdb_table_write(struct zfdb_table *table, const struct zfdb_key *key);
/* The operation of the key is sent now if it is due, else nothing: another table's goes behind it */
extern void zfdb_table_send_key(struct zfdb_table *table, const struct zfdb_key *key);
/* Send all that is due */
extern void zfdb_table_send_due(struct zfdb_table *table);
/* The timer: send what has been on hold for long enough, the oldest first */
extern void zfdb_table_turn(struct zfdb_table *table);
/* The record of the device's incarnation ends, and all its objects */
extern void zfdb_table_device_ended(struct zfdb_table *table, ifindex_t ifindex,
				    int64_t incarnation);
/* Send all that is not settled once more, then nothing */
extern void zfdb_table_stop(struct zfdb_table *table);

/* ---- the tables in turns ---- */

/*
 * So many operations of all tables have no answer yet, at most. Each has a
 * dataplane context until its answer is taken, and so has each message of the
 * kernel that it causes. A turn has as many keys at most, so it ends soon.
 */
#define ZFDB_OUT_MAX 1000
/* A row that is sent can take one of the other table along in front */
#define ZFDB_OUT_EACH 2

struct zfdb_turns_calls {
	/* how many are out of all tables, with those whose answer nobody waits for */
	unsigned int (*out)(void *arg);
	/* call zfdb_turns_take() behind the work in hand */
	void (*plan)(void *arg);
};

/* When the tables send. A key that waits has its wish read when it is sent */
struct zfdb_turns {
	const struct zfdb_turns_calls *calls;
	void *arg;
	unsigned int out_max;
	/* or NULL */
	struct zfdb_table *flood;
	struct zfdb_table *bridge;
	struct zfdb_table *device;
	/* or NULL */
	struct zfdb_table *neigh;
	/* set by zfdb_turns_things(), or NULL */
	struct zfdb_table *hops;
	struct zfdb_table *groups;
	/* the call is on its way */
	bool planned;
};

/*
 * The tables of what the rows name. A row that is sent in any way finds what
 * is due there in front of it, next hops first, so none names what was not
 * asked for. Neither waits for room: the rows can wait for a read of the whole
 * FDB, and a new peer does not.
 */
extern void zfdb_turns_things(struct zfdb_turns *turns, struct zfdb_table *hops,
			      struct zfdb_table *groups);
/*
 * Something is due, or an answer has come and there is room: plan a turn if
 * one is needed. While none is planned and something is due, there is no room
 * for a row and the one it takes along, so an answer will come and ask again.
 */
extern void zfdb_turns_look(struct zfdb_turns *turns);
/*
 * One turn. The flood entries go first: they are few, and a MAC that no row leads
 * to is reached by them. Then the bridge's rows: one that leads to a device takes the
 * device's row along in front, by the caller's send. What is left of the
 * device's are rows that end. In front of one the caller sends the bridge's
 * once more if it is out and leads there: no bridge sends there any more.
 * The neighbors are the last: one without the rows of its MAC leads nowhere.
 */
extern void zfdb_turns_take(struct zfdb_turns *turns);
extern size_t zfdb_table_count(const struct zfdb_table *table);
/* An operation is to be sent, or waits for the end of a pause */
extern bool zfdb_table_has_due(const struct zfdb_table *table);
extern bool zfdb_table_on_hold(const struct zfdb_table *table);
/* How many objects of the device's VNI are not known to have their row, or none */
extern unsigned int zfdb_table_open(struct zfdb_table *table, ifindex_t ifindex,
				    int64_t incarnation, uint32_t vni);

/* ---- for the kinds ---- */

/*
 * Whether zebra knows what became of a row since the L2 instance began to serve
 * as it does now (struct zebra_evpn.service): it has wished one in this service.
 * wished is that of the last wish, 0 for none: no instance serves with it. As
 * long as it does not know, neither a peer's route nor what zebra wrote before
 * decides over the host here.
 */
static inline bool zfdb_row_known(uint32_t wished, uint32_t service)
{
	return wished == service;
}

extern void zfdb_table_setup(struct zfdb_table *table, const struct zfdb_kind *kind,
			     const struct zfdb_calls *calls, void *arg);
extern struct zfdb_entry *zfdb_table_entry(struct zfdb_table *table, const struct zfdb_key *key);
/* The one behind entry, or the first one behind NULL */
extern struct zfdb_entry *zfdb_table_next(struct zfdb_table *table, struct zfdb_entry *entry);
/* The first one of the device's VNI, or of the bridge's VLAN, or one behind it. Or NULL */
extern struct zfdb_entry *zfdb_table_from(struct zfdb_table *table, ifindex_t ifindex,
					  int64_t incarnation, uint32_t vni);
/*
 * What was queued for the entry last names the group, 0 for none. A group that is
 * held does not end. The table lets it go with the entry.
 */
extern void zfdb_table_names(struct zfdb_table *table, struct zfdb_entry *entry, uint32_t group);
/* Send what goes in front of an operation of the table, see zfdb_turns_things() */
extern void zfdb_table_front(struct zfdb_table *table);
/* The entry behind the kick, NULL if there is none */
extern struct zfdb_entry *zfdb_table_kicked(struct zfdb_table *table, const struct zfdb_key *key);
/* zfdb_table_kick() right behind zfdb_table_entry(): entry is what that has found, or NULL */
extern void zfdb_table_kick_found(struct zfdb_table *table, const struct zfdb_key *key,
				  struct zfdb_entry *entry);
/* An entry for a row that was read and stands, NULL if the key has one already */
extern struct zfdb_entry *zfdb_table_take_in(struct zfdb_table *table, const struct zfdb_key *key);
/*
 * One event of an entry. The lists follow its state, and an entry without an
 * object is freed: it is gone behind this if the answer is false.
 */
extern bool zfdb_table_step(struct zfdb_table *table, struct zfdb_entry *entry,
			    struct zfdb_event *ev, struct zfdb_do *todo);
/* What came of the operation that zfdb_table_step() asked for */
extern void zfdb_table_queued(struct zfdb_table *table, struct zfdb_entry *entry, uint32_t request);
/* An answer was taken: plan the timer */
extern void zfdb_table_answered(struct zfdb_table *table);
/* Count a refusal by its errno: whether it is the first one */
extern bool zfdb_table_refused(struct zfdb_table *table, int err);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FDB_OBJ_H */
