// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The FDB next hops and groups of Ethernet segments, without I/O.
 *
 * The row of a MAC behind a segment points to a group, and the group to a next
 * hop for each peer of the segment. Each number of zebra has one object here,
 * in a table of zebra_evpn_fdb_obj.h: one table has the next hops, one the
 * groups. What is wanted at a number is computed when an operation is sent,
 * the last answer is kept, and a message of the kernel only makes the kernel
 * look again.
 *
 * Who names a number holds it: a group each next hop that it was sent with or
 * that the kernel's group may still have, a row its group. A thing that nobody
 * wants ends when the last one that named it has let go, so its end stands in
 * the queue behind all that takes the name away. No order of calls provides
 * that.
 *
 * "None" is the last word on a number. Who wants the thing again takes
 * another one, and the number is free when the kernel has said that nothing
 * is there.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_NHG_H
#define _ZEBRA_EVPN_NHG_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/ipaddr.h"

#include "zebra/zebra_evpn_fdb.h"
#include "zebra/zebra_evpn_fdb_obj.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- the wish ---- */

enum znh_what {
	/* nothing */
	ZNH_NONE = 0,
	/* the FDB next hop to a VTEP */
	ZNH_HOP,
	/* a group of FDB next hops, all with one weight */
	ZNH_GROUP,
	/* what zebra does not write for a segment. No wish */
	ZNH_OTHER,
};

/* A group has at most so many next hops */
#define ZNH_MEMBERS_MAX 10
/* The members of a group in the kernel that are read, of one with more these */
#define ZNH_FOUND_MAX 20

struct znh_wish {
	enum znh_what what;
	/* of a next hop */
	struct ipaddr gateway;
	/* of a group: numbers of next hops, each once */
	unsigned int n;
	uint32_t members[ZNH_MEMBERS_MAX];
};

/* One more next hop for the group. One behind the last place is left out */
extern void znh_wish_member(struct znh_wish *wish, uint32_t hop);
/* The members count in any order */
extern bool znh_wish_same(const struct znh_wish *a, const struct znh_wish *b);

/* ---- the operation ---- */

/* The members of a group in the kernel */
struct znh_members {
	/* there are others */
	bool more;
	unsigned int n;
	uint32_t ids[ZNH_FOUND_MAX];
};

/* What a look found at a number */
struct znh_found {
	enum znh_what what;
	struct ipaddr gateway;
	/* of a group: its members have not all the same weight */
	bool weights;
	struct znh_members members;
};

struct znh_answer {
	enum zfdb_dev_answer_kind kind;
	/* see struct zfdb_dev_answer */
	int err;
	/* kind is ZFDB_DEV_ANSWER_ROW */
	struct znh_found found;
};

enum znh_outcome {
	/* nothing was answered so far */
	ZNH_OUTCOME_NONE = 0,
	/* nothing was wished and nothing is there */
	ZNH_ENDED,
	/* it was there as wished */
	ZNH_STANDS,
	/* nothing was there: what named the thing before went with it */
	ZNH_MADE,
	/* another one of its kind was there, and what names it stays */
	ZNH_CHANGED,
	/* a group's change was refused. It has those of its members that are still wished */
	ZNH_KEPT,
	/* refused, and what was there stays */
	ZNH_REFUSED,
	/* another kind of thing has the number, and the operation may not delete it */
	ZNH_IN_THE_WAY,
	/* what is there cannot be said */
	ZNH_NOT_KNOWN,
	/* the kernel was not asked */
	ZNH_NO_KERNEL,
};

/* The thing is there, if not with all members */
extern bool znh_is_there(enum znh_outcome outcome);
/* The wish is not there, or nobody can say */
extern bool znh_failed(enum znh_outcome outcome);
/* The name of an outcome, as the show has it */
extern const char *znh_outcome_name(enum znh_outcome outcome);

struct znh_result {
	enum znh_outcome outcome;
	/* of the write that was refused, or of the last answer, 0 if that is not known */
	int err;
	/*
	 * The members that the kernel's group has: what was written, or what the
	 * last look has found. Not known: what a look has found, if one has.
	 */
	struct znh_members members;
};

/* Where an operation is: the message that is out and why it was sent */
enum znh_phase {
	ZNH_PHASE_START = 0,
	/* the first message, where nothing of zebra is known */
	ZNH_PHASE_CREATE_FIRST,
	ZNH_PHASE_LOOK,
	/* behind a write of a group that was refused: what it has now */
	ZNH_PHASE_LOOK_REFUSED,
	ZNH_PHASE_PUT,
	/* the members that are there and still wished, alone */
	ZNH_PHASE_PUT_PART,
	/* a thing of another kind */
	ZNH_PHASE_DELETE_OTHER,
	/* where nothing was a message ago */
	ZNH_PHASE_CREATE_EMPTY,
	ZNH_PHASE_DELETE_UNWANTED,
	ZNH_PHASE_END,
};

/* The most messages one operation sends */
#define ZNH_MSG_MAX 5

struct znh_operation {
	/* a next hop's number or a group's, whatever is wished there */
	enum znh_what kind;
	struct znh_wish wish;
	/* zebra's thing was there at the last answer: look first */
	bool ours;
	/*
	 * It may delete what is in the way. With a group of somebody else rows
	 * can go, so an operation with leave waits for a read of the whole FDB,
	 * and so does one that wishes nothing. No other one deletes.
	 */
	bool leave;
	/* what the next create or put writes */
	struct znh_wish put;
	enum znh_phase phase;
	/* the errno of the write that was refused */
	int refused;
	struct znh_result result;
};

/* Whether an operation can take rows of the FDB away */
extern bool znh_may_delete(const struct znh_operation *op);

/*
 * The next message of an operation: ZFDB_DEV_MSG_CREATE only makes, and
 * ZFDB_DEV_MSG_PUT only replaces. answer is that to the message before and
 * NULL for the first one. Behind ZFDB_DEV_MSG_END op->result is set.
 */
extern enum zfdb_dev_msg znh_next(struct znh_operation *op, const struct znh_answer *answer);

/* ---- the object ---- */

struct znh_obj {
	union {
		struct zfdb_obj;
		struct zfdb_obj base;
	};
	enum znh_what kind;
	/* who wants it, for the caller. NULL: nobody, and it ends */
	void *owner;
	/* of a zebra before this one: it sleeps until the sweep */
	bool old;
	/* zebra's thing was there at the last answer, and nobody has said since then that it changed */
	bool ours;
	/* a request that wishes it was queued */
	bool asked;
	/* the request that was queued last was the first one */
	bool first;
	/* the kernel was asked since it had nothing there, so it can have something now */
	bool in_kernel;
	/* the last answer that says something of it was a refusal */
	bool refused;
	/* the last answer was that something is in the way */
	bool leave;
	/* it is not known whether what named it is still there */
	bool unsure;
	/* the last word of znh_usable() that was acted on */
	bool usable;
	/* how many name it */
	unsigned int held;
	/* the last answer */
	enum znh_outcome last;
	int err;
	/* the wish that was sent last */
	struct znh_wish sent;
};

struct znh_event {
	union {
		struct zfdb_event;
		struct zfdb_event base;
	};
	/* send and stop */
	struct znh_wish wish;
	/* answer */
	enum znh_outcome outcome;
	int err;
};

struct znh_do {
	union {
		struct zfdb_do;
		struct zfdb_do base;
	};
	/* send: with this hint and leave */
	bool ours;
	bool leave;
	/* what named it can be gone: it is written again */
	bool lost;
	/* the thing was refused: what it names is looked at */
	bool ask_members;
};

/* One event of an object, see zfdb_step() */
extern struct znh_do znh_step(struct znh_obj *obj, const struct znh_event *ev);

/* The thing may be named: it is wanted now, was asked for and not refused */
extern bool znh_usable(const struct znh_obj *obj, const struct znh_wish *wish);

/* What a group holds behind an answer */
enum znh_holds {
	/* what it was sent with */
	ZNH_HOLDS_SENT,
	/* what the kernel's group has */
	ZNH_HOLDS_FOUND,
	/* what it held, what it was sent with and what the kernel's group has */
	ZNH_HOLDS_MORE,
	ZNH_HOLDS_NOTHING,
};

extern enum znh_holds znh_holds(const struct znh_result *result);

/* ---- the tables ---- */

struct znh_calls {
	union {
		struct zfdb_calls;
		struct zfdb_calls base;
	};
	/* what the owner of the number wants there now. Nothing once zebra stops */
	void (*wish)(void *arg, uint32_t number, void *owner, struct znh_wish *wish);
	/* queue an operation: its number, 0 if it could not be queued */
	uint32_t (*send)(void *arg, uint32_t number, const struct znh_operation *op);
	/*
	 * Whether the thing may be named has changed, or what named it can be
	 * gone. Of a next hop: znh_kick() the groups that want it. Of a group:
	 * the rows that want it are due, and its port is told now.
	 */
	void (*turned)(void *arg, uint32_t number, void *owner);
	/* the end of the thing is sent: the owner has no number any more */
	void (*let_go)(void *arg, uint32_t number, void *owner);
	/* nothing is at the number any more */
	void (*is_free)(void *arg, uint32_t number);
	/* the first refusal with this errno in its table */
	void (*refusal)(void *arg, uint32_t number, const struct znh_wish *wish, int err);
};

struct znh_tables {
	const struct znh_calls *calls;
	void *arg;
	struct zfdb_table hops;
	struct zfdb_table groups;
};

extern void znh_init(struct znh_tables *tables, const struct znh_calls *calls, void *arg);
/* Free every object. Nothing is sent */
extern void znh_fini(struct znh_tables *tables);

/* owner wants the thing at a number that is free. It is due */
extern void znh_want(struct znh_tables *tables, enum znh_what kind, uint32_t number, void *owner);
/* The owner is no more: it is not asked again */
extern void znh_disown(struct znh_tables *tables, uint32_t number);
/* What the owner wants there may have changed: due if it is not what was sent last */
extern void znh_changed(struct znh_tables *tables, uint32_t number);
/* The same, and it is looked at whatever was sent last */
extern void znh_kick(struct znh_tables *tables, uint32_t number);

/* Whether a number may be named. That of a group for a row, of a next hop for a group */
extern bool znh_named(struct znh_tables *tables, uint32_t number);
/* A row names the group from now on, or does no more. Take the new one first */
extern void znh_hold(struct znh_tables *tables, uint32_t group);
extern void znh_release(struct znh_tables *tables, uint32_t group);

extern void znh_answered(struct znh_tables *tables, uint32_t number, uint32_t request,
			 const struct znh_result *result);
/* The kernel tells of a number that somebody else has written or deleted there */
extern void znh_heard(struct znh_tables *tables, uint32_t number, bool deleted);

/*
 * The start's read found a thing of an earlier zebra. False if it is none that
 * the tables can end. Behind the last one: znh_read_ends()
 */
extern bool znh_take_in(struct znh_tables *tables, uint32_t number, const struct znh_found *found);
extern void znh_read_ends(struct znh_tables *tables);
/* What is left of an earlier zebra ends */
extern void znh_sweep(struct znh_tables *tables);

/* Send all that is due: next hops, then groups */
extern void znh_send_due(struct znh_tables *tables);
/* Ask for the end of all, groups first, whatever is held, on hold or out. Then nothing */
extern void znh_stop(struct znh_tables *tables);

extern const struct znh_obj *znh_find(struct znh_tables *tables, uint32_t number);
/* The next hops that the group holds, in no order. Its number of them */
extern unsigned int znh_held_by(struct znh_tables *tables, uint32_t group, const uint32_t **hops);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_NHG_H */
