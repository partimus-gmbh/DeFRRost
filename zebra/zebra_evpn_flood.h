// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's flood entries on a VXLAN device, without I/O.
 *
 * A frame for everybody in a VNI goes to each address that the device has an
 * entry of the zero MAC for. zebra has one for each VTEP whose type-3 route
 * asks for it, as long as the VNI floods. Three things are kept apart:
 *
 * - the facts, which their owners have. Who changes one kicks the key.
 * - the wish, zflood_wish(): it follows from the facts, is computed when an
 *   operation is sent and stored nowhere.
 * - what the kernel has. The kernel alone knows that. It says so by messages
 *   and by reads, and zflood_heard() compares that with the wish of now.
 *
 * So an object is there only while something is due, out or on hold. One
 * operation is out for a key, the next one goes behind its answer, see
 * zebra_evpn_fdb_obj.h. When zebra stops no answer is read any more: the last
 * operation goes behind the one that is out, and the kernel takes them in
 * that order.
 *
 * The kernel keeps no protocol with such an entry, but the flags. It has one
 * value of them, and of the state, for all addresses of (device, VNI). The mark
 * of zebra is NTF_STICKY with NTF_ROUTER: both together mean nothing here,
 * so nobody else has a reason to write them, and an append puts them on
 * entries that are there.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_FLOOD_H
#define _ZEBRA_EVPN_FLOOD_H

#include <stdbool.h>
#include <stdint.h>

#include "zebra/zebra_evpn_fdb.h"
#include "zebra/zebra_evpn_fdb_obj.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- the wish ---- */

struct zflood_facts {
	/* the instance of the VNI has the device of the key */
	bool bound;
	/* bgpd's type-3 route of the VTEP asks for head-end replication */
	bool said;
	/* the VNI floods by it */
	bool floods;
};

/* The kernel is to have the entry */
extern bool zflood_wish(const struct zflood_facts *facts);

/* ---- what the kernel says ---- */

struct zflood_heard {
	/* the entry is told or read, else its delete */
	bool there;
	/* permanent, to one address, as zebra writes it */
	bool like_ours;
	bool marked;
	/* the instance of the VNI has the device, and zebra may use it */
	bool serves;
	/* it had the device in this run, and the look is not over (struct zfdb_left) */
	bool left;
	/* see zflood_start_over() */
	bool started;
	/* bgpd has a type-3 route of the VTEP in the instance, whatever it asks for */
	bool known;
};

enum zflood_says {
	ZFLOOD_NOTHING = 0,
	/* the key is due */
	ZFLOOD_KICK,
	/* it stays, an earlier zebra or the operator can have written it. For the show */
	ZFLOOD_UNKNOWN,
};

/* An entry against the wish of now */
extern enum zflood_says zflood_heard(const struct zflood_heard *heard, bool wished);

/*
 * Another program wrote an entry of a VNI that is served, and with it the
 * state and the flags of all others: one that is wished is to be written once
 * more, whichever it is.
 */
extern bool zflood_mark_lost(const struct zflood_heard *heard);

/* What an answer means: failed is that of the context, err its errno or 0 */
extern struct zfdb_dev_result zflood_result(bool add, bool failed, int err);

/* ---- the start ---- */

/*
 * An entry that nobody wishes waits for the end of zebra's start: until then bgpd
 * may not have named it. bgpd names nothing before the configuration makes the
 * instances. So the start is over behind its time and the configuration, and
 * where the time is over first it begins once more with the configuration.
 * The look for the rows of MACs has the time alone, see zfdb_look_step().
 */
enum zflood_start_state {
	/* the time runs, the configuration is not read */
	ZFLOOD_START_TIME = 0,
	/* the time runs, the configuration is read */
	ZFLOOD_START_CONFIGURED,
	/* the time is over, the configuration is not read */
	ZFLOOD_START_LATE,
	ZFLOOD_START_OVER,
};

enum zflood_start_event {
	ZFLOOD_START_EV_TIME_OVER = 0,
	ZFLOOD_START_EV_CONFIGURED,
};

/* What the caller has to do */
enum zflood_start_do {
	ZFLOOD_START_DO_NOTHING = 0,
	/* ZFLOOD_START_EV_TIME_OVER behind the time of the start, from now */
	ZFLOOD_START_DO_TIME,
	/* the entries can be judged from here on: ask for a read of all */
	ZFLOOD_START_DO_LOOK,
};

extern enum zflood_start_do zflood_start_step(enum zflood_start_state *state,
					      enum zflood_start_event event);

static inline bool zflood_start_over(enum zflood_start_state state)
{
	return state == ZFLOOD_START_OVER;
}

/* ---- the object ---- */

struct zflood_obj {
	struct zfdb_obj base;
	/* the wish that was sent last, and whether there was one */
	bool sent_one;
	bool sent;
	/* the last answer */
	struct zfdb_dev_result last;
};

struct zflood_event {
	struct zfdb_event base;
	/* send and stop */
	bool wish;
	/* answer */
	struct zfdb_dev_result result;
};

extern struct zfdb_do zflood_step(struct zflood_obj *obj, const struct zflood_event *ev);

/* ---- the table ---- */

struct zflood_calls {
	struct zfdb_calls base;
	bool (*wish)(void *arg, const struct zfdb_key *key);
	/* the operation's number, 0 if it was not queued */
	uint32_t (*send)(void *arg, const struct zfdb_key *key, bool add);
	/* the kernel refused, with this errno for the first time */
	void (*refused)(void *arg, const struct zfdb_key *key, bool add, int err);
};

extern struct zfdb_key zflood_key(ifindex_t ifindex, int64_t incarnation, vni_t vni,
				  const struct ipaddr *vtep);
extern void zflood_table_init(struct zfdb_table *table, const struct zflood_calls *calls,
			      void *arg);
extern void zflood_table_answer(struct zfdb_table *table, const struct zfdb_key *key,
				uint32_t request, const struct zfdb_dev_result *result);
/* NULL: nothing is under way */
extern const struct zflood_obj *zflood_table_find(struct zfdb_table *table,
						  const struct zfdb_key *key);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FLOOD_H */
