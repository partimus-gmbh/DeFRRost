// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a row on a VXLAN device says, and when to look for leftovers, without
 * I/O.
 *
 * The kernel tells of its rows by messages and by reads. Such a row is late by
 * the time it is read, and nobody knows who wrote it. So it never makes,
 * changes or ends an entry of zebra. All it can do is to ring its key: the
 * object behind the key looks for itself, see zebra_evpn_fdb_obj.h.
 *
 * - zfdb_heard() says whether a row rings its key.
 * - zfdb_look_step() says when all rows are read, so that what an earlier zebra
 *   or another program left rings too. That is behind the start, and whenever
 *   something new becomes EVPN's.
 * - struct zfdb_left has the places that were EVPN's until the look was over.
 *   What an earlier zebra left there is for the look too.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_FDB_LOOK_H
#define _ZEBRA_EVPN_FDB_LOOK_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/vlan.h"

#include "zebra/zebra_evpn_fdb.h"
#include "zebra/zebra_evpn_fdb_br.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- what is heard ---- */

/* What the object of the key sent last */
enum zfdb_heard_sent {
	/* there is no object */
	ZFDB_HEARD_SENT_BY_NOBODY = 0,
	/* no row of zebra: none is wished, it lets go, or it is a host's own */
	ZFDB_HEARD_SENT_NO_ROW,
	/* a row on this device */
	ZFDB_HEARD_SENT_NET,
	/* the bridge's row, on an access port */
	ZFDB_HEARD_SENT_ACCESS,
};

/* The row the kernel tells of */
enum zfdb_heard_row {
	/* it is deleted */
	ZFDB_HEARD_NO_ROW = 0,
	/* the row that was sent last, in all that a look would see */
	ZFDB_HEARD_AS_SENT,
	/* another row with a mark of zebra: extern_learn or sticky */
	ZFDB_HEARD_MARKED,
	/* another row without one */
	ZFDB_HEARD_UNMARKED,
};

struct zfdb_heard {
	enum zfdb_heard_sent sent;
	enum zfdb_heard_row row;
	/* These count for a key without an object. The key is EVPN's, or its place was */
	bool of_evpn;
	/* an instance has the MAC, and the place where the row is */
	bool known;
	/* the start of zebra is over, see zfdb_look_started() */
	bool started;
};

enum zfdb_heard_ring {
	ZFDB_HEARD_NOTHING = 0,
	/* the key rings */
	ZFDB_HEARD_KEY,
	/*
	 * A leftover: nobody has an object for it. The MAC's other key rings
	 * too, since only one of the two rows may have been seen, and the look
	 * has found something
	 */
	ZFDB_HEARD_BOTH_KEYS,
};

extern enum zfdb_heard_ring zfdb_heard(const struct zfdb_heard *heard);

/* What the object of a device's row sent last, NULL if there is no object */
extern enum zfdb_heard_sent zfdb_heard_dev_sent(const struct zfdb_dev_wish *sent);

/* A device's row against it. No row: NULL */
extern enum zfdb_heard_row zfdb_heard_dev_row(const struct zfdb_dev_row *row,
					      const struct zfdb_dev_wish *sent);

/* The same for the bridge's row. The bridge's own entry of a gateway is none on a port */
extern enum zfdb_heard_sent zfdb_heard_br_sent(const struct zfdb_br_obj *obj);

/* A row on a VXLAN port against it. No row: NULL, no object: NULL */
extern enum zfdb_heard_row zfdb_heard_br_row(const struct zfdb_br_row *row,
					     const struct zfdb_br_obj *obj);

/* ---- the look ---- */

/*
 * A dump of the kernel can miss rows while others are deleted, and nothing
 * marks it. So all rows are read at least twice, and again while a read finds
 * something, with a pause in between.
 */
#define ZFDB_LOOK_READS_MIN 2
#define ZFDB_LOOK_READS_MAX 4

/* seconds. Each pause is twice the one before, until the look is over */
#define ZFDB_LOOK_PAUSE_MIN 1
#define ZFDB_LOOK_PAUSE_MAX 10

enum zfdb_look_state {
	/* zebra starts: a row that nobody wishes yet stays */
	ZFDB_LOOK_START = 0,
	/* a read of all rows is out */
	ZFDB_LOOK_READING,
	ZFDB_LOOK_PAUSE,
	ZFDB_LOOK_OVER,
};

enum zfdb_look_event {
	/* the time of the start is over. Nothing else ends it */
	ZFDB_LOOK_EV_STARTED = 0,
	/* something became EVPN's whose rows nobody has looked at */
	ZFDB_LOOK_EV_ASKED,
	/* a row said ZFDB_HEARD_BOTH_KEYS */
	ZFDB_LOOK_EV_FOUND,
	/* the read is whole */
	ZFDB_LOOK_EV_READ,
	/* it failed, or could not be queued */
	ZFDB_LOOK_EV_READ_FAILED,
	ZFDB_LOOK_EV_PAUSE_ENDS,
	/* zebra stops. Nobody may ask behind it */
	ZFDB_LOOK_EV_STOP,
};

/* What the caller has to do */
enum zfdb_look_do {
	ZFDB_LOOK_DO_NOTHING = 0,
	/* read all rows. If that cannot be queued: ZFDB_LOOK_EV_READ_FAILED */
	ZFDB_LOOK_DO_READ,
	/* ZFDB_LOOK_EV_PAUSE_ENDS in look->pause seconds */
	ZFDB_LOOK_DO_PAUSE,
};

/* All zero when zebra starts */
struct zfdb_look {
	enum zfdb_look_state state : 8;
	/* the whole reads since somebody asked */
	uint8_t reads;
	/* while the read is out */
	bool found;
	bool asked;
	/* the last pause, 0 for none since the look was over */
	uint8_t pause;
};

extern enum zfdb_look_do zfdb_look_step(struct zfdb_look *look, enum zfdb_look_event event);
/* For the show */
extern const char *zfdb_look_state_name(enum zfdb_look_state state);

static inline bool zfdb_look_started(const struct zfdb_look *look)
{
	return look->state != ZFDB_LOOK_START;
}

/* ---- the places that were left ---- */

/*
 * Where an instance has rows: a VNI on its VXLAN device, or a VLAN in a bridge,
 * 0 without filtering. The other number is 0.
 */
struct zfdb_place_key {
	ifindex_t ifindex;
	int64_t incarnation;
	vni_t vni;
	vlanid_t vlan;
};

/*
 * An instance that ends or moves takes the rows away that this zebra has written.
 * It has no object for those of an earlier one until a route names the MAC or the
 * look finds them. The place is all that is known of them.
 */
struct zfdb_left {
	/* a darr in order, each place once */
	struct zfdb_place_key *places;
};

/*
 * An instance has left the place. Behind the look nothing can be left there. A
 * read that is out may have told of its rows before, when they were nobody's: a
 * place that is new asks for the look anew, as something that became EVPN's does.
 * Each place asks once, and at most one read begins in ZFDB_LOOK_PAUSE_MAX.
 */
extern void zfdb_left_note(struct zfdb_left *left, struct zfdb_look *look,
			   const struct zfdb_place_key *place);
extern bool zfdb_left_has(const struct zfdb_left *left, const struct zfdb_place_key *place);
/* Behind each step of the look: once it is over the places are anybody's */
extern void zfdb_left_follow(struct zfdb_left *left, const struct zfdb_look *look);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FDB_LOOK_H */
