// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The bridge's row of a MAC, decided without I/O.
 *
 * The row says behind which port of the bridge a MAC is. Its key is the
 * bridge, the VLAN and the MAC, the port is a value. zebra writes it, and the
 * kernel writes the same row when it learns a host. The kernel has no write
 * that spares a learned row, so an operation can take a host's. Then the
 * host's own message brings the row back.
 *
 * That needs a host's word to be told from an echo of zebra's write:
 *
 * - One operation of a key is out at a time.
 * - The messages an operation causes are read in front of its answer.
 * - A key is open while an operation that can touch its row is out: its own,
 *   or one of the MAC at VLAN 0, a write without a VLAN reaches the row in
 *   every VLAN. What the kernel says of an open key may be older than what
 *   the operation makes of the row, so it ends nothing. A read, whose rows
 *   pass the messages that wait, is asked again.
 *
 * The object and the table are those of zebra_evpn_fdb_obj.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_FDB_BR_H
#define _ZEBRA_EVPN_FDB_BR_H

#include "zebra/zebra_evpn_fdb.h"
#include "zebra/zebra_evpn_fdb_obj.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- the wish ---- */

enum zfdb_br_want {
	/* no row of zebra */
	ZFDB_BR_NONE = 0,
	/* on the VXLAN port: the MAC is behind the network */
	ZFDB_BR_NET,
	/* on an access port, static: a peer of the segment has the MAC too */
	ZFDB_BR_ACCESS,
	/* a host's row on its port: put back if it is not there, it ages */
	ZFDB_BR_HOST,
	/* zebra lets go: its row on a VXLAN port goes, a static one ages */
	ZFDB_BR_RELEASE,
};

struct zfdb_br_wish {
	enum zfdb_br_want want : 8;
	/* net */
	bool sticky;
	/* access and host: nobody has spoken there */
	bool inactive;
	/* net, access and host: the port */
	ifindex_t port;
	/* net: the device's row, for what a remote FIB is told */
	vni_t vni;
	struct zfdb_dev_wish to;
};

/* The bridge's own entry for a gateway's MAC, which has the same key */
enum zfdb_br_gateway {
	/* none is wanted, or none can come */
	ZFDB_BR_GATEWAY_NONE = 0,
	/* wanted, and its add has no answer yet */
	ZFDB_BR_GATEWAY_COMES,
	/* wanted and there */
	ZFDB_BR_GATEWAY_IN,
};

/* What an instance that speaks for the key has about the MAC */
struct zfdb_br_claim {
	/* the instance is there. Its place is none if it has not the MAC */
	bool there;
	enum zfdb_dev_place place;
	/* its VXLAN port */
	ifindex_t vxlan;
	vni_t vni;
	/* what is wished in the device's row, and whether the kernel refused that */
	struct zfdb_dev_wish to;
	bool to_refused;
	/* remote: the route says that the MAC does not move */
	bool is_static;
	/* a duplicate that is held still */
	bool frozen;
	/* local: */
	bool gateway;
	bool peer_static;
	/* a segment's MAC has the segment in this VLAN, and the port is known and in the bridge */
	bool place_known;
	bool segment_by_network;
	bool inactive;
	ifindex_t port;
};

struct zfdb_br_facts {
	/* zebra stops */
	bool stopping;
	/* the key has no VLAN and the bridge filters by VLAN */
	bool no_vlan;
	enum zfdb_br_gateway gateway;
	/* the L2 instance and the L3 instance of the VLAN */
	struct zfdb_br_claim l2;
	struct zfdb_br_claim l3;
};

/* The wish. *asleep: nothing may be sent now, the row stays as it is */
extern struct zfdb_br_wish zfdb_br_wish(const struct zfdb_br_facts *facts, bool *asleep);

extern bool zfdb_br_wish_same(const struct zfdb_br_wish *a, const struct zfdb_br_wish *b);

/* ---- the operation ---- */

struct zfdb_br_row {
	ifindex_t port;
	enum zfdb_br_row_state {
		ZFDB_BR_ROW_DYNAMIC = 0,
		ZFDB_BR_ROW_STATIC,
		/* the bridge's or the port's own address: frames go up */
		ZFDB_BR_ROW_LOCAL,
	} state;
	bool sticky;
	bool extern_learn;
	/* the kernel tells of its activity. Every put of zebra on an access port asks for it */
	bool watched;
	bool inactive;
	/* local, and of the bridge itself or of a device above it */
	bool on_bridge;
};

enum zfdb_br_msg {
	/* no message: the operation has its result */
	ZFDB_BR_MSG_END = 0,
	/* read the row by its key */
	ZFDB_BR_MSG_LOOK,
	/* write op->put */
	ZFDB_BR_MSG_PUT,
	/* take the row away if it is on op->port */
	ZFDB_BR_MSG_DELETE,
};

/* The most messages one operation sends */
#define ZFDB_BR_MSG_MAX 6

struct zfdb_br_answer {
	enum zfdb_dev_answer_kind kind;
	int err;
	struct zfdb_br_row row;
};

enum zfdb_br_outcome {
	/* nothing was answered so far */
	ZFDB_BR_OUTCOME_NONE = 0,
	/* the wished row is there */
	ZFDB_BR_STANDS,
	/* no row of zebra is there */
	ZFDB_BR_NO_ROW,
	/* a row is there that is not zebra's, or no more */
	ZFDB_BR_LEFT,
	/* the kernel did not take the row, or a local one is in its place */
	ZFDB_BR_REFUSED,
	/* no row can be there: the port is down, has left or lacks the VLAN */
	ZFDB_BR_NO_PLACE,
	/* what is there cannot be said */
	ZFDB_BR_NOT_KNOWN,
	/* the kernel was not asked */
	ZFDB_BR_NO_KERNEL,
};

struct zfdb_br_result {
	enum zfdb_br_outcome outcome : 8;
	/* stands: nobody has spoken there, also if the wish says otherwise */
	bool inactive;
	/* the row to unlearn may still be there */
	bool unlearn_again;
	/* refused, no place: the errno of the write, 0 for a local row. Not known: the last */
	int err;
};

extern bool zfdb_br_failed(enum zfdb_br_outcome outcome);
extern const char *zfdb_br_outcome_name(enum zfdb_br_outcome outcome);

enum zfdb_br_phase {
	ZFDB_BR_PHASE_START = 0,
	ZFDB_BR_PHASE_UNLEARN,
	ZFDB_BR_PHASE_DELETE_OWN,
	ZFDB_BR_PHASE_LOOK,
	/* a row that a put cannot turn into the wish, or that has to go */
	ZFDB_BR_PHASE_DELETE_FOUND,
	ZFDB_BR_PHASE_PUT,
	/* zebra's row that a refused put has left */
	ZFDB_BR_PHASE_DELETE_REFUSED,
	ZFDB_BR_PHASE_END,
};

/* Of the L2 and of the L3 instance of a VLAN: more are not written for one key at a time */
#define ZFDB_BR_BEFORE 2

struct zfdb_br_operation {
	struct zfdb_br_wish wish;
	/* the VXLAN port on which the last answer left zebra's row, or 0 */
	ifindex_t own;
	/*
	 * The VXLAN ports on which one of zebra may stand, or 0: where it was
	 * written, and those of the key's instances, where a write without a
	 * VLAN may have put one.
	 */
	ifindex_t before[ZFDB_BR_BEFORE];
	ifindex_t vxlan[ZFDB_BR_BEFORE];
	/* take the row off this port first, or 0 */
	ifindex_t unlearn;
	/* a local row on the bridge may make room */
	bool local_goes;

	/* of the message that is asked for */
	ifindex_t port;
	struct zfdb_br_row put;

	enum zfdb_br_phase phase;
	/* the port of zebra's row that was found and still stands, or 0 */
	ifindex_t found;
	/* release: the access port of a static row, which gets one that ages */
	ifindex_t ages;
	int refused;
	struct zfdb_br_result result;
};

/*
 * The next message of an operation. answer is that to the message before
 * and NULL for the first one. Behind ZFDB_BR_MSG_END op->result is set.
 */
extern enum zfdb_br_msg zfdb_br_next(struct zfdb_br_operation *op,
				     const struct zfdb_br_answer *answer);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FDB_BR_H */
