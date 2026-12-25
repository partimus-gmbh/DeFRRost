// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The registrations of tagged dataplane requests, without I/O.
 *
 * A requester class registers once and gets a class number. Each request
 * it publishes carries (class, id): the id is taken before the request is
 * built and comes back with its one result, which goes to the class's
 * result function. The table here decides every transition: which id a
 * request gets, whether a refused request gives its id back, whether a
 * result is delivered or counted and dropped, what a forget does. The
 * caller does the I/O and acts on the answer alone.
 *
 * Ids are per class, from 1 to the table's id_max, never 0. A cursor per
 * class moves forward and skips every id still held (LIVE or FORGOTTEN),
 * so an id comes back only after the cursor has passed every other id of
 * its class. Classes share nothing.
 *
 * Assumed, not decided here: a published request comes back at most once,
 * as one result; a requester forgets only an id it holds whose result it
 * has not received; every call runs on one thread.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_REQ_H
#define _ZEBRA_EVPN_REQ_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Class 0 is NONE: a request without a class takes today's path */
#define ZEVPN_REQ_CLASS_NONE 0
/* The most classes a table can be made for */
#define ZEVPN_REQ_CLASS_LIMIT 8

enum zevpn_req_slot {
	ZEVPN_REQ_FREE = 0,
	/* published or about to be, its result is owed to the class */
	ZEVPN_REQ_LIVE,
	/* the requester lost interest, its result is counted and dropped */
	ZEVPN_REQ_FORGOTTEN,
};

/*
 * Where the table keeps the state of each id. FREE is the state of an id
 * the store holds nothing for, set(FREE) drops what it holds. clear()
 * drops everything.
 */
struct zevpn_req_store {
	enum zevpn_req_slot (*get)(void *arg, uint8_t cls, uint32_t id);
	void (*set)(void *arg, uint8_t cls, uint32_t id, enum zevpn_req_slot slot);
	void (*clear)(void *arg);
	void *arg;
};

struct zevpn_req_class {
	bool registered;
	/* the last id handed out, 0 before the first */
	uint32_t cursor;
	/* ids LIVE or FORGOTTEN */
	uint32_t held;
	/* results counted and dropped */
	uint64_t discarded;
};

struct zevpn_req_table {
	bool closed;
	uint8_t class_max;
	uint32_t id_max;
	uint8_t registered;
	/* results of a class that is not registered */
	uint64_t discarded;
	struct zevpn_req_class cls[ZEVPN_REQ_CLASS_LIMIT + 1];
	struct zevpn_req_store store;
};

enum zevpn_req_event_kind {
	/* a requester class registers */
	ZEVPN_REQ_REGISTER,
	/* a request of cls is about to be built: take an id for it */
	ZEVPN_REQ_RESERVE,
	/* the request of id was refused before it was published */
	ZEVPN_REQ_REFUSED,
	/* the result of (cls, id) came back */
	ZEVPN_REQ_RESULT,
	/* the requester lost interest in id */
	ZEVPN_REQ_FORGET,
	/* zebra ends: every registration ends, the table closes */
	ZEVPN_REQ_TERMINATE,
};

struct zevpn_req_event {
	enum zevpn_req_event_kind kind;
	uint8_t cls;
	uint32_t id;
};

enum zevpn_req_verdict {
	/* register: cls is the new class. reserve: id is taken. refused,
	 * forget, terminate: applied
	 */
	ZEVPN_REQ_DONE,
	/* nothing changed: register with the table full or closed, reserve
	 * for class 0, a class not registered, a closed table or with no id
	 * free, refused or forget for an id that is not LIVE
	 */
	ZEVPN_REQ_REFUSE,
	/* result: hand it to the class's result function, the id is FREE */
	ZEVPN_REQ_DELIVER,
	/* result: counted and dropped */
	ZEVPN_REQ_DISCARD,
};

struct zevpn_req_answer {
	enum zevpn_req_verdict verdict;
	uint8_t cls;
	uint32_t id;
};

extern void zevpn_req_table_init(struct zevpn_req_table *table, uint8_t class_max, uint32_t id_max,
				 const struct zevpn_req_store *store);

/* The one transition function of the table */
extern struct zevpn_req_answer zevpn_req_step(struct zevpn_req_table *table,
					      const struct zevpn_req_event *event);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_REQ_H */
