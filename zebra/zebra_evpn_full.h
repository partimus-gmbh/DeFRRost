// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The book of zebra's full EVPN replays (scope all, asked by bgpd with
 * ZEBRA_EVPN_REPLAY or started when EVPN goes on). zebra_vxlan.c runs the reads; this file only decides who waits for
 * which read, so a unit program can drive every order of events.
 *
 * - One read at a time. Every read has a number: zevpn_book_begin() gives
 *   it, at the moment the read sends its VNI and ES adds. Then the read
 *   waits for its kernel reads of the MACs and neighbors, each tagged with
 *   the read's number (zevpn_book_read_id()); zevpn_book_end() closes it.
 * - A kernel read that ends counts only for the read whose number it
 *   carries, and only while that read runs: the kernel reads of a read
 *   that was aborted, or of one before it, end unseen.
 * - A request carries the stamp zevpn_book_stamp() gave when zebra
 *   received it: the number of the last read that began before it. It is
 *   answered at the end of the first read whose number is above that, so
 *   a read that sent its adds after the request came. A request that
 *   comes while a read for another client (a bgpd gone since) runs needs
 *   a read after that one: the requester may have dropped the adds it got
 *   before its request (a model bgpd drops what it holds no object for).
 * - Each request gets its DONE at the end of the read that answers it,
 *   whatever comes after: a request that needs a later read keeps only
 *   itself waiting, and one more read follows.
 * - Only one client asks (the client of zebra's EVPN messages): what
 *   waits for another one when a client wants a read is dropped, its DONE
 *   would go to the one that asks now.
 * - The requests answered "not ready" while EVPN is off are parked and
 *   wait for the next read that begins.
 */

#ifndef _ZEBRA_EVPN_FULL_H
#define _ZEBRA_EVPN_FULL_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Retries of a failed kernel read of one read, a dump the kernel cut short. */
#define ZEVPN_BOOK_READ_RETRIES 3

/* One request that waits for a read. */
struct zevpn_full_waiter {
	/* the request's id, echoed in its DONE; 0: a read nobody asked for */
	uint32_t id;
	/* answered by the end of the first read whose number is above this */
	uint32_t after;
	/* the client it waits for */
	const void *client;
};

struct zevpn_full_book {
	/* the requests that wait for a read (darr) */
	struct zevpn_full_waiter *waiters;
	/* the ids answered "not ready" while EVPN was off (darr) */
	uint32_t *parked;
	/* the client the running read reads for */
	const void *client;
	/* a read runs: it sent its adds and waits for its kernel reads */
	bool running;
	/* the number of the last read that began: the stamp of a request */
	uint32_t sent;
	/* the kernel reads of the running read not ended yet */
	unsigned int inflight;
	/* the retries of a failed kernel read left to the running read */
	unsigned int retries;
	/* every kernel read of the last read succeeded */
	bool complete;
};

/* The stamp of a request zebra receives now, kept with it until it is answered. */
extern uint32_t zevpn_book_stamp(const struct zevpn_full_book *book);

/*
 * A full read is wanted for client: by a request (zevpn_book_request()),
 * or because EVPN went on (no request: id 0 answers it unless a request
 * waits for the same read or a later one). The parked requests join. True
 * when the caller must run a read now (zevpn_book_begin(), the adds, the
 * kernel reads); false when one runs: the wanted read is that one or one
 * that follows it.
 */
extern bool zevpn_book_start(struct zevpn_full_book *book, const void *client, uint32_t stamp);

/* A request id of client with its stamp: as zevpn_book_start(). */
extern bool zevpn_book_request(struct zevpn_full_book *book, uint32_t id, const void *client,
			       uint32_t stamp);

/* A request while EVPN is off: answered "not ready", kept for the next read. */
extern void zevpn_book_park(struct zevpn_full_book *book, uint32_t id);

/* A read for client starts: its adds are sent from now, it has a new number. */
extern void zevpn_book_begin(struct zevpn_full_book *book, const void *client);

/* The number a kernel read of the running read carries, 0 while none runs. */
extern uint32_t zevpn_book_read_id(const struct zevpn_full_book *book);

/* A kernel read of the running read was asked: queued, or it failed at once. */
extern void zevpn_book_read_sent(struct zevpn_full_book *book, bool queued);

enum zevpn_book_read_end {
	/* not a kernel read of the running read: it ends unseen */
	ZEVPN_BOOK_READ_OTHER,
	/* it succeeded */
	ZEVPN_BOOK_READ_OK,
	/* it failed: ask it again (zevpn_book_read_sent() again) */
	ZEVPN_BOOK_READ_RETRY,
	/* it failed with no retry left: the read is incomplete */
	ZEVPN_BOOK_READ_FAILED,
};

/* A kernel read with the number read ended, ok or failed. */
extern enum zevpn_book_read_end zevpn_book_read_done(struct zevpn_full_book *book, uint32_t read,
						     bool ok);

/* The running read has no kernel read left: zevpn_book_end() follows. */
extern bool zevpn_book_reads_done(const struct zevpn_full_book *book);

/*
 * The read ended (its kernel reads done). *ids gets the ids of the
 * requests it answers, to answer with DONE (darr, the caller frees it;
 * book->complete says whether the read is complete). True: requests wait
 * for a later read, one more must run now (zevpn_book_begin() again).
 */
extern bool zevpn_book_end(struct zevpn_full_book *book, uint32_t **ids);

/*
 * The read stops. park (EVPN went off): the waiting ids are parked and
 * returned (darr, the caller answers each "not ready" and frees it).
 * Else (its client is gone): waiting and parked ids are dropped, NULL.
 * The kernel reads of the stopped read end unseen.
 */
extern uint32_t *zevpn_book_abort(struct zevpn_full_book *book, bool park);

/* client is gone: what it asked for and did not get goes with it. */
extern void zevpn_book_client_gone(struct zevpn_full_book *book, const void *client);

extern void zevpn_book_fini(struct zevpn_full_book *book);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FULL_H */
