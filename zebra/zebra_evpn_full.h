// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The book of zebra's full EVPN replays (scope all, asked by bgpd with
 * ZEBRA_EVPN_REPLAY or started when EVPN goes on). zebra_vxlan.c runs the reads; this file only decides who waits for
 * which read, so a unit program can drive every order of events.
 *
 * - One read at a time. A read sends its VNI and ES adds at once
 *   (zevpn_book_begin() marks that moment), then waits for its kernel
 *   reads of the MACs and neighbors; zevpn_book_end() closes it.
 * - A request carries the stamp zevpn_book_stamp() gave when zebra
 *   received it. It joins the read that runs only if that read sent its
 *   adds after the request came (the stamp is older than the read).
 *   Else one more read follows the one that runs: the requester may have
 *   dropped the adds it got before its request (a model bgpd drops what
 *   it holds no object for).
 * - A read that runs for another client (a bgpd gone since) is followed
 *   by one more read too.
 * - The requests answered "not ready" while EVPN is off are parked and
 *   join the next read.
 * - Every DONE of the waiting requests goes out after the last read.
 */

#ifndef _ZEBRA_EVPN_FULL_H
#define _ZEBRA_EVPN_FULL_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct zevpn_full_book {
	/* the ids of the requests the next DONE answers (darr) */
	uint32_t *waiters;
	/* the ids answered "not ready" while EVPN was off (darr) */
	uint32_t *parked;
	/* the client the running read reads for */
	const void *client;
	/* a read runs: it sent its adds and waits for its kernel reads */
	bool running;
	/* one more read follows the running one */
	bool again;
	/* the reads that sent their adds so far: the stamp of a request */
	uint32_t sent;
};

/* The stamp of a request zebra receives now, kept with it until it is answered. */
extern uint32_t zevpn_book_stamp(const struct zevpn_full_book *book);

/*
 * A full read is wanted for client: by a request (zevpn_book_request()),
 * or because EVPN went on (no request: id 0 answers it unless a request
 * waits). The parked requests join. True when the caller must run a read
 * now (zevpn_book_begin(), the adds, the kernel reads); false when one
 * runs: it is taken or one more follows it.
 */
extern bool zevpn_book_start(struct zevpn_full_book *book, const void *client, uint32_t stamp);

/* A request id of client with its stamp: as zevpn_book_start(). */
extern bool zevpn_book_request(struct zevpn_full_book *book, uint32_t id, const void *client,
			       uint32_t stamp);

/* A request while EVPN is off: answered "not ready", kept for the next read. */
extern void zevpn_book_park(struct zevpn_full_book *book, uint32_t id);

/* A read for client starts: its adds are sent from now. */
extern void zevpn_book_begin(struct zevpn_full_book *book, const void *client);

/*
 * The read ended (its kernel reads done). True: one more read must run
 * now (zevpn_book_begin() again), *ids is untouched. False: *ids gets the
 * ids to answer with DONE (darr, the caller frees it), none waits now.
 */
extern bool zevpn_book_end(struct zevpn_full_book *book, uint32_t **ids);

/*
 * The read stops. park (EVPN went off): the waiting ids are parked and
 * returned (darr, the caller answers each "not ready" and frees it).
 * Else (its client is gone): waiting and parked ids are dropped, NULL.
 */
extern uint32_t *zevpn_book_abort(struct zevpn_full_book *book, bool park);

/* client is gone: what it asked for and did not get goes with it. */
extern void zevpn_book_client_gone(struct zevpn_full_book *book, const void *client);

extern void zevpn_book_fini(struct zevpn_full_book *book);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FULL_H */
