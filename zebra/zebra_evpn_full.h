// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The book of zebra's EVPN replays: who waits for which full read (scope
 * all, asked by bgpd with ZEBRA_EVPN_REPLAY or started when EVPN goes on),
 * the requests kept until zebra has read its configuration, and the DONEs
 * that wait for the advertisement engine. zebra_vxlan.c runs the reads and
 * sends; this file decides who gets which answer, so a unit program can
 * drive every order of events.
 *
 * - Everything the book keeps belongs to one client session: a request,
 *   its waiter, its parked id, its DONE. An answer goes only to the
 *   session that asked (zevpn_book_take_dones()), and the end of a
 *   session (zevpn_book_client_gone()) drops what is that session's and
 *   nothing else.
 * - One read at a time. Every read has a number: zevpn_book_begin() gives
 *   it, at the moment the read sends its VNI and ES adds to the session it
 *   reads for. Then the read waits for its kernel reads of the MACs and
 *   neighbors, each tagged with the read's number (zevpn_book_read_id());
 *   zevpn_book_end() closes it.
 * - A kernel read that ends counts only for the read whose number it
 *   carries, and only while that read runs: the kernel reads of a read
 *   that was aborted, or of one before it, end unseen.
 * - A request carries the stamp zevpn_book_stamp() gave when zebra
 *   received it: the number of the last read that began before it. It is
 *   answered at the end of the first read whose number is above that, so
 *   a read that sent its adds after the request came. A request of a
 *   session that the running read does not read for (it reads for one gone
 *   since, or for none) needs a read after that one: the requester did not
 *   get its adds.
 * - zevpn_book_next() alone says when a read begins: one for each selection of
 *   the EVPN VRF, also when nobody asked, and one more for each request that no
 *   later read answers. A read of one instance that the kernel refused for good
 *   is such a request, of zebra itself (zevpn_book_refused()). It is asked
 *   wherever one of these can have changed, so nobody has to remember that a
 *   read was put off.
 * - Each request gets its DONE at the end of the read that answers it,
 *   whatever comes after: a request that needs a later read keeps only
 *   itself waiting, and one more read follows.
 * - The requests answered "not ready" while EVPN is off are parked and
 *   wait for the next read that begins.
 * - A SYNC (bgpd asks for an echo once the answers to what it sent are
 *   out, then sweeps what the read did not bring) is a request of its
 *   session too: its echo carries the id of the session's last SYNC and
 *   goes to that session only (zevpn_book_take_sync()).
 */

#ifndef _ZEBRA_EVPN_FULL_H
#define _ZEBRA_EVPN_FULL_H

#include <stdbool.h>
#include <stdint.h>

#include "vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Retries of a failed kernel read of one read, a dump the kernel cut short. */
#define ZEVPN_BOOK_READ_RETRIES 3

/* One request that waits for a read, or one parked while EVPN is off. */
struct zevpn_full_waiter {
	/* the request's id, echoed in its DONE; 0: a read nobody asked for */
	uint32_t id;
	/* answered by the end of the first read whose number is above this */
	uint32_t after;
	/* the session that asked */
	const void *client;
};

/* A replay request (any scope), kept until zebra has read its configuration. */
struct zevpn_full_req {
	uint8_t scope;
	uint32_t vni;
	char vrf[VRF_NAMSIZ];
	/* the request's id, echoed in its DONE */
	uint32_t id;
	/* zevpn_book_stamp() when zebra received it */
	uint32_t stamp;
	/* the session that sent it */
	const void *client;
};

/* An EVPN_REPLAY_DONE to send once the advertisement engine is idle. */
struct zevpn_full_done {
	bool complete;
	uint8_t scope;
	uint32_t vni;
	/* false: EVPN is off, the request is parked */
	bool ready;
	uint32_t id;
	/*
	 * The EVPN VRF the answer is about, sent as the message's VRF: the
	 * VRF the read that answers it read, else the EVPN VRF when zebra
	 * answered. The requester ignores an answer of an underlay it left.
	 */
	vrf_id_t vrf_id;
	/* the session that asked: the only one it goes to */
	const void *client;
};

/* A SYNC to echo once the advertisement engine is idle. */
struct zevpn_full_sync {
	/* the id of the session's last SYNC, echoed */
	uint32_t id;
	/* the session that asked: the only one the echo goes to */
	const void *client;
};

struct zevpn_full_book {
	/* the requests that wait for a read (darr) */
	struct zevpn_full_waiter *waiters;
	/* the requests answered "not ready" while EVPN was off (darr, after unused) */
	struct zevpn_full_waiter *parked;
	/* the requests kept until the configuration is read (darr) */
	struct zevpn_full_req *held;
	/* the DONEs not sent yet (darr) */
	struct zevpn_full_done *dones;
	/* the SYNCs not echoed yet, one per session (darr) */
	struct zevpn_full_sync *syncs;
	/* the session the running read sent its adds to; NULL: none, or gone since */
	const void *client;
	/* the EVPN VRF of the running or the last read */
	vrf_id_t vrf_id;
	/* a read runs: it sent its adds and waits for its kernel reads */
	bool running;
	/* the number of the last read that began: the stamp of a request */
	uint32_t sent;
	/* the number of the selection that read was for, 0: none began */
	uint64_t read_for;
	/* the kernel refused to read one instance's hosts since that read began */
	bool refused;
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
 * Is a full read due now? selection is the number of the selected EVPN VRF, 0
 * while EVPN is off, ready whether zebra has read its configuration. True: the
 * caller runs one (zevpn_book_begin(), the adds, the kernel reads). While one
 * runs none is due, its end asks again.
 */
extern bool zevpn_book_next(const struct zevpn_full_book *book, uint64_t selection, bool ready);

/* The request id of client with its stamp waits for a read. */
extern void zevpn_book_request(struct zevpn_full_book *book, uint32_t id, const void *client,
			       uint32_t stamp);

/* The kernel refused to read the hosts of one instance: a full read brings them. */
extern void zevpn_book_refused(struct zevpn_full_book *book);

/*
 * A request of client while EVPN is off: kept for the next read, and its
 * DONE "not ready" for the EVPN VRF vrf_id queued.
 */
extern void zevpn_book_park(struct zevpn_full_book *book, uint32_t id, const void *client,
			    vrf_id_t vrf_id);

/* A request that came before zebra read its configuration: kept with its session. */
extern void zevpn_book_hold(struct zevpn_full_book *book, const struct zevpn_full_req *req);

/*
 * The configuration is read: the kept requests of live (the session that
 * gets zebra's EVPN messages now, NULL: none) to answer, in order (darr,
 * the caller frees it). Those of another session are dropped: nobody
 * answers them.
 */
extern struct zevpn_full_req *zevpn_book_take_held(struct zevpn_full_book *book, const void *live);

/* A DONE to send to the session done->client once the advertisement engine is idle. */
extern void zevpn_book_done(struct zevpn_full_book *book, const struct zevpn_full_done *done);

/*
 * The DONEs to send now to live, in order (darr, the caller frees it).
 * Those of another session are dropped: it is gone or never gets them.
 */
extern struct zevpn_full_done *zevpn_book_take_dones(struct zevpn_full_book *book,
						     const void *live);

/* A SYNC id of client: echoed once the advertisement engine is idle. */
extern void zevpn_book_sync(struct zevpn_full_book *book, const void *client, uint32_t id);

/*
 * The echo to send now to live: true, *id the id of live's last SYNC.
 * The SYNCs of another session are dropped: it is gone or never gets
 * zebra's messages.
 */
extern bool zevpn_book_take_sync(struct zevpn_full_book *book, const void *live, uint32_t *id);

/*
 * A read for client in the EVPN VRF vrf_id, the selection of that number,
 * starts: its adds are sent from now, it has a new number, its DONEs name
 * vrf_id. The parked requests join, each for its own session. Of a read that
 * no request of client waits for, client is told with id 0.
 */
extern void zevpn_book_begin(struct zevpn_full_book *book, const void *client, vrf_id_t vrf_id,
			     uint64_t selection);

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
 * The read ended (its kernel reads done): the DONEs of the requests it
 * answers are queued (complete as book->complete). The others wait on:
 * zevpn_book_next().
 */
extern void zevpn_book_end(struct zevpn_full_book *book);

/*
 * EVPN went off: the read stops, its waiting requests are parked and their
 * DONEs "not ready" for the read's VRF queued, the SYNCs are not echoed. The kernel reads of
 * the stopped read end unseen.
 */
extern void zevpn_book_abort(struct zevpn_full_book *book);

/*
 * The session client ended: what it asked for and did not get goes with
 * it, what other sessions asked stays. A read it runs goes on (its kernel
 * reads are in flight) for nobody.
 */
extern void zevpn_book_client_gone(struct zevpn_full_book *book, const void *client);

extern void zevpn_book_fini(struct zevpn_full_book *book);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FULL_H */
