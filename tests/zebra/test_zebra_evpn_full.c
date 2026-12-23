// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The book of zebra's full EVPN replays (zebra/zebra_evpn_full.c): which
 * request a read answers, when one more read follows, and which kernel
 * read counts for which read. A topotest cannot
 * hold zebra between the adds of its read and the end of its kernel reads
 * (the dplane answers within milliseconds), so the orders are driven here
 * as zebra_vxlan.c drives the book: zevpn_book_request() where a request
 * comes, zevpn_book_next() (true: zebra runs a read), zevpn_book_begin() where
 * the read sends its VNI and ES adds, zevpn_book_read_sent() for each of
 * its kernel reads, zevpn_book_read_done() where one ends, and
 * zevpn_book_end() where none is left.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "jhash.h"
#include "printfrr.h"
#include "zclient.h"

#include "zebra/zebra_evpn_full.h"

/* two client sessions: the bgpd that asks, a bgpd gone since */
static const int client_a, client_b;
#define A (&client_a)
#define B (&client_b)

/* the VRF ids of two underlays: the one EVPN runs in, the one it moves to */
#define UNDERLAY     5
#define NEW_UNDERLAY 9

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ids (darr) are want (n of them), in order; ids freed and set to NULL. */
static bool ids_are(uint32_t **ids, const uint32_t *want, unsigned int n)
{
	bool ok = darr_len(*ids) == n;
	unsigned int i;

	for (i = 0; ok && i < n; i++)
		ok = (*ids)[i] == want[i];
	if (!ok) {
		printf("got");
		for (i = 0; i < darr_len(*ids); i++)
			printf(" %u", (*ids)[i]);
		printf("\n");
	}
	darr_free(*ids);
	return ok;
}

/*
 * The DONEs queued for live with ready as given: their ids appended to
 * *ids; every DONE of the book is taken (those of another session drop).
 */
static void dones_of(struct zevpn_full_book *book, const void *live, bool ready, uint32_t **ids)
{
	struct zevpn_full_done *dones = zevpn_book_take_dones(book, live), *d;

	darr_foreach_p (dones, d)
		if (d->done.ready == ready)
			*darr_append(*ids) = d->done.request.id;
	darr_free(dones);
}

/* EVPN is on and the configuration read, the selection is the first one: a read is due */
static bool is_due(const struct zevpn_full_book *book)
{
	return zevpn_book_next(book, 1, true);
}

/* A request comes. True: zebra runs a read now. */
static bool asks(struct zevpn_full_book *book, uint32_t id, const void *client, uint32_t stamp)
{
	zevpn_book_request(book, id, client, stamp);
	return is_due(book);
}

/* The read ends. True: zebra runs one more. */
static bool ends(struct zevpn_full_book *book)
{
	zevpn_book_end(book);
	return is_due(book);
}

/* The read ends: *ids gets the ids of the DONEs it gives live. True: one more read. */
static bool end_read(struct zevpn_full_book *book, const void *live, uint32_t **ids)
{
	bool more = ends(book);

	dones_of(book, live, true, ids);
	return more;
}

/* The read zebra runs: started where the book says so. */
static bool run_if(struct zevpn_full_book *book, bool run, const void *client)
{
	if (run)
		zevpn_book_begin(book, client, UNDERLAY, 1);
	return run;
}

/*
 * zebra's own read (EVPN went on) has sent its adds and waits for its
 * kernel reads; bgpd's request comes now: it does not join. The read
 * answers what it covers (id 0), one more read follows for the request.
 */
static void request_after_the_adds(void)
{
	struct zevpn_full_book book = {};
	const uint32_t first[] = { 0 }, second[] = { 7 };
	uint32_t *ids = NULL;
	bool ok, more;

	ok = run_if(&book, is_due(&book), A);
	ok = ok && !asks(&book, 7, A, zevpn_book_stamp(&book));
	more = end_read(&book, A, &ids);
	ok = ok && more && ids_are(&ids, first, 1) && darr_len(book.waiters) == 1;
	run_if(&book, more, A);
	ok = ok && !end_read(&book, A, &ids) && ids_are(&ids, second, 1);
	ok = ok && book.sent == 2 && !book.running;
	check("a request after the read sent its adds: one more read, its DONE after it", ok);
	zevpn_book_fini(&book);
}

/*
 * A request zebra received before the read began (kept until the
 * configuration was read, answered while the read runs): the read's adds
 * come after it, it joins, no second read.
 */
static void request_before_the_adds(void)
{
	struct zevpn_full_book book = {};
	const uint32_t want[] = { 0, 7 };
	uint32_t stamp = zevpn_book_stamp(&book);
	uint32_t *ids = NULL;
	bool ok;

	ok = run_if(&book, is_due(&book), A);
	ok = ok && !asks(&book, 7, A, stamp);
	ok = ok && !end_read(&book, A, &ids) && ids_are(&ids, want, 2);
	ok = ok && book.sent == 1;
	check("a request received before the read sent its adds joins it", ok);
	zevpn_book_fini(&book);
}

/* No read runs: a request starts one and its DONE ends it. */
static void request_alone(void)
{
	struct zevpn_full_book book = {};
	const uint32_t want[] = { 5 };
	uint32_t *ids = NULL;
	bool ok;

	ok = run_if(&book, asks(&book, 5, A, zevpn_book_stamp(&book)), A);
	ok = ok && !end_read(&book, A, &ids) && ids_are(&ids, want, 1);
	check("a request with no read running starts one", ok);
	zevpn_book_fini(&book);
}

/*
 * A read for a client gone since: a request of the new one gets one more
 * read, and the read of the gone one answers nothing (its DONE would go to
 * the new one, before the read the new one needs).
 */
static void request_of_another_client(void)
{
	struct zevpn_full_book book = {};
	const uint32_t want[] = { 5 };
	uint32_t stamp = zevpn_book_stamp(&book);
	uint32_t *ids = NULL;
	bool ok, more;

	ok = run_if(&book, is_due(&book), B);
	ok = ok && !asks(&book, 5, A, stamp);
	more = end_read(&book, A, &ids);
	ok = ok && more && darr_len(ids) == 0;
	darr_free(ids);
	run_if(&book, more, A);
	ok = ok && !end_read(&book, A, &ids) && ids_are(&ids, want, 1);
	check("a request while a read for another client runs: one more read", ok);
	zevpn_book_fini(&book);
}

/* A request during the extra read gets one more again. */
static void request_during_the_extra_read(void)
{
	struct zevpn_full_book book = {};
	const uint32_t first[] = { 0 }, second[] = { 7 }, third[] = { 8 };
	uint32_t *ids = NULL;
	bool ok, more;

	ok = run_if(&book, is_due(&book), A);
	ok = ok && !asks(&book, 7, A, zevpn_book_stamp(&book));
	more = end_read(&book, A, &ids);
	ok = ok && more && ids_are(&ids, first, 1);
	run_if(&book, more, A);
	ok = ok && !asks(&book, 8, A, zevpn_book_stamp(&book));
	more = end_read(&book, A, &ids);
	ok = ok && more && ids_are(&ids, second, 1);
	run_if(&book, more, A);
	ok = ok && !end_read(&book, A, &ids) && ids_are(&ids, third, 1);
	ok = ok && book.sent == 3;
	check("a request during the extra read: one more read again", ok);
	zevpn_book_fini(&book);
}

/*
 * One request comes during each read, without end: every request gets its
 * DONE at the end of the read after it came, while the stream goes on; the
 * book never holds more than the one request the running read cannot
 * answer.
 */
static void waiter_under_a_steady_stream(void)
{
	struct zevpn_full_book book = {};
	uint32_t *ids = NULL;
	uint32_t id;
	bool ok, more;

	ok = run_if(&book, asks(&book, 1, A, zevpn_book_stamp(&book)), A);
	for (id = 2; ok && id <= 50; id++) {
		const uint32_t want[] = { id - 1 };

		ok = !asks(&book, id, A, zevpn_book_stamp(&book));
		ok = ok && darr_len(book.waiters) <= 2;
		more = end_read(&book, A, &ids);
		ok = ok && more && ids_are(&ids, want, 1);
		run_if(&book, more, A);
	}
	ok = ok && !end_read(&book, A, &ids) && darr_len(ids) == 1 && ids[0] == 50;
	darr_free(ids);
	check("a request under a steady stream of requests gets its DONE after its read", ok);
	zevpn_book_fini(&book);
}

/* The requests kept while EVPN was off join the read EVPN going on starts. */
static void parked_join(void)
{
	struct zevpn_full_book book = {};
	const uint32_t want[] = { 3, 4 };
	uint32_t *ids = NULL;
	bool ok;

	zevpn_book_park(&book, 3, A, UNDERLAY);
	zevpn_book_park(&book, 4, A, UNDERLAY);
	dones_of(&book, A, false, &ids);
	ok = ids_are(&ids, want, 2);
	ok = ok && run_if(&book, is_due(&book), A);
	ok = ok && darr_len(book.parked) == 0;
	ok = ok && !end_read(&book, A, &ids) && ids_are(&ids, want, 2);
	check("the requests kept while EVPN was off join the read when it goes on", ok);
	zevpn_book_fini(&book);
}

/* EVPN goes off while a read runs: its waiting requests are parked and answered "not ready". */
static void abort_parks(void)
{
	struct zevpn_full_book book = {};
	const uint32_t want[] = { 5 };
	uint32_t *ids = NULL;
	bool ok;

	ok = run_if(&book, asks(&book, 5, A, zevpn_book_stamp(&book)), A);
	zevpn_book_abort(&book);
	dones_of(&book, A, false, &ids);
	ok = ok && ids_are(&ids, want, 1);
	ok = ok && !book.running && darr_len(book.waiters) == 0;
	ok = ok && darr_len(book.parked) == 1 && book.parked[0].id == 5 &&
	     book.parked[0].client == A;
	check("EVPN off while a read runs: the waiting requests parked", ok);
	zevpn_book_fini(&book);
}

/* The client of the running read goes: what it asked for goes with it. */
static void client_gone(void)
{
	struct zevpn_full_book book = {};
	bool ok;

	zevpn_book_park(&book, 2, A, UNDERLAY);
	ok = run_if(&book, asks(&book, 5, A, zevpn_book_stamp(&book)), A);
	ok = ok && !asks(&book, 6, A, zevpn_book_stamp(&book));
	zevpn_book_client_gone(&book, A);
	ok = ok && darr_len(book.waiters) == 0 && darr_len(book.parked) == 0;
	ok = ok && darr_len(book.dones) == 0 && !book.client;
	/* the read goes on for nobody and answers nothing */
	ok = ok && book.running && !ends(&book) && darr_len(book.dones) == 0;
	check("the client of the running read goes: its requests go", ok);
	zevpn_book_fini(&book);
}

/*
 * B asks while the read for A runs (A's session ended, its close comes
 * later); A's close comes before the read ends. B's request is B's: it
 * gets the read that follows and its DONE there.
 */
static void client_gone_during_its_read(void)
{
	struct zevpn_full_book book = {};
	const uint32_t want[] = { 7 };
	uint32_t *ids = NULL;
	bool ok, more;

	ok = run_if(&book, is_due(&book), A);
	ok = ok && !asks(&book, 7, B, zevpn_book_stamp(&book));
	zevpn_book_client_gone(&book, A);
	more = end_read(&book, B, &ids);
	ok = ok && more && darr_len(ids) == 0;
	darr_free(ids);
	run_if(&book, more, B);
	ok = ok && !end_read(&book, B, &ids) && ids_are(&ids, want, 1);
	check("a client closes during its read: the request of the next one gets the following read",
	      ok);
	zevpn_book_fini(&book);
}

/*
 * A request parked while EVPN was off, its session gone before EVPN goes
 * on: the read EVPN starts for the next session answers only that one.
 */
static void parked_of_a_gone_client(void)
{
	struct zevpn_full_book book = {};
	const uint32_t want[] = { 0 };
	uint32_t *ids = NULL;
	bool ok;

	zevpn_book_park(&book, 3, A, UNDERLAY);
	zevpn_book_client_gone(&book, A);
	ok = darr_len(book.parked) == 0 && darr_len(book.dones) == 0;
	ok = ok && run_if(&book, is_due(&book), B);
	ok = ok && !end_read(&book, B, &ids) && ids_are(&ids, want, 1);
	check("a parked request of a session gone since is answered to nobody", ok);
	zevpn_book_fini(&book);
}

/* A request of client kept until zebra has read its configuration. */
static void hold(struct zevpn_full_book *book, const void *client, uint8_t scope, uint32_t id)
{
	struct zevpn_full_req req = {
		.request = { .scope = scope, .id = id },
		.stamp = zevpn_book_stamp(book),
		.client = client,
	};

	if (scope == ZAPI_EVPN_REPLAY_INSTANCE)
		zapi_evpn_name_l2(&req.request.name, "dc", "bd100", "RED", 100);
	zevpn_book_hold(book, &req);
}

/*
 * Requests kept before the configuration was read, their session gone at
 * the flush: nobody connected, nobody gets an answer; the book holds
 * nothing of them after.
 */
static void held_client_gone(void)
{
	struct zevpn_full_book book = {};
	struct zevpn_full_req *reqs;
	bool ok;

	hold(&book, A, ZAPI_EVPN_REPLAY_ALL, 5);
	hold(&book, A, ZAPI_EVPN_REPLAY_INSTANCE, 6);
	zevpn_book_client_gone(&book, A);
	ok = darr_len(book.held) == 0;
	/* the same without the close seen yet: no live session takes them */
	hold(&book, A, ZAPI_EVPN_REPLAY_INSTANCE, 7);
	reqs = zevpn_book_take_held(&book, NULL);
	ok = ok && darr_len(reqs) == 0 && darr_len(book.held) == 0;
	darr_free(reqs);
	check("a request kept before the configuration was read, its session gone: no answer", ok);
	zevpn_book_fini(&book);
}

/*
 * The same with a new session connected at the flush: it gets the answers
 * of its own requests only, none of the gone session's (scoped DONEs
 * included, whose ids it may use itself).
 */
static void held_client_replaced(void)
{
	struct zevpn_full_book book = {};
	struct zevpn_full_req *reqs;
	uint32_t *ids = NULL;
	bool ok;

	hold(&book, A, ZAPI_EVPN_REPLAY_ALL, 5);
	hold(&book, A, ZAPI_EVPN_REPLAY_INSTANCE, 1);
	hold(&book, B, ZAPI_EVPN_REPLAY_INSTANCE, 1);
	reqs = zevpn_book_take_held(&book, B);
	ok = darr_len(reqs) == 1 && reqs[0].client == B && reqs[0].request.id == 1;
	ok = ok && reqs[0].request.scope == ZAPI_EVPN_REPLAY_INSTANCE && darr_len(book.held) == 0;
	darr_free(reqs);
	/* a DONE prepared for A before B connected goes to nobody */
	zevpn_book_done(&book, &(struct zevpn_full_done){
				       .done.request.scope = ZAPI_EVPN_REPLAY_INSTANCE,
				       .done.request.id = 1,
				       .done.ready = true,
				       .client = A,
			       });
	dones_of(&book, B, true, &ids);
	ok = ok && darr_len(ids) == 0 && darr_len(book.dones) == 0;
	darr_free(ids);
	check("a request kept before the configuration was read, a new session at the flush: no answer to it",
	      ok);
	zevpn_book_fini(&book);
}

/* The read runs with its two kernel reads (FDB, neighbors) asked. */
static bool run_with_reads(struct zevpn_full_book *book, bool run, const void *client)
{
	if (!run_if(book, run, client))
		return false;
	zevpn_book_read_sent(book, true);
	zevpn_book_read_sent(book, true);
	return book->inflight == 2;
}

/*
 * Read 1 runs with its two kernel reads in flight; EVPN goes off and on
 * again: read 2 runs with its own two. The ends of read 1's kernel reads
 * come now, successful and failed: they count for nothing, read 2 neither
 * ends nor spends a retry, and its DONE comes after its own kernel reads.
 */
static void old_read_ends_in_a_new_read(void)
{
	struct zevpn_full_book book = {};
	/* the new request first, then the one parked at the abort */
	const uint32_t want[] = { 6, 5 };
	uint32_t *ids = NULL, old;
	bool ok;

	ok = run_with_reads(&book, asks(&book, 5, A, zevpn_book_stamp(&book)), A);
	old = zevpn_book_read_id(&book);
	zevpn_book_abort(&book);
	dones_of(&book, A, false, &ids);
	darr_free(ids);
	ok = ok && run_with_reads(&book, asks(&book, 6, A, zevpn_book_stamp(&book)), A);
	ok = ok && old && zevpn_book_read_id(&book) != old;
	ok = ok && zevpn_book_read_done(&book, old, true) == ZEVPN_BOOK_READ_OTHER;
	ok = ok && zevpn_book_read_done(&book, old, false) == ZEVPN_BOOK_READ_OTHER;
	ok = ok && zevpn_book_read_done(&book, old, true) == ZEVPN_BOOK_READ_OTHER;
	ok = ok && !zevpn_book_reads_done(&book) && book.inflight == 2;
	ok = ok && book.retries == ZEVPN_BOOK_READ_RETRIES && book.complete;
	ok = ok &&
	     zevpn_book_read_done(&book, zevpn_book_read_id(&book), true) == ZEVPN_BOOK_READ_OK;
	ok = ok && !zevpn_book_reads_done(&book);
	ok = ok &&
	     zevpn_book_read_done(&book, zevpn_book_read_id(&book), true) == ZEVPN_BOOK_READ_OK;
	ok = ok && zevpn_book_reads_done(&book);
	ok = ok && !end_read(&book, A, &ids) && ids_are(&ids, want, 2) && book.complete;
	check("the kernel reads of an aborted read end unseen in the next read", ok);
	zevpn_book_fini(&book);
}

/*
 * The kernel reads of a read that ended (and of one before it) end in the
 * read that follows: unseen too. A failure of the running read's own
 * kernel read is asked again while retries are left, then makes the read
 * incomplete.
 */
static void kernel_reads_of_the_running_read(void)
{
	struct zevpn_full_book book = {};
	uint32_t *ids = NULL, first;
	unsigned int i;
	bool ok, more;

	ok = run_with_reads(&book, is_due(&book), A);
	first = zevpn_book_read_id(&book);
	ok = ok && !asks(&book, 9, A, zevpn_book_stamp(&book));
	/* both kernel reads end once each, the read ends: the request needs another */
	ok = ok && zevpn_book_read_done(&book, first, true) == ZEVPN_BOOK_READ_OK;
	ok = ok && zevpn_book_read_done(&book, first, true) == ZEVPN_BOOK_READ_OK;
	more = end_read(&book, A, &ids);
	darr_free(ids);
	ok = ok && more && run_with_reads(&book, more, A);
	ok = ok && zevpn_book_read_done(&book, first, true) == ZEVPN_BOOK_READ_OTHER;
	for (i = 0; ok && i < ZEVPN_BOOK_READ_RETRIES; i++) {
		ok = zevpn_book_read_done(&book, zevpn_book_read_id(&book), false) ==
		     ZEVPN_BOOK_READ_RETRY;
		zevpn_book_read_sent(&book, true);
	}
	ok = ok && zevpn_book_read_done(&book, zevpn_book_read_id(&book), false) ==
			   ZEVPN_BOOK_READ_FAILED;
	ok = ok && !book.complete && !zevpn_book_reads_done(&book);
	ok = ok &&
	     zevpn_book_read_done(&book, zevpn_book_read_id(&book), true) == ZEVPN_BOOK_READ_OK;
	ok = ok && zevpn_book_reads_done(&book) && !end_read(&book, A, &ids);
	ok = ok && darr_len(ids) == 1 && ids[0] == 9;
	darr_free(ids);
	ok = ok &&
	     zevpn_book_read_done(&book, zevpn_book_read_id(&book), true) == ZEVPN_BOOK_READ_OTHER;
	check("only the running read's own kernel reads count, with their retries", ok);
	zevpn_book_fini(&book);
}

/*
 * The echo of a SYNC goes to the session that asked it, with the id of
 * its last SYNC: one echo follows every SYNC of the session.
 */
static void sync_echo_of_its_session(void)
{
	struct zevpn_full_book book = {};
	uint32_t id = 0;
	bool ok;

	zevpn_book_sync(&book, A, 5);
	zevpn_book_sync(&book, A, 6);
	ok = zevpn_book_take_sync(&book, A, &id) && id == 6;
	ok = ok && !zevpn_book_take_sync(&book, A, &id);
	check("the echo of a SYNC carries the id of its session's last SYNC", ok);
	zevpn_book_fini(&book);
}

/*
 * A SYNC of a session gone since (its close before the advertisement
 * engine went idle) is echoed to nobody: not to the next session, which
 * asked for no echo.
 */
static void sync_of_a_gone_client(void)
{
	struct zevpn_full_book book = {};
	uint32_t id = 0;
	bool ok;

	zevpn_book_sync(&book, A, 5);
	zevpn_book_client_gone(&book, A);
	ok = !zevpn_book_take_sync(&book, B, &id) && !zevpn_book_take_sync(&book, A, &id);
	/* while A is still listed, a newer B gets zebra's messages: no echo to B */
	zevpn_book_sync(&book, A, 7);
	ok = ok && !zevpn_book_take_sync(&book, B, &id);
	zevpn_book_sync(&book, B, 8);
	ok = ok && zevpn_book_take_sync(&book, B, &id) && id == 8;
	check("a SYNC of a session gone since is echoed to nobody", ok);
	zevpn_book_fini(&book);
}

/* EVPN off: no read answers, the SYNC waiting for one is not echoed. */
static void sync_dropped_when_evpn_goes_off(void)
{
	struct zevpn_full_book book = {};
	uint32_t id = 0;
	bool ok;

	zevpn_book_sync(&book, A, 5);
	zevpn_book_abort(&book);
	ok = !zevpn_book_take_sync(&book, A, &id);
	check("EVPN off: the SYNC waiting for its echo is dropped", ok);
	zevpn_book_fini(&book);
}

/*
 * The DONEs queued for live, taken: true when they are, in order, the
 * ids want for the VRFs vrfs.
 */
static bool dones_are(struct zevpn_full_book *book, const void *live, const uint32_t *want,
		      const vrf_id_t *vrfs, unsigned int n)
{
	struct zevpn_full_done *dones = zevpn_book_take_dones(book, live);
	bool ok = darr_len(dones) == n;

	for (unsigned int i = 0; ok && i < n; i++)
		ok = dones[i].done.request.id == want[i] && dones[i].vrf_id == vrfs[i];
	darr_free(dones);
	return ok;
}

/*
 * The underlay moves after a read ended and before its DONE went out (the
 * advertisement engine was busy): the DONE names the VRF that read took,
 * not the one EVPN runs in when it is sent. The read of the new underlay
 * answers for its own VRF.
 */
static void done_names_the_vrf_of_its_read(void)
{
	struct zevpn_full_book book = {};
	const uint32_t want[] = { 7, 8 };
	const vrf_id_t vrfs[] = { UNDERLAY, NEW_UNDERLAY };
	bool ok;

	ok = run_if(&book, asks(&book, 7, A, zevpn_book_stamp(&book)), A);
	ok = ok && !ends(&book);
	ok = ok && asks(&book, 8, A, zevpn_book_stamp(&book));
	zevpn_book_begin(&book, A, NEW_UNDERLAY, 2);
	zevpn_book_end(&book);
	ok = ok && !zevpn_book_next(&book, 2, true);
	ok = ok && dones_are(&book, A, want, vrfs, 2);
	check("a DONE names the VRF of the read that answered it", ok);
	zevpn_book_fini(&book);
}

/*
 * EVPN goes off in the underlay while a read runs there: the "not ready"
 * DONE of its waiting request names the VRF of that read. A request that
 * comes while EVPN is off is answered for the VRF given.
 */
static void parked_done_names_its_vrf(void)
{
	struct zevpn_full_book book = {};
	const uint32_t want[] = { 5, 6 };
	const vrf_id_t vrfs[] = { UNDERLAY, NEW_UNDERLAY };
	bool ok;

	ok = run_if(&book, asks(&book, 5, A, zevpn_book_stamp(&book)), A);
	zevpn_book_abort(&book);
	zevpn_book_park(&book, 6, A, NEW_UNDERLAY);
	ok = ok && dones_are(&book, A, want, vrfs, 2);
	check("a \"not ready\" DONE names the VRF it answers for", ok);
	zevpn_book_fini(&book);
}

/*
 * Every order of events: when zebra reads the kernel's tables for whom.
 *
 * The world below is what zebra_vxlan.c holds beside the book, and the
 * places of zebra_vxlan.c where a read can begin, without their I/O. The
 * kernel answers a read at an event of its own, the advertisement engine is
 * idle. Every sequence of up to SEQ_ALL events runs from zebra's start. From
 * each state the longest of them reach every event follows, up to SEQ_MAX in
 * all, where a state that was there before is not gone on from. The rules are
 * checked by a witness that keeps its own record of what began, what was asked
 * and what was answered.
 *
 * The bridge domains count as one: whether one that is declared has no
 * instance yet, or an instance bgpd has not heard of and nobody has read.
 */
enum happening {
	EV_STARTED,    /* zebra has read the kernel at its start, clients can connect */
	EV_COMPLETE,   /* zebra's configuration is read */
	EV_LEAVE,      /* a commit that leaves the underlay as it is */
	EV_BD,	       /* the same, and it declares a bridge domain */
	EV_MOVE,       /* a commit or a VRF event: there is an underlay, another one than before */
	EV_END,	       /* a commit or a VRF event: there is none */
	EV_CONNECT,    /* a bgpd connects */
	EV_DISCONNECT, /* it goes */
	EV_TAKE_OVER,  /* a newer bgpd connects while the last one is still listed */
	EV_OLD_GOES,   /* that last one goes */
	EV_ALL,	       /* it asks for everything */
	EV_RENAME_ALL, /* another VRF got the underlay's name, no pass saw it. Then as EV_ALL */
	EV_RENAME,     /* the same with nothing behind it */
	EV_SYNC,       /* it asks for an echo */
	EV_READ_OK,    /* the kernel reads of the running read end well */
	EV_READ_BAD,   /* one of them fails for good */
	EV_DEVICE,     /* the device of a bridge domain comes, comes up or moves */
	EV_GONE,       /* it goes, and the instance with it */
	EV_REFUSED,    /* the read of one bridge domain was refused for good, a second ago */
	EV_ENDS,       /* zebra ends: its clients first, then EVPN */
	EV_MAX,
};

static const char *const event_names[EV_MAX] = {
	[EV_STARTED] = "started",
	[EV_COMPLETE] = "complete",
	[EV_LEAVE] = "commit",
	[EV_BD] = "bridge domain",
	[EV_MOVE] = "move",
	[EV_END] = "end",
	[EV_CONNECT] = "connect",
	[EV_DISCONNECT] = "disconnect",
	[EV_TAKE_OVER] = "newer bgpd",
	[EV_OLD_GOES] = "older one goes",
	[EV_ALL] = "ALL",
	[EV_RENAME_ALL] = "rename+ALL",
	[EV_RENAME] = "rename",
	[EV_SYNC] = "SYNC",
	[EV_READ_OK] = "read ok",
	[EV_READ_BAD] = "read bad",
	[EV_DEVICE] = "device",
	[EV_GONE] = "device gone",
	[EV_REFUSED] = "single read refused",
	[EV_ENDS] = "zebra ends",
};

#define SEQ_ALL 5
#define SEQ_MAX 9

enum rule {
	RULE_SELECTED,
	RULE_REST,
	RULE_EARLY,
	RULE_ANSWER,
	RULE_COUNT,
	RULE_OWNER,
	RULE_NEW,
	RULE_NOBODY,
	RULE_SINGLE,
	RULE_TOLD,
	RULE_VRF,
	RULE_MAX,
};

static const char *const rule_names[RULE_MAX] = {
	"every order: a commit, a VRF event, the start and an ALL leave the underlay asked for selected",
	"every order: at rest the tables were read for the selection and no request waits",
	"every order: no read while EVPN is off, before the start is over, before the configuration is read or once zebra ends",
	"every order: an ALL gets ready once, from a read begun after it, and not ready each time EVPN is off with it",
	"every order: each full read has a cause of its own when it begins",
	"every order: a session gets nothing another one asked for",
	"every order: a session that is there when a new selection is read gets a ready of that read",
	"every order: no answer is kept for nobody",
	"every order: no bridge domain is read alone while a full read is still to begin",
	"every order: no bridge domain is told while a full read is still to begin",
	"every order: a ready names the VRF its read was for and says whether that was complete",
};

/* The shortest sequence that breaks each rule, with what was seen. */
static char rule_broken[RULE_MAX][512];

/* An ALL as the witness knows it. */
struct ask {
	uint32_t id;
	/* the session that asked, by its number */
	unsigned int session;
	/* the reads begun before it came */
	uint32_t reads;
	/* zebra answered it once at least, or had to */
	bool seen;
	unsigned int ready, not_ready, want_not_ready;
};

struct world {
	/* zebra */
	struct zevpn_full_book book;
	bool started, complete, ending;
	/* the VRF the declaration and the VRFs of now ask for, the one selected; 0: none */
	vrf_id_t asked, held;
	/* the number of the selection, 0: none; the last one given */
	uint32_t selection, selections;
	/* the session that is there, NULL: none */
	const void *live;
	/* the one before it, still listed */
	const void *old;
	/* a bridge domain that is declared has no instance yet, or one nobody has read */
	bool missing, unread;

	/* the witness: the number of the session that is there, the VRFs selected so far */
	unsigned int session, old_session;
	uint32_t moves;
	/* a bridge domain was read alone since the last one that was refused */
	bool single;
	/* one was refused since the last read began */
	bool refused;
	/* the pass that runs is the one of an ALL */
	bool in_all;
	/* what the last read was for, and that a kernel read of it failed */
	vrf_id_t read_vrf;
	bool read_bad;
	struct ask asks[SEQ_MAX + 1];
	unsigned int n_asks;
	uint32_t last_id, sync_id;
	uint32_t reads, read_for;
	/* the read whose ready the session that is there has to get, 0: none */
	uint32_t owed;

	enum happening seq[SEQ_MAX + 1];
	unsigned int n_seq;
};

static void PRINTFRR(3, 4) broken(const struct world *w, enum rule which, const char *fmt, ...)
{
	char *out = rule_broken[which];
	size_t size = sizeof(rule_broken[which]);
	unsigned int i;
	va_list ap;

	if (out[0])
		return;
	for (i = 0; i < w->n_seq; i++)
		csnprintfrr(out, size, "%s%s", i ? ", " : "", event_names[w->seq[i]]);
	csnprintfrr(out, size, ": ");
	va_start(ap, fmt);
	vsnprintfrr(out + strlen(out), size - strlen(out), fmt, ap);
	va_end(ap);
}

static void witness_begin(struct world *w)
{
	uint32_t before = w->reads++;
	bool cause = w->read_for != w->moves || w->refused;
	unsigned int i;

	if (!w->held || !w->started || !w->complete || w->ending)
		broken(w, RULE_EARLY,
		       "a read began with VRF %u, started %d, complete %d, ending %d", w->held,
		       w->started, w->complete, w->ending);
	for (i = 0; i < w->n_asks; i++)
		cause |= w->asks[i].reads == before &&
			 ((w->live && w->asks[i].session == w->session) ||
			  (w->old && w->asks[i].session == w->old_session));
	if (!cause)
		broken(w, RULE_COUNT, "read %u of VRF %u began, the last one was of it too",
		       w->reads, w->held);
	w->owed = w->live && w->read_for != w->moves ? w->reads : 0;
	w->read_for = w->moves;
	w->read_vrf = w->held;
	w->read_bad = false;
	w->refused = false;
}

/* A bridge domain is read alone. */
static void witness_single(struct world *w)
{
	if (!w->held || !w->started || !w->complete || w->ending)
		broken(w, RULE_EARLY,
		       "a bridge domain was read with VRF %u, started %d, complete %d, ending %d",
		       w->held, w->started, w->complete, w->ending);
	if (w->read_for != w->moves || (w->in_all && !w->book.running))
		broken(w, RULE_SINGLE, "a bridge domain was read alone, a full read follows");
	w->single = true;
}

/* bgpd is told of a bridge domain, not by the full read. */
static void witness_told(struct world *w)
{
	if (!w->held || !w->complete || w->read_for != w->moves || (w->in_all && !w->book.running))
		broken(w, RULE_TOLD,
		       "a bridge domain was told with VRF %u, complete %d, a full read %s",
		       w->held, w->complete, w->read_for != w->moves ? "follows" : "began");
}

static void witness_done(struct world *w, const struct zevpn_full_done *done)
{
	struct ask *ask = NULL;
	unsigned int i;

	if (done->done.ready)
		w->owed = 0;
	if (done->done.ready && (done->vrf_id != w->read_vrf || done->done.complete == w->read_bad))
		broken(w, RULE_VRF, "ready for VRF %u %s, the read was of VRF %u and %s",
		       done->vrf_id, done->done.complete ? "complete" : "incomplete", w->read_vrf,
		       w->read_bad ? "failed" : "did not fail");
	if (!done->done.request.id)
		return;
	for (i = 0; i < w->n_asks; i++)
		if (w->asks[i].id == done->done.request.id)
			ask = &w->asks[i];
	if (!ask || ask->session != w->session) {
		broken(w, RULE_OWNER, "session %u got the answer of request %u", w->session,
		       done->done.request.id);
		return;
	}
	if (!done->done.ready) {
		ask->not_ready++;
		return;
	}
	ask->ready++;
	if (ask->ready > 1 || w->reads <= ask->reads)
		broken(w, RULE_ANSWER,
		       "request %u got ready %u times, the last from read %u, %u began before it",
		       ask->id, ask->ready, w->reads, ask->reads);
}

/* The running read ended and its answers are out. */
static void witness_end(struct world *w)
{
	if (w->owed)
		broken(w, RULE_NEW, "read %u of selection %u ended without a ready to session %u",
		       w->owed, w->read_for, w->session);
	w->owed = 0;
}

static bool nobodys(const struct world *w, const struct zevpn_full_waiter *waiters)
{
	const struct zevpn_full_waiter *waiter;

	darr_foreach_p (waiters, waiter)
		if (!waiter->client || (waiter->client != w->live && waiter->client != w->old))
			return true;
	return false;
}

/* The answers with id 0 that waiters will get: one for a session at most. */
static unsigned int unasked(const struct world *w, const struct zevpn_full_waiter *waiters)
{
	const struct zevpn_full_waiter *waiter;
	unsigned int n = 0;

	darr_foreach_p (waiters, waiter)
		n += waiter->client == w->live && !waiter->id;
	return n;
}

/* After the event ev, with the selection before it. */
static void witness_event(struct world *w, enum happening ev, uint32_t before)
{
	bool rest = w->held && w->complete && !w->ending && !w->book.running;
	struct ask *ask;
	unsigned int i;

	if (w->started && !w->ending && w->held != w->asked &&
	    (ev == EV_STARTED || ev == EV_LEAVE || ev == EV_BD || ev == EV_MOVE || ev == EV_END ||
	     ev == EV_ALL || ev == EV_RENAME_ALL))
		broken(w, RULE_SELECTED, "VRF %u is asked for, %u is selected", w->asked, w->held);
	if (rest && w->read_for != w->moves)
		broken(w, RULE_REST, "selection %u, the last read was for %u", w->moves,
		       w->read_for);
	if (rest && (w->unread || w->refused))
		broken(w, RULE_REST, "a bridge domain %s and nothing runs",
		       w->unread ? "is not read" : "was refused its read");
	if (nobodys(w, w->book.waiters) || nobodys(w, w->book.parked))
		broken(w, RULE_NOBODY, "an answer is kept for a session that is not there");
	if (w->live && unasked(w, w->book.waiters) + unasked(w, w->book.parked) > 1)
		broken(w, RULE_NEW, "session %u is to be told twice of one read", w->session);

	for (i = 0; w->live && i < w->n_asks; i++) {
		ask = &w->asks[i];
		if (ask->session != w->session)
			continue;
		if (rest && !ask->ready)
			broken(w, RULE_REST, "request %u waits and nothing runs", ask->id);
		if (!w->complete || (ask->ready && ask->not_ready == ask->want_not_ready))
			continue;
		if (!ask->seen)
			ask->want_not_ready += !w->held;
		else if (before && before != (w->held ? w->moves : 0))
			ask->want_not_ready++;
		ask->seen = true;
		if (ask->not_ready != ask->want_not_ready)
			broken(w, RULE_ANSWER,
			       "request %u got not ready %u times, EVPN was off with it %u times",
			       ask->id, ask->not_ready, ask->want_not_ready);
	}
}

/* zevpn_dones_flush() */
static void world_dones_flush(struct world *w)
{
	struct zevpn_full_done *dones = zevpn_book_take_dones(&w->book, w->live), *done;

	darr_foreach_p (dones, done)
		witness_done(w, done);
	darr_free(dones);
}

/* zevpn_full_run() */
static void world_run(struct world *w)
{
	zevpn_book_begin(&w->book, w->live, w->held, w->selection);
	witness_begin(w);
	/* the instances that are missing are made, all are announced and read */
	w->missing = w->unread = false;
	zevpn_book_read_sent(&w->book, true);
	zevpn_book_read_sent(&w->book, true);
}

/* zevpn_full_next() */
static void world_next(struct world *w)
{
	if (zevpn_book_next(&w->book, w->selection, w->complete))
		world_run(w);
}

/* zevpn_full_done() */
static void world_read_end(struct world *w)
{
	zevpn_book_end(&w->book);
	world_dones_flush(w);
	witness_end(w);
	world_next(w);
}

/* zevpn_replay_answer(), scope all */
static void world_answer(struct world *w, const struct zevpn_full_req *req)
{
	if (!w->held) {
		zevpn_book_park(&w->book, req->request.id, req->client, w->held);
		world_dones_flush(w);
		return;
	}
	zevpn_book_request(&w->book, req->request.id, req->client, req->stamp);
}

/* zevpn_replays_flush() */
static void world_replays_flush(struct world *w)
{
	struct zevpn_full_req *reqs, *req;

	if (!w->complete)
		return;
	reqs = zevpn_book_take_held(&w->book, w->live);
	darr_foreach_p (reqs, req)
		world_answer(w, req);
	darr_free(reqs);
	world_next(w);
}

/* zebra_evpn_read_mac_neigh() */
static void world_single(struct world *w)
{
	/* zebra_evpn_full_read_ahead() */
	if (w->book.read_for == w->selection)
		witness_single(w);
}

/* zebra_evpn_send_add_to_client(), asked by the event of a device */
static void world_tell(struct world *w)
{
	/* zebra_evpn_full_read_ahead() */
	if (w->live && w->book.read_for == w->selection)
		witness_told(w);
}

/* l2_start(), where the instance is missing */
static void world_l2_start(struct world *w, bool announce)
{
	if (!w->missing)
		return;
	w->missing = false;
	if (announce && w->book.read_for == w->selection) {
		world_tell(w);
		world_single(w);
	} else
		w->unread = true;
}

/* zebra_evpn_model_change() */
static void world_pass(struct world *w, bool for_all)
{
	vrf_id_t asked = w->started && !w->ending ? w->asked : 0;

	if (w->held == asked) {
		if (asked)
			world_l2_start(w, !for_all || w->book.running);
		return;
	}
	if (w->held) {
		zevpn_book_abort(&w->book);
		world_dones_flush(w);
		w->owed = 0;
	}
	w->held = asked;
	w->selection = asked ? ++w->selections : 0;
	w->moves += !!asked;
	/* the instances ended with the selection, and are made for the new one by its read */
	w->missing = asked;
	w->unread = w->refused = w->single = false;
}

/* zebra_main_router_started() */
static void world_started(struct world *w)
{
	w->started = true;
	world_pass(w, false);
	world_next(w);
}

/* zebra_evpn_services_declare(), zebra_evpn_vrf_state_changed() */
static void world_commit(struct world *w)
{
	if (w->started)
		world_pass(w, false);
	world_next(w);
}

/* An event of the device of a bridge domain: zebra_vxlan_if_up() and its siblings */
static void world_device(struct world *w)
{
	if (!w->held)
		return;
	if (w->missing) {
		world_l2_start(w, true);
		return;
	}
	world_tell(w);
	world_single(w);
}

/* zevpn_l2_device_end() */
static void world_device_gone(struct world *w)
{
	w->missing = w->held;
	w->unread = false;
}

/* zevpn_host_reads_replace() */
static void world_refused(struct world *w)
{
	if (!w->held)
		return;
	zevpn_book_refused(&w->book);
	world_next(w);
}

/* zebra_vxlan_evpn_replay() */
static void world_all(struct world *w, uint32_t id)
{
	const struct zevpn_full_req req = {
		.request = { .scope = ZAPI_EVPN_REPLAY_ALL, .id = id },
		.stamp = zevpn_book_stamp(&w->book),
		.client = w->live,
	};

	world_pass(w, true);
	if (w->complete)
		world_answer(w, &req);
	else
		zevpn_book_hold(&w->book, &req);
	world_next(w);
}

/* zebra_vxlan_evpn_replay_sync() and its flush */
static void world_sync_flush(struct world *w)
{
	uint32_t id;

	world_replays_flush(w);
	if (w->held && w->complete && zevpn_book_take_sync(&w->book, w->live, &id) &&
	    id != w->sync_id)
		broken(w, RULE_OWNER, "session %u got the echo of SYNC %u, its last is %u",
		       w->session, id, w->sync_id);
}

/* The two kernel reads of the running read end, one of them for good without its result. */
static void world_kernel_reads(struct world *w, bool ok)
{
	uint32_t read = zevpn_book_read_id(&w->book);

	w->read_bad = !ok;
	zevpn_book_read_done(&w->book, read, true);
	while (zevpn_book_read_done(&w->book, read, ok) == ZEVPN_BOOK_READ_RETRY)
		zevpn_book_read_sent(&w->book, true);
	if (zevpn_book_reads_done(&w->book))
		world_read_end(w);
}

/* False: ev cannot come now. */
static bool world_event(struct world *w, enum happening ev)
{
	uint32_t before = w->held ? w->moves : 0;

	switch (ev) {
	case EV_STARTED:
		if (w->started)
			return false;
		break;
	case EV_COMPLETE:
	case EV_LEAVE:
	case EV_BD:
	case EV_MOVE:
	case EV_END:
	case EV_RENAME:
	case EV_DEVICE:
	case EV_GONE:
		break;
	case EV_CONNECT:
		if (!w->started || w->live || w->ending)
			return false;
		break;
	case EV_TAKE_OVER:
		if (!w->live || w->old)
			return false;
		break;
	case EV_OLD_GOES:
		if (!w->old)
			return false;
		break;
	case EV_REFUSED:
		if (!w->single)
			return false;
		break;
	case EV_ENDS:
		if (w->ending)
			return false;
		break;
	case EV_DISCONNECT:
		if (!w->live || w->old)
			return false;
		break;
	case EV_ALL:
	case EV_RENAME_ALL:
	case EV_SYNC:
		if (!w->live)
			return false;
		break;
	case EV_READ_OK:
	case EV_READ_BAD:
		if (!w->book.running)
			return false;
		break;
	case EV_MAX:
		return false;
	}
	w->seq[w->n_seq++] = ev;

	switch (ev) {
	case EV_STARTED:
		world_started(w);
		break;
	case EV_COMPLETE:
		w->complete = true;
		world_sync_flush(w);
		break;
	case EV_MOVE:
		w->asked = w->asked == UNDERLAY ? NEW_UNDERLAY : UNDERLAY;
		world_commit(w);
		break;
	case EV_END:
		w->asked = 0;
		world_commit(w);
		break;
	case EV_BD:
		w->missing = true;
		world_commit(w);
		break;
	case EV_LEAVE:
		world_commit(w);
		break;
	case EV_RENAME:
		w->asked = w->asked == UNDERLAY ? NEW_UNDERLAY : UNDERLAY;
		break;
	case EV_DEVICE:
		world_device(w);
		break;
	case EV_GONE:
		world_device_gone(w);
		break;
	case EV_REFUSED:
		w->single = false;
		w->refused = w->held;
		world_refused(w);
		break;
	case EV_ENDS:
		w->ending = true;
		if (w->old)
			zevpn_book_client_gone(&w->book, w->old);
		if (w->live)
			zevpn_book_client_gone(&w->book, w->live);
		w->live = w->old = NULL;
		w->owed = 0;
		world_commit(w);
		break;
	case EV_TAKE_OVER:
		w->old = w->live;
		w->old_session = w->session;
		w->owed = 0;
		fallthrough;
	case EV_CONNECT:
		w->live = w->live == A ? B : A;
		w->session++;
		w->sync_id = 0;
		break;
	case EV_OLD_GOES:
		zevpn_book_client_gone(&w->book, w->old);
		w->old = NULL;
		break;
	case EV_DISCONNECT:
		zevpn_book_client_gone(&w->book, w->live);
		w->live = NULL;
		w->owed = 0;
		break;
	case EV_RENAME_ALL:
		w->asked = w->asked == UNDERLAY ? NEW_UNDERLAY : UNDERLAY;
		fallthrough;
	case EV_ALL:
		w->asks[w->n_asks++] = (struct ask){
			.id = ++w->last_id,
			.session = w->session,
			.reads = w->reads,
		};
		w->in_all = true;
		world_all(w, w->last_id);
		w->in_all = false;
		break;
	case EV_SYNC:
		if (w->held) {
			w->sync_id = ++w->last_id;
			zevpn_book_sync(&w->book, w->live, w->sync_id);
			world_sync_flush(w);
		}
		break;
	case EV_READ_OK:
	case EV_READ_BAD:
		world_kernel_reads(w, ev == EV_READ_OK);
		break;
	case EV_MAX:
		break;
	}
	witness_event(w, ev, before);
	return true;
}

/* What of the state decides what comes: numbers as distances, ids left out. */
static uint64_t world_key(const struct world *w)
{
	const struct zevpn_full_waiter *waiter;
	const struct zevpn_full_req *req;
	const struct ask *ask;
	char key[1024] = "";
	unsigned int i;

#define WHOSE(c) ((c) == w->live ? 'l' : (c) == w->old ? 'o' : '-')
	csnprintfrr(key, sizeof(key), "%d%d%d %u %u %d%d%d%d %d%c%d %d%d", w->started, w->complete,
		    w->ending, w->asked, w->held, w->read_for == w->moves, w->book.refused,
		    !!w->live, !!w->old, w->book.running,
		    w->book.client ? WHOSE(w->book.client) : '-', w->owed != 0, w->sync_id != 0,
		    darr_len(w->book.syncs));
	csnprintfrr(key, sizeof(key), " %d%d%d%d%d%d", w->missing, w->unread, w->single,
		    w->refused, w->read_vrf == w->held, w->read_bad);
	darr_foreach_p (w->book.waiters, waiter)
		csnprintfrr(key, sizeof(key), " w%u.%c.%d", w->book.sent - waiter->after,
			    WHOSE(waiter->client), waiter->id != 0);
	darr_foreach_p (w->book.parked, waiter)
		csnprintfrr(key, sizeof(key), " p%c.%d", WHOSE(waiter->client), waiter->id != 0);
	darr_foreach_p (w->book.held, req)
		csnprintfrr(key, sizeof(key), " h%u.%c", w->book.sent - req->stamp,
			    WHOSE(req->client));
#undef WHOSE
	for (i = 0; i < w->n_asks; i++) {
		ask = &w->asks[i];
		if (w->live && ask->session == w->session && !ask->ready)
			csnprintfrr(key, sizeof(key), " a%d.%u", ask->seen, w->reads - ask->reads);
		else if (w->old && ask->session == w->old_session && !ask->ready)
			csnprintfrr(key, sizeof(key), " o%u", w->reads - ask->reads);
	}
	return ((uint64_t)jhash(key, strlen(key), 0x5eed) << 32) | jhash(key, strlen(key), 0xfeed);
}

/* The keys of the states behind the sequences of SEQ_ALL events and more. */
#define KEYS_MAX (1U << 21)
static uint64_t keys[KEYS_MAX];
static unsigned int n_keys;

static bool key_new(uint64_t key)
{
	uint32_t at = key % KEYS_MAX;

	key = key ? key : 1;
	while (keys[at] && keys[at] != key)
		at = (at + 1) % KEYS_MAX;
	if (keys[at])
		return false;
	keys[at] = key;
	assert(++n_keys < KEYS_MAX / 2);
	return true;
}

/* seq (n events) from the start; false: its last event cannot come. */
static bool world_replay(struct world *w, const enum happening *seq, unsigned int n)
{
	bool ok = true;
	unsigned int i;

	*w = (struct world){};
	for (i = 0; ok && i < n; i++)
		ok = world_event(w, seq[i]);
	return ok;
}

/* A sequence that led to a state nothing before it did */
struct sequence {
	uint8_t n;
	uint8_t event[SEQ_MAX];
};
static struct sequence *open_ends;

static void sequence_open(const enum happening *seq, unsigned int n)
{
	struct sequence *end = darr_append(open_ends);
	unsigned int i;

	end->n = n;
	for (i = 0; i < n; i++)
		end->event[i] = seq[i];
}

/* Every sequence of len events that begins with the n events of seq, which can come. */
static void sequences(enum happening *seq, unsigned int n, unsigned int len, unsigned int *count)
{
	struct world w;
	bool can;
	int ev;

	for (ev = 0; ev < EV_MAX; ev++) {
		seq[n] = ev;
		can = world_replay(&w, seq, n + 1);
		if (can && n + 1 == len) {
			(*count)++;
			if (len == SEQ_ALL && key_new(world_key(&w)))
				sequence_open(seq, len);
		}
		zevpn_book_fini(&w.book);
		if (can && n + 1 < len)
			sequences(seq, n + 1, len, count);
	}
}

/* Each event behind each state that is new, the short sequences first. */
static void sequences_go_on(void)
{
	enum happening seq[SEQ_MAX];
	struct sequence from;
	unsigned int at, i;
	struct world w;
	int ev;

	for (at = 0; at < darr_len(open_ends); at++) {
		from = open_ends[at];
		for (i = 0; i < from.n; i++)
			seq[i] = from.event[i];
		for (ev = 0; ev < EV_MAX; ev++) {
			seq[from.n] = ev;
			if (world_replay(&w, seq, from.n + 1) && key_new(world_key(&w)) &&
			    from.n + 1 < SEQ_MAX)
				sequence_open(seq, from.n + 1);
			zevpn_book_fini(&w.book);
		}
	}
	darr_free(open_ends);
}

static void every_order(void)
{
	enum happening seq[SEQ_MAX];
	unsigned int len, count = 0;
	int rule;

	/* the short ones first: what is kept of a broken rule is its shortest sequence */
	for (len = 1; len <= SEQ_ALL; len++)
		sequences(seq, 0, len, &count);
	sequences_go_on();
	printf("%u sequences, %u states behind the longest\n", count, n_keys);
	for (rule = 0; rule < RULE_MAX; rule++) {
		if (rule_broken[rule][0])
			printf("%s\n", rule_broken[rule]);
		check(rule_names[rule], !rule_broken[rule][0]);
	}
}

int main(int argc, char **argv)
{
	request_after_the_adds();
	request_before_the_adds();
	request_alone();
	request_of_another_client();
	request_during_the_extra_read();
	waiter_under_a_steady_stream();
	parked_join();
	abort_parks();
	client_gone();
	client_gone_during_its_read();
	parked_of_a_gone_client();
	held_client_gone();
	held_client_replaced();
	old_read_ends_in_a_new_read();
	kernel_reads_of_the_running_read();
	sync_echo_of_its_session();
	sync_of_a_gone_client();
	sync_dropped_when_evpn_goes_off();
	done_names_the_vrf_of_its_read();
	parked_done_names_its_vrf();
	every_order();

	printf("end.\n");
	return failed;
}
