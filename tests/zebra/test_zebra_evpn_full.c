// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The book of zebra's full EVPN replays (zebra/zebra_evpn_full.c): which
 * request a read answers, when one more read follows, and which kernel
 * read counts for which read. A topotest cannot
 * hold zebra between the adds of its read and the end of its kernel reads
 * (the dplane answers within milliseconds), so the orders are driven here
 * as zebra_vxlan.c drives the book: zevpn_book_start() or
 * zevpn_book_request() (true: zebra runs a read), zevpn_book_begin() where
 * the read sends its VNI and ES adds, zevpn_book_read_sent() for each of
 * its kernel reads, zevpn_book_read_done() where one ends, and
 * zevpn_book_end() where none is left.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "printfrr.h"

#include "zebra/zebra_evpn_full.h"

/* two clients: the bgpd that asks, a bgpd gone since */
static const int client_a, client_b;
#define A (&client_a)
#define B (&client_b)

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

/* The read zebra runs: started where the book says so. */
static bool run_if(struct zevpn_full_book *book, bool run, const void *client)
{
	if (run)
		zevpn_book_begin(book, client);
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

	ok = run_if(&book, zevpn_book_start(&book, A, zevpn_book_stamp(&book)), A);
	ok = ok && !zevpn_book_request(&book, 7, A, zevpn_book_stamp(&book));
	more = zevpn_book_end(&book, &ids);
	ok = ok && more && ids_are(&ids, first, 1) && darr_len(book.waiters) == 1;
	run_if(&book, more, A);
	ok = ok && !zevpn_book_end(&book, &ids) && ids_are(&ids, second, 1);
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

	ok = run_if(&book, zevpn_book_start(&book, A, zevpn_book_stamp(&book)), A);
	ok = ok && !zevpn_book_request(&book, 7, A, stamp);
	ok = ok && !zevpn_book_end(&book, &ids) && ids_are(&ids, want, 2);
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

	ok = run_if(&book, zevpn_book_request(&book, 5, A, zevpn_book_stamp(&book)), A);
	ok = ok && !zevpn_book_end(&book, &ids) && ids_are(&ids, want, 1);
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

	ok = run_if(&book, zevpn_book_start(&book, B, zevpn_book_stamp(&book)), B);
	ok = ok && !zevpn_book_request(&book, 5, A, stamp);
	more = zevpn_book_end(&book, &ids);
	ok = ok && more && darr_len(ids) == 0;
	darr_free(ids);
	run_if(&book, more, A);
	ok = ok && !zevpn_book_end(&book, &ids) && ids_are(&ids, want, 1);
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

	ok = run_if(&book, zevpn_book_start(&book, A, zevpn_book_stamp(&book)), A);
	ok = ok && !zevpn_book_request(&book, 7, A, zevpn_book_stamp(&book));
	more = zevpn_book_end(&book, &ids);
	ok = ok && more && ids_are(&ids, first, 1);
	run_if(&book, more, A);
	ok = ok && !zevpn_book_request(&book, 8, A, zevpn_book_stamp(&book));
	more = zevpn_book_end(&book, &ids);
	ok = ok && more && ids_are(&ids, second, 1);
	run_if(&book, more, A);
	ok = ok && !zevpn_book_end(&book, &ids) && ids_are(&ids, third, 1);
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

	ok = run_if(&book, zevpn_book_request(&book, 1, A, zevpn_book_stamp(&book)), A);
	for (id = 2; ok && id <= 50; id++) {
		const uint32_t want[] = { id - 1 };

		ok = !zevpn_book_request(&book, id, A, zevpn_book_stamp(&book));
		ok = ok && darr_len(book.waiters) <= 2;
		more = zevpn_book_end(&book, &ids);
		ok = ok && more && ids_are(&ids, want, 1);
		run_if(&book, more, A);
	}
	ok = ok && !zevpn_book_end(&book, &ids) && darr_len(ids) == 1 && ids[0] == 50;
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

	zevpn_book_park(&book, 3);
	zevpn_book_park(&book, 4);
	ok = run_if(&book, zevpn_book_start(&book, A, zevpn_book_stamp(&book)), A);
	ok = ok && darr_len(book.parked) == 0;
	ok = ok && !zevpn_book_end(&book, &ids) && ids_are(&ids, want, 2);
	check("the requests kept while EVPN was off join the read when it goes on", ok);
	zevpn_book_fini(&book);
}

/* EVPN goes off while a read runs: its waiting ids are parked and returned. */
static void abort_parks(void)
{
	struct zevpn_full_book book = {};
	const uint32_t want[] = { 5 };
	uint32_t *ids;
	bool ok;

	ok = run_if(&book, zevpn_book_request(&book, 5, A, zevpn_book_stamp(&book)), A);
	ids = zevpn_book_abort(&book, true);
	ok = ok && ids_are(&ids, want, 1);
	ok = ok && !book.running && darr_len(book.waiters) == 0;
	ok = ok && darr_len(book.parked) == 1 && book.parked[0] == 5;
	check("EVPN off while a read runs: the waiting requests parked", ok);
	zevpn_book_fini(&book);
}

/* The client of the running read goes: what it asked for goes with it. */
static void client_gone(void)
{
	struct zevpn_full_book book = {};
	bool ok;

	zevpn_book_park(&book, 2);
	ok = run_if(&book, zevpn_book_request(&book, 5, A, zevpn_book_stamp(&book)), A);
	ok = ok && !zevpn_book_request(&book, 6, A, zevpn_book_stamp(&book));
	zevpn_book_client_gone(&book, A);
	ok = ok && !book.running && darr_len(book.waiters) == 0 && darr_len(book.parked) == 0;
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

	ok = run_if(&book, zevpn_book_start(&book, A, zevpn_book_stamp(&book)), A);
	ok = ok && !zevpn_book_request(&book, 7, B, zevpn_book_stamp(&book));
	zevpn_book_client_gone(&book, A);
	more = zevpn_book_end(&book, &ids);
	ok = ok && more && darr_len(ids) == 0;
	darr_free(ids);
	run_if(&book, more, B);
	ok = ok && !zevpn_book_end(&book, &ids) && ids_are(&ids, want, 1);
	check("a client closes during its read: the request of the next one gets the following read",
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

	ok = run_with_reads(&book, zevpn_book_request(&book, 5, A, zevpn_book_stamp(&book)), A);
	old = zevpn_book_read_id(&book);
	ids = zevpn_book_abort(&book, true);
	darr_free(ids);
	ok = ok &&
	     run_with_reads(&book, zevpn_book_request(&book, 6, A, zevpn_book_stamp(&book)), A);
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
	ok = ok && !zevpn_book_end(&book, &ids) && ids_are(&ids, want, 2) && book.complete;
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

	ok = run_with_reads(&book, zevpn_book_start(&book, A, zevpn_book_stamp(&book)), A);
	first = zevpn_book_read_id(&book);
	ok = ok && !zevpn_book_request(&book, 9, A, zevpn_book_stamp(&book));
	/* both kernel reads end once each, the read ends: the request needs another */
	ok = ok && zevpn_book_read_done(&book, first, true) == ZEVPN_BOOK_READ_OK;
	ok = ok && zevpn_book_read_done(&book, first, true) == ZEVPN_BOOK_READ_OK;
	more = zevpn_book_end(&book, &ids);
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
	ok = ok && zevpn_book_reads_done(&book) && !zevpn_book_end(&book, &ids);
	ok = ok && darr_len(ids) == 1 && ids[0] == 9;
	darr_free(ids);
	ok = ok &&
	     zevpn_book_read_done(&book, zevpn_book_read_id(&book), true) == ZEVPN_BOOK_READ_OTHER;
	check("only the running read's own kernel reads count, with their retries", ok);
	zevpn_book_fini(&book);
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
	old_read_ends_in_a_new_read();
	kernel_reads_of_the_running_read();

	printf("end.\n");
	return failed;
}
