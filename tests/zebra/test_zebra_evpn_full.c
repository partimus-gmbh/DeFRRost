// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The book of zebra's full EVPN replays (zebra/zebra_evpn_full.c): which
 * request joins the read that runs and when one more read follows. A
 * topotest cannot
 * hold zebra between the adds of its read and the end of its kernel reads
 * (the dplane answers within milliseconds), so the orders are driven here
 * as zebra_vxlan.c drives the book: zevpn_book_start() or
 * zevpn_book_request() (true: zebra runs a read), zevpn_book_begin() where
 * the read sends its VNI and ES adds, zevpn_book_end() where its kernel
 * reads are done.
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

/* ids (darr) are want (n of them), in order; ids freed. */
static bool ids_are(uint32_t *ids, const uint32_t *want, unsigned int n)
{
	bool ok = darr_len(ids) == n;
	unsigned int i;

	for (i = 0; ok && i < n; i++)
		ok = ids[i] == want[i];
	if (!ok) {
		printf("got");
		for (i = 0; i < darr_len(ids); i++)
			printf(" %u", ids[i]);
		printf("\n");
	}
	darr_free(ids);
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
 * kernel reads; bgpd's request comes now: it does not join, one more read
 * follows, both DONEs come after it.
 */
static void request_after_the_adds(void)
{
	struct zevpn_full_book book = {};
	const uint32_t want[] = { 0, 7 };
	uint32_t *ids = NULL;
	bool ok, more;

	ok = run_if(&book, zevpn_book_start(&book, A, zevpn_book_stamp(&book)), A);
	ok = ok && !zevpn_book_request(&book, 7, A, zevpn_book_stamp(&book));
	more = zevpn_book_end(&book, &ids);
	ok = ok && more && !ids && book.waiters && darr_len(book.waiters) == 2;
	run_if(&book, more, A);
	ok = ok && !zevpn_book_end(&book, &ids) && ids_are(ids, want, 2);
	ok = ok && book.sent == 2 && !book.running;
	check("a request after the read sent its adds: one more read, both DONEs after it", ok);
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
	ok = ok && !zevpn_book_end(&book, &ids) && ids_are(ids, want, 2);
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
	ok = ok && !zevpn_book_end(&book, &ids) && ids_are(ids, want, 1);
	check("a request with no read running starts one", ok);
	zevpn_book_fini(&book);
}

/* A read for a client gone since: a request of the new one gets one more read. */
static void request_of_another_client(void)
{
	struct zevpn_full_book book = {};
	const uint32_t want[] = { 0, 5 };
	uint32_t stamp = zevpn_book_stamp(&book);
	uint32_t *ids = NULL;
	bool ok, more;

	ok = run_if(&book, zevpn_book_start(&book, B, zevpn_book_stamp(&book)), B);
	ok = ok && !zevpn_book_request(&book, 5, A, stamp);
	more = zevpn_book_end(&book, &ids);
	ok = ok && more;
	run_if(&book, more, A);
	ok = ok && !zevpn_book_end(&book, &ids) && ids_are(ids, want, 2);
	check("a request while a read for another client runs: one more read", ok);
	zevpn_book_fini(&book);
}

/* A request during the extra read gets one more again. */
static void request_during_the_extra_read(void)
{
	struct zevpn_full_book book = {};
	const uint32_t want[] = { 0, 7, 8 };
	uint32_t *ids = NULL;
	bool ok, more;

	ok = run_if(&book, zevpn_book_start(&book, A, zevpn_book_stamp(&book)), A);
	ok = ok && !zevpn_book_request(&book, 7, A, zevpn_book_stamp(&book));
	more = zevpn_book_end(&book, &ids);
	run_if(&book, more, A);
	ok = ok && more && !zevpn_book_request(&book, 8, A, zevpn_book_stamp(&book));
	more = zevpn_book_end(&book, &ids);
	run_if(&book, more, A);
	ok = ok && more && !zevpn_book_end(&book, &ids) && ids_are(ids, want, 3);
	ok = ok && book.sent == 3;
	check("a request during the extra read: one more read again", ok);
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
	ok = ok && !zevpn_book_end(&book, &ids) && ids_are(ids, want, 2);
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
	ok = ok && ids_are(ids, want, 1);
	ok = ok && !book.running && !book.again && darr_len(book.waiters) == 0;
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
	ok = ok && !zevpn_book_request(&book, 6, A, zevpn_book_stamp(&book)) && book.again;
	zevpn_book_client_gone(&book, A);
	ok = ok && !book.running && !book.again && darr_len(book.waiters) == 0 &&
	     darr_len(book.parked) == 0;
	check("the client of the running read goes: its requests go", ok);
	zevpn_book_fini(&book);
}

int main(int argc, char **argv)
{
	request_after_the_adds();
	request_before_the_adds();
	request_alone();
	request_of_another_client();
	request_during_the_extra_read();
	parked_join();
	abort_parks();
	client_gone();

	printf("end.\n");
	return failed;
}
