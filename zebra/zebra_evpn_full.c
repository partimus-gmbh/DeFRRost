// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The book of zebra's full EVPN replays, see zebra_evpn_full.h. */

#include <zebra.h>

#include "darr.h"

#include "zebra/zebra_evpn_full.h"

uint32_t zevpn_book_stamp(const struct zevpn_full_book *book)
{
	return book->sent;
}

/*
 * The read a request of client with stamp needs: one whose number is above
 * the result. A read for another client that runs now does not answer it.
 */
static uint32_t book_after(const struct zevpn_full_book *book, const void *client, uint32_t stamp)
{
	if (book->running && book->client != client)
		return book->sent;
	return stamp;
}

static void book_wait(struct zevpn_full_book *book, uint32_t id, uint32_t after, const void *client)
{
	*darr_append(book->waiters) = (struct zevpn_full_waiter){
		.id = id,
		.after = after,
		.client = client,
	};
}

/* client wants a read: what waits for another client is dropped. */
static void book_drop_others(struct zevpn_full_book *book, const void *client)
{
	struct zevpn_full_waiter *w, *kept = NULL;

	darr_foreach_p (book->waiters, w)
		if (w->client == client)
			*darr_append(kept) = *w;
	darr_free(book->waiters);
	book->waiters = kept;
}

/* The parked requests of client wait for a read that begins after now. */
static void book_unpark(struct zevpn_full_book *book, const void *client)
{
	const uint32_t *id;

	darr_foreach_p (book->parked, id)
		book_wait(book, *id, book->sent, client);
	darr_reset(book->parked);
}

/* A request waits that a read numbered above after answers. */
static bool book_waits_for(const struct zevpn_full_book *book, uint32_t after)
{
	const struct zevpn_full_waiter *w;

	darr_foreach_p (book->waiters, w)
		if (w->after >= after)
			return true;
	return false;
}

bool zevpn_book_start(struct zevpn_full_book *book, const void *client, uint32_t stamp)
{
	uint32_t after = book_after(book, client, stamp);

	book_drop_others(book, client);
	book_unpark(book, client);
	if (!book_waits_for(book, after))
		book_wait(book, 0, after, client);
	return !book->running;
}

bool zevpn_book_request(struct zevpn_full_book *book, uint32_t id, const void *client,
			uint32_t stamp)
{
	book_drop_others(book, client);
	book_wait(book, id, book_after(book, client, stamp), client);
	book_unpark(book, client);
	return !book->running;
}

void zevpn_book_park(struct zevpn_full_book *book, uint32_t id)
{
	*darr_append(book->parked) = id;
}

void zevpn_book_begin(struct zevpn_full_book *book, const void *client)
{
	book->running = true;
	book->client = client;
	book->sent++;
	book->inflight = 0;
	book->retries = ZEVPN_BOOK_READ_RETRIES;
	book->complete = true;
}

uint32_t zevpn_book_read_id(const struct zevpn_full_book *book)
{
	return book->running ? book->sent : 0;
}

void zevpn_book_read_sent(struct zevpn_full_book *book, bool queued)
{
	if (queued)
		book->inflight++;
	else
		book->complete = false;
}

enum zevpn_book_read_end zevpn_book_read_done(struct zevpn_full_book *book, uint32_t read, bool ok)
{
	if (!read || !book->running || read != book->sent || !book->inflight)
		return ZEVPN_BOOK_READ_OTHER;
	book->inflight--;
	if (ok)
		return ZEVPN_BOOK_READ_OK;
	if (book->retries) {
		book->retries--;
		return ZEVPN_BOOK_READ_RETRY;
	}
	book->complete = false;
	return ZEVPN_BOOK_READ_FAILED;
}

bool zevpn_book_reads_done(const struct zevpn_full_book *book)
{
	return book->running && !book->inflight;
}

bool zevpn_book_end(struct zevpn_full_book *book, uint32_t **ids)
{
	struct zevpn_full_waiter *w, *kept = NULL;

	book->running = false;
	darr_foreach_p (book->waiters, w) {
		if (w->after < book->sent)
			*darr_append(*ids) = w->id;
		else
			*darr_append(kept) = *w;
	}
	darr_free(book->waiters);
	book->waiters = kept;
	return darr_len(book->waiters) > 0;
}

uint32_t *zevpn_book_abort(struct zevpn_full_book *book, bool park)
{
	const struct zevpn_full_waiter *w;
	uint32_t *ids = NULL;

	if (park) {
		darr_foreach_p (book->waiters, w) {
			*darr_append(book->parked) = w->id;
			*darr_append(ids) = w->id;
		}
	} else {
		darr_reset(book->parked);
	}
	darr_reset(book->waiters);
	book->running = false;
	book->client = NULL;
	book->inflight = 0;
	return ids;
}

void zevpn_book_client_gone(struct zevpn_full_book *book, const void *client)
{
	uint32_t *ids;

	if (book->client == client) {
		ids = zevpn_book_abort(book, false);
		darr_free(ids);
	} else if (!book->running) {
		darr_reset(book->parked);
	}
}

void zevpn_book_fini(struct zevpn_full_book *book)
{
	darr_free(book->waiters);
	darr_free(book->parked);
	book->running = false;
	book->client = NULL;
	book->inflight = 0;
}
