// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The book of zebra's full EVPN replays, see zebra_evpn_full.h. */

#include <zebra.h>

#include "darr.h"
#include "zclient.h"

#include "zebra/zebra_evpn_full.h"

uint32_t zevpn_book_stamp(const struct zevpn_full_book *book)
{
	return book->sent;
}

/*
 * The read a request of client with stamp needs: one whose number is above
 * the result. A running read that does not read for client does not
 * answer it.
 */
static uint32_t book_after(const struct zevpn_full_book *book, const void *client, uint32_t stamp)
{
	if (book->running && (!book->client || book->client != client))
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

/* The parked requests wait for a read that begins after now, each for its session. */
static void book_unpark(struct zevpn_full_book *book)
{
	const struct zevpn_full_waiter *w;

	darr_foreach_p (book->parked, w)
		book_wait(book, w->id, book->sent, w->client);
	darr_reset(book->parked);
}

static bool book_waits_for(const struct zevpn_full_book *book, const void *client)
{
	const struct zevpn_full_waiter *w;

	darr_foreach_p (book->waiters, w)
		if (w->client == client)
			return true;
	return false;
}

bool zevpn_book_next(const struct zevpn_full_book *book, uint64_t selection, bool ready)
{
	if (!selection || !ready || book->running)
		return false;
	return book->read_for != selection || book->refused || darr_len(book->waiters) ||
	       darr_len(book->parked);
}

void zevpn_book_request(struct zevpn_full_book *book, uint32_t id, const void *client,
			uint32_t stamp)
{
	book_wait(book, id, book_after(book, client, stamp), client);
}

void zevpn_book_refused(struct zevpn_full_book *book)
{
	book->refused = true;
}

void zevpn_book_done(struct zevpn_full_book *book, const struct zevpn_full_done *done)
{
	*darr_append(book->dones) = *done;
}

void zevpn_book_park(struct zevpn_full_book *book, uint32_t id, const void *client, vrf_id_t vrf_id)
{
	*darr_append(book->parked) = (struct zevpn_full_waiter){
		.id = id,
		.client = client,
	};
	zevpn_book_done(book, &(struct zevpn_full_done){
				      .done.request.scope = ZAPI_EVPN_REPLAY_ALL,
				      .done.request.id = id,
				      .done.ready = false,
				      .vrf_id = vrf_id,
				      .client = client,
			      });
}

void zevpn_book_hold(struct zevpn_full_book *book, const struct zevpn_full_req *req)
{
	*darr_append(book->held) = *req;
}

struct zevpn_full_req *zevpn_book_take_held(struct zevpn_full_book *book, const void *live)
{
	struct zevpn_full_req *req, *taken = NULL;

	darr_foreach_p (book->held, req)
		if (live && req->client == live)
			*darr_append(taken) = *req;
	darr_reset(book->held);
	return taken;
}

struct zevpn_full_done *zevpn_book_take_dones(struct zevpn_full_book *book, const void *live)
{
	struct zevpn_full_done *done, *taken = NULL;

	darr_foreach_p (book->dones, done)
		if (live && done->client == live)
			*darr_append(taken) = *done;
	darr_reset(book->dones);
	return taken;
}

void zevpn_book_sync(struct zevpn_full_book *book, const void *client, uint32_t id)
{
	struct zevpn_full_sync *sync;

	/* the echo follows every SYNC of the session: one is enough */
	darr_foreach_p (book->syncs, sync)
		if (sync->client == client) {
			sync->id = id;
			return;
		}
	*darr_append(book->syncs) = (struct zevpn_full_sync){
		.id = id,
		.client = client,
	};
}

bool zevpn_book_take_sync(struct zevpn_full_book *book, const void *live, uint32_t *id)
{
	const struct zevpn_full_sync *sync;
	bool found = false;

	darr_foreach_p (book->syncs, sync)
		if (live && sync->client == live) {
			*id = sync->id;
			found = true;
		}
	darr_reset(book->syncs);
	return found;
}

void zevpn_book_begin(struct zevpn_full_book *book, const void *client, vrf_id_t vrf_id,
		      uint64_t selection)
{
	bool unasked = book->read_for != selection || book->refused;

	book_unpark(book);
	/* every request that waits is answered by this read */
	if (client && unasked && !book_waits_for(book, client))
		book_wait(book, 0, book->sent, client);
	book->read_for = selection;
	book->refused = false;
	book->running = true;
	book->client = client;
	book->vrf_id = vrf_id;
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

void zevpn_book_end(struct zevpn_full_book *book)
{
	struct zevpn_full_waiter *w, *kept = NULL;

	book->running = false;
	darr_foreach_p (book->waiters, w) {
		if (w->after < book->sent)
			zevpn_book_done(book, &(struct zevpn_full_done){
						      .done.request.scope = ZAPI_EVPN_REPLAY_ALL,
						      .done.request.id = w->id,
						      .done.complete = book->complete,
						      .done.ready = true,
						      .vrf_id = book->vrf_id,
						      .client = w->client,
					      });
		else
			*darr_append(kept) = *w;
	}
	darr_free(book->waiters);
	book->waiters = kept;
}

void zevpn_book_abort(struct zevpn_full_book *book)
{
	struct zevpn_full_waiter *waiters = book->waiters;
	const struct zevpn_full_waiter *w;

	book->waiters = NULL;
	darr_foreach_p (waiters, w)
		zevpn_book_park(book, w->id, w->client, book->vrf_id);
	darr_free(waiters);
	darr_reset(book->syncs);
	book->running = false;
	book->client = NULL;
	book->inflight = 0;
}

/* The entries of a darr of client dropped, the others kept in order. */
#define BOOK_DROP(arr, client)                                                                    \
	do {                                                                                      \
		unsigned int _i = 0;                                                              \
                                                                                                  \
		while (_i < darr_len(arr)) {                                                      \
			if ((arr)[_i].client == (client))                                         \
				darr_remove(arr, _i);                                             \
			else                                                                      \
				_i++;                                                             \
		}                                                                                 \
	} while (0)

void zevpn_book_client_gone(struct zevpn_full_book *book, const void *client)
{
	if (!client)
		return;
	BOOK_DROP(book->waiters, client);
	BOOK_DROP(book->parked, client);
	BOOK_DROP(book->held, client);
	BOOK_DROP(book->dones, client);
	BOOK_DROP(book->syncs, client);
	if (book->client == client)
		book->client = NULL;
}

void zevpn_book_fini(struct zevpn_full_book *book)
{
	darr_free(book->waiters);
	darr_free(book->parked);
	darr_free(book->held);
	darr_free(book->dones);
	darr_free(book->syncs);
	book->running = false;
	book->client = NULL;
	book->inflight = 0;
}
