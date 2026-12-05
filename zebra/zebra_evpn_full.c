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

bool zevpn_book_start(struct zevpn_full_book *book, const void *client, uint32_t stamp)
{
	const uint32_t *id;

	darr_foreach_p (book->parked, id)
		*darr_append(book->waiters) = *id;
	darr_reset(book->parked);
	if (!darr_len(book->waiters))
		*darr_append(book->waiters) = 0;
	if (!book->running)
		return true;
	/*
	 * The running read sent its adds before this came (the stamp counts
	 * it already), or it reads for another client: one more read.
	 */
	if (book->client != client || stamp == book->sent)
		book->again = true;
	return false;
}

bool zevpn_book_request(struct zevpn_full_book *book, uint32_t id, const void *client,
			uint32_t stamp)
{
	*darr_append(book->waiters) = id;
	return zevpn_book_start(book, client, stamp);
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
}

bool zevpn_book_end(struct zevpn_full_book *book, uint32_t **ids)
{
	book->running = false;
	if (book->again) {
		book->again = false;
		return true;
	}
	*ids = book->waiters;
	book->waiters = NULL;
	return false;
}

uint32_t *zevpn_book_abort(struct zevpn_full_book *book, bool park)
{
	uint32_t *ids = NULL;
	const uint32_t *id;

	if (park) {
		darr_foreach_p (book->waiters, id) {
			*darr_append(book->parked) = *id;
			*darr_append(ids) = *id;
		}
	} else {
		darr_reset(book->parked);
	}
	darr_reset(book->waiters);
	book->running = false;
	book->again = false;
	book->client = NULL;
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
	book->again = false;
	book->client = NULL;
}
