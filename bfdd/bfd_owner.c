// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who gives a BFD session its own layer and its profile, from the facts
 * alone (bfd_settings.h). Pure, no I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <string.h>

#include "bfd_settings.h"

/* The clients' profile: the first name in byte order, NULL where none names one. */
static const char *clients_profile(const struct bfd_client_reg *clients, size_t nclients)
{
	const char *first = NULL;
	size_t i;

	for (i = 0; i < nclients; i++) {
		const char *name = clients[i].profile;

		if (!name || !name[0])
			continue;
		if (!first || strcmp(name, first) < 0)
			first = name;
	}
	return first;
}

#define BIT(s) BFD_SET_BIT(BFD_SET_##s)

/* The settings of which one value is more demanding than another. */
#define ORDERED                                                                                   \
	(BIT(DETECT_MULT) | BIT(MIN_TX) | BIT(MIN_RX) | BIT(ECHO_TX) | BIT(ECHO_RX) |             \
	 BIT(MIN_TTL) | BIT(PASSIVE) | BIT(LOG_CHANGES))

#define SMALLER(a, b) ((b) < (a) ? (b) : (a))
#define LARGER(a, b)  ((b) > (a) ? (b) : (a))

/*
 * The layer of a session nclients (at least one) share: of each ordered
 * setting that applies to the kind, the most demanding value a client asks
 * for.
 */
static void clients_layer(enum bfd_kind kind, const struct bfd_client_reg *clients,
			  size_t nclients, struct bfd_layer *out)
{
	struct bfd_settings asks;
	size_t i;

	bfd_settings_resolve(kind, &clients[0].layer, &clients[0].profile_layer, &asks);
	memset(out, 0, sizeof(*out));
	out->set = bfd_settings_applying(kind) & ORDERED;
	out->detect_mult = asks.detect_mult;
	out->min_tx = asks.min_tx;
	out->min_rx = asks.min_rx;
	out->echo_tx = asks.echo_tx;
	out->echo_rx = asks.echo_rx;
	out->min_ttl = asks.min_ttl;
	out->passive = asks.passive;
	out->log_changes = asks.log_changes;
	for (i = 1; i < nclients; i++) {
		bfd_settings_resolve(kind, &clients[i].layer, &clients[i].profile_layer, &asks);
		out->detect_mult = SMALLER(out->detect_mult, asks.detect_mult);
		out->min_tx = SMALLER(out->min_tx, asks.min_tx);
		out->min_rx = SMALLER(out->min_rx, asks.min_rx);
		out->echo_tx = SMALLER(out->echo_tx, asks.echo_tx);
		out->echo_rx = SMALLER(out->echo_rx, asks.echo_rx);
		out->min_ttl = LARGER(out->min_ttl, asks.min_ttl);
		out->passive = out->passive && asks.passive;
		out->log_changes = out->log_changes || asks.log_changes;
	}
}

void bfd_owner_resolve(enum bfd_kind kind, const struct bfd_layer *entry,
		       const char *entry_profile, const struct bfd_client_reg *clients,
		       size_t nclients, struct bfd_owner *out)
{
	size_t i;

	memset(out, 0, sizeof(*out));
	/* set beats clear, whoever owns the layer: an entry has no say */
	for (i = 0; i < nclients; i++)
		out->cbit = out->cbit || clients[i].cbit;
	if (entry) {
		out->source = BFD_OWNER_ENTRY;
		out->layer = entry;
		/* the entry is the whole owner: a client's profile does not reach it */
		if (entry_profile && entry_profile[0])
			out->profile = entry_profile;
		return;
	}
	if (nclients == 1) {
		out->source = BFD_OWNER_CLIENT;
		out->layer = &clients[0].layer;
		out->profile = clients[0].profile && clients[0].profile[0] ? clients[0].profile
									   : NULL;
		return;
	}
	if (nclients > 1) {
		out->source = BFD_OWNER_CLIENTS;
		clients_layer(kind, clients, nclients, &out->clients);
		out->layer = &out->clients;
		out->profile = clients_profile(clients, nclients);
	}
}
