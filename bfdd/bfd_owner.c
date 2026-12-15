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

void bfd_owner_resolve(enum bfd_kind kind, const struct bfd_layer *entry,
		       const char *entry_profile, const struct bfd_client_reg *clients,
		       size_t nclients, struct bfd_owner *out)
{
	memset(out, 0, sizeof(*out));
	if (entry) {
		out->source = BFD_OWNER_ENTRY;
		out->layer = entry;
		if (entry_profile && entry_profile[0])
			out->profile = entry_profile;
		else
			out->profile = clients_profile(clients, nclients);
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
		out->profile = clients_profile(clients, nclients);
	}
}
