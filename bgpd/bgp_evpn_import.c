// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which walk over the EVPN table gives a bridge domain or a tenant the routes that
 * bgpd holds already, see bgp_evpn_import.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_import.h"

void evpn_import_init(struct evpn_import *import)
{
	memset(import, 0, sizeof(*import));
	evpn_import_list_init(&import->waits);
	evpn_import_list_init(&import->walked);
}

void evpn_import_fini(struct evpn_import *import)
{
	evpn_import_list_fini(&import->waits);
	evpn_import_list_fini(&import->walked);
}

static void member_done(struct evpn_import_member *member)
{
	member->state = EVPN_IMPORT_DONE;
	member->import = NULL;
}

void evpn_import_leave(struct evpn_import_member *member)
{
	struct evpn_import *import = member->import;

	switch (member->state) {
	case EVPN_IMPORT_DONE:
		return;
	case EVPN_IMPORT_WAITS:
		evpn_import_list_del(&import->waits, member);
		break;
	case EVPN_IMPORT_WALKED:
		evpn_import_list_del(&import->walked, member);
		if (!evpn_import_list_count(&import->walked))
			import->walking = false;
		break;
	}
	member_done(member);
}

void evpn_import_leave_all(struct evpn_import *import)
{
	struct evpn_import_member *member;

	while ((member = evpn_import_list_first(&import->waits)) ||
	       (member = evpn_import_list_first(&import->walked)))
		evpn_import_leave(member);
}

void evpn_import_ask(struct evpn_import *import, struct evpn_import_member *member)
{
	if (member->state == EVPN_IMPORT_WAITS && member->import == import)
		return;
	evpn_import_leave(member);
	member->state = EVPN_IMPORT_WAITS;
	member->import = import;
	evpn_import_list_add_tail(&import->waits, member);
}

enum evpn_import_next evpn_import_next(const struct evpn_import *import)
{
	if (import->walking)
		return EVPN_IMPORT_GO_ON;
	return evpn_import_list_const_first(&import->waits) ? EVPN_IMPORT_BEGIN : EVPN_IMPORT_REST;
}

void evpn_import_begin(struct evpn_import *import)
{
	struct evpn_import_member *member;

	assert(evpn_import_next(import) == EVPN_IMPORT_BEGIN);
	while ((member = evpn_import_list_pop(&import->waits))) {
		member->state = EVPN_IMPORT_WALKED;
		evpn_import_list_add_tail(&import->walked, member);
	}
	import->walking = true;
	import->walks++;
}

void evpn_import_end(struct evpn_import *import)
{
	struct evpn_import_member *member;

	assert(import->walking);
	while ((member = evpn_import_list_pop(&import->walked)))
		member_done(member);
	import->walking = false;
}

uint32_t evpn_import_pause_ms(uint64_t took_us, uint64_t since_us)
{
	const uint64_t gather_us = 10 * 1000, most_us = 1000 * 1000;
	const uint64_t pause_us = MIN(4 * took_us, most_us);
	const uint64_t left_us = pause_us > since_us ? pause_us - since_us : 0;

	return MAX(left_us, gather_us) / 1000;
}

size_t evpn_import_open(const struct evpn_import *import)
{
	return evpn_import_list_count(&import->waits) + evpn_import_list_count(&import->walked);
}
