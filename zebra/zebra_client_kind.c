// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What goes when a session of a client of zebra ends. No I/O.
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_client_kind.h"

/* the next session can have a label as soon as its range is back */
static_assert(ZEBRA_KIND_mpls_entries < ZEBRA_KIND_label_ranges &&
		      ZEBRA_KIND_vrf_labels < ZEBRA_KIND_label_ranges,
	      "what forwards with a label goes before the range of the label");

bool zebra_client_end_takes(const struct zebra_client_end *end, const struct zebra_sayer *by)
{
	return by->number && by->kind == end->kind && by->proto == end->proto &&
	       by->instance == end->instance && by->number >= end->said.first &&
	       by->number <= end->said.last;
}

bool zebra_sayer_same_daemon(const struct zebra_sayer *a, const struct zebra_sayer *b)
{
	return a->number && b->number && a->kind == b->kind && a->proto == b->proto &&
	       a->instance == b->instance;
}

enum zebra_asked_next zebra_asked_again(const struct zebra_asked *asked)
{
	if (asked->waits)
		return ZEBRA_ASK_WAITS;
	return asked->installed ? ZEBRA_ASK_INSTALLED : ZEBRA_ASK;
}

void zebra_asked_by(struct zebra_asked *asked, uint64_t request)
{
	if (!asked->first)
		asked->first = request;
	asked->request = request;
	asked->waits = true;
}

bool zebra_asked_answered(struct zebra_asked *asked, uint64_t request, bool done)
{
	if (!asked->waits || request < asked->first || request > asked->request)
		return false;
	/* one that is refused leaves what there was */
	asked->installed = asked->installed || done;
	if (request != asked->request)
		return false;
	asked->waits = false;
	return true;
}

void zebra_client_kinds_end(const struct zebra_client_kind *kinds, size_t n, struct zserv *client,
			    uint8_t proto, uint16_t instance, struct zebra_gr_sessions said,
			    unsigned long *removed)
{
	struct zebra_client_end end = { .proto = proto, .instance = instance, .said = said };

	for (size_t i = 0; i < n; i++) {
		end.kind = i;
		removed[i] = kinds[i].remove(client, &end);
	}
}
