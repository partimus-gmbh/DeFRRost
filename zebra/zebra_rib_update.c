// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The book of scheduled RIB updates, see zebra_rib_update.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_rib_update.h"

static const rib_update_types_t every_type = ((rib_update_types_t)1 << ZEBRA_ROUTE_MAX) - 1;

rib_update_types_t rib_update_types_of(int type)
{
	if (type == ZEBRA_ROUTE_ALL)
		return every_type;
	if (type < 0 || type >= ZEBRA_ROUTE_MAX)
		return 0;
	return (rib_update_types_t)1 << type;
}

bool rib_update_types_has(rib_update_types_t types, int re_type)
{
	if (re_type < 0 || re_type >= ZEBRA_ROUTE_MAX)
		return false;
	return (types & ((rib_update_types_t)1 << re_type)) != 0;
}

bool rib_update_request(struct rib_update_pending *pending, int type)
{
	bool schedule = !pending->scheduled;

	pending->scheduled = true;
	pending->types |= rib_update_types_of(type);
	return schedule;
}

rib_update_types_t rib_update_run(struct rib_update_pending *pending)
{
	rib_update_types_t types = pending->types;

	pending->scheduled = false;
	pending->types = 0;
	return types;
}

void rib_update_cancel(struct rib_update_pending *pending)
{
	pending->scheduled = false;
	pending->types = 0;
}
