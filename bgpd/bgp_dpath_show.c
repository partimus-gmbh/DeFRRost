// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the show commands say about the D-PATH of a path: see bgp_dpath_show.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_dpath_show.h"

void bgp_dpath_show_json(json_object *json_path, const struct bgp_dpath_shown *shown)
{
}

char *bgp_dpath_show_text(const struct bgp_dpath_shown *shown)
{
	return NULL;
}

const char *bgp_dpath_door_word(enum bgp_dpath_door door)
{
	return NULL;
}
