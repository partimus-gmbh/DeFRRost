// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* What the show commands say about the D-PATH of a path */

#ifndef _FRR_BGP_DPATH_SHOW_H
#define _FRR_BGP_DPATH_SHOW_H

#include "json.h"

#include "bgpd/bgp_dpath.h"
#include "bgpd/bgp_dpath_wire.h"

#ifdef __cplusplus
extern "C" {
#endif

struct bgp_dpath_shown {
	/* NULL: the path has no D-PATH */
	const struct bgp_dpath_wire *wire;
	/* the tenant in whose table the path is, NULL in every other table */
	const struct bgp_dpath_tenant *tenant;
	struct bgp_dpath_from from;
};

/*
 * Into the object of the path: dPath with string, length and segments where it has a
 * D-PATH, with writtenHere where this node wrote domains of it, and where its tenant has
 * an id dPathOrigin, and dPathLoopedBy for a looped path. Nothing for a path without a
 * D-PATH of a tenant without an id.
 */
extern void bgp_dpath_show_json(json_object *json_path, const struct bgp_dpath_shown *shown);

/* The same in whole lines (MTYPE_TMP, the caller frees them), NULL where there is nothing */
extern char *bgp_dpath_show_text(const struct bgp_dpath_shown *shown);

/* Why a path does not go out, as a word for JSON. NULL for an open door. */
extern const char *bgp_dpath_door_word(enum bgp_dpath_door door);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_DPATH_SHOW_H */
