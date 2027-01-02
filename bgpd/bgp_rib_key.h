// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_RIB_KEY_H
#define _FRR_BGP_RIB_KEY_H

#include "prefix.h"

/*
 * Where a walk of a RIB stood (struct bgp_rib_iter), by value: it holds
 * nothing. A FlowSpec key owns a copy of its rule, bgp_rib_key_free()
 * gives it back.
 */
struct bgp_rib_key {
	/* the walk had a current destination */
	bool set;
	/* under an RD root: the RD of the destination */
	struct prefix_rd rd;
	struct prefix p;
};

#endif /* _FRR_BGP_RIB_KEY_H */
