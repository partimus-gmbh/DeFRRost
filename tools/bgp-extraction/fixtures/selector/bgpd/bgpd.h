// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _FX_BGPD_H
#define _FX_BGPD_H

#include "lib/zebra.h"

struct fx_peer {
	int resets;
};

struct bgp {
	uint32_t flags;
#define FX_FLAG_A (1 << 0)
	uint32_t timer;
	struct fx_peer *peers[4];
};

#define FX_DEFAULT_TIMER 500

extern void fx_recalc(struct bgp *bgp);
extern void fx_peer_reset(struct fx_peer *peer);

#endif /* _FX_BGPD_H */
