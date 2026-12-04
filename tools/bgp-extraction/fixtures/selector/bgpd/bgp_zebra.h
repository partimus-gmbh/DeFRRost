// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _FX_BGP_ZEBRA_H
#define _FX_BGP_ZEBRA_H

struct bgp;

extern int fx_zebra_update(struct bgp *bgp);

#endif /* _FX_BGP_ZEBRA_H */
