// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The revalidation of single prefixes of an instance and family: a module
 * that learns that its answer for a prefix may have changed (RPKI) gives
 * the prefix here, and its callback runs for it from an event of the
 * instance and family. And what of the RPKI module's answers the rest of
 * bgpd has to know: whose validator answers for a path, and the VPN policies
 * that read an answer.
 */

#ifndef _FRR_BGP_REVALIDATE_H
#define _FRR_BGP_REVALIDATE_H

#include "memory.h"
#include "prefix.h"

#include "bgpd/bgpd.h"

DECLARE_MTYPE(BGP_REVALIDATE);

typedef void (*bgp_revalidate_fn)(struct bgp *bgp, afi_t afi, safi_t safi, const struct prefix *p);

/* fn runs for p of bgp, afi and safi from an event. */
extern void bgp_revalidate_prefix(struct bgp *bgp, afi_t afi, safi_t safi, const struct prefix *p,
				  bgp_revalidate_fn fn);
/* bgp ends: no revalidation of it runs any more. */
extern void bgp_revalidate_end(struct bgp *bgp);

/*
 * The instance whose RPKI validator answers for path, in a table or as a
 * route-map reads it: the one its peer belongs to.
 */
extern struct bgp *bgp_path_rpki_bgp(const struct bgp_path_info *path);
/*
 * The RPKI answers of bgp's validator may have changed for p and what it
 * covers of afi: every source it answers for passes its VPN export in each
 * instance whose export route-map reads RPKI answers, then every path of the
 * VPN table its import in each instance whose import route-map does. The
 * source of a tenant's import of an EVPN route is one of the instance that
 * received the route. When every answer may have changed:
 * vpn_leak_map_input_changed().
 */
extern void bgp_revalidate_vpn_policies(struct bgp *bgp, afi_t afi, const struct prefix *p);

#endif /* _FRR_BGP_REVALIDATE_H */
