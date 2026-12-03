// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_instance_cli_soft_clear.c: the soft clear of one peer in
 * one address family, and the message that tells zebra whether BGP restarts
 * gracefully (see test_bgp_instance_cli.h for --wrap).
 */

#ifndef _FRR_TEST_BGP_INSTANCE_CLI_SOFT_CLEAR_H
#define _FRR_TEST_BGP_INSTANCE_CLI_SOFT_CLEAR_H

#include "bgpd/bgpd.h"

extern int __wrap_peer_clear_soft(struct peer *peer, afi_t afi, safi_t safi,
				  enum bgp_clear_type stype);
extern int __real_peer_clear_soft(struct peer *peer, afi_t afi, safi_t safi,
				  enum bgp_clear_type stype);
extern int __wrap_bgp_zebra_send_capabilities(struct bgp *bgp, bool disable);
extern int __real_bgp_zebra_send_capabilities(struct bgp *bgp, bool disable);

#endif /* _FRR_TEST_BGP_INSTANCE_CLI_SOFT_CLEAR_H */
