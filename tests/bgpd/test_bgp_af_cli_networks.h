// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_af_cli_networks.c (see test_bgp_af_cli.h for the frame
 * and for what --wrap does). A stand-in has its two prototypes here,
 * __wrap_NAME and __real_NAME, its option in the list
 * test_bgp_af_cli_wraps_networks of tests/bgpd/subdir.am. The network and
 * aggregate-address commands have none (test_bgp_af_cli_networks.c says why).
 *
 * While a command under test runs: each records its call in the
 * frame's log (probe_note_call_args()) with the instance and afi, safi as
 * its first two arguments, and counts it:
 * - bgp_zebra_announce_table(bgp, afi, safi), bgp_zebra.c: with a typed
 *   record of its own (announce_calls[] of test_bgp_af_cli_networks.c, by the
 *   index of the call in the log) of the table-map name and the three
 *   distances that the family the case watches has at the call. The
 *   function itself does not run (it installs routes through zebra).
 * - bgp_damp_enable(bgp, afi, safi, half, reuse, suppress, max) and
 *   bgp_damp_disable(bgp, afi, safi), bgp_damp.c: with a typed record of
 *   their own (damp_calls[], by the index of the call in the log), then
 *   the function itself runs and its answer is returned. A call inside
 *   bgp_damp.c (enable calls disable when other values are in place) is
 *   not seen; what disable cancels is (event_cancel(), the frame's
 *   stand-in).
 * Outside of a command the function itself runs.
 */

#ifndef _FRR_TEST_BGP_AF_CLI_NETWORKS_H
#define _FRR_TEST_BGP_AF_CLI_NETWORKS_H

#include <time.h>

#include "bgpd/bgpd.h"

extern void __wrap_bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi);
extern void __real_bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi);
extern int __wrap_bgp_damp_enable(struct bgp *bgp, afi_t afi, safi_t safi, time_t half,
				  unsigned int reuse, unsigned int suppress, time_t max);
extern int __real_bgp_damp_enable(struct bgp *bgp, afi_t afi, safi_t safi, time_t half,
				  unsigned int reuse, unsigned int suppress, time_t max);
extern int __wrap_bgp_damp_disable(struct bgp *bgp, afi_t afi, safi_t safi);
extern int __real_bgp_damp_disable(struct bgp *bgp, afi_t afi, safi_t safi);

#endif /* _FRR_TEST_BGP_AF_CLI_NETWORKS_H */
