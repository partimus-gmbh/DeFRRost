// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The leaves of frr-bgp whose unset value is the profile's: the keys bgpd
 * reads them by (lib/defaults_yang.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_PROFILE_H
#define _FRR_BGP_PROFILE_H

#include "defaults_yang.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Each key names its leaf under the views. The l3vpns have the same leaves
 * from the same grouping (bgp-instance), and the profile blocks of a
 * grouping are the same in each use: a key answers for both.
 */

/* the instance's own settings */
extern struct frr_profile_key bgp_profile_network_requires_rib_route;
extern struct frr_profile_key bgp_profile_peer_hostname;
extern struct frr_profile_key bgp_profile_next_hop_hostname;
extern struct frr_profile_key bgp_profile_log_neighbor_state_changes;
extern struct frr_profile_key bgp_profile_ebgp_requires_policy;
extern struct frr_profile_key bgp_profile_suppress_duplicate_updates;
extern struct frr_profile_key bgp_profile_hard_reset;
extern struct frr_profile_key bgp_profile_gr_notification;
extern struct frr_profile_key bgp_profile_deterministic_med;

/* neighbor-defaults: what a neighbor takes where it and its group are unset */
extern struct frr_profile_key bgp_profile_enforce_first_as;
extern struct frr_profile_key bgp_profile_dynamic_capability;
extern struct frr_profile_key bgp_profile_software_version;
extern struct frr_profile_key bgp_profile_keepalive;
extern struct frr_profile_key bgp_profile_holdtime;
extern struct frr_profile_key bgp_profile_connect_retry;
extern struct frr_profile_key bgp_profile_connect_retry_backoff;

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_PROFILE_H */
