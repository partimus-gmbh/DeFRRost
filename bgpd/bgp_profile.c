// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The leaves of frr-bgp whose unset value is the profile's: the keys bgpd
 * reads them by.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_profile.h"

#define VIEW "/frr-bgp:bgp/view/"

#define BOOL_KEY(name, path)                                                                      \
	struct frr_profile_key name = { .xpath = VIEW path, .type = FRR_PROFILE_BOOL }
#define UINT_KEY(name, path)                                                                      \
	struct frr_profile_key name = { .xpath = VIEW path, .type = FRR_PROFILE_UINT }

BOOL_KEY(bgp_profile_network_requires_rib_route, "network-requires-rib-route");
BOOL_KEY(bgp_profile_peer_hostname, "display/peer-hostname");
BOOL_KEY(bgp_profile_next_hop_hostname, "display/next-hop-hostname");
BOOL_KEY(bgp_profile_log_neighbor_state_changes, "log-neighbor-state-changes");
BOOL_KEY(bgp_profile_ebgp_requires_policy, "ebgp-requires-policy");
BOOL_KEY(bgp_profile_suppress_duplicate_updates, "suppress-duplicate-updates");
BOOL_KEY(bgp_profile_hard_reset, "send-hard-reset-on-administrative-reset");
BOOL_KEY(bgp_profile_gr_notification, "graceful-restart/notification");
BOOL_KEY(bgp_profile_deterministic_med, "best-path/med/deterministic");

BOOL_KEY(bgp_profile_enforce_first_as, "neighbor-defaults/enforce-first-as");
BOOL_KEY(bgp_profile_dynamic_capability, "neighbor-defaults/capability/dynamic");
BOOL_KEY(bgp_profile_software_version, "neighbor-defaults/capability/software-version");
UINT_KEY(bgp_profile_keepalive, "neighbor-defaults/timers/keepalive");
UINT_KEY(bgp_profile_holdtime, "neighbor-defaults/timers/holdtime");
UINT_KEY(bgp_profile_connect_retry, "neighbor-defaults/timers/connect-retry");
BOOL_KEY(bgp_profile_connect_retry_backoff, "neighbor-defaults/timers/connect-retry-backoff");

static struct frr_profile_key *const keys[] = {
	&bgp_profile_network_requires_rib_route,
	&bgp_profile_peer_hostname,
	&bgp_profile_next_hop_hostname,
	&bgp_profile_log_neighbor_state_changes,
	&bgp_profile_ebgp_requires_policy,
	&bgp_profile_suppress_duplicate_updates,
	&bgp_profile_hard_reset,
	&bgp_profile_gr_notification,
	&bgp_profile_deterministic_med,
	&bgp_profile_enforce_first_as,
	&bgp_profile_dynamic_capability,
	&bgp_profile_software_version,
	&bgp_profile_keepalive,
	&bgp_profile_holdtime,
	&bgp_profile_connect_retry,
	&bgp_profile_connect_retry_backoff,
};

/*
 * Registered before main() as FRR_PROFILE_KEY() does: the reader resolves
 * them when the daemon's modules are loaded, and stops the start where one
 * does not resolve.
 */
static void bgp_profile_keys_register(void) __attribute__((_CONSTRUCTOR(1100)));
static void bgp_profile_keys_register(void)
{
	for (size_t i = 0; i < array_size(keys); i++)
		frr_profile_key_register(keys[i]);
}
