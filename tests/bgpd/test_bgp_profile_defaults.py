# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpProfileDefaults(frrtest.TestMultiOut):
    program = "./test_bgp_profile_defaults"


CASES = [
    "profile blocks: frr-bgp imports frr-defaults as frr-def",
    "profile blocks: every row's leaf has a profile block",
    "profile blocks: every leaf with a profile block has a row",
    "profile blocks: each of a known profile with one value, traditional's there",
    "profile defaults: neighbor-defaults/enforce-first-as is BGP_ENFORCE_FIRST_AS in every profile and release",
    "profile defaults: neighbor-defaults/timers/keepalive is BGP_KEEPALIVE in every profile and release",
    "profile defaults: neighbor-defaults/timers/holdtime is BGP_HOLDTIME in every profile and release",
    "profile defaults: neighbor-defaults/timers/connect-retry is BGP_CONNECT_RETRY in every profile and release",
    "profile defaults: neighbor-defaults/capability/dynamic is BGP_DYNAMIC_CAPABILITY in every profile and release",
    "profile defaults: neighbor-defaults/capability/software-version is BGP_SOFT_VERSION_CAPABILITY_OLD in every profile and release",
    "profile defaults: ebgp-requires-policy is BGP_EBGP_REQUIRES_POLICY in every profile and release",
    "profile defaults: log-neighbor-state-changes is BGP_LOG_NEIGHBOR_CHANGES in every profile and release",
    "profile defaults: display/peer-hostname is BGP_SHOW_HOSTNAME in every profile and release",
    "profile defaults: display/next-hop-hostname is BGP_SHOW_NEXTHOP_HOSTNAME in every profile and release",
    "profile defaults: network-requires-rib-route is BGP_IMPORT_CHECK in every profile and release",
    "profile defaults: suppress-duplicate-updates is BGP_SUPPRESS_DUPLICATES in every profile and release",
    "profile defaults: send-hard-reset-on-administrative-reset is BGP_HARD_ADMIN_RESET in every profile and release",
    "profile defaults: best-path/med/deterministic is BGP_DETERMINISTIC_MED in every profile and release",
    "profile defaults: graceful-restart/notification is BGP_GRACEFUL_NOTIFICATION in every profile and release",
    "macros without a block: BGP_SOFT_VERSION_CAPABILITY_NEW is one value in every profile and release",
    "macros without a block: BGP_LINK_LOCAL_CAPABILITY is one value in every profile and release",
    "macros without a block: BGP_RR_ALLOW_OUTBOUND_POLICY is one value in every profile and release",
    "macros without a block: BGP_COMPARE_AIGP is one value in every profile and release",
    "macros without a block: BGP_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL is one value in every profile and release",
    "macros without a block: BGP_IPV6_NEXTHOP_PREFER_GLOBAL is one value in every profile and release",
    "macros without a block: BGP_EVPN_ADVERTISE_PIP is one value in every profile and release",
]

for case in CASES:
    TestBgpProfileDefaults.okfail(case)
