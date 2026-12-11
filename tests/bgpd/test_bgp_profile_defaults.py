# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpProfileDefaults(frrtest.TestMultiOut):
    program = "./test_bgp_profile_defaults"


CASES = [
    "reader: the profile blocks of every loaded module and bgpd's keys are sound",
    "reader: every leaf with a profile block below an instance has a row",
    "profile defaults: neighbor-defaults/enforce-first-as is true in traditional, true in datacenter",
    "profile defaults: neighbor-defaults/timers/keepalive is 60 in traditional, 3 in datacenter",
    "profile defaults: neighbor-defaults/timers/holdtime is 180 in traditional, 9 in datacenter",
    "profile defaults: neighbor-defaults/timers/connect-retry is 30 in traditional, 10 in datacenter",
    "profile defaults: neighbor-defaults/timers/connect-retry-backoff is true in traditional, false in datacenter",
    "profile defaults: neighbor-defaults/capability/dynamic is false in traditional, true in datacenter",
    "profile defaults: neighbor-defaults/capability/software-version is false in traditional, true in datacenter",
    "profile defaults: ebgp-requires-policy is true in traditional, false in datacenter",
    "profile defaults: log-neighbor-state-changes is false in traditional, true in datacenter",
    "profile defaults: display/peer-hostname is false in traditional, true in datacenter",
    "profile defaults: display/next-hop-hostname is false in traditional, true in datacenter",
    "profile defaults: network-requires-rib-route is true in traditional, true in datacenter",
    "profile defaults: suppress-duplicate-updates is true in traditional, true in datacenter",
    "profile defaults: send-hard-reset-on-administrative-reset is true in traditional, true in datacenter",
    "profile defaults: best-path/med/deterministic is false in traditional, true in datacenter",
    "profile defaults: graceful-restart/notification is true in traditional, true in datacenter",
    "new instance: holds the values of the profile it is made under",
    "new instance: the settings without a profile block are off in every profile",
]

for case in CASES:
    TestBgpProfileDefaults.okfail(case)
