# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBfdSettings(frrtest.TestMultiOut):
    program = "./test_bfd_settings"


KINDS = [
    "single-hop",
    "multi-hop",
    "sbfd-initiator",
    "sbfd-echo",
    "sbfd-initiator-multi-hop",
    "sbfd-echo-multi-hop",
]
SETTINGS = [
    "admin-state",
    "log-session-changes",
    "detect-multiplier",
    "transmit-interval",
    "receive-interval",
    "passive",
    "demand-mode",
    "echo",
    "echo-transmit-interval",
    "echo-receive-interval",
    "minimum-ttl",
]

for kind in KINDS:
    TestBfdSettings.okfail("%s: what applies" % kind)
    for setting in SETTINGS:
        TestBfdSettings.okfail("%s: %s" % (kind, setting))
    TestBfdSettings.okfail("%s: authentication" % kind)
