# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cli_lifecycle.c adds to the program, in the
# order the program prints them.
class TestBgpInstanceCliLifecycle(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cli"


START = "the instances of the frame"

ENTRIES = [
    "router bgp 65001",
    "router bgp 65001 as-notation dot",
    "router bgp 0.65001",
    "router bgp 65001 vrf default",
    "router bgp 65001 vrf RED",
    "router bgp 65001 vr RED as-notation dot+",
]

REFUSALS = [
    "router bgp",
    "no router bgp",
    "router bgp 65009",
    "router bgp 65009 vrf RED",
    "router bgp 65001 view RED",
    "router bgp 65535",
    "router bgp 4294967295 vrf RED",
    "no router bgp 65009",
    "no router bgp 65001 vrf NONE",
    "no router bgp 65009 vrf RED as-notation dot",
    "no router bgp 65535",
]

SESSIONS = [
    "router bgp 65001 vrf RED from inside the default instance",
    "router bgp 65001 from inside VRF RED",
    "router bgp 65009 from inside VRF RED",
    "router bgp from inside the default instance",
    "no router bgp 65009 from inside the default instance",
    "no router bgp from inside VRF RED",
]

TestBgpInstanceCliLifecycle.okfail(
    "router bgp and no router bgp, the instances of the process, %s" % START
)

for line in ENTRIES + REFUSALS:
    TestBgpInstanceCliLifecycle.okfail("%s, %s" % (line, START))

for session in SESSIONS:
    TestBgpInstanceCliLifecycle.okfail("%s, a command behind it, %s" % (session, START))
