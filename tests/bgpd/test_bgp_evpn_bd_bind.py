# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnBdBind(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_bd_bind"


# The rules in the order the program prints them.
for rule in [
    "every answer is the table's",
    "the VNI is live exactly while the binding is present or stale",
    "dropped is cleared exactly by a request sent, set exactly by the make, zebra's connect, an incompatible add and an observation of present or incompatible found incompatible",
    "the replay is asked exactly where the binding goes present from absent or incompatible with dropped set",
    "the replay is wanted exactly at the make and where an incompatible observation turns compatible",
    "exactly a compatible add publishes, a reinstall only from stale and right before the publish",
    "a publication is withdrawn exactly where the binding leaves present or stale, but for a new VNI",
    "a request and a new VNI do nothing, a new VNI changes only the binding",
    "zebra's connect leaves absent or stale with dropped set, the sweep comes exactly from the echo in present",
    "nothing follows the end",
    "the make comes only to the zero value, a refused input changes nothing",
    "every binding with dropped set and clear is reached, and the end",
]:
    TestBgpEvpnBdBind.okfail("bd binding, %s" % rule)
