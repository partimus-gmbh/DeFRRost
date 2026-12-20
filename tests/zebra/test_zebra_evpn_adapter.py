# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnAdapter(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_adapter"


# the cases of test_zebra_evpn_adapter.c, in the order it runs them
CASES = [
    "facts: a bound device gives its tuple by kernel index, the FDB VLAN as the bridge looks up",
    "facts: a gap is the first in today's order, an earlier fact is still given",
    "facts: a reset device and a single VXLAN device without its table give no VNI entry, with no lookup",
    "facts: the pull by index finds the device in zebra's namespace, an unknown index gives no device",
    "mark: equal between two answers without a counted change, also over same-value and SVI writes",
    "mark: greater after a detach and reattach, a VLAN changed and back, a VLAN unmapped and mapped again",
    "pull: EVPN off answers its gap whatever instance exists, a VNI without one answers no instance",
    "mark: the EVPN table's setter takes a value only when the effective table changes, also undone",
    "install: without a VXLAN device -1, after the frozen-MAC decision",
]

for case in CASES:
    TestZebraEvpnAdapter.okfail(case)

TestZebraEvpnAdapter.onesimple("end.")
