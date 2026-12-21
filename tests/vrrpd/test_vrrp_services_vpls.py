# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVrrpServicesVpls(frrtest.TestMultiOut):
    program = "./test_vrrp_services_vpls"


CASES = [
    "a new bridge domain configures its set",
    "the same configuration changes nothing",
    "a changed priority applies the set again",
    "a tenant change configures the new tenant's set",
    "a tenant change unconfigures the old tenant's set",
    "the default VRF as tenant changed to T configures T's set",
    "the default VRF as tenant changed to T unconfigures its set",
    "the tenant and the irb removed unconfigure the set",
    "the irb removed unconfigures the set",
    "the bridge domain deleted unconfigures the set",
    "tenant T to U, the configuration and the bindings in every order",
    "tenant T to U on the same devices",
    "tenant T to U, the old binding withdrawn first",
    "tenant T to U before zebra binds U",
    "tenant T and the irb removed",
    "an irb in tenant T added",
    "the bridge domain deleted and created again in two commits",
    "the bridge domain committed again unchanged",
    "the tenant's entry made again: zebra binds anew",
    "tenant T to U and back before zebra's pass",
    "a set runs exactly on bindings that agree with its configuration",
    "up: a set with the automatic MACs",
    "up: a set with custom MACs",
    "up: a set with a MAC of another group-id",
    "up: a set with one master and the automatic MACs",
    "up: a set with one master and custom MACs",
    "up: a set with one master and one custom MAC",
    "up: a classic router",
    "held: a classic router takes a device of its MAC",
    "held: a set takes the device of a classic router",
    "held: a classic router leaves a set's device that comes up",
    "held: a new classic router leaves a set's device",
    "held: a classic router takes the device a set let go",
]

for case in CASES:
    TestVrrpServicesVpls.okfail(case)
