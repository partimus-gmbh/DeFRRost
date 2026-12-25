# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_instance_lifecycle.c adds to the program, in the order
# the program prints them.
class TestBgpCfgStoredInstanceLifecycle(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


# What a VRF holds the default instance with.
FACTS = [
    "imports IPv4 from the VPN table",
    "imports IPv6 from the VPN table",
    "exports IPv4 to the VPN table",
    "exports IPv6 to the VPN table",
    "exports IPv4 to a VRF",
    "exports IPv6 to a VRF",
]

# The same, only while the default instance is the EVPN instance.
EVPN_FACTS = [
    "has an L3VNI",
    "advertises IPv4 unicast in EVPN",
    "advertises IPv4 unicast in EVPN with a gateway",
    "advertises IPv6 unicast in EVPN",
    "advertises IPv6 unicast in EVPN with a gateway",
]

# Importing from another VRF by name, which leaks through the VPN tables too.
IMPORT_FACTS = [
    "imports IPv4 from a VRF",
    "imports IPv6 from a VRF",
]

REMOVAL = (
    [
        "a default instance alone",
        "a view with every fact, none with a gateway, and a VRF without one",
        "a view with every fact, with a gateway, and a VRF without one",
    ]
    + ["a VRF that %s" % fact for fact in FACTS + EVPN_FACTS + IMPORT_FACTS]
    + ["a VRF that %s, the process has no EVPN instance" % fact for fact in EVPN_FACTS]
    + ["a VRF that %s, another VRF is the EVPN instance" % fact for fact in EVPN_FACTS]
    + [
        "a marked VRF, a VRF that holds, a marked VRF, a VRF",
        "a marked VRF with every fact, none with a gateway",
        "a marked VRF with every fact, with a gateway",
        "the marked VRF is the EVPN instance, a VRF that advertises",
        "no EVPN instance, a marked VRF, a VRF that advertises",
        "the instance of a VRF, a marked VRF and a VRF that holds stay",
        "a view, a marked VRF and a VRF that holds stay",
        "the same instances and the default instance, the walk runs",
    ]
)

SET = [
    "the name has another number",
    "the name has another kind",
    "a reserved number and the name has another number",
    "a reserved number and the name has another kind",
    "INJECTED: the lookup answers a mismatch of the number",
    "INJECTED: the same without an instance",
    "INJECTED: the making answers a mismatch of the number",
    "INJECTED: the making answers a mismatch of the kind",
    "INJECTED: the making gives no instance",
]

for case in REMOVAL:
    TestBgpCfgStoredInstanceLifecycle.okfail("instance removal, %s: " % case)

for case in SET:
    TestBgpCfgStoredInstanceLifecycle.okfail("instance set, %s: " % case)
