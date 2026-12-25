# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cfg_rules_lifecycle.c adds to the program, in
# the order the program prints them.
class TestBgpInstanceCfgRulesLifecycle(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cfg_rules"


SAYS = ["no", "a"]

CASES = (
    [
        "sole instance rule: no default instance, no instance",
        "sole instance rule: no default instance, three instances",
        "sole instance rule: a default instance alone",
        "sole instance rule: a default instance and one more",
        "sole instance rule: a default instance and four more",
        "instance found rule: found",
        "instance found rule: not found",
        "instance L3VNI rule: none",
        "instance L3VNI rule: 1",
        "instance L3VNI rule: 4711",
        "instance L3VNI rule: 16777215",
    ]
    + [
        "dependent VRF rule: %s VPN leak, %s EVPN advertisement, %s L3VNI"
        % (SAYS[facts & 1], SAYS[(facts >> 1) & 1], SAYS[(facts >> 2) & 1])
        for facts in range(8)
    ]
    + [
        "sole instance set check: no instance",
        "sole instance set check: two instances of VRFs, no default instance",
        "sole instance set check: a default instance alone",
        "sole instance set check: a default instance alone with an L3VNI",
        "sole instance set check: a default instance and one more",
        "sole instance set check: a default instance and two more",
        "sole instance removal check: no instance",
        "sole instance removal check: an instance of a VRF, no default instance",
        "sole instance removal check: a default instance alone",
        "sole instance removal check: a default instance alone with an L3VNI",
        "sole instance removal check: a default instance and one more",
        "sole instance removal check: a default instance with an L3VNI and one more",
        "instance removal check: no such instance",
        "instance removal check: a default instance",
        "instance removal check: a default instance with an L3VNI",
        "instance removal check: the instance of a VRF",
        "instance removal check: the instance of a VRF with an L3VNI",
    ]
)

for case in CASES:
    TestBgpInstanceCfgRulesLifecycle.okfail("%s: " % case)
