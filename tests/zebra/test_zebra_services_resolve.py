# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraServicesResolve(frrtest.TestMultiOut):
    program = "./test_zebra_services_resolve"


# the cases of test_zebra_services_resolve.c, in the order it runs them
RT2_LEVELS = ["l3vpn/domain/evpn", "l3vpn/evpn", "domain/evpn", "services/evpn"]
CASES = []
for level in RT2_LEVELS:
    for value in ("asymmetric-only", "prefer-symmetric"):
        CASES.append("rt2-irb-model send: %s %s over the levels below" % (level, value))
for i in range(len(RT2_LEVELS) - 1):
    CASES.append(
        "rt2-irb-model send: %s unset, %s decides" % (RT2_LEVELS[i], RT2_LEVELS[i + 1])
    )
CASES += [
    "rt2-irb-model send: every level unset, prefer-symmetric",
    "rt2-irb-model send: a tenant without an IP-VRF in the domain, l3vpn/evpn decides",
    "flooding: BD disable over domain head-end-replication",
    "flooding: BD head-end-replication over domain disable",
    "flooding: BD unset, domain disable",
    "flooding: BD unset, domain head-end-replication",
    "flooding: both unset, head-end-replication",
]
for what in ("BD", "IP-VRF"):
    for direction in ("import", "export"):
        CASES += [
            "auto-route-target-format: %s %s rfc8365 over domain as-vni"
            % (what, direction),
            "auto-route-target-format: %s %s as-vni over domain rfc8365"
            % (what, direction),
            "auto-route-target-format: %s %s unset, the other direction rfc8365, domain as-vni"
            % (what, direction),
            "auto-route-target-format: %s %s unset, domain rfc8365" % (what, direction),
            "auto-route-target-format: %s %s all unset, as-vni" % (what, direction),
        ]
for direction in ("import", "export"):
    for value in ("always", "if-no-manual", "never"):
        CASES.append("auto-route-target: %s %s" % (direction, value))
    for other in ("the other direction never", "the other direction if-no-manual"):
        CASES.append("auto-route-target: %s unset, %s" % (direction, other))
    CASES.append("auto-route-target: %s unset, both unset" % direction)
CASES += [
    "duplicate-address-detection: unset, detect with 5 moves in 180 s, no freeze",
    "duplicate-address-detection: detect disable",
    "duplicate-address-detection: detect enable",
    "duplicate-address-detection: max-moves 10, the rest unset",
    "duplicate-address-detection: detection-time 60, the rest unset",
    "duplicate-address-detection: freeze 300",
    "duplicate-address-detection: freeze permanent",
    "multihoming: unset, limit 128, everything enabled",
    "multihoming: ead-es-route-evi-limit 16",
    "multihoming: es-host-routes-use-nexthop-group disable",
    "multihoming: es-host-routes-use-nexthop-group enable",
    "multihoming: ead-evi-receive disable",
    "multihoming: ead-evi-receive enable",
    "multihoming: ead-evi-send disable",
    "multihoming: ead-evi-send enable",
    "resolve-gateway-ip: unset, disable",
    "resolve-gateway-ip: enable",
    "resolve-gateway-ip: disable",
    "mac-vrf-site-of-origin: unset, none",
    "mac-vrf-site-of-origin: written",
    "advertise-subnet-prefix-route: unset, disable",
    "advertise-subnet-prefix-route: enable",
    "advertise-subnet-prefix-route: disable",
]

for case in CASES:
    TestZebraServicesResolve.okfail(case)
