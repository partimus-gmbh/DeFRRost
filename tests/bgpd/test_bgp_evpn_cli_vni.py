# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnCliVni(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_cli_vni"


# The cases, in the order the program prints them.
for case in [
    "flooding, disable",
    "flooding disable, disable, given again",
    "no flooding head-end-replication, no head-end-replication while disable is set",
    "flooding, no head-end-replication, the mode kept",
    "flooding, no disable while disable is set",
    "no flooding disable, no disable, not set",
    "flooding, head-end-replication",
    "vni, a new one, then a line in its node",
    "vni, configured already",
    "vni, learnt",
    "vni, the L3VNI of RED",
    "no vni, a VNI that does not exist",
    "no vni, learnt",
    "no vni, configured, not live",
    "no vni, configured with every setting, live",
    "rd, not live",
    "rd, another one, live",
    "rd 65001:6, the same, live",
    "rd foo, malformed",
    "rd 65001:7, EVPN off in RED",
    "rd foo, EVPN off in RED, malformed",
    "no rd 65001:9, another one",
    "no rd foo, malformed",
    "no rd, the configured one, live",
    "no rd 65001:6, not configured",
    "no rd, without a value, not configured",
    "no rd, without a value, live",
    "no rd, without a value, EVPN off in RED",
    "no rd 65001:1, EVPN off in RED",
    "route-target import 65001:1, import, live",
    "route-target export 65001:2, export, live",
    "route-target both 65001:1, both, import has it, live",
    "route-target both 65001:1, both, both have it",
    "route-target import 65001:8 65001:8 65001:9, a list with one twice, live",
    "route-target both 65001:10, both, neither has it, live",
    "route-target export *:5, export, a wildcard",
    "route-target import foo, import, malformed",
    "route-target import 65001:1, import, EVPN off in RED",
    "route-target import 65001:11, import, not live",
    "no route-target import 65001:99, import, not configured",
    "no route-target both 65001:1, no both, both have it, live",
    "no route-target import 65001:8 65001:99 65001:9, no import, a list with one not configured, live",
    "no route-target export *:2, no export, a wildcard",
    "no route-target import 65001:1, no import, EVPN off in RED",
    "no route-target, import, live",
    "no route-target import, import, none",
    "no route-target, export, live",
    "no route-target export, export, none",
    "no route-target import, import, EVPN off in RED",
    "auto-route-target both add-never, both, live",
    "auto-route-target both add-never, both, given again",
    "auto-route-target export add-always, export, another mode, live",
    "auto-route-target both add-never, EVPN off in RED",
    "no auto-route-target import add-always, import, another mode",
    "no auto-route-target both add-never, both, the mode of import, live",
    "no auto-route-target, without a direction, export set, live",
    "no auto-route-target, none set",
    "no auto-route-target, no, EVPN off in RED",
    "advertise-subnet, the tenant VRF is the default one",
    "advertise-subnet, given again",
    "no advertise-subnet, set",
    "no advertise-subnet, not set",
    "advertise-subnet, the tenant VRF has no instance",
]:
    TestBgpEvpnCliVni.okfail(case)
