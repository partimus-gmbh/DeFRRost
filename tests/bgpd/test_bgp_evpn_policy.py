# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnPolicy(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_policy"


# The cases, in the order the program prints them.
for case in [
    "flooding disable, head-end-replication set",
    "no flooding disable, disable set in the instance",
    "no vni 100, configured with every setting, live",
    "no vni 100, the learnt VNI kept",
    "no vni 100, configured with an RD and an export route target, live",
    "advertise-all-vni, on",
    "no advertise-all-vni, off in RED, on in the default",
    "no advertise-all-vni, the EVPN instance kept",
    "rd 65001:5, another value, live",
    "rd 65001:5, the same, live",
    "rd removed, back to the auto RD, live",
    "rd <the auto RD>, the value of the auto RD, live",
    "rd <the auto RD>, stored as configured",
    "rd removed, configured with the auto value, live",
    "route-target import 65001:1, import only, live",
    "route-target export 65001:3 65001:4, a list of two, live",
    "route-target export 65001:3 65001:4 removed, a list of two, live",
    "flooding disable, inherited",
    "flooding disable, the same",
    "flooding disable removed, disable set",
    "the export format of VNI 100 alone, the primitive, live",
    "the formats of VNI 100 under manual route targets, no auto route target in effect, live",
    "autort rfc8365-compatible of the instance, copied to the VNI",
    "duplicate-address-detection max-moves 7 detection-time 70, the defaults",
    "duplicate-address-detection removed, max-moves 7 detection-time 70",
    "duplicate-address-detection detect enable, on with the defaults",
    "es-host-routes-use-nexthop-group disable, on",
    "es-host-routes-use-nexthop-group disable, off",
    "es-host-routes-use-nexthop-group removed, off",
    "ead-evi-receive disable, enabled",
    "ead-evi-receive disable, disabled",
    "ead-evi-receive removed, disabled",
    "ead-es-route-evi-limit 10, the default",
    "ead-es-route-evi-limit removed, 10 set",
    "mac-vrf-site-of-origin removed, 65001:9 set",
    "rd 65001:77, auto",
    "rd removed, 65001:77",
    "rd <the auto RD>, the value of the auto RD",
    "rd <the auto RD>, stored as configured in RED",
    "rd removed, configured with the auto value",
    "advertise-primary-ip 10.1.1.1 00:00:00:00:00:01, derived",
    "advertise-primary-ip 10.1.1.1 00:00:00:00:00:02, the same IP, another MAC",
    "advertise-primary-ip 10.1.1.1 00:00:00:00:00:02, the MAC advertised",
    "advertise-primary-ip 10.1.1.1 00:00:00:00:00:02, the same",
    "advertise-primary-ip 10.1.1.2 00:00:00:00:00:02, another IP, the same MAC",
    "advertise-primary-ip removed, set",
    "an L3VNI delete of 4002, 4001 bound",
    "route-target 65001:20 *:5, export, VNI 100, the setter",
    "route-target 65001:20 *:5, both, VNI 100, the setter",
    "no route-target 65001:20 *:5, no, both, VNI 100, the setter",
    "route-target 65001:20 *:5, export, RED, the setter",
    "route-target 65001:20 *:5, both, RED, the setter",
    "no route-target 65001:20 *:5, no, export, RED, the setter",
    "the RD and the export route target of VNI 100 in one change, the primitive, live",
]:
    TestBgpEvpnPolicy.okfail(case)
