# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnPolicy(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_policy"


# The cases, in the order the program prints them.
for case in [
    "rd 65001:5, another value, live",
    "rd 65001:5, the same, live",
    "no rd, back to the auto RD, live",
    "rd <the auto RD>, the value of the auto RD, live",
    "rd <the auto RD>, stored as configured",
    "no rd, configured with the auto value, live",
    "route-target import 65001:1, import only, live",
    "route-target export 65001:3 65001:4, a list of two, live",
    "route-target both 65001:5 65001:5, both, a list with one twice, live",
    "no route-target export 65001:3 65001:4, no export, a list of two, live",
    "flooding disable, inherited",
    "flooding disable, the same",
    "no flooding head-end-replication, disable set",
    "no flooding head-end-replication, the mode kept",
    "no flooding disable, disable set",
    "no vni 100, configured with every setting, live",
    "no vni 100, the learnt VNI kept",
    "the export format of VNI 100 alone, the primitive, live",
    "autort rfc8365-compatible of the instance, copied to the VNI",
    "flooding disable, head-end-replication set",
    "no flooding head-end-replication, disable set in the instance",
    "no flooding head-end-replication, the instance's mode kept",
    "no flooding disable, disable set in the instance",
    "dup-addr-detection max-moves 7 time 70, the defaults",
    "no dup-addr-detection max-moves 7 time 71, the time differs",
    "no dup-addr-detection max-moves 7 time 71, nothing reset",
    "no dup-addr-detection max-moves 7 time 70, both match",
    "dup-addr-detection, on with the defaults",
    "no use-es-l3nhg, on",
    "no use-es-l3nhg, off",
    "use-es-l3nhg, off",
    "disable-ead-evi-rx, enabled",
    "disable-ead-evi-rx, disabled",
    "no disable-ead-evi-rx, disabled",
    "ead-es-frag evi-limit 10, the default",
    "no ead-es-frag evi-limit 20, 10 set",
    "no ead-es-frag evi-limit 20, the limit kept",
    "no ead-es-frag evi-limit 10, 10 set",
    "no mac-vrf soo, in RED",
    "no mac-vrf soo 65001:8, 65001:9 set",
    "no mac-vrf soo 65001:9, 65001:9 set",
    "advertise-all-vni, on",
    "no advertise-all-vni, off in RED, on in the default",
    "no advertise-all-vni, the EVPN instance kept",
    "rd 65001:77, auto",
    "no rd 65001:77, 65001:77",
    "rd <the auto RD>, the value of the auto RD",
    "rd <the auto RD>, stored as configured in RED",
    "no rd <the auto RD>, configured with the auto value",
    "advertise-pip ip 10.1.1.1 mac 00:00:00:00:00:01, off",
    "advertise-pip ip 10.1.1.1 mac 00:00:00:00:00:02, the same IP, another MAC",
    "advertise-pip ip 10.1.1.1 mac 00:00:00:00:00:02, the MAC advertised",
    "advertise-pip ip 10.1.1.1 mac 00:00:00:00:00:02, the same",
    "advertise-pip ip 10.1.1.2 mac 00:00:00:00:00:02, another IP, the same MAC",
    "no advertise-pip, on",
    "an L3VNI delete of 4002, 4001 bound",
]:
    TestBgpEvpnPolicy.okfail(case)
