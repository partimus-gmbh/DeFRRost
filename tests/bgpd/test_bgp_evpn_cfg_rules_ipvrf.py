# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnCfgRulesIpvrf(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_cfg_rules_ipvrf"


# The cases, in the order the program prints them.
for case in [
    "advertise-all-vni: another instance has EVPN on",
    "advertise-all-vni: accepted",
    "vrf rd unset: none configured, none named",
    "vrf rd unset: none configured, another named",
    "vrf rd unset: none configured, the held one named",
    "vrf rd unset: another named",
    "vrf rd unset: the configured one named",
    "vrf rd unset: none named",
    "vrf rfc8365 unset: none set",
    "vrf rfc8365 unset: import set, export named",
    "vrf rfc8365 unset: export set, import named",
    "vrf rfc8365 unset: import set, both named",
    "vrf rfc8365 unset: export set, export named",
    "vrf auto-rt unset: none configured",
    "vrf auto-rt unset: another mode",
    "vrf auto-rt unset: the mode in the other direction",
    "vrf auto-rt unset: the deprecated form, no mode in the text",
    "vrf auto-rt unset: add-always named, the text",
    "vrf auto-rt unset: import has the mode",
    "vrf auto-rt unset: export has the mode",
    "vrf auto-rt unset all: nothing configured",
    "vrf auto-rt unset all: only the other direction",
    "vrf auto-rt unset all: an add-mode",
    "vrf auto-rt unset all: the rfc8365 encoding",
]:
    TestBgpEvpnCfgRulesIpvrf.okfail(case)
