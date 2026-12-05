# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnCfgRulesInstance(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_cfg_rules_instance"


# The cases, in the order the program prints them.
for case in [
    "dad: evpn off",
    "dad: accepted",
    "instance: not the evpn instance",
    "instance: accepted",
    "soo set: no evpn instance",
    "soo set: another instance",
    "soo set: accepted",
    "soo unset: no evpn instance",
    "soo unset: accepted",
    "type5 set: afi before safi",
    "type5 set: safi",
    "type5 set: gateway-ip before skip-evpn-imported with vpn",
    "type5 set: skip-evpn-imported with vpn",
    "type5 set: vpn accepted",
    "type5 set: unicast with both accepted",
    "type5 unset: afi before safi",
    "type5 unset: safi",
    "type5 unset: skip-evpn-imported before gateway-ip with vpn",
    "type5 unset: gateway-ip with vpn",
    "type5 unset: unicast with both accepted",
    "pip: not an l3vni vrf",
    "pip: accepted",
    "pip unset: ip before mac",
    "pip unset: mac",
    "pip unset: accepted",
]:
    TestBgpEvpnCfgRulesInstance.okfail(case)
