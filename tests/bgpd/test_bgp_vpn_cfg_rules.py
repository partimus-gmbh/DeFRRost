# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpVpnCfgRules(frrtest.TestMultiOut):
    program = "./test_bgp_vpn_cfg_rules"


TestBgpVpnCfgRules.okfail("leak: import vrf configured")
TestBgpVpnCfgRules.okfail("leak: exported to a vrf")
TestBgpVpnCfgRules.okfail("leak: accepted")
TestBgpVpnCfgRules.okfail("vrf import: export to vpn configured")
TestBgpVpnCfgRules.okfail("vrf import: import from vpn configured")
TestBgpVpnCfgRules.okfail("vrf import: accepted")
TestBgpVpnCfgRules.okfail("label mode unset: per-nexthop named, per-vrf set")
TestBgpVpnCfgRules.okfail("label mode unset: per-vrf named, per-nexthop set")
TestBgpVpnCfgRules.okfail("label mode unset: accepted")
TestBgpVpnCfgRules.okfail("label unset: auto named, label set")
TestBgpVpnCfgRules.okfail("label unset: another label named")
TestBgpVpnCfgRules.okfail("label unset: label named, auto set")
TestBgpVpnCfgRules.okfail("label unset: same label accepted")
TestBgpVpnCfgRules.okfail("label unset: label 0 accepted")
TestBgpVpnCfgRules.okfail("label unset: auto accepted")
TestBgpVpnCfgRules.okfail("sid mode: auto over index")
TestBgpVpnCfgRules.okfail("sid mode: auto over explicit")
TestBgpVpnCfgRules.okfail("sid mode: index over auto")
TestBgpVpnCfgRules.okfail("sid mode: explicit over index")
TestBgpVpnCfgRules.okfail("sid mode: accepted")
TestBgpVpnCfgRules.okfail("sid vpn: per-vrf sid set")
TestBgpVpnCfgRules.okfail("sid vpn: unicast sid set")
TestBgpVpnCfgRules.okfail("sid vpn: mode change")
TestBgpVpnCfgRules.okfail("sid vpn: other index in index mode accepted")
TestBgpVpnCfgRules.okfail("sid vpn: accepted")
TestBgpVpnCfgRules.okfail("per-vrf exclusion: per-af sid set")
TestBgpVpnCfgRules.okfail("per-vrf exclusion: unicast sid set")
TestBgpVpnCfgRules.okfail("per-vrf exclusion: accepted")
TestBgpVpnCfgRules.okfail("sid per-vrf: per-af sid set")
TestBgpVpnCfgRules.okfail("sid per-vrf: unicast sid set")
TestBgpVpnCfgRules.okfail("sid per-vrf: mode change")
TestBgpVpnCfgRules.okfail("sid per-vrf: other value in explicit mode accepted")
TestBgpVpnCfgRules.okfail("sid per-vrf: accepted")
TestBgpVpnCfgRules.okfail("unicast exclusion: not the default instance")
TestBgpVpnCfgRules.okfail("unicast exclusion: per-af sid set")
TestBgpVpnCfgRules.okfail("unicast exclusion: per-vrf sid set")
TestBgpVpnCfgRules.okfail("unicast exclusion: accepted")
TestBgpVpnCfgRules.okfail("sid unicast: exclusion first")
TestBgpVpnCfgRules.okfail("sid unicast: behavior change")
TestBgpVpnCfgRules.okfail("sid unicast: behavior dropped")
TestBgpVpnCfgRules.okfail("sid unicast: set again accepted")
TestBgpVpnCfgRules.okfail("sid unicast: mode change")
TestBgpVpnCfgRules.okfail("sid unicast: dt46 mode mismatch")
TestBgpVpnCfgRules.okfail("sid unicast: dt46 index mismatch")
TestBgpVpnCfgRules.okfail("sid unicast: dt46 value mismatch")
TestBgpVpnCfgRules.okfail("sid unicast: other family without dt46 accepted")
TestBgpVpnCfgRules.okfail("sid unicast: no dt46 beside a dt46 family accepted")
TestBgpVpnCfgRules.okfail("sid unicast: dt46 same value accepted")
