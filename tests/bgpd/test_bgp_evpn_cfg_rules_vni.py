# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnCfgRulesVni(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_cfg_rules_vni"


for case in [
    "enabled: EVPN off",
    "enabled: accepted",
    "vni unset: does not exist",
    "vni unset: not configured",
    "vni unset: accepted",
    "rd unset: not configured, another named",
    "rd unset: another named",
    "rd unset: accepted",
    "rt set: import has it",
    "rt set: import, export has it",
    "rt set: export has it",
    "rt set: export, import has it",
    "rt set: both have it",
    "rt set: both, import has it",
    "rt set: both, export has it",
    "rt set: both, neither has it",
    "rt unset: import does not have it",
    "rt unset: import has it",
    "rt unset: export does not have it",
    "rt unset: export has it",
    "rt unset: both, neither has it",
    "rt unset: both, import has it",
    "rt unset: both, export has it",
    "rt all unset: no import",
    "rt all unset: no export",
    "rt all unset: import accepted",
    "rt all unset: export accepted",
    "autort unset: nothing to clear, a mode named",
    "autort unset: nothing to clear, no mode named",
    "autort unset: import accepted",
    "autort unset: export accepted",
    "advertise subnet: no tenant instance",
    "advertise subnet: accepted",
]:
    TestBgpEvpnCfgRulesVni.okfail(case)
