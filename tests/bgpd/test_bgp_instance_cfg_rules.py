# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpInstanceCfgRules(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cfg_rules"


for kind in ["rule", "check"]:
    for case in [
        "not set, no peer needs it",
        "not set, a peer needs it",
        "set, no peer needs it",
        "set, a peer needs it",
    ]:
        TestBgpInstanceCfgRules.okfail("deterministic-med %s: %s" % (kind, case))
