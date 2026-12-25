# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cfg_rules_identity.c adds to the program.
class TestBgpInstanceCfgRulesIdentity(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cfg_rules"


for kind in ["rule", "check"]:
    for case in [
        "no address, a router-id is configured",
        "no address, none is configured",
        "the configured address",
        "another address",
        "an address, none is configured",
        "0.0.0.0, none is configured",
        "0.0.0.0, a router-id is configured",
    ]:
        TestBgpInstanceCfgRulesIdentity.okfail(
            "router-id removal %s: %s" % (kind, case)
        )
