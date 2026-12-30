# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpVpnPolicy(frrtest.TestMultiOut):
    program = "./test_bgp_vpn_policy"


# The cases, in the order the program prints them.
for case in [
    "the same value again, the import route-targets, while RED imports",
    "the same value again, the RD, while RED imports",
    "the same value again, the export route-targets and the label, while RED leaks",
    "the same value again, the next hop, while RED leaks",
    "the same value again, the policy, while RED leaks",
    "the manual label, set, the label manager refusing",
    "the manual label, the predicate asks zebra nothing",
    "the SNMP statistics, export switched on",
    "the SNMP statistics, the same policy again",
    "the SNMP statistics, import switched on as well",
    "the SNMP statistics, the label mode changed",
    "the SNMP statistics, import and export switched off",
    "the SNMP statistics, the import moved to IPv6 in one hold",
    "the SNMP statistics, a commit of import-from-vpn",
    "import from instances, two sources sharing a route-target",
    "import from instances, RED gone, GREEN stays",
    "import from instances, GREEN gone, the last source",
    "the leak hold, an importer and an exporter, one release",
    "accept-own, RED's export route-targets set",
    "accept-own, the same again",
    "the prune, import route-targets changed, the VPN table not retaining",
    "the import walk, every history and start, then no import",
    "the import walk, every history and start, then the import from BLUE",
    "the import walk, every history and start, then the import from BLUE with a policy",
    "the import walk, every history and start, then the import from the VPN",
    "the import walk, every history and start, then the import from the VPN with a policy",
    "the import walk, every history and start, then an import policy alone",
    "the import walk, every history and start, then a refused commit",
    "the import walk, every history and start, then the end of the default instance",
    "the inputs of a VPN policy, each action and condition that reads one",
    "the route target of an export, given by its policy alone",
    "the leak hold, an instance made at the address of one that ended",
]:
    TestBgpVpnPolicy.okfail(case)
