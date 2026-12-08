# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cfg_rules_process.c adds to the program, in
# the order the program prints them.
class TestBgpInstanceCfgRulesProcess(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cfg_rules"


MESSAGES = [0, 1, 255, 256, 300]

for length in MESSAGES:
    TestBgpInstanceCfgRulesProcess.okfail("shutdown message rule: %d bytes" % length)
TestBgpInstanceCfgRulesProcess.okfail("shutdown message check: no message")
for length in MESSAGES:
    TestBgpInstanceCfgRulesProcess.okfail("shutdown message check: %d bytes" % length)

TestBgpInstanceCfgRulesProcess.okfail("default instance rule: one to use")
TestBgpInstanceCfgRulesProcess.okfail("default instance rule: none to use")
TestBgpInstanceCfgRulesProcess.okfail("local MAC check: a default instance")
TestBgpInstanceCfgRulesProcess.okfail("local MAC check: a hidden default instance")
TestBgpInstanceCfgRulesProcess.okfail("local MAC check: no default instance")

TestBgpInstanceCfgRulesProcess.okfail("community alias rule: a community")
TestBgpInstanceCfgRulesProcess.okfail("community alias rule: a large community")
TestBgpInstanceCfgRulesProcess.okfail("community alias rule: both")
TestBgpInstanceCfgRulesProcess.okfail("community alias rule: neither")
TestBgpInstanceCfgRulesProcess.okfail("community alias check: 65000:1")
TestBgpInstanceCfgRulesProcess.okfail("community alias check: 65000:1:1")
TestBgpInstanceCfgRulesProcess.okfail("community alias check: no-export")
TestBgpInstanceCfgRulesProcess.okfail("community alias check: foo")
TestBgpInstanceCfgRulesProcess.okfail("community alias check: 65000:1:1:1")

TestBgpInstanceCfgRulesProcess.okfail("interface BGP data rule: it has its data")
TestBgpInstanceCfgRulesProcess.okfail("interface BGP data rule: it has none")
TestBgpInstanceCfgRulesProcess.okfail(
    "interface BGP data rule: it has none, another name"
)
TestBgpInstanceCfgRulesProcess.okfail("interface BGP data check: it has its data")
TestBgpInstanceCfgRulesProcess.okfail("interface BGP data check: it has none")
