# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_neighbor_cfg_rules_af_activation.c adds to the program, in the
# order the program prints them.
class TestBgpNeighborCfgRulesAfActivation(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cfg_rules"


for case in [
    "activate rule: the other family active",
    "activate rule: active, the other family active",
    "activate rule: active",
    "activate rule: neither",
    "dampening rule: suppress below reuse",
    "dampening rule: suppress equal to reuse",
    "dampening rule: suppress above reuse",
    "activate check: labeled-unicast beside unicast",
    "activate check: IPv6 unicast beside labeled-unicast",
    "activate check: IPv6 labeled-unicast beside IPv4 unicast",
    "activate check: multicast beside both",
    "activate check: unicast active, labeled-unicast too",
    "activate check: unicast beside multicast",
    "addpath-tx-all-paths removal rule: not configured",
    "addpath-tx-all-paths removal rule: configured",
    "addpath-tx-bestpath-per-AS removal rule: not configured",
    "addpath-tx-bestpath-per-AS removal rule: configured",
    "addpath-tx-all-paths removal check: configured",
    "addpath-tx-all-paths removal check: another type",
    "addpath-tx-all-paths removal check: labeled-unicast reads unicast",
    "addpath-tx-all-paths removal check: labeled-unicast's own slot",
    "addpath-tx-all-paths removal check: another afi",
    "addpath-tx-bestpath-per-AS removal check: configured",
    "addpath-tx-bestpath-per-AS removal check: another type",
    "addpath-tx-bestpath-per-AS removal check: labeled-unicast reads unicast",
    "addpath-tx-bestpath-per-AS removal check: none",
]:
    TestBgpNeighborCfgRulesAfActivation.okfail(case)
