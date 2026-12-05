# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_af_cli_activation.c adds to the program, in the order the
# program prints them.
class TestBgpAfCliActivation(frrtest.TestMultiOut):
    program = "./test_bgp_af_cli"


for case in [
    "activate: a neighbor in unicast, in labeled-unicast",
    "activate: a group in unicast, in labeled-unicast",
    "activate: a group whose member is in the other family",
    "activate: link-state, the registration fails",
    "activate: link-state of a group, the registration succeeds",
    "activate: flowspec",
    "activate: a neighbor that becomes active",
    "deactivate: an idle neighbor",
    "maximum-prefix-out: an idle neighbor",
    "maximum-prefix-out: an established neighbor",
    "maximum-prefix-out: a group",
    "maximum-prefix-out: a family the neighbor is not in",
    "dampening: set, again, other values, removed",
    "dampening: suppress below reuse",
    "dampening: a group in the instance's node",
    "maximum-prefix: an established neighbor",
    "maximum-prefix: an idle neighbor over its limit",
    "maximum-prefix: a group, members over their limit",
    "addpath-tx-all-paths: an established neighbor",
    "addpath-tx-best-selected: labeled-unicast, the removal",
    "addpath-tx-bestpath-per-AS: a group, deterministic-med",
    "addpath-tx-best-selected: a group, a second number",
]:
    TestBgpAfCliActivation.okfail("activation, %s" % case)
