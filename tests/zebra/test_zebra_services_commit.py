# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraServicesCommit(frrtest.TestMultiOut):
    program = "./test_zebra_services_commit"


for case in [
    "one bridge domain",
    "many bridge domains: one look, behind the declaration, at all of them",
    "many changed: one look at all of them",
    "each VNI in another bridge domain: no look without its setting",
    "one more",
    "the settings go: one look",
    "all go, the domain too: one look",
    "the domain's setting: one look",
    "the domain's setting goes with a bridge domain: one look",
    "no service in the commit: no look",
]:
    TestZebraServicesCommit.okfail(case)

TestZebraServicesCommit.onesimple("end.")
