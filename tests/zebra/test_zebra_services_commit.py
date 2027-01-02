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
    "many tenants: one look at the settings of the VRFs",
    "many changed: one look at all of them",
    "each VNI in another bridge domain: no look without its setting",
    "one more",
    "the settings go: one look",
    "all go, the domain too: one look",
    "the domain's setting: one look",
    "the domain's setting goes with a bridge domain: one look",
    "a domain for another in one commit: its setting, not the other's",
    "and back: one look",
    "the domain goes and comes without the setting: one look",
    "no service in the commit: no look",
    "half the tenants go with their bridge domains: the others are read for the commit",
    "three tenants go, their bridge domains stay: each is told",
    "one more goes: the others were told when theirs went",
    "vrf entries without a router: one look",
    "the routers of all entries: one look",
    "two of three change: one look",
    "one goes, one takes its VRF, one changes, two come: one look",
    "two exchange their VRFs, a router goes: one look",
    "a commit that is given up: no look, nothing changes",
    "the next commit leaves the vrf entries alone: no look",
    "two of three routers go with their entries: one look",
    "the last entry goes: one look",
    "every setting of a router, on its entry's Linux VRF",
    "hold: neither the node nor the segment sets it",
    "hold: the node alone",
    "hold: no other setting is looked at",
    "hold: the node's is another one",
    "hold: a segment has its own",
    "hold: the node's goes, the segment's stays",
    "hold: the segment alone",
    "hold: the node takes what the segment gives up",
    "hold: both go",
    "unanswered-hold: not set",
    "unanswered-hold: set",
    "unanswered-hold: another value",
    "unanswered-hold: only its neighbor is set",
]:
    TestZebraServicesCommit.okfail(case)

TestZebraServicesCommit.onesimple("end.")
