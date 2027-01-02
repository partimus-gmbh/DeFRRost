# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnNhg(frrtest.TestMultiOut):
    program = "./test_evpn_nhg"


for case in [
    "an operation, each answer and each other writer",
    "the same with next hops of two families",
    "each event of an object behind every four others",
    "each event behind the operation that may delete, and three others",
    "a first peer",
    "one more peer",
    "a peer goes, another one stays",
    "the last peer goes",
    "a peer comes",
    "the only peer goes and comes back at once",
    "the MAC moves to a segment that is new",
    "its old segment ends",
    "another program deletes the group",
    "another program deletes the next hop",
    "one more peer, and a refusal",
    "the bridge begins to filter",
    "zebra stops",
    "zebra stops, and nothing was due",
]:
    TestEvpnNhg.okfail(case)

for form in [
    "two segments",
    "a segment and one way",
    "two families",
    "a next hop that the kernel never takes",
]:
    for case in [
        "all that can happen",
        "with refusals and lost answers",
        "with another writer",
    ]:
        TestEvpnNhg.okfail("%s: %s" % (form, case))
    if form in ("two families", "a next hop that the kernel never takes"):
        continue
    for case in [
        "peers, the MAC and the bridge's filtering",
        "with skipped operations",
        "with a restart and the stop",
    ]:
        TestEvpnNhg.okfail("%s: %s" % (form, case))
