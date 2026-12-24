# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnImportWalk(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_import_walk"


# with the queues run after the last event alone too
QUEUED = ("remote-segment", "local-segment", "one-route-two-paths")

for start in (
    "remote-segment",
    "one-vtep-one-tenant",
    "local-segment",
    "bypass",
    "one-route-two-paths",
    "no-routes",
):
    if start not in ("local-segment", "no-routes"):
        TestBgpEvpnImportWalk.okfail("%s, the tenant has groups with members:" % start)
    for length, mode in (
        ("one event", "the queues run after each"),
        ("two events", "the queues run after each"),
        ("two events", "the queues run after the last"),
        ("two events", "two settings in one hold"),
    ):
        if mode == "the queues run after the last" and start not in QUEUED:
            continue
        TestBgpEvpnImportWalk.okfail("%s, %s, %s:" % (start, length, mode))
TestBgpEvpnImportWalk.onesimple("end.")
