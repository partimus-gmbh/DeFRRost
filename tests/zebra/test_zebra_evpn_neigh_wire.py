# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestZebraEvpnNeighWire(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_neigh_wire"


for family in ("IPv4", "IPv6"):
    for case in [
        "a host of the segment",
        "its row is told as zebra wrote it",
        "the host answers here too",
        "and has not for a while",
    ]:
        TestZebraEvpnNeighWire.okfail("%s, %s" % (family, case))
    for state in ("stale", "before its probe", "in its probe"):
        for case in [
            "the address is a remote host's, the old row is told",
            "the host is remote now, its old row is told",
            "another host of the segment has it, the old row is told",
        ]:
            TestZebraEvpnNeighWire.okfail("%s, %s %s" % (family, case, state))
    TestZebraEvpnNeighWire.okfail(
        "%s, the address is a remote host's, a host here answers for it" % family
    )
