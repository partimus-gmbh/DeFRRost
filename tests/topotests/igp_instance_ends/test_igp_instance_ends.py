#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What ospfd, ospf6d and isisd hold for an interface ends with the interface.

r1 has an instance of each in the default VRF and in blue. The one of blue is
taken away, a configured interface goes, and an interface that never was there
loses its configuration. The daemons run on without an error, and at their own
end none has something left.
"""

import pytest
from lib import topotest
from lib.mgmt_edit import config
from lib.topogen import Topogen
from lib.topotest import expect_within

pytestmark = [
    pytest.mark.ospfd,
    pytest.mark.ospf6d,
    pytest.mark.isisd,
    pytest.mark.mgmtd,
]

LIMIT = 30
IGPS = ("ospfd", "ospf6d", "isisd")
BLUE_TABLE = 1001


@pytest.fixture(scope="module")
def r1(request):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen(
        {"s0": ("r1",), "s1": ("r1",), "s2": ("r1",)}, request.module.__name__
    )
    tgen.start_topology()
    router = tgen.gears["r1"]
    router.cmd_raises("ip link add blue type vrf table %d" % BLUE_TABLE)
    router.cmd_raises("ip link set blue up")
    router.cmd_raises("ip link set r1-eth1 master blue")
    router.load_frr_config()
    tgen.start_router()
    yield router
    tgen.stop_topology()


def interfaces(router, vrf):
    "The interfaces that OSPFv3 runs on in the VRF."
    show = "show ipv6 ospf6 vrf %s interface json" % vrf
    return sorted(
        name
        for name, state in router.vtysh_cmd(show, isjson=True).items()
        if isinstance(state, dict) and state.get("attachedToArea")
    )


def test_instance_ends(r1):
    "An instance of blue goes, the interface of blue stays."
    expect_within(lambda: interfaces(r1, "blue"), ["r1-eth1"], LIMIT)
    config(
        r1,
        """
        configure terminal
        no router ospf vrf blue
        no router ospf6 vrf blue
        no router isis 1 vrf blue
        """,
    )
    assert interfaces(r1, "default") == ["r1-eth0", "r1-eth2"]


def test_interface_ends(r1):
    "An interface goes from the kernel, and then from the configuration."
    r1.cmd_raises("ip link del r1-eth2")
    expect_within(lambda: interfaces(r1, "default"), ["r1-eth0"], LIMIT)
    config(r1, "configure terminal\nno interface r1-eth2")
    assert interfaces(r1, "default") == ["r1-eth0"]


def test_interface_that_never_came(r1):
    config(
        r1,
        """
        configure terminal
        interface never
         ip ospf area 0
         ipv6 ospf6 area 0
         ip router isis 1
        """,
    )
    config(r1, "configure terminal\nno interface never")
    # the area is asked for each of its interfaces
    assert interfaces(r1, "default") == ["r1-eth0"]


def test_nothing_is_left(r1):
    "Each daemon ends, and says that it gave back all that it took."
    r1.vtysh_cmd("debug memstats-at-exit")
    errors = r1.stop() or ""
    assert "AddressSanitizer" not in errors and "CORE FOUND" not in errors, errors
    left = {
        name: [
            line for line in r1.net.getStdErr(name).splitlines() if "memstats:" in line
        ]
        for name in IGPS
    }
    assert left == {name: [] for name in IGPS}
