# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Few events on one EVPN leaf, on the fabric of the random ones: what they leave
is what a clean start makes of the same devices and configuration, for the part
of the state the case is about.
"""

import re

import pytest

from .test_bgp_evpn_random_events import fabric, run  # noqa

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

# name -> (seed that chooses the leaf, events, the lines that must not differ)
CASES = {
    # zebra starts, and the L3VNIs end before a route asks for a next hop
    "next_hops_of_an_earlier_zebra": (
        16,
        [
            ("restart", "zebra", 0.2, 0),
            ("vxlan", "green", None, 0),
            ("session", "own", "down", 2),
            ("vxlan", 3, "up", 1),
            ("vxlan", 3, "down", 1),
        ],
        r"kernel next hop .*installed by zebra: zebra has none",
    ),
    "networks_of_a_tenant_without_its_device": (
        16,
        [("vrf", "blue", False, 1)],
        r"show bgp vrf blue ipv4 unicast json \| routes \| 10\.21\.",
    ),
}


@pytest.mark.parametrize("case", CASES)
def test_few_events_leave_what_a_start_makes(fabric, case):  # noqa
    seed, drawn, about = CASES[case]
    problems = run(fabric, seed, drawn, list(range(len(drawn))))
    wrong = [line[:300] for line in problems if re.search(about, line)]
    assert not wrong, "\n".join(wrong)
