#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A thousand VLANs of a single-active segment change hands at once, and the leaf that
gives them up is busy. No VLAN is open at two leaves.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from handover_events import Held, leaf1_forwards, prefer
from handover_frames import Frames
from handover_lab import VLANS, lab, within
from handover_many import all_said, grow

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


# beside those of frr.conf
MORE = tuple(range(VLANS[-1] + 1, VLANS[0] + 1000))


def test_many_vlans_on_a_loaded_peer(tgen):
    """bgpd of leaf1 stands for some seconds while it should give up 1,000 VLANs. Five of
    them are looked at closely then, and all of them on the way back."""
    leaf1_forwards(tgen)
    grow(tgen, MORE)
    within(300, all_said(tgen, MORE[-1]), "all VLANs are there", wait=2)
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    vlans = VLANS + MORE
    with Frames(tgen, vlans=vlans[::249]) as frames:
        within(60, frames.open_at("leaf1"), "leaf1 forwards")
        prefer(leaf2, 400)
        for _ in range(3):
            with Held(leaf1, "bgpd"):
                time.sleep(2)
            time.sleep(0.2)
        within(120, frames.open_at("leaf2"), "leaf2 forwards")
        time.sleep(2)
    # how long it is dark is a matter of the machine here
    frames.one_forwarder(30)
    with Frames(tgen, vlans=vlans, every=0.5) as frames:
        within(60, frames.open_at("leaf2"), "leaf2 forwards")
        prefer(leaf2, 200)
        within(120, frames.open_at("leaf1"), "leaf1 forwards again")
        time.sleep(2)
    frames.one_forwarder(30)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
