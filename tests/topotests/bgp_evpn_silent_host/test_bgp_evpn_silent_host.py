#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Traffic to a host at an ordinary port of a leaf with an Ethernet segment, see
silent_host.py: a host that is silent, and one that answers all the time.
"""

import os
import sys

import pytest


CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413,W0401,W0614
from silent_host import *

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = start(request.module.__name__)
    yield tgen
    tgen.stop_topology()


def test_convergence(tgen):
    "leaf1 has the routes of both hosts, and both answer while they are fresh"
    leaf1 = tgen.gears["leaf1"]

    def there():
        speak(tgen.gears["hs"], ["10.100.0.2", "fd00:100::2"])
        wo.speak(tgen)
        return [host_routes(leaf1, HS), host_routes(leaf1, HM)]

    want = [{4: True, 6: True}] * 2
    _, got = topotest.run_and_expect(there, want, count=90, wait=1)
    assert got == want, got
    fresh = {ip: lost(leaf1, ip, "red") for ip in list(HS.values()) + list(HM.values())}
    logger.info("RESULT fresh: %s", fresh)
    assert not any(fresh.values()), fresh


def test_bridged(tgen):
    "hb of leaf1 sends to hs. How many ARP requests of its own reach hs is counted"
    hb, hs = tgen.gears["hb"], tgen.gears["hs"]
    silent(tgen, "hs", HS, ["leaf2"])
    hb.run("ip neigh flush dev hb-eth0")
    count = hs.popen([sys.executable, "-c", ARP_COUNT, "hs-eth0", "4"])
    topotest.sleep(1, "hs listens")
    hb.run("ping -c 1 -W 1 %s" % HS[4])
    asked = count.communicate()[0]
    result = {v: lost(hb, ip) for v, ip in HS.items()}
    logger.info("RESULT bridged: ARP requests at hs %s, lost of 100: %s", asked, result)
    assert not any(result.values()), result


def test_asymmetric(tgen):
    result = measure(tgen, "asymmetric", "hs", HS, ["leaf2"])
    assert not any(result.values()), result


def test_symmetric_with_the_prefix(tgen):
    no_domain(tgen)
    subnet(tgen, ["leaf2", "leaf3"])
    result = measure(tgen, "symmetric, prefix", "hs", HS, ["leaf2"])
    assert not any(result.values()), result


def test_symmetric_without_the_prefix(tgen):
    no_domain(tgen)
    subnet(tgen, [])
    result = measure(tgen, "symmetric, no prefix", "hs", HS, ["leaf2"])
    assert not any(result.values()), result


def test_symmetric_without_the_prefix_on_the_segment(tgen):
    no_domain(tgen)
    subnet(tgen, [])
    result = measure(
        tgen, "symmetric, no prefix, segment", "hm", HM, ["leaf2", "leaf3"]
    )
    assert not any(result.values()), result


@pytest.mark.parametrize("version", [4, 6])
@pytest.mark.parametrize("senders", ["none", "leaf3", "leaf2 leaf3"])
def test_steady_traffic(tgen, senders, version):
    "leaf1 only routes, and these leaves send the prefix route of the subnet"
    no_domain(tgen)
    subnet(tgen, senders.split() if senders != "none" else [])
    what = "a segment, prefix from %s" % senders
    gaps = steady(tgen, what, version)
    assert not gaps, "no answer from, to, how many: %s" % gaps
