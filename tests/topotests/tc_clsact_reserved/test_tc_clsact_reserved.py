#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The preferences and handles of the ingress of a clsact that zebra keeps for
its own filters: 16 to 31, and 0x60000000 to 0x60ffffff at any preference. A
client's filter there would stand between zebra's, a client's delete there
would take one of zebra's out. zebra refuses both. sharpd is the client.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen

pytestmark = [pytest.mark.sharpd]

DEV = "r1-eth0"
MAC = "00:00:5e:00:01:02"
# a client's own place, for the request behind the one a test looks at
LAST = (50, 0x102)


def build_topo(tgen):
    tgen.add_switch("s1").add_link(tgen.add_router("r1"))


@pytest.fixture(scope="module", name="r1")
def fixture_r1(request):
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "sharpd"])
    tgen.start_router()
    yield r1
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def fresh(r1):
    "Each test has a clsact without a filter."
    r1.cmd("tc qdisc del dev %s clsact" % DEV)
    r1.cmd_raises("tc qdisc add dev %s clsact" % DEV)


def sharp(r1, pref, handle, what):
    out = r1.vtysh_cmd(
        "sharp tc dev %s ingress preference %d handle %d %s" % (DEV, pref, handle, what)
    )
    assert out.strip() == "", out


def filters(r1):
    raw = r1.cmd_raises("tc -j filter show dev %s ingress" % DEV).strip()
    return {
        (f["pref"], f["options"]["handle"])
        for f in json.loads(raw or "[]")
        if "handle" in f.get("options", {})
    }


def answered(r1):
    """zebra handles a client's requests in their order: once the last one is
    in the kernel, those before it are done or refused."""
    sharp(r1, *LAST, "dst-mac %s drop" % MAC)
    _, got = topotest.run_and_expect(
        lambda: LAST in filters(r1), True, count=20, wait=0.5
    )
    assert got, "the client's own filter is not in the kernel"
    return filters(r1) - {LAST}


@pytest.mark.parametrize(
    "pref,handle",
    [(16, 1), (17, 1), (22, 1), (31, 1), (40, 0x60000000), (40, 0x60FFFFFF)],
)
def test_add_refused(r1, pref, handle):
    sharp(r1, pref, handle, "dst-mac %s drop" % MAC)
    assert answered(r1) == set()


@pytest.mark.parametrize("pref,handle", [(15, 1), (32, 1), (40, 0x61000000)])
def test_add_beside(r1, pref, handle):
    sharp(r1, pref, handle, "dst-mac %s drop" % MAC)
    assert answered(r1) == {(pref, handle)}


@pytest.mark.parametrize("pref,handle", [(17, 0x60000001), (22, 0x60040001)])
def test_remove_refused(r1, pref, handle):
    "A filter with one of zebra's keys stays."
    r1.cmd_raises(
        "tc filter add dev %s ingress pref %d handle 0x%x protocol all"
        " flower action continue" % (DEV, pref, handle)
    )
    assert filters(r1) == {(pref, handle)}
    sharp(r1, pref, handle, "remove")
    assert answered(r1) == {(pref, handle)}
