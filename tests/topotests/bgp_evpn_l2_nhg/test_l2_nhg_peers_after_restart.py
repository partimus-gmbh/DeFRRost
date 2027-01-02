#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The peers of a segment after a restart of leaf's zebra or bgpd, by what the
kernel's group has and where frames go. See l2_nhg_common.py for the topology.

- zebra was killed and starts again. bgpd is its client before zebra has its
  configuration, so what bgpd tells at the connect finds EVPN off. The peers of
  leaf's segments are known all the same.
- bgpd was killed and starts again as a graceful restarter. pe2 has left es1
  meanwhile and stays in es2. Once bgpd has told all it has, es1's group is without
  pe2. If nobody has left, the groups stay as they are.
"""

import os
import signal
import sys

import pytest
from lib import topotest
from lib.common_config import start_router_daemons
from lib.mgmt_edit import config_loads_ok, edit_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from l2_nhg_common import (  # noqa: E402
    H1,
    H2,
    LO,
    ROUTERS,
    carrier,
    expect,
    expect_reached,
    kernel_peers,
    kill,
    load_classic,
    rest,
    segment_is,
    start,
    start_daemon,
    stays,
    zebra_peers,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# zebra was told that the EVPN routes are complete and removes the others
SWEEP = "EVPN-GR: Cleaning up stale entries in  default(0)"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(request.module, "own")
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def leaf(tgen):
    "leaf, at rest."
    rest(tgen)
    return tgen.gears["leaf"]


def test_the_configuration_loads(tgen):
    "Every router takes its configuration."
    for name in ROUTERS:
        config_loads_ok(tgen.gears[name])


def start_zebra_before_its_configuration(leaf):
    "bgpd is zebra's client for a while before mgmtd gives zebra its configuration."
    mgmtd = leaf.claim_locked_pidfile("/var/run/frr/mgmtd.pid")
    assert mgmtd is not None, "mgmtd does not run"
    assert mgmtd.signal(signal.SIGSTOP), "mgmtd has exited"
    try:
        start_daemon(leaf, "zebra")

        def connected():
            out = leaf.cmd("vtysh -d zebra -c 'show zebra client summary'")
            return None if "bgp" in out else "bgpd is no client of zebra: %s" % out

        expect(connected, "bgpd connects", 60)
        stays(connected, "bgpd's session")
    finally:
        continued = mgmtd.signal(signal.SIGCONT)
        mgmtd.close()
    assert continued, "mgmtd exited while it was stopped"
    load_classic(leaf)


@pytest.mark.parametrize("configured", ["at-once", "late"])
def test_zebra_starts_again(leaf, configured):
    "The new zebra has the peers of both segments, the groups and the rows."
    kill(leaf, "zebra")
    if configured == "late":
        start_zebra_before_its_configuration(leaf)
    else:
        start_daemon(leaf, "zebra")
        load_classic(leaf)

    def known():
        got = {s: zebra_peers(leaf, s) for s in ("es1", "es2")}
        both = [LO["pe1"], LO["pe2"]]
        return None if list(got.values()) == [both, both] else "zebra has %s" % got

    what = "the segments' peers at zebra"
    expect_reached(known, what, leaf, H1, "pe1", "pe2", count=60)
    for segment, mac in (("es1", H1), ("es2", H2)):
        whole = segment_is(leaf, segment, "pe1", "pe2")
        expect_reached(whole, segment, leaf, mac, "pe1", "pe2")


@pytest.fixture
def restarter(tgen):
    "leaf as a graceful restarter, at rest."
    leaf = tgen.gears["leaf"]
    mode = {"all-instances": {"graceful-restart": {"mode": "restarter"}}}
    edit_ok(leaf, "merge", "/frr-bgp:bgp", {"frr-bgp:bgp": mode})
    # the change starts the sessions anew
    for name in ("pe1", "pe2", "pe3"):

        def ready():
            address = "192.168.1.%s" % LO[name].rsplit(".", 1)[1]
            shown = leaf.vtysh_cmd("show bgp neighbors %s json" % address, isjson=True)
            peer = shown.get(address, {})
            able = peer.get("neighborCapabilities", {}).get("gracefulRestart")
            got = (peer.get("bgpState"), able)
            return None if got == ("Established", "advertisedAndReceived") else got

        expect(ready, "the session to %s" % name, 90)
    rest(tgen)
    yield leaf
    edit_ok(leaf, "remove", "/frr-bgp:bgp/all-instances/graceful-restart/mode")


@pytest.mark.parametrize("left", [False, True], ids=["all-stay", "one-leaves"])
def test_bgpd_starts_again(tgen, restarter, left):
    "bgpd's word after its restart is what zebra has of es1's peers."
    leaf = restarter
    path = os.path.join(leaf.gearlogdir, "zebra.log")

    def log():
        with open(path, encoding="utf-8", errors="replace") as text:
            return text.read()

    before = len(log())
    kill(leaf, "bgpd")
    assert kernel_peers(leaf, "es1") == [LO["pe1"], LO["pe2"]]
    if left:
        carrier(tgen.gears["pe2"], "es1", False)
    start_router_daemons(tgen, "leaf", ["bgpd"])
    expect(
        lambda: None if SWEEP in log()[before:] else "no message of it",
        "zebra removes what bgpd did not say again",
        180,
    )
    peers = ["pe1"] if left else ["pe1", "pe2"]
    es1 = segment_is(leaf, "es1", *peers)
    expect_reached(es1, "es1 after the restart", leaf, H1, *peers, count=20)
    es2 = segment_is(leaf, "es2", "pe1", "pe2")
    expect_reached(es2, "es2 after the restart", leaf, H2, "pe1", "pe2")
