# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The table manager's chunk is the process's: bgpd keeps no instance for it.

r1 starts without zebra, so the timer of the table manager that the first
activation of flowspec starts finds no table manager. Each case activates
a neighbor in IPv6 flowspec only, deletes the instance and then starts
zebra: bgpd gets its chunk and gives the flowspec tables of every instance
that is not hidden to zebra again. bgpd keeps running (with ASAN: no use of
freed memory).

- The default instance is freed before the chunk comes.
- The default instance holds a vpn route, so its deletion hides it; it is
  made again after the chunk.

Not here: flowspec rules installed in zebra after the chunk (it needs a
flowspec peer while zebra and its table manager are away).
"""

import os
import sys

import pytest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_settings_lib import config_block, wait_for

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="not converted to the model yet: classic BGP files and run-time text; most checks pin running-config blocks"
    ),
]

CHUNK = "Table Manager returns range from chunk"
FLOWSPEC = (
    "configure terminal\nrouter bgp 65001\nbgp router-id 10.0.7.1\n"
    "neighbor 10.0.7.2 remote-as 65002\n"
    "address-family ipv6 flowspec\nneighbor 10.0.7.2 activate\n"
)


@pytest.fixture(scope="module")
def tgen(request):
    "r1 alone, with bgpd and without zebra."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "flowspec", "r1", "frr.conf"))
    r1.enableDaemons(["bgpd"])
    r1.disableDaemons(["zebra"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def chunks(tgen):
    "How many chunks bgpd's log says it got."
    with open(os.path.join(tgen.logdir, "r1", "bgpd.log")) as logfile:
        return logfile.read().count(CHUNK)


def zebra_back(tgen, before):
    """Starts zebra and waits for the chunk after the before ones, then
    checks that the daemons run."""
    r1 = tgen.gears["r1"]
    r1.enableDaemons(["zebra"])
    r1.startDaemons(["zebra"])

    def chunk():
        return None if chunks(tgen) > before else "no chunk in bgpd's log"

    wait_for(chunk, "the table manager's chunk", count=90)

    # every daemon runs, bgpd too
    assert not tgen.routers_have_failure(), tgen.errors


def test_freed_instance(tgen):
    "The instance is freed before the chunk: bgpd keeps running."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before = chunks(tgen)
    r1.vtysh_cmd(FLOWSPEC, daemon="bgpd")
    r1.vtysh_cmd("configure terminal\nno router bgp 65001\n", daemon="bgpd")
    assert config_block(r1, "router bgp 65001", daemon="bgpd") is None
    zebra_back(tgen, before)


def test_hidden_instance(tgen):
    """A fresh bgpd and no zebra again; the instance holds a vpn route and
    stays hidden at its deletion. After the chunk it is made again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.killDaemons(["zebra", "bgpd"])
    r1.disableDaemons(["zebra"])
    r1.startDaemons(["bgpd"])

    before = chunks(tgen)
    r1.vtysh_cmd(FLOWSPEC, daemon="bgpd")
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\naddress-family ipv4 vpn\n"
        "network 10.80.1.0/24 rd 1:1 label 100\n",
        daemon="bgpd",
    )
    r1.vtysh_cmd("configure terminal\nno router bgp 65001\n", daemon="bgpd")
    assert config_block(r1, "router bgp 65001", daemon="bgpd") is None
    zebra_back(tgen, before)

    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nbgp router-id 10.0.7.1\n", daemon="bgpd"
    )
    assert config_block(r1, "router bgp 65001", daemon="bgpd") is not None
