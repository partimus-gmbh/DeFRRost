# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# July 13 2023, Christian Hopps <chopps@labn.net>
#
# Copyright (c) 2023, LabN Consulting, L.L.C.
#
"""
Test mgmtd regressions

"""
import os

import pytest
from lib import topotest
from lib.mgmt_edit import config
from lib.topogen import Topogen

pytestmark = [pytest.mark.staticd, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {"s1": ("r1",)}
    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def test_regression_issue_13920(tgen):
    """Issue #13920

    ubuntu2204# conf t
    ubuntu2204(config)# ip route 3.2.4.0/24 6.5.5.11 loop3
    ubuntu2204(config)# nexthop-group nh2
    ubuntu2204(config-nh-group)# nexthop 6.5.5.12
    ubuntu2204(config-nh-group)# exi
    ubuntu2204(config)# ip route 3.22.4.0/24 6.5.5.12
    crash
    """

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
    conf t
    nexthop-group nh2
    exit
    ip route 3.22.4.0/24 6.5.5.12
    """
    )
    output = r1.net.checkRouterCores()
    assert not output.strip()


def test_regression_pullreq_15423(tgen):
    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
    conf t
    access-list test seq 1 permit ip any 10.10.10.0 0.0.0.255
    """
    )

    # the legacy CLI removes the entry, mgmt delete-config of one of its
    # leaves is gone with the staging mgmt commands
    output = r1.vtysh_multicmd(
        """
    conf t
    no access-list test seq 1 permit ip any 10.10.10.0 0.0.0.255
    end
    """
    )
    assert "No changes found" not in output
    assert "%" not in output, output
    running = r1.vtysh_cmd("show running-config")
    assert "access-list test" not in running, running


def test_choice_case_switch(tgen):
    """A legacy command that moves a list entry to the other case of a YANG
    choice replaces the old case, on a terminal and in a file loaded with
    vtysh -f: a prefix-list entry from a prefix to any, an access-list entry
    from a destination network to any."""
    r1 = tgen.gears["r1"]
    config(r1, "configure terminal\nip prefix-list case seq 10 permit 10.0.0.0/8\n")
    config(r1, "configure terminal\nip prefix-list case seq 10 deny any\n")
    running = r1.vtysh_cmd("show running-config")
    assert "ip prefix-list case seq 10 deny any" in running, running
    assert "10.0.0.0/8" not in running, running

    config(
        r1,
        "configure terminal\naccess-list case seq 1 permit ip any 10.10.10.0 0.0.0.255\n",
    )
    fname = topotest.get_file("access-list case seq 1 permit ip any any\n")
    try:
        _, out, err = r1.net.cmd_status("vtysh -f " + fname, warn=False)
    finally:
        os.unlink(fname)
    assert "%" not in out + err and "rror" not in out + err, out + err
    running = r1.vtysh_cmd("show running-config")
    assert "access-list case seq 1 permit ip any any" in running, running
    assert "10.10.10.0" not in running, running
    config(
        r1,
        "configure terminal\nno ip prefix-list case\nno access-list case\n",
    )
