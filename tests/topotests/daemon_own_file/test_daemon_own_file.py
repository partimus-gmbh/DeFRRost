#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
ldpd and pathd with a configuration file of their own (-f), read at the start
and again at a SIGHUP. For ldpd the new file is the whole configuration, nothing
of the one before stays. pathd adds the lines of the new file to what it runs.
A SIGHUP without a file leaves what runs.

r1 alone, with two interfaces.
"""

import os
import signal

import pytest
from lib.topogen import Topogen, TopoRouter
from lib.topotest import expect_within

pytestmark = [pytest.mark.ldpd, pytest.mark.pathd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
FILES = {
    "ldpd": "/etc/frr/own-ldpd.conf",
    "pathd": "/etc/frr/own-pathd.conf",
}


def ldp(interface):
    "ldpd's file with LDP on interface alone."
    return f"""mpls ldp
 router-id 1.1.1.1
 address-family ipv4
  discovery transport-address 1.1.1.1
  interface {interface}
  exit
 exit-address-family
exit
"""


def srte(name):
    "pathd's file with the segment list name alone."
    return f"""segment-routing
 traffic-eng
  segment-list {name}
   index 10 mpls label 16010
  exit
 exit
exit
"""


def put(router, daemon, text):
    path = FILES[daemon]
    router.cmd_raises(f"cat > {path}", stdin=text)
    router.cmd_raises(f"chown frr:frr {path}")


def interfaces(router):
    "The interfaces that ldpd runs on."
    data = router.vtysh_cmd("show mpls ldp interface json", isjson=True)
    return sorted({entry["name"] for entry in data.values()})


def segment_lists(router):
    "The names of pathd's segment lists."
    data = router.vtysh_cmd("show configuration running json pathd", isjson=True)
    lists = data.get("frr-pathd:pathd", {}).get("srte", {}).get("segment-list", [])
    return sorted(entry["name"] for entry in lists)


SHOWN = {"ldpd": interfaces, "pathd": segment_lists}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",), "s2": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    put(r1, "ldpd", ldp("r1-eth0"))
    put(r1, "pathd", srte("A"))
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra"])
    r1.load_config(TopoRouter.RD_LDP, "", "-f " + FILES["ldpd"])
    r1.load_config(TopoRouter.RD_PATH, "", "-f " + FILES["pathd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def wait_for(router, daemon, names):
    expect_within(lambda: SHOWN[daemon](router), names, 30, f"{daemon} runs {names}")


@pytest.mark.parametrize(
    "daemon, start, reloads",
    [
        (
            "ldpd",
            ["r1-eth0"],
            [(ldp("r1-eth1"), ["r1-eth1"]), (ldp("r1-eth0"), ["r1-eth0"])],
        ),
        ("pathd", ["A"], [(srte("B"), ["A", "B"]), (srte("C"), ["A", "B", "C"])]),
    ],
    ids=["ldpd", "pathd"],
)
def test_reload(tgen, daemon, start, reloads):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_for(r1, daemon, start)
    for text, names in reloads:
        put(r1, daemon, text)
        r1.signal_locked_pidfile(f"/var/run/frr/{daemon}.pid", signal.SIGHUP)
        wait_for(r1, daemon, names)


@pytest.mark.parametrize(
    "daemon, names",
    [("ldpd", ["r1-eth0"]), ("pathd", ["A", "B", "C"])],
    ids=["ldpd", "pathd"],
)
def test_reload_without_a_file(tgen, daemon, names):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_for(r1, daemon, names)
    r1.cmd_raises(f"rm {FILES[daemon]}")
    r1.signal_locked_pidfile(f"/var/run/frr/{daemon}.pid", signal.SIGHUP)
    log = os.path.join(r1.net.logdir, r1.name, daemon + ".log")
    expect_within(
        lambda: "can't open configuration file" in r1.cmd_raises(f"cat {log}"),
        True,
        30,
        f"{daemon} looked for its file",
    )
    # the configuration is read and applied in one event of the daemon, whose
    # vty answers behind it
    assert SHOWN[daemon](r1) == names


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
