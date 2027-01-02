#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
VNIs the kernel's VXLAN devices carry and no bridge domain or tenant
declares. zebra serves none of them, and says so once in its log, for a VNI
that stays so for ten seconds. The devices are in conftest.py.
"""

import os
import re
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.mgmt_edit import SERVICES, SERVICES_TOP
from lib.topogen import get_topogen
from vni_undeclared_common import (
    LINE,
    LIST,
    LOOKS,
    UNDECLARED,
    bridge_domain,
    delete_commands,
    device_commands,
    domain as show_domain,
    edit,
    expect,
    expect_logged,
    in_show,
    inclusive_routes,
    kill,
    log,
    logged,
    no_bridge_domain,
    quiet,
    restore_daemons,
    run,
    single_device_commands,
    start,
    vlan_commands,
    vnis,
    wait_until,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


DOMAIN = SERVICES + "/domain[name='dc']"


# What zebra does with such a VNI


def test_not_served(tgen, r1):
    """No instance in zebra, nothing in the domain's show, and the peer has
    one multicast route of r1, of the VNI 100."""
    assert not vnis(r1) & {str(vni) for vni in UNDECLARED}
    domain = show_domain(r1)
    assert not domain.get("strays"), domain
    assert {i["vni"] for i in domain["instances"]} == {100, 3001}, domain
    r2 = tgen.gears["r2"]
    expect(lambda: len(inclusive_routes(r2)), 1, "r1's multicast routes at r2")


def test_named_only_by_a_debug_line(r1):
    "debug zebra vxlan names the VNI when its device comes, by default nothing does."
    since = len(log(r1))
    run(r1, device_commands(210))
    expect(
        lambda: r1.vtysh_cmd("show interface vxlan210 json", isjson=True)
        .get("vxlan210", {})
        .get("operationalStatus"),
        "up",
        "zebra's vxlan210",
    )
    debug = [line for line in log(r1)[since:].splitlines() if "VNI 210 " in line]
    assert not debug, debug

    r1.vtysh_cmd("debug zebra vxlan")
    since = len(log(r1))
    run(r1, device_commands(211))
    expect(
        lambda: "VNI 211 intf vxlan211" in log(r1)[since:]
        and "not declared" in log(r1)[since:],
        True,
        "a debug line of the VNI 211",
    )
    r1.vtysh_cmd("no debug zebra vxlan")


def test_served_once_declared(tgen, r1):
    "Declared while its device is there, the VNI is served, and no longer after that."
    r2 = tgen.gears["r2"]
    edit(r1, [bridge_domain("bd200", 200)])
    expect(lambda: "200" in vnis(r1), True, "the VNI 200")
    expect(lambda: len(inclusive_routes(r2)), 2, "r1's multicast routes at r2")
    edit(r1, [no_bridge_domain("bd200")])
    expect(lambda: "200" in vnis(r1), False, "the VNI 200")
    expect(lambda: len(inclusive_routes(r2)), 1, "r1's multicast routes at r2")


# The log. That a VNI is not logged shows when another one is, which nobody
# declares and which is made with the change: then both looks have run.


def test_logged_once(r1):
    "Each VNI once since zebra's start: not those declared, 3001 is a tenant's."
    want = sorted(UNDECLARED)
    expect(lambda: sorted(set(logged(r1)) & set(want)), want, "VNIs in the log", LOOKS)
    assert not {100, 3001} & set(logged(r1)), "a declared VNI is in the log"


def test_not_logged_again(r1):
    "The device goes down and up, is renamed, is deleted and made again: one line."
    quiet()
    since = len(log(r1))
    run(r1, device_commands(220))
    expect_logged(r1, since, [220], "the new VNI")
    since = len(log(r1))
    commands = [
        "ip link set dev vxlan220 down",
        "ip link set dev vxlan220 name vxlan220b",
        "ip link set dev vxlan220b name vxlan220",
        "ip link set dev vxlan220 up",
        "ip link set dev vxlan220 nomaster",
        "ip link set dev vxlan220 master br220",
    ]
    run(r1, commands + device_commands(221))
    expect_logged(r1, since, [221], "down, renamed, up and out of its bridge")
    since = len(log(r1))
    run(r1, delete_commands(220) + device_commands(220) + device_commands(222))
    expect_logged(r1, since, [222], "deleted and made again")
    run(r1, delete_commands(220))
    expect(
        lambda: r1.vtysh_cmd("show interface vxlan220 json", isjson=True),
        {},
        "zebra's vxlan220",
    )
    since = len(log(r1))
    run(r1, device_commands(220) + device_commands(223))
    expect_logged(r1, since, [223], "back after zebra saw it go")


def test_logged_without_a_bridge(r1):
    "A device that is no bridge port and down carries its VNI too."
    quiet()
    since = len(log(r1))
    run(r1, device_commands(230, bridge=False) + ["ip link set dev vxlan230 down"])
    expect_logged(r1, since, [230], "the new VNI")


def test_added_to_a_single_device(r1):
    "A single device that is there gets one more VNI: one line."
    quiet()
    since = len(log(r1))
    try:
        run(r1, vlan_commands("vxlan0", "br0", 14, 304))
        expect_logged(r1, since, [304], "the VNI of one more VLAN")
    finally:
        run(
            r1,
            [
                "bridge vlan del dev vxlan0 vid 14 tunnel_info id 304",
                "bridge vlan del dev vxlan0 vid 14",
                "bridge vlan del vid 14 dev br0 self",
            ],
        )


def test_logged_when_its_declaration_goes(r1):
    "A VNI declared at first is not logged. Its bridge domain goes: one line."
    since = len(log(r1))
    edit(r1, [bridge_domain("bd240", 240)])
    run(r1, device_commands(240))
    expect(lambda: "240" in vnis(r1), True, "the VNI 240")
    quiet()
    edit(r1, [no_bridge_domain("bd240")])
    expect_logged(r1, since, [240], "the VNI left behind")


def test_logged_before_and_behind_a_declaration(r1):
    "Logged, then declared for long enough, and its declaration goes: one more line."
    since = len(log(r1))
    run(r1, device_commands(241))
    expect_logged(r1, since, [241], "the new VNI")
    edit(r1, [bridge_domain("bd241", 241)])
    expect(lambda: "241" in vnis(r1), True, "the VNI 241")
    quiet()
    since = len(log(r1))
    edit(r1, [no_bridge_domain("bd241")])
    expect_logged(r1, since, [241], "the VNI left behind")


def test_device_before_its_bridge_domain(r1):
    "The bridge domain comes three seconds behind the device: no line for it."
    quiet()
    since = len(log(r1))
    run(r1, device_commands(250) + device_commands(251))
    wait_until(time.monotonic() + 3, "three seconds")
    edit(r1, [bridge_domain("bd250", 250)])
    expect_logged(r1, since, [251], "declared behind its device")


def test_declared_between_two_looks(r1):
    """An earlier change has a look come two seconds behind the device. The
    bridge domain comes behind that look and before the next: no line."""
    quiet()
    since = len(log(r1))
    run(r1, device_commands(252))
    first = time.monotonic()
    wait_until(first + 8, "eight seconds")
    run(r1, device_commands(253) + device_commands(254))
    wait_until(first + 13, "the first look")
    edit(r1, [bridge_domain("bd253", 253)])
    expect_logged(r1, since, [252, 254], "declared behind one look")


def test_many_vnis_in_one_line(r1):
    "A single device comes with 3,900 VNIs: one line, their range is one entry."
    quiet()
    since = len(log(r1))
    commands = single_device_commands("vxlan1", "br1", 4791)
    run(r1, commands + vlan_commands("vxlan1", "br1", 101, 10101, 3900))
    expect_logged(r1, since, range(10101, 14001), "the VNIs of vxlan1")
    lines = [line for line in log(r1)[since:].splitlines() if LINE in line]
    assert len(lines) == 1, lines


def test_long_line_is_cut(r1):
    """13 VNIs that are no neighbors, the first on five devices: one line with
    ten entries and four names. What it leaves out counts as logged."""
    quiet()
    since = len(log(r1))
    commands = []
    for i in range(5):
        commands.append(
            "ip link add vxlan400%s type vxlan id 400 dstport %d local 10.0.0.1"
            % ("abcde"[i], 4800 + i)
        )
    for vni in range(402, 426, 2):
        commands += device_commands(vni, bridge=False)
    run(r1, commands)
    expect_logged(r1, since, range(400, 420, 2), "the first ten VNIs")
    lines = [line for line in log(r1)[since:].splitlines() if LINE in line]
    assert len(lines) == 1, lines
    head, entries = lines[0].split(LINE, 1)
    first = entries.split("402 on ", 1)[0]
    assert re.search(r"\b13 VXLAN VNIs", head), lines
    assert len(re.findall("vxlan400[a-e]", first)) == 4, lines
    assert "and 1 more" in first, lines
    assert re.search(r"and 3 more\s*\(show evpn\)", entries), lines

    since = len(log(r1))
    run(r1, device_commands(426, bridge=False))
    expect_logged(r1, since, [426], "behind the line that was cut")


# Restarts


def test_logged_again_by_a_new_zebra(r1):
    "A restart of zebra: one line of each VNI again."
    since = len(log(r1))
    try:
        kill(r1, ["zebra"])
        start(r1, ["zebra"])
        expect(lambda: vnis(r1), {"100", "3001"}, "the VNIs zebra serves")
        expect_logged(r1, since, UNDECLARED, "the new zebra's log")
    finally:
        restore_daemons(r1)


@pytest.mark.parametrize(
    "names, new", [(["bgpd"], 270), (["bgpd", "mgmtd"], 280)], ids=["bgpd", "mgmtd"]
)
def test_not_logged_by_a_restart(r1, names, new):
    """bgpd, or mgmtd and with it bgpd, is started again: no line for what was
    logged, and declared VNIs stay declared. bgpd ends with mgmtd."""
    want = sorted(UNDECLARED)
    expect(lambda: sorted(set(logged(r1)) & set(want)), want, "VNIs in the log", LOOKS)
    quiet()
    since = len(log(r1))
    try:
        kill(r1, names)
        assert in_show(r1) == LIST, "the show while %s is stopped" % names
        run(r1, device_commands(new))
        expect_logged(r1, since, [new], "while %s is stopped" % names)
        start(r1, list(reversed(names)), load="mgmtd" in names)
        expect(lambda: vnis(r1), {"100", "3001"}, "the VNIs zebra serves")
        since = len(log(r1))
        run(r1, device_commands(new + 1))
        expect_logged(r1, since, [new + 1], "behind the restart of %s" % names)
    finally:
        restore_daemons(r1)


def test_transport_disabled(r1):
    """zebra serves no bridge domain, the declared VNIs are declared all the
    same: a new VNI is logged and they are not."""
    since = len(log(r1))
    transport = {"vxlan": {"admin-state": "disable"}}
    domain = {"domain": [{"name": "dc", "transport": transport}]}
    edit(r1, [("merge", SERVICES, {SERVICES_TOP: domain})])
    try:
        expect(lambda: "100" in vnis(r1), False, "the VNI 100")
        run(r1, device_commands(260))
        expect_logged(r1, since, [260], "the new VNI, no declared one")
    finally:
        edit(r1, [("remove", DOMAIN + "/transport/vxlan/admin-state", None)])


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
