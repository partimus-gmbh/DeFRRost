#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A classic vrrp group of frr-vrrpd beside a redundancy-mode vrrp set, with
mgmtd holding both.

The set "gw" runs on the SVI vlan100 of both gateways with group-id 2. gw1
gets a classic group with the same VRID on vlan100. One rule holds in every
order: the set that zebra bound to vlan100 holds the virtual router there,
the classic group is kept and stays in initialize with the reason "held by
the vrrp set ..." in show vrrp. The checks after each order are the same:

- the interface entry and the group in one load on the running set,
- the classic group first, then the set,
- a restart of mgmtd with both in its file.

A classic group the set took does not start by itself when the set goes:
it stays inactive with its reason in show vrrp until a commit changes the
group. A classic group no set took runs. Deleted, it leaves the set as it
was. A restart of vrrpd alone keeps the classic groups. vrrpd's own vty
takes no vrrp line, and the commands vrrp autoconfigure and vrrp default
are gone.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest, vty_recorder
from lib.mgmt_edit import config, config_loads_ok, config_rejections, rejections
from lib.topogen import get_topogen

from vrrp_common import (
    GATEWAYS,
    GROUP_ID,
    ROOT,
    ROUTED_VNI,
    SVI,
    VNI,
    VPLS,
    bd,
    check_master,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    node_dataplane,
    start,
    vip,
    vrrp_set,
    vrrpd_router,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
CLASSIC_PRIORITY = 50
HELD = "held by the vrrp set l3vpn T10 vpls %s anycast gw" % bd(VNI)
INACTIVE = (
    "the vrrp set that held the VRID is gone, the group starts when it is applied again"
)
# a classic group beside the set, on the SVI of VNI 200
OTHER_IF = "vlan%d" % ROUTED_VNI
OTHER_VRID = 5
FRR_CONF = "/etc/frr/frr.conf"
DIVIDER = "yang-config json"


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=GATEWAYS)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def services(gw):
    "The gateway's services, its vrrp set with the gateway's priority."
    return gateway_services(gw, sets=[vrrp_set({"priority": PRIORITY[gw]})])


def load(node, text):
    """Load text as a file ("vtysh -f"): every command of it in one
    transaction. Nothing of it may be refused."""
    fname = topotest.get_file(text)
    try:
        status, out, err = node.net.cmd_status("vtysh -f %s" % fname, warn=False)
    finally:
        os.unlink(fname)
    assert status == 0 and not rejections(out + err), (status, out, err)


def classic_text(priority=CLASSIC_PRIORITY):
    "The interface entry of the SVI with a classic group on the set's VRID."
    return (
        "interface {svi}\n vrrp {vrid}\n vrrp {vrid} priority {prio}\n"
        " vrrp {vrid} ip {vip}\n".format(
            svi=SVI, vrid=GROUP_ID, prio=priority, vip=vip(VNI)
        )
    )


def check_classic_held(node, priority=CLASSIC_PRIORITY):
    """The set holds the VRID on the SVI: its virtual router has the
    gateway's priority, the classic group's router is kept with its own
    priority and stays in initialize, with no device of the set and the
    reason in show vrrp."""
    vr = vrrpd_router(node, services=False)
    if vr is None:
        return "%s: no classic vrrp %d on %s" % (node.name, GROUP_ID, SVI)
    if vr.get("inactiveReason") != HELD:
        return "%s: classic router's reason %r, expected %r: %s" % (
            node.name,
            vr.get("inactiveReason"),
            HELD,
            vr,
        )
    if vr.get("priority") != priority:
        return "%s: classic priority %s, expected %d" % (
            node.name,
            vr.get("priority"),
            priority,
        )
    for fam in ("v4", "v6"):
        inst = vr.get(fam, {})
        if inst.get("status") != "Initialize" or inst.get("interface"):
            return "%s: held classic router's %s: %s" % (node.name, fam, inst)
    mine = vrrpd_router(node, services=True)
    if mine is None or mine.get("priority") != PRIORITY[node.name]:
        return "%s: the set's router: %s" % (node.name, mine)
    return None


def check_classic_inactive(node, priority=CLASSIC_PRIORITY):
    """The set that held the VRID on the SVI is gone, no commit changed the
    classic group since: its router stays in initialize with no device and
    says why in show vrrp. No set's router is left on the SVI."""
    vr = vrrpd_router(node, services=False)
    if vr is None:
        return "%s: no classic vrrp %d on %s" % (node.name, GROUP_ID, SVI)
    if vr.get("inactiveReason") != INACTIVE or vr.get("priority") != priority:
        return "%s: classic router, expected inactive: %s" % (node.name, vr)
    for fam in ("v4", "v6"):
        inst = vr.get(fam, {})
        if inst.get("status") != "Initialize" or inst.get("interface"):
            return "%s: inactive classic router's %s: %s" % (node.name, fam, inst)
    if vrrpd_router(node, services=True) is not None:
        return "%s: a set's router on %s" % (node.name, SVI)
    return None


def group_commit(node, *lines):
    "One commit of lines under the classic group's interface entry."
    config(
        node,
        "configure terminal\ninterface %s\n%s\n"
        % (SVI, "\n".join(" " + line for line in lines)),
    )


def check_classic_runs(node, priority=CLASSIC_PRIORITY):
    """No set holds the VRID on the SVI: the classic group's router runs
    its IPv4 instance and has no reason to stand by."""
    vr = vrrpd_router(node, services=False)
    if vr is None:
        return "%s: no classic vrrp %d on %s" % (node.name, GROUP_ID, SVI)
    if "inactiveReason" in vr or vr.get("priority") != priority:
        return "%s: classic router: %s" % (node.name, vr)
    if vr.get("v4", {}).get("status") not in ("Backup", "Master"):
        return "%s: classic router's IPv4 instance: %s" % (node.name, vr.get("v4"))
    if vrrpd_router(node, services=True) is not None:
        return "%s: a set's router on %s" % (node.name, SVI)
    return None


def check_no_classic(node, vrid=GROUP_ID, ifname=SVI):
    vr = vrrpd_router(node, vrid, ifname, services=False)
    return None if vr is None else "%s: classic router %s" % (node.name, vr)


def transitions(node):
    "The state transitions of the set's IPv4 instance on node."
    return vrrpd_router(node, services=True)["v4"]["stats"]["transitions"]


def remove_set(node):
    edit_ok(node, "remove", VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']")


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    "Both gateways take the vrrp set, gw1 with the higher priority is master."
    tgen = _tgen()
    for gw in GATEWAYS:
        edit_ok(tgen.gears[gw], "merge", ROOT, services(gw))
    expect(check_master, tgen, "gw1", count=60)


def test_vrrpd_vty_refuses_vrrp_lines():
    """vrrpd's own vty takes no line of a classic group: mgmtd holds them.
    Nothing of the line reaches vrrpd."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    steps = [
        ["s", "vrrpd", line]
        for line in (
            "enable",
            "configure terminal",
            "interface %s" % OTHER_IF,
            "vrrp %d" % OTHER_VRID,
        )
    ]
    replies = vty_recorder.run_steps(gw1, steps)
    assert (
        replies[-1].code != vty_recorder.CMD_SUCCESS
    ), "vrrpd's vty took 'vrrp %d': %s" % (OTHER_VRID, replies)
    assert check_no_classic(gw1, OTHER_VRID, OTHER_IF) is None
    expect(check_master, tgen, "gw1")


def test_one_load_on_the_set_vrid():
    """One load creates the interface entry of vlan100 and a classic group
    on the running set's VRID. mgmtd takes it, the set's router runs on
    untouched and the classic group's router is held."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    before = transitions(gw1)
    load(gw1, classic_text())
    expect(check_classic_held, gw1)
    expect(check_master, tgen, "gw1")
    assert transitions(gw1) == before, vrrpd_router(gw1, services=True)
    text = gw1.vtysh_cmd("show vrrp interface %s %d" % (SVI, GROUP_ID))
    assert HELD in text, text


def test_the_set_goes_the_classic_group_stays_inactive():
    """The set removed from gw1, gw2 serves it: the classic group the set
    held stays inactive with its reason. A commit that changes nothing of
    the group (its priority as it is) leaves it so. A commit of shutdown
    applies the group: no reason any more, the router is down. no shutdown
    starts it."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    remove_set(gw1)
    expect(check_classic_inactive, gw1)
    group_commit(gw1, "vrrp %d priority %d" % (GROUP_ID, CLASSIC_PRIORITY))
    assert check_classic_inactive(gw1) is None, vrrpd_router(gw1, services=False)
    group_commit(gw1, "vrrp %d shutdown" % GROUP_ID)

    def down():
        vr = vrrpd_router(gw1, services=False)
        if vr is None or "inactiveReason" in vr:
            return "gw1: classic router: %s" % vr
        if vr.get("v4", {}).get("status") != "Initialize":
            return "gw1: classic router in shutdown runs: %s" % vr
        return None

    expect(down)
    group_commit(gw1, "no vrrp %d shutdown" % GROUP_ID)
    expect(check_classic_runs, gw1)


def test_classic_first_then_the_set():
    """The classic group runs on gw1, gw2 serves the set. The set
    configured again holds the VRID: the classic group waits, gw1 is master
    of the set again. The set removed once more, the classic group is
    inactive. Deleted and created again, it runs, and the set configured
    again holds the VRID."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    expect(check_classic_runs, gw1)
    edit_ok(gw1, "merge", ROOT, services("gw1"))
    expect(check_classic_held, gw1, count=60)
    expect(check_master, tgen, "gw1", count=60)
    remove_set(gw1)
    expect(check_classic_inactive, gw1)
    config(gw1, "configure terminal\ninterface %s\n no vrrp %d\n" % (SVI, GROUP_ID))
    expect(check_no_classic, gw1)
    load(gw1, classic_text())
    expect(check_classic_runs, gw1)
    edit_ok(gw1, "merge", ROOT, services("gw1"))
    expect(check_classic_held, gw1, count=60)
    expect(check_master, tgen, "gw1", count=60)


def test_classic_deleted_set_runs_on():
    """The classic group deleted, and then the interface entry: the set's
    router runs on untouched. Loaded again, interface entry and group, the
    classic group is held as before."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    before = transitions(gw1)
    config(gw1, "configure terminal\ninterface %s\n no vrrp %d\n" % (SVI, GROUP_ID))
    expect(check_no_classic, gw1)
    config(gw1, "configure terminal\nno interface %s\n" % SVI)
    assert transitions(gw1) == before, vrrpd_router(gw1, services=True)
    expect(check_master, tgen, "gw1")
    load(gw1, classic_text())
    expect(check_classic_held, gw1)
    assert transitions(gw1) == before, vrrpd_router(gw1, services=True)


def test_mgmtd_restart_with_both_in_the_file():
    """mgmtd restarts with a file that holds the set and the classic group
    (bgpd in model mode ends and starts with it): one result, the set holds
    the VRID and the classic group is held."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    text = gw1.vtysh_cmd("show running-config no-header")
    if "vrrp %d priority %d" % (GROUP_ID, CLASSIC_PRIORITY) not in text:
        head, sep, section = text.partition("\n" + DIVIDER + "\n")
        assert sep, "no YANG section in:\n" + text
        text = head + "\n!\n" + classic_text() + "!\n" + DIVIDER + "\n" + section
    topotest.write_daemon_file(gw1, FRR_CONF, text)
    gw1.net.killRouterDaemons(["mgmtd"])
    gw1.net.killRouterDaemons(["bgpd"])
    error = gw1.net.startRouterDaemons(["mgmtd", "bgpd"])
    assert error == "", error
    config_loads_ok(gw1)
    expect(check_master, tgen, "gw1", count=90)
    expect(check_classic_held, gw1)


def test_vrrpd_restart_keeps_the_classic_groups():
    """A new vrrpd takes the classic groups from mgmtd with the set, no
    load of a file: the group on vlan200 runs with its priority, the group
    on the set's VRID is held, gw1 is master of the set again."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    config(
        gw1,
        "configure terminal\ninterface %s\n vrrp %d\n vrrp %d priority 60\n"
        % (OTHER_IF, OTHER_VRID, OTHER_VRID),
    )
    gw1.net.killRouterDaemons(["vrrpd"])
    error = gw1.net.startRouterDaemons(["vrrpd"], replay_config=False)
    assert error == "", error

    def other():
        vr = vrrpd_router(gw1, OTHER_VRID, OTHER_IF, services=False)
        if vr is None or vr.get("priority") != 60 or "inactiveReason" in vr:
            return "gw1: classic vrrp %d on %s: %s" % (OTHER_VRID, OTHER_IF, vr)
        return None

    expect(other)
    expect(check_master, tgen, "gw1", count=60)
    expect(check_classic_held, gw1)


def test_interface_name_the_kernel_cannot_take():
    """An interface name of 15 characters takes a classic group. One of 16
    characters is refused with the bound in the message: the interface
    object holds 15, so the 16 would become the first name with its last
    character cut. vrrpd lives on with the first group."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    name15 = "abcdefghijklmno"
    vrid = 7
    config(gw1, "configure terminal\ninterface %s\n vrrp %d\n" % (name15, vrid))
    status, out, err = gw1.net.cmd_status(
        "vtysh -c 'configure terminal' -c 'interface %s' -c 'vrrp %d'"
        % (name15 + "p", vrid),
        warn=False,
    )
    try:
        assert rejections(out + err), "a name of 16 characters taken: %s" % (out + err)
        assert "Maximum interface name length is 15 characters" in out + err, (
            status,
            out,
            err,
        )
        assert vrrpd_router(gw1, vrid, name15, services=False) is not None
        assert vrrpd_router(gw1, vrid, name15 + "p") is None
    finally:
        for name in (name15, name15 + "p"):
            config_rejections(gw1, "configure terminal\nno interface %s\n" % name)
    expect(check_no_classic, gw1, vrid, name15)


@pytest.mark.parametrize(
    "line",
    [
        "vrrp autoconfigure",
        "vrrp autoconfigure version 2",
        "vrrp default priority 60",
        "vrrp default shutdown",
    ],
)
def test_dropped_commands_are_gone(line):
    """vrrp autoconfigure and vrrp default are no commands: vtysh refuses
    them and the running configuration has no such line."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    status, out, err = gw1.net.cmd_status(
        "vtysh -c 'configure terminal' -c '%s'" % line, warn=False
    )
    assert rejections(out + err), (line, status, out, err)
    running = gw1.vtysh_cmd("show running-config")
    assert "vrrp autoconfigure" not in running and "vrrp default" not in running
    expect(check_classic_held, gw1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
