#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the kernel does to the bridge row and the VXLAN device row of one
MAC when zebra writes, deletes or reads them one at a time. No daemon
runs: every case is fdbx.py in a fresh network namespace, with the
topology of bgp_evpn_irb_vrrp's dataplane (a VLAN-aware bridge br0, the
external VXLAN device vxlan0 with VLAN 100 on VNI 100, access ports p1
and p2, VTEPs A and B, an fdb next hop group 10 of A and 11 of B).

- A bridge-only request (NTF_MASTER on the VXLAN port) changes the bridge
  row as the bridge half of today's combined request does, and never the
  device row. A device-only request (NTF_SELF) changes the device row
  only. A refused one changes nothing.
- A bridge-only delete removes a local row on the VXLAN port, and a
  bridge-only sticky add turns a static row on it into a sticky one.
- A device-only delete naming a next hop group removes a row to that
  group. The device read with NDA_VNI answers a unicast MAC's row in the
  shape of its notification, or ENOENT.
- A bridge-only delete still names a row on a VLAN the VXLAN port no
  longer carries.
- A device-only delete naming a group that does not exist removes the
  row too, to an address or to a group, and answers ENOENT without one.
  A deleted group takes its device rows along without a notification.
- Every change that another writer or the bridge itself makes to a bridge
  row is notified: replaying the notifications over the rows before it
  gives the rows after it.
- A read sends no notification. A frame from an access port with the MAC
  as its source moves neither a local nor a sticky row.
- The bridge-less device-only request (no VLAN, NDA_MASTER naming the
  VXLAN device) installs and deletes the device row of a VXLAN device in
  no bridge, as it does on a device in a bridge, where it leaves the
  bridge row alone. The row stays when the device joins a bridge and when
  it leaves it, and the device read answers it without a bridge.
- A static replace over the dynamic row on the VXLAN port keeps it
  externally learned and makes it static. A bridge read sent before the
  replace answers the row as it was; the replace's notification follows.
- A VXLAN device made with the index of a deleted one gets that index
  and none of its rows; made without one, it gets an index never used.
- Both rows, read by key and compared with a wish, reach the wish from
  whatever was there, by writing only what differs. A dynamic put on the
  VXLAN port clears no mark of the row it finds, and no put clears
  "ext", so a row with a mark too many is deleted. A row on an access port
  is overwritten to move to the VXLAN port, so no message tells that the
  MAC left the access port. A put does not clear "inactive". A row that is
  not zebra's stays where nothing is wished.
- Create only is ignored for a dynamic row of the bridge: it takes the
  row that is there and keeps its marks. It is safe where a read showed
  no bridge row.
- A device row refused in the message for both rows leaves the moved
  bridge row behind.
- A frame for the MAC goes where the device row says, also when the bridge
  has no row and floods it. Without a device row it goes to the flood
  entry, also when the bridge has a row.

Each case writes what the kernel did to CASE.json in the test's log
directory and to the log.
"""

import json
import os
import subprocess
import sys
from errno import EAFNOSUPPORT, EEXIST, EINVAL, ENOENT, ENOSPC, EOPNOTSUPP

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topolog import get_test_logdir, logger

M = "00:00:5e:00:02:02"
A, B = "10.0.0.2", "10.0.0.3"

# The tail of a bridge-less device-only request: VLAN 0 and NDA_MASTER
# naming the VXLAN device itself.
SELF = [0, "vxlan0"]
NOBR = ["cmd", "ip link set vxlan0 nomaster"]

# The rows before the step under test, as KERNEL.md part 1 measured them.
OLD = {
    "none": [],
    "local": [["local_add"]],
    "stickyA": [["rem_add", True, "A"]],
    "extA": [["rem_add", False, "A"]],
    "stickyNH10": [["rem_add", True, 10]],
    "devB": [["dev_add", True, "B"]],
    # a local row moved to the VXLAN port by a dynamic remote write
    "vxlocal": [["local_add"], ["rem_add", False, "A"]],
    # a static access row taken by a dynamic remote write
    "vxstatic": [
        ["cmd", "bridge fdb replace %s dev p1 master static vlan 100" % M],
        ["rem_add", False, "A"],
    ],
    # vxlan0 taken out of br0: a VXLAN device in no bridge
    "nobr": [NOBR],
    "nobrStickyA": [NOBR, ["dev_add", True, "A"] + SELF],
    "nobrStickyNH10": [NOBR, ["dev_add", True, 10] + SELF],
    # the bridge's own entry beside a device row
    "localDevA": [["local_add"], ["dev_add", True, "A"]],
}

# Bridge rows as (port, local, sticky, static, ext_learn), device rows as
# (destination address or next hop id, sticky, ext_learn).
BR_LOCAL = ("br0", True, False, False, False)
VX_STICKY = ("vxlan0", False, True, True, False)
VX_EXT = ("vxlan0", False, False, False, True)
DEV_STICKY_A = (A, True, False)
DEV_EXT_A = (A, False, True)
OLD_ROWS = {
    "none": ([], []),
    "local": ([BR_LOCAL], []),
    "stickyA": ([VX_STICKY], [DEV_STICKY_A]),
    "extA": ([VX_EXT], [DEV_EXT_A]),
    "stickyNH10": ([VX_STICKY], [(10, True, False)]),
    "devB": ([], [(B, True, False)]),
    "vxlocal": ([("vxlan0", True, False, False, True)], [DEV_EXT_A]),
    "vxstatic": ([("vxlan0", False, False, True, True)], [DEV_EXT_A]),
    "nobr": ([], []),
    "nobrStickyA": ([], [DEV_STICKY_A]),
    "nobrStickyNH10": ([], [(10, True, False)]),
    "localDevA": ([BR_LOCAL], [DEV_STICKY_A]),
}

_runs = []


@pytest.fixture(scope="module")
def logdir(pytestconfig):
    d = os.path.join(pytestconfig.option.rundir, get_test_logdir())
    os.makedirs(d, exist_ok=True)
    return d


def run(logdir, name, old, steps, device="single"):
    """The old row's steps, then steps, in a fresh namespace. Returns the
    records of steps (the old row's are checked here). device is what vxlan0
    is, see fdbx.py."""
    ns = "fdbx%d-%d" % (os.getpid(), len(_runs))
    _runs.append(name)
    prog = OLD[old] + steps
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        p = subprocess.run(
            [
                "ip",
                "netns",
                "exec",
                ns,
                sys.executable,
                "-I",
                os.path.join(CWD, "fdbx.py"),
                json.dumps(prog),
                device,
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)
    assert p.returncode == 0, "fdbx %s: %s" % (name, p.stderr)
    res = json.loads(p.stdout)
    res["case"] = name
    with open(os.path.join(logdir, "%s.json" % name), "w") as f:
        json.dump(res, f, indent=1)
    logger.info(
        "kernel case %s on %s: %s", name, res["kernel"], json.dumps(res["steps"])
    )
    n = len(OLD[old])
    before = res["steps"][n - 1]["rows"] if n else None
    if before is not None:
        assert (
            rows(before) == OLD_ROWS[old]
        ), "%s: the old row %s is not as measured: %s" % (name, old, rows(before))
    return before, res["steps"][n:]


def brow(r):
    return (r["dev"], r["local"], r["sticky"], r["static"], r["ext"])


def drow(r):
    return (r.get("dst", r.get("nh")), r["sticky"], r["ext"])


def rows(rs):
    return ([brow(r) for r in rs["bridge"]], [drow(r) for r in rs["device"]])


def kinds(ntf):
    return sorted({r["kind"] for r in ntf})


def check(name, rec, errno, bridge, device):
    got = (rec["errno"], *rows(rec["rows"]))
    want = (errno, bridge, device)
    assert got == want, "%s: (errno, bridge rows, device rows) %s, expected %s" % (
        name,
        got,
        want,
    )


# bridge-only and device-only requests: (old row, step, errno, bridge rows
# after, device rows after). "old" keeps that half as the old row had it.
SPLIT = {
    "br-sticky-none": ("none", ["br_add", True, "A"], 0, [VX_STICKY], "old"),
    "br-sticky-local": ("local", ["br_add", True, "A"], 0, [VX_STICKY], "old"),
    "br-sticky-extA": (
        "extA",
        ["br_add", True, "A"],
        0,
        [("vxlan0", False, True, True, True)],
        "old",
    ),
    "br-ext-none": ("none", ["br_add", False, "A"], 0, [VX_EXT], "old"),
    "br-ext-local": (
        "local",
        ["br_add", False, "A"],
        0,
        [("vxlan0", True, False, False, True)],
        "old",
    ),
    "br-ext-stickyA": (
        "stickyA",
        ["br_add", False, "A"],
        0,
        [("vxlan0", False, True, True, True)],
        "old",
    ),
    "br-del-stickyA": ("stickyA", ["br_del", "A"], 0, [], "old"),
    "br-del-extA": ("extA", ["br_del", "A"], 0, [], "old"),
    "dev-sticky-none": ("none", ["dev_add", True, "A"], 0, "old", [DEV_STICKY_A]),
    "dev-sticky-local": ("local", ["dev_add", True, "A"], 0, "old", [DEV_STICKY_A]),
    "dev-sticky-extA": ("extA", ["dev_add", True, "A"], 0, "old", [DEV_STICKY_A]),
    "dev-ext-none": ("none", ["dev_add", False, "A"], 0, "old", [DEV_EXT_A]),
    "dev-sticky-B-stickyA": (
        "stickyA",
        ["dev_add", True, "B"],
        0,
        "old",
        [(B, True, False)],
    ),
    "dev-del-stickyA": ("stickyA", ["dev_del", "A"], 0, "old", []),
    # refused: all or nothing
    "br-sticky-vlan300-local": ("local", ["br_add", True, "A", 300], 22, "old", "old"),
    "br-sticky-vlan300-stickyA": (
        "stickyA",
        ["br_add", True, "A", 300],
        22,
        "old",
        "old",
    ),
    "dev-sticky-nh99-none": ("none", ["dev_add", True, 99], 22, "old", "old"),
    "dev-sticky-nh99-stickyA": ("stickyA", ["dev_add", True, 99], 95, "old", "old"),
    "dev-sticky-nh10-stickyA": ("stickyA", ["dev_add", True, 10], 95, "old", "old"),
    "dev-sticky-nh10-extA": ("extA", ["dev_add", True, 10], 95, "old", "old"),
    "br-del-none": ("none", ["br_del", "A"], 2, "old", "old"),
    "dev-del-none": ("none", ["dev_del", "A"], 2, "old", "old"),
}


@pytest.mark.parametrize("name", sorted(SPLIT))
def test_split_requests(logdir, name):
    "A bridge-only or device-only request changes its own row only, or nothing."
    old, st, errno, bridge, device = SPLIT[name]
    _, (rec,) = run(logdir, name, old, [st])
    ob, od = OLD_ROWS[old]
    check(
        name,
        rec,
        errno,
        ob if bridge == "old" else bridge,
        od if device == "old" else device,
    )
    other = "device" if st[0].startswith("br_") else "bridge"
    assert other not in kinds(rec["ntf"]), "%s: a notification of the %s row: %s" % (
        name,
        other,
        rec["ntf"],
    )


def test_bridge_delete_of_local_row_on_vxlan_port(logdir):
    "A local row on the VXLAN port goes with a bridge-only delete, then a local add is BR."
    _, (dele, add) = run(
        logdir, "br-del-vxlocal", "vxlocal", [["br_del", "A"], ["local_add"]]
    )
    check("br-del-vxlocal", dele, 0, [], [DEV_EXT_A])
    check("br-del-vxlocal local add", add, 0, [BR_LOCAL], [DEV_EXT_A])


def test_local_add_over_local_row_on_vxlan_port(logdir):
    "Recorded: a local add over a local row on the VXLAN port."
    _, (rec,) = run(logdir, "local-vxlocal", "vxlocal", [["local_add"]])
    assert rec["errno"] == 0, "local-vxlocal: errno %s" % rec["errno"]


def test_sticky_over_static_row_on_vxlan_port(logdir):
    "A bridge-only sticky add over a static non-sticky row on the VXLAN port is REMOTE(sticky)."
    _, (rec,) = run(logdir, "br-sticky-vxstatic", "vxstatic", [["br_add", True, "A"]])
    assert rec["errno"] == 0
    (b,) = rows(rec["rows"])[0]
    assert b[:4] == ("vxlan0", False, True, True), "br-sticky-vxstatic: %s" % (b,)


def test_device_rows_of_groups(logdir):
    "A device-only delete naming a group removes the group's row, then a new group goes in."
    _, (inplace,) = run(
        logdir, "dev-nh11-stickyNH10", "stickyNH10", [["dev_add", True, 11]]
    )
    logger.info(
        "group to group in place: errno %s, device rows %s",
        inplace["errno"],
        rows(inplace["rows"])[1],
    )
    _, (dele, add) = run(
        logdir,
        "dev-del-nh10-stickyNH10",
        "stickyNH10",
        [["dev_del", 10], ["dev_add", True, 11]],
    )
    check("dev-del-nh10", dele, 0, [VX_STICKY], [])
    assert "bridge" not in kinds(dele["ntf"])
    check("dev-del-nh10 add 11", add, 0, [VX_STICKY], [(11, True, False)])


def test_device_delete_by_group_matches_no_destination(logdir):
    "A device-only delete naming a group removes the row whatever its destination."
    _, (rec,) = run(logdir, "dev-del-nh11-stickyNH10", "stickyNH10", [["dev_del", 11]])
    check("dev-del-nh11-stickyNH10", rec, 0, [VX_STICKY], [])
    _, (rec,) = run(logdir, "dev-del-nh10-stickyA", "stickyA", [["dev_del", 10]])
    check("dev-del-nh10-stickyA", rec, 0, [VX_STICKY], [])


@pytest.mark.parametrize(
    "old",
    [
        "none",
        "stickyA",
        "extA",
        "stickyNH10",
        "devB",
        "nobr",
        "nobrStickyA",
        "nobrStickyNH10",
    ],
)
def test_device_read(logdir, old):
    "The device read answers the row in its notification's shape, or ENOENT."
    _, (rec,) = run(logdir, "vread-%s" % old, old, [["vread"]])
    want = OLD_ROWS[old][1]
    ans = rec["answer"]
    assert len(ans) == 1, "vread-%s: %s" % (old, ans)
    if want:
        assert ans[0].get("kind") == "device", "vread-%s: %s" % (old, ans)
        assert [drow(ans[0])] == want, "vread-%s: %s, expected %s" % (
            old,
            drow(ans[0]),
            want,
        )
        assert ans[0].get("vni") == 100
    else:
        assert ans[0].get("errno") == 2, "vread-%s: %s" % (old, ans)


@pytest.mark.parametrize("how", ["vlan-del", "vni-move"])
def test_bridge_delete_with_vlan_gone(logdir, how):
    "A bridge-only delete names a row on a VLAN the VXLAN port no longer carries."
    cmds = {
        "vlan-del": ["bridge vlan del vid 100 dev vxlan0"],
        "vni-move": [
            "bridge vlan add vid 200 dev br0 self",
            "bridge vlan del vid 100 dev vxlan0",
            "bridge vlan add vid 200 dev vxlan0",
            "bridge vlan add vid 200 dev vxlan0 tunnel_info id 100",
        ],
    }[how]
    name = "br-del-%s" % how
    _, recs = run(
        logdir, name, "stickyA", [["cmd", c] for c in cmds] + [["br_del", "A"]]
    )
    gone = recs[-2]
    assert (
        rows(gone["rows"]) == OLD_ROWS["stickyA"]
    ), "%s: rows moved with the VLAN: %s" % (name, rows(gone["rows"]))
    check(name, recs[-1], 0, [], [DEV_STICKY_A])


@pytest.mark.parametrize("old", ["local", "stickyA", "vxlocal"])
def test_read_sends_no_notification(logdir, old):
    "Neither the bridge read nor the device read sends a notification."
    _, (br, dev) = run(logdir, "reads-%s" % old, old, [["bread"], ["vread"]])
    assert br["ntf"] == [] and dev["ntf"] == [], "reads-%s: %s %s" % (
        old,
        br["ntf"],
        dev["ntf"],
    )
    assert rows(br["rows"]) == OLD_ROWS[old] and rows(dev["rows"]) == OLD_ROWS[old]


@pytest.mark.parametrize("old", ["local", "stickyA"])
def test_access_learn_moves_no_owned_row(logdir, old):
    "A frame from an access port with the MAC as source moves neither a local nor a sticky row."
    _, (rec,) = run(logdir, "learn-%s" % old, old, [["learn", M]])
    assert rec["ntf"] == [], "learn-%s: %s" % (old, rec["ntf"])
    assert rows(rec["rows"]) == OLD_ROWS[old], "learn-%s: %s" % (old, rows(rec["rows"]))


def test_access_learn_over_dynamic_row(logdir):
    "Recorded: a frame from an access port with the MAC as source over a dynamic remote row."
    _, (rec,) = run(logdir, "learn-extA", "extA", [["learn", M]])
    logger.info("learn over ext A: bridge rows %s", rows(rec["rows"])[0])


# bridge-less device-only requests, on vxlan0 in no bridge and in br0: (old
# row, step, errno, bridge rows after, device rows after).
BRIDGELESS = {
    "self-sticky-nobr": ("nobr", ["dev_add", True, "A"] + SELF, 0, [], [DEV_STICKY_A]),
    "self-ext-nobr": ("nobr", ["dev_add", False, "A"] + SELF, 0, [], [DEV_EXT_A]),
    "self-sticky-nh10-nobr": (
        "nobr",
        ["dev_add", True, 10] + SELF,
        0,
        [],
        [(10, True, False)],
    ),
    "self-sticky-B-nobrStickyA": (
        "nobrStickyA",
        ["dev_add", True, "B"] + SELF,
        0,
        [],
        [(B, True, False)],
    ),
    "self-del-nobrStickyA": ("nobrStickyA", ["dev_del", "A"] + SELF, 0, [], []),
    "self-del-nh10-nobrStickyNH10": (
        "nobrStickyNH10",
        ["dev_del", 10] + SELF,
        0,
        [],
        [],
    ),
    # refused: all or nothing
    "self-sticky-nh99-nobr": ("nobr", ["dev_add", True, 99] + SELF, 22, [], []),
    "self-del-nobr": ("nobr", ["dev_del", "A"] + SELF, 2, [], []),
    # the same shape on vxlan0 in br0
    "self-sticky-none": ("none", ["dev_add", True, "A"] + SELF, 0, [], [DEV_STICKY_A]),
    "self-sticky-B-stickyA": (
        "stickyA",
        ["dev_add", True, "B"] + SELF,
        0,
        [VX_STICKY],
        [(B, True, False)],
    ),
    "self-del-stickyA": ("stickyA", ["dev_del", "A"] + SELF, 0, [VX_STICKY], []),
    "self-del-nh10-stickyNH10": (
        "stickyNH10",
        ["dev_del", 10] + SELF,
        0,
        [VX_STICKY],
        [],
    ),
}


@pytest.mark.parametrize("name", sorted(BRIDGELESS))
def test_bridgeless_requests(logdir, name):
    "A bridge-less device-only request changes the device row only, with or without a bridge."
    old, st, errno, bridge, device = BRIDGELESS[name]
    _, (rec,) = run(logdir, name, old, [st])
    check(name, rec, errno, bridge, device)
    assert "bridge" not in kinds(
        rec["ntf"]
    ), "%s: a notification of the bridge row: %s" % (name, rec["ntf"])


def test_device_row_across_bridge_membership(logdir):
    "The device row stays when the device joins a bridge and leaves it, then a bridge-less install replaces it."
    name = "self-join-leave-nobrStickyA"
    _, (join, leave, add) = run(
        logdir,
        name,
        "nobrStickyA",
        [
            ["cmd", "ip link set vxlan0 master br0"],
            NOBR,
            ["dev_add", True, "B"] + SELF,
        ],
    )
    for what, rec in (("join", join), ("leave", leave)):
        assert rec["rc"] == 0, "%s %s: %s" % (name, what, rec["stderr"])
        assert rows(rec["rows"]) == OLD_ROWS["nobrStickyA"], "%s %s: rows %s" % (
            name,
            what,
            rows(rec["rows"]),
        )
        assert rec["ntf"] == [], "%s %s: notifications %s" % (name, what, rec["ntf"])
    check("%s add B" % name, add, 0, [], [(B, True, False)])


@pytest.mark.parametrize("master", ["none", "br0", "noif"])
def test_device_only_master_not_the_device(logdir, master):
    "Recorded: a device-only install on a device in no bridge, NDA_MASTER absent or not the device."
    name = "self-sticky-master-%s-nobr" % master
    idx = {"none": None, "br0": "br0", "noif": 0x7FFFFFF0}[master]
    _, (rec,) = run(logdir, name, "nobr", [["dev_add", True, "A", 0, idx]])
    logger.info(
        "%s: errno %s %s, rows %s",
        name,
        rec["errno"],
        rec["extack"],
        rows(rec["rows"]),
    )


# A bridge or a VXLAN device renamed while down: (old row, interface, new name).
RENAME = {
    "rename-br-localDevA": ("localDevA", "br0", "brx"),
    "rename-vx-stickyA": ("stickyA", "vxlan0", "vxx"),
}


@pytest.mark.parametrize("name", sorted(RENAME))
def test_rows_survive_a_rename_while_down(logdir, name):
    "A bridge or VXLAN device renamed while down keeps its index and both rows, read after the rename."
    old, dev, new = RENAME[name]
    _, (links0, down, ren, links1, bread, vread) = run(
        logdir,
        name,
        old,
        [
            ["links"],
            ["cmd", "ip link set %s down" % dev],
            ["cmd", "ip link set %s name %s" % (dev, new)],
            ["links"],
            ["bread"],
            ["vread"],
        ],
    )
    for what, rec in (("down", down), ("rename", ren)):
        assert rec["rc"] == 0, "%s %s: %s" % (name, what, rec["stderr"])
    assert (
        dev not in links1["links"] and links1["links"].get(new) == links0["links"][dev]
    ), "%s: the index did not survive: before %s, after %s" % (
        name,
        links0["links"],
        links1["links"],
    )
    bridge, device = OLD_ROWS[old]
    bridge = [(new if r[0] == dev else r[0],) + r[1:] for r in bridge]
    got = rows(links1["rows"])
    assert got == (bridge, device), "%s: rows after the rename %s, expected %s" % (
        name,
        got,
        (bridge, device),
    )
    assert [brow(r) for r in bread["answer"]] == bridge, "%s: bridge read %s" % (
        name,
        bread["answer"],
    )
    assert [drow(r) for r in vread["answer"]] == device, "%s: device read %s" % (
        name,
        vread["answer"],
    )


VX_STATIC_EXT = ("vxlan0", False, False, True, True)


def test_static_replace_over_dynamic_row(logdir):
    "A static replace over the dynamic row on the VXLAN port gives a static ext row; a read sent before it answers the row as it was."
    name = "replace-static-over-extA"
    _, (rec, bread) = run(
        logdir,
        name,
        "extA",
        [
            [
                "bread_then",
                "bridge fdb replace %s dev vxlan0 master static vlan 100" % M,
            ],
            ["bread"],
        ],
    )
    assert rec["rc"] == 0, "%s: %s" % (name, rec["stderr"])
    assert [brow(r) for r in rec["answer"]] == [VX_EXT], "%s: read answer %s" % (
        name,
        rec["answer"],
    )
    ntf = [brow(r) for r in rec["ntf"] if r["kind"] == "bridge"]
    assert ntf == [VX_STATIC_EXT], "%s: notifications %s" % (name, rec["ntf"])
    assert rows(rec["rows"]) == ([VX_STATIC_EXT], [DEV_EXT_A]), "%s: rows %s" % (
        name,
        rows(rec["rows"]),
    )
    assert [brow(r) for r in bread["answer"]] == [VX_STATIC_EXT], "%s: read %s" % (
        name,
        bread["answer"],
    )


VXLAN0_ADD = "type vxlan dstport 4789 local 10.0.0.1 nolearning external"
VXLAN0_PORT = [
    ["cmd", "ip link set vxlan0 master br0 addrgenmode none"],
    ["cmd", "bridge link set dev vxlan0 vlan_tunnel on"],
    ["cmd", "bridge link set dev vxlan0 learning off"],
    ["cmd", "bridge vlan add vid 100 dev vxlan0"],
    ["cmd", "bridge vlan add vid 100 dev vxlan0 tunnel_info id 100"],
    ["cmd", "ip link set vxlan0 up"],
]


def test_vxlan_device_made_at_a_deleted_index(logdir):
    "A VXLAN device made with the index of one deleted gets that index and none of its rows."
    name = "index-reused-stickyA"
    _, recs = run(
        logdir,
        name,
        "stickyA",
        [
            ["links"],
            ["cmd", "ip link del vxlan0"],
            ["cmd", "ip link add vxlan0 index {vxlan0} %s" % VXLAN0_ADD],
        ]
        + VXLAN0_PORT
        + [["links"], ["bread"], ["vread"]],
    )
    links0, dele, add = recs[:3]
    links1, bread, vread = recs[-3:]
    for rec in recs[1 : 3 + len(VXLAN0_PORT)]:
        assert rec["rc"] == 0, "%s %s: %s" % (name, rec["step"], rec["stderr"])
    assert rows(dele["rows"]) == ([], []), "%s: rows after the delete %s" % (
        name,
        rows(dele["rows"]),
    )
    assert (
        links1["links"]["vxlan0"] == links0["links"]["vxlan0"]
    ), "%s: index %s, the deleted device had %s" % (
        name,
        links1["links"],
        links0["links"],
    )
    assert rows(links1["rows"]) == ([], []), "%s: rows of the new device %s" % (
        name,
        rows(links1["rows"]),
    )
    assert [r.get("errno") for r in bread["answer"]] == [2], "%s: bridge read %s" % (
        name,
        bread["answer"],
    )
    assert [r.get("errno") for r in vread["answer"]] == [2], "%s: device read %s" % (
        name,
        vread["answer"],
    )


def test_vxlan_device_index_not_reused_by_itself(logdir):
    "A device made without an index after a delete gets a new one, not the deleted device's."
    name = "index-new-none"
    _, recs = run(
        logdir,
        name,
        "none",
        [
            ["links"],
            ["cmd", "ip link del vxlan0"],
            ["cmd", "ip link add vxlan9 %s" % VXLAN0_ADD],
            ["links"],
            ["cmd", "ip link del vxlan9"],
            ["cmd", "ip link add vxlan8 %s" % VXLAN0_ADD],
            ["links"],
        ],
    )
    for rec in (recs[1], recs[2], recs[4], recs[5]):
        assert rec["rc"] == 0, "%s %s: %s" % (name, rec["step"], rec["stderr"])
    old = recs[0]["links"]["vxlan0"]
    first = recs[3]["links"]["vxlan9"]
    second = recs[6]["links"]["vxlan8"]
    assert len({old, first, second}) == 3, "%s: indexes %s, %s, %s" % (
        name,
        old,
        first,
        second,
    )


@pytest.mark.parametrize("old", ["stickyA", "stickyNH10", "devB", "nobrStickyNH10"])
def test_device_delete_by_unknown_group(logdir, old):
    "A device-only delete naming a group that does not exist removes the row."
    args = SELF if old.startswith("nobr") else []
    name = "dev-del-nh99-%s" % old
    _, (rec, again) = run(
        logdir, name, old, [["dev_del", 99] + args, ["dev_del", 99] + args]
    )
    check(name, rec, 0, OLD_ROWS[old][0], [])
    assert kinds(rec["ntf"]) == ["device"], "%s: %s" % (name, rec["ntf"])
    check(name + " again", again, 2, OLD_ROWS[old][0], [])
    assert again["ntf"] == []


def test_device_delete_by_deleted_group(logdir):
    "The row goes with its group, a delete naming the group finds nothing."
    name = "dev-del-nh10-gone"
    _, (gone, rec) = run(
        logdir, name, "stickyNH10", [["cmd", "ip nexthop del id 10"], ["dev_del", 10]]
    )
    assert gone["rc"] == 0, gone["stderr"]
    # neither the device row nor anything else is notified
    assert gone["ntf"] == [], gone["ntf"]
    assert rows(gone["rows"]) == ([VX_STICKY], [])
    check(name, rec, 2, [VX_STICKY], [])


# the rows another writer finds: the steps that make them
FOUND = {
    "none": [],
    "local": OLD["local"],
    "sticky": OLD["stickyA"],
    "ext": OLD["extA"],
    "group": OLD["stickyNH10"],
    "learned": [["learn", M]],
    "static": [["cmd", "bridge fdb add %s dev p1 master static vlan 100" % M]],
    "dynamic": [["cmd", "bridge fdb add %s dev p1 master dynamic vlan 100" % M]],
    "portlocal": [["cmd", "bridge fdb add %s dev p1 master local vlan 100" % M]],
}

STATES = (
    "static",
    "dynamic",
    "local",
    "static sticky",
    "dynamic extern_learn",
    "static extern_learn",
    "static use",
)

# writes, deletes and flushes of the key, by iproute2 and by netlink
WRITES = (
    [
        ["cmd", "bridge fdb %s %s dev %s master %s vlan 100" % (v, M, p, s)]
        for v in ("add", "replace", "append")
        for p in ("p1", "vxlan0")
        for s in STATES
    ]
    + [
        ["ext", "p1", state, notify, norefresh]
        for state in (0x02, 0x40)  # reachable, noarp
        for notify, norefresh in ((1, False), (3, False), (0, True), (None, True))
    ]
    + [
        ["cmd", "bridge fdb " + c]
        for c in (
            "replace %s dev br0 self local vlan 100" % M,
            "replace %s dev p1 master static" % M,
            "replace %s dev vxlan0 dst 10.0.0.3 self master static vlan 100"
            " src_vni 100" % M,
            "del %s dev p1 master vlan 100" % M,
            "del %s dev vxlan0 master vlan 100" % M,
            "del %s dev br0 self vlan 100" % M,
            "del %s dev p1 master" % M,
            "flush dev br0",
            "flush dev br0 vlan 100",
            "flush dev br0 nopermanent",
            "flush dev p1 master",
            "flush dev vxlan0 master",
            "flush dev vxlan0 self",
        )
    ]
    + [
        ["cmd", "ip link set %s fdb_flush" % c]
        for c in ("p1 type bridge_slave", "vxlan0 type bridge_slave", "br0 type bridge")
    ]
    + [["learn", M, "h1"], ["learn", M, "h2"]]
)

# changes of the devices, each in a namespace of its own
CHANGES = [
    ["cmd", c]
    for c in (
        "ip link set p1 down",
        "ip link set vxlan0 down",
        "ip link set br0 down",
        "bridge vlan del vid 100 dev p1",
        "bridge vlan del vid 100 dev vxlan0",
        "bridge vlan del vid 100 dev br0 self",
        "ip link set p1 address %s" % M,
        "ip link set br0 address %s" % M,
        "ip link set p1 nomaster",
        "ip link set vxlan0 nomaster",
        "ip link del p1",
        "ip link del vxlan0",
        "ip link del br0",
    )
]

WIPE = "; ".join(
    "bridge fdb del %s dev %s%s" % (M, dev, vlan)
    for dev in ("p1 master", "p2 master", "vxlan0 master", "br0 self")
    for vlan in ("", " vlan 100")
)


def by_vlan(bridge_rows):
    return {r["vlan"]: brow(r) for r in bridge_rows}


def replay(name, before, rec):
    """Whether rec changed a bridge row. Its notifications tell it."""
    have = by_vlan(before["bridge"])
    after = by_vlan(rec["rows"]["bridge"])
    changed = have != after
    for r in rec["ntf"]:
        if r["kind"] != "bridge":
            continue
        if r["msg"] == "NEW":
            have[r["vlan"]] = brow(r)
        else:
            have.pop(r["vlan"], None)
    assert have == after, "%s: %s: before %s, notified %s, after %s" % (
        name,
        rec["step"],
        before["bridge"],
        rec["ntf"],
        rec["rows"]["bridge"],
    )
    return changed


@pytest.mark.parametrize("found", list(FOUND))
def test_foreign_writes_are_notified(logdir, found):
    "Each write, delete, flush and learn over one row, by its notifications."
    make, steps = FOUND[found], []
    for w in WRITES:
        steps += [["cmd", WIPE]] + make + [["rows"], w]
    name = "foreign-%s" % found
    _, recs = run(logdir, name, "none", steps)
    n, changed = len(make) + 3, 0
    for i in range(len(WRITES)):
        before, rec = recs[i * n + n - 2], recs[i * n + n - 1]
        assert bool(before["rows"]["bridge"]) == bool(make), before
        changed += replay(name, before["rows"], rec)
    logger.info("%s: %d of %d steps changed the row", name, changed, len(WRITES))
    assert changed > len(WRITES) // 4


@pytest.mark.parametrize("found", list(FOUND))
def test_device_changes_are_notified(logdir, found):
    "Each change of a port, a VLAN or the bridge under one row."
    changed = 0
    for i, c in enumerate(CHANGES):
        name = "devchange-%s-%d" % (found, i)
        _, recs = run(logdir, name, "none", FOUND[found] + [["rows"], c])
        assert recs[-1]["rc"] == 0, recs[-1]
        changed += replay(name, recs[-2]["rows"], recs[-1])
    logger.info("%s: %d of %d changes took the row", found, changed, len(CHANGES))
    assert changed


def test_ageing_is_notified(logdir):
    "A learned row that ages out."
    name = "foreign-ageing"
    age = "ip link set br0 type bridge ageing_time 100"
    _, recs = run(logdir, name, "none", [["learn", M], ["cmd", age], ["gone"]])
    assert by_vlan(recs[0]["rows"]["bridge"]) == {
        100: ("p1", False, False, False, False)
    }
    assert recs[-1]["rows"]["bridge"] == []


# The rows a read may find: zebra's own, another writer's, halves of a pair.
SW = "bridge fdb replace %s dev " % M
FOUND_ROWS = {
    "none": [],
    "own": [["local_add"]],
    "accessP1": [["access", "p1"]],
    "accessP1inactive": [["access", "p1", False, True, True]],
    "accessP2": [["access", "p2"]],
    "accessP1sticky": [["access", "p1", True]],
    "stickyA": [["dev_add", True, "A"], ["br_add", True, "A"]],
    "extA": [["dev_add", False, "A"], ["br_add", False, "A"]],
    "stickyB": [["dev_add", True, "B"], ["br_add", True, "B"]],
    "extB": [["dev_add", False, "B"], ["br_add", False, "B"]],
    "stickyNH10": [["dev_add", True, 10], ["br_add", True, 10]],
    "extNH10": [["dev_add", False, 10], ["br_add", False, 10]],
    "extNH11": [["dev_add", False, 11], ["br_add", False, 11]],
    "learnedP1": [["learn", M]],
    "staticP1": [["cmd", SW + "p1 master static vlan 100"]],
    "staticVxlan": [
        ["cmd", SW + "vxlan0 master static vlan 100"],
        ["cmd", SW + "vxlan0 self static dst 10.0.0.9 src_vni 100"],
    ],
    "extOverOwn": [["local_add"], ["dev_add", False, "A"], ["br_add", False, "A"]],
    "deviceOnly": [["dev_add", True, "A"]],
    "bridgeOnly": [["br_add", True, "A"]],
    # a second address for a unicast MAC: the device ignores it, but the row
    # is no longer sticky
    "secondAddress": [
        ["dev_add", True, "A"],
        [
            "cmd",
            "bridge fdb append %s dev vxlan0 self static dst 10.0.0.7 src_vni 100" % M,
        ],
    ],
}


def vxlan(dst, sticky):
    return {"want": "vxlan", "dst": dst, "sticky": sticky}


WISHES = {
    "none": {"want": "none"},
    "own": {"want": "own"},
    "accessP1": {"want": "access", "port": "p1"},
    "accessP1inactive": {"want": "access", "port": "p1", "inactive": True},
    "accessP2": {"want": "access", "port": "p2"},
    "accessP1sticky": {"want": "access", "port": "p1", "sticky": True},
    "stickyA": vxlan("A", True),
    "extA": vxlan("A", False),
    "stickyB": vxlan("B", True),
    "extB": vxlan("B", False),
    "stickyNH10": vxlan(10, True),
    "extNH10": vxlan(10, False),
    "extNH11": vxlan(11, False),
    "learn": {"want": "learn"},
    "unlearn": {"want": "learn", "unlearn": True},
}


def arow(r):
    "A bridge row with its activity bits."
    return brow(r) + (r["notify"], r["inactive"])


def both(rs):
    return ([arow(r) for r in rs["bridge"]], [drow(r) for r in rs["device"]])


def wished(name):
    "The rows of a wish, as (bridge rows, device rows)."
    w = WISHES[name]
    sticky, idle = w.get("sticky", False), (False, False)
    if w["want"] == "own":
        return ([BR_LOCAL + idle], [])
    if w["want"] == "access":
        act = (True, w.get("inactive", False))
        return ([(w["port"], False, sticky, True, False) + act], [])
    if w["want"] == "vxlan":
        dst = {"A": A, "B": B}.get(w["dst"], w["dst"])
        return ([(VX_STICKY if sticky else VX_EXT) + idle], [(dst, sticky, not sticky)])
    return ([], [])


def expected(found, before, wish):
    "The rows after a wish: exactly its own, with the exceptions below."
    want = WISHES[wish]["want"]
    bridge, device = wished(wish)
    # another writer's device row, without a mark, stays where none is wished
    device = device or [d for d in before[1] if not (d[1] or d[2])]
    # an access row that stays one keeps "inactive": a put does not clear it
    if found == "accessP1inactive" and want == "access":
        bridge = [bridge[0][:-1] + (True,)]
    if want in ("none", "learn"):
        # a row that is not zebra's stays, unlearn takes it from an access port
        if found in ("staticP1", "learnedP1") and wish != "unlearn":
            bridge = before[0]
        if found == "staticVxlan":
            bridge = before[0]
        # the kernel's own learning: its row ages from now on
        if wish == "learn" and found.startswith("access"):
            bridge = [(before[0][0][0],) + (False,) * 6]
        if want == "learn" and found == "own":
            bridge = before[0]
    return bridge, device


@pytest.mark.parametrize("found", list(FOUND_ROWS))
def test_wish_over_found_rows(logdir, found):
    "Each wish over one kind of found rows: read, compared, written."
    make, steps = FOUND_ROWS[found], []
    for w in WISHES.values():
        steps += [["wipe"]] + make + [["rows"], ["set", w], ["set", w]]
    _, recs = run(logdir, "wish-over-%s" % found, "none", steps)
    n, bad = len(make) + 4, []
    for i, wish in enumerate(WISHES):
        old, rec, again = recs[i * n + n - 3 : i * n + n]
        before, after = both(old["rows"]), both(rec["rows"])
        assert bool(before[0] or before[1]) == bool(make), before
        what = "%s: before %s, sent %s, after %s" % (wish, before, rec["sent"], after)
        logger.info("%s", what)
        # create only is refused by a device row without a bridge row
        if any(e for s, e in rec["sent"] if s != "create both"):
            bad.append("refused: " + what)
        if after != expected(found, before, wish):
            bad.append("%s, expected %s" % (what, expected(found, before, wish)))
        gone = [r for r in rec["ntf"] if r["msg"] == "DEL"]
        if any(r["dev"] in ("p1", "p2") for r in gone) and WISHES[wish]["want"] in (
            "access",
            "vxlan",
        ):
            bad.append("an access port lost the MAC: %s, told %s" % (what, gone))
        # a put tells no delete of what it replaced
        dels = len([1 for s, e in rec["sent"] if "delete" in s and not e])
        if len(gone) != dels:
            bad.append("%d deletes told: %s, told %s" % (len(gone), what, gone))
        if again["sent"] or again["ntf"]:
            bad.append("written again: %s: %s" % (what, again["sent"]))
    assert not bad, "\n".join(bad)


@pytest.mark.parametrize("found", list(FOUND_ROWS))
def test_create_only_over_found_rows(logdir, found):
    "One message for both rows, create only, without a read before it."
    make, steps, bad = FOUND_ROWS[found], [], []
    names = [w for w in WISHES if WISHES[w]["want"] == "vxlan"]
    for w in names:
        steps += [["wipe"]] + make + [["rows"], ["create", WISHES[w]]]
    _, recs = run(logdir, "create-over-%s" % found, "none", steps)
    n = len(make) + 3
    for i, wish in enumerate(names):
        old, rec = recs[i * n + n - 2 : i * n + n]
        before, after = both(old["rows"]), both(rec["rows"])
        bridge, device = wished(wish)
        err = EEXIST if before[1] else 0
        if before[0] and WISHES[wish]["sticky"]:
            # obeyed: nothing changes
            err, (bridge, device) = EEXIST, before
        elif before[0]:
            # ignored: the row moves and keeps its marks, "ext" is added
            row = before[0][0]
            bridge = [("vxlan0",) + row[1:4] + (True,) + row[5:]]
        device = before[1] or device
        if (rec["errno"], after) != (err, (bridge, device)):
            bad.append(
                "%s: before %s, errno %s, after %s, expected %s %s"
                % (wish, before, rec["errno"], after, err, (bridge, device))
            )
    assert not bad, "\n".join(bad)


@pytest.mark.parametrize("sticky", [False, True])
@pytest.mark.parametrize("found", ["none", "own", "accessP1", "extA", "stickyNH10"])
def test_refused_device_row(logdir, found, sticky):
    """A device row to a group that does not exist. One message for both
    rows leaves the bridge row on the VXLAN port. A set step leaves
    neither row on the VXLAN device, also not the device row that the
    refused put was to replace."""
    make, wish = FOUND_ROWS[found], vxlan(99, sticky)
    name = "refused-%s-%s" % (found, sticky)
    steps = make + [["rows"], ["set", wish], ["wipe"], ["create", wish]]
    _, recs = run(logdir, name, "none", steps)
    old, rec, _, one = recs[len(make) :]
    before, after = both(old["rows"]), both(rec["rows"])
    # the refusal comes before a row on another port is touched
    bridge = [r for r in before[0] if r[0] != "vxlan0"]
    assert after == (bridge, []), "%s: sent %s" % (name, rec["sent"])
    assert [e for s, e in rec["sent"] if s == "device put"] == [EINVAL], rec["sent"]
    if found == "stickyNH10" and sticky:
        # a group is replaced in place: the old row is still there
        assert rec["sent"] == [
            ["device put", EINVAL],
            ["bridge delete vxlan0", 0],
            ["device delete", 0],
        ]
        told = [(r["msg"], r["kind"], r["dev"]) for r in rec["ntf"]]
        assert told == [("DEL", "bridge", "vxlan0"), ("DEL", "device", "vxlan0")]
        assert rec["ntf"][1]["nh"] == 10, rec["ntf"]
    assert one["errno"] == EINVAL
    assert both(one["rows"]) == (
        [(VX_STICKY if sticky else VX_EXT) + (False, False)],
        [],
    )


FLOOD = "bridge fdb append 00:00:00:00:00:00 dev vxlan0 self dst %s src_vni 100" % B


@pytest.mark.parametrize("found", ["none", "extA", "deviceOnly", "bridgeOnly"])
def test_frame_with_half_a_pair(logdir, found):
    """Where a frame for M goes, with a flood entry to B. The VXLAN device
    looks in its own table, however the bridge came to send it there."""
    make = FOUND_ROWS[found]
    _, recs = run(
        logdir, "frame-%s" % found, "none", [["cmd", FLOOD]] + make + [["frame"]]
    )
    to = A if found in ("extA", "deviceOnly") else B
    assert recs[-1]["to"] == [[to, 100]], recs[-1]


@pytest.mark.parametrize("device", ["single", "one"])
def test_a_frame_from_the_tunnel_is_not_sent_back(logdir, device):
    """A frame for M comes in by the VXLAN port. With M's row on an access port
    it goes there. With both rows at a group the bridge does not send it out by
    the port that it came in by, a frame of a host here goes to the group."""
    away = [
        ["cmd", "bridge fdb replace %s dev vxlan0 self extern_learn nhid 10" % M]
        if device == "one"
        else ["dev_add", False, 10],
        ["br_add", False, 10],
    ]
    flood = FLOOD if device == "single" else FLOOD.replace(" src_vni 100", "")
    steps = [["cmd", flood], ["access", "p1"], ["came_in"], ["wipe"]]
    steps += away + [["frame"], ["came_in"]]
    _, recs = run(logdir, "came-in-%s" % device, "none", steps, device)
    here, sent, there = recs[2], recs[-2], recs[-1]
    assert (here["ports"], here["to"]) == (["h1"], []), here
    assert [to for to, _ in sent["to"]] == [A], sent
    assert (there["ports"], there["to"]) == ([], []), there


# The device's row alone, on each form of VXLAN device. A row is (VTEP or
# group, "sticky" or "ext" or the state of a row without a mark).
DEVICES = {
    "single": ("10.0.0.2", "10.0.0.3", 100),
    "one": ("10.0.0.2", "10.0.0.3", None),
    "single6": ("2001:db8::2", "2001:db8::3", 100),
    "one6": ("2001:db8::2", "2001:db8::3", None),
}


def alone(device, steps, recs):
    """[errno, messages, rows] of each step. Every row and message names its
    VNI on a device for several and does not on one for a single VNI, and
    names no other port, VNI or link than the device has."""
    a, b, vni = DEVICES[device.partition("-")[0]]
    names, out = {a: "A", b: "B"}, []

    def short(r):
        assert r.get("vni") == vni, r
        assert not {"port", "to_vni", "via"} & set(r), r
        mark = [m for m in ("sticky", "ext") if r[m]]
        kind = mark[0] if mark else "static" if r["static"] else "dynamic"
        assert r["static"] == (kind in ("sticky", "static")), r
        to = r.get("dst", r.get("nh"))
        return (names.get(to, to), kind)

    for step, rec in zip(steps, recs):
        assert rec["rows"]["bridge"] == [], rec
        told = [(r["msg"], short(r)) for r in rec["ntf"]]
        got = [rec.get("errno", rec.get("rc")), told]
        rows_ = [short(r) for r in rec["rows"]["device"]]
        if step == ["vread"]:
            got = [None, [("READ", short(r)) for r in rec["answer"]]]
        out.append(got + [rows_])
    return out


def alone_run(logdir, name, device, table):
    """table: (step, errno, messages, the row afterwards or None)."""
    steps = [list(row[0]) for row in table]
    _, recs = run(logdir, "%s-%s" % (name, device), "none", steps, device)
    bad = []
    for (step, err, told, row), got in zip(table, alone(device, steps, recs)):
        want = [err, told, [row] if row else []]
        if got != want:
            bad.append("%s: %s, expected %s" % (step, got, want))
    assert not bad, "\n".join(bad)


@pytest.mark.parametrize("device", list(DEVICES))
def test_device_row_alone(logdir, device):
    """Create only takes an empty key and changes nothing on any other. A
    delete without a destination takes the row, whatever is in it, one that
    names another destination takes nothing and says success. An address is
    put over an address and a group over a group, a group over an address is
    refused, an address over a group says success and changes nothing."""
    ext_a, ext_b = ("A", "ext"), ("B", "ext")
    st10, st11 = (10, "sticky"), (11, "sticky")
    table = [
        (["dev", "delete"], ENOENT, [], None),
        (["dev", "create", "A"], 0, [("NEW", ext_a)], ext_a),
        (["vread"], None, [("READ", ext_a)], ext_a),
        (["dev", "create", "A"], EEXIST, [], ext_a),
        (["dev", "create", "B"], EEXIST, [], ext_a),
        (["dev", "create", 10], EEXIST, [], ext_a),
        (["dev", "put", "B"], 0, [("NEW", ext_b)], ext_b),
        (["dev", "delete", "A"], 0, [], ext_b),
        (["dev", "put", 10], EOPNOTSUPP, [], ext_b),
        (["dev", "delete"], 0, [("DEL", ext_b)], None),
        (["dev", "create", 99], EINVAL, [], None),
        (["dev", "create", 10, True], 0, [("NEW", st10)], st10),
        (["vread"], None, [("READ", st10)], st10),
        (["dev", "create", "A"], EEXIST, [], st10),
        (["dev", "put", "A"], 0, [], st10),
        (["dev", "put", 11, True], 0, [("NEW", st11)], st11),
        (["dev", "put", 11], 0, [], st11),
        (["dev", "delete", "A"], 0, [], st11),
        (["dev", "delete"], 0, [("DEL", st11)], None),
        (["dev", "delete"], ENOENT, [], None),
    ]
    alone_run(logdir, "alone", device, table)


@pytest.mark.parametrize("device", ["single", "one"])
def test_device_row_alone_across_events(logdir, device):
    """A device that goes down loses a row that is not sticky, with a
    message, and takes new ones while it is down. A group that goes takes
    its rows without a message."""
    ext, st, g10, g11 = ("A", "ext"), ("A", "sticky"), (10, "ext"), (11, "ext")
    up, down = (["cmd", "ip link set vxlan0 " + s] for s in ("up", "down"))
    table = [
        (["dev", "create", "A"], 0, [("NEW", ext)], ext),
        (down, 0, [("DEL", ext)], None),
        (["dev", "create", "A"], 0, [("NEW", ext)], ext),
        (up, 0, [], ext),
        (["dev", "delete"], 0, [("DEL", ext)], None),
        (["dev", "create", "A", True], 0, [("NEW", st)], st),
        (down, 0, [], st),
        (up, 0, [], st),
        (["dev", "delete"], 0, [("DEL", st)], None),
        (["dev", "create", 10], 0, [("NEW", g10)], g10),
        (["cmd", "ip nexthop del id 10"], 0, [], None),
        (["dev", "create", 11], 0, [("NEW", g11)], g11),
        (["dev", "delete"], 0, [("DEL", g11)], None),
    ]
    alone_run(logdir, "alone-events", device, table)


@pytest.mark.parametrize("device", ["single", "one"])
def test_device_row_alone_over_a_foreign_row(logdir, device):
    """A row without zebra's mark. Create only leaves it. A put of the same
    address says success and gives it no mark. A delete without a
    destination takes it."""
    add = "bridge fdb add %s dev vxlan0 self dst 10.0.0.2 src_vni 100 " % M
    static, dynamic = ("A", "static"), ("A", "dynamic")
    table = [
        (["cmd", add + "static"], 0, [("NEW", static)], static),
        (["dev", "create", "A"], EEXIST, [], static),
        (["dev", "put", "A"], 0, [], static),
        (["dev", "delete"], 0, [("DEL", static)], None),
        (["cmd", add + "dynamic"], 0, [("NEW", dynamic)], dynamic),
        (["dev", "create", "B"], EEXIST, [], dynamic),
        (["dev", "delete"], 0, [("DEL", dynamic)], None),
    ]
    alone_run(logdir, "alone-foreign", device, table)


@pytest.mark.parametrize("device", ["single", "one"])
def test_device_read_names_port_vni_and_link(logdir, device):
    "A row with a port, a VNI and a link of its own: the read has all three."
    add = "bridge fdb add %s dev vxlan0 self dst 10.0.0.2 src_vni 100" % M
    steps = [["cmd", add + " port 4790 vni 200 via und"], ["vread"], ["dev", "delete"]]
    _, recs = run(logdir, "alone-other-%s" % device, "none", steps, device)
    (row,) = recs[1]["answer"]
    assert (row["port"], row["to_vni"], row["via"]) == (4790, 200, "und"), row
    assert (recs[2]["errno"], recs[2]["rows"]["device"]) == (0, []), recs[2]


@pytest.mark.parametrize("device", ["single", "one"])
@pytest.mark.parametrize("extra", ["port 4790", "vni 200", "via und"])
def test_device_put_takes_a_foreign_port_vni_or_link_away(logdir, device, extra):
    """A put over a row that names another port, VNI or link gives the row a
    put on an empty key gives, for the same address and for another one."""
    add = "bridge fdb add %s dev vxlan0 self dst %s src_vni 100 dynamic extern_learn "
    steps = [["dev", "put", "A"], ["dev", "delete"]]
    for dst in ("10.0.0.2", "10.0.0.3"):
        steps += [["cmd", add % (M, dst) + extra], ["dev", "put", "A"]]
        steps += [["dev", "delete"]]
    name = "alone-extra-%s-%s" % (extra.split()[0], device)
    _, recs = run(logdir, name, "none", steps, device)
    assert [r.get("errno", r.get("rc")) for r in recs] == [0] * len(steps), recs
    ((plain,), _, *rest) = [r["rows"]["device"] for r in recs]
    for (found,), (row,), _ in (rest[:3], rest[3:]):
        assert {"port", "to_vni", "via"} & set(found), found
        assert row == plain, "over %s" % found


@pytest.mark.parametrize("device", list(DEVICES))
def test_device_create_only_refused_over_a_row(logdir, device):
    """What a create only says that no key would take. An address of the
    other family is refused for what it is, over a row too. A group that is
    missing or is none for the FDB is told on an empty key only: over a row
    the answer is that there is one. No refusal changes the row."""
    ext_a = ("A", "ext")
    table = [
        (["dev", "create", "W"], EAFNOSUPPORT, [], None),
        (["dev", "create", 99], EINVAL, [], None),
        (["dev", "create", 20], EINVAL, [], None),
        (["dev", "create", "A"], 0, [("NEW", ext_a)], ext_a),
        (["dev", "create", "W"], EAFNOSUPPORT, [], ext_a),
        (["dev", "create", 99], EEXIST, [], ext_a),
        (["dev", "create", 20], EEXIST, [], ext_a),
    ]
    alone_run(logdir, "alone-refused", device, table)


@pytest.mark.parametrize("device", ["single", "one"])
def test_device_create_only_on_a_full_device(logdir, device):
    "A full device refuses a new MAC and names the row of one it has."
    ext_a = ("A", "ext")
    other = "bridge fdb %s 00:00:5e:00:02:03 dev vxlan0 self dst 10.0.0.2 src_vni 100"
    table = [
        (["cmd", other % "add"], 0, [], None),
        (["dev", "create", "A"], ENOSPC, [], None),
        (["cmd", other % "del"], 0, [], None),
        (["dev", "create", "A"], 0, [("NEW", ext_a)], ext_a),
        (["dev", "create", "B"], EEXIST, [], ext_a),
    ]
    alone_run(logdir, "alone-full", device + "-full", table)


@pytest.mark.parametrize("device", ["single", "one"])
def test_device_delete_alone_keeps_the_bridge_row(logdir, device):
    """The two rows go one by one. The delete for both rows stops at a
    bridge without the row on this port, and the device keeps its own."""
    steps = [
        ["rem_add", False, "A"],
        ["dev", "delete"],
        ["dev", "create", "A"],
        ["br_del"],
        ["rem_del"],
        ["dev", "delete"],
    ]
    _, recs = run(logdir, "alone-both-%s" % device, "none", steps, device)
    got = [
        (r["errno"], len(r["rows"]["bridge"]), len(r["rows"]["device"])) for r in recs
    ]
    assert got == [
        (0, 1, 1),
        (0, 1, 0),
        (0, 1, 1),
        (0, 0, 1),
        (ENOENT, 0, 1),
        (0, 0, 0),
    ]


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
