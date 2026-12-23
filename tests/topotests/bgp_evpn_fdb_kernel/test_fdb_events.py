#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Which FDB rows the kernel drops when a VLAN leaves a port of a bridge, a
port leaves or goes down, or the bridge goes down, and what happens to the
others when it is back. No daemon runs: every case is fdbevx.py in a fresh
network namespace, with one row of each kind at once, on a single VXLAN
device with a VLAN tunnel mapping (with and without a VNI filter) and on
one VXLAN device for each VNI.

- A VLAN that leaves a port takes the port's rows of that VLAN without a
  mark along: what the kernel learned and what a writer added as dynamic,
  also with activity tracking. Rows with "static", "local" or "ext_learn" stay, so the
  rows of remote, synchronized and gateway MACs stay. Meanwhile a frame for such a MAC is dropped and not flooded, and a
  write of the row is refused. When the VLAN is back the row is used again.
- A VLAN that leaves the bridge itself, or its tunnel mapping, takes no
  row. A port that leaves the bridge takes all its bridge rows.
- A port or a bridge that goes down takes the bridge rows without a mark.
  A VXLAN device that goes down also drops its own rows without "static" or
  "local": zebra's remote MACs that are not sticky. Their bridge rows stay,
  and frames for them go to the flood entry when the device is up again.
- Each row that goes is told once, a bridge row with its VLAN, a device row
  without one. A row that stays is not told.
- A delete is told before the message about the VLAN that left. When a port
  goes down it is told behind the port's new state. When a port leaves the
  bridge, rows without a mark are told before the port's end in the bridge
  and the others behind it. The device's own rows are told before the
  message that the device is down.
"""

import json
import os
import subprocess
import sys
from errno import EINVAL, EOPNOTSUPP, EPERM

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topolog import get_test_logdir, logger

EVENTS = [
    "vlan-leaves-vxlan",
    "vlan-leaves-access",
    "vlan-leaves-bridge",
    "vlan-leaves-all",
    "mapping-goes",
    "vxlan-leaves-bridge",
    "access-leaves-bridge",
    "vxlan-down",
    "access-down",
    "access-no-carrier",
    "bridge-down",
]
CASES = [(t, e) for t in ("single", "filter", "each") for e in EVENTS]
CASES.append(("filter", "vni-leaves-filter"))

ZEBRA_VX = {"remote", "remoteSticky", "remoteGroup", "remoteStickyGroup"}
# rows of VLAN 100 on the VXLAN port and on the access port
VX = ZEBRA_VX | {"vxDynamic", "vxStatic", "vxLocal"}
P1 = {"synced", "learned", "tracked", "static", "ext", "local"}
VLAN100 = VX | P1 | {"gateway"}
TO_A = {100: "10.0.0.2 vni 100", 200: "10.0.0.2 vni 200"}
FLOOD = {100: "10.0.0.9 vni 100", 200: "10.0.0.9 vni 200"}


def vlan(name):
    return 200 if name.endswith("200") else 100


def gone(topo, event):
    """The bridge rows and the device rows that go."""
    vx200 = set() if topo == "each" else {"remote200"}
    learned = {"learned", "tracked", "learned200"}
    return {
        "vlan-leaves-vxlan": ({"vxDynamic"}, set()),
        "vlan-leaves-access": ({"learned", "tracked"}, set()),
        "vlan-leaves-all": ({"vxDynamic", "learned", "tracked"}, set()),
        "vxlan-leaves-bridge": (VX | vx200, set()),
        "access-leaves-bridge": (P1 | {"learned200"}, set()),
        "vxlan-down": (
            {"vxDynamic"},
            {"remote", "remoteGroup", "vxDynamic"} | vx200,
        ),
        "access-down": (learned, set()),
        "access-no-carrier": (learned, set()),
        "bridge-down": (learned | {"vxDynamic"}, set()),
    }.get(event, (set(), set()))


def frames_away(topo, event, before):
    """Where a frame goes while the event stands: only what changes."""
    vx200 = set() if topo == "each" else {"remote200"}
    dropped = {
        "vlan-leaves-vxlan": VX - {"vxDynamic", "vxLocal"},
        "vlan-leaves-access": {"synced", "static", "ext"},
        "vlan-leaves-bridge": {"gateway", "vxLocal", "local"},
        "vlan-leaves-all": VLAN100,
        "mapping-goes": VX - {"vxLocal"} if topo != "each" else set(),
        "vxlan-down": (VX | vx200) - {"vxDynamic", "vxLocal"},
        "access-down": {"synced", "static", "ext"},
        "access-no-carrier": {"synced", "static", "ext"},
        "bridge-down": set(before),
    }.get(event, set())
    out = {name: [] for name in dropped}
    if event == "mapping-goes" and topo == "each":
        # the port still carries the VLAN, but no longer untagged
        out = {n: [TO_A[100] + " tagged"] for n in VX - {"vxLocal"}}
    # a frame for a row that went is flooded to what is left
    for name in gone(topo, event)[0] - set(out):
        out[name] = [FLOOD[vlan(name)] if name in P1 | {"learned200"} else "p1"]
    return {**before, **out}


def frames_back(topo, event, before):
    """Where a frame goes when all is back and nobody wrote a row."""
    bridge, device = gone(topo, event)
    out = dict(before)
    for name in bridge | device:
        vx = name in VX | {"remote200"} and name not in device
        out[name] = [(TO_A if vx else FLOOD)[vlan(name)]]
        if name in bridge:
            out[name].append("p1")
    return out


def refused(event):
    """The errno of a write while the event stands, where it is not 0."""
    p1 = P1 - {"learned"}
    return {
        "vlan-leaves-vxlan": dict.fromkeys(VX, EINVAL),
        "vlan-leaves-access": dict.fromkeys(p1, EINVAL),
        "vlan-leaves-bridge": {"gateway": EINVAL},
        "vlan-leaves-all": dict.fromkeys(VLAN100 - {"learned"}, EINVAL),
        "access-leaves-bridge": dict.fromkeys(p1, EOPNOTSUPP),
        "vxlan-down": {"vxDynamic": EPERM},
        "access-down": {"tracked": EPERM},
        "access-no-carrier": {"tracked": EPERM},
        "bridge-down": {"vxDynamic": EPERM, "tracked": EPERM},
    }.get(event, {})


def order(event, told):
    """Each delete stands where the module's text says."""
    for i, m in enumerate(told):
        if m[0] != "DEL":
            continue
        _, half, name, port, _, _ = m
        ahead, behind = told[:i], told[i + 1 :]
        if event.startswith("vlan-leaves"):
            assert ["DELVLAN", port, 100, 100] in behind, m
            assert ["DELVLAN", port, 100, 100] not in ahead, m
        elif event.endswith("leaves-bridge"):
            end = ["LINKGONE", port, "bridge"]
            unmarked = name in ("vxDynamic", "learned", "tracked", "learned200")
            assert end in (behind if unmarked else ahead), m
        elif half == "device":
            assert ["LINK", port, "link"] in behind, m
            assert ["LINK", port, "bridge"] in behind, m
        else:
            assert ["LINK", port, "bridge"] in ahead, m


@pytest.fixture(scope="module")
def logdir(pytestconfig):
    d = os.path.join(pytestconfig.option.rundir, get_test_logdir())
    os.makedirs(d, exist_ok=True)
    return d


def run(logdir, topo, event):
    ns = "fdbev%d-%s-%d" % (os.getpid(), topo, len(event))
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        p = subprocess.run(
            ["ip", "netns", "exec", ns, sys.executable, "-I"]
            + [os.path.join(CWD, "fdbevx.py"), topo, event],
            capture_output=True,
            text=True,
            timeout=60,
        )
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)
    assert p.returncode == 0, "%s %s: %s" % (topo, event, p.stderr)
    res = json.loads(p.stdout)
    with open(os.path.join(logdir, "events-%s-%s.json" % (topo, event)), "w") as f:
        json.dump(res, f, indent=1)
    logger.info("%s %s on %s: %s", topo, event, res["kernel"], json.dumps(res["away"]))
    return res


def left(before, bridge, device):
    out = {}
    for name, halves in before.items():
        out[name] = {
            h: r
            for h, r in halves.items()
            if name not in (bridge if h == "bridge" else device)
        }
    return out


@pytest.mark.parametrize("topo, event", CASES)
def test_rows_across_event(logdir, topo, event):
    "Rows, messages, their order, writes and frames across one event."
    res = run(logdir, topo, event)
    before = res["before"]
    assert all("bridge" in halves for halves in before.values()), before
    assert {n for n, halves in before.items() if "device" in halves} == VX | {
        "remote200"
    }, before
    bridge, device = gone(topo, event)
    away, back = res["away"], res["back"]

    assert away["rows"] == left(before, bridge, device)
    want = [["DEL", "bridge", n, vlan(n)] for n in bridge]
    want += [["DEL", "device", n, None] for n in device]
    told = [[*m[:3], m[4]] for m in away["told"] if m[0] in ("NEW", "DEL")]
    assert sorted(told, key=str) == sorted(want, key=str)
    order(event, away["told"])
    assert away["goes"] == frames_away(topo, event, res["goes"])
    assert {n: e for n, e in res["put"].items() if e} == refused(event)

    # nothing comes back by itself, and what stayed is used again
    assert back["rows"] == away["rows"]
    assert not [m for m in back["told"] if m[0] in ("NEW", "DEL")], back["told"]
    assert back["goes"] == frames_back(topo, event, res["goes"])
