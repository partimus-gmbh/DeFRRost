#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What becomes of the bridge's row of a MAC when time passes, when its host
speaks, and when the bridge has no VLAN filtering. No daemon runs: every case
is fdbbrx.py in a fresh network namespace, on a single VXLAN device with a
VLAN tunnel mapping and on one VXLAN device for each VNI.

- A row with activity tracking that is not static ages like a learned one. It
  stays while its host talks, without a message, and its end is told with the
  tracking. A static one never ages: the kernel tells once that it is
  inactive, and once more when the host is back.
- The tracking stays with the row when the host moves to another port, and
  under a write that says ext_learn, also one that asks for none. It goes
  with the row alone: when the row is deleted and written again, a host that
  speaks has a row without it.
- A write that is not static is refused while the port is down or its VLAN
  has left it, a static one only for the VLAN. The old row stays. A delete is
  taken in both cases.
- A static write takes "sticky" away. One over an equal row is told again.
- A delete that names no VLAN takes the rows of each VLAN of its port, also
  while the bridge filters.
- Without filtering a write that names no VLAN makes a row that names none and
  a copy in each VLAN of the port, and a delete takes all of them on its port,
  also where only a copy is left. A frame makes, moves and refreshes the row
  without a VLAN alone. So the copy of a host that talks ages, and tells its
  VLAN. Frames follow the row without a VLAN. When filtering is on, they
  follow the copy, also one that was left on the host's old port.
- The bridge's own entry takes the place of any row in one step, and a sticky
  row on a port that of the own entry. ext_learn of the row before stays on
  both. The put is refused while the bridge has not the VLAN, and the row
  before stays. An own entry stays when the VLAN leaves the bridge.
- Without filtering the own entry has a copy in each VLAN of the bridge.
  Filtering on or off tells nothing and changes none. A delete that names no
  VLAN takes them all, also while the bridge filters.
- The kernel makes the own entry of the bridge's address. Once deleted, the
  bridge gets no frame for its address until the entry is put back, or the
  address is another one for a moment.
"""

import json
import os
import subprocess
import sys
from errno import EINVAL, ENOENT, EPERM

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topolog import get_test_logdir, logger

TRACKED, STATIC = ["notify"], ["static", "notify"]
# as a writer that knows of no activity tracking sends it
EXT = ["ext", "bare"]
AGEING = ["cmd", "ip link set br0 type bridge ageing_time 200"]
FILTER = "ip link set br0 type bridge vlan_filtering %d"
# a peer's MAC that does not move, and one that does
PEER_STICKY, PEER = ["static", "sticky", "bare"], EXT
ON_BRIDGE = "bridge vlan %s vid %d dev br0 self"
ADDRESS = "ip link set br0 address %s"
M, BR0 = "00:00:5e:00:02:02", "02:00:00:00:00:01"

# The steps, each with its answer (the errno, or where frames go), what the
# kernel told, and the rows after it. None: as before the step.
CASES = {
    "tracked, silent": [
        (["put", "p1", TRACKED], 0, ["NEW p1 100 notify"], ["p1 100 notify"]),
        (AGEING, None, [], None),
        (["silent"], None, ["DEL p1 100 notify"], []),
    ],
    "tracked, talks": [
        (["put", "p1", TRACKED], 0, ["NEW p1 100 notify"], ["p1 100 notify"]),
        (AGEING, None, [], None),
        (["talk", "h1", 7], None, [], None),
        (["silent"], None, ["DEL p1 100 notify"], []),
    ],
    "static, silent": [
        (
            ["put", "p1", STATIC],
            0,
            ["NEW p1 100 static notify"],
            ["p1 100 static notify"],
        ),
        (AGEING, None, [], None),
        (
            ["silent"],
            None,
            ["NEW p1 100 static notify inactive"],
            ["p1 100 static notify inactive"],
        ),
        (
            ["speak", "h1"],
            None,
            ["NEW p1 100 static notify"],
            ["p1 100 static notify"],
        ),
    ],
    "static, then tracked": [
        (
            ["put", "p1", STATIC],
            0,
            ["NEW p1 100 static notify"],
            ["p1 100 static notify"],
        ),
        (["put", "p1", TRACKED], 0, ["NEW p1 100 notify"], ["p1 100 notify"]),
        (AGEING, None, [], None),
        (["silent"], None, ["DEL p1 100 notify"], []),
    ],
    "learned, silent": [
        (["speak", "h1"], None, ["NEW p1 100"], ["p1 100"]),
        (AGEING, None, [], None),
        (["silent"], None, ["DEL p1 100"], []),
    ],
    "tracked, moves": [
        (["put", "p1", TRACKED], 0, ["NEW p1 100 notify"], ["p1 100 notify"]),
        (["speak", "h2"], None, ["NEW p2 100 notify"], ["p2 100 notify"]),
        (["speak", "h1"], None, ["NEW p1 100 notify"], ["p1 100 notify"]),
    ],
    "static, moves": [
        (
            ["put", "p1", STATIC],
            0,
            ["NEW p1 100 static notify"],
            ["p1 100 static notify"],
        ),
        (
            ["speak", "h2"],
            None,
            ["NEW p2 100 static notify"],
            ["p2 100 static notify"],
        ),
    ],
    "tracked under ext_learn": [
        (["put", "p1", TRACKED], 0, ["NEW p1 100 notify"], ["p1 100 notify"]),
        (
            ["put", "vxlan0", EXT],
            0,
            ["NEW vxlan0 100 ext notify"],
            ["vxlan0 100 ext notify"],
        ),
        (["speak", "h1"], None, ["NEW p1 100 notify"], ["p1 100 notify"]),
    ],
    "tracked under ext_learn without tracking": [
        (["put", "p1", TRACKED], 0, ["NEW p1 100 notify"], ["p1 100 notify"]),
        (
            ["put", "vxlan0", ["ext"]],
            0,
            ["NEW vxlan0 100 ext notify"],
            ["vxlan0 100 ext notify"],
        ),
    ],
    "static, then deleted on the VXLAN port": [
        (
            ["put", "p1", STATIC],
            0,
            ["NEW p1 100 static notify"],
            ["p1 100 static notify"],
        ),
        (
            ["put", "vxlan0", EXT],
            0,
            ["NEW vxlan0 100 static ext notify"],
            ["vxlan0 100 static ext notify"],
        ),
        (["delete", "vxlan0"], 0, ["DEL vxlan0 100 static ext notify"], []),
        (["put", "vxlan0", EXT], 0, ["NEW vxlan0 100 ext"], ["vxlan0 100 ext"]),
        (["speak", "h1"], None, ["NEW p1 100"], ["p1 100"]),
    ],
    "learned, taken and given back": [
        (["speak", "h1"], None, ["NEW p1 100"], ["p1 100"]),
        (["put", "vxlan0", EXT], 0, ["NEW vxlan0 100 ext"], ["vxlan0 100 ext"]),
        (["delete", "p1"], ENOENT, [], None),
        (["delete", "vxlan0"], 0, ["DEL vxlan0 100 ext"], []),
        (["put", "p1", TRACKED], 0, ["NEW p1 100 notify"], ["p1 100 notify"]),
        (["speak", "h1"], None, [], None),
    ],
    "sticky, then static": [
        (
            ["put", "p1", ["static", "sticky", "bare"]],
            0,
            ["NEW p1 100 static sticky"],
            ["p1 100 static sticky"],
        ),
        (["speak", "h2"], None, [], None),
        (
            ["put", "p1", STATIC],
            0,
            ["NEW p1 100 static notify"],
            ["p1 100 static notify"],
        ),
    ],
    "port down": [
        (
            ["put", "p1", STATIC],
            0,
            ["NEW p1 100 static notify"],
            ["p1 100 static notify"],
        ),
        (["cmd", "ip link set p1 down"], None, [], None),
        (["put", "p1", TRACKED], EPERM, [], None),
        (["put", "p1", STATIC], 0, ["NEW p1 100 static notify"], None),
        (["delete", "p1"], 0, ["DEL p1 100 static notify"], []),
    ],
    "VLAN gone from the port": [
        (
            ["put", "p1", STATIC],
            0,
            ["NEW p1 100 static notify"],
            ["p1 100 static notify"],
        ),
        (["cmd", "bridge vlan del dev p1 vid 100"], None, [], None),
        (["put", "p1", TRACKED], EINVAL, [], None),
        (["put", "p1", STATIC], EINVAL, [], None),
        (["delete", "p1"], 0, ["DEL p1 100 static notify"], []),
    ],
    "a delete without a VLAN": [
        (
            ["put", "p1", STATIC],
            0,
            ["NEW p1 100 static notify"],
            ["p1 100 static notify"],
        ),
        (["cmd", "bridge vlan add dev p1 vid 200"], None, [], None),
        (
            ["put", "p1", STATIC, 200],
            0,
            ["NEW p1 200 static notify"],
            ["p1 100 static notify", "p1 200 static notify"],
        ),
        (["delete", "p2", 0], ENOENT, [], None),
        (
            ["delete", "p1", 0],
            0,
            ["DEL p1 100 static notify", "DEL p1 200 static notify"],
            [],
        ),
    ],
    "no filtering, on the VXLAN port": [
        (["cmd", FILTER % 0], None, [], []),
        (
            ["put", "vxlan0", EXT, 0],
            0,
            ["NEW vxlan0 - ext", "NEW vxlan0 100 ext"],
            ["vxlan0 - ext", "vxlan0 100 ext"],
        ),
        (["speak", "h1"], None, ["NEW p1 -"], ["p1 -", "vxlan0 100 ext"]),
        (["delete", "vxlan0", 0], 0, ["DEL vxlan0 100 ext"], ["p1 -"]),
        (["delete", "vxlan0", 0], ENOENT, [], None),
    ],
    "no filtering, the copy ages": [
        (["cmd", FILTER % 0], None, [], []),
        (
            ["put", "p1", TRACKED, 0],
            0,
            ["NEW p1 - notify", "NEW p1 100 notify"],
            ["p1 - notify", "p1 100 notify"],
        ),
        (AGEING, None, [], None),
        (["talk", "h1", 7], None, ["DEL p1 100 notify"], ["p1 - notify"]),
        (["silent"], None, ["DEL p1 - notify"], []),
    ],
    "no filtering, learned": [
        (["cmd", FILTER % 0], None, [], []),
        (["speak", "h1"], None, ["NEW p1 -"], ["p1 -"]),
        (AGEING, None, [], None),
        (["silent"], None, ["DEL p1 -"], []),
    ],
    "no filtering, a copy on the old port": [
        (["cmd", FILTER % 0], None, [], []),
        (
            ["put", "p1", STATIC, 0],
            0,
            ["NEW p1 - static notify", "NEW p1 100 static notify"],
            ["p1 - static notify", "p1 100 static notify"],
        ),
        (
            ["speak", "h2"],
            None,
            ["NEW p2 - static notify"],
            ["p1 100 static notify", "p2 - static notify"],
        ),
        (["goes"], ["h2"], [], None),
        (["cmd", FILTER % 1], None, [], None),
        (["goes"], ["h1"], [], None),
        (["delete", "p1"], 0, ["DEL p1 100 static notify"], ["p2 - static notify"]),
        (["goes"], ["h1", "h2"], [], None),
    ],
    "own, over a peer's rows": [
        (
            ["put", "vxlan0", PEER_STICKY],
            0,
            ["NEW vxlan0 100 static sticky"],
            ["vxlan0 100 static sticky"],
        ),
        (["own"], 0, ["NEW br0 100 local"], ["br0 100 local"]),
        (["own"], 0, [], None),
        (
            ["put", "vxlan0", PEER_STICKY],
            0,
            ["NEW vxlan0 100 static sticky"],
            ["vxlan0 100 static sticky"],
        ),
        (["disown"], ENOENT, [], None),
        (["delete", "vxlan0"], 0, ["DEL vxlan0 100 static sticky"], []),
        (["put", "vxlan0", PEER], 0, ["NEW vxlan0 100 ext"], ["vxlan0 100 ext"]),
        (["own"], 0, ["NEW br0 100 local ext"], ["br0 100 local ext"]),
        (
            ["put", "vxlan0", PEER_STICKY],
            0,
            ["NEW vxlan0 100 static sticky ext"],
            ["vxlan0 100 static sticky ext"],
        ),
    ],
    "own, the bridge has not the VLAN": [
        (["cmd", ON_BRIDGE % ("del", 100)], None, [], []),
        (["own"], EINVAL, [], []),
        (["speak", "h1"], None, ["NEW p1 100"], ["p1 100"]),
        (["own"], EINVAL, [], None),
        (
            ["put", "vxlan0", PEER_STICKY],
            0,
            ["NEW vxlan0 100 static sticky"],
            ["vxlan0 100 static sticky"],
        ),
        (["own"], EINVAL, [], None),
        (["cmd", ON_BRIDGE % ("add", 100)], None, [], None),
        (["own"], 0, ["NEW br0 100 local"], ["br0 100 local"]),
        (["cmd", ON_BRIDGE % ("del", 100)], None, [], None),
        (["own"], EINVAL, [], None),
        (["disown"], 0, ["DEL br0 100 local"], []),
    ],
    "own, filtering switched": [
        (["cmd", ON_BRIDGE % ("add", 200)], None, [], []),
        (["cmd", FILTER % 0], None, [], []),
        (
            ["own", 0],
            0,
            ["NEW br0 - local", "NEW br0 100 local", "NEW br0 200 local"],
            ["br0 - local", "br0 100 local", "br0 200 local"],
        ),
        (["cmd", FILTER % 1], None, [], None),
        (["disown"], 0, ["DEL br0 100 local"], ["br0 - local", "br0 200 local"]),
        (
            ["own"],
            0,
            ["NEW br0 100 local"],
            ["br0 - local", "br0 100 local"] + ["br0 200 local"],
        ),
        (
            ["disown", 0],
            0,
            ["DEL br0 - local", "DEL br0 100 local", "DEL br0 200 local"],
            [],
        ),
        (["disown", 0], ENOENT, [], None),
    ],
    "own, the bridge's address": [
        (["up"], [], [], []),
        (
            ["cmd", ADDRESS % M],
            None,
            ["NEW br0 - local", "NEW br0 100 local"],
            ["br0 - local", "br0 100 local"],
        ),
        (["up"], ["br0"], [], None),
        (["disown"], 0, ["DEL br0 100 local"], ["br0 - local"]),
        (["up"], [], [], None),
        (["cmd", ADDRESS % M], None, [], None),
        (["up"], [], [], None),
        (["own"], 0, ["NEW br0 100 local"], ["br0 - local", "br0 100 local"]),
        (["up"], ["br0"], [], None),
        (["disown"], 0, ["DEL br0 100 local"], ["br0 - local"]),
        (["cmd", ADDRESS % BR0], None, ["DEL br0 - local"], []),
        (
            ["cmd", ADDRESS % M],
            None,
            ["NEW br0 - local", "NEW br0 100 local"],
            ["br0 - local", "br0 100 local"],
        ),
        (["up"], ["br0"], [], None),
    ],
}


@pytest.fixture(scope="module")
def logdir(pytestconfig):
    d = os.path.join(pytestconfig.option.rundir, get_test_logdir())
    os.makedirs(d, exist_ok=True)
    return d


@pytest.mark.parametrize("device", ["single", "one"])
@pytest.mark.parametrize("name", list(CASES))
def test_bridge_row(logdir, name, device):
    "Each step's answer, messages and rows."
    at = list(CASES).index(name)
    ns = "fdbbr%d-%d-%s" % (os.getpid(), at, device)
    prog = json.dumps([step for step, _, _, _ in CASES[name]])
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        p = subprocess.run(
            ["ip", "netns", "exec", ns, sys.executable, "-I"]
            + [os.path.join(CWD, "fdbbrx.py"), prog, device],
            capture_output=True,
            text=True,
            timeout=60,
        )
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)
    assert p.returncode == 0, "%s: %s" % (name, p.stderr)
    res = json.loads(p.stdout)
    with open(os.path.join(logdir, "bridge-row-%d-%s.json" % (at, device)), "w") as f:
        json.dump(res, f, indent=1)
    logger.info("%s on %s: %s", name, res["kernel"], json.dumps(res["steps"]))

    rows = []
    for (step, answer, told, after), got in zip(CASES[name], res["steps"]):
        rows = rows if after is None else after
        assert (got.get("errno", got.get("goes")), got["told"], got["rows"]) == (
            answer,
            told,
            rows,
        ), "%s: %s" % (name, step)
