#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the kernel answers about the VLANs of one bridge port, and which
messages tell of a change. No daemon runs: every case is vlanx.py in a
fresh network namespace with two VLAN-aware bridges br0 and br1, the
external VXLAN device vx0 and a dummy d0 in br0.

- RTM_GETVLAN for one interface answers every VLAN of the port with its
  flags, state and VNI. A port without VLANs answers without a row and
  without an error, an interface that is no bridge port EINVAL, an index
  that is gone ENODEV. A bridge's own index answers the bridge's VLANs.
- Every change of a port's VLANs, PVID, map or state is told by at least
  one message that names the port, on the link or on the VLAN group.
  Neither group tells all of them. The exception is a bridge with
  multiple spanning trees: there a VLAN's state changes without a message.
- A port that joins a bridge tells its new master before any message
  about its VLANs there.
- An answer of several messages that a change interrupts can lack a VLAN
  nobody touched, or have one twice, or mix two bridges. The kernel does
  not mark it. The change's own message is then always there when the
  answer ends: an answer with no message behind it is whole.
- The link messages put all VLANs of a port into one attribute with a
  16-bit length. Beyond it they are wrong without an error, RTM_GETVLAN
  is not.
- A tunnel ID is any 32-bit number to the kernel, 0 and those above a VNI
  included, and a range of the answer goes over that border. Only one that
  another VLAN of the port has is refused.
- VLANs that are alike are one range of the answer, and for that the kernel
  takes a VLAN without a tunnel ID as one with 0: VNI 1 behind such a VLAN
  is lost, and 2, 3 and so on behind it. With statistics, as zebra asks,
  each VLAN is told alone and is right.
- The error of a refused or broken answer is in its end mark.

Each case writes what the kernel did to CASE.json in the test's log
directory and to the log. The answers are in it as the kernel sent them.
"""

import base64
import errno
import json
import os
import struct
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topolog import get_test_logdir, logger

PVID, UNTAGGED = 2, 4
NLMSG_DONE, RTM_NEWVLAN = 3, 112
DISABLED, LISTENING, LEARNING, FORWARDING, BLOCKING = 0, 1, 2, 3, 4
FULL = 4000

TUNNEL_ON = "bridge link set dev vx0 vlan_tunnel on"

# The kinds of messages about a port.
V, G, L = "NEWVLAN", "DELVLAN", "NEWLINK/bridge"

_runs = []


def vni_of(vid):
    return 100000 + 7 * vid


@pytest.fixture(scope="module")
def logdir(pytestconfig):
    d = os.path.join(pytestconfig.option.rundir, get_test_logdir())
    os.makedirs(d, exist_ok=True)
    return d


def run(logdir, name, steps, timeout=120):
    """The records of steps, run in a fresh namespace."""
    ns = "vlanx%d-%d" % (os.getpid(), len(_runs))
    _runs.append(name)
    cmd = ["ip", "netns", "exec", ns, sys.executable, "-I"]
    cmd += [os.path.join(CWD, "vlanx.py"), json.dumps(steps)]
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)
    assert p.returncode == 0, "vlanx %s: %s" % (name, p.stderr)
    res = json.loads(p.stdout)
    with open(os.path.join(logdir, "%s.json" % name), "w", encoding="utf-8") as f:
        json.dump(res, f)
    logger.info(
        "kernel case %s on %s: %s",
        name,
        res["kernel"],
        [json.dumps(s)[:600] for s in res["steps"]],
    )
    for s in res["steps"]:
        assert s["step"][0] != "sh" or s["rc"] == 0, "%s: %s" % (name, s)
    return res["steps"]


def about(rec, dev="vx0"):
    """The messages of a step that name dev."""
    return [n for n in rec["ntf"] if n[1] == dev]


def kinds(rec, dev="vx0"):
    return {n[0] for n in about(rec, dev)}


def vids(ans):
    return [v for r in ans["rows"] for v in range(r[0], r[1] + 1)]


def each(ans):
    """The rows of an answer with every VLAN alone."""
    return [
        [v, v, r[2], r[3], None if r[4] is None else r[4] + v - r[0]]
        for r in ans["rows"]
        for v in range(r[0], r[1] + 1)
    ]


def full(ans):
    """Whether an answer has the FULL scattered mappings and no others."""
    want = [[v, v, 0, FORWARDING, vni_of(v)] for v in range(2, FULL + 2)]
    return ans["rows"] == want


def sh(cmd):
    return ["sh", cmd]


def types(ans):
    """The type of each message of an answer, its end included."""
    return [struct.unpack_from("H", base64.b64decode(m), 4)[0] for m in ans["bytes"]]


READ = ["read", "vx0"]


def test_answer_of_a_port(logdir):
    r = run(
        logdir,
        "answer",
        [
            READ,
            sh("bridge vlan add dev vx0 vid 10"),
            sh("bridge vlan add dev vx0 vid 10 tunnel_info id 1010"),
            sh("bridge vlan add dev vx0 vid 20 pvid untagged"),
            sh("bridge vlan add dev vx0 vid 30-34"),
            sh("bridge vlan add dev vx0 vid 30-34 tunnel_info id 3000-3004"),
            sh("bridge vlan set dev vx0 vid 32 state blocking"),
            sh("bridge vlan set dev vx0 vid 33 state learning"),
            sh("bridge vlan add dev d0 vid 77"),
            READ,
            ["read", "d0"],
            ["read", "br0"],
        ],
    )
    empty = {"rows": [], "messages": 1, "errno": 0, "intr": False, "named": ["vx0"]}
    assert {k: r[0][k] for k in empty} == empty
    assert r[9]["errno"] == 0
    assert r[9]["rows"] == [
        [10, 10, 0, FORWARDING, 1010],
        [20, 20, PVID | UNTAGGED, FORWARDING, None],
        [30, 31, 0, FORWARDING, 3000],
        [32, 32, 0, BLOCKING, 3002],
        [33, 33, 0, LEARNING, 3003],
        [34, 34, 0, FORWARDING, 3004],
    ]
    assert r[10]["rows"] == [[77, 77, 0, FORWARDING, None]]
    assert (r[11]["rows"], r[11]["named"], r[11]["errno"]) == ([], ["br0"], 0)


def test_answer_of_no_port(logdir):
    r = run(
        logdir,
        "no-port",
        [
            sh("bridge vlan add dev vx0 vid 10-12"),
            sh("ip link set vx0 nomaster"),
            READ,
            sh("ip link add v1 type vrf table 5"),
            sh("ip link set vx0 master v1"),
            READ,
            ["read", "v1"],
            ["read", 9999],
        ],
    )
    for rec, want in (
        (r[2], errno.EINVAL),
        (r[5], errno.EINVAL),
        (r[6], errno.EINVAL),
        (r[7], errno.ENODEV),
    ):
        assert (rec["rows"], rec["messages"], rec["errno"]) == ([], 0, want), rec


def test_answer_to_a_plain_request(logdir):
    """The request without strict checking is about the one interface too,
    and its answer is the same. With statistics it is the same VLAN by
    VLAN."""
    r = run(
        logdir,
        "plain",
        [
            sh("bridge vlan add dev vx0 vid 10-12"),
            sh("bridge vlan add dev vx0 vid 10-12 tunnel_info id 1010-1012"),
            sh("bridge vlan add dev vx0 vid 20 pvid"),
            sh("bridge vlan add dev d0 vid 77"),
            READ,
            ["read_plain", "vx0"],
            ["fill", 2000, 100],
            READ,
            ["read_plain", "vx0"],
            sh("ip link set vx0 nomaster"),
            ["read_plain", "vx0"],
            ["read_plain", 9999],
            ["read_zebra", "vx0"],
            ["read_zebra", 9999],
            sh("ip link set vx0 master br0"),
            sh("bridge link set dev vx0 vlan_tunnel on"),
            ["read_zebra", "vx0"],
            ["fill", 2000, 100],
            sh("bridge vlan add dev vx0 vid 10-12"),
            sh("bridge vlan add dev vx0 vid 10-12 tunnel_info id 1010-1012"),
            sh("bridge vlan add dev vx0 vid 20 pvid"),
            ["read_zebra", "vx0"],
        ],
    )
    # not the number of messages: it grows with what the socket read before
    keys = ["rows", "errno", "intr", "named"]
    assert r[5]["rows"] == [
        [10, 12, 0, FORWARDING, 1010],
        [20, 20, PVID, FORWARDING, None],
    ]
    assert r[8]["messages"] > 1
    for strict, plain in ((r[4], r[5]), (r[7], r[8])):
        assert [strict[k] for k in keys] == [plain[k] for k in keys]
        assert types(plain) == [RTM_NEWVLAN] * plain["messages"] + [NLMSG_DONE]
    for rec, want in (
        (r[10], errno.EINVAL),
        (r[11], errno.ENODEV),
        (r[12], errno.EINVAL),
        (r[13], errno.ENODEV),
    ):
        assert (rec["rows"], rec["errno"], types(rec)) == ([], want, [NLMSG_DONE])
    assert (r[16]["rows"], r[16]["messages"], r[16]["errno"]) == ([], 1, 0)
    assert r[21]["rows"] == each(r[8]) and r[21]["messages"] > 1
    assert (r[21]["errno"], r[21]["intr"], r[21]["named"]) == (0, False, ["vx0"])
    assert types(r[21]) == [RTM_NEWVLAN] * r[21]["messages"] + [NLMSG_DONE]


def test_vni_1_behind_a_vlan_without_one(logdir):
    """Without statistics the VNIs 1, 2 and 3 are lost."""
    r = run(
        logdir,
        "vni-one",
        [
            sh("bridge vlan add dev vx0 vid 9-15"),
            sh("bridge vlan add dev vx0 vid 10-12 tunnel_info id 1-3"),
            sh("bridge vlan add dev vx0 vid 14 pvid"),
            ["read_plain", "vx0"],
            ["read_zebra", "vx0"],
        ],
    )
    end = [
        [13, 13, 0, FORWARDING, None],
        [14, 14, PVID, FORWARDING, None],
        [15, 15, 0, FORWARDING, None],
    ]
    assert r[4]["errno"] == 0
    assert (
        r[4]["rows"]
        == [
            [9, 9, 0, FORWARDING, None],
            [10, 10, 0, FORWARDING, 1],
            [11, 11, 0, FORWARDING, 2],
            [12, 12, 0, FORWARDING, 3],
        ]
        + end
    )
    assert r[3]["rows"] == [[9, 12, 0, FORWARDING, None]] + end


def test_answer_of_a_device_for_one_vni(logdir):
    """A device for one VNI has VLANs and no mapping, and a bridge without
    filtering keeps and tells the VLANs of its ports as well."""
    read = ["read_zebra", "vx7"]
    r = run(
        logdir,
        "one-vni",
        [
            sh("ip link add br2 type bridge"),
            sh("ip link add vx7 type vxlan id 7 dstport 4790 nolearning"),
            sh("ip link set vx7 master br2"),
            read,
            sh("ip link set br2 type bridge vlan_filtering 1"),
            sh("bridge vlan add dev vx7 vid 70 pvid untagged"),
            read,
            sh("ip link set br2 type bridge vlan_filtering 0"),
            read,
        ],
    )
    both = [
        [1, 1, UNTAGGED, FORWARDING, None],
        [70, 70, PVID | UNTAGGED, FORWARDING, None],
    ]
    assert r[3]["rows"] == [[1, 1, PVID | UNTAGGED, FORWARDING, None]]
    assert r[6]["rows"] == both and r[8]["rows"] == both


def test_tunnel_ids_that_are_no_vni(logdir):
    r = run(
        logdir,
        "tunnel-ids",
        [
            sh("bridge vlan add dev vx0 vid 10-20"),
            ["tunnel", 10, 0],
            ["tunnel", 11, 16777215],
            ["tunnel", 12, 16777216],
            ["tunnel", 13, 4294967295],
            ["tunnel", 14, 16777216],
            ["tunnel", 14, 5],
            ["tunnel", 15, 16777221],
            ["tunnel", 16, 0],
            ["read_plain", "vx0"],
            sh("bridge vlan del dev vx0 vid 2-4094"),
            sh("bridge vlan add dev vx0 vid 10-20"),
            ["tunnel", 10, 16777214, 13, 16777217],
            ["read_plain", "vx0"],
            ["read_zebra", "vx0"],
        ],
    )
    taken = errno.EEXIST
    assert [rec["errno"] for rec in r[1:9]] == [0, 0, 0, 0, taken, 0, 0, taken]
    assert r[9]["errno"] == 0
    assert r[9]["rows"] == [
        [10, 10, 0, FORWARDING, 0],
        [11, 12, 0, FORWARDING, 16777215],
        [13, 13, 0, FORWARDING, 4294967295],
        [14, 14, 0, FORWARDING, 5],
        [15, 15, 0, FORWARDING, 16777221],
        [16, 20, 0, FORWARDING, None],
    ]
    assert r[12]["errno"] == 0
    assert r[13]["rows"] == [
        [10, 13, 0, FORWARDING, 16777214],
        [14, 20, 0, FORWARDING, None],
    ]
    assert r[14]["errno"] == 0 and r[14]["rows"] == each(r[13])


def test_tunnel_switch(logdir):
    """The map goes with the port's tunnel switch, and only the link group
    tells it. Without the switch a mapping is refused."""
    refused = "! bridge vlan add dev vx0 vid 10 tunnel_info id 1010"
    r = run(
        logdir,
        "tunnel-switch",
        [
            sh("bridge vlan add dev vx0 vid 10"),
            sh("bridge vlan add dev vx0 vid 10 tunnel_info id 1010"),
            sh("bridge link set dev vx0 vlan_tunnel off"),
            READ,
            sh(refused),
            sh(TUNNEL_ON),
            READ,
        ],
    )
    assert kinds(r[2]) == {L}
    assert not r[4]["ntf"]
    for ans in (r[3], r[6]):
        assert ans["rows"] == [[10, 10, 0, FORWARDING, None]]


def test_one_vni_on_two_vlans(logdir):
    r = run(
        logdir,
        "vni-twice",
        [
            sh("bridge vlan add dev vx0 vid 10-11"),
            sh("bridge vlan add dev vx0 vid 10 tunnel_info id 1010"),
            sh("! bridge vlan add dev vx0 vid 11 tunnel_info id 1010"),
            READ,
        ],
    )
    assert r[3]["rows"] == [
        [10, 10, 0, FORWARDING, 1010],
        [11, 11, 0, FORWARDING, None],
    ]


# A change of vx0 and the kinds of messages about it. Each starts from the
# rows the changes before it left.
CHANGES = [
    ("bridge vlan add dev vx0 vid 10", {V, L}),
    ("bridge vlan add dev vx0 vid 10 tunnel_info id 1010", {V, L}),
    ("bridge vlan del dev vx0 vid 10 tunnel_info id 1010", {V, L}),
    ("bridge vlan add dev vx0 vid 10 tunnel_info id 1012", {V, L}),
    ("bridge vlan add dev vx0 vid 30-34", {V, L}),
    ("bridge vlan add dev vx0 vid 30-34 tunnel_info id 3000-3004", {V, L}),
    ("bridge vlan add dev vx0 vid 20 pvid untagged", {V, L}),
    ("bridge vlan add dev vx0 vid 10 pvid", {V, L}),
    ("bridge vlan add dev vx0 vid 10", {V, L}),
    ("bridge vlan set dev vx0 vid 30 state blocking", {V}),
    ("bridge vlan set dev vx0 vid 31-33 state listening", {V}),
    (
        "ip link set br0 type bridge vlan_default_pvid 5;"
        " ip link set br0 type bridge vlan_default_pvid 6",
        {V, G},
    ),
    ("ip link set br0 type bridge vlan_default_pvid 0", {G}),
    ("bridge vlan del dev vx0 vid 31-32", {G, L}),
    ("bridge vlan del dev vx0 vid 2-4094", {G, L}),
    ("bridge vlan add dev vx0 vid 40-42", {V, L}),
    ("ip link set vx0 nomaster", {G, L, "DELLINK/bridge", "NEWLINK"}),
]


def test_messages_of_a_change(logdir):
    r = run(logdir, "changes", [sh(c) for c, _ in CHANGES])
    got = [(rec["step"][1], kinds(rec)) for rec in r]
    assert got == CHANGES


def test_messages_of_a_change_with_many_mappings(logdir):
    r = run(
        logdir,
        "changes-many",
        [
            ["fill", FULL],
            sh("bridge vlan set dev vx0 vid 3000 state blocking"),
            sh("bridge vlan del dev vx0 vid 3000 tunnel_info id %d" % vni_of(3000)),
            sh("bridge vlan add dev vx0 vid 3000 tunnel_info id 9"),
            sh("bridge vlan add dev vx0 vid 3000 pvid"),
            sh("bridge vlan del dev vx0 vid 3000"),
            sh("bridge vlan add dev vx0 vid 3000"),
            sh("ip link set vx0 nomaster"),
            READ,
        ],
    )
    want = [{V}, {V, L}, {V, L}, {V, L}, {G, L}, {V, L}]
    assert [kinds(rec) for rec in r[1:7]] == want
    assert {G, "NEWLINK"} <= kinds(r[7])
    assert not [n for rec in r[1:8] for n in rec["ntf"] if n[0] == "ERROR"]
    assert r[8]["errno"] == errno.EINVAL


def test_join_and_move_tell_the_master_first(logdir):
    r = run(
        logdir,
        "move",
        [
            sh("bridge vlan add dev vx0 vid 10-12"),
            sh("ip link set vx0 master br1"),
            READ,
            sh("bridge vlan add dev vx0 vid 40"),
            sh("ip link del br1"),
            READ,
        ],
    )
    ntf = about(r[1])
    master = [
        i for i, n in enumerate(ntf) if n[0] == "NEWLINK" and n[2]["master"] == "br1"
    ]
    there = [i for i, n in enumerate(ntf) if n[0] == V]
    there += [i for i, n in enumerate(ntf) if n[0] == L and n[2]["master"] == "br1"]
    gone = [i for i, n in enumerate(ntf) if n[0] == G]
    free = [i for i, n in enumerate(ntf) if n[0] == "NEWLINK" and not n[2]["master"]]
    assert there and gone and max(gone) < min(free) < min(master) < min(there), ntf
    assert r[2]["rows"] == [[1, 1, PVID | UNTAGGED, FORWARDING, None]]
    ntf = about(r[4])
    assert ntf[-1][0] == "NEWLINK" and not ntf[-1][2]["master"], ntf
    assert r[5]["errno"] == errno.EINVAL


def test_spanning_tree_instances_change_a_state_silently(logdir):
    r = run(
        logdir,
        "mst",
        [
            sh("ip link set br0 type bridge mst_enabled 1"),
            sh("bridge vlan add dev vx0 vid 10-11"),
            sh("bridge vlan global set dev br0 vid 10 msti 2"),
            READ,
            sh("bridge mst set dev vx0 msti 2 state blocking"),
            READ,
            sh("bridge vlan global set dev br0 vid 11 msti 2"),
            READ,
            sh("! ip link set br0 type bridge mst_enabled 0"),
        ],
    )
    assert [rec["rows"] for rec in (r[3], r[5], r[7])] == [
        [[10, 10, 0, DISABLED, None], [11, 11, 0, FORWARDING, None]],
        [[10, 10, 0, BLOCKING, None], [11, 11, 0, FORWARDING, None]],
        [[10, 11, 0, BLOCKING, None]],
    ]
    assert not about(r[2]) and not about(r[4]) and not about(r[6])


def test_many_mappings(logdir):
    """The answer is right at any size. The link messages are right up to
    the mapping that takes their attribute over 65,535 bytes."""
    add = "bridge vlan add dev vx0 vid %d"
    tell = "bridge vlan add dev vx0 vid %d tunnel_info id %d"
    r = run(
        logdir,
        "many",
        [
            ["fill", 1820],
            ["links", "vx0"],
            ["fill", 1, 1822],
            ["links", "vx0"],
            READ,
            ["fill", 517, 1823],
            sh(add % 2340),
            sh(tell % (2340, vni_of(2340))),
            sh(add % 2341),
            sh(tell % (2341, vni_of(2341))),
            ["fill", FULL - 2340, 2342],
            READ,
            ["links", "vx0"],
            sh("bridge vlan del dev vx0 vid 2-4094"),
            sh("bridge vlan add dev vx0 vid 2-4001"),
            sh("bridge vlan add dev vx0 vid 2-4001 tunnel_info id 100002-104001"),
            READ,
        ],
    )
    dump = [r[i]["ports"][0] for i in (1, 3, 12)]
    assert (dump[0]["members"], dump[0]["maps"]) == (1820, 1820)
    for port, n in ((dump[1], 1821), (dump[2], FULL)):
        assert (port["members"], port["maps"]) != (n, n)
    assert all(r[i]["errno"] == 0 for i in (1, 3, 12))
    assert vids(r[4]) == list(range(2, 1823))
    live = [[n[2]["maps"] for n in about(r[i]) if n[0] == L] for i in (7, 9)]
    assert live[0] == [2339]
    assert live[1] and live[1] != [2340]
    assert full(r[11]) and r[11]["errno"] == 0 and r[11]["messages"] > 1
    assert r[16]["rows"] == [[2, 4001, 0, FORWARDING, 100002]]


def test_many_mappings_as_zebra_asks(logdir):
    """The answer with statistics is right at any size too. The times of
    both requests are in the test's log directory."""
    reads = [["read_plain", "vx0"], ["read_zebra", "vx0"]] * 3
    r = run(
        logdir,
        "many-zebra",
        [["fill", FULL]]
        + reads
        + [
            sh("bridge vlan del dev vx0 vid 2-4094"),
            sh("bridge vlan add dev vx0 vid 2-4001"),
            sh("bridge vlan add dev vx0 vid 2-4001 tunnel_info id 100002-104001"),
        ]
        + reads,
    )
    for scattered in r[1:7]:
        assert full(scattered) and scattered["errno"] == 0
    row = [[2, 4001, 0, FORWARDING, 100002]]
    for plain, zebra in zip(r[10::2], r[11::2]):
        assert (plain["rows"], plain["errno"]) == (row, 0)
        assert (zebra["rows"], zebra["errno"]) == (each(plain), 0)
    for i, what in ((1, "scattered"), (10, "one range")):
        logger.info(
            "usec for %d VLANs, %s: %s without statistics, %s with",
            FULL,
            what,
            [rec["usec"] for rec in r[i : i + 6 : 2]],
            [rec["usec"] for rec in r[i + 1 : i + 6 : 2]],
        )


@pytest.mark.parametrize(
    "change", ["vlan del dev vx0 vid 2", "vlan add dev vx0 vid 2"], ids=["del", "add"]
)
def test_an_interrupted_answer_is_wrong_and_unmarked(logdir, change):
    """One change of VLAN 2 behind the first message of the answer: a VLAN
    of a later message, which nobody touched, is missing or stands twice."""
    first = [] if "del" in change else [sh("bridge vlan del dev vx0 vid 2")]
    r = run(
        logdir,
        "interrupted-%s" % change.split()[1],
        [["fill", FULL]] + first + [["read_then", "vx0", "bridge " + change], READ],
    )
    torn, whole = r[-2], r[-1]
    assert torn["errno"] == 0 and torn["messages"] > 2 and torn["rcs"] == [0]
    assert not torn["intr"]
    got, now = vids(torn), vids(whole)
    if first:
        doubled = [v for v in set(got) if got.count(v) > 1]
        assert len(doubled) == 1 and doubled[0] > 100
        assert 2 in now and 2 not in got
        assert V in kinds(torn)
    else:
        lost = set(now) - set(got)
        assert len(lost) == 1 and min(lost) > 100
        assert G in kinds(torn)


def test_an_answer_of_two_bridges(logdir):
    """The port moves behind the first message: the answer has VLANs of
    both bridges and ends without an error. A port that leaves or goes
    ends it with one."""
    move = "ip link set vx0 master br1"
    r = run(
        logdir,
        "two-bridges",
        [
            ["fill", FULL],
            ["read_then", "vx0", move, "bridge vlan add dev vx0 vid 2-4090"],
            sh("ip link set vx0 master br0"),
            sh(TUNNEL_ON),
            ["fill", FULL],
            ["read_then", "vx0", "ip link set vx0 nomaster"],
            sh("ip link set vx0 master br0"),
            sh(TUNNEL_ON),
            ["fill", FULL],
            ["read_then", "vx0", "ip link del vx0"],
        ],
    )
    mixed = r[1]
    assert mixed["errno"] == 0 and not mixed["intr"]
    assert mixed["rows"][0] == [2, 2, 0, FORWARDING, vni_of(2)]
    assert mixed["rows"][-1][1:] == [4090, 0, FORWARDING, None]
    assert {G, V, "NEWLINK"} <= kinds(mixed)
    assert r[5]["errno"] == errno.EINVAL and r[5]["rows"]
    assert r[9]["errno"] == errno.ENODEV and r[9]["rows"]


@pytest.mark.parametrize(
    "seed, bursts, moves, full",
    [
        (1, 150, False, FULL),
        (2, 150, False, FULL),
        (3, 300, False, 300),
        (4, 25, True, 1600),
        (5, 100, True, 200),
    ],
    ids=["large-1", "large-2", "small", "large-moves", "small-moves"],
)
def test_the_message_behind_an_answer_is_enough(logdir, seed, bursts, moves, full):
    """The last answer is right at rest. An answer with no message behind
    it is whole, and so is each one of a single message. An answer whose
    messages tell no other master is of the bridge told last."""
    r = run(
        logdir,
        "storm-%d" % seed,
        [["fill", full], ["storm", seed, bursts, moves, full]],
        timeout=600,
    )[1]
    assert r["errors"] == 0 and r["intr"] == 0
    assert r["reads"] > bursts and r["quiet"] >= bursts // 2
    # without this the case would show nothing
    assert full < FULL or r["torn"] > 0
    assert min(r["compared"], r["same_master"]) >= bursts // 2
    wrong = [r[k] for k in ("quiet_torn", "torn_one", "unequal", "other_bridge")]
    assert not any(wrong) and not r["wrong_at_rest"], r


@pytest.mark.parametrize(
    "seed, bursts, moves, full",
    [(1, 150, False, FULL), (3, 600, False, 300), (4, 25, True, 1600)],
    ids=["large", "small", "large-moves"],
)
def test_two_answers_in_a_row(logdir, seed, bursts, moves, full):
    """Two answers right behind each other under constant change: they
    differ often, and they are right at rest. Two that say the same can
    still both lack a VLAN, the case counts them and allows them."""
    r = run(
        logdir,
        "pairs-%d" % seed,
        [["fill", full], ["pairs", seed, bursts, moves, full]],
        timeout=600,
    )[1]
    assert r["failed"] == 0 and r["intr"] == 0
    # without this the case would show nothing
    assert 0 < r["equal"] < r["pairs"]
    assert full < FULL or r["torn"] > 0
    assert r["right_at_rest"], r


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
