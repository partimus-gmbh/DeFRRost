#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the kernel does with FDB next hops, their groups and the rows of a VXLAN
device that point to a group. No daemon runs: every case is nhgx.py in a fresh
network namespace, with the VXLAN device vx0 (IPv4) over the dummy und.

- A next hop is a VTEP's address. A group has next hops as members, a row
  points to a group. Both are read by number.
- A put over a group changes its members in place, any set to any other. The
  rows stay. Create only and replace only are obeyed.
- A group and a single next hop never take each other's number.
- A group is refused that names a missing next hop, one next hop twice, or
  next hops of both address families. A group that stood keeps its members.
- A deleted next hop leaves each of its groups. The last one takes the group
  along, and a group its rows. Of the rows there is no message.
- A row is refused that points to no group. A row that stood stays as it was.
- A group of the other family than its VXLAN device is taken, a new row to it
  is refused, and the frames of a row that stood go nowhere.
- Next hops and groups have no device: none that goes takes them along.
- Each change is told, also what follows from it, with the sender of its cause.

Each case writes what the kernel did to CASE.json in the test's log
directory and to the log.
"""

import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topolog import get_test_logdir, logger

M, N = "02:00:00:00:00:01", "02:00:00:00:00:02"
GATEWAY = {
    1: "192.0.2.2",
    2: "192.0.2.3",
    3: "192.0.2.4",
    4: "2001:db8::4",
    5: "2001:db8::5",
}
GROUP, OTHER, ABSENT = 10, 11, 99
CREATE = {"flags": ["create", "excl"]}
REPLACE = {"flags": ["replace"]}

# five next hops, the group 10 of the first two, and M's row to it
START = [["put", i, GATEWAY[i]] for i in GATEWAY]
START += [["put", GROUP, [1, 2]], ["row", M, GROUP]]

_runs = []


@pytest.fixture(scope="module")
def logdir(pytestconfig):
    "Where the cases write what the kernel did."
    d = os.path.join(pytestconfig.option.rundir, get_test_logdir())
    os.makedirs(d, exist_ok=True)
    return d


def run(logdir, name, *steps, start=True):
    "The records of steps, behind START in a fresh namespace."
    ns = "nhgx%d-%d" % (os.getpid(), len(_runs))
    _runs.append(name)
    before = START if start else []
    program = json.dumps(before + list(steps))
    driver = os.path.join(CWD, "nhgx.py")
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        p = subprocess.run(
            ["ip", "netns", "exec", ns, sys.executable, "-I", driver, program],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)
    assert p.returncode == 0, "nhgx %s: %s" % (name, p.stderr)
    res = json.loads(p.stdout)
    res["case"] = name
    with open(os.path.join(logdir, "%s.json" % name), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    got = res["steps"]
    logger.info("kernel case %s on %s: %s", name, res["kernel"], json.dumps(got))
    if start:
        for record in got[: len(before)]:
            assert record["error"] is None, record
        assert (group(got[len(before) - 1]), rows(got[len(before) - 1])) == (
            "1/2",
            {M: GROUP},
        )
    return got[len(before) :]


def group(record, number=GROUP):
    "The members of the group after a step, None without the group."
    text = record["nh"].get(str(number))
    return text.split()[1] if text else None


def rows(record):
    "The rows after a step."
    return record["rows"]


def test_read_by_number(logdir):
    "A read gives the gateway or the members, their weight and the FDB mark."
    one, grp, none = run(logdir, "read", ["get", 1], ["get", GROUP], ["get", ABSENT])
    assert one["got"] == "via %s fdb proto 11" % GATEWAY[1], one
    assert grp["got"] == "group 1/2 fdb proto 11", grp
    assert (none["error"], none["got"]) == ("ENOENT", None), none
    assert [r["told"] for r in (one, grp, none)] == [[], [], []]


@pytest.mark.parametrize(
    "name, members",
    [
        ("same", [1, 2]),
        ("fewer", [1]),
        ("more", [3, 1, 2]),
        ("exchanged", [3]),
    ],
)
def test_group_changes_in_place(logdir, name, members):
    "A put over a group gives it these members in this order, M's row stays."
    (got,) = run(logdir, "group-" + name, ["put", GROUP, members])
    text = "/".join(map(str, members))
    assert got["error"] is None, got
    assert (group(got), rows(got)) == (text, {M: GROUP})
    assert got["told"] == ["new %d group %s fdb proto 11, own" % (GROUP, text)]


def test_create_only_and_replace_only(logdir):
    "Each is refused where the other has its place, and changes nothing."
    present, absent = run(
        logdir,
        "flags",
        ["put", GROUP, [3], CREATE],
        ["put", OTHER, [3], REPLACE],
    )
    assert present["error"] == "EEXIST", present
    assert absent["error"] == "ENOENT", absent
    assert (group(absent), group(absent, OTHER)) == ("1/2", None)
    assert present["told"] + absent["told"] == []


# the put, and what the kernel does not take in it
REFUSED = {
    "single-over-group": [GROUP, GATEWAY[3]],
    "group-over-single": [3, [1]],
    "absent-member": [GROUP, [1, ABSENT]],
    "absent-member-new": [OTHER, [1, ABSENT]],
    "member-twice": [GROUP, [1, 1]],
    "both-families": [GROUP, [2, 4]],
    "both-families-new": [OTHER, [2, 4]],
    "no-fdb-mark": [1, GATEWAY[1], {"fdb": False, "flags": ["replace"]}],
}


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_refused_put_changes_nothing(logdir, name):
    "EINVAL. What stood at the number stays, and M's row."
    before, got = run(logdir, "refused-" + name, ["get", 1], ["put"] + REFUSED[name])
    assert got["error"] == "EINVAL", got
    assert (got["nh"], rows(got), got["told"]) == (before["nh"], {M: GROUP}, [])


def test_refused_change_then_a_part_of_the_members(logdir):
    """The group is refused with a next hop of the other family. It is taken with
    one of its old members alone, and M's row stays."""
    refused, part = run(
        logdir, "refused-part", ["put", GROUP, [2, 4]], ["put", GROUP, [2]]
    )
    assert (refused["error"], group(refused)) == ("EINVAL", "1/2"), refused
    assert (part["error"], group(part), rows(part)) == (None, "2", {M: GROUP}), part


def test_next_hop_leaves_its_group(logdir):
    "A deleted next hop leaves the group. The last one takes group and row along."
    first, last = run(logdir, "member-deleted", ["del", 1], ["del", 2])
    assert (first["error"], group(first), rows(first)) == (None, "2", {M: GROUP})
    assert first["told"] == [
        "del 1 via %s fdb proto 11, own" % GATEWAY[1],
        "new %d group 2 fdb proto 11, own" % GROUP,
    ]
    assert (last["error"], group(last), rows(last)) == (None, None, {}), last
    # that M's row went is not among them
    assert last["told"] == [
        "del 2 via %s fdb proto 11, own" % GATEWAY[2],
        "del %d group 2 fdb proto 11, own" % GROUP,
    ]


def test_group_goes_with_its_rows(logdir):
    """A group in use is deleted: its row goes and no message tells. The same
    group made again has no row. Frames are flooded from the deletion on."""
    use, gone, frames, again, absent = run(
        logdir,
        "group-deleted",
        ["frames", M, 200],
        ["del", GROUP],
        ["frames", M, 200],
        ["put", GROUP, [1, 2], CREATE],
        ["del", OTHER],
    )
    assert sorted(use["to"]) == [GATEWAY[1], GATEWAY[2]], use
    assert sum(use["to"].values()) == 200, use
    assert (gone["error"], group(gone), rows(gone)) == (None, None, {}), gone
    assert gone["told"] == ["del %d group 1/2 fdb proto 11, own" % GROUP]
    assert frames["to"] == {GATEWAY[1]: 200, GATEWAY[2]: 200}, frames
    assert (again["error"], group(again), rows(again)) == (None, "1/2", {}), again
    assert absent["error"] == "ENOENT", absent


def test_row_to_no_group(logdir):
    """A row to a missing group or to a single next hop is refused. M's row, asked
    to move there, stays where it was."""
    steps = run(
        logdir,
        "row-refused",
        ["row", N, ABSENT],
        ["row", M, ABSENT],
        ["row", N, 1],
        ["row", M, 1],
    )
    for got in steps:
        assert got["error"] == "EINVAL", got
        assert (rows(got), got["told"]) == ({M: GROUP}, []), got


def test_group_of_the_other_family(logdir):
    """The group of M's row gets next hops of the other family than vx0's. M's row
    stays and its frames go nowhere. A new row to the group is refused."""
    put, frames, row, back, again = run(
        logdir,
        "other-family",
        ["put", GROUP, [4, 5]],
        ["frames", M, 200],
        ["row", N, GROUP],
        ["put", GROUP, [1]],
        ["frames", M, 200],
    )
    assert (put["error"], group(put), rows(put)) == (None, "4/5", {M: GROUP}), put
    assert frames["to"] == {}, frames
    assert (row["error"], rows(row)) == ("EAFNOSUPPORT", {M: GROUP}), row
    assert (back["error"], group(back)) == (None, "1"), back
    assert again["to"] == {GATEWAY[1]: 200}, again


def test_next_hop_changes_in_place(logdir):
    """A next hop is put to another gateway in place, also to one that another
    next hop has: a group may have the same gateway twice."""
    one, two = run(logdir, "gateway", ["put", 1, GATEWAY[3]], ["put", 2, GATEWAY[3]])
    for got, number in ((one, 1), (two, 2)):
        assert got["error"] is None, got
        assert got["nh"][str(number)] == "via %s fdb proto 11" % GATEWAY[3]
        assert (group(got), rows(got)) == ("1/2", {M: GROUP}), got


def test_replace_keeps_the_protocol(logdir):
    "The protocol of a group stays the one of its creation."
    (got,) = run(logdir, "protocol", ["put", GROUP, [1], {"proto": 4}])
    assert got["error"] is None, got
    assert got["nh"][str(GROUP)] == "group 1 fdb proto 11", got


def test_devices_go(logdir):
    """Neither the underlay nor lo nor the VXLAN device takes a next hop or a group
    along when it goes. The rows go with the VXLAN device's link."""
    before, *steps = run(
        logdir,
        "devices",
        ["get", 1],
        ["cmd", "ip link set und down"],
        ["cmd", "ip link del und"],
        ["cmd", "ip link set lo down"],
        ["cmd", "ip link set vx0 down"],
        ["cmd", "ip link del vx0"],
    )
    for got in steps:
        assert got["nh"] == before["nh"], got
    assert [rows(got) for got in steps[:3]] == [{M: GROUP}] * 3, steps


def test_another_program_deletes(logdir):
    """Another program deletes a next hop, then all: each deletion is told, and the
    group's changes and end that follow, all with that program as the sender."""
    one, flush = run(
        logdir,
        "foreign-delete",
        ["cmd", "ip nexthop del id 1"],
        ["cmd", "ip nexthop flush"],
    )
    assert (group(one), rows(one)) == ("2", {M: GROUP}), one
    assert one["told"] == [
        "del 1 via %s fdb proto 11, other" % GATEWAY[1],
        "new %d group 2 fdb proto 11, other" % GROUP,
    ]
    assert (flush["nh"], rows(flush)) == ({}, {}), flush
    # the order is the program's
    told = ["del %s %s, other" % thing for thing in one["nh"].items()]
    assert sorted(flush["told"]) == sorted(told)


def test_many_groups(logdir):
    """1,000 groups change in place, one next hop leaves all of them at once, and
    10,000 rows go with their group. The log has the times."""
    (got,) = run(logdir, "many", ["many", 1000, 10000], start=False)
    logger.info("times in ms: %s", got["ms"])
    assert got["wrong"] == [], got
    assert got["groups"] == {"group 1/2 fdb proto 11": 1000}, got
    assert (got["rows made"], got["rows left"]) == (10000, 0), got
