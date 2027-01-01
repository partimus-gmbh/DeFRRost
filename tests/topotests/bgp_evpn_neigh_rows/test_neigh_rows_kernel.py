#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the kernel does with one neighbor row (SVI, address). No daemon runs:
every case is neighx.py in a fresh network namespace, for both families.

- A read by key and a delete of a row that is absent answer ENOENT. A read
  with a type in its header is refused.
- Create only leaves the row that is there, one that is being resolved
  counts as a row. A put replaces all of a row: MAC, state, both marks,
  router flag. Only the protocol stays when the put names none.
- The message of a put names its sender, a put that changes nothing is not
  told, the message of a delete names nobody.
- The host of a synchronized row that says another MAC gets it into the row,
  in STALE and with the marks as before. Each message shows the row as it was
  then, and they come in that order. So does one that says it in the row of a
  remote host with the mark, not in one that is NOARP.
- A put without marks in PROBE makes such a row the kernel's own, which asks the
  host and lets the row go when nobody answers.
- A write for a device that nobody has misses the device if the kernel knows
  each of its extended flags, and is refused before that if not.
- The SVI or its bridge down, another MAC of the SVI and a move into a VRF
  take all rows, each with a message. Without a carrier the remote rows that
  are NOARP and the kernel's own go, permanent ones and those with the mark
  stay. IPv6 switched
  off takes the IPv6 rows.
- A put is taken while the SVI is down, and the row is there after it is up
  again, but not across a move out of a VRF. An IPv6 put is refused with
  IPv6 off and with an MTU below 1280.
- A read of all rows passes over some when the table grows meanwhile, and is
  not marked as interrupted. neighx.py reads again then.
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

M1, M2 = "02:00:00:00:00:bb", "02:00:00:00:00:cc"
ZEBRA = 11
NET = {"ipv4": "10.0.0.%d", "ipv6": "fd00::%d"}
FAMILIES = tuple(NET)

# what zebra writes: a peer's host, a host synchronized from a peer
REMOTE = {"state": "NOARP", "learned": True, "mac": M1, "proto": ZEBRA}
# the same, and the kernel hears the hosts
HEARD = {"state": "STALE", "learned": True, "mac": M1, "valid": True, "proto": ZEBRA}
SYNC = {"state": "STALE", "mac": M1, "valid": True, "proto": ZEBRA}
HOST = {"state": "REACHABLE", "mac": M1}
PERMANENT = {"state": "PERMANENT", "mac": M1}

_runs = []


@pytest.fixture(scope="module")
def logdir(pytestconfig):
    d = os.path.join(pytestconfig.option.rundir, get_test_logdir())
    os.makedirs(d, exist_ok=True)
    return d


def run(logdir, name, steps):
    "The answers of neighx.py to steps, kept as NAME.json too."
    ns = "neighx%d-%d" % (os.getpid(), len(_runs))
    _runs.append(name)
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        prog = [sys.executable, "-I", os.path.join(CWD, "neighx.py"), "run"]
        p = subprocess.run(
            ["ip", "netns", "exec", ns] + prog + [json.dumps(steps)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)
    assert p.returncode == 0, "neighx %s: %s" % (name, p.stderr)
    res = json.loads(p.stdout)
    with open(os.path.join(logdir, "%s.json" % name), "w", encoding="utf-8") as f:
        json.dump(dict(res, sent=steps), f, indent=1)
    logger.info("%s on %s: %s", name, res["kernel"], json.dumps(res["steps"]))
    return res["steps"]


def full(row, **changes):
    "row as a read answers it, without its address."
    out = {"mac": None, "learned": False, "valid": False, "router": False, "proto": 0}
    out.update(row)
    out.update(changes)
    return out


def got(step):
    "The row of a get step without its address, or the errno."
    if "row" not in step:
        return step["errno"]
    return {k: v for k, v in step["row"].items() if k != "ip"}


OK = {"errno": None}
ABSENT = {"errno": "ENOENT"}


@pytest.mark.parametrize("family", FAMILIES)
def test_absent_row_and_create_only(logdir, family):
    """An absent row reads and deletes as ENOENT, a read with a type is
    refused. Create only takes an empty place and leaves a row."""
    ip = NET[family] % 21
    steps = run(
        logdir,
        "create-%s" % family,
        [
            ["get", ip],
            ["del", ip],
            ["put", ip, REMOTE, "excl"],
            ["get", ip],
            ["put", ip, SYNC, "excl"],
            ["get", ip],
            ["get", ip, 1],
        ],
    )
    assert steps[:3] == [ABSENT, ABSENT, OK], steps[:3]
    assert got(steps[3]) == full(REMOTE), steps[3]
    assert steps[4] == {"errno": "EEXIST"}, steps[4]
    assert got(steps[5]) == full(REMOTE), steps[5]
    assert steps[6] == {"errno": "EINVAL"}, steps[6]


@pytest.mark.parametrize("family", FAMILIES)
def test_who_is_told_of_a_write(logdir, family):
    """A put names its sender, one that changes nothing is silent, a delete
    names nobody: a writer that drops the messages of its own sender hears
    its deletes alone."""
    ip = NET[family] % 21
    steps = run(
        logdir,
        "told-%s" % family,
        [
            ["put", ip, REMOTE],
            ["told"],
            ["put", ip, REMOTE],
            ["told"],
            ["put", ip, dict(REMOTE, mac=M2)],
            ["told"],
            ["del", ip],
            ["told"],
        ],
    )
    told = [
        [
            (what, row["ip"], row["state"], row["mac"], who)
            for what, row, who in s["told"]
        ]
        for s in steps[1::2]
    ]
    assert [s for s in steps[0::2]] == [OK] * 4, steps
    assert told[0] == [("new", ip, "NOARP", M1, "own")], told
    assert told[1] == [], told
    assert told[2] == [("new", ip, "NOARP", M2, "own")], told
    assert ("del", ip, "FAILED", None, None) in told[3], told
    assert not [t for t in told[3] if t[0] == "del" and t[4] == "own"], told


# the row that stands
FOUND = {
    "host": HOST,
    "host-stale": dict(HOST, state="STALE"),
    "host-router": dict(HOST, router=True),
    "remote": REMOTE,
    "remote-router": dict(REMOTE, router=True),
    "heard": HEARD,
    "sync": SYNC,
    "sync-reachable": dict(SYNC, state="REACHABLE"),
    "permanent": dict(PERMANENT, mac=M2),
    "learned-by-hand": {"state": "NOARP", "mac": M2, "learned": True},
}


@pytest.mark.parametrize("found", list(FOUND))
@pytest.mark.parametrize("family", FAMILIES)
def test_put_replaces_all_of_a_row(logdir, family, found):
    """Each form of a row, with a remote row, a synchronized one, the same
    state without a mark, and a row that names no protocol put over it."""
    ip = NET[family] % 21
    old = FOUND[found]
    remote, sync = dict(REMOTE, mac=M2), dict(SYNC, mac=M2)
    heard = dict(HEARD, mac=M2)
    bare = {"state": old["state"], "mac": old["mac"], "valid": False, "proto": ZEBRA}
    by_hand = {"state": "REACHABLE", "mac": M2}
    puts = {
        "remote": (remote, full(remote)),
        "remote without the mark": (dict(remote, valid=False), full(remote)),
        "remote and heard": (heard, full(heard)),
        "synchronized": (sync, full(sync)),
        "the same state, no mark": (bare, full(bare)),
        "no protocol named": (by_hand, full(by_hand, proto=old.get("proto", 0))),
    }
    prog = []
    for new, _ in puts.values():
        prog += [["del", ip], ["put", ip, old], ["put", ip, new], ["get", ip]]
    steps = run(logdir, "over-%s-%s" % (found, family), prog)
    for i, (name, (_, want)) in enumerate(puts.items()):
        put_old, put_new, row = steps[4 * i + 1 : 4 * i + 4]
        assert put_old == OK, "%s: %s" % (found, put_old)
        assert (put_new, got(row)) == (OK, want), "%s over %s: %s %s, not %s" % (
            name,
            found,
            put_new,
            got(row),
            want,
        )


@pytest.mark.parametrize("family", FAMILIES)
def test_a_row_being_resolved(logdir, family):
    """The kernel resolves an address: create only finds a row there, a put
    takes it. Deleted while it is resolved, the row is gone."""
    first, second = NET[family] % 21, NET[family] % 22
    steps = run(
        logdir,
        "resolving-%s" % family,
        [
            ["send", first],
            ["get", first],
            ["put", first, REMOTE, "excl"],
            ["put", first, REMOTE],
            ["get", first],
            ["send", second],
            ["del", second],
            ["get", second],
        ],
    )
    assert got(steps[1])["state"] == "INCOMPLETE", steps[1]
    assert steps[2:4] == [{"errno": "EEXIST"}, OK], steps[2:4]
    assert got(steps[4]) == full(REMOTE), steps[4]
    assert steps[6:] == [OK, ABSENT], steps[6:]


@pytest.mark.parametrize("name, row", [("sync", SYNC), ("remote", HEARD)])
@pytest.mark.parametrize("family", FAMILIES)
def test_host_says_another_mac(logdir, family, name, row):
    """A row of zebra's with the mark takes the new MAC in STALE and keeps zebra's
    marks, and the kernel tells of it at once. What it tells is in the order in
    which it happened, also around a put that it does not tell its sender of."""
    ip = NET[family] % 21
    steps = run(
        logdir,
        "says-%s-%s" % (name, family),
        [
            ["put", ip, dict(row, state="REACHABLE")],
            ["says", ip, M2],
            ["get", ip],
            ["put", ip, row],
            ["says", ip, M2],
            ["told"],
        ],
    )
    assert steps[0] == steps[3] == OK, steps
    other = full(row, mac=M2)
    # the kernel answers a solicitation to the row it has just written
    state = "STALE" if family == "ipv4" else "DELAY"
    assert got(steps[2]) == dict(other, state=state), steps[2]
    told = [
        ({k: v for k, v in new.items() if k != "ip"}, who)
        for what, new, who in steps[5]["told"]
        if new["ip"] == ip and new["state"] in ("REACHABLE", "STALE")
    ]
    assert told[:4] == [
        (full(row, state="REACHABLE"), "own"),
        (other, None),
        (full(row), "own"),
        (other, None),
    ], told


@pytest.mark.parametrize("family", FAMILIES)
def test_remote_row_without_the_mark_keeps_its_mac(logdir, family):
    "The kernel ignores what a host says of a row that is NOARP."
    ip = NET[family] % 21
    steps = run(
        logdir,
        "ignores-%s" % family,
        [["put", ip, REMOTE], ["says", ip, M2], ["told"], ["get", ip]],
    )
    assert got(steps[3]) == full(REMOTE), steps[3]
    assert [who for _, row, who in steps[2]["told"] if row["ip"] == ip] == ["own"]


@pytest.mark.parametrize("family", FAMILIES)
def test_host_that_gets_the_row_is_asked(logdir, family):
    """A host has said its MAC in the row of a remote one, and the row is put
    without marks in PROBE. It is the kernel's own, and goes when the host does
    not answer. No delete is told in between."""
    ip = NET[family] % 21
    mine = {"state": "PROBE", "mac": M2, "valid": False, "proto": ZEBRA}
    steps = run(
        logdir,
        "asked-%s" % family,
        [
            ["put", ip, HEARD],
            ["says", ip, M2],
            ["put", ip, mine],
            ["get", ip],
            ["told"],
            # three questions, one a second
            ["cmd", "sleep 5"],
            ["told"],
        ],
    )
    assert got(steps[3]) == full(mine), steps[3]
    before, after = (
        [(what, row) for what, row, _ in step["told"] if row["ip"] == ip]
        for step in (steps[4], steps[6])
    )
    said = {(what, row["mac"]) for what, row in before}
    assert said == {("new", M1), ("new", M2)}, before
    assert "FAILED" in [row["state"] for _, row in after], after


def test_step_without_an_answer_is_told(logdir):
    """The kernel asks a host, which says without being asked that it is a router.
    The row stays in PROBE and is told so: a message is no sign of an answer."""
    ip = NET["ipv6"] % 21
    mine = {"state": "PROBE", "mac": M2, "valid": False, "proto": ZEBRA}
    steps = run(
        logdir,
        "router-while-asked",
        [["put", ip, mine], ["advertises", ip, M2], ["told"], ["get", ip]],
    )
    assert got(steps[3]) == full(mine, router=True), steps[3]
    told = [(row["state"], row["router"], who) for _, row, who in steps[2]["told"]]
    assert told == [("PROBE", False, "own"), ("PROBE", True, None)], steps[2]


def test_which_extended_flags_the_kernel_knows(logdir):
    "4 is the mark that a row is validated, nothing has the bit 128."
    steps = run(logdir, "flags", [["asks", 4], ["asks", 128], ["told"]])
    assert steps == [{"errno": "ENODEV"}, {"errno": "EINVAL"}, {"told": []}], steps


@pytest.mark.parametrize(
    "ip", [NET["ipv4"] % 1, NET["ipv6"] % 1, "fe80::21"], ids=["ipv4", "ipv6", "ll"]
)
def test_own_and_link_local_addresses(logdir, ip):
    "The SVI's own addresses and a link-local one take a row like any other."
    name = "address-%s" % ip.replace(":", "-")
    steps = run(logdir, name, [["put", ip, REMOTE], ["get", ip], ["del", ip]])
    assert (steps[0], got(steps[1]), steps[2]) == (OK, full(REMOTE), OK), steps


# rows by the last number of their address
ROWS = {
    31: REMOTE,
    32: SYNC,
    33: dict(SYNC, state="REACHABLE"),
    34: PERMANENT,
    35: HOST,
    36: HEARD,
}
ALL = frozenset(ROWS)
KEPT = frozenset((32, 33, 34, 36))
NOTHING = frozenset()

# event: (command, undo, IPv4 rows left, IPv6 rows left, errno of an IPv4
# and an IPv6 put then, whether each is there after the undo)
EVENTS = {
    "svi-down": (
        "ip link set v10 down",
        "ip link set v10 up",
        (NOTHING, NOTHING),
        (None, None),
        (True, True),
    ),
    "no-carrier": (
        "ip link set h0 down",
        "ip link set h0 up",
        (KEPT, KEPT),
        (None, None),
        (True, True),
    ),
    "bridge-down": (
        "ip link set br0 down",
        "ip link set br0 up",
        (NOTHING, NOTHING),
        (None, None),
        (True, True),
    ),
    "other-mac": (
        "ip link set v10 address 02:00:00:00:01:01",
        "true",
        (NOTHING, NOTHING),
        (None, None),
        (True, True),
    ),
    "ipv6-off": (
        "echo 1 > /proc/sys/net/ipv6/conf/v10/disable_ipv6",
        "echo 0 > /proc/sys/net/ipv6/conf/v10/disable_ipv6",
        (ALL, NOTHING),
        (None, "EINVAL"),
        (True, False),
    ),
    "into-a-vrf": (
        "ip link add red type vrf table 10 && ip link set red up"
        " && ip link set v10 master red",
        "ip link set v10 nomaster",
        (NOTHING, NOTHING),
        (None, None),
        (False, False),
    ),
}


@pytest.mark.parametrize("event", list(EVENTS))
def test_rows_through_an_event(logdir, event):
    """Which rows an event of the SVI takes, that each loss is told, and what
    becomes of a remote row put while it lasts."""
    command, undo, left, errnos, after = EVENTS[event]
    keys = [(f, n) for f in FAMILIES for n in ROWS]
    late = [NET[f] % 41 for f in FAMILIES]
    prog = [["put", NET[f] % n, ROWS[n]] for f, n in keys] + [["told"]]
    first = len(prog)
    # the carrier of the SVI follows that of the port a moment later
    waits = [False] if event == "no-carrier" else []
    prog += [["cmd", command] + waits, ["told"]] + [
        ["get", NET[f] % n] for f, n in keys
    ]
    prog += [["put", ip, REMOTE] for ip in late] + [
        ["cmd", undo] + [not w for w in waits]
    ]
    prog += [["get", ip] for ip in late]
    steps = run(logdir, "event-%s" % event, prog)
    assert steps[: first - 1] == [OK] * len(keys), steps[:first]
    assert steps[first]["rc"] == 0, steps[first]
    told, found = steps[first + 1]["told"], steps[first + 2 : first + 2 + len(keys)]
    there = {key for key, step in zip(keys, found) if "row" in step}
    want = {(f, n) for f, rows in zip(FAMILIES, left) for n in rows}
    assert there == want, "%s: rows left %s, expected %s" % (event, there, want)
    lost = {row["ip"] for what, row, _ in told if what == "del"}
    silent = {NET[f] % n for f, n in keys if (f, n) not in want} - lost
    assert not silent, "%s: nothing told of the loss of %s" % (event, silent)
    rest = steps[first + 2 + len(keys) :]
    assert [s["errno"] for s in rest[:2]] == list(errnos), rest
    assert ["row" in s for s in rest[3:]] == list(after), rest


@pytest.mark.parametrize("family", FAMILIES)
def test_a_read_while_the_table_grows(logdir, family):
    """When the table of a family grows, every row gets another place in it, and a read
    that is under way passes over rows. The kernel does not mark that read, and neighx.py
    answers with all rows nevertheless."""
    count = 5000
    step = run(logdir, "grown-%s" % family, [["grown", family, count]])[0]
    assert step == {"lacks": 0, "marked": False}, step


def test_ipv6_row_with_a_small_mtu(logdir):
    "Below an MTU of 1280 the SVI has no IPv6: the put is refused, IPv4 is not."
    v4, v6 = (NET[f] % 51 for f in FAMILIES)
    steps = run(
        logdir,
        "small-mtu",
        [
            ["cmd", "ip link set v10 mtu 1279"],
            ["put", v6, REMOTE],
            ["get", v6],
            ["put", v4, REMOTE],
        ],
    )
    assert steps[1:] == [{"errno": "EINVAL"}, ABSENT, OK], steps


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
