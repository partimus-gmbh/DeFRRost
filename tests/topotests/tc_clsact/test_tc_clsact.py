#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra's clsact qdisc and its flower drop filter on the clsact ingress,
asked for by sharpd over ZAPI, and the tc events zebra decodes.

r1 runs zebra and sharpd. Before they start, r1-eth1 gets an operator's
clsact with a foreign filter at preference 1, and r1-eth2 an operator's
clsact with a foreign filter at preference 16 for protocol ip. r1-eth0
has no clsact. r1-eth3 is changed by hand only, for the events.

- clsact: created where none exists. Where one exists it is shared, the
  kernel's "exists" counts as success, and the operator's filters stay. A
  remove request never deletes a clsact.
- The drop filter: one per MAC at the preference and handle sharpd gives,
  protocol all, dst_mac exact, a gact drop. A second MAC gets a second
  handle at the same preference. Removing one handle leaves the other
  and the clsact. A remove of what is not there is a success. Added
  again it comes back. Beside an operator's filter at another
  preference both stay. A foreign filter at the preference with another
  protocol makes the kernel refuse zebra's filter, and the foreign one
  stays.
- Events (debug zebra tc): a filter added or deleted by hand, a whole
  preference deleted, a filter at another preference, and the clsact
  deleted are logged decoded with their device, parent, preference,
  protocol and handle.
"""

import functools
import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.sharpd]

PREF = 16
MAC1, HANDLE1 = "00:00:5e:00:01:02", 0x5E000102
MAC2, HANDLE2 = "00:00:5e:00:02:02", 0x5E000202
FOREIGN1 = (1, "all", 0x1, "02:00:00:00:99:01")
FOREIGN2 = (PREF, "ip", 0x1, "02:00:00:00:99:02")


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    for n in range(4):
        tgen.add_switch("s%d" % (n + 1)).add_link(r1)


def add_by_hand(r1, dev, pref, proto, handle, mac):
    r1.cmd_raises(
        "tc filter add dev %s ingress pref %d handle 0x%x protocol %s"
        " flower dst_mac %s action drop" % (dev, pref, handle, proto, mac)
    )


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("tc qdisc add dev r1-eth1 clsact")
    add_by_hand(r1, "r1-eth1", *FOREIGN1)
    r1.cmd_raises("tc qdisc add dev r1-eth2 clsact")
    add_by_hand(r1, "r1-eth2", *FOREIGN2)
    r1.load_config(TopoRouter.RD_ZEBRA)
    r1.load_config(TopoRouter.RD_SHARP)
    tgen.start_router()
    out = r1.vtysh_cmd("debug zebra tc")
    assert "TC debugging is on" in out, out
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip("skipped because of previous test failure")


def sharp(r1, cmd):
    "A sharp command that must be accepted."
    out = r1.vtysh_cmd("sharp tc " + cmd)
    assert out.strip() == "", "sharp tc %s: %s" % (cmd, out)


def qdiscs(r1, dev):
    return [q["kind"] for q in json.loads(r1.cmd_raises("tc -j qdisc show dev " + dev))]


def ingress(r1, dev):
    """The filters of the clsact ingress of dev: a sorted list of
    (preference, protocol, handle, dst_mac, gact drop actions)."""
    raw = r1.cmd_raises("tc -j filter show dev %s ingress" % dev).strip()
    found = []
    for f in json.loads(raw or "[]"):
        opts = f.get("options")
        if not opts or "handle" not in opts:
            continue
        handle = opts["handle"]
        if isinstance(handle, str):
            handle = int(handle, 0)
        drops = [
            a
            for a in opts.get("actions", [])
            if a.get("kind") == "gact"
            and a.get("control_action", {}).get("type") == "drop"
        ]
        found.append(
            (
                f.get("pref"),
                f.get("protocol"),
                handle,
                opts.get("keys", {}).get("dst_mac"),
                len(drops),
            )
        )
    return sorted(found)


def zebras(*entries):
    "Expected ingress entries of zebra's drop filters (pref, handle, mac)."
    return [(PREF, "all", h, m, 1) for h, m in entries]


def hand(entry):
    pref, proto, handle, mac = entry
    return (pref, proto, handle, mac, 1)


def expect_ingress(r1, dev, want):
    test_func = functools.partial(ingress, r1, dev)
    _, got = topotest.run_and_expect(test_func, sorted(want), count=20, wait=0.5)
    assert got == sorted(want), "%s ingress: got %s, expected %s" % (dev, got, want)


def log_mark(r1):
    return len(r1.run("cat %s/zebra.log" % r1.gearlogdir))


def log_since(r1, mark):
    return r1.run("cat %s/zebra.log" % r1.gearlogdir)[mark:]


def netlink_errors(text, msg_type):
    return [line for line in text.splitlines() if "type=%s(" % msg_type in line]


def ifindex(r1, dev):
    return json.loads(r1.cmd_raises("ip -j link show dev " + dev))[0]["ifindex"]


def test_clsact_created_when_absent(tgen):
    "No clsact on r1-eth0: zebra creates it."
    r1 = tgen.gears["r1"]
    assert "clsact" not in qdiscs(r1, "r1-eth0")
    sharp(r1, "dev r1-eth0 clsact")
    test_func = functools.partial(lambda: "clsact" in qdiscs(r1, "r1-eth0"))
    result, _ = topotest.run_and_expect(test_func, True, count=20, wait=0.5)
    assert result, "zebra did not create a clsact on r1-eth0: %s" % qdiscs(
        r1, "r1-eth0"
    )


def test_clsact_shared_when_present(tgen):
    """The operator's clsact on r1-eth1: zebra's request succeeds on it, and
    zebra's filter goes in beside the operator's."""
    r1 = tgen.gears["r1"]
    mark = log_mark(r1)
    sharp(r1, "dev r1-eth1 clsact")
    sharp(
        r1,
        "dev r1-eth1 ingress preference %d handle %d dst-mac %s drop"
        % (PREF, HANDLE1, MAC1),
    )
    expect_ingress(r1, "r1-eth1", [hand(FOREIGN1)] + zebras((HANDLE1, MAC1)))
    assert qdiscs(r1, "r1-eth1").count("clsact") == 1
    errors = netlink_errors(log_since(r1, mark), "RTM_NEWQDISC")
    assert errors == [], "the shared clsact was an error: %s" % errors


def test_drop_filters_two_macs(tgen):
    "Two MACs on r1-eth0: two handles at the one preference."
    r1 = tgen.gears["r1"]
    sharp(
        r1,
        "dev r1-eth0 ingress preference %d handle %d dst-mac %s drop"
        % (PREF, HANDLE1, MAC1),
    )
    expect_ingress(r1, "r1-eth0", zebras((HANDLE1, MAC1)))
    sharp(
        r1,
        "dev r1-eth0 ingress preference %d handle %d dst-mac %s drop"
        % (PREF, HANDLE2, MAC2),
    )
    expect_ingress(r1, "r1-eth0", zebras((HANDLE1, MAC1), (HANDLE2, MAC2)))


def test_drop_filter_remove_add_again(tgen):
    """Remove one handle, the other and the clsact stay. A remove of what
    is not there succeeds and changes nothing. Added again it comes back.
    Both removed, the clsact stays."""
    r1 = tgen.gears["r1"]
    remove = "dev r1-eth0 ingress preference %d handle %d remove"
    add = "dev r1-eth0 ingress preference %d handle %d dst-mac %s drop"

    sharp(r1, remove % (PREF, HANDLE1))
    expect_ingress(r1, "r1-eth0", zebras((HANDLE2, MAC2)))

    mark = log_mark(r1)
    sharp(r1, remove % (PREF, HANDLE1))
    sharp(r1, add % (PREF, HANDLE1, MAC1))
    expect_ingress(r1, "r1-eth0", zebras((HANDLE1, MAC1), (HANDLE2, MAC2)))
    errors = netlink_errors(log_since(r1, mark), "RTM_DELTFILTER")
    assert errors == [], "a remove of what is not there was an error: %s" % errors

    sharp(r1, remove % (PREF, HANDLE1))
    sharp(r1, remove % (PREF, HANDLE2))
    expect_ingress(r1, "r1-eth0", [])
    assert "clsact" in qdiscs(r1, "r1-eth0"), "the clsact went with its filters"


def test_drop_filter_beside_operator_filter(tgen):
    "On r1-eth1 zebra removes its own filter, the operator's stays."
    r1 = tgen.gears["r1"]
    sharp(r1, "dev r1-eth1 ingress preference %d handle %d remove" % (PREF, HANDLE1))
    expect_ingress(r1, "r1-eth1", [hand(FOREIGN1)])


def test_clsact_never_removed(tgen):
    "A remove request leaves every clsact, also the one zebra created."
    r1 = tgen.gears["r1"]
    sharp(r1, "dev r1-eth0 clsact remove")
    sharp(r1, "dev r1-eth1 clsact remove")
    # a later request on the same devices has gone through once its
    # filter shows, so the removes before it have too
    sharp(
        r1,
        "dev r1-eth0 ingress preference %d handle %d dst-mac %s drop"
        % (PREF, HANDLE1, MAC1),
    )
    sharp(
        r1,
        "dev r1-eth1 ingress preference %d handle %d dst-mac %s drop"
        % (PREF, HANDLE1, MAC1),
    )
    expect_ingress(r1, "r1-eth0", zebras((HANDLE1, MAC1)))
    expect_ingress(r1, "r1-eth1", [hand(FOREIGN1)] + zebras((HANDLE1, MAC1)))
    assert "clsact" in qdiscs(r1, "r1-eth0")
    assert "clsact" in qdiscs(r1, "r1-eth1")


def test_foreign_filter_at_the_preference(tgen):
    """r1-eth2 holds a foreign filter at the preference for protocol ip:
    the kernel refuses zebra's, the foreign one stays."""
    r1 = tgen.gears["r1"]
    mark = log_mark(r1)
    sharp(r1, "dev r1-eth2 clsact")
    sharp(
        r1,
        "dev r1-eth2 ingress preference %d handle %d dst-mac %s drop"
        % (PREF, HANDLE1, MAC1),
    )
    test_func = functools.partial(
        lambda: len(netlink_errors(log_since(r1, mark), "RTM_NEWTFILTER")) > 0
    )
    result, _ = topotest.run_and_expect(test_func, True, count=20, wait=0.5)
    assert result, "zebra's filter on r1-eth2 got no answer from the kernel"
    assert ingress(r1, "r1-eth2") == [hand(FOREIGN2)]
    assert "clsact" in qdiscs(r1, "r1-eth2")


def expect_log(r1, mark, pattern):
    regex = re.compile(pattern)
    test_func = functools.partial(lambda: bool(regex.search(log_since(r1, mark))))
    result, _ = topotest.run_and_expect(test_func, True, count=20, wait=0.5)
    assert result, "zebra.log has no line matching %r" % pattern


def filter_event(kind, ifidx, pref, proto, handle):
    return (
        r"tc filter event: %s ifindex %d parent clsact-ingress chain 0"
        r" preference %d protocol 0x%04x handle 0x%08x kind flower"
        % (kind, ifidx, pref, proto, handle)
    )


def test_filter_events_decoded(tgen):
    """Filters added and deleted by hand on r1-eth3, one at a time and a
    whole preference, are logged decoded."""
    r1 = tgen.gears["r1"]
    idx = ifindex(r1, "r1-eth3")
    r1.cmd_raises("tc qdisc add dev r1-eth3 clsact")

    mark = log_mark(r1)
    add_by_hand(r1, "r1-eth3", PREF, "all", 0x5E000303, "00:00:5e:00:03:03")
    expect_log(
        r1,
        mark,
        filter_event("new", idx, PREF, 0x0003, 0x5E000303)
        + r" dst-mac 00:00:5e:00:03:03",
    )

    mark = log_mark(r1)
    r1.cmd_raises(
        "tc filter del dev r1-eth3 ingress pref %d handle 0x5e000303"
        " protocol all flower" % PREF
    )
    expect_log(r1, mark, filter_event("deleted", idx, PREF, 0x0003, 0x5E000303))

    add_by_hand(r1, "r1-eth3", PREF, "all", 0x5E000303, "00:00:5e:00:03:03")
    add_by_hand(r1, "r1-eth3", 2, "ip", 0x7, "02:00:00:00:99:03")
    mark = log_mark(r1)
    r1.cmd_raises("tc filter del dev r1-eth3 ingress pref %d" % PREF)
    expect_log(r1, mark, filter_event("deleted", idx, PREF, 0x0003, 0))

    mark = log_mark(r1)
    r1.cmd_raises(
        "tc filter del dev r1-eth3 ingress pref 2 handle 0x7 protocol ip flower"
    )
    expect_log(r1, mark, filter_event("deleted", idx, 2, 0x0800, 0x7))


def test_clsact_deletion_decoded(tgen):
    "The clsact of r1-eth3 deleted by hand is logged decoded."
    r1 = tgen.gears["r1"]
    idx = ifindex(r1, "r1-eth3")
    mark = log_mark(r1)
    r1.cmd_raises("tc qdisc del dev r1-eth3 clsact")
    expect_log(r1, mark, r"tc clsact deleted: ifindex %d\b" % idx)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
