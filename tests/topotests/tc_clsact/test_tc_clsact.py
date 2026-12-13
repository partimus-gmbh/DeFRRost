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
clsact with a foreign filter at preference 20 for protocol ip. r1-eth0
has no clsact. r1-eth3 is changed by hand only, for the events. r1-eth4
gets an operator's plain ingress qdisc before they start, r1-eth5 nothing.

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
- Startup: zebra reads the ingress filters of each device that has a
  clsact or an ingress qdisc, each filter as an event of the read, and
  logs the end of each read. A device without one is not read.
- Results: sharpd learns the result of each of its requests, done or
  refused with the kernel's reason: the filter the foreign one keeps out
  is refused, a remove of what is not there is done, and so is a remove
  of a filter whose clsact was deleted by hand.
- A clsact deleted with filters in it: the deletion is one event, the
  kernel sends no delete event per filter.
- An operator's plain ingress qdisc in place of a clsact: zebra's clsact
  request finds it and counts as done, zebra's filter goes into it, the
  qdisc stays an ingress qdisc. Its deletion is the loss of the ingress
  filters, as a clsact's.
- zebra's own preference and handles: a client's filter at preference 16
  of a clsact ingress, or with a handle of zebra's at any preference, is
  refused and reaches no kernel. A client's removal of a filter there is
  refused and the filter stays. So are a preference beyond 16 bits, which
  the kernel would get as zebra's, and a removal at preference 0, which
  the kernel takes as every filter.
- Order: requests sent back to back (a clsact, a filter added, removed,
  another added) reach the kernel in their order, their results come
  back in it.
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

# a client's preference and handles, outside those zebra keeps for itself
PREF = 20
MAC1, HANDLE1 = "00:00:5e:00:01:02", 0x102
MAC2, HANDLE2 = "00:00:5e:00:02:02", 0x202
# zebra's own drop filters: preference 16 of a clsact ingress, handles
# 0x5e000000 to 0x5fffffff
ZEBRA_PREF = 16
ZEBRA_HANDLE = 0x5E000101
FOREIGN1 = (1, "all", 0x1, "02:00:00:00:99:01")
FOREIGN2 = (PREF, "ip", 0x1, "02:00:00:00:99:02")
PROTO = {"all": 0x0003, "ip": 0x0800}


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    for n in range(6):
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
    r1.cmd_raises("tc qdisc add dev r1-eth4 ingress")
    r1.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, "r1/zebra.conf"))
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


def log_mark(r1, daemon="zebra"):
    return len(r1.run("cat %s/%s.log" % (r1.gearlogdir, daemon)))


def log_since(r1, mark, daemon="zebra"):
    return r1.run("cat %s/%s.log" % (r1.gearlogdir, daemon))[mark:]


def netlink_errors(text, msg_type):
    return [line for line in text.splitlines() if "type=%s(" % msg_type in line]


def ifindex(r1, dev):
    return json.loads(r1.cmd_raises("ip -j link show dev " + dev))[0]["ifindex"]


def test_startup_read(tgen):
    """zebra read the operator's filters of r1-eth1 and r1-eth2 at startup,
    and r1-eth4 (an ingress qdisc, no filter): each read ended. r1-eth0
    has no clsact and was not read."""
    r1 = tgen.gears["r1"]
    for dev, foreign in (("r1-eth1", FOREIGN1), ("r1-eth2", FOREIGN2)):
        pref, proto, handle, mac = foreign
        expect_log(
            r1,
            0,
            filter_event("read", ifindex(r1, dev), pref, PROTO[proto], handle)
            + r" dst-mac %s" % mac,
        )
    for dev in ("r1-eth1", "r1-eth2", "r1-eth4"):
        expect_log(r1, 0, r"tc filter read: ifindex %d: done" % ifindex(r1, dev))
    assert not re.search(
        r"tc filter read: ifindex %d:" % ifindex(r1, "r1-eth0"), log_since(r1, 0)
    ), "r1-eth0 was read"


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
    smark = log_mark(r1, "sharpd")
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
    expect_log(
        r1,
        smark,
        result_line(
            "ZEBRA_TC_FILTER_ADD", ifindex(r1, "r1-eth2"), HANDLE1, PREF, 3, "refused"
        ),
        "sharpd",
    )


def expect_log(r1, mark, pattern, daemon="zebra"):
    regex = re.compile(pattern)
    test_func = functools.partial(
        lambda: bool(regex.search(log_since(r1, mark, daemon)))
    )
    result, _ = topotest.run_and_expect(test_func, True, count=20, wait=0.5)
    assert result, "%s.log has no line matching %r" % (daemon, pattern)


def result_line(request, idx, handle=0, pref=0, proto=0, outcome="done"):
    "sharpd's log line of the result of a request."
    return (
        r"tc result: %s ifindex %d handle 0x%08x preference %d protocol 0x%04x: %s"
        % (request, idx, handle, pref, proto, outcome)
    )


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
    add_by_hand(r1, "r1-eth3", PREF, "all", 0x303, "00:00:5e:00:03:03")
    expect_log(
        r1,
        mark,
        filter_event("new", idx, PREF, 0x0003, 0x303) + r" dst-mac 00:00:5e:00:03:03",
    )

    mark = log_mark(r1)
    r1.cmd_raises(
        "tc filter del dev r1-eth3 ingress pref %d handle 0x303"
        " protocol all flower" % PREF
    )
    expect_log(r1, mark, filter_event("deleted", idx, PREF, 0x0003, 0x303))

    add_by_hand(r1, "r1-eth3", PREF, "all", 0x303, "00:00:5e:00:03:03")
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
    expect_log(r1, mark, r"tc ingress qdisc deleted: ifindex %d kind clsact" % idx)


def test_clsact_deletion_no_filter_events(tgen):
    """A clsact deleted with two filters in it is one event: the kernel
    sends no delete event per filter."""
    r1 = tgen.gears["r1"]
    idx = ifindex(r1, "r1-eth3")
    r1.cmd_raises("tc qdisc replace dev r1-eth3 clsact")
    add_by_hand(r1, "r1-eth3", PREF, "all", 0x303, "00:00:5e:00:03:03")
    add_by_hand(r1, "r1-eth3", 2, "ip", 0x7, "02:00:00:00:99:03")
    mark = log_mark(r1)
    r1.cmd_raises("tc qdisc del dev r1-eth3 clsact")
    expect_log(r1, mark, r"tc ingress qdisc deleted: ifindex %d kind clsact" % idx)
    events = re.findall(
        r"tc filter event: deleted ifindex %d " % idx, log_since(r1, mark)
    )
    assert not events, "delete events per filter: %s" % events


def test_results_reach_caller(tgen):
    """sharpd learns that its clsact request, a filter added, removed and
    removed again (not there) on r1-eth3 are done."""
    r1 = tgen.gears["r1"]
    idx = ifindex(r1, "r1-eth3")
    mark = log_mark(r1, "sharpd")
    sharp(r1, "dev r1-eth3 clsact")
    expect_log(r1, mark, result_line("ZEBRA_TC_QDISC_INSTALL", idx), "sharpd")
    for request, cmd in (
        ("ZEBRA_TC_FILTER_ADD", "dst-mac %s drop" % MAC1),
        ("ZEBRA_TC_FILTER_DELETE", "remove"),
        ("ZEBRA_TC_FILTER_DELETE", "remove"),
    ):
        mark = log_mark(r1, "sharpd")
        sharp(
            r1, "dev r1-eth3 ingress preference %d handle %d %s" % (PREF, HANDLE1, cmd)
        )
        expect_log(r1, mark, result_line(request, idx, HANDLE1, PREF, 3), "sharpd")


def test_remove_after_clsact_deleted(tgen):
    """A remove of zebra's filter whose clsact was deleted by hand is done,
    and zebra logs no error for it."""
    r1 = tgen.gears["r1"]
    idx = ifindex(r1, "r1-eth3")
    sharp(r1, "dev r1-eth3 clsact")
    sharp(
        r1,
        "dev r1-eth3 ingress preference %d handle %d dst-mac %s drop"
        % (PREF, HANDLE1, MAC1),
    )
    expect_ingress(r1, "r1-eth3", zebras((HANDLE1, MAC1)))
    r1.cmd_raises("tc qdisc del dev r1-eth3 clsact")
    mark = log_mark(r1)
    smark = log_mark(r1, "sharpd")
    sharp(r1, "dev r1-eth3 ingress preference %d handle %d remove" % (PREF, HANDLE1))
    expect_log(
        r1,
        smark,
        result_line("ZEBRA_TC_FILTER_DELETE", idx, HANDLE1, PREF, 3),
        "sharpd",
    )
    errors = netlink_errors(log_since(r1, mark), "RTM_DELTFILTER")
    assert not errors, "zebra logged errors: %s" % errors


def test_plain_ingress_qdisc(tgen):
    """r1-eth4 has an operator's plain ingress qdisc: zebra's clsact request
    finds it and is done, zebra's filter goes into it, it stays an ingress
    qdisc. Deleted by hand it is the loss of the ingress filters."""
    r1 = tgen.gears["r1"]
    idx = ifindex(r1, "r1-eth4")
    mark = log_mark(r1, "sharpd")
    sharp(r1, "dev r1-eth4 clsact")
    expect_log(r1, mark, result_line("ZEBRA_TC_QDISC_INSTALL", idx), "sharpd")
    sharp(
        r1,
        "dev r1-eth4 ingress preference %d handle %d dst-mac %s drop"
        % (PREF, HANDLE1, MAC1),
    )
    expect_ingress(r1, "r1-eth4", zebras((HANDLE1, MAC1)))
    assert "ingress" in qdiscs(r1, "r1-eth4")
    assert "clsact" not in qdiscs(r1, "r1-eth4")
    mark = log_mark(r1)
    r1.cmd_raises("tc qdisc del dev r1-eth4 ingress")
    expect_log(r1, mark, r"tc ingress qdisc deleted: ifindex %d kind ingress" % idx)


def test_order_of_requests(tgen):
    """On r1-eth5, without a clsact: a clsact, a filter added, removed and
    another added, sent back to back, end with the second filter, and
    their results come back in that order."""
    r1 = tgen.gears["r1"]
    idx = ifindex(r1, "r1-eth5")
    filt = "sharp tc dev r1-eth5 ingress preference %d handle %%d " % PREF
    cmds = [
        "sharp tc dev r1-eth5 clsact",
        filt % HANDLE1 + "dst-mac %s drop" % MAC1,
        filt % HANDLE1 + "remove",
        filt % HANDLE2 + "dst-mac %s drop" % MAC2,
    ]
    mark = log_mark(r1, "sharpd")
    r1.cmd_raises("vtysh " + " ".join("-c '%s'" % c for c in cmds))
    expect_ingress(r1, "r1-eth5", zebras((HANDLE2, MAC2)))
    want = [
        result_line("ZEBRA_TC_QDISC_INSTALL", idx),
        result_line("ZEBRA_TC_FILTER_ADD", idx, HANDLE1, PREF, 3),
        result_line("ZEBRA_TC_FILTER_DELETE", idx, HANDLE1, PREF, 3),
        result_line("ZEBRA_TC_FILTER_ADD", idx, HANDLE2, PREF, 3),
    ]
    expect_log(r1, mark, r"(?s)" + r".*".join(want), "sharpd")


def test_reserved_for_zebra_refused(tgen):
    """sharpd's filter at zebra's preference and at another preference with a
    handle of zebra's on r1-eth3: both refused, neither in the kernel. sharpd
    removes a filter at zebra's preference and handle: refused, it stays."""
    r1 = tgen.gears["r1"]
    idx = ifindex(r1, "r1-eth3")
    sharp(r1, "dev r1-eth3 clsact")
    for pref, handle in ((ZEBRA_PREF, HANDLE1), (PREF, ZEBRA_HANDLE)):
        mark = log_mark(r1, "sharpd")
        sharp(
            r1,
            "dev r1-eth3 ingress preference %d handle %d dst-mac %s drop"
            % (pref, handle, MAC1),
        )
        expect_log(
            r1,
            mark,
            result_line("ZEBRA_TC_FILTER_ADD", idx, handle, pref, 3, "refused"),
            "sharpd",
        )
        got = [f for f in ingress(r1, "r1-eth3") if f[0] == pref and f[2] == handle]
        assert got == [], "a refused filter is in the kernel: %s" % got
    mine = (ZEBRA_PREF, "all", ZEBRA_HANDLE, MAC1)
    # an earlier test deleted r1-eth3's clsact by hand
    r1.cmd_raises("tc qdisc replace dev r1-eth3 clsact")
    add_by_hand(r1, "r1-eth3", *mine)
    try:
        mark = log_mark(r1, "sharpd")
        sharp(
            r1,
            "dev r1-eth3 ingress preference %d handle %d remove"
            % (ZEBRA_PREF, ZEBRA_HANDLE),
        )
        expect_log(
            r1,
            mark,
            result_line(
                "ZEBRA_TC_FILTER_DELETE", idx, ZEBRA_HANDLE, ZEBRA_PREF, 3, "refused"
            ),
            "sharpd",
        )
        assert hand(mine) in ingress(r1, "r1-eth3"), ingress(r1, "r1-eth3")
    finally:
        r1.cmd("tc filter del dev r1-eth3 ingress pref %d" % ZEBRA_PREF)


def test_reserved_reached_otherwise_refused(tgen):
    """sharpd's filter at preference 0x10010, which the kernel would get as
    zebra's 16: refused, nothing in the kernel. sharpd removes at preference
    0, which the kernel takes as every filter of the clsact: refused, the
    filter at zebra's preference and handle stays."""
    r1 = tgen.gears["r1"]
    idx = ifindex(r1, "r1-eth3")
    r1.cmd_raises("tc qdisc replace dev r1-eth3 clsact")
    mark = log_mark(r1, "sharpd")
    sharp(
        r1,
        "dev r1-eth3 ingress preference %d handle %d dst-mac %s drop"
        % (0x10000 + ZEBRA_PREF, HANDLE1, MAC1),
    )
    expect_log(
        r1,
        mark,
        r"tc result: ZEBRA_TC_FILTER_ADD ifindex %d handle 0x%08x preference \d+"
        r" protocol 0x0003: refused" % (idx, HANDLE1),
        "sharpd",
    )
    got = [f for f in ingress(r1, "r1-eth3") if f[2] == HANDLE1]
    assert got == [], "a refused filter is in the kernel: %s" % got
    mine = (ZEBRA_PREF, "all", ZEBRA_HANDLE, MAC1)
    add_by_hand(r1, "r1-eth3", *mine)
    try:
        mark = log_mark(r1, "sharpd")
        sharp(r1, "dev r1-eth3 ingress preference 0 handle %d remove" % HANDLE1)
        expect_log(
            r1,
            mark,
            result_line("ZEBRA_TC_FILTER_DELETE", idx, HANDLE1, 0, 3, "refused"),
            "sharpd",
        )
        assert hand(mine) in ingress(r1, "r1-eth3"), ingress(r1, "r1-eth3")
    finally:
        r1.cmd("tc filter del dev r1-eth3 ingress pref %d" % ZEBRA_PREF)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
