#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The label of an IPv4 address, of a plain one and of a point-to-point one,
can be added, changed and removed on an address that exists: zebra takes
the address out of the kernel and puts it in again with the new label.

- In an ordinary commit: each of the three transitions on each of the two
  kinds of address.
- A change of the label of the primary address of a subnet: Linux takes
  the secondaries of the subnet out with it or, with promote_secondaries,
  makes one of them the primary. Both addresses are there afterwards.
- A secondary added in the same commit as a change of its primary's
  label is there afterwards.
- Two label changes in one commit on an interface that is shut down: the
  addresses wait for the interface, zebra keeps nothing it freed.
- A label longer than 15 bytes is refused at its commit, one of 15 bytes
  is taken.
- 192.0.2.1/24 and 192.0.2.1/32: a change of the label of the /32 and its
  removal touch the /32 only.
- In a first configuration that replaces what zebra holds: zebra holds
  both addresses with labels, mgmtd restarts alone, and `vtysh -b` loads a
  file that has the plain address without its label and the
  point-to-point address with another label. zebra takes it and is in
  sync with running.

r1 runs mgmtd, zebra and staticd. The tests run in order, each from the
state it sets up itself.
"""

import os
import shlex
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

pytestmark = [pytest.mark.mgmtd]

IFNAME = "r1-eth0"
PLAIN = "192.0.2.5/24"
P2P = "192.0.2.9"
PEER = "192.0.2.10/32"
FRR_CONF = "/etc/frr/frr.conf"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def plain_line(label=None):
    return "ip address %s%s" % (PLAIN, " label " + label if label else "")


def p2p_line(label=None):
    return "ip address %s peer %s%s" % (P2P, PEER, " label " + label if label else "")


def configure(router, lines):
    "Run lines under interface IFNAME in a configuration session, which must succeed."
    args = " ".join("-c %s" % shlex.quote(line) for line in lines)
    status, out, err = router.net.cmd_status(
        "vtysh -c 'configure terminal' -c 'interface %s' %s" % (IFNAME, args),
        warn=False,
    )
    assert status == 0, "%s refused (%d): %s%s" % (lines, status, out, err)
    assert "not allowed" not in out + err, "%s refused: %s%s" % (lines, out, err)


def kernel_labels(router):
    "{address as `ip` shows it: its label} of the IPv4 addresses on IFNAME."
    out = router.cmd("ip -4 -o addr show dev %s" % IFNAME)
    got = {}
    for line in out.splitlines():
        words = line.split("\\")[0].split()
        if "inet" not in words:
            continue
        address = words[words.index("inet") + 1]
        if "peer" in words:
            address += " peer " + words[words.index("peer") + 1]
        # after the scope and its flags ("secondary" and the like)
        label = None
        if "scope" in words:
            for word in words[words.index("scope") + 2 :]:
                if word == IFNAME or word.startswith(IFNAME + ":"):
                    label = word
        got[address] = label
    return got


def labels_ok(router, want):
    """The kernel has on IFNAME the addresses of want ({address: label},
    None: the address without a label of its own) and no other."""
    want = {address: label or IFNAME for address, label in want.items()}

    def check():
        got = kernel_labels(router)
        return None if got == want else "the kernel has %s, want %s" % (got, want)

    ok, why = topotest.run_and_expect(check, None, count=40, wait=0.5)
    assert ok, why


PLAIN_KEY = PLAIN
P2P_KEY = "%s peer %s" % (P2P, PEER)


def start_from(router, plain=None, p2p=None):
    """IFNAME has the plain address with label plain and the point-to-point
    one with label p2p (None: without a label of its own), both new."""
    for line in (plain_line(), p2p_line()):
        # refused where there is none: the kernel tells
        router.cmd(
            "vtysh -c 'configure terminal' -c 'interface %s' -c %s"
            % (IFNAME, shlex.quote("no " + line))
        )
    labels_ok(router, {})
    configure(router, [plain_line(plain), p2p_line(p2p)])
    labels_ok(router, {PLAIN_KEY: plain, P2P_KEY: p2p})


def transition_ok(router, start, line, want):
    "From start (plain, p2p labels), line in a commit of its own gives want."
    start_from(router, *start)
    configure(router, [line])
    labels_ok(router, {PLAIN_KEY: want[0], P2P_KEY: want[1]})


A = IFNAME + ":a"
B = IFNAME + ":b"


def test_plain_label_added(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    transition_ok(tgen.gears["r1"], (None, None), plain_line(A), (A, None))


def test_plain_label_changed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    transition_ok(tgen.gears["r1"], (A, None), plain_line(B), (B, None))


def test_plain_label_removed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    transition_ok(tgen.gears["r1"], (A, None), plain_line(), (None, None))


def test_p2p_label_added(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    transition_ok(tgen.gears["r1"], (None, None), p2p_line(A), (None, A))


def test_p2p_label_changed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    transition_ok(tgen.gears["r1"], (None, A), p2p_line(B), (None, B))


def test_p2p_label_removed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    transition_ok(tgen.gears["r1"], (None, A), p2p_line(), (None, None))


SECOND = "192.0.2.6/24"


def zebra_addresses(router):
    "The IPv4 addresses zebra has on IFNAME, as `show interface json` lists them."
    data = router.vtysh_cmd("show interface %s json" % IFNAME, isjson=True)
    data = data.get(IFNAME, data)
    return sorted(
        a["address"] for a in data.get("ipAddresses", []) if "." in a["address"]
    )


@pytest.mark.parametrize("promote", [0, 1])
def test_relabel_keeps_the_secondaries(tgen, promote):
    """The plain address is the primary of its subnet, a second address of
    the subnet is a secondary. Linux takes the secondaries out with the
    primary (promote 0) or makes one of them the primary (promote 1,
    promote_secondaries set): after a change of the primary's label both
    addresses are in the kernel and in zebra in either case."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.cmd_raises(
        "sysctl -w net.ipv4.conf.%s.promote_secondaries=%d" % (IFNAME, promote)
    )
    start_from(r1, A, None)
    configure(r1, ["ip address " + SECOND])
    labels_ok(r1, {PLAIN_KEY: A, P2P_KEY: None, SECOND: None})

    configure(r1, [plain_line(B)])
    labels_ok(r1, {PLAIN_KEY: B, P2P_KEY: None, SECOND: None})
    want = sorted([PLAIN, P2P + "/32", SECOND])

    def check():
        got = zebra_addresses(r1)
        return None if got == want else "zebra has %s, want %s" % (got, want)

    ok, why = topotest.run_and_expect(check, None, count=40, wait=0.5)
    assert ok, why

    configure(r1, ["no ip address " + SECOND])
    labels_ok(r1, {PLAIN_KEY: B, P2P_KEY: None})
    r1.cmd_raises("sysctl -w net.ipv4.conf.%s.promote_secondaries=0" % IFNAME)


def load_file(router, lines):
    "lines under interface IFNAME in one commit (vtysh -f), which must succeed."
    path = "/tmp/address-label-%d.conf" % os.getpid()
    write_daemon_file(
        router,
        path,
        "interface %s\n%sexit\n" % (IFNAME, "".join(" %s\n" % l for l in lines)),
    )
    status, out, err = router.net.cmd_status("vtysh -f " + path, warn=False)
    assert status == 0, "%s refused (%d): %s%s" % (lines, status, out, err)


def zebra_ok(router, want):
    "zebra has the IPv4 addresses of want on IFNAME and no other."
    want = sorted(want)

    def check():
        got = zebra_addresses(router)
        return None if got == want else "zebra has %s, want %s" % (got, want)

    ok, why = topotest.run_and_expect(check, None, count=40, wait=0.5)
    assert ok, why


@pytest.mark.parametrize("added", ["192.0.2.3/24", "192.0.2.7/24"])
def test_secondary_added_with_a_relabel(tgen, added):
    """A secondary of the plain address's subnet comes in the same commit as
    the change of the primary's label, below or above the primary: Linux
    would take it out with the primary, it is there afterwards."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.cmd_raises("sysctl -w net.ipv4.conf.%s.promote_secondaries=0" % IFNAME)
    start_from(r1, A, None)
    load_file(r1, [plain_line(B), "ip address " + added])
    labels_ok(r1, {PLAIN_KEY: B, P2P_KEY: None, added: None})
    zebra_ok(r1, [PLAIN, P2P + "/32", added])
    configure(r1, ["no ip address " + added])
    labels_ok(r1, {PLAIN_KEY: B, P2P_KEY: None})


def test_relabel_twice_on_a_shut_down_interface(tgen):
    """The primary and a secondary of a subnet both get another label in one
    commit while the interface is shut down: both go out of the kernel and
    wait for the interface, `show interface` walks what zebra keeps, and
    both come back with their new labels when the interface comes up."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.cmd_raises("sysctl -w net.ipv4.conf.%s.promote_secondaries=0" % IFNAME)
    start_from(r1, A, None)
    configure(r1, ["ip address %s label %s" % (SECOND, A)])
    labels_ok(r1, {PLAIN_KEY: A, P2P_KEY: None, SECOND: A})
    configure(r1, ["shutdown"])

    load_file(r1, [plain_line(B), "ip address %s label %s" % (SECOND, B)])
    labels_ok(r1, {P2P_KEY: None})
    for _ in range(3):
        r1.vtysh_cmd("show interface %s" % IFNAME)
        r1.vtysh_cmd("show interface %s json" % IFNAME)
    assert not tgen.routers_have_failure(), tgen.errors

    configure(r1, ["no shutdown"])
    labels_ok(r1, {PLAIN_KEY: B, P2P_KEY: None, SECOND: B})
    zebra_ok(r1, [PLAIN, P2P + "/32", SECOND])
    configure(r1, ["no ip address %s label %s" % (SECOND, B)])
    labels_ok(r1, {PLAIN_KEY: B, P2P_KEY: None})


LONGEST = IFNAME + ":abcdefg"


def test_label_length(tgen):
    """A label of 15 bytes, the kernel's limit, is taken. One of 16 bytes is
    refused at its commit: the address keeps the label it has."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert len(LONGEST) == 15
    start_from(r1, A, None)
    configure(r1, [plain_line(LONGEST)])
    labels_ok(r1, {PLAIN_KEY: LONGEST, P2P_KEY: None})

    for line in (plain_line(LONGEST + "h"), p2p_line(LONGEST + "h")):
        status, out, err = r1.net.cmd_status(
            "vtysh -c 'configure terminal' -c 'interface %s' -c %s"
            % (IFNAME, shlex.quote(line)),
            warn=False,
        )
        assert status != 0 or "failed" in (out + err).lower(), "%s was taken: %s%s" % (
            line,
            out,
            err,
        )
    labels_ok(r1, {PLAIN_KEY: LONGEST, P2P_KEY: None})
    running = r1.vtysh_cmd("show running-config")
    assert LONGEST + "h" not in running, "running has the long label:\n%s" % running


SAME_LOCAL_24 = "192.0.2.1/24"
SAME_LOCAL_32 = "192.0.2.1/32"


def test_same_local_address(tgen):
    """192.0.2.1/24 and 192.0.2.1/32 have the same local address: a change of
    the label of the /32 and the removal of the /32 leave the /24 as it is."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    start_from(r1, None, None)
    configure(r1, ["no " + plain_line(), "no " + p2p_line()])
    labels_ok(r1, {})
    configure(r1, ["ip address " + SAME_LOCAL_24, "ip address " + SAME_LOCAL_32])
    labels_ok(r1, {SAME_LOCAL_24: None, SAME_LOCAL_32: None})

    configure(r1, ["ip address %s label %s" % (SAME_LOCAL_32, A)])
    labels_ok(r1, {SAME_LOCAL_24: None, SAME_LOCAL_32: A})
    zebra_ok(r1, [SAME_LOCAL_24, SAME_LOCAL_32])

    configure(r1, ["no ip address %s label %s" % (SAME_LOCAL_32, A)])
    labels_ok(r1, {SAME_LOCAL_24: None})
    zebra_ok(r1, [SAME_LOCAL_24])
    configure(r1, ["no ip address " + SAME_LOCAL_24])
    labels_ok(r1, {})


def zebra_initial_config(router):
    "zebra's Initial-Config line in `show mgmt backend-adapter all`."
    name = None
    for line in router.vtysh_cmd("show mgmt backend-adapter all").splitlines():
        words = [w.strip() for w in line.split(":", 1)]
        if len(words) != 2:
            continue
        if words[0] == "Client":
            name = words[1]
        elif words[0] == "Initial-Config" and name == "zebra":
            return words[1]
    return None


def test_replacement_relabels(tgen):
    """zebra holds both addresses with labels, mgmtd restarts alone and the
    file loaded has the plain address without its label and the
    point-to-point one with another: zebra takes it, in sync."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    start_from(r1, A, A)

    r1.net.killRouterDaemons(["mgmtd"])
    error = r1.net.startRouterDaemons(["mgmtd"], replay_config=False)
    assert error == "", "starting mgmtd: %s" % error
    write_daemon_file(
        r1,
        FRR_CONF,
        "interface %s\n %s\n %s\nexit\n" % (IFNAME, plain_line(), p2p_line(B)),
    )
    status, out, err = r1.net.cmd_status("vtysh -b", warn=False)
    assert status == 0, "vtysh -b exited %d:\n%s%s" % (status, out, err)

    ok, why = topotest.run_and_expect(
        lambda: zebra_initial_config(r1), "sent", count=60, wait=0.5
    )
    assert ok, "zebra's first configuration: %s" % why
    labels_ok(r1, {PLAIN_KEY: None, P2P_KEY: B})
