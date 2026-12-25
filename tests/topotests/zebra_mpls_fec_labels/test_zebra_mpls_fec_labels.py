#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
zebra's FEC label bindings, configured through mgmtd, against the labels
r1's bgpd registers for the labeled-unicast prefixes it receives.

r2 sends A and C, r3 sends B and I (I with Prefix-SID label index 5), all
three on one LAN. r1's bgpd registers each prefix with zebra: A, B and C
with a label of its label pool, I with its label index, from which zebra
derives the label of the global label block.

After every step r1's zebra holds each prefix's label as the rule says,
and the label forwarding entry of each held label carries exactly the
nexthops of the prefixes that hold it, and bgpd has the label zebra gave
the prefix:

- Bindings that exchange labels in one commit (two, in both orders of
  creation, and three in a rotation) all forward afterwards, also when
  the exchange comes with a mgmtd restarted on a changed frr.conf and
  after a zebra restart.
- A binding on a label that a prefix registered by bgpd holds waits:
  its prefix keeps the label it had, "show mpls fec" names the holder,
  and the binding takes the label when the holder lets it go.
- A binding on the label an index derives waits the same way, and
  takes the label when the global block moves the index away. A binding
  and an index-derived label exchange labels with the global block in
  one commit.
"""

import json
import os
import re

import pytest
from lib.mgmt_edit import config_loads_ok, edit_ok, native_edit_ok
from lib.topogen import Topogen
from lib.topotest import write_daemon_file
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.mgmtd, pytest.mark.bgpd]

MPLS = "/frr-zebra:zebra/mpls"
FRR_CONF = "/etc/frr/frr.conf"

A = "10.10.1.0/24"
B = "10.10.2.0/24"
C = "10.10.3.0/24"
I = "10.10.4.0/24"
PREFIXES = (A, B, C, I)
NEXTHOP = {A: "10.0.0.2", B: "10.0.0.3", C: "10.0.0.2", I: "10.0.0.3"}

# I's label index and the global block zebra uses without configuration
INDEX = 5
GLOBAL_DEFAULT = 8000

# the bindings mgmtd holds: {prefix: label}
_bindings = {}
# the prefixes r1 receives
_present = set(PREFIXES)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1", "r2", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2", "r3"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()
    for name in ("r1", "r2", "r3"):
        config_loads_ok(tgen.gears[name])
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module")
def r1(tgen):
    return tgen.gears["r1"]


def zebra_fecs(router):
    """zebra's FECs: {prefix: (label, the prefix its binding waits for or
    None)}."""
    got = {}
    prefix = None
    for line in router.vtysh_cmd("show mpls fec").splitlines():
        if line and not line.startswith(" "):
            prefix = line.strip()
            got[prefix] = [None, None]
        elif prefix and line.strip().startswith("Label: "):
            got[prefix][0] = line.strip()[len("Label: ") :].split(",")[0]
        elif prefix:
            found = re.match(r"\s+Configured label \S+ waits for (\S+)", line)
            if found:
                got[prefix][1] = found.group(1)
    return {prefix: tuple(entry) for prefix, entry in got.items()}


def zebra_bgp_lsps(router):
    "zebra's label forwarding entries of bgpd's routes: {in-label: [nexthops]}."
    table = json.loads(router.vtysh_cmd("show mpls table json") or "{}")
    got = {}
    for entry in table.values():
        nexthops = sorted(
            nh["nexthop"] for nh in entry.get("nexthops", []) if nh.get("type") == "BGP"
        )
        if nexthops:
            got[str(entry["inLabel"])] = nexthops
    return got


def bgp_local_label(router, prefix):
    "The label r1's bgpd has for prefix, from zebra, or None."
    out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % prefix) or "{}")
    label = out.get("localLabel")
    return None if label is None else str(label)


def wrong_state(router, want, waits=None):
    """What r1 has other than: each prefix of want holds its label (want
    may leave a prefix out: it holds a label no other prefix holds), the
    bindings of waits wait for their holder ({prefix: holder}), each held
    label forwards to the nexthops of its holders and nothing else, and
    bgpd has the label zebra gave each prefix."""
    waits = waits or {}
    wrong = []
    fecs = zebra_fecs(router)
    held = {}
    for prefix in sorted(set(fecs) - _present):
        wrong.append("zebra has a FEC of %s, which r1 does not receive" % prefix)
    for prefix in sorted(_present):
        if prefix not in fecs:
            wrong.append("zebra has no FEC %s" % prefix)
            continue
        label, waiting = fecs[prefix]
        if prefix in want and label != want[prefix]:
            wrong.append("%s holds label %s, not %s" % (prefix, label, want[prefix]))
        if waiting != waits.get(prefix):
            wrong.append(
                "%s's binding waits for %s, not %s"
                % (prefix, waiting, waits.get(prefix))
            )
        if label is not None and label.isdigit():
            held.setdefault(label, []).append(prefix)
    for label, prefixes in held.items():
        if len(prefixes) > 1:
            wrong.append("label %s is held by %s" % (label, prefixes))
    lsps = zebra_bgp_lsps(router)
    want_lsps = {
        label: sorted(NEXTHOP[prefix] for prefix in prefixes)
        for label, prefixes in held.items()
    }
    if lsps != want_lsps:
        wrong.append("label forwarding %s, not %s" % (lsps, want_lsps))
    for prefix in sorted(_present):
        label = fecs.get(prefix, (None, None))[0]
        local = bgp_local_label(router, prefix)
        if label is not None and label.isdigit() and local != label:
            wrong.append("bgpd has label %s for %s, zebra %s" % (local, prefix, label))
    return wrong


@retry(retry_timeout=40)
def wait_state(router, want, waits):
    wrong = wrong_state(router, want, waits)
    return None if not wrong else "; ".join(wrong)


def state_ok(router, want, waits=None):
    wrong = wait_state(router, want, waits)
    assert wrong is None, "%s: %s" % (router.name, wrong)


def labels(router):
    "The labels r1's zebra holds now: {prefix: label}."
    return {prefix: entry[0] for prefix, entry in zebra_fecs(router).items()}


# the global label block mgmtd holds, None for the default
_global = [None]


def bind(router, bindings, global_block=False):
    """mgmtd's bindings are those of bindings, and its global label block
    global_block ((start, end), None for the default, False for the one it
    has), after one commit: a native replace of mpls with all of it and
    the dynamic block of frr.conf. frr-zebra is configured through the
    classic CLI otherwise, which commits each line alone."""
    if global_block is not False:
        _global[0] = global_block
    mpls = {"dynamic-label-block": {"start": 5000, "end": 5999}}
    if bindings:
        mpls["fec-binding"] = [
            {"prefix": prefix, "label": int(label)}
            for prefix, label in sorted(bindings.items())
        ]
    if _global[0]:
        mpls["global-label-block"] = {"start": _global[0][0], "end": _global[0][1]}
    native_edit_ok(router, "replace", MPLS, {"frr-zebra:mpls": mpls})
    _bindings.clear()
    _bindings.update(bindings)


def test_start(r1):
    """Every prefix holds the label bgpd registered: A, B and C one of its
    pool, I the one its index derives from the default global block."""
    state_ok(r1, {I: str(GLOBAL_DEFAULT + INDEX)})
    got = labels(r1)
    for prefix in (A, B, C):
        assert 5000 <= int(got[prefix]) <= 5999, "%s: %s" % (prefix, got)


@pytest.mark.parametrize("first", [A, B])
def test_swap_bindings(r1, first):
    """A and B bound to 100 and 200, the binding of first created first,
    then both labels exchanged in one commit: both forward. The bindings
    go again."""
    second = B if first == A else A
    labels_of = {A: ("100", "200"), B: ("200", "100")}
    bind(r1, {first: labels_of[first][0]})
    bind(r1, {first: labels_of[first][0], second: labels_of[second][0]})
    state_ok(r1, {A: "100", B: "200"})

    bind(r1, {A: "200", B: "100"})
    state_ok(r1, {A: "200", B: "100"})

    bind(r1, {})
    state_ok(r1, {})


def test_rotate_bindings(r1):
    "A, B and C bound to 100, 200 and 300 rotate their labels in one commit."
    bind(r1, {A: "100", B: "200", C: "300"})
    state_ok(r1, {A: "100", B: "200", C: "300"})

    bind(r1, {A: "200", B: "300", C: "100"})
    state_ok(r1, {A: "200", B: "300", C: "100"})


def restart_mgmtd_with(router, bindings):
    """mgmtd restarts alone with r1's frr.conf and the lines of bindings.
    Its first configuration of zebra exchanges what zebra holds."""
    with open(os.path.join(CWD, "r1/frr.conf")) as conf:
        text = conf.read()
    lines = "".join(
        "mpls label bind %s %s\n" % (prefix, label)
        for prefix, label in sorted(bindings.items())
    )
    # the lines go before the tree of BGP, which runs to the end
    text = text.replace("yang-config json\n", lines + "!\nyang-config json\n", 1)
    write_daemon_file(router, FRR_CONF, text)
    router.net.killRouterDaemons(["mgmtd"])
    error = router.net.startRouterDaemons(["mgmtd"])
    assert error == "", error
    config_loads_ok(router)
    # bgpd --model ends with its session to mgmtd, a new one starts
    error = router.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", "starting bgpd: %s" % error
    _bindings.clear()
    _bindings.update(bindings)


def test_restart_mgmtd_rotates_bindings(r1):
    """mgmtd restarts with a frr.conf that rotates the three bindings back:
    all three forward."""
    restart_mgmtd_with(r1, {A: "100", B: "200", C: "300"})
    state_ok(r1, {A: "100", B: "200", C: "300"})


def test_restart_zebra_keeps_bindings(r1):
    """zebra restarts: it takes the bindings from mgmtd and bgpd's
    registrations again, and all three forward."""
    r1.net.killRouterDaemons(["zebra"])
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "starting zebra: %s" % error
    state_ok(r1, {A: "100", B: "200", C: "300"})

    bind(r1, {})
    state_ok(r1, {})


def test_binding_waits_for_index_label(r1):
    """A bound to the label I's index derives: the binding waits for I. The
    global block moves I's label away and A takes it. Then A and I
    exchange labels with the global block in one commit."""
    before = labels(r1)
    derived = str(GLOBAL_DEFAULT + INDEX)
    bind(r1, {A: derived})
    state_ok(r1, {A: before[A], I: derived}, waits={A: I})

    bind(r1, dict(_bindings), global_block=(9000, 9999))
    state_ok(r1, {A: derived, I: "9005"})

    bind(r1, {A: "9005"}, global_block=None)
    state_ok(r1, {A: "9005", I: derived})

    bind(r1, {})
    state_ok(r1, {I: derived})


def test_binding_waits_for_registered_label(r1, tgen):
    """A bound to the label bgpd registered for B: the binding waits for B,
    A keeps its label and forwarding, B keeps its own. When r3 withdraws
    B, A takes the label. The binding goes."""
    before = labels(r1)
    taken = before[B]
    bind(r1, {A: taken})
    state_ok(r1, {A: before[A], B: taken}, waits={A: B})

    edit_ok(
        tgen.gears["r3"],
        "remove",
        "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp/address-family"
        "/ipv4-unicast/network[prefix='%s']" % B,
    )
    _present.discard(B)
    state_ok(r1, {A: taken})

    bind(r1, {})
    state_ok(r1, {})


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
