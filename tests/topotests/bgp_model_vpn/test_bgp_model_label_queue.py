#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Duplicate suppression of an UPDATE that
reverses its attributes while its label changed. An update is the tuple
(attributes, labels); bgpd compares a new one with the tuple it packed last
and with the tuple it has queued, each whole.

Topology lblqueue/ (that of ifflags/, r3 with the route-map PREPEND): r1
runs bgpd --model (AS 65001), r2 (AS 65002, on r1-eth0) and r3 (AS 65003,
on r1-eth1) a classic bgpd with IPv4 VPN sessions to r1. r3 announces
10.3.1.0/24, RD 65003:1, label 3333; r1 sends it on to r2.

The sequence, while r1's advertisement-interval toward r2 (20 s) holds the
queue after the last UPDATE r2 got:
- the label: l3vpn-multi-domain-switching on r1-eth1 toggled (r1's own
  label or r3's 3333 toward r2);
- the attributes B: r3 sends the route with its AS prepended once more
  (route-map PREPEND on its session to r1);
- the attributes back to A: r3 takes the route-map back.
r2 must end with the new label, r1's zebra with the swap of the new label
only. Observed at r2's VPN table (the label), at r1's VPN table (the
AS_PATH r1 got, so each step is in before the next) and at r1's zebra (the
swaps of BGP to 3333), each on its own. The kernel must have MPLS: without
it the test fails, a pass would not show zebra's state.

Each state of suppress-duplicate-updates: true (the defect needs it),
false, and not written (the profile's default, true for traditional).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config, config_loads_ok, edit_ok
from lib.topogen import Topogen
from tenant_lib import BGP, TOP, backend, established, wait_for

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

TOPOLOGY = "lblqueue"
MODULE = "frr-bgp:bgp"
INTERFACES = TOP + "/all-instances/interface"
R1 = "192.0.2.1"
R2 = "192.0.2.2"
R3 = "192.0.3.3"
R1_TO_R3 = "192.0.3.1"
RD = "65003:1"
PREFIX = "10.3.1.0/24"
R3_LABEL = 3333
# the advertisement-interval of r1 toward r2: long enough for the three
# steps, the queue drains when it ends
INTERVAL = 20
A_PATH = "65003"
B_PATH = "65003 65003"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model, r2 and r3 with a classic bgpd, from lblqueue/."
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        conf = os.path.join(CWD, TOPOLOGY, name, "frr.conf")
        if name == "r1":
            router.load_frr_config(conf, extra_daemons=[("bgpd", "--model")])
        else:
            router.load_frr_config(conf, extra_daemons=["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def vpn_neighbor(address, asn, **timers):
    "A neighbor of r1 in IPv4 VPN only."
    data = {
        "address": address,
        "remote-as": asn,
        "address-family": {
            "ipv4-unicast": {"admin-state": "disable"},
            "ipv4-vpn": {"admin-state": "enable"},
        },
    }
    if timers:
        data["timers"] = timers
    return data


def instance(suppress):
    "r1's instance, suppress-duplicate-updates as suppress says (None: not written)."
    data = {
        "autonomous-system": 65001,
        "router-id": "10.255.0.1",
        "ebgp-requires-policy": False,
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
        "neighbor": [
            vpn_neighbor(R2, 65002, **{"advertisement-interval": INTERVAL}),
            vpn_neighbor(R3, 65003),
        ],
    }
    if suppress is not None:
        data["suppress-duplicate-updates"] = suppress
    return data


def switching(r1, on):
    "l3vpn-multi-domain-switching of r1-eth1."
    entry = {"name": "r1-eth1", "l3vpn-multi-domain-switching": on}
    edit_ok(r1, "merge", TOP, {MODULE: {"all-instances": {"interface": [entry]}}})


def route_paths(router):
    "The paths of r3's route at router, None where bgpd did not answer."
    route = router.vtysh_json("show bgp ipv4 vpn rd %s %s json" % (RD, PREFIX))
    if route is None:
        return None
    return route.get(RD, {}).get("paths", [])


def r2_label(r2):
    "The one label r2 has r3's route with, None where it has not one path with one."
    paths = route_paths(r2)
    if paths is None:
        return None
    got = [path.get("remoteLabels") for path in paths]
    if len(got) != 1 or not got[0] or len(got[0]) != 1:
        return None
    return got[0][0]


def r2_label_is(r2, want):
    "A check: r2 has r3's route with the label want."

    def check():
        got = r2_label(r2)
        if got == want:
            return None
        return "r2 has %s %s with label %s, not %s" % (RD, PREFIX, got, want)

    return check


def r1_has_path(r1, aspath):
    "A check: r1 has r3's route with the AS_PATH aspath."

    def check():
        paths = route_paths(r1)
        if paths is None:
            return "r1 did not answer for %s %s" % (RD, PREFIX)
        got = [path.get("aspath", {}).get("string") for path in paths]
        if got == [aspath]:
            return None
        return "r1 has %s %s with the AS_PATHs %s, not %s" % (RD, PREFIX, got, aspath)

    return check


def swaps(r1):
    """The label swaps of BGP in r1's zebra: per in-label, its out-labels
    (sorted) and whether zebra has the entry and each of its next hops
    installed. r1 holds no other BGP route than r3's: every BGP swap is
    one of r3's route. None where zebra did not answer."""
    table = r1.vtysh_json("show mpls table json")
    if table is None:
        return None
    found = {}
    for label, entry in table.items():
        hops = [hop for hop in entry.get("nexthops", []) if hop.get("type") == "BGP"]
        if hops:
            found[int(label)] = (
                sorted(hop.get("outLabel") for hop in hops),
                bool(entry.get("installed"))
                and all(hop.get("installed") for hop in hops),
            )
    return found


def swaps_are(r1, want):
    """A check: r1's zebra swaps the labels want to r3's label, installed,
    and has no other swap of BGP."""

    def check():
        got = swaps(r1)
        if got is None:
            return "r1's zebra did not answer"
        if got == {label: ([R3_LABEL], True) for label in want}:
            return None
        return "r1's zebra swaps %s (out-labels, installed), not %s to %d" % (
            got,
            want,
            R3_LABEL,
        )

    return check


def one_swap(r1):
    "The one label r1's zebra swaps to r3's, installed, after waiting for it."

    def check():
        got = swaps(r1)
        if got and len(got) == 1 and list(got.values()) == [([R3_LABEL], True)]:
            return None
        return "r1's zebra swaps %s" % got

    wait_for(check, "one swap at r1")
    return list(swaps(r1))[0]


def prepend(r3, on):
    "r3's route-map PREPEND on its session to r1, or not."
    config(
        r3,
        "configure terminal\nrouter bgp 65003\naddress-family ipv4 vpn\n"
        "%sneighbor %s route-map PREPEND out\n" % ("" if on else "no ", R1_TO_R3),
    )


def has_mpls(router):
    "The kernel of router has MPLS (zebra installs label swaps)."
    return (
        router.run("test -e /proc/sys/net/mpls/conf/lo/input && echo yes").strip()
        == "yes"
    )


def reverse_while_queued(r1, r2, r3, old):
    """The label changes (switching already toggled by the caller), then
    the attributes go to B and back to A, each step in at r1 before the
    next, all while r1's queue toward r2 holds: r2 still has old after it."""
    prepend(r3, True)
    wait_for(r1_has_path(r1, B_PATH), "r1 with r3's route prepended")
    prepend(r3, False)
    wait_for(r1_has_path(r1, A_PATH), "r1 with r3's route as before")
    got = r2_label(r2)
    assert got == old, (
        "r2 has label %s before the advertisement-interval ended, not %s: "
        "the queue did not hold, the test shows nothing" % (got, old)
    )


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = (tgen.gears[name] for name in ("r1", "r2", "r3"))
    assert has_mpls(r1), "r1's kernel has no MPLS: zebra's swaps cannot be seen"
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    edit_ok(r1, "merge", BGP, {MODULE: instance(True)})
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(established(r3, R1_TO_R3), "r3 never reached r1")
    wait_for(r2_label_is(r2, R3_LABEL), "r3's route at r2 with r3's label")


@pytest.mark.parametrize("suppress", [True, False, None], ids=["on", "off", "unset"])
def test_a_label_change_survives_an_attribute_reversal(tgen, suppress):
    """Switching on, then off with the reversal queued: r2 gets r3's label,
    r1's zebra has no swap. Switching on again with the reversal queued: r2
    gets r1's label, r1's zebra swaps it to r3's."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = (tgen.gears[name] for name in ("r1", "r2", "r3"))
    assert has_mpls(r1), "r1's kernel has no MPLS: zebra's swaps cannot be seen"
    if suppress is None:
        edit_ok(r1, "delete", BGP + "/suppress-duplicate-updates")
    else:
        edit_ok(r1, "merge", BGP, {MODULE: instance(suppress)})

    # packed: (A, r1's label), sent just now
    switching(r1, True)
    wait_for(
        lambda: None if r2_label(r2) not in (None, R3_LABEL) else r2_label(r2),
        "r2 with r1's label",
        count=2 * INTERVAL + 30,
    )
    own = r2_label(r2)
    wait_for(swaps_are(r1, [own]), "r1's zebra swaps %d" % own)

    # queued: (A, 3333), (B, 3333), (A, 3333)
    switching(r1, False)
    wait_for(swaps_are(r1, []), "r1's zebra still swaps %d" % own)
    reverse_while_queued(r1, r2, r3, own)
    wait_for(
        r2_label_is(r2, R3_LABEL),
        "r2 with r3's label after the queue drained",
        count=2 * INTERVAL + 30,
    )
    wait_for(swaps_are(r1, []), "r1's zebra swaps after the queue drained")

    # packed: (A, 3333), sent just now; queued: (A, r1's), (B, r1's), (A, r1's)
    switching(r1, True)
    own = one_swap(r1)
    reverse_while_queued(r1, r2, r3, R3_LABEL)
    wait_for(
        r2_label_is(r2, own),
        "r2 with r1's label after the queue drained",
        count=2 * INTERVAL + 30,
    )
    wait_for(swaps_are(r1, [own]), "r1's zebra swaps after the queue drained")

    # back to r3's label for the next state
    switching(r1, False)
    wait_for(
        r2_label_is(r2, R3_LABEL),
        "r2 with r3's label at the end",
        count=2 * INTERVAL + 30,
    )


def r1_best_is(r1, aspath, count):
    "A check: r1 has count paths of r3's route, the best with the AS_PATH aspath."

    def check():
        paths = route_paths(r1)
        best = [
            path.get("aspath", {}).get("string")
            for path in paths
            if path.get("bestpath", {}).get("overall")
        ]
        if len(paths) == count and best == [aspath]:
            return None
        return "r1 has %d paths, the best with %s, not %d with %s" % (
            len(paths),
            best,
            count,
            aspath,
        )

    return check


def r2_announces(r2, on):
    "r2 announces r3's RD and prefix itself, label 2222, or not."
    config(
        r2,
        "configure terminal\nrouter bgp 65002\naddress-family ipv4 vpn\n"
        "%snetwork %s rd %s label 2222\n" % ("" if on else "no ", PREFIX, RD),
    )


def test_a_replaced_path_gives_its_swap_back(tgen):
    """The walk of the switching flag: r3's path A
    holds a swap of r1 while it is the best (switching on r1-eth1). r2's
    path B replaces it (r3 prepends), A stays in r1's table: the swap of A
    goes with the replacement, and stays gone when switching goes off. Before,
    A kept its binding, and the edit of the flag walked the selected path B
    only (over r1-eth0), so the swap stayed."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = (tgen.gears[name] for name in ("r1", "r2", "r3"))
    assert has_mpls(r1), "r1's kernel has no MPLS: zebra's swaps cannot be seen"

    switching(r1, True)
    own = one_swap(r1)
    try:
        r2_announces(r2, True)
        prepend(r3, True)
        wait_for(r1_best_is(r1, "65002", 2), "r1 with r2's path as the best")
        wait_for(swaps_are(r1, []), "the swap of r3's replaced path %d" % own)
        switching(r1, False)
        wait_for(swaps_are(r1, []), "a swap after switching went off")
    finally:
        r2_announces(r2, False)
        prepend(r3, False)
    wait_for(r1_best_is(r1, A_PATH, 1), "r1 with r3's path alone")
    wait_for(swaps_are(r1, []), "a swap with switching off at the end")
    wait_for(
        r2_label_is(r2, R3_LABEL),
        "r2 with r3's label at the end",
        count=2 * INTERVAL + 30,
    )
