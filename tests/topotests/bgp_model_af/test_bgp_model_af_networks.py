#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The networks of an instance in a model bgpd:
the list network of the unicast families and the rd lists of VPN, each
entry made, changed in place where its setter can, made again where it
cannot, and removed, from the tree alone.

- backdoor (IPv4): true, the network is not advertised (r2 has no path
  from r1) and r2's route of the prefix is in r1's zebra with the local
  distance 200; false and unset, r2 has r1's path; the network with
  backdoor removed: r2's route back at distance 20 in r1's zebra, without
  a change at r2.
- label-index (labeled unicast, at r3): 10, then 20 (the setter refuses a
  change in place: the network is made again), unset: no index; the
  network removed: r3 has no route.
- VPN: rd-as2 65000:7 with label 100, then 200, in place (r3 gets one
  UPDATE for it); an rd-as4 65000:7 of the same prefix with label 300 is a
  second route at r3 (the two RD types, which no RD text tells apart, are
  told apart by their order in r3's table); rd-as2 removed, rd-as4 stays
  with label 300.
- The tree reached live is the one of a cold start (same_tree()). There
  the labeled-unicast network is made before r3's session comes up: r3
  gets it from the walk of the whole table at the session's start, which
  covers the table of labeled unicast (subgroup_announce_table()).
"""

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lists_lib import (
    R2_PREFIX,
    TOPOLOGY,
    paths,
    r2_has,
    r2_has_is,
    start,
    up,
    vtysh_json,
)
from scalars_lib import (
    commit,
    distance_is,
    family,
    family_lines,
    lines_are,
    remove,
    same_tree,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NAMES = ("r1", "r2", "r3")
V4 = "address-family ipv4 unicast"
LU = "address-family ipv4 labeled-unicast"
VPN = "address-family ipv4 vpn"
LU_PREFIX = "10.50.1.0/24"
VPN_PREFIX = "10.60.1.0/24"
RD = {"administrator": 65000, "assigned-number": 7, "prefix": VPN_PREFIX}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, NAMES)
    yield tgen
    tgen.stop_topology()


def network(data):
    "data as the network entry of R2_PREFIX in IPv4 unicast."
    entry = {"prefix": R2_PREFIX}
    entry.update(data)
    return family("ipv4-unicast", {"network": [entry]})


def from_r1(want):
    "What r2 has from r1 of R2_PREFIX: r1's path (want) or none."
    return {R2_PREFIX: [("65001", 0, "IGP")] if want else []}


def label_index_is(r3, want):
    "A check: r3's path of LU_PREFIX has the label index want (None: none, or no path)."

    def check():
        got = [
            path.get("labelIndex")
            for path in paths(r3, "ipv4 labeled-unicast", LU_PREFIX)
        ]
        expected = [want] if want is not None else [None]
        if got == expected:
            return None
        return "r3's labeled-unicast paths of %s: label index %s, not %s" % (
            LU_PREFIX,
            got,
            expected,
        )

    return check


def r3_lu_paths(r3, count):
    "A check: r3 has count paths of LU_PREFIX."

    def check():
        got = len(paths(r3, "ipv4 labeled-unicast", LU_PREFIX))
        return None if got == count else "r3 has %d paths of %s" % (got, LU_PREFIX)

    return check


def summary_peers(reply):
    "The peers of a summary reply, wherever the reply puts them."
    if "peers" in reply:
        return reply["peers"]
    for value in reply.values():
        if isinstance(value, dict) and "peers" in value:
            return value["peers"]
    return {}


def vpn_state(r3):
    """What r3 has of r1's VPN routes: the prefixes received from r1, the
    RD lines of its VPN table and, per route in the order of r3's table,
    the labels of its paths. The RD text 65000:7 is the same for the type 0
    (rd-as2) and the type 2 (rd-as4) RD, and no RD text selects type 2:
    the labels come from the detail of the whole table, whose RDs are in
    the order of their bytes, type 0 before type 2."""
    peers = summary_peers(vtysh_json(r3, "show bgp ipv4 vpn summary json"))
    received = peers.get("192.0.2.1", {}).get("pfxRcd")
    table = r3.vtysh_cmd("show bgp ipv4 vpn")
    rds = [line.strip() for line in table.splitlines() if "Route Distinguisher" in line]
    labels = []
    for line in r3.vtysh_cmd("show bgp ipv4 vpn detail-routes").splitlines():
        if "BGP routing table entry for" in line:
            labels.append([])
        elif labels:
            labels[-1] += [
                int(label) for label in re.findall(r"Remote labels: (\d+)", line)
            ]
    return {"received": received, "rds": rds, "labels": labels}


def vpn_is(r3, received, rds, labels):
    "A check: vpn_state() of r3 is the one given."

    def check():
        got = vpn_state(r3)
        want = {"received": received, "rds": rds, "labels": labels}
        return None if got == want else "r3's VPN: %s, not %s" % (got, want)

    return check


def r3_updates(r3):
    "How many UPDATEs r3 got from r1."
    neighbor = vtysh_json(r3, "show bgp neighbors 192.0.2.1 json")
    return neighbor.get("192.0.2.1", {}).get("messageStats", {}).get("updatesRecv")


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen, NAMES)
    wait_for(distance_is(tgen.gears["r1"], R2_PREFIX, 20), "r2's route in r1's zebra")


def test_backdoor_on_off_unset_removed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, network({"backdoor": True}))
    wait_for(
        lines_are(r1, V4, ["network %s backdoor" % R2_PREFIX], "network"), "in bgpd"
    )
    wait_for(distance_is(r1, R2_PREFIX, 200), "backdoor: r2's route at distance 200")
    wait_for(r2_has_is(r2, from_r1(False)), "backdoor: not advertised")

    commit(r1, network({"backdoor": False}))
    wait_for(r2_has_is(r2, from_r1(True)), "backdoor false: advertised")
    wait_for(lines_are(r1, V4, ["network %s" % R2_PREFIX], "network"), "false in bgpd")

    commit(r1, network({"backdoor": True}))
    wait_for(r2_has_is(r2, from_r1(False)), "backdoor true again")
    remove(r1, "ipv4-unicast/network[prefix='%s']/backdoor" % R2_PREFIX)
    wait_for(r2_has_is(r2, from_r1(True)), "backdoor unset: advertised")
    wait_for(lines_are(r1, V4, ["network %s" % R2_PREFIX], "network"), "unset in bgpd")

    commit(r1, network({"backdoor": True}))
    wait_for(distance_is(r1, R2_PREFIX, 200), "backdoor true once more")
    remove(r1, "ipv4-unicast/network[prefix='%s']" % R2_PREFIX)
    wait_for(lines_are(r1, V4, [], "network"), "the network gone from bgpd")
    # the distance of r2's route follows at once, nothing changed at r2
    wait_for(
        distance_is(r1, R2_PREFIX, 20), "the backdoor network removed: distance 20"
    )
    wait_for(r2_has_is(r2, from_r1(False)), "the network removed: nothing from r1")


def lu_network(data):
    entry = {"prefix": LU_PREFIX}
    entry.update(data)
    return family("ipv4-labeled-unicast", {"network": [entry]})


def test_label_index_changed_unset_removed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    commit(r1, lu_network({"label-index": 10}))
    wait_for(label_index_is(r3, 10), "label index 10 at r3")
    commit(r1, lu_network({"label-index": 20}))
    wait_for(label_index_is(r3, 20), "label index 20 at r3")
    wait_for(
        lines_are(r1, LU, ["network %s label-index 20" % LU_PREFIX], "network"),
        "label index 20 in bgpd",
    )
    remove(r1, "ipv4-labeled-unicast/network[prefix='%s']/label-index" % LU_PREFIX)
    wait_for(label_index_is(r3, None), "label index unset: none at r3")
    wait_for(r3_lu_paths(r3, 1), "the network stays at r3")
    commit(r1, lu_network({"label-index": 30}))
    wait_for(label_index_is(r3, 30), "label index 30 at r3")
    remove(r1, "ipv4-labeled-unicast/network[prefix='%s']" % LU_PREFIX)
    wait_for(r3_lu_paths(r3, 0), "the network removed: none at r3")


def rd_entry(label):
    entry = dict(RD)
    entry["label"] = label
    return entry


def test_vpn_label_and_both_rd_types(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    rd_line = "Route Distinguisher: 65000:7"
    commit(r1, family("ipv4-vpn", {"network": {"rd-as2": [rd_entry(100)]}}))
    wait_for(vpn_is(r3, 1, [rd_line], [[100]]), "rd-as2 with label 100")

    # in place: one UPDATE replaces the path, no withdrawal before it
    before = r3_updates(r3)
    assert before is not None, "no message counts at r3"
    commit(r1, family("ipv4-vpn", {"network": {"rd-as2": [rd_entry(200)]}}))
    wait_for(vpn_is(r3, 1, [rd_line], [[200]]), "the label changed in place")
    assert r3_updates(r3) == before + 1, "not one UPDATE for the change in place"
    wait_for(
        lines_are(r1, VPN, ["network %s rd 65000:7 label 200" % VPN_PREFIX], "network"),
        "label 200 in bgpd",
    )

    commit(r1, family("ipv4-vpn", {"network": {"rd-as4": [rd_entry(300)]}}))
    wait_for(
        vpn_is(r3, 2, [rd_line, rd_line], [[200], [300]]),
        "rd-as4 65000:7 is a second route, with label 300",
    )
    remove(
        r1,
        "ipv4-vpn/network/rd-as2[administrator='65000'][assigned-number='7']"
        "[prefix='%s']" % VPN_PREFIX,
    )
    wait_for(vpn_is(r3, 1, [rd_line], [[300]]), "rd-as2 removed, rd-as4 stays with 300")


def test_the_same_tree_after_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    commit(r1, network({"backdoor": True}))
    commit(r1, lu_network({"label-index": 40}))
    wait_for(label_index_is(r3, 40), "label index 40 at r3")
    wait_for(distance_is(r1, R2_PREFIX, 200), "backdoor in r1's zebra")

    def observe():
        return {
            "bgpd": [
                [l for l in family_lines(r1, header) if l.startswith("network")]
                for header in (V4, LU, VPN)
            ],
            "zebra": distance_is(r1, R2_PREFIX, 200)() is None,
            "r2": r2_has(r2, [R2_PREFIX]),
            "r3": [
                path.get("labelIndex")
                for path in paths(r3, "ipv4 labeled-unicast", LU_PREFIX)
            ],
            "vpn": vpn_state(r3)["received"],
        }

    same_tree(tgen, observe, "the networks", NAMES, topology=TOPOLOGY)
