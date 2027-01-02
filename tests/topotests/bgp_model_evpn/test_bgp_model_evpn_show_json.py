#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Every EVPN show command that takes json answers with JSON on each path
(r1: zebra, mgmtd, bgpd --model), in two states of bgpd:

- without any BGP instance, so without the EVPN instance;
- with the base instance (the EVPN instance) and nothing in it: no VNI, no
  segment, no route, no neighbor.

In both states the commands are also given an unknown VNI, segment, RD and
neighbor, and malformed arguments. The answers:

- no EVPN instance, or nothing to show: an empty object, or the empty list
  of the commands that answer with a list;
- an argument refused: {"warning": "<text>"}, where the text form prints
  "% <text>" (checked as well);
- the default instance or the neighbor not found by bgpd's common lookups:
  the object with the warning those lookups print;
- with the instance, what the command shows of an empty instance.

zebra's `show evpn` commands answer their refused arguments the same way.

The table SHOWS is the list of the commands; the tests run in order.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import vtysh_lines
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, merge_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

AS = 65000
BASE = {"frr-bgp:bgp": {"autonomous-system": AS, "router-id": "10.0.0.1"}}

# unknown objects, and a word no parser accepts
RD = "10.0.0.9:99"
ESI = "03:44:38:39:ff:ff:01:00:00:01"
MAC = "00:00:5e:00:53:01"
VNI = 100
VTEP = "10.0.0.9"
PEER = "10.0.0.2"
BAD = "zz"


# The kinds of answer: an exact value, an object holding a key, any object.
# A refused argument is also checked in the text form.
def equal(value):
    return ("equal", value)


def holding(key):
    return ("key", key)


def refused(text):
    return ("refused", text)


def warning(text):
    return ("equal", {"warning": text})


EMPTY = equal({})
LIST = equal([])
OBJECT = ("object", None)
PREFIXES = holding("numPrefix")
NO_DEFAULT = warning("Default BGP instance not found")
NO_PEER = warning("No such neighbor in this view/vrf")
BAD_RD = refused("Malformed Route Distinguisher")
BAD_ESI = refused("Malformed ESI")
BAD_MAC = refused("Malformed MAC address")
BAD_IP = refused("Malformed IP address")
BAD_NEIGH = refused("Malformed Neighbor address")

# (command, answer without the EVPN instance, answer with it)
SHOWS = [
    # the global table, whole or filtered
    ("show bgp l2vpn evpn json", EMPTY, PREFIXES),
    ("show bgp l2vpn evpn rd %s json" % RD, EMPTY, PREFIXES),
    ("show bgp l2vpn evpn rd %s json" % BAD, BAD_RD, BAD_RD),
    ("show bgp l2vpn evpn all overlay json", EMPTY, PREFIXES),
    ("show bgp l2vpn evpn rt 65000:1 json", EMPTY, PREFIXES),
    (
        "show bgp l2vpn evpn rt %s json" % BAD,
        refused("Malformed Route Target list"),
        refused("Malformed Route Target list"),
    ),
    ("show bgp l2vpn evpn community 65000:1 json", EMPTY, PREFIXES),
    (
        "show bgp l2vpn evpn community %s json" % BAD,
        refused("Community malformed: %s" % BAD),
        refused("Community malformed: %s" % BAD),
    ),
    ("show bgp l2vpn evpn large-community 65000:1:1 json", EMPTY, PREFIXES),
    (
        "show bgp l2vpn evpn large-community %s json" % BAD,
        refused("Large-community malformed"),
        refused("Large-community malformed"),
    ),
    # a neighbor
    ("show bgp l2vpn evpn neighbors %s routes json" % PEER, NO_DEFAULT, NO_PEER),
    (
        "show bgp l2vpn evpn rd all neighbors %s routes json" % PEER,
        NO_DEFAULT,
        NO_PEER,
    ),
    (
        "show bgp l2vpn evpn rd %s neighbors %s routes json" % (RD, PEER),
        NO_DEFAULT,
        NO_PEER,
    ),
    (
        "show bgp l2vpn evpn rd %s neighbors %s routes json" % (BAD, PEER),
        NO_DEFAULT,
        BAD_RD,
    ),
    (
        "show bgp l2vpn evpn neighbors %s advertised-routes json" % PEER,
        NO_DEFAULT,
        NO_PEER,
    ),
    (
        "show bgp l2vpn evpn rd all neighbors %s advertised-routes json" % PEER,
        NO_DEFAULT,
        NO_PEER,
    ),
    (
        "show bgp l2vpn evpn rd %s neighbors %s advertised-routes json" % (RD, PEER),
        NO_DEFAULT,
        NO_PEER,
    ),
    ("show bgp l2vpn evpn summary json", EMPTY, OBJECT),
    # the declared domains, none here
    ("show bgp l2vpn evpn domain json", EMPTY, EMPTY),
    ("show bgp l2vpn evpn domain name dc json", EMPTY, EMPTY),
    # VNIs
    ("show bgp l2vpn evpn vni json", EMPTY, holding("numVnis")),
    ("show bgp l2vpn evpn vni %d json" % VNI, EMPTY, EMPTY),
    # multihoming
    ("show bgp l2vpn evpn es json", LIST, LIST),
    ("show bgp l2vpn evpn es detail json", LIST, LIST),
    ("show bgp l2vpn evpn es %s json" % ESI, EMPTY, EMPTY),
    ("show bgp l2vpn evpn es %s json" % BAD, BAD_ESI, BAD_ESI),
    ("show bgp l2vpn evpn es-evi json", LIST, LIST),
    ("show bgp l2vpn evpn es-evi vni %d json" % VNI, LIST, LIST),
    ("show bgp l2vpn evpn es-vrf json", LIST, LIST),
    ("show bgp l2vpn evpn es-vrf %s json" % ESI, LIST, LIST),
    ("show bgp l2vpn evpn es-vrf %s json" % BAD, BAD_ESI, BAD_ESI),
    ("show bgp l2vpn evpn next-hops json", LIST, LIST),
    ("show bgp l2vpn evpn route mac-ip-evi-es json", EMPTY, holding("numPaths")),
    ("show bgp l2vpn evpn route mac-ip-global-es json", EMPTY, holding("numPaths")),
    ("show bgp l2vpn evpn route mac-ip-evi-es %s json" % BAD, BAD_ESI, BAD_ESI),
    ("show bgp l2vpn evpn route mac-ip-global-es %s json" % BAD, BAD_ESI, BAD_ESI),
    # the routes of the EVPN instance
    ("show bgp l2vpn evpn route json", EMPTY, PREFIXES),
    ("show bgp l2vpn evpn route detail json", EMPTY, PREFIXES),
    ("show bgp l2vpn evpn route type macip json", EMPTY, PREFIXES),
    ("show bgp l2vpn evpn route json brief", EMPTY, EMPTY),
    ("show bgp l2vpn evpn route rd %s json" % RD, EMPTY, EMPTY),
    ("show bgp l2vpn evpn route rd all json", EMPTY, PREFIXES),
    ("show bgp l2vpn evpn route rd %s json" % BAD, EMPTY, BAD_RD),
    ("show bgp l2vpn evpn route rd %s mac %s json" % (RD, MAC), EMPTY, EMPTY),
    ("show bgp l2vpn evpn route rd all mac %s json" % MAC, EMPTY, PREFIXES),
    ("show bgp l2vpn evpn route rd %s mac %s json" % (BAD, MAC), EMPTY, BAD_RD),
    ("show bgp l2vpn evpn route rd %s mac %s json" % (RD, BAD), EMPTY, BAD_MAC),
    (
        "show bgp l2vpn evpn route rd %s mac %s ip %s json" % (RD, MAC, BAD),
        EMPTY,
        BAD_IP,
    ),
    ("show bgp l2vpn evpn route rd %s prefix 10.1.1.0/24 json" % RD, EMPTY, EMPTY),
    ("show bgp l2vpn evpn route rd all prefix 10.1.1.0/24 json", EMPTY, OBJECT),
    ("show bgp l2vpn evpn route rd %s prefix 10.1.1.0/24 json" % BAD, EMPTY, BAD_RD),
    ("show bgp l2vpn evpn route esi %s json" % ESI, EMPTY, EMPTY),
    ("show bgp l2vpn evpn route esi %s json" % BAD, EMPTY, BAD_ESI),
    ("show bgp l2vpn evpn route vni %d json" % VNI, EMPTY, EMPTY),
    ("show bgp l2vpn evpn route vni %d type macip json" % VNI, EMPTY, EMPTY),
    ("show bgp l2vpn evpn route vni %d vtep %s json" % (VNI, VTEP), EMPTY, EMPTY),
    ("show bgp l2vpn evpn route vni %d mac %s json" % (VNI, MAC), EMPTY, EMPTY),
    ("show bgp l2vpn evpn route vni %d mac %s json" % (VNI, BAD), EMPTY, BAD_MAC),
    (
        "show bgp l2vpn evpn route vni %d mac %s ip %s json" % (VNI, MAC, BAD),
        EMPTY,
        BAD_IP,
    ),
    (
        "show bgp l2vpn evpn route vni %d multicast %s json" % (VNI, VTEP),
        EMPTY,
        EMPTY,
    ),
    ("show bgp l2vpn evpn route vni all json", EMPTY, EMPTY),
    ("show bgp l2vpn evpn route vni all detail json", EMPTY, EMPTY),
    ("show bgp l2vpn evpn route vni all vtep %s json" % VTEP, EMPTY, EMPTY),
    # the per-VNI tables
    ("show bgp vni all json", EMPTY, EMPTY),
    ("show bgp vni all type ead json", EMPTY, EMPTY),
    ("show bgp vni all type macip mac json", EMPTY, EMPTY),
    ("show bgp vni all type macip ip json", EMPTY, EMPTY),
    ("show bgp vni all type multicast json", EMPTY, EMPTY),
    ("show bgp vni %d json" % VNI, EMPTY, equal({"macTable": {}})),
    ("show bgp vni %d type ead json" % VNI, EMPTY, EMPTY),
    ("show bgp vni %d type macip mac json" % VNI, EMPTY, EMPTY),
    ("show bgp vni %d type macip ip json" % VNI, EMPTY, EMPTY),
    ("show bgp vni %d type multicast json" % VNI, EMPTY, EMPTY),
    ("show bgp vni %d type macip mac %s json" % (VNI, MAC), EMPTY, EMPTY),
    ("show bgp vni %d type macip ip 10.1.1.1 json" % VNI, EMPTY, EMPTY),
    # import route targets
    ("show bgp l2vpn evpn vrf-import-rt json", EMPTY, EMPTY),
    ("show bgp l2vpn evpn import-rt json", EMPTY, EMPTY),
    # an instance by its VRF name
    ("show bgp vrf default vni json", warning("BGP instance not found"), OBJECT),
    (
        "show bgp vrf default ipv4 unicast 10.1.1.0/24 skip-evpn-imported json",
        EMPTY,
        EMPTY,
    ),
    # zebra
    ("show evpn es %s json" % BAD, BAD_ESI, BAD_ESI),
    (
        "show evpn access-vlan nosuchif 10 json",
        refused("Can't find interface nosuchif"),
        refused("Can't find interface nosuchif"),
    ),
    ("show evpn rmac vni %d mac %s json" % (VNI, BAD), BAD_MAC, BAD_MAC),
    ("show evpn next-hops vni %d ip %s json" % (VNI, BAD), BAD_NEIGH, BAD_NEIGH),
    ("show evpn next-hops svd ip %s json" % BAD, BAD_NEIGH, BAD_NEIGH),
    ("show evpn mac vni %d mac %s json" % (VNI, BAD), BAD_MAC, BAD_MAC),
    ("show evpn arp-cache vni %d ip %s json" % (VNI, BAD), BAD_NEIGH, BAD_NEIGH),
]


def build_topo(tgen):
    "r1 alone on s1."
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model, mgmtd in front."
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "show_json/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def check_backend(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def base_instance(r1, present):
    """A check: bgpd runs the base instance (present) or none (its classic
    line), read from a state text that bgpd printed: vtysh exits 0 and
    prints no "%" line."""

    def check():
        status, out = vtysh_lines(r1, ["show bgp state-text"])
        if status or any(line.startswith("%") for line in out.splitlines()):
            return "no state text (exit %s): %r" % (status, out)
        runs = ("router bgp %d" % AS) in out
        return None if runs == present else "the base instance runs: %s" % runs

    return check


def mismatch(r1, command, due):
    "What is wrong with the answer of command, None if it is due."
    out = r1.vtysh_cmd(command)
    try:
        answer = json.loads(out)
    except ValueError:
        return "no JSON: %r" % out
    kind, value = due
    if kind == "equal" and answer != value:
        return "%s, expected %s" % (answer, value)
    if kind == "key" and (not isinstance(answer, dict) or value not in answer):
        return "%s, expected an object with %s" % (answer, value)
    if kind == "object" and (not isinstance(answer, dict) or "warning" in answer):
        return "%s, expected an object that is no warning" % answer
    if kind == "refused":
        if answer != {"warning": value}:
            return "%s, expected the warning %s" % (answer, value)
        text = r1.vtysh_cmd(command[: -len(" json")])
        if "%% %s" % value not in text:
            return "the text form %r does not hold %r" % (text, "% " + value)
    return None


def answers(r1, column):
    "A check: every command of SHOWS answers as column (1 or 2) has it."

    def check():
        wrong = []
        for row in SHOWS:
            problem = mismatch(r1, row[0], row[column])
            if problem:
                wrong.append("%s: %s" % (row[0], problem))
        return "\n".join(wrong) or None

    return check


def test_without_the_evpn_instance(tgen):
    "No BGP instance: every command answers JSON."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    expect(lambda: check_backend(r1), "bgpd is no backend")
    expect(base_instance(r1, False), "a base instance runs")
    expect(answers(r1, 1), "without the EVPN instance", count=10)


def test_with_an_empty_evpn_instance(tgen):
    "The base instance and nothing in it: every command answers JSON."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    merge_base(r1, BASE)
    expect(base_instance(r1, True), "the base instance was not made")
    expect(answers(r1, 2), "with an empty EVPN instance", count=10)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
