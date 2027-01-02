#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What zebra shows of each VNI that is declared, whether it has an instance or
not. zebra runs without bgpd: nothing here is asked of it.

r1 declares the bridge domains
- 100, which is served,
- 110, which no device carries,
- 120, which two devices carry,
- 140, whose device is down,
and the tenants red (L3VNI 3001, served) and blue (3002, without a VRF in the
kernel).
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import SERVICES, SERVICES_TOP, edits_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.evpn, pytest.mark.mgmtd]

TRANSPORT = SERVICES + "/domain[name='dc']/transport/vxlan/admin-state"
# each declared VNI: its kind and why it is down, None: it is up
WANT = {
    100: ("L2", None),
    110: ("L2", "no-vxlan-device"),
    120: ("L2", "ambiguous"),
    140: ("L2", "vxlan-device-down"),
    3001: ("L3", None),
    3002: ("L3", "no-vrf"),
}


def device(vni, name=None, port=4789, vrf=None):
    "A VXLAN device for vni in a bridge of its own."
    name = name or "vxlan%d" % vni
    bridge = "br" + name[5:]
    commands = [
        "ip link add %s type bridge stp_state 0" % bridge,
        "ip link add %s type vxlan id %d dstport %d local 10.0.0.1 nolearning"
        % (name, vni, port),
        "ip link set %s master %s" % (name, bridge),
    ]
    if vrf:
        commands.append("ip link set %s master %s" % (bridge, vrf))
    return commands + ["ip link set %s up" % link for link in (bridge, name)]


def run(router, commands):
    router.cmd_raises("set -e; " + "; ".join(commands))


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    run(
        r1,
        ["ip link add red type vrf table 1001", "ip link set red up"]
        + device(100)
        + device(120)
        + device(120, "vxlan120b", 4790)
        + device(140)
        + ["ip link set vxlan140 down"]
        + device(3001, vrf="red"),
    )
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    "A failed case stops no other one: each makes the state it needs."
    return tgen.gears["r1"]


def answer(router, command):
    return json.loads(router.vtysh_cmd(command + " json"))


def vni_list(router):
    return {int(vni): entry for vni, entry in answer(router, "show evpn vni").items()}


def vni_details(router):
    entries = answer(router, "show evpn vni detail")
    result = {entry["vni"]: entry for entry in entries}
    assert len(result) == len(entries), "a VNI twice: %s" % entries
    return result


def one_by_one(router):
    return {vni: answer(router, "show evpn vni %d" % vni) for vni in WANT}


def word(entry):
    "The kind and the reason of an entry, which is up without a reason."
    up = entry.get("state") == "Up"
    return entry.get("type"), None if up else entry.get("downReason", "no reason")


def domain_words(router):
    return {
        entry["vni"]: (entry["kind"], entry.get("reason"))
        for entry in answer(router, "show evpn domain")["instances"]
        if "vni" in entry
    }


def leaves(router):
    """The state leaves of the tree as mgmtd has them from zebra: that of the domain, of
    each bridge domain and of each tenant."""

    def tree(xpath):
        return json.loads(router.vtysh_cmd("show mgmt get-data %s json" % xpath))

    services = tree(SERVICES).get(SERVICES_TOP, {})
    entries = {
        bd["name"]: entry
        for bd in services.get("vpls", [])
        for entry in bd.get("domain", [])
    }
    for vrf in tree("/frr-vrf:vrf").get("frr-vrf:vrf", []):
        for entry in vrf.get("frr-services:l3vpn", {}).get("domain", []):
            entries[vrf["name"]] = entry
    states = {
        name: entry.get("evpn", {}).get("instance-state")
        for name, entry in entries.items()
    }
    domains = {d["name"]: d.get("evpn-state") for d in services.get("domain", [])}
    return domains, states


def leaves_want(words):
    "The leaves of the bridge domains and the tenants with an L3VNI, whose words are words."
    return {
        name: words[vni][1] or "up"
        for name, vni in (
            ("bd100", 100),
            ("bd110", 110),
            ("bd120", 120),
            ("bd140", 140),
            ("red", 3001),
            ("blue", 3002),
        )
    }


def expect(get, want, what, limit=20):
    topotest.expect_within(get, want, limit, what)


def test_the_device_side_is_settled(r1):
    "The L3VNIs, the served bridge domain and the one on two devices are known."

    def known():
        shown = vni_list(r1)
        return {vni: vni in shown for vni in (100, 120, 140, 3001, 3002)}

    expect(known, dict.fromkeys((100, 120, 140, 3001, 3002), True), "the VNIs", 60)


def test_the_list_has_each_declared_vni(r1):
    expect(lambda: set(vni_list(r1)), set(WANT), "the VNIs of show evpn vni")


def test_the_details_have_each_declared_vni(r1):
    expect(lambda: set(vni_details(r1)), set(WANT), "show evpn vni detail")


def test_no_instance_no_device(r1):
    "Each JSON view has None for the device of a VNI without an instance."

    def devices(entries):
        return {
            vni: entry.get("vxlanIf")
            for vni, entry in entries.items()
            if not entry["instance"]
        }

    want = {110: "None", 120: "None"}
    views = (vni_list, vni_details, one_by_one)
    expect(lambda: [devices(view(r1)) for view in views], [want] * 3, "the devices")


def test_the_list_says_why_a_vni_is_down(r1):
    expect(
        lambda: {vni: word(entry) for vni, entry in vni_list(r1).items()},
        WANT,
        "show evpn vni",
    )


def test_one_vni_says_why_it_is_down(r1):
    expect(
        lambda: {vni: word(entry) for vni, entry in one_by_one(r1).items()},
        WANT,
        "show evpn vni N",
    )


def test_the_domain_has_the_same_words(r1):
    expect(lambda: domain_words(r1), WANT, "show evpn domain")


def test_the_tree_has_the_same_words(r1):
    "green has no L3VNI, and like blue no Linux VRF."
    want = {"dc": "up"}, {**leaves_want(WANT), "green": "no-vrf"}
    expect(lambda: leaves(r1), want, "the state leaves")


def test_one_leaf_is_read_alone(r1):
    "By its keys, and one that nobody declares is not there."

    def raw(name):
        xpath = "%s/vpls[name='%s']/domain[name='dc']/evpn/instance-state"
        return r1.vtysh_cmd("show mgmt get-data " + xpath % (SERVICES, name) + " json")

    def one(name):
        out = raw(name)
        if not out.lstrip().startswith("{"):
            return out.strip()
        vpls = json.loads(out).get(SERVICES_TOP, {}).get("vpls", [])
        return [bd["domain"][0]["evpn"]["instance-state"] for bd in vpls]

    expect(lambda: one("bd110"), ["no-vxlan-device"], "the leaf of bd110")
    expect(lambda: one("bd100"), ["up"], "the leaf of bd100")
    assert '"instance-state":' not in raw("bd999")


def test_a_device_comes_and_goes(r1):
    "The VNI without a device gets one, and the instance goes with it again."
    want = {**WANT, 110: ("L2", None)}

    def words():
        return {vni: word(entry) for vni, entry in vni_list(r1).items()}

    run(r1, device(110))
    try:
        expect(lambda: word(one_by_one(r1)[110]), want[110], "110 with a device")
        expect(words, want, "the list with it")
    finally:
        run(r1, ["ip link del vxlan110", "ip link del br110"])
    expect(words, WANT, "the list without it")


def test_the_transport_is_disabled(r1):
    "None is served, each is declared."
    transport = {"vxlan": {"admin-state": "disable"}}
    domain = {"domain": [{"name": "dc", "transport": transport}]}
    want = {vni: (kind, "transport-disabled") for vni, (kind, _) in WANT.items()}
    edits_ok(r1, [("merge", SERVICES, {SERVICES_TOP: domain})])
    try:
        expect(
            lambda: {vni: word(entry) for vni, entry in vni_list(r1).items()},
            want,
            "the transport is disabled",
        )
        expect(
            lambda: leaves(r1),
            ({"dc": "up"}, {**leaves_want(want), "green": "transport-disabled"}),
            "the state leaves without the transport",
        )
    finally:
        edits_ok(r1, [("remove", TRANSPORT, None)])


def test_the_underlay_is_away(r1):
    "EVPN is off, and each entry is there: the domain says why, the entries that it is."
    underlay = {
        "name": "ul",
        "type": "underlay",
        "frr-bgp:bgp": {"autonomous-system": 65000, "router-id": "10.0.0.1"},
    }
    away = {vni: (kind, "evpn-disabled") for vni, (kind, _) in WANT.items()}
    state = "underlay-vrf-not-active"

    def seen():
        shown = {vni: word(entry) for vni, entry in vni_list(r1).items()}
        return shown, domain_words(r1), leaves(r1)

    def counted():
        out = answer(r1, "show evpn")
        return [out.get(key) for key in ("numVnis", "numL2Vnis", "numL3Vnis")]

    expect(counted, [6, 4, 2], "the counts of show evpn")
    edits_ok(
        r1,
        [
            ("merge", "/frr-vrf:vrf[name='ul']", {"frr-vrf:vrf": [underlay]}),
            (
                "merge",
                SERVICES,
                {SERVICES_TOP: {"domain": [{"name": "dc", "underlay-vrf": "ul"}]}},
            ),
        ],
    )
    try:
        want = {**leaves_want(away), "green": "evpn-disabled"}
        expect(seen, (away, away, ({"dc": state}, want)), "without the underlay")
        assert counted() == [6, 4, 2]
        run(r1, ["ip link add ul type vrf table 1002", "ip link set ul up"])
        expect(lambda: leaves(r1)[0], {"dc": "up"}, "with the underlay")
        expect(
            lambda: vni_list(r1)[110].get("downReason"), "no-vxlan-device", "110 again"
        )
    finally:
        edits_ok(
            r1,
            [
                (
                    "merge",
                    SERVICES,
                    {
                        SERVICES_TOP: {
                            "domain": [{"name": "dc", "underlay-vrf": "default"}]
                        }
                    },
                ),
                ("remove", "/frr-vrf:vrf[name='ul']", None),
            ],
        )
    expect(lambda: domain_words(r1), WANT, "over the first underlay again")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
