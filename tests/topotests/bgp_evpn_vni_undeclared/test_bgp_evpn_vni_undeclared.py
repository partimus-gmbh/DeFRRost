#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
VNIs the kernel's VXLAN devices carry and no bridge domain or tenant
declares. zebra serves none of them, and says so once in its log, for a VNI
that stays so for ten seconds.

    r1-eth0 ---- r2-eth0

r1 and r2 declare the bridge domain bd100 (VNI 100) and the tenant red
(L3VNI 3001). r1's kernel has
- vxlan100 with the VNI 100,
- vxlan200 with the VNI 200, which nobody declares,
- vxlan0, a single VXLAN device with 3001, and with 301, 302 and 303, which
  nobody declares.
The tests make further devices.
"""

import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import SERVICES, SERVICES_TOP, datastore, edits_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the line of the log, and a VNI or a range of VNIs with its device in it
LINE = "declared by no bridge domain or tenant: "
ENTRY = re.compile(r"(\d+)(?:-(\d+))? on [\w,. ]+?(?=, \d|\s*\(show evpn\)|$)")
# a VNI is in the log at most 20 s after zebra knew it
LOOKS = 26
UNDECLARED = {200, 301, 302, 303}


def _run(router, commands):
    for command in commands:
        router.cmd_raises(command)


def _device_commands(vni, bridge=True):
    "br<vni> with vxlan<vni>, a device for one VNI."
    commands = [
        "ip link add vxlan%d type vxlan id %d dstport 4789 local 10.0.0.1 nolearning"
        % (vni, vni)
    ]
    if bridge:
        commands += [
            "ip link add br%d type bridge stp_state 0" % vni,
            "ip link set dev vxlan%d master br%d" % (vni, vni),
            "ip link set dev br%d up" % vni,
        ]
    return commands + ["ip link set dev vxlan%d up" % vni]


def _delete_commands(vni):
    return ["ip link del dev vxlan%d" % vni, "ip link del dev br%d" % vni]


def _single_device_commands():
    commands = [
        "ip link add red type vrf table 1001",
        "ip link set dev red up",
        "ip link add br0 type bridge stp_state 0 vlan_filtering 1",
        "ip link add vxlan0 type vxlan dstport 4790 local 10.0.0.1 nolearning external",
        "ip link set dev vxlan0 master br0",
        "bridge link set dev vxlan0 vlan_tunnel on",
    ]
    for vid, vni in ((10, 3001), (11, 301), (12, 302), (13, 303)):
        commands += [
            "bridge vlan add vid %d dev br0 self" % vid,
            "bridge vlan add dev vxlan0 vid %d" % vid,
            "bridge vlan add dev vxlan0 vid %d tunnel_info id %d" % (vid, vni),
        ]
    return commands + [
        "ip link set dev br0 up",
        "ip link set dev vxlan0 up",
        "ip link add link br0 name vlan10 type vlan id 10",
        "ip link set dev vlan10 master red",
        "ip link set dev vlan10 up",
    ]


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    _run(r1, _device_commands(100) + _device_commands(200) + _single_device_commands())
    for router in tgen.routers().values():
        router.load_frr_config(os.path.join(CWD, "%s/frr.conf" % router.name))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def fixture_skip(tgen):
    """Only a daemon that is gone stops the next case. A failed one leaves an
    error in tgen, but each case makes the state it needs."""
    for router in tgen.routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    """r1, once zebra serves the declared VNIs. The devices and the bridge
    domains a case made are gone behind it."""
    router = tgen.gears["r1"]
    _expect(lambda: _vnis(router), {"100", "3001"}, "the VNIs zebra serves")
    links = _links(router)
    names = _bridge_domains(router)
    yield router
    for link in sorted(_links(router) - links):
        router.cmd_raises("ip link del dev %s" % link)
    gone = [_no_bridge_domain(name) for name in _bridge_domains(router) - names]
    if gone:
        edits_ok(router, gone)


# State


def _links(router):
    "The kernel's VXLAN devices and bridges."
    return {
        link["ifname"]
        for kind in ("vxlan", "bridge")
        for link in json.loads(router.cmd_raises("ip -j link show type " + kind))
    }


def _bridge_domains(router):
    services = datastore(router, "running", SERVICES).get(SERVICES_TOP, {})
    return {vpls["name"] for vpls in services.get("vpls", [])}


def _expect(get, want, what, count=40):
    _, result = topotest.run_and_expect(get, want, count=count, wait=1)
    assert result == want, "%s: %s, expected %s" % (what, result, want)


def _vnis(router):
    return set(router.vtysh_cmd("show evpn vni json", isjson=True) or {})


def _domain(router):
    return router.vtysh_cmd("show evpn domain json", isjson=True)


def _log(router):
    return router.cmd_raises("cat %s/zebra.log" % router.gearlogdir)


def _logged(router, since=0):
    "The VNIs of the lines of zebra's log behind the character since, with repeats."
    vnis = []
    for line in _log(router)[since:].splitlines():
        if LINE not in line:
            continue
        for first, last in ENTRY.findall(line.split(LINE, 1)[1]):
            vnis += range(int(first), int(last or first) + 1)
    return sorted(vnis)


def _expect_logged(router, since, vnis, what):
    "The lines behind since name each of vnis once and nothing else."
    _expect(lambda: _logged(router, since), sorted(vnis), what, count=LOOKS)


def _expect_quiet(router, since, vni, what):
    "No line behind since names vni, two looks long."
    _, result = topotest.run_and_expect(
        lambda: vni in _logged(router, since), True, count=LOOKS, wait=1
    )
    assert result is not True, "%s: VNI %d is in the log" % (what, vni)


def _inclusive_routes(router):
    "The VNIs of the multicast routes router has of 10.0.0.1, by its RDs."
    output = router.vtysh_cmd(
        "show bgp l2vpn evpn route type multicast json", isjson=True
    )
    return {
        rd
        for rd, routes in (output or {}).items()
        if isinstance(routes, dict) and "[3]:[0]:[32]:[10.0.0.1]" in routes
    }


def _bridge_domain(name, vni):
    vpls = {"name": name, "domain": [{"name": "dc", "evpn": {"vni": vni}}]}
    return ("merge", SERVICES, {SERVICES_TOP: {"vpls": [vpls]}})


def _no_bridge_domain(name):
    return ("remove", SERVICES + "/vpls[name='%s']" % name, None)


# What zebra does with such a VNI


def test_not_served(tgen, r1):
    """No instance in zebra, nothing in the domain's show, and the peer has
    one multicast route of r1, of the VNI 100."""
    assert not _vnis(r1) & {str(vni) for vni in UNDECLARED}
    domain = _domain(r1)
    assert not domain.get("strays"), domain
    assert {i["vni"] for i in domain["instances"]} == {100, 3001}, domain
    r2 = tgen.gears["r2"]
    _expect(lambda: len(_inclusive_routes(r2)), 1, "r1's multicast routes at r2")


def test_named_only_by_a_debug_line(r1):
    "debug zebra vxlan names the VNI when its device comes, by default nothing does."
    since = len(_log(r1))
    _run(r1, _device_commands(210))
    _expect(
        lambda: r1.vtysh_cmd("show interface vxlan210 json", isjson=True)
        .get("vxlan210", {})
        .get("operationalStatus"),
        "up",
        "zebra's vxlan210",
    )
    debug = [line for line in _log(r1)[since:].splitlines() if "VNI 210 " in line]
    assert not debug, debug

    r1.vtysh_cmd("debug zebra vxlan")
    since = len(_log(r1))
    _run(r1, _device_commands(211))
    _expect(
        lambda: "VNI 211 intf vxlan211" in _log(r1)[since:]
        and "not declared" in _log(r1)[since:],
        True,
        "a debug line of the VNI 211",
    )
    r1.vtysh_cmd("no debug zebra vxlan")


def test_served_once_declared(tgen, r1):
    "Declared while its device is there, the VNI is served, and no longer after that."
    r2 = tgen.gears["r2"]
    edits_ok(r1, [_bridge_domain("bd200", 200)])
    _expect(lambda: "200" in _vnis(r1), True, "the VNI 200")
    _expect(lambda: len(_inclusive_routes(r2)), 2, "r1's multicast routes at r2")
    edits_ok(r1, [_no_bridge_domain("bd200")])
    _expect(lambda: "200" in _vnis(r1), False, "the VNI 200")
    _expect(lambda: len(_inclusive_routes(r2)), 1, "r1's multicast routes at r2")


# The log


def test_logged_once(r1):
    "Each VNI once since zebra's start: not those declared, 3001 is a tenant's."
    want = sorted(UNDECLARED)
    _expect(
        lambda: sorted(set(_logged(r1)) & set(want)), want, "VNIs in the log", LOOKS
    )
    assert not {100, 3001} & set(_logged(r1)), "a declared VNI is in the log"


def test_not_logged_again(r1):
    "The device goes down and up, is renamed, is deleted and made again: one line."
    since = len(_log(r1))
    _run(r1, _device_commands(220))
    _expect_logged(r1, since, [220], "the new VNI")
    since = len(_log(r1))
    _run(
        r1,
        [
            "ip link set dev vxlan220 down",
            "ip link set dev vxlan220 name vxlan220b",
            "ip link set dev vxlan220b name vxlan220",
            "ip link set dev vxlan220 up",
        ],
    )
    _expect_quiet(r1, since, 220, "down, renamed and up")
    _run(r1, _delete_commands(220) + _device_commands(220))
    _expect_quiet(r1, since, 220, "deleted and made again")


def test_logged_without_a_bridge(r1):
    "A device that is no bridge port and down carries its VNI too."
    since = len(_log(r1))
    _run(
        r1,
        _device_commands(230, bridge=False) + ["ip link set dev vxlan230 down"],
    )
    _expect_logged(r1, since, [230], "the new VNI")


def test_logged_when_its_declaration_goes(r1):
    "A VNI declared at first is not logged. Its bridge domain goes: one line."
    since = len(_log(r1))
    edits_ok(r1, [_bridge_domain("bd240", 240)])
    _run(r1, _device_commands(240))
    _expect(lambda: "240" in _vnis(r1), True, "the VNI 240")
    edits_ok(r1, [_no_bridge_domain("bd240")])
    _expect_logged(r1, since, [240], "the VNI left behind")


def test_device_before_its_bridge_domain(r1):
    "The bridge domain comes right behind the device, no line."
    since = len(_log(r1))
    _run(r1, _device_commands(250))
    edits_ok(r1, [_bridge_domain("bd250", 250)])
    _expect_quiet(r1, since, 250, "declared right behind its device")


def test_many_vnis_in_one_line(r1):
    "A single device comes with 3,900 VNIs: one line, their range is one entry."
    since = len(_log(r1))
    _run(
        r1,
        [
            "ip link add br1 type bridge stp_state 0 vlan_filtering 1",
            "ip link add vxlan1 type vxlan dstport 4791 local 10.0.0.1 nolearning external",
            "ip link set dev vxlan1 master br1",
            "bridge link set dev vxlan1 vlan_tunnel on",
            "bridge vlan add vid 101-4000 dev br1 self",
            "bridge vlan add dev vxlan1 vid 101-4000",
            "bridge vlan add dev vxlan1 vid 101-4000 tunnel_info id 10101-14000",
            "ip link set dev br1 up",
            "ip link set dev vxlan1 up",
        ],
    )
    _expect_logged(r1, since, range(10101, 14001), "the VNIs of vxlan1")
    lines = [line for line in _log(r1)[since:].splitlines() if LINE in line]
    assert len(lines) == 1, lines


def test_logged_again_by_a_new_zebra(tgen, r1):
    "A restart of zebra: one line of each VNI again."
    since = len(_log(r1))
    kill_router_daemons(tgen, "r1", ["zebra"])
    start_router_daemons(tgen, "r1", ["zebra"])
    _expect(lambda: _vnis(r1), {"100", "3001"}, "the VNIs zebra serves")
    _expect_logged(r1, since, UNDECLARED, "the new zebra's log")


def test_transport_disabled(r1):
    """zebra serves no bridge domain, the declared VNIs are declared all the
    same: a new VNI is logged and they are not."""
    since = len(_log(r1))
    transport = {"vxlan": {"admin-state": "disable"}}
    domain = {"domain": [{"name": "dc", "transport": transport}]}
    edits_ok(r1, [("merge", SERVICES, {SERVICES_TOP: domain})])
    try:
        _expect(lambda: "100" in _vnis(r1), False, "the VNI 100")
        _run(r1, _device_commands(260))
        _expect_logged(r1, since, [260], "the new VNI, no declared one")
    finally:
        leaf = "/domain[name='dc']/transport/vxlan/admin-state"
        edits_ok(r1, [("remove", SERVICES + leaf, None)])


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
