#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
4,000 bridge domains and 4,000 tenants: what is shown of them, and how long it
takes. No device first, then two single VXLAN devices that both carry the VNIs
of the bridge domains, then one of them alone.
"""

import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import SERVICES
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.evpn, pytest.mark.mgmtd]

COUNT = 4000
L2, L3 = 20001, 30001
# each show answers within this, in seconds
LIMIT = 10


def configuration():
    "frr.conf with the bridge domains and the tenants."
    tenants = [
        {
            "name": "t%d" % n,
            "type": "tenant",
            "frr-services:l3vpn": {
                "domain": [{"name": "dc", "evpn": {"l3vni": L3 + n}}]
            },
        }
        for n in range(COUNT)
    ]
    underlay = {
        "name": "default",
        "type": "underlay",
        "frr-bgp:bgp": {"autonomous-system": 65000, "router-id": "10.0.0.1"},
    }
    domain = {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
    vplss = [
        {"name": "bd%d" % n, "domain": [{"name": "dc", "evpn": {"vni": L2 + n}}]}
        for n in range(COUNT)
    ]
    tree = {
        "frr-vrf:vrf": [underlay] + tenants,
        "frr-services:services": {"domain": [domain], "vpls": vplss},
        "frr-system:system": {"logging": {"stdout": {}}},
    }
    return "yang-config json\n%s\n" % json.dumps(tree, indent=1)


def single_device(name, port):
    "A single VXLAN device in a bridge of its own, with the VNIs of the bridge domains."
    bridge = "br" + name
    commands = [
        "ip link add %s type bridge stp_state 0 vlan_filtering 1" % bridge,
        "ip link add %s type vxlan dstport %d local 10.0.0.1 nolearning external"
        % (name, port),
        "ip link set %s master %s" % (name, bridge),
        "bridge link set dev %s vlan_tunnel on" % name,
        "ip link set %s up" % bridge,
        "ip link set %s up" % name,
        "bridge vlan add vid 2-%d dev %s self" % (COUNT + 1, bridge),
        "bridge vlan add dev %s vid 2-%d" % (name, COUNT + 1),
    ]
    for at in range(0, COUNT, 100):
        commands.append(
            "bridge vlan add dev %s vid %d-%d tunnel_info id %d-%d"
            % (name, at + 2, at + 101, L2 + at, L2 + at + 99)
        )
    return commands


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip addr add 10.0.0.1/32 dev lo")
    path = os.path.join(tgen.logdir, "r1", "many.conf")
    with open(path, "w", encoding="ascii") as conf:
        conf.write(configuration())
    r1.load_frr_config(path, daemons=["zebra"])
    start = time.monotonic()
    tgen.start_router()
    logger.info("the start with the configuration: %.1f s", time.monotonic() - start)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    return tgen.gears["r1"]


def cpu(router):
    "zebra's processor time in seconds."
    pid = router.cmd_raises("cat /var/run/frr/zebra.pid").strip()
    fields = router.cmd_raises("cat /proc/%s/stat" % pid).rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / 100


def shown(router, what):
    """Each show once: the VNIs it has, and the time in the log. A show that takes
    more than LIMIT is named in the answer."""
    commands = {
        "list": "show evpn vni json",
        "detail": "show evpn vni detail json",
        "domain": "show evpn domain json",
        "tree": "show mgmt get-data %s/vpls json" % SERVICES,
    }
    counts, slow = {}, []
    for name, command in commands.items():
        before, start = cpu(router), time.monotonic()
        out = json.loads(router.vtysh_cmd(command))
        wall = time.monotonic() - start
        logger.info(
            "%s, %s: %.2f s, zebra %.2f s", what, name, wall, cpu(router) - before
        )
        if wall > LIMIT:
            slow.append(name)
        if name == "domain":
            out = out["instances"]
        elif name == "tree":
            out = (out.get("frr-services:services") or {}).get("vpls", [])
        counts[name] = len(out)
    assert not slow, "%s: slow are %s" % (what, slow)
    return {name: counts[name] for name in ("list", "detail", "domain")}


ALL = dict.fromkeys(("list", "detail", "domain"), 2 * COUNT)


def ready(router):
    out = json.loads(router.vtysh_cmd("show evpn domain json"))
    return out.get("state"), len(out["instances"])


def test_no_device(r1):
    topotest.expect_within(lambda: ready(r1), ("on", 2 * COUNT), 300, "the domain")
    assert shown(r1, "no device") == ALL


def words(router):
    "How many bridge domains have which reason, None: live."
    counts = {}
    for entry in json.loads(router.vtysh_cmd("show evpn domain json"))["instances"]:
        if entry["kind"] == "L2":
            counts[entry.get("reason")] = counts.get(entry.get("reason"), 0) + 1
    return counts


def test_two_devices(r1):
    r1.cmd_raises("set -e; " + "; ".join(single_device("vxa", 4789)))
    r1.cmd_raises("set -e; " + "; ".join(single_device("vxb", 4790)))

    def carried_twice():
        entries = json.loads(r1.vtysh_cmd("show evpn domain json"))["instances"]
        return sum(entry.get("carriers", 0) == 2 for entry in entries)

    topotest.expect_within(carried_twice, COUNT, 120, "each on two devices")
    assert shown(r1, "two devices") == ALL


def test_one_device(r1):
    r1.cmd_raises("ip link del vxb")
    topotest.expect_within(lambda: words(r1), {None: COUNT}, 120, "each is served")
    assert shown(r1, "one device") == ALL


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
