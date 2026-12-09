#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The multihoming settings of the process end with the role of the instance
that had them as the EVPN instance (classic bgpd), also where that role
falls back to the default instance before the instance ends.

Topology and configuration as test_bgp_evpn_mh_teardown.py: tor1 and tor2
with two segments each, VNI 1000, tor1 with the default instance as the
EVPN instance and an instance of the VRF RED.

- tor1's default instance turns advertise-all-vni off: tor2 holds no EAD
  route of tor1 any more. RED turns it on (RED is the EVPN instance) and
  sets disable-ead-evi-tx and ead-es-route-target export 65000:77.
- RED turns advertise-all-vni off (the role falls back to the default
  instance) and ends, then the default instance turns advertise-all-vni on.
- tor2 receives tor1's EAD-per-EVI routes of both segments again, and
  tor1's EAD-per-ES routes carry no route target 65000:77; tor1's running
  configuration has neither setting.
- RED again, without EVPN: each multihoming setting given in its l2vpn
  evpn node is refused, tor1's configuration has none of them and tor2
  keeps the EAD-per-EVI routes of the default instance.
- The default instance sets disable-ead-evi-tx and the route target, then
  hands the role to RED: tor1's configuration has neither setting; the
  role back to the default instance, tor2 has the defaults' routes again.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import shutdown_bringup_interface_in_kernel

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.evpn,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: the EVPN instance role moving between classic instances"
    ),
]

TORS = {"tor1": "1.1.1.1", "tor2": "2.2.2.2"}
ESIS = ["03:44:38:39:ff:ff:01:00:00:01", "03:44:38:39:ff:ff:01:00:00:02"]
SYS_MAC = "44:38:39:ff:ff:01"
# the head of the key of an EAD route per ES and per EVI (lib/prefix.c,
# prefixevpn_ead2str(): "[1]:[EthTag]:[ESI]:...")
EAD_ES_TAG = "[1]:[4294967295]:"
EAD_EVI_TAG = "[1]:[0]:"
RED_RT = "65000:77"
RED_LINES = ("disable-ead-evi-tx", "ead-es-route-target export %s" % RED_RT)


def build_topo(tgen):
    for name in ("tor1", "tor2", "spine", "hostd1", "hostd2"):
        tgen.add_router(name)

    # tor1-eth0, spine-eth0
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["tor1"])
    switch.add_link(tgen.gears["spine"])
    # tor2-eth0, spine-eth1
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["tor2"])
    switch.add_link(tgen.gears["spine"])
    # torN-eth1 to hostd1-eth0/1, torN-eth2 to hostd2-eth0/1
    for index, host in ((1, "hostd1"), (2, "hostd2")):
        for tor in ("tor1", "tor2"):
            switch = tgen.add_switch("s%d%s" % (index, tor))
            switch.add_link(tgen.gears[tor])
            switch.add_link(tgen.gears[host])


def make_bond(node, bond, members, sys_mac):
    "An LACP bond of members, as the bgp_evpn_mh suite makes them."
    node.run("ip link add dev %s type bond mode 802.3ad" % bond)
    node.run("ip link set dev %s type bond lacp_rate 1" % bond)
    node.run("ip link set dev %s type bond miimon 100" % bond)
    node.run("ip link set dev %s type bond min_links 1" % bond)
    node.run("ip link set dev %s type bond ad_actor_system %s" % (bond, sys_mac))
    for member in members:
        shutdown_bringup_interface_in_kernel(node.tgen, node.name, member, False)
        node.run("ip link set dev %s master %s" % (member, bond))
        shutdown_bringup_interface_in_kernel(node.tgen, node.name, member, True)
    shutdown_bringup_interface_in_kernel(node.tgen, node.name, bond, True)


def make_tor(tor, vtep):
    "Bridge with VLAN 1000, VNI 1000 on vx-1000, the two segment bonds."
    tor.run("ip link add dev bridge type bridge stp_state 0")
    tor.run("ip link set dev bridge type bridge vlan_filtering 1")
    tor.run("ip link set dev bridge type bridge mcast_snooping 0")
    shutdown_bringup_interface_in_kernel(tor.tgen, tor.name, "bridge", True)
    tor.run("/sbin/bridge vlan add vid 1000 dev bridge self")

    tor.run(
        "ip link add dev vx-1000 type vxlan id 1000 dstport 4789 local %s nolearning"
        % vtep
    )
    shutdown_bringup_interface_in_kernel(tor.tgen, tor.name, "vx-1000", True)
    tor.run("ip link set dev vx-1000 master bridge")
    tor.run("/sbin/bridge link set dev vx-1000 neigh_suppress on")
    tor.run("/sbin/bridge link set dev vx-1000 learning off")
    tor.run("/sbin/bridge vlan del vid 1 dev vx-1000")
    tor.run("/sbin/bridge vlan add vid 1000 untagged pvid dev vx-1000")

    for index in (1, 2):
        bond = "hostbond%d" % index
        make_bond(tor, bond, ["%s-eth%d" % (tor.name, index)], SYS_MAC)
        tor.run("ip link set dev %s master bridge" % bond)
        tor.run("/sbin/bridge vlan del vid 1 dev %s" % bond)
        tor.run("/sbin/bridge vlan add vid 1000 untagged pvid dev %s" % bond)


def setup_module(module):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, module.__name__)
    tgen.start_topology()

    for name, vtep in TORS.items():
        make_tor(tgen.gears[name], vtep)
    tor1 = tgen.gears["tor1"]
    tor1.run("ip link add RED type vrf table 1001")
    shutdown_bringup_interface_in_kernel(tgen, "tor1", "RED", True)

    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()

    for host in ("hostd1", "hostd2"):
        node = tgen.gears[host]
        make_bond(
            node, "torbond", ["%s-eth0" % host, "%s-eth1" % host], "00:00:00:00:00:00"
        )


def teardown_module(_mod):
    get_topogen().stop_topology()


def wait_for(check, what, count=60):
    "Run check (None when met, else why not) until it is met."
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


def config(router, text):
    "Configure router's bgpd by vtysh: a line vtysh refuses fails the test."
    out = router.vtysh_cmd("configure terminal\n" + text)
    refused = [line for line in out.splitlines() if line.strip().startswith("%")]
    assert not refused, "%s refused '%s': %s" % (router.name, text, out)


DEFAULT = "router bgp 65000"
RED = "router bgp 65000 vrf RED"


def running_blocks(router):
    """bgpd's running configuration at router by instance: {its router bgp
    line: its lines, stripped}. The default instance always exists: a
    configuration without it is no answer and fails the test."""
    blocks = {}
    block = None
    for line in router.vtysh_cmd("show running-config bgpd").splitlines():
        if line.startswith("router bgp "):
            block = blocks.setdefault(line.strip(), [])
        elif line.startswith("exit") or (line and not line[0].isspace()):
            block = None
        elif block is not None:
            block.append(line.strip())
    assert DEFAULT in blocks, "no running configuration of bgpd at %s" % router.name
    return blocks


def running_lines(router):
    "bgpd's running configuration of all its instances at router, stripped lines."
    return [line for lines in running_blocks(router).values() for line in lines]


def only_in(router, header, wanted):
    """What is wrong with the lines wanted at router: each must be in the
    instance of header and in no other instance. None if nothing."""
    blocks = running_blocks(router)
    missing = [line for line in wanted if line not in blocks.get(header, [])]
    elsewhere = {
        other: [line for line in wanted if line in lines]
        for other, lines in blocks.items()
        if other != header
    }
    elsewhere = {other: lines for other, lines in elsewhere.items() if lines}
    if missing or elsewhere:
        return "not under %s: %s, under another instance: %s" % (
            header,
            missing,
            elsewhere,
        )
    return None


def nexthops_of(node):
    "The next hop addresses anywhere in node."
    got = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "nexthops" and isinstance(value, list):
                got += [n.get("ip") for n in value if isinstance(n, dict)]
            else:
                got += nexthops_of(value)
    elif isinstance(node, list):
        for value in node:
            got += nexthops_of(value)
    return got


def route_targets_of(node):
    "The route targets in the extended communities anywhere in node."
    got = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "extendedCommunity" and isinstance(value, dict):
                got += [
                    word[len("RT:") :]
                    for word in value.get("string", "").split()
                    if word.startswith("RT:")
                ]
            else:
                got += route_targets_of(value)
    elif isinstance(node, list):
        for value in node:
            got += route_targets_of(value)
    return got


def tor1_ead_at_tor2(tag):
    """tor1's EAD routes with the key head tag in tor2's EVPN table: {esi:
    [the route targets of each]}. By tor1's VTEP address as next hop. None
    where the show gave no table."""
    tor2 = get_topogen().gears["tor2"]
    out = tor2.vtysh_cmd("show bgp l2vpn evpn route type ead json", isjson=True)
    if not isinstance(out, dict) or "numPrefix" not in out:
        return None
    found = {}
    for entry in out.values():
        if not isinstance(entry, dict):
            continue
        for prefix, routes in entry.items():
            if not prefix.startswith(tag):
                continue
            if TORS["tor1"] not in nexthops_of(routes):
                continue
            for esi in ESIS:
                if esi in prefix:
                    found.setdefault(esi, []).append(route_targets_of(routes))
    return found


def ead_es_of_both_segments():
    "A check: tor2 holds an EAD per ES route of tor1 for each segment."
    found = tor1_ead_at_tor2(EAD_ES_TAG)
    if found is None or sorted(found) != sorted(ESIS):
        return "tor1's EAD-ES routes at tor2: %s" % found
    return None


def defaults_in_use():
    """A check: tor2 holds tor1's EAD per EVI routes of both segments, and
    no EAD per ES route of tor1 carries RED_RT."""
    evi = tor1_ead_at_tor2(EAD_EVI_TAG)
    if evi is None or sorted(evi) != sorted(ESIS):
        return "tor1's EAD-EVI routes at tor2: %s" % evi
    es = tor1_ead_at_tor2(EAD_ES_TAG)
    if es is None:
        return "no EVPN table at tor2"
    if any(RED_RT in rts for routes in es.values() for rts in routes):
        return "tor1's EAD-ES routes at tor2 carry %s: %s" % (RED_RT, es)
    return None


def no_ead_of_tor1():
    "A check: tor2 holds no EAD route of tor1, per ES or per EVI."
    held = {}
    for tag in (EAD_ES_TAG, EAD_EVI_TAG):
        found = tor1_ead_at_tor2(tag)
        if found is None:
            return "no EVPN table at tor2"
        if found:
            held[tag] = found
    return "tor1's EAD routes at tor2: %s" % held if held else None


def test_tor1_sends_its_ead_routes():
    "tor2 holds tor1's EAD routes per ES and per EVI, without RED_RT."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(ead_es_of_both_segments, "tor1's EAD-ES routes at tor2", count=120)
    wait_for(defaults_in_use, "tor1's EAD routes at tor2 before RED")


def test_red_has_the_role_and_its_settings():
    """The default instance turns EVPN off: tor2 holds no EAD route of tor1.
    RED is the EVPN instance and sets the two settings."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    tor1 = tgen.gears["tor1"]
    config(tor1, "router bgp 65000\naddress-family l2vpn evpn\nno advertise-all-vni")
    # the VNI's EAD-EVI routes go with it, ahead of zebra's ES-EVI deletes
    wait_for(no_ead_of_tor1, "tor1's EAD routes at tor2 after EVPN went off")
    config(
        tor1,
        "router bgp 65000 vrf RED\naddress-family l2vpn evpn\nadvertise-all-vni\n"
        + "\n".join(RED_LINES),
    )

    wait_for(lambda: only_in(tor1, RED, RED_LINES), "RED's settings at tor1")


def test_the_settings_end_with_reds_role():
    """RED turns EVPN off and ends, the default instance turns it on: it
    runs without RED's settings."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    tor1 = tgen.gears["tor1"]
    config(
        tor1,
        "router bgp 65000 vrf RED\naddress-family l2vpn evpn\nno advertise-all-vni",
    )
    config(tor1, "no router bgp 65000 vrf RED")
    config(tor1, "router bgp 65000\naddress-family l2vpn evpn\nadvertise-all-vni")
    # the routes per ES come back with both builds: the step below is the
    # first that can tell them apart
    wait_for(ead_es_of_both_segments, "tor1's EAD-ES routes at tor2", count=120)
    wait_for(defaults_in_use, "tor1's EAD routes at tor2 after RED")
    lines = running_lines(tor1)
    kept = [line for line in RED_LINES if line in lines]
    assert not kept, "tor1 keeps RED's settings: %s" % kept


REFUSED = "This command is only supported under EVPN VRF"
# each setting bgp_evpn_mh_config_reset() ends, in its form that differs
# from the default
MH_LINES = (
    "disable-ead-evi-tx",
    "disable-ead-evi-rx",
    "no use-es-l3nhg",
    "ead-es-frag evi-limit 5",
    "ead-es-route-target export %s" % RED_RT,
)


def no_ead_evi():
    "A check: tor2 holds no EAD per EVI route of tor1."
    evi = tor1_ead_at_tor2(EAD_EVI_TAG)
    if evi is None:
        return "no EVPN table at tor2"
    return "tor1's EAD-EVI routes at tor2: %s" % evi if evi else None


def test_another_instance_cannot_write_the_settings():
    """RED, an instance without the EVPN role, gives each setting: each is
    refused, none is in tor1's configuration, tor2 keeps the routes of
    the default instance."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    tor1 = tgen.gears["tor1"]
    config(tor1, "router bgp 65000 vrf RED\naddress-family l2vpn evpn")
    for line in MH_LINES:
        out = tor1.vtysh_cmd(
            "configure terminal\nrouter bgp 65000 vrf RED\naddress-family l2vpn evpn\n"
            + line
        )
        assert REFUSED in out, "RED's '%s' is not refused: %s" % (line, out)
    lines = running_lines(tor1)
    written = [line for line in MH_LINES if line in lines]
    assert not written, "tor1 has RED's settings: %s" % written
    wait_for(defaults_in_use, "tor1's EAD routes at tor2 after RED's commands")


def test_the_default_instances_settings_end_when_red_takes_the_role():
    """The default instance sets disable-ead-evi-tx and the route target,
    tor2 loses tor1's EAD per EVI routes. RED takes the role: the settings
    end with the default instance's role. Back to the default instance,
    tor2 has the routes of the defaults."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    tor1 = tgen.gears["tor1"]
    config(tor1, "router bgp 65000\naddress-family l2vpn evpn\n" + "\n".join(RED_LINES))
    wrong = only_in(tor1, DEFAULT, RED_LINES)
    assert not wrong, "the default instance's settings are not in place: %s" % wrong
    wait_for(no_ead_evi, "tor1's EAD-EVI routes stay at tor2 with disable-ead-evi-tx")

    config(tor1, "router bgp 65000\naddress-family l2vpn evpn\nno advertise-all-vni")
    config(
        tor1, "router bgp 65000 vrf RED\naddress-family l2vpn evpn\nadvertise-all-vni"
    )
    lines = running_lines(tor1)
    kept = [line for line in RED_LINES if line in lines]
    assert not kept, "the settings outlive the default instance's role: %s" % kept

    config(
        tor1,
        "router bgp 65000 vrf RED\naddress-family l2vpn evpn\nno advertise-all-vni",
    )
    config(tor1, "no router bgp 65000 vrf RED")
    config(tor1, "router bgp 65000\naddress-family l2vpn evpn\nadvertise-all-vni")
    wait_for(ead_es_of_both_segments, "tor1's EAD-ES routes at tor2", count=120)
    wait_for(defaults_in_use, "tor1's EAD routes at tor2 after the handoff")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
