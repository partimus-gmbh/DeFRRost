# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The three leaves of downstream.py with FRR: their start, their roles, and what
the switch has learned.

leaf1 has the preference 200 and leaf2 100, so leaf1 is the forwarder after
start().
"""

import json
import os

import pytest

from lib import topotest
from lib.evpn import evpn_zebra_es
from lib.mgmt_edit import config
from lib.topogen import Topogen

from downstream import (
    ADDRESS,
    ES_PORT,
    LEAVES,
    MANY,
    MANY_HOSTS,
    TOOL,
    TRUNK,
    VLANS,
    add_gateways,
    build_topo,
    expect,
    host_setup,
    leaf_setup,
    open_by_hand,
    run,
)

ESI = "03:44:38:39:ff:ff:01:00:00:01"
PREFERENCE = {"leaf1": 200, "leaf2": 100}
FAMILIES = ("ipv4", "ipv6")
NO_MAC = "00:00:00:00:00:00"


def leaves_with_frr(request):
    """For a fixture tgen with the parameters FAMILIES: the three leaves with FRR,
    VXLAN over the family."""
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.family = request.param
    tgen.start_topology()
    for name in LEAVES:
        leaf = tgen.gears[name]
        leaf_setup(leaf, request.param)
        if name in TRUNK:
            add_gateways(leaf)
        leaf.load_frr_config(extra_daemons=[("bgpd", "--model")])
    host_setup(tgen)
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


#
# what the leaves say and do
#


def role(leaf):
    """Whether zebra has the leaf as the forwarder of the segment ("DF"), as a
    standby ("nonDF"), or None without the segment."""
    es = evpn_zebra_es(leaf, ESI)
    if not es:
        return None
    return "nonDF" if "nonDF" in es.get("flags", []) else "DF"


def roles_are(tgen, leaf1, leaf2):
    def check():
        have = [role(tgen.gears[name]) for name in ("leaf1", "leaf2")]
        return None if have == [leaf1, leaf2] else "leaf1, leaf2 are %s" % have

    return check


def members_are(tgen, name, *peers):
    "A check: zebra of the leaf name has the leaves peers on the segment."
    want = {ADDRESS[tgen.family][peer]: True for peer in peers}

    def check():
        # the election has a member only with its ES route
        vteps = evpn_zebra_es(tgen.gears[name], ESI).get("vteps", [])
        have = {vtep["vtep"]: "dfAlgorithm" in vtep for vtep in vteps}
        return None if have == want else "%s has %s" % (name, have)

    return check


def floods(tgen, name):
    "A check: the leaf floods each VLAN to the two other leaves."
    want = {ADDRESS[tgen.family][peer] for peer in LEAVES if peer != name}

    def check():
        for vlan in VLANS:
            out = tgen.gears[name].cmd_raises("bridge -j fdb show dev vxlan%d" % vlan)
            have = {e.get("dst") for e in json.loads(out) if e["mac"] == NO_MAC}
            if have != want:
                return "%s floods VLAN %d to %s" % (name, vlan, have)
        return None

    return check


def prefer(leaf, preference):
    config(
        leaf,
        "configure terminal\ninterface %s\nevpn mh es-df-pref %d\nend\n"
        % (ES_PORT, preference),
    )


def start(tgen):
    "leaf1 is the forwarder, leaf2 the standby, all links are up."
    for port in TRUNK.values():
        run(tgen.gears["sw"], "ip link set %s up" % port)
    for name, preference in PREFERENCE.items():
        open_by_hand(tgen.gears[name])
        prefer(tgen.gears[name], preference)
    expect(members_are(tgen, "leaf1", "leaf2"), "the segment at leaf1", 60)
    expect(members_are(tgen, "leaf2", "leaf1"), "the segment at leaf2", 60)
    for name in LEAVES:
        expect(floods(tgen, name), "the flood list")
    expect(roles_are(tgen, "DF", "nonDF"), "the roles")


def lower_the_forwarder(tgen):
    prefer(tgen.gears["leaf1"], 50)
    expect(roles_are(tgen, "nonDF", "DF"), "leaf2 takes over")


#
# what the switch has learned
#


def say(tgen, name, dev, sender, mac, vlans, tagged=True, macs=1, interval=1):
    """A few numbered frames from mac out of dev in each of vlans. With macs one
    frame from each of so many MACs from mac on, round the VLANs. interval is in
    milliseconds."""
    tgen.gears[name].cmd_raises(
        "python3 %s send --dev %s --sender %d --mac %s --macs %d --vlans %s --count %d"
        " --interval %s%s"
        " --out %s"
        % (
            TOOL,
            dev,
            sender,
            mac,
            macs,
            ",".join(str(v) for v in vlans),
            macs if macs > 1 else 3 * len(vlans),
            interval,
            "" if tagged else " --untagged",
            os.path.join(tgen.logdir, "said-%s.json" % name),
        )
    )


def learned(tgen, macs, port):
    "A check: the switch has each of macs at port in each VLAN."

    def check():
        out = json.loads(tgen.gears["sw"].cmd_raises("bridge -j fdb show br br0"))
        have = {(e["mac"], e.get("vlan")): e["ifname"] for e in out}
        wrong = {
            "%s in VLAN %d" % (name, vlan): have.get((mac, vlan))
            for name, mac in macs.items()
            for vlan in VLANS
            if have.get((mac, vlan)) != port
        }
        return "not at %s: %s" % (port, json.dumps(wrong)) if wrong else None

    return check


def many_hosts():
    "(MAC, VLAN) of the hosts that say() with macs=MANY_HOSTS speaks for from MANY on."
    prefix = MANY[: -len("00:00")]
    return {
        (prefix + "%02x:%02x" % divmod(n, 256), VLANS[n % len(VLANS)])
        for n in range(MANY_HOSTS)
    }


def macs_at(tgen, want):
    """A function: of want, (MAC, VLAN) pairs, how many the switch has at the
    port to the leaf it is given."""

    def count(leaf):
        out = json.loads(tgen.gears["sw"].cmd_raises("bridge -j fdb show br br0"))
        have = {(e["mac"], e.get("vlan")) for e in out if e["ifname"] == TRUNK[leaf]}
        return len(want & have)

    return count


def remote_at(leaf, mac):
    "A check: the leaf has mac behind a VXLAN device in each VLAN."

    def check():
        for vlan in VLANS:
            out = leaf.cmd_raises("bridge -j fdb show dev vxlan%d" % vlan)
            if mac not in {e["mac"] for e in json.loads(out)}:
                return "not in VLAN %d" % vlan
        return None

    return check
