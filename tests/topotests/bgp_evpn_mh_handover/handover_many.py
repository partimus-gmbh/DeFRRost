# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
More VLANs for the leaves and the switch of handover_lab.py than frr.conf has.
"""

from concurrent.futures import ThreadPoolExecutor

from lib.mgmt_edit import edits_ok

from handover_lab import ES_PORT, LEAVES, MEMBERS, handover, run


def grow(tgen, more):
    "Each leaf and the switch have the VLANs more too, each with the VNI of its number."
    span = "%d-%d" % (more[0], more[-1])
    ports = {name: [ES_PORT, "vxlan0"] for name in MEMBERS}
    ports["leaf4"] = ["leaf4-eth1", "vxlan0"]
    ports["sw"] = ["sw-eth%d" % number for number in range(len(MEMBERS) + 1)]
    for name, devices in ports.items():
        node = tgen.gears[name]
        for device in devices:
            run(node, "bridge vlan add vid %s dev %s" % (span, device))
        if name != "sw":
            run(
                node,
                "bridge vlan add vid %s dev vxlan0 tunnel_info id %s" % (span, span),
            )
    edits = [
        (
            "merge",
            "/frr-services:services/vpls[name='bd%d']" % vni,
            {
                "frr-services:vpls": [
                    {
                        "name": "bd%d" % vni,
                        "domain": [{"name": "dc", "evpn": {"vni": vni}}],
                    }
                ]
            },
        )
        for vni in more
    ]

    def configure(name):
        # one command line does not hold all of them
        for first in range(0, len(edits), 100):
            edits_ok(tgen.gears[name], edits[first : first + 100])

    # each leaf has a mgmtd of its own
    with ThreadPoolExecutor(len(LEAVES)) as pool:
        list(pool.map(configure, LEAVES))


def all_said(tgen, vlan):
    "A check: the VLAN, the last of all, is open at leaf1, and the others know it."

    def check():
        for name in MEMBERS:
            shown = handover(tgen.gears[name], vlan)
            if shown is None:
                return "%s has no VLAN %d" % (name, vlan)
            if shown["says"]["primary"] != (name == "leaf1"):
                return "%s says %s" % (name, shown["says"])
            if len(shown["members"]) != len(MEMBERS) - 1:
                return "%s knows %s" % (name, shown["members"])
        return None

    return check
