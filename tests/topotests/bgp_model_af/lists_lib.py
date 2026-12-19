# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the modules of the family lists share: the
topology of lists/, its instance of r1 and the readers of r1's peers.

All routers on one switch. r1 runs mgmtd, staticd and bgpd in model mode
(AS 65001, router ID 10.255.0.1, the static routes 10.9.1.0/24 and
2001:db8:9::/64 to blackhole); the others run bgpd --model with their BGP
in the YANG section of lists/NAME/frr.conf:
- r2, AS 65002, 192.0.2.2 and 2001:db8:1::2: IPv4 unicast, and IPv6
  unicast over its IPv6 session with r1; announces 10.0.1.0/24; takes
  routes with an AS_SET (no bgp reject-as-sets);
- r3, AS 65003, 192.0.2.3: IPv4 labeled unicast and IPv4 VPN with r1,
  no IPv4 unicast;
- r4, AS 65004, 192.0.2.4: announces 10.40.1.0/24 and 10.40.2.0/24, the
  routes r1's aggregates cover.

r1's networks are advertised without a route in its RIB
(network-requires-rib-route false), and r1 keeps the AS_SET of an
aggregate toward its peers (reject-as-sets false).
"""

import json

from lib.mgmt_edit import config_loads_ok, edit_ok, VRF_LIST, vrf_xpath
from lib.vrf_types import typed

from af_lib import BGP, MODULE, backend, established, wait_for
from scalars_lib import start as scalars_start

TOPOLOGY = "lists"

R2 = "192.0.2.2"
R3 = "192.0.2.3"
R4 = "192.0.2.4"
R2_V6 = "2001:db8:1::2"

# what r2 announces, the routes r1's aggregates cover
R2_PREFIX = "10.0.1.0/24"
R4_PREFIXES = ["10.40.1.0/24", "10.40.2.0/24"]

PEERS = {"r2": (R2, 65002), "r3": (R3, 65003), "r4": (R4, 65004)}


def start(request, names):
    "The topology lists/ with the routers of names; r1 runs staticd too."
    return scalars_start(request, names, topology=TOPOLOGY, r1_daemons=["staticd"])


def instance(names):
    """r1's base instance with a neighbor for each other router of names
    (r2 also over IPv6, IPv6 unicast only; r3 labeled unicast and VPN)."""
    neighbors = []
    for name in names:
        if name not in PEERS:
            continue
        address, asn = PEERS[name]
        neighbor = {"address": address, "remote-as": asn}
        if name == "r3":
            neighbor["address-family"] = {
                "ipv4-unicast": {"admin-state": "disable"},
                "ipv4-labeled-unicast": {"admin-state": "enable"},
                "ipv4-vpn": {"admin-state": "enable"},
            }
        neighbors.append(neighbor)
    if "r2" in names:
        neighbors.append(
            {
                "address": R2_V6,
                "remote-as": 65002,
                "address-family": {
                    "ipv4-unicast": {"admin-state": "disable"},
                    "ipv6-unicast": {"admin-state": "enable"},
                },
            }
        )
    return {
        "autonomous-system": 65001,
        "router-id": "10.255.0.1",
        "ebgp-requires-policy": False,
        "send-hard-reset-on-administrative-reset": False,
        "network-requires-rib-route": False,
        "reject-as-sets": False,
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
        "neighbor": neighbors,
    }


def up(tgen, names):
    "Every other router of names has its session with r1 Established."
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    # the instance runs the VPN families: vrf default typed as they ask
    entry = {"name": "default", MODULE: instance(names)}
    edit_ok(r1, "merge", vrf_xpath("default"), typed({VRF_LIST: [entry]}))
    for name in names:
        if name in PEERS:
            wait_for(
                established(tgen.gears[name], "192.0.2.1"), "%s never reached r1" % name
            )
    if "r2" in names:
        wait_for(established(tgen.gears["r2"], "2001:db8:1::1"), "r2's IPv6 session")


def vtysh_json(router, cmd):
    "The JSON answer of router to cmd, {} where it answers none."
    try:
        return json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return {}


def paths(router, family, prefix):
    """The paths of prefix in router's BGP table of family ("ipv4 unicast",
    "ipv4 labeled-unicast"), [] for none."""
    return vtysh_json(router, "show bgp %s %s json" % (family, prefix)).get("paths", [])


def r2_has(r2, prefixes):
    """What r2 has from r1 of prefixes: per prefix the AS path, MED and
    origin of each path from r1 (next hop 192.0.2.1 or r1's IPv6 address),
    sorted, [] for none."""
    got = {}
    for prefix in prefixes:
        family = "ipv6 unicast" if ":" in prefix else "ipv4 unicast"
        got[prefix] = sorted(
            (
                path.get("aspath", {}).get("string", ""),
                path.get("metric", 0),
                path.get("origin", ""),
            )
            for path in paths(r2, family, prefix)
            if path.get("peer", {}).get("peerId") in ("192.0.2.1", "2001:db8:1::1")
        )
    return got


def r2_has_is(r2, want):
    "A check: r2_has() for the prefixes of want (a dict) is want."

    def check():
        got = r2_has(r2, list(want))
        if got == want:
            return None
        return "r2 has %s, not %s" % (got, want)

    return check
