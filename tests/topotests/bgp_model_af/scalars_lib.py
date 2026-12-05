# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the modules of the family scalars share:
the topology of scalars/, its instance of r1, the readers of what bgpd
runs with and of r1's zebra, and same_tree().

All routers on one switch. r1 runs mgmtd and bgpd in model mode (AS 65001,
router ID 10.255.0.1); the others run a classic bgpd from scalars/NAME/
frr.conf:
- r2, AS 65002, 192.0.2.2 and 2001:db8:1::2: announces 10.0.1.0/24 over
  IPv4 and 2001:db8:99::/64 over its IPv6 session with r1;
- r3, AS 65003, 192.0.2.3: announces 10.0.1.0/24 (with r2's an eBGP
  multipath at r1), 10.0.3.0/24 (the flaps) and 10.0.5.0/24 to
  10.0.7.0/24 (the unreachable prefixes);
- r4 and r5, AS 65001 (iBGP), 192.0.2.4 and .5: announce 10.0.2.0/24.

A promise is observed in r1's zebra (next hops, distance), at r2 (the
routes r1 sends) or, where neither shows it, in what r1's bgpd runs with
(show bgp state-text), never in the configured JSON of r1 alone.
"""

import json
import os

from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.topogen import Topogen

from af_lib import BGP, MODULE, backend, established, state_text, wait_for, write_file

CWD = os.path.dirname(os.path.realpath(__file__))

R2 = "192.0.2.2"
R3 = "192.0.2.3"
R4 = "192.0.2.4"
R5 = "192.0.2.5"
R2_V6 = "2001:db8:1::2"

# the eBGP multipath, the iBGP multipath, the flap, r2's IPv6 prefix
EBGP = "10.0.1.0/24"
IBGP = "10.0.2.0/24"
FLAP = "10.0.3.0/24"
V6 = "2001:db8:99::/64"
UNREACHABLE = ["10.0.5.0/24", "10.0.6.0/24", "10.0.7.0/24"]

PEERS = {
    "r2": (R2, 65002),
    "r3": (R3, 65003),
    "r4": (R4, 65001),
    "r5": (R5, 65001),
}


def start(request, names, topology="scalars", r1_daemons=()):
    """r1 with bgpd --model (and the daemons r1_daemons), the classic
    routers of names, each with TOPOLOGY/NAME/frr.conf."""
    tgen = Topogen({"s1": tuple(names)}, request.module.__name__)
    tgen.start_topology()
    for name in names:
        conf = os.path.join(CWD, topology, name, "frr.conf")
        if name == "r1":
            tgen.gears[name].load_frr_config(
                conf, extra_daemons=[("bgpd", "--model")] + list(r1_daemons)
            )
        else:
            tgen.gears[name].load_frr_config(conf, extra_daemons=["bgpd"])
    tgen.start_router()
    return tgen


def instance(names):
    """r1's base instance with a neighbor for each classic router of names
    (r2 also over IPv6, IPv6 unicast only), multipath across neighbor ASes,
    and a router ID (the UPA carries it)."""
    neighbors = []
    for name in names:
        if name in PEERS:
            address, asn = PEERS[name]
            neighbors.append({"address": address, "remote-as": asn})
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
        "best-path": {"multipath": {"allow-different-neighbor-as": True}},
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
        "neighbor": neighbors,
    }


def up(tgen, names):
    "Every classic router of names has its session with r1 Established."
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    edit_ok(r1, "merge", BGP, {MODULE: instance(names)})
    for name in names:
        if name in PEERS:
            wait_for(
                established(tgen.gears[name], "192.0.2.1"), "%s never reached r1" % name
            )
    if "r2" in names:
        wait_for(established(tgen.gears["r2"], "2001:db8:1::1"), "r2's IPv6 session")


def family(name, data):
    "data in the family name of the base instance, for a merge below /frr-bgp:bgp."
    return {"address-family": {name: data}}


def commit(r1, data):
    "Merge data below /frr-bgp:bgp of r1 and commit it: it must succeed."
    edit_ok(r1, "merge", BGP, {MODULE: data})


def remove(r1, path):
    "Remove the node /frr-bgp:bgp/address-family/ + path of r1 (also an absent one)."
    edit_ok(r1, "remove", BGP + "/address-family/" + path)


def family_lines(router, family_header, instance_header="router bgp 65001"):
    """The lines of one address-family block of an instance in what bgpd
    runs with (show bgp state-text), stripped; [] where bgpd prints no
    such block. family_header: "address-family ipv4 unicast"."""
    lines = state_text(router).splitlines()
    if instance_header not in lines:
        return []
    block = []
    inside = False
    for line in lines[lines.index(instance_header) + 1 :]:
        if line == "exit":
            break
        if line.strip() == family_header:
            inside = True
        elif line.strip() == "exit-address-family":
            inside = False
        elif inside:
            block.append(line.strip())
    return block


def lines_are(router, family_header, want, prefix, instance_header="router bgp 65001"):
    """A check: of the lines of a family block (family_lines()) that start
    with prefix, bgpd prints exactly want (a list)."""

    def check():
        got = [
            line
            for line in family_lines(router, family_header, instance_header)
            if line.startswith(prefix)
        ]
        if got == want:
            return None
        return "%s (%s): %s, not %s" % (family_header, prefix, got, want)

    return check


def zebra_route(router, prefix):
    "The selected BGP route of prefix in router's zebra, {} where it has none."
    cmd = "show %s route %s json" % ("ipv6" if ":" in prefix else "ip", prefix)
    for route in json.loads(router.vtysh_cmd(cmd)).get(prefix, []):
        if route.get("protocol") == "bgp" and route.get("selected"):
            return route
    return {}


def next_hops(router, prefix):
    "The active next hops of the BGP route of prefix in router's zebra, sorted."
    route = zebra_route(router, prefix)
    return sorted(
        hop.get("ip", "") for hop in route.get("nexthops", []) if hop.get("active")
    )


def hops_are(router, prefix, want):
    "A check: the BGP route of prefix in router's zebra has the next hops want."

    def check():
        got = next_hops(router, prefix)
        if got == sorted(want):
            return None
        return "%s: next hops %s, not %s" % (prefix, got, sorted(want))

    return check


def distance_is(router, prefix, want):
    "A check: the BGP route of prefix in router's zebra has the distance want."

    def check():
        got = zebra_route(router, prefix).get("distance")
        if got == want:
            return None
        return "%s: distance %s, not %s" % (prefix, got, want)

    return check


def bgp_paths(router, prefix):
    "The paths of prefix in router's BGP table (show bgp ... json)."
    afi = "ipv6" if ":" in prefix else "ipv4"
    out = router.vtysh_cmd("show bgp %s unicast %s json" % (afi, prefix))
    return json.loads(out).get("paths", [])


def r2_routes(r2, prefixes):
    """What r2 has from r1 of prefixes: per prefix its AS path, next hop and
    MED of each path, sorted, [] for none."""
    got = {}
    for prefix in prefixes:
        got[prefix] = sorted(
            (
                path.get("aspath", {}).get("string", ""),
                str(path.get("nexthops", [{}])[0].get("ip", "")),
                path.get("metric", 0),
            )
            for path in bgp_paths(r2, prefix)
        )
    return got


def log_length(router, daemon="bgpd"):
    "The length of daemon's log of router, to read what comes after."
    return len(router.run("cat %s/%s.log" % (router.gearlogdir, daemon)))


def log_since(router, at, daemon="bgpd"):
    "daemon's log of router from the length at on."
    return router.run("cat %s/%s.log" % (router.gearlogdir, daemon))[at:]


def restart_bgpd(router, options=None):
    """Stop and start router's bgpd, with the start options options where
    given (they stay for later starts); a model bgpd takes mgmtd's running
    at its start."""
    router.net.killRouterDaemons(["bgpd"])
    wait_for(backend(router, present=False), "bgpd did not stop")
    if options is not None:
        router.net.daemons_options["bgpd"] = options
    router.net.startRouterDaemons(["bgpd"])
    config_loads_ok(router)
    wait_for(backend(router), "bgpd did not come back")


def same_tree(tgen, observe, what, topology="scalars"):
    """The tree that the live edits reached gives what observe() gives now
    (the caller waited for it), also when r1 comes to it from a cold start:
    after a restart of bgpd alone, which takes mgmtd's running, and after
    write memory and a restart of the whole router, which loads the saved
    file. observe() reads r1's zebra, r2 or bgpd's state, never r1's
    configured JSON.

    Every later start of a daemon of r1 loads /etc/frr/frr.conf again
    ("vtysh -f", lib/topotest.py) and merges its YANG section into mgmtd's
    running: the topology's file goes back in place at the end, so that
    a later restart_bgpd() does not bring back the tree saved here
    (topology: the directory of the topology's files)."""
    r1 = tgen.gears["r1"]
    live = observe()

    def same(when):
        def check():
            got = observe()
            if got == live:
                return None
            return "%s %s: %s, live %s" % (what, when, got, live)

        return check

    restart_bgpd(r1)
    wait_for(same("after a restart of bgpd"), what, count=90)
    try:
        assert "[OK]" in r1.vtysh_cmd("write memory")
        r1.stop()
        r1.start()
        config_loads_ok(r1)
        wait_for(backend(r1), "bgpd did not come back")
        wait_for(same("after a cold start"), what, count=90)
    finally:
        with open(os.path.join(CWD, topology, "r1", "frr.conf")) as conf:
            write_file(r1, "/etc/frr/frr.conf", conf.read())


def upa_paths(router, prefixes):
    """Of prefixes, those that have a UPA path in router's BGP table, with
    the UPA of its extended community ("upa:ROUTER-ID:drop" or ":no-drop")."""
    got = {}
    for prefix in prefixes:
        for path in bgp_paths(router, prefix):
            words = path.get("extendedCommunity", {}).get("string", "").split()
            for word in words:
                if word.startswith("upa:"):
                    got[prefix] = word
    return got
