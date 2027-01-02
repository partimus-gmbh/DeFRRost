# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
The network of the tests of settings that change while the session is up. All are on
one LAN, every session has IPv4 and IPv6 unicast.

  feed (65013) --+        +-- r2 (65002)
                 +-- r1 --+
  r3 (65003) ----+ (65001)+-- r4 (65004)
   |
  feed (65014)

r2 and r4 are in the group RECEIVERS and have one update group. lib/bgp_feed.py speaks
from two more addresses of r3: 10.0.0.13 to r1, without ROUTE-REFRESH, and 10.0.0.14 to
r3, which passes the routes on to r1 as a router that knows ROUTE-REFRESH.
"""

import struct

from lib import topotest
from lib import bgp_evpn_inject as wire
from lib.bgp_feed import Feed, announce
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

BGP = vrf_xpath("default", "/frr-bgp:bgp")
R1, R2, R3, R4 = ["10.0.0.%d" % last for last in (1, 2, 3, 4)]
FEED = "10.0.0.13"
# an AS that is none of a neighbor
MARK = 65099
# the next hop of the feeds: nobody has it, so each router takes the routes
HOPS = {"ipv4": "10.0.0.99", "ipv6": "2001:db8::99"}
ONLY_TO_CUSTOMERS, NEXT_HOP_CHARACTERISTICS = 35, 39


def start(module):
    "The network, with every router started."

    def build(tgen):
        switch = tgen.add_switch("s1")
        for name in ("r1", "r2", "r3", "r4"):
            switch.add_link(tgen.add_router(name))

    tgen = Topogen(build, module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    # the start of a router takes the addresses that are there away
    for last in (13, 14):
        tgen.gears["r3"].cmd_raises("ip addr add 10.0.0.%d/24 dev r3-eth0" % last)


def router(name="r1"):
    return get_topogen().gears[name]


def edit(*edits):
    edits_ok(router(), list(edits))


def wait_for(check, what, seconds=30):
    "check() is None within seconds."
    _, found = topotest.run_and_expect(check, None, count=2 * seconds, wait=0.5)
    assert found is None, "%s: %s" % (what, found)


def is_so(found, want):
    "A check: found() is want."

    def check():
        got = found()
        return None if got == want else "%s instead of %s" % (got, want)

    return check


def established(address, name="r1"):
    "How often the session with a neighbor came up, 0 while it is down."
    out = router(name).vtysh_cmd("show bgp neighbors %s json" % address, isjson=True)
    session = out.get(address, {})
    if session.get("bgpState") != "Established":
        return 0
    return session["connectionsEstablished"]


def sessions():
    "established() for the neighbors of r1 that are routers."
    return {address: established(address) for address in (R2, R3, R4)}


def sessions_up():
    def check():
        down = [address for address, count in sessions().items() if not count]
        return down or None

    wait_for(check, "sessions of r1", 60)


def new_session(*neighbors):
    "The sessions of r1 with these neighbors end, and the next ones are up."
    before = {neighbor: established(neighbor) for neighbor in neighbors}
    for neighbor in neighbors:
        router().vtysh_cmd("clear bgp %s" % neighbor)

    def check():
        old = [n for n in neighbors if established(n) <= before[n]]
        return old or None

    wait_for(check, "new sessions", 60)


def feed(last):
    "A speaker from 10.0.0.last, its session up: 13 speaks to r1, 14 to r3."
    name, peer = {13: ("r1", R1), 14: ("r3", R3)}[last]
    address = "10.0.0.%d" % last
    speaker = Feed(router("r3"), address, peer, 65000 + last)
    wait_for(
        lambda: None if established(address, name) else "down", "session of " + address
    )
    return speaker


def prefixes(ip, last):
    "The prefix that a feed sends without a mark, and the one with MARK."
    net = "10.%d.%d.0/24" if ip == "ipv4" else "2001:db8:%d:%d::/64"
    return net % (last, 1), net % (last, 2)


def update(prefix, asn, *attributes):
    "The UPDATE of a feed for a prefix, attributes behind those of announce()."
    hop = HOPS["ipv6" if ":" in prefix else "ipv4"]
    made = announce(prefix, hop, as_path=[asn])
    # behind the header of 19 octets: no withdrawn routes, the length of the attributes
    length = struct.unpack("!H", made[21:23])[0]
    attrs = made[23 : 23 + length] + b"".join(attributes)
    body = struct.pack("!HH", 0, len(attrs)) + attrs + made[23 + length :]
    return wire.message(wire.UPDATE, body)


def marked(asn):
    return wire.attribute(0xC0, ONLY_TO_CUSTOMERS, struct.pack("!I", asn))


def send_routes(speaker, last):
    "The two routes of each family."
    for ip in ("ipv4", "ipv6"):
        plain, with_mark = prefixes(ip, last)
        speaker.send(
            update(plain, 65000 + last), update(with_mark, 65000 + last, marked(MARK))
        )


def paths(prefix, name="r1", sender=None):
    "The paths that a router has of prefix, of one neighbor or of all."
    ip = "ipv6" if ":" in prefix else "ipv4"
    out = router(name).vtysh_cmd(
        "show bgp %s unicast %s json" % (ip, prefix), isjson=True
    )
    return [
        path
        for path in out.get("paths", [])
        if sender in (None, path["peer"]["peerId"])
    ]


def marks(ip, last, name, sender):
    """For the two prefixes of a feed the marks of the paths that a router has from
    sender: an empty list for a route that is not there."""
    return [
        [path.get("otc") for path in paths(prefix, name, sender)]
        for prefix in prefixes(ip, last)
    ]


def update_groups(ip):
    "The neighbors of each update group of r1 in unicast, sorted."
    out = router().vtysh_cmd("show bgp %s unicast update-groups json" % ip, isjson=True)
    return sorted(
        sorted(peer for sub in group.get("subGroup", []) for peer in sub["peers"])
        for group in out.get("default", {}).values()
    )


def setting(holder, leaf, value):
    "The edit that gives a neighbor or a group of r1 this leaf, None for none."
    path = "%s/%s" % (holder, leaf)
    if value is None:
        return ("remove", path, None)
    return ("merge", path, {"frr-bgp:" + leaf: value})


def neighbor(address):
    return "%s/neighbor[address='%s']" % (BGP, address)


RECEIVERS = "%s/group[name='RECEIVERS']" % BGP
