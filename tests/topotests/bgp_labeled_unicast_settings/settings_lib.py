# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The network of the tests of the settings that a neighbor of labeled unicast has.
Its routes are selected in the unicast RIB, and allow-own-as of labeled unicast is
held beside that of unicast. A neighbor of unicast goes the same way in each test.

  r2 (65002), labeled unicast --+
                                +-- r1 (65001)
  r3 (65003), unicast ----------+

r2 and r3 (n is 2 or 3) have in each address family

    OWN    10.n.1.0/24, 2001:db8:n:1::/64    sent with AS 65001 in the path
    PLAIN  10.n.2.0/24, 2001:db8:n:2::/64

r1 has them in the group SPOKES. lib/bgp_feed.py speaks from three more addresses
of r2, a router with its own AS each: 10.0.0.12 (65012) and 10.0.0.14 (65014) in
labeled unicast, 10.0.0.13 (65013) in unicast. It knows no ROUTE-REFRESH.
"""

import time

from lib import topotest
from lib.bgp_feed import Feed
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.policy_statements import entry, prefix_list, statement, written
from lib.topogen import Topogen, get_topogen

BGP = vrf_xpath("default", "/frr-bgp:bgp")
R1 = "10.0.0.1"
# a prefix that no router has: a list with nothing else in it lets nothing through
NOBODYS = "203.0.113.0/24"


class Source:
    "A neighbor of r1 in one family, and its two prefixes."

    def __init__(self, number, ip, labeled):
        self.number, self.ip = number, ip
        self.router = "r%d" % number
        self.address = "10.0.0.%d" % number
        self.family = "%s-%sunicast" % (ip, "labeled-" if labeled else "")
        self.json_family = "%s%sUnicast" % (ip, "Labeled" if labeled else "")
        self.show_family = self.family.replace("-", " ", 1)
        net = "10.%d.%d.0/24" if ip == "ipv4" else "2001:db8:%d:%d::/64"
        self.own, self.plain = net % (number, 1), net % (number, 2)

    def neighbor(self):
        return "%s/neighbor[address='%s']" % (BGP, self.address)

    def __str__(self):
        return self.family


SOURCES = [
    Source(number, ip, number == 2) for number in (2, 3) for ip in ("ipv4", "ipv6")
]


def start(module, r1_options="--model"):
    "The network, with every session up."

    def build(tgen):
        switch = tgen.add_switch("s1")
        for name in ("r1", "r2", "r3"):
            switch.add_link(tgen.add_router(name))

    tgen = Topogen(build, module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.cmd_raises("echo 100000 > /proc/sys/net/mpls/platform_labels")
        router.cmd_raises("echo 1 > /proc/sys/net/mpls/conf/%s-eth0/input" % name)
        options = r1_options if name == "r1" else "--model"
        router.load_frr_config(extra_daemons=[("bgpd", options)])
    tgen.start_router()
    # the start of a router takes the addresses that are there away
    for last in (12, 13, 14):
        tgen.gears["r2"].cmd_raises("ip addr add 10.0.0.%d/24 dev r2-eth0" % last)


def router(name="r1"):
    return get_topogen().gears[name]


def wait_for(check, what, seconds=30):
    "check() is None within seconds."
    _, found = topotest.run_and_expect(check, None, count=2 * seconds, wait=0.5)
    assert found is None, "%s: %s" % (what, found)


def holds(check, what, seconds=2):
    "check() is None now and stays so: for what must not happen."
    end = time.monotonic() + seconds
    while True:
        found = check()
        assert found is None, "%s: %s" % (what, found)
        if time.monotonic() > end:
            return
        topotest.sleep(0.5, what)


def paths(prefix, name="r1", sender=None):
    "The paths that a router has of prefix in its unicast RIB, of one neighbor or of all."
    ip = "ipv6" if ":" in prefix else "ipv4"
    out = router(name).vtysh_cmd(
        "show bgp %s unicast %s json" % (ip, prefix), isjson=True
    )
    return [
        path
        for path in out.get("paths", [])
        if sender in (None, path["peer"]["peerId"])
    ]


def there(prefix, name="r1", sender=None):
    "A check: the route is there."
    return lambda: None if paths(prefix, name, sender) else "no route " + prefix


def absent(prefix, name="r1", sender=None):
    "A check: the route is not there."
    return lambda: paths(prefix, name, sender) or None


def established(address):
    "How often the session of r1 with a neighbor came up, 0 while it is down."
    out = router().vtysh_cmd("show bgp neighbors %s json" % address, isjson=True)
    session = out.get(address, {})
    if session.get("bgpState") != "Established":
        return 0
    return session["connectionsEstablished"]


def session_up(address):
    wait_for(
        lambda: None if established(address) else "down", "session of " + address, 60
    )


def families(holder, source, **leaves):
    """The edits that give a neighbor or a group of r1 these leaves in the family of
    source, and take away the ones that are None."""
    path = "%s/address-family/%s" % (holder, source.family)
    data = {name.replace("_", "-"): value for name, value in leaves.items()}
    edits = [("remove", "%s/%s" % (path, name), None) for name in data]
    data = {name: value for name, value in data.items() if value is not None}
    if data:
        edits.append(("merge", path, {"frr-bgp:" + source.family: data}))
    return edits


def group(name="SPOKES"):
    return "%s/group[name='%s']" % (BGP, name)


def allowed(*prefixes):
    "The edit that makes the prefix list ALLOWED one of these prefixes."
    return written(prefix_list("ALLOWED", NOBODYS, *prefixes))


def policies():
    "The edits of the policy OWN-AS, which accepts what is in ALLOWED."
    return [
        allowed(),
        written(
            statement(
                "OWN-AS", entry("own", {"prefix-list": "ALLOWED"}), default="reject"
            )
        ),
    ]


def edit(*edits):
    edits_ok(router(), list(edits))


def feed(last):
    "A neighbor that speaks from 10.0.0.last, its session up."
    address = "10.0.0.%d" % last
    speaker = Feed(router("r2"), address, R1, 65000 + last)
    session_up(address)
    return speaker
