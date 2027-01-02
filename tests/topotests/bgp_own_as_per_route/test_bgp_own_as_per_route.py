#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
allow-own-as-policy decides about each route, at the receipt and in the VRFs that
import it, and what it said stays with the route until it comes again.

The host x speaks from an address for each neighbor (lib/bgp_feed.py):

  r1, AS 65000                                r2, AS 65010 of confederation 65500
    10.0.0.2  AS 65002, ipv4-vpn, l2vpn-evpn    10.0.0.11  member AS 65011
    10.0.0.3  AS 65003, ipv4-vpn, dual-as       10.0.0.12  member AS 65012, without
              with the local-as 65100                      stored input
    10.0.0.4  AS 65000, ipv4-vpn
    10.0.0.5  AS 65005, ipv4-vpn, without stored input
    10.0.0.6  AS 65006, ipv4-unicast, in the group X

Both routers have the VRF RED with AS 65001, which imports what x sends in VPN.
"""

import json
import os

import pytest
from lib import topotest
from lib.bgp_feed import (
    Feed,
    announce,
    announce_ip_prefix,
    rd_as2,
    route_target,
    withdraw,
)
from lib.mgmt_edit import edit_ok, edits_ok, vrf_xpath
from lib.policy_statements import (
    ROOT,
    alone,
    at,
    at_statement,
    entry,
    listed,
    statement,
)
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

BGP = vrf_xpath("default", "/frr-bgp:bgp")
RD = rd_as2(65002, 1)
TARGETS = [route_target(65000, 9)]
ASN = {2: 65002, 3: 65003, 4: 65000, 5: 65005, 6: 65006, 11: 65011, 12: 65012}


def build(tgen):
    switch = tgen.add_switch("s")
    for name in ("r1", "r2"):
        switch.add_link(tgen.add_router(name))
    switch.add_link(tgen.add_host("x", "10.0.0.99/24", "via 10.0.0.1"))


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = Topogen(build, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        tgen.gears[name].cmd_raises("ip link add RED type vrf table 100")
        tgen.gears[name].cmd_raises("ip link set RED up")
        tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    x = tgen.gears["x"]
    for last in ASN:
        x.cmd_raises("ip addr add 10.0.0.%d/24 dev x-eth0" % last)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


def wait_for(check, what, seconds=60):
    "check() is None within seconds."
    _, found = topotest.run_and_expect(check, None, count=2 * seconds, wait=0.5)
    assert found is None, "%s: %s" % (what, found)


def stays(check, what):
    "check() is None now and in the next seconds."
    for _ in range(6):
        found = check()
        assert found is None, "%s: %s" % (what, found)
        topotest.sleep(0.5, what)


SPEAKERS = []


@pytest.fixture(autouse=True)
def fixture_speakers_end():
    "No speaker of a case is left to the next one."
    yield
    while SPEAKERS:
        SPEAKERS.pop().stop()


class Speaker:
    "A session of x with a router, and its VPN routes there."

    def __init__(self, tgen, last, router="r1", **options):
        self.router = tgen.gears[router]
        self.address = "10.0.0.%d" % last
        peer = "10.0.0.20" if router == "r2" else "10.0.0.1"
        self.feed = Feed(tgen.gears["x"], self.address, peer, ASN[last], **options)
        SPEAKERS.append(self)
        wait_for(self.up, "the session of " + self.address)

    def session(self):
        out = self.router.vtysh_cmd(
            "show bgp neighbors %s json" % self.address, isjson=True
        )
        return out.get(self.address, {})

    def up(self):
        state = self.session().get("bgpState")
        return None if state == "Established" else "it is " + str(state)

    def down(self):
        return "it is up" if self.up() is None else None

    def send(self, prefix, as_path, **attrs):
        if ASN[int(self.address.rpartition(".")[2])] == 65000:
            attrs["local_pref"] = 100
        self.feed.send(
            announce(
                prefix, self.address, 100, RD, as_path=as_path, targets=TARGETS, **attrs
            )
        )

    def withdraw(self, prefix):
        self.feed.send(withdraw(prefix, 100, RD))

    def stop(self):
        if self in SPEAKERS:
            SPEAKERS.remove(self)
        self.feed.stop()
        wait_for(self.down, "the end of the session of " + self.address)


def paths(router, command, prefix):
    out = router.vtysh_cmd("show bgp %s %s json" % (command, prefix), isjson=True)
    return out.get("paths", [])


def in_red(router, prefix):
    return lambda: (
        None if paths(router, "vrf RED ipv4 unicast", prefix) else "RED has it not"
    )


def not_in_red(router, prefix):
    return lambda: (
        "RED has it" if paths(router, "vrf RED ipv4 unicast", prefix) else None
    )


def found(tree, name):
    "The value of name somewhere in what a show gave, None without one."
    if isinstance(tree, dict):
        if name in tree:
            return tree[name]
        tree = list(tree.values())
    for held in tree if isinstance(tree, list) else []:
        value = found(held, name)
        if value is not None:
            return value
    return None


def received(router, prefix, there=True):
    "The router has the route in the VPN table, or has it not."

    def check():
        out = router.vtysh_cmd("show bgp ipv4 vpn %s json" % prefix, isjson=True)
        got = bool(found(out, "paths"))
        return None if got == there else "in the VPN table: %s" % got

    return check


def family(last, name, **leaves):
    "The edit that gives a neighbor these leaves in the family beside its own."
    base = {"admin-state": "enable"}
    if last != 5:
        base["keep-pre-policy-routes"] = True
    base.update({key.replace("_", "-"): held for key, held in leaves.items()})
    path = "%s/neighbor[address='10.0.0.%d']/address-family/%s" % (BGP, last, name)
    return ("replace", path, {"frr-bgp:" + name: base})


def write(name, *entries, default=None):
    return (
        "replace",
        at_statement(name),
        alone(statement(name, *entries, default=default)),
    )


def marked(router, speaker, number):
    "What the speaker sent so far is in the router."
    prefix = "192.0.%d.0/24" % number
    asn = ASN[int(speaker.address.rpartition(".")[2])]
    speaker.send(prefix, [] if asn == 65000 else [asn])
    wait_for(received(router, prefix), "the route behind the others")


def test_an_empty_path(tgen, r1):
    "The policy decides about a route without any AS, for the AS that the import writes."
    prefix = "10.4.0.0/24"
    speaker = Speaker(tgen, 4)
    imports = {"import_policy": ["PREPEND"]}

    edits_ok(r1, [family(4, "ipv4-vpn", allow_own_as=1, **imports)])
    speaker.send(prefix, [])
    wait_for(in_red(r1, prefix), "the number allows it")

    reject = {"allow_own_as": 1, "allow_own_as_policy": ["REJECT"]}
    edits_ok(r1, [family(4, "ipv4-vpn", **reject, **imports)])
    wait_for(not_in_red(r1, prefix), "the policy rejects it, replayed")
    speaker.withdraw(prefix)
    speaker.send(prefix, [])
    marked(r1, speaker, 104)
    stays(not_in_red(r1, prefix), "the policy rejects it, live")
    assert received(r1, prefix)() is None

    gives = {"allow_own_as": 0, "allow_own_as_policy": ["GIVES"]}
    edits_ok(r1, [family(4, "ipv4-vpn", **gives, **imports)])
    wait_for(in_red(r1, prefix), "the policy allows it")
    speaker.withdraw(prefix)
    wait_for(not_in_red(r1, prefix), "the route is withdrawn")
    speaker.send(prefix, [])
    wait_for(in_red(r1, prefix), "the policy allows it, live")


def test_a_reject_holds_in_the_vrf(tgen, r1):
    "A route without the AS of r1 is taken all the same, and RED refuses its own AS."
    prefix = "10.2.1.0/24"
    speaker = Speaker(tgen, 2)

    edits_ok(
        r1, [family(2, "ipv4-vpn", allow_own_as=1, allow_own_as_policy=["REJECT"])]
    )
    speaker.send(prefix, [65002, 65001])
    marked(r1, speaker, 102)
    assert received(r1, prefix)() is None
    stays(not_in_red(r1, prefix), "the policy rejects it")

    leaves = {"allow_own_as": "origin", "allow_own_as_policy": ["ACCEPT"]}
    edits_ok(r1, [family(2, "ipv4-vpn", **leaves)])
    wait_for(in_red(r1, prefix), "an accept leaves the setting, which is origin")


def test_another_answer_for_the_same_route(tgen, r1):
    "What the import policy makes of the route is as it was, the policy says something else."
    prefix = "10.2.2.0/24"
    community = {"community": {"list": "OURS", "match": "any-member"}}
    listed_as = listed(
        "community-list", "OURS", community=[{"global-admin": 65002, "local-admin": 7}]
    )
    speaker = Speaker(tgen, 2)

    edits_ok(
        r1,
        [
            ("replace", at("community-list", "OURS"), alone(listed_as)),
            write("MARKED", entry("ours", community), default="reject"),
            write(
                "UNMARKS", entry("all", {}, {"community": {"remove": {"list": "OURS"}}})
            ),
            family(
                2,
                "ipv4-vpn",
                allow_own_as=1,
                allow_own_as_policy=["MARKED"],
                import_policy=["UNMARKS"],
            ),
        ],
    )
    speaker.send(prefix, [65002, 65001], communities=[(65002, 7)])
    wait_for(in_red(r1, prefix), "the policy accepts the route")
    speaker.send(prefix, [65002, 65001])
    wait_for(not_in_red(r1, prefix), "it rejects the next one")
    assert received(r1, prefix)() is None
    speaker.send(prefix, [65002, 65001], communities=[(65002, 7)])
    wait_for(in_red(r1, prefix), "and accepts it again")


def test_a_number_changes_while_the_neighbor_is_away(tgen, r1):
    "No policy is asked about a stored route, which the import policy has changed."
    prefix = "10.2.3.0/24"
    path = [65002, 65000, 65010]
    leaves = {"allow_own_as_policy": ["MARKED"], "import_policy": ["UNMARKS"]}
    speaker = Speaker(tgen, 2, restart=(120, 0))

    edits_ok(r1, [family(2, "ipv4-vpn", allow_own_as=1, **leaves)])
    speaker.send(prefix, path, communities=[(65002, 7)])
    wait_for(in_red(r1, prefix), "the route is accepted")
    speaker.stop()
    assert in_red(r1, prefix)() is None, "it is kept over the restart"
    edits_ok(r1, [family(2, "ipv4-vpn", allow_own_as=2, **leaves)])
    stays(in_red(r1, prefix), "with another number too")
    edits_ok(r1, [family(2, "ipv4-vpn", allow_own_as=0, **leaves)])
    wait_for(not_in_red(r1, prefix), "a number that refuses it does")

    # the same route is a duplicate for the table
    edits_ok(r1, [family(2, "ipv4-vpn", allow_own_as=1, **leaves)])
    wait_for(in_red(r1, prefix), "and one that takes it again")
    edits_ok(r1, [family(2, "ipv4-vpn")])


def test_the_gateway_ip(tgen, r1):
    "The policy sees the gateway IP of an EVPN route that comes, as in a replay."
    prefix = "10.2.4.0/24"
    gateway = {"evpn": {"gateway-ip": {"address": "10.0.0.77"}}}
    speaker = Speaker(tgen, 2)

    def there(wanted):
        def check():
            got = prefix.split("/")[0] in r1.vtysh_cmd("show bgp l2vpn evpn")
            return None if got == wanted else "in the EVPN table: %s" % got

        return check

    def send(gateway_ip):
        speaker.feed.send(
            announce_ip_prefix(
                prefix,
                speaker.address,
                4000,
                RD,
                gateway=gateway_ip,
                as_path=[65002, 65000],
                targets=TARGETS,
            )
        )

    edits_ok(
        r1,
        [
            write("GATEWAY", entry("ours", gateway), default="reject"),
            family(2, "l2vpn-evpn", allow_own_as=1, allow_own_as_policy=["GATEWAY"]),
        ],
    )
    send("10.0.0.77")
    wait_for(there(True), "live")
    r1.vtysh_cmd("clear bgp l2vpn evpn 10.0.0.2 soft in")
    stays(there(True), "replayed")
    send("10.0.0.78")
    wait_for(there(False), "another gateway")
    r1.vtysh_cmd("clear bgp l2vpn evpn 10.0.0.2 soft in")
    stays(there(False), "another gateway, replayed")
    send("10.0.0.77")
    wait_for(there(True), "live again")
    edits_ok(r1, [family(2, "l2vpn-evpn")])


def test_another_own_as_after_a_restart(tgen, r1):
    """dual-as takes the other AS behind a graceful restart. The end of the table does not
    come, so the routes from before stay, but for the VRFs one has the AS of r1 now."""
    prefix, plain = "10.3.1.0/24", "10.3.2.0/24"
    speaker = Speaker(tgen, 3, listen=True, refuse=65100, restart=(120, 0))
    speaker.send(prefix, [65003, 65100])
    speaker.send(plain, [65003])
    wait_for(in_red(r1, prefix), "the first session has the AS of the instance")
    wait_for(in_red(r1, plain), "the route without it")
    speaker.stop()
    stays(in_red(r1, prefix), "the routes are kept while the neighbor is away")

    # a router that keeps routes waits for the neighbor to open the connection
    speaker = Speaker(tgen, 3, refuse=65000, restart=(120, 0))
    wait_for(not_in_red(r1, prefix), "the session has the AS of the path")
    assert received(r1, prefix)() is None
    stays(in_red(r1, plain), "the other route")
    speaker.send(prefix, [65003, 64999])
    wait_for(in_red(r1, prefix), "another path of the prefix")


def test_the_show(tgen, r1):
    "A route says what the policy allowed it, by the names of then."
    prefix, plain = "10.5.1.0/24", "10.5.2.0/24"
    allows = {
        "allow-own-as": {
            "occurrences": 2,
            "only-consecutive": True,
            "as-number-list": "OUR-ASES",
        }
    }
    ours = {"as-path": {"anywhere": {"as-number": [65001]}}}
    # it takes the request for a refresh and sends nothing
    speaker = Speaker(tgen, 5, refresh=True)

    edits_ok(
        r1,
        [
            write("LOOPS", entry("sites", ours, allows), default="reject"),
            family(5, "ipv4-vpn", allow_own_as=0, allow_own_as_policy=["LOOPS"]),
        ],
    )
    speaker.send(prefix, [65005, 65001])
    speaker.send(plain, [65005])
    wait_for(in_red(r1, prefix), "the policy allows the AS of RED")
    wait_for(in_red(r1, plain), "the other route")

    line = "allow-own-as by LOOPS entry sites: occurrences 2 only-consecutive"
    line += " as-number-list OUR-ASES"
    says = {
        "policy": "LOOPS",
        "entry": "sites",
        "occurrences": 2,
        "onlyConsecutive": True,
        "asNumberList": "OUR-ASES",
    }

    def shown(wanted_line, wanted, of):
        text = r1.vtysh_cmd("show bgp ipv4 vpn " + of)
        out = r1.vtysh_cmd("show bgp ipv4 vpn %s json" % of, isjson=True)
        assert wanted_line in text, text
        assert found(out, "allowOwnAs") == wanted, out

    rejected = "allow-own-as: rejected by allow-own-as-policy"
    shown(line, says, prefix)
    shown(rejected, {"rejected": True}, plain)

    # another policy, and the one that decided is gone
    edits_ok(
        r1,
        [
            family(5, "ipv4-vpn", allow_own_as=0, allow_own_as_policy=["GIVES"]),
            ("remove", at_statement("LOOPS"), None),
        ],
    )
    stays(in_red(r1, prefix), "the answer holds until the route comes again")
    shown(line, says, prefix)
    speaker.send(prefix, [65005, 65001])

    @topotest.retry(retry_timeout=20)
    def wait_default():
        text = r1.vtysh_cmd("show bgp ipv4 vpn " + prefix)
        return (
            None
            if "allow-own-as by GIVES default-action: occurrences 1" in text
            else text
        )

    assert wait_default() is None


def test_the_show_of_the_received_routes(tgen, r1):
    "A route as it came says what the policy said of it as well."
    allowed, rejected = "10.2.7.0/24", "10.2.8.0/24"
    ours = {"as-path": {"anywhere": {"as-number": [65001]}}}
    allows = {"allow-own-as": {"occurrences": 2, "as-number-list": "OUR-ASES"}}
    says = {
        "policy": "LOOPS",
        "entry": "sites",
        "occurrences": 2,
        "asNumberList": "OUR-ASES",
    }
    speaker = Speaker(tgen, 2)
    edits_ok(
        r1,
        [
            write("LOOPS", entry("sites", ours, allows), default="reject"),
            family(2, "ipv4-vpn", allow_own_as=0, allow_own_as_policy=["LOOPS"]),
        ],
    )
    speaker.send(allowed, [65002, 65001])
    speaker.send(rejected, [65002])
    wait_for(in_red(r1, allowed), "the policy allows the AS of RED")
    wait_for(in_red(r1, rejected), "the other route")

    show = "show bgp ipv4 vpn neighbors 10.0.0.2 received-routes "
    lines = {
        allowed: "allow-own-as by LOOPS entry sites: occurrences 2"
        " as-number-list OUR-ASES",
        rejected: "allow-own-as: rejected by allow-own-as-policy",
    }
    for prefix, line in lines.items():
        text = r1.vtysh_cmd(show + prefix)
        assert line in text, text
        out = r1.vtysh_cmd(show + prefix + " json", isjson=True)
        wanted = says if prefix == allowed else {"rejected": True}
        assert found(out, "allowOwnAs") == wanted, out
    text = r1.vtysh_cmd(show + "detail")
    assert all(text.count(line) == 1 for line in lines.values()), text
    out = json.dumps(r1.vtysh_cmd(show + "detail json", isjson=True))
    assert out.count('"allowOwnAs"') == 2, out
    edits_ok(r1, [family(2, "ipv4-vpn")])


def test_a_neighbor_is_not_told_its_routes(tgen, r1):
    """A policy that can allow the own AS without a limit counts as the number does, also
    where one commit takes it away and moves the neighbor to another group."""
    prefix = "10.6.0.0/24"
    speaker = Speaker(tgen, 6)
    speaker.feed.send(announce(prefix, speaker.address, as_path=[65006]))
    neighbor = BGP + "/neighbor[address='10.0.0.6']"

    def told(wanted):
        def check():
            out = r1.vtysh_cmd(
                "show bgp ipv4 unicast neighbors 10.0.0.6 advertised-routes json",
                isjson=True,
            )
            got = prefix in out.get("advertisedRoutes", {})
            return None if got == wanted else "the route is told: %s" % got

        return check

    def group(name):
        return ("replace", neighbor + "/group", {"frr-bgp:group": name})

    def gives(name, occurrences):
        allowed = {"type": "accept", "allow-own-as": {"occurrences": occurrences}}
        return write(name, default=allowed)

    wait_for(lambda: None if paths(r1, "ipv4 unicast", prefix) else "no", "the route")
    stays(told(False), "the policy of X allows unlimited")
    text = r1.vtysh_cmd("show bgp neighbors 10.0.0.6")
    assert (
        "not told the routes that came from it: allow-own-as-policy ANY" in text
    ), text

    edits_ok(r1, [gives("ANY", 2)])
    wait_for(told(True), "it allows two")
    text = r1.vtysh_cmd("show bgp neighbors 10.0.0.6")
    assert "not told the routes" not in text, text

    # to Y, whose policy has it now
    edits_ok(r1, [gives("GIVES", "unlimited"), group("Y")])
    wait_for(told(False), "the policy of the other group allows unlimited")
    # back to X, and Y loses it
    edits_ok(r1, [gives("GIVES", 1), group("X")])
    wait_for(told(True), "the policy of X does not")
    # X gets it and the neighbor leaves it
    edits_ok(r1, [gives("ANY", "unlimited"), group("Y")])
    stays(told(True), "the policy of Y does not")
    edits_ok(r1, [group("X")])
    wait_for(told(False), "the group alone changes")


def test_another_confederation(tgen, r1):
    """The identifier of the confederation is another one, and the sessions with the members
    stay. RED loses the route with that AS in its path, and gets it back."""
    r2 = tgen.gears["r2"]
    stored, other = Speaker(tgen, 11, "r2"), Speaker(tgen, 12, "r2", refresh=True)
    routes = {
        stored: ("10.11.1.0/24", "10.11.2.0/24"),
        other: ("10.12.1.0/24", "10.12.2.0/24"),
    }
    for speaker, (prefix, plain) in routes.items():
        member = [ASN[int(speaker.address.rpartition(".")[2])]]
        speaker.send(prefix, [64999, 65501], members=member, local_pref=100)
        speaker.send(plain, [64999], members=member, local_pref=100)
        wait_for(in_red(r2, prefix), "the route")
        wait_for(in_red(r2, plain), "the route without the AS")

    def identifier(number):
        edit_ok(
            r2,
            "merge",
            BGP + "/confederation",
            {"frr-bgp:confederation": {"identifier": number}},
        )

    before = [speaker.session()["connectionsEstablished"] for speaker in routes]
    identifier(65501)
    for speaker, (prefix, plain) in routes.items():
        wait_for(not_in_red(r2, prefix), "a receipt would refuse it")
        stays(in_red(r2, plain), "the route without the AS")
    # without stored input it waits for the neighbor
    wait_for(received(r2, routes[stored][0], there=False), "replayed")
    assert received(r2, routes[other][0])() is None

    identifier(65500)
    for speaker, (prefix, plain) in routes.items():
        wait_for(in_red(r2, prefix), "the identifier is the one before")
    after = [speaker.session()["connectionsEstablished"] for speaker in routes]
    assert after == before, "the sessions stay"


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("memory leak test disabled")
    tgen.report_memory_leaks()
