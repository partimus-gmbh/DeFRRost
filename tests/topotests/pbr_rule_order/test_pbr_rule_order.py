# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
A rule of pbrd needs the route of its table, a valid sequence and an interface
that its map is applied to. They come in any order, and zebra's answers come
between them: the rule is there when all are, and it is gone when one is not.

The maps ORDER and LATE have a second sequence that sets nothing, so it is never
valid. It keeps no rule of the first one out. zebra is held for the cases in
which a change comes before the answer to the last one.
"""

import json
import os
import signal

import pytest
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.pbrd]
CWD = os.path.dirname(os.path.realpath(__file__))
# the source of sequence 5 of each map
VALID = "198.51.100.0"


def build_topo(tgen):
    router = tgen.add_router("r1")
    for number in range(5):
        tgen.add_switch("s%d" % number).add_link(router)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), daemons=["zebra", "pbrd"]
        )
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


class _Held:
    """zebra of r1 does nothing while this is entered, pbrd goes on"""

    def __enter__(self):
        r1 = get_topogen().gears["r1"]
        self.daemon = r1.claim_locked_pidfile("/var/run/frr/zebra.pid")
        assert self.daemon.signal(signal.SIGSTOP), "zebra is not there"

    def __exit__(self, *_):
        assert self.daemon.signal(signal.SIGCONT), "zebra is gone"


def _expect(func, what, desc):
    _, result = topotest.run_and_expect(func, what, count=40, wait=0.5)
    assert result == what, "%s: %s, not %s" % (desc, result, what)


def _pbrd(*lines):
    """Commands for pbrd alone, so that they go on while zebra is held"""
    r1 = get_topogen().gears["r1"]
    words = " ".join("-c '%s'" % line for line in ("configure terminal",) + lines)
    status, out, err = r1.net.cmd_status("vtysh -d pbrd %s" % words, warn=False)
    assert status == 0, (out, err)


def _policy(interface, name, on=True):
    _pbrd("interface " + interface, "%spbr-policy %s" % ("" if on else "no ", name))


def _rules(interface):
    """The source addresses of the rules on the interface, in the kernel"""
    r1 = get_topogen().gears["r1"]
    rules = json.loads(r1.cmd_raises("ip -j rule show"))
    return [rule["src"] for rule in rules if rule.get("iif") == interface]


def _table(name):
    """zebra has confirmed the route of the nexthop group, and pbrd took it"""
    r1 = get_topogen().gears["r1"]
    groups = r1.vtysh_cmd("show pbr nexthop-groups json", isjson=True)
    return [group["installed"] for group in groups if group["name"] == name]


def _sequences(name):
    """Which sequences of the map pbrd shows as installed somewhere"""
    r1 = get_topogen().gears["r1"]
    maps = r1.vtysh_cmd("show pbr map json", isjson=True)
    return [
        (sequence["sequenceNumber"], sequence["installed"])
        for shown in maps
        if shown["name"] == name
        for sequence in shown["policies"]
    ]


def _settled(interface, rules):
    """zebra has worked off what pbrd sent while it was held: a map that comes
    to r1-eth0 now has its rule, behind all of it"""
    _policy("r1-eth0", "MARK")
    _pbrd(
        "pbr-map MARK seq 5",
        "match src-ip 192.0.2.128/25",
        "set nexthop-group TABLE",
    )
    _expect(lambda: _rules("r1-eth0"), ["192.0.2.128"], "the rule behind the others")
    found = _rules(interface)
    _policy("r1-eth0", "MARK", on=False)
    _pbrd("no pbr-map MARK seq 5")
    _expect(lambda: _rules("r1-eth0"), [], "no rule behind the case")
    assert found == rules, "rules on %s: %s, not %s" % (interface, found, rules)


def test_the_table_first():
    """The route of the table is confirmed, then the map comes to an interface"""
    _expect(lambda: _table("TABLE"), [True], "the table of the group")
    _policy("r1-eth1", "ORDER")
    _expect(lambda: _rules("r1-eth1"), [VALID], "the rule of the valid sequence")
    _expect(lambda: _sequences("ORDER"), [(5, True), (10, False)], "what pbrd shows")


def test_the_interface_first():
    """The map is on an interface, then its nexthop group comes with its table"""
    _policy("r1-eth2", "LATE")
    assert _rules("r1-eth2") == []
    _pbrd("nexthop-group LATE", "nexthop 192.0.2.3")
    _expect(lambda: _rules("r1-eth2"), [VALID], "the rule of the valid sequence")
    _expect(lambda: _sequences("LATE"), [(5, True), (10, False)], "what pbrd shows")


def test_the_map_again_before_the_answer():
    """The map is taken off an interface and applied again, and zebra has
    answered neither: the rule is there"""
    _expect(lambda: _table("TABLE"), [True], "the table of the group")
    _policy("r1-eth3", "WHOLE")
    _expect(lambda: _rules("r1-eth3"), [VALID], "the rule before")
    with _Held():
        _policy("r1-eth3", "WHOLE", on=False)
        _policy("r1-eth3", "WHOLE")
    _settled("r1-eth3", [VALID])


def test_no_map_before_the_answer():
    """The map comes to an interface and is taken off again, and zebra has
    answered neither: no rule stays"""
    _expect(lambda: _table("TABLE"), [True], "the table of the group")
    with _Held():
        _policy("r1-eth4", "WHOLE")
        _policy("r1-eth4", "WHOLE", on=False)
    _settled("r1-eth4", [])
