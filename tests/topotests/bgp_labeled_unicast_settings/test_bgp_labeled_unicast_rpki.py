#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What happens to the routes of a neighbor of labeled unicast when an RPKI cache says
something new about them. A neighbor of unicast goes the same way beside it.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from settings_lib import (
    BGP,
    absent,
    edit,
    families,
    feed,
    holds,
    paths,
    router,
    start,
    there,
    wait_for,
)

# pylint: disable=C0413
from lib.bgp_feed import announce
from lib.policy_statements import entry, statement, written
from lib.topogen import get_topogen

pytestmark = [pytest.mark.bgpd]

PORT = 15432
IPS = pytest.mark.parametrize("ip", ["ipv4", "ipv6"])
# the last octet of a neighbor of the feed
LAST = pytest.mark.parametrize("last", [12, 13], ids=["labeled", "unicast"])
CACHE = {}


class Family:
    "What families() asks of a neighbor in one family."

    def __init__(self, ip, last):
        self.address = "10.0.0.%d" % last
        self.family = ip + ("-unicast" if last == 13 else "-labeled-unicast")
        self.holder = "%s/neighbor[address='%s']" % (BGP, self.address)


def setup_module(mod):
    start(mod, "--model -M rpki")
    node = get_topogen().gears["r3"]
    CACHE["table"] = os.path.join(node.tgen.logdir, "r3", "rpki.table")
    roas()
    script = os.path.join(CWD, "../bgp_vpnv4_import_inputs/rtr_cache.py")
    log = os.path.join(node.tgen.logdir, "r3", "rpki.log")
    CACHE["server"] = node.popen(["python3", script, log, str(PORT), CACHE["table"]])


def teardown_module(_mod):
    CACHE["server"].kill()
    CACHE["server"].wait()
    get_topogen().stop_topology()


def prefix_of(ip, number):
    return ("10.20.%d.0/24" if ip == "ipv4" else "2001:db8:20:%d::/64") % number


def update(ip, last, number, communities=(), origin=None, label=None):
    "The UPDATE of a neighbor of the feed that announces a prefix."
    as_path = [65000 + last] + ([origin] if origin else [])
    hop = "10.0.0.%d" % last if ip == "ipv4" else "2001:db8::2"
    if last != 13:
        label = label or 1000 + last
    return announce(
        prefix_of(ip, number), hop, label, as_path=as_path, communities=communities
    )


def roas(*prefixes):
    "The cache says that each prefix belongs to AS 65530, and nothing else."
    with open(CACHE["table"] + ".new", "w", encoding="ascii") as table:
        table.write("".join("65530 %s\n" % prefix for prefix in prefixes))
    os.rename(CACHE["table"] + ".new", CACHE["table"])


def known(*prefixes):
    "Wait until the table of r1 is this one."

    def check():
        out = router().vtysh_cmd("show rpki prefix-table json", isjson=True)
        got = sorted(e["prefix"] for e in out.get("prefixes", []))
        want = sorted(prefix.split("/")[0] for prefix in prefixes)
        return None if got == want else "%s instead of %s" % (got, want)

    wait_for(check, "the RPKI table of r1")


@pytest.fixture(scope="module", name="cache")
def fixture_cache():
    "r1 asks the cache every second, and has its first answer."
    roas("192.0.2.0/24")
    cache = {"preference": 1, "host": "10.0.0.3", "tcp": {"port": PORT}}
    data = {"polling-period": 1, "retry-interval": 1, "cache": [cache]}
    edit(
        ("merge", BGP + "/frr-bgp-rpki:rpki", {"frr-bgp-rpki:rpki": data}),
        written(statement("VALID", entry("v", {"rpki": "valid"}), default="reject")),
        written(
            statement("PREFER", entry("p", {}, {"local-preference": {"set": 200}}))
        ),
    )
    known("192.0.2.0/24")


@IPS
@LAST
def test_refused_route_becomes_valid(cache, ip, last):
    "The import policy accepts valid routes alone: one comes and goes with its ROA."
    who = Family(ip, last)
    prefix = prefix_of(ip, 4)
    roas()
    known()
    edit(
        *families(who.holder, who, import_policy=["VALID"], keep_pre_policy_routes=True)
    )
    speaker = feed(last)
    try:
        speaker.send(update(ip, last, 4, origin=65530), update(ip, last, 5))
        holds(absent(prefix), "no ROA")
        roas(prefix)
        known(prefix)
        wait_for(there(prefix), "its ROA is there")
        roas()
        known()
        wait_for(absent(prefix), "its ROA is gone")
    finally:
        speaker.stop()
        edit(
            *families(who.holder, who, import_policy=None, keep_pre_policy_routes=None)
        )


@IPS
@LAST
def test_new_roa_and_the_policy_of_the_neighbor(cache, ip, last):
    "The route goes through the import policy of the family that it came in."
    who = Family(ip, last)
    prefix = prefix_of(ip, 6)
    roas()
    known()
    edit(
        *families(
            who.holder, who, import_policy=["PREFER"], keep_pre_policy_routes=True
        )
    )
    speaker = feed(last)

    def preferred():
        found = [path.get("locPrf") for path in paths(prefix)]
        return None if found == [200] else found

    try:
        speaker.send(update(ip, last, 6))
        wait_for(preferred, "the import policy")
        roas(prefix)
        known(prefix)
        holds(preferred, "a ROA of another AS")
        roas()
        known()
        holds(preferred, "without the ROA")
    finally:
        speaker.stop()
        edit(
            *families(who.holder, who, import_policy=None, keep_pre_policy_routes=None)
        )


@IPS
def test_new_roa_and_the_labels(cache, ip):
    "Two neighbors have the prefix with a label each: each path keeps its own."
    prefix = prefix_of(ip, 7)
    both = [Family(ip, last) for last in (12, 14)]
    roas()
    known()
    for who in both:
        edit(*families(who.holder, who, keep_pre_policy_routes=True))
    speakers = [feed(last) for last in (12, 14)]

    def labels():
        found = {p["peer"]["peerId"]: p.get("remoteLabels") for p in paths(prefix)}
        want = {"10.0.0.12": [1012], "10.0.0.14": [1014]}
        return None if found == want else found

    try:
        for speaker, last in zip(speakers, (12, 14)):
            speaker.send(update(ip, last, 7))
        wait_for(labels, "as received")
        roas(prefix)
        known(prefix)
        holds(labels, "a ROA of another AS")
    finally:
        for speaker in speakers:
            speaker.stop()
        for who in both:
            edit(*families(who.holder, who, keep_pre_policy_routes=None))


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
