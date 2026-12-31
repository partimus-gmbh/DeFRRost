#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A neighbor is owed the table: something changed that every announcement reads, or the
neighbor asked for a refresh. The announcement waits while the stored routes of the
neighbor are read again. It is owed all that time.

    r1 (AS 65001) --+
    r3 (AS 65003) --+-- r2 (AS 65001)
    r4 (AS 65004) --+
         10.0.1.0/24

r2 is under test, the others have sessions with it alone, for IPv4 labeled unicast. r3
and r4 are of one update group. They get the networks of r1 with a next hop that a policy
of r2 names. The label beside it is that of r1, or that of r2 where the address is one of
r2 itself. r2 stores the many networks of r3 and accepts none, and it is told to read them
again so often that this is always on the way.
"""

import json
import os
import subprocess
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edits_input_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

SAFI = "ipv4 labeled-unicast"
FAMILY = "/frr-bgp:bgp/address-family/ipv4-labeled-unicast"
R2, R3, R4 = "10.0.1.2", "10.0.1.3", "10.0.1.4"
NETWORK = "10.11.0.0/24"
OTHER_NETWORK = "10.12.0.0/24"
ELSEWHERE = "192.0.2.99"
IMPLICIT_NULL = 3
STORED = 5000


def setup_module(mod):
    "Start the four routers, and give r3 its networks."
    tgen = Topogen({"s1": ("r1", "r2", "r3", "r4")}, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()
    many = ["10.%d.%d.0/24" % (64 + i // 256, i % 256) for i in range(STORED)]
    networks(tgen.gears["r3"], many)


def teardown_module():
    "Stop everything."
    get_topogen().stop_topology()


@pytest.fixture(name="gears")
def fixture_gears():
    "The routers, all of which run. r2 has all routes, and so have r3 and r4."
    tgen = get_topogen()
    for router in tgen.routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)
    gears = tgen.gears
    expect(partial(stores, gears["r2"]), count=120)
    for name in ("r3", "r4"):
        expect(partial(gets, gears[name], label_due(gears["r2"], False)), count=60)
    expect(partial(share_a_subgroup, gears["r2"]))
    yield gears
    own_address(gears["r2"], False)


def expect(func, count=30):
    "Poll func until it answers None, fail with its last answer."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, result


def networks(router, prefixes):
    "Give router these networks beside those that it has."
    edits = []
    # an edit is one line, and a line has a limit
    for start in range(0, len(prefixes), 100):
        entries = [{"prefix": prefix} for prefix in prefixes[start : start + 100]]
        data = {"frr-bgp:ipv4-labeled-unicast": {"network": entries}}
        edits.append(("merge", vrf_xpath("default", FAMILY), data))
    edits_input_ok(router, edits)


def no_network(router, prefix):
    "Take a network of router away."
    xpath = vrf_xpath("default", "%s/network[prefix='%s']" % (FAMILY, prefix))
    edits_ok(router, [("delete", xpath, None)])


def own_address(r2, present):
    "Give r2 the address that the policy names, or take it away."
    if present:
        r2.cmd_raises("ip address add %s/32 dev r2-eth0" % ELSEWHERE)
    else:
        # nothing to do is no error here
        r2.cmd_raises("ip address flush dev r2-eth0 to %s" % ELSEWHERE)


def shown(router, prefix=NETWORK):
    "What router shows about a network."
    return json.loads(router.vtysh_cmd("show bgp %s %s json" % (SAFI, prefix)))


def neighbor(router, address):
    "What router shows about a neighbor."
    return json.loads(router.vtysh_cmd("show bgp neighbors %s json" % address))[address]


def stores(r2):
    "None when r2 has read all routes of r3 and accepts none."
    summary = json.loads(r2.vtysh_cmd("show bgp %s summary json" % SAFI))
    seen = summary["peers"][R3]
    updates = neighbor(r2, R3)["messageStats"]["updatesRecv"]
    if seen["state"] != "Established" or seen["pfxRcd"] or not updates:
        return seen
    command = "show bgp %s neighbors %s received-routes json" % (SAFI, R3)
    count = len(json.loads(r2.vtysh_cmd(command)).get("receivedRoutes", {}))
    return None if count == STORED else count


def share_a_subgroup(r2):
    "None when r3 and r4 are in one subgroup."
    command = "show bgp %s update-groups json" % SAFI
    groups = json.loads(r2.vtysh_cmd(command))["default"]
    for group in groups.values():
        for subgroup in group["subGroup"]:
            if {R3, R4} <= set(subgroup.get("peers", [])):
                return None
    return groups


def label_due(r2, own):
    "The label beside the address that the policy names."
    if not own:
        return IMPLICIT_NULL
    label = int(shown(r2).get("localLabel", IMPLICIT_NULL))
    assert label > 15, shown(r2)
    return label


def gets(router, label):
    "None when router has the network of r1 with this label."
    paths = shown(router).get("paths", [])
    seen = [
        ([hop["ip"] for hop in p["nexthops"]], p.get("remoteLabels")) for p in paths
    ]
    due = [([ELSEWHERE], [label])]
    return None if seen == due else {"seen": seen, "due": due}


def has_other(router, there):
    "None when router has the other network of r1, or has it no more."
    paths = shown(router, OTHER_NETWORK).get("paths", [])
    return None if bool(paths) == there else paths or "no path"


class StoredRoutesReadAgain:
    """r2 reads the stored routes of r3 again and again, until this is left: one clear is
    behind the other, so r3 waits for its table all the time."""

    def __init__(self, r2):
        clear = "clear bgp %s %s soft in" % (SAFI, R3)
        self.r2 = r2
        self.out = os.path.join(r2.gearlogdir, "reads.out")
        # the answer to the show says that the first clear is behind
        self.lines = "echo '%s'; echo 'show bgp summary'; exec yes '%s'" % (
            clear,
            clear,
        )
        self.vtysh = self.writer = None

    def begun(self):
        "None when the first one is on its way."
        with open(self.out, encoding="utf-8") as out:
            return None if "router identifier" in out.read() else "no answer"

    def __enter__(self):
        self.writer = self.r2.popen(
            ["sh", "-c", self.lines], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
        )
        with open(self.out, "w", encoding="utf-8") as out:
            self.vtysh = self.r2.popen(
                ["vtysh"], stdin=self.writer.stdout, stdout=out, stderr=out
            )
        # vtysh alone reads, so the writer ends with it
        self.writer.stdout.close()
        expect(self.begun)

    def __exit__(self, *_):
        reading = self.vtysh.poll() is None
        self.vtysh.terminate()
        self.vtysh.wait(timeout=60)
        self.writer.wait(timeout=60)
        assert reading, "vtysh ended before the reads were over"


@pytest.mark.parametrize("own", [True, False], ids=["comes", "goes"])
def test_address_changes(gears, own):
    """The address that the policy names becomes one of r2, or is one no more, and another
    route comes and goes behind it. r4 has the other label while the stored routes of r3
    are read, and at the end both have it and share a subgroup."""
    r1, r2, r3, r4 = (gears[name] for name in ("r1", "r2", "r3", "r4"))
    if not own:
        own_address(r2, True)
        for router in (r3, r4):
            expect(partial(gets, router, label_due(r2, True)))
        expect(partial(share_a_subgroup, r2))
    label = label_due(r2, own)
    with StoredRoutesReadAgain(r2):
        own_address(r2, own)
        expect(partial(gets, r4, label))
        for _ in range(3):
            networks(r1, [OTHER_NETWORK])
            expect(partial(has_other, r4, True))
            no_network(r1, OTHER_NETWORK)
            expect(partial(has_other, r4, False))
    expect(partial(gets, r3, label))
    expect(partial(gets, r4, label))
    expect(partial(share_a_subgroup, r2))


def test_refresh(gears):
    """r3 asks for its routes again while r2 reads the stored ones: EoRR comes behind the
    routes, so r3 keeps them."""
    r2, r3 = gears["r2"], gears["r3"]

    def markers():
        return neighbor(r3, R2)["messageStats"]["routeRefreshRecv"]

    def so_many(due):
        now = markers()
        return None if now == due else now

    before = markers()
    with StoredRoutesReadAgain(r2):
        r3.vtysh_cmd("clear bgp %s %s soft in" % (SAFI, R2))
        expect(partial(so_many, before + 1))
    # BoRR came at once, EoRR is the second one
    expect(partial(so_many, before + 2))
    assert gets(r3, IMPLICIT_NULL) is None
