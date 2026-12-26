# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A bridge domain that bgpd takes out of service while zebra keeps its VNI:
nothing bgpd told zebra of the VNI outlives that.

Two ways into it: the underlay VRF loses its BGP and the EVPN domain stays,
and the SVI of the bridge domain goes into another VRF than its tenant's.
While the bridge domain is out of service, zebra and the kernel of pe1 have no
remote MAC address, neighbor or VTEP of the VNI, and no frame of a host at pe1
arrives at another VTEP. Back in service, pe1 has what is there then: a host, a MAC
address without a host and a VTEP that left meanwhile are gone.

And what must not change: a publication that ends and comes again at once
leaves all of the later one, whatever ended the first.

Topology: remote_end_common.py. Every test starts from the whole state.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.evpn_segment import beside_segments
from lib.mgmt_edit import (
    datastore,
    edit_ok,
    edits_ok,
    typed_merge,
    vrf_entry,
    vrf_xpath,
)
from remote_end_common import (
    ALL_ARRIVE,
    BGP,
    BGP_OF,
    FAR,
    FAR_VTEPS,
    NONE_ARRIVES,
    NOTHING,
    bd100_at_bgpd,
    bd100_down_at_zebra,
    becomes,
    begin,
    domain_reason,
    expect,
    frames,
    holds,
    leaves,
    remote,
    start,
    svi_vrf,
    sync_mark,
    told,
    underlay_bgp,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    yield from start(request.module)


@pytest.fixture(autouse=True)
def fixture_begin(tgen):  # pylint: disable=unused-argument
    begin()


class NoUnderlayBgp:
    "The underlay VRF without its BGP, in one commit"

    @staticmethod
    def out():
        underlay_bgp(False)
        expect(domain_reason, "underlay BGP not running", "the domain at bgpd")

    @staticmethod
    def back():
        underlay_bgp(True)


class SviElsewhere:
    "br100 in the default VRF, not in the tenant's"

    @staticmethod
    def out():
        svi_vrf(None)
        expect(bd100_down_at_zebra, "vrf-mismatch", "bd100")
        expect(functools.partial(bd100_at_bgpd, "inKernel"), "False", "bd100")

    @staticmethod
    def back():
        svi_vrf("t1")


WAYS = pytest.mark.parametrize(
    "way", [NoUnderlayBgp, SviElsewhere], ids=["underlay-bgp", "svi-vrf"]
)


@WAYS
def test_nothing_told_out_of_service(way):
    "Out of service: zebra and the kernel have nothing remote of the VNI."
    way.out()
    expect(told, NOTHING, "pe1 while bd100 is out of service", count=20)


@WAYS
def test_no_sync_mark_out_of_service(way):
    """Out of service: the mark of a peer on a local MAC runs out, as after
    the peer's withdrawal."""
    way.out()
    expect(sync_mark, False, "the mark on m1", count=20)


@WAYS
def test_no_frame_out_of_service(way):
    """Out of service: what a host sends to one host or to all arrives
    nowhere, also what a host sends that is on a segment with pe2."""
    way.out()
    becomes(frames, NONE_ARRIVES, "frames of h1 and hs")


@WAYS
@pytest.mark.parametrize("what", ["h4", "m2", "pe4"], ids=["host", "mac", "vtep"])
def test_gone_when_back_in_service(way, what):
    """A host, a MAC address or a VTEP leaves while bd100 is out of service:
    back in service, pe1 has the others alone."""
    gone = {what} | ({"h4"} if what == "pe4" else set())
    way.out()
    leaves(what)
    way.back()
    expect(functools.partial(bd100_at_bgpd, "inKernel"), "True", "bd100 in service")
    holds(
        told,
        remote(
            [host for host in FAR if host not in gone],
            [vtep for vtep in FAR_VTEPS if vtep not in gone],
        ),
        "pe1 after %s left" % what,
        count=15,
    )


def _underlay_bgp_twice(_tgen):
    underlay_bgp(False)
    underlay_bgp(True)


def _svi_twice(tgen):
    tgen.gears["pe1"].cmd_raises(
        "ip link set br100 nomaster && ip link set br100 master t1"
    )


def _device_twice(tgen):
    tgen.gears["pe1"].cmd_raises("ip link set vxlan100 down && ip link set vxlan100 up")


SERVICES = "/frr-services:services"
L3VPN = vrf_xpath("T1", "/frr-services:l3vpn")
UNDERLAY = SERVICES + "/domain[name='dc']/underlay-vrf"


def _bridge_domain(name):
    return "/frr-services:services/vpls[name='%s']" % name


def _only_entry(tree):
    "The one bridge domain of tree, the running configuration of its xpath"
    found = tree.get("frr-services:services", tree)
    return (found.get("vpls") or found["frr-services:vpls"])[0]


def _new_owner(tgen):
    "The VNI goes to a bridge domain of another name in one commit, and back"
    pe1 = tgen.gears["pe1"]
    entry = datastore(pe1, "running", _bridge_domain("bd100"))
    entry = _only_entry(entry)
    for old, new in (("bd100", "bd101"), ("bd101", "bd100")):
        document = {"frr-services:vpls": [dict(entry, name=new)]}
        edits_ok(
            pe1,
            [
                ("delete", _bridge_domain(old), None),
                ("merge", _bridge_domain(new), document),
            ],
        )


def _bridge_domain_twice(tgen):
    "The bridge domain goes and comes in two commits"
    pe1 = tgen.gears["pe1"]
    entry = datastore(pe1, "running", _bridge_domain("bd100"))
    entry = _only_entry(entry)
    edit_ok(pe1, "delete", _bridge_domain("bd100"))
    edit_ok(pe1, "merge", _bridge_domain("bd100"), {"frr-services:vpls": [entry]})


def _tunnels(pe1):
    "The rows of the VXLAN device at pe1 that lead to a VTEP"
    rows = json.loads(pe1.cmd_raises("bridge -j fdb show dev vxlan100"))
    return [row for row in rows if row.get("dst")]


def _evpn_twice(tgen):
    "EVPN goes off, with every bridge domain and L3VNI, and on in two commits"
    pe1 = tgen.gears["pe1"]
    services = datastore(pe1, "running", SERVICES)
    services = services.get("frr-services:services", services)
    l3vpn = vrf_entry(pe1, "T1")["frr-services:l3vpn"]
    edits_ok(pe1, [("delete", L3VPN, None), beside_segments(pe1)])
    expect(functools.partial(_tunnels, pe1), [], "pe1's kernel without EVPN")
    edits_ok(
        pe1,
        [
            ("merge", SERVICES, {"frr-services:services": services}),
            ("merge", L3VPN, {"frr-services:l3vpn": l3vpn}),
        ],
    )


def _underlay_moved(tgen):
    """The domain runs over the VRF u2, which has no BGP, and over the default
    VRF with its BGP again, each in one commit"""
    pe1 = tgen.gears["pe1"]
    pe1.cmd_raises("ip link add u2 type vrf table 1002 && ip link set u2 up")
    u2 = {"frr-vrf:vrf": [{"name": "u2", "type": "underlay"}]}
    edit_ok(pe1, "merge", vrf_xpath("u2"), u2)
    edits_ok(
        pe1,
        [
            ("merge", UNDERLAY, {"frr-services:underlay-vrf": "u2"}),
            ("delete", vrf_xpath("default", BGP), None),
        ],
    )
    expect(told, NOTHING, "pe1 over another underlay")
    edits_ok(
        pe1,
        [
            ("merge", UNDERLAY, {"frr-services:underlay-vrf": "default"}),
            typed_merge(pe1, "default", {"frr-bgp:bgp": BGP_OF["pe1"]}),
        ],
    )


@pytest.mark.parametrize(
    "twice",
    [
        _underlay_bgp_twice,
        _svi_twice,
        _device_twice,
        _new_owner,
        _bridge_domain_twice,
        _evpn_twice,
        _underlay_moved,
    ],
    ids=[
        "underlay-bgp",
        "svi-vrf",
        "vxlan-device",
        "new-owner",
        "bridge-domain",
        "evpn-off",
        "underlay-moved",
    ],
)
def test_a_later_publication_stays_whole(tgen, twice):
    "Out of service and back at once: pe1 ends with all that is there."
    twice(tgen)
    holds(told, remote(), "pe1 after both changes", reads=8, count=60)
    expect(frames, ALL_ARRIVE, "frames of h1")
