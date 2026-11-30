#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Tests for the checks the EVPN wire suites apply to what a leaf sends
(bgp_evpn_irb_edge/irb_wire_common.py and the modules that use it).

No topology: each check is called with the recorded data a run would
give it, so a check that accepts what the RFCs forbid fails here.
"""

import os
import struct
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
TOPOTESTS = os.path.join(CWD, "../../")
sys.path.append(TOPOTESTS)
sys.path.append(os.path.join(TOPOTESTS, "bgp_evpn_irb_edge"))
sys.path.append(os.path.join(TOPOTESTS, "bgp_evpn_irb_mh"))

# pylint: disable=C0413
from lib import evpn_wire as wire

import irb_wire_common as wc
import test_irb_l2_leaf as l2
import test_irb_mh_wire as mh

LEAF = "leaf1"
VTEP = "10.10.10.10"
RD = "10.10.10.10:2"


def imet_route(origin_flags=wire.TRANSITIVE, ec_flags=wire.OPTIONAL | wire.TRANSITIVE):
    """An IMET route of VNI 100 as check_wire() hands it to check_attrs(),
    with the given flags of ORIGIN and of the extended communities."""
    ecs = sorted(wc.ecs(100))
    pmsi = struct.pack("!BB", 0, wire.PMSI_INGRESS_REPLICATION)
    pmsi += wire.label_bytes(100) + wire.ip_bytes(VTEP)
    attrs = {
        wire.ORIGIN: (origin_flags, b"\x00"),
        wire.AS_PATH: (wire.TRANSITIVE, b""),
        wire.LOCAL_PREF: (wire.TRANSITIVE, struct.pack("!I", 100)),
        wire.MP_REACH: (wire.OPTIONAL, b""),
        wire.EXT_COMMUNITIES: (ec_flags, b"".join(ecs)),
        wire.PMSI_TUNNEL: (wire.OPTIONAL | wire.TRANSITIVE, pmsi),
    }
    r = {
        "attrs": attrs,
        "mp_reach": {"afi": 25, "safi": 70, "nexthop_len": 4, "reserved": 0},
        "nexthop": VTEP,
    }
    want_pmsi = {
        "flags": 0,
        "tunnel_type": wire.PMSI_INGRESS_REPLICATION,
        "label": 100,
        "tunnel_id": VTEP,
    }
    return r, ecs, want_pmsi


def attrs_problem(**flags):
    r, ecs, pmsi = imet_route(**flags)
    return wc.check_attrs(LEAF, (wire.IMET, wire.rd_key(RD), 0, VTEP), r, ecs, pmsi)


def test_attribute_flags():
    """RFC 4271 4.3: the extended length bit is the sender's choice, the
    four low-order bits MUST be zero when sent. ORIGIN with 0x41 and with each
    other reserved bit is refused."""
    assert attrs_problem() is None
    assert (
        attrs_problem(ec_flags=wire.OPTIONAL | wire.TRANSITIVE | wire.EXTENDED) is None
    )
    assert attrs_problem(origin_flags=wire.TRANSITIVE | wire.EXTENDED) is None
    for bit in (0x01, 0x02, 0x04, 0x08):
        err = attrs_problem(origin_flags=wire.TRANSITIVE | bit)
        assert err and "flags 0x%02x" % (wire.TRANSITIVE | bit) in err, err
    # the partial bit of an attribute the leaf originates
    assert attrs_problem(origin_flags=wire.TRANSITIVE | wire.PARTIAL)


class FakeExa:
    "The recorded RIB check_wire() reads, without a session."

    def __init__(self, rib):
        self._rib = rib

    def notifications(self, _addr):
        return []

    def rib(self, _addr):
        return dict(self._rib)


class FakeGear:
    def __init__(self, sent):
        self.sent = sent

    def vtysh_cmd(self, _cmd, isjson=False):
        return {"peers": {wc.EXA_IP: {"pfxSnt": self.sent}}}


class FakeTopogen:
    def __init__(self, sent):
        self.gears = {LEAF: FakeGear(sent)}


def hm_route(rd, mac=mh.HM_MAC, ip=mh.HM_IP):
    rtype, text = wire.rd_key(rd)
    return {
        "type": wire.MACIP,
        "rd_type": rtype,
        "rd": text,
        "esi": mh.ESI,
        "etag": 0,
        "mac": mac,
        "ip": ip,
    }


def test_segment_hosts_left_out_only_under_the_current_rd(monkeypatch):
    """hm's MAC/IP route under the leaf's RD and the
    same route under an old RD, bgpd's pfxSnt matching both. Left out are
    only hm's routes under the current RD: the old-RD one fails as extra,
    and a route of another host on the segment fails too."""
    new_rd, old_rd = "10.10.10.11:2", "10.10.10.10:2"
    monkeypatch.setattr(mh, "rd_of", lambda leaf, vni: new_rd)
    monkeypatch.setitem(mh.state, "members", ["02:00:00:00:aa:01", "02:00:00:00:aa:02"])

    def compare(routes):
        rib = {wire.route_key(r): r for r in routes}
        monkeypatch.setitem(wc.peer, "exabgp", FakeExa(rib))
        monkeypatch.setattr(wc, "get_topogen", lambda: FakeTopogen(len(rib)))
        return wc.check_wire(LEAF, {}, ignore=mh.not_compared(LEAF))

    member = "02:00:00:00:aa:01"
    assert compare([hm_route(new_rd)]) is None
    assert compare([hm_route(new_rd, member, None)]) is None
    err = compare([hm_route(new_rd), hm_route(old_rd)])
    assert err and "extra" in err and old_rd in err, err
    err = compare([hm_route(new_rd, "02:00:00:00:bb:01", "10.0.100.77")])
    assert err and "extra" in err, err


GW, GW_MAC, H2, H2_MAC = (
    "10.0.200.1",
    "02:00:00:00:02:c8",
    "10.0.200.20",
    "02:00:00:00:00:20",
)
H2_ID = (H2, H2_MAC)
LEAF1, LEAF2 = "10.10.10.10", "10.30.30.30"
VNI = 200
# inside VXLAN: h2's request from leaf2 to leaf1, leaf1's reply back
TO_LEAF1 = (LEAF2, LEAF1, VNI)
TO_LEAF2 = (LEAF1, LEAF2, VNI)
HOST = (None, None, None)


def request(path=HOST, ip=H2, mac=H2_MAC):
    return l2.Arp(1, ip, GW, mac, "00:00:00:00:00:00", *path)


def reply(path=HOST, mac=GW_MAC, to=H2, to_mac=H2_MAC):
    return l2.Arp(2, GW, to, mac, to_mac, *path)


def answered(rounds, suppressed):
    return l2.answered_problem(rounds, GW, GW_MAC, suppressed, H2_ID, VNI)


def test_arp_answered_over_the_fabric():
    """Two requests of h2, one right reply on
    h2's port, and a fabric capture with only a request. Without
    suppression leaf1's reply must be seen leaving it inside VXLAN, so
    this fails, and each round is judged on its own."""
    vector = [([request(), request(), reply()], [request(TO_LEAF1)])]
    err = answered(vector, suppressed=False)
    assert err and "leaf1 sent []" in err, err

    good = ([request(), reply()], [request(TO_LEAF1), reply(TO_LEAF2)])
    assert answered([good, good], False) is None
    # a lost reply on h2's side is allowed, the fabric shows leaf1's
    lossy = (
        [request(), request(), reply()],
        [request(TO_LEAF1), request(TO_LEAF1), reply(TO_LEAF2)],
    )
    assert answered([good, lossy], False) is None
    # leaf1 answering one request twice, or with another MAC
    twice = (
        [request(), reply()],
        [request(TO_LEAF1), reply(TO_LEAF2), reply(TO_LEAF2)],
    )
    assert answered([good, twice], False)
    other = (
        [request(), reply()],
        [request(TO_LEAF1), reply(TO_LEAF2, "02:00:00:00:00:99")],
    )
    assert answered([good, other], False)


def test_arp_reply_to_another_host_is_not_leaf1s_answer():
    """The only reply on the fabric is for
    another host (its IP and MAC as target). It answers no request of h2,
    so leaf1 sent nothing for h2 and the round fails."""
    elsewhere = reply(TO_LEAF2, to="10.0.200.77", to_mac="02:00:00:00:00:77")
    rnd = ([request(), reply()], [request(TO_LEAF1), elsewhere])
    err = answered([rnd], False)
    assert err and "leaf1 sent []" in err, err


def test_arp_two_replies_before_an_unanswered_request():
    """In one capture two replies follow
    the first request, then a second request gets none. The totals match,
    the second reply answers no open request and fails, on h2's port and
    on the fabric."""
    host = [request(), reply(), reply(), request()]
    fabric = [request(TO_LEAF1), reply(TO_LEAF2), reply(TO_LEAF2), request(TO_LEAF1)]
    err = answered([(host, [])], True)
    assert err and "answers no open request" in err, err
    good_host = [request(), reply(), request(), reply()]
    err = answered([(good_host, fabric)], False)
    assert err and "fabric: reply" in err and "no open request" in err, err


def test_arp_direction_and_vni_of_the_fabric():
    """h2's request inside VXLAN must go from leaf2 to leaf1 in the VNI,
    leaf1's reply back: a reply leaving leaf2, one in another VNI and h2's
    request seen as if leaf1 sent it fail."""
    host = [request(), reply()]
    for fabric in (
        [request(TO_LEAF1), reply((LEAF2, LEAF1, VNI))],
        [request(TO_LEAF1), reply((LEAF1, LEAF2, 100))],
        [request((LEAF1, LEAF2, VNI)), reply(TO_LEAF2)],
    ):
        err = answered([(host, fabric)], False)
        assert err and "went" in err, err


def test_arp_suppressed_per_round():
    """With suppression each round has one reply per request and no request
    on the fabric: a round with two replies to one request fails even when
    another round lost its reply and the totals match."""
    good = ([request(), reply()], [])
    assert answered([good, good], True) is None
    double = ([request(), reply(), reply()], [])
    lost = ([request(), request(), reply()], [])
    err = answered([double, lost], True)
    assert err and err.startswith("round 1"), err
    crossed = ([request(), reply()], [request(TO_LEAF1)])
    assert answered([good, crossed], True)
