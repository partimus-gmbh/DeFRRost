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
