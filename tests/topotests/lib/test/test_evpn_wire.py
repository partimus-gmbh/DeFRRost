#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Tests for lib/evpn_wire.py, the decoder the EVPN wire tests trust.

Pure Python, no topology. The vectors are an UPDATE message ExaBGP 6
encoded (an encoder that shares no code with evpn_wire.py or FRR) and
variants of it with one field broken. If the decoder accepted a broken
message or read a field wrong, every wire test would pass or fail for the
wrong reason.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import evpn_wire as wire

# ExaBGP 6.0.0: MAC/IP route RD 10.20.1.9:100, MAC 02:aa:00:00:00:01, IP
# 10.0.100.99, VNI 100, next hop 10.20.1.9, RT 65000:100, encapsulation
# VXLAN, MAC Mobility static sequence 0
BODY = bytes.fromhex(
    "0000005C800E30001946040A14010900022500010A140109006400000000000000"
    "000000000000003002AA00000001200A0064630000644001010040020040050400"
    "000064C010180002FDE800000064030C0000000000080600010000000000"
)
ROUTE = bytes.fromhex(
    "022500010A140109006400000000000000000000000000003002AA00000001200A" "006463000064"
)
# ExaBGP 6.0.0: End-of-RIB for L2VPN EVPN
EOR = bytes.fromhex("00000007900F0003001946")


def test_update_fields():
    "Every field of the ExaBGP UPDATE where the RFC layout puts it."
    u = wire.update(BODY)
    assert u["withdrawn"] == b"" and u["nlri"] == b"" and u["withdraw"] == []
    assert u["nexthop"] == "10.20.1.9"
    (r,) = u["announce"]
    assert r["raw"] == ROUTE
    assert (r["type"], r["rd_type"], r["rd"]) == (wire.MACIP, 1, "10.20.1.9:100")
    assert r["esi"] == wire.esi_str(wire.ZERO_ESI) and r["etag"] == 0
    assert (r["mac"], r["ip"]) == ("02:aa:00:00:00:01", "10.0.100.99")
    assert (r["label1"], r["label2"]) == (100, None)
    attrs = u["attrs"]
    assert attrs[wire.ORIGIN] == (wire.TRANSITIVE, b"\x00")
    assert attrs[wire.AS_PATH] == (wire.TRANSITIVE, b"")
    assert attrs[wire.LOCAL_PREF] == (wire.TRANSITIVE, b"\x00\x00\x00\x64")
    assert attrs[wire.EXT_COMMUNITIES][0] == wire.OPTIONAL | wire.TRANSITIVE
    assert wire.ext_communities(attrs[wire.EXT_COMMUNITIES][1]) == [
        wire.rt_ec(65000, 100),
        wire.encap_ec(wire.TUNNEL_VXLAN),
        wire.mm_ec(0, static=True),
    ]


def test_encoder_matches_exabgp():
    "type2_nlri() builds the octets ExaBGP built for the same route."
    assert (
        wire.type2_nlri("10.20.1.9:100", "02:aa:00:00:00:01", "10.0.100.99", 100)
        == ROUTE
    )
    assert wire.route_key(wire.evpn_nlri(ROUTE)[0]) == (
        wire.MACIP,
        "10.20.1.9:100",
        0,
        "02:aa:00:00:00:01",
        "10.0.100.99",
    )


def test_end_of_rib():
    "An empty MP_UNREACH_NLRI of L2VPN EVPN withdraws nothing."
    u = wire.update(EOR)
    assert u["announce"] == [] and u["withdraw"] == []
    assert wire.MP_UNREACH in u["attrs"]


def test_label2_ipv6_mac_only():
    "Label2, an IPv6 address and a MAC-only route decode as encoded."
    for ip, label2 in (("2001:db8::1", 4000), (None, None), ("fe80::1", None)):
        raw = wire.type2_nlri("10.0.0.1:2", "00:00:5e:00:02:01", ip, 200, label2)
        (r,) = wire.evpn_nlri(raw)
        assert (r["ip"], r["label1"], r["label2"]) == (ip, 200, label2)


# RFC 9136 3.1, written out by hand: RD 10.0.0.1:3, ESI 0, Ethernet Tag 0,
# 10.0.100.0/24, gateway IP 0, VNI 4000; the same for 2001:db8:100::/64
TYPE5_V4 = bytes.fromhex(
    "0522"
    "00010a0000010003"
    "00000000000000000000"
    "00000000"
    "18"
    "0a006400"
    "00000000"
    "000fa0"
)
TYPE5_V6 = bytes.fromhex(
    "053a"
    "00010a0000010003"
    "00000000000000000000"
    "00000000"
    "40"
    "20010db8010000000000000000000000"
    "00000000000000000000000000000000"
    "000fa0"
)


def test_type5_by_the_rfc_layout():
    "IP Prefix routes of both families decode and encode as RFC 9136 3.1 lays out."
    for raw, prefix in ((TYPE5_V4, "10.0.100.0/24"), (TYPE5_V6, "2001:db8:100::/64")):
        (r,) = wire.evpn_nlri(raw)
        assert (r["type"], r["rd"], r["etag"], r["prefix"]) == (
            wire.PREFIX,
            "10.0.0.1:3",
            0,
            prefix,
        )
        assert r["esi"] == wire.esi_str(wire.ZERO_ESI) and r["label1"] == 4000
        assert r["gateway"] in ("0.0.0.0", "::")
        assert wire.type5_nlri("10.0.0.1:3", prefix, 4000) == raw
    with pytest.raises(wire.WireError):
        wire.evpn_nlri(TYPE5_V4[:24] + b"\x21" + TYPE5_V4[25:])


def test_rd_types():
    "RD types 0, 1 and 2 (RFC 4364 4.2) both ways."
    for rd, rtype in (("65000:100", 0), ("10.0.0.1:5", 1), ("4200000000:7", 2)):
        assert wire.rd_decode(wire.rd_bytes(rd)) == (rtype, rd)


@pytest.mark.parametrize(
    "what,raw",
    [
        ("route length one too long", b"\x02\x26" + ROUTE[2:] + b"\x00"),
        ("route cut short", ROUTE[:-1]),
        ("MAC length 47", ROUTE[:24] + b"\x2f" + ROUTE[25:]),
        ("IP length 24", ROUTE[:31] + b"\x18" + ROUTE[32:]),
        ("unknown route type", b"\x09" + ROUTE[1:]),
    ],
)
def test_malformed_nlri_refused(what, raw):
    "A route the RFC layout does not allow raises WireError."
    with pytest.raises(wire.WireError):
        wire.evpn_nlri(raw)


def test_malformed_attributes_refused():
    "Communities not a multiple of 8 octets and an attribute twice raise."
    with pytest.raises(wire.WireError):
        wire.ext_communities(bytes(7))
    with pytest.raises(wire.WireError):
        wire.attributes(b"\x40\x01\x01\x00\x40\x01\x01\x00")


def test_label_field_is_24_bits():
    "The VNI fills the whole label field and no more (RFC 8365 5.1.3)."
    assert wire.label_bytes(0xFFFFFF) == b"\xff\xff\xff"
    with pytest.raises(ValueError):
        wire.label_bytes(1 << 24)
