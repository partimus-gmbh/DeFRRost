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
import struct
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
        (1, "10.20.1.9:100"),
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


# RFC 7432 7.1 and 8.2.1, written out by hand: Ethernet A-D per ES route
# of RD 10.0.0.1:7, ESI 03:44:38:39:ff:ff:01:00:00:01, Ethernet Tag MAX-ET,
# label 0; the per EVI route of RD 10.0.0.1:2, Ethernet Tag 0 and VNI 100
ESI = "03:44:38:39:ff:ff:01:00:00:01"
EAD_ES = bytes.fromhex(
    "0119" "00010a0000010007" "03443839ffff01000001" "ffffffff" "000000"
)
EAD_EVI = bytes.fromhex(
    "0119" "00010a0000010002" "03443839ffff01000001" "00000000" "000064"
)
# RFC 7432 7.4: Ethernet Segment route of RD 10.0.0.1:7, the same ESI,
# originator 10.0.0.1 (32 bits); the same with originator 2001:db8::1
ES_V4 = bytes.fromhex("0417" "00010a0000010007" "03443839ffff01000001" "20" "0a000001")
ES_V6 = bytes.fromhex(
    "0423"
    "00010a0000010007"
    "03443839ffff01000001"
    "80"
    "20010db8000000000000000000000001"
)


def test_type1_by_the_rfc_layout():
    "Ethernet A-D routes per ES and per EVI as RFC 7432 7.1 lays them out."
    for raw, rd, etag, label in (
        (EAD_ES, "10.0.0.1:7", wire.MAX_ET, 0),
        (EAD_EVI, "10.0.0.1:2", 0, 100),
    ):
        (r,) = wire.evpn_nlri(raw)
        assert (r["type"], r["rd"], r["esi"], r["etag"], r["label1"]) == (
            wire.AD,
            rd,
            ESI,
            etag,
            label,
        )
        assert wire.route_key(r) == (wire.AD, wire.rd_key(rd), ESI, etag)
        assert wire.type1_nlri(rd, wire.esi_bytes(ESI), etag, label) == raw
    with pytest.raises(wire.WireError):
        wire.evpn_nlri(b"\x01\x18" + EAD_ES[2:-1])


def test_type4_by_the_rfc_layout():
    "Ethernet Segment routes of both families as RFC 7432 7.4 lays them out."
    for raw, originator in ((ES_V4, "10.0.0.1"), (ES_V6, "2001:db8::1")):
        (r,) = wire.evpn_nlri(raw)
        assert (r["type"], r["rd"], r["esi"], r["originator"]) == (
            wire.ES,
            "10.0.0.1:7",
            ESI,
            originator,
        )
        assert "etag" not in r
        assert wire.type4_nlri("10.0.0.1:7", wire.esi_bytes(ESI), originator) == raw
    with pytest.raises(wire.WireError):
        wire.evpn_nlri(ES_V4[:20] + b"\x18" + ES_V4[21:])


def test_es_communities_by_the_rfc_layout():
    """ESI Label (RFC 7432 7.5), ES-Import RT (7.6) and DF Election (RFC
    8584 2.2, RFC 9785 3) written out by hand."""
    assert wire.esi_label_ec() == bytes.fromhex("0601000000000000")
    assert wire.esi_label_ec(16, single_active=True) == bytes.fromhex(
        "0601010000000010"
    )
    assert wire.es_import_ec("44:38:39:ff:ff:01") == bytes.fromhex("0602443839ffff01")
    assert wire.df_election_ec(wire.DF_ALG_HIGHEST_PREFERENCE, 50000) == bytes.fromhex(
        "060602000000c350"
    )
    assert wire.df_election_ec(1, bitmap=0x8000) == bytes.fromhex("0606018000000000")
    assert wire.arp_nd_ec(wire.ND_PROXY | wire.ND_ROUTER) == bytes.fromhex(
        "0608050000000000"
    )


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


def unreach_update(flags):
    """An UPDATE withdrawing ROUTE with the MP_UNREACH_NLRI flags given, in
    the one-octet length form unless the flags have the extended length
    bit."""
    value = struct.pack("!HB", wire.AFI_L2VPN, wire.SAFI_EVPN) + ROUTE
    if flags & wire.EXTENDED:
        attr = struct.pack("!BBH", flags, wire.MP_UNREACH, len(value)) + value
    else:
        attr = struct.pack("!BBB", flags, wire.MP_UNREACH, len(value)) + value
    return struct.pack("!H", 0) + struct.pack("!H", len(attr)) + attr


def test_withdrawal_reserved_flags_refused():
    """MP_UNREACH_NLRI with flags 0x81 withdraws
    nothing, the message raises (RFC 4271 4.3, the four low-order bits MUST
    be zero when sent). 0x80 and 0x90 withdraw the route. A replay must not
    take the route away before any check sees the flags."""
    for flags in (wire.OPTIONAL, wire.OPTIONAL | wire.EXTENDED):
        (r,) = wire.update(unreach_update(flags))["withdraw"]
        assert r["raw"] == ROUTE
    for bit in (0x01, 0x02, 0x04, 0x08):
        with pytest.raises(wire.WireError):
            wire.update(unreach_update(wire.OPTIONAL | bit))


def test_announcement_reserved_flags_refused():
    "ORIGIN with flags 0x41 in an announcement raises as well."
    i = BODY.index(bytes.fromhex("40010100"))
    bad = BODY[:i] + b"\x41" + BODY[i + 1 :]
    with pytest.raises(wire.WireError):
        wire.update(bad)


def test_label_field_is_24_bits():
    "The VNI fills the whole label field and no more (RFC 8365 5.1.3)."
    assert wire.label_bytes(0xFFFFFF) == b"\xff\xff\xff"
    with pytest.raises(ValueError):
        wire.label_bytes(1 << 24)


def test_route_key_keeps_the_rd_type():
    """Type 0 65000:1 and type 2 65000:1 read the same and are two RDs
    (RFC 4364 4.2): the routes under them have two keys, and rd_key() of
    the text gives the type rd_bytes() encodes."""
    rd0 = struct.pack("!HHI", 0, 65000, 1)
    rd2 = struct.pack("!HIH", 2, 65000, 1)
    keys = set()
    for rd in (rd0, rd2):
        body = rd + bytes(4) + bytes([32]) + wire.ip_bytes("10.10.10.10")
        (r,) = wire.evpn_nlri(bytes([wire.IMET, len(body)]) + body)
        keys.add(wire.route_key(r))
    assert keys == {
        (wire.IMET, (0, "65000:1"), 0, "10.10.10.10"),
        (wire.IMET, (2, "65000:1"), 0, "10.10.10.10"),
    }
    assert wire.rd_key("65000:1") == (0, "65000:1")
    assert wire.rd_key("4200000000:1") == (2, "4200000000:1")
    assert wire.rd_key("10.10.10.10:2") == (1, "10.10.10.10:2")
