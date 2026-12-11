#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Tests for the BMP test collector's parser (lib/bmp_collector/bmp.py) and for
the reader of its log in bgp_bmp/bgpbmp.py.

Pure Python, no topology, no daemon. Every message is built by hand from the
layouts of RFC 7854 section 4 and RFC 9069 section 5, fed through the parser,
and the record the parser logs is checked.

Run with:  python3 tests/topotests/lib/test/test_bmp_collector.py
      or:  python3 -m pytest tests/topotests/lib/test/test_bmp_collector.py
"""

import ipaddress
import json
import os
import struct
import sys
import tempfile

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(CWD, "../bmp_collector"))
sys.path.insert(0, os.path.join(CWD, "../../bgp_bmp"))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
import bmp  # noqa: E402
import bgpbmp  # noqa: E402

MSG_ROUTE_MONITORING = 0
MSG_STATS = 1
MSG_PEER_DOWN = 2
MSG_PEER_UP = 3
MSG_INITIATION = 4
MSG_TERMINATION = 5
MSG_MIRROR = 6

PEER_GLOBAL = 0
PEER_RD = 1
PEER_LOC_RIB = 3

RD_0_0 = bytes(8)
# RD type 0, 65000:100
RD_65000_100 = struct.pack("!HHI", 0, 65000, 100)


def common(msgtype, body):
    "RFC 7854 4.1: version, message length, message type."
    return struct.pack("!BIB", 3, 6 + len(body), msgtype) + body


def per_peer(
    peer_type=PEER_GLOBAL,
    flags=0,
    rd=RD_0_0,
    address="192.0.2.2",
    asn=65002,
    bgp_id="192.0.2.2",
):
    "RFC 7854 4.2, RFC 9069 5.1: the per-peer header."
    addr = ipaddress.ip_address(address)
    addr = addr.packed if addr.version == 6 else bytes(12) + addr.packed
    return struct.pack(
        "!BB8s16sI4sII",
        peer_type,
        flags,
        rd,
        addr,
        asn,
        ipaddress.IPv4Address(bgp_id).packed,
        1700000000,
        0,
    )


def tlv(tlv_type, value):
    "A 2-byte type, 2-byte length TLV."
    return struct.pack("!HH", tlv_type, len(value)) + value


def bgp_pdu(msgtype, payload):
    "RFC 4271 4.1: marker, length, type."
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(payload), msgtype) + payload


def bgp_open(asn=65001, bgp_id="192.0.2.1"):
    "An OPEN without optional parameters."
    payload = struct.pack(
        "!BHH4sB", 4, asn, 180, ipaddress.IPv4Address(bgp_id).packed, 0
    )
    return bgp_pdu(1, payload)


def dissect(data):
    """Feed one byte string through the parser, return the records it logged
    and what it left over."""
    with tempfile.TemporaryDirectory() as tmp:
        log = os.path.join(tmp, "bmp.log")
        rest = bmp.BMPMsg.dissect(data, log_file=log)
        with open(log) as f:
            records = [json.loads(line) for line in f]
    return records, rest


def dissect_one(data):
    records, rest = dissect(data)
    assert rest == b""
    assert len(records) == 1, records
    return records[0]


# ---------------------------------------------------------------------------
# Statistics Report, RFC 7854 4.8, RFC 9069 5.6


def stat(stat_type, value):
    return tlv(stat_type, value)


def test_statistics_report_peer():
    body = per_peer(flags=0x40) + struct.pack("!I", 4)
    body += stat(0, struct.pack("!I", 7))
    body += stat(7, struct.pack("!Q", 1 << 40))
    body += stat(9, struct.pack("!HBQ", 2, 1, 12))
    body += stat(999, b"\x01\x02\x03")
    rec = dissect_one(common(MSG_STATS, body))

    assert rec["bmp_log_type"] == "statistics"
    assert rec["peer_type"] == "global instance"
    assert rec["peer_flags"] == 0x40
    assert rec["policy"] == "post-policy"
    assert rec["peer_distinguisher"] == "0:0"
    assert rec["peer_ip"] == "192.0.2.2"
    assert rec["peer_asn"] == 65002
    assert rec["peer_bgp_id"] == "192.0.2.2"
    assert "seq" in rec
    assert rec["stats_count"] == 4
    assert rec["stats"] == [
        {"type": 0, "length": 4, "value": 7},
        {"type": 7, "length": 8, "value": 1 << 40},
        {"type": 9, "length": 11, "afi": 2, "safi": 1, "value": 12},
        {"type": 999, "length": 3, "unknown": True},
    ]
    assert "truncated" not in rec


def test_statistics_report_loc_rib():
    body = per_peer(
        peer_type=PEER_LOC_RIB,
        rd=RD_65000_100,
        address="0.0.0.0",
        asn=65001,
        bgp_id="192.0.2.1",
    )
    body += struct.pack("!I", 2)
    body += stat(8, struct.pack("!Q", 3))
    body += stat(10, struct.pack("!HBQ", 1, 128, 3))
    rec = dissect_one(common(MSG_STATS, body))

    assert rec["bmp_log_type"] == "statistics"
    assert rec["policy"] == "loc-rib"
    assert rec["peer_type"] == "loc-rib instance"
    assert rec["peer_distinguisher"] == "65000:100"
    assert rec["peer_ip"] == "0.0.0.0"
    assert rec["peer_bgp_id"] == "192.0.2.1"
    assert rec["stats"] == [
        {"type": 8, "length": 8, "value": 3},
        {"type": 10, "length": 11, "afi": 1, "safi": 128, "value": 3},
    ]


def test_statistics_report_bad_length_and_truncation():
    body = per_peer() + struct.pack("!I", 3)
    # a counter with 8 bytes: logged, value not read
    body += stat(0, struct.pack("!Q", 1))
    body += stat(8, struct.pack("!Q", 5))
    # the last stat claims 8 bytes and has 3
    body += struct.pack("!HH", 8, 8) + b"\x00\x00\x00"
    rec = dissect_one(common(MSG_STATS, body))

    assert rec["stats"] == [
        {"type": 0, "length": 8, "malformed": True},
        {"type": 8, "length": 8, "value": 5},
    ]
    assert rec["truncated"] is True


# ---------------------------------------------------------------------------
# Route Mirroring, RFC 7854 4.7


def test_route_mirroring():
    update = bgp_pdu(2, struct.pack("!HH", 0, 0))
    body = per_peer(peer_type=PEER_RD, rd=RD_65000_100, address="2001:db8::2")
    body = bytearray(body)
    body[1] = 0x80
    body = bytes(body)
    body += tlv(1, struct.pack("!H", 0)) + tlv(0, update)
    rec = dissect_one(common(MSG_MIRROR, body))

    assert rec["bmp_log_type"] == "mirror"
    assert rec["peer_type"] == "route distinguisher instance"
    assert rec["peer_distinguisher"] == "65000:100"
    assert rec["peer_ip"] == "2001:db8::2"
    assert rec["peer_flags"] == 0x80
    assert rec["tlvs"] == [
        {"type": 1, "length": 2, "code": 0, "code_name": "errored pdu"},
        {"type": 0, "length": 23, "bgp_type": 2, "bgp_length": 23},
    ]


def test_route_mirroring_lost_unknown_truncated():
    body = per_peer() + tlv(1, struct.pack("!H", 1)) + tlv(7, b"xy")
    body += tlv(0, b"\xff" * 10)
    # a TLV header with no room for its value
    body += struct.pack("!HH", 0, 40)
    rec = dissect_one(common(MSG_MIRROR, body))

    assert rec["tlvs"] == [
        {"type": 1, "length": 2, "code": 1, "code_name": "messages lost"},
        {"type": 7, "length": 2, "unknown": True},
        {"type": 0, "length": 10, "malformed": True},
    ]
    assert rec["truncated"] is True


# ---------------------------------------------------------------------------
# Peer Up and Peer Down Information TLVs, RFC 7854 4.10, RFC 9069 5.2.1, 5.3


def peer_up_body(info=b"", **kw):
    return (
        per_peer(**kw)
        + bytes(12)
        + ipaddress.IPv4Address("192.0.2.1").packed
        + struct.pack("!HH", 179, 40000)
        + bgp_open()
        + bgp_open(asn=65002, bgp_id="192.0.2.2")
        + info
    )


def test_peer_up_without_information():
    rec = dissect_one(common(MSG_PEER_UP, peer_up_body()))

    assert rec["bmp_log_type"] == "peer up"
    assert rec["peer_ip"] == "192.0.2.2"
    assert rec["local_ip"] == "192.0.2.1"
    assert rec["local_port"] == 179
    assert rec["remote_port"] == 40000
    assert rec["open_tx"]["my_as"] == 65001
    assert rec["open_rx"]["bgp_id"] == "192.0.2.2"
    assert rec["information"] == []


def test_peer_up_loc_rib_table_name():
    info = tlv(3, b"global") + tlv(0, b"a peer") + tlv(42, b"\x00" * 5)
    body = peer_up_body(info=info, peer_type=PEER_LOC_RIB, address="0.0.0.0", asn=65001)
    rec = dissect_one(common(MSG_PEER_UP, body))

    assert rec["policy"] == "loc-rib"
    assert rec["information"] == [
        {"type": 3, "length": 6, "vrf_table_name": "global"},
        {"type": 0, "length": 6, "string": "a peer"},
        {"type": 42, "length": 5, "unknown": True},
    ]


def test_peer_down_loc_rib_table_name():
    body = per_peer(peer_type=PEER_LOC_RIB, rd=RD_65000_100, address="0.0.0.0")
    body += struct.pack("!B", 6) + tlv(3, b"vrf1")
    rec = dissect_one(common(MSG_PEER_DOWN, body))

    assert rec["bmp_log_type"] == "peer down"
    assert rec["reason"] == 6
    assert rec["information"] == [
        {"type": 3, "length": 4, "vrf_table_name": "vrf1"},
    ]


def test_peer_down_notification():
    # Cease, Administrative Shutdown, with a 2-byte data field
    notify = bgp_pdu(3, struct.pack("!BB", 6, 2) + b"ab")
    for reason in (1, 3):
        body = per_peer() + struct.pack("!B", reason) + notify
        rec = dissect_one(common(MSG_PEER_DOWN, body))

        assert rec["reason"] == reason
        assert rec["notification"] == {
            "bgp_type": 3,
            "bgp_length": 23,
            "code": 6,
            "subcode": 2,
            "data_length": 2,
        }
        assert rec["information"] == []


def test_peer_down_fsm_event():
    body = per_peer() + struct.pack("!BH", 2, 18)
    rec = dissect_one(common(MSG_PEER_DOWN, body))

    assert rec["reason"] == 2
    assert rec["fsm_event"] == 18


def test_peer_down_truncated_and_trailing():
    body = per_peer() + struct.pack("!B", 2) + b"\x00"
    rec = dissect_one(common(MSG_PEER_DOWN, body))
    assert rec["reason"] == 2
    assert "fsm_event" not in rec
    assert rec["truncated"] is True

    body = per_peer() + struct.pack("!B", 3) + b"\xff" * 10
    rec = dissect_one(common(MSG_PEER_DOWN, body))
    assert rec["reason"] == 3
    assert "notification" not in rec
    assert rec["truncated"] is True

    body = per_peer() + struct.pack("!B", 4) + b"xyz"
    rec = dissect_one(common(MSG_PEER_DOWN, body))
    assert rec["reason"] == 4
    assert rec["trailing_length"] == 3


def test_peer_up_truncated_open():
    body = peer_up_body()
    rec = dissect_one(common(MSG_PEER_UP, body[:-10]))
    assert rec["bmp_log_type"] == "peer up"
    assert rec["open_tx"]["my_as"] == 65001
    assert "open_rx" not in rec
    assert rec["truncated"] is True


# ---------------------------------------------------------------------------
# Initiation, RFC 7854 4.3: the known TLVs keep their keys


def test_initiation_unknown_tlv():
    body = tlv(1, b"FRRouting") + tlv(2, b"r1") + tlv(99, b"abc") + tlv(0, b"")
    rec = dissect_one(common(MSG_INITIATION, body))
    assert rec["system_description"] == "FRRouting"
    assert rec["system_name"] == "r1"
    assert rec["information"] == ""
    assert rec["unknown_tlvs"] == [{"type": 99, "length": 3, "unknown": True}]
    assert "bmp_log_type" not in rec


# ---------------------------------------------------------------------------
# Termination, RFC 7854 4.5


def test_termination():
    body = tlv(0, b"bye") + tlv(1, struct.pack("!H", 0)) + tlv(9, b"\x01")
    rec = dissect_one(common(MSG_TERMINATION, body))

    assert rec["bmp_log_type"] == "termination"
    assert rec["information"] == [
        {"type": 0, "length": 3, "string": "bye"},
        {
            "type": 1,
            "length": 2,
            "reason": 0,
            "reason_name": "session administratively closed",
        },
        {"type": 9, "length": 1, "unknown": True},
    ]


# ---------------------------------------------------------------------------
# Unknown and broken messages: logged, never dropped, the stream goes on


def test_unknown_message_type():
    data = common(77, b"\x01\x02\x03") + common(MSG_TERMINATION, b"")
    records, rest = dissect(data)
    assert len(records) == 1
    assert records[0]["bmp_log_type"] == "unknown"
    assert records[0]["msg_type"] == 77
    assert records[0]["length"] == 9
    # the next message is left for the next call
    assert rest == common(MSG_TERMINATION, b"")


def test_truncated_per_peer_header():
    rec = dissect_one(common(MSG_STATS, per_peer()[:20]))
    assert rec["bmp_log_type"] == "malformed"
    assert rec["msg_type"] == MSG_STATS
    assert rec["length"] == 26
    assert rec["error"]


def test_wrong_version():
    data = struct.pack("!BIB", 1, 9, MSG_STATS) + b"abc"
    rec = dissect_one(data)
    assert rec["bmp_log_type"] == "malformed"
    assert rec["version"] == 1


def test_route_monitoring_unchanged():
    "The record of a Route Monitoring message keeps its keys."
    nlri = b"\x18\xc6\x33\x64"
    attrs = b"\x40\x01\x01\x00" + b"\x40\x02\x00" + b"\x40\x03\x04\xc0\x00\x02\x02"
    update = bgp_pdu(2, struct.pack("!HH", 0, len(attrs)) + attrs + nlri)
    rec = dissect_one(common(MSG_ROUTE_MONITORING, per_peer() + update))
    assert rec["bmp_log_type"] == "update"
    assert rec["ip_prefix"] == "198.51.100.0/24"
    assert "peer_flags" not in rec


# ---------------------------------------------------------------------------
# The log reader of the suites


class FakeCollector:
    "Stands in for the collector gear: cmd_raises() runs on this host."

    def cmd_raises(self, cmd):
        import subprocess

        return subprocess.run(
            cmd, shell=True, check=True, capture_output=True, text=True
        ).stdout


def write_log(path, records, tail=""):
    with open(path, "w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
        f.write(tail)


def test_peer_records():
    pre = {"bmp_log_type": "statistics", "policy": "pre-policy"}
    recs = [
        dict(pre, seq=0, peer_distinguisher="0:0", peer_ip="192.0.2.2"),
        dict(pre, seq=1, peer_distinguisher="65000:100", peer_ip="192.0.2.2"),
        {
            "seq": 2,
            "bmp_log_type": "peer up",
            "policy": "loc-rib",
            "peer_distinguisher": "65000:100",
        },
        {"seq": 3, "bmp_log_type": "termination"},
    ]
    with tempfile.TemporaryDirectory() as tmp:
        log = os.path.join(tmp, "bmp.log")
        # a line being written is not a broken log
        write_log(log, recs, tail='{"seq": 4, "bmp_')
        get = bgpbmp.bmp_peer_records
        got = get(FakeCollector(), log, "statistics", "65000:100", "192.0.2.2")
        assert [r["seq"] for r in got] == [1]
        got = get(FakeCollector(), log, "statistics", "0:0", "192.0.2.2")
        assert [r["seq"] for r in got] == [0]
        got = get(FakeCollector(), log, "peer up", "65000:100", "0.0.0.0")
        assert [r["seq"] for r in got] == [2]
        assert get(FakeCollector(), log, "peer up", "0:0", "0.0.0.0") == []


def test_peer_records_strict():
    import subprocess

    get = bgpbmp.bmp_peer_records
    with tempfile.TemporaryDirectory() as tmp:
        log = os.path.join(tmp, "bmp.log")
        try:
            get(FakeCollector(), log, "statistics", "0:0", "192.0.2.2")
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("a missing log is not an error")

        write_log(log, [{"seq": 0}], tail="not json\n")
        try:
            get(FakeCollector(), log, "statistics", "0:0", "192.0.2.2")
        except ValueError:
            pass
        else:
            raise AssertionError("an unreadable line is not an error")


if __name__ == "__main__":
    failed = 0
    for name, func in sorted(globals().items()):
        if name.startswith("test_") and callable(func):
            try:
                func()
                print("PASS", name)
            except Exception as e:  # pylint: disable=broad-except
                failed += 1
                print("FAIL", name, repr(e))
    sys.exit(1 if failed else 0)
