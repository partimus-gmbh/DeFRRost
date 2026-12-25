#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Tests for the recorded RIB of lib/exabgp6_peer.py: Peer.rib() replays the
messages ExaBGP recorded, so "the wire matches bgpd exactly" is only as
exact as the replay. And for Peer.check_no_announcement(), which looks at
the UPDATEs of an interval: the RIB at its end shows nothing of a route
that came and went in it.

Pure Python, no topology and no ExaBGP: the record file is written here,
in the form lib/exabgp6_record.py writes it, with UPDATE octets built from
RFC 4271 4.3 and RFC 4760 3 and 4.
"""

import json
import os
import struct
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import evpn_wire as wire
from lib.exabgp6_peer import Peer

PEER = "10.20.1.1"
VTEP = "10.10.10.10"
# RFC 4364 4.2: the same "65000:1" as type 0 (2-octet AS, 4-octet number)
# and as type 2 (4-octet AS, 2-octet number), two different RDs
RD_TYPE0 = struct.pack("!HHI", 0, 65000, 1)
RD_TYPE2 = struct.pack("!HIH", 2, 65000, 1)


def imet(rd):
    "An IMET route (RFC 7432 7.3) of RD octets rd, originator VTEP."
    body = rd + struct.pack("!I", 0) + bytes([32]) + wire.ip_bytes(VTEP)
    return bytes([wire.IMET, len(body)]) + body


def attr(flags, code, value):
    return bytes([flags, code, len(value)]) + value


def update(announce=(), withdraw=()):
    "(header, body) of an UPDATE that announces and withdraws EVPN routes."
    attrs = b""
    if announce:
        mp = struct.pack("!HBB", wire.AFI_L2VPN, wire.SAFI_EVPN, 4)
        mp += wire.ip_bytes(VTEP) + b"\x00" + b"".join(announce)
        attrs += attr(wire.TRANSITIVE, wire.ORIGIN, b"\x00")
        attrs += attr(wire.TRANSITIVE, wire.AS_PATH, b"")
        attrs += attr(wire.TRANSITIVE, wire.LOCAL_PREF, struct.pack("!I", 100))
        attrs += attr(wire.OPTIONAL, wire.MP_REACH, mp)
    if withdraw:
        mp = struct.pack("!HB", wire.AFI_L2VPN, wire.SAFI_EVPN) + b"".join(withdraw)
        attrs += attr(wire.OPTIONAL, wire.MP_UNREACH, mp)
    body = struct.pack("!HH", 0, len(attrs)) + attrs
    header = b"\xff" * 16 + struct.pack("!HB", 19 + len(body), 2)
    return header, body


def neighbor(**more):
    return dict({"address": {"local": "10.20.1.9", "peer": PEER}}, **more)


def msg_open():
    return {"type": "open", "neighbor": neighbor(direction="receive")}


def msg_update(**kw):
    header, body = update(**kw)
    return {
        "type": "update",
        "neighbor": neighbor(direction="receive"),
        "header": "0x" + header.hex().upper(),
        "body": "0x" + body.hex().upper(),
    }


def msg_down():
    "ExaBGP's neighbor-changes note of a session that went down."
    return {"type": "state", "neighbor": neighbor(state="down", reason="closed")}


def msg_notification(direction):
    return {"type": "notification", "neighbor": neighbor(direction=direction)}


def recorded(tmp_path, messages):
    "A Peer whose record holds messages, one JSON object per line."
    p = Peer(None, str(tmp_path), "exa", "10.20.1.9", [PEER])
    with open(p.record, "w", encoding="utf-8") as f:
        for m in messages:
            f.write(json.dumps(m) + "\n")
    return p


def test_rds_of_two_types_are_two_routes(tmp_path):
    """Both RD encodings announced: two routes. One withdrawn: the other
    stays. The session goes down without a NOTIFICATION: none."""
    both = [msg_open(), msg_update(announce=[imet(RD_TYPE0), imet(RD_TYPE2)])]
    p = recorded(tmp_path, both)
    assert len(p.rib(PEER)) == 2

    p = recorded(tmp_path, both + [msg_update(withdraw=[imet(RD_TYPE0)])])
    rib = p.rib(PEER)
    assert list(rib) == [(wire.IMET, (2, "65000:1"), 0, VTEP)]

    p = recorded(tmp_path, both + [msg_update(withdraw=[imet(RD_TYPE0)]), msg_down()])
    assert p.rib(PEER) == {}


def test_notification_ends_the_session(tmp_path):
    "A NOTIFICATION either way ends the session and its routes."
    for direction in ("send", "receive"):
        p = recorded(
            tmp_path,
            [
                msg_open(),
                msg_update(announce=[imet(RD_TYPE0)]),
                msg_notification(direction),
            ],
        )
        assert p.rib(PEER) == {}


def test_new_session_starts_empty(tmp_path):
    "A route of a closed session is not in the next session's RIB."
    p = recorded(
        tmp_path,
        [
            msg_open(),
            msg_update(announce=[imet(RD_TYPE0)]),
            msg_down(),
            msg_open(),
            msg_update(announce=[imet(RD_TYPE2)]),
        ],
    )
    assert list(p.rib(PEER)) == [(wire.IMET, (2, "65000:1"), 0, VTEP)]


# an IP Prefix route (RFC 9136 3.1) of a VRF with L3VNI 4000
RT5 = wire.type5_nlri("10.10.10.10:4", "10.0.101.0/24", 4000)


def test_interval_with_an_announcement_fails(tmp_path):
    """An IP Prefix route announced and withdrawn after the mark: the RIB
    at the end does not have it, the interval check finds the
    announcement."""
    before = [msg_open(), msg_update(announce=[imet(RD_TYPE0)])]
    mark = recorded(tmp_path, before).mark(PEER)
    p = recorded(
        tmp_path,
        before + [msg_update(announce=[RT5]), msg_update(withdraw=[RT5])],
    )
    assert [k[0] for k in p.rib(PEER)] == [wire.IMET]
    err = p.check_no_announcement(PEER, mark, wire.PREFIX)
    assert err is not None and "10.0.101.0/24" in err, err


def test_quiet_interval_passes(tmp_path):
    """An IP Prefix route announced before the mark and withdrawn after
    it, and a route of another type announced after it: no IP Prefix
    route was announced in the interval. From the start of the recording
    on, there was one."""
    before = [msg_open(), msg_update(announce=[imet(RD_TYPE0), RT5])]
    mark = recorded(tmp_path, before).mark(PEER)
    p = recorded(
        tmp_path,
        before + [msg_update(withdraw=[RT5]), msg_update(announce=[imet(RD_TYPE2)])],
    )
    assert p.check_no_announcement(PEER, mark, wire.PREFIX) is None
    assert p.check_no_announcement(PEER, 0, wire.PREFIX) is not None


def test_session_break_after_the_mark_fails(tmp_path):
    """The session goes down after the mark and a new one announces the
    same route again: the RIB at the end is the same as without the
    break, the session check finds the break. Without a break it passes."""
    before = [msg_open(), msg_update(announce=[RT5])]
    mark = recorded(tmp_path, before).mark(PEER)
    p = recorded(tmp_path, before)
    assert p.check_session_kept(PEER, mark) is None
    for brk in (msg_down(), msg_notification("receive")):
        p = recorded(
            tmp_path, before + [brk, msg_open(), msg_update(announce=[RT5])]
        )
        assert [k[3] for k in p.rib(PEER)] == ["10.0.101.0/24"]
        err = p.check_session_kept(PEER, mark)
        assert err is not None and "ended" in err, err
    p = recorded(tmp_path, before + [msg_open(), msg_update(announce=[RT5])])
    err = p.check_session_kept(PEER, mark)
    assert err is not None and "new session" in err, err
