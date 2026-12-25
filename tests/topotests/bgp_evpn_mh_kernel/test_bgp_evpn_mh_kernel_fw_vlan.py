#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A fw filter for protocol 802.1Q in chain 17 of a port's egress. No daemon runs,
the case has a network namespace of its own.

chain 0   pref 20  all     flower group bit            goto chain 17
chain 17  pref 22  802.1Q  fw 0x80000000/0x80000000    drop

Frames come out of the port in two ways: from a bridge, which carries the VLAN
tag beside the frame, and from a packet socket on the port, which leaves it in
the frame.
"""

import errno
import json
import os
import socket
import struct
import subprocess
import sys
import time

MARKED = b"\x02\x00\x00\x00\x00\x0a"
PLAIN = b"\x02\x00\x00\x00\x00\x0b"
MARK = 0x83000000
SO_MARK = 36
SOL_PACKET = 263
PACKET_AUXDATA = 8
VLAN_VALID = 0x10
TPID_ETHERTYPE = b"\x81\x00"

SETUP = """
ip link set lo up
ip link add br0 type bridge vlan_filtering 1 mcast_snooping 0
ip link add p0 type veth peer name q0
ip link add p1 type veth peer name q1
ip link set p0 master br0
ip link set p1 master br0
bridge vlan add dev p0 vid 10
bridge vlan add dev p1 vid 10
ip link set br0 up
ip link set p0 up
ip link set q0 up
ip link set p1 up
ip link set q1 up
tc qdisc add dev p0 clsact
tc qdisc add dev p1 clsact
tc filter add dev p0 ingress pref 17 handle 0x60000001 protocol all flower src_mac 02:00:00:00:00:0a action skbedit mark 0x83000000/0xff000000 continue
tc filter add dev p1 egress pref 20 handle 0x60000001 protocol all flower dst_mac 01:00:00:00:00:00/01:00:00:00:00:00 action goto chain 17
tc filter add dev p1 egress chain 17 pref 22 protocol 802.1Q handle 0x80000000/0x80000000 fw action drop
"""


def frame(src, tag, name):
    vlan = TPID_ETHERTYPE + struct.pack("!H", 10) if tag else b""
    return b"\xff" * 6 + src + vlan + b"\x88\xb5" + name.ljust(50, b".")


def sender(dev, mark=0):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    s.bind((dev, 0))
    if mark:
        s.setsockopt(socket.SOL_SOCKET, SO_MARK, struct.pack("=I", mark))
    return s


def probe():
    for var in ("all", "default"):
        with open("/proc/sys/net/ipv6/conf/%s/disable_ipv6" % var, "w") as f:
            f.write("1")
    for cmd in SETUP.strip().splitlines():
        subprocess.run(cmd.split(), check=True)
    end = time.monotonic() + 20
    while time.monotonic() < end:
        out = subprocess.run(
            ["bridge", "-j", "link"], capture_output=True, text=True, check=True
        )
        if [p["state"] for p in json.loads(out.stdout)] == ["forwarding"] * 2:
            break
        time.sleep(0.1)

    # at the port itself, behind the filters: the tag is still where it was
    cap = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    cap.bind(("p1", 3))
    cap.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
    cap.settimeout(0.5)

    sent = []
    for how, dev in (("bridge", "q0"), ("socket", "p1")):
        for mark in (True, False):
            for tag in (True, False):
                name = "%s-%s-%s" % (
                    how,
                    "marked" if mark else "plain",
                    "tagged" if tag else "untagged",
                )
                s = sender(dev, MARK if mark and how == "socket" else 0)
                for _ in range(3):
                    try:
                        s.send(frame(MARKED if mark else PLAIN, tag, name.encode()))
                    except OSError as e:
                        # what the egress filter drops, a packet socket hears
                        if e.errno != errno.ENOBUFS:
                            raise
                s.close()
                sent.append(name)
    s = sender("p1")
    s.send(frame(PLAIN, False, b"last"))
    s.close()

    seen = {}
    end = time.monotonic() + 10
    while time.monotonic() < end:
        try:
            data, anc, _, addr = cap.recvmsg(2048, 256)
        except socket.timeout:
            continue
        if addr[2] != socket.PACKET_OUTGOING:
            continue
        aux = [
            struct.unpack("=IIIHHHH", d[:20])
            for lvl, t, d in anc
            if (lvl, t) == (SOL_PACKET, PACKET_AUXDATA)
        ]
        where = (
            "beside"
            if aux and aux[0][0] & VLAN_VALID
            else "in"
            if data[12:14] == TPID_ETHERTYPE
            else "none"
        )
        body = data[18:] if where == "in" else data[14:]
        name = body.split(b".")[0].decode(errors="replace")
        if name == "last":
            break
        got = seen.setdefault(name, {"frames": 0, "tag": where})
        got["frames"] += 1
    rows = subprocess.run(
        ["tc", "-s", "-j", "filter", "show", "dev", "p1", "egress", "chain", "17"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return {
        "kernel": os.uname().release,
        "seen": {n: seen.get(n, {"frames": 0}) for n in sent},
        "rows": json.loads(rows),
    }


def test_fw_filter_for_8021q():
    ns = "mhfwvlan%d" % os.getpid()
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        p = subprocess.run(
            ["ip", "netns", "exec", ns, sys.executable, os.path.realpath(__file__)],
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)
    print(p.stdout, p.stderr)
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout.splitlines()[-1])
    want = {}
    for how, tag in (("bridge", "beside"), ("socket", "in")):
        want[how + "-marked-tagged"] = {"frames": 0}
        want[how + "-marked-untagged"] = {"frames": 3, "tag": "none"}
        want[how + "-plain-tagged"] = {"frames": 3, "tag": tag}
        want[how + "-plain-untagged"] = {"frames": 3, "tag": "none"}
    assert out["seen"] == want, json.dumps(out)
    drops = [
        a["stats"]["packets"]
        for r in out["rows"]
        for a in r.get("options", {}).get("actions", [])
    ]
    # shown in the result: the kernel, the rows as they are read back, the count
    assert drops == [6], json.dumps(out)
    assert {r["protocol"] for r in out["rows"]} == {"802.1Q"}, json.dumps(out)
    assert not os.environ.get("SHOW_FW_VLAN"), json.dumps(out)


if __name__ == "__main__":
    print(json.dumps(probe()))
