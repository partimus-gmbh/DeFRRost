# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What a host sees of its gateways, all the time and not at one look: a program on the host
asks for each address in short intervals, and writes down each answer and each VRRP
advertisement with its time.

Two questions go out for an address at each step:
- "ask": an ARP request or a neighbor solicitation to everybody. Each has a sender MAC of
  its own, so an answer belongs to one question: two answers to one question are two
  holders of the address.
- "echo": an echo request to the virtual MAC, as a host sends its traffic. The time
  without an answer is what the host loses.
The questions of the first kind come from a sender address that nobody has (.99, ::99): a
router must not learn a wrong MAC for the host.
"""

import json
import socket
import subprocess
from collections import namedtuple

STEP = 0.01

PROGRAM = r"""
import json, select, socket, struct, sys, time

step, targets, devs = json.loads(sys.argv[1])
ALL, MEMBERSHIP, PROMISC = 3, 1, 1
socks = {}
for dev in devs:
    # with a protocol from the start it hears all interfaces until it is bound to one
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind((dev, ALL))
    mreq = struct.pack("iHH8s", socket.if_nametoindex(dev), PROMISC, 0, b"")
    s.setsockopt(263, MEMBERSHIP, mreq)
    socks[dev] = s

def mac(text):
    return bytes.fromhex(text.replace(":", ""))

def csum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF

def ip4(src, dst, payload):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 255, 1, 0, src, dst)
    return head[:10] + struct.pack("!H", csum(head)) + head[12:] + payload

def icmp6(src, dst, kind, body):
    text = struct.pack("!BBH", kind, 0, 0) + body
    pseudo = src + dst + struct.pack("!II", len(text), 58)
    text = text[:2] + struct.pack("!H", csum(pseudo + text)) + text[4:]
    return struct.pack("!IHBB", 6 << 28, len(text), 58, 255) + src + dst + text

for n, t in enumerate(targets):
    fam = socket.AF_INET6 if ":" in t["vip"] else socket.AF_INET
    t["n"], t["six"] = n, fam == socket.AF_INET6
    for key in ("vip", "src", "ask"):
        t[key] = socket.inet_pton(fam, t[key])
    t["mac"], t["own"] = mac(t["mac"]), socks[t["dev"]].getsockname()[4]

def questions(t, seq):
    # the sender MAC of a question names it
    sender = struct.pack("!BBI", 2, 0xA0 | t["n"], seq)
    echo = struct.pack("!HH", 0x5650 + t["n"], seq & 0xFFFF) + struct.pack("!I", seq)
    if t["six"]:
        group = bytes.fromhex("ff0200000000000000000001ff") + t["vip"][13:]
        ns = icmp6(t["ask"], group, 135, bytes(4) + t["vip"] + b"\1\1" + sender)
        yield b"\x33\x33" + group[12:] + t["own"] + b"\x86\xdd" + ns
        yield t["mac"] + t["own"] + b"\x86\xdd" + icmp6(t["src"], t["vip"], 128, echo)
        return
    arp = struct.pack("!HHBBH", 1, 0x800, 6, 4, 1) + sender + t["ask"] + bytes(6) + t["vip"]
    yield b"\xff" * 6 + t["own"] + b"\x08\x06" + arp
    body = b"\x08\0" + struct.pack("!H", csum(b"\x08\0\0\0" + echo)) + echo
    yield t["mac"] + t["own"] + b"\x08\0" + ip4(t["src"], t["vip"], body)

sent, got, adverts, claims = [], [], [], []

def question(m):
    return (m[1] & 0x0F, struct.unpack("!I", m[2:])[0]) if m[0] == 2 and m[1] & 0xF0 == 0xA0 else None

def seen(dev, frame, now):
    dst, src, kind, data = frame[:6], frame[6:12].hex(":"), frame[12:14], frame[14:]
    if kind == b"\x08\x06" and len(data) >= 28:
        op, sha, spa = data[7], data[8:14].hex(":"), socket.inet_ntoa(data[14:18])
        q = question(dst)
        if op == 2 and q:
            got.append((now, "ask", q[0], q[1], sha))
        elif data[14:18] == data[24:28]:
            claims.append((now, dev, spa, sha))
    elif kind == b"\x08\0" and data[9] == 112:
        adverts.append((now, dev, src, socket.inet_ntoa(data[12:16]), data[(data[0] & 15) * 4:struct.unpack("!H", data[2:4])[0]].hex()))
    elif kind == b"\x08\0" and data[9] == 1:
        body = data[(data[0] & 15) * 4:]
        n = struct.unpack("!H", body[4:6])[0] - 0x5650
        if body[0] == 0 and 0 <= n < len(targets):
            got.append((now, "echo", n, struct.unpack("!I", body[8:12])[0], src))
    elif kind == b"\x86\xdd" and data[6] == 112:
        adverts.append((now, dev, src, socket.inet_ntop(socket.AF_INET6, data[8:24]), data[40:40 + struct.unpack("!H", data[4:6])[0]].hex()))
    elif kind == b"\x86\xdd" and data[6] == 58:
        body = data[40:]
        if body[0] == 129:
            n = struct.unpack("!H", body[4:6])[0] - 0x5650
            if 0 <= n < len(targets):
                got.append((now, "echo", n, struct.unpack("!I", body[8:12])[0], src))
        elif body[0] == 136:
            q = question(dst)
            if q:
                got.append((now, "ask", q[0], q[1], body[26:32].hex(":") or src))
            elif not body[4] & 0x40:
                claims.append((now, dev, socket.inet_ntop(socket.AF_INET6, body[8:24]), body[26:32].hex(":")))

print("ready", flush=True)
seq, due, end = 0, time.monotonic(), None
by_sock = {s: dev for dev, s in socks.items()}
while end is None or time.monotonic() < end:
    now = time.monotonic()
    if targets and end is None and now >= due:
        seq += 1
        # late: no burst behind it
        due = max(due + step, now)
        for t in targets:
            for what, frame in zip(("ask", "echo"), questions(t, seq)):
                sent.append((time.monotonic(), what, t["n"], seq))
                try:
                    socks[t["dev"]].send(frame)
                except OSError:
                    pass
    wait = max(0, due - time.monotonic()) if targets and end is None else 0.1
    ready = select.select(list(by_sock) + ([sys.stdin] if end is None else []), [], [], wait)[0]
    for s in ready:
        if s is sys.stdin:
            # what is on its way comes in still
            end = time.monotonic() + 0.5
            continue
        try:
            frame, info = s.recvfrom(65535)
        except OSError:
            continue
        if info[2] != socket.PACKET_OUTGOING:
            seen(by_sock[s], frame, time.monotonic())
json.dump({"sent": sent, "got": got, "adverts": adverts, "claims": claims}, sys.stdout)
"""

# vip: the address, mac: the virtual one, src: the host's own address, ask: one of the
# subnet that nobody has
Target = namedtuple("Target", "dev vip mac src ask")

Advert = namedtuple(
    "Advert",
    "time dev mac src version number priority interval addresses checksum raw",
)


def _advert(time, dev, mac, src, text):
    raw = bytes.fromhex(text)
    six, size = ":" in src, 16 if ":" in src else 4
    fam = socket.AF_INET6 if six else socket.AF_INET
    version = raw[0] >> 4
    interval = ((raw[4] & 0x0F) << 8 | raw[5]) if version == 3 else raw[5] * 100
    found = [raw[8 + i * size : 8 + (i + 1) * size] for i in range(raw[3])]
    return Advert(
        time,
        dev,
        mac,
        src,
        version,
        raw[1],
        raw[2],
        interval,
        [socket.inet_ntop(fam, a) for a in found],
        int.from_bytes(raw[6:8], "big"),
        raw[: 8 + raw[3] * size],
    )


def _sum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def checksums(advert):
    "(without, with) the IPv4 pseudo-header: what an IPv4 advertisement can have."
    body = advert.raw[:6] + b"\0\0" + advert.raw[8:]
    pseudo = socket.inet_aton(advert.src) + socket.inet_aton("224.0.0.18")
    return _sum(body), _sum(
        pseudo + bytes([0, 112]) + len(body).to_bytes(2, "big") + body
    )


class GatewayWatch:
    """The watch on the interfaces devs of host, from now until stop(). It asks for each
    Target of targets, with none it only listens."""

    def __init__(self, host, devs, targets=(), step=STEP):
        self.host, self.targets, self.step = host, list(targets), step
        asked = [dict(t._asdict()) for t in self.targets]
        self.proc = host.popen(
            ["python3", "-I", "-c", PROGRAM, json.dumps([step, asked, list(devs)])],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        line = self.proc.stdout.readline().strip()
        assert line == "ready", "watch on %s: %s" % (host.name, self.proc.stderr.read())
        self.sent, self.got, self.adverts, self.claims = [], [], [], []

    def stop(self):
        "End the watch, its lists are there behind it."
        if self.proc is None:
            return self
        out, err = self.proc.communicate(timeout=60)
        assert self.proc.returncode == 0, "watch on %s: %s" % (self.host.name, err)
        self.proc = None
        found = json.loads(out)
        self.sent, self.got = found["sent"], found["got"]
        self.claims = found["claims"]
        self.adverts = [_advert(*a) for a in found["adverts"]]
        return self

    def __enter__(self):
        return self

    def __exit__(self, kind, value, trace):
        if self.proc is not None and kind is not None:
            self.proc.kill()
            self.proc.wait()
            self.proc = None
        else:
            self.stop()

    def _index(self, vip):
        return next(n for n, t in enumerate(self.targets) if t.vip == vip)

    def answers(self, vip, what="ask"):
        "[(time of the question, [(time, MAC) of each answer])], in their order."
        n = self._index(vip)
        by_seq = {}
        for time, kind, target, seq, mac in self.got:
            if (kind, target) == (what, n):
                by_seq.setdefault(seq, []).append((time, mac))
        return [
            (time, by_seq.get(seq, []))
            for time, kind, target, seq in self.sent
            if (kind, target) == (what, n)
        ]

    def doubles(self, vip):
        "The questions for vip that more than one device answered."
        return [(t, got) for t, got in self.answers(vip) if len(got) > 1]

    def together(self, vip):
        """The times when two devices answered for vip, [(begin, end)]: from the first of
        the questions one behind the other that have two answers to the next one with one
        or none."""
        found, begin = [], None
        for time, got in self.answers(vip):
            if len(got) > 1:
                begin = time if begin is None else begin
            elif begin is not None:
                found.append((begin, time))
                begin = None
        if begin is not None:
            found.append((begin, self.sent[-1][0]))
        return found

    def together_ms(self, vip):
        "The longest of these times in ms, 0: never."
        return round(1000 * max((e - b for b, e in self.together(vip)), default=0))

    def macs(self, vip):
        "The MACs that vip was answered with."
        return sorted({mac for _, got in self.answers(vip) for _, mac in got})

    def strange(self, target):
        "The first answers that have another MAC than that of target."
        found = [(t, got) for t, got in self.answers(target.vip) if got]
        return [a for a in found if any(m != target.mac for _, m in a[1])][:3]

    def turns(self, vip):
        "The MACs that vip was answered with, one behind the other."
        found = []
        for _, _, mac in sorted(
            (t, i, m) for _, g in self.answers(vip) for i, (t, m) in enumerate(g)
        ):
            if found[-1:] != [mac]:
                found.append(mac)
        return found

    def lost_ms(self, vip, what="echo"):
        """The longest time without an answer in ms, from the last question that has one to
        the next one. The questions in front of the first answer count, and those behind
        the last one."""
        times = self.answers(vip, what)
        assert times, "%s was never asked for" % vip
        longest, last = 0, times[0][0]
        for time, got in times:
            if got or time == times[-1][0]:
                longest = max(longest, time - last)
                last = time
        return round(longest * 1000)


SENDERS = r"""
import select, socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
s.bind((sys.argv[1], 3))
macs = [bytes.fromhex(m.replace(":", "")) for m in sys.argv[2:]]
# written at the end: a full pipe would hold the program, and the times would be late
found = []
print("ready", flush=True)
while True:
    ready = select.select([s, sys.stdin], [], [])[0]
    if s in ready:
        try:
            f, a = s.recvfrom(65535)
        except OSError:
            # the device went down: the socket goes on when it is up again
            continue
        vrrp = f[23] == 112 if f[12:14] == b"\x08\0" else f[12:14] == b"\x86\xdd" and f[20] == 112
        if a[2] == socket.PACKET_OUTGOING and f[6:12] in macs and not vrrp:
            kind = "report" if f[:6] == b"\x33\x33\0\0\0\x16" else "other"
            found.append("%f %s %s" % (time.monotonic(), f[6:12].hex(":"), kind))
    else:
        break
print("\n".join(found))
"""


class SenderWatch:
    """Who sends with a virtual MAC: the frames that each of nodes itself sends out of its
    interface with one of macs, without the advertisements. A macvlan sends through the
    interface below it, where such a frame is an outgoing one. devs: {node: interface}.
    """

    def __init__(self, devs, macs):
        self.procs, self.frames = {}, []
        for node, dev in devs.items():
            self.procs[node.name] = node.popen(
                ["python3", "-I", "-c", SENDERS, dev] + list(macs),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        for name, proc in self.procs.items():
            line = proc.stdout.readline().strip()
            assert line == "ready", "watch on %s: %s" % (name, proc.stderr.read())

    def __enter__(self):
        return self

    def __exit__(self, kind, value, trace):
        for name, proc in self.procs.items():
            out, err = proc.communicate(timeout=60)
            assert proc.returncode == 0 or kind, "watch on %s: %s" % (name, err)
            self.frames += [
                (float(line.split()[0]), name, *line.split()[1:])
                for line in out.splitlines()
            ]
        self.frames.sort()

    def senders(self, mac, within=0.05, reports=True):
        """The nodes that sent with mac one behind the other: a node is there for each turn.
        Two that both send for a moment, no longer than within seconds, are one change.
        reports: whether the listener reports of the kernel count (MLDv2)."""
        turns = []
        for time, name, src, kind in self.frames:
            if src != mac or (kind == "report" and not reports):
                continue
            if turns and turns[-1][0] == name:
                turns[-1][2] = time
            else:
                turns.append([name, time, time])
        at = 1
        while at < len(turns) - 1:
            before, one, after = turns[at - 1 : at + 2]
            if before[0] == after[0] and after[1] - before[2] <= within:
                before[2] = after[2]
                del turns[at : at + 2]
            else:
                at += 1
        return [name for name, _, _ in turns]
