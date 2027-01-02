#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The bridge's row of one MAC over time, daemon-free.

Run as root inside a fresh, empty network namespace:

    fdbbrx.py PROGRAM [DEVICE]

PROGRAM is a JSON list of steps, DEVICE is what vxlan0 is, both as in
fdbx.py, whose bridge, requests and barriers this one uses. The steps:

- put PORT MARKS [VLAN]: a write of the row on PORT. MARKS is a list of
  static, sticky, ext, notify and inactive. The activity attribute is in the
  request unless MARKS has "bare".
- delete PORT [VLAN]: the delete that names PORT.
- own [VLAN], disown [VLAN]: the put and the delete of the bridge's own entry.
- speak HOST: a frame from M on the host end of a port.
- talk HOST SECONDS: one each quarter of a second.
- silent: nothing until the kernel tells something about M, ten seconds at
  most.
- goes: where a frame for M from a third port arrives, of h1 and h2.
- up: whether a frame for M from a third port arrives on the bridge itself.
- cmd COMMAND.

VLAN is 100, and 0 is a request without a VLAN.

Output is one JSON object: the kernel release and, for each step, the errno,
the messages about M and its rows afterwards. A row is a string: the port,
the VLAN ("-" where the row or the message names none) and its marks.
"""

import json
import os
import select
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
import fdbx

fdbx.TIMEOUT_S = 10.0
STATE = {"static": fdbx.NUD_NOARP}
FLAGS = {"sticky": fdbx.NTF_STICKY, "ext": fdbx.NTF_EXT_LEARNED}
BITS = {"notify": fdbx.FDB_NOTIFY_BIT, "inactive": fdbx.FDB_NOTIFY_INACTIVE_BIT}
SHOWN = ("local", "static", "sticky", "ext", "notify", "inactive")


def text(r):
    vlan = str(r["vlan"]) if r["vlan"] else "-"
    return " ".join([r["dev"], vlan] + [m for m in SHOWN if r[m]])


class Row(fdbx.Harness):
    def request(self, typ, fl, name, state=0, flags=0, vlan=fdbx.VLAN, more=b""):
        flags |= fdbx.NTF_SELF if name == "br0" else fdbx.NTF_MASTER
        body = fdbx.ndmsg(fdbx.port(name), state, flags)
        body += fdbx.attr(fdbx.NDA_LLADDR, fdbx.macb(fdbx.M))
        if vlan:
            body += fdbx.attr(fdbx.NDA_VLAN, struct.pack("H", vlan))
        fl |= fdbx.NLM_F_REQUEST | fdbx.NLM_F_ACK
        return self.ack(self.req.send(typ, fl, body + more))[0]

    def put_row(self, name, marks, vlan=fdbx.VLAN):
        state = fdbx.NUD_REACHABLE | sum(STATE.get(m, 0) for m in marks)
        flags = sum(FLAGS.get(m, 0) for m in marks)
        more = b""
        if "bare" not in marks:
            bits = bytes([sum(BITS.get(m, 0) for m in marks)])
            nest = fdbx.attr(fdbx.NFEA_ACTIVITY_NOTIFY, bits)
            more = fdbx.attr(fdbx.NDA_FDB_EXT_ATTRS | 0x8000, nest)
        fl = fdbx.NLM_F_CREATE | fdbx.NLM_F_REPLACE
        return self.request(fdbx.RTM_NEWNEIGH, fl, name, state, flags, vlan, more)

    def own(self, vlan=fdbx.VLAN):
        fl = fdbx.NLM_F_CREATE | fdbx.NLM_F_REPLACE
        state = fdbx.NUD_PERMANENT
        return self.request(fdbx.RTM_NEWNEIGH, fl, "br0", state, vlan=vlan)

    def talk(self, host, seconds):
        got = []
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            got += self.learn(fdbx.M, host)["ntf"]
            time.sleep(0.25)
        return got

    def silent(self):
        """The first message about M. The markers age too and tell."""
        end = time.monotonic() + fdbx.TIMEOUT_S
        while time.monotonic() < end:
            got = [fdbx.row(typ, body) for typ, _, _, body in self.mon.recv()]
            got = [r for r in got if r["mac"] == fdbx.M]
            if got:
                return got
        raise RuntimeError("nothing told about M")

    def goes(self, names=("h1", "h2")):
        """A frame for M and a broadcast behind it: the broadcast is on each
        of names, so what came before it is all there is."""
        ears = {}
        for name in names:
            ears[name] = socket.socket(
                socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88B5)
            )
            ears[name].bind((name, 0x88B5))
            ears[name].settimeout(fdbx.TIMEOUT_S)
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        s.bind(("h3", 0))
        for dst in (fdbx.M, "ff:ff:ff:ff:ff:ff"):
            s.send(fdbx.macb(dst) + fdbx.macb(fdbx.HOST) + b"\x88\xb5" + bytes(50))
        s.close()
        got = []
        for name, ear in ears.items():
            dst = b""
            while dst != b"\xff" * 6:
                dst = ear.recv(2048)[:6]
                if dst == fdbx.macb(fdbx.M):
                    got.append(name)
            ear.close()
        return got

    def step(self, verb, args):
        out = {"step": [verb] + args}
        told = []
        if verb == "put":
            out["errno"] = self.put_row(*args)
        elif verb == "delete":
            out["errno"] = self.request(
                fdbx.RTM_DELNEIGH, 0, args[0], vlan=(args[1:] or [fdbx.VLAN])[0]
            )
        elif verb == "own":
            out["errno"] = self.own(*args)
        elif verb == "disown":
            out["errno"] = self.request(
                fdbx.RTM_DELNEIGH, 0, "br0", vlan=(args or [fdbx.VLAN])[0]
            )
        elif verb == "speak":
            told = self.learn(fdbx.M, args[0])["ntf"]
        elif verb == "talk":
            told = self.talk(*args)
        elif verb == "silent":
            told = self.silent()
        elif verb == "goes":
            out["goes"] = self.goes()
        elif verb == "up":
            out["goes"] = self.goes(("br0",))
        elif verb == "cmd":
            rc, err = fdbx.sh(args[0])
            if rc:
                raise RuntimeError("%s: %s" % (args[0], err))
        else:
            raise ValueError(verb)
        told += self.barrier()
        out["told"] = [r["msg"] + " " + text(r) for r in told if r["kind"] == "bridge"]
        out["rows"] = sorted(text(r) for r in self.rows()["bridge"])
        return out


def main():
    # one CPU: a marker frame is learnt after the frames sent before it
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    h = Row()
    fdbx.setup(*sys.argv[2:])
    for c in (
        "ip link add h3 type veth peer name p3",
        "ip link set p3 master br0",
        "bridge vlan add vid 100 dev p3 pvid untagged",
        "ip link set p3 up",
        "ip link set h3 up",
    ):
        rc, err = fdbx.sh(c)
        if rc:
            raise RuntimeError("setup: %s: %s" % (c, err))
    end = time.monotonic() + fdbx.TIMEOUT_S
    while open("/sys/class/net/p3/brport/state").read().strip() != "3":
        if time.monotonic() > end:
            raise RuntimeError("setup: p3 does not forward")
        select.select([], [], [], 0.01)
    h.barrier()
    steps = [h.step(s[0], s[1:]) for s in json.loads(sys.argv[1])]
    print(json.dumps({"kernel": os.uname().release, "steps": steps}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
