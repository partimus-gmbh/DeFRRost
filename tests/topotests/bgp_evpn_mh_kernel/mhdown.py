#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The broadcast of the overlay on its way out of a segment's port, on a VXLAN
device for one VNI and without filters, and what stops it: which links of the
port are set down. Daemon-free.

Run as root inside a fresh, empty network namespace:

    mhdown.py CASE PARAMS

Arguments and output are those of mhkx.py, but a case returns an object of
named results. The topology is that of mhkx.py with the VXLAN device "vni".
The port bond0 has the members bm1 and, if there are two, bm2. bh1 and bh2 are
the host's ends.
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from mhkx import (
    BCAST,
    Cap,
    bond_port,
    bum_from,
    link_up,
    must,
    no6,
    peer_ip,
    run_case,
    send,
    sh,
    tagged,
    topology,
    until,
)

FRAMES = 100
MARK = "frr-held"


def port(mode="active-backup", members=2):
    """bond0 anew, of the mode and with the members."""
    topology("vni")
    must("ip link del bond0")
    must(
        "ip link add bond0 address 02:00:00:00:0b:00 type bond mode %s miimon 10" % mode
    )
    no6("bond0")
    if members == 2:
        must("ip link add bm2 type veth peer name bh2", "ip link set bh2 up")
        no6("bm2", "bh2")
    for n in range(1, members + 1):
        must("ip link set bm%d down" % n, "ip link set bm%d master bond0" % n)
    bond_port()
    if not until(lambda: link_up("bond0"), 10):
        raise RuntimeError("setup: bond0 has no carrier")


def flags(dev):
    return json.loads(sh("ip -j link show %s" % dev)[1])[0]


def is_up(dev):
    return "UP" in flags(dev)["flags"]


def forwarding():
    return any(
        p["ifname"] == "bond0" and p["state"] == "forwarding"
        for p in json.loads(sh("bridge -j link")[1])
    )


def passed(ends):
    """FRAMES broadcasts of the overlay: how many the host gets, and how many of
    its own come out at another port of the bridge."""
    cap = Cap(ends + ["h1"])
    for i in range(FRAMES):
        send("uph", bum_from(4, peer_ip(4, 1), "o%d" % i))
        for end in ends:
            if is_up(end):
                try:
                    send(end, tagged(BCAST, "02:00:00:00:aa:01", "u%d" % i))
                except OSError:
                    pass
        cap.drain()
    cap.wait(lambda _g: False, 0.3)
    out = sum(1 for e in ends for t in cap.tags(e) if t.startswith("o"))
    into = len({t for t in cap.tags("h1") if t.startswith("u")})
    local = sum(1 for t in cap.tags("h1") if t.startswith("o"))
    cap.close()
    return {"to_host": out, "from_host": into, "to_other_port": local}


def case_states(mode="active-backup"):
    """Each state of the bond and its two members."""
    port(mode)
    ends = ["bh1", "bh2"]
    res = {"open": passed(ends)}
    must("ip link set bm1 down")
    until(lambda: not link_up("bm1"))
    res["one_member_down"] = passed(ends)
    must("ip link set bm2 down")
    res["members_down"] = passed(ends)
    res["bond_has_carrier"] = link_up("bond0")
    must("ip link set bm1 up", "ip link set bm2 up")
    until(lambda: link_up("bond0") and forwarding(), 10)
    res["members_up_again"] = passed(ends)
    must("ip link set bond0 down")
    res["bond_down"] = passed(ends)
    return res


def case_moment(rounds=20):
    """A stream of broadcasts while the one member goes down and comes up: the
    frames the host gets that were sent after the command was done, and the ms
    from the command to the first one after "up"."""
    port(members=1)
    late, back = [], []
    for _ in range(rounds):
        cap = Cap(["bh1"])
        for i in range(20):
            send("uph", bum_from(4, peer_ip(4, 1), "a%d" % i))
        must("ip link set bm1 down")
        for i in range(50):
            send("uph", bum_from(4, peer_ip(4, 1), "b%d" % i))
        cap.wait(lambda _g: False, 0.05)
        late.append(sum(1 for t in cap.tags("bh1") if t.startswith("b")))
        begin = time.monotonic()
        must("ip link set bm1 up")
        n = 0
        while time.monotonic() - begin < 10:
            send("uph", bum_from(4, peer_ip(4, 1), "c%d" % n))
            n += 1
            if cap.wait(
                lambda g: any(r.get("tag", "").startswith("c") for r in g["bh1"]), 0.002
            ):
                break
        back.append(round((time.monotonic() - begin) * 1000, 1))
        cap.close()
    return {"late": late, "back_ms": sorted(back)}


def case_mark():
    """A name beside its own marks a link. It stays while the link goes down and
    up, joins and leaves a bond, and it can be put and taken while it is down."""
    port()
    name = "%s-%d" % (MARK, flags("bm1")["ifindex"])
    res = {"none": flags("bm1").get("altnames", [])}
    must("ip link property add dev bm1 altname %s" % name)
    res["twice"] = sh("ip link property add dev bm1 altname %s" % name)[0] != 0
    must("ip link set bm1 down")
    res["down"] = flags("bm1").get("altnames", [])
    must("ip link set bm1 up", "ip link set bm1 nomaster")
    res["up_after_the_bond"] = is_up("bm1")
    res["left"] = flags("bm1").get("altnames", [])
    must("ip link set bm1 down", "ip link set bm1 master bond0")
    res["up_in_the_bond"] = is_up("bm1")
    res["joined"] = flags("bm1").get("altnames", [])
    must("ip link set bm1 down", "ip link property del dev bm1 altname %s" % name)
    res["taken"] = flags("bm1").get("altnames", [])
    res["name"] = name
    return res


CASES = {"states": case_states, "moment": case_moment, "mark": case_mark}

if __name__ == "__main__":
    sys.exit(run_case(CASES))
