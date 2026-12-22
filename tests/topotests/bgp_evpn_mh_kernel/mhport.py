#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the kernel does when a port is to be taken down. Daemon-free.

Run as root inside a fresh, empty network namespace:

    mhport.py CASE PARAMS

Arguments and output are those of mhkx.py, but a case returns an object
of named results and not a list of steps.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from mhkx import (
    must,
    run_case,
    sh,
    until,
)


def sysfs(dev, name):
    try:
        with open("/sys/class/net/%s/%s" % (dev, name)) as f:
            return f.read().strip()
    except OSError:
        return None


def carrier(dev):
    """1 or 0. A device set down has none."""
    return 1 if sysfs(dev, "carrier") == "1" else 0


def link(dev):
    return json.loads(sh("ip -d -j link show dev %s" % dev)[1])[0]


# -- protodown ---------------------------------------------------------------

KINDS = {
    "veth": "ip link add %s type veth peer name far0",
    "dummy": "ip link add %s type dummy",
    "bridge": "ip link add %s type bridge",
    "bond": "ip link add %s type bond mode 802.3ad",
    "vlan": "ip link add link low0 name %s type vlan id 5",
    "macvlan": "ip link add link low0 name %s type macvlan mode bridge",
    "macvtap": "ip link add link low0 name %s type macvtap",
    "ipvlan": "ip link add link low1 name %s type ipvlan",
    "vxlan": "ip link add %s type vxlan id 7 local 192.0.2.1 dstport 4789",
    "vxlan-external": "ip link add %s type vxlan external dstport 4790",
    "gretap": "ip link add %s type gretap local 192.0.2.1 remote 192.0.2.2",
    "tap": "ip tuntap add dev %s mode tap",
    "ifb": "ip link add %s type ifb",
    "team": "ip link add %s type team",
}


def pd_state(dev):
    row = link(dev)
    return {
        "protodown": bool(row.get("proto_down")),
        "carrier": carrier(dev),
    }


def case_protodown():
    """Which kinds of device take protodown."""
    must(
        "ip link set lo up",
        "ip link add low0 type veth peer name lowfar",
        "ip link add low1 type dummy",
        "ip link set low0 up",
        "ip link set lowfar up",
        "ip link set low1 up",
    )
    res = {}
    for kind, cmd in KINDS.items():
        rc, _, err = sh(cmd % "dut")
        if rc:
            res[kind] = {"absent": err}
            continue
        must("ip link set dut up")
        if kind == "veth":
            must("ip link set far0 up")
        before = pd_state("dut")
        rc, _, err = sh("ip link set dut protodown on")
        r = {"rc": rc, "err": err, "before": before, "after": pd_state("dut")}
        rc, _, err = sh("ip link set dut protodown_reason 17 on")
        r["reason_rc"], r["reason_err"] = rc, err
        r["with_reason"] = pd_state("dut")
        rc, _, err = sh("ip link set dut protodown off protodown_reason 17 off")
        r["off_rc"], r["off_err"], r["off"] = rc, err, pd_state("dut")
        res[kind] = r
        must("ip link del dut")
    return res


def case_protodown_member():
    """A member of a bond that refuses protodown, and one that takes it: a
    macvlan, whose lower device is the link."""
    must(
        "ip link add v0 type veth peer name v1",
        "ip link add low type veth peer name far",
        "ip link add m0 link low type macvlan mode passthru",
        "ip link add b0 type bond mode active-backup miimon 100",
        "ip link set v0 master b0",
        "ip link set v1 up",
        "ip link set low up",
        "ip link set far up",
        "ip link set b0 up",
    )
    until(lambda: carrier("b0"))
    res = {}

    def step(name, *cmds, bond=None):
        errs = [e for rc, _, e in map(sh, cmds) if rc]
        if bond is not None:
            until(lambda: carrier("b0") == bond, 3)
        res[name] = {"refused": errs, "bond": carrier("b0")}
        for d in ("v0", "v1", "m0", "low", "far"):
            res[name][d] = pd_state(d)

    step("refused", "ip link set v0 protodown on")
    step(
        "swapped",
        "ip link set v0 nomaster",
        "ip link set m0 down",
        "ip link set m0 master b0",
        bond=1,
    )
    step("taken", "ip link set m0 protodown on", bond=0)
    step("down_up", "ip link set m0 down", "ip link set m0 up")
    # the carrier of the held macvlan after its lower device lost its own
    res["lower_flaps"] = {}
    for name, dev in (("lower", "low"), ("far_end", "far")):
        got = res["lower_flaps"][name] = []
        for _ in range(5):
            must("ip link set m0 protodown off")
            until(lambda: carrier("m0"))
            must("ip link set m0 protodown on", "ip link set %s down" % dev)
            until(lambda: not carrier("low"))
            must("ip link set %s up" % dev)
            until(lambda: carrier("low"))
            back = until(lambda: carrier("m0"), 1)
            got.append({"protodown": pd_state("m0")["protodown"], "carrier": back})
    step("off", "ip link set m0 protodown off", bond=1)
    step(
        "two_reasons",
        "ip link set m0 protodown on protodown_reason 17 on",
        "ip link set m0 protodown_reason 18 on",
        bond=0,
    )
    step("one_off", "ip link set m0 protodown off protodown_reason 17 off")
    step("both_off", "ip link set m0 protodown off protodown_reason 18 off", bond=1)
    return res


CASES = {
    "protodown": case_protodown,
    "protodown-member": case_protodown_member,
}


if __name__ == "__main__":
    sys.exit(run_case(CASES))
