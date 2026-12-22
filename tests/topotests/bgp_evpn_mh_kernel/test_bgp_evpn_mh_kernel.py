#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the kernel does with the tc objects of all-active EVPN multihoming
on a VXLAN fabric: a mark written at the VXLAN ingress (bit 31 "from
VXLAN", bits 24 to 30 the peer VTEP's index, from its outer source
address), drops at the ES port's egress on the mark and the group bit of
the destination MAC, the clear of the mark at the SVI, and the bridge's
backup port. No daemon runs: every case is mhkx.py in a fresh network
namespace, on the single VXLAN device in external mode and on a per-VNI
device, with an IPv4 or an IPv6 underlay.

- flower's enc_src_ip matches the outer source on the single VXLAN
  device. skbedit writes the field under its mask, and with control
  "continue" the next preference runs.
- The mark survives the bridge's flood to every port and is seen at the
  bond's clsact egress. fw matches it there, in a second chain behind a
  flower on the group bit; that drop leaves known unicast and frames from
  local ports alone.
- Lower preferences run first. A preference holds one kind and one
  protocol, its fw filters one mask; flower holds IPv4 and IPv6
  enc_src_ip keys at one preference.
- The bridge's backup port with a backup next hop sends known unicast to
  the next hop's VTEP when the bond has no carrier.
- The SVI's ARP and ND and BUM of local ports reach a non-DF bond.
- Filters stay on a bond that leaves and rejoins the bridge and go with
  the bond.
- A frame from VXLAN routed by the SVI carries the mark into the ip rule
  lookup unless it is cleared at the SVI's ingress. A rule without a mask
  compares all 32 bits. A mark of the outer frame survives decapsulation.
- One clear at the bridge device's ingress and one at its egress serve
  the SVI, a macvlan on it and a bridge without VLAN filtering.
- A frame that jumps to a chain without a match, or to one that does not
  exist, passes and meets no later filter of chain 0.
- On a device with a plain ingress qdisc a filter "at the egress" is
  accepted and runs at the ingress.
- A port with mcast_to_unicast sends a copy without the group bit, which
  the drops do not see.

Cases whose result is only recorded log it and assert nothing beyond what
holds: enc_src_ip on a per-VNI device, skbedit with control "pipe", a
drop on the group bit alone, a filter added through a device of a shared
block, a socket's mark, and the backup port of a per-VNI device.

Each case writes what the kernel did to NAME.json in the test's log
directory and to the log.
"""

import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topolog import get_test_logdir, logger

ALL = ["k1", "k2", "kC"]
PORTS = ("bond0", "p1", "p2")
_runs = []


@pytest.fixture(scope="module")
def logdir(pytestconfig):
    d = os.path.join(pytestconfig.option.rundir, get_test_logdir())
    os.makedirs(d, exist_ok=True)
    return d


def run(logdir, name, case, **params):
    """One case of mhkx.py in a fresh namespace. Returns its steps."""
    ns = "mhkx%d-%d" % (os.getpid(), len(_runs))
    _runs.append(name)
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        p = subprocess.run(
            [
                "ip",
                "netns",
                "exec",
                ns,
                sys.executable,
                "-I",
                os.path.join(CWD, "mhkx.py"),
                case,
                json.dumps(params),
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)
    assert p.returncode == 0, "mhkx %s: %s" % (name, p.stderr[-600:])
    res = json.loads(p.stdout)
    res["case"] = name
    res["params"] = params
    with open(os.path.join(logdir, "%s.json" % name), "w") as f:
        json.dump(res, f, indent=1)
    logger.info(
        "kernel case %s on %s: %s", name, res["kernel"], json.dumps(res["steps"])
    )
    return res["steps"]


def refused(st):
    return [(c["cmd"], c["rc"], c["err"]) for c in st["cmds"] if c["rc"]]


def frames(st):
    return {n: st["frames"][n] for n in ("bh1", "h1", "h2")}


@pytest.mark.parametrize("af", [4, 6])
def test_peer_marker_single_device(logdir, af):
    "The marker and enc_src_ip peer markers on the single VXLAN device."
    (st,) = run(logdir, "marker-ext-%d" % af, "mark", mode="ext", af=af)
    assert refused(st) == []
    assert frames(st) == {"bh1": ALL, "h1": ALL, "h2": ALL}
    assert (st["marker"], st["peer"]) == (3, [1, 1]), st["ingress"]
    for p in PORTS:
        assert st["probes"][p] == [1, 1, 1], p


@pytest.mark.parametrize("af", [4, 6])
def test_peer_marker_per_vni_device(logdir, af):
    "The marker on a per-VNI device; its enc_src_ip result is recorded."
    name = "marker-vni-%d" % af
    (st,) = run(logdir, name, "mark", mode="vni", af=af)
    assert refused(st) == []
    assert frames(st) == {"bh1": ALL, "h1": ALL, "h2": ALL}
    assert st["marker"] == 3
    logger.info(
        "%s: peer markers counted %s, probes %s", name, st["peer"], st["probes"]
    )
    # every frame carries bit 31 and one of the three values in the field
    for p in PORTS:
        assert sum(st["probes"][p]) == 3, "%s counted %s" % (p, st["probes"][p])


def test_marker_control_pipe(logdir):
    "Recorded: marker and peer markers with skbedit's control pipe."
    (st,) = run(logdir, "marker-ext-4-pipe", "mark", mode="ext", af=4, ctrl="pipe")
    logger.info(
        "pipe: marker %s, peer markers %s, bond0 probes %s",
        st["marker"],
        st["peer"],
        st["probes"]["bond0"],
    )


@pytest.mark.parametrize("mode,af", [("ext", 4), ("ext", 6), ("vni", 4), ("vni", 6)])
def test_egress_drop(logdir, mode, af):
    "Non-DF drop on bond0 and local-bias drop for peer 1 on p2."
    name = "drop-%s-%d" % (mode, af)
    (st,) = run(logdir, name, "drop", mode=mode, af=af)
    assert refused(st) == []
    got = frames(st)
    # known unicast from VXLAN and BUM from a local port pass the non-DF drop
    assert got["bh1"] == ["kL", "u1"]
    assert got["h1"] == ALL
    if mode == "ext":
        assert got["h2"] == ["k2", "kC", "kL"]
    else:
        logger.info("%s: p2 with the local-bias drop of peer 1 got %s", name, got["h2"])


def test_egress_drop_without_mark(logdir):
    "Recorded: a non-DF drop on the group bit alone, no mark."
    (st,) = run(logdir, "drop-ext-4-nomark", "drop", marked=False)
    logger.info("drop without mark: %s", frames(st))


@pytest.mark.parametrize("fdb", ["static", "dynamic"])
def test_backup_port_single_device(logdir, fdb):
    "Backup port and backup next hop: known unicast after carrier loss."
    before, after = run(logdir, "backup-ext-%s" % fdb, "backup", mode="ext", fdb=fdb)
    assert refused(before) == []
    assert before["link"][0].get("backup_port") == "vxlan0"
    assert before["link"][0].get("backup_nhid") == 10
    assert before["frames"]["bh1"] == ["u1"]
    assert after["carrier_lost"]
    out = [
        (r["ip_dst"], r["vni"], r["inner"].get("tag"))
        for r in after["frames"]["uph"]
        if "vni" in r
    ]
    assert out == [("10.0.1.1", 100, "u2")], after["frames"]


@pytest.mark.parametrize("nhid", [True, False])
def test_backup_port_per_vni_device(logdir, nhid):
    "Recorded: the backup port of a per-VNI device, with or without a next hop."
    name = "backup-vni-%s" % ("nhid" if nhid else "default-dst")
    before, after = run(logdir, name, "backup", mode="vni", nhid=nhid)
    logger.info(
        "%s: refused %s, after carrier loss arrived %s: %s",
        name,
        refused(before),
        after["arrived"],
        after["frames"]["uph"],
    )


def test_node_frames_pass_non_df(logdir):
    "The SVI's ARP and ND and BUM of a local port reach a non-DF bond."
    st, marked, resolve = run(logdir, "origin", "origin")
    assert refused(st) == []
    assert st["arp"] and st["nd"]
    assert [r.get("tag") for r in st["frames"]["bh1"] if "tag" in r] == ["kL"]
    logger.info(
        "socket mark bit 31: broadcast at bond0 %s, ARP and ND at bond0 %s",
        marked["frames"]["bh1"],
        resolve["frames"]["bh1"],
    )


def test_node_frames_svi_egress_clear(logdir):
    "Recorded: a socket's mark with the clear at the SVI's egress."
    _, marked, _ = run(logdir, "origin-sviclear", "origin", svi_clear=True)
    logger.info("with the SVI egress clear: %s", marked["frames"]["bh1"])


def test_filters_follow_the_bond(logdir):
    "Filters stay through leaving and rejoining the bridge, go with the bond."
    inst, left, back, gone = run(logdir, "port", "port")
    want = [[20, 0, "flower"], [21, 17, "fw"]]
    assert refused(inst) == []
    assert inst["filters"] == want
    assert left["filters"] == want
    assert back["filters"] == want
    assert back["frames"] == ["kL"]
    assert gone["filters"] == []
    logger.info("tc notifications at the bond's deletion: %s", gone["ntf"])


@pytest.mark.parametrize(
    "clear,rule", [(False, "masked"), (True, "masked"), (False, "whole")]
)
def test_mark_at_routing(logdir, clear, rule):
    "The mark at the ip rule lookup of a frame from VXLAN routed by the SVI."
    name = "route-%s-%s" % ("clear" if clear else "noclear", rule)
    (st,) = run(logdir, name, "route", clear=clear, rule=rule)
    assert refused(st) == []
    assert st["barrier"]
    got = (st["frames"]["r1h"], st["frames"]["r2h"])
    if rule == "whole":
        # 0x81000000 is not 0x80000000: all 32 bits are compared
        assert got == (["r1", "rL"], ["rC"])
    elif clear:
        assert got == (["r1", "rC", "rL"], [])
    else:
        assert got == (["rL"], ["r1", "rC"])


@pytest.mark.parametrize("where", ["svi", "macvlan", "bridge"])
def test_clear_at_the_bridge_device(logdir, where):
    "One clear at each hook of the bridge device serves whoever has the address."
    (st,) = run(logdir, "bridge-clear-%s" % where, "bridge-clear", where=where)
    assert refused(st) == []
    assert st["barrier"]
    routed = ["r1v4", "r1v6", "rCv4", "rCv6", "rLv4", "rLv6"]
    assert (st["frames"]["r1h"], st["frames"]["r2h"]) == (routed, [])
    # the two frames bridged to p1 keep bit 31, and bond0 drops them
    assert st["bridged"] == [2, 0]
    assert st["frames"]["h1"] == ["k1", "kC", "kM", "kN"]
    assert st["frames"]["bh1"] == ["kM", "kN"]
    # the socket's mark leaves as 5: only the field is cleared
    assert st["sent"] == [2, 1]


@pytest.mark.parametrize("where", ["svi", "macvlan", "bridge"])
def test_no_clear_at_the_bridge_device(logdir, where):
    "Without the clear, both marks do what the clear is there to stop."
    name = "bridge-noclear-%s" % where
    (st,) = run(logdir, name, "bridge-clear", where=where, hooks=[])
    assert refused(st) == []
    assert st["barrier"]
    assert st["frames"]["r1h"] == ["rLv4", "rLv6"]
    assert st["frames"]["r2h"] == ["r1v4", "r1v6", "rCv4", "rCv6"]
    assert st["frames"]["bh1"] == ["kN"]
    assert st["sent"] == [3, 0]


@pytest.mark.parametrize("markers", [False, True])
def test_mark_across_decapsulation(logdir, markers):
    "A mark of the outer frame, with and without the masked write."
    name = "decap-%s" % ("marked" if markers else "plain")
    (st,) = run(logdir, name, "decap", markers=markers)
    assert refused(st) == []
    assert st["frames"] == ["k1"]
    assert st["probes"] == ([1, 0, 0] if markers else [0, 0, 1])


def test_enc_src_ip_v4_v6_one_pref(logdir):
    "IPv4 and IPv6 enc_src_ip keys at one flower preference."
    (st,) = run(logdir, "mixed", "mixed")
    assert refused(st) == []
    assert st["peer"] == [1, 1]
    assert st["frames"] == ["k1", "k2"]


def test_lower_pref_first(logdir):
    "A drop at 20 runs before a pass at 30 added first."
    (st,) = run(logdir, "order", "order")
    assert refused(st) == []
    assert (st["frames"], st["pref20"], st["pref30"]) == ([], 1, 0)


def test_jump_without_a_match(logdir):
    "A jump that finds no drop: the frame passes, and chain 0 is over for it."
    steps = run(logdir, "chain", "chain")
    assert [refused(st) for st in steps] == [[]] * 4
    assert {st["step"]: st["group"]["arrived"] for st in steps} == {
        "missing": ["group"],
        "no_match": ["group"],
        "match": [],
        "emptied": ["group"],
    }
    for st in steps:
        assert st["group"]["past_the_jump"] == 0, st["step"]
        assert st["unicast"] == {"arrived": ["unicast"], "past_the_jump": 1}


def test_egress_filter_on_a_plain_ingress_qdisc(logdir):
    "It is accepted, drops what arrives and lets pass what leaves."
    (st,) = run(logdir, "plain-ingress", "plain-ingress")
    assert refused(st) == []
    assert st["frames"] == {"h1": ["out"], "h2": []}
    assert st["dropped"] == 1


@pytest.mark.parametrize("on", [True, False])
def test_multicast_to_unicast(logdir, on):
    "The copy for a member has the member's MAC and passes the non-DF drop."
    name = "unicast-%s" % ("on" if on else "off")
    (st,) = run(logdir, name, "unicast", on=on)
    assert refused(st) == []
    assert st["member_only"], st["mdb"]
    got = [(r["dst"], r["tag"]) for r in st["frames"] if "tag" in r]
    assert got == ([("02:00:00:00:aa:01", "m")] if on else [])


def test_tc_rules(logdir):
    "Kinds, protocols, masks, handles, mark forms; a shared block recorded."
    steps = {s["step"]: s for s in run(logdir, "rules", "rules")}

    def rcs(name):
        return [c["rc"] != 0 for c in steps[name]["cmds"]]

    assert rcs("pref-kind-protocol") == [False, True, True, False]
    assert [s[0] for s in steps["auto-pref"]["show"]] == [23, 49151, 49152]
    assert rcs("fw-mask") == [False, True, False]
    assert rcs("mark-forms") == [False] * 4
    idx = [i for _, (i,) in steps["mark-forms"]["show"]]
    assert len(set(idx)) == 4
    assert rcs("enc-src-v4-v6") == [False, False]
    logger.info("shared block: %s", json.dumps(steps["shared-block"]))


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
