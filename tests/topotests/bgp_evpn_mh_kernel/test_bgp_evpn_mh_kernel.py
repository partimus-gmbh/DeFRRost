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
backup port. No daemon runs: every case is mhkx.py, or mhtc.py for the tc
messages themselves, in a fresh network namespace, on the single VXLAN
device in external mode and on a per-VNI device, with an IPv4 or an IPv6
underlay. mhport.py has the port of a leaf that is closed or taken down,
and the host behind it, mhvlan.py the port with a row per VLAN, mhswitch.py
a switch below two leaves and mhsignal.py a host that is to use one of
them.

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
- An exclusive put at a taken key is refused and changes nothing. A flower
  put is refused with the same errno when another handle of its
  preference has its match.
- A delete goes by chain, preference and handle. A protocol or a kind that
  it names must be right, a mask it cannot name. Without a handle it takes
  the whole preference.
- A dump of a hook without a chain holds all chains, with a bare head per
  preference. At a device without a clsact, and at an index without a
  device, it is empty and no error, while a put or a delete is refused.
- A get of the qdisc of a device answers only a request with NLM_F_ECHO,
  and every listener hears it. A dump of qdiscs is of all devices, on
  7.4.0-rc4 only of the device it names.
- A dump behind the answer of a put or a delete shows it, also under other
  writers, and already when the send has returned.
- A delete without the chain is one in chain 0.
- An action changed by its own index changes the filter's dump. Only an
  action's notification comes, no filter's.
- A deleted clsact is notified, its filters are not. Neither is when the
  device goes. A device made at its index has no qdisc and no filter.
- A port with mcast_to_unicast sends a copy without the group bit, which
  the drops do not see.
- Only macvlan, macvtap and vxlan take protodown. Every other kind refuses
  it, a reason too, and stays as it was: a veth, a bond, a member of one.
- Protodown takes the carrier of the device itself. The far end of a
  macvlan's lower device keeps its own. When the lower device comes up
  again the macvlan has carrier with protodown still on, but not on
  7.4.0-rc4.
- A bond's member set down stays down when the bond or the bridge goes down
  and up, and is up again once it is enslaved anew.
- A host bond in active-backup mode uses the other leaf's link once it has
  carrier, and stays there. Its ARP announcement can come too early for a
  port that has just come up. A LACP host needs LACP's own time too, at
  either rate, and with one system id on both leaves it has both links in
  one bundle and loses nothing when one goes.
- A bridge without STP turns a port that is set to blocking to forwarding
  within the request, and says nothing. Listening and disabled stay, until
  the port's link comes up: it forwards then, whatever it was set to. With
  the kernel's STP a request for a state is refused.
- A drop of everything at both hooks of a bond leaves LACP on its member
  alone: the host keeps the link in its bundle, or as its active one, and
  what it sends there is lost. The bridge learns nothing and a VLAN device
  on the bond neither gets nor sends a frame. On the member itself the drop
  ends LACP.
- The drops stay through the port's link, which the bridge answers with
  the forwarding state.
- One filter per VLAN with the drops behind it compares the outer tag of
  a frame, whatever the offload of tags is and whether the tag is beside
  the frame or in it. An inner tag plays no part. A priority tag is VLAN 0,
  and a frame of the native VLAN that has its tag is that VLAN's: each
  needs its own row. An outer 802.1ad tag is no 802.1Q frame and goes with
  the untagged ones. VLAN devices on the port and LLDP meet the rows too,
  LACP on the member does not.
- A frame that a socket sends on the port with the tag written into it
  matches no VLAN: flower looks behind the tag then.
- A put of a VLAN ID without the type of the frame is taken, and the filter
  matches every 802.1Q frame.
- A delete without a handle ends all VLANs' rows of a hook at once.
- A filter without an action accepts, as one with an accepting action.
- A drop for the mark can go on to a chain with one row per VLAN. There an
  untagged frame is what is left behind the tagged ones.
- A bridge without spanning tree moves a remote host to the port where a
  frame with its source address comes in. A frame to an address that it has
  at the same port goes nowhere. MVRP and topology changes are flooded like
  any other frame and change nothing, a link that goes ends all addresses.
- A socket on a trunk with a row per VLAN gets a tagged frame out only past
  the filters, or by a redirect from the ingress of another device, where
  the rows hold what is closed.
- A host with LACP leaves the links whose LACP frames say "out of sync",
  which a filter at the member's egress can write, and the links stay up.
  With the short timeout written into the host's own frames a host at the
  slow rate is as quick as one at the fast rate.

Cases whose result is only recorded log it and assert nothing beyond what
holds: enc_src_ip on a per-VNI device, skbedit with control "pipe", a
drop on the group bit alone, a filter added through a device of a shared
block, a socket's mark, and the backup port of a per-VNI device.

Each case writes what the kernel did to NAME.json in the test's log
directory and to the log.
"""

import errno
import json
import os
import re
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


def run(logdir, name, case, script="mhkx.py", **params):
    """One case of a script in a fresh namespace. Returns its steps."""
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
                os.path.join(CWD, script),
                case,
                json.dumps(params),
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)
    assert p.returncode == 0, "%s %s: %s" % (script, name, p.stderr[-600:])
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
    want = [[20, 0, "flower"], [23, 17, "fw"]]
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


ROWS = {
    # name: (hook, chain, preference, kind, handle)
    "marker": ("ingress", 0, 17, "flower", "0x60000001"),
    "peer": ("ingress", 0, 18, "flower", "0x60010001"),
    "clear": ("ingress", 0, 22, "flower", "0x60040001"),
    "jump": ("egress", 0, 20, "flower", "0x60030001"),
    "bias": ("egress", 17, 20, "fw", "0x81000000"),
    "nondf": ("egress", 17, 23, "fw", "0x80000000"),
}


def ident(f):
    return (f["hook"], f["chain"], f["pref"], f["kind"], f["handle"])


def test_exclusive_put(logdir):
    "A put with NLM_F_EXCL at a free key, at a taken one and beside others."
    steps = {s["row"]: s for s in run(logdir, "put", "put", script="mhtc.py")}
    assert set(steps) == set(ROWS)
    for name, st in steps.items():
        want = ROWS[name]
        assert (st["qdisc"], st["free"]) == (0, 0), name
        assert [ident(f) for f in st["held"]] == [want]
        # refused with the same content as with another one, nothing changed
        assert (st["taken"], st["taken_other"]) == ("EEXIST", "EEXIST"), name
        assert st["unchanged"], name
        # without NLM_F_EXCL the same put writes over it
        assert st["overwrite"] == 0, name
        assert [ident(f) for f in st["overwritten"]] == [want]
        assert st["overwritten"] != st["held"], name
        # no head of the preference is left, and the key is free again
        assert (st["delete"], st["after_delete"], st["again"]) == (0, [], 0), name
        # flower refuses the same match under another handle
        flower = want[3] == "flower"
        assert st["same_match"] == ("EEXIST" if flower else 0), name
        assert st["beside"] == st["again_beside"] == 0, name
        assert len(st["handles"]) == (2 if flower else 3), name


def test_delete_by_key(logdir):
    "What a delete takes that names something else than what is there."
    jump, bias, mask = run(logdir, "delete", "delete", script="mhtc.py")
    want = {
        "no_filter_at_hook": "ENOENT",
        "wrong_kind": "EINVAL",
        "wrong_handle": "ENOENT",
        "wrong_protocol": "EINVAL",
        "no_protocol": 0,
        "wrong_pref": "ENOENT",
        "wrong_chain": "ENOENT",
        "right_kind": 0,
        "no_kind": 0,
        "no_handle": 0,
        "no_pref": 0,
    }
    for st in (jump, bias):
        own = ROWS[st["row"]][4]
        near = "0x%x" % (int(own, 16) + 2)
        assert {k: st[k] for k in want} == want, st["why"]
        for t, err in want.items():
            if t in ("no_filter_at_hook", "no_handle", "no_pref"):
                assert st["left"][t] == [], t
            else:
                left = [near] if err == 0 else [near, own]
                assert sorted(st["left"][t]) == sorted(left), t
    # the filter there has another mask than the row whose delete is sent
    assert [ident(f) for f in mask["held"]] == [ROWS["bias"]]
    # a mask of all bits is not in the dump
    assert mask["held"][0]["mask"] is None
    assert (mask["delete"], mask["left"]) == (0, [])


def test_head_of_a_group_in_a_dump(logdir):
    """One head for each chain and preference, in front of its filters and
    not repeated however many follow: kind, preference and protocol, handle
    0 and no options. It goes with the last filter. A fw group made without
    a filter is a head alone, and keeps another kind out like a filter."""
    (st,) = run(logdir, "heads", "heads", script="mhtc.py")
    assert st["peers_refused"] == []
    assert st["ingress"] == [
        [0, 17, "flower", 1, 1, True],
        [0, 18, "flower", 1, 127, True],
        [0, 19, "flower", 1, 127, True],
        [0, 22, "flower", 1, 1, True],
    ]
    assert st["egress"] == [
        [0, 20, "flower", 1, 1, True],
        [17, 20, "fw", 1, 1, True],
        [17, 23, "fw", 1, 1, True],
    ]
    assert {k: v for k, v in st["head"].items() if k != "ifindex"} == {
        "hook": "ingress",
        "chain": 0,
        "pref": 17,
        "protocol": 3,
        "kind": "flower",
        "handle": "0x0",
        "head": True,
    }
    assert st["egress_after"] == []
    assert st["ingress_after"] == [
        [0, 18, "flower", 1, 126, True],
        [0, 19, "flower", 1, 127, True],
    ]
    (empty,) = st["empty"]
    got = [empty[k] for k in ("chain", "pref", "kind", "handle", "head")]
    assert got == [0, 20, "fw", "0x0", True]
    assert (st["put_jump"], st["delete_jump"]) == ("EINVAL", "EINVAL")
    assert st["empty_after"] == st["empty"]


def test_delete_after_another_kind_came(logdir):
    """Another kind of filter took the place of a row, with its handle. A
    delete that names the row's kind is refused and so is a put, the filter
    stays. A delete without the kind takes it."""
    steps = run(logdir, "replaced", "replaced", script="mhtc.py")
    assert [st["row"] for st in steps] == list(ROWS)
    for st in steps:
        _, chain, pref, _, handle = ROWS[st["row"]]
        assert st["put"] == 0, st["why"]
        assert st["there"] == [[chain, pref, "matchall", handle]]
        assert (st["delete"], st["put_again"]) == ("EINVAL", "EINVAL"), st["why"]
        assert st["left"] == st["there"], st["row"]
        assert (st["free"], st["left_free"]) == (0, []), st["row"]


def test_u32_at_the_keys(logdir):
    """A u32 filter or one of its tables can have the handle of each row.
    The table that each u32 preference has by itself has that of the non-DF
    drop. All of them are read with their kind, and a delete and a put that
    name the row's kind are refused. Without the kind a delete takes them,
    but for the table made by itself, which nobody can delete."""
    steps = run(logdir, "u32", "u32", script="mhtc.py")
    assert [st["row"] for st in steps] == list(ROWS)
    for st in steps:
        name, handle = st["row"], ROWS[st["row"]][4]
        assert ["u32", handle] in st["there"], name
        assert ["u32", "0x80000000"] in st["there"], name
        assert {kind for kind, _ in st["there"]} == {"u32"}, name
        assert (st["delete"], st["put"]) == ("EINVAL", "EINVAL"), st["why"]
        assert st["left"] == st["there"], name
        if name == "nondf":
            assert (st["free"], st["left_free"]) == ("EINVAL", st["there"]), name
        else:
            assert (st["free"], st["left_free"]) == (0, []), name


def test_dump_of_a_hook(logdir):
    "Every chain and every key, mask and action of the rows is in one dump."
    (st,) = run(logdir, "dump", "dump", script="mhtc.py")
    assert [st[k] for k in ROWS] == [0] * 6
    assert (st["peers_refused"], st["ingress_peers"]) == ([], 254)
    proto = {"ifindex": st["egress"][0]["ifindex"], "protocol": 3, "head": False}

    def flower(name, keys, control, **kw):
        h, c, p, k, i = ROWS[name]
        act = {"kind": "gact" if name == "jump" else "skbedit", "control": control}
        if "mark" in kw:
            act["mark"] = kw.pop("mark")
        f = {"hook": h, "chain": c, "pref": p, "kind": k, "handle": i, "keys": keys}
        return {**proto, **f, **kw, "actions": [act]}

    def peer(i, v6):
        src = "fd00::1:%x" % i if v6 else "10.0.1.%d" % i
        full = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" if v6 else "255.255.255.255"
        return flower(
            "peer",
            [31, 32] if v6 else [27, 28],
            "0xffffffff",
            mark="0x%x/0xff000000" % ((0x80 + i) << 24),
            enc_src=[src, full],
            pref=19 if v6 else 18,
            handle="0x%x" % (0x60010000 + i),
        )

    def fw(name, mask):
        h, c, p, k, i = ROWS[name]
        f = {"hook": h, "chain": c, "pref": p, "kind": k, "handle": i, "mask": mask}
        return {**proto, **f, "actions": [{"kind": "gact", "control": "0x2"}]}

    assert st["ingress"] == [
        flower("marker", [], "0xffffffff", mark="0x80000000/0xff000000"),
        peer(1, False),
        peer(127, False),
        peer(1, True),
        peer(127, True),
        flower("clear", [], "0xffffffff", mark="0x0/0xff000000"),
    ]
    group = "01:00:00:00:00:00/01:00:00:00:00:00"
    ours = [f for f in st["egress"] if f["kind"] != "matchall"]
    assert ours == [
        # 0x20000000 is "go to chain", the chain is in the low bits
        flower("jump", [4, 5], "0x20000011", dst_mac=group),
        fw("bias", "0xff000000"),
        fw("nondf", "0x80000000"),
    ]
    other = [(f["chain"], f["pref"]) for f in st["egress"] if f["kind"] == "matchall"]
    assert sorted(other) == [(0, 5), (3, 5)]
    # one bare message with handle 0 per preference comes with the filters
    assert [h[1] for h in st["ingress_heads"]] == [17, 18, 19, 22]
    assert sorted(h[:2] for h in st["egress_heads"]) == [
        [0, 5],
        [0, 20],
        [3, 5],
        [17, 20],
        [17, 23],
    ]
    assert {h[3] for h in st["egress_heads"]} == {"0x0"}
    # a chain narrows the dump, clsact itself is no hook
    assert st["chain_0"] == [[0, 5], [0, 20]]
    assert st["chain_17"] == [[17, 20], [17, 23]]
    assert (st["chain_missing"], st["parent_clsact"]) == ([], [])


def test_qdisc_of_a_device(logdir):
    "A get and a dump of the qdisc, a create where one is, a put on each."
    steps = {s["step"]: s for s in run(logdir, "qdisc", "qdisc", script="mhtc.py")}
    # a dump of qdiscs that names a device: 7.0.14 and 7.1.8 hold those of
    # all devices, 7.4.0-rc4 only the device's
    release = tuple(int(n) for n in re.findall(r"\d+", os.uname().release)[:2])
    others = 0 if release >= (7, 4) else 1
    want = {
        # found: kind, blocks; create, create without NLM_F_EXCL, put
        "none": (None, None, 0, 0, 0),
        "clsact": ("clsact", [None, None], "EEXIST", 0, 0),
        "ingress": ("ingress", [None, None], "EEXIST", "EINVAL", 0),
        "shared": ("clsact", [7, 8], "EEXIST", 0, "ENOTSUP"),
    }
    assert set(steps) == set(want)
    for name, (kind, blocks, create, again, put) in want.items():
        st = steps[name]
        got = [(q["kind"], q["blocks"]) for q in st["found_get_answer"]]
        if kind:
            assert (st["found_get"], got) == (0, [(kind, blocks)]), name
        else:
            assert (st["found_get"], got) == ("ENOENT", []), name
        # without NLM_F_ECHO the get says that it went well and no more
        assert st["found_get_no_echo"] == st["found_get"], name
        assert st["found_get_no_echo_answer"] == [], name
        assert st["found_dump"]["answer"] == [0, False], name
        assert st["found_dump"]["other_devices"] == others, "%s on %s" % (
            name,
            os.uname().release,
        )
        dumped = [q for q in st["found_dump"]["own"] if q["parent"] == "0xfffffff1"]
        assert dumped == st["found_get_answer"], name
        assert (st["create"], st["create_not_excl"]) == (create, again), name
        assert [q["kind"] for q in st["then_get_answer"]] == [kind or "clsact"], name
        assert (st["put_jump"], st["delete_jump"]) == (put, put), name
    # a read by the device shows the block's filter, with the block's name
    assert steps["shared"]["egress"] == [[-1, "0x8", 5]]


def test_qdisc_that_is_gone(logdir):
    """A device that had a qdisc at the ingress place answers a get with
    success and no message, one that never had any with ENOENT."""
    steps = {s["step"]: s for s in run(logdir, "gone", "gone", script="mhtc.py")}
    want = {
        "never": "ENOENT",
        "clsact": 0,
        "clsact_new_device": "ENOENT",
        "ingress": 0,
        "ingress_new_device": "ENOENT",
    }
    assert {n: st["gone_get"] for n, st in steps.items()} == want
    for name, st in steps.items():
        assert st["gone_get_answer"] == [], name
        assert st["gone_get_no_echo"] == want[name], name
        at_place = [q for q in st["gone_dump"]["own"] if q["parent"] == "0xfffffff1"]
        assert (st["gone_dump"]["answer"], at_place) == ([0, False], []), name
        # the delete is told to all, the get of what is gone to nobody
        deleted = ["delq"] if name in ("clsact", "ingress") else []
        heard = [e["event"] for e in st["heard_before"]]
        assert [e for e in heard if e not in ("newc", "delc")] == deleted, name
        assert st["heard_get"] == [], name
        assert st["filters"] == [[], []], name
        # and the place is free for an exclusive create
        assert st["create"] == 0, name
        assert [q["kind"] for q in st["then_get_answer"]] == ["clsact"], name


def test_no_clsact_and_no_device(logdir):
    "A read finds nothing and says so without an error, a write is refused."
    qdisc, device = run(logdir, "missing", "missing", script="mhtc.py")
    for st, err, get in ((qdisc, "EINVAL", "ENOENT"), (device, "ENODEV", "ENODEV")):
        assert (st["read_ingress"], st["read_egress"]) == ([], []), st["step"]
        for name in ("marker", "bias", "jump"):
            assert st["put_" + name] == err, st["step"]
            assert st["delete_" + name] == err, st["step"]
        assert st["found_get"] == get, st["step"]
    assert device["create"] == "ENODEV"


def test_plain_ingress_qdisc_has_one_hook(logdir):
    "Puts at both hooks are accepted, and each hook reads as both together."
    (st,) = run(logdir, "tc-plain-ingress", "plain-ingress", script="mhtc.py")
    want = []
    for name in ("marker", "jump", "bias"):
        assert st[name] == 0
        want.append(ROWS[name][1:])
        for hook in ("ingress", "egress"):
            got = st["%s_after_%s" % (hook, name)]
            assert [ident(f)[1:] for f in got] == want, (name, hook)


def test_clsact_of_another_writer(logdir):
    "Its filter at preference 16 stays through the clear's put and delete."
    (st,) = run(logdir, "shared-clsact", "shared-clsact", script="mhtc.py")
    assert st["qdisc"] == "EEXIST"
    assert [st[k] for k in ("put", "put_egress", "delete", "delete_egress")] == [0] * 4
    assert st["both"] == [[16, "0x5e000164"], [22, "0x60040001"]]
    assert st["after"] == [[16, "0x5e000164"]]
    # the qdisc stays when its last filter goes
    assert [q["kind"] for q in st["emptied_get_answer"]] == ["clsact"]


def test_notifications(logdir):
    "What another socket hears, and what a device at a used index holds."
    (st,) = run(logdir, "events", "events", script="mhtc.py")

    def heard(name):
        # chains come and go beside their filters, by their own messages
        return [e for e in st["events"][name] if e["event"] not in ("newc", "delc")]

    def one(event, name):
        got = heard(name)
        assert len(got) == 1 and got[0]["event"] == event, got
        return got[0]

    for name in ("marker", "jump", "bias"):
        assert st["put_" + name] == 0
        e = one("newf", "put_" + name)
        assert (e["parent"], *(e[k] for k in ("chain", "pref", "kind", "handle"))) == (
            ROWS[name]
        )
        assert e["content"]
    assert (st["put_taken"], heard("put_taken")) == ("EEXIST", [])
    assert (st["delete_missing"], heard("delete_missing")) == ("ENOENT", [])
    assert one("newf", "overwrite")["handle"] == ROWS["jump"][4]
    assert one("delf", "delete_jump")["handle"] == ROWS["jump"][4]
    # two filters go with their preference, one message without a handle comes
    e = one("delf", "delete_no_handle")
    assert (e["handle"], e["content"]) == ("0x0", False)
    # a get is heard by all
    assert one("newq", "get_qdisc")["parent"] == "clsact"
    # the filters of a clsact go without a message of their own
    assert one("delq", "clsact_deleted")["parent"] == "clsact"
    assert st["after_new_clsact"] == [[], []]
    # a shared block's filter names the block and no device
    e = one("newf", "block_filter")
    assert (e["dev"], e["parent"]) == (-1, "0x8")
    assert heard("device_deleted") == []
    assert st["new_device_get"] == "ENOENT"
    assert (st["qdisc_new_device"], st["new_device_filters"]) == (0, [[], []])


def test_dump_behind_a_write(logdir):
    "The next dump shows a put and a delete, answered or only sent."
    steps = run(logdir, "look", "look", script="mhtc.py")
    assert [s["step"] for s in steps] == [
        "answered",
        "sent",
        "batch_answered",
        "batch_sent",
    ]
    for st in steps:
        assert (st["errno"], st["failed"]) == ([0], 0), st
        assert st["missed"] == {"put": 0, "delete": 0}, st
    # both other writers were at work all the time
    for a, b in zip(steps, steps[1:]):
        assert all(x < y for x, y in zip(a["rivals"], b["rivals"])), steps


def test_delete_without_the_chain(logdir):
    "It never reaches chain 17, and takes what chain 0 has at that key."
    bias, nondf = run(logdir, "no-chain", "no-chain", script="mhtc.py")
    jump = [0, 20, "0x60030001"]
    for st in (bias, nondf):
        _, chain, pref, _, handle = ROWS[st["row"]]
        row = [chain, pref, handle]
        assert st["delete"] == "ENOENT", st["why"]
        assert sorted(st["delete_left"]) == [jump, row]
        # the filter of somebody else goes, the row stays
        assert (st["put_other"], st["delete_other"]) == (0, 0)
        assert st["delete_other_left"] == [row]
    # without a handle too, the bias drop's delete takes the jump
    assert bias["delete_no_handle"] == 0
    assert bias["delete_no_handle_left"] == [[17, 20, "0x81000000"]]
    assert nondf["delete_no_handle"] == "ENOENT"


def test_action_changed_by_its_index(logdir):
    "The dump of the hook shows the new action, no filter event comes."
    peer, jump, bias = run(logdir, "action", "action", script="mhtc.py")
    for st, new in (
        (peer, {"kind": "skbedit", "control": "0xffffffff", "mark": "0x7/0xf"}),
        (jump, {"kind": "gact", "control": "0x0"}),
        (bias, {"kind": "gact", "control": "0x0"}),
    ):
        (before,), (after,) = st["before"], st["after"]
        assert st["change"] == [0, ""], st["row"]
        assert before["actions"] != [new]
        assert after == {**before, "actions": [new]}
        # RTM_NEWACTION
        assert st["heard"] == [48], st["row"]
        # a filter's action cannot be deleted by its index
        assert st["delete"][0] != 0, st["row"]
        assert st["after_delete"] == st["after"]


@pytest.mark.parametrize("devices,rows_each", [(100, True), (4000, False)])
def test_time_of_a_look(logdir, devices, rows_each):
    "Recorded: a get of the qdisc and a dump of both hooks, on many devices."
    name = "time-%d" % devices
    params = {"devices": devices, "rows_each": rows_each}
    (st,) = run(logdir, name, "time", script="mhtc.py", **params)
    assert st["qdiscs"] >= devices
    assert st["parsed_found"] == (6 * devices if rows_each else 0)
    logger.info("%s: %s ms parsed, %s ms bare", name, st["parsed_ms"], st["bare_ms"])


def test_mark_after_the_peer_markers_delete(logdir):
    "No frame carries the mark for long once the delete is answered."
    (st,) = run(logdir, "delay", "delay", script="mhtc.py")
    assert (st["put"], st["delete"]) == (0, 0)
    assert len(st["late_us"]) == 30 and not any(st["lost"])
    logger.info("last marked frame, us after the answer: %s", st["late_us"])
    assert max(st["late_us"]) < 1000000


TAKES_PROTODOWN = {"macvlan", "macvtap", "vxlan", "vxlan-external"}


def test_protodown_by_kind(logdir):
    "Which kinds of device take protodown, with and without a reason."
    res = run(logdir, "protodown", "protodown", script="mhport.py")
    there = {k: r for k, r in res.items() if "absent" not in r}
    logger.info("kinds not there: %s", sorted(set(res) - set(there)))
    assert {"veth", "dummy", "bridge", "bond", "vlan"} | TAKES_PROTODOWN <= set(there)
    for kind, r in there.items():
        took = [r["rc"], r["reason_rc"], r["off_rc"]]
        if kind in TAKES_PROTODOWN:
            assert took == [0, 0, 0], kind
            assert r["after"] == {"protodown": True, "carrier": 0}, kind
            assert r["off"] == {"protodown": False, "carrier": 1}, kind
        else:
            assert 0 not in took, kind
            assert "not supported" in r["err"], kind
            assert r["after"] == r["with_reason"] == r["off"] == r["before"], kind


def test_protodown_of_a_bond_member(logdir):
    "A bond member that refuses protodown, and one that takes it."
    res = run(logdir, "protodown-member", "protodown-member", script="mhport.py")
    up, held = {"protodown": False, "carrier": 1}, {"protodown": True, "carrier": 0}
    assert len(res["refused"]["refused"]) == 1
    assert (res["refused"]["bond"], res["refused"]["v0"]) == (1, up)
    assert res["refused"]["v1"] == up
    assert res["swapped"]["refused"] == []
    # the bond loses its only link, the far end of that link does not
    assert (res["taken"]["bond"], res["taken"]["m0"]) == (0, held)
    assert res["taken"]["far"] == up
    assert (res["down_up"]["bond"], res["down_up"]["m0"]) == (0, held)
    # recorded: whether the lower device's carrier comes through protodown
    for name, got in res["lower_flaps"].items():
        assert [st["protodown"] for st in got] == [True] * 5, name
        logger.info(
            "protodown on, carrier back after a flap of %s: %s",
            name,
            [st["carrier"] for st in got],
        )
    assert res["off"]["m0"] == up
    # another program's reason keeps it, and FRR's own is off then
    assert "active reasons" in res["one_off"]["refused"][0]
    assert res["one_off"]["m0"] == held
    assert res["both_off"]["refused"] == []
    assert (res["both_off"]["bond"], res["both_off"]["m0"]) == (1, up)


def test_member_held_down(logdir):
    "What a member that was set down survives, and what brings it up."
    res = run(logdir, "held", "held", script="mhport.py")
    up = {n: (st["up"], st["far_carrier"]) for n, st in res.items()}
    # a bond set down leaves its member and the far end alone
    assert up["bond_down"] == up["bond_up"] == (True, 1)
    for name in ("held", "bond_flap", "bridge_flap", "released"):
        assert up[name] == (False, 0), name
    assert up["enslaved"] == (True, 1)


HOSTS = {
    "backup-plain": {"host": "active-backup", "leaf": "plain"},
    "backup-bond": {"host": "active-backup", "leaf": "bond"},
    "lacp-fast": {"host": "802.3ad", "rate": "fast"},
    "lacp-slow": {"host": "802.3ad", "rate": "slow"},
    "lacp-fast-one-id": {"host": "802.3ad", "rate": "fast", "one_id": True},
    "lacp-slow-one-id": {"host": "802.3ad", "rate": "slow", "one_id": True},
}


@pytest.mark.parametrize("host", HOSTS)
def test_takeover(logdir, host):
    "The host when the link of one leaf goes and the other's comes. Times recorded."
    kind = HOSTS[host]
    res = run(logdir, "takeover-%s" % host, "takeover", script="mhport.py", **kind)
    for name, st in res.items():
        logger.info(
            "takeover %s %s: host's frames after %s ms, leaf's after %s ms, lost"
            " (first, last, rounds) %s and %s, all of the host's %s, ARP sent %s,"
            " arrived %s",
            host,
            name,
            st["host_ms"],
            st["leaf_ms"],
            st["host_lost"],
            st["leaf_lost"],
            st["host_lost_all"],
            st["arp_sent"],
            st["arp_ms"],
        )
    at = {n: (st["host_flows"], st["seen_from"]) for n, st in res.items()}
    one, two = ({"1": 8, "2": 0}, [1]), ({"1": 0, "2": 8}, [2])
    assert at["start"] == one
    # the far end of the port that is held has no carrier
    assert res["start"]["carrier"]["e2"] == 0
    assert at["takeover"] == two
    assert res["takeover"]["carrier"]["e1"] == 0
    # both links are up: the host stays, or has one bundle over both leaves
    both = ({"1": 4, "2": 4}, [1, 2])
    assert at["back"] == (both if kind.get("one_id") else two)
    assert at["return"] == one
    assert at["takeover_again"] == two
    limit = 10000 if kind["host"] == "802.3ad" else 2000
    for name in ("takeover", "return", "takeover_again"):
        assert res[name]["host_ms"] < limit, name
        assert res[name]["leaf_ms"] < limit, name


@pytest.mark.parametrize("leaf", ["bond", "plain"])
@pytest.mark.parametrize("state", ["blocking", "listening", "disabled"])
def test_bridge_state_of_a_port(logdir, state, leaf):
    "A port's bridge state set by hand, and what the port's link does to it."
    name = "state-%s-%s" % (state, leaf)
    res = run(logdir, name, "blocking", script="mhport.py", state=state, leaf=leaf)
    got = {n: st["state"] for n, st in res.items()}
    for n in ("set", "set_again", "set_third"):
        assert res[n]["refused"] == [], n
        assert got[n] == ("forwarding" if state == "blocking" else state), n
    for n in ("link_down", "set_without_link", "far_down", "port_down"):
        assert got[n] == "disabled", n
    for n in ("link_up", "far_up", "port_up"):
        assert got[n] == "forwarding", n
    if state != "disabled":
        assert len(res["set_without_link"]["refused"]) == 1
    assert len(res["set_under_stp"]["refused"]) == 1
    assert got["set_under_stp"] == "forwarding"


@pytest.mark.parametrize(
    "where,host,leaf",
    [
        ("b2", "802.3ad", "bond"),
        ("bm2", "802.3ad", "bond"),
        ("b2", "active-backup", "bond"),
        ("b2", "active-backup", "plain"),
    ],
)
def test_closed_port(logdir, where, host, leaf):
    "Everything dropped at both hooks of a leaf's port, or of its member."
    name = "closed-%s-%s-%s" % (where, host, leaf)
    kind = {"where": where, "host": host, "leaf": leaf}
    res = run(logdir, name, "closed", script="mhport.py", **kind)
    lacp = host == "802.3ad"
    before = {"1": 4, "2": 4} if lacp else {"1": 0, "2": 8}
    for n in ("open", "opened"):
        st = res[n]
        assert st["host_flows"] == before, n
        assert st["vlan_in"] == before["2"], n
        assert (st["vlan_out"], st["vlan_out_errno"]) == (1, 0), n
        assert (st["lldp_in_all"], st["lldp_in_lldp"], st["lldp_out"]) == (1, 1, 1), n
        assert st["learned"] >= before["2"], n
    st = res["closed"]
    assert st["carrier"]["e2"] == st["carrier"]["b2"] == 1
    assert (st["learned"], st["vlan_in"], st["vlan_out"]) == (0, 0, 0)
    assert st["vlan_out_errno"] == errno.ENOBUFS
    # a socket for all frames sits before the drop, one for a type behind it
    assert (st["lldp_in_all"], st["lldp_in_lldp"]) == (1, 0)
    # what the member sends does not meet the bond's drop
    assert st["lldp_out"] == (1 if (where, leaf) == ("b2", "bond") else 0)
    if where == "bm2":
        # LACP ends and the host goes to the other leaf with everything
        assert (st["bundle"], st["lacpdus"]["2"]) == (1, 0)
        assert (st["host_flows"], st["host_ms"] < 6000) == ({"1": 8, "2": 0}, True)
        logger.info("%s: in the bundle again after %s ms", name, res["opened"])
        return
    assert st["host_flows"] == {"1": before["1"], "2": 0}
    assert st["host_ms"] is None
    if lacp:
        assert st["bundle"] == 2
        assert st["lacpdus"]["2"] >= 4
    # it is open at once
    assert res["opened"]["host_ms"] < 500


@pytest.mark.parametrize("leaf", ["bond", "plain"])
def test_closed_port_after_its_link(logdir, leaf):
    "The port's link goes and comes back: it forwards for the bridge, not for tc."
    name = "closed-link-%s" % leaf
    res = run(logdir, name, "closed-link", script="mhport.py", leaf=leaf)
    assert res["seen"] and res["carrier"] and res["forwarding"]
    assert res["dropped"] and res["passes"]
    assert not res["closed_passed"]
    assert res["learned"] == [False, True]


def test_carrier_behind_an_unseen_loss(logdir):
    """The bonding driver has two answers when a bond comes up before its member.
    If it saw the member's loss, the carrier returns. If it did not, and picked
    the aggregator while the member was down, none is active: the bond stays
    without a carrier, with its member up and LACP settled, until the bond or
    the member goes down once more."""
    first, *others = run(logdir, "unseen-loss", "unseen-loss", script="mhport.py")
    assert (first["seen"], first["back"]) == (1, True)
    stuck = [st for st in others if not st["back"]]
    assert [(st["way"], st["healed"]) for st in stuck] == [
        ("member", True),
        ("bond", True),
    ]
    for st in stuck:
        assert st["seen"] == 0
        assert st["after"] == {"carrier": 0, "aggregator": False, "member": "UP"}


NATIVE, OPEN, SHUT = 1, 10, 20


def passing(names):
    return {"%s %s" % (kind, n) for kind in ("bc", "uc") for n in names}


@pytest.mark.parametrize("offload", [True, False], ids=["offload", "no-offload"])
@pytest.mark.parametrize("native", [False, True], ids=["closed", "open"])
def test_port_closed_unless_opened(logdir, native, offload):
    "One accepting row per open VLAN, at both hooks of a bond that is a trunk."
    name = "closed-vlans-%s-%s" % (native, offload)
    kind = {"native_open": native, "offload": offload}
    res = run(logdir, name, "closed-vlans", script="mhvlan.py", **kind)
    # a bond does not give up the offload of tags it sends
    assert [r[:2] for r in res["refused"]] == ([] if offload else [["es0", "txvlan"]])
    # the outer tag decides, and nothing else gets through
    tagged, rest = ["open", "open-shut"], ["untagged", "priority", "native-tagged"]
    got = passing(tagged + (rest + ["ad-open"] if native else []))
    assert set(res["in"]) == got
    for n in passing(["open-shut"]):
        assert [t[1] for t in res["in"][n]] == [OPEN, SHUT]
    learned = {(n, OPEN) for n in tagged}
    if native:
        learned |= {(n, NATIVE) for n in rest + ["ad-open"]}
    assert {tuple(r) for r in res["learned"]} == learned
    assert set(res["out"]) == passing(tagged + (["native"] if native else []))
    # VLAN devices on the port, and what needs no tag, share the rows
    assert res["in_v11"] == ["bc dev-open", "uc dev-open"]
    assert res["in_v21"] == []
    assert bool(res["in_v12"]) == native
    assert res["lldp_in"] == native
    own = {"dev11 on", "dev11 off"}
    if native:
        own |= {"sock untagged", "sock ad-open", "sock dev-ad", "lldp"}
    assert set(res["out_own"]) == own
    # a tag that a socket wrote into its frame is not seen as a VLAN's
    for n in ("sock open", "sock shut", "dev21 on", "dev21 off"):
        assert res["errno"][n] == errno.ENOBUFS, n
    assert res["lacp"]


def test_port_without_rows(logdir):
    "The same frames without a row: all of them pass."
    res = run(logdir, "open-vlans", "closed-vlans", script="mhvlan.py", rows=False)
    assert len(res["in"]) == 16 and len(res["out"]) == 10
    assert res["errno"] == {}
    assert "sock open" in res["out_own"]


def test_vlan_match_needs_the_type(logdir):
    "A VLAN ID put without the type of the frame is taken and not kept."
    res = run(logdir, "typeless", "typeless", script="mhvlan.py")
    assert res == {"with": [0, 10], "without": [0, None]}


@pytest.mark.parametrize("kind", ["own", "small", "none"])
def test_rows_of_many_vlans(logdir, kind):
    "4000 VLANs at both hooks of a port, in batches. The times are recorded."
    name = "many-%s" % kind
    res = run(logdir, name, "many", script="mhvlan.py", ports=1, kind=kind)
    assert res["errors"] == {}
    assert res["rows_read"] == 4002
    # a delete without a handle ends the preference and no other
    assert [[pref for pref, _ in hook] for hook in res["left"]] == [[18, 19]] * 2
    logger.info("%s: %s", name, {k: v for k, v in res.items() if k != "left"})


def test_rows_of_a_port_that_is_down(logdir):
    """The rows stay while a bond loses its carrier or is taken down, they are
    written and read there, and one delete a hook ends those of a preference."""
    res = run(logdir, "port-down", "port-down", script="mhvlan.py")
    rest = [[3, 3], [[5, 18, 19]] * 2]
    full = [[4003, 4003], [[5, 17, 18, 19]] * 2]
    back = res.pop("back")
    assert back == {"seen": True, "held": rest}
    for state, st in res.items():
        assert st["seen"], state
        assert st["kept"] == (rest if state == "UP" else full), state
        assert st.get("ended", [0, 0]) == [0, 0], state
        assert st["put"] == {} and st["held"] == full, state
        assert st["message"] == [0, 0] and st["after_message"] == rest, state
        assert st["command"] == [0, 0] and st["after_command"] == rest, state
        assert st["again"] == ["ENOENT"] * 2, state
        logger.info("%s: %s", state, {k: v for k, v in st.items() if k[-3:] == "_ms"})


@pytest.mark.parametrize("native", ["forwarder", "none"])
def test_drop_per_vlan_behind_the_mark(logdir, native):
    "The non-forwarder's drop of an all-active segment, one row per VLAN."
    name = "marked-%s" % native
    res = run(logdir, name, "marked", script="mhvlan.py", native=native)
    assert res["refused"] == []
    # known unicast from the fabric and everything from a local port pass
    want = {"uc %s %d" % (o, v) for o in ("p1", "p2", "o") for v in (10, 20, 100)}
    want |= {"bc local %d" % v for v in (10, 20, 100)}
    # peer 1 has sent its broadcast to the segment itself
    want |= {"bc %s %d" % (o, v) for o in ("p2", "o") for v in (10, 100)}
    if native == "none":
        want -= {"bc p2 100", "bc o 100"}
    assert set(res["came"]) == want


@pytest.mark.parametrize("first", ["broadcast", "lost", "lost-unknown"])
def test_switch_learns_anew(logdir, first):
    "The new leaf sends a frame of each remote host to the switch below."
    name = "announce-%s" % first
    res = run(logdir, name, "announce", script="mhswitch.py", first=first)
    assert res["before"] == {"old": 50, "new": 0, "h2": 0}
    assert res["after"] == {"old": 0, "new": 50, "h2": 0}
    lost = first != "broadcast"
    assert res["moved"] == 1000 - lost
    assert res["left"] == (1 if first == "lost" else 0)
    # one frame to all. The others go to the first one's address: without
    # that one they go to its old port, or everywhere
    one = [999 if lost else 1, not lost]
    assert res["seen"]["old"] == one
    for host in ("h1", "h2"):
        assert res["seen"][host] == ([0, False] if first == "lost" else one)
    logger.info("%s: sent in %s ms", name, res["sent_ms"])


def test_switch_without_the_protocols(logdir):
    "MVRP and spanning tree frames, and the old port's link."
    res = run(logdir, "signs", "signs", script="mhswitch.py")
    assert res.pop("link") == {"left": [0, 0]}
    assert len(res) == 4
    for name, st in res.items():
        want = {"left": [100, 100], "forwarded": {"old": 1, "h1": 1}}
        assert st == want, name


def test_frame_out_of_a_trunk_with_rows(logdir):
    "Which way a leaf gets a tagged frame out through the rows of its port."
    assert run(logdir, "send", "send", script="mhswitch.py") == {
        "socket 10": False,
        "socket 20": False,
        "bypass 10": [10],
        "bypass 20": [20],
        "redirect 10": [10],
        "redirect 20": False,
    }


def test_one_pair_for_all_ports(logdir):
    "The mark of a frame names its port, and the rows of the port still hold it."
    res = run(logdir, "pair", "pair", script="mhswitch.py")
    logger.info("10000 frames took %s ms", res.pop("ms"))
    want = {name: {} for name in ("no mark", "no filter", "port is gone")}
    for n in ("0", "1", "2"):
        want.update({"open " + n: {n: [10]}, "shut " + n: {}, "bare " + n: {}})
    want["another port"] = {"2": [10]}
    assert res == want


SIGNALS = {
    "sync-fast": {"signal": "sync", "rate": "fast"},
    "sync-slow-short": {"signal": "sync", "rate": "slow", "short": True},
    "down-fast": {"signal": "down", "rate": "fast"},
    "down-backup": {"signal": "down", "host": "active-backup", "links": 1},
}


@pytest.mark.parametrize("signal", SIGNALS)
def test_signal_to_the_host(logdir, signal):
    "All flows of a host go to the leaf whose links do not carry the signal."
    kind = SIGNALS[signal]
    res = run(logdir, "signal-%s" % signal, "change", script="mhsignal.py", **kind)
    assert res["start"]["host_ms"] is not None
    for name in ("planned", "failure"):
        (st,) = res[name]
        logger.info("signal %s, %s: %s", signal, name, st)
        # the slow rate alone takes much longer
        for way in ("host_ms", "leaf_ms"):
            assert st[way] is not None and st[way] < 10000, (name, way)
    up = [1, 1] if kind["signal"] == "sync" else [0, 1]
    assert res["planned"][0]["leaves_up"] == up
    # a leaf that comes back with the signal gets nothing
    for st in res["back"]:
        assert st["nowhere_ms"] == 0 and st["leaves_up"] == [1, 1]


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
