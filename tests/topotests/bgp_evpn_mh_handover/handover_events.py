# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What moves a VLAN from one leaf of handover_lab.py to another, and what the leaves
say of it: a preference, a daemon that stands, ends or starts, a question.
"""

import signal

from lib import evpn_wire as wire
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edit_ok, edits_ok

from handover_lab import (
    ASN,
    ESI,
    ES_PORT,
    LO,
    MEMBERS,
    NODE,
    REFLECTORS,
    VLANS,
    announce,
    handover,
    member,
    merge,
    paths,
    run,
    says,
    sessions,
    text,
    way_to_node,
    within,
)

PREFERENCE = {"leaf1": 300, "leaf2": 200, "leaf3": 100}
# a question and its answer, by bgpd with a sanitizer, in seconds
ONE_HANDOVER = 1.0
# the wait for a member that went, beside that
GONE = 3.0


def prefer(leaf, preference):
    merge(leaf, **{"df-election": {"preference": preference}})


def says_open(tgen, name):
    "A check: the leaf name says of each VLAN that it is open, the others closed."

    def check():
        for vni in VLANS:
            for leaf in MEMBERS:
                shown = handover(tgen.gears[leaf], vni) or {}
                got = shown.get("says", {}).get("primary")
                if got != (leaf == name):
                    return "%s says %s of VNI %d" % (leaf, got, vni)
        return None

    return check


def heard(tgen):
    "A check: each leaf has the words of both others over both reflectors."

    def check():
        for name in MEMBERS:
            for other in MEMBERS:
                if name == other:
                    continue
                found = paths(tgen.gears[name], VLANS[-1], LO[other])
                if len(found) != len(REFLECTORS):
                    return "%s has %d paths of %s" % (name, len(found), other)
        return None

    return check


def leaf1_forwards(tgen):
    "All daemons run, all is as configured, and leaf1 has all VLANs."
    for name, daemon in sorted(tgen.ended):
        begin(tgen, name, daemon)
    for name, preference in PREFERENCE.items():
        prefer(tgen.gears[name], preference)
    within(90, sessions(tgen), "the sessions of the reflectors")
    within(60, heard(tgen), "each leaf hears the others")
    within(60, says_open(tgen, "leaf1"), "leaf1 has the VLANs")


class Held:
    "These daemons of the leaf stand during the with block."

    def __init__(self, leaf, *daemons):
        self.leaf = leaf
        self.pids = ["/var/run/frr/%s.pid" % daemon for daemon in daemons]

    def __enter__(self):
        for pid in self.pids:
            assert self.leaf.signal_locked_pidfile(pid, signal.SIGSTOP)
        return self

    def __exit__(self, *_):
        for pid in self.pids:
            assert self.leaf.signal_locked_pidfile(pid, signal.SIGCONT)


class Unseen:
    """A filter of somebody else lets every frame pass at the segment of the leaf, in front
    of FRR's. What the leaf closes stays open during the with block, and it knows that.
    """

    def __init__(self, leaf):
        self.leaf = leaf
        self.rules = [
            "dev %s %s pref 1 protocol all matchall" % (ES_PORT, hook)
            for hook in ("ingress", "egress")
        ]

    def __enter__(self):
        for rule in self.rules:
            run(self.leaf, "tc filter add %s action ok" % rule)
        return self

    def __exit__(self, *_):
        for rule in self.rules:
            run(self.leaf, "tc filter del %s" % rule)


def end(tgen, name, *daemons):
    assert not kill_router_daemons(tgen, name, list(daemons), save_config=False)
    tgen.ended.update((name, daemon) for daemon in daemons)


def begin(tgen, name, *daemons):
    "Start those of the daemons that end() has ended."
    ended = [daemon for daemon in daemons if (name, daemon) in tgen.ended]
    if ended:
        assert not start_router_daemons(tgen, name, ended)
        tgen.ended.difference_update((name, daemon) for daemon in ended)


def questions(leaf):
    "{VNI: the question the leaf asks now, or None}."
    asked = {}
    for vni in VLANS:
        said = (handover(leaf, vni) or {}).get("says", {}).get("question")
        # without a count it only names the EVI
        asked[vni] = None if said in (None, text(vni << 24)) else said
    return asked


def asks(leaf):
    "A check: the leaf asks for each VLAN."

    def check():
        silent = [vni for vni, asked in questions(leaf).items() if asked is None]
        return "%s does not ask for %s" % (leaf.name, silent) if silent else None

    return check


INSTANCES = "/frr-bgp:bgp/all-instances"
DEFAULT_BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"


def graceful(leaf, on):
    "bgpd of the leaf restarts gracefully, or as it does without a setting."
    if on:
        restart = {"mode": "restarter", "preserve-forwarding-state": True}
        content = {"frr-bgp:bgp": {"all-instances": {"graceful-restart": restart}}}
        edit_ok(leaf, "merge", "/frr-bgp:bgp", content)
        return
    for name in ("mode", "preserve-forwarding-state"):
        edit_ok(leaf, "remove", "%s/graceful-restart/%s" % (INSTANCES, name))


class AbsentNeighbor:
    "The leaf has one more neighbor during the with block, and nobody has its address."

    ADDRESS = "10.0.0.99"

    def __init__(self, leaf):
        self.leaf = leaf

    def __enter__(self):
        neighbor = {"address": self.ADDRESS, "remote-as": 65000}
        content = {"frr-bgp:bgp": {"neighbor": [neighbor]}}
        edits_ok(self.leaf, [("merge", DEFAULT_BGP, content)])
        return self

    def __exit__(self, *_):
        path = "%s/neighbor[address='%s']" % (DEFAULT_BGP, self.ADDRESS)
        edits_ok(self.leaf, [("remove", path, None)])


def said_of_segment(tgen, name, mark):
    """What rr1 passed on of the leaf's segment since the mark, in the order of time:
    (when, "es", (algorithm, preference)), (when, "per-es", single-active or not),
    (when, "per-evi", (VNI, flags of the Layer 2 Attributes)). The last is None for a
    route that went."""
    found = []
    for update, message in tgen.peers["peer1"].updates(LO["rr1"], mark):
        when = message["time"]
        communities = {}
        if 16 in update["attrs"]:
            for value in wire.ext_communities(update["attrs"][16][1]):
                communities[value[:2]] = value
        for route in update["withdraw"]:
            if route["type"] == wire.ES and route["originator"] == LO[name]:
                found.append((when, "es", None))
        for route in update["announce"]:
            if route["type"] not in (wire.ES, wire.AD) or route["esi"] != ESI:
                continue
            if update["nexthop"] != LO[name]:
                continue
            if route["type"] == wire.ES:
                election = communities.get(b"\x06\x06", bytes(8))
                preference = int.from_bytes(election[6:8], "big")
                found.append((when, "es", (election[2] & 0x1F, preference)))
            elif route["etag"] == wire.MAX_ET:
                found.append((when, "per-es", bool(communities[b"\x06\x01"][2] & 1)))
            else:
                flags = communities.get(b"\x06\x04", bytes(8))[2:4]
                vni = route["label1"]
                found.append((when, "per-evi", (vni, int.from_bytes(flags, "big"))))
    return found


class WordsOfVlans:
    """What rr1 passes on of the leaf's A-D per EVI routes from now on. A withdrawal has no
    label, so the RD of each VLAN is read here, while the routes are there."""

    def __init__(self, tgen, name):
        self.tgen, self.name = tgen, name
        self.rds = {}
        for vlan in VLANS:
            for leaf in MEMBERS:
                if leaf != name:
                    for _, rd in paths(tgen.gears[leaf], vlan, LO[name]):
                        self.rds[rd] = vlan
        assert sorted(set(self.rds.values())) == list(VLANS), self.rds
        self.mark = tgen.peers["peer1"].mark(LO["rr1"])

    def so_far(self):
        '{VLAN: [(when, "open", "closed", "goodbye" or "gone")]}, in the order of time.'
        found = {vlan: [] for vlan in VLANS}
        for update, message in self.tgen.peers["peer1"].updates(LO["rr1"], self.mark):
            for route in update["withdraw"]:
                if self._is_one(route):
                    found[self.rds[route["rd"]]].append((message["time"], "gone"))
            for route in update["announce"]:
                if self._is_one(route):
                    values = wire.ext_communities(update["attrs"][16][1])
                    word = (message["time"], self._word(values))
                    found[self.rds[route["rd"]]].append(word)
        return found

    def _is_one(self, route):
        if route["type"] != wire.AD or route["etag"] or route["esi"] != ESI:
            return False
        return route["rd"] in self.rds

    @staticmethod
    def _word(values):
        if any(value[:2] == b"\x8d\x03" for value in values):
            return "goodbye"
        flags = [value[3] for value in values if value[:2] == b"\x06\x04"]
        return "open" if flags and flags[0] & 2 else "closed"


def sros(preference, algorithm=2):
    """NODE as a member that says no word of a handover, as SR OS does: its Ethernet
    Segment route and its Ethernet A-D routes."""
    esi = wire.esi_bytes(ESI)
    rd = NODE + ":7"
    es_import = wire.es_import_ec(":".join("%02x" % octet for octet in esi[1:7]))
    segment_route = {
        "rd": rd,
        "nlri": wire.type4_nlri(rd, esi, NODE).hex(),
        "ecom": (es_import + wire.df_election_ec(algorithm, preference)).hex(),
        "nexthop": NODE,
    }
    targets = b"".join(wire.rt_ec(ASN, vni) for vni in VLANS)
    label = wire.encap_ec() + wire.esi_label_ec(single_active=True)
    per_es = {
        "rd": rd,
        "nlri": wire.type1_nlri(rd, esi, wire.MAX_ET, 0).hex(),
        "ecom": (targets + label).hex(),
        "nexthop": NODE,
    }
    return [segment_route, per_es] + [says(v, wire.l2_attr_ec()) for v in VLANS]


class Unmarked:
    """The segment has NODE as a member during the with block, that says no word of a
    handover. It forwards nothing."""

    def __init__(self, tgen, *said):
        self.tgen, self.said = tgen, said

    def __enter__(self):
        for name in MEMBERS:
            way_to_node(self.tgen.gears[name], True)
        self.says(*self.said)
        for name in MEMBERS:
            leaf = self.tgen.gears[name]
            within(
                20,
                lambda at=leaf: None if member(at, VLANS[0], NODE) else "not there",
                "%s has the node as a member" % name,
            )
        return self

    def says(self, *said):
        for name in self.tgen.peers:
            announce(self.tgen, name, *sros(*said))

    def __exit__(self, *_):
        for name in self.tgen.peers:
            announce(self.tgen, name)
        for name in MEMBERS:
            self.tgen.gears[name].run("ip route del %s/32" % NODE)


def routes_since(tgen, mark):
    "{VNI: how many A-D per EVI routes rr1 has sent since the mark}."
    counts = dict.fromkeys(VLANS, 0)
    for update, _ in tgen.peers["peer1"].updates(LO["rr1"], mark):
        for route in update["announce"]:
            if route["type"] == wire.AD and route["etag"] == 0:
                counts[route["label1"]] += 1
    return counts
