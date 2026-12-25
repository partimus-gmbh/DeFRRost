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

from handover_lab import (
    LO,
    MEMBERS,
    REFLECTORS,
    VLANS,
    handover,
    merge,
    paths,
    sessions,
    text,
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


def routes_since(tgen, mark):
    "{VNI: how many A-D per EVI routes rr1 has sent since the mark}."
    counts = dict.fromkeys(VLANS, 0)
    for update, _ in tgen.peers["peer1"].updates(LO["rr1"], mark):
        for route in update["announce"]:
            if route["type"] == wire.AD and route["etag"] == 0:
                counts[route["label1"]] += 1
    return counts
