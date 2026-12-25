# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two ways to give the leaves the settings of an election, for the same cases.

Configured edits the services tree: the leaves have to elect. ByHand takes the
segments out of the leaves and closes their ports with a filter for each VLAN,
as the RFCs elect with these settings: what the cases ask of the ports can be
seen without a leaf that elects.
"""

from lib.evpn_segment import no_segment_ok
from lib.mgmt_edit import edits_ok

import election_lab as lab
from election_lab import ONE, PAIR, PREFERENCE, TWO, VLANS, VNI

SERVICE = "/frr-services:services/vpls[name='bd%d']"
EVI = SERVICE + "/domain[name='dc']/evpn/evi"


class Driver:
    "What the settings of both leaves are, and what the RFCs say to them."

    def __init__(self, tgen):
        self.tgen = tgen
        self.election = {
            (name, segment): {"preference": PREFERENCE[segment][name]}
            for name in PAIR
            for segment in (ONE, TWO)
        }
        self.numbers = {name: {} for name in PAIR}
        self.ranges = ()
        self.peer = {}

    def elect(self, name, segment=ONE, algorithm=None, preference=None):
        "The algorithm (None: unset) and the preference of the segment at a leaf."
        self.election[(name, segment)] = {
            "algorithm": algorithm,
            "preference": PREFERENCE[segment][name]
            if preference is None
            else preference,
        }
        self.apply_election(name, segment)

    def lowest(self, *ranges):
        "The ranges (first, last) of ONE with the lowest preference, at both leaves."
        self.ranges = ranges
        for name in PAIR:
            self.apply_election(name, ONE)

    def number(self, name, numbers):
        "{VLAN: V} at a leaf, the VLANs that are not there have their VLAN ID."
        self.numbers[name] = numbers
        self.apply_numbers(name)

    def hears(self, route, *communities):
        "The peer has one route, of a member that says communities."
        self.peer = {route["originator"]: list(communities)} if route else {}
        lab.announce(self.tgen, *(lab.member(route["route"]) if route else []))
        self.apply_peer()

    def members(self, segment):
        out = {
            name: lab.own_say(name, segment, **self.election[(name, segment)])
            for name in PAIR
        }
        return {**out, **self.peer} if segment is ONE else out

    def want(self):
        out = {}
        for segment in (ONE, TWO):
            ranges = self.ranges if segment is ONE else ()
            out.update(
                lab.elected(self.members(segment), segment, self.numbers, ranges)
            )
        return out

    def elected(self, what, limit=lab.SOON):
        "The ports let out what the RFCs say to the settings."
        lab.opened(self.tgen, self.want(), what, limit)


class Configured(Driver):
    "The leaves elect."

    def apply_election(self, name, segment):
        mine = dict(self.election[(name, segment)])
        settings = {"preference": mine["preference"]}
        if mine.get("algorithm"):
            settings["algorithm"] = mine["algorithm"]
        if segment is ONE and self.ranges:
            settings["evi-range"] = [{"start": a, "end": b} for a, b in self.ranges]
        lab.edit_segment(self.tgen.gears[name], segment, **settings)

    def apply_numbers(self, name):
        edits = []
        for vlan in VLANS:
            number = self.numbers[name].get(vlan)
            path = EVI % vlan
            if number is None:
                edits.append(("remove", path, None))
            else:
                edits.append(("merge", path, {"frr-services:evi": number}))
        edits_ok(self.tgen.gears[name], edits)

    def apply_peer(self):
        pass

    def end(self):
        "All settings are unset again."
        lab.announce(self.tgen)
        for name in PAIR:
            for segment in (ONE, TWO):
                lab.edit_segment(self.tgen.gears[name], segment)
            if self.numbers[name]:
                self.number(name, {})


class ByHand(Driver):
    "Filters in place of the leaves' election."

    def __init__(self, tgen):
        super().__init__(tgen)
        for name in PAIR:
            for segment in (ONE, TWO):
                no_segment_ok(tgen.gears[name], segment.port)
                lab.run(
                    tgen.gears[name], "tc qdisc replace dev %s clsact" % segment.port
                )
        self.close()

    def close(self):
        "Each port drops the VLANs that are not its leaf's."
        want = self.want()
        for name in PAIR:
            for segment in (ONE, TWO):
                leaf, dev = self.tgen.gears[name], segment.port
                leaf.run("tc filter del dev %s egress" % dev)
                for vlan in sorted(lab.ALL - want[(name, segment.host)]):
                    lab.run(
                        leaf,
                        "tc filter add dev %s egress pref 1 protocol 802.1Q flower"
                        " vlan_id %d action drop" % (dev, vlan),
                    )

    def apply_election(self, name, segment):
        self.close()

    def apply_numbers(self, name):
        self.close()

    def apply_peer(self):
        self.close()

    def end(self):
        lab.announce(self.tgen)
        for name in PAIR:
            for segment in (ONE, TWO):
                lab.run(
                    self.tgen.gears[name], "tc qdisc del dev %s clsact" % segment.port
                )
                lab.edit_segment(self.tgen.gears[name], segment)


def numbers(first):
    "V for each VLAN: first and up, none of them the VLAN or the VNI."
    out = {vlan: first + at for at, vlan in enumerate(VLANS)}
    assert not set(out.values()) & (set(VLANS) | set(VNI.values()))
    return out
