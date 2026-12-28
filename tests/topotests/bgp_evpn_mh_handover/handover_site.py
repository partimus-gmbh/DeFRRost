# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
leaf1 and leaf2 of handover_lab.py share the VLANs of the segment. leaf3 has no link to
the switch, and so no part in it. The higher preference has the VLANs up to a number and
the lower one those from there on, so a new order of the two moves each VLAN, half of
them in each direction.
"""

from lib.evpn_df_election import AC_DF, HIGHEST, HRW, LOWEST, MODULO, elect, say
from lib.mgmt_edit import edits_ok

from handover_events import begin
from handover_lab import (
    ES_PORT,
    ESI,
    LO,
    SEGMENT,
    VLANS,
    handover,
    lab,
    run,
    sessions,
    within,
)

PAIR = ("leaf1", "leaf2")
PREFERENCE = {"leaf1": 300, "leaf2": 200}
ALGORITHMS = {
    "preference": HIGHEST,
    "lowest-preference": LOWEST,
    "modulo": MODULO,
    "hrw": HRW,
}


def lab_of_two(request, *daemons):
    "For a fixture tgen, see lab()."
    for tgen in lab(request, *daemons):
        run(tgen.gears["leaf3"], "ip link set leaf3-eth1 down")
        yield tgen


class Site:
    "The settings of the two leaves, and who forwards by them."

    def __init__(self, tgen, vlans=VLANS):
        self.tgen, self.vlans = tgen, vlans
        # in the upper half the lowest preference wins
        self.lowest = (vlans[len(vlans) // 2], vlans[-1])
        self.shared = {
            "evi_range": [{"start": self.lowest[0], "end": self.lowest[1]}],
        }
        self.election = {}

    def set(self, name, **election):
        "The election of the leaf is this one, with nothing left of the one before."
        settings = {"preference": PREFERENCE[name]}
        settings.update((k.replace("_", "-"), v) for k, v in election.items())
        self.election[name] = settings
        entry = {
            "name": ES_PORT,
            "esi": ESI,
            "interface": ES_PORT,
            "mode": "single-active",
            "df-election": settings,
        }
        data = {"frr-services:ethernet-segment": [entry]}
        edits_ok(self.tgen.gears[name], [("replace", SEGMENT, data)])

    def want(self, vlans=None):
        "{VLAN: leaf} by the RFCs, with both leaves there."
        members = []
        for name, mine in self.election.items():
            algorithm = ALGORITHMS[mine.get("algorithm", "preference")]
            members.append((LO[name], [say(algorithm, AC_DF, mine["preference"])]))
        names = {LO[name]: name for name in PAIR}
        ranges = "evi-range" in self.election["leaf1"]
        out = {}
        for vlan in vlans or self.vlans:
            lowest = ranges and self.lowest[0] <= vlan <= self.lowest[1]
            out[vlan] = names[elect(members, ESI, vlan, lowest)[1]]
        return out

    def share(self):
        "All daemons and links are up, and each leaf has one half of the VLANs."
        for name in PAIR:
            for number in (0, 1):
                link = "ip link set %s-eth%d up" % (name, number)
                run(self.tgen.gears[name], link)
        for name, daemon in sorted(self.tgen.ended, reverse=True):
            begin(self.tgen, name, daemon)
        for name in PAIR:
            self.set(name, **self.shared)
        want = self.want()
        half = len(self.vlans) // 2
        assert list(want.values()) == ["leaf1"] * half + ["leaf2"] * half, want
        within(90, sessions(self.tgen), "the sessions of the reflectors")

    def says(self, want):
        "A check: each leaf says of its VLANs that they are open, and of the others not."

        def check():
            for vlan, forwarder in want.items():
                for name in PAIR:
                    shown = handover(self.tgen.gears[name], vlan) or {}
                    got = shown.get("says", {}).get("primary")
                    if got != (name == forwarder):
                        return "%s says %s of VNI %d" % (name, got, vlan)
            return None

        return check
