# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Who sets the mode of the segment for the cases of mode_cases.py.

Configured gives the leaves their settings and leaves the rest to FRR. ByHand
has no segment in FRR: it writes tc filters at the two ports, as a leaf with
these settings has to, and is told of each event. It shows that the cases can
be passed, and what they see when a port is wrong.
"""

import json

from mode_lab import (
    ESI,
    LO,
    PREFERENCE,
    TRUNK,
    VLANS,
    bgp_segment,
    configure,
    log_lines,
    members_are,
    no_segment,
    run,
    within,
    zebra_segment,
)
from downstream import ES_PORT
from numbered_frames import NOBODY

BOTH = tuple(TRUNK)


class Configured:
    "The settings of the segment at each leaf, by one commit for each change."

    # the lines of the log for a mismatch that begins and ends
    LINES = 2

    def __init__(self, tgen, **always):
        """always: settings each start has. A port that is no bond has no segment
        without a mode that closes it."""
        self.tgen = tgen
        self.always = always
        self.settings = {}

    def begin(self, **settings):
        "Both leaves get the segment, and nothing is waited for."
        self.settings = {name: {**self.always, **settings} for name in BOTH}
        for name in BOTH:
            self.write(name)

    def start(self, **settings):
        "Both leaves have the segment, without settings all-active with leaf1 as forwarder."
        self.begin(**settings)
        for name, other in (BOTH, BOTH[::-1]):
            within(60, members_are(self.tgen, name, LO[other]), "the members")

    def write(self, name):
        configure(self.tgen.gears[name], **self.settings[name])

    def set(self, name, **settings):
        "More settings for the entry of the leaf. None: it is unset."
        self.settings[name].update(settings)
        self.settings[name] = {
            k: v for k, v in self.settings[name].items() if v is not None
        }
        self.write(name)

    def delete(self, name):
        no_segment(self.tgen.gears[name])

    def event(self, name, what):
        "FRR sees it by itself."

    def tells_mismatch(self, name, others):
        """The leaf says that others have another mode (True), or that all agree:
        in the show, in the list and in the log."""
        leaf = self.tgen.gears[name]

        def check():
            out = leaf.vtysh_cmd("show bgp l2vpn evpn es json", isjson=True)
            listed = [bool(e.get("mismatch")) for e in out if e.get("esi") == ESI]
            shown = bool(bgp_segment(leaf).get("mismatch"))
            if listed == [others] and shown == others:
                return None
            return "%s: mismatch in the list %s, in the segment %s" % (
                name,
                listed,
                shown,
            )

        within(10, check, "what %s says of the modes" % name)

    def tells_locked(self, name, locked):
        "zebra of the leaf says whether the port waits for bgpd."

        def check():
            shown = zebra_segment(self.tgen.gears[name]).get("portLocked")
            return None if shown == locked else "%s: portLocked %s" % (name, shown)

        within(10, check, "what %s says of the port" % name)

    def warnings(self, name):
        "How often bgpd of the leaf wrote of a mismatch of the segment."
        return len(log_lines(self.tgen.gears[name], ESI, "mismatch"))

    def withdrawn(self, name):
        "leaf3 has no route of the leaf for the segment."
        leaf3 = self.tgen.gears["leaf3"]

        def check():
            left = [
                kind
                for kind in ("es", "ead")
                if '"ip":"%s"' % LO[name]
                in json.dumps(
                    leaf3.vtysh_cmd(
                        "show bgp l2vpn evpn route detail type %s json" % kind,
                        isjson=True,
                    ),
                    separators=(",", ":"),
                )
            ]
            return "leaf3 has routes of %s: %s" % (name, left) if left else None

        within(10, check, "the routes of %s go" % name)


class ByHand:
    """The filters of both ports, from the settings and the events. What a leaf
    says about itself is not here: these parts of a case pass at once."""

    LINES = 0
    # pref: the closed VLANs are above 100, one for each
    RETURNED, FLOODED, UNKNOWN = 11, 12, 13
    MARK = 7

    def __init__(self, tgen):
        self.tgen = tgen
        self.settings = {}
        self.away = {}
        self.filters = {name: set() for name in BOTH}

    def start(self):
        self.settings = {name: {} for name in BOTH}
        self.away = {name: set() for name in BOTH}
        for name, other in (BOTH, BOTH[::-1]):
            leaf = self.tgen.gears[name]
            no_segment(leaf)
            run(leaf, "tc qdisc replace dev %s clsact" % ES_PORT)
            # what comes from the other leaf has a mark
            run(
                leaf,
                "tc qdisc replace dev %s-eth0 clsact" % name,
                "tc filter replace dev %s-eth0 ingress pref 1 handle 1 protocol ip"
                " flower src_ip %s ip_proto udp dst_port 4789 action skbedit mark %d"
                % (name, LO[other], self.MARK),
            )
        self.apply()

    def set(self, name, **settings):
        self.settings[name].update(settings)
        self.apply()

    def delete(self, name):
        "An ordinary port is left."
        self.settings[name] = None
        self.apply()

    def event(self, name, what):
        """The leaf "ends" or "starts" with a reason, a word of the case: it is a
        member when none is left."""
        action, reason = what.split(" ", 1)
        if action == "ends":
            self.away[name].add(reason)
        else:
            self.away[name].discard(reason)
        self.apply()

    def tells_mismatch(self, name, others):
        pass

    def tells_locked(self, name, locked):
        pass

    def warnings(self, name):
        return 0

    def withdrawn(self, name):
        pass

    def mode(self, name):
        return (self.settings[name] or {}).get("mode") or "all-active"

    def wanted(self, name):
        "The filters of the port, by their pref."
        mine = self.settings[name]
        if mine is None:
            return set()
        members = [
            n
            for n in BOTH
            if self.settings[n] is not None
            and self.settings[n].get("admin_state") != "disable"
            and not self.away[n]
        ]
        single = self.mode(name) == "single-active"
        differ = len({self.mode(n) for n in members} | {self.mode(name)}) > 1
        preference = {
            n: (self.settings[n] or {}).get("preference") or PREFERENCE[n] for n in BOTH
        }
        forwards = members and max(members, key=preference.get) == name
        whole = {100 + vlan for vlan in VLANS}
        if mine.get("admin_state") == "disable" or differ:
            return whole
        if single:
            return set() if forwards else whole
        return (
            {self.RETURNED} if forwards else {self.RETURNED, self.FLOODED, self.UNKNOWN}
        )

    def _filter(self, name, action, pref):
        match = {
            self.RETURNED: "all handle %d fw" % self.MARK,
            self.FLOODED: "all flower dst_mac 01:00:00:00:00:00/01:00:00:00:00:00",
            self.UNKNOWN: "all flower dst_mac %s" % NOBODY,
        }.get(pref, "802.1q flower vlan_id %d" % (pref - 100))
        for hook in ("ingress", "egress") if pref > 100 else ("egress",):
            command = "tc filter %s dev %s %s pref %d" % (action, ES_PORT, hook, pref)
            if action == "add":
                command += " protocol %s action drop" % match
            run(self.tgen.gears[name], command)

    def apply(self):
        "Close at both leaves first, then open."
        want = {name: self.wanted(name) for name in BOTH}
        for name in BOTH:
            for pref in sorted(want[name] - self.filters[name]):
                self._filter(name, "add", pref)
        for name in BOTH:
            for pref in sorted(self.filters[name] - want[name]):
                self._filter(name, "del", pref)
        self.filters = want
