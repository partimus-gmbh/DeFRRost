# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Who closes and opens a VLAN for the cases of hosts_cases.py.

Configured gives the leaves their settings and leaves the rest to FRR. ByHand
does what a leaf with these settings has to do to its hosts: a port that is
closed somewhere has no segment in FRR, but tc filters, and the rows of its
closed VLANs are deleted. An all-active port is FRR's own. It shows that the
cases can be passed, and with rows_go=False what they see when a port is closed
and nobody ends the hosts behind it.
"""

import os

import mode_drivers
from downstream import ES_PORT, run
from mode_drivers import BOTH
from mode_lab import PREFERENCE, VLANS, configure, no_segment, within

from hosts_lab import rows

# a filter of somebody else in front of those of the leaf
FOREIGN = (
    "tc filter %s dev " + ES_PORT + " %s pref 1 protocol all flower"
    " src_mac 02:bb:00:00:00:01 action pass"
)


class Configured(mode_drivers.Configured):
    "FRR sees and does it all by itself."

    # zebra says of a host what it does with it
    TELLS = True

    def lowest(self, vlan):
        """The lowest preference forwards the VLAN: it moves to leaf2. The leaf
        that loses it hears of it first."""
        for name in BOTH:
            self.set(name, df_election={"evi-range": [{"start": vlan, "end": vlan}]})

    def set_again(self, name, mode):
        "The entry that was deleted is back, with the mode."
        self.settings[name] = {"mode": mode} if mode else {}
        self.write(name)

    def looks(self, name):
        "A row came to the port of the leaf."

    def foreign(self, name, there):
        "Somebody else's filters stand in front of those of the leaf."
        foreign(self.tgen.gears[name], there)

    def end(self):
        for name in BOTH:
            foreign(self.tgen.gears[name], False)
            no_segment(self.tgen.gears[name])


class ByHand:
    TELLS = False

    def __init__(self, tgen, rows_go=True):
        self.tgen = tgen
        self.rows_go = rows_go
        self.settings = {}
        self.away = {}
        self.low = set()
        self.blind = set()
        self.filters = {name: set() for name in BOTH}
        self.has_segment = {name: None for name in BOTH}

    #
    # what a case says
    #

    def start(self):
        self.settings = {name: {} for name in BOTH}
        self.away = {name: set() for name in BOTH}
        self.low = set()
        self.blind = set()
        self.apply()

    def set(self, name, **settings):
        self.settings[name].update(settings)
        self.apply()

    def delete(self, name):
        self.settings[name] = None
        self.apply()

    def set_again(self, name, mode):
        self.settings[name] = {"mode": mode} if mode else {}
        self.apply()

    def lowest(self, vlan):
        self.low.add(vlan)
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

    def looks(self, name):
        self.unlearn(name)

    def foreign(self, name, there):
        foreign(self.tgen.gears[name], there)
        if there:
            self.blind.add(name)
        else:
            self.blind.discard(name)
            self.unlearn(name)

    def end(self):
        for name in BOTH:
            self.settings[name] = None
        self.blind = set()
        self.apply()
        for name in BOTH:
            self.tgen.gears[name].run("tc qdisc del dev %s clsact" % ES_PORT)

    #
    # what a leaf does
    #

    def mode(self, name):
        return (self.settings[name] or {}).get("mode") or "all-active"

    def preference(self, name):
        return (self.settings[name] or {}).get("preference") or PREFERENCE[name]

    def closed(self, name):
        "The VLANs that are closed at the leaf."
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
        if mine.get("admin_state") == "disable":
            return set(VLANS)
        if len({self.mode(n) for n in members} | {self.mode(name)}) > 1:
            return set(VLANS)
        if self.mode(name) == "all-active":
            return set()
        return {
            vlan
            for vlan in VLANS
            if not members
            or (min if vlan in self.low else max)(members, key=self.preference) != name
        }

    def unlearn(self, name):
        "The bridge of the leaf has no row at the port in a closed VLAN."
        if not self.rows_go or name in self.blind:
            return
        gone = [
            host
            for host in rows(self.tgen.gears[name])
            if host[0] in self.filters[name]
        ]
        if gone:
            # a row can be gone before it is its turn
            leaf = self.tgen.gears[name]
            leaf.run("bridge -force -batch " + batch_file(leaf, "del", gone))

    def _filter(self, name, action, vlan):
        for hook in ("ingress", "egress"):
            command = "tc filter %s dev %s %s pref %d" % (
                action,
                ES_PORT,
                hook,
                100 + vlan,
            )
            if action == "add":
                command += " protocol 802.1q flower vlan_id %d action drop" % vlan
            run(self.tgen.gears[name], command)

    def _segment(self, name, want):
        "The entry of the segment in FRR, None for no entry."
        if self.has_segment[name] == want:
            return
        leaf = self.tgen.gears[name]
        if want is None:
            no_segment(leaf)
            within(10, lambda: self._no_filters(leaf), "FRR takes its filters away")
        else:
            leaf.run("tc qdisc del dev %s clsact" % ES_PORT)
            # all-active is what a leaf does without a mode
            configure(
                leaf, **{key: value for key, value in want.items() if key != "mode"}
            )
        self.has_segment[name] = want

    @staticmethod
    def _no_filters(leaf):
        out = leaf.run(
            "tc filter show dev %s ingress; tc filter show dev %s egress"
            % (ES_PORT, ES_PORT)
        )
        return out.strip() or None

    def apply(self):
        "Close at both leaves, end the hosts there, then open."
        want = {name: self.closed(name) for name in BOTH}
        entry = {
            name: dict(self.settings[name])
            if self.settings[name] is not None
            and self.mode(name) == "all-active"
            and not want[name]
            else None
            for name in BOTH
        }
        for name in BOTH:
            if entry[name] is None:
                self._segment(name, None)
                self.tgen.gears[name].run("tc qdisc add dev %s clsact" % ES_PORT)
            for vlan in sorted(want[name] - self.filters[name]):
                self._filter(name, "add", vlan)
            self.filters[name] |= want[name]
        for name in BOTH:
            self.unlearn(name)
        for name in BOTH:
            for vlan in sorted(self.filters[name] - want[name]):
                self._filter(name, "del", vlan)
            self.filters[name] = want[name]
            if entry[name] is not None:
                self._segment(name, entry[name])


def batch_file(leaf, action, some):
    "A file for bridge -batch with the rows of the hosts at the port."
    path = os.path.join(leaf.gearlogdir, "rows-" + action)
    with open(path, "w", encoding="utf-8") as out:
        for vlan, mac in some:
            kind = " dynamic" if action == "replace" else ""
            out.write(
                "fdb %s %s dev %s vlan %d master%s\n"
                % (action, mac, ES_PORT, vlan, kind)
            )
    return path


def foreign(leaf, there):
    for hook in ("ingress", "egress"):
        if there:
            run(leaf, FOREIGN % ("add", hook))
        else:
            leaf.run("tc filter del dev %s %s pref 1" % (ES_PORT, hook))
