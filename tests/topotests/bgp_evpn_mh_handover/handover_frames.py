# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Which leaf forwards a VLAN between sw and the overlay, asked with frames alone.

h1, below sw, and h4, behind the remote leaf, each flood numbered frames in all
VLANs (numbered_frames.py of bgp_evpn_es_downstream_bridge). They are watched where
they arrive: those of h4 at the three trunks of sw, those of h1 at h4. With one
open leaf each comes once. With two open leaves it comes twice, in both directions.
With none it does not come.

It does not see two open leaves, or none, for less than the time between two frames
of one host in one VLAN: ``every`` ms times the number of VLANs. Two leaves that go
by the election alone are both open for some 30 ms when a preference changes. So the
frames are in five VLANs, each has one every 5 ms, and a change moves all VLANs alike.
"""

import json
import os
import shlex
import signal

from lib import topotest
from lib.in_memory import InMemory

from handover_lab import MAC, MEMBERS, VLANS, within

CWD = os.path.dirname(os.path.realpath(__file__))
TOOL = os.path.join(
    CWD, os.pardir, "bgp_evpn_es_downstream_bridge", "numbered_frames.py"
)
SENDER = {"h1": 11, "h4": 14}
# from the first to the last
WATCHED = VLANS[3::4]
TRUNK = {"sw-eth%d" % number: name for number, name in enumerate(MEMBERS)}
# a leaf is open while its last frame is not older, in seconds. With many VLANs, or
# few frames, it is three times what is between two frames of a VLAN
FRESH = 0.6


class Frames:
    "The frames of h1 and h4 from the start of a with block to its end."

    runs = 0

    def __init__(self, tgen, vlans=WATCHED, every=1):
        Frames.runs += 1
        self.tgen, self.vlans, self.every = tgen, tuple(vlans), every
        self.fresh = max(FRESH, 3 * every * len(self.vlans) / 1000)
        self.files = InMemory(tgen.logdir)
        self.name = "frames%d" % Frames.runs
        self.procs = []
        self.seen = {}

    def _path(self, node, what):
        return self.files.path("%s-%s-%s" % (self.name, node, what))

    def _start(self, node, what, args):
        out = self._path(node, what)
        command = "exec python3 -I %s %s --out %s 2> %s" % (
            shlex.quote(TOOL),
            args,
            shlex.quote(out),
            shlex.quote(out + ".err"),
        )
        self.procs.append((node, what, self.tgen.gears[node].popen(command)))

    def _live(self, node):
        try:
            with open(self._path(node, "seen.live"), encoding="utf-8") as live:
                return json.load(live)
        except FileNotFoundError:
            return None

    def __enter__(self):
        trunks = " ".join("--dev " + port for port in TRUNK)
        for node, args in (
            ("sw", "%s --below %d" % (trunks, SENDER["h1"])),
            ("h4", "--dev h4-eth0 --below %d" % SENDER["h4"]),
        ):
            events = shlex.quote(self._path(node, "events"))
            self._start(node, "seen", "watch %s --events %s" % (args, events))
        for node in ("sw", "h4"):
            within(
                20,
                lambda at=node: None if self._live(at) else "no report yet",
                "watching at " + node,
            )
        for host, sender in SENDER.items():
            self._start(
                host,
                "sent",
                "send --dev %s-eth0 --sender %d --mac %s --vlans %s --interval %s"
                % (
                    host,
                    sender,
                    MAC[host],
                    ",".join(map(str, self.vlans)),
                    self.every,
                ),
            )
        return self

    def __exit__(self, kind, value, trace):
        try:
            self._end(kind)
        finally:
            self.files.keep()

    def _end(self, kind):
        for what in ("sent", "seen"):
            mine = [entry for entry in self.procs if entry[1] == what]
            for _, _, proc in mine:
                proc.send_signal(signal.SIGTERM)
            for node, _, proc in mine:
                proc.wait(timeout=60)
                if kind is not None or proc.returncode == 0:
                    continue
                with open(self._path(node, what + ".err"), encoding="utf-8") as err:
                    raise AssertionError("%s at %s: %s" % (what, node, err.read()))
        if kind is None:
            for node in ("sw", "h4"):
                with open(self._path(node, "seen"), encoding="utf-8") as result:
                    self.seen[node] = json.load(result)
            topotest.logger.info("the frames: %s", self)

    #
    # while they run
    #

    def open_at(self, name):
        """A check: each VLAN is forwarded by the leaf name and by no other. name is a dict
        {VLAN: leaf} where the leaves share them, and None is nobody."""
        want = name if isinstance(name, dict) else dict.fromkeys(self.vlans, name)

        def check():
            now = self._live("sw")
            last = {
                (TRUNK[flow["port"]], flow["vlan"]): flow["last"]
                for flow in now["flows"]
                if flow["sender"] == SENDER["h4"]
            }
            wrong = {}
            for vlan in self.vlans:
                fresh = [
                    leaf
                    for leaf in MEMBERS
                    if now["time"] - last.get((leaf, vlan), 0) < self.fresh
                ]
                if fresh != ([want[vlan]] if want[vlan] else []):
                    wrong[vlan] = fresh
            return "not at %s alone: %s" % (name, wrong) if wrong else None

        return check

    #
    # after the block
    #

    def twice(self):
        """[(when, where, VLAN)] of the frames that came once more, in the order of
        time: the first 1000 of each place."""
        found = []
        for node in ("sw", "h4"):
            with open(self._path(node, "events"), encoding="utf-8") as lines:
                for line in lines:
                    event = json.loads(line)
                    found.append((event["time"], event["port"], event["vlan"]))
        return sorted(found)

    def two_open(self):
        "{VLAN: seconds between the first and the last frame that came once more}."
        times = {}
        for when, _, vlan in self.twice():
            first, _ = times.get(vlan, (when, when))
            times[vlan] = (first, when)
        return {vlan: round(b - a, 3) for vlan, (a, b) in sorted(times.items())}

    def dark(self):
        "{VLAN: the longest time in seconds in which h4 heard nothing of h1}."
        seen = self.seen["h4"]
        flows = {
            flow["vlan"]: flow
            for flow in seen["flows"]
            if flow["sender"] == SENDER["h1"]
        }
        ends = max(flow["last"] for flow in flows.values()) if flows else 0
        return {
            vlan: (
                round(max(flows[vlan]["gap"], ends - flows[vlan]["last"]), 3)
                if vlan in flows
                else float("inf")
            )
            for vlan in self.vlans
        }

    def one_forwarder(self, dark):
        "No VLAN had two open leaves, none was without one for longer than dark s."
        lost = sum(seen["lost"] for seen in self.seen.values())
        assert lost == 0, "the watchers lost %d frames" % lost
        both = self.two_open()
        assert not both, "two leaves were open: %s" % self
        longest = max(self.dark().values())
        assert longest < dark, "dark for %.1f s, not below %s s: %s" % (
            longest,
            dark,
            self,
        )

    def __str__(self):
        both, dark = self.two_open(), self.dark()
        worst = max(dark, key=dark.get)
        text = "dark for at most %.3f s, in VLAN %d" % (dark[worst], worst)
        if both:
            longest = max(both, key=both.get)
            text += "; %d VLANs open at two leaves, VLAN %d for %.3f s" % (
                len(both),
                longest,
                both[longest],
            )
        return text
