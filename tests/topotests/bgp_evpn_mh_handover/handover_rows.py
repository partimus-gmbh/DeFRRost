# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Which VLANs two leaves had open at the same time, for each VLAN of the trunk however
many there are: from the filters and the link of their ports in the kernel, with times
(port_rows.py). Frames show what passes, but only in as many VLANs as a host can fill.
"""

import json
import os
import shlex
import signal

from lib.in_memory import InMemory

from handover_lab import ES_PORT, within

TOOL = os.path.join(os.path.dirname(os.path.realpath(__file__)), "port_rows.py")
FOREVER = float("inf")


def spans(told):
    """{VLAN: [((after, until), (after, until))]}: from when to when a leaf had the VLAN
    open, at one of the hooks and with a link."""
    begin = (-FOREVER, -FOREVER)
    rows = {(hook, v) for hook in ("ingress", "egress") for v in told["start"][hook]}
    link = told["start"]["link"]
    since = {vlan: begin for _, vlan in rows} if link else {}
    out = {}

    def look(vlans, when):
        for vlan in vlans:
            now = link and (("ingress", vlan) in rows or ("egress", vlan) in rows)
            if now and vlan not in since:
                since[vlan] = when
            elif not now and vlan in since:
                out.setdefault(vlan, []).append((since.pop(vlan), when))

    for after, until, what, hook, vlan in told["events"]:
        if what in ("up", "down"):
            link = what == "up"
            touched = {v for _, v in rows} | set(since)
        elif what == "open":
            rows.add((hook, vlan))
            touched = (vlan,)
        elif vlan is not None:
            rows.discard((hook, vlan))
            touched = (vlan,)
        else:
            touched = {v for at, v in rows if at == hook}
            rows -= {(hook, v) for v in touched}
        look(touched, (after, until))
    for vlan, when in since.items():
        out.setdefault(vlan, []).append((when, (FOREVER, FOREVER)))
    return out


class Rows:
    "The ports of two leaves from the start of a with block to its end."

    runs = 0

    def __init__(self, tgen, names):
        Rows.runs += 1
        self.tgen, self.names = tgen, names
        self.files = InMemory(tgen.logdir)
        self.base = self.files.path("rows%d" % Rows.runs)
        self.procs, self.spans = [], {}

    def __enter__(self):
        for name in self.names:
            out = "%s-%s" % (self.base, name)
            words = (TOOL, ES_PORT, out)
            command = "exec python3 -I %s 2> %s" % (
                " ".join(map(shlex.quote, words)),
                shlex.quote(out + ".err"),
            )
            self.procs.append((out, self.tgen.gears[name].popen(command)))
        for out, _ in self.procs:
            ready = out + ".ready"
            within(
                60,
                lambda path=ready: None if os.path.exists(path) else "not there",
                "listening for the rows",
            )
        return self

    def __exit__(self, kind, value, trace):
        try:
            self._end(kind)
        finally:
            self.files.keep()

    def _end(self, kind):
        for _, proc in self.procs:
            proc.send_signal(signal.SIGTERM)
        for _, proc in self.procs:
            proc.wait(timeout=120)
        if kind is not None:
            return
        for name, (out, proc) in zip(self.names, self.procs):
            with open(out + ".err", encoding="utf-8") as err:
                assert proc.returncode == 0, "%s: %s" % (name, err.read())
            with open(out, encoding="utf-8") as result:
                told = json.load(result)
            assert not told["lost"], "%s: the kernel dropped messages" % name
            gone = [event for event in told["events"] if event[2] == "no-drop"]
            assert not gone, "%s: the port was open as a whole: %s" % (name, gone[:3])
            self.spans[name] = spans(told)

    def both_open(self, vlans):
        """{VLAN: seconds} of those that both leaves had open, and the VLANs of which the
        order of the two is not known: the reader was too late."""
        sure, unknown = {}, []
        first, second = (self.spans[name] for name in self.names)
        for vlan in vlans:
            for on, off in first.get(vlan, []):
                for other_on, other_off in second.get(vlan, []):
                    if max(on[1], other_on[1]) < min(off[0], other_off[0]):
                        end = min(off[1], other_off[1])
                        sure[vlan] = round(end - max(on[1], other_on[1]), 4)
                    elif max(on[0], other_on[0]) < min(off[1], other_off[1]):
                        unknown.append(vlan)
        return sure, sorted(set(unknown) - set(sure))

    def dark(self, vlans):
        "{VLAN: the longest time in seconds in which no leaf had it open}."
        out = {}
        for vlan in vlans:
            mine = [
                span for name in self.names for span in self.spans[name].get(vlan, [])
            ]
            longest, end = 0, None
            for on, off in sorted(mine):
                if end is not None:
                    longest = max(longest, on[1] - end)
                end = off[1] if end is None else max(end, off[1])
            out[vlan] = round(longest, 3) if mine else FOREVER
        return out
