# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the modules of this directory have in common: the lab of bgp_evpn_mh_mode
without its scripted neighbor, its daemons, and the port in the kernel.
"""

import json
import signal

import mode_cases as cases
import pytest
from downstream import ES_PORT, run
from lib.in_memory import InMemory
from lib.mgmt_edit import edit_ok
from mode_drivers import Configured
from mode_lab import ESI, PEER, lab, within

RUN = "/var/run/frr/"
OTHERS = ("leaf2", "leaf3")
LEAVES = ("leaf1",) + OTHERS

# preference and protocol of the drops of a closed port, and of its accepts
DROPS = {(18, "802.1Q"), (19, "all")}
ACCEPT = (17, "802.1Q")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    for tgen in lab(request):
        # a neighbor of leaf1 alone would hold it when the other leaves do not. It is gone
        # for good, and says so, or each start waits for it
        tgen.exabgp.stop()
        gone = {"address": PEER, "remote-as": 65000, "admin-state": "disable"}
        bgp = {"frr-bgp:bgp": {"neighbor": [gone]}}
        edit_ok(tgen.gears["leaf1"], "merge", cases.DEFAULT_BGP, bgp)
        for name in LEAVES:
            script_ready(tgen.gears[name])
        yield tgen


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    yield Configured(tgen)
    for name in LEAVES:
        all_run(tgen, name)
    cases.clean_up(tgen)


def lives(node, daemon):
    process = node.claim_locked_pidfile(RUN + daemon + ".pid")
    if process:
        process.close()
    return bool(process)


def all_run(tgen, name):
    "What a case that failed left at the leaf: daemons that stand or are gone, frames dropped."
    node = tgen.gears[name]
    for daemon in cases.DAEMONS:
        if lives(node, daemon):
            send(node, daemon, signal.SIGCONT)
    gone = [daemon for daemon in cases.DAEMONS if not lives(node, daemon)]
    if gone:
        cases.start_daemons(tgen, name, gone)
    node.run("tc filter del dev %s-eth0 ingress" % name)


def send(node, daemon, sig):
    assert node.signal_locked_pidfile(RUN + daemon + ".pid", sig), daemon


def script_ready(node):
    "The init script does nothing without its configuration."
    run(node, "test -r /etc/frr/daemons || echo bgpd=yes > /etc/frr/daemons")


def rows(node):
    "The filters of the port in the kernel: preference and protocol, by the hook."
    found = {}
    for hook in ("ingress", "egress"):
        out = node.cmd_raises("tc -j filter show dev %s %s" % (ES_PORT, hook))
        found[hook] = {
            (one["pref"], one["protocol"])
            for one in json.loads(out or "[]")
            if one.get("options") and one["pref"] >= 16 and not one.get("chain")
        }
    return found


def zebra_says(leaf):
    "The segment by zebra alone: vtysh waits for each daemon it asks, one may stand."
    out = leaf.vtysh_cmd("show evpn es %s json" % ESI, isjson=True, daemon="zebra")
    return out[0] if isinstance(out, list) else out


def shut_in_kernel(node):
    "None when the port has the drops at both hooks and no accept."
    seen = rows(node)
    for hook, have in seen.items():
        if not DROPS <= have or ACCEPT in have:
            return "%s of %s: %s" % (hook, node.name, sorted(have))
    return None


WATCH = """
import json, subprocess, sys, time
was = None
with open(sys.argv[1], "w", buffering=1) as out:
    while True:
        text = subprocess.run(
            ["tc", "-j", "filter", "show", "dev", sys.argv[2], "ingress", "pref", "17"],
            stdout=subprocess.PIPE, check=False).stdout
        rows = sum("options" in row for row in json.loads(text or b"[]"))
        if rows != was:
            out.write(json.dumps([time.monotonic(), rows]) + "\\n")
            was = rows
        time.sleep(0.005)
"""


class Rows:
    """When the port of each leaf got its accepts and lost them, by the clock that
    all of them have in common: [time, number] for each change."""

    def __init__(self, tgen):
        self.tgen = tgen
        self.procs = []
        self.files = InMemory(tgen.logdir)

    def path(self, name):
        return self.files.path(name + "-accepts")

    def __enter__(self):
        for name in ("leaf1", "leaf2"):
            command = ["python3", "-c", WATCH, self.path(name), ES_PORT]
            self.procs.append(self.tgen.gears[name].popen(command))
        within(10, lambda: None if self.of("leaf2") else "nothing yet", "the watch")
        return self

    def __exit__(self, *_):
        for proc in self.procs:
            proc.terminate()
            proc.wait(timeout=30)
        self.files.keep()

    def of(self, name):
        try:
            with open(self.path(name), encoding="utf-8") as lines:
                return [json.loads(line) for line in lines if line.endswith("\n")]
        except FileNotFoundError:
            return []

    def none_since(self, name, since):
        "When the port had no accept any more, behind since. None: it has some."
        rows = self.of(name)
        if rows[-1][1]:
            return None
        return max(rows[-1][0], since)

    def first_since(self, name, since):
        "When the port got its first accept behind since."
        return next((at for at, rows in self.of(name) if rows and at > since), None)
