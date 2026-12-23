# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the modules of bgp_update_refused_route share: r1 with the hosts of
CASES on one switch, each a neighbor that update_peer.py plays.
"""

import json
import os
import subprocess

from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
# the case of update_peer.py and the address of the host that plays it
CASES = {"labeled": "10.0.0.2", "vpn": "10.0.0.3", "mixed": "10.0.0.4"}


def build_topo(tgen):
    "r1 and a host for each case on s1."
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.add_router("r1"))
    for case, address in CASES.items():
        switch.add_link(tgen.add_host(case, address + "/24", "via 10.0.0.1"))


def start(name):
    "The started Topogen, no speaker runs yet."
    tgen = Topogen(build_topo, name)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()
    return tgen


class Speaker:
    "update_peer.py on the host of case."

    def __init__(self, tgen, case):
        host = tgen.gears[case]
        self.log = os.path.join(host.logdir, case, "update_peer.log")
        os.makedirs(os.path.dirname(self.log), exist_ok=True)
        script = os.path.join(CWD, "update_peer.py")
        with open(self.log, "w", encoding="utf-8") as out:
            self.process = host.popen(
                ["python3", script, case, CASES[case], "10.0.0.1", "65001"],
                stdout=out,
                stderr=subprocess.STDOUT,
            )

    def lines(self):
        with open(self.log, encoding="utf-8") as log:
            return log.read()

    def stop(self):
        self.process.terminate()
        self.process.wait()


def vtysh_json(router, command):
    "The JSON answer of command, {} when there is none."
    try:
        return json.loads(router.vtysh_cmd(command))
    except ValueError:
        return {}


def wait_for(check, what):
    "Waits until check() returns None, fails with its last answer otherwise."
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "%s: %s" % (what, result)


def refused_and_alive(tgen, case):
    """The router ends the session of case with Cease, Maximum Number of
    Prefixes Reached (6/1), and bgpd still runs and says so."""
    r1 = tgen.gears["r1"]
    speaker = Speaker(tgen, case)
    try:

        def sent():
            lines = speaker.lines()
            return None if "sent the UPDATEs" in lines else lines or "no session"

        def ended():
            neighbors = vtysh_json(r1, "show bgp neighbors %s json" % CASES[case])
            peer = neighbors.get(CASES[case])
            if peer is None:
                return "bgpd of r1 does not answer"
            if peer.get("prefixesConfigExceedMax") is not True:
                return "r1 is not over the limit"
            return None

        def notified():
            lines = speaker.lines()
            return None if "received NOTIFICATION 0601" in lines else lines

        wait_for(sent, "the UPDATEs of %s" % case)
        wait_for(ended, "the limit of %s" % case)
        wait_for(notified, "the NOTIFICATION to %s" % case)
    finally:
        speaker.stop()
    assert not tgen.routers_have_failure(), tgen.errors
