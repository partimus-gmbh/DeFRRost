# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A stand-in router for the host checks of lib/evpn_state.py and
lib/evpn_oracle.py: it answers each show and shell command with the output
a runner recorded, from a directory of evpn_state_data/ (one file per
command, its spaces written "_" and its slashes "%").

The recordings: irb_r3 and irb_r3_restarted are r3 of the suite
bgp_evpn_overlay_index_gateway_irb after its gateway tests, before and
after a restart of zebra and bgpd. mh_torm11 is torm11 of bgp_evpn_mh after
its ES and MAC tests. edge_leaf1 is leaf1 of bgp_evpn_irb_edge after its
symmetric hosts tests: one VXLAN device in external mode for all VNIs.
The three routers with a VXLAN device per VNI were recorded before the
reader asked "show evpn next-hops svd json": their file of it holds the
answer of a router without a single VXLAN device, "{}". All four were
recorded before it asked "show bgp copies detail json": their file of it
holds the answer of a bgpd without a copy.
"""

import json
import os

DATA = os.path.join(os.path.dirname(os.path.realpath(__file__)), "evpn_state_data")
DATASTORE = "show mgmt datastore-contents running xpath "


def file_name(cmd):
    "The name of the file that holds the output of cmd."
    if cmd.startswith(DATASTORE):
        return "ds" + cmd[len(DATASTORE) :].split()[0].replace("/", "%")
    return cmd.replace(" ", "_").replace("/", "%")


class Router:
    """Answers vtysh_cmd() and cmd_raises() from the recording name. An
    output can be replaced (outputs[cmd] = text) or edited as JSON
    (edit(cmd, function))."""

    def __init__(self, name):
        self.name = "fake"
        self.recording = name
        self.outputs = {}
        self.asked = []

    def output(self, cmd):
        "The output of cmd: the replaced one, or the recorded one."
        self.asked.append(cmd)
        if cmd in self.outputs:
            return self.outputs[cmd]
        with open(os.path.join(DATA, self.recording, file_name(cmd))) as f:
            return f.read()

    def vtysh_cmd(self, cmd):
        return self.output(cmd)

    def cmd_raises(self, cmd):
        return self.output(cmd)

    def edit(self, cmd, change):
        "Replace the output of cmd by change(its JSON, as it is now)."
        data = json.loads(self.output(cmd))
        self.asked.pop()
        self.outputs[cmd] = json.dumps(change(data))
