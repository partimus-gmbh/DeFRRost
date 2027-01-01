#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
Daemons tell each other by opaque messages, which zebra hands to whoever has
registered for them. Behind another session to zebra, or another zebra, a daemon
registers again.

Topology: r1 == r2, one link of IS-IS and one of OSPF, LDP on the latter. On r1,
isisd and ospfd export their link state to pathd, and ospfd hears from ldpd whether
LDP runs on its link.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.zapi_sessions import end_zapi_sessions, sessions_new, zapi_sessions

pytestmark = [
    pytest.mark.isisd,
    pytest.mark.ldpd,
    pytest.mark.ospfd,
    pytest.mark.pathd,
]

# what pathd calls the link state of a daemon
IMPORT = {"isisd": "isis", "ospfd": "ospfv2"}
WHOSE = ["zebra", "pathd", "the exporter"]
TED = "configure terminal\nsegment-routing\ntraffic-eng\n%s\nend"


def setup_module(mod):
    "Start the routers"
    tgen = Topogen({"s0": ("r1", "r2"), "s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    for name, more in (("r1", ["pathd"]), ("r2", [])):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, name, "frr.conf"),
            ["zebra", "isisd", "ospfd", "ldpd"] + more,
        )
    tgen.start_router()


def teardown_module(_mod):
    "Stop the routers"
    get_topogen().stop_topology()


def wait_for(check, what, count=60, wait=1):
    "check() is None before count tries are over."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def subnets():
    "The prefixes in the database of r1's pathd"
    out = json.loads(
        get_topogen().gears["r1"].vtysh_cmd("show pathd ted database json")
    )
    return sorted(net["subnet-id"] for net in out.get("ted", {}).get("subnets", []))


def knows(prefix, there=True):
    "A check: r1's pathd has prefix, or has it not."

    def check():
        have = subnets()
        return None if (prefix in have) == there else "pathd has %s" % have

    return check


def configure(lines):
    "r1's pathd takes lines for its database."
    out = get_topogen().gears["r1"].vtysh_multicmd(TED % lines)
    assert "%" not in out and "nable" not in out, "%s: %s" % (lines, out)


def new_sessions(whose):
    "Another zebra on r1, or other sessions of one daemon."
    r1 = get_topogen().gears["r1"]
    daemons = ["isisd", "ospfd", "pathd", "ldpd"] if whose == "zebra" else [whose]
    before = {daemon: zapi_sessions(r1, daemon) for daemon in daemons}
    if whose == "zebra":
        r1.net.killRouterDaemons(["zebra"])
        error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
        assert error == "", "r1: starting zebra: %s" % error
    else:
        end_zapi_sessions(r1, whose)
    for daemon, sessions in before.items():
        wait_for(sessions_new(r1, daemon, sessions), "the sessions of %s" % daemon)


@pytest.mark.parametrize("whose", WHOSE)
@pytest.mark.parametrize("exporter", list(IMPORT))
def test_link_state(exporter, whose):
    """pathd goes on hearing of changes, and when it begins anew it gets all that
    the exporter has."""
    r2 = get_topogen().gears["r2"]
    begin = "mpls-te on\nmpls-te import %s" % IMPORT[exporter]
    configure("no mpls-te on\n" + begin)
    wait_for(knows("2.2.2.2/32"), "pathd at the begin", count=90)

    new_sessions(exporter if whose == "the exporter" else whose)

    # one of its own for each case
    place = list(IMPORT).index(exporter) * 3 + WHOSE.index(whose) + 1
    prefix = "10.9.0.%d/32" % place
    r2.cmd_raises("ip address add %s dev lo" % prefix)
    wait_for(knows(prefix), "a prefix that comes")
    r2.cmd_raises("ip address del %s dev lo" % prefix)
    # ospfd tells nobody of a prefix that goes out of a Router LSA
    if exporter == "isisd":
        wait_for(knows(prefix, False), "a prefix that goes")

    configure("no mpls-te on")
    configure(begin)
    wait_for(knows("2.2.2.2/32"), "pathd that begins anew")


def ldp_sync(achieved):
    "A check: what r1's ospfd has of LDP on its link."

    def check():
        out = json.loads(
            get_topogen().gears["r1"].vtysh_cmd("show ip ospf mpls ldp-sync json")
        )
        state = out.get("r1-eth1", {}).get("ldpIgpSyncState", "none")
        return None if (state == "Sync achieved") == achieved else state

    return check


@pytest.mark.parametrize("whose", ["zebra", "ospfd", "ldpd"])
def test_ldp_sync(whose):
    "ospfd goes on hearing whether LDP runs."
    r2 = get_topogen().gears["r2"]
    wait_for(ldp_sync(True), "ospfd at the begin", count=90)

    new_sessions(whose)
    wait_for(ldp_sync(True), "LDP behind the new sessions", count=90)

    r2.net.killRouterDaemons(["ldpd"])
    wait_for(ldp_sync(False), "the LDP of r2 ends")
    error = r2.net.startRouterDaemons(["ldpd"])
    assert error == "", "r2: starting ldpd: %s" % error
    wait_for(ldp_sync(True), "the LDP of r2 is back", count=90)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
