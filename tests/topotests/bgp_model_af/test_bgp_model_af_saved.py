#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A saved configuration with a node bgpd does not build, loaded at the start
of r1. The nodes, one at a time: vpn-leaking/export-srv6-sid, the
per-next-hop export-label-allocation and l3vpn-multi-domain-switching true
of an interface (not built).

The YANG section of frr.conf (behind "yang-config json") is loaded after
the text part in one commit of its own (mgmtd/mgmt_yang_section.c): a
section mgmtd refuses changes nothing of the model-driven modules, the
text part stays, and the section is kept in frr.conf.yang-rejected
(vtysh/vtysh.c). So one refused entry keeps the whole BGP tree out,
the neighbor of the same section included: the load exits non-zero and
names the entry, the interface of the text part is configured, bgpd runs
no instance and r2 sees no session. The same file without the entry, with
export-label-allocation per-vrf and l3vpn-multi-domain-switching false
written, loads in full and r2 sees the session.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_lib import (
    BGP,
    INSTANCE,
    MODULE,
    NOT_BUILT,
    R1,
    TOP,
    backend,
    classic_peer,
    established,
    loads_ok,
    neighbor,
    start,
    state_text,
    wait_for,
    write_file,
)
from lib.mgmt_edit import config_loads_ok

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CONF = "/etc/frr/frr.conf"
REJECTED = CONF + ".yang-rejected"
# the divider of the YANG section (lib/model_driven.h)
DIVIDER = "yang-config json"
# vtysh's note on a refused section (vtysh/vtysh.c)
NOT_LOADED = "The YANG section of %s was not loaded, it is saved in %s" % (
    CONF,
    REJECTED,
)

# the saved entries bgpd does not build: the BGP of l3vpn default they add
# to, the tree of /frr-bgp:bgp, the path of the refused node and a word of
# it the kept section has
ENTRIES = {
    "export-srv6-sid": (
        {
            "address-family": {
                "ipv4-unicast": {"vpn-leaking": {"export-srv6-sid": "auto"}}
            }
        },
        None,
        BGP + "/address-family/ipv4-unicast/vpn-leaking/export-srv6-sid",
        "export-srv6-sid",
    ),
    "per-next-hop": (
        {
            "address-family": {
                "ipv6-unicast": {
                    "vpn-leaking": {"export-label-allocation": "per-next-hop"}
                }
            }
        },
        None,
        BGP + "/address-family/ipv6-unicast/vpn-leaking/export-label-allocation",
        "per-next-hop",
    ),
    "multi-domain-switching": (
        {},
        {
            "all-instances": {
                "interface": [{"name": "r1-eth0", "l3vpn-multi-domain-switching": True}]
            }
        },
        TOP + "/all-instances/interface[name='r1-eth0']/l3vpn-multi-domain-switching",
        "l3vpn-multi-domain-switching",
    ),
}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def saved(router, tree, top=None):
    """frr.conf of router: the text part it started with, then tree as the
    YANG section (tree the BGP of l3vpn default, top the tree of
    /frr-bgp:bgp where given), as write memory saves it."""
    text = router.cmd_raises("sed '/^%s/,$d' %s" % (DIVIDER, CONF))
    if not text.endswith("\n"):
        text += "\n"
    services = {"l3vpn": [{"name": "default", MODULE: tree}]}
    data = {"frr-services:services": services}
    if top is not None:
        data[MODULE] = top
    section = json.dumps(data, indent=2)
    write_file(router, CONF, "%s%s\n%s\n" % (text, DIVIDER, section))


def restart(router):
    "Stop and start every daemon of router: frr.conf is loaded once."
    router.stop()
    router.start()


def loads(router):
    "The loads of frr.conf since the last call: (exit status, output) each."
    got, router.net.config_loads = router.net.config_loads, []
    return got


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")
    classic_peer(tgen.gears["r2"], 65002)


@pytest.mark.parametrize("name", sorted(ENTRIES))
def test_a_saved_entry_keeps_the_section_out(tgen, name):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    entry, top, path, word = ENTRIES[name]
    tree = dict(INSTANCE)
    tree.update(entry)
    saved(r1, tree, top)
    restart(r1)
    got = loads(r1)
    assert got, "no configuration load ran"
    status, out = got[-1]
    assert status != 0, "the load exited 0:\n%s" % out
    assert "%s: %s" % (path, NOT_BUILT) in out, out
    assert NOT_LOADED in out, out
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    # the text part is in effect, the section is not
    assert " ip address 192.0.2.1/24" in r1.vtysh_cmd("show running-config")
    assert "router bgp" not in state_text(r1), state_text(r1)
    assert neighbor(r2, R1).get("bgpState") != "Established"
    assert word in r1.run("cat %s" % REJECTED)


def test_the_same_tree_without_the_entry_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    tree = dict(INSTANCE)
    tree["address-family"] = {
        "ipv4-unicast": {"vpn-leaking": {"export-label-allocation": "per-vrf"}}
    }
    top = {
        "all-instances": {
            "interface": [{"name": "r1-eth0", "l3vpn-multi-domain-switching": False}]
        }
    }
    saved(r1, tree, top)
    restart(r1)
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    wait_for(established(r2, R1), "r2 never reached r1")
