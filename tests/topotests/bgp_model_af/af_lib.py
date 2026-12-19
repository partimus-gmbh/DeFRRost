# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the modules of bgp_model_af share: r1 runs mgmtd and bgpd in model
mode (bgpd --model), r2 runs a model bgpd too and peers with r1, both on one
switch (192.0.2.1 and 192.0.2.2; the frr.conf files hold the addresses
and, for r2, debug bgp neighbor-events). Each module configures BGP
itself, in its own topology.

What a refusal must leave is observed in bgpd (show bgp state-text) and at
r2 (its session), never in the configured JSON of r1 alone.
"""

import json
import os

from lib import topotest
from lib.mgmt_edit import (
    VRF_LIST,
    config_loads_ok,
    edit_ok,
    edits_ok,
    vrf_entry,
    vrf_xpath,
)
from lib.topogen import Topogen
from lib.vrf_types import typed

R1 = "192.0.2.1"
R2 = "192.0.2.2"

# the BGP of vrf default, the instance of the default VRF
BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
# the top of the model: the views and all-instances, never an instance
TOP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"

# The texts of bgpd/bgp_model.h, behind the path of the node and ": ".
NOT_BUILT = "this setting is not built yet in bgpd, remove it from the configuration"
NOT_OF_FAMILY = (
    "bgpd has no such setting in this address family of this instance, "
    "remove it from the configuration"
)

# mgmtd's warning on a refused initial transfer (mgmtd/mgmt_txn_cfg.c)
INIT_FAILED = "Initial config of 'bgpd' failed"

# r1's instance: eBGP without policy, an administrative shutdown that stays
# one at the other end (no Hard Reset, RFC 8538), and r2 as neighbor, tried
# every second.
INSTANCE = {
    "autonomous-system": 65001,
    "ebgp-requires-policy": False,
    "send-hard-reset-on-administrative-reset": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [{"address": R2, "remote-as": 65002}],
}

# Every family of the base instance and of a view.
FAMILIES = [
    "ipv4-unicast",
    "ipv4-multicast",
    "ipv4-labeled-unicast",
    "ipv6-unicast",
    "ipv6-multicast",
    "ipv6-labeled-unicast",
]
BASE_FAMILIES = FAMILIES + [
    "ipv4-vpn",
    "ipv6-vpn",
    "ipv4-flowspec",
    "ipv6-flowspec",
    "link-state",
]


def bgp_edit(router, bgp, vrf="default"):
    """The merge of bgp (the content of frr-bgp:bgp) into router's vrf
    entry vrf, with the type its families and leaks ask joined to the one
    the entry has."""
    entry = {"name": vrf, "frr-bgp:bgp": bgp}
    kind = vrf_entry(router, vrf).get("type")
    if kind:
        entry["type"] = kind
    return ("merge", vrf_xpath(vrf), typed({VRF_LIST: [entry]}))


def start(request, names=("r1", "r2")):
    "The routers of names with bgpd --model, on one switch."
    tgen = Topogen({"s1": tuple(names)}, request.module.__name__)
    tgen.start_topology()
    for name in names:
        tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    return tgen


def loads_ok(tgen):
    "Every router's frr.conf loaded with exit 0 (lib.mgmt_edit.config_loads_ok)."
    for router in tgen.routers().values():
        config_loads_ok(router)


def wait_for(check, what, count=60, wait=1):
    """Run check until it answers None, at most count times wait seconds
    apart (topotest.run_and_expect()). Fail with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def adapters(router):
    return router.vtysh_cmd("show mgmt backend-adapter all")


def backend(router, present=True):
    "A check: bgpd is (present) or is not a backend of router's mgmtd."

    def check():
        out = adapters(router)
        if ("bgpd" in out) == present:
            return None
        return "bgpd %s a backend of mgmtd: %s" % (
            "is not" if present else "is still",
            out,
        )

    return check


def commit(r1, data):
    "Merge data into r1's BGP of vrf default and commit it: it must succeed."
    edits_ok(r1, [bgp_edit(r1, data)])


def commit_top(r1, data):
    "Merge data (views, all-instances) into r1's /frr-bgp:bgp and commit it."
    edit_ok(r1, "merge", TOP, {MODULE: data})


def peer(router, local_as):
    "router's instance with r1 as neighbor, which it tries every second."
    neighbor = {"address": R1, "remote-as": 65001, "timers": {"connect-retry": 1}}
    data = {
        "autonomous-system": local_as,
        "ebgp-requires-policy": False,
        "neighbor": [neighbor],
    }
    edits_ok(router, [bgp_edit(router, data)])


def neighbor(router, address):
    "bgpd's answer about one neighbor (show bgp neighbors X json), {} if none."
    reply = json.loads(router.vtysh_cmd("show bgp neighbors %s json" % address))
    return reply.get(address, {})


def established(router, address):
    "A check: router's session to address is Established."

    def check():
        got = neighbor(router, address).get("bgpState")
        if got == "Established":
            return None
        return "%s: the session to %s is %s" % (router.name, address, got)

    return check


def session(router, address):
    """What tells one session from the next at router: its NOTIFICATIONs
    received and its count of established sessions."""
    got = neighbor(router, address)
    return {
        "notes": got.get("messageStats", {}).get("notificationsRecv", 0),
        "connections": got.get("connectionsEstablished", 0),
    }


def same_session(router, address, before):
    """A check: the session of before (session()) is still the one at
    router, Established, with no NOTIFICATION more."""

    def check():
        got = neighbor(router, address)
        if got.get("bgpState") != "Established":
            return "%s: the session to %s is %s" % (
                router.name,
                address,
                got.get("bgpState"),
            )
        now = session(router, address)
        if now != before:
            return "%s: the session to %s was replaced: %s -> %s" % (
                router.name,
                address,
                before,
                now,
            )
        return None

    return check


def state_text(router):
    "What r1's bgpd runs with (show bgp state-text)."
    return router.vtysh_cmd("show bgp state-text")


def router_id(router):
    "The router ID of router's base instance, None while it has none."
    try:
        return json.loads(router.vtysh_cmd("show ip bgp json")).get("routerId")
    except ValueError:
        return None


def mgmtd_log(router):
    return router.run("cat %s/mgmtd.log" % router.gearlogdir)


def write_file(router, path, content):
    "Write a file in router that the daemons can read: mgmtd runs as frr."
    fname = topotest.get_file(content)
    try:
        router.cmd_raises("cp %s %s" % (fname, path))
        router.cmd_raises("chown frr:frr %s && chmod 0644 %s" % (path, path))
    finally:
        os.unlink(fname)
