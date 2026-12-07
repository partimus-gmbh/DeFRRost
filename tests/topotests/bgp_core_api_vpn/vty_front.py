# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the tests of the two ways to a daemon share: a router started fresh
from the configuration of this suite, a run of the vtysh binary, the
commands a daemon received, and the one reading of the IPv4 VPN table.

The daemons of a topotest log every command line they receive with the
prompt of the mode it arrived in (--command-log-always, vty_command() in
lib/vty.c). That log is the evidence of who received a command and in
which mode, for vtysh and for a client of the socket alike.
"""

import contextlib
import json
import os
import re

from lib.topogen import Topogen

CT = ["configure terminal"]
RED = ["router bgp 65001 vrf RED"]
R4 = RED + ["address-family ipv4 unicast"]
D4 = ["router bgp 65001", "address-family ipv4 unicast"]
ENTER = [(">", "enable"), ("#", "configure terminal")]
DAEMONS = ["bgpd", "mgmtd", "staticd", "zebra"]

RECEIVED = re.compile(r"\] vty\[\d+\]@(\S*[>#]) (.*)$")


@contextlib.contextmanager
def fresh_router(request):
    "A topology of this suite started from its configuration, stopped at the end."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    try:
        yield tgen
    finally:
        tgen.stop_topology()


def vtysh(r1, lines):
    "Run the vtysh binary with lines as its commands: exit status and output."
    assert not any("'" in line for line in lines), lines
    status, out, err = r1.net.cmd_status(
        "vtysh " + " ".join("-c '%s'" % line for line in lines), warn=False
    )
    return status, out + err


def received(tgen, daemon, skip=0):
    """The commands daemon of r1 received, as (prompt of the mode, line),
    without the first skip ones."""
    with open(os.path.join(tgen.logdir, "r1", daemon + ".log"), errors="replace") as f:
        found = [RECEIVED.search(line.rstrip("\n")) for line in f]
    return [match.groups() for match in found if match][skip:]


def marks(tgen):
    "How many commands each daemon received so far."
    return {daemon: len(received(tgen, daemon)) for daemon in DAEMONS}


def default_shown(instances):
    """Whether instances, a reply of `show bgp vrfs json`, names the default
    instance: it leaves out a default instance that is hidden."""
    try:
        out = json.loads(instances)
    except ValueError:
        return False
    vrfs = out.get("vrfs") if isinstance(out, dict) else None
    return isinstance(vrfs, dict) and "default" in vrfs


def vpn_table(reply, instances):
    """The prefixes per RD in a reply of `show bgp ipv4 vpn json`, without the
    RDs that have none. A table without any RD is the reply {} alone
    (bgp_show_table_rd() prints the header with the first RD): no prefix.
    A hidden default instance answers {} as well, so {} is an empty table
    only where instances, the reply of `show bgp vrfs json` read after it,
    names the default instance. A reply that is not the table of the default
    instance (a warning, another shape, the {} of a hidden one) is no
    observation: it comes back as a string, which equals no expected
    table."""
    try:
        out = json.loads(reply)
    except ValueError:
        return "no JSON: %r" % reply
    if out == {}:
        if default_shown(instances):
            return {}
        return "{} without a default instance shown: %r" % instances
    routes = out.get("routes") if isinstance(out, dict) else None
    rds = routes.get("routeDistinguishers") if isinstance(routes, dict) else None
    if (
        not isinstance(rds, dict)
        or "warning" in out
        or out.get("vrfName") != "default"
        or not isinstance(out.get("totalRoutes"), int)
    ):
        return "not the VPN table: %r" % reply
    return {rd: sorted(prefixes) for rd, prefixes in rds.items() if prefixes}


def vpn_prefixes(r1):
    "The prefixes per RD in the IPv4 VPN table of the running bgpd."
    reply = r1.vtysh_cmd("show bgp ipv4 vpn json")
    return vpn_table(reply, r1.vtysh_cmd("show bgp vrfs json"))
