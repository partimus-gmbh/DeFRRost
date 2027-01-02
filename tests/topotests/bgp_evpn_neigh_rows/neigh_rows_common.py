# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""The kernel's neighbor rows of a device, for the modules of
bgp_evpn_neigh_rows. They are read over netlink (neighx.py), as iproute2 may be
too old to print the mark of a synchronized row."""

import json
import os
import shlex
import sys
import time

CWD = os.path.dirname(os.path.realpath(__file__))
ZEBRA_PROTO = 11


def rows(leaf, dev):
    "{address: row} of the kernel's neighbors on dev."
    reader = os.path.join(CWD, "neighx.py")
    out = leaf.cmd_raises("%s -I %s show %s" % (sys.executable, reader, dev))
    return {r["ip"]: r for r in json.loads(out)}


def put_row(leaf, dev, ip, row):
    "Another program writes row for ip on dev, see neighx.py."
    reader = os.path.join(CWD, "neighx.py")
    leaf.cmd_raises(
        "%s -I %s put %s %s %s"
        % (sys.executable, reader, dev, ip, shlex.quote(json.dumps(row)))
    )


def holds(check, *args, seconds=5):
    "check(*args) finds nothing wrong for so long: what it found first, or None."
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        wrong = check(*args)
        if wrong:
            return wrong
        time.sleep(0.2)
    return None


def kind(row):
    "Whose row it is: zebra's remote or synchronized one, or the kernel's."
    if row is None:
        return "none"
    if row["proto"] == ZEBRA_PROTO and row["learned"]:
        # the kernel hears the hosts of a row that has the mark, one with
        # neither keeps its MAC against them
        return "remote" if row["valid"] != (row["state"] == "NOARP") else "half remote"
    if row["proto"] == ZEBRA_PROTO and row["valid"]:
        return "synchronized"
    return "the kernel's"


def check_shown(leaf, vni, ip, state):
    "What zebra shows of the row it wants for ip: its state, an error if refused."
    out = leaf.vtysh_cmd(
        "show evpn arp-cache vni %d ip %s json" % (vni, ip), isjson=True
    )
    row = out.get("kernelRow", {})
    if row.get("state") != state or ("errno" in row) != (state == "refused"):
        return "%s shows %s for %s, expected %s" % (leaf.name, row, ip, state)
    return None


def check_rows(leaf, want, dev):
    "want: {address: (kind, MAC)} of the rows on dev."
    found = rows(leaf, dev)
    wrong = {
        ip: found.get(ip)
        for ip, (what, mac) in want.items()
        if kind(found.get(ip)) != what or (found.get(ip) or {}).get("mac") != mac
    }
    if wrong:
        return "%s %s: %s, expected %s" % (
            leaf.name,
            dev,
            wrong,
            {ip: want[ip] for ip in wrong},
        )
    return None
