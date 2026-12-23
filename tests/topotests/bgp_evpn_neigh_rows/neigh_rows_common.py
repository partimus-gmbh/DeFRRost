# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""The kernel's neighbor rows of a device, for the modules of
bgp_evpn_neigh_rows. They are read over netlink (neighx.py), as iproute2 may be
too old to print the mark of a synchronized row."""

import json
import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
ZEBRA_PROTO = 11


def rows(leaf, dev):
    "{address: row} of the kernel's neighbors on dev."
    reader = os.path.join(CWD, "neighx.py")
    out = leaf.cmd_raises("%s -I %s show %s" % (sys.executable, reader, dev))
    return {r["ip"]: r for r in json.loads(out)}


def kind(row):
    "Whose row it is: zebra's remote or synchronized one, or the kernel's."
    if row is None:
        return "none"
    if row["proto"] == ZEBRA_PROTO and row["learned"] and row["state"] == "NOARP":
        return "remote"
    if row["proto"] == ZEBRA_PROTO and row["valid"]:
        return "synchronized"
    return "the kernel's"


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
