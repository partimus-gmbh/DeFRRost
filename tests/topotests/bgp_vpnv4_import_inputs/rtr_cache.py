#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
An RPKI cache whose table changes while a router is connected: the RTR server
of bgp_rpki_topo1, which reads its table from a file at every query and
answers a Serial Query with what changed since the last answer.

usage: rtr_cache.py LOG PORT TABLE. A line of TABLE is "ASN prefix". One
router at a time.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../bgp_rpki_topo1/r1"))

# pylint: disable=C0413
import rtrd


def table():
    "The entries of the table: (prefix, ASN)."
    with open(sys.argv[3], encoding="ascii") as f:
        lines = [line.split() for line in f if line.strip()]
    return {(prefix, int(asn)) for asn, prefix in lines}


class Handler(rtrd.RTRConnHandler):
    "One connection."

    def answer(self, old, new):
        "Tell the router the way from the table old to the table new."
        self.send_cacheresponse()
        for prefix, asn in sorted(old - new):
            if ":" in prefix:
                self.withdraw_ipv6(prefix, asn, 64)
            else:
                self.withdraw_ipv4(prefix, asn, 24)
        for prefix, asn in sorted(new - old):
            if ":" in prefix:
                self.announce_ipv6(prefix, asn, 64)
            else:
                self.announce_ipv4(prefix, asn, 24)
        self.server.told = new
        self.server.answers += 1
        self.send_endofdata(self.server.answers)

    def handle_reset(self):
        rtrd.dbg(">Reset")
        self.answer(set(), table())

    def handle_serial_query(self, buf, sess_id):
        self.answer(self.server.told, table())


def main():
    "Serve until killed."
    log = open(sys.argv[1], "w", encoding="utf-8")
    sys.stdout = log
    sys.stderr = log
    empty = rtrd.RTRDatabase(os.devnull)
    # the port of a cache that was killed with its router connected
    rtrd.ThreadedTCPServer.allow_reuse_address = True
    server = rtrd.ThreadedTCPServer(("0.0.0.0", int(sys.argv[2])), Handler, empty)
    server.told = set()
    server.answers = 0
    server.serve_forever()


if __name__ == "__main__":
    main()
