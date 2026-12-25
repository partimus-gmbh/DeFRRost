#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A VPN neighbor whose routes may become long-lived stale: bgp_vpn_inject.py,
which says how it is run and takes its routes, with the capabilities of
graceful restart (a restart time of 0) and long-lived graceful restart for
IPv4 VPN. Killed, it leaves its routes to the receiver.
"""

import os
import socket
import struct
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../lib"))

# pylint: disable=C0413
import bgp_vpn_inject
from bgp_evpn_inject import HOLD, OPEN, capability, message

GRACEFUL_RESTART, LONG_LIVED = 64, 71
# forwarding state is kept
F_BIT = 0x80
STALE_TIME = 300


def open_message(local_ip, local_as):
    "The OPEN of bgp_vpn_inject.py with the two capabilities."
    family = struct.pack(
        "!HBB", bgp_vpn_inject.AFI_IP, bgp_vpn_inject.SAFI_MPLS_VPN, F_BIT
    )
    caps = capability(
        1, struct.pack("!HBB", bgp_vpn_inject.AFI_IP, 0, bgp_vpn_inject.SAFI_MPLS_VPN)
    )
    caps += capability(65, struct.pack("!I", local_as))
    caps += capability(GRACEFUL_RESTART, struct.pack("!H", 0) + family)
    caps += capability(LONG_LIVED, family + struct.pack("!I", STALE_TIME)[1:])
    opt = struct.pack("!BB", 2, len(caps)) + caps
    body = struct.pack("!BHH", 4, local_as, HOLD) + socket.inet_aton(local_ip)
    return message(OPEN, body + struct.pack("!B", len(opt)) + opt)


if __name__ == "__main__":
    bgp_vpn_inject.open_message = open_message
    bgp_vpn_inject.main()
