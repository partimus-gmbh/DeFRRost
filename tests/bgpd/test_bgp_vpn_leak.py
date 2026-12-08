# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpVpnLeak(frrtest.TestMultiOut):
    program = "./test_bgp_vpn_leak"


# The cases, in the order the program prints them.
for case in [
    "the RD by its bytes, 65001:7, then 65001:07",
    "the RD by its bytes, removed, no bytes left",
    "the RD of an importer, 65001:7 to 65001:8 while RED imports",
    "the prune, the last import vrf removed, the VPN table not retaining",
    "the prune, one of two import vrf removed, the VPN table not retaining",
    "the router-id, zebra, a generated RD and route-targets",
    "the leak hold, one network, the instance does not export",
    "the leak hold, one network, the instance exports",
    "one replay, rt vpn both, import soft clear and accept-own",
    "the interest kept, a route-target staged where nothing imports",
    "the interest kept, the import route-targets removed, interest shrinks",
    "the interest grows, the import route-target back",
    "accept-own, admitted",
    "accept-own, the loss of eligibility at the release",
    "accept-own, the replay after the loss of eligibility",
    "accept-own, withdrawn by the peer",
    "accept-own, admitted, then a route that is not our own",
    "a changed subtype, received, accepted, withdrawn before the reap",
    "a changed subtype, received, accepted, accepted again before the reap",
    "a changed subtype, received, accepted, received again before the reap",
    "an UPDATE, without its last extended community",
    "an UPDATE, with an extended community again",
    "an RD edit elsewhere, no accept-own path of the old or the new RD",
    "an RD edit elsewhere, the RD of a reflected route, its source now BLUE",
    "the route target of an RD, AS4 65001:7, an AS below 65536",
    "the route target of an RD, AS 0 in asdot+",
    "the RD index, none left, a VRF-to-VRF export",
    "the RD index, none left, a router-id change",
    "two VPN paths of two transports, one withdrawn, the other keeps its import",
    "a VPN path replaced by another transport, the old transport's import kept until the withdrawal",
    "a contributor of a summary-only aggregate, withdrawn, not exported",
    "a contributor of a summary-only aggregate, replaced, not exported",
    "a path kept as history, exported by the walk",
    "a path kept as history, imported by the walk",
    "an import refused, an AS loop after a change of transport",
    "a projection of an EVPN route, kept at an export route-target edit",
    "a projection of an EVPN route, a VPN route of the same peer, RD and prefix",
    "a projection of an EVPN route, a VPN-only enhanced route refresh",
    "the VRF of an RD's owner, late, the default instance imports",
    "an import refused, the VRF of its source gone",
    "the end of an importer, BLUE, the only importer of GREEN, ends",
    "the end of an importer, GREEN may export to the VPN afterwards",
    "the hidden default instance, its unimport at the end of the process",
]:
    TestBgpVpnLeak.okfail(case)
